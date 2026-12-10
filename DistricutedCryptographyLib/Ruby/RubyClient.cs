using System.Security.Cryptography;
using NBitcoin;

namespace DistricutedCryptographyLib
{
	/// <summary>An error returned by Ruby ({ "error": { "code", "message" } }) or found in its reply.</summary>
	public class RubyException : Exception
	{
		// Error codes of the firmware (utils/cbor_rpc.h)
		public const int InvalidRequest = -32600;
		public const int UnknownMethod = -32601;
		public const int BadParameters = -32602;
		public const int InternalError = -32603;
		public const int UserCancelled = -32000;
		public const int ProtocolError = -32001;
		public const int HwLocked = -32002;
		public const int NetworkMismatch = -32003;

		public int Code { get; }

		public RubyException(int code, string message) : base(message)
		{
			Code = code;
		}
	}

	/// <summary>
	/// A request refused here, before sending it, because Ruby would not take it (docs/ruby-message-size.md §10, B1):
	/// larger than its input buffer (Ruby answers "Invalid RPC Request message" and the rest of the message breaks the
	/// next request), a payment of more coins than Ruby signs, or a payment that would make a Ruby without PSRAM run
	/// out of memory after the user confirmed. The message tells the user what to do.
	/// </summary>
	public sealed class RubyRequestTooLargeException : RubyException
	{
		public string Method { get; }
		/// <summary>The encoded request, in bytes.</summary>
		public int Bytes { get; }
		/// <summary>The limit it went over (bytes, or coins for MaxTxInputs).</summary>
		public int Limit { get; }

		public RubyRequestTooLargeException(string method, int bytes, int limit, string message) : base(InvalidRequest, message)
		{
			Method = method;
			Bytes = bytes;
			Limit = limit;
		}
	}

	/// <summary>
	/// Client of the Ruby hardware key (our fork of Blockstream's Jade): CBOR RPC over the USB serial port, or over
	/// TCP for the QEMU emulator.
	///
	/// The seed and the spending keys never leave Ruby. The wallet asks it for:
	///   - the master fingerprint and account xpubs (watch-only side of the wallet);
	///   - the utility keys (GetUtilityKeys), ECDH-encrypted to a one-time key of this client;
	///   - PSBT signatures (SignPsbt): Ruby shows the outputs and the fee and the user confirms on the device.
	///
	/// The PIN: Ruby asks the user on its own screen and then needs its blind oracle. Ruby replies to auth_user with
	/// an "http_request"; the client passes its params to PinOracle and sends the answer back to Ruby (the method in
	/// "on-reply"). In DistributedCryptography the oracle runs inside the wallet (no HTTP), see docs §12.2.
	///
	/// One request at a time (calls are serialized with a lock).
	/// </summary>
	public sealed class RubyClient : IDisposable
	{
		private readonly IRubyTransport _transport;
		private readonly object _sync = new object();
		private byte[] _rx = new byte[16 * 1024];
		private int _rxLen;

		/// <summary>Timeout of the calls that do not wait for the user.</summary>
		public int TimeoutMs { get; set; } = 30_000;

		/// <summary>
		/// Timeout of the calls that wait for the user on the device (PIN, confirmations). 2 hours: setting up a Ruby
		/// is one call, and restoring a wallet means typing 12 or 24 words with three buttons, then the PIN twice - on
		/// 2026-11-08 restoring 12 words did not fit in 30 minutes.
		/// </summary>
		public int UserTimeoutMs { get; set; } = 120 * 60_000;

		/// <summary>The device log lines ({ "log": ... } messages of the debug firmware).</summary>
		public Action<string>? Log { get; set; }

		/// <summary>
		/// Answers the blind oracle requests of Ruby: receives the "params" of the http_request (urls, method, data)
		/// and returns the "body" to send back to Ruby.
		/// </summary>
		public Func<IDictionary<string, object?>, object?>? PinOracle { get; set; }

		public string Description => _transport.Description;

		// ---------------------------------------------------------------- the size of a request (docs/ruby-message-size.md §10: B1, B3)

		/// <summary>Ruby's input buffer on a board without PSRAM (M5Stack Basic): a larger message is refused ("Invalid RPC Request message").</summary>
		public const int MaxRequestBytesWithoutPsram = 17 * 1024;
		/// <summary>Ruby's input buffer on a board with PSRAM (M5Stack FIRE).</summary>
		public const int MaxRequestBytesWithPsram = 401 * 1024;
		/// <summary>
		/// Without PSRAM, a payment of many single-key coins just under the buffer made Ruby run out of memory while it
		/// serialised the signed PSBT, after the user confirmed (ruby-1.0.2: the personal wallet signed 86 coins at
		/// 15 865 bytes and hung at 87 / 16 048 bytes; the Delegated owner alone signed 74 / 16 363 and hung at 75;
		/// ruby-message-size.md §7). A group member never gets there: his payment fills the buffer at about 41 coins at
		/// most, and signed up to 17 394 bytes. So the rule needs both: over these bytes AND at least these coins.
		/// </summary>
		public const int OomRequestBytesWithoutPsram = 15_500;
		public const int OomInputsWithoutPsram = 64;
		/// <summary>MAX_TX_INPUTS of the firmware: Ruby refuses a payment with more coins ("Too many transaction inputs").</summary>
		public const int MaxTxInputs = 256;

		/// <summary>The largest request this Ruby takes (its input buffer), learned from get_version_info; 0 until then.</summary>
		public int MaxRequestBytes { get; private set; }
		/// <summary>Whether this Ruby has PSRAM (JADE_FREE_SPIRAM of get_version_info); false until known.</summary>
		public bool HasPsram { get; private set; }
		/// <summary>
		/// Refuse here, with a clear message, a request Ruby would refuse or a payment it could not sign, instead of
		/// sending it (B1). The size tests turn it off to measure Ruby itself.
		/// </summary>
		public bool CheckRequestSize { get; set; } = true;
		/// <summary>
		/// After Ruby refused an oversized request (the limits were not known yet, or the check is off), wait and ping
		/// so that the rest of that message does not break the next request (B3). The size tests turn it off.
		/// </summary>
		public bool CleanLineAfterRefusal { get; set; } = true;
		/// <summary>How long Ruby takes to drop the rest of a refused message once the bytes stop (TIMEOUT_TICKS of main/wire.c: 2-3 s).</summary>
		public int LineCleanDelayMs { get; set; } = 3500;

		private void LearnLimits(IDictionary<string, object?> versionInfo)
		{
			// JADE_FREE_SPIRAM: the free PSRAM, 0 on a board without it
			if (!versionInfo.TryGetValue("JADE_FREE_SPIRAM", out var s) || s is not long spiram)
				return;
			HasPsram = spiram > 0;
			MaxRequestBytes = HasPsram ? MaxRequestBytesWithPsram : MaxRequestBytesWithoutPsram;
		}

		public RubyClient(IRubyTransport transport)
		{
			_transport = transport ?? throw new ArgumentNullException(nameof(transport));
		}

		public static RubyClient ConnectTcp(string host = "127.0.0.1", int port = 30121) =>
			new RubyClient(new RubyTcpTransport(host, port));

		public static RubyClient ConnectSerial(string portName) =>
			new RubyClient(RubySerial.Open(portName));

		/// <summary>"tcp:host:port" (emulator) or a serial port name ("COM5", "/dev/ttyUSB0").</summary>
		public static RubyClient Connect(string device)
		{
			device = (device ?? "").Trim();
			if (device.StartsWith("tcp:", StringComparison.OrdinalIgnoreCase))
			{
				var parts = device.Split(':');
				var host = parts.Length > 1 && parts[1].Length > 0 ? parts[1] : "127.0.0.1";
				var port = parts.Length > 2 ? int.Parse(parts[2], System.Globalization.CultureInfo.InvariantCulture) : 30121;
				return ConnectTcp(host, port);
			}
			if (device.Length == 0)
				throw new ArgumentException("No Ruby device given (a serial port, or tcp:host:port for the emulator)");
			return ConnectSerial(device);
		}

		public void Dispose() => _transport.Dispose();

		// ---------------------------------------------------------------- networks

		/// <summary>Ruby network name: mainnet, testnet or localtest (regtest).</summary>
		public static string ToRubyNetwork(Network network)
		{
			if (network.ChainName == ChainName.Mainnet)
				return "mainnet";
			if (network.ChainName == ChainName.Testnet)
				return "testnet";
			if (network.ChainName == ChainName.Regtest)
				return "localtest";
			throw new ArgumentException($"Ruby does not support the network {network}");
		}

		/// <summary>From the wallet NetworkType ("MainNet", "TestNet", "RegTest").</summary>
		public static Network ToNetwork(string networkType) => DelegatedMultiSigSpend.GetNetwork(networkType);

		// ---------------------------------------------------------------- RPC

		private static string NewId() => RandomNumberGenerator.GetInt32(100000, 1000000).ToString(System.Globalization.CultureInfo.InvariantCulture);

		/// <summary>
		/// Sends a request and returns its "result". Follows the http_request replies of the PIN flow through
		/// PinOracle. Throws RubyException when Ruby returns an error.
		/// </summary>
		public object? Call(string method, IDictionary<string, object?>? parameters = null, bool waitsForUser = false)
		{
			lock (_sync)
			{
				object? prms = parameters;
				Exception? oracleError = null;
				while (true)
				{
					var id = NewId();
					var reply = SendAndReceive(id, method, prms, waitsForUser);
					object? result;
					try
					{
						result = ResultOrThrow(reply);
					}
					catch (RubyException e) when (oracleError != null)
					{
						throw new RubyException(e.Code, $"{e.Message} (oracle: {oracleError.Message})");
					}

					if (result is not IDictionary<string, object?> map
						|| !map.TryGetValue("http_request", out var httpObj)
						|| httpObj is not IDictionary<string, object?> http)
						return result;

					// The blind oracle step of the PIN: pass the request to the oracle, its answer back to Ruby.
					// Ruby is now waiting for that answer: on any failure send it an empty reply (Ruby rejects it,
					// or offers the user to retry) instead of leaving it waiting.
					if (!http.TryGetValue("on-reply", out var onReply) || onReply is not string next)
						throw new RubyException(RubyException.ProtocolError, "Invalid http_request from Ruby");
					object? body = null;
					try
					{
						if (PinOracle == null)
							throw new RubyException(RubyException.ProtocolError, "Ruby asks for its PIN oracle and none is set");
						if (!http.TryGetValue("params", out var hp) || hp is not IDictionary<string, object?> httpParams)
							throw new RubyException(RubyException.ProtocolError, "Invalid http_request from Ruby");
						body = PinOracle(httpParams);
						oracleError = null;
					}
					catch (Exception e)
					{
						oracleError = e;
					}
					method = next;
					prms = body;
					waitsForUser = true;
				}
			}
		}

		private IDictionary<string, object?> SendAndReceive(string id, string method, object? prms, bool waitsForUser)
		{
			var request = new Dictionary<string, object?> { ["method"] = method, ["id"] = id };
			if (prms != null)
				request["params"] = prms;
			var bytes = RubyCbor.Encode(request);
			// B1: Ruby refuses a message larger than its buffer, and the rest of that message breaks the next request
			if (CheckRequestSize && MaxRequestBytes > 0 && bytes.Length > MaxRequestBytes)
				throw new RubyRequestTooLargeException(method, bytes.Length, MaxRequestBytes,
					$"The request {method} is too large for this Ruby: {bytes.Length} bytes, it takes at most {MaxRequestBytes} in one message");
			_transport.Write(bytes);
			var reply = ReadReply(id, waitsForUser ? UserTimeoutMs : TimeoutMs);
			// B3: an oversized request got through (limits unknown, or the check off) and Ruby refused it
			if (CleanLineAfterRefusal && bytes.Length > Math.Max(MaxRequestBytes, MaxRequestBytesWithoutPsram) && IsInvalidRequest(reply))
				CleanLine();
			return reply;
		}

		private static bool IsInvalidRequest(IDictionary<string, object?> reply) =>
			reply.TryGetValue("error", out var err) && err is IDictionary<string, object?> e
			&& ((e.TryGetValue("code", out var c) && c is long l && l == RubyException.InvalidRequest)
				|| (e.TryGetValue("message", out var m) && m is string s && s.Contains("Invalid RPC Request", StringComparison.OrdinalIgnoreCase)));

		// After a refused oversized message its rest stays in Ruby's buffer: when the bytes stop for TIMEOUT_TICKS
		// (main/wire.c, 2-3 s) Ruby drops them, and the next request first gets one error for them (id "00"). Wait
		// that long, then send a ping that takes the error (and its own reply), so that the next real request is
		// answered cleanly (B3: what the size tests do in Recover). Never throws: the caller reports the refusal.
		private void CleanLine()
		{
			try
			{
				Thread.Sleep(LineCleanDelayMs);
				var id = NewId();
				_transport.Write(RubyCbor.Encode(new Dictionary<string, object?> { ["method"] = "ping", ["id"] = id }));
				var timeout = Math.Min(TimeoutMs, 5000);
				var reply = ReadReply(id, timeout);
				if (!reply.TryGetValue("id", out var rid) || rid as string != id)
					ReadReply(id, Math.Min(timeout, 2000)); // the error for the rest came first: the ping's own reply follows
			}
			catch (Exception)
			{
			}
		}

		private static object? ResultOrThrow(IDictionary<string, object?> reply)
		{
			if (reply.TryGetValue("error", out var err) && err != null)
			{
				var code = 0;
				var message = "Ruby returned an error";
				if (err is IDictionary<string, object?> e)
				{
					if (e.TryGetValue("code", out var c) && c is long l)
						code = (int)l;
					if (e.TryGetValue("message", out var m) && m is string s)
						message = s;
				}
				throw new RubyException(code, message);
			}
			if (!reply.TryGetValue("result", out var result))
				throw new RubyException(RubyException.ProtocolError, "Ruby reply without result");
			return result;
		}

		// Reads messages until the reply to `id`; logs { "log" } messages; ignores replies to other ids.
		private IDictionary<string, object?> ReadReply(string id, int timeoutMs)
		{
			var deadline = DateTime.UtcNow.AddMilliseconds(timeoutMs);
			while (true)
			{
				if (_rxLen > 0 && RubyCbor.TryDecode(_rx, 0, _rxLen, out var msg, out var used))
				{
					Buffer.BlockCopy(_rx, used, _rx, 0, _rxLen - used);
					_rxLen -= used;

					if (msg is IDictionary<string, object?> map)
					{
						if (map.TryGetValue("id", out var rid))
						{
							var replyId = rid as string;
							if (replyId == id || (replyId == "00" && map.ContainsKey("error")))
								return map;
							continue; // a late reply to an earlier request
						}
						if (map.TryGetValue("log", out var log))
						{
							var line = log is byte[] lb ? System.Text.Encoding.UTF8.GetString(lb) : Convert.ToString(log);
							Log?.Invoke(line?.TrimEnd() ?? "");
						}
					}
					continue;
				}

				if (_rxLen == _rx.Length)
				{
					if (_rx.Length >= RubyCbor.MaxMessageSize)
						throw new RubyException(RubyException.ProtocolError, "Message from Ruby too large");
					Array.Resize(ref _rx, _rx.Length * 2);
				}

				var remaining = (int)Math.Min((deadline - DateTime.UtcNow).TotalMilliseconds, int.MaxValue);
				if (remaining <= 0)
					throw new TimeoutException("Ruby did not answer in time");
				_rxLen += _transport.Read(_rx, _rxLen, _rx.Length - _rxLen, Math.Min(remaining, 1000));
			}
		}

		private static IDictionary<string, object?> P(params (string key, object? value)[] items) =>
			items.ToDictionary(i => i.key, i => i.value);

		// ---------------------------------------------------------------- calls

		public IDictionary<string, object?> GetVersionInfo()
		{
			var info = Call("get_version_info") as IDictionary<string, object?>
				?? throw new RubyException(RubyException.ProtocolError, "Invalid get_version_info reply");
			LearnLimits(info);
			return info;
		}

		/// <summary>0 idle, 1 handling a message, 2 in the device menus.</summary>
		public long Ping() => Call("ping") is long l ? l : -1;

		public bool AddEntropy(byte[] entropy) => Call("add_entropy", P(("entropy", entropy))) is true;

		public bool SetEpoch(long epoch) => Call("set_epoch", P(("epoch", epoch))) is true;

		/// <summary>
		/// Unlocks Ruby for a network: true at once if it is already unlocked, otherwise the user enters the PIN on
		/// the device and PinOracle is asked. False when the PIN was wrong.
		/// </summary>
		public bool AuthUser(Network network, long? epoch = null) =>
			Call("auth_user", P(("network", ToRubyNetwork(network)), ("epoch", epoch ?? DateTimeOffset.UtcNow.ToUnixTimeSeconds())),
				waitsForUser: true) is true;

		public bool Logout() => Call("logout") is true;

		/// <summary>
		/// Pairs Ruby with its blind oracle, the RubyPinOracle of the wallet (the default oracle of Ruby): only the
		/// oracle public key, no URL. Ruby asks nothing and refuses to change the key once it has a PIN. Ruby then sends
		/// its oracle requests to "ruby:wallet-oracle/set_pin" or ".../get_pin" (WalletOracleUrl).
		/// </summary>
		public bool PairWalletOracle(byte[] oraclePublicKey) =>
			Call("update_pinserver", P(("pubkey", oraclePublicKey))) is true;

		/// <summary>The "url" Ruby gives the oracle of the wallet (a marker: there is no server).</summary>
		public const string WalletOracleUrl = "ruby:wallet-oracle";

		/// <summary>
		/// A remote oracle (a URL and its key). Ruby accepts it only after the user chose "Use Remote Oracle" on Ruby
		/// (Options > Blind Oracle), before the wallet is created, and shows the details to confirm.
		/// </summary>
		public bool UpdatePinServer(string url, byte[] oraclePublicKey) =>
			Call("update_pinserver", P(("urlA", url), ("pubkey", oraclePublicKey)), waitsForUser: true) is true;

		/// <summary>Forgets the oracle: Ruby goes back to its default, the oracle of the wallet that pairs it next.</summary>
		public bool ResetPinServer() =>
			Call("update_pinserver", P(("reset_details", true), ("reset_certificate", true)), waitsForUser: true) is true;

		/// <summary>DEBUG firmware only: wipes the wallet and the PIN state.</summary>
		public bool DebugCleanReset() => Call("debug_clean_reset") is true;

		/// <summary>DEBUG firmware only: the PIN the CI firmware "types" (and a new one for a PIN change).</summary>
		public bool DebugSetPin(int pin, int? newPin = null)
		{
			var prms = P(("pin", pin));
			if (newPin != null)
				prms["new_pin"] = newPin.Value;
			return Call("debug_set_pin", prms) is true;
		}

		/// <summary>DEBUG firmware only: loads a mnemonic in RAM (no PIN). Used by the tests with the emulator.</summary>
		public bool DebugSetMnemonic(string mnemonic, string? passphrase = null, bool temporaryWallet = false) =>
			Call("debug_set_mnemonic", P(("mnemonic", mnemonic), ("passphrase", passphrase), ("temporary_wallet", temporaryWallet))) is true;

		/// <summary>
		/// The xpub (tpub off mainnet) of a path. Ruby 1.0.4 and newer answer only for an account or below it
		/// (purpose' 44/48/49/84/86, coin', account', ...); the empty path (master xpub) is refused there: use
		/// GetMasterFingerprint. An official Jade still answers every path.
		/// </summary>
		public string GetXpub(Network network, KeyPath path) =>
			Call("get_xpub", P(("network", ToRubyNetwork(network)), ("path", path.Indexes.Select(i => (object?)(ulong)i).ToList())))
				as string ?? throw new RubyException(RubyException.ProtocolError, "Invalid get_xpub reply");

		/// <summary>
		/// A single-key address of the wallet at path (variant "pkh(k)", "sh(wpkh(k))", "wpkh(k)" or "tr(k)"): the device
		/// shows it and the user confirms. Used for official Jade wallets (JadeProcessor.ShowAddress).
		/// </summary>
		public string GetSingleSigAddress(Network network, KeyPath path, string variant) =>
			Call("get_receive_address", P(("network", ToRubyNetwork(network)),
				("path", path.Indexes.Select(i => (object?)(ulong)i).ToList()), ("variant", variant)), waitsForUser: true) as string
			?? throw new RubyException(RubyException.ProtocolError, "Invalid get_receive_address reply");

		// null = not asked yet; false = this device has no get_master_fingerprint (official Jade, Ruby before 1.0.4)
		bool? _hasMasterFingerprintCall;

		/// <summary>
		/// The fingerprint of the master key. Ruby 1.0.4 and newer answer get_master_fingerprint (the 4 bytes only):
		/// the MASTER xpub (public key + chain code of the whole wallet) no longer leaves Ruby, and Ruby's get_xpub
		/// refuses the empty path. A device without that call (an official Jade, an older Ruby) says "Unknown
		/// method": there the fingerprint is still computed from the master xpub, as before.
		/// </summary>
		public HDFingerprint GetMasterFingerprint(Network network)
		{
			if (_hasMasterFingerprintCall != false)
			{
				try
				{
					if (Call("get_master_fingerprint") is byte[] fp && fp.Length == 4)
					{
						_hasMasterFingerprintCall = true;
						return new HDFingerprint(fp);
					}
					throw new RubyException(RubyException.ProtocolError, "Invalid get_master_fingerprint reply");
				}
				catch (RubyException e) when (e.Code == RubyException.UnknownMethod)
				{
					_hasMasterFingerprintCall = false;
				}
			}
			return ExtPubKey.Parse(GetXpub(network, new KeyPath()), network).PubKey.GetHDFingerPrint();
		}

		/// <summary>The account xpub m/&lt;purpose&gt;'/c'/0' (86 = BIP86, 84 = BIP84).</summary>
		public ExtPubKey GetAccountXpub(Network network, int purpose = 86) =>
			ExtPubKey.Parse(GetXpub(network, RubyUtilityKeys.AccountPath(network, purpose)), network);

		/// <summary>
		/// The wallet utility keys (login, chat, groups, JSON files, file encryption, HSM). Ruby hands them without
		/// asking (its PIN already unlocked it for this host), ECDH-encrypted to a one-time key made here.
		/// </summary>
		public RubyUtilityKeys GetUtilityKeys(Network network, int purpose = 86)
		{
			RubyUtilityKeys.CheckPurpose(purpose);
			using var hostKey = new Key();
			// "purpose" only for BIP84: the message of a BIP86 wallet stays what every Ruby understands
			var prms = purpose == 86
				? P(("network", ToRubyNetwork(network)), ("pubkey", hostKey.PubKey.ToBytes()))
				: P(("network", ToRubyNetwork(network)), ("pubkey", hostKey.PubKey.ToBytes()), ("purpose", (long)purpose));
			var reply = Call("get_utility_keys", prms, waitsForUser: true)
				as IDictionary<string, object?>
				?? throw new RubyException(RubyException.ProtocolError, "Invalid get_utility_keys reply");

			if (!reply.TryGetValue("pubkey", out var pk) || pk is not byte[] devicePub
				|| !reply.TryGetValue("encrypted", out var enc) || enc is not byte[] encrypted)
				throw new RubyException(RubyException.ProtocolError, "Invalid get_utility_keys reply");
			// a Ruby before 1.0.5 ignores "purpose" and would hand the keys of m/86'
			CheckPurposeReply(reply, purpose, "get_utility_keys");

			return RubyUtilityKeys.FromEncrypted(hostKey, new PubKey(devicePub), encrypted, network);
		}

		// Ruby 1.0.5+ names the purpose of the keys in its reply; an older Ruby knows only m/86'
		static void CheckPurposeReply(IDictionary<string, object?> reply, int purpose, string call)
		{
			var answered = reply.TryGetValue("purpose", out var p) && p is long l ? (int)l : 86;
			if (answered != purpose)
				throw new RubyException(RubyException.ProtocolError,
					$"This Ruby gave the keys of m/{answered}' to {call} instead of m/{purpose}': update Ruby to version 1.0.5 or later");
		}

		/// <summary>
		/// The BIP85 child seed number index (12 or 24 English words) of the wallet on Ruby. Ruby asks on its screen
		/// ("Key Export ... for BIP85 index N?") and hands the entropy ECDH-encrypted to a one-time key made here.
		/// The same index always gives the same words; they reveal nothing of Ruby's seed.
		/// </summary>
		public Mnemonic GetBip85Mnemonic(int numWords, uint index)
		{
			RubyBip85.CheckParameters(numWords, index);
			using var hostKey = new Key();
			var reply = Call("get_bip85_bip39_entropy",
				P(("num_words", (long)numWords), ("index", (long)index), ("pubkey", hostKey.PubKey.ToBytes())),
				waitsForUser: true) as IDictionary<string, object?>
				?? throw new RubyException(RubyException.ProtocolError, "Invalid get_bip85_bip39_entropy reply");

			if (!reply.TryGetValue("pubkey", out var pk) || pk is not byte[] devicePub
				|| !reply.TryGetValue("encrypted", out var enc) || enc is not byte[] encrypted)
				throw new RubyException(RubyException.ProtocolError, "Invalid get_bip85_bip39_entropy reply");

			return RubyBip85.FromEncrypted(hostKey, new PubKey(devicePub), encrypted, numWords);
		}

		/// <summary>
		/// Ruby signs the inputs of the PSBT that belong to its wallet (by master fingerprint and key path) after the
		/// user confirms the outputs and the fee on the device. Returns the PSBT with the signatures added.
		/// </summary>
		public byte[] SignPsbt(Network network, byte[] psbt) => SignPsbt(network, psbt, null);

		/// <summary>
		/// <paramref name="feeOptions"/> (Ruby firmware, 2026-11-13): the same payment at other fees (at most 3). Ruby
		/// shows the payment once with every fee and the user confirms once; the other PSBTs are then signed by
		/// <see cref="SignPsbt(Network, byte[])"/> without asking again (single use, 10 minutes).
		/// </summary>
		public byte[] SignPsbt(Network network, byte[] psbt, IList<byte[]>? feeOptions)
		{
			lock (_sync)
			{
				var parameters = feeOptions != null && feeOptions.Count > 0
					? P(("network", ToRubyNetwork(network)), ("psbt", psbt), ("fee_options", feeOptions.Cast<object>().ToList()))
					: P(("network", ToRubyNetwork(network)), ("psbt", psbt));
				CheckPayment(network, psbt, feeOptions, parameters);
				try
				{
					return CallBytes("sign_psbt", parameters);
				}
				catch (RubyRequestTooLargeException e)
				{
					throw TooLarge(e.Bytes, e.Limit, CountCoins(network, psbt), feeOptions, false);
				}
			}
		}

		// B1 (docs/ruby-message-size.md §10.3, §15): refuse here a payment Ruby would refuse, or could not sign, with a
		// message that tells the user what to do, instead of sending it. The encoded request is measured exactly, so
		// the buffer limit needs no margin; the out-of-memory rule is for a Ruby without PSRAM only.
		private void CheckPayment(Network network, byte[] psbt, IList<byte[]>? feeOptions, IDictionary<string, object?> parameters)
		{
			if (!CheckRequestSize)
				return;
			if (MaxRequestBytes == 0)
			{
				// the limits are learned from get_version_info, the first call when the wallet connects
				try
				{
					GetVersionInfo();
				}
				catch (RubyException)
				{
				}
				if (MaxRequestBytes == 0)
					return;
			}
			var bytes = RubyCbor.Encode(new Dictionary<string, object?> { ["method"] = "sign_psbt", ["id"] = "000000", ["params"] = parameters }).Length;
			if (bytes > MaxRequestBytes)
				throw TooLarge(bytes, MaxRequestBytes, CountCoins(network, psbt), feeOptions, false);
			if (HasPsram)
			{
				// a PSBT of more than MaxTxInputs coins has at least 41 bytes per coin
				if (psbt.Length > MaxTxInputs * 41 && CountCoins(network, psbt) is int coins && coins > MaxTxInputs)
					throw new RubyRequestTooLargeException("sign_psbt", bytes, MaxTxInputs,
						$"This payment has {coins} coins: Ruby signs at most {MaxTxInputs} in one payment. Pay with fewer coins (Coin control), or send a smaller amount.");
			}
			else if (bytes > OomRequestBytesWithoutPsram && CountCoins(network, psbt) is int coins && coins >= OomInputsWithoutPsram)
				throw TooLarge(bytes, OomRequestBytesWithoutPsram, coins, feeOptions, true);
		}

		private static RubyRequestTooLargeException TooLarge(int bytes, int limit, int? coins, IList<byte[]>? feeOptions, bool outOfMemory)
		{
			var what = coins is int n ? $"{n} coins, {bytes} bytes" : $"{bytes} bytes";
			var fee = feeOptions != null && feeOptions.Count > 0 ? ", or without the higher fee" : "";
			var why = outOfMemory
				? "a Ruby without PSRAM runs out of memory signing so many coins at once"
				: $"this Ruby takes at most {limit} bytes in one message";
			return new RubyRequestTooLargeException("sign_psbt", bytes, limit,
				$"This payment is too large for Ruby ({what}): {why}. Pay with fewer coins (Coin control), or send a smaller amount{fee}.");
		}

		private static int? CountCoins(Network network, byte[] psbt)
		{
			try
			{
				return PSBT.Load(psbt, network).Inputs.Count;
			}
			catch (Exception)
			{
				return null;
			}
		}

		// A call whose result is bytes, maybe sent in chunks (sign_psbt, seed_split): the next chunk is asked with
		// get_extended_data. The first reply waits for the user (Ruby asks on its screen first).
		private byte[] CallBytes(string method, IDictionary<string, object?> parameters)
		{
			lock (_sync)
			{
				var id = NewId();
				var reply = SendAndReceive(id, method, parameters, true);
				using var output = new MemoryStream();
				while (true)
				{
					if (ResultOrThrow(reply) is not byte[] chunk)
						throw new RubyException(RubyException.ProtocolError, $"Invalid {method} reply");
					output.Write(chunk);

					if (!reply.TryGetValue("seqnum", out var sn) || sn is not long seqnum
						|| !reply.TryGetValue("seqlen", out var sl) || sl is not long seqlen || seqnum >= seqlen)
						break;
					reply = SendAndReceive(NewId(), "get_extended_data",
						P(("origid", id), ("orig", method), ("seqnum", seqnum + 1), ("seqlen", seqlen)), false);
				}
				return output.ToArray();
			}
		}

		/// <summary>
		/// Wallet Backup / Time Encrypted Vault of a Ruby wallet (Ruby firmware seed_split, 2026-11-20): Ruby shows the
		/// split and every contact (name, shares, key) and, if the user accepts, splits its seed with codex32 (BIP-93)
		/// and returns each contact's shares already encrypted to that contact in the EncryptJsonTo format. With
		/// <paramref name="vault"/> Ruby splits a random pad instead and also returns masked = seed XOR pad.
		/// </summary>
		public RubySeedSplit SeedSplit(bool vault, int threshold, IList<RubySeedSplitContact> contacts)
		{
			if (contacts == null || contacts.Count == 0)
				throw new ArgumentException("No contacts", nameof(contacts));
			var list = contacts.Select(c => (object?)P(("name", c.Name), ("pubkey", c.PubKey.ToBytes()), ("shares", (long)c.Shares)))
				.ToList();
			var bytes = CallBytes("seed_split", P(("mode", vault ? "vault" : "backup"), ("threshold", (long)threshold),
				("contacts", list)));
			return RubySeedSplit.FromCbor(bytes, contacts.Count, vault);
		}

		/// <summary>
		/// Loads a wallet recovered by a Wallet Backup / TEV group into a Ruby with no wallet (Ruby firmware
		/// restore_seed, 2026-11-20). Ruby replies a one-time public key, the 64-byte seed goes encrypted to it
		/// (NBitcoin PubKey.Encrypt, "BIE1"), Ruby shows the fingerprint and the user accepts it. Ruby keeps the wallet
		/// in memory only: the next AuthUser asks the new PIN (through PinOracle) and only then Ruby stores the seed.
		/// Throws RubyException HwLocked when Ruby already has a wallet (a PIN), UserCancelled when declined.
		/// </summary>
		public bool RestoreSeed(byte[] seed)
		{
			if (seed == null || seed.Length != 64)
				throw new ArgumentException("The seed has 64 bytes", nameof(seed));
			lock (_sync)
			{
				if (ResultOrThrow(SendAndReceive(NewId(), "restore_seed", null, false)) is not byte[] rubyKey
					|| rubyKey.Length != 33 || !PubKey.TryCreatePubKey(rubyKey, out var rubyPubKey))
				{
					// Ruby waits for the seed: release it
					try
					{
						ResultOrThrow(SendAndReceive(NewId(), "cancel", null, false));
					}
					catch (RubyException)
					{
					}
					throw new RubyException(RubyException.ProtocolError, "Invalid restore_seed reply");
				}
				return ResultOrThrow(SendAndReceive(NewId(), "restore_seed_data", P(("seed", rubyPubKey.Encrypt(seed))), true))
					is true;
			}
		}

		// ---------------------------------------------------------------- HSM on Ruby (docs/ruby-hsm-mode.md §8)

		/// <summary>The generations of an HSM branch (6000 = the HSM in memory, 7000 = the HSM on Ruby) kept by Ruby.</summary>
		public (int Current, int[] DecryptOnly) HsmGenerations(int branch, int purpose = 86) =>
			ReadGenerations(Call("hsm_generations", HsmParams(purpose, ("branch", branch))), purpose);

		// "purpose" only for BIP84 wallets (the HSM of a BIP86 wallet is what every Ruby since 1.0.2 has)
		static IDictionary<string, object?> HsmParams(int purpose, params (string key, object? value)[] fields)
		{
			RubyUtilityKeys.CheckPurpose(purpose);
			return purpose == 86 ? P(fields) : P(fields.Append(("purpose", (object?)(long)purpose)).ToArray());
		}

		/// <summary>Rotate the keys of a branch: Ruby asks on its screen. Returns the new generations.</summary>
		public (int Current, int[] DecryptOnly) HsmRotate(int branch, int purpose = 86) =>
			ReadGenerations(Call("hsm_rotate", HsmParams(purpose, ("branch", branch)), waitsForUser: true), purpose);

		/// <summary>Finish the rotation of a decrypt-only generation: Ruby asks on its screen.</summary>
		public (int Current, int[] DecryptOnly) HsmFinish(int branch, int generation, int purpose = 86) =>
			ReadGenerations(Call("hsm_finish", HsmParams(purpose, ("branch", branch), ("generation", generation)), waitsForUser: true), purpose);

		/// <summary>After a restore of the words: the generations the wallet had (only while never rotated); Ruby asks.</summary>
		public (int Current, int[] DecryptOnly) HsmSetGeneration(int branch, int current, IEnumerable<int> decryptOnly, int purpose = 86) =>
			ReadGenerations(Call("hsm_set_generation", HsmParams(purpose, ("branch", branch), ("current", current),
				("decrypt_only", decryptOnly.Select(g => (object?)(long)g).ToList())), waitsForUser: true), purpose);

		static (int, int[]) ReadGenerations(object? result, int purpose = 86)
		{
			if (result is not IDictionary<string, object?> map || !map.TryGetValue("current", out var c) || c is not long current)
				throw new RubyException(RubyException.ProtocolError, "Invalid HSM generations reply");
			CheckPurposeReply(map, purpose, "the HSM");
			var list = (map.TryGetValue("decrypt_only", out var d) ? d as List<object?> : null) ?? new List<object?>();
			return ((int)current, list.Select(o => o is long l ? (int)l : 0).ToArray());
		}

		/// <summary>The public key of the HSM on Ruby m/&lt;purpose&gt;'/c'/0'/7000'/&lt;generation&gt;'/&lt;index&gt;' (0 = the current generation), normal mode.</summary>
		public (PubKey PubKey, int Generation) HsmGetPubKey(Network network, int index, int generation = 0, int purpose = 86)
		{
			var r = Call("hsm_get_pubkey", HsmParams(purpose, ("network", ToRubyNetwork(network)), ("index", index), ("generation", generation)))
				as IDictionary<string, object?> ?? throw new RubyException(RubyException.ProtocolError, "Invalid hsm_get_pubkey reply");
			CheckPurposeReply(r, purpose, "hsm_get_pubkey");
			return (new PubKey((byte[])r["pubkey"]!), (int)(long)r["generation"]!);
		}

		/// <summary>
		/// Starts the HSM on Ruby: the API key goes encrypted to Ruby (BIE1 to an ephemeral key of Ruby), with the UTC time
		/// (Ruby's clock for the HMAC timestamps). Ruby asks on its screen; then it clears its wallet and answers only
		/// HsmRequest until it restarts. Throws RubyException UserCancelled when declined.
		/// </summary>
		public bool HsmEnter(Network network, string apiKey, long utcTime, int purpose = 86)
		{
			if (string.IsNullOrEmpty(apiKey))
				throw new ArgumentException("No API key", nameof(apiKey));
			lock (_sync)
			{
				if (ResultOrThrow(SendAndReceive(NewId(), "hsm_enter", HsmParams(purpose, ("network", ToRubyNetwork(network)), ("time", utcTime)), true))
					is not byte[] rubyKey || rubyKey.Length != 33 || !PubKey.TryCreatePubKey(rubyKey, out var rubyPubKey))
				{
					try
					{
						ResultOrThrow(SendAndReceive(NewId(), "cancel", null, false));
					}
					catch (RubyException)
					{
					}
					throw new RubyException(RubyException.ProtocolError, "Invalid hsm_enter reply");
				}
				var encrypted = Convert.FromBase64String(rubyPubKey.Encrypt(apiKey));
				return ResultOrThrow(SendAndReceive(NewId(), "hsm_enter_data", P(("api_key", encrypted)), true)) is true;
			}
		}

		/// <summary>
		/// One request to the HSM on Ruby (HSM mode): the HMAC credentials of the client and the values Ruby needs
		/// (docs/ruby-hsm-mode.md §8.3). Returns the reply map (pubkey, generation, signature, points).
		/// </summary>
		public IDictionary<string, object?> HsmRequest(string op, string timestamp, string nonce, string signature, int index,
			IDictionary<string, object?>? extra = null)
		{
			var prms = P(("op", op), ("timestamp", timestamp), ("nonce", nonce), ("signature", signature), ("index", index));
			if (extra != null)
				foreach (var kv in extra)
					prms[kv.Key] = kv.Value;
			return Call("hsm_request", prms) as IDictionary<string, object?>
				?? throw new RubyException(RubyException.ProtocolError, "Invalid hsm_request reply");
		}

		/// <summary>
		/// MuSig2 round 1 (Ruby firmware 2026-11-17, RUBY-GROUPS.md 2.4): Ruby checks the MuSig2 inputs of the payment
		/// (BIP373 participants, its key, the leaf or the internal key) and makes its nonces without asking anything.
		/// The secret nonces stay on Ruby for the sign_psbt of the same payment (round 2, where the user accepts it).
		/// Returns one entry per input: Ruby's 66-byte public nonce, or an empty array for an input Ruby does not sign.
		/// </summary>
		public IList<byte[]> Musig2Nonces(PSBT psbt)
		{
			var reply = Call("musig2_nonces", P(("network", ToRubyNetwork(psbt.Network)), ("psbt", psbt.ToBytes())));
			if (reply is not IList<object?> list || list.Count != psbt.Inputs.Count || list.Any(o => o is not byte[]))
				throw new RubyException(RubyException.ProtocolError, "Invalid musig2_nonces reply");
			return list.Cast<byte[]>().ToList();
		}

		public PSBT SignPsbt(PSBT psbt)
		{
			var network = psbt.Network;
			return PSBT.Load(SignPsbt(network, psbt.ToBytes()), network);
		}

		/// <summary>
		/// The same payment at several fees, confirmed once on Ruby: the first PSBT carries the others as fee options,
		/// then each other one is signed without a screen. Returns the signed PSBTs in the same order.
		/// </summary>
		public IList<PSBT> SignPsbtFeeOptions(IList<PSBT> psbts)
		{
			if (psbts == null || psbts.Count == 0)
				throw new ArgumentException("No PSBT to sign");
			var network = psbts[0].Network;
			lock (_sync)
			{
				var others = psbts.Skip(1).Select(p => p.ToBytes()).ToList();
				var signed = new List<PSBT> { PSBT.Load(SignPsbt(network, psbts[0].ToBytes(), others), network) };
				foreach (var p in psbts.Skip(1))
					signed.Add(PSBT.Load(SignPsbt(network, p.ToBytes()), network));
				return signed;
			}
		}

		/// <summary>The multisig wallets registered on Ruby: name -> {variant, sorted, threshold, num_signers}.</summary>
		public IDictionary<string, object?> GetRegisteredMultisigs() =>
			Call("get_registered_multisigs") as IDictionary<string, object?>
			?? throw new RubyException(RubyException.ProtocolError, "Invalid get_registered_multisigs reply");

		/// <summary>
		/// Registers a multisig wallet on Ruby (the user confirms it on the device; an identical registration answers at
		/// once). signers: (master fingerprint, derivation of the xpub, xpub). After it, Ruby recognises the change of a
		/// payment of that wallet as its own.
		/// </summary>
		public void RegisterMultisig(Network network, string name, string variant, bool sorted, int threshold,
			IList<(HDFingerprint fingerprint, KeyPath derivation, string xpub)> signers)
		{
			var list = signers.Select(s => (object?)P(
				("fingerprint", s.fingerprint.ToBytes()),
				("derivation", s.derivation.Indexes.Select(i => (object?)(long)i).ToList()),
				("xpub", s.xpub),
				("path", new List<object?>()))).ToList();
			var reply = Call("register_multisig", P(("network", ToRubyNetwork(network)), ("multisig_name", name),
				("descriptor", P(("variant", variant), ("sorted", sorted), ("threshold", threshold), ("signers", list)))),
				waitsForUser: true);
			if (reply is not bool ok || !ok)
				throw new RubyException(RubyException.ProtocolError, "Ruby did not register the multisig");
		}

		/// <summary>
		/// The DistributedCryptography Taproot groups registered on Ruby (for the current wallet):
		/// name -> {label, type ("delegated" | "multisig"), threshold, num_signers, owner}.
		/// </summary>
		public IDictionary<string, object?> GetRegisteredGroups() =>
			Call("get_registered_groups") as IDictionary<string, object?>
			?? throw new RubyException(RubyException.ProtocolError, "Invalid get_registered_groups reply");

		/// <summary>
		/// An address of a registered group, calculated by Ruby and shown there for the user to confirm (the user can
		/// compare it with the one the app shows). isChange: the group's change chain; index: the address number.
		/// </summary>
		public string GetGroupAddress(Network network, string groupName, bool isChange, uint index) =>
			Call("get_receive_address", P(("network", ToRubyNetwork(network)), ("group_name", groupName),
				("branch", isChange ? 1L : 0L), ("pointer", (long)index)), waitsForUser: true) as string
			?? throw new RubyException(RubyException.ProtocolError, "Invalid get_receive_address reply");

		/// <summary>
		/// Registers a DistributedCryptography Taproot group on Ruby (see RUBY-GROUPS.md in the Ruby repository). The
		/// user checks the group and its first address on the device; an identical registration answers at once
		/// without asking. After it, Ruby recognises the group's own addresses in a payment of the group (its change
		/// is not shown for confirmation).
		/// </summary>
		/// <param name="name">Storage name on Ruby, at most 15 characters (letters, digits, '_' and '-').</param>
		/// <param name="label">The name shown on Ruby (the group's name), at most 40 printable characters.</param>
		/// <param name="type">"delegated" (owner key path + member scripts) or "multisig" (MuSig aggregate + scripts).</param>
		/// <param name="owner">Delegated: the owner's receiving and change chain xpubs; null for Multi Signature.</param>
		/// <param name="signers">The members (Delegated) or every signer (Multi Signature): receiving and change chain xpubs.</param>
		/// <param name="receivingPath">This Ruby's receiving chain path (eg. m/86'/1'/0'/2): its xpub must be in the group.</param>
		/// <param name="changePath">This Ruby's change chain path (eg. m/86'/1'/0'/3).</param>
		public void RegisterGroup(Network network, string name, string label, string type, int threshold,
			(ExtPubKey receiving, ExtPubKey change)? owner, IList<(ExtPubKey receiving, ExtPubKey change)> signers,
			KeyPath receivingPath, KeyPath changePath)
		{
			object? Chains(ExtPubKey receiving, ExtPubKey change) =>
				P(("receiving", receiving.ToString(network)), ("change", change.ToString(network)));
			var parameters = P(("network", ToRubyNetwork(network)), ("group_name", name), ("label", label),
				("type", type), ("threshold", threshold),
				("signers", signers.Select(s => Chains(s.receiving, s.change)).ToList()),
				("receiving_path", receivingPath.Indexes.Select(i => (object?)(long)i).ToList()),
				("change_path", changePath.Indexes.Select(i => (object?)(long)i).ToList()));
			if (owner != null)
				parameters["owner"] = Chains(owner.Value.receiving, owner.Value.change);
			var reply = Call("register_group", parameters, waitsForUser: true);
			if (reply is not bool ok || !ok)
				throw new RubyException(RubyException.ProtocolError, "Ruby did not register the group");
		}
	}
}
