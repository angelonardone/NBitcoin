using NBitcoin;

namespace DistricutedCryptographyLib
{
	/// <summary>A Failure message of the Trezor (code = Failure.FailureType) or an error found in its reply.</summary>
	public sealed class TrezorException : Exception
	{
		// Failure.FailureType (trezor-firmware common/protob/messages-common.proto)
		public const int UnexpectedMessage = 1;
		public const int DataError = 3;
		public const int ActionCancelled = 4;
		public const int PinExpected = 5;
		public const int PinCancelled = 6;
		public const int PinInvalid = 7;
		public const int ProcessError = 9;
		public const int NotEnoughFunds = 10;
		public const int NotInitialized = 11;
		public const int Busy = 15;
		public const int FirmwareError = 99;
		/// <summary>Not a Trezor code: the Trezor asked for is not connected (or none is).</summary>
		public const int NotConnected = -1;

		public int Code { get; }

		public TrezorException(int code, string message) : base(message)
		{
			Code = code;
		}

		/// <summary>The user pressed "Cancel" on the Trezor (a confirmation or the PIN).</summary>
		public bool Cancelled => Code == ActionCancelled || Code == PinCancelled;
	}

	/// <summary>The Features message, the fields the wallet uses.</summary>
	public sealed class TrezorFeatures
	{
		public string DeviceId { get; init; } = "";
		public string Label { get; init; } = "";
		/// <summary>"1", "T", "Safe 3", "Safe 5", ... (Features.model).</summary>
		public string Model { get; init; } = "";
		/// <summary>T1B1, T2T1, T3B1, T3T1, T3W1 (Features.internal_model).</summary>
		public string InternalModel { get; init; } = "";
		public string Version { get; init; } = "";
		public bool Initialized { get; init; }
		public bool PinProtection { get; init; }
		public bool PassphraseProtection { get; init; }
		public bool Unlocked { get; init; }
		public bool BootloaderMode { get; init; }
		/// <summary>0 Bip39, 1 Slip39_Basic, 2 Slip39_Advanced, ... (Features.backup_type).</summary>
		public int BackupType { get; init; }
		public bool FromEmulator { get; init; }

		/// <summary>The name shown to the user: "Trezor Safe 5 'label'".</summary>
		public string DisplayName =>
			"Trezor " + (string.IsNullOrEmpty(Model) ? InternalModel : Model) + (string.IsNullOrEmpty(Label) ? "" : " '" + Label + "'");

		internal static TrezorFeatures Parse(ProtoMessage m)
		{
			var vendor = m.String(25) ?? "";
			return new TrezorFeatures
			{
				DeviceId = m.String(6) ?? "",
				Label = m.String(10) ?? "",
				Model = m.String(21) ?? "",
				InternalModel = m.String(44) ?? "",
				Version = $"{m.UInt(2)}.{m.UInt(3)}.{m.UInt(4)}",
				Initialized = m.Bool(12) ?? false,
				PinProtection = m.Bool(7) ?? false,
				PassphraseProtection = m.Bool(8) ?? false,
				Unlocked = m.Bool(16) ?? true,
				BootloaderMode = m.Bool(5) ?? false,
				BackupType = (int)(m.UInt(31) ?? 0),
				FromEmulator = vendor == "EMULATOR"
			};
		}
	}

	/// <summary>The script of a wallet type on the Trezor: InputScriptType for the inputs, OutputScriptType for the change.</summary>
	public enum TrezorScript
	{
		/// <summary>BIP44 P2PKH: SPENDADDRESS / PAYTOADDRESS.</summary>
		Legacy,
		/// <summary>BIP49 P2SH-P2WPKH: SPENDP2SHWITNESS / PAYTOP2SHWITNESS.</summary>
		SegwitP2SH,
		/// <summary>BIP84 P2WPKH: SPENDWITNESS / PAYTOWITNESS.</summary>
		Segwit,
		/// <summary>BIP86 P2TR key path: SPENDTAPROOT / PAYTOTAPROOT.</summary>
		Taproot
	}

	/// <summary>One input of a payment signed on the Trezor: the transaction that created the coin, the output and the key path.</summary>
	public sealed class TrezorSignInput
	{
		public Transaction PrevTx { get; init; } = null!;
		public uint PrevIndex { get; init; }
		/// <summary>Full path from the master, e.g. m/84'/1'/0'/0/5.</summary>
		public KeyPath Path { get; init; } = null!;
		public uint Sequence { get; init; } = 0xFFFFFFFF;
		/// <summary>A multisig coin (Legacy MultiSig, P2SH-P2WSH): the keys of every member; null = single key.</summary>
		public TrezorMultisig? Multisig { get; init; }
		public TxOut PrevOut => PrevTx.Outputs[(int)PrevIndex];
	}

	/// <summary>
	/// The MultisigRedeemScriptType of a coin or change output: the extended public keys of every member ("nodes"), the
	/// non-hardened path under each of them (Suffix, the same for all), the number of signatures (M) and the keys sorted
	/// lexicographically (BIP67, as SegWitMultiSigGroup builds the script). The Trezor derives the script from them and
	/// recognises a change output with the same nodes as its own.
	/// </summary>
	public sealed class TrezorMultisig
	{
		public IReadOnlyList<ExtPubKey> Nodes { get; init; } = Array.Empty<ExtPubKey>();
		public KeyPath Suffix { get; init; } = new KeyPath();
		public int M { get; init; }
	}

	/// <summary>
	/// One output: to an address (Address set), our change (ChangePath set, the Trezor derives it and does not show it)
	/// or an OP_RETURN (OpReturnData set, amount 0).
	/// </summary>
	public sealed class TrezorSignOutput
	{
		public string? Address { get; init; }
		public KeyPath? ChangePath { get; init; }
		public byte[]? OpReturnData { get; init; }
		/// <summary>The change of a multisig (with ChangePath): the same nodes as the coins.</summary>
		public TrezorMultisig? Multisig { get; init; }
		public Money Amount { get; init; } = Money.Zero;
	}

	/// <summary>
	/// Client of a Trezor hardware wallet (Model One, Model T, Safe 3, Safe 5) through the Trezor Bridge, with the
	/// Trezor protobuf protocol (trezor-firmware common/protob). The seed never leaves the Trezor; the wallet asks it for
	///   - Features (device id, model, state);
	///   - public keys of accounts (GetPublicKey) and addresses (GetAddress, optionally shown on its screen);
	///   - a SLIP-0011 value (CipherKeyValue) from which the wallet derives its utility keys (TrezorUtilityKeys);
	///   - signatures of payments (SignTx): the Trezor shows the outputs and the fee, the user confirms on it.
	/// The PIN and the confirmations happen on the Trezor (the client answers ButtonRequest with ButtonAck and waits).
	/// The Model One asks the PIN with a scrambled matrix on the computer (PinMatrixRequest): PinMatrix answers it;
	/// without it the call fails. A passphrase request is answered with the empty passphrase (the standard wallet: DC
	/// wallets on hardware keys use no BIP39 passphrase, the words alone restore them).
	///
	/// One Bridge session per client (acquired in Open, released in Dispose).
	/// </summary>
	public sealed class TrezorClient : IDisposable
	{
		// MessageType (messages.proto)
		internal const int MsgInitialize = 0, MsgSuccess = 2, MsgFailure = 3, MsgGetPublicKey = 11, MsgPublicKey = 12,
			MsgSignTx = 15, MsgFeatures = 17, MsgPinMatrixRequest = 18, MsgPinMatrixAck = 19, MsgCancel = 20,
			MsgTxRequest = 21, MsgTxAck = 22, MsgCipherKeyValue = 23, MsgLockDevice = 24, MsgButtonRequest = 26,
			MsgButtonAck = 27, MsgGetAddress = 29, MsgAddress = 30, MsgPassphraseRequest = 41, MsgPassphraseAck = 42,
			MsgCipheredKeyValue = 48, MsgGetFeatures = 55;

		private readonly TrezorBridge _bridge;
		private readonly string _session;
		private readonly object _sync = new();

		/// <summary>Timeout of the calls that do not wait for the user.</summary>
		public int TimeoutMs { get; set; } = 30_000;

		/// <summary>Timeout of the calls that may wait for the user on the Trezor (PIN, confirmations): 2 hours, as Ruby.</summary>
		public int UserTimeoutMs { get; set; } = 120 * 60_000;

		/// <summary>
		/// Model One only: answers PinMatrixRequest with the PIN as positions of the scrambled matrix shown on the
		/// Trezor (the argument is the request type: 1 current, 2 new, 3 new again). Null = such a request fails.
		/// </summary>
		public Func<int, string?>? PinMatrix { get; set; }

		public TrezorFeatures Features { get; private set; }

		public string Path { get; }

		public string BridgeUrl => _bridge.Url;

		private TrezorClient(TrezorBridge bridge, string path, string session)
		{
			_bridge = bridge;
			Path = path;
			_session = session;
			Features = new TrezorFeatures();
		}

		// A session on the device at path (taking it from whoever holds it, as Trezor Suite does) and its Features.
		private static TrezorClient Connect(TrezorBridge bridge, string path, string? currentSession)
		{
			var client = new TrezorClient(bridge, path, bridge.Acquire(path, currentSession));
			try
			{
				client.Initialize();
				return client;
			}
			catch
			{
				client.Dispose();
				throw;
			}
		}

		/// <summary>
		/// Connects to the Trezor with this device id (Features.device_id), or to the only one connected when deviceId
		/// is empty. Looks in every Bridge that answers.
		/// </summary>
		public static TrezorClient Open(string? deviceId = null, IEnumerable<string>? bridgeUrls = null)
		{
			deviceId = (deviceId ?? "").Trim();
			var bridges = TrezorBridge.FindAll(bridgeUrls);
			if (bridges.Count == 0)
				throw new TrezorException(0, "No Trezor Bridge is running: open Trezor Suite (it runs the Bridge, on 127.0.0.1:21328) and connect the Trezor");
			var others = new List<string>();
			foreach (var bridge in bridges)
			{
				foreach (var (path, session) in bridge.Enumerate())
				{
					TrezorClient client;
					try
					{
						client = Connect(bridge, path, session);
					}
					catch (TrezorException)
					{
						continue; // busy or gone
					}
					if (deviceId.Length == 0 || string.Equals(client.Features.DeviceId, deviceId, StringComparison.OrdinalIgnoreCase))
						return client;
					others.Add(client.Features.DeviceId);
					client.Dispose();
				}
			}
			if (deviceId.Length == 0)
				throw new TrezorException(TrezorException.NotConnected, "No Trezor connected");
			throw new TrezorException(TrezorException.NotConnected, others.Count == 0
				? $"The Trezor {deviceId} is not connected"
				: $"The Trezor {deviceId} is not connected (connected: {string.Join(", ", others)})");
		}

		/// <summary>
		/// Open(deviceId), or, when that Trezor is not connected and exactly one Trezor is, that one. The device id
		/// changes when a Trezor is wiped and its words are entered again (or a new Trezor gets the same words): the
		/// wallet then still opens, and its master fingerprint (checked by the caller) tells whether it is the same wallet.
		/// </summary>
		public static TrezorClient OpenOrOnly(string? deviceId, IEnumerable<string>? bridgeUrls = null)
		{
			try
			{
				return Open(deviceId, bridgeUrls);
			}
			catch (TrezorException e) when (e.Code == TrezorException.NotConnected && !string.IsNullOrWhiteSpace(deviceId))
			{
				var connected = ListDevices(bridgeUrls);
				if (connected.Count != 1)
					throw;
				return Open(connected[0].Features.DeviceId, bridgeUrls);
			}
		}

		/// <summary>Every Trezor the Bridges see, with its Features.</summary>
		public static List<(string BridgeUrl, string Path, TrezorFeatures Features)> ListDevices(IEnumerable<string>? bridgeUrls = null)
		{
			var list = new List<(string, string, TrezorFeatures)>();
			foreach (var bridge in TrezorBridge.FindAll(bridgeUrls))
			{
				foreach (var (path, session) in bridge.Enumerate())
				{
					try
					{
						using var client = Connect(bridge, path, session);
						list.Add((bridge.Url, path, client.Features));
					}
					catch (TrezorException)
					{
						// busy or gone
					}
				}
			}
			return list;
		}

		public void Dispose() => _bridge.Release(_session);

		// ---------------------------------------------------------------- messages

		/// <summary>
		/// Sends a message and returns the reply, answering on the way the requests that need no data from the caller:
		/// ButtonRequest (ButtonAck: the user acts on the Trezor), PassphraseRequest (empty passphrase) and, with
		/// PinMatrix, PinMatrixRequest. A Failure becomes a TrezorException.
		/// </summary>
		internal (int Type, ProtoMessage Message) Call(int type, ProtoWriter message, bool waitsForUser = true)
		{
			lock (_sync)
			{
				var timeout = waitsForUser ? UserTimeoutMs : TimeoutMs;
				var (replyType, data) = _bridge.Call(_session, type, message.ToArray(), timeout);
				while (true)
				{
					var reply = new ProtoMessage(data);
					switch (replyType)
					{
						case MsgButtonRequest:
							(replyType, data) = _bridge.Call(_session, MsgButtonAck, Array.Empty<byte>(), UserTimeoutMs);
							continue;
						case MsgPassphraseRequest:
							(replyType, data) = _bridge.Call(_session, MsgPassphraseAck, new ProtoWriter().String(1, "").ToArray(), UserTimeoutMs);
							continue;
						case MsgPinMatrixRequest:
							var pin = PinMatrix?.Invoke((int)(reply.UInt(1) ?? 1));
							if (string.IsNullOrEmpty(pin))
							{
								_bridge.Call(_session, MsgCancel, Array.Empty<byte>(), TimeoutMs);
								throw new TrezorException(TrezorException.PinExpected,
									"This Trezor (Model One) asks its PIN on the computer: unlock it in Trezor Suite first, then try again");
							}
							(replyType, data) = _bridge.Call(_session, MsgPinMatrixAck, new ProtoWriter().String(1, pin).ToArray(), UserTimeoutMs);
							continue;
						case MsgFailure:
							throw new TrezorException((int)(reply.UInt(1) ?? 0), reply.String(2) ?? "Trezor failure");
						default:
							return (replyType, reply);
					}
				}
			}
		}

		private ProtoMessage Expect(int expectedType, (int Type, ProtoMessage Message) reply)
		{
			if (reply.Type != expectedType)
				throw new TrezorException(TrezorException.UnexpectedMessage, $"Unexpected reply {reply.Type} from the Trezor (expected {expectedType})");
			return reply.Message;
		}

		/// <summary>Initialize: a new session on the device (a passphrase, if any, is asked again).</summary>
		public TrezorFeatures Initialize()
		{
			Features = TrezorFeatures.Parse(Expect(MsgFeatures, Call(MsgInitialize, new ProtoWriter(), false)));
			return Features;
		}

		public TrezorFeatures GetFeatures()
		{
			Features = TrezorFeatures.Parse(Expect(MsgFeatures, Call(MsgGetFeatures, new ProtoWriter(), false)));
			return Features;
		}

		/// <summary>Locks the Trezor (the PIN is asked again on the next use).</summary>
		public void LockDevice() => Expect(MsgSuccess, Call(MsgLockDevice, new ProtoWriter(), false));

		/// <summary>The Trezor coin name of a network: Bitcoin, Testnet or Regtest.</summary>
		public static string CoinName(Network network) =>
			network.ChainName == ChainName.Mainnet ? "Bitcoin" : network.ChainName == ChainName.Regtest ? "Regtest" : "Testnet";

		internal static int InputScriptType(TrezorScript script) => script switch
		{
			TrezorScript.Legacy => 0,     // SPENDADDRESS
			TrezorScript.SegwitP2SH => 4, // SPENDP2SHWITNESS
			TrezorScript.Segwit => 3,     // SPENDWITNESS
			_ => 5                        // SPENDTAPROOT
		};

		internal static int ChangeScriptType(TrezorScript script) => script switch
		{
			TrezorScript.Legacy => 0,     // PAYTOADDRESS
			TrezorScript.SegwitP2SH => 5, // PAYTOP2SHWITNESS
			TrezorScript.Segwit => 4,     // PAYTOWITNESS
			_ => 6                        // PAYTOTAPROOT
		};

		/// <summary>
		/// The extended public key at path (as an ExtPubKey: depth, parent fingerprint, child, chain code, key) and the
		/// master fingerprint (PublicKey.root_fingerprint). May ask the PIN.
		/// </summary>
		public (ExtPubKey Key, HDFingerprint RootFingerprint) GetPublicKey(KeyPath path, Network network, TrezorScript script)
		{
			var msg = new ProtoWriter()
				.UInts(1, path.Indexes)
				.String(4, CoinName(network))
				.UInt(5, (ulong)InputScriptType(script));
			var reply = Expect(MsgPublicKey, Call(MsgGetPublicKey, msg));
			var node = reply.Message(1) ?? throw new TrezorException(0, "The Trezor returned no public key");
			var pub = new PubKey(node.Bytes(6) ?? throw new TrezorException(0, "The Trezor returned no public key"));
			var chainCode = node.Bytes(4) ?? throw new TrezorException(0, "The Trezor returned no chain code");
			var depth = (byte)(node.UInt(1) ?? 0);
			var child = (uint)(node.UInt(3) ?? 0);
			var key = new ExtPubKey(pub, chainCode, depth, ToFingerprint((uint)(node.UInt(2) ?? 0)), child);
			if (reply.UInt(3) is not ulong root)
				throw new TrezorException(0, "This Trezor firmware is too old (no root fingerprint): update it in Trezor Suite");
			if (key.Depth != path.Indexes.Length || key.Child != (path.Indexes.Length == 0 ? 0 : path.Indexes[^1]))
				throw new TrezorException(0, "The Trezor returned the key of another path");
			return (key, ToFingerprint((uint)root));
		}

		// HDNodeType.fingerprint / root_fingerprint are the 4 bytes read as a big-endian uint32
		private static HDFingerprint ToFingerprint(uint value) =>
			new HDFingerprint(new[] { (byte)(value >> 24), (byte)(value >> 16), (byte)(value >> 8), (byte)value });

		/// <summary>The address at path; with show, the Trezor shows it on its screen and the user confirms it.</summary>
		public string GetAddress(KeyPath path, Network network, TrezorScript script, bool show)
		{
			var msg = new ProtoWriter()
				.UInts(1, path.Indexes)
				.String(2, CoinName(network))
				.Bool(3, show)
				.UInt(5, (ulong)InputScriptType(script));
			return Expect(MsgAddress, Call(MsgGetAddress, msg)).String(1) ?? throw new TrezorException(0, "The Trezor returned no address");
		}

		/// <summary>
		/// SLIP-0011 CipherKeyValue: AES-256-CBC of value (a multiple of 16 bytes) with a key and IV derived from the
		/// private key at path and the text key. Without askOnEncrypt / askOnDecrypt the Trezor shows nothing.
		/// </summary>
		public byte[] CipherKeyValue(KeyPath path, string key, byte[] value, bool encrypt, bool askOnEncrypt, bool askOnDecrypt)
		{
			var msg = new ProtoWriter()
				.UInts(1, path.Indexes)
				.String(2, key)
				.Bytes(3, value)
				.Bool(4, encrypt)
				.Bool(5, askOnEncrypt)
				.Bool(6, askOnDecrypt);
			return Expect(MsgCipheredKeyValue, Call(MsgCipherKeyValue, msg)).Bytes(1) ?? throw new TrezorException(0, "The Trezor returned no value");
		}

		// ---------------------------------------------------------------- SignTx

		// TxRequest.RequestType
		private const int TxInput = 0, TxOutput = 1, TxMeta = 2, TxFinished = 3;

		private static byte[] HashBytes(uint256 hash) => Convert.FromHexString(hash.ToString());

		/// <summary>
		/// Signs a payment of this wallet on the Trezor: the Trezor asks the inputs and outputs one by one (and the
		/// transactions that created non-Taproot coins), shows every output that is not our change and the fee, the
		/// user confirms on it, and it returns the signed transaction.
		/// </summary>
		public Transaction SignTx(Network network, TrezorScript script, IReadOnlyList<TrezorSignInput> inputs,
			IReadOnlyList<TrezorSignOutput> outputs, uint version = 2, uint lockTime = 0)
		{
			var (serialized, _) = SignTxCore(network, script, inputs, outputs, version, lockTime);
			return Transaction.Parse(Convert.ToHexString(serialized), network);
		}

		/// <summary>
		/// The same as SignTx, but returns the signature the Trezor made for each input (DER, without the sighash byte;
		/// SIGHASH_ALL): for multisig coins, whose transaction is complete only with the other members' signatures.
		/// </summary>
		public IReadOnlyDictionary<int, byte[]> SignTxSignatures(Network network, TrezorScript script, IReadOnlyList<TrezorSignInput> inputs,
			IReadOnlyList<TrezorSignOutput> outputs, uint version = 2, uint lockTime = 0)
		{
			var (_, signatures) = SignTxCore(network, script, inputs, outputs, version, lockTime);
			for (int i = 0; i < inputs.Count; i++)
				if (!signatures.ContainsKey(i))
					throw new TrezorException(0, $"The Trezor did not sign input {i}");
			return signatures;
		}

		private (byte[] Serialized, Dictionary<int, byte[]> Signatures) SignTxCore(Network network, TrezorScript script,
			IReadOnlyList<TrezorSignInput> inputs, IReadOnlyList<TrezorSignOutput> outputs, uint version, uint lockTime)
		{
			var signatures = new Dictionary<int, byte[]>();
			var prevTxs = new Dictionary<string, Transaction>(StringComparer.OrdinalIgnoreCase);
			foreach (var i in inputs)
				prevTxs[i.PrevTx.GetHash().ToString()] = i.PrevTx;

			var signTx = new ProtoWriter()
				.UInt(1, (ulong)outputs.Count)
				.UInt(2, (ulong)inputs.Count)
				.String(3, CoinName(network))
				.UInt(4, version)
				.UInt(5, lockTime)
				.Bool(13, true); // serialize
			var serialized = new MemoryStream();
			var (type, reply) = Call(MsgSignTx, signTx);
			while (true)
			{
				if (type != MsgTxRequest)
					throw new TrezorException(TrezorException.UnexpectedMessage, $"Unexpected reply {type} from the Trezor while signing");
				var part = reply.Message(3);
				if (part?.Bytes(3) is byte[] chunk)
					serialized.Write(chunk);
				if (part?.Bytes(2) is byte[] signature && part.UInt(1) is ulong signatureIndex)
					signatures[(int)signatureIndex] = signature;
				var requestType = (int)(reply.UInt(1) ?? TxInput);
				if (requestType == TxFinished)
					break;
				var details = reply.Message(2);
				var index = (int)(details?.UInt(1) ?? 0);
				var hash = details?.Bytes(2);
				ProtoWriter ack;
				if (hash == null || hash.Length == 0)
				{
					ack = requestType switch
					{
						TxInput => new ProtoWriter().Message(1, new ProtoWriter().Message(2, InputMessage(inputs[index], script))),
						TxOutput => new ProtoWriter().Message(1, new ProtoWriter().Message(5, OutputMessage(outputs[index], script))),
						_ => throw new TrezorException(0, $"The Trezor asked for an unsupported part of the payment ({requestType})")
					};
				}
				else
				{
					var hex = Convert.ToHexString(hash);
					if (!prevTxs.TryGetValue(hex, out var prev))
						throw new TrezorException(0, "The Trezor asked for a transaction that is not one of the coins spent: " + hex.ToLowerInvariant());
					ack = requestType switch
					{
						TxMeta => new ProtoWriter().Message(1, new ProtoWriter()
							.UInt(1, prev.Version)
							.UInt(4, prev.LockTime.Value)
							.UInt(6, (ulong)prev.Inputs.Count)
							.UInt(7, (ulong)prev.Outputs.Count)),
						TxInput => new ProtoWriter().Message(1, new ProtoWriter().Message(2, new ProtoWriter()
							.Bytes(2, HashBytes(prev.Inputs[index].PrevOut.Hash))
							.UInt(3, prev.Inputs[index].PrevOut.N)
							.Bytes(4, prev.Inputs[index].ScriptSig.ToBytes())
							.UInt(5, prev.Inputs[index].Sequence.Value))),
						TxOutput => new ProtoWriter().Message(1, new ProtoWriter().Message(3, new ProtoWriter()
							.UInt(1, (ulong)prev.Outputs[index].Value.Satoshi)
							.Bytes(2, prev.Outputs[index].ScriptPubKey.ToBytes()))),
						_ => throw new TrezorException(0, $"The Trezor asked for an unsupported part of a previous transaction ({requestType})")
					};
				}
				(type, reply) = Call(MsgTxAck, ack);
			}
			return (serialized.ToArray(), signatures);
		}

		private static ProtoWriter InputMessage(TrezorSignInput input, TrezorScript script)
		{
			var msg = new ProtoWriter()
				.UInts(1, input.Path.Indexes)
				.Bytes(2, HashBytes(input.PrevTx.GetHash()))
				.UInt(3, input.PrevIndex)
				.UInt(5, input.Sequence)
				.UInt(6, (ulong)InputScriptType(script))
				.UInt(8, (ulong)input.PrevOut.Value.Satoshi);
			if (input.Multisig != null)
				msg.Message(7, MultisigMessage(input.Multisig));
			return msg;
		}

		// MultisigRedeemScriptType: nodes (4), m (3), address_n (5), pubkeys_order LEXICOGRAPHIC (6 = 1)
		private static ProtoWriter MultisigMessage(TrezorMultisig ms)
		{
			var msg = new ProtoWriter();
			foreach (var node in ms.Nodes)
				msg.Message(4, NodeMessage(node));
			return msg.UInt(3, (ulong)ms.M).UInts(5, ms.Suffix.Indexes).UInt(6, 1);
		}

		// HDNodeType: depth (1), parent fingerprint as a big-endian uint32 (2), child (3), chain code (4), public key (6)
		private static ProtoWriter NodeMessage(ExtPubKey node)
		{
			var fp = node.ParentFingerprint.ToBytes();
			return new ProtoWriter()
				.UInt(1, node.Depth)
				.UInt(2, ((uint)fp[0] << 24) | ((uint)fp[1] << 16) | ((uint)fp[2] << 8) | fp[3])
				.UInt(3, node.Child)
				.Bytes(4, node.ChainCode)
				.Bytes(6, node.PubKey.ToBytes());
		}

		private static ProtoWriter OutputMessage(TrezorSignOutput output, TrezorScript script)
		{
			var msg = new ProtoWriter();
			if (output.OpReturnData != null)
				msg.UInt(3, 0).UInt(4, 3).Bytes(6, output.OpReturnData); // PAYTOOPRETURN
			else if (output.ChangePath != null)
			{
				msg.UInts(2, output.ChangePath.Indexes).UInt(3, (ulong)output.Amount.Satoshi).UInt(4, (ulong)ChangeScriptType(script));
				if (output.Multisig != null)
					msg.Message(5, MultisigMessage(output.Multisig));
			}
			else
				msg.String(1, output.Address ?? throw new ArgumentException("An output without address")).UInt(3, (ulong)output.Amount.Satoshi).UInt(4, 0);
			return msg;
		}
	}
}
