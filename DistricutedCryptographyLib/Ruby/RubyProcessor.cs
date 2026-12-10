using System.Text.Json;
using NBitcoin;
using NBitcoin.DataEncoders;

namespace DistricutedCryptographyLib
{
	/// <summary>
	/// External Object of the Ruby hardware key for GeneXus (same pattern as MuSig2Processor: texts, numbers and
	/// booleans in, JSON out, {"success": false, "error": "..."} on failure).
	///
	/// The connection to Ruby stays open between requests (one per device, in this process). `device` is a serial
	/// port ("COM5", "/dev/ttyUSB0") or "tcp:host:port" for the emulator. `networkType` is the wallet NetworkType
	/// ("MainNet", "TestNet", "RegTest").
	///
	/// A Ruby wallet keeps in its file the state of its blind oracle (RubyPinOracle), encrypted with an oracle key that
	/// lives inside the password-protected wallet secret. Every call that may ask the PIN returns the new encrypted
	/// state, also on errors: the wallet must save it again.
	/// </summary>
	public class RubyProcessor
	{
		private static readonly Dictionary<string, RubyClient> Clients = new(StringComparer.OrdinalIgnoreCase);
		private static readonly object ClientsLock = new();

		private static string Ok(object value) => JsonSerializer.Serialize(value);

		private static object? V(IDictionary<string, object?> map, string key) => map.TryGetValue(key, out var v) ? v : null;

		private static string Err(string message, string? encryptedOracle = null) => encryptedOracle == null
			? JsonSerializer.Serialize(new { success = false, error = message })
			: JsonSerializer.Serialize(new { success = false, error = message, encryptedOracle });

		// The open client of a device; a broken connection is dropped and opened again on the next call.
		internal static T WithClient<T>(string device, Func<RubyClient, T> action)
		{
			device = (device ?? "").Trim();
			RubyClient client;
			lock (ClientsLock)
			{
				if (!Clients.TryGetValue(device, out client!))
				{
					client = RubyClient.Connect(device);
					Clients[device] = client;
				}
			}
			try
			{
				return action(client);
			}
			// a SocketException is not an IOException: without it a dead emulator connection was kept (2026-11-08)
			catch (Exception e) when (e is IOException or TimeoutException or ObjectDisposedException
				or UnauthorizedAccessException or System.Net.Sockets.SocketException)
			{
				Disconnect(device);
				throw;
			}
		}

		// A connection kept from before Ruby restarted (a Factory Reset reboots Ruby; the emulator restarts when idle)
		// fails at its first use. Calls that start a flow on a just reset Ruby test it first: a broken one is dropped
		// by WithClient and the flow opens a new one (2026-12-03: the first Replace Ruby after a Factory Reset failed
		// with "An established connection was aborted").
		internal static void EnsureConnected(string device)
		{
			try
			{
				WithClient(device, c => c.GetVersionInfo());
			}
			catch (Exception e) when (e is IOException or TimeoutException or ObjectDisposedException
				or UnauthorizedAccessException or System.Net.Sockets.SocketException)
			{
				// dropped: the next WithClient connects again
			}
		}

		public static void Disconnect(string device)
		{
			lock (ClientsLock)
			{
				if (Clients.Remove((device ?? "").Trim(), out var client))
					client.Dispose();
			}
		}

		// ---------------------------------------------------------------- devices

		/// <summary>The serial ports where a Ruby answers: {"success", "devices": [{"device", "version", "state"}]}.</summary>
		public string FindDevices()
		{
			var found = new List<object>();
			foreach (var port in RubySerial.ListPorts())
			{
				try
				{
					using var client = new RubyClient(RubySerial.Open(port)) { TimeoutMs = 2000 };
					var info = client.GetVersionInfo();
					if (info.TryGetValue("JADE_VERSION", out var version))
						found.Add(new { device = port, version = Convert.ToString(version), state = Convert.ToString(V(info, "JADE_STATE")) });
				}
				catch (Exception)
				{
					// not a Ruby, busy or no answer
				}
			}
			return Ok(new { success = true, error = "", devices = found });
		}

		/// <summary>Connects and returns {"success", "version", "state" (UNINIT, LOCKED, READY, TEMP), "networks"}.</summary>
		public string Status(string device)
		{
			try
			{
				return WithClient(device, c =>
				{
					var info = c.GetVersionInfo();
					return Ok(new
					{
						success = true,
						error = "",
						version = Convert.ToString(V(info, "JADE_VERSION")),
						state = Convert.ToString(V(info, "JADE_STATE")),
						networks = Convert.ToString(V(info, "JADE_NETWORKS"))
					});
				});
			}
			catch (Exception e)
			{
				return Err(e.Message);
			}
		}

		public string Logout(string device)
		{
			try
			{
				return WithClient(device, c => Ok(new { success = c.Logout(), error = "" }));
			}
			catch (Exception e)
			{
				return Err(e.Message);
			}
		}

		// ---------------------------------------------------------------- oracle and PIN

		// The oracle state is kept in the wallet file as AES-256-GCM under a random "oracle key"; the oracle key travels
		// inside the wallet secret that the password protects (Argon2, ExtendeSecretAndAuthenticator.OracleKey). So
		// the state, which changes on every unlock, is saved again without a new Argon2 (seconds) each time, and its
		// clear text never reaches GeneXus. Format: base64(nonce(12) || ciphertext || tag(16)).
		private static readonly byte[] OracleAad = System.Text.Encoding.ASCII.GetBytes("distributedcryptography-ruby-oracle-v1");

		internal static string EncryptOracle(string oracleKey, RubyPinOracle oracle)
		{
			var key = Convert.FromBase64String(oracleKey);
			var plain = System.Text.Encoding.UTF8.GetBytes(oracle.ExportState());
			var nonce = System.Security.Cryptography.RandomNumberGenerator.GetBytes(12);
			var cipher = new byte[plain.Length];
			var tag = new byte[16];
			using (var gcm = new System.Security.Cryptography.AesGcm(key, 16))
				gcm.Encrypt(nonce, plain, cipher, tag, OracleAad);
			System.Security.Cryptography.CryptographicOperations.ZeroMemory(plain);
			System.Security.Cryptography.CryptographicOperations.ZeroMemory(key);
			return Convert.ToBase64String(nonce.Concat(cipher).Concat(tag).ToArray());
		}

		internal static RubyPinOracle DecryptOracle(string oracleKey, string encryptedOracle)
		{
			var key = Convert.FromBase64String(oracleKey);
			var data = Convert.FromBase64String(encryptedOracle);
			if (key.Length != 32 || data.Length < 12 + 16 + 1)
				throw new FormatException("Invalid oracle key or data");
			var plain = new byte[data.Length - 28];
			using (var gcm = new System.Security.Cryptography.AesGcm(key, 16))
				gcm.Decrypt(data.AsSpan(0, 12), data.AsSpan(12, plain.Length), data.AsSpan(12 + plain.Length), plain, OracleAad);
			System.Security.Cryptography.CryptographicOperations.ZeroMemory(key);
			try
			{
				return RubyPinOracle.FromState(System.Text.Encoding.UTF8.GetString(plain));
			}
			finally
			{
				System.Security.Cryptography.CryptographicOperations.ZeroMemory(plain);
			}
		}

		/// <summary>
		/// A new blind oracle for a new Ruby wallet: {"success", "oracleKey" (to keep inside the password-protected
		/// wallet secret), "encryptedOracle" (to keep in the wallet file), "publicKey"}.
		/// </summary>
		public string CreateOracle()
		{
			var oracle = RubyPinOracle.Create();
			var oracleKey = Convert.ToBase64String(System.Security.Cryptography.RandomNumberGenerator.GetBytes(32));
			return Ok(new
			{
				success = true,
				error = "",
				oracleKey,
				encryptedOracle = EncryptOracle(oracleKey, oracle),
				publicKey = oracle.PublicKeyHex
			});
		}

		/// <summary>
		/// Pairs Ruby with the oracle of the wallet (before Ruby has a PIN). The wallet oracle is the default of Ruby:
		/// nothing is asked on the device.
		/// </summary>
		public string Pair(string device, string oracleKey, string encryptedOracle)
		{
			try
			{
				var oracle = DecryptOracle(oracleKey, encryptedOracle);
				EnsureConnected(device);
				return WithClient(device, c => Ok(new { success = c.PairWalletOracle(oracle.PublicKey), error = "" }));
			}
			catch (Exception e)
			{
				return Err(e.Message);
			}
		}

		/// <summary>
		/// Unlocks Ruby: the user enters the PIN on Ruby and the oracle of the wallet answers. On a Ruby without a
		/// wallet, Ruby first guides the user to create or restore one and to choose the PIN.
		/// Returns {"success", "unlocked" (false = wrong PIN), "oracleResult", "state", "encryptedOracle"}: the new
		/// encrypted oracle state, returned also on errors, that the wallet must save in its file.
		/// </summary>
		public string Unlock(string device, string networkType, string oracleKey, string encryptedOracle)
		{
			RubyPinOracle oracle;
			try
			{
				oracle = DecryptOracle(oracleKey, encryptedOracle);
			}
			catch (Exception e)
			{
				return Err("Invalid oracle state: " + e.Message);
			}
			try
			{
				EnsureConnected(device);
				return WithClient(device, c =>
				{
					c.PinOracle = oracle.HandleRequest;
					try
					{
						var unlocked = c.AuthUser(RubyClient.ToNetwork(networkType));
						// After a wrong PIN Ruby answers false and then shows "Incorrect PIN!" until the user presses
						// Continue: it answers nothing else meanwhile, so asking its state there timed out after 30 s
						// and the page said "Ruby did not answer in time" instead of the wrong PIN (2026-12-03).
						var state = unlocked ? Convert.ToString(V(c.GetVersionInfo(), "JADE_STATE")) : "LOCKED";
						return Ok(new
						{
							success = true,
							error = "",
							unlocked,
							oracleResult = oracle.LastResult,
							state,
							encryptedOracle = EncryptOracle(oracleKey, oracle)
						});
					}
					finally
					{
						c.PinOracle = null;
					}
				});
			}
			catch (Exception e)
			{
				return Err(e.Message, EncryptOracle(oracleKey, oracle));
			}
		}

		/// <summary>
		/// "Replace Ruby" (docs/ruby-replace-device.md): a blank Ruby (new, or after a Factory Reset) takes the place of
		/// the lost or broken Ruby of an EXISTING wallet, with the same blind oracle. Ruby is paired with the oracle of the
		/// wallet, the user restores the words of the wallet on Ruby and chooses a new PIN (a new device record in the
		/// oracle), and the fingerprint of the restored wallet must be <paramref name="fingerprint"/> (RubyFingerprint of
		/// the wallet). Then every other device record is removed: the old Ruby can no longer open this wallet.
		/// Returns {"success", "error", "notBlank" (Ruby has a wallet with a PIN: reset it first), "wrongWords" (the
		/// fingerprint is another one), "fingerprint" (what Ruby has), "removedRecords", "encryptedOracle"}.
		/// encryptedOracle is the new state only on success; on any failure it is the state received, unchanged, so the
		/// wallet file stays as it was (a record the new Ruby may have added is dropped with it: reset Ruby and retry).
		/// </summary>
		public string ReplaceDevice(string device, string networkType, string oracleKey, string encryptedOracle,
			string fingerprint)
		{
			string Fail(string error, bool notBlank = false, bool wrongWords = false, string found = "") => Ok(new
			{
				success = false, error, notBlank, wrongWords, fingerprint = found, removedRecords = 0, encryptedOracle
			});
			const string ResetFirst = "This Ruby already has a wallet with a PIN. Reset Ruby first (Options > Device > Factory Reset) and try again";

			RubyPinOracle oracle;
			try
			{
				oracle = DecryptOracle(oracleKey, encryptedOracle);
			}
			catch (Exception e)
			{
				return Fail("Invalid oracle state: " + e.Message);
			}
			var expected = (fingerprint ?? "").Trim().ToLowerInvariant();
			if (expected.Length != 8)
				return Fail("The wallet has no Ruby fingerprint");
			try
			{
				var network = RubyClient.ToNetwork(networkType);
				EnsureConnected(device);
				return WithClient(device, c =>
				{
					// Blank = no PIN on Ruby: UNINIT (nothing) or UNSAVED (words in memory, no PIN yet). LOCKED has a PIN;
					// a READY Ruby with a PIN is caught below (the pairing is refused, or no set_pin is made).
					var state = Convert.ToString(V(c.GetVersionInfo(), "JADE_STATE")) ?? "";
					if (state is "LOCKED" or "TEMP")
						return Fail(ResetFirst, notBlank: true);
					try
					{
						c.PairWalletOracle(oracle.PublicKey);
					}
					catch (RubyException e) when (e.Message.Contains("initialized", StringComparison.OrdinalIgnoreCase))
					{
						return Fail(ResetFirst, notBlank: true);
					}

					c.PinOracle = oracle.HandleRequest;
					bool unlocked;
					try
					{
						unlocked = c.AuthUser(network);
					}
					finally
					{
						c.PinOracle = null;
					}
					if (!unlocked)
						return Fail("Ruby was not unlocked");
					var recordId = oracle.LastRecordId;
					if (oracle.LastResult != "set_pin" || recordId.Length == 0)
					{
						c.Logout();
						return Fail(ResetFirst, notBlank: true);
					}

					var found = c.GetMasterFingerprint(network).ToString().ToLowerInvariant();
					if (found != expected)
					{
						c.Logout();
						return Fail($"The words restored on Ruby are of another wallet (fingerprint {found}, this wallet is {expected}). " +
							"Reset Ruby and restore the words of this wallet", wrongWords: true, found: found);
					}

					var removed = oracle.RemoveRecordsExcept(recordId);
					return Ok(new
					{
						success = true,
						error = "",
						notBlank = false,
						wrongWords = false,
						fingerprint = found,
						removedRecords = removed,
						encryptedOracle = EncryptOracle(oracleKey, oracle)
					});
				});
			}
			catch (RubyException e) when (e.Code == RubyException.UserCancelled)
			{
				return Fail("Cancelled on Ruby");
			}
			catch (Exception e)
			{
				return Fail(e.Message);
			}
		}

		// ---------------------------------------------------------------- HSM on Ruby (docs/ruby-hsm-mode.md §8)

		static object Gens((int Current, int[] DecryptOnly) g) =>
			new { success = true, error = "", cancelled = false, current = g.Current, decryptOnly = string.Join(",", g.DecryptOnly) };

		static string HsmCall(Func<string> action)
		{
			try
			{
				return action();
			}
			catch (RubyException e) when (e.Code == RubyException.UserCancelled)
			{
				return Ok(new { success = false, error = "Declined on Ruby", cancelled = true });
			}
			catch (Exception e)
			{
				return Err(e.Message);
			}
		}

		/// <summary>The HSM generations Ruby keeps for a branch (6000 = HSM in memory, 7000 = HSM on Ruby): {"success", "current", "decryptOnly" ("3,2")}.</summary>
		public string HsmGenerations(string device, int branch) => HsmGenerations(device, branch, "BIP86");

		/// <summary>Same, for the HSM of the account of walletType ("BIP84" or "BIP86"; BIP84 needs Ruby 1.0.5).</summary>
		public string HsmGenerations(string device, int branch, string walletType) =>
			HsmCall(() => WithClient(device, c => Ok(Gens(c.HsmGenerations(branch, RubyUtilityKeys.PurposeOf(walletType))))));

		/// <summary>Rotate the HSM keys of a branch (Ruby asks): {"success", "cancelled", "current", "decryptOnly"}.</summary>
		public string HsmRotate(string device, int branch) => HsmRotate(device, branch, "BIP86");

		public string HsmRotate(string device, int branch, string walletType) =>
			HsmCall(() => WithClient(device, c => Ok(Gens(c.HsmRotate(branch, RubyUtilityKeys.PurposeOf(walletType))))));

		/// <summary>Finish the rotation of a decrypt-only generation (Ruby asks).</summary>
		public string HsmFinish(string device, int branch, int generation) => HsmFinish(device, branch, generation, "BIP86");

		public string HsmFinish(string device, int branch, int generation, string walletType) =>
			HsmCall(() => WithClient(device, c => Ok(Gens(c.HsmFinish(branch, generation, RubyUtilityKeys.PurposeOf(walletType))))));

		/// <summary>After a restore of the words (or Replace Ruby): the generations the wallet had, once (Ruby asks).</summary>
		public string HsmSetGeneration(string device, int branch, int current, string decryptOnly) =>
			HsmSetGeneration(device, branch, current, decryptOnly, "BIP86");

		public string HsmSetGeneration(string device, int branch, int current, string decryptOnly, string walletType) =>
			HsmCall(() =>
			{
				if (!HsmService.TryParseGenerations(decryptOnly, out var list, out var error))
					return Err(error);
				var purpose = RubyUtilityKeys.PurposeOf(walletType);
				return WithClient(device, c => Ok(Gens(c.HsmSetGeneration(branch, current, list, purpose))));
			});

		/// <summary>The public key of the HSM on Ruby (7000'/generation'/index', 0 = current), normal mode: {"success", "pubkey", "generation"}.</summary>
		public string HsmGetPubKey(string device, string networkType, int index, int generation) =>
			HsmGetPubKey(device, networkType, index, generation, "BIP86");

		public string HsmGetPubKey(string device, string networkType, int index, int generation, string walletType) =>
			HsmCall(() => WithClient(device, c =>
			{
				var (pub, g) = c.HsmGetPubKey(RubyClient.ToNetwork(networkType), index, generation, RubyUtilityKeys.PurposeOf(walletType));
				return Ok(new { success = true, error = "", pubkey = pub.ToHex(), generation = g });
			}));

		/// <summary>
		/// Starts the HSM on Ruby (after the PIN): Ruby asks; then it is only an HSM until it restarts, and the HSM of this
		/// process (HsmManager) relays every request to it. apiKey = the API key of hsm.dat (Ruby checks the HMAC itself).
		/// {"success", "error", "cancelled", "current", "decryptOnly"}.
		/// </summary>
		public string HsmEnter(string device, string networkType, string apiKey) => HsmEnter(device, networkType, apiKey, "BIP86");

		/// <summary>Same, for the HSM of the account of walletType ("BIP84" or "BIP86"; BIP84 needs Ruby 1.0.5).</summary>
		public string HsmEnter(string device, string networkType, string apiKey, string walletType) =>
			HsmCall(() =>
			{
				var network = RubyClient.ToNetwork(networkType);
				var purpose = RubyUtilityKeys.PurposeOf(walletType);
				EnsureConnected(device);
				// (also refuses a Ruby before 1.0.5 for a BIP84 wallet: it would start the HSM of m/86')
				var gens = WithClient(device, c => c.HsmGenerations(7000, purpose));
				if (!WithClient(device, c => c.HsmEnter(network, apiKey, DateTimeOffset.UtcNow.ToUnixTimeSeconds(), purpose)))
					return Err("Ruby did not start the HSM");
				DistricutedCryptographyLib.HsmManager.Clear();
				if (!DistricutedCryptographyLib.HsmManager.InitializeOnRuby(device, apiKey, gens.Current, string.Join(",", gens.DecryptOnly)))
					return Err(DistricutedCryptographyLib.HsmManager.GetLastError());
				return Ok(Gens(gens));
			});

		/// <summary>The state of Ruby for the HSM: "HSM" when it is in HSM mode (JADE_STATE).</summary>
		public string HsmState(string device) => Status(device);

		// ---------------------------------------------------------------- keys

		/// <summary>
		/// The public side of the wallet: {"success", "fingerprint", "account" (ExtKeyInfo JSON of m/86'/c'/0', public
		/// fields only), "bip48" (ExtKeyInfo JSON of m/48'/c'/0'/2', public fields only; native P2WSH since 2026-12-08)}.
		/// </summary>
		public string GetPublicInfo(string device, string networkType) => GetPublicInfo(device, networkType, "BIP86");

		/// <summary>
		/// Same, with the account of walletType: "BIP84" -> m/84'/c'/0' (the default of new Ruby wallets since
		/// 2026-12-09), "BIP86" -> m/86'/c'/0'.
		/// </summary>
		public string GetPublicInfo(string device, string networkType, string walletType)
		{
			try
			{
				var network = RubyClient.ToNetwork(networkType);
				var purpose = RubyUtilityKeys.PurposeOf(walletType);
				return WithClient(device, c =>
				{
					var coin = network.ChainName == ChainName.Mainnet ? "0'" : "1'";
					var accountPath = "m/" + purpose + "'/" + coin + "/0'";
					var bip48Path = "m/48'/" + coin + "/0'/2'";
					var account = ExtPubKey.Parse(c.GetXpub(network, KeyPath.Parse(accountPath)), network);
					var bip48 = ExtPubKey.Parse(c.GetXpub(network, KeyPath.Parse(bip48Path)), network);
					return Ok(new
					{
						success = true,
						error = "",
						fingerprint = c.GetMasterFingerprint(network).ToString(),
						account = PublicExtKeyInfo(account, accountPath, network),
						bip48 = PublicExtKeyInfo(bip48, bip48Path, network)
					});
				});
			}
			catch (Exception e)
			{
				return Err(e.Message);
			}
		}

		// The public fields of the GeneXus SDT ExtKeyInfo, as NBitcoin.CreateExtKey fills them (the private ones empty,
		// as after Wallet.cleanPrivateKeys).
		internal static object PublicExtKeyInfo(ExtPubKey xpub, string keyPath, Network network)
		{
			string Versioned(byte[] main, byte[] test)
			{
				var data = xpub.ToBytes();
				var version = network.ChainName == ChainName.Mainnet ? main : test;
				return Encoders.Base58Check.EncodeData(version.Concat(data).ToArray());
			}
			var xpubText = xpub.ToString(network);
			return new
			{
				PrivateKey = "",
				PublicKey = xpub.PubKey.ToString(),
				ChainCode = "",
				Mnemonic = "",
				WIF = "",
				encryptedWIF = "",
				Extended = new
				{
					PrivateKey = "",
					PrivateKeySegwitP2SH = "",
					PrivateKeySegwit = "",
					PrivateKeyTaproot = "",
					NuterPublicKey = xpubText,
					NuterPublicKeySegwitP2SH = Versioned(new byte[] { 0x04, 0x9D, 0x7C, 0xB2 }, new byte[] { 0x04, 0x4A, 0x52, 0x62 }),
					NuterPublicKeySegwit = Versioned(new byte[] { 0x04, 0xB2, 0x47, 0x46 }, new byte[] { 0x04, 0x5F, 0x1C, 0xF6 }),
					NuterPublicKeyTaproot = xpubText,
					Fingerprint = xpub.PubKey.GetHDFingerPrint().ToString(),
					ParentFingerprint = xpub.ParentFingerprint.ToString(),
					Depth = (int)xpub.Depth,
					Child = (long)xpub.Child,
					isHardended = xpub.IsHardened,
					keyPath
				}
			};
		}

		/// <summary>
		/// The utility keys of the wallet (handed without asking, after the PIN): {"success", "login", "chat", "groups",
		/// "jsonFiles", "fileEncryption", "hsm"} as extended private keys (xprv / tprv) of 1000'/0', 2000'/0',
		/// 3000'/0', 4000'/0', 5000'/0' and 6000' of the BIP86 account: the same keys a software wallet derives.
		/// </summary>
		public string GetUtilityKeys(string device, string networkType) => GetUtilityKeys(device, networkType, "BIP86");

		/// <summary>Same, from the account of walletType ("BIP84" needs Ruby 1.0.5: an older one is refused).</summary>
		public string GetUtilityKeys(string device, string networkType, string walletType)
		{
			try
			{
				var purpose = RubyUtilityKeys.PurposeOf(walletType);
				return WithClient(device, c =>
				{
					var keys = c.GetUtilityKeys(RubyClient.ToNetwork(networkType), purpose);
					return Ok(new
					{
						success = true,
						error = "",
						login = keys.Login,
						chat = keys.Chat,
						groups = keys.Groups,
						jsonFiles = keys.JsonFiles,
						fileEncryption = keys.FileEncryption,
						hsm = keys.Hsm
					});
				});
			}
			catch (Exception e)
			{
				return Err(e.Message);
			}
		}

		/// <summary>
		/// The words of the hot wallet number index (BIP85 child seed, 12 English words) of the wallet on Ruby: Ruby
		/// asks on its screen first. {"success", "error", "mnemonic", "cancelled"}. Only for the server: the words
		/// go straight into the new software wallet, never to the page.
		/// </summary>
		public string GetChildMnemonic(string device, int index)
		{
			if (index < 0)
				return Err("The hot wallet number must be 0 or more");
			try
			{
				return WithClient(device, c =>
				{
					var words = c.GetBip85Mnemonic(12, checked((uint)index)).ToString();
					return Ok(new { success = true, error = "", mnemonic = words, cancelled = false });
				});
			}
			catch (RubyException e) when (e.Code == RubyException.UserCancelled)
			{
				return Ok(new { success = false, error = "Declined on Ruby", mnemonic = "", cancelled = true });
			}
			catch (Exception e)
			{
				return Err(e.Message);
			}
		}

		// ---------------------------------------------------------------- Wallet Backup / TEV

		private sealed class SeedSplitContactDto
		{
			public string Name { get; set; } = "";
			public string PubKey { get; set; } = "";
			public int Shares { get; set; }
		}

		/// <summary>
		/// Wallet Backup (mode "backup") or Time Encrypted Vault (mode "vault") of a Ruby wallet: Ruby splits its seed
		/// with codex32 (BIP-93) after the user accepts the split and every contact on its screen.
		/// <paramref name="contactsJson"/> = [{"name", "pubKey" (hex, the contact's contactUserPubKey), "shares"}].
		/// Returns {"success", "error", "cancelled", "contacts": [{"encryptedKey", "encryptedText"}] (same order, the
		/// output of EncryptJsonTo for that contact), "masked" (vault: seed XOR pad, hex, as Codex32Processor.MaskSeed)}.
		/// </summary>
		public string SeedSplit(string device, string mode, int threshold, string contactsJson)
		{
			mode = (mode ?? "").Trim().ToLowerInvariant();
			if (mode != "backup" && mode != "vault")
				return Err("The mode is backup or vault");
			List<RubySeedSplitContact> contacts;
			try
			{
				var dtos = JsonSerializer.Deserialize<List<SeedSplitContactDto>>(contactsJson ?? "",
					new JsonSerializerOptions { PropertyNameCaseInsensitive = true }) ?? new List<SeedSplitContactDto>();
				contacts = dtos.Select(d => new RubySeedSplitContact(d.Name.Trim(), new PubKey(d.PubKey.Trim()), d.Shares)).ToList();
			}
			catch (Exception e) when (e is JsonException or FormatException or ArgumentException)
			{
				return Err("Invalid contacts: " + e.Message);
			}
			if (contacts.Count == 0)
				return Err("No contacts");
			if (threshold < Codex32.MinThreshold || threshold > Codex32.MaxThreshold)
				return Err($"The minimum number of shares goes from {Codex32.MinThreshold} to {Codex32.MaxThreshold} (codex32)");
			var total = contacts.Sum(c => c.Shares);
			if (contacts.Any(c => c.Shares < 1) || total < threshold || total > Codex32.MaxShares)
				return Err($"The total number of shares goes from the minimum ({threshold}) to {Codex32.MaxShares} (codex32)");
			try
			{
				return WithClient(device, c =>
				{
					var split = c.SeedSplit(mode == "vault", threshold, contacts);
					return Ok(new
					{
						success = true,
						error = "",
						cancelled = false,
						contacts = split.Contacts.Select(x => new { encryptedKey = x.EncryptedKey, encryptedText = x.EncryptedText }).ToList(),
						masked = split.Masked == null ? "" : NBitcoin.DataEncoders.Encoders.Hex.EncodeData(split.Masked)
					});
				});
			}
			catch (RubyException e) when (e.Code == RubyException.UserCancelled)
			{
				return Ok(new { success = false, error = "Declined on Ruby", cancelled = true });
			}
			catch (Exception e)
			{
				return Err(e.Message);
			}
		}

		/// <summary>
		/// The fingerprint of the wallet of a BIP32 seed (hex), as Ruby shows it in RestoreSeed and GetPublicInfo
		/// returns it: {"success", "error", "fingerprint"}.
		/// </summary>
		public string SeedFingerprint(string seedHex)
		{
			try
			{
				var seed = NBitcoin.DataEncoders.Encoders.Hex.DecodeData((seedHex ?? "").Trim());
				return Ok(new { success = true, error = "", fingerprint = ExtKey.CreateFromSeed(seed).GetPublicKey().GetHDFingerPrint().ToString() });
			}
			catch (Exception e) when (e is FormatException or ArgumentException)
			{
				return Err("Invalid seed");
			}
		}

		/// <summary>
		/// Restore of a Wallet Backup / TEV group onto a Ruby with no wallet (new or reset): the seed (hex, 64 bytes) goes
		/// encrypted to Ruby, Ruby shows the fingerprint and the user accepts. Ruby keeps it in memory only: call Pair
		/// before and Unlock after (Unlock asks the new PIN and Ruby stores the seed).
		/// Returns {"success", "error", "cancelled", "hasWallet" (true = Ruby already has a wallet), "fingerprint"}.
		/// </summary>
		public string RestoreSeed(string device, string seedHex)
		{
			byte[] seed;
			try
			{
				seed = NBitcoin.DataEncoders.Encoders.Hex.DecodeData((seedHex ?? "").Trim());
			}
			catch (FormatException)
			{
				return Err("Invalid seed");
			}
			if (seed.Length != 64)
				return Err("Invalid seed: it has 64 bytes");
			var fingerprint = ExtKey.CreateFromSeed(seed).GetPublicKey().GetHDFingerPrint().ToString();
			try
			{
				return WithClient(device, c => Ok(new
				{
					success = c.RestoreSeed(seed),
					error = "",
					cancelled = false,
					hasWallet = false,
					fingerprint
				}));
			}
			catch (RubyException e) when (e.Code == RubyException.UserCancelled)
			{
				return Ok(new { success = false, error = "Declined on Ruby", cancelled = true, hasWallet = false, fingerprint });
			}
			catch (RubyException e) when (e.Code == RubyException.HwLocked)
			{
				return Ok(new { success = false, error = e.Message, cancelled = false, hasWallet = true, fingerprint });
			}
			catch (Exception e)
			{
				return Err(e.Message);
			}
			finally
			{
				Array.Clear(seed);
			}
		}

		// ---------------------------------------------------------------- signing

		private sealed class InputDto
		{
			public string TxHex { get; set; } = "";
			public int Vout { get; set; }
			public int Chain { get; set; } // 0 receiving, 1 change (AddressGeneratedType)
			public int Index { get; set; } // AddressCreationSequence
		}

		/// <summary>
		/// Builds the payment as Wallet.buildTransaction does, but without keys: a PSBT with the BIP86 key paths of
		/// our inputs (and of the change, when changeIndex >= 0) that Ruby signs after the user checks it on its screen.
		/// inputsJson: [{"TxHex", "Vout", "Chain", "Index"}]. sendAll: the fee is taken from amountBtc and there is no
		/// change. Returns {"success", "hexTransaction", "virtualSize"}.
		/// </summary>
		public string SignTransaction(string device, string networkType, string inputsJson, string sendTo,
			string amountBtc, string changeTo, int changeChain, int changeIndex, string feeBtc, bool sendAll)
		{
			try
			{
				var network = RubyClient.ToNetwork(networkType);
				var inputs = JsonSerializer.Deserialize<List<InputDto>>(inputsJson, DelegatedMultiSigSpend.JsonIn)
					?? throw new FormatException("No inputs");
				if (inputs.Count == 0)
					throw new FormatException("No inputs");
				var fee = Money.Coins(DelegatedMultiSigSpend.ParseDec(feeBtc));
				var amount = Money.Coins(DelegatedMultiSigSpend.ParseDec(amountBtc));
				if (sendAll)
					amount -= fee;

				return WithClient(device, c =>
				{
					var fingerprint = c.GetMasterFingerprint(network);
					var accountPath = RubyUtilityKeys.AccountPath(network);
					var account = c.GetAccountXpub(network);

					var coins = new List<Coin>();
					var paths = new List<(PubKey pub, KeyPath path)>();
					foreach (var input in inputs)
					{
						var tx = Transaction.Parse(input.TxHex, network);
						var coin = new Coin(tx, (uint)input.Vout);
						var path = new KeyPath((uint)input.Chain, (uint)input.Index);
						var pub = account.Derive(path).PubKey;
						if (pub.GetScriptPubKey(ScriptPubKeyType.TaprootBIP86) != coin.ScriptPubKey)
							throw new InvalidOperationException(
								$"The coin {tx.GetHash()}:{input.Vout} is not of this Ruby wallet at {input.Chain}/{input.Index}");
						coins.Add(coin);
						paths.Add((pub, path));
					}

					var builder = network.CreateTransactionBuilder();
					builder.AddCoins(coins)
						.Send(BitcoinAddress.Create(sendTo, network), amount)
						.SendFees(fee);
					if (!sendAll)
					{
						var change = BitcoinAddress.Create(changeTo, network);
						builder.SetChange(change);
						if (changeIndex >= 0)
						{
							var path = new KeyPath((uint)changeChain, (uint)changeIndex);
							var pub = account.Derive(path).PubKey;
							if (pub.GetScriptPubKey(ScriptPubKeyType.TaprootBIP86) != change.ScriptPubKey)
								throw new InvalidOperationException("The change address is not of this Ruby wallet");
							paths.Add((pub, path));
						}
					}
					var psbt = builder.BuildPSBT(false);
					foreach (var (pub, path) in paths)
						RubyPsbt.AddBip86KeyPath(psbt, pub, new RootedKeyPath(fingerprint, accountPath.Derive(path)));

					var signed = c.SignPsbt(psbt);
					if (!signed.TryFinalize(out var errors))
						throw new InvalidOperationException("Ruby did not sign every input: " + string.Join("; ", errors));
					var final = signed.ExtractTransaction();
					if (final.GetHash() != psbt.GetGlobalTransaction().GetHash())
						throw new InvalidOperationException("Ruby returned a different transaction");
					if (!builder.Verify(final, out var policyErrors))
						throw new InvalidOperationException("Transaction is not Verified: " + string.Join("; ", policyErrors.Select(p => p.ToString())));
					return Ok(new { success = true, error = "", hexTransaction = final.ToHex(), virtualSize = final.GetVirtualSize() });
				});
			}
			catch (RubyException e) when (e.Code == RubyException.UserCancelled)
			{
				return Err("The payment was declined on Ruby");
			}
			catch (Exception e)
			{
				return Err(e.Message);
			}
		}

		// ---------------------------------------------------------------- Time Encrypted Vault bounty

		private sealed class BountyInputDto
		{
			public string ScriptPubKey { get; set; } = ""; // hex: the script of the coin spent
			public long AmountSats { get; set; }           // its amount
			public int Sequence { get; set; }              // the bounty address: Ruby's key is m/86'/coin'/0'/4/Sequence
			public string LeafScript { get; set; } = "";   // member: his bounty leaf (hex)
			public string ControlBlock { get; set; } = ""; // member: the control block of that leaf (hex)
			public string MerkleRoot { get; set; } = "";   // owner: the merkle root of the members' leaves (hex, uint256 bytes)
		}

		// PSBT input fields (BIP371) NBitcoin keeps among the unknown ones
		private const byte PsbtInTapScriptSig = 0x14;
		private const byte PsbtInTapLeafScript = 0x15;

		/// <summary>
		/// The bounty of a Time Encrypted Vault paid by a Ruby wallet (2026-11-21). txHex: the payment without
		/// signatures, with its lock time and input sequences already set. inputsJson: one entry per input, in order,
		/// [{"ScriptPubKey", "AmountSats", "Sequence", "LeafScript", "ControlBlock", "MerkleRoot"}].
		/// A bounty MEMBER (LeafScript given) signs by the script path of his leaf
		/// (&lt;date&gt; CLTV DROP HASH256 &lt;hash&gt; EQUALVERIFY &lt;key&gt; CHECKSIG, Ruby firmware tev-bounty); the OWNER
		/// (MerkleRoot given) by the key path tweaked with the merkle root of the members' leaves. Ruby's key is
		/// m/86'/coin'/0'/4/Sequence, checked against the leaf (member) or the coin spent (owner) before Ruby is asked.
		/// Ruby shows the payment and signs with SIGHASH_DEFAULT; every signature is checked against its sighash.
		/// Returns {"success", "error", "signatures": [hex, one per input]}: the caller builds the witness (a member
		/// adds the secret, the leaf and the control block).
		/// </summary>
		public string SignTimeBounty(string device, string networkType, string txHex, string inputsJson)
		{
			try
			{
				var network = RubyClient.ToNetwork(networkType);
				var tx = Transaction.Parse((txHex ?? "").Trim(), network);
				var inputs = JsonSerializer.Deserialize<List<BountyInputDto>>(inputsJson ?? "", DelegatedMultiSigSpend.JsonIn)
					?? throw new FormatException("No inputs");
				if (inputs.Count == 0 || inputs.Count != tx.Inputs.Count)
					throw new FormatException("One entry per input of the payment is needed");
				var spent = inputs.Select(i => new TxOut(Money.Satoshis(i.AmountSats), Script.FromHex(i.ScriptPubKey.Trim()))).ToArray();
				const TaprootSigHash sigHash = TaprootSigHash.Default;

				return WithClient(device, c =>
				{
					var fingerprint = c.GetMasterFingerprint(network);
					var accountPath = RubyUtilityKeys.AccountPath(network);
					var account = c.GetAccountXpub(network);
					var psbt = PSBT.FromTransaction(tx, network);
					var xonlys = new List<TaprootInternalPubKey>();
					var leafHashes = new List<uint256?>();
					var merkleRoots = new List<uint256?>();
					for (int i = 0; i < inputs.Count; i++)
					{
						var path = new KeyPath(4u, (uint)inputs[i].Sequence);
						var xonly = account.Derive(path).PubKey.TaprootInternalKey;
						var origin = new RootedKeyPath(fingerprint, accountPath.Derive(path));
						var input = psbt.Inputs[i];
						input.WitnessUtxo = spent[i];
						if (!string.IsNullOrWhiteSpace(inputs[i].LeafScript))
						{
							var leaf = Script.FromHex(inputs[i].LeafScript.Trim());
							var ops = leaf.ToOps().ToList();
							if (ops.Count != 8 || ops[1].Code != OpcodeType.OP_CHECKLOCKTIMEVERIFY || ops[7].Code != OpcodeType.OP_CHECKSIG
								|| ops[6].PushData == null || !ops[6].PushData.SequenceEqual(xonly.ToBytes()))
								throw new InvalidOperationException($"Input {i}: the bounty script is not of the key of this Ruby");
							var tapLeaf = leaf.ToTapScript(TapLeafVersion.C0);
							var control = Encoders.Hex.DecodeData(inputs[i].ControlBlock.Trim());
							input.Unknown[new[] { PsbtInTapLeafScript }.Concat(control).ToArray()] =
								leaf.ToBytes().Concat(new[] { (byte)TapLeafVersion.C0 }).ToArray();
							input.HDTaprootKeyPaths[new TaprootPubKey(xonly.ToBytes())] = new TaprootKeyPath(origin, new[] { tapLeaf.LeafHash });
							xonlys.Add(xonly);
							leafHashes.Add(tapLeaf.LeafHash);
							merkleRoots.Add(null);
						}
						else
						{
							var merkleRoot = new uint256(Encoders.Hex.DecodeData(inputs[i].MerkleRoot.Trim()));
							if (TaprootFullPubKey.Create(xonly, merkleRoot).ScriptPubKey != spent[i].ScriptPubKey)
								throw new InvalidOperationException($"Input {i}: the coin is not of the key of this Ruby (owner of the vault)");
							input.TaprootInternalKey = xonly;
							input.TaprootMerkleRoot = merkleRoot;
							input.HDTaprootKeyPaths[new TaprootPubKey(xonly.ToBytes())] = new TaprootKeyPath(origin);
							xonlys.Add(xonly);
							leafHashes.Add(null);
							merkleRoots.Add(merkleRoot);
						}
					}

					var signed = c.SignPsbt(psbt);
					var signatures = new List<string>();
					for (int i = 0; i < inputs.Count; i++)
					{
						TaprootSignature? signature;
						bool valid;
						if (leafHashes[i] is uint256 leafHash)
						{
							var key = new[] { PsbtInTapScriptSig }.Concat(xonlys[i].ToBytes()).Concat(leafHash.ToBytes()).ToArray();
							if (!signed.Inputs[i].Unknown.TryGetValue(key, out var bytes) || !TaprootSignature.TryParse(bytes, out signature))
								throw new InvalidOperationException("Ruby did not sign every input");
							var hash = tx.GetSignatureHashTaproot(spent, new TaprootExecutionData(i, leafHash) { SigHash = sigHash });
							valid = new TaprootPubKey(xonlys[i].ToBytes()).VerifySignature(hash, signature.SchnorrSignature);
						}
						else
						{
							signature = signed.Inputs[i].TaprootKeySignature
								?? throw new InvalidOperationException("Ruby did not sign every input");
							var hash = tx.GetSignatureHashTaproot(spent, new TaprootExecutionData(i) { SigHash = sigHash });
							valid = TaprootFullPubKey.Create(xonlys[i], merkleRoots[i]).VerifySignature(hash, signature.SchnorrSignature);
						}
						if (signature.SigHash != sigHash)
							throw new InvalidOperationException("Ruby signed with an unexpected sighash");
						if (!valid)
							throw new InvalidOperationException("Ruby returned an invalid signature");
						signatures.Add(Encoders.Hex.EncodeData(signature.ToBytes()));
					}
					return Ok(new { success = true, error = "", signatures });
				});
			}
			catch (RubyException e) when (e.Code == RubyException.UserCancelled)
			{
				return Err("The payment was declined on Ruby");
			}
			catch (Exception e)
			{
				return Err(e.Message);
			}
		}
	}
}
