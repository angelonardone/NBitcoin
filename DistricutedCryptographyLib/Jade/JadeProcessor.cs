using System.Text.Json;
using NBitcoin;

namespace DistricutedCryptographyLib
{
	/// <summary>
	/// External Object of an OFFICIAL (Blockstream-signed) Jade for GeneXus (2026-11-25): same pattern and JSON shapes as
	/// RubyProcessor and TrezorProcessor, so the KB reads the results with the SDT RubyResult.
	///
	/// The official Jade speaks the same RPC as Ruby (Ruby is a fork of Jade), over the same USB serial port, so it uses
	/// RubyClient and the open connections of RubyProcessor. `device` is a serial port ("COM5", "/dev/cu.usbserial-…")
	/// or, RegTest only, "tcp:host:port" for the emulator. `walletType` is BIP44, BIP49, BIP84 or BIP86 (the account
	/// m/purpose'/coin'/0'), as for a Trezor.
	///
	/// What differs from Ruby: no get_utility_keys (JadeUtilityKeys: BIP85 words asked once), the PIN oracle is
	/// Blockstream's or the wallet's (JadeOracle), one sign_psbt per fee level (no fee_options), and no group RPCs
	/// (no Delegated / MultiSig taproot / MuSig2 / Backup-TEV). docs/jade-wallet.md.
	/// </summary>
	public class JadeProcessor
	{
		/// <summary>The default address of the emulator of the official Jade (QEMU, RegTest only).</summary>
		public const string DefaultEmulatorAddress = "127.0.0.1:30160";

		private static string Ok(object value) => JsonSerializer.Serialize(value);

		private static object? V(IDictionary<string, object?> map, string key) => map.TryGetValue(key, out var v) ? v : null;

		private static string Err(string message, string? encryptedOracle = null) => encryptedOracle == null
			? JsonSerializer.Serialize(new { success = false, error = message })
			: JsonSerializer.Serialize(new { success = false, error = message, encryptedOracle });

		internal static string Friendly(Exception e) => e switch
		{
			// the oracle's own reason (wrong oracle, Blockstream unreachable) before the Jade's generic message
			RubyException r when r.Message.Contains(" (oracle: ") && r.Message.EndsWith(")") =>
				r.Message[(r.Message.IndexOf(" (oracle: ", StringComparison.Ordinal) + 10)..^1],
			RubyException r when r.Code == RubyException.UserCancelled => "Cancelled on the Jade",
			RubyException r when r.Code == RubyException.HwLocked => "The Jade is locked: open the wallet again (PIN on the Jade)",
			RubyException r when r.Code == RubyException.NetworkMismatch =>
				"This Jade is set up for another network (a Jade used on MainNet can not be used on TestNet/RegTest without a reset)",
			TimeoutException => "The Jade did not answer in time",
			UnauthorizedAccessException => "The Jade's port is in use by another program (Blockstream Green?): close it and try again",
			_ => e.Message
		};

		/// <summary>
		/// True for Blockstream's firmware, false for Ruby: Ruby reports "ruby-…" as JADE_VERSION and adds
		/// JADE_INTERFACE to get_version_info.
		/// </summary>
		public static bool IsOfficial(IDictionary<string, object?> info)
		{
			var version = Convert.ToString(V(info, "JADE_VERSION")) ?? "";
			return !version.StartsWith("ruby", StringComparison.OrdinalIgnoreCase) && !info.ContainsKey("JADE_INTERFACE");
		}

		internal static T WithJade<T>(string device, Func<RubyClient, T> action) => RubyProcessor.WithClient(device, c =>
		{
			if (!IsOfficial(c.GetVersionInfo()))
				throw new InvalidOperationException("This device is a Ruby, not a Jade: create a Ruby wallet for it");
			return action(c);
		});

		private static string Version(IDictionary<string, object?> info) =>
			"Jade " + Convert.ToString(V(info, "JADE_VERSION")) + " (" + Convert.ToString(V(info, "BOARD_TYPE")) + ")";

		// ---------------------------------------------------------------- devices

		/// <summary>
		/// The official Jades on the serial ports: {"success", "error", "devices": [{"device" (port), "version", "state"
		/// (UNINIT, LOCKED, READY, TEMP)}]}. Rubies are left out (they have their own option).
		/// </summary>
		public string FindDevices()
		{
			var found = new List<object>();
			foreach (var port in RubySerial.ListPorts())
			{
				try
				{
					using var client = new RubyClient(RubySerial.Open(port)) { TimeoutMs = 2000 };
					var info = client.GetVersionInfo();
					if (info.ContainsKey("JADE_VERSION") && IsOfficial(info))
						found.Add(new { device = port, version = Version(info), state = Convert.ToString(V(info, "JADE_STATE")) });
				}
				catch (Exception)
				{
					// not a Jade, busy or no answer
				}
			}
			return Ok(new { success = true, error = "", devices = found });
		}

		/// <summary>
		/// The emulator of the official Jade at address ("host:port"; empty = 127.0.0.1:30160), RegTest only: same JSON
		/// as FindDevices, "device" = "tcp:host:port".
		/// </summary>
		public string FindEmulators(string address)
		{
			address = string.IsNullOrWhiteSpace(address) ? DefaultEmulatorAddress : address.Trim();
			var device = "tcp:" + address;
			try
			{
				var info = RubyProcessor.WithClient(device, c => c.GetVersionInfo());
				var devices = new List<object>();
				if (IsOfficial(info))
					devices.Add(new { device, version = Version(info) + " (emulator " + address + ")", state = Convert.ToString(V(info, "JADE_STATE")) });
				return Ok(new { success = true, error = devices.Count == 0 ? "That emulator is a Ruby, not a Jade" : "", devices });
			}
			catch (Exception e)
			{
				return Ok(new { success = true, error = Friendly(e), devices = new List<object>() });
			}
		}

		/// <summary>{"success", "error", "version", "state" (UNINIT, LOCKED, READY, TEMP), "networks"}.</summary>
		public string Status(string device)
		{
			try
			{
				return WithJade(device, c =>
				{
					var info = c.GetVersionInfo();
					return Ok(new
					{
						success = true,
						error = "",
						version = Version(info),
						state = Convert.ToString(V(info, "JADE_STATE")),
						networks = Convert.ToString(V(info, "JADE_NETWORKS"))
					});
				});
			}
			catch (Exception e)
			{
				return Err(Friendly(e));
			}
		}

		public string Logout(string device)
		{
			try
			{
				return WithJade(device, c => Ok(new { success = c.Logout(), error = "" }));
			}
			catch (Exception e)
			{
				return Err(Friendly(e));
			}
		}

		// ---------------------------------------------------------------- oracle and PIN

		/// <summary>
		/// Pairs the Jade with the oracle of the wallet (mode "wallet"): the Jade shows the oracle (address and key) and
		/// the user confirms. Only for a Jade without a PIN (new, or factory-reset): otherwise {"success": false,
		/// "needsReset": true, "error"}. The oracle comes from RubyProcessor.CreateOracle.
		/// </summary>
		public string PairWalletOracle(string device, string oracleKey, string encryptedOracle)
		{
			try
			{
				var oracle = RubyProcessor.DecryptOracle(oracleKey, encryptedOracle);
				return WithJade(device, c =>
				{
					// the firmware accepts a new oracle while the Jade has no PIN: new, factory-reset, or with its words
					// entered on the Jade and waiting for the app to set the PIN (state READY/TEMP, JADE_HAS_PIN false)
					var info = c.GetVersionInfo();
					var hasPin = V(info, "JADE_HAS_PIN") is bool b ? b : (Convert.ToString(V(info, "JADE_STATE")) ?? "") != "UNINIT";
					if (hasPin)
						return Ok(new
						{
							success = false,
							needsReset = true,
							error = "This Jade already has a PIN. To use the wallet's own oracle, reset the Jade first " +
								"(on the Jade: Options > Device > Factory Reset), then open the wallet again and restore " +
								"the Jade from its recovery words"
						});
					var paired = c.UpdatePinServer(JadeOracle.WalletOracleUrl, oracle.PublicKey);
					return Ok(new { success = paired, needsReset = false, error = paired ? "" : "The Jade did not accept the oracle" });
				});
			}
			catch (Exception e)
			{
				return Err(Friendly(e));
			}
		}

		/// <summary>
		/// Unlocks the Jade: the user enters the PIN on the Jade and its oracle answers (mode "blockstream": relayed to
		/// Blockstream; "wallet": the oracle of the wallet). On a Jade without a wallet the Jade first guides the user
		/// to create or restore one and to choose the PIN. Returns {"success", "error", "unlocked" (false = wrong PIN),
		/// "state", "encryptedOracle"} — mode "wallet": the new oracle state, also on errors, to save in the file.
		/// </summary>
		public string Unlock(string device, string networkType, string oracleMode, string oracleKey, string encryptedOracle)
		{
			string mode;
			RubyPinOracle? oracle = null;
			try
			{
				mode = JadeOracle.Mode(oracleMode);
				if (mode == JadeOracle.ModeWallet)
					oracle = RubyProcessor.DecryptOracle(oracleKey, encryptedOracle);
			}
			catch (Exception e)
			{
				return Err("Invalid oracle: " + e.Message);
			}
			string? Saved() => oracle == null ? "" : RubyProcessor.EncryptOracle(oracleKey, oracle);
			try
			{
				return WithJade(device, c =>
				{
					c.PinOracle = JadeOracle.For(mode, oracle);
					try
					{
						var unlocked = c.AuthUser(RubyClient.ToNetwork(networkType));
						var state = Convert.ToString(V(c.GetVersionInfo(), "JADE_STATE"));
						return Ok(new { success = true, error = "", unlocked, state, encryptedOracle = Saved() });
					}
					finally
					{
						c.PinOracle = null;
					}
				});
			}
			catch (Exception e)
			{
				return Err(Friendly(e), Saved());
			}
		}

		// ---------------------------------------------------------------- keys

		/// <summary>The Jade descriptor variant of a wallet type (get_receive_address).</summary>
		public static string Variant(TrezorScript script) => script switch
		{
			TrezorScript.Legacy => "pkh(k)",
			TrezorScript.SegwitP2SH => "sh(wpkh(k))",
			TrezorScript.Segwit => "wpkh(k)",
			_ => "tr(k)"
		};

		/// <summary>
		/// The public side of the wallet (the Jade must be unlocked): {"success", "error", "fingerprint", "account"
		/// (ExtKeyInfo JSON of the account of walletType), "bip48" (every wallet type: m/48'/c'/0'/2', native P2WSH since 2026-12-08)}. Same shape as
		/// TrezorProcessor.GetPublicInfo.
		/// </summary>
		public string GetPublicInfo(string device, string networkType, string walletType)
		{
			try
			{
				var network = RubyClient.ToNetwork(networkType);
				var script = TrezorProcessor.ToScript(walletType);
				return WithJade(device, c =>
				{
					var accountPath = TrezorUtilityKeys.AccountPath(script, network);
					var account = ExtPubKey.Parse(c.GetXpub(network, accountPath), network);
					// 2026-11-27: the m/48' account (Legacy MultiSig) for EVERY wallet type (see TrezorProcessor.GetPublicInfo);
					// the wallets of one Jade share it: LegacyMultiSig refuses two of them in one group
					var bip48Path = new KeyPath($"48'/{(network.ChainName == ChainName.Mainnet ? 0 : 1)}'/0'/2'");
					object? bip48 = RubyProcessor.PublicExtKeyInfo(ExtPubKey.Parse(c.GetXpub(network, bip48Path), network), "m/" + bip48Path, network);
					return Ok(new
					{
						success = true,
						error = "",
						fingerprint = c.GetMasterFingerprint(network).ToString(),
						account = RubyProcessor.PublicExtKeyInfo(account, "m/" + accountPath, network),
						bip48
					});
				});
			}
			catch (Exception e)
			{
				return Err(Friendly(e));
			}
		}

		/// <summary>
		/// The 24 BIP85 words of the utility keys (JadeUtilityKeys), asked ONCE when the wallet is created: the Jade shows
		/// "Key Export … BIP85 index 17475?" and the user confirms. {"success", "error", "utilityWords", "cancelled"}.
		/// Only for the server: the words go into the password-protected wallet secret, never to the page.
		/// </summary>
		public string GetUtilityWords(string device)
		{
			try
			{
				return WithJade(device, c =>
				{
					var words = JadeUtilityKeys.ChildFromJade(c);
					return Ok(new { success = true, error = "", utilityWords = words.ToString(), cancelled = false });
				});
			}
			catch (RubyException e) when (e.Code == RubyException.UserCancelled)
			{
				return Ok(new { success = false, error = "The key export was declined on the Jade", utilityWords = "", cancelled = true });
			}
			catch (Exception e)
			{
				return Err(Friendly(e));
			}
		}

		/// <summary>
		/// The utility keys from the 24 words of GetUtilityWords (no device): {"success", "error", "login", "chat",
		/// "groups", "jsonFiles", "fileEncryption", "hsm"}. Same shape as RubyProcessor.GetUtilityKeys.
		/// </summary>
		public string UtilityKeys(string utilityWords, string networkType, string walletType)
		{
			try
			{
				var keys = JadeUtilityKeys.FromChildMnemonic(utilityWords, TrezorProcessor.ToScript(walletType), RubyClient.ToNetwork(networkType));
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
			}
			catch (Exception e)
			{
				return Err(e.Message);
			}
		}

		/// <summary>
		/// Shows the address chain/index of the wallet on the Jade, to check it against the computer: {"success",
		/// "error", "address"}. The user confirms (or cancels) on the Jade.
		/// </summary>
		public string ShowAddress(string device, string networkType, string walletType, int chain, int index)
		{
			try
			{
				var network = RubyClient.ToNetwork(networkType);
				var script = TrezorProcessor.ToScript(walletType);
				return WithJade(device, c =>
				{
					var path = TrezorUtilityKeys.AccountPath(script, network).Derive((uint)chain).Derive((uint)index);
					return Ok(new { success = true, error = "", address = c.GetSingleSigAddress(network, path, Variant(script)) });
				});
			}
			catch (Exception e)
			{
				return Err(Friendly(e));
			}
		}
	}
}
