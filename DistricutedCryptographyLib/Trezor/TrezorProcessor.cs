using System.Text.Json;
using NBitcoin;

namespace DistricutedCryptographyLib
{
	/// <summary>
	/// External Object of the Trezor hardware wallet for GeneXus (same pattern and same JSON shapes as RubyProcessor,
	/// so the KB reads the results with the SDT RubyResult): texts, numbers and booleans in, JSON out,
	/// {"success": false, "error": "..."} on failure.
	///
	/// `device` is the Trezor device id (Features.device_id), shown by FindDevices and kept in the wallet file; empty =
	/// the first Trezor connected. When that Trezor is not connected but exactly one other is, that one is used (a
	/// Trezor wiped and restored from the same words gets a new device id); the KB checks the master fingerprint. `networkType` is the wallet NetworkType ("MainNet", "TestNet", "RegTest"), and
	/// `walletType` the WalletType ("BIP44", "BIP49", "BIP84", "BIP86"): the account of the wallet is
	/// m/purpose'/coin'/0' of that type.
	///
	/// The Trezor talks through the Trezor Bridge (Trezor Suite, or the Bridge; DC_TREZOR_BRIDGE sets where).
	/// Unlike Ruby there is no PIN oracle: the Trezor checks its PIN itself (asked on its screen, or with the scrambled
	/// matrix of a Model One in Trezor Suite). docs/trezor-wallet.md.
	/// </summary>
	public class TrezorProcessor
	{
		private static string Ok(object value) => JsonSerializer.Serialize(value);

		private static string Err(string message) => JsonSerializer.Serialize(new { success = false, error = message });

		internal static string Friendly(Exception e) => e switch
		{
			TrezorException t when t.Cancelled => "Cancelled on the Trezor",
			TrezorException t when t.Code == TrezorException.PinInvalid => "Wrong PIN on the Trezor",
			TrezorException t when t.Code == TrezorException.NotInitialized => "This Trezor has no wallet: set it up in Trezor Suite first",
			System.Net.Http.HttpRequestException => "The Trezor Bridge does not answer: open Trezor Suite (or the Bridge) and connect the Trezor",
			TaskCanceledException => "The Trezor did not answer in time",
			_ => e.Message
		};

		/// <summary>
		/// A device text: "id" = a real Trezor on the Bridge of Trezor Suite; "id@host:port" = a Trezor of the emulator,
		/// on the Bridge at host:port (RegTest only, see FindEmulators).
		/// </summary>
		internal static (string Id, IEnumerable<string>? BridgeUrls) ParseDevice(string device)
		{
			device = (device ?? "").Trim();
			var at = device.IndexOf('@');
			if (at < 0)
				return (device, null);
			return (device[..at], new[] { TrezorBridge.UrlOf(device[(at + 1)..]) });
		}

		internal static T WithClient<T>(string device, Func<TrezorClient, T> action)
		{
			var (id, urls) = ParseDevice(device);
			// the Trezor of the wallet, or the only one connected (its device id changes when it is wiped and restored):
			// the KB checks the master fingerprint, and the coins of a payment are checked against the Trezor's account
			using var client = TrezorClient.OpenOrOnly(id, urls);
			if (client.Features.BootloaderMode)
				throw new TrezorException(0, "The Trezor is in bootloader mode: restart it (or finish the firmware update in Trezor Suite)");
			if (!client.Features.Initialized)
				throw new TrezorException(TrezorException.NotInitialized, "This Trezor has no wallet: set it up in Trezor Suite first");
			return action(client);
		}

		/// <summary>The script of a WalletType text (BIP44, BIP49, BIP84, BIP86).</summary>
		public static TrezorScript ToScript(string walletType) => (walletType ?? "").Trim().ToUpperInvariant() switch
		{
			"BIP44" => TrezorScript.Legacy,
			"BIP49" => TrezorScript.SegwitP2SH,
			"BIP84" => TrezorScript.Segwit,
			"BIP86" => TrezorScript.Taproot,
			_ => throw new ArgumentException("A Trezor wallet is BIP44, BIP49, BIP84 or BIP86, not " + walletType)
		};

		public static ScriptPubKeyType ToScriptPubKeyType(TrezorScript script) => script switch
		{
			TrezorScript.Legacy => ScriptPubKeyType.Legacy,
			TrezorScript.SegwitP2SH => ScriptPubKeyType.SegwitP2SH,
			TrezorScript.Segwit => ScriptPubKeyType.Segwit,
			_ => ScriptPubKeyType.TaprootBIP86
		};

		// ---------------------------------------------------------------- devices

		private static string StateOf(TrezorFeatures f) =>
			f.BootloaderMode ? "BOOTLOADER" : !f.Initialized ? "UNINIT" : f.Unlocked ? "READY" : "LOCKED";

		/// <summary>
		/// The real Trezors the Bridge of Trezor Suite sees: {"success", "error", "devices": [{"device" (device id),
		/// "version" ("Trezor Safe 5 'label' 2.13.1"), "state" (READY, LOCKED, UNINIT, BOOTLOADER)}]}. No Bridge = no
		/// devices (and the reason in "error"). Emulators are left out: they are for RegTest only (FindEmulators).
		/// </summary>
		public string FindDevices()
		{
			try
			{
				var devices = TrezorClient.ListDevices().Where(d => !d.Features.FromEmulator).Select(d => new
				{
					device = d.Features.DeviceId,
					version = d.Features.DisplayName + " " + d.Features.Version,
					state = StateOf(d.Features)
				}).ToList();
				return Ok(new { success = true, error = "", devices });
			}
			catch (Exception e)
			{
				return Ok(new { success = true, error = Friendly(e), devices = new List<object>() });
			}
		}

		/// <summary>
		/// The Trezors of the emulator (trezor-user-env) on the Bridge at address ("host:port"; empty = 127.0.0.1:21328),
		/// for RegTest tests: same JSON as FindDevices, "device" = "id@host:port" (the wallet keeps it, so it always
		/// talks to that Bridge). Nothing there = no devices.
		/// </summary>
		public string FindEmulators(string address)
		{
			address = string.IsNullOrWhiteSpace(address) ? TrezorBridge.DefaultEmulatorAddress : address.Trim();
			try
			{
				var devices = TrezorClient.ListDevices(new[] { TrezorBridge.UrlOf(address) }).Select(d => new
				{
					device = d.Features.DeviceId + "@" + address,
					version = d.Features.DisplayName + " " + d.Features.Version + " (emulator " + address + ")",
					state = StateOf(d.Features)
				}).ToList();
				return Ok(new { success = true, error = "", devices });
			}
			catch (Exception e)
			{
				return Ok(new { success = true, error = Friendly(e), devices = new List<object>() });
			}
		}

		/// <summary>{"success", "error", "version", "state", "networks" (the model)}.</summary>
		public string Status(string device)
		{
			try
			{
				var (id, urls) = ParseDevice(device);
				using var c = TrezorClient.Open(id, urls);
				var f = c.Features;
				return Ok(new
				{
					success = true,
					error = "",
					version = f.DisplayName + " " + f.Version,
					state = f.BootloaderMode ? "BOOTLOADER" : !f.Initialized ? "UNINIT" : f.Unlocked ? "READY" : "LOCKED",
					networks = f.InternalModel
				});
			}
			catch (Exception e)
			{
				return Err(Friendly(e));
			}
		}

		// ---------------------------------------------------------------- keys

		/// <summary>
		/// The public side of the wallet (asks the PIN on the Trezor if it is locked): {"success", "error", "fingerprint"
		/// (master), "account" (ExtKeyInfo JSON of the account of walletType, public fields only), "bip48" (every wallet type:
		/// ExtKeyInfo JSON of m/48'/c'/0'/1', for the Legacy MultiSig groups)}. Same shape as RubyProcessor.GetPublicInfo.
		/// </summary>
		public string GetPublicInfo(string device, string networkType, string walletType)
		{
			try
			{
				var network = RubyClient.ToNetwork(networkType);
				var script = ToScript(walletType);
				return WithClient(device, c =>
				{
					var accountPath = TrezorUtilityKeys.AccountPath(script, network);
					var (account, fingerprint) = c.GetPublicKey(accountPath, network, script);
					// 2026-11-27: the m/48' account (Legacy MultiSig) for EVERY wallet type: it does not depend on the
					// account type (BIP48 is its own purpose), and a Trezor wallet of any type goes on line since
					// 2026-11-26. The wallets of one Trezor share it: LegacyMultiSig refuses two of them in one group.
					var bip48Path = new KeyPath($"48'/{(network.ChainName == ChainName.Mainnet ? 0 : 1)}'/0'/1'");
					var (key48, _) = c.GetPublicKey(bip48Path, network, TrezorScript.SegwitP2SH);
					object? bip48 = RubyProcessor.PublicExtKeyInfo(key48, "m/" + bip48Path, network);
					return Ok(new
					{
						success = true,
						error = "",
						fingerprint = fingerprint.ToString(),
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
		/// The utility keys of the wallet: {"success", "error", "login", "chat", "groups", "jsonFiles",
		/// "fileEncryption", "hsm"} as extended private keys, derived from the SLIP-0011 secret of the Trezor
		/// (TrezorUtilityKeys; nothing is shown on the Trezor). Same shape as RubyProcessor.GetUtilityKeys.
		/// </summary>
		public string GetUtilityKeys(string device, string networkType, string walletType)
		{
			try
			{
				var network = RubyClient.ToNetwork(networkType);
				var script = ToScript(walletType);
				return WithClient(device, c =>
				{
					var keys = TrezorUtilityKeys.FromTrezor(c, script, network);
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
				return Err(Friendly(e));
			}
		}

		/// <summary>
		/// Shows the address chain/index of the wallet on the Trezor screen, to check it against the one on the
		/// computer: {"success", "error", "address"}. The user confirms (or cancels) on the Trezor.
		/// </summary>
		public string ShowAddress(string device, string networkType, string walletType, int chain, int index)
		{
			try
			{
				var network = RubyClient.ToNetwork(networkType);
				var script = ToScript(walletType);
				return WithClient(device, c =>
				{
					var path = TrezorUtilityKeys.AccountPath(script, network).Derive((uint)chain).Derive((uint)index);
					return Ok(new { success = true, error = "", address = c.GetAddress(path, network, script, true) });
				});
			}
			catch (Exception e)
			{
				return Err(Friendly(e));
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
		/// The payment of a Trezor wallet, built as Wallet.buildTransaction builds it and signed on the Trezor after
		/// the user checks the address, the amount and the fee on its screen. Same parameters as
		/// RubyProcessor.SignTransaction plus walletType. inputsJson: [{"TxHex" (the whole transaction that created the
		/// coin: the Trezor needs it for non-Taproot coins), "Vout", "Chain", "Index"}]. sendAll: the fee is taken from
		/// amountBtc and there is no change. Returns {"success", "error", "hexTransaction", "virtualSize"}.
		/// </summary>
		public string SignTransaction(string device, string networkType, string walletType, string inputsJson, string sendTo,
			string amountBtc, string changeTo, int changeChain, int changeIndex, string feeBtc, bool sendAll)
		{
			try
			{
				var network = RubyClient.ToNetwork(networkType);
				var script = ToScript(walletType);
				var spkType = ToScriptPubKeyType(script);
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
					var accountPath = TrezorUtilityKeys.AccountPath(script, network);
					var (account, _) = c.GetPublicKey(accountPath, network, script);

					// our coins: each one must be the script of our key at its chain/index
					var coins = new List<ICoin>();
					var signInputs = new List<TrezorSignInput>();
					foreach (var input in inputs)
					{
						var tx = Transaction.Parse(input.TxHex, network);
						if (input.Vout < 0 || input.Vout >= tx.Outputs.Count)
							throw new InvalidOperationException($"The coin {tx.GetHash()}:{input.Vout} does not exist");
						var coin = new Coin(tx, (uint)input.Vout);
						var path = new KeyPath((uint)input.Chain, (uint)input.Index);
						var pub = account.Derive(path).PubKey;
						if (pub.GetScriptPubKey(spkType) != coin.ScriptPubKey)
							throw new InvalidOperationException(
								$"The coin {tx.GetHash()}:{input.Vout} is not of this Trezor wallet at {input.Chain}/{input.Index}");
						coins.Add(script == TrezorScript.SegwitP2SH ? coin.ToScriptCoin(pub.WitHash.ScriptPubKey) : coin);
						signInputs.Add(new TrezorSignInput { PrevTx = tx, PrevIndex = (uint)input.Vout, Path = accountPath.Derive(path) });
					}

					var builder = network.CreateTransactionBuilder();
					builder.AddCoins(coins)
						.Send(BitcoinAddress.Create(sendTo, network), amount)
						.SendFees(fee);
					Script? changeScript = null;
					KeyPath? changePath = null;
					if (!sendAll)
					{
						var change = BitcoinAddress.Create(changeTo, network);
						builder.SetChange(change);
						if (changeIndex >= 0)
						{
							var path = new KeyPath((uint)changeChain, (uint)changeIndex);
							if (account.Derive(path).PubKey.GetScriptPubKey(spkType) != change.ScriptPubKey)
								throw new InvalidOperationException("The change address is not of this Trezor wallet");
							changeScript = change.ScriptPubKey;
							changePath = accountPath.Derive(path);
						}
					}
					var unsigned = builder.BuildTransaction(false);

					// the same transaction, in the order of the builder, as the Trezor asks for it
					var ordered = unsigned.Inputs.Select(txin => signInputs.Single(i =>
						i.PrevTx.GetHash() == txin.PrevOut.Hash && i.PrevIndex == txin.PrevOut.N)).Select((i, n) => new TrezorSignInput
						{
							PrevTx = i.PrevTx,
							PrevIndex = i.PrevIndex,
							Path = i.Path,
							Sequence = unsigned.Inputs[n].Sequence.Value
						}).ToList();
					var outputs = unsigned.Outputs.Select(o => changeScript != null && o.ScriptPubKey == changeScript
						? new TrezorSignOutput { ChangePath = changePath, Amount = o.Value }
						: new TrezorSignOutput { Address = o.ScriptPubKey.GetDestinationAddress(network)?.ToString()
							?? throw new InvalidOperationException("An output without address"), Amount = o.Value }).ToList();

					var final = c.SignTx(network, script, ordered, outputs, (uint)unsigned.Version, unsigned.LockTime.Value);

					// what the Trezor signed must be what we built: same inputs, sequences, outputs, version and lock time
					if (Skeleton(final) != Skeleton(unsigned))
						throw new InvalidOperationException("The Trezor returned a different transaction");
					if (!builder.Verify(final, out var policyErrors))
						throw new InvalidOperationException("Transaction is not Verified: " + string.Join("; ", policyErrors.Select(p => p.ToString())));
					return Ok(new { success = true, error = "", hexTransaction = final.ToHex(), virtualSize = final.GetVirtualSize() });
				});
			}
			catch (TrezorException e) when (e.Cancelled)
			{
				return Err("The payment was declined on the Trezor");
			}
			catch (Exception e)
			{
				return Err(Friendly(e));
			}
		}

		// The transaction without its signatures (scriptSig and witness): what must not change when it is signed.
		private static string Skeleton(Transaction tx)
		{
			var copy = tx.Clone();
			foreach (var input in copy.Inputs)
			{
				input.ScriptSig = Script.Empty;
				input.WitScript = WitScript.Empty;
			}
			return copy.ToHex();
		}
	}
}
