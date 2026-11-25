using System.Text.Json;
using DistricutedCryptographyLib;
using NBitcoin;
using NBitcoin.RPC;

namespace TestTrezor
{
	/// <summary>
	/// Legacy MultiSig (P2SH-P2WSH, BIP48) with a Trezor member (2026-11-25): the library has only the Trezor member's
	/// chain-level xpubs and the Trezor signs each fee level (LegacyMultiSig.SignSpendWithTrezor). Two software members
	/// (A, B) with random keys; the Trezor holds the test words.
	/// </summary>
	public static class LegacyTests
	{
		static JsonElement J(string json) => JsonDocument.Parse(json).RootElement;

		public static void Run(string device, string mnemonic, RPCClient rpc, Emulator emu, Action<string, bool, string> check, string? shots)
		{
			Console.WriteLine("--- Legacy MultiSig with a Trezor member");
			var net = Network.RegTest;
			var accountPath = KeyPath.Parse("m/48'/1'/0'/1'");
			var masterA = new ExtKey();
			var masterB = new ExtKey();
			var a = masterA.Derive(accountPath);
			var b = masterB.Derive(accountPath);
			var trezorMaster = new Mnemonic(mnemonic).DeriveExtKey();
			var trezorAccount = trezorMaster.Derive(accountPath).Neuter();
			var trezorFingerprint = trezorMaster.GetPublicKey().GetHDFingerPrint();
			string X(ExtPubKey k) => k.ToString(net);
			string Origin(HDFingerprint fp, ExtPubKey account) => $"[{fp}/48'/1'/0'/1']{X(account)}";
			GroupSDT Group(int k, bool withAccounts) => new GroupSDT
			{
				GroupId = Guid.NewGuid(), GroupType = 50, GroupName = withAccounts ? "TrezorReg" : "Legacy with Trezor", AmIGroupOwner = true, IsActive = true,
				MinimumShares = (short)k,
				ExtPubKeyMultiSigReceiving = X(a.Derive(0).Neuter()), ExtPubKeyMultiSigChange = X(a.Derive(1).Neuter()),
				ExtPubKeyMultiSigAccount = withAccounts ? Origin(masterA.GetPublicKey().GetHDFingerPrint(), a.Neuter()) : null,
				Contact = new List<ContactItem>
				{
					new ContactItem { ContactUserName = "B", ExtPubKeyMultiSigReceiving = X(b.Derive(0).Neuter()), ExtPubKeyMultiSigChange = X(b.Derive(1).Neuter()),
						ExtPubKeyMultiSigAccount = withAccounts ? Origin(masterB.GetPublicKey().GetHDFingerPrint(), b.Neuter()) : null },
					new ContactItem { ContactUserName = "Trezor", ExtPubKeyMultiSigReceiving = X(trezorAccount.Derive(0)), ExtPubKeyMultiSigChange = X(trezorAccount.Derive(1)),
						ExtPubKeyMultiSigAccount = withAccounts ? Origin(trezorFingerprint, trezorAccount) : null },
				}
			};
			var tr = X(trezorAccount.Derive(0));
			var tc = X(trezorAccount.Derive(1));

			// funds receiving 0 and change 1 of the group: a payment spends coins of both chains
			(List<object> Utxos, string PrevTxs) Fund(GroupProcessor gp)
			{
				var utxos = new List<object>();
				var prev = new List<string>();
				foreach (var (seq, isChange, btc) in new[] { (0, false, 0.6m), (1, true, 0.4m) })
				{
					var addr = J(gp.CreateLegacyAddress(seq, isChange, "RegTest")).GetProperty("address").GetString()!;
					var txid = rpc.SendToAddress(BitcoinAddress.Create(addr, net), Money.Coins(btc));
					var tx = rpc.GetRawTransaction(txid);
					prev.Add(tx.ToHex());
					var vout = tx.Outputs.FindIndex(o => o.ScriptPubKey == BitcoinAddress.Create(addr, net).ScriptPubKey);
					utxos.Add(new { TxId = txid.ToString(), Vout = vout, AmountBtc = btc.ToString(System.Globalization.CultureInfo.InvariantCulture), Sequence = seq, IsChange = isChange, Address = addr });
				}
				rpc.Generate(1);
				return (utxos, JsonSerializer.Serialize(prev));
			}

			void Broadcast(JsonElement r, string what)
			{
				var txid = rpc.SendRawTransaction(Transaction.Parse(r.GetProperty("txHex").GetString()!, net));
				rpc.Generate(1);
				check(what, rpc.GetRawTransactionInfo(txid).Confirmations >= 1, $"{txid} vsize {r.GetProperty("vsize").GetInt32()} fee {r.GetProperty("feeBtc").GetDecimal()}");
			}
			string E(JsonElement r) => r.TryGetProperty("error", out var e) ? e.GetString() ?? "" : "";

			var dest = rpc.GetNewAddress().ToString();
			var gp = new GroupProcessor();

			foreach (var withAccounts in new[] { true, false })
			{
				var label = withAccounts ? "account keys" : "no account keys";
				// 1. software A starts with +10 % / +50 %, the Trezor is the last signer and chooses +50 %
				{
					check($"[{label}] FromSDT 2of3", gp.FromSDT(Group(2, withAccounts)), "");
					var (utxos, prev) = Fund(gp);
					var change = J(gp.CreateLegacyAddress(2, true, "RegTest")).GetProperty("address").GetString()!;
					var built = J(gp.BuildLegacySpend(JsonSerializer.Serialize(utxos), dest, "0.7", change, "0.0001", "10,50", false, "RegTest"));
					var s1 = J(gp.SignLegacySpend(built.GetProperty("bundle").GetString()!, a.Derive(0).ToString(net), a.Derive(1).ToString(net), -1, "RegTest"));
					check($"[{label}] software A signs the 3 levels", s1.GetProperty("success").GetBoolean() && s1.GetProperty("signatures").GetInt32() == 1, E(s1));
					var screens = new List<string>();
					var s2 = J(emu.WhileConfirming(() => gp.SignLegacySpendWithTrezor(s1.GetProperty("bundle").GetString()!, device, tr, tc, 50, "RegTest", prev),
						true, shots, $"legacy-{(withAccounts ? "acc" : "noacc")}-last-", screens));
					check($"[{label}] the Trezor signs last, +50 %", s2.GetProperty("success").GetBoolean() && s2.GetProperty("complete").GetBoolean(), E(s2));
					if (s2.GetProperty("success").GetBoolean())
						Broadcast(s2, $"[{label}] 2of3 (A + Trezor) accepted by the node and mined");
					var changeShown = screens.Any(x => x.Replace(" ", "").Contains(change[..12]));
					if (withAccounts)
						check($"[{label}] the Trezor did not show the change of the group", !changeShown, string.Join(" / ", screens));
					else
						Console.WriteLine($"      (no account keys: change shown on the Trezor = {changeShown})");
					check($"[{label}] the Trezor showed the payment", screens.Any(x => x.Replace(" ", "").Contains(dest[..12])), string.Join(" / ", screens));
				}

				// 2. the Trezor starts (signs the 3 levels: 3 confirmations), B is the last signer and chooses +10 %
				{
					gp.FromSDT(Group(2, withAccounts));
					var (utxos, prev) = Fund(gp);
					var change = J(gp.CreateLegacyAddress(2, true, "RegTest")).GetProperty("address").GetString()!;
					var built = J(gp.BuildLegacySpend(JsonSerializer.Serialize(utxos), dest, "0.7", change, "0.0001", "10,50", false, "RegTest"));
					var screens = new List<string>();
					var s1 = J(emu.WhileConfirming(() => gp.SignLegacySpendWithTrezor(built.GetProperty("bundle").GetString()!, device, tr, tc, -1, "RegTest", prev),
						true, shots, $"legacy-{(withAccounts ? "acc" : "noacc")}-first-", screens));
					check($"[{label}] the Trezor starts: signs the 3 levels", s1.GetProperty("success").GetBoolean() && s1.GetProperty("signatures").GetInt32() == 1, E(s1));
					check($"[{label}] one Summary per fee level on the Trezor", screens.Count(x => x.StartsWith("Summary")) == 3, string.Join(" / ", screens.Where(x => x.StartsWith("Summary"))));
					if (!s1.GetProperty("success").GetBoolean())
						continue;
					var again = J(gp.SignLegacySpendWithTrezor(s1.GetProperty("bundle").GetString()!, device, tr, tc, -1, "RegTest", prev));
					check($"[{label}] the Trezor can not sign twice", !again.GetProperty("success").GetBoolean(), E(again));
					var s2 = J(gp.SignLegacySpend(s1.GetProperty("bundle").GetString()!, b.Derive(0).ToString(net), b.Derive(1).ToString(net), 10, "RegTest"));
					check($"[{label}] software B signs last, +10 %", s2.GetProperty("success").GetBoolean() && s2.GetProperty("complete").GetBoolean(), E(s2));
					if (s2.GetProperty("success").GetBoolean())
						Broadcast(s2, $"[{label}] 2of3 (Trezor + B) accepted by the node and mined");
				}
			}

			// 3. 1 of 3: the Trezor alone sends the whole balance, calculated fee
			{
				gp.FromSDT(Group(1, true));
				var (utxos, prev) = Fund(gp);
				var built = J(gp.BuildLegacySpend(JsonSerializer.Serialize(utxos), dest, "0", "", "0.0001", "", true, "RegTest"));
				var s1 = J(emu.WhileConfirming(() => gp.SignLegacySpendWithTrezor(built.GetProperty("bundle").GetString()!, device, tr, tc, 0, "RegTest", prev)));
				check("1of3: the Trezor alone sends the whole balance", s1.GetProperty("success").GetBoolean() && s1.GetProperty("complete").GetBoolean(), E(s1));
				if (s1.GetProperty("success").GetBoolean())
					Broadcast(s1, "1of3 (Trezor) accepted by the node and mined");
			}

			// 4. refusals before anything is shown on the Trezor; then a decline on the Trezor
			{
				gp.FromSDT(Group(2, true));
				var (utxos, prev) = Fund(gp);
				var change = J(gp.CreateLegacyAddress(2, true, "RegTest")).GetProperty("address").GetString()!;
				var bundle = J(gp.BuildLegacySpend(JsonSerializer.Serialize(utxos), dest, "0.7", change, "0.0001", "", false, "RegTest")).GetProperty("bundle").GetString()!;
				var other = new ExtKey().Derive(accountPath).Neuter();
				var notMine = J(gp.SignLegacySpendWithTrezor(bundle, device, X(other.Derive(0)), X(other.Derive(1)), -1, "RegTest", prev));
				check("keys of another member: refused", !notMine.GetProperty("success").GetBoolean(), E(notMine));
				var bOnTrezor = J(gp.SignLegacySpendWithTrezor(bundle, device, X(b.Derive(0).Neuter()), X(b.Derive(1).Neuter()), -1, "RegTest", prev));
				check("the keys of B are not on this Trezor: refused", !bOnTrezor.GetProperty("success").GetBoolean() && E(bOnTrezor).Contains("does not hold"), E(bOnTrezor));
				var noPrev = J(gp.SignLegacySpendWithTrezor(bundle, device, tr, tc, -1, "RegTest", "[]"));
				check("without the transactions of the coins: refused", !noPrev.GetProperty("success").GetBoolean() && E(noPrev).Contains("is missing"), E(noPrev));
				var declined = J(emu.WhileConfirming(() => gp.SignLegacySpendWithTrezor(bundle, device, tr, tc, -1, "RegTest", prev), yes: false));
				check("declined on the Trezor", !declined.GetProperty("success").GetBoolean() && E(declined) == "The payment was declined on the Trezor", E(declined));
			}
		}
	}
}
