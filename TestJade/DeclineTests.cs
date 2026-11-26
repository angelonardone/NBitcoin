using System.Text.Json;
using DistricutedCryptographyLib;
using NBitcoin;
using NBitcoin.RPC;

namespace TestJade
{
	/// <summary>
	/// What the user declines on the Jade (2026-11-26): the key export of the utility words, a payment, a Legacy MultiSig
	/// signature. The CI emulator confirms every screen by itself (main/gui.c ignores the buttons in CI builds), so these
	/// run on the INTERACTIVE emulator (image jade-official-qemu-web: protocol 30161, display ws://127.0.0.1:30162/ws)
	/// and press its buttons through the display. The words are loaded as a temporary wallet (debug_set_mnemonic): no
	/// PIN, so no PIN has to be typed on the wheel.
	///   dotnet run -c Release -- decline [shots-dir]
	/// </summary>
	public static class DeclineTests
	{
		public const string Device = "tcp:127.0.0.1:30161";
		public const string DisplayUrl = "ws://127.0.0.1:30162/ws";

		static JsonElement J(string json) => JsonDocument.Parse(json).RootElement;

		/// <summary>A screen that stays the same for half a second.</summary>
		static byte[] Stable(Display d)
		{
			var last = d.Frame();
			while (true)
			{
				Thread.Sleep(500);
				var f = d.Frame();
				if (f.AsSpan().SequenceEqual(last))
					return f;
				last = f;
			}
		}

		static byte[] idle = Array.Empty<byte>();

		/// <summary>
		/// Runs <paramref name="call"/> while answering the Jade: every screen that is not the idle one (the screen before
		/// the call) is saved, and <paramref name="answer"/> says what to press on it (the screen number from 1, the frame)
		/// - null = nothing. After the call the screen it leaves is the new idle one.
		/// </summary>
		static string WhileOnJade(Display d, Func<string> call, Func<int, byte[], byte[]?> answer, string? shots, string prefix, int maxScreens = 12)
		{
			var task = Task.Run(call);
			var n = 0;
			byte[]? answered = null;
			var since = DateTime.UtcNow;
			while (!task.Wait(300) && n < maxScreens)
			{
				var f = Stable(d);
				if (f.AsSpan().SequenceEqual(idle))
					continue;
				// the screen just answered, not yet replaced: wait for it to change (pressed again after 5 s)
				if (answered != null && f.AsSpan().SequenceEqual(answered) && DateTime.UtcNow - since < TimeSpan.FromSeconds(5))
					continue;
				n++;
				if (shots != null)
					d.Save(f, Path.Combine(shots, $"{prefix}-{n:00}.png"));
				var keys = answer(n, f);
				if (keys != null)
					foreach (var k in keys)
						d.Press(k);
				answered = f;
				since = DateTime.UtcNow;
			}
			if (!task.Wait(TimeSpan.FromMinutes(5)))
				throw new TimeoutException(prefix + ": no answer from the Jade");
			Thread.Sleep(1500);
			idle = Stable(d);
			if (shots != null)
				d.Save(idle, Path.Combine(shots, $"{prefix}-after.png"));
			return task.Result;
		}

		/// <summary>Is the button at the top left ("X") the selected one (green)? Then this is the last screen of a payment.</summary>
		static bool XSelected(Display d, byte[] f)
		{
			// RGB565 big-endian, 320 pixels a row: the pixel (10, 8) inside the top-left button
			int i = (8 * 320 + 10) * 2;
			int v = (f[i] << 8) | f[i + 1];
			int r = (v >> 11) & 31, g = (v >> 5) & 63, bl = v & 31;
			return g > 30 && r < 8;
		}

		public static int Run(string mnemonic, RPCClient rpc, Action<string, bool, string> check, string? shots)
		{
			var net = Network.RegTest;
			var master = new Mnemonic(mnemonic).DeriveExtKey();
			RubyProcessor.Disconnect(Device);
			using var d = new Display(DisplayUrl);
			idle = Stable(d);
			using (var c = RubyClient.Connect(Device))
			{
				c.TimeoutMs = 300_000;
				// the interactive firmware asks to confirm the debug wipe ("Continue")
				WhileOnJade(d, () => c.DebugCleanReset().ToString(), (n, f) => new[] { Display.Front }, shots, "setup-wipe", 1);
				var loaded = WhileOnJade(d, () => c.DebugSetMnemonic(mnemonic, temporaryWallet: true).ToString(), (n, f) => new[] { Display.Front }, shots, "setup-words", 1);
				check("interactive Jade: the words as a temporary wallet", loaded == "True", loaded);
				var unlocked = WhileOnJade(d, () => c.AuthUser(net).ToString(), (n, f) => null, shots, "setup-auth", 1);
				check("interactive Jade: unlocked without a PIN", unlocked == "True", unlocked);
			}
			RubyProcessor.Disconnect(Device);
			var proc = new JadeProcessor();
			string E(JsonElement r) => r.TryGetProperty("error", out var e) ? e.GetString() ?? "" : "";
			bool S(JsonElement r) => r.GetProperty("success").GetBoolean();

			// 1. Key Export of the utility words (the Jade selects "<-" first; "Continue" is one step to the left): declined,
			// then accepted
			var declined = J(WhileOnJade(d, () => proc.GetUtilityWords(Device), (n, f) => new[] { Display.Front }, shots, "keyexport-decline", 1));
			check("Key Export declined on the Jade", !S(declined) && declined.GetProperty("cancelled").GetBoolean(), E(declined));
			var accepted = J(WhileOnJade(d, () => proc.GetUtilityWords(Device), (n, f) => new[] { Display.Left, Display.Front }, shots, "keyexport-accept", 1));
			check("Key Export accepted on the Jade", S(accepted) && accepted.GetProperty("utilityWords").GetString() == JadeUtilityKeys.ChildFromMnemonic(mnemonic).ToString(), E(accepted));

			// 2. a payment of a BIP84 wallet: the select button on every screen (what the Jade selects first)
			var ws = new WalletSpend();
			var accountPath = TrezorUtilityKeys.AccountPath(TrezorScript.Segwit, net);
			var account = master.Derive(accountPath);
			BitcoinAddress A(int chain, int index) => account.Derive((uint)chain).Derive((uint)index).GetPublicKey().GetAddress(ScriptPubKeyType.Segwit, net);
			var fundId = rpc.SendToAddress(A(0, 4), Money.Coins(0.01m));
			rpc.Generate(1);
			var fundTx = rpc.GetRawTransaction(fundId);
			var plan = J(ws.PlanPayment(JsonSerializer.Serialize(new
			{
				Network = "RegTest",
				Inputs = new[] { new { TxHex = fundTx.ToHex(), Vout = fundTx.Outputs.FindIndex(o => o.ScriptPubKey == A(0, 4).ScriptPubKey), Chain = 0, Index = 4 } },
				Recipients = new[] { new { Address = rpc.GetNewAddress().ToString(), AmountBtc = 0.004m } },
				ChangeAddress = A(1, 4).ToString(), ChangeChain = 1, ChangeIndex = 4, FeeRateSatVb = 2m
			})));
			check("plan of a BIP84 payment", S(plan), E(plan));
			// each output screen has "->" selected; the last one ("Send Transaction", the fee) has "X" selected first
			var payDeclined = J(WhileOnJade(d, () => ws.SignWithJade(Device, plan.GetProperty("plan").GetString()!, "BIP84"), (n, f) => new[] { Display.Front }, shots, "pay-decline", 8));
			check("payment declined on the Jade (X on Send Transaction)", !S(payDeclined) && E(payDeclined) == "The payment was declined on the Jade", E(payDeclined));
			var paid = J(WhileOnJade(d, () => ws.SignWithJade(Device, plan.GetProperty("plan").GetString()!, "BIP84"),
				(n, f) => XSelected(d, f) ? new[] { Display.Right, Display.Front } : new[] { Display.Front }, shots, "pay-accept", 8));
			check("payment accepted on the Jade (the check mark on Send Transaction)", S(paid), E(paid));
			if (S(paid))
			{
				var txid = rpc.SendRawTransaction(Transaction.Parse(paid.GetProperty("hexTransaction").GetString()!, net));
				rpc.Generate(1);
				check("the payment accepted on the Jade is mined", rpc.GetRawTransactionInfo(txid).Confirmations >= 1, txid.ToString());
			}

			// 3. Legacy MultiSig: the Jade registers the group, then one screen set per fee level; declined
			var legacyPath = KeyPath.Parse("m/48'/1'/0'/1'");
			var masterB = new ExtKey();
			var b = masterB.Derive(legacyPath);
			var jadeAccount = master.Derive(legacyPath).Neuter();
			string X(ExtPubKey k) => k.ToString(net);
			var group = new GroupSDT
			{
				GroupId = Guid.NewGuid(), GroupType = 50, GroupName = "Decline", AmIGroupOwner = true, IsActive = true, MinimumShares = 2,
				ExtPubKeyMultiSigReceiving = X(jadeAccount.Derive(0)), ExtPubKeyMultiSigChange = X(jadeAccount.Derive(1)),
				ExtPubKeyMultiSigAccount = $"[{master.GetPublicKey().GetHDFingerPrint()}/48'/1'/0'/1']{X(jadeAccount)}",
				Contact = new List<ContactItem>
				{
					new ContactItem { ContactUserName = "B", ExtPubKeyMultiSigReceiving = X(b.Derive(0).Neuter()), ExtPubKeyMultiSigChange = X(b.Derive(1).Neuter()),
						ExtPubKeyMultiSigAccount = $"[{masterB.GetPublicKey().GetHDFingerPrint()}/48'/1'/0'/1']{X(b.Neuter())}" }
				}
			};
			var gp = new GroupProcessor();
			gp.FromSDT(group);
			var addr = J(gp.CreateLegacyAddress(0, false, "RegTest")).GetProperty("address").GetString()!;
			var gtx = rpc.SendToAddress(BitcoinAddress.Create(addr, net), Money.Coins(0.05m));
			rpc.Generate(1);
			var gvout = rpc.GetRawTransaction(gtx).Outputs.FindIndex(o => o.ScriptPubKey == BitcoinAddress.Create(addr, net).ScriptPubKey);
			var utxos = JsonSerializer.Serialize(new[] { new { TxId = gtx.ToString(), Vout = gvout, AmountBtc = "0.05", Sequence = 0, IsChange = false, Address = addr } });
			var change = J(gp.CreateLegacyAddress(1, true, "RegTest")).GetProperty("address").GetString()!;
			var bundle = J(gp.BuildLegacySpend(utxos, rpc.GetNewAddress().ToString(), "0.01", change, "0.0001", "10", false, "RegTest")).GetProperty("bundle").GetString()!;
			// the registration: summary (X | ->), one screen per signer, then "Register Multisig" with "<-" selected and the
			// check mark one step to the right (accepted here); then the payment of the first fee level: declined on "X"
			var registered = false;
			var legacyDeclined = J(WhileOnJade(d, () => gp.SignLegacySpendWithJade(bundle, Device, X(jadeAccount.Derive(0)), X(jadeAccount.Derive(1)), -1, "RegTest"),
				(n, f) =>
				{
					if (!XSelected(d, f))
						return new[] { Display.Front };
					if (registered)
						return new[] { Display.Front };
					registered = true;
					return new[] { Display.Right, Display.Front };
				}, shots, "legacy-decline", 14));
			check("Legacy MultiSig: the group registered on the Jade, the payment declined", registered && !S(legacyDeclined)
				&& E(legacyDeclined) == "The payment was declined on the Jade", E(legacyDeclined));
			// the same group again: no registration screens; both fee levels accepted
			var legacyAccepted = J(WhileOnJade(d, () => gp.SignLegacySpendWithJade(bundle, Device, X(jadeAccount.Derive(0)), X(jadeAccount.Derive(1)), -1, "RegTest"),
				(n, f) => XSelected(d, f) ? new[] { Display.Right, Display.Front } : new[] { Display.Front }, shots, "legacy-accept", 14));
			check("Legacy MultiSig: both fee levels accepted on the Jade", S(legacyAccepted) && legacyAccepted.GetProperty("signatures").GetInt32() == 1, E(legacyAccepted));
			if (S(legacyAccepted))
			{
				var last = J(gp.SignLegacySpend(legacyAccepted.GetProperty("bundle").GetString()!, b.Derive(0).ToString(net), b.Derive(1).ToString(net), 10, "RegTest"));
				check("Legacy MultiSig: B signs last (+10 %)", S(last) && last.GetProperty("complete").GetBoolean(), E(last));
				if (S(last))
				{
					var txid = rpc.SendRawTransaction(Transaction.Parse(last.GetProperty("txHex").GetString()!, net));
					rpc.Generate(1);
					check("Legacy MultiSig: the payment (Jade + B) is mined", rpc.GetRawTransactionInfo(txid).Confirmations >= 1, txid.ToString());
				}
			}
			return 0;
		}
	}
}
