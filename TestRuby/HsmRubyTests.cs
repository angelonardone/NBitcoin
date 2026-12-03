using DistricutedCryptographyLib;
using NBitcoin;

// The HSM on Ruby (docs/ruby-hsm-mode.md). Step 1: the branch m/86'/<coin>'/0'/7000' is reserved for the HSM on Ruby:
// no RPC may use a path under it (get_xpub, sign_message, the keys of a PSBT), outside the hsm_* calls.
internal static class HsmRubyTests
{
	public static void Run(string device, string mnemonic, Action<string, bool, string> check)
	{
		Console.WriteLine("== HSM on Ruby: the 7000' branch is reserved");
		var net = Network.RegTest;
		using var ruby = RubyClient.Connect(device);
		ruby.DebugCleanReset();
		ruby.DebugSetMnemonic(mnemonic);
		var master = new Mnemonic(mnemonic).DeriveExtKey();
		var fingerprint = master.GetPublicKey().GetHDFingerPrint();

		void Refused(string name, Action action)
		{
			try
			{
				action();
				check(name, false, "no error");
			}
			catch (RubyException e)
			{
				check(name, true, e.Message);
			}
		}

		// control: the HSM in memory (6000') and the account stay usable
		check("get_xpub m/86'/1'/0'/6000' works", ruby.GetXpub(net, KeyPath.Parse("m/86'/1'/0'/6000'"))
			== master.Derive(KeyPath.Parse("m/86'/1'/0'/6000'")).Neuter().ToString(net), "");
		check("get_xpub m/86'/1'/0' works", ruby.GetXpub(net, KeyPath.Parse("m/86'/1'/0'")).Length > 100, "");

		foreach (var path in new[] { "m/86'/1'/0'/7000'", "m/86'/1'/0'/7000'/1'", "m/86'/1'/0'/7000'/1'/0'", "m/86'/0'/0'/7000'/1'/0'" })
			Refused($"get_xpub {path} refused", () => ruby.GetXpub(net, KeyPath.Parse(path)));
		check("get_xpub m/86'/1'/1'/7000' (another account) works",
			ruby.GetXpub(net, KeyPath.Parse("m/86'/1'/1'/7000'")).Length > 100, "");

		List<object?> Path(string p) => KeyPath.Parse(p).Indexes.Select(i => (object?)(long)i).ToList();
		Refused("sign_message with a path under 7000' refused", () => ruby.Call("sign_message",
			new Dictionary<string, object?> { ["message"] = "hello", ["path"] = Path("m/86'/1'/0'/7000'/1'/0'") }));
		var signed = ruby.Call("sign_message",
			new Dictionary<string, object?> { ["message"] = "hello", ["path"] = Path("m/86'/1'/0'/6000'/1'/0'") });
		check("sign_message with a path under 6000' works", signed is string s && s.Length > 40, "");

		// A PSBT whose only input is a Taproot coin of the HSM key 7000'/1'/0' (ours by fingerprint): Ruby must not sign it
		var hsmPath = KeyPath.Parse("86'/1'/0'/7000'/1'/0'");
		var hsmKey = master.Derive(hsmPath);
		var coinTx = net.CreateTransaction();
		coinTx.Inputs.Add(new OutPoint(RandomUtils.GetUInt256(), 0));
		coinTx.Outputs.Add(Money.Coins(0.01m), hsmKey.GetPublicKey().GetAddress(ScriptPubKeyType.TaprootBIP86, net));
		var coin = new Coin(coinTx, 0u);
		var builder = net.CreateTransactionBuilder();
		builder.AddCoins(coin).Send(new Key().PubKey.GetAddress(ScriptPubKeyType.TaprootBIP86, net), Money.Coins(0.009m))
			.SendFees(Money.Coins(0.0001m)).SetChange(new Key().PubKey.GetAddress(ScriptPubKeyType.TaprootBIP86, net));
		var psbt = builder.BuildPSBT(false);
		RubyPsbt.AddBip86KeyPath(psbt, hsmKey.GetPublicKey(), new RootedKeyPath(fingerprint, hsmPath));
		try
		{
			var result = ruby.SignPsbt(psbt);
			check("a PSBT input of the HSM key 7000'/1'/0' is not signed", result.Inputs[0].TaprootKeySignature == null, "no signature");
		}
		catch (RubyException e)
		{
			check("a PSBT input of the HSM key 7000'/1'/0' is not signed", true, e.Message);
		}

		ruby.DebugCleanReset();
	}
}
