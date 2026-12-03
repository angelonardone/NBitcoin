using System.Security.Cryptography;
using System.Text.Json;
using DistricutedCryptographyLib;
using NBitcoin;

// "Replace Ruby" (docs/ruby-replace-device.md): a blank Ruby takes the place of the lost Ruby of an existing wallet,
// with the SAME blind oracle; then the other device records are removed. Through RubyProcessor, as the KB calls it.
internal static class ReplaceTests
{
	private static JsonElement J(string json) => JsonDocument.Parse(json).RootElement;

	private static RubyClient ProcessorClient(string device)
	{
		var field = typeof(RubyProcessor).GetField("Clients",
			System.Reflection.BindingFlags.NonPublic | System.Reflection.BindingFlags.Static)!;
		return ((Dictionary<string, RubyClient>)field.GetValue(null)!)[device];
	}

	public static void Run(string device, string mnemonic, Action<string, bool, string> check)
	{
		Console.WriteLine("== Replace Ruby (same oracle, new device record)");
		const string NetworkType = "RegTest";
		var net = Network.RegTest;
		var p = new RubyProcessor();
		var fingerprint = new Mnemonic(mnemonic).DeriveExtKey().GetPublicKey().GetHDFingerPrint().ToString();

		J(p.Status(device));
		var c = ProcessorClient(device);
		string State() => c.GetVersionInfo()["JADE_STATE"] as string ?? "";

		// 1. The wallet as it is today: its Ruby (this emulator) paired and with a PIN
		c.DebugCleanReset();
		c.DebugSetPin(234567);
		var created = J(p.CreateOracle());
		var oracleKey = created.GetProperty("oracleKey").GetString()!;
		var state = created.GetProperty("encryptedOracle").GetString()!;
		J(p.Pair(device, oracleKey, state));
		c.DebugSetMnemonic(mnemonic);
		var unlock = J(p.Unlock(device, NetworkType, oracleKey, state));
		state = unlock.GetProperty("encryptedOracle").GetString()!;
		check("the wallet's first Ruby sets its PIN", unlock.GetProperty("oracleResult").GetString() == "set_pin", "");
		var firstRuby = RubyProcessor.DecryptOracle(oracleKey, state).RecordIds.Single();

		// A second device in the same oracle (a software device, as the firmware does it): both records work
		var oracle = RubyProcessor.DecryptOracle(oracleKey, state);
		var simKey = new Key();
		var simSecret = RandomNumberGenerator.GetBytes(32);
		uint simCounter = 0;
		byte[] SimAsk(RubyPinOracle o, bool set)
		{
			var req = OracleTests.SimRequest(o.PublicKey, simKey, simCounter++, simSecret, set, out var dec);
			return dec(o.Handle(set, req));
		}
		var simAes = SimAsk(oracle, true);
		check("a second device record in the same oracle", oracle.RecordCount == 2 && oracle.LastResult == "set_pin", "");
		state = RubyProcessor.EncryptOracle(oracleKey, oracle);
		J(p.Logout(device));
		unlock = J(p.Unlock(device, NetworkType, oracleKey, state));
		check("the real Ruby still unlocks (get_pin) with two records", unlock.GetProperty("unlocked").GetBoolean()
			&& unlock.GetProperty("oracleResult").GetString() == "get_pin", unlock.GetProperty("oracleResult").GetString() ?? "");
		state = unlock.GetProperty("encryptedOracle").GetString()!;
		oracle = RubyProcessor.DecryptOracle(oracleKey, state);
		check("the second device still gets its key", SimAsk(oracle, false).SequenceEqual(simAes) && oracle.LastResult == "get_pin", oracle.LastResult);
		state = RubyProcessor.EncryptOracle(oracleKey, oracle);

		// 2. A Ruby that is not blank (it has a PIN) is refused, nothing changes
		J(p.Logout(device));
		var notBlank = J(p.ReplaceDevice(device, NetworkType, oracleKey, state, fingerprint));
		check("Replace on a Ruby with a PIN: notBlank, state unchanged", !notBlank.GetProperty("success").GetBoolean()
			&& notBlank.GetProperty("notBlank").GetBoolean() && notBlank.GetProperty("encryptedOracle").GetString() == state,
			notBlank.GetProperty("error").GetString() ?? "");

		// 3. The Ruby is lost: a blank Ruby (here the same emulator after a reset: a new device key)
		c.DebugCleanReset();
		check("blank Ruby: UNINIT", State() == "UNINIT", State());
		c.DebugSetPin(135790);
		c.DebugSetMnemonic("abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about");
		var wrong = J(p.ReplaceDevice(device, NetworkType, oracleKey, state, fingerprint));
		check("other words: wrongWords, state unchanged", !wrong.GetProperty("success").GetBoolean()
			&& wrong.GetProperty("wrongWords").GetBoolean() && wrong.GetProperty("encryptedOracle").GetString() == state
			&& wrong.GetProperty("fingerprint").GetString() == "73c5da0a",
			wrong.GetProperty("error").GetString() ?? "");
		check("bad oracle key: refused", !J(p.ReplaceDevice(device, NetworkType, Convert.ToBase64String(new byte[32]), state, fingerprint))
			.GetProperty("success").GetBoolean(), "");

		c.DebugCleanReset();
		c.DebugSetPin(135790);
		c.DebugSetMnemonic(mnemonic);
		var replaced = J(p.ReplaceDevice(device, NetworkType, oracleKey, state, fingerprint.ToUpperInvariant()));
		check("Replace with the right words", replaced.GetProperty("success").GetBoolean()
			&& replaced.GetProperty("fingerprint").GetString() == fingerprint && replaced.GetProperty("removedRecords").GetInt32() == 2,
			replaced.ToString().Length > 300 ? "" : replaced.ToString());
		var newState = replaced.GetProperty("encryptedOracle").GetString()!;
		oracle = RubyProcessor.DecryptOracle(oracleKey, newState);
		check("the oracle keeps only the new Ruby", oracle.RecordCount == 1 && oracle.RecordIds[0] != firstRuby, "");
		check("same oracle key: same public key", oracle.PublicKeyHex == created.GetProperty("publicKey").GetString(), "");
		check("the old device gets no key any more", !SimAsk(oracle, false).SequenceEqual(simAes)
			&& oracle.LastResult.StartsWith("rejected"), oracle.LastResult);
		newState = RubyProcessor.EncryptOracle(oracleKey, oracle);

		// The new Ruby opens the wallet with its new PIN, as any day
		J(p.Logout(device));
		unlock = J(p.Unlock(device, NetworkType, oracleKey, newState));
		check("the new Ruby unlocks with its new PIN", unlock.GetProperty("unlocked").GetBoolean()
			&& unlock.GetProperty("oracleResult").GetString() == "get_pin", unlock.GetProperty("oracleResult").GetString() ?? "");
		newState = unlock.GetProperty("encryptedOracle").GetString()!;
		var keys = J(p.GetUtilityKeys(device, NetworkType));
		check("same utility keys (HSM, chat, files...)", keys.GetProperty("hsm").GetString() == RubyUtilityKeys.FromMnemonic(mnemonic, net).Hsm, "");
		c.DebugSetPin(234567);
		J(p.Logout(device));
		unlock = J(p.Unlock(device, NetworkType, oracleKey, newState));
		check("the old PIN does not open the new Ruby", !unlock.GetProperty("unlocked").GetBoolean(),
			unlock.GetProperty("oracleResult").GetString() ?? "");

		c.DebugCleanReset();
		RubyProcessor.Disconnect(device);
	}
}
