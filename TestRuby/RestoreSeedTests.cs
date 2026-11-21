using DistricutedCryptographyLib;
using NBitcoin;

// Restore of a Wallet Backup / TEV group onto a Ruby with no wallet (firmware restore_seed): the recovered seed goes
// encrypted to Ruby, Ruby keeps it in memory, the next auth_user sets the PIN and stores it.
internal static class RestoreSeedTests
{
	public static void Run(RubyClient ruby, Action<string, bool, string> check)
	{
		Console.WriteLine("== restore seed (Wallet Backup / TEV onto a new Ruby)");
		const int Pin = 234567;
		string State() => ruby.GetVersionInfo()["JADE_STATE"] as string ?? "";

		ruby.DebugCleanReset();
		ruby.DebugSetPin(Pin);
		var oracle = RubyPinOracle.Create();
		ruby.PinOracle = oracle.HandleRequest;
		ruby.PairWalletOracle(oracle.PublicKey);
		check("new Ruby: UNINIT", State() == "UNINIT", State());

		var seed = new Mnemonic(Wordlist.English, WordCount.Twelve).DeriveSeed();
		var master = ExtKey.CreateFromSeed(seed);

		void Refused(string name, int code, Func<object?> call)
		{
			try
			{
				call();
				check(name, false, "accepted");
			}
			catch (RubyException e)
			{
				check(name, e.Code == code, $"{e.Code} {e.Message}");
			}
		}

		// Ruby's one-time key, then a seed that was altered on the way: refused, nothing loaded
		var rubyKey = ruby.Call("restore_seed") as byte[];
		check("restore_seed replies a one-time public key", rubyKey?.Length == 33 && PubKey.TryCreatePubKey(rubyKey, out _), "");
		var altered = new PubKey(rubyKey!).Encrypt(seed);
		altered[50] ^= 1;
		Refused("an altered encrypted seed is refused (HMAC)", RubyException.BadParameters,
			() => ruby.Call("restore_seed_data", new Dictionary<string, object?> { ["seed"] = altered }, true));
		check("  nothing loaded: still UNINIT", State() == "UNINIT", State());

		// The seed encrypted to an earlier one-time key does not open with the next one
		var first = ruby.Call("restore_seed") as byte[];
		var stale = new PubKey(first!).Encrypt(seed);
		Refused("cancel instead of the seed ends the restore", RubyException.UserCancelled, () => ruby.Call("cancel"));
		check("  still UNINIT", State() == "UNINIT", State());
		ruby.Call("restore_seed");
		Refused("a seed encrypted to an old one-time key is refused", RubyException.BadParameters,
			() => ruby.Call("restore_seed_data", new Dictionary<string, object?> { ["seed"] = stale }, true));

		// Any other message instead of the seed ends the restore
		ruby.Call("restore_seed");
		Refused("another message instead of the seed: protocol error", RubyException.ProtocolError, () => ruby.Call("get_version_info"));
		Refused("restore_seed_data alone is refused", RubyException.HwLocked,
			() => ruby.Call("restore_seed_data", new Dictionary<string, object?> { ["seed"] = altered }));
		check("  still UNINIT", State() == "UNINIT", State());

		// The restore: in memory only, nothing works before the PIN
		check("RestoreSeed accepted on Ruby", ruby.RestoreSeed(seed), "");
		check("  in memory, not stored: UNSAVED", State() == "UNSAVED", State());
		Refused("  no key before the PIN (get_xpub locked)", RubyException.HwLocked,
			() => ruby.GetXpub(Network.TestNet, new KeyPath()));
		check("auth_user sets the PIN through the oracle",
			ruby.AuthUser(Network.TestNet) && oracle.LastResult == "set_pin", oracle.LastResult);
		check("  READY", State() == "READY", State());
		check("  the wallet of the seed (fingerprint)",
			ruby.GetMasterFingerprint(Network.TestNet) == master.GetPublicKey().GetHDFingerPrint(), "");
		check("  the BIP86 account of the seed",
			ruby.GetAccountXpub(Network.TestNet).ToString(Network.TestNet)
			== master.Derive(KeyPath.Parse("m/86'/1'/0'")).Neuter().ToString(Network.TestNet), "");

		// Stored: after a PIN unlock the seed is there again (Ruby can split it for a new Wallet Backup)
		ruby.Logout();
		check("unlock with the new PIN", ruby.AuthUser(Network.TestNet) && oracle.LastResult == "get_pin", oracle.LastResult);
		var key = new Key();
		var split = ruby.SeedSplit(false, 2, new List<RubySeedSplitContact> { new("Me", key.PubKey, 2) });
		var shares = System.Text.Json.JsonSerializer.Deserialize<List<string>>(new EncryptionService()
			.Decrypt(split.Contacts[0].EncryptedText, key.Decrypt(split.Contacts[0].EncryptedKey)).DecryptedText)!;
		check("  the seed is stored: a new split of it gives the restored seed", Codex32.CombineSeed(shares).SequenceEqual(seed), "");

		// One wallet per Ruby: refused once there is a PIN, the wallet stays
		Refused("restore_seed refused on a Ruby with a wallet", RubyException.HwLocked, () => ruby.RestoreSeed(seed));
		check("  the wallet is still there",
			ruby.GetMasterFingerprint(Network.TestNet) == master.GetPublicKey().GetHDFingerPrint(), "");
		ruby.Logout();
		Refused("restore_seed refused on a locked Ruby", RubyException.HwLocked, () => ruby.RestoreSeed(seed));

		ruby.PinOracle = null;
		ruby.DebugCleanReset();
	}
}
