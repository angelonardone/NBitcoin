using System.Text.Json;
using DistricutedCryptographyLib;
using NBitcoin;
using NBitcoin.DataEncoders;

// Wallet Backup / TEV of a Ruby wallet (firmware seed_split): Ruby splits its stored seed with codex32 and encrypts
// each contact's shares to the contact; here every contact opens its part as DecryptJsonFor does in the KB.
internal static class SeedSplitTests
{
	// DecryptJsonFor: ECCdecrypt (NBitcoin Key.Decrypt) of the key, then EncryptionService.Decrypt of the text
	private static List<string>? Open(Key contactKey, (string EncryptedKey, string EncryptedText) part)
	{
		try
		{
			var aesKey = contactKey.Decrypt(part.EncryptedKey);
			var result = new EncryptionService().Decrypt(part.EncryptedText, aesKey);
			return result.Success ? JsonSerializer.Deserialize<List<string>>(result.DecryptedText) : null;
		}
		catch (ArgumentException)
		{
			return null;
		}
	}

	private static byte[]? Combine(IEnumerable<string> shares)
	{
		try
		{
			return Codex32.CombineSeed(shares.ToList());
		}
		catch (Exception e) when (e is ArgumentException or FormatException)
		{
			return null;
		}
	}

	public static void Run(RubyClient ruby, string mnemonic, Action<string, bool, string> check)
	{
		Console.WriteLine("== seed split (Wallet Backup / TEV)");
		var seed = new Mnemonic(mnemonic).DeriveSeed();
		var keys = new[] { new Key(), new Key(), new Key() };

		// Wallet Backup 3 of 5: User1 1 share, User2 2, User3 2
		var contacts = new List<RubySeedSplitContact>
		{
			new("User1", keys[0].PubKey, 1),
			new("Usér2 with a long name of more than 32 chars", keys[1].PubKey, 2),
			new("User3", keys[2].PubKey, 2),
		};
		var split = ruby.SeedSplit(false, 3, contacts);
		check("backup: one part per contact, no masked", split.Contacts.Count == 3 && split.Masked == null, "");
		var opened = split.Contacts.Select((part, i) => Open(keys[i], part)).ToList();
		check("backup: every contact opens its part (DecryptJsonFor format)", opened.All(o => o != null), "");
		if (opened.Any(o => o == null))
			return;
		check("backup: each contact gets its number of shares",
			opened.Select(o => o!.Count).SequenceEqual(new[] { 1, 2, 2 }), string.Join(",", opened.Select(o => o!.Count)));
		var all = opened.SelectMany(o => o!).ToList();
		check("backup: ms1 strings, threshold 3, one identifier, 5 different shares",
			all.All(s => s.StartsWith("ms13") && s.Length == 127) && all.Select(s => s.Substring(4, 4)).Distinct().Count() == 1
			&& all.Select(s => s[8]).Distinct().Count() == 5, all[0].Substring(0, 9));
		check("backup: none of them is the secret itself (index s)", all.All(s => s[8] != 's'), "");
		check("backup: User1 + User2 (3 shares) = the seed", Combine(opened[0]!.Concat(opened[1]!))?.SequenceEqual(seed) == true, "");
		check("backup: User2 + User3 (4 shares) = the seed", Combine(opened[1]!.Concat(opened[2]!))?.SequenceEqual(seed) == true, "");
		check("backup: all 5 shares = the seed", Combine(all)?.SequenceEqual(seed) == true, "");
		check("backup: User2 alone (2 shares) is not enough", Combine(opened[1]!) == null, "");
		check("backup: a contact cannot open another contact's part", Open(keys[1], split.Contacts[0]) == null, "");

		var again = ruby.SeedSplit(false, 3, contacts);
		var againShares = again.Contacts.Select((part, i) => Open(keys[i], part)!).SelectMany(o => o).ToList();
		check("backup again: other shares (new identifier and random shares), same seed",
			againShares[0].Substring(4, 4) != all[0].Substring(4, 4) && Combine(againShares)?.SequenceEqual(seed) == true, "");
		check("backup: shares of two splits do not mix", Combine(new[] { all[0], all[1], againShares[2] }) == null, "");

		// TEV 2 of 3: the pad is split, masked = seed XOR pad comes back
		var vault = ruby.SeedSplit(true, 2, contacts.Select(c => new RubySeedSplitContact(c.Name, c.PubKey, 1)).ToList());
		var vaultShares = vault.Contacts.Select((part, i) => Open(keys[i], part)).ToList();
		check("vault: masked of 64 bytes, every contact opens its share",
			vault.Masked?.Length == 64 && vaultShares.All(o => o?.Count == 1), "");
		if (vault.Masked == null || vaultShares.Any(o => o == null))
			return;
		var pad = Combine(new[] { vaultShares[0]![0], vaultShares[2]![0] });
		check("vault: two shares give the pad", pad?.Length == 64, "");
		check("vault: masked is not the seed, the pad is not the seed",
			!vault.Masked.SequenceEqual(seed) && pad != null && !pad.SequenceEqual(seed), "");
		var unmasked = JsonDocument.Parse(new Codex32Processor().UnmaskSeed(Encoders.Hex.EncodeData(pad!),
			Encoders.Hex.EncodeData(vault.Masked))).RootElement;
		check("vault: Codex32Processor.UnmaskSeed(pad, masked) = the seed",
			unmasked.GetProperty("seed").GetString() == Encoders.Hex.EncodeData(seed), "");

		// 31 shares to one contact: the reply is bigger than one message (get_extended_data)
		var big = ruby.SeedSplit(false, 9, new List<RubySeedSplitContact> { new("Everything", keys[0].PubKey, 31) });
		var bigShares = Open(keys[0], big.Contacts[0]);
		check("31 shares (reply in several messages): 31 shares, any 9 = the seed",
			bigShares?.Count == 31 && Combine(bigShares.Skip(13).Take(9))?.SequenceEqual(seed) == true,
			$"{bigShares?.Count} shares");

		// Refused parameters
		void Refused(string name, Dictionary<string, object?> prms)
		{
			try
			{
				ruby.Call("seed_split", prms, true);
				check(name, false, "accepted");
			}
			catch (RubyException e)
			{
				check(name, e.Code == RubyException.BadParameters, e.Message);
			}
		}
		Dictionary<string, object?> C(string name, byte[] pubkey, long shares) =>
			new() { ["name"] = name, ["pubkey"] = pubkey, ["shares"] = shares };
		List<object?> Two(long a, long b) => new() { C("A", keys[0].PubKey.ToBytes(), a), C("B", keys[1].PubKey.ToBytes(), b) };
		Refused("threshold 1 refused", new() { ["mode"] = "backup", ["threshold"] = 1L, ["contacts"] = Two(1, 1) });
		Refused("threshold 10 refused", new() { ["mode"] = "backup", ["threshold"] = 10L, ["contacts"] = Two(5, 5) });
		Refused("fewer shares than the threshold refused", new() { ["mode"] = "backup", ["threshold"] = 3L, ["contacts"] = Two(1, 1) });
		Refused("32 shares refused", new() { ["mode"] = "backup", ["threshold"] = 2L, ["contacts"] = Two(16, 16) });
		Refused("a contact with 0 shares refused", new() { ["mode"] = "backup", ["threshold"] = 2L, ["contacts"] = Two(2, 0) });
		Refused("unknown mode refused", new() { ["mode"] = "other", ["threshold"] = 2L, ["contacts"] = Two(1, 1) });
		Refused("two contacts with the same key refused", new()
		{
			["mode"] = "backup", ["threshold"] = 2L,
			["contacts"] = new List<object?> { C("A", keys[0].PubKey.ToBytes(), 1), C("B", keys[0].PubKey.ToBytes(), 1) },
		});
		var badKey = keys[1].PubKey.ToBytes();
		badKey[0] = 0x05;
		Refused("an invalid contact key refused", new()
		{
			["mode"] = "backup", ["threshold"] = 2L,
			["contacts"] = new List<object?> { C("A", keys[0].PubKey.ToBytes(), 1), C("B", badKey, 1) },
		});
	}
}
