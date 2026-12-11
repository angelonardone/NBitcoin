using System.Globalization;
using System.Text.Json;
using DistricutedCryptographyLib;
using NBitcoin;
using NBitcoin.RPC;

// SegWit default with Ruby (2026-12-09, DC docs/segwit-default.md + docs/ruby-segwit-handoff.md; Ruby 1.0.5):
//  - BIP84 Ruby wallets: public info, utility keys, the HSM on m/84', payments (P2WPKH, previous transactions);
//  - the Delegated P2WSH group (GroupType 35): a Ruby member (chains 2 / 3 of its BIP84 account), a Ruby owner,
//    the "segwit-delegated" registration;
//  - the Time Encrypted Vault in P2WSH (GroupType 25): Ruby owner and Ruby bounty member.
// Needs the CI emulator of Ruby 1.0.5 (auto-confirms) and the local RegTest node:
//   dotnet run -c Release --no-build -- segwit tcp:127.0.0.1:30150 [http://dc:dcregtest@127.0.0.1:18443]
internal static class SegWitTests
{
	private static JsonElement J(string json) => JsonDocument.Parse(json).RootElement;

	private static RubyClient ProcessorClient(string device)
	{
		var field = typeof(RubyProcessor).GetField("Clients",
			System.Reflection.BindingFlags.NonPublic | System.Reflection.BindingFlags.Static)!;
		return ((Dictionary<string, RubyClient>)field.GetValue(null)!)[device];
	}

	private static string Ok(JsonElement r) => r.TryGetProperty("error", out var e) ? e.GetString() ?? "" : "";

	public static void Run(string device, string mnemonic, string rpcUrl, Action<string, bool, string> check)
	{
		var net = Network.RegTest;
		var uri = new Uri(rpcUrl);
		var rpc = new RPCClient(uri.UserInfo, new Uri($"{uri.Scheme}://{uri.Host}:{uri.Port}/wallet/miner"), net);
		var processor = new RubyProcessor();
		J(processor.Status(device));
		var ruby = ProcessorClient(device);
		ruby.DebugSetMnemonic(mnemonic);
		var master = new Mnemonic(mnemonic).DeriveExtKey();
		var fingerprint = master.GetPublicKey().GetHDFingerPrint();
		var dest = rpc.GetNewAddress().ToString();
		// with a firmware built --log-cbor: what Ruby showed (change recognised, the segwit fee warning)
		var uart = new GroupTests.FirmwareLog(ruby);
		const string Unverified = "Unverified inputs";

		string Broadcast(JsonElement r, string what)
		{
			var hex = (r.TryGetProperty("txHex", out var h) ? h : r.GetProperty("hexTransaction")).GetString()!;
			var txid = rpc.SendRawTransaction(Transaction.Parse(hex, net));
			rpc.Generate(1);
			var confirmations = rpc.GetRawTransactionInfo(txid).Confirmations;
			check(what, confirmations >= 1, $"{txid} vsize {(r.TryGetProperty("vsize", out var v) ? v : r.GetProperty("virtualSize")).GetInt32()}");
			return txid.ToString();
		}

		(string txid, int vout, string hex) Pay(string address, decimal btc)
		{
			var a = BitcoinAddress.Create(address, net);
			var txid = rpc.SendToAddress(a, Money.Coins(btc));
			var tx = rpc.GetRawTransaction(txid);
			return (txid.ToString(), tx.Outputs.FindIndex(o => o.ScriptPubKey == a.ScriptPubKey), tx.ToHex());
		}

		// ------------------------------------------------------------ 1. BIP84 public info and utility keys
		Console.WriteLine("== BIP84 Ruby wallet: keys");
		{
			var info = J(processor.GetPublicInfo(device, "RegTest", "BIP84"));
			var soft = master.Derive(new KeyPath("84'/1'/0'"));
			var ext = info.GetProperty("account").GetProperty("Extended");
			check("GetPublicInfo BIP84 account = m/84'/1'/0' of the words",
				info.GetProperty("success").GetBoolean() && ext.GetProperty("NuterPublicKey").GetString() == soft.Neuter().ToString(net)
				&& ext.GetProperty("keyPath").GetString() == "m/84'/1'/0'", Ok(info));
			check("GetPublicInfo BIP84 bip48 = m/48'/1'/0'/2'",
				info.GetProperty("bip48").GetProperty("Extended").GetProperty("NuterPublicKey").GetString()
				== master.Derive(new KeyPath("48'/1'/0'/2'")).Neuter().ToString(net), "");

			var keys84 = J(processor.GetUtilityKeys(device, "RegTest", "BIP84"));
			var soft84 = RubyUtilityKeys.FromMnemonic(mnemonic, net, 84);
			var names = new[] { "login", "chat", "groups", "jsonFiles", "fileEncryption", "hsm" };
			check("GetUtilityKeys BIP84 = software keys of m/84'", keys84.GetProperty("success").GetBoolean()
				&& names.Select((n, i) => keys84.GetProperty(n).GetString() == soft84.ExtendedPrivateKeys[i]).All(x => x), Ok(keys84));
			var keys86 = J(processor.GetUtilityKeys(device, "RegTest", "BIP86"));
			var soft86 = RubyUtilityKeys.FromMnemonic(mnemonic, net, 86);
			check("GetUtilityKeys BIP86 unchanged = software keys of m/86'", keys86.GetProperty("success").GetBoolean()
				&& names.Select((n, i) => keys86.GetProperty(n).GetString() == soft86.ExtendedPrivateKeys[i]).All(x => x)
				&& keys86.GetProperty("login").GetString() != keys84.GetProperty("login").GetString(), Ok(keys86));
			var old = J(processor.GetUtilityKeys(device, "RegTest"));
			check("GetUtilityKeys without a type = BIP86 (older KB)", old.GetProperty("login").GetString() == soft86.Login, Ok(old));
			var bad = J(processor.GetUtilityKeys(device, "RegTest", "BIP44"));
			check("GetUtilityKeys BIP44 refused", !bad.GetProperty("success").GetBoolean(), Ok(bad));
			try
			{
				ruby.Call("get_utility_keys", new Dictionary<string, object?> { ["network"] = "testnet", ["pubkey"] = new Key().PubKey.ToBytes(), ["purpose"] = 49L });
				check("get_utility_keys purpose 49 refused by Ruby", false, "answered");
			}
			catch (RubyException e)
			{
				check("get_utility_keys purpose 49 refused by Ruby", e.Message.Contains("84 or 86"), e.Message);
			}
		}

		// ------------------------------------------------------------ 2. the HSM of the BIP84 account
		Console.WriteLine("== BIP84 Ruby wallet: HSM on m/84'");
		{
			var g84 = J(processor.HsmGenerations(device, 7000, "BIP84"));
			var g86 = J(processor.HsmGenerations(device, 7000, "BIP86"));
			check("HSM generations BIP84", g84.GetProperty("success").GetBoolean() && g84.GetProperty("current").GetInt32() >= 1, Ok(g84));
			var gen = g84.GetProperty("current").GetInt32();
			var pub84 = J(processor.HsmGetPubKey(device, "RegTest", 5, 0, "BIP84"));
			var pub86 = J(processor.HsmGetPubKey(device, "RegTest", 5, 0, "BIP86"));
			var expected = master.Derive(new KeyPath($"84'/1'/0'/7000'/{gen}'/5'")).PrivateKey.PubKey.ToHex();
			check("HSM pubkey BIP84 = m/84'/1'/0'/7000'/gen'/5'", pub84.GetProperty("pubkey").GetString() == expected, Ok(pub84));
			check("HSM pubkey BIP84 != BIP86", pub84.GetProperty("pubkey").GetString() != pub86.GetProperty("pubkey").GetString(), "");
			var rotated = J(processor.HsmRotate(device, 7000, "BIP84"));
			var g86After = J(processor.HsmGenerations(device, 7000, "BIP86"));
			check("HSM rotate BIP84 leaves the BIP86 generations alone",
				rotated.GetProperty("success").GetBoolean() && rotated.GetProperty("current").GetInt32() == gen + 1
				&& g86After.GetProperty("current").GetInt32() == g86.GetProperty("current").GetInt32(), Ok(rotated));
			foreach (var path in new[] { "84'/1'/0'/7000'", "86'/1'/0'/7000'" })
			{
				try
				{
					ruby.GetXpub(net, new KeyPath(path));
					check($"get_xpub m/{path} refused (HSM on Ruby)", false, "answered");
				}
				catch (RubyException e)
				{
					check($"get_xpub m/{path} refused (HSM on Ruby)", true, e.Message);
				}
			}
		}

		// ------------------------------------------------------------ 3. a BIP84 payment
		Console.WriteLine("== BIP84 Ruby wallet: payment");
		{
			var account = master.Derive(new KeyPath("84'/1'/0'")).Neuter();
			var coins = new[] { (0u, 7u, 0.3m), (1u, 3u, 0.2m) }.Select(c =>
			{
				var (txid, vout, hex) = Pay(account.Derive(c.Item1).Derive(c.Item2).PubKey.GetAddress(ScriptPubKeyType.Segwit, net).ToString(), c.Item3);
				return new { TxHex = hex, Vout = vout, Chain = (int)c.Item1, Index = (int)c.Item2 };
			}).ToList();
			rpc.Generate(1);
			var ws = new WalletSpend();
			var change = account.Derive(1).Derive(8).PubKey.GetAddress(ScriptPubKeyType.Segwit, net).ToString();
			var plan = J(ws.PlanPayment(JsonSerializer.Serialize(new
			{
				Network = "RegTest", Inputs = coins, Recipients = new[] { new { Address = dest, AmountBtc = 0.35m } },
				ChangeAddress = change, ChangeChain = 1, ChangeIndex = 8, FeeRateSatVb = 2m
			})));
			check("plan BIP84 (2 coins + change)", plan.GetProperty("success").GetBoolean(), Ok(plan));
			if (plan.GetProperty("success").GetBoolean())
			{
				uart.Mark();
				var signed = J(ws.SignWithRuby(device, plan.GetProperty("plan").GetString()!, "BIP84"));
				check("SignWithRuby BIP84", signed.GetProperty("success").GetBoolean(), Ok(signed));
				uart.Check(check, "BIP84: the change recognised (not shown)", "singlesig change path/script validated", true);
				uart.Check(check, "BIP84 with the previous transactions: no fee warning", Unverified, false);
				if (signed.GetProperty("success").GetBoolean())
					Broadcast(signed, "BIP84 payment accepted by the node and mined");
				var wrong = J(ws.SignWithRuby(device, plan.GetProperty("plan").GetString()!, "BIP86"));
				check("the same coins as BIP86 refused before Ruby", !wrong.GetProperty("success").GetBoolean() && Ok(wrong).Contains("not of this Ruby wallet"), Ok(wrong));
			}
		}

		// ------------------------------------------------------------ 4. Delegated P2WSH (GroupType 35)
		Console.WriteLine("== Delegated P2WSH (35) with Ruby");
		{
			string X(ExtPubKey k) => k.ToString(net);
			var ruby84 = ExtPubKey.Parse(ruby.GetXpub(net, new KeyPath("84'/1'/0'")), net);
			var ruby86 = ExtPubKey.Parse(ruby.GetXpub(net, new KeyPath("86'/1'/0'")), net);
			var o = new ExtKey().Derive(new KeyPath("84'/1'/0'"));
			var m1 = new ExtKey().Derive(new KeyPath("84'/1'/0'"));
			var m2 = new ExtKey().Derive(new KeyPath("84'/1'/0'"));
			ContactItem Member(string name, ExtPubKey account) => new ContactItem
			{ ContactUserName = name, ExtPubKeyMultiSigReceiving = X(account.Derive(2)), ExtPubKeyMultiSigChange = X(account.Derive(3)) };
			GroupSDT Group(string name, ExtPubKey owner, params ContactItem[] members) => new GroupSDT
			{
				GroupId = Guid.NewGuid(), GroupType = 35, GroupName = name, AmIGroupOwner = true, IsActive = true, MinimumShares = 2,
				ExtPubKeyMultiSigReceiving = X(owner.Derive(2)), ExtPubKeyMultiSigChange = X(owner.Derive(3)),
				Contact = members.ToList()
			};
			var dp = new DelegatedProcessor();
			(List<object> utxos, string prevTxs) Fund()
			{
				var utxos = new List<object>();
				var hexes = new List<string>();
				foreach (var (seq, isChange, btc) in new[] { (0, false, 0.6m), (1, true, 0.4m) })
				{
					var addr = J(dp.CreateAddress(seq, isChange, "RegTest")).GetProperty("address").GetString()!;
					var (txid, vout, hex) = Pay(addr, btc);
					utxos.Add(new { TxId = txid, Vout = vout, AmountBtc = btc.ToString(CultureInfo.InvariantCulture), Sequence = seq, IsChange = isChange, Address = addr });
					hexes.Add(hex);
				}
				rpc.Generate(1);
				return (utxos, JsonSerializer.Serialize(hexes));
			}

			// 4a. Ruby (BIP84) is a member, software M1 starts (+50 %), Ruby signs last and chooses +50 %
			{
				check("FromSDT 35 (Ruby member)", dp.FromSDT(Group("SegDel-mem", o.Neuter(), Member("M1", m1.Neuter()), Member("Ruby", ruby84), Member("M2", m2.Neuter()))), "");
				var (utxos, prevTxs) = Fund();
				var change = J(dp.CreateAddress(2, true, "RegTest")).GetProperty("address").GetString()!;
				var built = J(dp.BuildSpend(JsonSerializer.Serialize(utxos), dest, "0.7", change, "0.0001", "50", false, "RegTest"));
				check("build 35", built.GetProperty("success").GetBoolean(), Ok(built));
				var s1 = J(dp.SignSpend(built.GetProperty("bundle").GetString()!, m1.Derive(2).ToString(net), m1.Derive(3).ToString(net), -1, "RegTest"));
				check("M1 signs the 2 levels", s1.GetProperty("success").GetBoolean(), Ok(s1));
				var before = ruby.GetRegisteredGroups().Keys.Count(k => k.StartsWith("dw"));
				uart.Mark();
				var s2 = J(dp.SignSpendWithRubyTx(s1.GetProperty("bundle").GetString()!, device, X(ruby84.Derive(2)), X(ruby84.Derive(3)), 50, "RegTest", prevTxs));
				check("Ruby member signs last, +50 % (with the previous transactions)", s2.GetProperty("success").GetBoolean() && s2.GetProperty("complete").GetBoolean(), Ok(s2));
				uart.Check(check, "35 member: the group's change recognised", "group change address validated", true);
				uart.Check(check, "35 member with the previous transactions: no fee warning", Unverified, false);
				check("the group is registered on Ruby (segwit-delegated)", ruby.GetRegisteredGroups().Keys.Count(k => k.StartsWith("dw")) == before + 1, "");
				if (s2.GetProperty("success").GetBoolean())
					Broadcast(s2, "35 members (M1 + Ruby) accepted by the node and mined");
			}

			// 4b. Ruby starts (2 levels on one screen: the registered group's change is recognised), M2 signs last
			{
				dp.FromSDT(Group("SegDel-mem", o.Neuter(), Member("M1", m1.Neuter()), Member("Ruby", ruby84), Member("M2", m2.Neuter())));
				var (utxos, prevTxs) = Fund();
				var change = J(dp.CreateAddress(2, true, "RegTest")).GetProperty("address").GetString()!;
				var built = J(dp.BuildSpend(JsonSerializer.Serialize(utxos), dest, "0.7", change, "0.0001", "50", false, "RegTest"));
				uart.Mark();
				var s1 = J(dp.SignSpendWithRubyTx(built.GetProperty("bundle").GetString()!, device, X(ruby84.Derive(2)), X(ruby84.Derive(3)), -1, "RegTest", prevTxs));
				check("Ruby member starts: signs the 2 levels", s1.GetProperty("success").GetBoolean() && s1.GetProperty("signatures").GetInt32() == 1, Ok(s1));
				uart.Check(check, "35 member first: the 2 fee levels on one screen", "fee option 1", true);
				var s2 = J(dp.SignSpend(s1.GetProperty("bundle").GetString()!, m2.Derive(2).ToString(net), m2.Derive(3).ToString(net), 50, "RegTest"));
				check("M2 signs last", s2.GetProperty("success").GetBoolean() && s2.GetProperty("complete").GetBoolean(), Ok(s2));
				if (s2.GetProperty("success").GetBoolean())
					Broadcast(s2, "35 members (Ruby + M2) accepted by the node and mined");
				// without the previous transactions (an older KB): still signed (Ruby warns on its screen)
				var (utxos2, _) = Fund();
				var built2 = J(dp.BuildSpend(JsonSerializer.Serialize(utxos2), dest, "0.5", change, "0.0001", "", false, "RegTest"));
				uart.Mark();
				var s3 = J(dp.SignSpendWithRuby(built2.GetProperty("bundle").GetString()!, device, X(ruby84.Derive(2)), X(ruby84.Derive(3)), -1, "RegTest"));
				check("Ruby member signs without the previous transactions (fee warning on Ruby)", s3.GetProperty("success").GetBoolean(), Ok(s3));
				uart.Check(check, "without the previous transactions: 'Fee may be higher than shown' asked", Unverified, true);
			}

			// 4c. the owner is the Ruby (BIP84 chains) and spends alone
			{
				dp.FromSDT(Group("SegDel-own", ruby84, Member("M1", m1.Neuter()), Member("M2", m2.Neuter())));
				var (utxos, prevTxs) = Fund();
				var change = J(dp.CreateAddress(2, true, "RegTest")).GetProperty("address").GetString()!;
				uart.Mark();
				var r = J(dp.OwnerSpendWithRubyTx(JsonSerializer.Serialize(utxos), dest, "0.7", change, "0.0001", false, device, X(ruby84.Derive(2)), X(ruby84.Derive(3)), "RegTest", prevTxs));
				check("Ruby owner spends alone (35)", r.GetProperty("success").GetBoolean(), Ok(r));
				uart.Check(check, "35 owner: the group's change recognised", "group change address validated", true);
				if (r.GetProperty("success").GetBoolean())
					Broadcast(r, "35 owner (Ruby) accepted by the node and mined");
				var notOwner = J(dp.OwnerSpendWithRubyTx(JsonSerializer.Serialize(utxos), dest, "0.7", change, "0.0001", false, device, X(m1.Derive(2).Neuter()), X(m1.Derive(3).Neuter()), "RegTest", prevTxs));
				check("a member's keys can not spend as owner", !notOwner.GetProperty("success").GetBoolean(), Ok(notOwner));
			}

			// 4d. a BIP86 Ruby wallet in a 35 group (its chains 2 / 3 of m/86'): owner alone
			{
				dp.FromSDT(Group("SegDel-86", ruby86, Member("M1", m1.Neuter()), Member("M2", m2.Neuter())));
				var (utxos, prevTxs) = Fund();
				var r = J(dp.OwnerSpendWithRubyTx(JsonSerializer.Serialize(utxos), dest, "0", "", "0.0001", true, device, X(ruby86.Derive(2)), X(ruby86.Derive(3)), "RegTest", prevTxs));
				check("Ruby BIP86 owner of a 35 group sends everything", r.GetProperty("success").GetBoolean(), Ok(r));
				if (r.GetProperty("success").GetBoolean())
					Broadcast(r, "35 owner (Ruby m/86') accepted by the node and mined");
			}

			// 4e. registration alone, then identical again
			{
				dp.FromSDT(Group("SegDel-reg", o.Neuter(), Member("Ruby", ruby84), Member("M1", m1.Neuter())));
				var r1 = J(dp.RegisterGroupWithRuby(device, X(ruby84.Derive(2)), X(ruby84.Derive(3)), "RegTest"));
				var r2 = J(dp.RegisterGroupWithRuby(device, X(ruby84.Derive(2)), X(ruby84.Derive(3)), "RegTest"));
				check("RegisterGroupWithRuby 35", r1.GetProperty("success").GetBoolean() && r1.GetProperty("status").GetString() == "registered"
					&& r2.GetProperty("status").GetString() == "already registered", Ok(r1));
				var name = LegacyMultiSig.SegWitRubyGroupRecord(Group("SegDel-reg", o.Neuter(), Member("Ruby", ruby84), Member("M1", m1.Neuter())), net).name;
				var addressOnRuby = ruby.GetGroupAddress(net, name, false, 3);
				var addressHere = J(dp.CreateAddress(3, false, "RegTest")).GetProperty("address").GetString();
				check("Ruby calculates the group address 3 as the library", addressOnRuby == addressHere, $"{addressOnRuby} / {addressHere}");
				var changeOnRuby = ruby.GetGroupAddress(net, name, true, 0);
				var changeHere = J(dp.CreateAddress(0, true, "RegTest")).GetProperty("address").GetString();
				check("Ruby calculates the group change 0 as the library", changeOnRuby == changeHere, $"{changeOnRuby} / {changeHere}");
				// 14 members, k = 9: the largest group Ruby can sign (witness script 41 + 34 x 14 = 517 bytes <= 520)
				var many = Enumerable.Range(0, 13).Select(i => Member("M" + i, new ExtKey().Derive(new KeyPath("84'/1'/0'")).Neuter())).Append(Member("Ruby", ruby84)).ToArray();
				var big = Group("SegDel-14", o.Neuter(), many);
				big.MinimumShares = 9;
				dp.FromSDT(big);
				var r3 = J(dp.RegisterGroupWithRuby(device, X(ruby84.Derive(2)), X(ruby84.Derive(3)), "RegTest"));
				var bigName = LegacyMultiSig.SegWitRubyGroupRecord(big, net).name;
				check("14 members, k 9 registered", r3.GetProperty("success").GetBoolean()
					&& ruby.GetGroupAddress(net, bigName, false, 1) == J(dp.CreateAddress(1, false, "RegTest")).GetProperty("address").GetString(), Ok(r3));
				// ruby-1.0.6 (R2): 15 and 16 members are refused at registration (scripts of 551 / 585 bytes: Ruby could not sign them)
				foreach (var members in new[] { 15, 16 })
				{
					var tooMany = Enumerable.Range(0, members - 1).Select(i => Member("M" + i, new ExtKey().Derive(new KeyPath("84'/1'/0'")).Neuter())).Append(Member("Ruby", ruby84)).ToArray();
					var huge = Group($"SegDel-{members}", o.Neuter(), tooMany);
					huge.MinimumShares = 9;
					dp.FromSDT(huge);
					var r4 = J(dp.RegisterGroupWithRuby(device, X(ruby84.Derive(2)), X(ruby84.Derive(3)), "RegTest"));
					var err = r4.TryGetProperty("error", out var e) ? e.GetString() ?? "" : "";
					check($"{members} members refused at registration (at most 14)", !r4.GetProperty("success").GetBoolean() && err.Contains("at most 14"), Ok(r4));
				}
				check("Ruby still answers after the refusals", ruby.GetVersionInfo().ContainsKey("JADE_VERSION"), "");
			}
		}

		// ------------------------------------------------------------ 5. Time Encrypted Vault P2WSH (GroupType 25)
		Console.WriteLine("== Time Encrypted Vault P2WSH (25) with Ruby");
		{
			var tv = new TimeVaultProcessor();
			var ruby84 = ExtPubKey.Parse(ruby.GetXpub(net, new KeyPath("84'/1'/0'")), net);
			var date = 1700000000L; // in the past: a member can spend
			object Input(string ownerHex, List<string> members, byte[] secret, int seq, (string txid, int vout, string hex) coin) => new
			{
				TxHex = coin.hex, Vout = coin.vout, OwnerPubKey = ownerHex, MemberPubKeys = members, UnixTime = date + seq,
				Secret = Convert.ToBase64String(secret), Sequence = seq
			};

			// owner = Ruby (chain 4 of m/84'), two addresses
			{
				var inputs = new List<object>();
				foreach (var seq in new[] { 0, 1 })
				{
					var owner = ruby84.Derive(4).Derive((uint)seq).PubKey.ToHex();
					var members = new List<string> { new Key().PubKey.ToHex(), new Key().PubKey.ToHex() };
					var secret = RandomUtils.GetBytes(32);
					var a = J(tv.CreateAddress(owner, JsonSerializer.Serialize(members), date + seq, Convert.ToBase64String(secret), "RegTest"));
					inputs.Add(Input(owner, members, secret, seq, Pay(a.GetProperty("address").GetString()!, 0.2m)));
				}
				rpc.Generate(1);
				var r = J(tv.BuildSpendWithRuby(device, JsonSerializer.Serialize(inputs), dest, "0.0001", true, "RegTest"));
				check("TEV 25: Ruby owner moves 2 coins", r.GetProperty("success").GetBoolean(), Ok(r));
				if (r.GetProperty("success").GetBoolean())
					Broadcast(r, "TEV 25 owner (Ruby) accepted by the node and mined");
			}

			// member = Ruby, after the dates: reveals each KEY
			{
				var inputs = new List<object>();
				var secrets = new List<byte[]>();
				foreach (var seq in new[] { 3, 4 })
				{
					var owner = new Key().PubKey.ToHex();
					var members = new List<string> { new Key().PubKey.ToHex(), ruby84.Derive(4).Derive((uint)seq).PubKey.ToHex() };
					var secret = RandomUtils.GetBytes(32);
					secrets.Add(secret);
					var a = J(tv.CreateAddress(owner, JsonSerializer.Serialize(members), date + seq, Convert.ToBase64String(secret), "RegTest"));
					inputs.Add(Input(owner, members, secret, seq, Pay(a.GetProperty("address").GetString()!, 0.2m)));
				}
				rpc.Generate(1);
				uart.Mark();
				var r = J(tv.BuildSpendWithRuby(device, JsonSerializer.Serialize(inputs), dest, "0.0001", false, "RegTest"));
				check("TEV 25: Ruby bounty member collects 2 coins", r.GetProperty("success").GetBoolean(), Ok(r));
				uart.Check(check, "TEV 25 with the previous transactions: no fee warning", Unverified, false);
				if (r.GetProperty("success").GetBoolean())
				{
					Broadcast(r, "TEV 25 member (Ruby) accepted by the node and mined");
					var tx = Transaction.Parse(r.GetProperty("txHex").GetString()!, net);
					check("the KEY is witness item 2 of 5", tx.Inputs[0].WitScript.PushCount == 5
						&& tx.Inputs[0].WitScript[2].SequenceEqual(secrets[0]) && tx.Inputs[1].WitScript[2].SequenceEqual(secrets[1]), "");
				}
				var asOwner = J(tv.BuildSpendWithRuby(device, JsonSerializer.Serialize(inputs), dest, "0.0001", true, "RegTest"));
				check("TEV 25: Ruby is not the owner there", !asOwner.GetProperty("success").GetBoolean() && Ok(asOwner).Contains("owner"), Ok(asOwner));
			}
		}
	}
}
