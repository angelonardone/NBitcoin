using System;
using System.Collections.Generic;
using System.Linq;
using System.Text;
using System.Text.Json;
using NBitcoin;
using NBitcoin.Crypto;
using NBitcoin.DataEncoders;
using NBitcoin.RPC;
using NBitcoin.Tests;
using DistricutedCryptographyLib;

// Checks of WalletSpend, the builder of the personal wallet payments (roadmap §13, 2026-11-23), driven through its
// External Object methods exactly as GeneXus uses them (JSON in, JSON out).
//
//   dotnet run -- walletspend            offline checks (no node)
//   dotnet run -- walletspend-node       on an isolated regtest node, Bitcoin Core 25 (no full-RBF: the replacement
//                                        is accepted only because the payment signals BIP125)
//   dotnet run -- walletspend-node30     the same on Bitcoin Core 30.2 (the version of our regtest)
static class WalletSpendSpike
{
	static readonly Network Net = Network.RegTest;
	static int _failures;
	static readonly WalletSpend Ws = new WalletSpend();

	// The four kinds of coins a personal wallet spends: BIP44, BIP49, BIP84, BIP86 (brain / WIF wallets are P2PKH).
	static readonly (string name, ScriptPubKeyType type)[] Kinds =
	{
		("P2PKH (BIP44)", ScriptPubKeyType.Legacy),
		("P2SH-P2WPKH (BIP49)", ScriptPubKeyType.SegwitP2SH),
		("P2WPKH (BIP84)", ScriptPubKeyType.Segwit),
		("P2TR (BIP86)", ScriptPubKeyType.TaprootBIP86),
	};

	static Key KeyOf(string label) => new Key(Hashes.SHA256(Encoding.UTF8.GetBytes("walletspend-spike-" + label)));
	static string Addr(Key k, ScriptPubKeyType t) => k.PubKey.GetAddress(t, Net).ToString();

	static JsonElement J(string json) => JsonDocument.Parse(json).RootElement;
	static bool Ok(JsonElement e) => e.GetProperty("success").GetBoolean();
	static string S(JsonElement e, string name) => e.GetProperty(name).GetString() ?? "";
	static decimal D(JsonElement e, string name) => e.GetProperty(name).GetDecimal();

	static void Check(bool condition, string what)
	{
		Console.WriteLine((condition ? "  ok   " : "  FAIL ") + what);
		if (!condition) _failures++;
	}

	static JsonElement Must(string json, string what)
	{
		var e = J(json);
		if (!Ok(e))
		{
			Console.WriteLine("  FAIL " + what + ": " + S(e, "error"));
			_failures++;
			throw new Exception(what + ": " + S(e, "error"));
		}
		return e;
	}

	static string Refused(string json, string what, string expected)
	{
		var e = J(json);
		var ok = !Ok(e) && S(e, "error").Contains(expected, StringComparison.OrdinalIgnoreCase);
		Check(ok, what + (Ok(e) ? " (it was accepted)" : ": \"" + S(e, "error") + "\""));
		return Ok(e) ? "" : S(e, "error");
	}

	// A funding transaction (not on any chain) that pays `amounts` to the address of `key`.
	static (Transaction tx, List<object> inputs) FakeFunding(Key key, ScriptPubKeyType type, params decimal[] amounts)
	{
		var tx = Net.CreateTransaction();
		tx.Inputs.Add(new TxIn(new OutPoint(RandomUtils.GetUInt256(), 0)));
		foreach (var a in amounts)
			tx.Outputs.Add(new TxOut(Money.Coins(a), key.PubKey.GetScriptPubKey(type)));
		var inputs = new List<object>();
		for (int i = 0; i < amounts.Length; i++)
			inputs.Add(new { TxHex = tx.ToHex(), Vout = i, Chain = 0, Index = 0 });
		return (tx, inputs);
	}

	static string Keys(params Key[] keys) => JsonSerializer.Serialize(keys.Select(k => k.ToHex()).ToList());

	public static int Run(string[] args)
	{
		try
		{
			if (args[0] == "walletspend-node")
				NodeRun(NodeDownloadData.Bitcoin.v25_0, "walletSpend25Test");
			else if (args[0] == "walletspend-node30")
				NodeRun(NodeDownloadData.Bitcoin.v30_2, "walletSpend30Test");
			else
				Offline();
		}
		catch (Exception e)
		{
			Console.WriteLine("EXCEPTION: " + e);
			_failures++;
		}
		Console.WriteLine(_failures == 0 ? "PASS" : $"FAIL ({_failures})");
		return _failures == 0 ? 0 : 1;
	}

	// ------------------------------------------------------------------ offline

	static void Offline()
	{
		var payee1 = new Key().PubKey.GetAddress(ScriptPubKeyType.Segwit, Net).ToString();
		var payee2 = new Key().PubKey.GetAddress(ScriptPubKeyType.TaprootBIP86, Net).ToString();

		foreach (var (name, type) in Kinds)
		{
			Console.WriteLine($"== {name}: two payments + OP_RETURN + change, 7 sat/vB ==");
			var key = KeyOf(name);
			var (_, inputs) = FakeFunding(key, type, 0.4m, 0.25m);
			var req = JsonSerializer.Serialize(new
			{
				Network = "RegTest",
				Inputs = inputs,
				Recipients = new[] { new { Address = payee1, AmountBtc = 0.3m }, new { Address = payee2, AmountBtc = 0.1m } },
				OpReturnText = "DistributedCryptography proof 2026-11-23",
				ChangeAddress = Addr(key, type),
				ChangeChain = 1,
				ChangeIndex = 7,
				FeeRateSatVb = 7m,
				LockTime = 1234
			});
			var plan = Must(Ws.PlanPayment(req), "PlanPayment");
			var signed = Must(Ws.SignWithKeys(S(plan, "plan"), Keys(key)), "SignWithKeys");
			var tx = Transaction.Parse(S(signed, "hexTransaction"), Net);
			Check(tx.Version == 2, "version 2");
			Check(tx.Inputs.Count == 2 && tx.Inputs.All(i => i.Sequence.Value == 0xFFFFFFFD), "every input signals BIP125 (0xFFFFFFFD)");
			Check(tx.RBF, "NBitcoin sees it as replaceable");
			Check(tx.LockTime.Value == 1234, "nLockTime = the tip given (anti fee sniping)");
			Check(tx.Outputs.Count == 4, "4 outputs (2 payments, OP_RETURN, change)");
			Check(tx.Outputs.Any(o => o.ScriptPubKey == BitcoinAddress.Create(payee1, Net).ScriptPubKey && o.Value == Money.Coins(0.3m)), "payment 1");
			Check(tx.Outputs.Any(o => o.ScriptPubKey == BitcoinAddress.Create(payee2, Net).ScriptPubKey && o.Value == Money.Coins(0.1m)), "payment 2");
			var opr = tx.Outputs.FirstOrDefault(o => o.ScriptPubKey.IsUnspendable);
			Check(opr != null && opr.Value == Money.Zero, "OP_RETURN output of 0");
			var outs = plan.GetProperty("outputs").EnumerateArray().ToList();
			Check(outs.Any(o => S(o, "kind") == "opreturn" && S(o, "text") == "DistributedCryptography proof 2026-11-23"), "the plan shows the OP_RETURN text");
			var changeN = plan.GetProperty("changeOutput").GetInt32();
			Check(changeN >= 0 && tx.Outputs[changeN].ScriptPubKey == key.PubKey.GetScriptPubKey(type), "changeOutput points at the change");
			var est = plan.GetProperty("virtualSize").GetInt32();
			var real = signed.GetProperty("virtualSize").GetInt32();
			Check(est >= real && est - real <= 3, $"estimated vsize {est} >= real {real} (at most 3 vB more)");
			Check(D(signed, "feeRateSatVb") >= 7m, $"fee rate {D(signed, "feeRateSatVb")} >= 7 sat/vB");
			Check(D(signed, "feeBtc") == Money.Satoshis((long)Math.Ceiling(7m * est)).ToDecimal(MoneyUnit.BTC), "fee = ceil(rate x estimated vsize)");
		}

		Console.WriteLine("== send everything, absolute fee ==");
		{
			var key = KeyOf("all");
			var (_, inputs) = FakeFunding(key, ScriptPubKeyType.Segwit, 0.01m, 0.02m);
			var plan = Must(Ws.PlanPayment(JsonSerializer.Serialize(new
			{
				Network = "RegTest", Inputs = inputs, SendAll = true,
				Recipients = new[] { new { Address = payee1, AmountBtc = 0m } }, FeeBtc = 0.00001m
			})), "PlanPayment send all");
			var signed = Must(Ws.SignWithKeys(S(plan, "plan"), Keys(key)), "SignWithKeys");
			var tx = Transaction.Parse(S(signed, "hexTransaction"), Net);
			Check(tx.Outputs.Count == 1 && tx.Outputs[0].Value == Money.Coins(0.02999m), "one output: everything minus the fee");
			Check(plan.GetProperty("changeOutput").GetInt32() == -1, "no change");
			Check(tx.LockTime == LockTime.Zero, "no tip given: nLockTime 0");
		}

		Console.WriteLine("== a change below the dust limit goes to the fee ==");
		{
			var key = KeyOf("dust");
			var (_, inputs) = FakeFunding(key, ScriptPubKeyType.TaprootBIP86, 0.001m);
			var plan = Must(Ws.PlanPayment(JsonSerializer.Serialize(new
			{
				Network = "RegTest", Inputs = inputs, Recipients = new[] { new { Address = payee1, AmountBtc = 0.000988m } },
				ChangeAddress = Addr(key, ScriptPubKeyType.TaprootBIP86), FeeBtc = 0.00001m
			})), "PlanPayment");
			Check(plan.GetProperty("changeOutput").GetInt32() == -1, "no change output");
			Check(D(plan, "feeBtc") == 0.000012m, $"fee {D(plan, "feeBtc")} = 0.00001 + the 200 sat left");
		}

		Console.WriteLine("== refusals ==");
		{
			var key = KeyOf("refuse");
			var (_, inputs) = FakeFunding(key, ScriptPubKeyType.Segwit, 0.001m);
			string Req(object extra) => JsonSerializer.Serialize(extra);
			Refused(Ws.PlanPayment(Req(new { Network = "RegTest", Inputs = inputs, Recipients = new[] { new { Address = payee1, AmountBtc = 0.01m } }, ChangeAddress = payee1, FeeBtc = 0.00001m })),
				"more than the coins", "Not enough coins");
			Refused(Ws.PlanPayment(Req(new { Network = "RegTest", Inputs = inputs, Recipients = new[] { new { Address = payee1, AmountBtc = 0.0000001m } }, ChangeAddress = payee1, FeeBtc = 0.00001m })),
				"a dust payment", "dust");
			Refused(Ws.PlanPayment(Req(new { Network = "RegTest", Inputs = inputs, Recipients = new[] { new { Address = payee1, AmountBtc = 0.0001m } }, ChangeAddress = payee1, FeeBtc = 0.00001m, OpReturnText = new string('x', 81) })),
				"an OP_RETURN of 81 bytes", "at most 80");
			Refused(Ws.PlanPayment(Req(new { Network = "RegTest", Inputs = inputs, SendAll = true, Recipients = new[] { new { Address = payee1, AmountBtc = 0m }, new { Address = payee2, AmountBtc = 0m } }, FeeBtc = 0.00001m })),
				"send everything to two addresses", "one address");
			Refused(Ws.PlanPayment(Req(new { Network = "MainNet", Inputs = inputs, Recipients = new[] { new { Address = payee1, AmountBtc = 0.0001m } }, ChangeAddress = payee1, FeeBtc = 0.00001m })),
				"a regtest address on MainNet", "");
			var plan = Must(Ws.PlanPayment(Req(new { Network = "RegTest", Inputs = inputs, Recipients = new[] { new { Address = payee1, AmountBtc = 0.0001m } }, ChangeAddress = Addr(key, ScriptPubKeyType.Segwit), FeeBtc = 0.00001m })), "plan");
			Refused(Ws.SignWithKeys(S(plan, "plan"), Keys(new Key())), "signed with a key that is not the coin's", "");
			// a plan whose outputs were changed after planning
			var p = JsonSerializer.Deserialize<WalletSpend.Plan>(S(plan, "plan"))!;
			var t = Transaction.Parse(p.TxHex, Net);
			t.Outputs[0].Value += Money.Satoshis(1);
			p.TxHex = t.ToHex();
			Refused(Ws.SignWithKeys(JsonSerializer.Serialize(p), Keys(key)), "a plan with one more satoshi to a payment (the fee no longer matches)", "");
		}

		Console.WriteLine("== replace: bump from the change (BIP125 rules 3, 4, 6) ==");
		{
			var key = KeyOf("bump");
			var type = ScriptPubKeyType.TaprootBIP86;
			var (_, inputs) = FakeFunding(key, type, 0.05m);
			var plan = Must(Ws.PlanPayment(JsonSerializer.Serialize(new
			{
				Network = "RegTest", Inputs = inputs, Recipients = new[] { new { Address = payee1, AmountBtc = 0.01m } },
				OpReturnText = "keep me", ChangeAddress = Addr(key, type), ChangeChain = 1, ChangeIndex = 3, FeeRateSatVb = 1m, LockTime = 100
			})), "PlanPayment 1 sat/vB");
			var original = Must(Ws.SignWithKeys(S(plan, "plan"), Keys(key)), "sign original");
			var origTx = Transaction.Parse(S(original, "hexTransaction"), Net);
			var origFee = Money.Coins(D(original, "feeBtc"));
			var changeN = plan.GetProperty("changeOutput").GetInt32();

			Refused(Ws.PlanReplacement(JsonSerializer.Serialize(new
			{
				Network = "RegTest", OriginalTxHex = origTx.ToHex(), Inputs = inputs, ChangeOutputs = new[] { changeN }, FeeRateSatVb = 1m
			})), "a replacement at the same rate", "higher");

			var rep = Must(Ws.PlanReplacement(JsonSerializer.Serialize(new
			{
				Network = "RegTest", OriginalTxHex = origTx.ToHex(), Inputs = inputs, ChangeOutputs = new[] { changeN },
				ChangeAddress = Addr(key, type), ChangeChain = 1, ChangeIndex = 3, FeeRateSatVb = 10m, LockTime = 101
			})), "PlanReplacement 10 sat/vB");
			Check(S(rep, "replacesTxId") == origTx.GetHash().ToString(), "replacesTxId = the original");
			var bumped = Must(Ws.SignWithKeys(S(rep, "plan"), Keys(key)), "sign the replacement");
			var newTx = Transaction.Parse(S(bumped, "hexTransaction"), Net);
			var newFee = Money.Coins(D(bumped, "feeBtc"));
			Check(newTx.Inputs.Select(i => i.PrevOut).SequenceEqual(origTx.Inputs.Select(i => i.PrevOut)), "same coins");
			Check(newTx.Outputs.Any(o => o.ScriptPubKey == BitcoinAddress.Create(payee1, Net).ScriptPubKey && o.Value == Money.Coins(0.01m)), "the payment is untouched");
			Check(newTx.Outputs.Any(o => o.ScriptPubKey.IsUnspendable), "the OP_RETURN is kept");
			Check(newFee - origFee >= Money.Satoshis(newTx.GetVirtualSize()), $"rule 4: +{(newFee - origFee).Satoshi} sat >= {newTx.GetVirtualSize()} vB x 1 sat/vB");
			Check(D(bumped, "feeRateSatVb") >= 10m, $"new rate {D(bumped, "feeRateSatVb")} >= 10");
			Check(S(bumped, "replacesTxId") == origTx.GetHash().ToString(), "the signed result says what it replaces");
			Check(newTx.RBF, "the replacement can be replaced again");
		}

		Console.WriteLine("== replace: the change is not enough, an extra coin is added ==");
		{
			var key = KeyOf("extra");
			var type = ScriptPubKeyType.Segwit;
			var (_, inputs) = FakeFunding(key, type, 0.0011m);
			var (_, extra) = FakeFunding(key, type, 0.002m, 0.0005m);
			var plan = Must(Ws.PlanPayment(JsonSerializer.Serialize(new
			{
				Network = "RegTest", Inputs = inputs, Recipients = new[] { new { Address = payee1, AmountBtc = 0.001m } },
				ChangeAddress = Addr(key, type), FeeRateSatVb = 1m
			})), "PlanPayment (change 0.0001 - fee)");
			var orig = Must(Ws.SignWithKeys(S(plan, "plan"), Keys(key)), "sign");
			var origTx = Transaction.Parse(S(orig, "hexTransaction"), Net);
			var rep = Must(Ws.PlanReplacement(JsonSerializer.Serialize(new
			{
				Network = "RegTest", OriginalTxHex = origTx.ToHex(), Inputs = inputs,
				ChangeOutputs = new[] { plan.GetProperty("changeOutput").GetInt32() }, ExtraInputs = extra,
				ChangeAddress = Addr(key, type), FeeRateSatVb = 200m
			})), "PlanReplacement 200 sat/vB");
			var added = rep.GetProperty("addedInputs").EnumerateArray().ToList();
			Check(added.Count == 1 && added[0].GetProperty("Vout").GetInt32() == 0, "the largest extra coin (0.002) is added");
			var bumped = Must(Ws.SignWithKeys(S(rep, "plan"), Keys(key)), "sign");
			var newTx = Transaction.Parse(S(bumped, "hexTransaction"), Net);
			Check(newTx.Inputs.Count == 2 && newTx.Inputs[0].PrevOut == origTx.Inputs[0].PrevOut, "original coin first, extra coin second");
			Check(D(bumped, "feeRateSatVb") >= 200m, $"rate {D(bumped, "feeRateSatVb")}");

			Refused(Ws.PlanReplacement(JsonSerializer.Serialize(new
			{
				Network = "RegTest", OriginalTxHex = origTx.ToHex(), Inputs = inputs,
				ChangeOutputs = new[] { plan.GetProperty("changeOutput").GetInt32() }, FeeRateSatVb = 200m
			})), "the same without extra coins", "Not enough coins");
		}

		Console.WriteLine("== replace: a payment that sent everything pays less (AllowDecreasePayment) ==");
		{
			var key = KeyOf("decrease");
			var type = ScriptPubKeyType.SegwitP2SH;
			var (_, inputs) = FakeFunding(key, type, 0.01m);
			var plan = Must(Ws.PlanPayment(JsonSerializer.Serialize(new
			{
				Network = "RegTest", Inputs = inputs, SendAll = true, Recipients = new[] { new { Address = payee1, AmountBtc = 0m } }, FeeRateSatVb = 1m
			})), "send all at 1 sat/vB");
			var orig = Must(Ws.SignWithKeys(S(plan, "plan"), Keys(key)), "sign");
			var origTx = Transaction.Parse(S(orig, "hexTransaction"), Net);
			Refused(Ws.PlanReplacement(JsonSerializer.Serialize(new
			{
				Network = "RegTest", OriginalTxHex = origTx.ToHex(), Inputs = inputs, FeeRateSatVb = 20m
			})), "without AllowDecreasePayment", "Not enough coins");
			var rep = Must(Ws.PlanReplacement(JsonSerializer.Serialize(new
			{
				Network = "RegTest", OriginalTxHex = origTx.ToHex(), Inputs = inputs, FeeRateSatVb = 20m, AllowDecreasePayment = true
			})), "with AllowDecreasePayment");
			var bumped = Must(Ws.SignWithKeys(S(rep, "plan"), Keys(key)), "sign");
			var newTx = Transaction.Parse(S(bumped, "hexTransaction"), Net);
			Check(newTx.Outputs.Count == 1 && newTx.Outputs[0].Value == origTx.Outputs[0].Value - Money.Coins(D(rep, "decreasedPaymentBtc")), "the payment is smaller by decreasedPaymentBtc");
			Check(D(bumped, "feeRateSatVb") >= 20m, $"rate {D(bumped, "feeRateSatVb")}");
		}

		Console.WriteLine("== replace: cancel (everything back to the wallet) ==");
		{
			var key = KeyOf("cancel");
			var type = ScriptPubKeyType.Legacy;
			var (_, inputs) = FakeFunding(key, type, 0.02m, 0.03m);
			var plan = Must(Ws.PlanPayment(JsonSerializer.Serialize(new
			{
				Network = "RegTest", Inputs = inputs, Recipients = new[] { new { Address = payee1, AmountBtc = 0.04m } },
				ChangeAddress = Addr(key, type), FeeRateSatVb = 2m
			})), "PlanPayment");
			var orig = Must(Ws.SignWithKeys(S(plan, "plan"), Keys(key)), "sign");
			var origTx = Transaction.Parse(S(orig, "hexTransaction"), Net);
			var back = KeyOf("cancel-back").PubKey.GetAddress(type, Net).ToString();
			var rep = Must(Ws.PlanReplacement(JsonSerializer.Serialize(new
			{
				Network = "RegTest", OriginalTxHex = origTx.ToHex(), Inputs = inputs, Cancel = true, CancelAddress = back, FeeRateSatVb = 3m
			})), "PlanReplacement cancel");
			var c = Must(Ws.SignWithKeys(S(rep, "plan"), Keys(key)), "sign");
			var cTx = Transaction.Parse(S(c, "hexTransaction"), Net);
			Check(cTx.Outputs.Count == 1 && cTx.Outputs[0].ScriptPubKey == BitcoinAddress.Create(back, Net).ScriptPubKey, "one output, to the wallet");
			var cFee = Money.Coins(D(c, "feeBtc"));
			Check(cFee - Money.Coins(D(orig, "feeBtc")) >= Money.Satoshis(cTx.GetVirtualSize()), "rule 4 holds for the cancellation");
		}

		Console.WriteLine("== Describe ==");
		{
			var key = KeyOf("describe");
			var (_, inputs) = FakeFunding(key, ScriptPubKeyType.TaprootBIP86, 0.01m);
			var plan = Must(Ws.PlanPayment(JsonSerializer.Serialize(new
			{
				Network = "RegTest", Inputs = inputs, Recipients = new[] { new { Address = payee1, AmountBtc = 0.001m } },
				OpReturnHex = "00ff10", ChangeAddress = Addr(key, ScriptPubKeyType.TaprootBIP86), FeeRateSatVb = 3m, LockTime = 500
			})), "plan");
			var signed = Must(Ws.SignWithKeys(S(plan, "plan"), Keys(key)), "sign");
			var d = Must(Ws.Describe(S(signed, "hexTransaction"), JsonSerializer.Serialize(inputs), "RegTest"), "Describe");
			Check(d.GetProperty("replaceable").GetBoolean(), "replaceable");
			Check(d.GetProperty("lockTime").GetInt64() == 500, "lockTime");
			Check(D(d, "feeBtc") == D(signed, "feeBtc"), "fee from the coins");
			var op = d.GetProperty("outputs").EnumerateArray().First(o => S(o, "kind") == "opreturn");
			Check(S(op, "hex") == "00ff10" && S(op, "text") == "", "binary OP_RETURN: hex given, no text");
		}
	}

	// ------------------------------------------------------------------ on a regtest node

	static void NodeRun(NodeDownloadData version, string folder)
	{
		Console.WriteLine($"== WalletSpend on a regtest node ({folder}) ==");
		using var nb = NodeBuilder.Create(version, Net, folder);
		var node = nb.CreateNode();
		var rpc = node.CreateRPCClient();
		nb.StartAll();
		rpc.Generate(Net.Consensus.CoinbaseMaturity + 10);
		var tip = () => (long)rpc.GetBlockCount();

		List<object> Fund(Key key, ScriptPubKeyType type, params decimal[] amounts)
		{
			var list = new List<object>();
			foreach (var a in amounts)
			{
				var dest = key.PubKey.GetAddress(type, Net);
				var txid = rpc.SendToAddress(dest, Money.Coins(a));
				var tx = rpc.GetRawTransaction(txid);
				var vout = tx.Outputs.FindIndex(o => o.ScriptPubKey == dest.ScriptPubKey && o.Value == Money.Coins(a));
				list.Add(new { TxHex = tx.ToHex(), Vout = vout, Chain = 0, Index = 0 });
			}
			return list;
		}
		bool InMempool(string txid) => rpc.GetRawMempool().Any(h => h.ToString() == txid);
		int Confirmations(string txid) => (int)rpc.GetRawTransactionInfo(uint256.Parse(txid)).Confirmations;

		var payee = rpc.GetNewAddress().ToString();
		foreach (var (name, type) in Kinds)
		{
			Console.WriteLine($"-- {name}: pay at 1 sat/vB, bump to 12, then cancel at 30 --");
			var key = KeyOf("node-" + name);
			var inputs = Fund(key, type, 0.3m, 0.2m);
			var extra = Fund(key, type, 0.1m);
			rpc.Generate(1);
			var change = Addr(key, type);

			var plan = Must(Ws.PlanPayment(JsonSerializer.Serialize(new
			{
				Network = "RegTest", Inputs = inputs,
				Recipients = new[] { new { Address = payee, AmountBtc = 0.25m }, new { Address = rpc.GetNewAddress().ToString(), AmountBtc = 0.05m } },
				OpReturnText = "DC " + name, ChangeAddress = change, FeeRateSatVb = 1m, LockTime = tip()
			})), "plan");
			var signed = Must(Ws.SignWithKeys(S(plan, "plan"), Keys(key)), "sign");
			var txid1 = rpc.SendRawTransaction(Transaction.Parse(S(signed, "hexTransaction"), Net)).ToString();
			Check(InMempool(txid1), "the node accepts the payment (2 payments + OP_RETURN + change, nLockTime = tip)");
			var entry = rpc.SendCommand("getmempoolentry", txid1).Result;
			Check(entry["bip125-replaceable"]?.ToString() == "True" || entry["bip125-replaceable"]?.ToString() == "true", "getmempoolentry: bip125-replaceable");

			var rep = Must(Ws.PlanReplacement(JsonSerializer.Serialize(new
			{
				Network = "RegTest", OriginalTxHex = S(signed, "hexTransaction"), Inputs = inputs,
				ChangeOutputs = new[] { plan.GetProperty("changeOutput").GetInt32() }, ExtraInputs = extra,
				ChangeAddress = change, FeeRateSatVb = 12m, LockTime = tip()
			})), "plan bump");
			var bumped = Must(Ws.SignWithKeys(S(rep, "plan"), Keys(key)), "sign bump");
			var txid2 = rpc.SendRawTransaction(Transaction.Parse(S(bumped, "hexTransaction"), Net)).ToString();
			Check(InMempool(txid2) && !InMempool(txid1), "the bump replaces the payment in the mempool");

			// cancel the bump (a replacement of a replacement)
			var bumpPlan = JsonSerializer.Deserialize<WalletSpend.Plan>(S(rep, "plan"))!;
			var cancel = Must(Ws.PlanReplacement(JsonSerializer.Serialize(new
			{
				Network = "RegTest", OriginalTxHex = S(bumped, "hexTransaction"), Inputs = bumpPlan.Inputs,
				Cancel = true, CancelAddress = change, FeeRateSatVb = 30m, LockTime = tip()
			})), "plan cancel");
			var cancelled = Must(Ws.SignWithKeys(S(cancel, "plan"), Keys(key)), "sign cancel");
			var txid3 = rpc.SendRawTransaction(Transaction.Parse(S(cancelled, "hexTransaction"), Net)).ToString();
			Check(InMempool(txid3) && !InMempool(txid2), "the cancellation replaces the bump");
			rpc.Generate(1);
			Check(Confirmations(txid3) == 1, "the cancellation is mined");
		}

		Console.WriteLine("-- a replacement that pays too little is refused by the node (the rules are the node's too) --");
		{
			var key = KeyOf("node-low");
			var type = ScriptPubKeyType.Segwit;
			var inputs = Fund(key, type, 0.01m);
			rpc.Generate(1);
			var plan = Must(Ws.PlanPayment(JsonSerializer.Serialize(new
			{
				Network = "RegTest", Inputs = inputs, Recipients = new[] { new { Address = payee, AmountBtc = 0.005m } },
				ChangeAddress = Addr(key, type), FeeRateSatVb = 5m
			})), "plan");
			var signed = Must(Ws.SignWithKeys(S(plan, "plan"), Keys(key)), "sign");
			rpc.SendRawTransaction(Transaction.Parse(S(signed, "hexTransaction"), Net));
			// a hand-made conflicting payment with the SAME fee: must be refused
			var p = JsonSerializer.Deserialize<WalletSpend.Plan>(S(plan, "plan"))!;
			var t = Transaction.Parse(p.TxHex, Net);
			var payIdx = t.Outputs.FindIndex(o => o.ScriptPubKey == BitcoinAddress.Create(payee, Net).ScriptPubKey);
			t.Outputs[payIdx].Value -= Money.Satoshis(1);
			t.Outputs[p.ChangeOutput].Value += Money.Satoshis(1);
			p.TxHex = t.ToHex();
			var same = Must(Ws.SignWithKeys(JsonSerializer.Serialize(p), Keys(key)), "sign the same-fee conflict");
			try
			{
				rpc.SendRawTransaction(Transaction.Parse(S(same, "hexTransaction"), Net));
				Check(false, "a conflict with the same fee was accepted");
			}
			catch (RPCException e)
			{
				Check(e.Message.Contains("insufficient fee", StringComparison.OrdinalIgnoreCase), "the node refuses the same-fee conflict: " + e.Message);
			}
		}
		rpc.Generate(1);
	}
}
