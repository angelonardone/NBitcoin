// Tests of the official (Blockstream) Jade support of DistricutedCryptographyLib (JadeProcessor, JadeOracle,
// JadeUtilityKeys, WalletSpend.SignWithJade), 2026-11-25.
//
//   dotnet run -c Release -- offline        the software side only (BIP85 utility words and keys, Ruby/Jade detection)
//   dotnet run -c Release                   + the emulator of the official Jade 1.0.41 (QEMU CI build: it confirms every
//                                             screen and types PIN 012345 by itself) at tcp:127.0.0.1:30160 and the
//                                             RegTest node (http://dc:dcregtest@127.0.0.1:18443, wallet "miner")
//   dotnet run -c Release -- live           + the Blockstream oracle: the PIN set and checked through https://j8d.io
//
// Never run this on a real Jade: it wipes the device (debug_clean_reset, debug firmware only).

using System.Text.Json;
using DistricutedCryptographyLib;
using NBitcoin;
using NBitcoin.RPC;

const string TestMnemonic = "legal winner thank year wave sausage worth useful legal winner thank yellow";
// BIP85 test vector words (bip-0085): the 24-word child at index 0 of this xprv
const string Device = "tcp:127.0.0.1:30160";

var failures = 0;
void Check(string name, bool ok, string detail = "")
{
	Console.WriteLine($"{(ok ? "PASS" : "FAIL")}  {name}{(detail.Length > 0 ? "  " + detail : "")}");
	if (!ok)
		failures++;
}
JsonElement J(string json) => JsonDocument.Parse(json).RootElement;
string Short(JsonElement e) { var s = e.ToString(); return s.Length > 300 ? s[..300] + "…" : s; }

var net = Network.RegTest;
var master = new Mnemonic(TestMnemonic).DeriveExtKey();
var types = new[] { "BIP44", "BIP49", "BIP84", "BIP86" };

// ---------------------------------------------------------------- offline
{
	// BIP85 (bip-0085 test vector): xprv9s21ZrQH143K2LBWUUQRFXhucrQqBpKdRRxNVq2zBqsx8HVqFk2uYo8kmbaLLHRdqtQpUm98uKfu3vca1LqdGhUtyoFnCNkfmXRyPXLjbKb,
	// BIP39 English 12 words index 0 = "girl mad pet galaxy egg matter matrix prison refuse sense ordinary nose"
	var vectorRoot = ExtKey.Parse("xprv9s21ZrQH143K2LBWUUQRFXhucrQqBpKdRRxNVq2zBqsx8HVqFk2uYo8kmbaLLHRdqtQpUm98uKfu3vca1LqdGhUtyoFnCNkfmXRyPXLjbKb", Network.Main);
	Check("BIP85 test vector (12 words, index 0)", RubyBip85.ChildMnemonic(vectorRoot, 12, 0).ToString()
		== "girl mad pet galaxy egg matter matrix prison refuse sense ordinary nose");
	var w1 = JadeUtilityKeys.ChildFromMnemonic(TestMnemonic);
	var w2 = JadeUtilityKeys.ChildFromMnemonic(TestMnemonic);
	Check("utility words: 24 BIP85 words at index 17475, deterministic", w1.Words.Length == 24 && w1.ToString() == w2.ToString());
	Check("utility words are not a Ruby hot wallet (12 words)", RubyBip85.ChildMnemonic(TestMnemonic, 12, 0).Words.Length == 12);
	var k86 = JadeUtilityKeys.FromMnemonic(TestMnemonic, TrezorScript.Taproot, net);
	var k84 = JadeUtilityKeys.FromMnemonic(TestMnemonic, TrezorScript.Segwit, net);
	Check("utility keys differ per wallet type", !k86.SameAs(k84));
	Check("utility keys are not the spending tree's", !k86.SameAs(RubyUtilityKeys.FromMnemonic(TestMnemonic, net)));
	Check("utility keys are not a Trezor's of the same words", !k86.SameAs(TrezorUtilityKeys.FromMnemonic(TestMnemonic, TrezorScript.Taproot, net)));
	var viaEo = J(new JadeProcessor().UtilityKeys(w1.ToString(), "RegTest", "BIP86"));
	Check("JadeProcessor.UtilityKeys(words) = FromMnemonic", viaEo.GetProperty("success").GetBoolean() && viaEo.GetProperty("login").GetString() == k86.Login
		&& viaEo.GetProperty("hsm").GetString() == k86.Hsm);
	var bad = J(new JadeProcessor().UtilityKeys("legal winner thank", "RegTest", "BIP86"));
	Check("UtilityKeys refuses words that are not 24 valid words", !bad.GetProperty("success").GetBoolean(), Short(bad));
	Check("official Jade detected", JadeProcessor.IsOfficial(new Dictionary<string, object?> { ["JADE_VERSION"] = "1.0.41" }));
	Check("Ruby detected by version", !JadeProcessor.IsOfficial(new Dictionary<string, object?> { ["JADE_VERSION"] = "ruby-1.0.1" }));
	Check("Ruby detected by JADE_INTERFACE", !JadeProcessor.IsOfficial(new Dictionary<string, object?> { ["JADE_VERSION"] = "1", ["JADE_INTERFACE"] = "SERIAL" }));
	Check("oracle modes", JadeOracle.Mode("") == "blockstream" && JadeOracle.Mode("Wallet") == "wallet");
}
if (args.Contains("offline"))
{
	Console.WriteLine(failures == 0 ? "ALL PASS" : $"{failures} FAILED");
	return failures == 0 ? 0 : 1;
}

// ---------------------------------------------------------------- device
var proc = new JadeProcessor();
var ruby = new RubyProcessor();
RubyClient Raw() { RubyProcessor.Disconnect(Device); return RubyClient.Connect(Device); } // the emulator takes one connection at a time
void Wipe()
{
	RubyProcessor.Disconnect(Device);
	using var c = Raw();
	c.DebugCleanReset();
}

// the emulator takes a minute or two to boot after a (re)start
var found = J(proc.FindEmulators("127.0.0.1:30160"));
for (var waited = 0; found.GetProperty("devices").GetArrayLength() == 0 && waited < 240; waited += 10)
{
	Thread.Sleep(10_000);
	RubyProcessor.Disconnect(Device);
	found = J(proc.FindEmulators("127.0.0.1:30160"));
}
var devs = found.GetProperty("devices");
Check("FindEmulators sees the official Jade emulator", devs.GetArrayLength() == 1 && devs[0].GetProperty("device").GetString() == Device, Short(found));
var rubyEmu = J(proc.FindEmulators("127.0.0.1:30145"));
Check("FindEmulators leaves a Ruby out", rubyEmu.GetProperty("devices").GetArrayLength() == 0, Short(rubyEmu));

// ---- the wallet's own oracle: pair, set the PIN, open again
Wipe();
var created = J(ruby.CreateOracle());
var oracleKey = created.GetProperty("oracleKey").GetString()!;
var encryptedOracle = created.GetProperty("encryptedOracle").GetString()!;
Check("new Jade: UNINIT", J(proc.Status(Device)).GetProperty("state").GetString() == "UNINIT");
var paired = J(proc.PairWalletOracle(Device, oracleKey, encryptedOracle));
Check("PairWalletOracle on a Jade without PIN", paired.GetProperty("success").GetBoolean(), Short(paired));
using (var c = Raw())
	c.DebugSetMnemonic(TestMnemonic);
RubyProcessor.Disconnect(Device);
// the words entered on the Jade, no PIN yet (it waits for the app to set it): a new oracle is still accepted
var pairedWords = J(proc.PairWalletOracle(Device, oracleKey, encryptedOracle));
Check("PairWalletOracle on a Jade with its words and no PIN yet", pairedWords.GetProperty("success").GetBoolean(), Short(pairedWords));
var first = J(proc.Unlock(Device, "RegTest", "wallet", oracleKey, encryptedOracle));
Check("Unlock (wallet oracle): PIN set through the wallet's oracle", first.GetProperty("success").GetBoolean() && first.GetProperty("unlocked").GetBoolean(), Short(first));
encryptedOracle = first.GetProperty("encryptedOracle").GetString()!;
Check("READY after the PIN", J(proc.Status(Device)).GetProperty("state").GetString() == "READY");
J(proc.Logout(Device));
Check("LOCKED after logout", J(proc.Status(Device)).GetProperty("state").GetString() == "LOCKED");
var again = J(proc.Unlock(Device, "RegTest", "wallet", oracleKey, encryptedOracle));
Check("Unlock again (get_pin through the wallet's oracle)", again.GetProperty("success").GetBoolean() && again.GetProperty("unlocked").GetBoolean(), Short(again));
encryptedOracle = again.GetProperty("encryptedOracle").GetString()!;
var repair = J(proc.PairWalletOracle(Device, oracleKey, encryptedOracle));
Check("PairWalletOracle on a Jade with a PIN: needsReset", !repair.GetProperty("success").GetBoolean() && repair.GetProperty("needsReset").GetBoolean()
	&& repair.GetProperty("error").GetString()!.Contains("Factory Reset"), Short(repair));
J(proc.Logout(Device));
var wrongMode = J(proc.Unlock(Device, "RegTest", "blockstream", "", ""));
Check("Unlock with the Blockstream oracle refused on a Jade paired with the wallet's", !wrongMode.GetProperty("success").GetBoolean()
	&& wrongMode.GetProperty("error").GetString()!.Contains("paired with the oracle of a DistributedCryptography wallet"), Short(wrongMode));
RubyProcessor.Disconnect(Device);
var otherOracle = J(ruby.CreateOracle());
var wrongOracle = J(proc.Unlock(Device, "RegTest", "wallet", otherOracle.GetProperty("oracleKey").GetString()!, otherOracle.GetProperty("encryptedOracle").GetString()!));
Check("Unlock with another wallet's oracle: not unlocked", !(wrongOracle.GetProperty("success").GetBoolean() && wrongOracle.GetProperty("unlocked").GetBoolean()), Short(wrongOracle));
RubyProcessor.Disconnect(Device);
var back = J(proc.Unlock(Device, "RegTest", "wallet", oracleKey, encryptedOracle));
Check("Unlock with the right oracle again", back.GetProperty("success").GetBoolean() && back.GetProperty("unlocked").GetBoolean(), Short(back));
encryptedOracle = back.GetProperty("encryptedOracle").GetString()!;

// ---- utility words (asked once, at creation)
var uw = J(proc.GetUtilityWords(Device));
Check("GetUtilityWords = BIP85 24 words index 17475 of the words", uw.GetProperty("success").GetBoolean()
	&& uw.GetProperty("utilityWords").GetString() == JadeUtilityKeys.ChildFromMnemonic(TestMnemonic).ToString(), uw.GetProperty("success").GetBoolean() ? "" : Short(uw));

// ---- per wallet type: public info, address, payment / bump / cancel through WalletSpend
var rpcUri = new Uri(args.FirstOrDefault(x => x.StartsWith("http")) ?? "http://dc:dcregtest@127.0.0.1:18443");
var rpc = new RPCClient(rpcUri.UserInfo, new Uri($"{rpcUri.Scheme}://{rpcUri.Host}:{rpcUri.Port}/wallet/miner"), net);
var ws = new WalletSpend();
foreach (var type in types)
{
	Console.WriteLine($"--- {type}");
	var script = TrezorProcessor.ToScript(type);
	var spk = TrezorProcessor.ToScriptPubKeyType(script);
	var accountPath = TrezorUtilityKeys.AccountPath(script, net);
	var softAccount = master.Derive(accountPath);
	BitcoinAddress A(int chain, int index) => softAccount.Derive((uint)chain).Derive((uint)index).GetPublicKey().GetAddress(spk, net);

	var info = J(proc.GetPublicInfo(Device, "RegTest", type));
	Check($"{type} GetPublicInfo", info.GetProperty("success").GetBoolean(), info.GetProperty("success").GetBoolean() ? "" : Short(info));
	if (!info.GetProperty("success").GetBoolean())
		continue;
	Check($"{type} fingerprint = software master", info.GetProperty("fingerprint").GetString() == master.GetPublicKey().GetHDFingerPrint().ToString());
	Check($"{type} account xpub = software m/{accountPath}", info.GetProperty("account").GetProperty("Extended").GetProperty("NuterPublicKey").GetString() == softAccount.Neuter().ToString(net));
	if (type == "BIP86")
		Check("BIP86 bip48 = software m/48'/1'/0'/1'", info.GetProperty("bip48").GetProperty("Extended").GetProperty("NuterPublicKey").GetString()
			== master.Derive(new KeyPath("48'/1'/0'/1'")).Neuter().ToString(net));
	else
		Check($"{type} no bip48", info.GetProperty("bip48").ValueKind == JsonValueKind.Null);

	var shown = J(proc.ShowAddress(Device, "RegTest", type, 0, 3));
	Check($"{type} ShowAddress 0/3 = software", shown.GetProperty("success").GetBoolean() && shown.GetProperty("address").GetString() == A(0, 3).ToString(), Short(shown));

	var fundId = rpc.SendToAddress(A(0, 12), Money.Coins(0.02m));
	var fund2 = rpc.SendToAddress(A(1, 2), Money.Coins(0.01m));
	rpc.Generate(1);
	object Coin(uint256 id, BitcoinAddress a, int chain, int index)
	{
		var t = rpc.GetRawTransaction(id);
		return new { TxHex = t.ToHex(), Vout = t.Outputs.FindIndex(o => o.ScriptPubKey == a.ScriptPubKey), Chain = chain, Index = index };
	}
	var coins = new[] { Coin(fundId, A(0, 12), 0, 12), Coin(fund2, A(1, 2), 1, 2) };
	var payTo = rpc.GetNewAddress().ToString();
	var payTo2 = rpc.GetNewAddress().ToString();
	var plan = J(ws.PlanPayment(JsonSerializer.Serialize(new
	{
		Network = "RegTest", Inputs = coins,
		Recipients = new[] { new { Address = payTo, AmountBtc = 0.004m }, new { Address = payTo2, AmountBtc = 0.003m } },
		OpReturnText = "DC Jade", ChangeAddress = A(1, 12).ToString(), ChangeChain = 1, ChangeIndex = 12, FeeRateSatVb = 1m
	})));
	Check($"{type} PlanPayment", plan.GetProperty("success").GetBoolean(), plan.GetProperty("success").GetBoolean() ? "" : Short(plan));
	var paid = J(ws.SignWithJade(Device, plan.GetProperty("plan").GetString()!, type));
	Check($"{type} SignWithJade", paid.GetProperty("success").GetBoolean(), paid.GetProperty("success").GetBoolean() ? "" : Short(paid));
	if (!paid.GetProperty("success").GetBoolean())
		continue;
	var origTx = Transaction.Parse(paid.GetProperty("hexTransaction").GetString()!, net);
	var origId = rpc.SendRawTransaction(origTx);
	Check($"{type} 2 coins, 2 payments + OP_RETURN + change, RBF, accepted by the node", origTx.Inputs.Count == 2 && origTx.RBF
		&& origTx.Outputs.Count == 4 && rpc.GetRawMempool().Contains(origId), origId.ToString());
	var changeN = plan.GetProperty("changeOutput").GetInt32();

	var bumpPlan = J(ws.PlanReplacement(JsonSerializer.Serialize(new
	{
		Network = "RegTest", OriginalTxHex = origTx.ToHex(), Inputs = coins, ChangeOutputs = new[] { changeN },
		ChangeAddress = A(1, 12).ToString(), ChangeChain = 1, ChangeIndex = 12, FeeRateSatVb = 10m
	})));
	var bumped = J(ws.SignWithJade(Device, bumpPlan.GetProperty("plan").GetString()!, type));
	Check($"{type} bump to 10 sat/vB signed on the Jade", bumped.GetProperty("success").GetBoolean(), bumped.GetProperty("success").GetBoolean() ? "" : Short(bumped));
	if (!bumped.GetProperty("success").GetBoolean())
		continue;
	var bumpTx = Transaction.Parse(bumped.GetProperty("hexTransaction").GetString()!, net);
	var bumpId = rpc.SendRawTransaction(bumpTx);
	var pool = rpc.GetRawMempool();
	Check($"{type} the bump replaced the payment", pool.Contains(bumpId) && !pool.Contains(origId));

	var cancelPlan = J(ws.PlanReplacement(JsonSerializer.Serialize(new
	{
		Network = "RegTest", OriginalTxHex = bumpTx.ToHex(), Inputs = coins, ChangeOutputs = new[] { changeN },
		Cancel = true, CancelAddress = A(1, 12).ToString(), CancelChain = 1, CancelIndex = 12, FeeRateSatVb = 25m
	})));
	var cancelled = J(ws.SignWithJade(Device, cancelPlan.GetProperty("plan").GetString()!, type));
	Check($"{type} cancel signed on the Jade", cancelled.GetProperty("success").GetBoolean(), cancelled.GetProperty("success").GetBoolean() ? "" : Short(cancelled));
	if (cancelled.GetProperty("success").GetBoolean())
	{
		var cancelTx = Transaction.Parse(cancelled.GetProperty("hexTransaction").GetString()!, net);
		var cancelId = rpc.SendRawTransaction(cancelTx);
		rpc.Generate(1);
		Check($"{type} cancel mined: one output back to 1/12", rpc.GetRawTransactionInfo(cancelId).Confirmations >= 1
			&& cancelTx.Outputs.Count == 1 && cancelTx.Outputs[0].ScriptPubKey == A(1, 12).ScriptPubKey);
	}

	// send all of one coin
	var f3 = rpc.SendToAddress(A(0, 7), Money.Coins(0.005m));
	rpc.Generate(1);
	var allPlan = J(ws.PlanPayment(JsonSerializer.Serialize(new
	{
		Network = "RegTest", Inputs = new[] { Coin(f3, A(0, 7), 0, 7) }, SendAll = true,
		Recipients = new[] { new { Address = payTo, AmountBtc = 0.005m } }, FeeRateSatVb = 2m
	})));
	var all = J(ws.SignWithJade(Device, allPlan.GetProperty("plan").GetString()!, type));
	Check($"{type} send all", all.GetProperty("success").GetBoolean(), all.GetProperty("success").GetBoolean() ? "" : Short(all));
	if (all.GetProperty("success").GetBoolean())
	{
		var t = Transaction.Parse(all.GetProperty("hexTransaction").GetString()!, net);
		rpc.SendRawTransaction(t);
		rpc.Generate(1);
		Check($"{type} send all: one output", t.Outputs.Count == 1);
	}

	// refused before the Jade: a coin at another path
	var f4 = rpc.SendToAddress(A(0, 9), Money.Coins(0.001m));
	rpc.Generate(1);
	var fp = J(ws.PlanPayment(JsonSerializer.Serialize(new
	{
		Network = "RegTest", Inputs = new[] { new { TxHex = rpc.GetRawTransaction(f4).ToHex(), Vout = rpc.GetRawTransaction(f4).Outputs.FindIndex(o => o.ScriptPubKey == A(0, 9).ScriptPubKey), Chain = 0, Index = 8 } },
		Recipients = new[] { new { Address = payTo, AmountBtc = 0.0005m } }, ChangeAddress = A(1, 5).ToString(), ChangeChain = 1, ChangeIndex = 5, FeeRateSatVb = 1m
	})));
	var foreign = J(ws.SignWithJade(Device, fp.GetProperty("plan").GetString()!, type));
	Check($"{type} a coin at another path is refused", !foreign.GetProperty("success").GetBoolean()
		&& foreign.GetProperty("error").GetString()!.Contains("not of this Jade wallet"), Short(foreign));
}

// ---- a Ruby is refused by the Jade EO
var asRuby = J(proc.Status("tcp:127.0.0.1:30145"));
Check("JadeProcessor refuses a Ruby", !asRuby.GetProperty("success").GetBoolean() && asRuby.GetProperty("error").GetString()!.Contains("is a Ruby"), Short(asRuby));
RubyProcessor.Disconnect("tcp:127.0.0.1:30145");

// ---- the Blockstream oracle (internet): PIN set and checked through https://j8d.io
if (args.Contains("live"))
{
	Console.WriteLine("--- Blockstream oracle (live)");
	Wipe();
	using (var c = Raw())
		c.DebugSetMnemonic(TestMnemonic);
	RubyProcessor.Disconnect(Device);
	var set = J(proc.Unlock(Device, "RegTest", "blockstream", "", ""));
	Check("Unlock (Blockstream oracle): PIN set through j8d.io", set.GetProperty("success").GetBoolean() && set.GetProperty("unlocked").GetBoolean(), Short(set));
	J(proc.Logout(Device));
	var get = J(proc.Unlock(Device, "RegTest", "blockstream", "", ""));
	Check("Unlock again (Blockstream oracle)", get.GetProperty("success").GetBoolean() && get.GetProperty("unlocked").GetBoolean(), Short(get));
	var info = J(proc.GetPublicInfo(Device, "RegTest", "BIP84"));
	Check("BIP84 public info after a Blockstream unlock", info.GetProperty("success").GetBoolean()
		&& info.GetProperty("fingerprint").GetString() == master.GetPublicKey().GetHDFingerPrint().ToString());
	J(proc.Logout(Device));
	var walletMode = J(proc.Unlock(Device, "RegTest", "wallet", oracleKey, encryptedOracle));
	Check("Unlock with the wallet's oracle refused on a Jade of Blockstream's oracle", !walletMode.GetProperty("success").GetBoolean()
		&& walletMode.GetProperty("error").GetString()!.Contains("uses another PIN oracle"), Short(walletMode));
}

Console.WriteLine(failures == 0 ? "ALL PASS" : $"{failures} FAILED");
return failures == 0 ? 0 : 1;
