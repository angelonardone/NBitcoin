// Tests of the Trezor client of DistricutedCryptographyLib (TrezorClient, TrezorProcessor, TrezorUtilityKeys).
//
//   dotnet run -c Release -- offline     the software side only (SLIP-0011 secret, utility keys)
//   dotnet run -c Release                + the emulator of trezor-user-env (Bridge, controller on 9001) and the local
//                                          RegTest node (http://dc:dcregtest@127.0.0.1:18443, wallet "miner")
//   DC_TREZOR_SHOTS=<dir>                saves a screenshot of every Trezor screen of the signing tests
//
// The emulator must hold the test words below with no PIN (emulator-setup); never run this on a real Trezor.

using System.Text.Json;
using DistricutedCryptographyLib;
using NBitcoin;
using NBitcoin.RPC;
using TestTrezor;

const string TestMnemonic = "legal winner thank year wave sausage worth useful legal winner thank yellow";

var failures = 0;
void Check(string name, bool ok, string detail = "")
{
	Console.WriteLine($"{(ok ? "PASS" : "FAIL")}  {name}{(detail.Length > 0 ? "  " + detail : "")}");
	if (!ok)
		failures++;
}

var net = Network.RegTest;
var master = new Mnemonic(TestMnemonic).DeriveExtKey();
var types = new[] { "BIP44", "BIP49", "BIP84", "BIP86" };

if (args.Length > 0 && args[0] == "expected")
{
	// the first receiving and change addresses of each wallet type of the test words, or of the words given (UI test)
	var words = args.Length > 1 ? args[1] : TestMnemonic;
	var root = new Mnemonic(words).DeriveExtKey();
	var map = types.ToDictionary(t => t, t =>
	{
		var script = TrezorProcessor.ToScript(t);
		var account = root.Derive(TrezorUtilityKeys.AccountPath(script, net));
		var spk = script switch
		{
			TrezorScript.Legacy => ScriptPubKeyType.Legacy,
			TrezorScript.SegwitP2SH => ScriptPubKeyType.SegwitP2SH,
			TrezorScript.Segwit => ScriptPubKeyType.Segwit,
			_ => ScriptPubKeyType.TaprootBIP86
		};
		return new
		{
			receiving = Enumerable.Range(0, 20).Select(i => account.Derive(0).Derive((uint)i).GetPublicKey().GetAddress(spk, net).ToString()).ToArray(),
			change = Enumerable.Range(0, 20).Select(i => account.Derive(1).Derive((uint)i).GetPublicKey().GetAddress(spk, net).ToString()).ToArray()
		};
	});
	Console.WriteLine(JsonSerializer.Serialize(new { fingerprint = root.GetPublicKey().GetHDFingerPrint().ToString(), wallets = map }));
	return 0;
}

// ---------------------------------------------------------------- offline
{
	var s1 = TrezorUtilityKeys.SecretFromMaster(master);
	var s2 = TrezorUtilityKeys.SecretFromMaster(master);
	Check("SLIP-0011 secret is 64 bytes and deterministic", s1.Length == 64 && s1.SequenceEqual(s2));
	var other = new Mnemonic(Wordlist.English, WordCount.Twelve).DeriveExtKey();
	Check("SLIP-0011 secret depends on the words", !TrezorUtilityKeys.SecretFromMaster(other).SequenceEqual(s1));
	var k86 = TrezorUtilityKeys.FromMnemonic(TestMnemonic, TrezorScript.Taproot, net);
	var k84 = TrezorUtilityKeys.FromMnemonic(TestMnemonic, TrezorScript.Segwit, net);
	var soft = RubyUtilityKeys.FromMnemonic(TestMnemonic, net);
	Check("utility keys differ per wallet type", !k86.SameAs(k84));
	Check("utility keys are not the spending tree's (software wallet of the same words)", !k86.SameAs(soft));
	Check("utility keys are tprv of depth 5 (account + 2)", k86.ExtendedPrivateKeys.Take(5).All(k => ExtKey.Parse(k, net).Depth == 5));
	Check("hsm key is depth 4 (account + 1)", ExtKey.Parse(k86.Hsm, net).Depth == 4);
	Check("ToScript", TrezorProcessor.ToScript("bip84") == TrezorScript.Segwit);
}
if (args.Length > 0 && args[0] == "offline")
{
	Console.WriteLine(failures == 0 ? "ALL PASS" : $"{failures} FAILED");
	return failures == 0 ? 0 : 1;
}

// ---------------------------------------------------------------- device
var shots = Environment.GetEnvironmentVariable("DC_TREZOR_SHOTS");
if (shots != null)
	Directory.CreateDirectory(shots);
using var emu = new Emulator();
var proc = new TrezorProcessor();
// a known emulator: wiped, then the test words with no PIN and no passphrase (a new device id each run)
// emulator-start with wipe (a new emulator process): emulator-wipe sometimes never answers and hangs the controller
Check("emulator restarted empty", emu.Restart());
Check("emulator set up with the test words", emu.Call(new { type = "emulator-setup", mnemonic = TestMnemonic, pin = "",
	passphrase_protection = false, label = "DC Trezor Emu" }).GetProperty("success").GetBoolean());

// the emulator is reached only through FindEmulators (RegTest): FindDevices lists real Trezors on the Bridge of Trezor
// Suite and leaves emulators out even when that Bridge is the emulator's
Environment.SetEnvironmentVariable("DC_TREZOR_BRIDGE", "http://127.0.0.1:21328");
var asReal = JsonDocument.Parse(proc.FindDevices()).RootElement;
Environment.SetEnvironmentVariable("DC_TREZOR_BRIDGE", null);
Check("FindDevices leaves the emulator out", asReal.GetProperty("devices").GetArrayLength() == 0, asReal.ToString());
var found = JsonDocument.Parse(proc.FindEmulators("")).RootElement;
var devices = found.GetProperty("devices");
Check("FindEmulators sees the emulator (device id@127.0.0.1:21328)", devices.GetArrayLength() >= 1
	&& devices[0].GetProperty("device").GetString()!.EndsWith("@127.0.0.1:21328"), found.ToString());
var device = devices[0].GetProperty("device").GetString()!;
Check("device state READY", devices[0].GetProperty("state").GetString() == "READY", devices[0].ToString());

var status = JsonDocument.Parse(proc.Status(device)).RootElement;
Check("Status", status.GetProperty("success").GetBoolean(), status.ToString());
var wrongDevice = JsonDocument.Parse(proc.Status("0000NOTCONNECTED")).RootElement;
Check("Status of a Trezor that is not connected fails", !wrongDevice.GetProperty("success").GetBoolean(), wrongDevice.GetProperty("error").GetString()!);
var otherId = JsonDocument.Parse(proc.GetPublicInfo("0000NOTCONNECTED@127.0.0.1:21328", "RegTest", "BIP86")).RootElement;
Check("a wallet of another device id uses the only Trezor connected (the KB checks the fingerprint)",
	otherId.GetProperty("success").GetBoolean() && otherId.GetProperty("fingerprint").GetString() == master.GetPublicKey().GetHDFingerPrint().ToString(), otherId.ToString().Length > 200 ? "" : otherId.ToString());

var rpcUri = new Uri(args.FirstOrDefault(x => x.StartsWith("http")) ?? "http://dc:dcregtest@127.0.0.1:18443");
var onlyLegacy = args.Contains("legacy");
var rpc = new RPCClient(rpcUri.UserInfo, new Uri($"{rpcUri.Scheme}://{rpcUri.Host}:{rpcUri.Port}/wallet/miner"), net);
var payTo = rpc.GetNewAddress().ToString();

// "legacy": only the Legacy MultiSig tests with a Trezor member
if (onlyLegacy)
{
	LegacyTests.Run(device, TestMnemonic, rpc, emu, Check, shots);
	Console.WriteLine(failures == 0 ? "ALL PASS" : $"{failures} FAILED");
	return failures == 0 ? 0 : 1;
}

string Variant(JsonElement extKeyInfo, string type) => type switch
{
	"BIP44" => extKeyInfo.GetProperty("Extended").GetProperty("NuterPublicKey").GetString()!,
	"BIP49" => extKeyInfo.GetProperty("Extended").GetProperty("NuterPublicKeySegwitP2SH").GetString()!,
	"BIP84" => extKeyInfo.GetProperty("Extended").GetProperty("NuterPublicKeySegwit").GetString()!,
	_ => extKeyInfo.GetProperty("Extended").GetProperty("NuterPublicKeyTaproot").GetString()!
};

foreach (var type in types)
{
	Console.WriteLine($"--- {type}");
	var script = TrezorProcessor.ToScript(type);
	var spk = script switch
	{
		TrezorScript.Legacy => ScriptPubKeyType.Legacy,
		TrezorScript.SegwitP2SH => ScriptPubKeyType.SegwitP2SH,
		TrezorScript.Segwit => ScriptPubKeyType.Segwit,
		_ => ScriptPubKeyType.TaprootBIP86
	};
	var accountPath = TrezorUtilityKeys.AccountPath(script, net);
	var softAccount = master.Derive(accountPath);
	BitcoinAddress Addr(int chain, int index) => softAccount.Derive((uint)chain).Derive((uint)index).GetPublicKey().GetAddress(spk, net);

	// public info
	var info = JsonDocument.Parse(proc.GetPublicInfo(device, "RegTest", type)).RootElement;
	Check($"{type} GetPublicInfo", info.GetProperty("success").GetBoolean(), info.TryGetProperty("error", out var e0) ? e0.GetString()! : "");
	Check($"{type} fingerprint = software master", info.GetProperty("fingerprint").GetString() == master.GetPublicKey().GetHDFingerPrint().ToString());
	var account = info.GetProperty("account");
	Check($"{type} account xpub = software {accountPath}", account.GetProperty("Extended").GetProperty("NuterPublicKey").GetString() == softAccount.Neuter().ToString(net));
	Check($"{type} keyPath m/{accountPath}", account.GetProperty("Extended").GetProperty("keyPath").GetString() == "m/" + accountPath);
	Check($"{type} the xpub variant of the wallet type is filled", Variant(account, type).Length > 0);
	Check($"{type} no private fields", account.GetProperty("PrivateKey").GetString() == "" && account.GetProperty("Extended").GetProperty("PrivateKey").GetString() == "");
	if (type == "BIP86")
	{
		var bip48 = info.GetProperty("bip48");
		Check("BIP86 bip48 = software m/48'/1'/0'/1'", bip48.GetProperty("Extended").GetProperty("NuterPublicKey").GetString() == master.Derive(new KeyPath("48'/1'/0'/1'")).Neuter().ToString(net));
	}
	else
		Check($"{type} no bip48", info.GetProperty("bip48").ValueKind == JsonValueKind.Null);

	// utility keys
	var keys = JsonDocument.Parse(proc.GetUtilityKeys(device, "RegTest", type)).RootElement;
	var expected = TrezorUtilityKeys.FromMnemonic(TestMnemonic, script, net);
	Check($"{type} utility keys from the Trezor = software SLIP-0011 (emergency restore)", keys.GetProperty("success").GetBoolean()
		&& keys.GetProperty("login").GetString() == expected.Login && keys.GetProperty("chat").GetString() == expected.Chat
		&& keys.GetProperty("groups").GetString() == expected.Groups && keys.GetProperty("jsonFiles").GetString() == expected.JsonFiles
		&& keys.GetProperty("fileEncryption").GetString() == expected.FileEncryption && keys.GetProperty("hsm").GetString() == expected.Hsm);

	// address on the screen
	var screens = new List<string>();
	var shown = JsonDocument.Parse(emu.WhileConfirming(() => proc.ShowAddress(device, "RegTest", type, 0, 3), true, shots, $"{type}-address-", screens)).RootElement;
	Check($"{type} ShowAddress 0/3 = software", shown.GetProperty("success").GetBoolean() && shown.GetProperty("address").GetString() == Addr(0, 3).ToString(), shown.ToString());
	Check($"{type} the address was on the screen", screens.Any(s => s.Replace(" ", "").Contains(Addr(0, 3).ToString()[..12])), string.Join(" / ", screens));

	// a payment: two coins (receiving 0/0 and change 1/2), change to 1/5
	var c1 = rpc.SendToAddress(Addr(0, 0), Money.Coins(0.01m));
	var c2 = rpc.SendToAddress(Addr(1, 2), Money.Coins(0.02m));
	rpc.Generate(1);
	object Input(uint256 txid, BitcoinAddress addr, int chain, int index)
	{
		var tx = rpc.GetRawTransaction(txid);
		var vout = tx.Outputs.FindIndex(o => o.ScriptPubKey == addr.ScriptPubKey);
		return new { TxHex = tx.ToHex(), Vout = vout, Chain = chain, Index = index };
	}
	var inputs = JsonSerializer.Serialize(new[] { Input(c1, Addr(0, 0), 0, 0), Input(c2, Addr(1, 2), 1, 2) });
	screens.Clear();
	var signed = JsonDocument.Parse(emu.WhileConfirming(() => proc.SignTransaction(device, "RegTest", type, inputs, payTo, "0.015",
		Addr(1, 5).ToString(), 1, 5, "0.0001", false), true, shots, $"{type}-pay-", screens)).RootElement;
	Check($"{type} SignTransaction", signed.GetProperty("success").GetBoolean(), signed.TryGetProperty("error", out var e1) ? e1.GetString()! : "");
	if (signed.GetProperty("success").GetBoolean())
	{
		var tx = Transaction.Parse(signed.GetProperty("hexTransaction").GetString()!, net);
		var txid = rpc.SendRawTransaction(tx);
		rpc.Generate(1);
		Check($"{type} payment accepted by the node", rpc.GetRawTransactionInfo(txid).Confirmations >= 1, txid.ToString());
		Check($"{type} pays 0.015 and the change 0.0149 to 1/5", tx.Outputs.Any(o => o.ScriptPubKey == BitcoinAddress.Create(payTo, net).ScriptPubKey && o.Value == Money.Coins(0.015m))
			&& tx.Outputs.Any(o => o.ScriptPubKey == Addr(1, 5).ScriptPubKey && o.Value == Money.Coins(0.0149m)));
		Check($"{type} the change was not shown on the Trezor", !screens.Any(s => s.Replace(" ", "").Contains(Addr(1, 5).ToString()[..12])));
		Check($"{type} the payment address was shown on the Trezor", screens.Any(s => s.Replace(" ", "").Contains(payTo[..12])), string.Join(" / ", screens));
	}

	// send all: one coin, no change
	var c3 = rpc.SendToAddress(Addr(0, 7), Money.Coins(0.005m));
	rpc.Generate(1);
	var all = JsonDocument.Parse(emu.WhileConfirming(() => proc.SignTransaction(device, "RegTest", type,
		JsonSerializer.Serialize(new[] { Input(c3, Addr(0, 7), 0, 7) }), payTo, "0.005", "", 0, -1, "0.00002", true))).RootElement;
	Check($"{type} send all", all.GetProperty("success").GetBoolean(), all.TryGetProperty("error", out var e2) ? e2.GetString()! : "");
	if (all.GetProperty("success").GetBoolean())
	{
		var tx = Transaction.Parse(all.GetProperty("hexTransaction").GetString()!, net);
		var txid = rpc.SendRawTransaction(tx);
		rpc.Generate(1);
		Check($"{type} send all: one output of 0.00498", tx.Outputs.Count == 1 && tx.Outputs[0].Value == Money.Coins(0.00498m), txid.ToString());
	}

	// refused before the Trezor: a coin that is not of this wallet at the path given
	var c4 = rpc.SendToAddress(Addr(0, 9), Money.Coins(0.001m));
	rpc.Generate(1);
	var foreign = JsonDocument.Parse(proc.SignTransaction(device, "RegTest", type,
		JsonSerializer.Serialize(new[] { Input(c4, Addr(0, 9), 0, 8) }), payTo, "0.0005", Addr(1, 5).ToString(), 1, 5, "0.00001", false)).RootElement;
	Check($"{type} a coin at another path is refused", !foreign.GetProperty("success").GetBoolean() && foreign.GetProperty("error").GetString()!.Contains("not of this Trezor wallet"), foreign.ToString());
}

// WalletSpend (2026-11-25): the plan the KB builds for every payment (RBF, several recipients, OP_RETURN), signed on
// the Trezor; then the same payment with a higher fee (bump) and cancelled - each replacement accepted by the node
var ws = new WalletSpend();
foreach (var type in types)
{
	Console.WriteLine($"--- WalletSpend {type}");
	var script = TrezorProcessor.ToScript(type);
	var spk = TrezorProcessor.ToScriptPubKeyType(script);
	var softAccount = master.Derive(TrezorUtilityKeys.AccountPath(script, net));
	BitcoinAddress A(int chain, int index) => softAccount.Derive((uint)chain).Derive((uint)index).GetPublicKey().GetAddress(spk, net);
	var fundId = rpc.SendToAddress(A(0, 12), Money.Coins(0.02m));
	rpc.Generate(1);
	var fundTx = rpc.GetRawTransaction(fundId);
	var coin = new { TxHex = fundTx.ToHex(), Vout = fundTx.Outputs.FindIndex(o => o.ScriptPubKey == A(0, 12).ScriptPubKey), Chain = 0, Index = 12 };
	var payTo2 = rpc.GetNewAddress().ToString();
	JsonElement J(string json) => JsonDocument.Parse(json).RootElement;
	var plan = J(ws.PlanPayment(JsonSerializer.Serialize(new
	{
		Network = "RegTest", Inputs = new[] { coin },
		Recipients = new[] { new { Address = payTo, AmountBtc = 0.004m }, new { Address = payTo2, AmountBtc = 0.003m } },
		OpReturnText = "DC Trezor", ChangeAddress = A(1, 12).ToString(), ChangeChain = 1, ChangeIndex = 12, FeeRateSatVb = 1m
	})));
	Check($"{type} PlanPayment", plan.GetProperty("success").GetBoolean(), plan.ToString().Length > 300 ? "" : plan.ToString());
	var screensWs = new List<string>();
	var paid = J(emu.WhileConfirming(() => ws.SignWithTrezor(device, plan.GetProperty("plan").GetString()!, type), true, shots, $"ws-{type}-pay-", screensWs));
	Check($"{type} SignWithTrezor", paid.GetProperty("success").GetBoolean(), paid.TryGetProperty("error", out var ew) ? ew.GetString()! : "");
	if (!paid.GetProperty("success").GetBoolean())
		continue;
	var origTx = Transaction.Parse(paid.GetProperty("hexTransaction").GetString()!, net);
	var origId = rpc.SendRawTransaction(origTx);
	Check($"{type} two payments + OP_RETURN + change, RBF signalled, accepted by the node", origTx.RBF && origTx.Outputs.Count == 4
		&& origTx.Outputs.Any(o => o.ScriptPubKey.IsUnspendable) && rpc.GetRawMempool().Contains(origId), origId.ToString());
	Check($"{type} the Trezor showed both payments and the OP_RETURN", screensWs.Any(x => x.Replace(" ", "").Contains(payTo[..12]))
		&& screensWs.Any(x => x.Replace(" ", "").Contains(payTo2[..12])) && screensWs.Any(x => x.Contains("DC Trezor") || x.Contains("OP_RETURN", StringComparison.OrdinalIgnoreCase)),
		string.Join(" / ", screensWs));
	var changeN = plan.GetProperty("changeOutput").GetInt32();

	var bumpPlan = J(ws.PlanReplacement(JsonSerializer.Serialize(new
	{
		Network = "RegTest", OriginalTxHex = origTx.ToHex(), Inputs = new[] { coin }, ChangeOutputs = new[] { changeN },
		ChangeAddress = A(1, 12).ToString(), ChangeChain = 1, ChangeIndex = 12, FeeRateSatVb = 10m
	})));
	Check($"{type} PlanReplacement (bump to 10 sat/vB)", bumpPlan.GetProperty("success").GetBoolean(), bumpPlan.ToString().Length > 300 ? "" : bumpPlan.ToString());
	var bumped = J(emu.WhileConfirming(() => ws.SignWithTrezor(device, bumpPlan.GetProperty("plan").GetString()!, type), true, shots, $"ws-{type}-bump-"));
	Check($"{type} bump signed on the Trezor", bumped.GetProperty("success").GetBoolean(), bumped.TryGetProperty("error", out var eb) ? eb.GetString()! : "");
	if (!bumped.GetProperty("success").GetBoolean())
		continue;
	var bumpTx = Transaction.Parse(bumped.GetProperty("hexTransaction").GetString()!, net);
	var bumpId = rpc.SendRawTransaction(bumpTx);
	var pool = rpc.GetRawMempool();
	Check($"{type} the bump replaced the payment in the mempool ({bumped.GetProperty("feeRateSatVb").GetDecimal()} sat/vB)",
		pool.Contains(bumpId) && !pool.Contains(origId) && bumped.GetProperty("feeRateSatVb").GetDecimal() >= 10m);

	var cancelPlan = J(ws.PlanReplacement(JsonSerializer.Serialize(new
	{
		Network = "RegTest", OriginalTxHex = bumpTx.ToHex(), Inputs = new[] { coin }, ChangeOutputs = new[] { changeN },
		Cancel = true, CancelAddress = A(1, 12).ToString(), CancelChain = 1, CancelIndex = 12, FeeRateSatVb = 25m
	})));
	Check($"{type} PlanReplacement (cancel at 25 sat/vB)", cancelPlan.GetProperty("success").GetBoolean(), cancelPlan.ToString().Length > 300 ? "" : cancelPlan.ToString());
	var cancelled = J(emu.WhileConfirming(() => ws.SignWithTrezor(device, cancelPlan.GetProperty("plan").GetString()!, type), true, shots, $"ws-{type}-cancel-"));
	Check($"{type} cancel signed on the Trezor", cancelled.GetProperty("success").GetBoolean(), cancelled.TryGetProperty("error", out var ec) ? ec.GetString()! : "");
	if (!cancelled.GetProperty("success").GetBoolean())
		continue;
	var cancelTx = Transaction.Parse(cancelled.GetProperty("hexTransaction").GetString()!, net);
	var cancelId = rpc.SendRawTransaction(cancelTx);
	rpc.Generate(1);
	Check($"{type} cancel mined: one output back to the wallet (1/12)", rpc.GetRawTransactionInfo(cancelId).Confirmations >= 1
		&& cancelTx.Outputs.Count == 1 && cancelTx.Outputs[0].ScriptPubKey == A(1, 12).ScriptPubKey, cancelId.ToString());
}

// a WalletSpend plan declined on the Trezor
{
	var acc = master.Derive(new KeyPath("84'/1'/0'"));
	var addr = acc.Derive(0).Derive(13).GetPublicKey().GetAddress(ScriptPubKeyType.Segwit, net);
	var fid = rpc.SendToAddress(addr, Money.Coins(0.002m));
	rpc.Generate(1);
	var ftx = rpc.GetRawTransaction(fid);
	var p = JsonDocument.Parse(ws.PlanPayment(JsonSerializer.Serialize(new
	{
		Network = "RegTest", Inputs = new[] { new { TxHex = ftx.ToHex(), Vout = ftx.Outputs.FindIndex(o => o.ScriptPubKey == addr.ScriptPubKey), Chain = 0, Index = 13 } },
		Recipients = new[] { new { Address = payTo, AmountBtc = 0.001m } }, ChangeAddress = addr.ToString(), ChangeChain = 0, ChangeIndex = 13, FeeRateSatVb = 2m
	}))).RootElement;
	var no = JsonDocument.Parse(emu.WhileConfirming(() => ws.SignWithTrezor(device, p.GetProperty("plan").GetString()!, "BIP84"), yes: false)).RootElement;
	Check("WalletSpend: a plan declined on the Trezor", !no.GetProperty("success").GetBoolean()
		&& no.GetProperty("error").GetString() == "The payment was declined on the Trezor", no.ToString());
	var wrongType = JsonDocument.Parse(ws.SignWithTrezor(device, p.GetProperty("plan").GetString()!, "BIP86")).RootElement;
	Check("WalletSpend: a BIP84 coin signed as BIP86 is refused before the Trezor", !wrongType.GetProperty("success").GetBoolean()
		&& wrongType.GetProperty("error").GetString()!.Contains("not of this Trezor wallet"), wrongType.ToString());
}

LegacyTests.Run(device, TestMnemonic, rpc, emu, Check, shots);

// the PIN: a locked Trezor asks it on its screen while the wallet waits (here typed by the controller)
{
	Check("emulator restarted empty (PIN test)", emu.Restart());
	Check("emulator set up with PIN 1234", emu.Call(new { type = "emulator-setup", mnemonic = TestMnemonic, pin = "1234",
		passphrase_protection = false, label = "DC Trezor Emu" }).GetProperty("success").GetBoolean());
	using (var c = TrezorClient.Open(null, new[] { "http://127.0.0.1:21328" }))
		c.LockDevice();
	var locked = JsonDocument.Parse(proc.FindEmulators("127.0.0.1:21328")).RootElement.GetProperty("devices")[0];
	Check("FindDevices: LOCKED", locked.GetProperty("state").GetString() == "LOCKED", locked.ToString());
	var pinDevice = locked.GetProperty("device").GetString()!;
	emu.Pin = "1234";
	var screensPin = new List<string>();
	var afterPin = JsonDocument.Parse(emu.WhileConfirming(() => proc.GetPublicInfo(pinDevice, "RegTest", "BIP86"), true, shots, "pin-", screensPin)).RootElement;
	emu.Pin = null;
	Check("GetPublicInfo of a locked Trezor waits for its PIN", afterPin.GetProperty("success").GetBoolean()
		&& afterPin.GetProperty("fingerprint").GetString() == master.GetPublicKey().GetHDFingerPrint().ToString(), string.Join(" / ", screensPin));
	Check("the Trezor asked the PIN on its screen", screensPin.Any(s => s.Contains("PIN", StringComparison.OrdinalIgnoreCase)));
	Check("FindDevices: READY after the PIN", JsonDocument.Parse(proc.FindEmulators("127.0.0.1:21328")).RootElement.GetProperty("devices")[0].GetProperty("state").GetString() == "READY");
	var keysPin = JsonDocument.Parse(proc.GetUtilityKeys(pinDevice, "RegTest", "BIP86")).RootElement;
	Check("utility keys after the PIN, no PIN asked again", keysPin.GetProperty("success").GetBoolean()
		&& keysPin.GetProperty("login").GetString() == TrezorUtilityKeys.FromMnemonic(TestMnemonic, TrezorScript.Taproot, net).Login);
}

// declined on the Trezor
{
	var addr = master.Derive(new KeyPath("86'/1'/0'/0/11")).GetPublicKey().GetAddress(ScriptPubKeyType.TaprootBIP86, net);
	var txid = rpc.SendToAddress(addr, Money.Coins(0.003m));
	rpc.Generate(1);
	var tx = rpc.GetRawTransaction(txid);
	var vout = tx.Outputs.FindIndex(o => o.ScriptPubKey == addr.ScriptPubKey);
	var declined = JsonDocument.Parse(emu.WhileConfirming(() => proc.SignTransaction(device, "RegTest", "BIP86",
		JsonSerializer.Serialize(new[] { new { TxHex = tx.ToHex(), Vout = vout, Chain = 0, Index = 11 } }), payTo, "0.001",
		addr.ToString(), 0, 11, "0.00001", false), yes: false)).RootElement;
	Check("a payment declined on the Trezor", !declined.GetProperty("success").GetBoolean()
		&& declined.GetProperty("error").GetString() == "The payment was declined on the Trezor", declined.ToString());
}

Console.WriteLine(failures == 0 ? "ALL PASS" : $"{failures} FAILED");
return failures == 0 ? 0 : 1;
