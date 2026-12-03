using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using DistricutedCryptographyLib;
using NBitcoin;
using Hsm = DistricutedCryptographyLib.DistricutedCryptographyLib.HsmManager;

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

	static RubyClient ProcessorClient(string device)
	{
		var field = typeof(RubyProcessor).GetField("Clients", System.Reflection.BindingFlags.NonPublic | System.Reflection.BindingFlags.Static)!;
		return ((Dictionary<string, RubyClient>)field.GetValue(null)!)[device];
	}

	static JsonElement J(string json) => JsonDocument.Parse(json).RootElement;

	/// <summary>
	/// Step 2: the generations on Ruby (rotate / finish / set after a restore) and HSM mode, through RubyProcessor and
	/// HsmManager as the KB uses them, checked against HsmService (the HSM in memory) with the same 7000' root derived in
	/// software. The CI firmware accepts the screens by itself. Ruby ends in HSM mode: the caller restarts the emulator.
	/// </summary>
	public static void RunHsmMode(string device, string mnemonic, Action<string, bool, string> check)
	{
		Console.WriteLine("== HSM on Ruby: generations and HSM mode");
		const string NetworkType = "RegTest";
		var net = Network.RegTest;
		var p = new RubyProcessor();
		J(p.Status(device));
		var c = ProcessorClient(device);
		c.DebugCleanReset();
		c.DebugSetMnemonic(mnemonic);
		var master = new Mnemonic(mnemonic).DeriveExtKey();
		var root7000 = master.Derive(KeyPath.Parse("86'/1'/0'/7000'"));
		string Soft(int gen, int index) => root7000.Derive(gen, true).Derive(index, true).PrivateKey.PubKey.ToHex();

		// generations
		var g = J(p.HsmGenerations(device, 7000));
		check("7000' generations of a new wallet: 1, none decrypt-only", g.GetProperty("current").GetInt32() == 1
			&& g.GetProperty("decryptOnly").GetString() == "", g.ToString());
		var pk = J(p.HsmGetPubKey(device, NetworkType, 0, 0));
		check("hsm_get_pubkey (normal mode) = 7000'/1'/0'", pk.GetProperty("pubkey").GetString() == Soft(1, 0)
			&& pk.GetProperty("generation").GetInt32() == 1, pk.ToString());
		J(p.HsmRotate(device, 7000));
		g = J(p.HsmRotate(device, 7000));
		check("two rotations: current 3, decrypt-only 2,1", g.GetProperty("current").GetInt32() == 3
			&& g.GetProperty("decryptOnly").GetString() == "2,1", g.ToString());
		check("the 6000' branch is not rotated", J(p.HsmGenerations(device, 6000)).GetProperty("current").GetInt32() == 1, "");
		check("hsm_get_pubkey current = 7000'/3'/5'", J(p.HsmGetPubKey(device, NetworkType, 5, 0)).GetProperty("pubkey").GetString() == Soft(3, 5), "");
		check("hsm_get_pubkey generation 1 = 7000'/1'/5'", J(p.HsmGetPubKey(device, NetworkType, 5, 1)).GetProperty("pubkey").GetString() == Soft(1, 5), "");
		check("hsm_get_pubkey generation 4 refused", !J(p.HsmGetPubKey(device, NetworkType, 5, 4)).GetProperty("success").GetBoolean(), "");
		check("finish the current one refused", !J(p.HsmFinish(device, 7000, 3)).GetProperty("success").GetBoolean(), "");
		g = J(p.HsmFinish(device, 7000, 2));
		check("finish generation 2: decrypt-only 1", g.GetProperty("current").GetInt32() == 3 && g.GetProperty("decryptOnly").GetString() == "1", g.ToString());
		check("set generation refused once rotated", !J(p.HsmSetGeneration(device, 7000, 9, "")).GetProperty("success").GetBoolean(), "");

		// a restore: the wallet is erased with its generations, then set by hand
		c.DebugCleanReset();
		c.DebugSetMnemonic(mnemonic);
		check("the generations go with the wallet (back to 1)", J(p.HsmGenerations(device, 7000)).GetProperty("current").GetInt32() == 1, "");
		g = J(p.HsmSetGeneration(device, 7000, 5, "4,2"));
		check("set generation after a restore: 5, decrypt-only 4,2", g.GetProperty("success").GetBoolean()
			&& g.GetProperty("current").GetInt32() == 5 && g.GetProperty("decryptOnly").GetString() == "4,2", g.ToString());

		// the same HSM in memory, from the software 7000' root, to compare
		var soft = new HsmService();
		check("HsmService with the 7000' root", soft.Initialize(root7000.ToString(net), net, 5, new[] { 4, 2 }), soft.LastError);

		// HSM mode
		var apiKey = Hsm.NewApiKey();
		Hsm.Clear();
		var entered = J(p.HsmEnter(device, NetworkType, apiKey));
		check("hsm_enter: Ruby is the HSM", entered.GetProperty("success").GetBoolean() && Hsm.IsOnRuby()
			&& Hsm.GetLoadedGenerations() == "5,4,2", entered.ToString());
		check("JADE_STATE = HSM", c.GetVersionInfo()["JADE_STATE"] as string == "HSM", "");
		try
		{
			c.GetXpub(net, KeyPath.Parse("m/86'/1'/0'"));
			check("in HSM mode Ruby is not a wallet (get_xpub refused)", false, "");
		}
		catch (RubyException e)
		{
			check("in HSM mode Ruby is not a wallet (get_xpub refused)", e.Message.Contains("HSM mode"), e.Message);
		}

		string Cred(string op, params string[] prms)
		{
			var ts = DateTimeOffset.UtcNow.ToUnixTimeSeconds().ToString();
			var nonce = Convert.ToHexString(RandomNumberGenerator.GetBytes(16)).ToLowerInvariant();
			var sig = Convert.ToHexString(HMACSHA256.HashData(Encoding.UTF8.GetBytes(apiKey),
				Encoding.UTF8.GetBytes(Hsm.StringToSign(op, ts, nonce, prms)))).ToLowerInvariant();
			return JsonSerializer.Serialize(new { authorization = "", timestamp = ts, nonce, signature = sig });
		}

		check("getPubKey = HsmService", Hsm.GetPublicKey(Cred("getPubKey", "0"), 0) == soft.GetDerivedPublicKey(0, 0, out _)
			&& Hsm.GetLastGeneration() == 5, Hsm.GetLastError());
		check("getPubKeyOfGeneration 2 = HsmService", Hsm.GetPublicKeyOfGeneration(Cred("getPubKeyOfGeneration", "7", "2"), 7, 2)
			== soft.GetDerivedPublicKey(7, 2, out _) && Hsm.GetLastGeneration() == 2, Hsm.GetLastError());
		var sig = Hsm.Sign(Cred("sign", "hello", "3"), "hello", 3);
		check("sign = HsmService (same ECDSA, RFC 6979)", sig.Length == 128 && sig == soft.Sign("hello", 3, out _), sig + " " + Hsm.GetLastError());
		var schnorr = Hsm.SignSchnorr(Cred("SignSchnorr", "hello", "3"), "hello", 3);
		var softSchnorr = soft.SignSchnorr("hello", 3, out _);
		var key3 = root7000.Derive(5, true).Derive(3, true).PrivateKey;
		var hash = NBitcoin.Crypto.Hashes.DoubleSHA256(Encoding.UTF8.GetBytes("hello"));
		var tweaked = key3.PubKey.GetTaprootFullPubKey();
		check("SignSchnorr verifies with the tweaked key (Taproot key spend)", schnorr.Length == 128
			&& TaprootSignature.TryParse(NBitcoin.DataEncoders.Encoders.Hex.DecodeData(schnorr), out var ts1)
			&& tweaked.VerifySignature(hash, ts1.SchnorrSignature), $"{schnorr} (in memory {softSchnorr}) {Hsm.GetLastError()}");
		// BIP340 with auxiliary randomness in NBitcoin: two signatures of the HSM in memory already differ; both verify
		var softSchnorr2 = soft.SignSchnorr("hello", 3, out _);
		check("HsmService SignSchnorr verifies too (it is randomized: two signatures differ)",
			TaprootSignature.TryParse(NBitcoin.DataEncoders.Encoders.Hex.DecodeData(softSchnorr), out var softSig)
			&& tweaked.VerifySignature(hash, softSig.SchnorrSignature) && softSchnorr != softSchnorr2, "");

		var enc = Hsm.Encrypt(Cred("encrypt", "secret on ruby", "1"), "secret on ruby", 1);
		check("encrypt -> HsmService decrypts", enc.Length > 0 && soft.Decrypt(enc, 1, out _) == "secret on ruby", Hsm.GetLastError());
		var softEnc = soft.Encrypt("from memory", 1, out _);
		check("HsmService encrypt -> Ruby decrypts", Hsm.Decrypt(Cred("decrypt", softEnc, "1"), softEnc, 1) == "from memory"
			&& Hsm.GetLastGeneration() == 5, Hsm.GetLastError());
		var oldEnc = new PubKey(Soft(2, 1)).Encrypt("to generation 2");
		check("decrypt of a message to the decrypt-only generation 2", Hsm.Decrypt(Cred("decrypt", oldEnc, "1"), oldEnc, 1) == "to generation 2"
			&& Hsm.GetLastGeneration() == 2, Hsm.GetLastError());
		var re = Hsm.Reencrypt(Cred("reencrypt", oldEnc, "1"), oldEnc, 1);
		check("reencrypt to the current generation", re.Length > 0 && soft.Decrypt(re, 1, out var reGen) == "to generation 2" && reGen == 5, Hsm.GetLastError());
		var otherPub = new Key().PubKey.ToHex();
		check("encryptToPubKey", Hsm.EncryptToPubKey(Cred("encryptToPubKey", "m", otherPub), "m", otherPub).Length > 0, Hsm.GetLastError());

		// refusals
		check("Bearer refused (HMAC only on Ruby)", Hsm.GetPublicKey(JsonSerializer.Serialize(new { authorization = "Bearer " + apiKey }), 0) == ""
			&& Hsm.GetLastError() == "Unauthorized", Hsm.GetLastError());
		var replay = Cred("getPubKey", "0");
		Hsm.GetPublicKey(replay, 0);
		check("a replayed request refused", Hsm.GetPublicKey(replay, 0) == "" && Hsm.GetLastError() == "Unauthorized", Hsm.GetLastError());
		check("HMAC of another index refused", Hsm.GetPublicKey(Cred("getPubKey", "0"), 1) == "" && Hsm.GetLastError() == "Unauthorized", "");
		check("HMAC of another message refused", Hsm.Sign(Cred("sign", "hello", "3"), "hellO", 3) == "" && Hsm.GetLastError() == "Unauthorized", "");
		check("HMAC of another operation refused", Hsm.SignSchnorr(Cred("sign", "hello", "3"), "hello", 3) == "" && Hsm.GetLastError() == "Unauthorized", "");
		var wrongKey = JsonSerializer.Serialize(new { timestamp = DateTimeOffset.UtcNow.ToUnixTimeSeconds().ToString(), nonce = "abcdefghijklmnop1234",
			signature = new string('a', 64) });
		check("wrong signature refused", Hsm.GetPublicKey(wrongKey, 0) == "" && Hsm.GetLastError() == "Unauthorized", "");
		var oldTs = (DateTimeOffset.UtcNow.ToUnixTimeSeconds() - 400).ToString();
		var oldNonce = "oldnonce-0123456789";
		var oldSig = Convert.ToHexString(HMACSHA256.HashData(Encoding.UTF8.GetBytes(apiKey),
			Encoding.UTF8.GetBytes(Hsm.StringToSign("getPubKey", oldTs, oldNonce, "0")))).ToLowerInvariant();
		check("a request 400 s old refused", Hsm.GetPublicKey(JsonSerializer.Serialize(new { timestamp = oldTs, nonce = oldNonce, signature = oldSig }), 0) == ""
			&& Hsm.GetLastError() == "Unauthorized", "");
		// a PC that sends Ruby another hash than the one the client signed
		var ts2 = DateTimeOffset.UtcNow.ToUnixTimeSeconds().ToString();
		var n2 = "forged-hash-0123456789";
		var s2 = Convert.ToHexString(HMACSHA256.HashData(Encoding.UTF8.GetBytes(apiKey),
			Encoding.UTF8.GetBytes(Hsm.StringToSign("sign", ts2, n2, "pay 1 BTC", "0")))).ToLowerInvariant();
		try
		{
			c.HsmRequest("sign", ts2, n2, s2, 0, new Dictionary<string, object?> { ["message_hash"] = SHA256.HashData(Encoding.UTF8.GetBytes("pay 100 BTC")) });
			check("Ruby refuses a hash the client did not sign", false, "signed");
		}
		catch (RubyException e)
		{
			check("Ruby refuses a hash the client did not sign", e.Message == "Unauthorized", e.Message);
		}
		Hsm.Clear();
		RubyProcessor.Disconnect(device);
		soft.Clear();
	}
}
