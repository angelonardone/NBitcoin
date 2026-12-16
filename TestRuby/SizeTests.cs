using System.Diagnostics;
using System.Globalization;
using System.Text.Json;
using DistricutedCryptographyLib;
using NBitcoin;

// 2026-12-01: the largest payment Ruby can sign. Ruby on the M5Stack Basic (no PSRAM) refuses any message over
// 17 408 bytes (MAX_INPUT_MSG_SIZE, main/process.h) and sign_psbt carries the whole PSBT - and the other fee levels -
// in one message. For each group type and shape: the most coins that sign with 1 fee level and with 2 (2026-12-02:
// the calculated fee + at most one higher; the last signer who keeps the calculated fee signs both), the largest
// message at that point and with one coin more, and the error the app gets (DC-docs docs/ruby-message-size.md).
// The coins are not on the chain: Ruby does not read the chain, it signs what the PSBT says, so no RegTest node.
// Needs the CI emulator WITHOUT PSRAM (ruby-qemu-ci-m5, --m5basic): the app emulator (ruby-qemu-m5, --psram) takes
// 401 KB. TESTRUBY_SIZES_PSRAM=1 measures a Ruby WITH PSRAM (M5Stack FIRE) on a PSRAM CI emulator instead: 401 KB,
// 256 inputs and the internal RAM (DC-docs docs/ruby-message-size.md §11).
//   dotnet run -c Release --no-build -- sizes tcp:127.0.0.1:30145
//   TESTRUBY_SIZES=delegated,multisig,owner,adv,legacy,wallet (default: all)   TESTRUBY_SIZES_OUT=<file.json>
internal static class SizeTests
{
	// TESTRUBY_SIZES_PSRAM=1: Ruby on a board WITH PSRAM (M5Stack FIRE, the PSRAM emulator ruby-qemu-ci-dev): 401 KB.
	// The coin count at the limit is found by measuring the message WITHOUT sending it (signing hundreds of coins takes
	// minutes in QEMU), then Ruby really signs that many and refuses one more.
	private static readonly bool Psram = Environment.GetEnvironmentVariable("TESTRUBY_SIZES_PSRAM") == "1";
	// TESTRUBY_SIZES_PASSPHRASE: a BIP39 passphrase with the test words (the PSRAM audit checks where it ends up)
	private static readonly string? Passphrase = string.IsNullOrEmpty(Environment.GetEnvironmentVariable("TESTRUBY_SIZES_PASSPHRASE"))
		? null : Environment.GetEnvironmentVariable("TESTRUBY_SIZES_PASSPHRASE");
	private static readonly int Limit = Psram ? 401 * 1024 : 17408;
	// measuring without sending: the first message larger than this is recorded and not sent
	private const int DryAbove = 4096;
	// Ruby signs at most 256 inputs (MAX_TX_INPUTS, main/process/sign_utils.h: "Too many transaction inputs"); without
	// PSRAM the 17 KB limit comes long before
	private const int MaxTxInputs = 256;
	// false while measuring the signing rooms (several large messages): those always go to Ruby
	private static bool _dryAllowed = true;
	// bigprev: the swept number is not a coin count (outputs or inputs of ONE previous transaction): no 256-input cap
	private static bool _sweepNotCoins;
	internal sealed class DryRunException : Exception
	{
		public DryRunException(int bytes) : base($"dry run: message of {bytes} bytes not sent") { }
	}
	private static readonly int UserTimeoutMs = int.Parse(Environment.GetEnvironmentVariable("TESTRUBY_SIZES_TIMEOUT_S") ?? "180", CultureInfo.InvariantCulture) * 1000;
	// the docker container of the emulator: restarted when Ruby hangs
	private static readonly string Container = Environment.GetEnvironmentVariable("TESTRUBY_SIZES_CONTAINER") ?? "";

	private static void RestartEmulator()
	{
		RubyProcessor.Disconnect(_device);
		_client = null;
		if (Container.Length == 0)
			throw new InvalidOperationException("Ruby hangs and TESTRUBY_SIZES_CONTAINER is not set: restart the emulator by hand");
		Console.WriteLine($"   Ruby hangs: docker restart {Container}");
		using (var p = Process.Start(new ProcessStartInfo("docker", $"restart {Container}") { RedirectStandardOutput = true, RedirectStandardError = true })!)
			p.WaitForExit(120_000);
		var end = DateTime.UtcNow.AddMinutes(3);
		while (DateTime.UtcNow < end)
		{
			try
			{
				Thread.Sleep(3000);
				Client().Ping();
				Client().DebugSetMnemonic(_mnemonic, Passphrase);
				return;
			}
			catch (Exception)
			{
				RubyProcessor.Disconnect(_device);
				_client = null;
			}
		}
		throw new InvalidOperationException("the emulator did not come back after a restart");
	}
	private static readonly Network Net = Network.RegTest;
	private static JsonElement J(string json) => JsonDocument.Parse(json).RootElement;
	private static string X(ExtPubKey k) => k.ToString(Net);
	private static string Btc(decimal v) => v.ToString(CultureInfo.InvariantCulture);

	// Counts what the library writes to Ruby: the largest message of an attempt and its method
	internal sealed class CountingTransport : IRubyTransport
	{
		private readonly IRubyTransport _inner;
		public int Max;
		public string MaxMethod = "";
		public int Messages;
		// > 0: the first message larger than this is recorded and NOT sent (DryRunException); DryHit says it happened
		public int DryAbove;
		public bool DryHit;

		public CountingTransport(IRubyTransport inner) => _inner = inner;

		public string Description => _inner.Description;

		public void Reset()
		{
			Max = 0;
			MaxMethod = "";
			Messages = 0;
			DryHit = false;
		}

		public void Write(byte[] data)
		{
			Messages++;
			if (data.Length > Max)
			{
				Max = data.Length;
				try
				{
					MaxMethod = (RubyCbor.Decode(data) as IDictionary<string, object?>)?["method"] as string ?? "";
				}
				catch (Exception)
				{
					MaxMethod = "?";
				}
			}
			if (DryAbove > 0 && data.Length > DryAbove)
			{
				DryHit = true;
				throw new DryRunException(data.Length);
			}
			_inner.Write(data);
		}

		public int Read(byte[] buffer, int offset, int count, int timeoutMs) => _inner.Read(buffer, offset, count, timeoutMs);

		public void Dispose() => _inner.Dispose();
	}

	internal sealed record Attempt(int Coins, bool Ok, int MaxBytes, string Method, int Messages, string Error, long Ms);

	internal sealed class Case
	{
		public string Type { get; set; } = "";
		public string Role { get; set; } = "";
		public string Shape { get; set; } = "";
		public int Levels { get; set; }
		public int MaxCoins { get; set; }
		public int MaxCoinsBytes { get; set; }
		public int FailCoins { get; set; }
		public int FailBytes { get; set; }
		public string FailError { get; set; } = "";
		public string NextCallAfterFail { get; set; } = "";
		public List<Attempt> Attempts { get; set; } = new();
		// attempts where Ruby stopped answering (the emulator was restarted)
		public List<Attempt> Hangs { get; set; } = new();
	}

	private static string _device = "";
	private static string _mnemonic = "";
	private static RubyClient? _client;
	private static CountingTransport? _counter;
	private static readonly List<Case> Results = new();

	// RubyProcessor keeps one client per device: put ours (with the counting transport) in its place
	private static CountingTransport Counter()
	{
		var field = typeof(RubyProcessor).GetField("Clients",
			System.Reflection.BindingFlags.NonPublic | System.Reflection.BindingFlags.Static)!;
		var clients = (Dictionary<string, RubyClient>)field.GetValue(null)!;
		if (_client != null && clients.TryGetValue(_device, out var current) && ReferenceEquals(current, _client))
			return _counter!;
		if (clients.Remove(_device, out var old))
			old.Dispose();
		IRubyTransport inner;
		if (_device.StartsWith("tcp:", StringComparison.OrdinalIgnoreCase))
		{
			var parts = _device.Split(':');
			inner = new RubyTcpTransport(parts[1], int.Parse(parts[2], CultureInfo.InvariantCulture));
		}
		else
			inner = new RubySerialTransport(_device);
		_counter = new CountingTransport(inner);
		// the CI emulator confirms by itself: a sign_psbt that takes minutes is a Ruby that hangs (2026-12-01: 76 key
		// path coins, 16.8 KB, left Ruby at 95 % CPU answering not even ping)
		// the checks of the client (B1: refuse an oversized request here; B3: clean the line after a refusal) are off:
		// this test measures Ruby itself, and Recover below does the cleaning and reports what the next request got
		_client = new RubyClient(_counter) { UserTimeoutMs = UserTimeoutMs, CheckRequestSize = false, CleanLineAfterRefusal = false };
		// TESTRUBY_SIZES_LOG=1: the firmware log (a firmware built with --log-cbor sends it over the RPC connection)
		if (Environment.GetEnvironmentVariable("TESTRUBY_SIZES_LOG") == "1")
			_client.Log = line =>
			{
				Console.WriteLine($"   [ruby] {line}");
				// a firmware assert stops Ruby (CI: halt; M5: reboot): no need to wait for the timeout
				if (line.Contains("Assertion failed", StringComparison.Ordinal))
					throw new TimeoutException($"Ruby did not answer in time (it stopped: {line.Trim()})");
			};
		clients[_device] = _client;
		return _counter;
	}

	private static RubyClient Client()
	{
		Counter();
		return _client!;
	}

	// After a refused message the rest of it stays in Ruby's buffer: the next request also gets an error (id "00").
	// Returns what that next call got; then makes sure Ruby is connected and holds the test words.
	// immediately = false: first wait until Ruby takes the rest of the refused message as stale (TIMEOUT_TICKS, 2-3 s
	// in main/wire.c): the next request then gets one error (id "00") for those bytes and is answered after it.
	private static string Recover(bool immediately = false)
	{
		string next = "";
		var watch = Stopwatch.StartNew();
		if (!immediately)
			Thread.Sleep(3500);
		for (int i = 0; i < 5; i++)
		{
			try
			{
				Client().Ping();
				if (i == 0)
					next = $"ok ({watch.ElapsedMilliseconds} ms)";
				break;
			}
			catch (Exception e)
			{
				if (i == 0)
					next = $"{e.GetType().Name}: {e.Message} ({watch.ElapsedMilliseconds} ms)";
				if (e is not RubyException)
				{
					RubyProcessor.Disconnect(_device);
					_client = null;
					Thread.Sleep(3000);
				}
			}
		}
		try
		{
			var state = Client().GetVersionInfo()["JADE_STATE"] as string;
			if (state != "READY")
				Client().DebugSetMnemonic(_mnemonic, Passphrase);
		}
		catch (Exception e)
		{
			Console.WriteLine($"   recover: {e.Message}");
			RubyProcessor.Disconnect(_device);
			_client = null;
			Thread.Sleep(5000);
			Client().DebugSetMnemonic(_mnemonic, Passphrase);
		}
		return next;
	}

	private static void Clean()
	{
		Recover();
		// TESTRUBY_SIZES_NOCLEAN=1: keep the wallet already loaded (an emulator with a screen asks to confirm every
		// debug_set_mnemonic: load the test words once by hand; used for the docs pictures)
		if (Environment.GetEnvironmentVariable("TESTRUBY_SIZES_NOCLEAN") == "1")
			return;
		Client().DebugCleanReset();
		Client().DebugSetMnemonic(_mnemonic, Passphrase);
	}

	// The most coins that sign: up by doubling from `start` until Ruby refuses (or `cap`), then bisection.
	private static Case Sweep(string type, string role, string shape, int levels, int start, int cap,
		Func<int, (bool ok, string error)> attempt)
	{
		var c = new Case { Type = type, Role = role, Shape = shape, Levels = levels };
		Console.WriteLine($"== {type}, Ruby {role}, {shape}, {levels} fee level{(levels > 1 ? "s" : "")}");
		int lastOk = 0, firstFail = int.MaxValue;
		var n = Math.Max(1, Math.Min(start, cap));
		while (true)
		{
			var counter = Counter();
			counter.Reset();
			var watch = Stopwatch.StartNew();
			(bool ok, string error) r;
			try
			{
				r = attempt(n);
			}
			catch (Exception e)
			{
				r = (false, $"{e.GetType().Name}: {e.Message}");
			}
			var a = new Attempt(n, r.ok, counter.Max, counter.MaxMethod, counter.Messages, r.error, watch.ElapsedMilliseconds);
			c.Attempts.Add(a);
			Console.WriteLine($"   {n,3} coins: {(r.ok ? "signed " : "REFUSED")}  largest message {a.MaxBytes,6} bytes ({a.Method}, {a.Messages} msgs, {a.Ms} ms)"
				+ (r.ok ? "" : $"  error: {r.error}"));
			if (r.ok)
			{
				lastOk = n;
				c.MaxCoins = n;
				c.MaxCoinsBytes = a.MaxBytes;
			}
			else
			{
				var hang = r.error.Contains("did not answer in time");
				if (n < firstFail)
				{
					firstFail = n;
					c.FailCoins = n;
					c.FailBytes = a.MaxBytes;
					c.FailError = hang ? $"HANG (no answer in {UserTimeoutMs / 1000} s): {r.error}" : r.error;
				}
				if (hang)
				{
					c.Hangs.Add(new Attempt(n, false, a.MaxBytes, a.Method, a.Messages, r.error, a.Ms));
					RestartEmulator();
				}
				else
				{
				// the first refusal of each case: the next request right away, as a user who tries again at once
				var first = c.NextCallAfterFail.Length == 0;
				var next = Recover(immediately: first);
				if (first)
				{
					c.NextCallAfterFail = next;
					Console.WriteLine($"   the next request right after the refusal: {next}");
				}
				}
			}
			if (firstFail == int.MaxValue)
			{
				if (n >= cap)
					break;
				n = Math.Min(n * 2, cap);
			}
			else
			{
				if (firstFail - lastOk <= 1)
					break;
				n = (lastOk + firstFail) / 2;
			}
		}
		Console.WriteLine($"   => at most {c.MaxCoins} coins ({c.MaxCoinsBytes} bytes)"
			+ (c.FailCoins > 0 ? $"; {c.FailCoins} coins: {c.FailBytes} bytes, \"{c.FailError}\"; next call: {c.NextCallAfterFail}" : $" (cap {cap} reached)"));
		Results.Add(c);
		return c;
	}

	// PSRAM: the largest coin count whose message fits, measured without sending (doubling from `start`, then
	// bisection); then two real attempts: that count (must sign) and one more (must be refused).
	private static Case DrySweep(string type, string role, string shape, int levels, int start, int cap,
		Func<int, (bool ok, string error)> attempt)
	{
		var c = new Case { Type = type, Role = role, Shape = shape, Levels = levels };
		Console.WriteLine($"== {type}, Ruby {role}, {shape}, {levels} fee level{(levels > 1 ? "s" : "")}");
		var sizes = new Dictionary<int, (int bytes, string error)>();
		(int bytes, string error) Size(int n)
		{
			if (sizes.TryGetValue(n, out var known))
				return known;
			var counter = Counter();
			counter.Reset();
			counter.DryAbove = DryAbove;
			(bool ok, string error) r;
			try { r = attempt(n); }
			catch (Exception e) { r = (false, $"{e.GetType().Name}: {e.Message}"); }
			finally { counter.DryAbove = 0; }
			// the dry run leaves the library without an answer: a new connection for the next call
			if (counter.DryHit)
			{
				RubyProcessor.Disconnect(_device);
				_client = null;
			}
			(int bytes, string error) res = (counter.Max, counter.DryHit || r.ok ? "" : r.error);
			Console.WriteLine($"   {n,4} coins: message {res.bytes,7} bytes{(res.error.Length > 0 ? "  error: " + res.error : res.bytes > Limit ? "  (over the limit)" : "")}");
			return sizes[n] = res;
		}
		bool Fits(int n) { if (n > MaxTxInputs && !_sweepNotCoins) return false; var sz = Size(n); return sz.error.Length == 0 && sz.bytes <= Limit; }
		int lastOk = 0, firstFail = int.MaxValue;
		var m = Math.Max(1, Math.Min(start, cap));
		while (true)
		{
			if (Fits(m)) lastOk = Math.Max(lastOk, m); else firstFail = Math.Min(firstFail, m);
			if (firstFail == int.MaxValue)
			{
				if (m >= cap) break;
				m = Math.Min(m * 2, cap);
			}
			else if (lastOk == 0)
			{
				if (firstFail == 1) break;
				m = Math.Max(1, firstFail / 2);
			}
			else
			{
				if (firstFail - lastOk <= 1) break;
				m = (lastOk + firstFail) / 2;
			}
		}
		// the real attempts: the count that fits must sign and one more must be refused. When Ruby cannot sign what fits
		// (2026-12-01, PSRAM: the parsed PSBT fills the internal RAM and the 12 KB task of the group checks cannot be
		// created: assert, Ruby stops), bisection down with real attempts.
		Recover();
		bool Real(int n)
		{
			var counter = Counter();
			counter.Reset();
			var watch = Stopwatch.StartNew();
			(bool ok, string error) r;
			try { r = attempt(n); }
			catch (Exception e) { r = (false, $"{e.GetType().Name}: {e.Message}"); }
			var a = new Attempt(n, r.ok, counter.Max, counter.MaxMethod, counter.Messages, r.error, watch.ElapsedMilliseconds);
			c.Attempts.Add(a);
			var hang = !r.ok && r.error.Contains("did not answer in time");
			Console.WriteLine($"   REAL {n,4} coins: {(r.ok ? "signed " : hang ? "HANG   " : "REFUSED")}  largest message {a.MaxBytes,7} bytes ({a.Method}, {a.Messages} msgs, {a.Ms} ms)"
				+ (r.ok ? "" : $"  error: {r.error}"));
			if (r.ok)
			{
				if (n > c.MaxCoins) { c.MaxCoins = n; c.MaxCoinsBytes = a.MaxBytes; }
				return true;
			}
			if (c.FailCoins == 0 || n < c.FailCoins)
			{
				c.FailCoins = n;
				c.FailBytes = a.MaxBytes;
				c.FailError = hang ? $"HANG (no answer in {UserTimeoutMs / 1000} s): {r.error}" : r.error;
			}
			if (hang)
			{
				c.Hangs.Add(a);
				RestartEmulator();
			}
			else
			{
				var first = c.NextCallAfterFail.Length == 0;
				var next = Recover(immediately: first);
				if (first)
				{
					c.NextCallAfterFail = next;
					Console.WriteLine($"   the next request right after the refusal: {next}");
				}
			}
			return false;
		}
		if (lastOk > 0)
		{
			if (Real(lastOk))
			{
				if (firstFail != int.MaxValue)
					Real(firstFail);
			}
			else
			{
				int realOk = 0, realFail = lastOk;
				while (realFail - realOk > 1)
				{
					var mid = (realOk + realFail) / 2;
					if (Real(mid)) realOk = mid; else realFail = mid;
				}
			}
		}
		else if (firstFail != int.MaxValue)
			Real(firstFail);
		if (firstFail == int.MaxValue)
			Console.WriteLine($"   (cap {cap} reached)");
		Console.WriteLine($"   => at most {c.MaxCoins} coins ({c.MaxCoinsBytes} bytes)"
			+ (c.FailCoins > 0 ? $"; {c.FailCoins} coins: {c.FailBytes} bytes, \"{c.FailError}\"; next call: {c.NextCallAfterFail}" : ""));
		Results.Add(c);
		return c;
	}

	// TESTRUBY_SIZES_PROBE=74,75,76: exactly these coin counts, each from a restarted emulator (no bisection)
	private static readonly int[] Probe = (Environment.GetEnvironmentVariable("TESTRUBY_SIZES_PROBE") ?? "")
		.Split(',', StringSplitOptions.RemoveEmptyEntries).Select(s => int.Parse(s.Trim(), CultureInfo.InvariantCulture)).ToArray();

	private static Case Measure(string type, string role, string shape, int levels, int start, int cap,
		Func<int, (bool ok, string error)> attempt)
	{
		// TESTRUBY_SIZES_CASE=<text>[;<text>...]: only the cases whose "type|role|shape|levels" contains one of them
		var only = (Environment.GetEnvironmentVariable("TESTRUBY_SIZES_CASE") ?? "").Split(';', StringSplitOptions.RemoveEmptyEntries);
		var key = $"{type}|{role}|{shape}|{levels}";
		if (only.Length > 0 && !only.Any(o => key.Contains(o, StringComparison.OrdinalIgnoreCase)))
			return new Case { Type = type, Role = role, Shape = shape, Levels = levels };
		if (Probe.Length == 0)
			return Psram && _dryAllowed ? DrySweep(type, role, shape, levels, start, cap, attempt) : Sweep(type, role, shape, levels, start, cap, attempt);
		var c = new Case { Type = type, Role = role, Shape = shape + " (probe)", Levels = levels };
		Console.WriteLine($"== PROBE {type}, Ruby {role}, {shape}, {levels} fee level{(levels > 1 ? "s" : "")}");
		foreach (var n in Probe)
		{
			if (Container.Length > 0)
				RestartEmulator();
			var counter = Counter();
			counter.Reset();
			var watch = Stopwatch.StartNew();
			(bool ok, string error) r;
			try { r = attempt(n); }
			catch (Exception e) { r = (false, $"{e.GetType().Name}: {e.Message}"); }
			var a = new Attempt(n, r.ok, counter.Max, counter.MaxMethod, counter.Messages, r.error, watch.ElapsedMilliseconds);
			c.Attempts.Add(a);
			var hang = !r.ok && r.error.Contains("did not answer in time");
			Console.WriteLine($"   {n,3} coins: {(r.ok ? "signed " : hang ? "HANG   " : "REFUSED")}  largest message {a.MaxBytes,6} bytes ({a.Method}, {a.Messages} msgs, {a.Ms} ms)"
				+ (r.ok ? "" : $"  error: {r.error}"));
			if (hang)
				c.Hangs.Add(a);
		}
		Results.Add(c);
		return c;
	}

	private static string FakeTxId() => new uint256(RandomUtils.GetBytes(32)).ToString();

	public static void Run(string device, string mnemonic, Action<string, bool, string> check)
	{
		_device = device;
		_mnemonic = mnemonic;
		var info = Client().GetVersionInfo();
		var spiram = info.TryGetValue("JADE_FREE_SPIRAM", out var s) && s is long l ? l : -1;
		Console.WriteLine($"== Ruby {info["JADE_VERSION"]} on {device}, free SPIRAM {spiram}");
		if (Psram)
			check("the emulator has PSRAM (the 401 KB limit applies)", spiram > 0, $"free SPIRAM {spiram}");
		else
			check("the emulator has no PSRAM (the M5Stack Basic's 17 KB limit applies)", spiram == 0, $"free SPIRAM {spiram}");
		Clean();

		var only = (Environment.GetEnvironmentVariable("TESTRUBY_SIZES") ?? "").Split(',', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries);
		bool Want(string what) => only.Length == 0 || only.Contains(what);
		var dest = new Key().PubKey.GetAddress(ScriptPubKeyType.TaprootBIP86, Net).ToString();
		var taproot = KeyPath.Parse("m/86'/1'/0'");
		var rubyT = ExtPubKey.Parse(Client().GetXpub(Net, taproot), Net);
		string RubyR() => X(rubyT.Derive(2));
		string RubyC() => X(rubyT.Derive(3));

		// ---------------------------------------------------------------- Delegated (30) / Multi Signature (60)
		// participants with keys in the scripts: n (Delegated: the members, the owner is software; Multi Signature:
		// every signer, the creator software); Ruby is one of them; k sign.
		(GroupSDT g, List<ExtKey> others) TaprootShape(bool multisig, int n, int k, bool rubyOwner)
		{
			var others = Enumerable.Range(0, n + 1).Select(_ => new ExtKey().Derive(taproot)).ToList();
			ContactItem Member(string name, ExtPubKey account) => new ContactItem
			{ ContactUserName = name, ExtPubKeyMultiSigReceiving = X(account.Derive(2)), ExtPubKeyMultiSigChange = X(account.Derive(3)) };
			var contacts = new List<ContactItem>();
			var inScripts = multisig ? n - 1 : n;
			for (int i = 0; i < inScripts; i++)
				contacts.Add(i == 0 && !rubyOwner ? Member("Ruby", rubyT) : Member($"P{i}", others[i].Neuter()));
			var owner = rubyOwner ? rubyT : others[n].Neuter();
			return (new GroupSDT
			{
				GroupId = Guid.NewGuid(), GroupType = multisig ? DelegatedMultiSigSpend.MultiSignatureGroupType : (short)30,
				GroupName = $"Size {k}of{n}", AmIGroupOwner = rubyOwner, IsActive = true, MinimumShares = (short)k,
				ExtPubKeyMultiSigReceiving = X(owner.Derive(2)), ExtPubKeyMultiSigChange = X(owner.Derive(3)),
				Contact = contacts
			}, others);
		}

		// coins of 0.01 at receiving addresses 0..n-1; the payment needs all of them (change about 0.005)
		List<object> Coins(Func<int, string> address, int n) => Enumerable.Range(0, n)
			.Select(i => (object)new { TxId = FakeTxId(), Vout = 0, AmountBtc = "0.01", Sequence = i, IsChange = false, Address = address(i) })
			.ToList();
		string Amount(int n) => Btc(n * 0.01m - 0.005m);
		// TESTRUBY_SIZES_PERCENT: the higher fee of the 2-level runs (default +10 %; the docs pictures use +50)
		string Percents(int levels) => levels switch { 1 => "", 2 => Environment.GetEnvironmentVariable("TESTRUBY_SIZES_PERCENT") ?? "10", 3 => "10,50", _ => "10,20,50" };
		Func<int, string> Cached(Func<int, string> make)
		{
			var cache = new Dictionary<int, string>();
			return i => cache.TryGetValue(i, out var a) ? a : cache[i] = make(i);
		}
		(bool, string) Result(JsonElement r) => r.GetProperty("success").GetBoolean()
			? (true, "")
			: (false, r.TryGetProperty("error", out var e) ? e.GetString() ?? "" : "");
		int InputsOf(string bundle) => PSBT.Parse(J(bundle).GetProperty("Levels")[0].GetProperty("Psbt").GetString()!, Net).Inputs.Count;

		void Member(bool multisig, int n, int k, int levels, bool rubyLast, int start, int cap)
		{
			Clean();
			var (g, others) = TaprootShape(multisig, n, k, false);
			var dp = new DelegatedProcessor();
			dp.FromSDT(g);
			var addr = Cached(i => J(dp.CreateAddress(i, false, "RegTest")).GetProperty("address").GetString()!);
			var change = J(dp.CreateAddress(0, true, "RegTest")).GetProperty("address").GetString()!;
			Measure(multisig ? "Multi Signature (60)" : "Delegated (30)", rubyLast ? "member, last signer" : "member, first signer",
				$"{k} of {n}", levels, start, cap, coins =>
				{
					var built = J(dp.BuildSpend(JsonSerializer.Serialize(Coins(addr, coins)), dest, Amount(coins), change, "0.0001",
						Percents(levels), false, "RegTest"));
					if (!built.GetProperty("success").GetBoolean())
						return (false, "build: " + built.GetProperty("error").GetString());
					var bundle = built.GetProperty("bundle").GetString()!;
					if (InputsOf(bundle) != coins)
						return (false, $"build used {InputsOf(bundle)} coins of {coins}");
					if (rubyLast)
					{
						// the other k-1 signers (software) first, every level; Ruby signs last, keeping the calculated fee: with 2 levels
						// it signs both (the higher one stays as a pre-signed bump)
						for (int i = 1; i < k; i++)
						{
							var s = J(dp.SignSpend(bundle, others[i].Derive(2).ToString(Net), others[i].Derive(3).ToString(Net), -1, "RegTest"));
							if (!s.GetProperty("success").GetBoolean())
								return (false, "software signer: " + s.GetProperty("error").GetString());
							bundle = s.GetProperty("bundle").GetString()!;
						}
						Counter().Reset();
						return Result(J(dp.SignSpendWithRuby(bundle, _device, RubyR(), RubyC(), 0, "RegTest")));
					}
					return Result(J(dp.SignSpendWithRuby(bundle, _device, RubyR(), RubyC(), -1, "RegTest")));
				});
		}

		if (Want("delegated"))
		{
			// 2026-12-02 (roadmap 13.1): at most ONE higher fee, so 1 or 2 levels (the 4-level runs are gone)
			var shapes = Psram
				? new[] { (3, 2, 256, 128), (4, 2, 256, 128), (5, 3, 128, 64), (6, 3, 64, 32), (7, 4, 32, 16), (8, 4, 16, 8), (9, 5, 8, 4), (10, 5, 4, 2), (15, 2, 64, 32) }
				: new[] { (3, 2, 30, 16), (4, 2, 20, 10), (5, 3, 8, 4), (6, 3, 4, 2), (7, 4, 2, 1), (8, 4, 1, 1), (15, 2, 3, 1) };
			var capM = Psram ? 4000 : 80;
			foreach (var (n, k, s1, s2) in shapes)
			{
				Member(false, n, k, 1, false, s1, capM);
				Member(false, n, k, 2, false, s2, capM);
			}
			// the last signer: 1 level (no higher fee, or he pays the higher one now) and 2 (he keeps the normal fee and
			// signs both: the higher one stays as a pre-signed bump)
			foreach (var (n, k, s1, s2) in Psram ? new[] { (3, 2, 256, 128), (5, 3, 128, 64) } : new[] { (3, 2, 30, 16), (5, 3, 8, 4) })
			{
				Member(false, n, k, 1, true, s1, capM);
				Member(false, n, k, 2, true, s2, capM);
			}
		}
		if (Want("multisig"))
		{
			var capM = Psram ? 4000 : 80;
			foreach (var (n, k, s1, s2) in Psram ? new[] { (3, 2, 256, 128), (5, 3, 128, 64), (8, 4, 16, 8) } : new[] { (3, 2, 30, 16), (5, 3, 8, 4), (8, 4, 1, 1) })
			{
				Member(true, n, k, 1, false, s1, capM);
				Member(true, n, k, 2, false, s2, capM);
				Member(true, n, k, 1, true, s1, capM);
				Member(true, n, k, 2, true, s2, capM);
			}
		}
		if (Want("owner"))
		{
			Clean();
			var (g, _) = TaprootShape(false, 3, 2, true);
			var dp = new DelegatedProcessor();
			dp.FromSDT(g);
			var addr = Cached(i => J(dp.CreateAddress(i, false, "RegTest")).GetProperty("address").GetString()!);
			var change = J(dp.CreateAddress(0, true, "RegTest")).GetProperty("address").GetString()!;
			Measure("Delegated (30)", "owner alone (key path)", "2 of 3", 1, Psram ? 1024 : 64, Psram ? 8000 : 400, coins =>
				Result(J(dp.OwnerSpendWithRuby(JsonSerializer.Serialize(Coins(addr, coins)), dest, Amount(coins), change, "0.0001", false,
					_device, RubyR(), RubyC(), "RegTest"))));
		}

		// ---------------------------------------------------------------- Advanced (MuSig2) 80 / 90, signing rooms
		if (Want("adv"))
		{
			// 80: software owner, members Ruby + P1..; 90: Ruby created it ("owner" = one more signer), P1..
			void Room(bool advMulti, int n, int k, bool everybody, int start, int cap)
			{
				Clean();
				var others = Enumerable.Range(0, n + 1).Select(_ => new ExtKey().Derive(taproot)).ToList();
				var contacts = new List<ContactItem>();
				var inLeaves = advMulti ? n - 1 : n;
				var pubs = new Dictionary<string, ExtPubKey>();
				for (int i = 0; i < inLeaves; i++)
				{
					var isRuby = !advMulti && i == 0;
					var name = isRuby ? "Ruby" : $"P{i + (advMulti ? 1 : 0)}";
					var account = isRuby ? rubyT : others[i].Neuter();
					pubs[name] = account;
					contacts.Add(new ContactItem { ContactUserName = name, ExtPubKeyMultiSigReceiving = X(account.Derive(2)), ExtPubKeyMultiSigChange = X(account.Derive(3)) });
				}
				var ownerKey = advMulti ? rubyT : others[n].Neuter();
				var g = new GroupSDT
				{
					GroupId = Guid.NewGuid(), GroupType = (short)(advMulti ? 90 : 80), GroupName = $"Size room {k}of{n}",
					AmIGroupOwner = advMulti, IsActive = true, MinimumShares = (short)k,
					ExtPubKeyMultiSigReceiving = X(ownerKey.Derive(2)), ExtPubKeyMultiSigChange = X(ownerKey.Derive(3)), Contact = contacts
				};
				var rubyName = advMulti ? "owner" : "Ruby";
				var signers = everybody
					? new[] { rubyName }.Concat(pubs.Keys.Where(p => p != rubyName)).ToList()
					: new[] { rubyName }.Concat(pubs.Keys.Where(p => p != rubyName).Take(k - 1)).ToList();
				var mp = new MuSig2Processor();
				mp.FromSDT(g);
				var reg = J(mp.RegisterGroupWithRuby(_device, RubyR(), RubyC(), "RegTest"));
				Console.WriteLine($"   registered on Ruby: {reg.GetProperty("success").GetBoolean()} {(reg.TryGetProperty("status", out var st) ? st.GetString() : "")} {reg.GetProperty("error").GetString()}");
				var addr = Cached(i => J(mp.CreateAddress(i, false, "RegTest")).GetProperty("address").GetString()!);
				var change = J(mp.CreateAddress(0, true, "RegTest")).GetProperty("address").GetString()!;
				Measure(advMulti ? "Advanced Multi (90)" : "Advanced Delegated (80)",
					everybody ? "signer, everybody together (key path)" : "signer, room by leaf",
					everybody ? $"{n} signers" : $"{k} of {n}", 1, start, cap, coins =>
					{
						var built = J(mp.BuildSession(JsonSerializer.Serialize(Coins(addr, coins)), dest, Amount(coins), change, 0, "0.0002", false,
							everybody ? "all" : JsonSerializer.Serialize(signers), "RegTest"));
						if (!built.GetProperty("success").GetBoolean())
							return (false, "session: " + built.GetProperty("error").GetString());
						var session = built.GetProperty("session").GetString()!;
						var nonces = new Dictionary<string, string>();
						foreach (var name in signers)
						{
							var r = name == rubyName
								? J(mp.CreateNoncesWithRuby(session, _device, RubyR(), RubyC(), "RegTest"))
								: J(mp.CreateNonces(session, X(pubs[name].Derive(2)), X(pubs[name].Derive(3)), "RegTest"));
							if (!r.GetProperty("success").GetBoolean())
								return (false, $"round 1 ({name}): " + r.GetProperty("error").GetString());
							nonces[r.GetProperty("signer").GetString()!] = r.GetProperty("publicNonces").GetString()!;
						}
						var map = "{" + string.Join(",", nonces.Select(p => JsonSerializer.Serialize(p.Key) + ":" + p.Value)) + "}";
						return Result(J(mp.SignWithRuby(session, map, _device, RubyR(), RubyC(), "RegTest")));
					});
			}
			// several large messages (nonces, then the signature): always measured on Ruby
			_dryAllowed = false;
			var capR = Psram ? 64 : 40;
			Room(false, 3, 2, false, 16, capR);
			Room(false, 5, 3, false, 16, capR);
			Room(true, 3, 2, false, 16, capR);
			Room(true, 5, 3, false, 16, capR);
			Room(true, 3, 3, true, 16, capR);
			Room(true, 5, 5, true, 16, capR);
			_dryAllowed = true;
		}

		// ---------------------------------------------------------------- Legacy (50), P2SH-P2WSH
		if (Want("legacy"))
		{
			var accountPath = KeyPath.Parse("m/48'/1'/0'/1'");
			var rubyAccount = ExtPubKey.Parse(Client().GetXpub(Net, accountPath), Net);
			var rubyFp = Client().GetMasterFingerprint(Net);
			string Origin(HDFingerprint fp, ExtPubKey account) => $"[{fp}/48'/1'/0'/1']{X(account)}";
			void Legacy(int n, int k, int levels, bool rubyLast, int start, int cap)
			{
				Clean();
				// owner A (software) + n-1 contacts, Ruby the first contact; every member gave his account key (registered)
				var masters = Enumerable.Range(0, n).Select(_ => new ExtKey()).ToList();
				var accounts = masters.Select(m => m.Derive(accountPath)).ToList();
				var contacts = new List<ContactItem>
				{
					new ContactItem { ContactUserName = "Ruby", ExtPubKeyMultiSigReceiving = X(rubyAccount.Derive(0)), ExtPubKeyMultiSigChange = X(rubyAccount.Derive(1)),
						ExtPubKeyMultiSigAccount = Origin(rubyFp, rubyAccount) }
				};
				for (int i = 1; i < n - 1; i++)
					contacts.Add(new ContactItem { ContactUserName = $"P{i}", ExtPubKeyMultiSigReceiving = X(accounts[i].Derive(0).Neuter()),
						ExtPubKeyMultiSigChange = X(accounts[i].Derive(1).Neuter()), ExtPubKeyMultiSigAccount = Origin(masters[i].GetPublicKey().GetHDFingerPrint(), accounts[i].Neuter()) });
				var g = new GroupSDT
				{
					GroupId = Guid.NewGuid(), GroupType = 50, GroupName = $"RubyReg {k}of{n}", AmIGroupOwner = true, IsActive = true,
					MinimumShares = (short)k,
					ExtPubKeyMultiSigReceiving = X(accounts[0].Derive(0).Neuter()), ExtPubKeyMultiSigChange = X(accounts[0].Derive(1).Neuter()),
					ExtPubKeyMultiSigAccount = Origin(masters[0].GetPublicKey().GetHDFingerPrint(), accounts[0].Neuter()),
					Contact = contacts
				};
				var gp = new GroupProcessor();
				gp.FromSDT(g);
				var addr = Cached(i => J(gp.CreateLegacyAddress(i, false, "RegTest")).GetProperty("address").GetString()!);
				var change = J(gp.CreateLegacyAddress(0, true, "RegTest")).GetProperty("address").GetString()!;
				// the software signers: the owner (accounts[0]) and P1..P(n-2)
				var software = accounts.Take(n - 1).ToList();
				Measure("Legacy (50)", rubyLast ? "member, last signer" : "member, first signer", $"{k} of {n}", levels, start, cap, coins =>
				{
					var built = J(gp.BuildLegacySpend(JsonSerializer.Serialize(Coins(addr, coins)), dest, Amount(coins), change, "0.0001",
						Percents(levels), false, "RegTest"));
					if (!built.GetProperty("success").GetBoolean())
						return (false, "build: " + built.GetProperty("error").GetString());
					var bundle = built.GetProperty("bundle").GetString()!;
					if (InputsOf(bundle) != coins)
						return (false, $"build used {InputsOf(bundle)} coins of {coins}");
					if (rubyLast)
					{
						for (int i = 0; i < k - 1; i++)
						{
							var s = J(gp.SignLegacySpend(bundle, software[i].Derive(0).ToString(Net), software[i].Derive(1).ToString(Net), -1, "RegTest"));
							if (!s.GetProperty("success").GetBoolean())
								return (false, "software signer: " + s.GetProperty("error").GetString());
							bundle = s.GetProperty("bundle").GetString()!;
						}
						Counter().Reset();
						return Result(J(gp.SignLegacySpendWithRuby(bundle, _device, X(rubyAccount.Derive(0)), X(rubyAccount.Derive(1)), 0, "RegTest")));
					}
					return Result(J(gp.SignLegacySpendWithRuby(bundle, _device, X(rubyAccount.Derive(0)), X(rubyAccount.Derive(1)), -1, "RegTest")));
				});
			}
			foreach (var (n, k) in new[] { (3, 2), (5, 3), (15, 15) })
			{
				var capL = Psram ? 8000 : 200;
				Legacy(n, k, 1, false, Psram ? 256 : 16, capL);
				Legacy(n, k, 2, false, Psram ? 128 : 8, capL);
				Legacy(n, k, 1, true, Psram ? 256 : 16, capL);
				Legacy(n, k, 2, true, Psram ? 128 : 8, capL);
			}
		}

		// ---------------------------------------------------------------- SegWit groups (ruby-1.0.5, 2026-12-10)
		// Delegated 35 (P2WSH, members = chains 2/3 of the BIP84 account) and Multi Signature 50 (wsh(sortedmulti), BIP48
		// 2'). Since 1.0.5 every coin travels with the transaction that created it (non_witness_utxo). Each coin here
		// comes from its own funding transaction as a personal wallet pays a group: 1 P2WPKH input (with its witness),
		// the coin and a change output (TESTRUBY_SIZES_PREVINS: inputs of that funding transaction, default 1).
		if (Want("segwit") || Want("segdel") || Want("segms") || Want("segowner") || Want("wallet84") || Want("tev") || Want("bigprev"))
		{
			var prevIns = int.Parse(Environment.GetEnvironmentVariable("TESTRUBY_SIZES_PREVINS") ?? "1", CultureInfo.InvariantCulture);
			// TESTRUBY_SIZES_PREVOUTS: outputs of each funding transaction (default 2: the coin and a change); more = a
			// coin paid by a batch payout (an exchange withdrawal paying many people in one transaction)
			var prevOuts = int.Parse(Environment.GetEnvironmentVariable("TESTRUBY_SIZES_PREVOUTS") ?? "2", CultureInfo.InvariantCulture);
			// the other outputs of a funding transaction: a change (0.0123) and then P2WPKH outputs of other people
			void OtherOutputs(Transaction tx)
			{
				for (int o = 1; o < prevOuts; o++)
					tx.Outputs.Add(Money.Coins(o == 1 ? 0.0123m : 0.0001m), new Script(OpcodeType.OP_0, Op.GetPushOp(RandomUtils.GetBytes(20))));
			}
			var ruby84 = ExtPubKey.Parse(Client().GetXpub(Net, KeyPath.Parse("m/84'/1'/0'")), Net);
			(List<object> coins, string prevTxs) Funded(Func<int, string> address, int n)
			{
				var coins = new List<object>();
				var hexes = new List<string>();
				for (int i = 0; i < n; i++)
				{
					var tx = Net.CreateTransaction();
					for (int j = 0; j < prevIns; j++)
					{
						var txin = tx.Inputs.Add(new OutPoint(uint256.Parse(FakeTxId()), 1));
						txin.WitScript = new WitScript(new[] { RandomUtils.GetBytes(72), new Key().PubKey.ToBytes() });
					}
					tx.Outputs.Add(Money.Coins(0.01m), BitcoinAddress.Create(address(i), Net));
					OtherOutputs(tx);
					coins.Add(new { TxId = tx.GetHash().ToString(), Vout = 0, AmountBtc = "0.01", Sequence = i, IsChange = false, Address = address(i) });
					hexes.Add(tx.ToHex());
				}
				return (coins, JsonSerializer.Serialize(hexes));
			}
			var capS = Psram ? 4000 : 120;

			// Delegated 35: software owner, n members (Ruby the first), k sign
			void SegDel(int n, int k, int levels, bool rubyLast, bool withPrev, int start)
			{
				Clean();
				var others = Enumerable.Range(0, n + 1).Select(_ => new ExtKey().Derive(KeyPath.Parse("m/84'/1'/0'"))).ToList();
				var contacts = new List<ContactItem>
				{ new ContactItem { ContactUserName = "Ruby", ExtPubKeyMultiSigReceiving = X(ruby84.Derive(2)), ExtPubKeyMultiSigChange = X(ruby84.Derive(3)) } };
				for (int i = 1; i < n; i++)
					contacts.Add(new ContactItem { ContactUserName = $"P{i}", ExtPubKeyMultiSigReceiving = X(others[i].Neuter().Derive(2)), ExtPubKeyMultiSigChange = X(others[i].Neuter().Derive(3)) });
				var g = new GroupSDT
				{
					GroupId = Guid.NewGuid(), GroupType = 35, GroupName = $"SegSize {k}of{n}", AmIGroupOwner = true, IsActive = true,
					MinimumShares = (short)k, ExtPubKeyMultiSigReceiving = X(others[n].Neuter().Derive(2)), ExtPubKeyMultiSigChange = X(others[n].Neuter().Derive(3)),
					Contact = contacts
				};
				var dp = new DelegatedProcessor();
				dp.FromSDT(g);
				var addr = Cached(i => J(dp.CreateAddress(i, false, "RegTest")).GetProperty("address").GetString()!);
				var change = J(dp.CreateAddress(0, true, "RegTest")).GetProperty("address").GetString()!;
				Measure("Delegated SegWit (35)" + (withPrev ? "" : ", WITHOUT previous txs"), rubyLast ? "member, last signer" : "member, first signer",
					$"{k} of {n}", levels, start, capS, coins =>
					{
						var (list, prevTxs) = Funded(addr, coins);
						var built = J(dp.BuildSpend(JsonSerializer.Serialize(list), dest, Amount(coins), change, "0.0001", Percents(levels), false, "RegTest"));
						if (!built.GetProperty("success").GetBoolean())
							return (false, "build: " + built.GetProperty("error").GetString());
						var bundle = built.GetProperty("bundle").GetString()!;
						if (InputsOf(bundle) != coins)
							return (false, $"build used {InputsOf(bundle)} coins of {coins}");
						var level = -1;
						if (rubyLast)
						{
							for (int i = 1; i < k; i++)
							{
								var s = J(dp.SignSpend(bundle, others[i].Derive(2).ToString(Net), others[i].Derive(3).ToString(Net), -1, "RegTest"));
								if (!s.GetProperty("success").GetBoolean())
									return (false, "software signer: " + s.GetProperty("error").GetString());
								bundle = s.GetProperty("bundle").GetString()!;
							}
							Counter().Reset();
							level = 0;
						}
						return Result(J(withPrev
							? dp.SignSpendWithRubyTx(bundle, _device, X(ruby84.Derive(2)), X(ruby84.Derive(3)), level, "RegTest", prevTxs)
							: dp.SignSpendWithRuby(bundle, _device, X(ruby84.Derive(2)), X(ruby84.Derive(3)), level, "RegTest")));
					});
			}

			// Multi Signature 50 native: software creator + n-1 contacts (Ruby the first), k sign
			var msPath = KeyPath.Parse("m/48'/1'/0'/2'");
			var rubyMs = ExtPubKey.Parse(Client().GetXpub(Net, msPath), Net);
			var rubyFp = Client().GetMasterFingerprint(Net);
			string MsOrigin(HDFingerprint fp, ExtPubKey account) => $"[{fp}/48'/1'/0'/2']{X(account)}";
			void SegMs(int n, int k, int levels, bool rubyLast, int start)
			{
				Clean();
				var masters = Enumerable.Range(0, n).Select(_ => new ExtKey()).ToList();
				var accounts = masters.Select(m => m.Derive(msPath)).ToList();
				var contacts = new List<ContactItem>
				{
					new ContactItem { ContactUserName = "Ruby", ExtPubKeyMultiSigReceiving = X(rubyMs.Derive(0)), ExtPubKeyMultiSigChange = X(rubyMs.Derive(1)),
						ExtPubKeyMultiSigAccount = MsOrigin(rubyFp, rubyMs) }
				};
				for (int i = 1; i < n - 1; i++)
					contacts.Add(new ContactItem { ContactUserName = $"P{i}", ExtPubKeyMultiSigReceiving = X(accounts[i].Derive(0).Neuter()),
						ExtPubKeyMultiSigChange = X(accounts[i].Derive(1).Neuter()), ExtPubKeyMultiSigAccount = MsOrigin(masters[i].GetPublicKey().GetHDFingerPrint(), accounts[i].Neuter()) });
				var g = new GroupSDT
				{
					GroupId = Guid.NewGuid(), GroupType = 50, GroupName = $"SegMs {k}of{n}", AmIGroupOwner = true, IsActive = true,
					MinimumShares = (short)k,
					ExtPubKeyMultiSigReceiving = X(accounts[0].Derive(0).Neuter()), ExtPubKeyMultiSigChange = X(accounts[0].Derive(1).Neuter()),
					ExtPubKeyMultiSigAccount = MsOrigin(masters[0].GetPublicKey().GetHDFingerPrint(), accounts[0].Neuter()),
					Contact = contacts
				};
				var gp = new GroupProcessor();
				gp.FromSDT(g);
				var addr = Cached(i => J(gp.CreateLegacyAddress(i, false, "RegTest")).GetProperty("address").GetString()!);
				var change = J(gp.CreateLegacyAddress(0, true, "RegTest")).GetProperty("address").GetString()!;
				var software = accounts.Take(n - 1).ToList();
				Measure("Multi Signature SegWit (50)", rubyLast ? "member, last signer" : "member, first signer", $"{k} of {n}", levels, start, capS, coins =>
				{
					var (list, prevTxs) = Funded(addr, coins);
					var built = J(gp.BuildLegacySpend(JsonSerializer.Serialize(list), dest, Amount(coins), change, "0.0001", Percents(levels), false, "RegTest"));
					if (!built.GetProperty("success").GetBoolean())
						return (false, "build: " + built.GetProperty("error").GetString());
					var bundle = built.GetProperty("bundle").GetString()!;
					if (InputsOf(bundle) != coins)
						return (false, $"build used {InputsOf(bundle)} coins of {coins}");
					var level = -1;
					if (rubyLast)
					{
						for (int i = 0; i < k - 1; i++)
						{
							var s = J(gp.SignLegacySpend(bundle, software[i].Derive(0).ToString(Net), software[i].Derive(1).ToString(Net), -1, "RegTest"));
							if (!s.GetProperty("success").GetBoolean())
								return (false, "software signer: " + s.GetProperty("error").GetString());
							bundle = s.GetProperty("bundle").GetString()!;
						}
						Counter().Reset();
						level = 0;
					}
					return Result(J(gp.SignLegacySpendWithRubyTx(bundle, _device, X(rubyMs.Derive(0)), X(rubyMs.Derive(1)), level, "RegTest", prevTxs)));
				});
			}

			// Delegated 35, Ruby the owner spending alone
			void SegOwner(int n, int k, int start)
			{
				Clean();
				var others = Enumerable.Range(0, n).Select(_ => new ExtKey().Derive(KeyPath.Parse("m/84'/1'/0'"))).ToList();
				var g = new GroupSDT
				{
					GroupId = Guid.NewGuid(), GroupType = 35, GroupName = $"SegOwn {k}of{n}", AmIGroupOwner = true, IsActive = true,
					MinimumShares = (short)k, ExtPubKeyMultiSigReceiving = X(ruby84.Derive(2)), ExtPubKeyMultiSigChange = X(ruby84.Derive(3)),
					Contact = others.Select((o, i) => new ContactItem { ContactUserName = $"P{i}", ExtPubKeyMultiSigReceiving = X(o.Neuter().Derive(2)), ExtPubKeyMultiSigChange = X(o.Neuter().Derive(3)) }).ToList()
				};
				var dp = new DelegatedProcessor();
				dp.FromSDT(g);
				var addr = Cached(i => J(dp.CreateAddress(i, false, "RegTest")).GetProperty("address").GetString()!);
				var change = J(dp.CreateAddress(0, true, "RegTest")).GetProperty("address").GetString()!;
				Measure("Delegated SegWit (35)", "owner alone", $"{k} of {n}", 1, start, Psram ? 8000 : 400, coins =>
				{
					var (list, prevTxs) = Funded(addr, coins);
					return Result(J(dp.OwnerSpendWithRubyTx(JsonSerializer.Serialize(list), dest, Amount(coins), change, "0.0001", false,
						_device, X(ruby84.Derive(2)), X(ruby84.Derive(3)), "RegTest", prevTxs)));
				});
			}

			if (Want("segwit") || Want("segdel"))
			{
				// TESTRUBY_SIZES_SEGDEL=n:k[;n:k...]: only these shapes (start 8)
				var segdelShapes = (Environment.GetEnvironmentVariable("TESTRUBY_SIZES_SEGDEL") ?? "").Split(';', StringSplitOptions.RemoveEmptyEntries)
					.Select(s => s.Split(':')).Select(p => (int.Parse(p[0], CultureInfo.InvariantCulture), int.Parse(p[1], CultureInfo.InvariantCulture), 8)).ToArray();
				// ruby-1.0.6: at most 14 members (a larger group is refused at registration: its script is over 520 bytes)
				foreach (var (n, k, s1) in segdelShapes.Length > 0 ? segdelShapes : new[] { (3, 2, 16), (5, 3, 8), (8, 4, 8), (14, 2, 4), (14, 7, 4), (14, 14, 2) })
				{
					SegDel(n, k, 1, false, true, s1);
					SegDel(n, k, 2, false, true, Math.Max(1, s1 / 2));
				}
				SegDel(3, 2, 1, true, true, 16);
				SegDel(3, 2, 2, true, true, 8);
				SegDel(14, 7, 2, true, true, 2);
				SegDel(3, 2, 1, false, false, 16);
			}
			if (Want("segwit") || Want("segms"))
			{
				// at most 15 signers (register_multisig: MAX_ALLOWED_SIGNERS 15)
				foreach (var (n, k, s1) in new[] { (3, 2, 16), (5, 3, 8), (8, 4, 8), (15, 2, 4), (15, 8, 4), (15, 15, 2) })
				{
					SegMs(n, k, 1, false, s1);
					SegMs(n, k, 2, false, Math.Max(1, s1 / 2));
				}
				SegMs(3, 2, 2, true, 8);
				SegMs(15, 8, 2, true, 2);
			}
			if (Want("segwit") || Want("segowner"))
			{
				SegOwner(3, 2, 32);
				SegOwner(14, 7, 32);
			}

			// ruby-1.0.6: the personal BIP84 wallet (P2WPKH, m/84'), send all; every coin with its previous transaction
			if (Want("segwit") || Want("wallet84"))
			{
				Clean();
				var ws = new WalletSpend();
				Measure("Personal wallet (BIP84)", "the wallet", "send all", 1, Psram ? 256 : 32, Psram ? 8000 : 600, coins =>
				{
					var inputs = Enumerable.Range(0, coins).Select(i =>
					{
						var tx = Net.CreateTransaction();
						for (int j = 0; j < prevIns; j++)
						{
							var txin = tx.Inputs.Add(new OutPoint(uint256.Parse(FakeTxId()), 1));
							txin.WitScript = new WitScript(new[] { RandomUtils.GetBytes(72), new Key().PubKey.ToBytes() });
						}
						tx.Outputs.Add(Money.Coins(0.01m), ruby84.Derive(0).Derive((uint)i).PubKey.GetAddress(ScriptPubKeyType.Segwit, Net));
						OtherOutputs(tx);
						return new { TxHex = tx.ToHex(), Vout = 0, Chain = 0, Index = i };
					}).ToList();
					var plan = J(ws.PlanPayment(JsonSerializer.Serialize(new
					{
						Network = "RegTest", Inputs = inputs, Recipients = new[] { new { Address = dest, AmountBtc = 0m } },
						SendAll = true, FeeBtc = Psram ? 0.001m : 0.0001m
					})));
					if (!plan.GetProperty("success").GetBoolean())
						return (false, "plan: " + plan.GetProperty("error").GetString());
					return Result(J(ws.SignWithRuby(_device, plan.GetProperty("plan").GetString()!, "BIP84")));
				});
			}

			// ruby-1.0.6: the Time Encrypted Vault 25 (P2WSH), the owner (2 members) or a bounty member (2 or 12 members:
			// 12 is the most, script 87 + 34 x 12 = 495 bytes); one address (date) per coin, as the vault pays each date
			if (Want("segwit") || Want("tev"))
			{
				var tv = new TimeVaultProcessor();
				void Tev(bool asOwner, int members, int start)
				{
					Clean();
					Measure("Time Encrypted Vault SegWit (25)", asOwner ? "owner" : "bounty member", $"{members} members", 1, start, Psram ? 8000 : 400, coins =>
					{
						var inputs = new List<object>();
						for (int i = 0; i < coins; i++)
						{
							var rubyKey = ruby84.Derive(4).Derive((uint)i).PubKey.ToHex();
							var owner = asOwner ? rubyKey : new Key().PubKey.ToHex();
							var list = Enumerable.Range(0, members).Select(m => !asOwner && m == members - 1 ? rubyKey : new Key().PubKey.ToHex()).ToList();
							var secret = RandomUtils.GetBytes(32);
							var unix = 1700000000L + i;
							var a = J(tv.CreateAddress(owner, JsonSerializer.Serialize(list), unix, Convert.ToBase64String(secret), "RegTest"));
							if (!a.GetProperty("success").GetBoolean())
								return (false, "address: " + a.GetProperty("error").GetString());
							var tx = Net.CreateTransaction();
							for (int j = 0; j < prevIns; j++)
							{
								var txin = tx.Inputs.Add(new OutPoint(uint256.Parse(FakeTxId()), 1));
								txin.WitScript = new WitScript(new[] { RandomUtils.GetBytes(72), new Key().PubKey.ToBytes() });
							}
							tx.Outputs.Add(Money.Coins(0.01m), BitcoinAddress.Create(a.GetProperty("address").GetString()!, Net));
							OtherOutputs(tx);
							inputs.Add(new { TxHex = tx.ToHex(), Vout = 0, OwnerPubKey = owner, MemberPubKeys = list, UnixTime = unix,
								Secret = Convert.ToBase64String(secret), Sequence = i });
						}
						return Result(J(tv.BuildSpendWithRuby(_device, JsonSerializer.Serialize(inputs), dest, Psram ? "0.001" : "0.0001", asOwner, "RegTest")));
					});
				}
				Tev(true, 2, Psram ? 128 : 16);
				Tev(false, 2, Psram ? 128 : 16);
				Tev(false, 12, Psram ? 64 : 8);
			}

			// ruby-1.0.6 (2026-12-16): coins that come from a LARGE previous transaction. Every SegWit coin travels with the
			// whole transaction that created it, so a coin paid by a batch payout (an exchange withdrawal paying hundreds of
			// people at once) or created by a consolidation (many inputs) weighs as much as that whole transaction.
			if (Want("bigprev"))
			{
				var wsb = new WalletSpend();
				(bool, string) Wallet84(int coins)
				{
					var inputs = Enumerable.Range(0, coins).Select(i =>
					{
						var tx = Net.CreateTransaction();
						for (int j = 0; j < prevIns; j++)
						{
							var txin = tx.Inputs.Add(new OutPoint(uint256.Parse(FakeTxId()), 1));
							txin.WitScript = new WitScript(new[] { RandomUtils.GetBytes(72), new Key().PubKey.ToBytes() });
						}
						tx.Outputs.Add(Money.Coins(0.01m), ruby84.Derive(0).Derive((uint)i).PubKey.GetAddress(ScriptPubKeyType.Segwit, Net));
						OtherOutputs(tx);
						return new { TxHex = tx.ToHex(), Vout = 0, Chain = 0, Index = i };
					}).ToList();
					var plan = J(wsb.PlanPayment(JsonSerializer.Serialize(new
					{
						Network = "RegTest", Inputs = inputs, Recipients = new[] { new { Address = dest, AmountBtc = 0m } },
						SendAll = true, FeeBtc = Psram ? 0.001m : 0.0001m
					})));
					if (!plan.GetProperty("success").GetBoolean())
						return (false, "plan: " + plan.GetProperty("error").GetString());
					return Result(J(wsb.SignWithRuby(_device, plan.GetProperty("plan").GetString()!, "BIP84")));
				}
				// Delegated 35, Ruby a member (first signer), 2 of 3, 1 fee level, each coin from its own funding transaction
				var bOthers = Enumerable.Range(0, 4).Select(_ => new ExtKey().Derive(KeyPath.Parse("m/84'/1'/0'"))).ToList();
				var bg = new GroupSDT
				{
					GroupId = Guid.NewGuid(), GroupType = 35, GroupName = "BigPrev 2of3", AmIGroupOwner = true, IsActive = true, MinimumShares = 2,
					ExtPubKeyMultiSigReceiving = X(bOthers[3].Neuter().Derive(2)), ExtPubKeyMultiSigChange = X(bOthers[3].Neuter().Derive(3)),
					Contact = new List<ContactItem>
					{
						new ContactItem { ContactUserName = "Ruby", ExtPubKeyMultiSigReceiving = X(ruby84.Derive(2)), ExtPubKeyMultiSigChange = X(ruby84.Derive(3)) },
						new ContactItem { ContactUserName = "P1", ExtPubKeyMultiSigReceiving = X(bOthers[1].Neuter().Derive(2)), ExtPubKeyMultiSigChange = X(bOthers[1].Neuter().Derive(3)) },
						new ContactItem { ContactUserName = "P2", ExtPubKeyMultiSigReceiving = X(bOthers[2].Neuter().Derive(2)), ExtPubKeyMultiSigChange = X(bOthers[2].Neuter().Derive(3)) },
					}
				};
				var bdp = new DelegatedProcessor();
				bdp.FromSDT(bg);
				var baddr = Cached(i => J(bdp.CreateAddress(i, false, "RegTest")).GetProperty("address").GetString()!);
				var bchange = J(bdp.CreateAddress(0, true, "RegTest")).GetProperty("address").GetString()!;
				(bool, string) BigMember(int coins)
				{
					var (list, prevTxs) = Funded(baddr, coins);
					var built = J(bdp.BuildSpend(JsonSerializer.Serialize(list), dest, Amount(coins), bchange, Psram ? "0.001" : "0.0001", "", false, "RegTest"));
					if (!built.GetProperty("success").GetBoolean())
						return (false, "build: " + built.GetProperty("error").GetString());
					return Result(J(bdp.SignSpendWithRubyTx(built.GetProperty("bundle").GetString()!, _device, X(ruby84.Derive(2)), X(ruby84.Derive(3)), -1, "RegTest", prevTxs)));
				}

				// 1. ONE coin: the largest previous transaction Ruby takes, by its outputs (a payout) and by its inputs
				// (a consolidation, P2WPKH inputs with their witness). The swept number is outputs / inputs, not coins.
				_sweepNotCoins = true;
				Clean();
				Measure("BIGPREV Personal wallet (BIP84), ONE coin", "the wallet", "previous tx: N OUTPUTS (swept: N)", 1, Psram ? 2048 : 128, Psram ? 16000 : 4000,
					n => { prevOuts = n; prevIns = 1; return Wallet84(1); });
				Clean();
				Measure("BIGPREV Personal wallet (BIP84), ONE coin", "the wallet", "previous tx: N INPUTS (swept: N)", 1, Psram ? 512 : 32, Psram ? 6000 : 2000,
					n => { prevOuts = 2; prevIns = n; return Wallet84(1); });
				Clean();
				Measure("BIGPREV Delegated SegWit (35), ONE coin", "member, first signer", "2 of 3, previous tx: N OUTPUTS (swept: N)", 1, Psram ? 2048 : 128, Psram ? 16000 : 4000,
					n => { prevOuts = n; prevIns = 1; return BigMember(1); });
				_sweepNotCoins = false;

				// 2. coins per payment when every coin comes from a payout of 20 / 100 / 250 / 500 outputs
				foreach (var outs in new[] { 20, 100, 250, 500 })
				{
					Clean();
					Measure("BIGPREV Personal wallet (BIP84)", "the wallet", $"each coin from a payout of {outs} outputs", 1, Psram ? 32 : 2, Psram ? 256 : 200,
						n => { prevOuts = outs; prevIns = 1; return Wallet84(n); });
					Clean();
					Measure("BIGPREV Delegated SegWit (35)", "member, first signer", $"2 of 3, each coin from a payout of {outs} outputs", 1, Psram ? 32 : 2, Psram ? 256 : 200,
						n => { prevOuts = outs; prevIns = 1; return BigMember(n); });
				}
				prevOuts = 2;
				prevIns = 1;
			}
		}

		// ---------------------------------------------------------------- the personal wallet (BIP86), send all
		if (Want("wallet"))
		{
			Clean();
			var account = Client().GetAccountXpub(Net);
			var ws = new WalletSpend();
			Measure("Personal wallet (BIP86)", "the wallet", "send all", 1, Psram ? 1024 : 64, Psram ? 8000 : 600, coins =>
			{
				var inputs = Enumerable.Range(0, coins).Select(i =>
				{
					var tx = Net.CreateTransaction();
					tx.Inputs.Add(new OutPoint(uint256.Parse(FakeTxId()), 0));
					tx.Outputs.Add(Money.Coins(0.01m), account.Derive(0).Derive((uint)i).PubKey.GetAddress(ScriptPubKeyType.TaprootBIP86, Net));
					return new { TxHex = tx.ToHex(), Vout = 0, Chain = 0, Index = i };
				}).ToList();
				var plan = J(ws.PlanPayment(JsonSerializer.Serialize(new
				{
					Network = "RegTest", Inputs = inputs, Recipients = new[] { new { Address = dest, AmountBtc = 0m } },
					SendAll = true, FeeBtc = Psram ? 0.001m : 0.0001m
				})));
				if (!plan.GetProperty("success").GetBoolean())
					return (false, "plan: " + plan.GetProperty("error").GetString());
				return Result(J(ws.SignWithRuby(_device, plan.GetProperty("plan").GetString()!)));
			});
		}

		// ---------------------------------------------------------------- summary
		Console.WriteLine();
		Console.WriteLine($"== SUMMARY: the most coins Ruby signs in one payment (message limit {Limit} bytes)");
		Console.WriteLine("type | Ruby | shape | fee levels | max coins | bytes at max | bytes with one more | error with one more | the next call after it");
		foreach (var c in Results)
			Console.WriteLine($"{c.Type} | {c.Role} | {c.Shape} | {c.Levels} | {c.MaxCoins} | {c.MaxCoinsBytes} | {(c.FailCoins > 0 ? c.FailBytes.ToString(CultureInfo.InvariantCulture) : "-")} | {c.FailError} | {c.NextCallAfterFail}");
		var output = Environment.GetEnvironmentVariable("TESTRUBY_SIZES_OUT");
		if (!string.IsNullOrEmpty(output))
			File.WriteAllText(output, JsonSerializer.Serialize(new { device, version = info["JADE_VERSION"], date = DateTime.Now, limit = Limit, results = Results },
				new JsonSerializerOptions { WriteIndented = true }));
		check("every case measured", Results.Count > 0 && Results.All(c => c.Attempts.Count > 0), $"{Results.Count} cases");
	}
}
