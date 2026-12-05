// The size checks of RubyClient against a fake Ruby: no device (docs/ruby-message-size.md §10 and §15, items B1 / B3).
//
//   B1: a request Ruby would refuse (over its input buffer), a payment of more coins than Ruby signs, or a payment
//       that would make a Ruby without PSRAM run out of memory after the user confirmed, is refused here with a
//       message that tells the user what to do; nothing is sent.
//   B3: when an oversized request got through (the limits were not known) and Ruby refused it, the client waits and
//       pings, so that the rest of that message does not break the next request.
//
//   dotnet run -- limits

using System.Diagnostics;
using DistricutedCryptographyLib;
using NBitcoin;



internal static class LimitTests
{
	/// <summary>A Ruby that answers from a script: every request written gets the replies the handler returns.</summary>
	internal sealed class FakeRuby : IRubyTransport
	{
		private readonly Queue<byte> _pending = new();
		public readonly List<IDictionary<string, object?>> Requests = new();
		public Func<IDictionary<string, object?>, IEnumerable<object?>> Handler = _ => Array.Empty<object?>();

		public string Description => "fake Ruby";

		public void Write(byte[] data)
		{
			if (!RubyCbor.TryDecode(data, 0, data.Length, out var msg, out _) || msg is not IDictionary<string, object?> request)
				throw new InvalidOperationException("not a CBOR request");
			Requests.Add(request);
			foreach (var reply in Handler(request))
				foreach (var b in RubyCbor.Encode(reply))
					_pending.Enqueue(b);
		}

		public int Read(byte[] buffer, int offset, int count, int timeoutMs)
		{
			if (_pending.Count == 0)
			{
				Thread.Sleep(Math.Min(timeoutMs, 20));
				return 0;
			}
			int n = 0;
			while (n < count && _pending.Count > 0)
				buffer[offset + n++] = _pending.Dequeue();
			return n;
		}

		public void Dispose()
		{
		}

		public string LastMethod => Requests.Count > 0 ? Requests[^1]["method"] as string ?? "" : "";
	}

	static IDictionary<string, object?> Result(IDictionary<string, object?> request, object? result) =>
		new Dictionary<string, object?> { ["id"] = request["id"], ["result"] = result };

	static IDictionary<string, object?> Error(object? id, int code, string message) =>
		new Dictionary<string, object?> { ["id"] = id, ["error"] = new Dictionary<string, object?> { ["code"] = (long)code, ["message"] = message } };

	static IDictionary<string, object?> VersionInfo(IDictionary<string, object?> request, long freeSpiram) =>
		Result(request, new Dictionary<string, object?> { ["JADE_VERSION"] = "ruby-1.0.2", ["JADE_STATE"] = "READY", ["JADE_FREE_SPIRAM"] = freeSpiram });

	/// <summary>The handler of a Ruby that answers get_version_info with the given free PSRAM and everything else with `result`.</summary>
	static Func<IDictionary<string, object?>, IEnumerable<object?>> Answering(long freeSpiram, object? result) =>
		r => new[] { r["method"] is "get_version_info" ? VersionInfo(r, freeSpiram) : Result(r, result) };

	/// <summary>A PSBT of n coins (fake outpoints, no witness data), as the wallet would send it to Ruby.</summary>
	static byte[] Psbt(int coins, Network network)
	{
		var tx = network.CreateTransaction();
		for (int i = 0; i < coins; i++)
			tx.Inputs.Add(new OutPoint(new uint256((ulong)i + 1), 0));
		tx.Outputs.Add(Money.Coins(0.01m), new Key().PubKey.GetAddress(ScriptPubKeyType.TaprootBIP86, network));
		return PSBT.FromTransaction(tx, network).ToBytes();
	}

	static IDictionary<string, object?> Entropy(int bytes) => new Dictionary<string, object?> { ["entropy"] = new byte[bytes] };

	public static void Run(Action<string, bool, string> check)
	{
		var network = Network.RegTest;

		// 1. the limits of a Ruby come from get_version_info (JADE_FREE_SPIRAM)
		{
			using var client = new RubyClient(new FakeRuby { Handler = Answering(0, true) });
			check("limits: unknown before get_version_info", client.MaxRequestBytes == 0 && !client.HasPsram, $"{client.MaxRequestBytes}");
			client.GetVersionInfo();
			check("limits: M5Stack Basic (no PSRAM) takes 17 408 bytes",
				client.MaxRequestBytes == RubyClient.MaxRequestBytesWithoutPsram && !client.HasPsram, $"{client.MaxRequestBytes}");
		}
		{
			using var client = new RubyClient(new FakeRuby { Handler = Answering(2_503_644, true) });
			client.GetVersionInfo();
			check("limits: M5Stack FIRE (PSRAM) takes 410 624 bytes",
				client.MaxRequestBytes == RubyClient.MaxRequestBytesWithPsram && client.HasPsram, $"{client.MaxRequestBytes}");
		}

		// 2. B1: a request over the buffer is refused here, before anything is sent
		{
			var ruby = new FakeRuby { Handler = Answering(0, true) };
			using var client = new RubyClient(ruby);
			client.GetVersionInfo();
			var sent = ruby.Requests.Count;
			var small = client.Call("add_entropy", Entropy(15_000));
			check("B1: a 15 KB request is sent", small is true && ruby.Requests.Count == sent + 1, $"{ruby.Requests.Count - sent} sent");
			try
			{
				client.Call("add_entropy", Entropy(17_408));
				check("B1: a request over 17 408 bytes is refused here", false, "no exception");
			}
			catch (RubyRequestTooLargeException e)
			{
				check("B1: a request over 17 408 bytes is refused here",
					ruby.Requests.Count == sent + 1 && e.Bytes > 17_408 && e.Limit == 17_408 && e.Code == RubyException.InvalidRequest
					&& e.Message.Contains("too large"), e.Message);
			}
			// with the checks off (the size tests measure Ruby itself) the same request is sent
			client.CheckRequestSize = false;
			client.CleanLineAfterRefusal = false;
			client.Call("add_entropy", Entropy(17_408));
			check("B1: off, the request is sent", ruby.Requests.Count == sent + 2, $"{ruby.Requests.Count - sent} sent");
		}

		// 3. B1 on a payment (no PSRAM): the message names the coins and what to do
		{
			var ruby = new FakeRuby { Handler = Answering(0, new byte[] { 1 }) };
			using var client = new RubyClient(ruby);
			client.GetVersionInfo();
			var psbt = Psbt(3, network);
			var signed = client.SignPsbt(network, psbt);
			check("B1: a small payment is signed", signed.Length == 1 && ruby.LastMethod == "sign_psbt", ruby.LastMethod);
			var sent = ruby.Requests.Count;
			try
			{
				client.SignPsbt(network, psbt, new List<byte[]> { new byte[17_400] }); // the higher fee makes it too large
				check("B1: a payment over the buffer is refused with the coins", false, "no exception");
			}
			catch (RubyRequestTooLargeException e)
			{
				check("B1: a payment over the buffer is refused with the coins",
					ruby.Requests.Count == sent && e.Message.Contains("3 coins") && e.Message.Contains("Coin control")
					&& e.Message.Contains("without the higher fee") && e.Message.Contains("17408"), e.Message);
			}
			// many single-key coins just under the buffer (ruby-message-size.md §7): a Ruby without PSRAM runs out of
			// memory after the user confirmed. 80 coins at about 15 900 bytes: refused; 40 coins at the same size: sent
			sent = ruby.Requests.Count;
			try
			{
				client.SignPsbt(network, Psbt(80, network), new List<byte[]> { new byte[12_400] });
				check("B1: 80 coins at 15.9 KB refused on a Ruby without PSRAM (out of memory)", false, "no exception");
			}
			catch (RubyRequestTooLargeException e)
			{
				check("B1: 80 coins at 15.9 KB refused on a Ruby without PSRAM (out of memory)",
					ruby.Requests.Count == sent && e.Limit == RubyClient.OomRequestBytesWithoutPsram && e.Bytes > 15_500 && e.Bytes < 17_408
					&& e.Message.Contains("80 coins") && e.Message.Contains("out of memory"), e.Message);
			}
			client.SignPsbt(network, Psbt(40, network), new List<byte[]> { new byte[14_100] });
			check("B1: 40 coins at 15.9 KB sent (a group member never runs out of memory)", ruby.Requests.Count == sent + 1 && ruby.LastMethod == "sign_psbt",
				$"{ruby.Requests.Count - sent} sent");
		}

		// 4. with PSRAM: a 28 KB payment is sent; more than 256 coins are refused
		{
			var ruby = new FakeRuby { Handler = Answering(2_000_000, new byte[] { 1 }) };
			using var client = new RubyClient(ruby);
			client.GetVersionInfo();
			client.SignPsbt(network, Psbt(200, network), new List<byte[]> { new byte[20_000] });
			check("B1 PSRAM: a 28 KB payment of 200 coins is sent", ruby.LastMethod == "sign_psbt", ruby.LastMethod);
			var sent = ruby.Requests.Count;
			try
			{
				client.SignPsbt(network, Psbt(257, network));
				check("B1 PSRAM: 257 coins refused here", false, "no exception");
			}
			catch (RubyRequestTooLargeException e)
			{
				check("B1 PSRAM: 257 coins refused here", ruby.Requests.Count == sent && e.Limit == RubyClient.MaxTxInputs
					&& e.Message.Contains("257 coins") && e.Message.Contains("256"), e.Message);
			}
		}

		// 5. a payment before get_version_info: the client asks it first, then checks
		{
			var ruby = new FakeRuby { Handler = Answering(0, new byte[] { 1 }) };
			using var client = new RubyClient(ruby);
			try
			{
				client.SignPsbt(network, Psbt(3, network), new List<byte[]> { new byte[17_400] });
				check("B1: the limits are asked before the first payment", false, "no exception");
			}
			catch (RubyRequestTooLargeException e)
			{
				check("B1: the limits are asked before the first payment",
					ruby.Requests.Count == 1 && ruby.LastMethod == "get_version_info" && e.Message.Contains("3 coins"), $"{ruby.Requests.Count} requests: {e.Message}");
			}
		}

		// 6. B3: Ruby refused an oversized request (limits unknown): wait, ping (which takes the error for the rest of the
		//    message, id "00", and its own reply), then the next request is answered
		{
			var pings = 0;
			var ruby = new FakeRuby();
			ruby.Handler = r =>
			{
				switch (r["method"] as string)
				{
					case "add_entropy":
						return new[] { Error(r["id"], RubyException.InvalidRequest, "Invalid RPC Request message") };
					case "ping":
						pings++;
						return new[] { Error("00", RubyException.InvalidRequest, "Invalid RPC Request message"), Result(r, 0L) };
					default:
						return new[] { Result(r, true) };
				}
			};
			using var client = new RubyClient(ruby) { LineCleanDelayMs = 300 };
			var watch = Stopwatch.StartNew();
			try
			{
				client.Call("add_entropy", Entropy(18_000));
				check("B3: the refusal of Ruby is reported", false, "no exception");
			}
			catch (RubyException e)
			{
				check("B3: the refusal of Ruby is reported", e.Code == RubyException.InvalidRequest && e.Message.Contains("Invalid RPC Request"), e.Message);
			}
			check("B3: after the wait a ping cleaned the line", pings == 1 && ruby.LastMethod == "ping" && watch.ElapsedMilliseconds >= 300,
				$"{pings} pings, {ruby.Requests.Count} requests, {watch.ElapsedMilliseconds} ms");
			var next = client.Call("logout");
			check("B3: the next request is answered", next is true && ruby.LastMethod == "logout", $"{next}");

			// a small request refused for another reason: no wait, no ping
			watch.Restart();
			try
			{
				client.Call("add_entropy", Entropy(10));
			}
			catch (RubyException)
			{
			}
			check("B3: no wait after a small refused request", pings == 1 && watch.ElapsedMilliseconds < 200 && ruby.LastMethod == "add_entropy",
				$"{pings} pings, {watch.ElapsedMilliseconds} ms");

			// a Ruby that answers the ping without the stale error (nothing was left): the ping's reply is taken, nothing waits
			ruby.Handler = r => (r["method"] as string) switch
			{
				"ping" => new[] { Result(r, 0L) },
				"add_entropy" => new[] { Error(r["id"], RubyException.InvalidRequest, "Invalid RPC Request message") },
				_ => new[] { Result(r, true) },
			};
			watch.Restart();
			try
			{
				client.Call("add_entropy", Entropy(18_000));
			}
			catch (RubyException)
			{
			}
			var ms = watch.ElapsedMilliseconds;
			var after = client.Call("logout");
			check("B3: a clean ping reply is taken, the next request answered", ms >= 300 && ms < 1500 && ruby.LastMethod == "logout" && after is true,
				$"{ms} ms, {ruby.LastMethod}");
		}
	}
}
