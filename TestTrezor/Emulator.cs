using System.Net.WebSockets;
using System.Text;
using System.Text.Json;

namespace TestTrezor
{
	/// <summary>
	/// The controller of trezor-user-env (ws://127.0.0.1:9001): presses the buttons of the emulator, reads its screen
	/// and takes screenshots, so the tests run without a person.
	/// </summary>
	public sealed class Emulator : IDisposable
	{
		private readonly ClientWebSocket _ws = new();
		private readonly object _sync = new();
		private int _id;

		public Emulator(string url = "ws://127.0.0.1:9001")
		{
			_ws.ConnectAsync(new Uri(url), CancellationToken.None).GetAwaiter().GetResult();
		}

		public JsonElement Call(object request)
		{
			lock (_sync)
			{
				var id = ++_id;
				var json = JsonSerializer.Serialize(request);
				json = json.Insert(json.Length - 1, $",\"id\":{id}");
				_ws.SendAsync(Encoding.UTF8.GetBytes(json), WebSocketMessageType.Text, true, CancellationToken.None).GetAwaiter().GetResult();
				var buffer = new byte[1 << 20];
				while (true)
				{
					using var ms = new MemoryStream();
					WebSocketReceiveResult r;
					do
					{
						r = _ws.ReceiveAsync(buffer, CancellationToken.None).GetAwaiter().GetResult();
						ms.Write(buffer, 0, r.Count);
					} while (!r.EndOfMessage);
					using var doc = JsonDocument.Parse(ms.ToArray());
					if (doc.RootElement.TryGetProperty("id", out var rid) && rid.ValueKind == JsonValueKind.Number && rid.GetInt32() == id)
						return doc.RootElement.Clone();
				}
			}
		}

		public string Screen()
		{
			var r = Call(new { type = "emulator-get-screen-content" });
			if (!r.TryGetProperty("response", out var resp) || resp.ValueKind != JsonValueKind.Object)
				return "";
			var title = resp.TryGetProperty("title", out var t) ? t.ToString() : "";
			var body = resp.TryGetProperty("body", out var b) ? b.ToString() : "";
			return (title + " | " + body).Replace("\n", " ");
		}

		/// <summary>
		/// A new, empty emulator (emulator-start with wipe) of DC_TREZOR_MODEL / DC_TREZOR_VERSION (default T3T1 = Safe 5,
		/// 2.13.1), and the node Bridge. Preferred to emulator-wipe, which sometimes never answers (2026-11-25).
		/// </summary>
		public bool Restart()
		{
			var model = Environment.GetEnvironmentVariable("DC_TREZOR_MODEL") ?? "T3T1";
			var version = Environment.GetEnvironmentVariable("DC_TREZOR_VERSION") ?? "2.13.1";
			var ok = Call(new { type = "emulator-start", model, version, wipe = true, save_screenshots = true }).GetProperty("success").GetBoolean();
			Call(new { type = "bridge-start", version = "node-bridge" });
			return ok;
		}

		public void PressYes() => Call(new { type = "emulator-press-yes" });

		public void PressNo() => Call(new { type = "emulator-press-no" });

		public byte[]? Screenshot()
		{
			var r = Call(new { type = "emulator-get-screenshot" });
			return r.TryGetProperty("response", out var s) && s.ValueKind == JsonValueKind.String ? Convert.FromBase64String(s.GetString()!) : null;
		}

		/// <summary>The PIN typed when the emulator asks it (WhileConfirming); null = none.</summary>
		public string? Pin { get; set; }

		/// <summary>
		/// Runs action while a background loop answers the screens of the emulator: the PIN (Pin) when it asks it, yes
		/// (or no) on every other screen that is not the home screen. Logs each new screen; saves a screenshot of each
		/// one in shotsDir if given.
		/// </summary>
		public T WhileConfirming<T>(Func<T> action, bool yes = true, string? shotsDir = null, string shotPrefix = "", List<string>? screens = null)
		{
			using var cts = new CancellationTokenSource();
			var seen = screens ?? new List<string>();
			var loop = Task.Run(() =>
			{
				var last = "";
				var n = 0;
				while (!cts.IsCancellationRequested)
				{
					try
					{
						var screen = Screen();
						// the home screen: no title, the label of the Trezor as body
						var home = screen.Trim(' ', '|').Length == 0 || screen.StartsWith(" | ") && !screen.Contains("Confirm", StringComparison.OrdinalIgnoreCase)
							&& screen.Length < 60;
						if (screen != last)
						{
							last = screen;
							seen.Add(screen);
							Console.WriteLine("      screen: " + screen);
							if (shotsDir != null && !home && Screenshot() is byte[] png)
								File.WriteAllBytes(Path.Combine(shotsDir, $"{shotPrefix}{++n:00}.png"), png);
						}
						if (Pin != null && screen.Contains("PIN", StringComparison.OrdinalIgnoreCase) && !screen.Contains("wrong", StringComparison.OrdinalIgnoreCase))
							Call(new { type = "emulator-input-pin", pin = Pin });
						else if (!home)
						{
							if (yes)
								PressYes();
							else
								PressNo();
						}
					}
					catch (Exception e)
					{
						Console.WriteLine("      controller: " + e.Message);
					}
					Thread.Sleep(600);
				}
			});
			try
			{
				return action();
			}
			finally
			{
				cts.Cancel();
				loop.Wait();
			}
		}

		public void Dispose() => _ws.Dispose();
	}
}
