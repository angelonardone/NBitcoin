using System.Net.Http;
using System.Text;
using System.Text.Json;

namespace DistricutedCryptographyLib
{
	/// <summary>
	/// Transport to a Trezor through the Trezor Bridge, the local HTTP service that Trezor Suite runs (and that
	/// trezor-user-env runs next to the emulator). The Bridge owns the USB device (or the emulator's UDP port) and
	/// exposes:
	///   POST /enumerate                     the devices: [{"path", "session", ...}]
	///   POST /acquire/{path}/{previous}     a session on a device ("null" = none before): {"session"}
	///   POST /call/{session}                one message: type(2, BE) + length(4, BE) + protobuf, as hex; Bridge 2.x
	///                                       (trezord-go) takes and returns the bare hex, the node Bridge 3.x (Trezor
	///                                       Suite) a JSON {"protocol": "v1", "data": "3f2323" + hex} (the v1 magic
	///                                       "?##" in front; the reply carries it too). The node Bridge still takes
	///                                       {"protocol": "bridge", "data": hex}, but deprecated since 2026-11-01.
	///   POST /release/{session}
	/// Trezor Suite desktop runs its own (node) Bridge on 127.0.0.1:21328, like trezor-user-env; the standalone Bridge
	/// 2.x (trezord-go, 21325) is deprecated by Trezor and current Suite releases serve nothing on 21325.
	/// The requests carry "Origin: http://localhost" (the node Bridge accepts only trezor.io and localhost origins).
	/// </summary>
	public sealed class TrezorBridge
	{
		/// <summary>
		/// Where the Bridge of real Trezors is looked for: the Bridge built into Trezor Suite, 127.0.0.1:21328, then the
		/// old standalone Bridge, 127.0.0.1:21325 (DC_TREZOR_BRIDGE overrides both: one URL or several separated by ';').
		/// The emulator's Bridge (trezor-user-env, RegTest only) also listens on 21328: FindDevices leaves its devices
		/// out, and a device of the emulator carries its Bridge address (see TrezorProcessor, "id@host:port").
		/// </summary>
		public static IReadOnlyList<string> DefaultUrls
		{
			get
			{
				var env = Environment.GetEnvironmentVariable("DC_TREZOR_BRIDGE");
				if (!string.IsNullOrWhiteSpace(env))
					return env.Split(';', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries);
				return new[] { "http://127.0.0.1:21328", "http://127.0.0.1:21325" };
			}
		}

		/// <summary>The default address of the emulator's Bridge (trezor-user-env node bridge).</summary>
		public const string DefaultEmulatorAddress = "127.0.0.1:21328";

		/// <summary>"host:port" (or a URL) -> "http://host:port".</summary>
		public static string UrlOf(string address)
		{
			address = (address ?? "").Trim().TrimEnd('/');
			return address.StartsWith("http://", StringComparison.OrdinalIgnoreCase) || address.StartsWith("https://", StringComparison.OrdinalIgnoreCase)
				? address : "http://" + address;
		}

		private static readonly HttpClient Http = new() { Timeout = Timeout.InfiniteTimeSpan };

		public string Url { get; }

		/// <summary>The version the Bridge reported (POST /), e.g. "2.0.33" or "3.3.0".</summary>
		public string Version { get; private set; } = "";

		/// <summary>Bridge 3.x (node): /call takes and returns {"protocol": "v1", "data": "3f2323" + hex}.</summary>
		public bool JsonProtocol { get; private set; }

		public TrezorBridge(string url)
		{
			Url = url.TrimEnd('/');
		}

		private void ReadVersion()
		{
			using var doc = JsonDocument.Parse(Post("/", null, 2000));
			Version = doc.RootElement.TryGetProperty("version", out var v) ? v.GetString() ?? "" : "";
			JsonProtocol = int.TryParse(Version.Split('.')[0], out var major) && major >= 3;
		}

		/// <summary>The first Bridge that answers, or null.</summary>
		public static TrezorBridge? Find(IEnumerable<string>? urls = null)
		{
			foreach (var url in urls ?? DefaultUrls)
			{
				var bridge = new TrezorBridge(url);
				try
				{
					bridge.ReadVersion();
					return bridge;
				}
				catch (Exception e) when (e is HttpRequestException or TaskCanceledException or TrezorException or JsonException)
				{
					// not running there
				}
			}
			return null;
		}

		/// <summary>Every Bridge that answers.</summary>
		public static List<TrezorBridge> FindAll(IEnumerable<string>? urls = null)
		{
			var found = new List<TrezorBridge>();
			foreach (var url in urls ?? DefaultUrls)
			{
				var bridge = Find(new[] { url });
				if (bridge != null)
					found.Add(bridge);
			}
			return found;
		}

		internal string Post(string path, string? body, int timeoutMs)
		{
			using var cts = new CancellationTokenSource();
			if (timeoutMs > 0)
				cts.CancelAfter(timeoutMs);
			using var request = new HttpRequestMessage(HttpMethod.Post, Url + path);
			request.Headers.TryAddWithoutValidation("Origin", "http://localhost");
			if (body != null)
				request.Content = new StringContent(body, Encoding.ASCII, "text/plain");
			using var response = Http.Send(request, cts.Token);
			using var reader = new StreamReader(response.Content.ReadAsStream(cts.Token));
			var text = reader.ReadToEnd();
			if (!response.IsSuccessStatusCode)
			{
				var message = text;
				try
				{
					using var doc = JsonDocument.Parse(text);
					if (doc.RootElement.TryGetProperty("error", out var e))
						message = e.GetString() ?? text;
				}
				catch (JsonException)
				{
				}
				throw new TrezorException(0, "Trezor Bridge: " + message);
			}
			return text;
		}

		/// <summary>The devices the Bridge sees: (path, session in use or null).</summary>
		public List<(string Path, string? Session)> Enumerate()
		{
			var list = new List<(string, string?)>();
			using var doc = JsonDocument.Parse(Post("/enumerate", null, 10_000));
			foreach (var d in doc.RootElement.EnumerateArray())
			{
				var path = d.GetProperty("path").GetString() ?? "";
				string? session = d.TryGetProperty("session", out var s) && s.ValueKind == JsonValueKind.String ? s.GetString() : null;
				list.Add((path, session));
			}
			return list;
		}

		public string Acquire(string path, string? previousSession)
		{
			using var doc = JsonDocument.Parse(Post($"/acquire/{path}/{previousSession ?? "null"}", null, 10_000));
			return doc.RootElement.GetProperty("session").GetString() ?? throw new TrezorException(0, "Trezor Bridge: no session");
		}

		public void Release(string session)
		{
			try
			{
				Post($"/release/{session}", null, 10_000);
			}
			catch (Exception e) when (e is HttpRequestException or TaskCanceledException or TrezorException)
			{
				// the device was unplugged or the session was taken: nothing to release
			}
		}

		/// <summary>The magic of protocol v1, "?##", in front of every message.</summary>
		private const string V1Magic = "3f2323";

		/// <summary>One message to the device and its reply (message type, protobuf).</summary>
		public (int Type, byte[] Data) Call(string session, int type, byte[] data, int timeoutMs)
		{
			var frame = new byte[6 + data.Length];
			frame[0] = (byte)(type >> 8);
			frame[1] = (byte)type;
			frame[2] = (byte)(data.Length >> 24);
			frame[3] = (byte)(data.Length >> 16);
			frame[4] = (byte)(data.Length >> 8);
			frame[5] = (byte)data.Length;
			Buffer.BlockCopy(data, 0, frame, 6, data.Length);
			var hex = Convert.ToHexString(frame).ToLowerInvariant();
			var body = JsonProtocol ? JsonSerializer.Serialize(new { protocol = "v1", data = V1Magic + hex }) : hex;
			var text = Post($"/call/{session}", body, timeoutMs).Trim();
			if (JsonProtocol)
			{
				using var doc = JsonDocument.Parse(text);
				text = doc.RootElement.GetProperty("data").GetString() ?? "";
				if (text.StartsWith(V1Magic, StringComparison.OrdinalIgnoreCase))
					text = text[V1Magic.Length..];
			}
			var reply = Convert.FromHexString(text);
			if (reply.Length < 6)
				throw new TrezorException(0, "Trezor Bridge: short reply");
			var replyType = (reply[0] << 8) | reply[1];
			var len = (reply[2] << 24) | (reply[3] << 16) | (reply[4] << 8) | reply[5];
			if (len < 0 || 6 + len > reply.Length)
				throw new TrezorException(0, "Trezor Bridge: truncated reply");
			return (replyType, reply.AsSpan(6, len).ToArray());
		}
	}
}
