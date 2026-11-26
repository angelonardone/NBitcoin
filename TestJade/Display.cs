using System.IO.Compression;
using System.Net.WebSockets;

namespace TestJade
{
	/// <summary>
	/// The browser display of the interactive emulator of the official Jade (image jade-official-qemu-web, --webdisplay):
	/// ws://host:port/ws. main/qemu/qemu_display.c: byte 0 asks a frame (binary messages that start with 0, RGB565
	/// big-endian); 1 / 3 = wheel left / right, 2 = wheel click, 4 = front button (the one that selects: main/gui.c
	/// gui_click_event = GUI_FRONT_CLICK_EVENT unless the user chose the wheel click). Used to press the buttons of the
	/// Jade (decline a key export, a payment) and to save its screens.
	/// </summary>
	public sealed class Display : IDisposable
	{
		ClientWebSocket ws = new();
		readonly string url;
		int size, w, h;

		public const byte Left = 1, Click = 2, Right = 3, Front = 4;

		readonly object gate = new();
		MemoryStream incoming = new();

		public Display(string url)
		{
			this.url = url;
			Connect();
		}

		// one reader for the life of the socket (cancelling a ReceiveAsync aborts a ClientWebSocket); the emulator's
		// web server sometimes drops the socket: then a new one
		void Connect()
		{
			var socket = new ClientWebSocket();
			socket.ConnectAsync(new Uri(url), CancellationToken.None).GetAwaiter().GetResult();
			ws = socket;
			Task.Run(async () =>
			{
				var buf = new byte[1 << 16];
				var msg = new MemoryStream();
				try
				{
					while (socket.State == WebSocketState.Open)
					{
						var r = await socket.ReceiveAsync(buf, CancellationToken.None);
						if (r.MessageType == WebSocketMessageType.Close)
							break;
						msg.Write(buf, 0, r.Count);
						if (!r.EndOfMessage)
							continue;
						var m = msg.ToArray();
						msg.SetLength(0);
						if (m.Length > 0 && m[0] == 0)
							lock (gate)
								incoming.Write(m, 1, m.Length - 1);
					}
				}
				catch (Exception)
				{
					// closed
				}
			});
		}

		void Send(byte code)
		{
			for (int attempt = 0; ; attempt++)
			{
				try
				{
					if (ws.State != WebSocketState.Open)
						Connect();
					ws.SendAsync(new[] { code }, WebSocketMessageType.Binary, true, CancellationToken.None).GetAwaiter().GetResult();
					return;
				}
				catch (Exception) when (attempt < 5)
				{
					Thread.Sleep(1000);
				}
			}
		}

		public void Press(byte code)
		{
			lock (gate)
				Send(code);
			Thread.Sleep(350);
		}

		/// <summary>One frame: the bytes that arrive until the stream is quiet (the size is learnt from the first frame).</summary>
		public byte[] Frame()
		{
			for (int attempt = 0; ; attempt++)
			{
				var f = FrameOnce();
				if (size == 0 || f.Length >= size || attempt >= 5)
					return f;
				Thread.Sleep(500);
			}
		}

		byte[] FrameOnce()
		{
			lock (gate)
			{
				incoming = new MemoryStream();
				Send(0);
			}
			long last = -1;
			for (int i = 0; i < 100; i++)
			{
				Thread.Sleep(60);
				long n;
				lock (gate)
					n = incoming.Length;
				if (size > 0 ? n >= size : (n > 0 && n == last))
					break;
				last = n;
			}
			byte[] frame;
			lock (gate)
				frame = incoming.ToArray();
			if (size == 0)
			{
				size = frame.Length;
				var px = size / 2;
				(w, h) = px switch { 76800 => (320, 240), 32400 => (240, 135), 54400 => (320, 170), _ => (320, px / 320) };
			}
			return frame.Length >= size ? frame[..size] : frame;
		}

		/// <summary>Waits for a screen different from <paramref name="previous"/> that stays the same for a moment.</summary>
		public byte[] NextStable(byte[]? previous, int timeoutMs = 120_000)
		{
			var end = DateTime.UtcNow.AddMilliseconds(timeoutMs);
			byte[]? last = null;
			while (DateTime.UtcNow < end)
			{
				var f = Frame();
				if (last != null && f.AsSpan().SequenceEqual(last) && (previous == null || !f.AsSpan().SequenceEqual(previous)))
					return f;
				last = f;
				Thread.Sleep(500);
			}
			throw new TimeoutException("The Jade's screen did not change");
		}

		public void Save(byte[] frame, string file)
		{
			const int scale = 2;
			int W = w * scale, H = h * scale;
			var raw = new byte[(W * 3 + 1) * H];
			for (int y = 0; y < H; y++)
				for (int x = 0; x < W; x++)
				{
					int i = ((y / scale) * w + x / scale) * 2;
					int v = (frame[i] << 8) | frame[i + 1];
					int d = y * (W * 3 + 1) + 1 + x * 3;
					raw[d] = (byte)(((v >> 11) & 31) << 3);
					raw[d + 1] = (byte)(((v >> 5) & 63) << 2);
					raw[d + 2] = (byte)((v & 31) << 3);
				}
			using var png = new MemoryStream();
			png.Write(new byte[] { 137, 80, 78, 71, 13, 10, 26, 10 });
			var ihdr = new byte[13];
			BE(ihdr, 0, (uint)W); BE(ihdr, 4, (uint)H); ihdr[8] = 8; ihdr[9] = 2;
			Chunk(png, "IHDR", ihdr);
			using (var z = new MemoryStream())
			{
				using (var zs = new ZLibStream(z, CompressionLevel.Optimal, true))
					zs.Write(raw);
				Chunk(png, "IDAT", z.ToArray());
			}
			Chunk(png, "IEND", Array.Empty<byte>());
			Directory.CreateDirectory(Path.GetDirectoryName(Path.GetFullPath(file))!);
			File.WriteAllBytes(file, png.ToArray());
		}

		static void BE(byte[] b, int o, uint v) { b[o] = (byte)(v >> 24); b[o + 1] = (byte)(v >> 16); b[o + 2] = (byte)(v >> 8); b[o + 3] = (byte)v; }

		static readonly uint[] CrcTable = Enumerable.Range(0, 256).Select(n =>
		{
			var c = (uint)n;
			for (int k = 0; k < 8; k++)
				c = (c & 1) != 0 ? 0xedb88320 ^ (c >> 1) : c >> 1;
			return c;
		}).ToArray();

		static void Chunk(Stream s, string type, byte[] data)
		{
			var len = new byte[4]; BE(len, 0, (uint)data.Length);
			s.Write(len);
			var td = System.Text.Encoding.ASCII.GetBytes(type).Concat(data).ToArray();
			s.Write(td);
			var c = 0xffffffffu;
			foreach (var b in td)
				c = CrcTable[(c ^ b) & 0xff] ^ (c >> 8);
			var crc = new byte[4]; BE(crc, 0, c ^ 0xffffffffu);
			s.Write(crc);
		}

		public void Dispose()
		{
			try { ws.CloseAsync(WebSocketCloseStatus.NormalClosure, "", CancellationToken.None).GetAwaiter().GetResult(); } catch { }
			ws.Dispose();
		}
	}
}
