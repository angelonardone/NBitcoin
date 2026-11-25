using System.Text;

namespace DistricutedCryptographyLib
{
	/// <summary>
	/// The few protobuf (proto2) pieces the Trezor wire protocol needs, written by hand so the library and the KB
	/// do not need Google.Protobuf.dll. Field numbers and types come from trezor-firmware common/protob/*.proto.
	/// </summary>
	internal sealed class ProtoWriter
	{
		private readonly MemoryStream _ms = new();

		public byte[] ToArray() => _ms.ToArray();

		private void Varint(ulong v)
		{
			while (v >= 0x80)
			{
				_ms.WriteByte((byte)(v | 0x80));
				v >>= 7;
			}
			_ms.WriteByte((byte)v);
		}

		private void Tag(int field, int wireType) => Varint((ulong)((field << 3) | wireType));

		public ProtoWriter UInt(int field, ulong value)
		{
			Tag(field, 0);
			Varint(value);
			return this;
		}

		public ProtoWriter Bool(int field, bool value) => UInt(field, value ? 1UL : 0UL);

		public ProtoWriter Bytes(int field, byte[] value)
		{
			Tag(field, 2);
			Varint((ulong)value.Length);
			_ms.Write(value, 0, value.Length);
			return this;
		}

		public ProtoWriter String(int field, string value) => Bytes(field, Encoding.UTF8.GetBytes(value));

		public ProtoWriter Message(int field, ProtoWriter inner) => Bytes(field, inner.ToArray());

		/// <summary>A "repeated uint32" field, not packed (as the Trezor protobuf files declare it).</summary>
		public ProtoWriter UInts(int field, IEnumerable<uint> values)
		{
			foreach (var v in values)
				UInt(field, v);
			return this;
		}
	}

	/// <summary>A decoded protobuf message: every field occurrence, in order, as a varint or a byte array.</summary>
	internal sealed class ProtoMessage
	{
		private readonly List<(int Field, ulong Varint, byte[]? Bytes)> _fields = new();

		public ProtoMessage(byte[] data)
		{
			var i = 0;
			while (i < data.Length)
			{
				var tag = ReadVarint(data, ref i);
				var field = (int)(tag >> 3);
				switch ((int)(tag & 7))
				{
					case 0:
						_fields.Add((field, ReadVarint(data, ref i), null));
						break;
					case 1:
						Need(data, i, 8);
						_fields.Add((field, BitConverter.ToUInt64(data, i), null));
						i += 8;
						break;
					case 2:
						var len = checked((int)ReadVarint(data, ref i));
						Need(data, i, len);
						_fields.Add((field, 0, data.AsSpan(i, len).ToArray()));
						i += len;
						break;
					case 5:
						Need(data, i, 4);
						_fields.Add((field, BitConverter.ToUInt32(data, i), null));
						i += 4;
						break;
					default:
						throw new FormatException("Unsupported protobuf wire type " + (tag & 7));
				}
			}
		}

		private static void Need(byte[] data, int at, int len)
		{
			if (len < 0 || at + len > data.Length)
				throw new FormatException("Truncated protobuf message");
		}

		private static ulong ReadVarint(byte[] data, ref int i)
		{
			ulong v = 0;
			for (var shift = 0; shift < 64; shift += 7)
			{
				Need(data, i, 1);
				var b = data[i++];
				v |= (ulong)(b & 0x7F) << shift;
				if ((b & 0x80) == 0)
					return v;
			}
			throw new FormatException("Invalid protobuf varint");
		}

		public bool Has(int field) => _fields.Any(f => f.Field == field);

		public ulong? UInt(int field)
		{
			foreach (var f in _fields)
				if (f.Field == field && f.Bytes == null)
					return f.Varint;
			return null;
		}

		public bool? Bool(int field) => UInt(field) is ulong v ? v != 0 : null;

		public byte[]? Bytes(int field)
		{
			foreach (var f in _fields)
				if (f.Field == field && f.Bytes != null)
					return f.Bytes;
			return null;
		}

		public string? String(int field) => Bytes(field) is byte[] b ? Encoding.UTF8.GetString(b) : null;

		public ProtoMessage? Message(int field) => Bytes(field) is byte[] b ? new ProtoMessage(b) : null;
	}
}
