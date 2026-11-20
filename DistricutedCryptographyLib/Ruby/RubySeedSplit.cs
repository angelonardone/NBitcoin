using NBitcoin;

namespace DistricutedCryptographyLib
{
	/// <summary>A contact of a Ruby seed split: the name Ruby shows, the key the shares are encrypted to, its votes.</summary>
	public sealed class RubySeedSplitContact
	{
		public RubySeedSplitContact(string name, PubKey pubKey, int shares)
		{
			Name = name ?? "";
			PubKey = pubKey ?? throw new ArgumentNullException(nameof(pubKey));
			Shares = shares;
		}

		public string Name { get; }
		public PubKey PubKey { get; }
		public int Shares { get; }
	}

	/// <summary>
	/// The result of Ruby's seed_split (Ruby firmware main/process/seed_split.c): for every contact, in the order of the
	/// request, its codex32 shares encrypted to it exactly as DistributedCryptographyLib.EncryptJsonTo does it
	/// (EncryptedKey = NBitcoin PubKey.Encrypt of the AES-256-GCM key, EncryptedText = EncryptionService ciphertext,
	/// both base64), so DecryptJsonFor opens them. Masked (vault only) = seed XOR pad.
	/// </summary>
	public sealed class RubySeedSplit
	{
		private RubySeedSplit(IReadOnlyList<(string EncryptedKey, string EncryptedText)> contacts, byte[]? masked)
		{
			Contacts = contacts;
			Masked = masked;
		}

		public IReadOnlyList<(string EncryptedKey, string EncryptedText)> Contacts { get; }

		public byte[]? Masked { get; }

		// BIE1 of the 44-char base64 key: "BIE1" (4) + ephemeral pubkey (33) + AES-CBC (48) + HMAC (32)
		private const int EncryptedKeyLength = 117;

		internal static RubySeedSplit FromCbor(byte[] bytes, int expectedContacts, bool vault)
		{
			static RubyException Bad(string what) => new(RubyException.ProtocolError, $"Invalid seed_split reply: {what}");

			if (RubyCbor.Decode(bytes) is not IDictionary<string, object?> map)
				throw Bad("not a map");
			if (!map.TryGetValue("contacts", out var c) || c is not List<object?> list || list.Count != expectedContacts)
				throw Bad("contacts");
			var contacts = new List<(string, string)>();
			foreach (var item in list)
			{
				if (item is not IDictionary<string, object?> contact
					|| !contact.TryGetValue("key", out var k) || k is not byte[] key || key.Length != EncryptedKeyLength
					|| !contact.TryGetValue("text", out var t) || t is not byte[] text || text.Length <= 28)
					throw Bad("contact");
				contacts.Add((Convert.ToBase64String(key), Convert.ToBase64String(text)));
			}
			byte[]? masked = null;
			if (vault)
			{
				if (!map.TryGetValue("masked", out var m) || m is not byte[] mb || Array.IndexOf(Codex32.SeedLengths, mb.Length) < 0)
					throw Bad("masked");
				masked = mb;
			}
			else if (map.ContainsKey("masked"))
				throw Bad("masked in a backup");
			return new RubySeedSplit(contacts, masked);
		}
	}
}
