using NBitcoin;
using NBitcoin.DataEncoders;
using System;
using System.Collections.Generic;
using System.Linq;
using System.Security.Cryptography;
using System.Text;

namespace DistricutedCryptographyLib
{
	/// <summary>
	/// The keys of the wallet HSM, by GENERATION (docs/hsm-key-rotation.md, 2026-12-02).
	/// The HSM key is .../6000'/&lt;generation&gt;'/&lt;index&gt;' (everything hardened). The service keeps only the extended private
	/// keys of the generations it needs, never the 6000' root: a leak of one generation tells nothing about the next one.
	///   - the CURRENT generation: sign, SignSchnorr, encrypt, getPubKey;
	///   - the DECRYPT-ONLY generations (rotated but not finished): decrypt and reencrypt only.
	/// The keys are kept AES-encrypted in memory with a random key (one IV each), and decrypted only for one operation.
	/// </summary>
	public class HsmService
	{
		sealed class Slot
		{
			public byte[] Encrypted = Array.Empty<byte>();
			public byte[] IV = Array.Empty<byte>();
		}

		readonly Dictionary<int, Slot> _slots = new Dictionary<int, Slot>();
		byte[]? _aesKey;
		int _current;
		bool _initialized = false;
		string _lastError = "";
		readonly object _lock = new object();
		Network _network = Network.Main;

		public const int MaxGeneration = 1_000_000;

		public string LastError
		{
			get { lock (_lock) { return _lastError; } }
		}

		public int CurrentGeneration
		{
			get { lock (_lock) { return _current; } }
		}

		/// <summary>The loaded generations, current first, then the decrypt-only ones from the newest.</summary>
		public int[] Generations
		{
			get
			{
				lock (_lock)
				{
					return _slots.Keys.OrderByDescending(g => g == _current ? int.MaxValue : g).ToArray();
				}
			}
		}

		/// <summary>
		/// Parses a list of generations ("3,1, 2") into distinct valid numbers. Invalid entries make it fail.
		/// </summary>
		public static bool TryParseGenerations(string? csv, out List<int> generations, out string error)
		{
			generations = new List<int>();
			error = "";
			if (string.IsNullOrWhiteSpace(csv))
				return true;
			foreach (var part in csv.Split(new[] { ',', ';', ' ' }, StringSplitOptions.RemoveEmptyEntries))
			{
				if (!int.TryParse(part, System.Globalization.NumberStyles.None, System.Globalization.CultureInfo.InvariantCulture, out int g)
					|| g < 1 || g > MaxGeneration)
				{
					error = $"Invalid generation '{part}'";
					return false;
				}
				if (!generations.Contains(g))
					generations.Add(g);
			}
			return true;
		}

		/// <summary>
		/// Loads the current generation and the decrypt-only ones from the HSM ROOT key (.../6000'). The root is used only
		/// here to derive the generations and is not kept.
		/// </summary>
		public bool Initialize(string rootExtPrivKey, Network network, int currentGeneration, IEnumerable<int> decryptOnly)
		{
			lock (_lock)
			{
				if (_initialized)
				{
					_lastError = "HSM already initialized";
					return false;
				}
				if (currentGeneration < 1 || currentGeneration > MaxGeneration)
				{
					_lastError = "Invalid current generation";
					return false;
				}
				try
				{
					var root = ExtKey.Parse(rootExtPrivKey, network);
					_aesKey = RandomNumberGenerator.GetBytes(32);
					_network = network;
					Store(currentGeneration, root.Derive(currentGeneration, true));
					foreach (var g in decryptOnly)
					{
						if (g == currentGeneration)
							continue;
						if (g < 1 || g > MaxGeneration)
							throw new ArgumentException($"Invalid generation {g}");
						Store(g, root.Derive(g, true));
					}
					_current = currentGeneration;
					_initialized = true;
					_lastError = "";
					return true;
				}
				catch (Exception ex)
				{
					WipeAll();
					_lastError = $"Initialization failed: {ex.Message}";
					return false;
				}
			}
		}

		/// <summary>Finish of a rotation: the decrypt-only generation is no longer kept. The current one cannot be finished.</summary>
		public bool FinishGeneration(int generation)
		{
			lock (_lock)
			{
				if (!_initialized)
				{
					_lastError = "HSM not initialized";
					return false;
				}
				if (generation == _current)
				{
					_lastError = "The current generation cannot be finished";
					return false;
				}
				if (!_slots.TryGetValue(generation, out var slot))
				{
					_lastError = $"Generation {generation} is not loaded";
					return false;
				}
				CryptographicOperations.ZeroMemory(slot.Encrypted);
				_slots.Remove(generation);
				_lastError = "";
				return true;
			}
		}

		void Store(int generation, ExtKey key)
		{
			var iv = RandomNumberGenerator.GetBytes(16);
			using var aes = Aes.Create();
			aes.Key = _aesKey!;
			byte[] plain = Encoders.Base58.DecodeData(key.ToString(_network));
			_slots[generation] = new Slot { Encrypted = aes.EncryptCbc(plain, iv), IV = iv };
			CryptographicOperations.ZeroMemory(plain);
		}

		ExtKey Load(int generation)
		{
			lock (_lock)
			{
				if (!_initialized)
					throw new InvalidOperationException("HSM not initialized");
				if (!_slots.TryGetValue(generation, out var slot))
					throw new InvalidOperationException($"Generation {generation} is not loaded");
				using var aes = Aes.Create();
				aes.Key = _aesKey!;
				byte[] plain = aes.DecryptCbc(slot.Encrypted, slot.IV);
				try
				{
					return ExtKey.Parse(Encoders.Base58.EncodeData(plain), _network);
				}
				finally
				{
					CryptographicOperations.ZeroMemory(plain);
				}
			}
		}

		// HSM child keys are HARDENED (index'): with non-hardened children, the generation's ext pubkey plus ONE leaked child
		// private key would reveal the generation's ext private key (BIP32). Hardened children cannot be walked back.
		static Key Child(ExtKey generationKey, int index)
		{
			if (index < 0) throw new ArgumentOutOfRangeException(nameof(index));
			return generationKey.Derive(index, true).PrivateKey;
		}

		static uint256 MessageHash(string message)
		{
			return NBitcoin.Crypto.Hashes.DoubleSHA256(Encoding.UTF8.GetBytes(message));
		}

		void SetError(string error)
		{
			lock (_lock) { _lastError = error; }
		}

		/// <summary>Public key of index in a loaded generation; generation 0 = the current one.</summary>
		public string GetDerivedPublicKey(int index, int generation, out int usedGeneration)
		{
			usedGeneration = 0;
			try
			{
				int g = generation == 0 ? CurrentGeneration : generation;
				var pub = Child(Load(g), index).PubKey.ToString();
				usedGeneration = g;
				SetError("");
				return pub;
			}
			catch (Exception ex)
			{
				SetError($"GetDerivedPublicKey error: {ex.Message}");
				return "";
			}
		}

		public string Sign(string message, int index, out int usedGeneration)
		{
			usedGeneration = 0;
			try
			{
				int g = CurrentGeneration;
				var key = Child(Load(g), index);
				string result = Encoders.Hex.EncodeData(key.SignCompact(MessageHash(message)).Signature);
				usedGeneration = g;
				SetError("");
				return result;
			}
			catch (Exception ex)
			{
				SetError($"Sign error: {ex.Message}");
				return "";
			}
		}

		public string SignSchnorr(string message, int index, out int usedGeneration)
		{
			usedGeneration = 0;
			try
			{
				int g = CurrentGeneration;
				var key = Child(Load(g), index);
				string result = key.SignTaprootKeySpend(MessageHash(message)).ToString();
				usedGeneration = g;
				SetError("");
				return result;
			}
			catch (Exception ex)
			{
				SetError($"Sign error: {ex.Message}");
				return "";
			}
		}

		public string EncryptToPubKey(string message, string recipientPubKeyHex)
		{
			try
			{
				var publicKey = new PubKey(Encoders.Hex.DecodeData(recipientPubKeyHex));
				SetError("");
				return publicKey.Encrypt(message);
			}
			catch (Exception ex)
			{
				SetError($"Encrypt error: {ex.Message}");
				return "";
			}
		}

		public string Encrypt(string message, int index, out int usedGeneration)
		{
			usedGeneration = 0;
			try
			{
				int g = CurrentGeneration;
				var publicKey = Child(Load(g), index).PubKey;
				string result = publicKey.Encrypt(message);
				usedGeneration = g;
				SetError("");
				return result;
			}
			catch (Exception ex)
			{
				SetError($"Encrypt error: {ex.Message}");
				return "";
			}
		}

		/// <summary>
		/// Decrypts with the current generation, then with the decrypt-only ones (newest first). BIE1 carries a MAC: with
		/// the wrong key it fails at once ("Invalid mac"), so the caller does not have to say which generation.
		/// </summary>
		public string Decrypt(string payload, int index, out int usedGeneration)
		{
			usedGeneration = 0;
			try
			{
				string message = DecryptAny(payload, index, out usedGeneration);
				SetError("");
				return message;
			}
			catch (Exception ex)
			{
				SetError($"Decrypt error: {ex.Message}");
				return "";
			}
		}

		/// <summary>Decrypts with whichever loaded generation opens the message and encrypts it again to the current one.</summary>
		public string Reencrypt(string payload, int index, out int usedGeneration)
		{
			usedGeneration = 0;
			try
			{
				string message = DecryptAny(payload, index, out _);
				int g = CurrentGeneration;
				string result = Child(Load(g), index).PubKey.Encrypt(message);
				usedGeneration = g;
				SetError("");
				return result;
			}
			catch (Exception ex)
			{
				SetError($"Reencrypt error: {ex.Message}");
				return "";
			}
		}

		string DecryptAny(string payload, int index, out int usedGeneration)
		{
			foreach (int g in Generations)
			{
				try
				{
					string message = Child(Load(g), index).Decrypt(payload);
					usedGeneration = g;
					return message;
				}
				catch (ArgumentException ex) when (ex.Message.Contains("Invalid mac"))
				{
					// not this generation: try the next one
				}
			}
			throw new InvalidOperationException("no loaded generation of the HSM opens this message");
		}

		/// <summary>
		/// "Find my generation" (after a restore): the first generation, from 1 to maxGeneration, whose key at index is
		/// pubKeyHex. 0 when none is.
		/// </summary>
		public static int FindGeneration(string rootExtPrivKey, Network network, int index, string pubKeyHex, int maxGeneration, out string error)
		{
			error = "";
			try
			{
				var wanted = new PubKey(Encoders.Hex.DecodeData(pubKeyHex.Trim()));
				var root = ExtKey.Parse(rootExtPrivKey, network);
				int max = Math.Min(Math.Max(maxGeneration, 1), MaxGeneration);
				for (int g = 1; g <= max; g++)
				{
					if (Child(root.Derive(g, true), index).PubKey == wanted)
						return g;
				}
				return 0;
			}
			catch (Exception ex)
			{
				error = $"FindGeneration error: {ex.Message}";
				return 0;
			}
		}

		void WipeAll()
		{
			foreach (var slot in _slots.Values)
				CryptographicOperations.ZeroMemory(slot.Encrypted);
			_slots.Clear();
			if (_aesKey != null)
				CryptographicOperations.ZeroMemory(_aesKey);
			_aesKey = null;
			_current = 0;
			_initialized = false;
		}

		public void Clear()
		{
			lock (_lock)
			{
				WipeAll();
				_lastError = "";
			}
		}
	}
}
