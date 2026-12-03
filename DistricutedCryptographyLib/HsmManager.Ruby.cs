using System;
using System.Collections.Generic;
using System.Linq;
using System.Security.Cryptography;
using System.Text;
using NBitcoin;
using NBitcoin.DataEncoders;

namespace DistricutedCryptographyLib
{
	namespace DistricutedCryptographyLib
	{
		/// <summary>
		/// The HSM on Ruby (docs/ruby-hsm-mode.md): the same operations as the HSM in memory, but the keys
		/// (m/86'/c'/0'/7000'/&lt;generation&gt;'/&lt;index&gt;') and the API key live on Ruby, which checks every request (HMAC
		/// only: Bearer is refused, the PC would see the key). This process only relays: it sends Ruby the credentials of the
		/// client and the values Ruby needs (the hash of the message, the payload), and does the public part (BIE1
		/// encryption to a public key, the AES part of a decryption with the shared point Ruby computes).
		/// </summary>
		public partial class HsmManager
		{
			const int RubyMaxPayloadLength = 12288;
			static string? _rubyDevice;
			static int _rubyCurrentGeneration;
			static string _rubyGenerations = "";

			/// <summary>
			/// The HSM runs on Ruby (after RubyProcessor.HsmEnter): device = the Ruby in HSM mode. apiKey is the one Ruby
			/// received; only its hash is kept here (for IsRunningWithApiKey). The generations are the ones Ruby loaded.
			/// </summary>
			public static bool InitializeOnRuby(string device, string apiKey, int currentGeneration, string decryptOnlyGenerations)
			{
				if (_singleton != null || _rubyDevice != null)
				{
					_lastError = "HSM already initialized";
					return false;
				}
				if (string.IsNullOrWhiteSpace(device) || string.IsNullOrEmpty(apiKey) || currentGeneration < 1)
				{
					_lastError = "No Ruby device, API key or generation";
					return false;
				}
				if (!HsmService.TryParseGenerations(decryptOnlyGenerations, out var decryptOnly, out var error))
				{
					_lastError = error;
					return false;
				}
				lock (_accessLock)
				{
					Wipe(_apiKey);
					Wipe(_apiKeyHash);
					_apiKey = null;
					_apiKeyHash = SHA256.HashData(Encoding.UTF8.GetBytes(apiKey));
					_requireHmac = true;
					_nonces.Clear();
				}
				_rubyDevice = device.Trim();
				_rubyCurrentGeneration = currentGeneration;
				_rubyGenerations = string.Join(",", new[] { currentGeneration }.Concat(decryptOnly));
				_lastError = "";
				return true;
			}

			/// <summary>True when the running HSM is the HSM on Ruby.</summary>
			public static bool IsOnRuby()
			{
				return _rubyDevice != null;
			}

			/// <summary>The Ruby device of the HSM on Ruby; empty when the HSM runs in memory or not at all.</summary>
			public static string GetRubyDevice()
			{
				return _rubyDevice ?? "";
			}

			// One request to Ruby; null (and _lastError) when refused or when Ruby does not answer. Never falls back to memory.
			static IDictionary<string, object?>? RubyCall(string credentials, string op, int index, Dictionary<string, object?>? extra)
			{
				_lastError = "";
				_lastGeneration = 0;
				string timestamp = "", nonce = "", signature = "";
				try
				{
					if (!string.IsNullOrWhiteSpace(credentials))
					{
						using var doc = System.Text.Json.JsonDocument.Parse(credentials);
						timestamp = Prop(doc.RootElement, "timestamp");
						nonce = Prop(doc.RootElement, "nonce");
						signature = Prop(doc.RootElement, "signature");
					}
				}
				catch (System.Text.Json.JsonException)
				{
				}
				if (signature.Length == 0 || timestamp.Length == 0 || nonce.Length == 0 || index < 0)
				{
					_lastError = "Unauthorized"; // HMAC only on Ruby
					return null;
				}
				try
				{
					return RubyProcessor.WithClient(_rubyDevice!, c => c.HsmRequest(op, timestamp, nonce, signature, index, extra));
				}
				catch (RubyException e) when (e.Message is "Unauthorized" or "Busy")
				{
					_lastError = e.Message;
				}
				catch (Exception e)
				{
					_lastError = "HSM not available: " + e.Message;
				}
				return null;
			}

			static byte[] MessageHash(string message) => SHA256.HashData(Encoding.UTF8.GetBytes(message ?? ""));

			static int Gen(IDictionary<string, object?> r) => r.TryGetValue("generation", out var g) && g is long l ? (int)l : 0;

			static string RubyResult(string value, int generation)
			{
				_lastError = "";
				_lastGeneration = generation;
				return value;
			}

			static string RubyPubKey(string credentials, string op, int index, Dictionary<string, object?>? extra)
			{
				var r = RubyCall(credentials, op, index, extra);
				if (r == null || !r.TryGetValue("pubkey", out var p) || p is not byte[] pub)
					return "";
				return RubyResult(Encoders.Hex.EncodeData(pub), Gen(r));
			}

			static string RubySign(string credentials, string op, string message, int index)
			{
				if (string.IsNullOrEmpty(message))
				{
					_lastError = "Empty message";
					return "";
				}
				var r = RubyCall(credentials, op, index, new() { ["message_hash"] = MessageHash(message) });
				if (r == null || !r.TryGetValue("signature", out var s) || s is not byte[] sig)
					return "";
				return RubyResult(Encoders.Hex.EncodeData(sig), Gen(r));
			}

			static string RubyEncrypt(string credentials, string message, int index)
			{
				if (string.IsNullOrEmpty(message))
				{
					_lastError = "Empty message";
					return "";
				}
				var r = RubyCall(credentials, "encrypt", index, new() { ["message_hash"] = MessageHash(message) });
				if (r == null || !r.TryGetValue("pubkey", out var p) || p is not byte[] pub)
					return "";
				return RubyResult(new PubKey(pub).Encrypt(message), Gen(r));
			}

			static string RubyEncryptToPubKey(string credentials, string message, string recipientPubKey)
			{
				if (string.IsNullOrEmpty(message) || string.IsNullOrEmpty(recipientPubKey))
				{
					_lastError = "Empty message or public key";
					return "";
				}
				var r = RubyCall(credentials, "encryptToPubKey", 0,
					new() { ["message_hash"] = MessageHash(message), ["public_key"] = recipientPubKey });
				if (r == null)
					return "";
				try
				{
					return RubyResult(new PubKey(Encoders.Hex.DecodeData(recipientPubKey)).Encrypt(message), 0);
				}
				catch (Exception e)
				{
					_lastError = "Encrypt error: " + e.Message;
					return "";
				}
			}

			// decrypt / reencrypt: Ruby returns the ECDH point of the BIE1 ephemeral key with each loaded generation
			static string RubyDecrypt(string credentials, string op, string cipher, int index)
			{
				if (string.IsNullOrEmpty(cipher))
				{
					_lastError = "Empty message";
					return "";
				}
				if (cipher.Length > RubyMaxPayloadLength)
				{
					_lastError = $"Decrypt error: the HSM on Ruby takes messages of up to {RubyMaxPayloadLength} characters";
					return "";
				}
				var r = RubyCall(credentials, op, index, new() { ["payload"] = cipher });
				if (r == null)
					return "";
				var points = r.TryGetValue("points", out var pts) ? pts as List<object?> : null;
				foreach (var item in points ?? new List<object?>())
				{
					if (item is not IDictionary<string, object?> m || m["point"] is not byte[] point)
						continue;
					var message = Bie1DecryptWithPoint(cipher, point);
					if (message == null)
						continue;
					if (op == "decrypt")
						return RubyResult(message, Gen(m));
					if (!r.TryGetValue("pubkey", out var p) || p is not byte[] pub)
						break;
					return RubyResult(new PubKey(pub).Encrypt(message), Gen(r));
				}
				_lastError = (op == "decrypt" ? "Decrypt" : "Reencrypt") + " error: no loaded generation of the HSM opens this message";
				return "";
			}

			/// <summary>NBitcoin Key.Decrypt (BIE1) with the shared point already computed (by Ruby); null when the MAC is wrong.</summary>
			public static string? Bie1DecryptWithPoint(string base64, byte[] sharedPoint)
			{
				byte[] encrypted;
				try
				{
					encrypted = Convert.FromBase64String(base64);
				}
				catch (FormatException)
				{
					return null;
				}
				if (encrypted.Length < 85 || Encoding.ASCII.GetString(encrypted, 0, 4) != "BIE1")
					return null;
				var keys = SHA512.HashData(sharedPoint);
				try
				{
					var mac = HMACSHA256.HashData(keys.AsSpan(32, 32), encrypted.AsSpan(0, encrypted.Length - 32));
					if (!CryptographicOperations.FixedTimeEquals(mac, encrypted.AsSpan(encrypted.Length - 32)))
						return null;
					using var aes = Aes.Create();
					aes.Key = keys.AsSpan(16, 16).ToArray();
					var plain = aes.DecryptCbc(encrypted.AsSpan(37, encrypted.Length - 32 - 37), keys.AsSpan(0, 16), PaddingMode.PKCS7);
					return Encoding.UTF8.GetString(plain);
				}
				finally
				{
					CryptographicOperations.ZeroMemory(keys);
				}
			}
		}
	}
}
