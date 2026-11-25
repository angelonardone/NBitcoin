using System.Security.Cryptography;
using NBitcoin;

namespace DistricutedCryptographyLib
{
	/// <summary>
	/// The utility keys of a Trezor wallet (login, chat, groups, JSON files, file encryption, HSM).
	///
	/// A Trezor never hands private keys, and we can not add an RPC to its firmware as we did on Ruby
	/// (get_utility_keys). It does give a SLIP-0011 value (CipherKeyValue): AES-256-CBC of a fixed value with a key
	/// and IV that come from HMAC-SHA512(private key at a path, text key). The value is secret, the same every time,
	/// and only that seed gives it. The wallet uses it as the BIP32 seed of a SEPARATE tree and derives the utility
	/// keys from it exactly as a software wallet does from its own master: account path of the wallet type
	/// (m/44'|49'|84'|86'/coin'/0'), then 1000'/0', 2000'/0', 3000'/0', 4000'/0', 5000'/0', 6000'.
	///
	/// So they are NOT the keys a software wallet derives from the same words (that tree is the spending tree). To
	/// get them back without the Trezor (emergency restore from the words), FromMnemonic computes the same SLIP-0011
	/// value in software.
	///
	/// The Trezor asks nothing for it (ask_on_encrypt / ask_on_decrypt false): the PIN is the approval, as with Ruby.
	/// </summary>
	public static class TrezorUtilityKeys
	{
		/// <summary>The SLIP-0011 path (any path is accepted by CipherKeyValue; this one is used by nothing else).</summary>
		public static readonly KeyPath CipherPath = new("10086'/0'");

		/// <summary>The SLIP-0011 text key (it is part of the HMAC: another text gives another value).</summary>
		public const string CipherKey = "DistributedCryptography utility keys v1";

		/// <summary>The value encrypted: 64 zero bytes (the output is the 64-byte secret).</summary>
		public static byte[] CipherValue => new byte[64];

		/// <summary>The account path of a wallet type: m/purpose'/coin'/0' (coin 0' mainnet, 1' otherwise).</summary>
		public static KeyPath AccountPath(TrezorScript script, Network network)
		{
			var purpose = script switch
			{
				TrezorScript.Legacy => 44,
				TrezorScript.SegwitP2SH => 49,
				TrezorScript.Segwit => 84,
				_ => 86
			};
			return new KeyPath($"{purpose}'/{(network.ChainName == ChainName.Mainnet ? 0 : 1)}'/0'");
		}

		/// <summary>The keys from the SLIP-0011 secret the Trezor returned.</summary>
		public static RubyUtilityKeys FromSecret(byte[] secret, TrezorScript script, Network network)
		{
			if (secret.Length != 64)
				throw new ArgumentException("The SLIP-0011 secret has 64 bytes");
			var master = ExtKey.CreateFromSeed(secret);
			return RubyUtilityKeys.FromAccountKey(master.Derive(AccountPath(script, network)), network);
		}

		/// <summary>Asks the Trezor for the secret (nothing is shown on it) and derives the keys.</summary>
		public static RubyUtilityKeys FromTrezor(TrezorClient client, TrezorScript script, Network network)
		{
			var secret = client.CipherKeyValue(CipherPath, CipherKey, CipherValue, encrypt: true, askOnEncrypt: false, askOnDecrypt: false);
			try
			{
				return FromSecret(secret, script, network);
			}
			finally
			{
				CryptographicOperations.ZeroMemory(secret);
			}
		}

		/// <summary>The same SLIP-0011 secret, computed in software from the master key of the words (no passphrase).</summary>
		public static byte[] SecretFromMaster(ExtKey master)
		{
			var node = master.Derive(CipherPath);
			var data = System.Text.Encoding.UTF8.GetBytes(CipherKey + "E0D0"); // ask_on_encrypt false, ask_on_decrypt false
			var h = HMACSHA512.HashData(node.PrivateKey.ToBytes(), data);
			try
			{
				using var aes = Aes.Create();
				aes.Key = h.AsSpan(0, 32).ToArray();
				return aes.EncryptCbc(CipherValue, h.AsSpan(32, 16), PaddingMode.None);
			}
			finally
			{
				CryptographicOperations.ZeroMemory(h);
			}
		}

		/// <summary>Emergency restore: the utility keys of a Trezor wallet from its words, without the Trezor.</summary>
		public static RubyUtilityKeys FromMnemonic(string mnemonic, TrezorScript script, Network network)
		{
			var master = new Mnemonic(mnemonic.Trim()).DeriveExtKey();
			var secret = SecretFromMaster(master);
			try
			{
				return FromSecret(secret, script, network);
			}
			finally
			{
				CryptographicOperations.ZeroMemory(secret);
			}
		}
	}
}
