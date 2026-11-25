using System.Net.Http;
using System.Text;
using System.Text.Json;
using NBitcoin;

namespace DistricutedCryptographyLib
{
	/// <summary>
	/// The utility keys of a wallet on an official (Blockstream-signed) Jade (2026-11-25).
	///
	/// The official firmware has no get_utility_keys (that RPC is Ruby's) and never hands private keys. It does hand a
	/// BIP85 child seed (get_bip85_bip39_entropy), ECDH-encrypted to a one-time key of the computer, after the user
	/// confirms on the Jade "Key Export — Export an encrypted 24 word seed phrase for BIP85 index 17475?". The wallet
	/// asks it ONCE, when it is created, and keeps those 24 words inside its password-protected secret (Angelo,
	/// 2026-11-25). The utility keys come from them as a software wallet derives its own from its words: the account
	/// path of the wallet type (m/44'|49'|84'|86'/coin'/0'), then 1000'/0' … 5000'/0', 6000'.
	///
	/// 24 words and index 17475 (0x4443, "DC"): Ruby's hot wallets use 12 words and small indexes, so they never meet.
	/// The same words can be seen on the Jade itself (its BIP85 menu: 24 words, index 17475) and are computed from the
	/// master words in software (FromMnemonic): an emergency restore needs neither the Jade nor DC's file.
	/// </summary>
	public static class JadeUtilityKeys
	{
		public const int Words = 24;

		public const uint Index = 17475;

		/// <summary>The keys from the 24 BIP85 words (no passphrase), for the account of the wallet type.</summary>
		public static RubyUtilityKeys FromChildMnemonic(Mnemonic child, TrezorScript script, Network network)
		{
			if (child.Words.Length != Words)
				throw new ArgumentException("The utility words of a Jade wallet are 24 BIP85 words");
			var master = child.DeriveExtKey();
			return RubyUtilityKeys.FromAccountKey(master.Derive(TrezorUtilityKeys.AccountPath(script, network)), network);
		}

		public static RubyUtilityKeys FromChildMnemonic(string childWords, TrezorScript script, Network network) =>
			FromChildMnemonic(new Mnemonic((childWords ?? "").Trim(), Wordlist.English), script, network);

		/// <summary>Asks the Jade for the 24 words (the user confirms "Key Export" on it).</summary>
		public static Mnemonic ChildFromJade(RubyClient client) => client.GetBip85Mnemonic(Words, Index);

		/// <summary>The same 24 words, from the master words of the Jade (no passphrase), without the Jade.</summary>
		public static Mnemonic ChildFromMnemonic(string masterWords) => RubyBip85.ChildMnemonic(masterWords, Words, Index);

		/// <summary>Emergency restore: the utility keys of a Jade wallet from the Jade's words.</summary>
		public static RubyUtilityKeys FromMnemonic(string masterWords, TrezorScript script, Network network) =>
			FromChildMnemonic(ChildFromMnemonic(masterWords), script, network);
	}

	/// <summary>
	/// The PIN oracle of an official Jade. The Jade checks its PIN with a blind oracle (the "PIN server"): the Jade sends
	/// it an encrypted request through the computer, and only with the PIN and the oracle together does it get the key
	/// of its seed. The user chooses, when the wallet is created (Angelo, 2026-11-25):
	///   - "blockstream": the oracle the Jade is set to — Blockstream's (https://j8d.io) unless the user changed it. The
	///     app relays the Jade's request by HTTPS (the oracle sees neither the PIN nor the seed). Needs internet at
	///     each unlock. Works with a Jade as it comes, already set up.
	///   - "wallet": the oracle inside the wallet file (RubyPinOracle, the one of Ruby wallets), no internet. The Jade is
	///     paired with it by update_pinserver (shown on the Jade to confirm), which the firmware allows only BEFORE the
	///     Jade has a PIN: a Jade already set up must be factory-reset and restored from its words first.
	/// </summary>
	public static class JadeOracle
	{
		public const string ModeBlockstream = "blockstream";

		public const string ModeWallet = "wallet";

		/// <summary>
		/// The URL the Jade is given for the wallet's oracle (the Jade shows it when pairing, and sends its requests to
		/// it + "/set_pin" or "/get_pin"). Nothing answers there: the app answers those requests itself.
		/// </summary>
		public const string WalletOracleUrl = "http://wallet-oracle.distributedcryptography";

		private static readonly HttpClient Http = new() { Timeout = TimeSpan.FromSeconds(60) };

		public static string Mode(string? mode) => (mode ?? "").Trim().ToLowerInvariant() switch
		{
			"" or ModeBlockstream => ModeBlockstream,
			ModeWallet => ModeWallet,
			_ => throw new ArgumentException("The oracle of a Jade wallet is 'blockstream' or 'wallet', not " + mode)
		};

		internal static List<string> Urls(IDictionary<string, object?> httpParams) =>
			httpParams.TryGetValue("urls", out var u) && u is List<object?> list
				? list.OfType<string>().Where(s => s.Length > 0).ToList()
				: new List<string>();

		internal static bool IsWalletOracle(string url) =>
			url.StartsWith(WalletOracleUrl + "/", StringComparison.OrdinalIgnoreCase);

		/// <summary>The PinOracle of RubyClient for a Jade wallet with this oracle mode.</summary>
		public static Func<IDictionary<string, object?>, object?> For(string mode, RubyPinOracle? walletOracle) => p =>
		{
			var urls = Urls(p);
			var first = urls.FirstOrDefault() ?? "";
			if (Mode(mode) == ModeWallet)
			{
				if (!IsWalletOracle(first))
					throw new RubyException(RubyException.ProtocolError,
						$"This Jade uses another PIN oracle ({first}), not the one of this wallet");
				if (walletOracle == null)
					throw new RubyException(RubyException.ProtocolError, "This wallet has no oracle");
				try
				{
					return walletOracle.HandleRequest(p);
				}
				catch (Exception e) when (e is System.Security.Cryptography.CryptographicException or RubyException or FormatException)
				{
					// a wrong PIN gets an answer (a random key); only a request made for another oracle fails here
					throw new RubyException(RubyException.ProtocolError,
						"This Jade is paired with the oracle of another DistributedCryptography wallet, not this one");
				}
			}
			if (IsWalletOracle(first))
				throw new RubyException(RubyException.ProtocolError,
					"This Jade is paired with the oracle of a DistributedCryptography wallet, not with Blockstream's");
			return Relay(p);
		};

		/// <summary>
		/// Sends the Jade's request to its oracle (the first http(s) URL that answers; .onion URLs need Tor and are
		/// skipped) and returns the answer for the Jade: {"data": base64}.
		/// </summary>
		public static object? Relay(IDictionary<string, object?> httpParams)
		{
			var body = httpParams.TryGetValue("data", out var d) ? d : null;
			var json = body is string s ? s : JsonSerializer.Serialize(ToJson(body));
			Exception? last = null;
			foreach (var url in Urls(httpParams))
			{
				if (!url.StartsWith("http", StringComparison.OrdinalIgnoreCase)
					|| new Uri(url).Host.EndsWith(".onion", StringComparison.OrdinalIgnoreCase))
					continue;
				try
				{
					using var content = new StringContent(json, Encoding.UTF8, "application/json");
					using var response = Http.PostAsync(url, content).GetAwaiter().GetResult();
					var text = response.Content.ReadAsStringAsync().GetAwaiter().GetResult();
					if (!response.IsSuccessStatusCode)
						throw new HttpRequestException($"{url}: {(int)response.StatusCode} {text}");
					using var doc = JsonDocument.Parse(text);
					var data = doc.RootElement.GetProperty("data").GetString() ?? "";
					return new Dictionary<string, object?> { ["data"] = data };
				}
				catch (Exception e) when (e is HttpRequestException or TaskCanceledException or JsonException or KeyNotFoundException)
				{
					last = e;
				}
			}
			throw new RubyException(RubyException.ProtocolError, last == null
				? "The Jade's PIN oracle has no address that can be reached without Tor"
				: "The PIN oracle of the Jade (Blockstream) can not be reached: " + last.Message);
		}

		// CBOR values (maps, lists, texts, numbers, booleans) -> what JsonSerializer writes as the same JSON
		private static object? ToJson(object? v) => v switch
		{
			IDictionary<string, object?> m => m.ToDictionary(kv => kv.Key, kv => ToJson(kv.Value)),
			List<object?> l => l.Select(ToJson).ToList(),
			byte[] b => Convert.ToBase64String(b),
			_ => v
		};
	}
}
