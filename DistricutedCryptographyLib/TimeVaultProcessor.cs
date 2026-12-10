using System;
using System.Collections.Generic;
using System.Globalization;
using System.Linq;
using System.Text.Json;
using NBitcoin;
using NBitcoin.DataEncoders;

namespace DistricutedCryptographyLib
{
	/// <summary>
	/// The class behind the External Object TimeVaultProcessor (2026-12-09, docs/segwit-default.md phase C): the
	/// "Time Encrypted Vault" in SegWit native P2WSH (GroupType 25; the Taproot one, 20, is deprecated and keeps its inline
	/// code). Every address has its owner key, its members' keys, its date and its KEY (NBitcoin.TimeVaultSegWit). The
	/// crypto that GeneXus had inline (derOneAddressForTimeBounty, buildTransactionTimeBackup) is here.
	/// Every method returns JSON and never throws toward GeneXus: <c>{ "success": true, "error": "", ... }</c> or
	/// <c>{ "success": false, "error": "..." }</c>. Not signed on Ruby yet.
	/// </summary>
	public class TimeVaultProcessor
	{
		private static readonly JsonSerializerOptions JsonIn = new JsonSerializerOptions { PropertyNameCaseInsensitive = true };

		private sealed class InputDto
		{
			// the transaction that paid the address, and the output of it
			public string TxHex { get; set; } = "";
			public int Vout { get; set; }
			public string OwnerPubKey { get; set; } = "";
			public List<string> MemberPubKeys { get; set; } = new List<string>();
			public long UnixTime { get; set; }
			// the KEY, base64 (32 bytes): every input of a member's spend; the owner's spend needs it to rebuild the address
			public string Secret { get; set; } = "";
			// the signer's private key at this address (hex); empty to estimate the size
			public string PrivateKey { get; set; } = "";
			// the address number (BuildSpendWithRuby: the signer's key is chain 4 / Sequence of the Ruby wallet's account)
			public int Sequence { get; set; } = -1;
		}

		/// <summary>
		/// The address of one date of the vault. <paramref name="memberPubKeysJson"/>: JSON array of the members'
		/// compressed public keys (hex) at this address; <paramref name="secretBase64"/>: the KEY (32 bytes).
		/// Result: <c>address</c>, <c>witnessScript</c> (hex), <c>descriptor</c>.
		/// </summary>
		public string CreateAddress(string ownerPubKeyHex, string memberPubKeysJson, long unixTime, string secretBase64, string networkType)
		{
			try
			{
				var net = DelegatedMultiSigSpend.GetNetwork(networkType);
				var vault = Vault(ownerPubKeyHex, ParseKeys(memberPubKeysJson), unixTime, secretBase64, net);
				return JsonSerializer.Serialize(new
				{
					success = true,
					error = "",
					address = vault.Address.ToString(),
					witnessScript = vault.WitnessScript.ToHex(),
					descriptor = vault.GetDescriptor()
				});
			}
			catch (Exception e) { return DelegatedMultiSigSpend.Err(e); }
		}

		/// <summary>
		/// Send the whole balance of the inputs to <paramref name="sendTo"/> minus <paramref name="feeBtc"/>: the owner
		/// (<paramref name="asOwner"/>, at any time) or one member (after the latest date of the inputs, revealing the
		/// KEY of each). <paramref name="inputsJson"/>: [{TxHex, Vout, OwnerPubKey, MemberPubKeys:[hex], UnixTime, Secret,
		/// PrivateKey}]. <paramref name="estimateOnly"/>: only <c>vsize</c> (no key needed, nothing signed).
		/// Result: <c>txHex</c>, <c>txId</c>, <c>vsize</c>, <c>feeBtc</c>, <c>amountBtc</c>.
		/// </summary>
		public string BuildSpend(string inputsJson, string sendTo, string feeBtc, bool asOwner, bool estimateOnly, string networkType)
		{
			try
			{
				var net = DelegatedMultiSigSpend.GetNetwork(networkType);
				var dtos = JsonSerializer.Deserialize<List<InputDto>>(inputsJson ?? "[]", JsonIn) ?? new List<InputDto>();
				if (dtos.Count == 0)
					return DelegatedMultiSigSpend.Err("No coins to spend");
				var inputs = new List<TimeVaultSegWitInput>();
				foreach (var d in dtos)
				{
					var vault = Vault(d.OwnerPubKey, d.MemberPubKeys, d.UnixTime, d.Secret, net);
					var prev = Transaction.Parse((d.TxHex ?? "").Trim(), net);
					if (d.Vout < 0 || d.Vout >= prev.Outputs.Count)
						return DelegatedMultiSigSpend.Err("The coin to spend is not in its transaction");
					var output = prev.Outputs[d.Vout];
					if (output.ScriptPubKey != vault.Address.ScriptPubKey)
						return DelegatedMultiSigSpend.Err("A coin is not at the address of its date of the vault");
					inputs.Add(new TimeVaultSegWitInput
					{
						Outpoint = new OutPoint(prev.GetHash(), (uint)d.Vout),
						Amount = output.Value,
						Vault = vault,
						Key = estimateOnly || string.IsNullOrWhiteSpace(d.PrivateKey) ? null : new Key(Encoders.Hex.DecodeData(d.PrivateKey.Trim())),
						Secret = asOwner || string.IsNullOrWhiteSpace(d.Secret) ? null : Convert.FromBase64String(d.Secret.Trim())
					});
				}
				var fee = Money.Coins(DelegatedMultiSigSpend.ParseDec(feeBtc));
				var tx = TimeVaultSegWitSpend.Build(inputs, BitcoinAddress.Create((sendTo ?? "").Trim(), net), fee, asOwner, estimateOnly);
				return JsonSerializer.Serialize(new
				{
					success = true,
					error = "",
					txHex = estimateOnly ? "" : tx.ToHex(),
					txId = estimateOnly ? "" : tx.GetHash().ToString(),
					vsize = tx.GetVirtualSize(),
					feeBtc = fee.ToDecimal(MoneyUnit.BTC),
					amountBtc = tx.Outputs[0].Value.ToDecimal(MoneyUnit.BTC)
				});
			}
			catch (Exception e) { return DelegatedMultiSigSpend.Err(e); }
		}

		/// <summary>
		/// <see cref="BuildSpend"/> signed on Ruby (2026-12-09): the owner or one bounty member whose wallet is a Ruby wallet
		/// (BIP84 or BIP86). Each input needs <c>Sequence</c> (the address number: the signer's key is chain 4 / Sequence of
		/// the Ruby wallet's account, as for the Taproot vault) and no PrivateKey. Ruby gets every coin with its amount, its
		/// witness script, the whole transaction that created it (TxHex) and the signer's key path; it shows the payment
		/// and signs with SIGHASH_ALL (Ruby, as Jade, signs SegWit v0 inputs only with ALL; the software signer uses
		/// ALL|ANYONECANPAY: both are valid for the script). Each signature is checked, the witness is built
		/// (<c>[sig, script]</c> owner, <c>[&lt;&gt;, sig, KEY, &lt;&gt;, script]</c> member) and the transaction goes through
		/// the script interpreter. Declined on Ruby -> "The payment was declined on Ruby". Same result as BuildSpend.
		/// </summary>
		public string BuildSpendWithRuby(string device, string inputsJson, string sendTo, string feeBtc, bool asOwner, string networkType)
		{
			try
			{
				var net = DelegatedMultiSigSpend.GetNetwork(networkType);
				var dtos = JsonSerializer.Deserialize<List<InputDto>>(inputsJson ?? "[]", JsonIn) ?? new List<InputDto>();
				if (dtos.Count == 0)
					return DelegatedMultiSigSpend.Err("No coins to spend");
				var inputs = new List<TimeVaultSegWitInput>();
				var prevs = new List<Transaction>();
				foreach (var d in dtos)
				{
					if (d.Sequence < 0)
						return DelegatedMultiSigSpend.Err("A coin of the vault has no address number (Sequence) for Ruby");
					var vault = Vault(d.OwnerPubKey, d.MemberPubKeys, d.UnixTime, d.Secret, net);
					var prev = Transaction.Parse((d.TxHex ?? "").Trim(), net);
					if (d.Vout < 0 || d.Vout >= prev.Outputs.Count)
						return DelegatedMultiSigSpend.Err("The coin to spend is not in its transaction");
					var output = prev.Outputs[d.Vout];
					if (output.ScriptPubKey != vault.Address.ScriptPubKey)
						return DelegatedMultiSigSpend.Err("A coin is not at the address of its date of the vault");
					var secret = asOwner || string.IsNullOrWhiteSpace(d.Secret) ? null : Convert.FromBase64String(d.Secret.Trim());
					if (!asOwner && !vault.IsSecret(secret))
						return DelegatedMultiSigSpend.Err("The KEY of a coin is not the KEY of its vault");
					inputs.Add(new TimeVaultSegWitInput
					{
						Outpoint = new OutPoint(prev.GetHash(), (uint)d.Vout),
						Amount = output.Value,
						Vault = vault,
						Secret = secret
					});
					prevs.Add(prev);
				}
				var fee = Money.Coins(DelegatedMultiSigSpend.ParseDec(feeBtc));
				// the transaction (inputs, lock time, output) without signatures: the estimate builds exactly it
				var tx = TimeVaultSegWitSpend.Build(inputs, BitcoinAddress.Create((sendTo ?? "").Trim(), net), fee, asOwner, true);
				foreach (var txin in tx.Inputs)
					txin.WitScript = WitScript.Empty;
				var spent = inputs.Select(i => new TxOut(i.Amount, i.Vault.Address.ScriptPubKey)).ToArray();

				bool IsSigner(TimeVaultSegWit vault, PubKey pub) => asOwner ? vault.OwnerPubKey == pub : vault.MemberPubKeys.Contains(pub);

				var signedTx = RubyProcessor.WithClient(device, c =>
				{
					var fingerprint = c.GetMasterFingerprint(net);
					KeyPath? accountPath = null;
					ExtPubKey? account = null;
					foreach (var purpose in new[] { 84, 86 })
					{
						var candidate = c.GetAccountXpub(net, purpose);
						if (IsSigner(inputs[0].Vault, candidate.Derive(4).Derive((uint)dtos[0].Sequence).PubKey))
						{
							account = candidate;
							accountPath = RubyUtilityKeys.AccountPath(net, purpose);
							break;
						}
					}
					if (account == null || accountPath == null)
						throw new InvalidOperationException(asOwner ? "This Ruby does not hold the keys of the owner of this vault"
							: "This Ruby does not hold the keys of a member of this vault");

					var psbt = PSBT.FromTransaction(tx, net);
					var pubs = new List<PubKey>();
					for (int i = 0; i < inputs.Count; i++)
					{
						var path = new KeyPath(4u, (uint)dtos[i].Sequence);
						var pub = account.Derive(path).PubKey;
						if (!IsSigner(inputs[i].Vault, pub))
							throw new InvalidOperationException($"Input {i}: the key of this Ruby at address {dtos[i].Sequence} is not in the vault");
						var input = psbt.Inputs[i];
						input.WitnessUtxo = spent[i];
						input.WitnessScript = inputs[i].Vault.WitnessScript;
						input.NonWitnessUtxo = prevs[i];
						input.AddKeyPath(pub, new RootedKeyPath(fingerprint, accountPath.Derive(path)));
						pubs.Add(pub);
					}
					var signed = c.SignPsbt(psbt);

					var result = tx.Clone();
					var precomputed = result.PrecomputeTransactionData(spent);
					for (int i = 0; i < inputs.Count; i++)
					{
						if (!signed.Inputs[i].PartialSigs.TryGetValue(pubs[i], out var sig))
							throw new InvalidOperationException("Ruby did not sign every input");
						if (sig.SigHash != SigHash.All)
							throw new InvalidOperationException("Ruby signed with an unexpected sighash");
						var hash = result.GetSignatureHash(inputs[i].Vault.WitnessScript, i, SigHash.All, spent[i], HashVersion.WitnessV0, precomputed);
						if (!pubs[i].Verify(hash, sig.Signature))
							throw new InvalidOperationException("Ruby returned an invalid signature");
						var script = inputs[i].Vault.WitnessScript.ToBytes();
						result.Inputs[i].WitScript = asOwner
							? new WitScript(new[] { sig.ToBytes(), script })
							: new WitScript(new[] { new byte[0], sig.ToBytes(), inputs[i].Secret!, new byte[0], script });
					}
					SegWitMultiSigSpend.Validate(result, spent);
					return result;
				});
				return JsonSerializer.Serialize(new
				{
					success = true,
					error = "",
					txHex = signedTx.ToHex(),
					txId = signedTx.GetHash().ToString(),
					vsize = signedTx.GetVirtualSize(),
					feeBtc = fee.ToDecimal(MoneyUnit.BTC),
					amountBtc = signedTx.Outputs[0].Value.ToDecimal(MoneyUnit.BTC)
				});
			}
			catch (RubyException e) when (e.Code == RubyException.UserCancelled)
			{
				return DelegatedMultiSigSpend.Err("The payment was declined on Ruby");
			}
			catch (Exception e) { return DelegatedMultiSigSpend.Err(e); }
		}

		private static TimeVaultSegWit Vault(string ownerPubKeyHex, IEnumerable<string> memberPubKeys, long unixTime, string secretBase64, Network net)
		{
			if (string.IsNullOrWhiteSpace(ownerPubKeyHex))
				throw new Exception("The owner's public key of the vault is missing");
			if (string.IsNullOrWhiteSpace(secretBase64))
				throw new Exception("The KEY of the vault is missing");
			if (unixTime <= 0 || unixTime > uint.MaxValue)
				throw new Exception("Invalid date of the vault");
			var members = memberPubKeys.Where(k => !string.IsNullOrWhiteSpace(k)).Select(k => new PubKey(k.Trim())).ToList();
			return TimeVaultSegWit.FromSecret(new PubKey(ownerPubKeyHex.Trim()), members, (uint)unixTime, Convert.FromBase64String(secretBase64.Trim()), net);
		}

		private static List<string> ParseKeys(string json) =>
			JsonSerializer.Deserialize<List<string>>(string.IsNullOrWhiteSpace(json) ? "[]" : json, JsonIn) ?? new List<string>();
	}
}
