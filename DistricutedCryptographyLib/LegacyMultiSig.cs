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
	/// "Multi Signature" (the former "Legacy Multisignature") = SegWit native P2WSH N-of-M multisig
	/// (OP_CHECKMULTISIG, BIP48 script type 2'). P2SH-P2WSH (script type 1') until 2026-12-08 (docs/segwit-default.md).
	///
	/// All crypto is done here, inside the library, driven entirely by the GroupSDT that GeneXus
	/// hands over through GroupProcessor.FromSDT(). The participant set is the group owner plus every
	/// Contact (the owner is a member too); each participant contributes a chain-level extended public
	/// key — ExtPubKeyMultiSigReceiving for the receiving chain or ExtPubKeyMultiSigChange for the
	/// change chain (BIP48: neuter(m/48'/coin'/account'/2'/0) and .../1 respectively) — and the
	/// threshold is GroupSDT.MinimumShares. Per call, every participant key is derived (non-hardened)
	/// at the given HD <c>sequence</c> on the selected chain (<c>isChange</c>), so a fresh multisig
	/// address can be produced for each index, exactly like the Delegated wallet does.
	///
	/// The public keys go into the script in lexicographic order (BIP67), so the address does not depend on
	/// the order of the members and the group is the standard descriptor
	/// <c>wsh(sortedmulti(k, xpub/*, ...))</c> (BIP383), which other wallets import: see GetDescriptor.
	///
	/// Every method returns a JSON string (never throws toward GeneXus): on success
	/// <c>{ "success": true, "error": "", ... }</c>, on failure <c>{ "success": false, "error": "..." }</c>.
	/// Distributed signing uses PSBT (BIP174) as the interchange artifact: build once, each member
	/// signs their own copy with their key, the copies are combined and finalized when the threshold
	/// is reached.
	///
	/// 2026-12-09 (docs/segwit-default.md phase B): the P2WSH "Delegated Multi Signature" group
	/// (<see cref="DelegatedGroupType"/>) uses this class too, reached through DelegatedProcessor
	/// (DelegatedMultiSigSpend hands it over). There the owner is NOT a member: he spends alone
	/// (<see cref="OwnerSpend"/>) or k of the contacts spend; script = miniscript or_d(pk(owner),multi(k,contacts)), keys =
	/// chains 2 / 3 of each wallet's account (as the Taproot Delegated). Not signed on Ruby / Jade / Trezor yet.
	/// </summary>
	public static class LegacyMultiSig
	{
		/// <summary>GroupType of the P2WSH "Delegated Multi Signature" groups (Wallet.GroupType.DelegatedMultiSignatureSegWit).</summary>
		public const short DelegatedGroupType = 35;

		/// <summary>A group whose owner spends alone (P2WSH Delegated).</summary>
		public static bool HasOwner(GroupSDT group) => group != null && group.GroupType == DelegatedGroupType;

		private static readonly JsonSerializerOptions JsonIn = new JsonSerializerOptions
		{
			PropertyNameCaseInsensitive = true
		};

		// ---------------------------------------------------------------------
		// Public API (operates on a GroupSDT plus primitive parameters)
		// ---------------------------------------------------------------------

		/// <summary>
		/// Build the N-of-M SegWit (native P2WSH) address for the group at the given HD sequence on the
		/// receiving chain (<paramref name="isChange"/> = false) or the change chain (true).
		/// </summary>
		public static string CreateAddress(GroupSDT group, int sequence, bool isChange, string networkType)
		{
			try
			{
				var net = GetNetwork(networkType);
				var ms = HasOwner(group) ? ToSegWitGroup(group, net, out _).GetMultiSig(sequence, isChange) : BuildMultiSig(group, sequence, isChange, net);
				return JsonSerializer.Serialize(new
				{
					success = true,
					error = "",
					address = ms.Address.ToString(),
					p2shP2wsh = ToHex(ms.P2SH_P2WSH),
					p2wsh = ToHex(ms.P2WSH),
					witnessScript = ToHex(ms.MultisigScript),
					k = ms.RequiredSignatures,
					n = ms.SignerPubKeys.Count,
					scripts = 1,
					isChange,
					sequence
				});
			}
			catch (Exception e) { return Err(e); }
		}

		/// <summary>
		/// The ranged output descriptor of one chain of the group (receiving or change), with its checksum:
		/// its address number i is CreateAddress(i). A descriptor wallet (Bitcoin Core, Sparrow) derives the
		/// same addresses from it and can watch the group without this library. Only public keys.
		/// </summary>
		public static string GetDescriptor(GroupSDT group, bool isChange, string networkType)
		{
			try
			{
				var net = GetNetwork(networkType);
				if (HasOwner(group))
				{
					// miniscript wsh(or_d(pk(owner/*),multi(k,members/*))), members in the fixed order of the script
					var sg = ToSegWitGroup(group, net, out _);
					return JsonSerializer.Serialize(new
					{
						success = true,
						error = "",
						descriptor = sg.GetDescriptor(isChange),
						k = sg.RequiredSignatures,
						n = sg.MemberCount,
						isChange
					});
				}
				var xpubs = ParticipantXpubs(group, isChange);
				CheckParticipants(group, xpubs.Count, isChange ? "change" : "receiving");
				var keys = xpubs.Select(xpub => ExtPubKey.Parse(xpub, net).ToString(net) + "/*");
				var descriptor = NBitcoin.WalletPolicies.Miniscript.AddChecksum(
					$"wsh(sortedmulti({group.MinimumShares},{string.Join(",", keys)}))");
				return JsonSerializer.Serialize(new
				{
					success = true,
					error = "",
					descriptor,
					k = (int)group.MinimumShares,
					n = xpubs.Count,
					isChange
				});
			}
			catch (Exception e) { return Err(e); }
		}

		// ---------------------------------------------------------------------
		// Payments with pre-signed fee levels (2026-10-15): same JSON contract as DelegatedMultiSigSpend.
		// The crypto and every check are NBitcoin.SegWitMultiSigSpend (tested in NBitcoin.Tests on a node).
		// Each UTXO carries its own derivation, so a payment may spend coins of several addresses.
		// ---------------------------------------------------------------------

		private sealed class SpendUtxoDto
		{
			public string TxId { get; set; } = "";
			public int Vout { get; set; }
			public string AmountBtc { get; set; } = "0";
			public int Sequence { get; set; }
			public bool IsChange { get; set; }
			// Optional: the address the wallet has for this UTXO; checked against the derived one.
			public string Address { get; set; } = "";
		}

		private sealed class BundleInputDto
		{
			public int Sequence { get; set; }
			public bool IsChange { get; set; }
		}

		private sealed class BundleLevelDto
		{
			public int Percent { get; set; }
			public string Psbt { get; set; } = "";
		}

		private sealed class BundleDto
		{
			public int Version { get; set; } = 1;
			public List<BundleInputDto> Inputs { get; set; } = new List<BundleInputDto>();
			public List<BundleLevelDto> Levels { get; set; } = new List<BundleLevelDto>();
		}

		private static List<SegWitMultiSigUtxo> ParseCoins(SegWitMultiSigGroup sg, string utxosJson)
		{
			var utxos = JsonSerializer.Deserialize<List<SpendUtxoDto>>(utxosJson ?? "[]", JsonIn) ?? new List<SpendUtxoDto>();
			if (utxos.Count == 0)
				throw new Exception("No UTXOs provided");
			var coins = new List<SegWitMultiSigUtxo>();
			foreach (var u in utxos)
			{
				var address = (u.Address ?? "").Trim();
				if (address.Length > 0 && address != sg.GetMultiSig(u.Sequence, u.IsChange).Address.ToString())
					throw new Exception("Generated address and UTXO address don't match");
				coins.Add(new SegWitMultiSigUtxo(new OutPoint(uint256.Parse(u.TxId.Trim()), (uint)u.Vout),
					Money.Coins(ParseDec(u.AmountBtc)), u.Sequence, u.IsChange));
			}
			return coins;
		}

		/// <summary>
		/// Virtual size of the signed spend, to calculate the fee before building it (same contract as
		/// DelegatedMultiSigSpend.EstimateVsize): k signatures of the members, or with <paramref name="asOwner"/> the owner
		/// alone. <paramref name="changeAddr"/> may be empty: an address of the group is assumed.
		/// </summary>
		public static string EstimateVsize(GroupSDT group, string utxosJson, string sendTo, string changeAddr,
			bool sendAll, bool asOwner, string networkType)
		{
			try
			{
				var net = GetNetwork(networkType);
				var sg = ToSegWitGroup(group, net, out _);
				if (asOwner && !sg.HasOwner)
					return Err($"A Multi Signature group has no owner: every payment needs {group.MinimumShares} signatures");
				var coins = ParseCoins(sg, utxosJson);
				var tx = net.CreateTransaction();
				tx.Version = 2;
				foreach (var c in coins)
					tx.Inputs.Add(new TxIn(c.Outpoint) { Sequence = SegWitMultiSigSpend.InputSequence });
				tx.Outputs.Add(Money.Zero, BitcoinAddress.Create(sendTo.Trim(), net));
				if (!sendAll)
				{
					var changeScript = string.IsNullOrWhiteSpace(changeAddr)
						? sg.GetMultiSig(coins[0].Sequence, coins[0].IsChange).Address.ScriptPubKey
						: BitcoinAddress.Create(changeAddr.Trim(), net).ScriptPubKey;
					tx.Outputs.Add(Money.Zero, changeScript);
				}
				var inputs = coins.Select(c => new SegWitMultiSigBundleInput { Sequence = c.Sequence, IsChange = c.IsChange }).ToList();
				return JsonSerializer.Serialize(new { success = true, error = "", vsize = SegWitMultiSigSpend.EstimateVsize(sg, inputs, tx, asOwner) });
			}
			catch (Exception e) { return Err(e); }
		}

		/// <summary>
		/// The OWNER of a P2WSH Delegated group spends alone: build, sign and finalize in one call (one fee, no levels;
		/// same contract as DelegatedMultiSigSpend.OwnerSpend). <paramref name="receivingExtPrivKey"/> /
		/// <paramref name="changeExtPrivKey"/> are the owner's chain-level extended private keys.
		/// </summary>
		public static string OwnerSpend(GroupSDT group, string utxosJson, string sendTo, string amountBtc,
			string changeAddr, string feeBtc, bool sendAll, string receivingExtPrivKey, string changeExtPrivKey,
			string networkType)
		{
			try
			{
				var net = GetNetwork(networkType);
				var sg = ToSegWitGroup(group, net, out _);
				if (!sg.HasOwner)
					return Err($"A Multi Signature group has no owner: every payment needs {group.MinimumShares} signatures");
				var coins = ParseCoins(sg, utxosJson);
				var receiving = string.IsNullOrWhiteSpace(receivingExtPrivKey) ? null : ExtKey.Parse(receivingExtPrivKey.Trim(), net);
				var change = string.IsNullOrWhiteSpace(changeExtPrivKey) ? null : ExtKey.Parse(changeExtPrivKey.Trim(), net);
				var tx = SegWitMultiSigSpend.OwnerSpend(sg, coins, BitcoinAddress.Create(sendTo.Trim(), net),
					sendAll ? null : Money.Coins(ParseDec(amountBtc)), sendAll,
					sendAll ? null : BitcoinAddress.Create((changeAddr ?? "").Trim(), net),
					Money.Coins(ParseDec(feeBtc)), receiving, change);
				var totalIn = coins.Select(c => c.Amount).Sum();
				return JsonSerializer.Serialize(new
				{
					success = true,
					error = "",
					txHex = tx.ToHex(),
					txId = tx.GetHash().ToString(),
					feeBtc = (totalIn - tx.Outputs.Select(o => o.Value).Sum()).ToDecimal(MoneyUnit.BTC),
					vsize = tx.GetVirtualSize()
				});
			}
			catch (Exception e) { return Err(e); }
		}

		/// <summary>
		/// Build the unsigned bundle: one PSBT for the calculated fee and one per percentage above it
		/// (<paramref name="percentages"/> = "10,30,100": multiples of 10 up to 100, at most 3).
		/// utxosJson: [{TxId, Vout, AmountBtc, Sequence, IsChange, Address}].
		/// </summary>
		public static string BuildSpend(GroupSDT group, string utxosJson, string sendTo, string amountBtc,
			string changeAddr, string feeBtc, string percentages, bool sendAll, string networkType)
		{
			try
			{
				var net = GetNetwork(networkType);
				var sg = ToSegWitGroup(group, net, out _);
				var utxos = JsonSerializer.Deserialize<List<SpendUtxoDto>>(utxosJson ?? "[]", JsonIn) ?? new List<SpendUtxoDto>();
				if (utxos.Count == 0)
					return Err("No UTXOs provided");
				var coins = new List<SegWitMultiSigUtxo>();
				foreach (var u in utxos)
				{
					var address = (u.Address ?? "").Trim();
					if (address.Length > 0 && address != sg.GetMultiSig(u.Sequence, u.IsChange).Address.ToString())
						return Err("Generated address and UTXO address don't match");
					coins.Add(new SegWitMultiSigUtxo(new OutPoint(uint256.Parse(u.TxId.Trim()), (uint)u.Vout),
						Money.Coins(ParseDec(u.AmountBtc)), u.Sequence, u.IsChange));
				}
				var percents = new List<int>();
				foreach (var part in (percentages ?? "").Split(new[] { ',', ';', ' ' }, StringSplitOptions.RemoveEmptyEntries))
				{
					if (!int.TryParse(part, NumberStyles.Integer, CultureInfo.InvariantCulture, out var percent))
						return Err($"Invalid fee percentage '{part}'");
					percents.Add(percent);
				}
				var bundle = SegWitMultiSigSpend.Build(sg, coins, BitcoinAddress.Create(sendTo.Trim(), net),
					sendAll ? null : Money.Coins(ParseDec(amountBtc)), sendAll,
					sendAll ? null : BitcoinAddress.Create((changeAddr ?? "").Trim(), net),
					Money.Coins(ParseDec(feeBtc)), percents);
				var info = SegWitMultiSigSpend.Check(sg, bundle);
				return JsonSerializer.Serialize(new { success = true, error = "", bundle = ToJson(bundle), levels = DescribeLevels(bundle, info) });
			}
			catch (Exception e) { return Err(e); }
		}

		/// <summary>
		/// Sign the bundle with one member's chain-level extended private keys (receiving and change).
		/// <paramref name="finalPercent"/> &lt; 0: sign every level (first and intermediate signers).
		/// <paramref name="finalPercent"/> &gt;= 0 (LAST signer): sign only that level and finalize it: the
		/// result carries <c>txHex</c> / <c>txId</c> and the bundle keeps only that level.
		/// </summary>
		public static string SignSpend(GroupSDT group, string bundleJson, string receivingExtPrivKey,
			string changeExtPrivKey, int finalPercent, string networkType)
		{
			try
			{
				var net = GetNetwork(networkType);
				var sg = ToSegWitGroup(group, net, out _);
				var bundle = FromJson(bundleJson, net);
				var receiving = string.IsNullOrWhiteSpace(receivingExtPrivKey) ? null : ExtKey.Parse(receivingExtPrivKey.Trim(), net);
				var change = string.IsNullOrWhiteSpace(changeExtPrivKey) ? null : ExtKey.Parse(changeExtPrivKey.Trim(), net);
				var info = SegWitMultiSigSpend.Sign(sg, bundle, receiving, change, finalPercent);
				string txHex = "", txId = "";
				decimal feeBtc = 0m;
				int vsize = 0;
				if (finalPercent >= 0)
				{
					var tx = SegWitMultiSigSpend.Finalize(sg, bundle, finalPercent);
					txHex = tx.ToHex();
					txId = tx.GetHash().ToString();
					feeBtc = info.Fees[0].ToDecimal(MoneyUnit.BTC);
					vsize = tx.GetVirtualSize();
				}
				return JsonSerializer.Serialize(new
				{
					success = true,
					error = "",
					bundle = ToJson(bundle),
					signatures = info.Signatures,
					required = info.Required,
					complete = info.Complete,
					txHex,
					txId,
					feeBtc,
					vsize
				});
			}
			catch (Exception e) { return Err(e); }
		}

		/// <summary>
		/// Same as <see cref="SignSpend"/> for a member whose keys live on Ruby (docs/ruby-wallet.md): the library only
		/// has the member's chain-level extended PUBLIC keys (the ones it gave the group) and Ruby signs each fee level
		/// after the user checks it on its screen (one confirmation per level). Ruby's own m/48'/coin'/0'/2' must give
		/// those two keys, so a Ruby holding another wallet is refused before anything is shown.
		/// Declined on Ruby -> {"success": false, "error": "The payment was declined on Ruby"}.
		/// </summary>
		public static string SignSpendWithRuby(GroupSDT group, string bundleJson, string device,
			string receivingExtPubKey, string changeExtPubKey, int finalPercent, string networkType) =>
			SignSpendWithRuby(group, bundleJson, device, receivingExtPubKey, changeExtPubKey, finalPercent, networkType, "");

		/// <summary>
		/// Same, with the whole transaction that created each coin (<paramref name="prevTxsJson"/> = ["hex", ...], any
		/// order; 2026-12-09): Ruby (1.0.5, Jade's segwit fee check) then knows the amount of every coin. Without them a
		/// payment with several coins shows "Fee may be higher than shown" on Ruby before it signs.
		/// A Delegated (P2WSH, GroupType 35) group: its members sign here too (chains 2 / 3 of the Ruby wallet's account,
		/// BIP84 or BIP86); the group is registered on Ruby (type segwit-delegated), so Ruby recognises the change.
		/// </summary>
		public static string SignSpendWithRuby(GroupSDT group, string bundleJson, string device,
			string receivingExtPubKey, string changeExtPubKey, int finalPercent, string networkType, string prevTxsJson) =>
			HasOwner(group)
				? SignDelegatedSpendWithRuby(group, bundleJson, device, receivingExtPubKey, changeExtPubKey, finalPercent, networkType, prevTxsJson)
				: SignSpendOnJadeRpc(group, bundleJson, device, receivingExtPubKey, changeExtPubKey, finalPercent, networkType, false, prevTxsJson);

		/// <summary>
		/// Same as <see cref="SignSpendWithRuby"/> for a member whose keys live on an OFFICIAL (Blockstream-signed) Jade
		/// (2026-11-26, docs/jade-wallet.md): the same RPC (register_multisig + sign_psbt), but the official firmware has no
		/// "fee options", so each fee level is confirmed on its own screen. The Jade must be unlocked (the wallet is open).
		/// Declined on the Jade -> {"success": false, "error": "The payment was declined on the Jade"}.
		/// </summary>
		public static string SignSpendWithJade(GroupSDT group, string bundleJson, string device,
			string receivingExtPubKey, string changeExtPubKey, int finalPercent, string networkType) =>
			SignSpendOnJadeRpc(group, bundleJson, device, receivingExtPubKey, changeExtPubKey, finalPercent, networkType, true, "");

		// Ruby and the official Jade speak the same RPC; only Ruby has sign_psbt "fee options" (one screen for every level)
		private static string SignSpendOnJadeRpc(GroupSDT group, string bundleJson, string device,
			string receivingExtPubKey, string changeExtPubKey, int finalPercent, string networkType, bool official,
			string prevTxsJson)
		{
			var deviceName = official ? "the Jade" : "Ruby";
			if (HasOwner(group))
				return Err($"A Delegated Multi Signature group can not be signed on {deviceName} yet: use a software wallet");
			try
			{
				var net = GetNetwork(networkType);
				var sg = ToSegWitGroup(group, net, out _);
				var bundle = FromJson(bundleJson, net);
				var receiving = ExtPubKey.Parse((receivingExtPubKey ?? "").Trim(), net);
				var change = ExtPubKey.Parse((changeExtPubKey ?? "").Trim(), net);
				var coin = net.ChainName == ChainName.Mainnet ? "0'" : "1'";
				var accountPath = KeyPath.Parse("m/48'/" + coin + "/0'/2'");
				var accounts = MemberAccounts(group, sg, net);
				var prevTxs = ParsePrevTxs(prevTxsJson, net);
				Func<Func<RubyClient, SegWitMultiSigSpendInfo>, SegWitMultiSigSpendInfo> withClient = official
					? action => JadeProcessor.WithJade(device, action)
					: action => RubyProcessor.WithClient(device, action);
				var info = withClient(c =>
				{
					var fingerprint = c.GetMasterFingerprint(net);
					var account = ExtPubKey.Parse(c.GetXpub(net, accountPath), net);
					if (account.Derive(0).GetPublicKey() != receiving.GetPublicKey() || account.Derive(1).GetPublicKey() != change.GetPublicKey())
						throw new InvalidOperationException(official ? "This Jade does not hold the keys of this group member" : "This Ruby does not hold the keys of this group member");
					// 2026-11-13: with the account key of every member the group is registered on Ruby (asked once on
					// Ruby, then an identical registration answers at once) and every PSBT carries the keys of all the
					// members: Ruby recognises the change as the group's own and does not show it, and the fee levels
					// of a payment are confirmed on one screen.
					var registered = false;
					if (accounts != null)
					{
						var signers = accounts.Select(a => a.Xpub.GetPublicKey() == account.GetPublicKey()
								? (fingerprint, accountPath, a.Xpub.ToString(net))
								: (a.Fingerprint, a.Path, a.Xpub.ToString(net)))
							.OrderBy(s => s.Item3, StringComparer.Ordinal).ToList();
						c.RegisterMultisig(net, RegistrationName(group, sg), "wsh(multi(k))", true, group.MinimumShares, signers);
						registered = true;
					}
					return SignExternal(sg, bundle, receiving, change, new RootedKeyPath(fingerprint, accountPath), finalPercent,
						requests =>
						{
							if (registered)
								foreach (var request in requests)
									AddGroupKeyPaths(sg, bundle, request, accounts!, fingerprint, accountPath, account);
							foreach (var request in requests)
								AddPrevTxs(request, prevTxs);
							// one screen for every fee level: only when Ruby can recognise the change (the other levels
							// differ only in it); otherwise each level is confirmed on its own
							if (!official && registered && requests.Count > 1 && requests[0].Outputs.Count == 2)
								return c.SignPsbtFeeOptions(requests);
							return requests.Select(r => c.SignPsbt(r)).ToList();
						});
				});
				string txHex = "", txId = "";
				decimal feeBtc = 0m;
				int vsize = 0;
				if (finalPercent >= 0)
				{
					var tx = SegWitMultiSigSpend.Finalize(sg, bundle, finalPercent);
					txHex = tx.ToHex();
					txId = tx.GetHash().ToString();
					feeBtc = info.Fees[0].ToDecimal(MoneyUnit.BTC);
					vsize = tx.GetVirtualSize();
				}
				return JsonSerializer.Serialize(new
				{
					success = true,
					error = "",
					bundle = ToJson(bundle),
					signatures = info.Signatures,
					required = info.Required,
					complete = info.Complete,
					txHex,
					txId,
					feeBtc,
					vsize
				});
			}
			catch (RubyException e) when (e.Code == RubyException.UserCancelled)
			{
				return Err("The payment was declined on " + deviceName);
			}
			catch (RubyException e) when (official)
			{
				return Err(JadeProcessor.Friendly(e));
			}
			catch (Exception e) { return Err(e); }
		}

		/// <summary>
		/// Same as <see cref="SignSpendWithRuby"/> for a member whose keys live on a Trezor (2026-11-25,
		/// docs/trezor-wallet.md): the library has only the member's chain-level extended PUBLIC keys; the Trezor
		/// signs each fee level (one confirmation per level: the Trezor has no "fee options") after the user checks it.
		/// Each coin goes to the Trezor as a native P2WSH multisig input (SPENDWITNESS with every member's key,
		/// sorted, BIP67) with the WHOLE transaction that created it: <paramref name="prevTxsJson"/> = ["hex", ...]
		/// (any order). The change goes with the same multisig keys, so the Trezor recognises it as the group's own
		/// and does not show it - when every member gave his account key (groups made after 2026-11-13: the account
		/// keys are the nodes, the same for both chains); otherwise the Trezor may show the change as one more output.
		/// The Trezor's m/48'/coin'/0'/2' must give the member's two keys, else nothing is shown on it.
		/// Declined on the Trezor -> {"success": false, "error": "The payment was declined on the Trezor"}.
		/// </summary>
		public static string SignSpendWithTrezor(GroupSDT group, string bundleJson, string device,
			string receivingExtPubKey, string changeExtPubKey, int finalPercent, string networkType, string prevTxsJson)
		{
			if (HasOwner(group))
				return Err("A Delegated Multi Signature group can not be signed on the Trezor yet: use a software wallet");
			try
			{
				var net = GetNetwork(networkType);
				var sg = ToSegWitGroup(group, net, out _);
				var (receivingXpubs, changeXpubs) = ChainXpubs(group, net);
				var bundle = FromJson(bundleJson, net);
				var receiving = ExtPubKey.Parse((receivingExtPubKey ?? "").Trim(), net);
				var change = ExtPubKey.Parse((changeExtPubKey ?? "").Trim(), net);
				var prevTxs = new Dictionary<uint256, Transaction>();
				foreach (var hex in JsonSerializer.Deserialize<List<string>>(string.IsNullOrWhiteSpace(prevTxsJson) ? "[]" : prevTxsJson, JsonIn) ?? new List<string>())
				{
					if (string.IsNullOrWhiteSpace(hex))
						continue;
					var tx = Transaction.Parse(hex.Trim(), net);
					prevTxs[tx.GetHash()] = tx;
				}
				var coin = net.ChainName == ChainName.Mainnet ? "0'" : "1'";
				var accountPath = KeyPath.Parse("m/48'/" + coin + "/0'/2'");
				var accounts = MemberAccounts(group, sg, net);

				// the keys of a coin / of the change for the Trezor: the account keys of every member (the same nodes on
				// both chains, so the change matches the coins) or, without them, the chain keys of every member
				TrezorMultisig Multisig(bool isChange, int sequence) => accounts != null
					? new TrezorMultisig { Nodes = accounts.Select(a => a.Xpub).ToList(), Suffix = new KeyPath(isChange ? 1u : 0u, (uint)sequence), M = sg.RequiredSignatures }
					: new TrezorMultisig { Nodes = isChange ? changeXpubs : receivingXpubs, Suffix = new KeyPath((uint)sequence), M = sg.RequiredSignatures };

				var info = TrezorProcessor.WithClient(device, c =>
				{
					var (account, fingerprint) = c.GetPublicKey(accountPath, net, TrezorScript.Segwit);
					if (account.Derive(0).GetPublicKey() != receiving.GetPublicKey() || account.Derive(1).GetPublicKey() != change.GetPublicKey())
						throw new InvalidOperationException("This Trezor does not hold the keys of this group member");
					return SignExternal(sg, bundle, receiving, change, new RootedKeyPath(fingerprint, accountPath), finalPercent,
						requests =>
						{
							var signedAll = new List<PSBT>();
							var maxSeq = bundle.Inputs.Select(x => x.Sequence).DefaultIfEmpty(0).Max() + 1000;
							foreach (var request in requests)
							{
								var tx = request.GetGlobalTransaction();
								var inputs = new List<TrezorSignInput>();
								var pubKeys = new List<PubKey>();
								for (int i = 0; i < bundle.Inputs.Count; i++)
								{
									var bi = bundle.Inputs[i];
									var outpoint = tx.Inputs[i].PrevOut;
									if (!prevTxs.TryGetValue(outpoint.Hash, out var prev))
										throw new InvalidOperationException($"The transaction of the coin {outpoint} is missing (the Trezor checks its amount with it)");
									inputs.Add(new TrezorSignInput
									{
										PrevTx = prev,
										PrevIndex = outpoint.N,
										Path = accountPath.Derive(bi.IsChange ? 1u : 0u).Derive((uint)bi.Sequence),
										Sequence = tx.Inputs[i].Sequence.Value,
										Multisig = Multisig(bi.IsChange, bi.Sequence)
									});
									pubKeys.Add((bi.IsChange ? change : receiving).Derive((uint)bi.Sequence).PubKey);
								}
								var outputs = new List<TrezorSignOutput>();
								foreach (var o in tx.Outputs)
								{
									var changeSeq = -1;
									for (int seq = 0; seq <= maxSeq && changeSeq < 0; seq++)
										if (sg.GetMultiSig(seq, true).Address.ScriptPubKey == o.ScriptPubKey)
											changeSeq = seq;
									outputs.Add(changeSeq >= 0
										? new TrezorSignOutput { ChangePath = accountPath.Derive(1).Derive((uint)changeSeq), Multisig = Multisig(true, changeSeq), Amount = o.Value }
										: new TrezorSignOutput { Address = o.ScriptPubKey.GetDestinationAddress(net)?.ToString() ?? throw new InvalidOperationException("An output without address"), Amount = o.Value });
								}
								var signatures = c.SignTxSignatures(net, TrezorScript.Segwit, inputs, outputs, (uint)tx.Version, tx.LockTime.Value);
								var signed = request.Clone();
								for (int i = 0; i < inputs.Count; i++)
									signed.Inputs[i].PartialSigs[pubKeys[i]] = new TransactionSignature(new NBitcoin.Crypto.ECDSASignature(signatures[i]), SigHash.All);
								signedAll.Add(signed);
							}
							return signedAll;
						});
				});
				string txHex = "", txId = "";
				decimal feeBtc = 0m;
				int vsize = 0;
				if (finalPercent >= 0)
				{
					var tx = SegWitMultiSigSpend.Finalize(sg, bundle, finalPercent);
					txHex = tx.ToHex();
					txId = tx.GetHash().ToString();
					feeBtc = info.Fees[0].ToDecimal(MoneyUnit.BTC);
					vsize = tx.GetVirtualSize();
				}
				return JsonSerializer.Serialize(new
				{
					success = true,
					error = "",
					bundle = ToJson(bundle),
					signatures = info.Signatures,
					required = info.Required,
					complete = info.Complete,
					txHex,
					txId,
					feeBtc,
					vsize
				});
			}
			catch (TrezorException e) when (e.Cancelled)
			{
				return Err("The payment was declined on the Trezor");
			}
			catch (TrezorException e)
			{
				return Err(TrezorProcessor.Friendly(e));
			}
			catch (Exception e) { return Err(e); }
		}

		/// <summary>The receiving and change chain keys of every member, in the order of the group (as ToSegWitGroup).</summary>
		private static (List<ExtPubKey> Receiving, List<ExtPubKey> Change) ChainXpubs(GroupSDT group, Network net)
		{
			var receiving = new List<ExtPubKey>();
			var change = new List<ExtPubKey>();
			void Add(string? r, string? c)
			{
				if (string.IsNullOrWhiteSpace(r) || string.IsNullOrWhiteSpace(c))
					return;
				receiving.Add(ExtPubKey.Parse(r.Trim(), net));
				change.Add(ExtPubKey.Parse(c.Trim(), net));
			}
			Add(group.ExtPubKeyMultiSigReceiving, group.ExtPubKeyMultiSigChange);
			foreach (var c in group.Contact ?? new List<ContactItem>())
				if (c != null)
					Add(c.ExtPubKeyMultiSigReceiving, c.ExtPubKeyMultiSigChange);
			return (receiving, change);
		}

		internal sealed class MemberAccount
		{
			public HDFingerprint Fingerprint { get; set; }
			public KeyPath Path { get; set; } = new KeyPath();
			public ExtPubKey Xpub { get; set; } = null!;
		}

		/// <summary>
		/// The BIP48 account key of every member ("[fingerprint/48'/coin'/0'/2']xpub", ExtPubKeyMultiSigAccount), in the
		/// order of the group, each checked against the two chain keys the member gave the group (account/0 and /1).
		/// Null when a member has none (groups made before 2026-11-13): then nothing is registered on Ruby.
		/// </summary>
		internal static List<MemberAccount>? MemberAccounts(GroupSDT group, SegWitMultiSigGroup sg, Network net)
		{
			var origins = new List<string?>();
			if (!string.IsNullOrWhiteSpace(group.ExtPubKeyMultiSigReceiving) || !string.IsNullOrWhiteSpace(group.ExtPubKeyMultiSigChange))
				origins.Add(group.ExtPubKeyMultiSigAccount);
			foreach (var c in group.Contact ?? new List<ContactItem>())
				if (c != null && (!string.IsNullOrWhiteSpace(c.ExtPubKeyMultiSigReceiving) || !string.IsNullOrWhiteSpace(c.ExtPubKeyMultiSigChange)))
					origins.Add(c.ExtPubKeyMultiSigAccount);
			if (origins.Count != sg.MemberCount)
				return null;
			var accounts = new List<MemberAccount>();
			for (int m = 0; m < origins.Count; m++)
			{
				var text = (origins[m] ?? "").Trim();
				var close = text.IndexOf(']');
				if (!text.StartsWith("[") || close < 0)
					return null;
				var origin = RootedKeyPath.Parse(text.Substring(1, close - 1));
				var xpub = ExtPubKey.Parse(text.Substring(close + 1), net);
				if (xpub.Derive(0).Derive(0).PubKey != sg.MemberPubKey(m, 0, false) || xpub.Derive(1).Derive(0).PubKey != sg.MemberPubKey(m, 0, true))
					throw new InvalidOperationException("The account key of a member does not match the keys he gave the group");
				accounts.Add(new MemberAccount { Fingerprint = origin.MasterFingerprint, Path = origin.KeyPath, Xpub = xpub });
			}
			return accounts;
		}

		/// <summary>The name of the group on Ruby (at most 15 printable characters): a part of its name + a hash of its keys.</summary>
		internal static string RegistrationName(GroupSDT group, SegWitMultiSigGroup sg)
		{
			var keys = string.Join(",", Enumerable.Range(0, sg.MemberCount).Select(m => sg.MemberPubKey(m, 0, false).ToHex()).OrderBy(k => k, StringComparer.Ordinal))
				+ "/" + sg.RequiredSignatures;
			var hash = Encoders.Hex.EncodeData(NBitcoin.Crypto.Hashes.SHA256(System.Text.Encoding.UTF8.GetBytes(keys))).Substring(0, 6);
			var prefix = new string((group.GroupName ?? "").Where(ch => ch > 32 && ch < 127).Take(8).ToArray());
			return (prefix.Length > 0 ? prefix + "-" : "DC-") + hash;
		}

		/// <summary>
		/// Every member's key, with its origin, on every input and on the change output (when there is one): what Ruby
		/// needs to check the inputs and the change against the registered group.
		/// </summary>
		internal static void AddGroupKeyPaths(SegWitMultiSigGroup sg, SegWitMultiSigBundle bundle, PSBT request,
			IList<MemberAccount> accounts, HDFingerprint rubyFingerprint, KeyPath rubyAccountPath, ExtPubKey rubyAccount)
		{
			RootedKeyPath Origin(MemberAccount a, uint chain, uint seq) => a.Xpub.GetPublicKey() == rubyAccount.GetPublicKey()
				? new RootedKeyPath(rubyFingerprint, rubyAccountPath.Derive(chain).Derive(seq))
				: new RootedKeyPath(a.Fingerprint, a.Path.Derive(chain).Derive(seq));
			for (int i = 0; i < bundle.Inputs.Count; i++)
			{
				uint chain = bundle.Inputs[i].IsChange ? 1u : 0u, seq = (uint)bundle.Inputs[i].Sequence;
				foreach (var a in accounts)
					request.Inputs[i].AddKeyPath(a.Xpub.Derive(chain).Derive(seq).PubKey, Origin(a, chain, seq));
			}
			// the change: an output on the change chain of the group (the library always builds [payment, change])
			var maxSeq = bundle.Inputs.Select(x => x.Sequence).DefaultIfEmpty(0).Max() + 1000;
			foreach (var output in request.Outputs)
			{
				for (int seq = 0; seq <= maxSeq; seq++)
				{
					if (sg.GetMultiSig(seq, true).Address.ScriptPubKey != output.ScriptPubKey)
						continue;
					foreach (var a in accounts)
						output.AddKeyPath(a.Xpub.Derive(1).Derive((uint)seq).PubKey, Origin(a, 1, (uint)seq));
					break;
				}
			}
		}

		/// <summary>
		/// One member signs on an external signer that holds the keys (Ruby): the same checks and the same result as
		/// SegWitMultiSigSpend.Sign, but only the member's chain-level extended PUBLIC keys are here. Each PSBT gets,
		/// on every input, the BIP32 path of the member's key (<paramref name="memberAccount"/> = master fingerprint +
		/// m/48'/coin'/account'/2', then chain/sequence) and goes to <paramref name="signer"/>, which must return it
		/// with the member's signature on every input and the same transaction. Every signature is verified here.
		/// <paramref name="signer"/> gets the PSBT of every fee level that is signed (in the order of the bundle) and
		/// returns them signed, in the same order.
		/// </summary>
		internal static SegWitMultiSigSpendInfo SignExternal(SegWitMultiSigGroup group, SegWitMultiSigBundle bundle,
			ExtPubKey receivingXpub, ExtPubKey changeXpub, RootedKeyPath memberAccount, int finalPercent,
			Func<IList<PSBT>, IList<PSBT>> signer, uint receivingChain = 0)
		{
			// the member's chains under memberAccount: 0 / 1 (Multi Signature, BIP48 account), 2 / 3 (Delegated P2WSH)
			if (memberAccount == null) throw new ArgumentNullException(nameof(memberAccount));
			if (signer == null) throw new ArgumentNullException(nameof(signer));
			var info = SegWitMultiSigSpend.Check(group, bundle);
			var pubKeys = new List<PubKey>();
			int member = -1;
			for (int i = 0; i < bundle.Inputs.Count; i++)
			{
				var input = bundle.Inputs[i];
				var chainXpub = input.IsChange ? changeXpub : receivingXpub;
				if (chainXpub == null)
					throw new ArgumentException($"The {(input.IsChange ? "change" : "receiving")} extended public key is missing");
				var pub = chainXpub.Derive((uint)input.Sequence).PubKey;
				var m = group.MemberOf(pub, input.Sequence, input.IsChange);
				if (m < 0)
					throw new ArgumentException("The signing key does not belong to a member of this group");
				if (member >= 0 && m != member)
					throw new ArgumentException("The receiving and change keys are of different members");
				member = m;
				pubKeys.Add(pub);
			}
			if (info.SignedBy.Contains(member))
				throw new ArgumentException("You have already signed this payment");
			if (info.Complete)
				throw new ArgumentException("This payment already has all the signatures it needs");

			if (finalPercent >= 0)
			{
				if (!info.NextIsLast)
					throw new ArgumentException($"The fee is chosen by the last signer: this payment has {info.Signatures} of {info.Required} signatures");
				var index = bundle.Levels.FindIndex(l => l.Percent == finalPercent);
				if (index < 0)
					throw new ArgumentException($"This payment has no +{finalPercent} % fee option");
				// the chosen level and the higher ones (pre-signed bumps, 2026-12-01)
				bundle.Levels = SegWitMultiSigSpend.KeepFrom(bundle.Levels, index);
			}

			var requests = new List<PSBT>();
			foreach (var level in bundle.Levels)
			{
				var request = level.Psbt.Clone();
				for (int i = 0; i < bundle.Inputs.Count; i++)
				{
					var path = memberAccount.Derive(new KeyPath(receivingChain + (uint)(bundle.Inputs[i].IsChange ? 1 : 0), (uint)bundle.Inputs[i].Sequence));
					request.Inputs[i].AddKeyPath(pubKeys[i], path);
				}
				requests.Add(request);
			}
			var signedAll = signer(requests) ?? throw new InvalidOperationException("The signer returned nothing");
			if (signedAll.Count != bundle.Levels.Count)
				throw new InvalidOperationException("The signer did not sign every fee level");
			for (int l = 0; l < bundle.Levels.Count; l++)
			{
				var level = bundle.Levels[l];
				var signedPsbt = signedAll[l];
				if (signedPsbt.GetGlobalTransaction().GetHash() != level.Psbt.GetGlobalTransaction().GetHash())
					throw new InvalidOperationException("The signer returned a different transaction");
				for (int i = 0; i < bundle.Inputs.Count; i++)
				{
					if (!signedPsbt.Inputs[i].PartialSigs.TryGetValue(pubKeys[i], out var sig))
						throw new InvalidOperationException($"The signer did not sign input {i}");
					if (sig.SigHash != SigHash.All)
						throw new InvalidOperationException($"The signer used another sighash on input {i}");
					var hash = level.Psbt.Inputs[i].GetSignatureHash(SigHash.All, null);
					if (!pubKeys[i].Verify(hash, sig.Signature))
						throw new InvalidOperationException($"The signature of input {i} is not valid");
					level.Psbt.Inputs[i].PartialSigs[pubKeys[i]] = sig;
				}
			}
			// Check: only members signed, the same members on every level
			return SegWitMultiSigSpend.Check(group, bundle);
		}

		// ---------------------------------------------------------------------
		// Ruby and the SegWit groups (2026-12-09): previous transactions, the Delegated P2WSH group (GroupType 35)
		// ---------------------------------------------------------------------

		/// <summary>["hex", ...] -> the transactions by id (empty or blank JSON = none).</summary>
		internal static Dictionary<uint256, Transaction> ParsePrevTxs(string? prevTxsJson, Network net)
		{
			var result = new Dictionary<uint256, Transaction>();
			if (string.IsNullOrWhiteSpace(prevTxsJson))
				return result;
			foreach (var hex in JsonSerializer.Deserialize<List<string>>(prevTxsJson, JsonIn) ?? new List<string>())
			{
				if (string.IsNullOrWhiteSpace(hex))
					continue;
				var tx = Transaction.Parse(hex.Trim(), net);
				result[tx.GetHash()] = tx;
			}
			return result;
		}

		/// <summary>
		/// The whole transaction that created each coin of the PSBT, when it is among <paramref name="prevTxs"/>: Ruby then
		/// checks the amount of every coin (Jade's segwit fee check, Ruby 1.0.5) instead of warning "Fee may be higher".
		/// </summary>
		internal static void AddPrevTxs(PSBT psbt, IReadOnlyDictionary<uint256, Transaction> prevTxs)
		{
			if (prevTxs.Count == 0)
				return;
			foreach (var input in psbt.Inputs)
			{
				if (input.NonWitnessUtxo == null && prevTxs.TryGetValue(input.PrevOut.Hash, out var prev))
				{
					if (prev.Outputs.Count <= input.PrevOut.N || (input.WitnessUtxo != null
						&& (prev.Outputs[input.PrevOut.N].Value != input.WitnessUtxo.Value
							|| prev.Outputs[input.PrevOut.N].ScriptPubKey != input.WitnessUtxo.ScriptPubKey)))
						throw new InvalidOperationException($"The transaction given for coin {input.PrevOut} does not create it");
					input.NonWitnessUtxo = prev;
				}
			}
		}

		/// <summary>
		/// The account of the Ruby wallet whose chains 2 / 3 are the participant's keys of a Delegated P2WSH group:
		/// m/84'/coin'/0' (BIP84 Ruby wallets) or m/86'/coin'/0' (BIP86); null when neither (another wallet on Ruby).
		/// </summary>
		internal static KeyPath? FindRubyChainsAccount(RubyClient c, Network net, ExtPubKey receiving, ExtPubKey change)
		{
			foreach (var purpose in new[] { 84, 86 })
			{
				var account = c.GetAccountXpub(net, purpose);
				var r = account.Derive(2);
				var ch = account.Derive(3);
				if (r.PubKey == receiving.PubKey && r.ChainCode.SequenceEqual(receiving.ChainCode)
					&& ch.PubKey == change.PubKey && ch.ChainCode.SequenceEqual(change.ChainCode))
					return RubyUtilityKeys.AccountPath(net, purpose);
			}
			return null;
		}

		/// <summary>
		/// The registration of a Delegated P2WSH group on Ruby (type "segwit-delegated", Ruby 1.0.5): the owner's and every
		/// member's chain keys. The name (Ruby's storage key, at most 15 characters) is a hash of the keys and k, so a group
		/// whose keys changed is registered again under a new name.
		/// </summary>
		public static (string name, string label, int k, (ExtPubKey, ExtPubKey) owner, List<(ExtPubKey, ExtPubKey)> signers)
			SegWitRubyGroupRecord(GroupSDT group, Network net)
		{
			if (!HasOwner(group))
				throw new ArgumentException("Only a Delegated (P2WSH) group is registered this way");
			ToSegWitGroup(group, net, out _); // checks every key
			var owner = (ExtPubKey.Parse(group.ExtPubKeyMultiSigReceiving.Trim(), net), ExtPubKey.Parse(group.ExtPubKeyMultiSigChange.Trim(), net));
			var signers = (group.Contact ?? new List<ContactItem>())
				.Where(c => c != null && !string.IsNullOrWhiteSpace(c.ExtPubKeyMultiSigReceiving) && !string.IsNullOrWhiteSpace(c.ExtPubKeyMultiSigChange))
				.Select(c => (ExtPubKey.Parse(c.ExtPubKeyMultiSigReceiving.Trim(), net), ExtPubKey.Parse(c.ExtPubKeyMultiSigChange.Trim(), net)))
				.ToList();
			var text = "segwit-delegated|" + group.MinimumShares + "|" + owner.Item1.ToString(net) + "|" + owner.Item2.ToString(net) + "|"
				+ string.Join(",", signers.Select(m => m.Item1.ToString(net) + "/" + m.Item2.ToString(net)).OrderBy(x => x, StringComparer.Ordinal));
			var hash = NBitcoin.Crypto.Hashes.SHA256(System.Text.Encoding.UTF8.GetBytes(text));
			var name = "dw" + Encoders.Hex.EncodeData(hash).Substring(0, 13);
			var label = new string((group.GroupName ?? "").Trim().Where(ch => ch >= 32 && ch < 127).Take(40).ToArray());
			return (name, label.Length > 0 ? label : name, group.MinimumShares, owner, signers);
		}

		/// <summary>
		/// Registers a Delegated P2WSH group on Ruby once (the user checks it and its first address on Ruby), so that Ruby
		/// recognises the group's change and does not show it. Returns "registered", "already registered" or why it was not
		/// (declined, an older Ruby, no space...): a payment goes on in every case (Ruby then shows the change).
		/// </summary>
		internal static string EnsureSegWitRubyGroup(RubyClient c, GroupSDT group, Network net, KeyPath accountPath)
		{
			try
			{
				var record = SegWitRubyGroupRecord(group, net);
				if (c.GetRegisteredGroups().ContainsKey(record.name))
					return "already registered";
				c.RegisterGroup(net, record.name, record.label, "segwit-delegated", record.k, record.owner, record.signers,
					accountPath.Derive(2), accountPath.Derive(3));
				return "registered";
			}
			catch (RubyException e) when (e.Code == RubyException.UserCancelled)
			{
				return "declined on Ruby";
			}
			catch (RubyException e)
			{
				return "not registered: " + e.Message;
			}
		}

		// Ruby's key path on the group's change output (Ruby's change chain 3 key at the change address), so that Ruby
		// recognises it with the registered group. Searched up to this index past the coins' own.
		private const int ChangeSearchMargin = 2000;

		private static void AddRubyChangeKeyPath(SegWitMultiSigGroup sg, PSBT psbt, ExtPubKey rubyChange,
			HDFingerprint fingerprint, KeyPath accountPath, int startSearch)
		{
			foreach (var output in psbt.Outputs)
			{
				for (int seq = 0; seq <= startSearch + ChangeSearchMargin; seq++)
				{
					var ms = sg.GetMultiSig(seq, true);
					if (ms.Address.ScriptPubKey != output.ScriptPubKey)
						continue;
					var pub = rubyChange.Derive((uint)seq).PubKey;
					if (ms.OwnerPubKey == pub || ms.SignerPubKeys.Contains(pub))
						output.AddKeyPath(pub, new RootedKeyPath(fingerprint, accountPath.Derive(3).Derive((uint)seq)));
					break;
				}
			}
		}

		// A member of a Delegated P2WSH group signs on Ruby (see SignSpendWithRuby)
		private static string SignDelegatedSpendWithRuby(GroupSDT group, string bundleJson, string device,
			string receivingExtPubKey, string changeExtPubKey, int finalPercent, string networkType, string prevTxsJson)
		{
			try
			{
				var net = GetNetwork(networkType);
				var sg = ToSegWitGroup(group, net, out _);
				var bundle = FromJson(bundleJson, net);
				var receiving = ExtPubKey.Parse((receivingExtPubKey ?? "").Trim(), net);
				var change = ExtPubKey.Parse((changeExtPubKey ?? "").Trim(), net);
				var prevTxs = ParsePrevTxs(prevTxsJson, net);
				foreach (var input in bundle.Inputs)
				{
					var pub = (input.IsChange ? change : receiving).Derive((uint)input.Sequence).PubKey;
					if (pub == sg.OwnerPubKey(input.Sequence, input.IsChange))
						return Err("The owner of the group does not sign with the members: he spends alone");
				}
				var maxSeq = bundle.Inputs.Select(x => x.Sequence).DefaultIfEmpty(0).Max();
				var info = RubyProcessor.WithClient(device, c =>
				{
					var fingerprint = c.GetMasterFingerprint(net);
					var accountPath = FindRubyChainsAccount(c, net, receiving, change)
						?? throw new InvalidOperationException("This Ruby does not hold the keys of this group member");
					var status = EnsureSegWitRubyGroup(c, group, net, accountPath);
					var registered = status == "registered" || status == "already registered";
					return SignExternal(sg, bundle, receiving, change, new RootedKeyPath(fingerprint, accountPath), finalPercent,
						requests =>
						{
							foreach (var request in requests)
							{
								AddPrevTxs(request, prevTxs);
								if (registered)
									AddRubyChangeKeyPath(sg, request, change, fingerprint, accountPath, maxSeq);
							}
							// one screen for every fee level when Ruby recognises the change (the levels differ only in it)
							if (registered && requests.Count > 1 && requests[0].Outputs.Count == 2)
								return c.SignPsbtFeeOptions(requests);
							return requests.Select(r => c.SignPsbt(r)).ToList();
						}, receivingChain: 2);
				});
				string txHex = "", txId = "";
				decimal feeBtc = 0m;
				int vsize = 0;
				if (finalPercent >= 0)
				{
					var tx = SegWitMultiSigSpend.Finalize(sg, bundle, finalPercent);
					txHex = tx.ToHex();
					txId = tx.GetHash().ToString();
					feeBtc = info.Fees[0].ToDecimal(MoneyUnit.BTC);
					vsize = tx.GetVirtualSize();
				}
				return JsonSerializer.Serialize(new
				{
					success = true,
					error = "",
					bundle = ToJson(bundle),
					signatures = info.Signatures,
					required = info.Required,
					complete = info.Complete,
					txHex,
					txId,
					feeBtc,
					vsize
				});
			}
			catch (RubyException e) when (e.Code == RubyException.UserCancelled)
			{
				return Err("The payment was declined on Ruby");
			}
			catch (Exception e) { return Err(e); }
		}

		/// <summary>
		/// The OWNER of a Delegated P2WSH group spends alone with a Ruby wallet (2026-12-09): the transaction of
		/// <see cref="OwnerSpend"/>, signed on Ruby. The chain keys given (the group's ExtPubKeyMultiSigReceiving / Change of
		/// the owner) must be chains 2 / 3 of the Ruby wallet's account (m/84' or m/86'). Each coin goes with its witness
		/// script, the owner's key path and (from <paramref name="prevTxsJson"/>) the transaction that created it; the group
		/// is registered on Ruby once so that Ruby recognises the change. The signatures are checked before anything is
		/// returned. Declined on Ruby -> "The payment was declined on Ruby".
		/// </summary>
		public static string OwnerSpendWithRuby(GroupSDT group, string utxosJson, string sendTo, string amountBtc,
			string changeAddr, string feeBtc, bool sendAll, string device, string receivingExtPubKey,
			string changeExtPubKey, string networkType, string prevTxsJson)
		{
			try
			{
				var net = GetNetwork(networkType);
				var sg = ToSegWitGroup(group, net, out _);
				if (!sg.HasOwner)
					return Err($"A Multi Signature group has no owner: every payment needs {group.MinimumShares} signatures");
				var coins = ParseCoins(sg, utxosJson);
				var receiving = ExtPubKey.Parse((receivingExtPubKey ?? "").Trim(), net);
				var change = ExtPubKey.Parse((changeExtPubKey ?? "").Trim(), net);
				var prevTxs = ParsePrevTxs(prevTxsJson, net);
				var ownerKeys = coins.Select(c => (c.IsChange ? change : receiving).Derive((uint)c.Sequence).PubKey).ToList();
				for (int i = 0; i < coins.Count; i++)
					if (ownerKeys[i] != sg.OwnerPubKey(coins[i].Sequence, coins[i].IsChange))
						return Err("The signing key is not the key of the owner of this group");
				var maxSeq = coins.Select(x => x.Sequence).DefaultIfEmpty(0).Max();

				var tx = RubyProcessor.WithClient(device, c =>
				{
					var fingerprint = c.GetMasterFingerprint(net);
					var accountPath = FindRubyChainsAccount(c, net, receiving, change)
						?? throw new InvalidOperationException("This Ruby does not hold the keys of the owner of this group");
					var status = EnsureSegWitRubyGroup(c, group, net, accountPath);
					var registered = status == "registered" || status == "already registered";
					return SegWitMultiSigSpend.OwnerSpendExternal(sg, coins, BitcoinAddress.Create(sendTo.Trim(), net),
						sendAll ? null : Money.Coins(ParseDec(amountBtc)), sendAll,
						sendAll ? null : BitcoinAddress.Create((changeAddr ?? "").Trim(), net),
						Money.Coins(ParseDec(feeBtc)), ownerKeys, psbt =>
						{
							for (int i = 0; i < coins.Count; i++)
								psbt.Inputs[i].AddKeyPath(ownerKeys[i], new RootedKeyPath(fingerprint,
									accountPath.Derive(coins[i].IsChange ? 3u : 2u).Derive((uint)coins[i].Sequence)));
							AddPrevTxs(psbt, prevTxs);
							if (registered)
								AddRubyChangeKeyPath(sg, psbt, change, fingerprint, accountPath, maxSeq);
							return c.SignPsbt(psbt);
						});
				});
				var totalIn = coins.Select(c => c.Amount).Sum();
				return JsonSerializer.Serialize(new
				{
					success = true,
					error = "",
					txHex = tx.ToHex(),
					txId = tx.GetHash().ToString(),
					feeBtc = (totalIn - tx.Outputs.Select(o => o.Value).Sum()).ToDecimal(MoneyUnit.BTC),
					vsize = tx.GetVirtualSize()
				});
			}
			catch (RubyException e) when (e.Code == RubyException.UserCancelled)
			{
				return Err("The payment was declined on Ruby");
			}
			catch (Exception e) { return Err(e); }
		}

		/// <summary>
		/// Registers a Delegated P2WSH group on the Ruby of a participant (owner or member) whose chain keys are given.
		/// {"success", "error", "status"} with status "registered" or "already registered".
		/// </summary>
		public static string RegisterGroupWithRuby(GroupSDT group, string device, string receivingExtPubKey,
			string changeExtPubKey, string networkType)
		{
			try
			{
				var net = GetNetwork(networkType);
				var receiving = ExtPubKey.Parse((receivingExtPubKey ?? "").Trim(), net);
				var change = ExtPubKey.Parse((changeExtPubKey ?? "").Trim(), net);
				return RubyProcessor.WithClient(device, c =>
				{
					var accountPath = FindRubyChainsAccount(c, net, receiving, change);
					if (accountPath == null)
						return Err("This Ruby does not hold the keys of this group");
					var status = EnsureSegWitRubyGroup(c, group, net, accountPath);
					if (status != "registered" && status != "already registered")
						return Err(status);
					return JsonSerializer.Serialize(new { success = true, error = "", status });
				});
			}
			catch (Exception e) { return Err(e); }
		}

		/// <summary>Finalize one level of a bundle that already has the required signatures.</summary>
		public static string FinalizeSpend(GroupSDT group, string bundleJson, int percent, string networkType)
		{
			try
			{
				var net = GetNetwork(networkType);
				var sg = ToSegWitGroup(group, net, out _);
				var bundle = FromJson(bundleJson, net);
				var info = SegWitMultiSigSpend.Check(sg, bundle);
				var tx = SegWitMultiSigSpend.Finalize(sg, bundle, percent);
				var index = bundle.Levels.FindIndex(l => l.Percent == percent);
				return JsonSerializer.Serialize(new
				{
					success = true,
					error = "",
					txHex = tx.ToHex(),
					txId = tx.GetHash().ToString(),
					feeBtc = info.Fees[index].ToDecimal(MoneyUnit.BTC),
					vsize = tx.GetVirtualSize()
				});
			}
			catch (Exception e) { return Err(e); }
		}

		/// <summary>
		/// What a bundle really pays, read from its PSBTs (never from the message that carried it): destination,
		/// amount, change address, the fee of each level, who signed, and whether the next signature is the last.
		/// <paramref name="myReceivingExtPubKey"/> / <paramref name="myChangeExtPubKey"/> (optional) tell
		/// whether that member already signed.
		/// </summary>
		public static string DescribeSpend(GroupSDT group, string bundleJson, string myReceivingExtPubKey,
			string myChangeExtPubKey, string networkType)
		{
			try
			{
				var net = GetNetwork(networkType);
				var sg = ToSegWitGroup(group, net, out var names);
				var bundle = FromJson(bundleJson, net);
				var info = SegWitMultiSigSpend.Check(sg, bundle);
				bool iSigned = false;
				var first = bundle.Inputs[0];
				var myXpub = first.IsChange ? myChangeExtPubKey : myReceivingExtPubKey;
				if (!string.IsNullOrWhiteSpace(myXpub))
				{
					var me = sg.MemberOf(ExtPubKey.Parse(myXpub.Trim(), net).Derive((uint)first.Sequence).PubKey, first.Sequence, first.IsChange);
					iSigned = me >= 0 && info.SignedBy.Contains(me);
				}
				var baseTx = bundle.Levels[0].Psbt.GetGlobalTransaction();
				return JsonSerializer.Serialize(new
				{
					success = true,
					error = "",
					required = info.Required,
					signatures = info.Signatures,
					complete = info.Complete,
					nextIsLast = info.NextIsLast,
					iSigned,
					sendTo = info.PaymentScript.GetDestinationAddress(net)?.ToString() ?? "",
					changeTo = info.ChangeScript?.GetDestinationAddress(net)?.ToString() ?? "",
					amountBtc = baseTx.Outputs[0].Value.ToDecimal(MoneyUnit.BTC),
					totalInBtc = info.TotalIn.ToDecimal(MoneyUnit.BTC),
					signedBy = info.SignedBy.Select(m => names[m]).ToList(),
					levels = DescribeLevels(bundle, info, sg)
				});
			}
			catch (Exception e) { return Err(e); }
		}

		// The participants in a fixed order (owner, then the contacts), each with BOTH chain keys, and their names.
		private static SegWitMultiSigGroup ToSegWitGroup(GroupSDT group, Network net, out List<string> names)
		{
			if (group == null)
				throw new Exception("Group is null (call FromSDT first)");
			var receiving = new List<ExtPubKey>();
			var change = new List<ExtPubKey>();
			var found = new List<string>();
			void Add(string? r, string? c, string name)
			{
				if (string.IsNullOrWhiteSpace(r) && string.IsNullOrWhiteSpace(c))
					return;
				if (string.IsNullOrWhiteSpace(r) || string.IsNullOrWhiteSpace(c))
					throw new Exception($"{(name.Length > 0 ? name : "A participant")} has only one of the two extended public keys of the group");
				receiving.Add(ExtPubKey.Parse(r!.Trim(), net));
				change.Add(ExtPubKey.Parse(c!.Trim(), net));
				found.Add(name);
			}
			var owner = HasOwner(group);
			if (!owner)
				Add(group.ExtPubKeyMultiSigReceiving, group.ExtPubKeyMultiSigChange, "");
			if (group.Contact != null)
				foreach (var c in group.Contact)
					if (c != null)
						Add(c.ExtPubKeyMultiSigReceiving, c.ExtPubKeyMultiSigChange, (c.ContactUserName ?? "").Trim());
			CheckParticipants(group, receiving.Count, "receiving");
			names = found;
			if (!owner)
				return new SegWitMultiSigGroup(receiving, change, group.MinimumShares, net);
			// Delegated: the owner spends alone and is not one of the members
			if (string.IsNullOrWhiteSpace(group.ExtPubKeyMultiSigReceiving) || string.IsNullOrWhiteSpace(group.ExtPubKeyMultiSigChange))
				throw new Exception("The owner's extended public keys of the group are missing");
			return new SegWitMultiSigGroup(ExtPubKey.Parse(group.ExtPubKeyMultiSigReceiving.Trim(), net),
				ExtPubKey.Parse(group.ExtPubKeyMultiSigChange.Trim(), net), receiving, change, group.MinimumShares, net);
		}

		// txId: the id of the signed transaction of the level, only when the bundle is complete (native P2WSH since
		// 2026-12-08: the id no longer changes with the signatures, but it is only shown for a finished payment): its
		// first level was sent and a higher one is a pre-signed bump that any member can send.
		private static object[] DescribeLevels(SegWitMultiSigBundle bundle, SegWitMultiSigSpendInfo info, SegWitMultiSigGroup? sg = null)
		{
			var result = new List<object>();
			for (int l = 0; l < bundle.Levels.Count; l++)
			{
				var tx = bundle.Levels[l].Psbt.GetGlobalTransaction();
				var txId = "";
				if (sg != null && info.Complete)
				{
					try { txId = SegWitMultiSigSpend.Finalize(sg, bundle, bundle.Levels[l].Percent).GetHash().ToString(); }
					catch { txId = ""; }
				}
				result.Add(new
				{
					percent = bundle.Levels[l].Percent,
					feeBtc = info.Fees[l].ToDecimal(MoneyUnit.BTC),
					amountBtc = tx.Outputs[0].Value.ToDecimal(MoneyUnit.BTC),
					changeBtc = tx.Outputs.Count == 2 ? tx.Outputs[1].Value.ToDecimal(MoneyUnit.BTC) : 0m,
					txId
				});
			}
			return result.ToArray();
		}

		private static string ToJson(SegWitMultiSigBundle bundle) => JsonSerializer.Serialize(new BundleDto
		{
			Inputs = bundle.Inputs.Select(i => new BundleInputDto { Sequence = i.Sequence, IsChange = i.IsChange }).ToList(),
			Levels = bundle.Levels.Select(l => new BundleLevelDto { Percent = l.Percent, Psbt = l.Psbt.ToBase64() }).ToList()
		});

		private static SegWitMultiSigBundle FromJson(string bundleJson, Network net)
		{
			if (string.IsNullOrWhiteSpace(bundleJson))
				throw new Exception("The payment is empty");
			var dto = JsonSerializer.Deserialize<BundleDto>(bundleJson.Trim(), JsonIn) ?? new BundleDto();
			return new SegWitMultiSigBundle
			{
				Inputs = dto.Inputs.Select(i => new SegWitMultiSigBundleInput { Sequence = i.Sequence, IsChange = i.IsChange }).ToList(),
				Levels = dto.Levels.Select(l => new SegWitMultiSigFeeLevel { Percent = l.Percent, Psbt = PSBT.Parse(l.Psbt.Trim(), net) }).ToList()
			};
		}

		// ---------------------------------------------------------------------
		// Helpers
		// ---------------------------------------------------------------------

		private static SegWitMultiSig BuildMultiSig(GroupSDT group, int sequence, bool isChange, Network net)
		{
			if (group == null)
				throw new Exception("Group is null (call FromSDT first)");

			var pubKeys = ParticipantPubKeys(group, sequence, isChange, net);
			CheckParticipants(group, pubKeys.Count, isChange ? "change" : "receiving");
			return new SegWitMultiSig(pubKeys, group.MinimumShares, net);
		}

		private static void CheckParticipants(GroupSDT group, int count, string chain)
		{
			var owner = HasOwner(group);
			if (count < 2)
				throw new Exception(owner
					? $"At least 2 members with a {chain} extended public key are required"
					: $"At least 2 participants (owner + contacts) with a {chain} extended public key are required");

			// OP_CHECKMULTISIG hard cap as we encode n (OP_16): an N-of-M multisig supports at most 16 signers
			// (OP_16). Reject early with a clear message instead of letting NBitcoin throw deep down.
			if (count > 16)
				throw new Exception(owner
					? $"Too many members ({count}); a Delegated Multi Signature group supports at most 16 members (besides the owner)"
					: $"Too many participants ({count}); a Multi Signature (P2WSH) group supports at most 16 (owner + contacts)");

			int k = group.MinimumShares;
			if (k <= 0 || k > count)
				throw new Exception($"Invalid MinimumShares ({k}) for {count} participants");

			CheckDistinctParticipants(group);
		}

		// 2026-11-27: every participant must bring keys of its own. The m/48'/c'/0'/2' account does not depend on the
		// wallet type, so the BIP44 / 49 / 84 / 86 wallets of one Trezor or Jade (or two wallets restored from the same
		// words) have the SAME Legacy keys. Two of them in one group would let one device give two of the K signatures.
		// Refused here, before any address, descriptor, payment or signature of the group is made.
		private static void CheckDistinctParticipants(GroupSDT group)
		{
			var seen = new Dictionary<string, string>(StringComparer.Ordinal);
			void Check(string? receiving, string? change, string name)
			{
				foreach (var xpub in new[] { receiving, change })
				{
					if (string.IsNullOrWhiteSpace(xpub))
						continue;
					var key = xpub!.Trim();
					if (seen.TryGetValue(key, out var other))
						throw new Exception($"{other} and {name} have the same keys in this group: they are wallets of the same device or of the same words, and one device can not sign twice. Each member must use its own device or words");
					seen[key] = name;
				}
			}
			Check(group.ExtPubKeyMultiSigReceiving, group.ExtPubKeyMultiSigChange, "The owner");
			if (group.Contact != null)
				foreach (var c in group.Contact)
					if (c != null)
					{
						var name = (c.ContactUserName ?? "").Trim();
						Check(c.ExtPubKeyMultiSigReceiving, c.ExtPubKeyMultiSigChange, name.Length > 0 ? name : "a member");
					}
		}

		// Participants = owner + every contact, each contributing their chain-level extended public key
		// (ExtPubKeyMultiSigReceiving when isChange=false, ExtPubKeyMultiSigChange when true).
		private static List<string> ParticipantXpubs(GroupSDT group, bool isChange)
		{
			if (group == null)
				throw new Exception("Group is null (call FromSDT first)");

			var xpubs = new List<string>();
			var ownerXpub = isChange ? group.ExtPubKeyMultiSigChange : group.ExtPubKeyMultiSigReceiving;
			if (!string.IsNullOrWhiteSpace(ownerXpub))
				xpubs.Add(ownerXpub!.Trim());

			if (group.Contact != null)
			{
				foreach (var c in group.Contact)
				{
					if (c == null) continue;
					var contactXpub = isChange ? c.ExtPubKeyMultiSigChange : c.ExtPubKeyMultiSigReceiving;
					if (!string.IsNullOrWhiteSpace(contactXpub))
						xpubs.Add(contactXpub!.Trim());
				}
			}
			return xpubs;
		}

		// The participants' public keys at the given sequence (non-hardened child of each chain-level key),
		// in lexicographic order of the compressed key (BIP67 / sortedmulti): the order they have in the script.
		private static List<PubKey> ParticipantPubKeys(GroupSDT group, int sequence, bool isChange, Network net)
		{
			return ParticipantXpubs(group, isChange)
				.Select(xpub => ExtPubKey.Parse(xpub, net).Derive((uint)sequence).PubKey)
				.OrderBy(pubKey => pubKey.ToHex(), StringComparer.Ordinal)
				.ToList();
		}

		private static Network GetNetwork(string networkType)
		{
			switch ((networkType ?? "").Trim().ToLowerInvariant())
			{
				case "mainnet":
				case "main":
					return Network.Main;
				case "testnet":
				case "test":
					return Network.TestNet;
				case "regtest":
				case "":
					return Network.RegTest;
				default:
					return Network.RegTest;
			}
		}

		private static decimal ParseDec(string s) =>
			decimal.Parse((s ?? "0").Trim(), NumberStyles.Any, CultureInfo.InvariantCulture);

		private static string ToHex(Script script) => Encoders.Hex.EncodeData(script.ToBytes());

		private static string Err(string message) =>
			JsonSerializer.Serialize(new { success = false, error = message });

		private static string Err(Exception e) => Err(e.Message);
	}
}
