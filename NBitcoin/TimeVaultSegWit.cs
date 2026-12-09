using System;
using System.Collections.Generic;
using System.Linq;
using NBitcoin.Crypto;
using NBitcoin.DataEncoders;

namespace NBitcoin
{
	/// <summary>
	/// One address of a "Time Encrypted Vault" of Distributed Cryptography in SegWit native P2WSH (2026-12-09,
	/// docs/segwit-default.md phase C; the Taproot one is deprecated). The OWNER spends alone at any time; after
	/// <see cref="UnixTime"/> any one of the MEMBERS (the bounty) spends by revealing the KEY whose HASH256 is in the
	/// script (the KEY then opens the vault's data for every member). The witness script is the miniscript
	/// <c>or_d(pk(owner),and_v(v:after(t),and_v(v:hash256(H),multi(1,members))))</c>:
	/// <code>&lt;owner&gt; CHECKSIG IFDUP NOTIF &lt;t&gt; CHECKLOCKTIMEVERIFY VERIFY SIZE 32 EQUALVERIFY HASH256 &lt;H&gt; EQUALVERIFY
	/// 1 &lt;m1&gt; ... &lt;mn&gt; n CHECKMULTISIG ENDIF</code>
	/// Witness of the owner: <c>[sig, script]</c>; of a member: <c>[&lt;&gt;, sig, KEY, &lt;&gt;, script]</c> (the KEY is item 2).
	/// The members' keys go in lexicographic order of the compressed key (the order they are given in does not matter).
	/// </summary>
	public class TimeVaultSegWit
	{
		/// <summary>OP_CHECKMULTISIG as we encode n (OP_16).</summary>
		public const int MaxMembers = 16;

		public PubKey OwnerPubKey { get; }
		public IReadOnlyList<PubKey> MemberPubKeys { get; }
		/// <summary>The date (unix time, seconds) from which a member can spend.</summary>
		public uint UnixTime { get; }
		/// <summary>HASH256 of the KEY (32 bytes, as pushed in the script).</summary>
		public byte[] SecretHash { get; }
		public Network Network { get; }
		public Script WitnessScript { get; }
		public BitcoinAddress Address { get; }

		public TimeVaultSegWit(PubKey ownerPubKey, IEnumerable<PubKey> memberPubKeys, uint unixTime, byte[] secretHash, Network network)
		{
			OwnerPubKey = ownerPubKey ?? throw new ArgumentNullException(nameof(ownerPubKey));
			var members = memberPubKeys?.OrderBy(k => k.ToHex(), StringComparer.Ordinal).ToList() ?? throw new ArgumentNullException(nameof(memberPubKeys));
			Network = network ?? throw new ArgumentNullException(nameof(network));
			if (members.Count < 1)
				throw new ArgumentException("A Time Encrypted Vault needs at least 1 member");
			if (members.Count > MaxMembers)
				throw new ArgumentException($"A Time Encrypted Vault has at most {MaxMembers} members (OP_CHECKMULTISIG)");
			if (members.Contains(OwnerPubKey) || members.Distinct().Count() != members.Count)
				throw new ArgumentException("Two participants of the vault have the same key");
			if (unixTime < LockTime.LOCKTIME_THRESHOLD)
				throw new ArgumentException("The date of the vault must be a unix time");
			if (secretHash == null || secretHash.Length != 32)
				throw new ArgumentException("The hash of the KEY must have 32 bytes");
			MemberPubKeys = members.AsReadOnly();
			UnixTime = unixTime;
			SecretHash = secretHash.ToArray();

			var ops = new List<Op>
			{
				Op.GetPushOp(OwnerPubKey.ToBytes()), OpcodeType.OP_CHECKSIG, OpcodeType.OP_IFDUP, OpcodeType.OP_NOTIF,
				Op.GetPushOp(UnixTime), OpcodeType.OP_CHECKLOCKTIMEVERIFY, OpcodeType.OP_VERIFY,
				OpcodeType.OP_SIZE, Op.GetPushOp(32), OpcodeType.OP_EQUALVERIFY,
				OpcodeType.OP_HASH256, Op.GetPushOp(SecretHash), OpcodeType.OP_EQUALVERIFY,
				OpcodeType.OP_1
			};
			ops.AddRange(members.Select(k => Op.GetPushOp(k.ToBytes())));
			ops.Add(Op.GetPushOp(members.Count));
			ops.Add(OpcodeType.OP_CHECKMULTISIG);
			ops.Add(OpcodeType.OP_ENDIF);
			WitnessScript = new Script(ops);
			Address = WitnessScript.WitHash.ScriptPubKey.GetDestinationAddress(Network);
		}

		/// <summary>The vault of a KEY (the hash is HASH256(KEY), as the Taproot vault had it). The KEY has 32 bytes.</summary>
		public static TimeVaultSegWit FromSecret(PubKey ownerPubKey, IEnumerable<PubKey> memberPubKeys, uint unixTime, byte[] secret, Network network)
		{
			if (secret == null || secret.Length != 32)
				throw new ArgumentException("The KEY of the vault must have 32 bytes");
			return new TimeVaultSegWit(ownerPubKey, memberPubKeys, unixTime, Hashes.DoubleSHA256(secret).ToBytes(), network);
		}

		/// <summary>The output descriptor (miniscript, BIP379) of this address, with its checksum.</summary>
		public string GetDescriptor()
		{
			var members = string.Join(",", MemberPubKeys.Select(k => k.ToHex()));
			return WalletPolicies.Miniscript.AddChecksum(
				$"wsh(or_d(pk({OwnerPubKey.ToHex()}),and_v(v:after({UnixTime}),and_v(v:hash256({Encoders.Hex.EncodeData(SecretHash)}),multi(1,{members})))))");
		}

		/// <summary>Is this the KEY of the vault?</summary>
		public bool IsSecret(byte[] secret) =>
			secret != null && secret.Length == 32 && Hashes.DoubleSHA256(secret).ToBytes().SequenceEqual(SecretHash);
	}

	/// <summary>A coin at a <see cref="TimeVaultSegWit"/> address.</summary>
	public class TimeVaultSegWitInput
	{
		public OutPoint Outpoint { get; set; }
		public Money Amount { get; set; }
		public TimeVaultSegWit Vault { get; set; }
		/// <summary>The signer's private key at this address (owner or member); null to estimate the size.</summary>
		public Key Key { get; set; }
		/// <summary>The KEY (32 bytes) of this address: only for a member's spend.</summary>
		public byte[] Secret { get; set; }
	}

	/// <summary>Payments from <see cref="TimeVaultSegWit"/> addresses: everything to one destination, minus the fee.</summary>
	public static class TimeVaultSegWitSpend
	{
		/// <summary>Non-final (so the lock time counts), replace-by-fee (BIP125), no relative lock (BIP68 disabled).</summary>
		public const uint InputSequence = 0xFFFFFFFD;

		/// <summary>SIGHASH_ALL | ANYONECANPAY, as the Taproot vault signed.</summary>
		public static readonly SigHash SigHashType = SigHash.All | SigHash.AnyoneCanPay;

		/// <summary>
		/// The whole balance of <paramref name="inputs"/> to <paramref name="destination"/> minus <paramref name="fee"/>,
		/// signed by the owner (<paramref name="asOwner"/>) or by one member who reveals the KEY of every input (the lock
		/// time is the latest date of the inputs). <paramref name="estimateOnly"/>: placeholder signatures, nothing is
		/// signed nor validated, only the size counts (no key needed). Otherwise every input is checked by the script
		/// interpreter.
		/// </summary>
		public static Transaction Build(IList<TimeVaultSegWitInput> inputs, BitcoinAddress destination, Money fee, bool asOwner, bool estimateOnly)
		{
			if (inputs == null || inputs.Count == 0) throw new ArgumentException("No coins to spend");
			if (destination == null) throw new ArgumentNullException(nameof(destination));
			if (fee == null || fee <= Money.Zero) throw new ArgumentException("The fee must be greater than zero");
			var net = inputs[0].Vault?.Network ?? throw new ArgumentException("An input has no vault");

			var tx = net.CreateTransaction();
			tx.Version = 2;
			var total = Money.Zero;
			uint lockTime = 0;
			foreach (var input in inputs)
			{
				if (input.Vault == null) throw new ArgumentException("An input has no vault");
				tx.Inputs.Add(new TxIn(input.Outpoint) { Sequence = InputSequence });
				total += input.Amount;
				lockTime = Math.Max(lockTime, input.Vault.UnixTime);
			}
			if (!asOwner)
				tx.LockTime = new LockTime(lockTime);
			var payment = new TxOut(total - fee, destination);
			if (payment.Value <= Money.Zero || payment.Value < payment.GetDustThreshold())
				throw new ArgumentException("Not enough balance to pay the fee");
			tx.Outputs.Add(payment);

			var spent = inputs.Select(i => new TxOut(i.Amount, i.Vault.Address.ScriptPubKey)).ToArray();
			var precomputed = tx.PrecomputeTransactionData(spent);
			for (int i = 0; i < inputs.Count; i++)
			{
				var input = inputs[i];
				var vault = input.Vault;
				byte[] signature;
				if (estimateOnly)
					signature = new byte[73];
				else
				{
					if (input.Key == null)
						throw new ArgumentException($"The signing key of input {i} is missing");
					if (asOwner && input.Key.PubKey != vault.OwnerPubKey)
						throw new ArgumentException("The signing key is not the key of the owner of the vault");
					if (!asOwner && !vault.MemberPubKeys.Contains(input.Key.PubKey))
						throw new ArgumentException("The signing key is not the key of a member of the vault");
					var hash = tx.GetSignatureHash(vault.WitnessScript, i, SigHashType, spent[i], HashVersion.WitnessV0, precomputed);
					signature = input.Key.Sign(hash, new SigningOptions(SigHashType)).ToBytes();
				}
				if (asOwner)
					tx.Inputs[i].WitScript = new WitScript(new[] { signature, vault.WitnessScript.ToBytes() });
				else
				{
					var secret = input.Secret;
					if (estimateOnly)
						secret ??= new byte[32];
					else if (!vault.IsSecret(secret))
						throw new ArgumentException($"The KEY of input {i} is not the KEY of its vault");
					tx.Inputs[i].WitScript = new WitScript(new[] { new byte[0], signature, secret, new byte[0], vault.WitnessScript.ToBytes() });
				}
			}
			if (!estimateOnly)
				SegWitMultiSigSpend.Validate(tx, spent);
			return tx;
		}
	}
}
