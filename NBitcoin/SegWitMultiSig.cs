using System;
using System.Collections.Generic;
using System.Linq;

namespace NBitcoin
{
    /// <summary>
    /// SegWitMultiSig - Simple wrapper around standard SegWit multisig: native P2WSH (BIP48 script type 2')
    /// Uses standard OP_CHECKMULTISIG for ≤16 participants.
    /// 2026-12-08: native P2WSH (bc1q / wsh(sortedmulti)) instead of P2SH-P2WSH; P2SH_P2WSH is kept only as a property.
    /// Without owner: pure k-of-n multisig where any k signers can spend.
    /// With an OWNER (2026-12-09, the P2WSH "Delegated Multi Signature", docs/segwit-default.md phase B) the witness script is
    /// the miniscript <c>or_d(pk(owner),multi(k,members))</c>:
    /// <c>&lt;owner&gt; OP_CHECKSIG OP_IFDUP OP_NOTIF k &lt;m1&gt; ... &lt;mn&gt; n OP_CHECKMULTISIG OP_ENDIF</c>.
    /// The owner spends alone with the witness <c>[sig, script]</c>; k members with <c>[&lt;&gt;, sig..., &lt;&gt;, script]</c>
    /// (the dummy of OP_CHECKMULTISIG, their signatures in the order of their keys, an empty owner signature).
    /// The members' keys are used in the order given (the caller fixes it, see SegWitMultiSigGroup).
    /// </summary>
    public class SegWitMultiSig
    {
        private readonly List<PubKey> _signerPubKeys;
        private readonly int _requiredSignatures;
        private readonly Network _network;
        private readonly Script _multisigScript;
        private readonly Script _p2wsh;
        private readonly Script _p2shP2wsh;
        private readonly BitcoinAddress _address;
        private readonly PubKey _ownerPubKey;

        public IReadOnlyList<PubKey> SignerPubKeys => _signerPubKeys.AsReadOnly();
        public int RequiredSignatures => _requiredSignatures;
        public Network Network => _network;
        public BitcoinAddress Address => _address;
        public Script MultisigScript => _multisigScript;
        public Script P2WSH => _p2wsh;
        public Script P2SH_P2WSH => _p2shP2wsh;
        /// <summary>The owner who spends alone, or null (pure k-of-n).</summary>
        public PubKey OwnerPubKey => _ownerPubKey;
        public bool HasOwner => _ownerPubKey != null;

        public SegWitMultiSig(IEnumerable<PubKey> signerPubKeys, int requiredSignatures, Network network)
        {
            _signerPubKeys = signerPubKeys?.ToList() ?? throw new ArgumentNullException(nameof(signerPubKeys));
            _requiredSignatures = requiredSignatures;
            _network = network ?? throw new ArgumentNullException(nameof(network));

            if (_requiredSignatures <= 0 || _requiredSignatures > _signerPubKeys.Count)
                throw new ArgumentException("Invalid required signatures count");

            if (_signerPubKeys.Count < 2)
                throw new ArgumentException("At least 2 signers required");

            if (_signerPubKeys.Count > 16)
                throw new ArgumentException("Maximum 16 signers supported (OP_CHECKMULTISIG limit)");

            // Generate standard multisig script using OP_CHECKMULTISIG
            _multisigScript = PayToMultiSigTemplate.Instance.GenerateScriptPubKey(_requiredSignatures, _signerPubKeys.ToArray());
            _p2wsh = _multisigScript.WitHash.ScriptPubKey;
            _p2shP2wsh = _p2wsh.Hash.ScriptPubKey;
            _address = _p2wsh.GetDestinationAddress(_network); // native P2WSH (2026-12-08)
        }

        /// <summary>
        /// The owner spends alone, or any <paramref name="requiredSignatures"/> of the members (miniscript
        /// <c>or_d(pk(owner),multi(k,members))</c>, members in the order given).
        /// </summary>
        public SegWitMultiSig(PubKey ownerPubKey, IEnumerable<PubKey> signerPubKeys, int requiredSignatures, Network network)
        {
            _ownerPubKey = ownerPubKey ?? throw new ArgumentNullException(nameof(ownerPubKey));
            _signerPubKeys = signerPubKeys?.ToList() ?? throw new ArgumentNullException(nameof(signerPubKeys));
            _requiredSignatures = requiredSignatures;
            _network = network ?? throw new ArgumentNullException(nameof(network));

            if (_requiredSignatures <= 0 || _requiredSignatures > _signerPubKeys.Count)
                throw new ArgumentException("Invalid required signatures count");
            if (_signerPubKeys.Count < 2)
                throw new ArgumentException("At least 2 members required");
            if (_signerPubKeys.Count > 16)
                throw new ArgumentException("Maximum 16 members supported (OP_CHECKMULTISIG limit)");
            if (_signerPubKeys.Contains(_ownerPubKey) || _signerPubKeys.Distinct().Count() != _signerPubKeys.Count)
                throw new ArgumentException("Two participants of the group have the same key");

            var ops = new List<Op>
            {
                Op.GetPushOp(_ownerPubKey.ToBytes()), OpcodeType.OP_CHECKSIG, OpcodeType.OP_IFDUP, OpcodeType.OP_NOTIF,
                Op.GetPushOp(_requiredSignatures)
            };
            ops.AddRange(_signerPubKeys.Select(k => Op.GetPushOp(k.ToBytes())));
            ops.Add(Op.GetPushOp(_signerPubKeys.Count));
            ops.Add(OpcodeType.OP_CHECKMULTISIG);
            ops.Add(OpcodeType.OP_ENDIF);
            _multisigScript = new Script(ops);
            _p2wsh = _multisigScript.WitHash.ScriptPubKey;
            _p2shP2wsh = _p2wsh.Hash.ScriptPubKey;
            _address = _p2wsh.GetDestinationAddress(_network);
        }

        /// <summary>
        /// Create a ScriptCoin for spending from this multisig
        /// </summary>
        /// <param name="outpoint">The outpoint to spend</param>
        /// <param name="txOut">The transaction output</param>
        /// <returns>A ScriptCoin that can be used with TransactionBuilder</returns>
        public ScriptCoin CreateCoin(OutPoint outpoint, TxOut txOut)
        {
            return new ScriptCoin(outpoint, txOut, _multisigScript);
        }

        /// <summary>
        /// Create a ScriptCoin for spending from this multisig
        /// </summary>
        /// <param name="coin">The base coin</param>
        /// <returns>A ScriptCoin that can be used with TransactionBuilder</returns>
        public ScriptCoin CreateCoin(Coin coin)
        {
            return new ScriptCoin(coin.Outpoint, coin.TxOut, _multisigScript);
        }

        /// <summary>
        /// Estimate the virtual size of a transaction spending from this multisig
        /// </summary>
        /// <param name="inputCount">Number of inputs</param>
        /// <param name="outputCount">Number of outputs</param>
        /// <returns>Estimated virtual size in bytes</returns>
        public int EstimateVirtualSize(int inputCount = 1, int outputCount = 2)
        {
            // Base transaction size
            var baseTxSize = 10; // version + input_count + output_count + locktime
            baseTxSize += inputCount * 41; // per input: outpoint(36) + script_sig_len(1, empty) + sequence(4)
            baseTxSize += outputCount * 43; // per output: value(8) + script_pubkey_len(1) + P2WSH script_pubkey(34)
            
            // Witness size for P2WSH multisig
            var witnessSize = inputCount * (
                1 + // witness stack count
                1 + // OP_0 for multisig bug
                (HasOwner ? 1 : 0) + // the empty owner signature (members' path)
                _requiredSignatures * (1 + 72) + // k signatures (1 byte len + ~72 bytes sig)
                1 + _multisigScript.Length // script length + script
            );
            
            // Calculate virtual size using witness discount
            var virtualSize = baseTxSize + (witnessSize + 3) / 4;
            
            return virtualSize;
        }
    }
}