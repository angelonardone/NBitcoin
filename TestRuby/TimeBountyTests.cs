using System.Text.Json;
using DistricutedCryptographyLib;
using NBitcoin;
using NBitcoin.DataEncoders;
using NBitcoin.RPC;

// The bounty of a Time Encrypted Vault paid by a Ruby wallet (2026-11-21, RubyProcessor.SignTimeBounty, Ruby firmware
// tev-bounty). The bounty address is built as the KB builds it (buildTransactionTimeBackup / derOneAddressForTimeBounty):
// internal key = the owner's key m/86'/1'/0'/4/sequence; one leaf per member
//   <restore date> CHECKLOCKTIMEVERIFY DROP HASH256 <sha256d(secret)> EQUALVERIFY <member x-only key> CHECKSIG
// in a Huffman tree of equal weights. The member spends by his leaf (witness: signature, secret, leaf, control block),
// the owner by the key path. Needs the CI emulator (auto-confirms) and the local RegTest node:
//   dotnet run -c Release -- bounty tcp:127.0.0.1:30131 [http://dc:dcregtest@127.0.0.1:18443]
internal static class TimeBountyTests
{
	private static JsonElement J(string json) => JsonDocument.Parse(json).RootElement;

	private static RubyClient ProcessorClient(string device)
	{
		var field = typeof(RubyProcessor).GetField("Clients",
			System.Reflection.BindingFlags.NonPublic | System.Reflection.BindingFlags.Static)!;
		return ((Dictionary<string, RubyClient>)field.GetValue(null)!)[device];
	}

	private sealed class Vault
	{
		public TaprootSpendInfo Tree = null!;
		public List<TapScript> Leaves = new(); // in the order of the sorted member keys (as the KB)
		public List<string> SortedKeys = new();
		public Script ScriptPubKey = null!;
	}

	// the KB's tree: member keys sorted as hex strings, one leaf each, weights 100 / n, owner = internal key
	private static Vault BuildVault(PubKey owner, IEnumerable<PubKey> members, byte[] secret, long date)
	{
		var v = new Vault();
		v.SortedKeys = members.Select(m => m.ToHex()).ToList();
		v.SortedKeys.Sort(StringComparer.Ordinal);
		var hash = NBitcoin.Crypto.Hashes.DoubleSHA256(secret);
		var probability = (uint)(100 / v.SortedKeys.Count);
		var weights = new List<(uint, TapScript)>();
		foreach (var k in v.SortedKeys)
		{
			var xonly = new PubKey(k).TaprootInternalKey;
			var ops = new List<Op>
			{
				Op.GetPushOp(date), OpcodeType.OP_CHECKLOCKTIMEVERIFY, OpcodeType.OP_DROP, OpcodeType.OP_HASH256,
				Op.GetPushOp(hash.ToBytes()), OpcodeType.OP_EQUALVERIFY, Op.GetPushOp(xonly.ToBytes()), OpcodeType.OP_CHECKSIG
			};
			var leaf = new Script(ops).ToTapScript(TapLeafVersion.C0);
			v.Leaves.Add(leaf);
			weights.Add((probability, leaf));
		}
		v.Tree = TaprootSpendInfo.WithHuffmanTree(owner.TaprootInternalKey, weights.ToArray());
		v.ScriptPubKey = v.Tree.OutputPubKey.ScriptPubKey;
		return v;
	}

	public static void Run(string device, string mnemonic, string rpcUrl, Action<string, bool, string> check)
	{
		Console.WriteLine("== Time Encrypted Vault bounty with Ruby");
		var net = Network.RegTest;
		var uri = new Uri(rpcUrl);
		var rpc = new RPCClient(uri.UserInfo, new Uri($"{uri.Scheme}://{uri.Host}:{uri.Port}/wallet/miner"), net);
		var processor = new RubyProcessor();
		J(processor.Status(device));
		var ruby = ProcessorClient(device);
		ruby.DebugSetMnemonic(mnemonic);

		var taproot = KeyPath.Parse("m/86'/1'/0'");
		var rubyBounty = ExtPubKey.Parse(ruby.GetXpub(net, taproot), net).Derive(4); // the contact's ExtPubKeyTimeBountyReceiving
		var fromWords = new Mnemonic(mnemonic).DeriveExtKey().Derive(taproot).Derive(4).Neuter();
		check("Ruby m/86'/1'/0'/4 = the words", rubyBounty.GetPublicKey() == fromWords.GetPublicKey(), "");
		var owner = new ExtKey().Derive(taproot).Derive(4); // software owner
		var member2 = new ExtKey().Derive(taproot).Derive(4); // software member
		var secret = RandomUtils.GetBytes(32);
		// a restore date already in the past of the chain (CLTV: the lock time must have been reached)
		var mtp = rpc.GetBlockHeader(rpc.GetBestBlockHash()).BlockTime.ToUnixTimeSeconds();
		var date = mtp - 3600;
		var dest = rpc.GetNewAddress().ToString();

		(string txid, int vout, Money amount) Fund(Script spk, decimal btc)
		{
			var addr = spk.GetDestinationAddress(net)!;
			var txid = rpc.SendToAddress(addr, Money.Coins(btc));
			var vout = rpc.GetRawTransaction(txid).Outputs.FindIndex(o => o.ScriptPubKey == spk);
			return (txid.ToString(), vout, Money.Coins(btc));
		}

		// ---- the Ruby wallet is a bounty MEMBER: two coins of two bounty addresses (sequences 0 and 1)
		{
			var vaults = new[] { 0u, 1u }.Select(seq => BuildVault(owner.Derive(seq).Neuter().PubKey,
				new[] { rubyBounty.Derive(seq).PubKey, member2.Derive(seq).Neuter().PubKey }, secret, date)).ToArray();
			var coins = new[] { Fund(vaults[0].ScriptPubKey, 0.01m), Fund(vaults[1].ScriptPubKey, 0.02m) };
			rpc.Generate(1);

			Transaction Unsigned(Money fee)
			{
				var tx = net.CreateTransaction();
				foreach (var c in coins)
					tx.Inputs.Add(new OutPoint(uint256.Parse(c.txid), c.vout), sequence: 1);
				tx.Outputs.Add(coins.Select(c => c.amount).Sum() - fee, BitcoinAddress.Create(dest, net));
				tx.LockTime = new LockTime((uint)date);
				return tx;
			}
			string Inputs(Func<int, TapScript> leafOf) => JsonSerializer.Serialize(coins.Select((c, i) => new
			{
				ScriptPubKey = vaults[i].ScriptPubKey.ToHex(),
				AmountSats = c.amount.Satoshi,
				Sequence = i,
				LeafScript = leafOf(i).Script.ToHex(),
				ControlBlock = Encoders.Hex.EncodeData(vaults[i].Tree.GetControlBlock(leafOf(i)).ToBytes()),
				MerkleRoot = ""
			}));
			TapScript RubyLeaf(int i) => vaults[i].Leaves[vaults[i].SortedKeys.IndexOf(rubyBounty.Derive((uint)i).PubKey.ToHex())];
			TapScript OtherLeaf(int i) => vaults[i].Leaves[vaults[i].SortedKeys.IndexOf(member2.Derive((uint)i).Neuter().PubKey.ToHex())];

			var tx = Unsigned(Money.Coins(0.0001m));
			var r = J(processor.SignTimeBounty(device, "RegTest", tx.ToHex(), Inputs(RubyLeaf)));
			check("Ruby bounty member signs (script path, 2 coins of 2 bounty addresses)", r.GetProperty("success").GetBoolean(), r.GetProperty("error").GetString()!);
			if (r.GetProperty("success").GetBoolean())
			{
				var sigs = r.GetProperty("signatures").EnumerateArray().Select(e => Encoders.Hex.DecodeData(e.GetString()!)).ToList();
				check("SIGHASH_DEFAULT: 64-byte signatures", sigs.All(s => s.Length == 64), string.Join(",", sigs.Select(s => s.Length)));
				for (int i = 0; i < coins.Length; i++)
					tx.Inputs[i].WitScript = new WitScript(Op.GetPushOp(sigs[i]), Op.GetPushOp(secret), Op.GetPushOp(RubyLeaf(i).Script.ToBytes()),
						Op.GetPushOp(vaults[i].Tree.GetControlBlock(RubyLeaf(i)).ToBytes()));
				var spent = coins.Select((c, i) => new TxOut(c.amount, vaults[i].ScriptPubKey)).ToArray();
				var validator = tx.CreateValidator(spent);
				var allValid = Enumerable.Range(0, coins.Length).All(i => validator.ValidateInput(i).Error is null);
				check("every input valid (script interpreter)", allValid, "");
				var txid = rpc.SendRawTransaction(tx);
				rpc.Generate(1);
				check("bounty paid by the Ruby member accepted by the node and mined", rpc.GetRawTransactionInfo(txid).Confirmations >= 1, $"{txid} vsize {tx.GetVirtualSize()}");
			}

			// the leaf of the other member (not Ruby's key): refused before Ruby is asked
			var coins2 = new[] { Fund(vaults[0].ScriptPubKey, 0.01m), Fund(vaults[1].ScriptPubKey, 0.01m) };
			rpc.Generate(1);
			coins = coins2;
			var bad = J(processor.SignTimeBounty(device, "RegTest", Unsigned(Money.Coins(0.0001m)).ToHex(), Inputs(OtherLeaf)));
			check("the leaf of another member is refused", !bad.GetProperty("success").GetBoolean(), bad.GetProperty("error").GetString()!);

			// the firmware itself (main/utils/psbt.c): a bounty-like leaf of Ruby's key that is not the TEV shape
			// (OP_SHA256 instead of OP_HASH256) is not signed
			{
				var key = rubyBounty.Derive(0).PubKey;
				var xonly = key.TaprootInternalKey;
				var odd = new Script(Op.GetPushOp(date), OpcodeType.OP_CHECKLOCKTIMEVERIFY, OpcodeType.OP_DROP, OpcodeType.OP_SHA256,
					Op.GetPushOp(NBitcoin.Crypto.Hashes.SHA256(secret)), OpcodeType.OP_EQUALVERIFY, Op.GetPushOp(xonly.ToBytes()), OpcodeType.OP_CHECKSIG).ToTapScript(TapLeafVersion.C0);
				var oddTree = TaprootSpendInfo.WithHuffmanTree(owner.Derive(0).Neuter().PubKey.TaprootInternalKey, new[] { (50u, odd), (50u, vaults[0].Leaves[0]) });
				var c = Fund(oddTree.OutputPubKey.ScriptPubKey, 0.01m);
				rpc.Generate(1);
				var t = net.CreateTransaction();
				t.Inputs.Add(new OutPoint(uint256.Parse(c.txid), c.vout), sequence: 1);
				t.Outputs.Add(Money.Coins(0.0099m), BitcoinAddress.Create(dest, net));
				t.LockTime = new LockTime((uint)date);
				var psbt = PSBT.FromTransaction(t, net);
				psbt.Inputs[0].WitnessUtxo = new TxOut(c.amount, oddTree.OutputPubKey.ScriptPubKey);
				psbt.Inputs[0].Unknown[new byte[] { 0x15 }.Concat(oddTree.GetControlBlock(odd).ToBytes()).ToArray()] = odd.Script.ToBytes().Concat(new byte[] { 0xc0 }).ToArray();
				psbt.Inputs[0].HDTaprootKeyPaths[new TaprootPubKey(xonly.ToBytes())] =
					new TaprootKeyPath(new RootedKeyPath(ruby.GetMasterFingerprint(net), taproot.Derive(4).Derive(0)), new[] { odd.LeafHash });
				try
				{
					var back = ruby.SignPsbt(psbt);
					check("a leaf that is not the TEV bounty shape is not signed", !back.Inputs[0].Unknown.Keys.Any(k => k[0] == 0x14), "");
				}
				catch (RubyException e)
				{
					check("a leaf that is not the TEV bounty shape is not signed", true, $"rejected: {e.Message}");
				}
			}
		}

		// ---- the Ruby wallet is the OWNER: key path tweaked with the merkle root of the members' leaves
		{
			var seq = 2u;
			var rubyOwner = rubyBounty.Derive(seq).PubKey;
			var m1 = new ExtKey().Derive(taproot).Derive(4).Derive(seq).Neuter().PubKey;
			var vault = BuildVault(rubyOwner, new[] { m1, member2.Derive(seq).Neuter().PubKey }, secret, date);
			var c = Fund(vault.ScriptPubKey, 0.03m);
			rpc.Generate(1);
			var tx = net.CreateTransaction();
			tx.Inputs.Add(new OutPoint(uint256.Parse(c.txid), c.vout));
			tx.Outputs.Add(c.amount - Money.Coins(0.0001m), BitcoinAddress.Create(dest, net));
			string Inputs(uint256 root) => JsonSerializer.Serialize(new[] { new
			{
				ScriptPubKey = vault.ScriptPubKey.ToHex(), AmountSats = c.amount.Satoshi, Sequence = (int)seq,
				LeafScript = "", ControlBlock = "", MerkleRoot = Encoders.Hex.EncodeData(root.ToBytes())
			} });
			var unsignedHex = tx.ToHex();
			var r = J(processor.SignTimeBounty(device, "RegTest", unsignedHex, Inputs(vault.Tree.MerkleRoot!)));
			check("Ruby vault owner signs the bounty (key path with merkle root)", r.GetProperty("success").GetBoolean(), r.GetProperty("error").GetString()!);
			if (r.GetProperty("success").GetBoolean())
			{
				var sig = Encoders.Hex.DecodeData(r.GetProperty("signatures")[0].GetString()!);
				tx.Inputs[0].WitScript = new WitScript(Op.GetPushOp(sig));
				var ok = tx.CreateValidator(new[] { new TxOut(c.amount, vault.ScriptPubKey) }).ValidateInput(0).Error is null;
				check("owner input valid (script interpreter)", ok, "");
				var txid = rpc.SendRawTransaction(tx);
				rpc.Generate(1);
				check("bounty taken back by the Ruby owner accepted by the node and mined", rpc.GetRawTransactionInfo(txid).Confirmations >= 1, txid.ToString());
			}
			var bad = J(processor.SignTimeBounty(device, "RegTest", unsignedHex, Inputs(new uint256(RandomUtils.GetBytes(32)))));
			check("a wrong merkle root is refused", !bad.GetProperty("success").GetBoolean(), bad.GetProperty("error").GetString()!);
		}

		// a Ruby with other words is refused (its key is not in the leaf)
		ruby.DebugSetMnemonic("abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about");
		{
			var vault = BuildVault(owner.Derive(5).Neuter().PubKey, new[] { rubyBounty.Derive(5).PubKey, member2.Derive(5).Neuter().PubKey }, secret, date);
			var leaf = vault.Leaves[vault.SortedKeys.IndexOf(rubyBounty.Derive(5).PubKey.ToHex())];
			var tx = net.CreateTransaction();
			tx.Inputs.Add(new OutPoint(new uint256(RandomUtils.GetBytes(32)), 0), sequence: 1);
			tx.Outputs.Add(Money.Coins(0.009m), BitcoinAddress.Create(dest, net));
			tx.LockTime = new LockTime((uint)date);
			var inputs = JsonSerializer.Serialize(new[] { new
			{
				ScriptPubKey = vault.ScriptPubKey.ToHex(), AmountSats = 1000000L, Sequence = 5,
				LeafScript = leaf.Script.ToHex(), ControlBlock = Encoders.Hex.EncodeData(vault.Tree.GetControlBlock(leaf).ToBytes()), MerkleRoot = ""
			} });
			var wrong = J(processor.SignTimeBounty(device, "RegTest", tx.ToHex(), inputs));
			check("a Ruby with other words is refused (TEV bounty)", !wrong.GetProperty("success").GetBoolean(), wrong.GetProperty("error").GetString()!);
		}
		ruby.DebugSetMnemonic(mnemonic);
	}
}
