using System;
using System.Collections.Generic;
using System.Linq;
using NBitcoin.RPC;
using Xunit;
using Xunit.Abstractions;

namespace NBitcoin.Tests
{
	/// <summary>
	/// SegWitMultiSigGroup WITH AN OWNER (2026-12-09): the P2WSH "Delegated Multi Signature" of Distributed Cryptography
	/// (docs/segwit-default.md phase B). Script = miniscript or_d(pk(owner),multi(k,members)): the owner spends alone, or
	/// k of the members spend with the pre-signed fee levels of SegWitMultiSigSpend. Unit tests need no node; the last
	/// one starts a RegTest Bitcoin Core from scratch.
	/// </summary>
	[Trait("UnitTest", "UnitTest")]
	public class SegWitDelegatedMultiSigTests
	{
		private readonly ITestOutputHelper _output;
		public SegWitDelegatedMultiSigTests(ITestOutputHelper output) { _output = output; }

		private static readonly Network Net = Network.RegTest;

		// a participant: chains 2 (receiving) and 3 (change) of a BIP84 account, as the app gives them to a Delegated group
		private sealed class Participant
		{
			public ExtKey Receiving, Change;
			public Participant()
			{
				var account = new ExtKey().Derive(new KeyPath("84'/1'/0'"));
				Receiving = account.Derive(2);
				Change = account.Derive(3);
			}
		}

		private sealed class Funded
		{
			public SegWitMultiSigGroup Group;
			public Participant Owner;
			public List<Participant> Members;
			public List<SegWitMultiSigUtxo> Coins = new List<SegWitMultiSigUtxo>();
		}

		private static SegWitMultiSigGroup Group(Participant owner, IEnumerable<Participant> members, int k) =>
			new SegWitMultiSigGroup(owner.Receiving.Neuter(), owner.Change.Neuter(),
				members.Select(m => m.Receiving.Neuter()), members.Select(m => m.Change.Neuter()), k, Net);

		private static Funded NewGroup(int k, int n)
		{
			var f = new Funded { Owner = new Participant(), Members = Enumerable.Range(0, n).Select(_ => new Participant()).ToList() };
			f.Group = Group(f.Owner, f.Members, k);
			return f;
		}

		private static OutPoint RandomOutPoint() => new OutPoint(new uint256(RandomUtils.GetBytes(32)), 0);

		private static List<SegWitMultiSigUtxo> FakeCoins() => new List<SegWitMultiSigUtxo>
		{
			new SegWitMultiSigUtxo(RandomOutPoint(), Money.Coins(0.5m), 0, false),
			new SegWitMultiSigUtxo(RandomOutPoint(), Money.Coins(0.3m), 3, false),
			new SegWitMultiSigUtxo(RandomOutPoint(), Money.Coins(0.2m), 1, true),
		};

		private static SegWitMultiSigBundle Transport(SegWitMultiSigBundle bundle) => new SegWitMultiSigBundle
		{
			Inputs = bundle.Inputs.Select(i => new SegWitMultiSigBundleInput { Sequence = i.Sequence, IsChange = i.IsChange }).ToList(),
			Levels = bundle.Levels.Select(l => new SegWitMultiSigFeeLevel { Percent = l.Percent, Psbt = PSBT.Parse(l.Psbt.ToBase64(), Net) }).ToList()
		};

		private static BitcoinAddress NewAddress() => new Key().PubKey.GetAddress(ScriptPubKeyType.Segwit, Net);

		private static SegWitMultiSigBundle SignAll(Funded f, SegWitMultiSigBundle bundle, int chosen)
		{
			var signers = f.Members.OrderBy(_ => RandomUtils.GetInt32()).Take(f.Group.RequiredSignatures).ToList();
			for (int s = 0; s < signers.Count; s++)
			{
				bundle = Transport(bundle);
				var last = s == signers.Count - 1;
				SegWitMultiSigSpend.Sign(f.Group, bundle, signers[s].Receiving, signers[s].Change, last && chosen >= 0 ? chosen : -1);
			}
			return bundle;
		}

		// ------------------------------------------------------------------ unit tests (no node)

		[Fact]
		public void ScriptIsOwnerOrKofNAndDoesNotDependOnTheOrderOfTheMembers()
		{
			var f = NewGroup(2, 4);
			var shuffled = Group(f.Owner, f.Members.AsEnumerable().Reverse(), 2);
			foreach (var isChange in new[] { false, true })
				for (int seq = 0; seq < 5; seq++)
					Assert.Equal(f.Group.GetMultiSig(seq, isChange).Address, shuffled.GetMultiSig(seq, isChange).Address);
			var ms = f.Group.GetMultiSig(0, false);
			Assert.True(ms.HasOwner);
			Assert.Equal(f.Owner.Receiving.Derive(0).PrivateKey.PubKey, ms.OwnerPubKey);
			Assert.StartsWith("bcrt1q", ms.Address.ToString());
			Assert.Equal(64, ms.Address.ToString().Length); // bcrt1q + 58
			// <owner> CHECKSIG IFDUP NOTIF 2 <m1..m4> 4 CHECKMULTISIG ENDIF
			var ops = ms.MultisigScript.ToOps().ToList();
			Assert.Equal(OpcodeType.OP_CHECKSIG, ops[1].Code);
			Assert.Equal(OpcodeType.OP_IFDUP, ops[2].Code);
			Assert.Equal(OpcodeType.OP_NOTIF, ops[3].Code);
			Assert.Equal(OpcodeType.OP_2, ops[4].Code);
			Assert.Equal(OpcodeType.OP_4, ops[9].Code);
			Assert.Equal(OpcodeType.OP_CHECKMULTISIG, ops[10].Code);
			Assert.Equal(OpcodeType.OP_ENDIF, ops[11].Code);
			Assert.Equal(34 + 3 + 1 + 4 * 34 + 1 + 1 + 1, ms.MultisigScript.Length); // 177 bytes
			Assert.StartsWith("wsh(or_d(pk(", f.Group.GetDescriptor(false));
			// a different owner is a different wallet
			Assert.NotEqual(ms.Address, Group(new Participant(), f.Members, 2).GetMultiSig(0, false).Address);
			// the owner can not be a member too
			Assert.Throws<ArgumentException>(() => Group(f.Owner, f.Members.Append(f.Owner), 2));
		}

		[Fact]
		public void EveryCombinationOfMembersSignsAndTheOwnerSpendsAloneOffline()
		{
			foreach (var (k, n) in new[] { (1, 2), (2, 2), (2, 3), (3, 5), (5, 10), (15, 15), (16, 16) })
			{
				var f = NewGroup(k, n);
				var bundle = SegWitMultiSigSpend.Build(f.Group, FakeCoins(), NewAddress(), Money.Coins(0.7m), false,
					f.Group.GetMultiSig(2, true).Address, Money.Satoshis(20000), new[] { 100 });
				var estimate = SegWitMultiSigSpend.EstimateVsize(f.Group, bundle.Inputs, bundle.Levels[1].Psbt.GetGlobalTransaction());
				bundle = SignAll(f, bundle, 100);
				var tx = SegWitMultiSigSpend.Finalize(f.Group, bundle, 100);
				Assert.Equal(Money.Satoshis(40000), Money.Coins(1.0m) - tx.Outputs.Select(o => o.Value).Sum());
				Assert.InRange(estimate - tx.GetVirtualSize(), 0, 3 * k); // 73-byte signatures estimated, 71-72 made

				var owner = SegWitMultiSigSpend.OwnerSpend(f.Group, FakeCoins(), NewAddress(), Money.Coins(0.7m), false,
					f.Group.GetMultiSig(2, true).Address, Money.Satoshis(20000), f.Owner.Receiving, f.Owner.Change);
				var ownerEstimate = SegWitMultiSigSpend.EstimateVsize(f.Group, bundle.Inputs, owner, true);
				Assert.InRange(ownerEstimate - owner.GetVirtualSize(), 0, 3);
				_output.WriteLine($"{k}-of-{n}: members vsize {tx.GetVirtualSize()}, owner alone {owner.GetVirtualSize()} (3 inputs, 2 outputs)");
			}
		}

		[Fact]
		public void TheOwnerDoesNotSignWithTheMembers()
		{
			var f = NewGroup(2, 3);
			var bundle = SegWitMultiSigSpend.Build(f.Group, FakeCoins(), NewAddress(), Money.Coins(0.7m), false,
				f.Group.GetMultiSig(2, true).Address, Money.Satoshis(20000), new[] { 50 });
			var e = Assert.Throws<ArgumentException>(() => SegWitMultiSigSpend.Sign(f.Group, bundle, f.Owner.Receiving, f.Owner.Change, -1));
			Assert.Contains("spends alone", e.Message);
			// an owner's signature slipped into a members' payment is refused by Check
			SegWitMultiSigSpend.SignWitnessV0(bundle.Levels[0].Psbt, 0, f.Owner.Receiving.Derive(0).PrivateKey);
			Assert.Throws<ArgumentException>(() => SegWitMultiSigSpend.Check(f.Group, bundle));
			// a member can not spend as the owner
			var member = f.Members[0];
			Assert.Throws<ArgumentException>(() => SegWitMultiSigSpend.OwnerSpend(f.Group, FakeCoins(), NewAddress(), Money.Coins(0.7m), false,
				f.Group.GetMultiSig(2, true).Address, Money.Satoshis(20000), member.Receiving, member.Change));
			// k-1 members are not enough
			var partial = SegWitMultiSigSpend.Build(f.Group, FakeCoins(), NewAddress(), Money.Coins(0.7m), false,
				f.Group.GetMultiSig(2, true).Address, Money.Satoshis(20000), new[] { 50 });
			SegWitMultiSigSpend.Sign(f.Group, partial, f.Members[1].Receiving, f.Members[1].Change, -1);
			Assert.Throws<ArgumentException>(() => SegWitMultiSigSpend.Finalize(f.Group, partial, 0));
		}

		// ------------------------------------------------------------------ on a RegTest node started from scratch

		private static Funded Fund(RPCClient rpc, int k, int n)
		{
			var f = NewGroup(k, n);
			foreach (var (seq, isChange, btc) in new[] { (0, false, 0.5m), (3, false, 0.3m), (1, true, 0.2m) })
			{
				var address = f.Group.GetMultiSig(seq, isChange).Address;
				var txid = rpc.SendToAddress(address, Money.Coins(btc));
				var tx = rpc.GetRawTransaction(txid);
				var vout = tx.Outputs.AsIndexedOutputs().First(o => o.TxOut.ScriptPubKey == address.ScriptPubKey);
				f.Coins.Add(new SegWitMultiSigUtxo(new OutPoint(txid, vout.N), vout.TxOut.Value, seq, isChange));
			}
			rpc.Generate(1);
			return f;
		}

		[Fact]
		public void MembersAndOwnerSpendOnANode()
		{
			using (var nodeBuilder = NodeBuilder.Create(NodeDownloadData.Bitcoin.v25_0, Network.RegTest))
			{
				var rpc = nodeBuilder.CreateNode().CreateRPCClient();
				nodeBuilder.StartAll();
				rpc.Generate(nodeBuilder.Network.Consensus.CoinbaseMaturity + 1);

				// k of the members, with fee levels
				foreach (var (k, n, chosen) in new[] { (1, 2, 0), (2, 3, 50), (3, 5, 100), (5, 10, 10), (16, 16, 50) })
				{
					var f = Fund(rpc, k, n);
					var dest = rpc.GetNewAddress();
					var baseFee = Money.Satoshis(20000);
					var bundle = SegWitMultiSigSpend.Build(f.Group, f.Coins, dest, Money.Coins(0.7m), false,
						f.Group.GetMultiSig(2, true).Address, baseFee, new[] { chosen == 0 ? 50 : chosen });
					bundle = SignAll(f, bundle, chosen);
					var tx = SegWitMultiSigSpend.Finalize(f.Group, bundle, chosen);
					rpc.SendRawTransaction(tx);
					var entry = rpc.GetMempoolEntry(tx.GetHash());
					Assert.Equal(SegWitMultiSigSpend.LevelFee(baseFee, chosen), entry.BaseFee);
					rpc.Generate(1);
					Assert.Equal(Money.Coins(0.7m), rpc.GetReceivedByAddress(dest, 1));
					_output.WriteLine($"members {k}-of-{n}: +{chosen} % chosen, vsize {entry.VirtualSizeBytes}, confirmed");
				}

				// the owner alone, and his payment's change is a coin of the group the members can spend
				{
					var f = Fund(rpc, 2, 3);
					var dest = rpc.GetNewAddress();
					var change = f.Group.GetMultiSig(2, true).Address;
					var tx = SegWitMultiSigSpend.OwnerSpend(f.Group, f.Coins, dest, Money.Coins(0.7m), false, change,
						Money.Satoshis(20000), f.Owner.Receiving, f.Owner.Change);
					rpc.SendRawTransaction(tx);
					var entry = rpc.GetMempoolEntry(tx.GetHash());
					rpc.Generate(1);
					Assert.Equal(Money.Coins(0.7m), rpc.GetReceivedByAddress(dest, 1));
					_output.WriteLine($"owner alone (3 inputs): vsize {entry.VirtualSizeBytes}, confirmed");

					var changeCoin = tx.Outputs.AsIndexedOutputs().First(o => o.TxOut.ScriptPubKey == change.ScriptPubKey);
					var coins = new List<SegWitMultiSigUtxo> { new SegWitMultiSigUtxo(new OutPoint(tx.GetHash(), changeCoin.N), changeCoin.TxOut.Value, 2, true) };
					var dest2 = rpc.GetNewAddress();
					var bundle = SegWitMultiSigSpend.Build(f.Group, coins, dest2, null, true, null, Money.Satoshis(10000), new[] { 50 });
					bundle = SignAll(f, bundle, 50);
					rpc.SendRawTransaction(SegWitMultiSigSpend.Finalize(f.Group, bundle, 50));
					rpc.Generate(1);
					Assert.Equal(changeCoin.TxOut.Value - Money.Satoshis(15000), rpc.GetReceivedByAddress(dest2, 1));
					_output.WriteLine("members spent the change of the owner's payment, sending everything: confirmed");
				}

				// replace-by-fee with the pre-signed bump of the members
				{
					var f = Fund(rpc, 2, 3);
					var bundle = SegWitMultiSigSpend.Build(f.Group, f.Coins, rpc.GetNewAddress(), Money.Coins(0.7m), false,
						f.Group.GetMultiSig(2, true).Address, Money.Satoshis(20000), new[] { 50 });
					bundle = SignAll(f, bundle, 0);
					var low = SegWitMultiSigSpend.Finalize(f.Group, bundle, 0);
					var high = SegWitMultiSigSpend.Finalize(f.Group, bundle, 50);
					rpc.SendRawTransaction(low);
					rpc.SendRawTransaction(high);
					var mempool = rpc.GetRawMempool();
					Assert.Contains(high.GetHash(), mempool);
					Assert.DoesNotContain(low.GetHash(), mempool);
					rpc.Generate(1);
					_output.WriteLine("members 2-of-3: the +50 % level replaced the calculated one (RBF)");
				}

				// Bitcoin Core derives the same addresses from the miniscript descriptors
				{
					var f = NewGroup(3, 5);
					foreach (var isChange in new[] { false, true })
					{
						var derived = rpc.SendCommand("deriveaddresses", f.Group.GetDescriptor(isChange), new[] { 0, 4 }).Result
							.Select(a => a.ToString()).ToList();
						for (int seq = 0; seq <= 4; seq++)
							Assert.Equal(f.Group.GetMultiSig(seq, isChange).Address.ToString(), derived[seq]);
					}
					_output.WriteLine("3-of-5 + owner: Bitcoin Core derives the group addresses from both or_d descriptors");
				}
			}
		}
	}
}
