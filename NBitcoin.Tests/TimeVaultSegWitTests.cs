using System;
using System.Collections.Generic;
using System.Linq;
using NBitcoin.RPC;
using Xunit;
using Xunit.Abstractions;

namespace NBitcoin.Tests
{
	/// <summary>
	/// TimeVaultSegWit (2026-12-09): one address of the P2WSH "Time Encrypted Vault" (docs/segwit-default.md phase C).
	/// The owner spends alone at any time; after the date one member spends by revealing the KEY. The last test starts a
	/// RegTest Bitcoin Core from scratch.
	/// </summary>
	[Trait("UnitTest", "UnitTest")]
	public class TimeVaultSegWitTests
	{
		private readonly ITestOutputHelper _output;
		public TimeVaultSegWitTests(ITestOutputHelper output) { _output = output; }

		private static readonly Network Net = Network.RegTest;

		private sealed class Vault
		{
			public Key Owner = new Key();
			public List<Key> Members;
			public byte[] Secret = RandomUtils.GetBytes(32);
			public TimeVaultSegWit Address;
			public Vault(int members, uint unixTime)
			{
				Members = Enumerable.Range(0, members).Select(_ => new Key()).ToList();
				Address = TimeVaultSegWit.FromSecret(Owner.PubKey, Members.Select(m => m.PubKey), unixTime, Secret, Net);
			}
		}

		private static uint Now => (uint)DateTimeOffset.UtcNow.ToUnixTimeSeconds();
		private static OutPoint RandomOutPoint() => new OutPoint(new uint256(RandomUtils.GetBytes(32)), 0);
		private static BitcoinAddress NewAddress() => new Key().PubKey.GetAddress(ScriptPubKeyType.Segwit, Net);

		[Fact]
		public void ScriptAndAddress()
		{
			var v = new Vault(3, Now - 3600);
			Assert.StartsWith("bcrt1q", v.Address.Address.ToString());
			Assert.Equal(64, v.Address.Address.ToString().Length);
			// the order of the members does not change the address
			var reversed = TimeVaultSegWit.FromSecret(v.Owner.PubKey, v.Members.Select(m => m.PubKey).Reverse(), v.Address.UnixTime, v.Secret, Net);
			Assert.Equal(v.Address.Address, reversed.Address);
			// another KEY, date or owner is another address
			Assert.NotEqual(v.Address.Address, TimeVaultSegWit.FromSecret(v.Owner.PubKey, v.Members.Select(m => m.PubKey), v.Address.UnixTime, RandomUtils.GetBytes(32), Net).Address);
			Assert.NotEqual(v.Address.Address, TimeVaultSegWit.FromSecret(v.Owner.PubKey, v.Members.Select(m => m.PubKey), v.Address.UnixTime + 1, v.Secret, Net).Address);
			Assert.True(v.Address.IsSecret(v.Secret));
			Assert.False(v.Address.IsSecret(RandomUtils.GetBytes(32)));
			Assert.StartsWith("wsh(or_d(pk(", v.Address.GetDescriptor());
			Assert.Throws<ArgumentException>(() => new Vault(17, Now));
			Assert.Throws<ArgumentException>(() => TimeVaultSegWit.FromSecret(v.Owner.PubKey, new[] { v.Owner.PubKey }, Now, v.Secret, Net));
			Assert.Throws<ArgumentException>(() => TimeVaultSegWit.FromSecret(v.Owner.PubKey, v.Members.Select(m => m.PubKey), 1000, v.Secret, Net));
		}

		[Fact]
		public void OwnerAndMemberSignOfflineAndTheEstimateIsAnUpperBound()
		{
			foreach (var n in new[] { 1, 2, 5, 16 })
			{
				var v = new Vault(n, Now - 3600);
				var coins = Enumerable.Range(0, 2).Select(_ => new TimeVaultSegWitInput { Outpoint = RandomOutPoint(), Amount = Money.Coins(0.5m), Vault = v.Address }).ToList();
				var dest = NewAddress();
				var fee = Money.Satoshis(5000);

				var estimateOwner = TimeVaultSegWitSpend.Build(coins, dest, fee, true, true).GetVirtualSize();
				foreach (var c in coins) c.Key = v.Owner;
				var owner = TimeVaultSegWitSpend.Build(coins, dest, fee, true, false);
				Assert.InRange(estimateOwner - owner.GetVirtualSize(), 0, 2);
				Assert.Equal(2, owner.Inputs[0].WitScript.PushCount);

				foreach (var c in coins) { c.Key = null; c.Secret = null; }
				var estimateMember = TimeVaultSegWitSpend.Build(coins, dest, fee, false, true).GetVirtualSize();
				foreach (var c in coins) { c.Key = v.Members[n - 1]; c.Secret = v.Secret; }
				var member = TimeVaultSegWitSpend.Build(coins, dest, fee, false, false);
				Assert.InRange(estimateMember - member.GetVirtualSize(), 0, 2);
				Assert.Equal(5, member.Inputs[0].WitScript.PushCount);
				Assert.Equal(v.Secret, member.Inputs[0].WitScript[2]);   // the KEY, read back by getSecretFromOneAddress
				Assert.Equal(v.Address.UnixTime, (uint)member.LockTime.Value);
				_output.WriteLine($"{n} members, 2 inputs: owner {owner.GetVirtualSize()} vB, member {member.GetVirtualSize()} vB");

				// a wrong KEY, a member as owner, the owner as member: refused
				foreach (var c in coins) c.Secret = RandomUtils.GetBytes(32);
				Assert.Throws<ArgumentException>(() => TimeVaultSegWitSpend.Build(coins, dest, fee, false, false));
				foreach (var c in coins) c.Secret = v.Secret;
				Assert.Throws<ArgumentException>(() => TimeVaultSegWitSpend.Build(coins, dest, fee, true, false));
				foreach (var c in coins) c.Key = v.Owner;
				Assert.Throws<ArgumentException>(() => TimeVaultSegWitSpend.Build(coins, dest, fee, false, false));
			}
		}

		private static TimeVaultSegWitInput Fund(RPCClient rpc, Vault v, decimal btc)
		{
			var txid = rpc.SendToAddress(v.Address.Address, Money.Coins(btc));
			var tx = rpc.GetRawTransaction(txid);
			var vout = tx.Outputs.AsIndexedOutputs().First(o => o.TxOut.ScriptPubKey == v.Address.Address.ScriptPubKey);
			return new TimeVaultSegWitInput { Outpoint = new OutPoint(txid, vout.N), Amount = vout.TxOut.Value, Vault = v.Address };
		}

		[Fact]
		public void OwnerAndMemberSpendOnANode()
		{
			using (var nodeBuilder = NodeBuilder.Create(NodeDownloadData.Bitcoin.v25_0, Network.RegTest))
			{
				var rpc = nodeBuilder.CreateNode().CreateRPCClient();
				nodeBuilder.StartAll();
				rpc.Generate(nodeBuilder.Network.Consensus.CoinbaseMaturity + 1);
				var tip = rpc.GetBlockHeader(rpc.GetBestBlockHash());
				var mtp = (uint)tip.BlockTime.ToUnixTimeSeconds();
				var fee = Money.Satoshis(5000);

				// the owner, before the date: two coins of two addresses of the vault
				{
					var v1 = new Vault(3, mtp + 30 * 86400);
					var v2 = new Vault(3, mtp + 60 * 86400);
					v2.Owner = v1.Owner;
					v2.Members = v1.Members;
					v2.Address = TimeVaultSegWit.FromSecret(v1.Owner.PubKey, v1.Members.Select(m => m.PubKey), mtp + 60 * 86400, v2.Secret, Net);
					var coins = new List<TimeVaultSegWitInput> { Fund(rpc, v1, 0.4m), Fund(rpc, v2, 0.6m) };
					rpc.Generate(1);
					foreach (var c in coins) c.Key = v1.Owner;
					var dest = rpc.GetNewAddress();
					var tx = TimeVaultSegWitSpend.Build(coins, dest, fee, true, false);
					rpc.SendRawTransaction(tx);
					rpc.Generate(1);
					Assert.Equal(Money.Coins(1.0m) - fee, rpc.GetReceivedByAddress(dest, 1));
					_output.WriteLine($"owner, 2 inputs, before the date: vsize {tx.GetVirtualSize()}, confirmed");
				}

				// a member, BEFORE the date: the node refuses it (non-final)
				var future = new Vault(2, mtp + 30 * 86400);
				var early = Fund(rpc, future, 0.3m);
				rpc.Generate(1);
				early.Key = future.Members[0];
				early.Secret = future.Secret;
				var earlyTx = TimeVaultSegWitSpend.Build(new[] { early }, rpc.GetNewAddress(), fee, false, false);
				Assert.Throws<RPCException>(() => rpc.SendRawTransaction(earlyTx));
				_output.WriteLine("member before the date: refused by the node (non-final)");

				// a member, AFTER the date: accepted, and the KEY is in the witness on chain
				{
					var v = new Vault(3, mtp - 3600);
					var coin = Fund(rpc, v, 0.5m);
					rpc.Generate(1);
					coin.Key = v.Members[1];
					coin.Secret = v.Secret;
					var dest = rpc.GetNewAddress();
					var tx = TimeVaultSegWitSpend.Build(new[] { coin }, dest, fee, false, false);
					rpc.SendRawTransaction(tx);
					var block = rpc.Generate(1)[0];
					Assert.Equal(Money.Coins(0.5m) - fee, rpc.GetReceivedByAddress(dest, 1));
					var onChain = rpc.GetRawTransaction(tx.GetHash(), block);
					Assert.Equal(v.Secret, onChain.Inputs[0].WitScript[2]);
					_output.WriteLine($"member after the date: vsize {tx.GetVirtualSize()}, confirmed, KEY read back from the witness");
				}

				// Bitcoin Core derives the same address from the miniscript descriptor
				{
					var v = new Vault(4, mtp + 86400);
					var derived = rpc.SendCommand("deriveaddresses", v.Address.GetDescriptor()).Result.Select(a => a.ToString()).ToList();
					Assert.Equal(v.Address.Address.ToString(), derived[0]);
					_output.WriteLine("Bitcoin Core derives the vault address from its or_d descriptor");
				}
			}
		}
	}
}
