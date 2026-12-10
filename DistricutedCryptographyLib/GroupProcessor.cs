using System;
using System.Collections.Generic;
using System.Linq;
using System.Text;
using System.Threading.Tasks;

namespace DistricutedCryptographyLib
{
	public class GroupProcessor
	{
		// Holds the last GroupSDT ingested from GeneXus so it can be handed back via ToSDT().
		private GroupSDT _group = new GroupSDT();

		// Receives a GroupSDT from GeneXus and stores an independent deep copy inside the library.
		// Returns false when the incoming group is null.
		public bool FromSDT(GroupSDT group)
		{
			if (group == null)
			{
				return false;
			}

			_group = Clone(group);
			return true;
		}

		// Returns an independent deep copy of the GroupSDT currently held by the library back to GeneXus.
		public GroupSDT ToSDT()
		{
			return Clone(_group);
		}

		// ---------------------------------------------------------------------
		// "Multi Signature" (the former "Legacy Multisignature") — SegWit native P2WSH N-of-M, driven by the held group.
		// Thin wrappers over LegacyMultiSig so GeneXus only deals with primitive params/returns
		// (all complex crypto stays in the library). Call FromSDT() first to load the group.
		// ---------------------------------------------------------------------

		// Build the N-of-M SegWit address for the loaded group at the given HD sequence on the
		// receiving chain (isChange=false) or the change chain (isChange=true).
		public string CreateLegacyAddress(int sequence, bool isChange, string networkType)
		{
			return LegacyMultiSig.CreateAddress(_group, sequence, isChange, networkType);
		}

		// The ranged output descriptor, sh(wsh(sortedmulti(k, xpub/*, ...))), of the receiving or the change
		// chain of the loaded group: other wallets derive the same addresses from it.
		public string GetLegacyDescriptor(bool isChange, string networkType)
		{
			return LegacyMultiSig.GetDescriptor(_group, isChange, networkType);
		}

		// Payments with pre-signed fee levels (2026-10-15), the same contract as DelegatedProcessor.
		// Build the unsigned bundle: one PSBT for the calculated fee and one per percentage above it
		// (percentages = "10,30,100": multiples of 10 up to 100, at most 3).
		// utxosJson: [{TxId, Vout, AmountBtc, Sequence, IsChange, Address}] (coins of several addresses allowed).
		public string BuildLegacySpend(string utxosJson, string sendTo, string amountBtc, string changeAddr,
			string feeBtc, string percentages, bool sendAll, string networkType)
		{
			return LegacyMultiSig.BuildSpend(_group, utxosJson, sendTo, amountBtc, changeAddr, feeBtc, percentages, sendAll, networkType);
		}

		// Sign the bundle with one member's chain-level extended private keys (receiving and change).
		// finalPercent < 0: sign every level; finalPercent >= 0 (last signer): sign only that level and finalize it.
		public string SignLegacySpend(string bundleJson, string receivingExtPrivKey, string changeExtPrivKey,
			int finalPercent, string networkType)
		{
			return LegacyMultiSig.SignSpend(_group, bundleJson, receivingExtPrivKey, changeExtPrivKey, finalPercent, networkType);
		}

		// Same as SignLegacySpend for a member whose keys live on Ruby: the library gets only his two chain-level
		// extended public keys and Ruby signs each fee level after the user checks it on its screen.
		public string SignLegacySpendWithRuby(string bundleJson, string device, string receivingExtPubKey,
			string changeExtPubKey, int finalPercent, string networkType)
		{
			return LegacyMultiSig.SignSpendWithRuby(_group, bundleJson, device, receivingExtPubKey, changeExtPubKey, finalPercent, networkType);
		}

		// The same with the transactions that created the coins (prevTxsJson = ["hex", ...], 2026-12-09): with them Ruby
		// checks the amount of every coin (else, with several coins, "Fee may be higher than shown" on Ruby).
		public string SignLegacySpendWithRubyTx(string bundleJson, string device, string receivingExtPubKey,
			string changeExtPubKey, int finalPercent, string networkType, string prevTxsJson)
		{
			return LegacyMultiSig.SignSpendWithRuby(_group, bundleJson, device, receivingExtPubKey, changeExtPubKey, finalPercent, networkType, prevTxsJson);
		}

		// The same as SignLegacySpendWithRuby for a member whose keys live on an official Jade (2026-11-26): one
		// confirmation per fee level (the official firmware has no fee options).
		public string SignLegacySpendWithJade(string bundleJson, string device, string receivingExtPubKey,
			string changeExtPubKey, int finalPercent, string networkType)
		{
			return LegacyMultiSig.SignSpendWithJade(_group, bundleJson, device, receivingExtPubKey, changeExtPubKey, finalPercent, networkType);
		}

		// The same as SignLegacySpendWithRuby for a member whose keys live on a Trezor (2026-11-25): prevTxsJson =
		// ["hex", ...] the transactions that created the coins of the payment (the Trezor checks their amounts).
		public string SignLegacySpendWithTrezor(string bundleJson, string device, string receivingExtPubKey,
			string changeExtPubKey, int finalPercent, string networkType, string prevTxsJson)
		{
			return LegacyMultiSig.SignSpendWithTrezor(_group, bundleJson, device, receivingExtPubKey, changeExtPubKey, finalPercent, networkType, prevTxsJson);
		}

		// Finalize one level of a bundle that already has the required signatures.
		public string FinalizeLegacySpend(string bundleJson, int percent, string networkType)
		{
			return LegacyMultiSig.FinalizeSpend(_group, bundleJson, percent, networkType);
		}

		// What the bundle really pays (destination, amount, change, fee of each level), who signed and
		// whether the next signature is the last one. The two extended public keys (optional) say whether
		// that member already signed.
		public string DescribeLegacySpend(string bundleJson, string myReceivingExtPubKey, string myChangeExtPubKey,
			string networkType)
		{
			return LegacyMultiSig.DescribeSpend(_group, bundleJson, myReceivingExtPubKey, myChangeExtPubKey, networkType);
		}

		private static GroupSDT Clone(GroupSDT source)
		{
			if (source == null)
			{
				return new GroupSDT();
			}

			var copy = new GroupSDT
			{
				GroupId = source.GroupId,
				GroupType = source.GroupType,
				GroupName = source.GroupName,
				AmIGroupOwner = source.AmIGroupOwner,
				IsActive = source.IsActive,
				MinimumShares = source.MinimumShares,
				EncPassword = source.EncPassword,
				ClearTextShare = source.ClearTextShare,
				EncryptedTextShare = source.EncryptedTextShare,
				NumOfSharesReached = source.NumOfSharesReached,
				ExtPubKeyMultiSigReceiving = source.ExtPubKeyMultiSigReceiving,
				ExtPubKeyMultiSigChange = source.ExtPubKeyMultiSigChange,
				ExtPubKeyMultiSigAccount = source.ExtPubKeyMultiSigAccount,
				SubGroupType = source.SubGroupType,
				BountyGroupId = source.BountyGroupId,
				DataGroupId = source.DataGroupId,
				ExtPubKeyTimeBountyReceiving = source.ExtPubKeyTimeBountyReceiving,
				OtherGroup = Clone(source.OtherGroup)
			};

			if (source.TimeConstrain != null)
			{
				foreach (var item in source.TimeConstrain)
				{
					copy.TimeConstrain.Add(Clone(item));
				}
			}

			if (source.Contact != null)
			{
				foreach (var item in source.Contact)
				{
					copy.Contact.Add(Clone(item));
				}
			}

			return copy;
		}

		private static OtherGroup Clone(OtherGroup source)
		{
			if (source == null)
			{
				return new OtherGroup();
			}

			return new OtherGroup
			{
				ReferenceGroupId = source.ReferenceGroupId,
				InvitationDeclined = source.InvitationDeclined,
				EncPassword = source.EncPassword,
				ReferenceUserName = source.ReferenceUserName,
				Signature = source.Signature,
				ExtPubKeyMultiSigReceiving = source.ExtPubKeyMultiSigReceiving,
				ExtPubKeyMultiSigChange = source.ExtPubKeyMultiSigChange,
				ExtPubKeyMultiSigAccount = source.ExtPubKeyMultiSigAccount,
				ExtPubKeyTimeBountyReceiving = source.ExtPubKeyTimeBountyReceiving
			};
		}

		private static TimeConstrainItem Clone(TimeConstrainItem source)
		{
			return new TimeConstrainItem
			{
				Sequence = source.Sequence,
				Address = source.Address,
				Date = source.Date,
				EncryptedSecret = source.EncryptedSecret,
				EncryptedKey = source.EncryptedKey
			};
		}

		private static ContactItem Clone(ContactItem source)
		{
			var copy = new ContactItem
			{
				ContactId = source.ContactId,
				NumShares = source.NumShares,
				ContactPrivateName = source.ContactPrivateName,
				ContactUserName = source.ContactUserName,
				ContactUserPubKey = source.ContactUserPubKey,
				ContactEncryptedKey = source.ContactEncryptedKey,
				ContactEncryptedText = source.ContactEncryptedText,
				ContactInvitationSent = source.ContactInvitationSent,
				ContactInvitationAccepted = source.ContactInvitationAccepted,
				ContactInvitationDeclined = source.ContactInvitationDeclined,
				ContactInviSent = source.ContactInviSent,
				ContactInvRec = source.ContactInvRec,
				ContactGroupId = source.ContactGroupId,
				ContactGroupEncPassword = source.ContactGroupEncPassword,
				ClearTextShare = source.ClearTextShare,
				NumOfSharesReached = source.NumOfSharesReached,
				ExtPubKeyMultiSigReceiving = source.ExtPubKeyMultiSigReceiving,
				ExtPubKeyMultiSigChange = source.ExtPubKeyMultiSigChange,
				ExtPubKeyMultiSigAccount = source.ExtPubKeyMultiSigAccount,
				ExtPubKeyTimeBountyReceiving = source.ExtPubKeyTimeBountyReceiving
			};

			if (source.MuSigSignatures != null)
			{
				foreach (var item in source.MuSigSignatures)
				{
					copy.MuSigSignatures.Add(new MuSigSignaturesItem { Signature = item.Signature });
				}
			}

			return copy;
		}
	}
}
