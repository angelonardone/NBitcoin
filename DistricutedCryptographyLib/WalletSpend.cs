using System.Globalization;
using System.Text;
using System.Text.Json;
using System.Text.Json.Serialization;
using NBitcoin;
using NBitcoin.DataEncoders;

namespace DistricutedCryptographyLib
{
	/// <summary>
	/// External Object that builds the payments of a personal (single-signature) wallet (2026-11-23, roadmap §13).
	///
	/// GeneXus used to build them with `csharp` lines inside Wallet.buildTransaction (and Ruby had its own copy in
	/// RubyProcessor.SignTransaction). Here one builder makes an unsigned transaction (a "plan") that is signed with the
	/// wallet keys (SignWithKeys) or on Ruby (SignWithRuby), so both sign exactly the same thing.
	///
	/// Every transaction: version 2, every input with nSequence 0xFFFFFFFD (opt-in replace-by-fee, BIP125; it also
	/// disables BIP68 relative lock times) and nLockTime = the tip height given by the caller (anti fee sniping, as
	/// Bitcoin Core). Every coin given is spent (the caller already chose them: Wallet.selectCoinsToSend / Coin Control).
	///
	/// Texts, numbers and booleans in, JSON out; {"success": false, "error": "..."} on failure. Amounts are BTC with up
	/// to 8 decimals, sent as JSON numbers or strings.
	/// </summary>
	public class WalletSpend
	{
		// BIP125: nSequence below 0xFFFFFFFE signals replaceability; 0xFFFFFFFD keeps nLockTime active.
		internal const uint RbfSequence = 0xFFFFFFFD;

		// Bitcoin Core relays at most 83 bytes of OP_RETURN script by default before v30 (80 bytes of data). We keep
		// that limit so every node relays our transactions.
		public const int MaxOpReturnBytes = 80;

		// BIP125 rule 4: the replacement pays for its own size at the incremental relay fee (1 sat/vB in Bitcoin Core).
		private const decimal IncrementalRelaySatVb = 1m;

		private static readonly JsonSerializerOptions JsonIn = new JsonSerializerOptions
		{
			PropertyNameCaseInsensitive = true,
			NumberHandling = JsonNumberHandling.AllowReadingFromString
		};

		// ------------------------------------------------------------------ JSON shapes

		/// <summary>A coin to spend: the transaction that created it and its output. Chain / Index: its BIP32 path under
		/// the wallet account (0 receiving, 1 change), needed only by Ruby; -1 when unknown (brain / WIF wallets).</summary>
		public sealed class InputDto
		{
			public string TxHex { get; set; } = "";
			public int Vout { get; set; }
			public int Chain { get; set; } = -1;
			public int Index { get; set; } = -1;
		}

		public sealed class RecipientDto
		{
			public string Address { get; set; } = "";
			public decimal AmountBtc { get; set; }
		}

		/// <summary>A new payment.</summary>
		public sealed class PlanRequest
		{
			public string Network { get; set; } = "";
			public List<InputDto> Inputs { get; set; } = new();
			public List<RecipientDto> Recipients { get; set; } = new();
			/// <summary>One recipient only: it receives everything minus the fee, there is no change.</summary>
			public bool SendAll { get; set; }
			/// <summary>An OP_RETURN output: a UTF-8 text, or (when OpReturnHex is given) raw bytes. At most 80 bytes.</summary>
			public string OpReturnText { get; set; } = "";
			public string OpReturnHex { get; set; } = "";
			public string ChangeAddress { get; set; } = "";
			public int ChangeChain { get; set; } = -1;
			public int ChangeIndex { get; set; } = -1;
			/// <summary>The fee: an absolute amount (FeeBtc &gt; 0) or a rate (FeeRateSatVb &gt; 0).</summary>
			public decimal FeeBtc { get; set; }
			public decimal FeeRateSatVb { get; set; }
			/// <summary>The tip height (anti fee sniping); 0 = no lock time.</summary>
			public long LockTime { get; set; }
		}

		/// <summary>Replace a payment that is not in a block yet (BIP125): a higher fee, or cancel it.</summary>
		public sealed class ReplaceRequest
		{
			public string Network { get; set; } = "";
			/// <summary>The payment to replace (signed, as broadcast).</summary>
			public string OriginalTxHex { get; set; } = "";
			/// <summary>The coins it spends (every input of the original).</summary>
			public List<InputDto> Inputs { get; set; } = new();
			/// <summary>Its outputs that are change of this wallet (indexes); the others are kept as they are.</summary>
			public List<int> ChangeOutputs { get; set; } = new();
			/// <summary>Other coins of the wallet that may be added when the change does not cover the new fee.</summary>
			public List<InputDto> ExtraInputs { get; set; } = new();
			/// <summary>Where a new change goes when the original had none (or for the Ruby path of the change).</summary>
			public string ChangeAddress { get; set; } = "";
			public int ChangeChain { get; set; } = -1;
			public int ChangeIndex { get; set; } = -1;
			/// <summary>The new fee rate wanted; the result never pays less than BIP125 asks.</summary>
			public decimal FeeRateSatVb { get; set; }
			/// <summary>Cancel: every coin goes back to CancelAddress (an address of this wallet).</summary>
			public bool Cancel { get; set; }
			public string CancelAddress { get; set; } = "";
			public int CancelChain { get; set; } = -1;
			public int CancelIndex { get; set; } = -1;
			/// <summary>When the change and the extra coins are not enough, the only payment may pay less (a payment
			/// that sent everything).</summary>
			public bool AllowDecreasePayment { get; set; }
			public long LockTime { get; set; }
		}

		/// <summary>The unsigned transaction and everything needed to sign and record it.</summary>
		public sealed class Plan
		{
			public string Network { get; set; } = "";
			public string TxHex { get; set; } = "";
			public List<InputDto> Inputs { get; set; } = new();
			/// <summary>Index of the change output, -1 when there is none.</summary>
			public int ChangeOutput { get; set; } = -1;
			public int ChangeChain { get; set; } = -1;
			public int ChangeIndex { get; set; } = -1;
			public decimal FeeBtc { get; set; }
			public string ReplacesTxId { get; set; } = "";
		}

		private sealed class Built
		{
			public Transaction Tx = null!;
			public List<Coin> Coins = new();
			public List<InputDto> Inputs = new();
			public int ChangeOutput = -1;
			public int ChangeChain = -1;
			public int ChangeIndex = -1;
			public Money Fee = Money.Zero;
			public int EstimatedVsize;
		}

		// ------------------------------------------------------------------ public API (External Object methods)

		/// <summary>
		/// A new payment, unsigned. requestJson: PlanRequest. Returns {"success", "error", "plan" (JSON text, give it
		/// back to SignWithKeys / SignWithRuby), "virtualSize" (estimated, the signatures at their largest), "feeBtc",
		/// "feeRateSatVb", "changeOutput", "outputs": [{"n", "address", "amountBtc", "kind": payment|change|opreturn,
		/// "text"}]}.
		/// </summary>
		public string PlanPayment(string requestJson)
		{
			try
			{
				var req = JsonSerializer.Deserialize<PlanRequest>(requestJson ?? "", JsonIn) ?? throw new FormatException("Empty request");
				var net = ToNetwork(req.Network);
				var built = BuildPayment(req, net);
				return PlanResult(built, req.Network, "", net);
			}
			catch (Exception e)
			{
				return Err(e.Message);
			}
		}

		/// <summary>
		/// The same payment with a higher fee, or cancelled (BIP125). requestJson: ReplaceRequest. Returns what
		/// PlanPayment returns plus "replacesTxId", "originalFeeBtc", "originalFeeRateSatVb", "minimumFeeBtc" (what
		/// BIP125 asks at the new size), "addedInputs" (coins of ExtraInputs that were added: their keys are needed too)
		/// and "decreasedPaymentBtc".
		/// </summary>
		public string PlanReplacement(string requestJson)
		{
			try
			{
				var req = JsonSerializer.Deserialize<ReplaceRequest>(requestJson ?? "", JsonIn) ?? throw new FormatException("Empty request");
				var net = ToNetwork(req.Network);
				var r = BuildReplacement(req, net);
				var json = PlanResult(r.Built, req.Network, r.OriginalTxId, net);
				// add the replacement details to the same object
				var node = System.Text.Json.Nodes.JsonNode.Parse(json)!.AsObject();
				node["replacesTxId"] = r.OriginalTxId;
				node["originalFeeBtc"] = r.OriginalFee.ToDecimal(MoneyUnit.BTC);
				node["originalFeeRateSatVb"] = r.OriginalFeeRate;
				node["minimumFeeBtc"] = r.MinimumFee.ToDecimal(MoneyUnit.BTC);
				node["addedInputs"] = JsonSerializer.SerializeToNode(r.AddedInputs.Select(i => new { i.TxId, i.Vout }).ToList());
				node["decreasedPaymentBtc"] = r.DecreasedPayment.ToDecimal(MoneyUnit.BTC);
				return node.ToJsonString();
			}
			catch (Exception e)
			{
				return Err(e.Message);
			}
		}

		/// <summary>
		/// Signs a plan with the wallet keys. keysJson: ["hex private key", ...] in any order (each key signs the inputs
		/// that are its own). Returns {"success", "error", "hexTransaction", "txId", "virtualSize", "feeBtc",
		/// "feeRateSatVb"}. The transaction is checked (scripts, fee, standard policy) before it is returned.
		/// </summary>
		public string SignWithKeys(string planJson, string keysJson)
		{
			var keys = new List<Key>();
			try
			{
				var plan = ReadPlan(planJson, out var net, out var tx, out var coins);
				var hexKeys = JsonSerializer.Deserialize<List<string>>(keysJson ?? "[]", JsonIn) ?? new List<string>();
				foreach (var h in hexKeys)
				{
					if (string.IsNullOrWhiteSpace(h))
						continue;
					keys.Add(new Key(Encoders.Hex.DecodeData(h.Trim())));
				}
				if (keys.Count == 0)
					throw new InvalidOperationException("No keys to sign the payment");

				var builder = net.CreateTransactionBuilder();
				builder.AddCoins(coins);
				builder.AddKeys(keys.ToArray());
				// BIP49 coins (P2SH-P2WPKH): the redeem script of each key
				builder.AddKnownRedeems(keys.Select(k => k.PubKey.WitHash.ScriptPubKey).ToArray());
				var signed = builder.SignTransaction(tx);
				return Finish(builder, plan, tx, signed, coins, net);
			}
			catch (Exception e)
			{
				return Err(e.Message);
			}
			finally
			{
				foreach (var k in keys)
					k.Dispose();
			}
		}

		/// <summary>
		/// Signs a plan on Ruby (BIP86 wallets): Ruby shows the payments, the fee and the change and the user confirms
		/// there. Returns what SignWithKeys returns.
		/// </summary>
		public string SignWithRuby(string device, string planJson) => SignWithRuby(device, planJson, "BIP86");

		/// <summary>
		/// Signs a plan on Ruby for a wallet of type walletType: "BIP86" (Taproot key path) or "BIP84" (P2WPKH, the default
		/// of new Ruby wallets since 2026-12-09). Each coin goes with its key path under m/&lt;purpose&gt;'/coin'/0'; a BIP84
		/// coin also with the whole transaction that created it (Ruby then checks its amount: without it a payment with
		/// several coins shows "Fee may be higher than shown"). The change goes with its key path, so Ruby recognises it
		/// and does not show it. Returns what SignWithKeys returns.
		/// </summary>
		public string SignWithRuby(string device, string planJson, string walletType)
		{
			try
			{
				var plan = ReadPlan(planJson, out var net, out var tx, out var coins);
				var purpose = RubyUtilityKeys.PurposeOf(walletType);
				var spkType = purpose == 84 ? ScriptPubKeyType.Segwit : ScriptPubKeyType.TaprootBIP86;
				return RubyProcessor.WithClient(device, c =>
				{
					var fingerprint = c.GetMasterFingerprint(net);
					var accountPath = RubyUtilityKeys.AccountPath(net, purpose);
					var account = c.GetAccountXpub(net, purpose);

					var builder = net.CreateTransactionBuilder();
					builder.AddCoins(coins);
					var psbt = builder.CreatePSBTFrom(tx, false);
					for (int i = 0; i < plan.Inputs.Count; i++)
					{
						var input = plan.Inputs[i];
						if (input.Chain < 0 || input.Index < 0)
							throw new InvalidOperationException("A coin to spend has no key path for Ruby");
						var path = new KeyPath((uint)input.Chain, (uint)input.Index);
						var pub = account.Derive(path).PubKey;
						if (pub.GetScriptPubKey(spkType) != coins[i].ScriptPubKey)
							throw new InvalidOperationException(
								$"The coin {coins[i].Outpoint} is not of this Ruby wallet at {input.Chain}/{input.Index}");
						var rooted = new RootedKeyPath(fingerprint, accountPath.Derive(path));
						if (purpose == 86)
						{
							RubyPsbt.AddBip86KeyPath(psbt, pub, rooted);
						}
						else
						{
							var psbtInput = psbt.Inputs.FindIndexedInput(coins[i].Outpoint)
								?? throw new InvalidOperationException("The plan does not match its transaction");
							psbtInput.AddKeyPath(pub, rooted);
							psbtInput.NonWitnessUtxo = Transaction.Parse(input.TxHex.Trim(), net);
						}
					}
					if (plan.ChangeOutput >= 0 && plan.ChangeChain >= 0 && plan.ChangeIndex >= 0)
					{
						var path = new KeyPath((uint)plan.ChangeChain, (uint)plan.ChangeIndex);
						var pub = account.Derive(path).PubKey;
						if (pub.GetScriptPubKey(spkType) != tx.Outputs[plan.ChangeOutput].ScriptPubKey)
							throw new InvalidOperationException("The change address is not of this Ruby wallet");
						var rooted = new RootedKeyPath(fingerprint, accountPath.Derive(path));
						if (purpose == 86)
							RubyPsbt.AddBip86KeyPath(psbt, pub, rooted);
						else
							psbt.Outputs[plan.ChangeOutput].AddKeyPath(pub, rooted);
					}

					var signedPsbt = c.SignPsbt(psbt);
					if (!signedPsbt.TryFinalize(out var errors))
						throw new InvalidOperationException("Ruby did not sign every input: " + string.Join("; ", errors));
					var signed = signedPsbt.ExtractTransaction();
					return Finish(builder, plan, tx, signed, coins, net);
				});
			}
			catch (RubyException e) when (e.Code == RubyException.UserCancelled)
			{
				return Err("The payment was declined on Ruby");
			}
			catch (Exception e)
			{
				return Err(e.Message);
			}
		}

		/// <summary>
		/// Signs a plan on an official Jade (2026-11-25): wallets of type BIP44, BIP49, BIP84 or BIP86 (walletType) on the
		/// Jade at `device` (serial port, or tcp:host:port for the emulator), already unlocked (JadeProcessor.Unlock).
		/// A PSBT with the key path of every coin and of the change (the Jade recognises its change and does not ask for
		/// it), the whole previous transaction of every non-Taproot coin, the redeem script of BIP49 coins; the Jade shows
		/// the recipients, the OP_RETURN and the fee. Returns what SignWithKeys returns; declined on the Jade: "The payment
		/// was declined on the Jade".
		/// </summary>
		public string SignWithJade(string device, string planJson, string walletType)
		{
			try
			{
				var plan = ReadPlan(planJson, out var net, out var tx, out var coins);
				var script = TrezorProcessor.ToScript(walletType);
				var spkType = TrezorProcessor.ToScriptPubKeyType(script);
				return JadeProcessor.WithJade(device, c =>
				{
					var fingerprint = c.GetMasterFingerprint(net);
					var accountPath = TrezorUtilityKeys.AccountPath(script, net);
					var account = ExtPubKey.Parse(c.GetXpub(net, accountPath), net);

					var redeems = new List<Script>();
					var builder = net.CreateTransactionBuilder();
					builder.AddCoins(coins);
					var psbt = builder.CreatePSBTFrom(tx, false);

					void Describe(PSBTCoin coin, PubKey pub, KeyPath path)
					{
						var rooted = new RootedKeyPath(fingerprint, accountPath.Derive(path));
						if (script == TrezorScript.Taproot)
						{
							coin.TaprootInternalKey = pub.TaprootInternalKey;
							coin.HDTaprootKeyPaths[new TaprootPubKey(pub.TaprootInternalKey.ToBytes())] = new TaprootKeyPath(rooted);
						}
						else
						{
							coin.AddKeyPath(pub, rooted);
							if (script == TrezorScript.SegwitP2SH)
								coin.RedeemScript = pub.WitHash.ScriptPubKey;
						}
					}

					for (int i = 0; i < plan.Inputs.Count; i++)
					{
						var input = plan.Inputs[i];
						if (input.Chain < 0 || input.Index < 0)
							throw new InvalidOperationException("A coin to spend has no key path for the Jade");
						var path = new KeyPath((uint)input.Chain, (uint)input.Index);
						var pub = account.Derive(path).PubKey;
						if (pub.GetScriptPubKey(spkType) != coins[i].ScriptPubKey)
							throw new InvalidOperationException(
								$"The coin {coins[i].Outpoint} is not of this Jade wallet at {input.Chain}/{input.Index}");
						var psbtInput = psbt.Inputs.FindIndexedInput(coins[i].Outpoint)
							?? throw new InvalidOperationException("The plan does not match its transaction");
						Describe(psbtInput, pub, path);
						if (script != TrezorScript.Taproot)
							psbtInput.NonWitnessUtxo = Transaction.Parse(input.TxHex.Trim(), net);
						// the Jade (libwally, as Bitcoin Core) takes an input with a witness utxo for SegWit: a P2PKH coin
						// must carry only its whole previous transaction ("Failed to generate tx input hash" otherwise)
						if (script == TrezorScript.Legacy)
							psbtInput.WitnessUtxo = null;
						if (script == TrezorScript.SegwitP2SH)
							redeems.Add(pub.WitHash.ScriptPubKey);
					}
					if (plan.ChangeOutput >= 0 && plan.ChangeChain >= 0 && plan.ChangeIndex >= 0)
					{
						var path = new KeyPath((uint)plan.ChangeChain, (uint)plan.ChangeIndex);
						var pub = account.Derive(path).PubKey;
						if (pub.GetScriptPubKey(spkType) != tx.Outputs[plan.ChangeOutput].ScriptPubKey)
							throw new InvalidOperationException("The change address is not of this Jade wallet");
						Describe(psbt.Outputs[plan.ChangeOutput], pub, path);
					}

					var signedPsbt = c.SignPsbt(psbt);
					if (!signedPsbt.TryFinalize(out var errors))
						throw new InvalidOperationException("The Jade did not sign every input: " + string.Join("; ", errors));
					var signed = signedPsbt.ExtractTransaction();
					builder.AddKnownRedeems(redeems.ToArray());
					return Finish(builder, plan, tx, signed, coins, net);
				});
			}
			catch (RubyException e) when (e.Code == RubyException.UserCancelled)
			{
				return Err("The payment was declined on the Jade");
			}
			catch (Exception e)
			{
				return Err(JadeProcessor.Friendly(e));
			}
		}

		/// <summary>
		/// Signs a plan on a Trezor (2026-11-25): wallets of type BIP44, BIP49, BIP84 or BIP86 (walletType) whose keys
		/// live on the Trezor `device` (device id, see TrezorProcessor). The Trezor shows every output that is not the
		/// change (the change goes with its key path: the Trezor derives it and does not show it), the OP_RETURN and the
		/// fee, and the user confirms there. Every coin needs its Chain / Index; its script must be the Trezor's key there.
		/// Returns what SignWithKeys returns; declined on the Trezor: "The payment was declined on the Trezor".
		/// </summary>
		public string SignWithTrezor(string device, string planJson, string walletType)
		{
			try
			{
				var plan = ReadPlan(planJson, out var net, out var tx, out var coins);
				var script = TrezorProcessor.ToScript(walletType);
				var spkType = TrezorProcessor.ToScriptPubKeyType(script);
				return TrezorProcessor.WithClient(device, c =>
				{
					var accountPath = TrezorUtilityKeys.AccountPath(script, net);
					var (account, _) = c.GetPublicKey(accountPath, net, script);

					var inputs = new List<TrezorSignInput>();
					var redeems = new List<Script>();
					for (int i = 0; i < plan.Inputs.Count; i++)
					{
						var input = plan.Inputs[i];
						if (input.Chain < 0 || input.Index < 0)
							throw new InvalidOperationException("A coin to spend has no key path for the Trezor");
						var path = new KeyPath((uint)input.Chain, (uint)input.Index);
						var pub = account.Derive(path).PubKey;
						if (pub.GetScriptPubKey(spkType) != coins[i].ScriptPubKey)
							throw new InvalidOperationException(
								$"The coin {coins[i].Outpoint} is not of this Trezor wallet at {input.Chain}/{input.Index}");
						redeems.Add(pub.WitHash.ScriptPubKey);
						inputs.Add(new TrezorSignInput
						{
							PrevTx = Transaction.Parse(input.TxHex.Trim(), net),
							PrevIndex = (uint)input.Vout,
							Path = accountPath.Derive(path),
							Sequence = tx.Inputs[i].Sequence.Value
						});
					}

					KeyPath? changePath = null;
					if (plan.ChangeOutput >= 0 && plan.ChangeChain >= 0 && plan.ChangeIndex >= 0)
					{
						var path = new KeyPath((uint)plan.ChangeChain, (uint)plan.ChangeIndex);
						if (account.Derive(path).PubKey.GetScriptPubKey(spkType) != tx.Outputs[plan.ChangeOutput].ScriptPubKey)
							throw new InvalidOperationException("The change address is not of this Trezor wallet");
						changePath = accountPath.Derive(path);
					}
					var outputs = tx.Outputs.Select((o, n) =>
					{
						if (n == plan.ChangeOutput && changePath != null)
							return new TrezorSignOutput { ChangePath = changePath, Amount = o.Value };
						if (o.ScriptPubKey.IsUnspendable)
						{
							var data = o.ScriptPubKey.ToOps().Skip(1).Select(op => op.PushData).FirstOrDefault(d => d != null) ?? Array.Empty<byte>();
							return new TrezorSignOutput { OpReturnData = data, Amount = o.Value };
						}
						return new TrezorSignOutput
						{
							Address = o.ScriptPubKey.GetDestinationAddress(net)?.ToString()
								?? throw new InvalidOperationException($"Output {n} has no address"),
							Amount = o.Value
						};
					}).ToList();

					var signed = c.SignTx(net, script, inputs, outputs, (uint)tx.Version, tx.LockTime.Value);
					var builder = net.CreateTransactionBuilder();
					builder.AddCoins(coins);
					// BIP49 coins (P2SH-P2WPKH): their redeem scripts, for the checks of Finish
					builder.AddKnownRedeems(redeems.ToArray());
					return Finish(builder, plan, tx, signed, coins, net);
				});
			}
			catch (TrezorException e) when (e.Cancelled)
			{
				return Err("The payment was declined on the Trezor");
			}
			catch (Exception e)
			{
				return Err(TrezorProcessor.Friendly(e));
			}
		}

		/// <summary>
		/// What a transaction is: {"success", "error", "txId", "virtualSize", "replaceable" (BIP125 signalled),
		/// "lockTime", "outputs": [{"n", "address", "amountBtc", "kind", "text"}]}. With inputsJson (the coins it spends,
		/// [{"TxHex", "Vout"}]) also "feeBtc" and "feeRateSatVb" ("feeKnown" true; 0 and false without them, GeneXus reads no nulls).
		/// </summary>
		public string Describe(string txHex, string inputsJson, string networkType)
		{
			try
			{
				var net = ToNetwork(networkType);
				var tx = Transaction.Parse((txHex ?? "").Trim(), net);
				decimal feeBtc = 0;
				decimal rate = 0;
				bool feeKnown = false;
				if (!string.IsNullOrWhiteSpace(inputsJson))
				{
					var inputs = JsonSerializer.Deserialize<List<InputDto>>(inputsJson, JsonIn) ?? new List<InputDto>();
					var coins = inputs.Select(i => ToCoin(i, net)).ToList();
					var byOutpoint = coins.ToDictionary(c => c.Outpoint);
					if (tx.Inputs.All(i => byOutpoint.ContainsKey(i.PrevOut)))
					{
						var fee = tx.Inputs.Select(i => byOutpoint[i.PrevOut].Amount).Sum() - tx.TotalOut;
						feeBtc = fee.ToDecimal(MoneyUnit.BTC);
						rate = Math.Round((decimal)fee.Satoshi / tx.GetVirtualSize(), 2);
						feeKnown = true;
					}
				}
				return JsonSerializer.Serialize(new
				{
					success = true,
					error = "",
					txId = tx.GetHash().ToString(),
					virtualSize = tx.GetVirtualSize(),
					replaceable = tx.RBF,
					lockTime = (long)tx.LockTime.Value,
					feeBtc,
					feeRateSatVb = rate,
					feeKnown,
					outputs = DescribeOutputs(tx, -1, net)
				});
			}
			catch (Exception e)
			{
				return Err(e.Message);
			}
		}

		// ------------------------------------------------------------------ building

		private static Built BuildPayment(PlanRequest req, Network net)
		{
			if (req.Inputs == null || req.Inputs.Count == 0)
				throw new InvalidOperationException("No coins to spend");
			if (req.Recipients == null || req.Recipients.Count == 0)
				throw new InvalidOperationException("No address to pay");
			if (req.SendAll && req.Recipients.Count != 1)
				throw new InvalidOperationException("Sending everything is possible to one address only");

			var built = new Built();
			foreach (var input in req.Inputs)
			{
				built.Coins.Add(ToCoin(input, net));
				built.Inputs.Add(input);
			}
			if (built.Coins.Select(c => c.Outpoint).Distinct().Count() != built.Coins.Count)
				throw new InvalidOperationException("The same coin is given twice");
			var total = built.Coins.Select(c => c.Amount).Sum();

			var payments = new List<TxOut>();
			foreach (var r in req.Recipients)
			{
				var script = BitcoinAddress.Create((r.Address ?? "").Trim(), net).ScriptPubKey;
				var amount = req.SendAll ? Money.Zero : Money.Coins(r.AmountBtc);
				if (!req.SendAll && amount <= Money.Zero)
					throw new InvalidOperationException($"The amount to {r.Address} must be greater than zero");
				payments.Add(new TxOut(amount, script));
			}
			var opReturn = OpReturnOutput(req.OpReturnText, req.OpReturnHex);

			Script? changeScript = null;
			if (!req.SendAll)
			{
				if (string.IsNullOrWhiteSpace(req.ChangeAddress))
					throw new InvalidOperationException("No change address");
				changeScript = BitcoinAddress.Create(req.ChangeAddress.Trim(), net).ScriptPubKey;
			}

			var spent = built.Coins.Select(c => c.TxOut).ToList();
			Func<bool, int> vsizeOf = withChange =>
			{
				var outs = new List<TxOut>(payments);
				if (opReturn != null) outs.Add(opReturn);
				if (withChange && changeScript != null) outs.Add(new TxOut(Money.Zero, changeScript));
				return EstimateVsize(spent, outs);
			};
			Func<int, Money> feeFor = vsize =>
			{
				if (req.FeeBtc > 0)
					return Money.Coins(req.FeeBtc);
				if (req.FeeRateSatVb <= 0)
					throw new InvalidOperationException("No fee: give an amount or a rate");
				return Money.Satoshis((long)Math.Ceiling(req.FeeRateSatVb * vsize));
			};

			Money change = Money.Zero;
			var vsizeWith = vsizeOf(true);
			var fee = feeFor(vsizeWith);
			if (req.SendAll)
			{
				payments[0].Value = total - fee;
				if (payments[0].Value <= Money.Zero)
					throw new InvalidOperationException("The fee is larger than the coins to spend");
				built.EstimatedVsize = vsizeWith;
			}
			else
			{
				var paid = payments.Select(p => p.Value).Sum();
				change = total - paid - fee;
				var dust = new TxOut(Money.Zero, changeScript!).GetDustThreshold();
				if (change < dust)
				{
					// no change output: a change below the dust limit goes to the fee
					var vsizeWithout = vsizeOf(false);
					var feeWithout = feeFor(vsizeWithout);
					var left = total - paid - feeWithout;
					if (left < Money.Zero)
						throw new InvalidOperationException(
							$"Not enough coins: {(-left).ToDecimal(MoneyUnit.BTC).ToString(CultureInfo.InvariantCulture)} BTC more are needed");
					fee = feeWithout + left;
					change = Money.Zero;
					built.EstimatedVsize = vsizeWithout;
				}
				else
				{
					built.EstimatedVsize = vsizeWith;
				}
			}
			foreach (var p in payments)
				CheckNotDust(p, net);

			var tx = NewTransaction(net, built.Coins, req.LockTime);
			foreach (var p in payments)
				tx.Outputs.Add(p);
			if (opReturn != null)
				tx.Outputs.Add(opReturn);
			if (change > Money.Zero)
			{
				// the change at a random position (as Bitcoin Core): its place says nothing
				var pos = (int)(RandomUtils.GetUInt32() % (uint)(tx.Outputs.Count + 1));
				tx.Outputs.Insert(pos, new TxOut(change, changeScript!));
				built.ChangeOutput = pos;
				built.ChangeChain = req.ChangeChain;
				built.ChangeIndex = req.ChangeIndex;
			}
			built.Tx = tx;
			built.Fee = total - tx.TotalOut;
			return built;
		}

		private sealed class Replacement
		{
			public Built Built = null!;
			public string OriginalTxId = "";
			public Money OriginalFee = Money.Zero;
			public decimal OriginalFeeRate;
			public Money MinimumFee = Money.Zero;
			public List<(string TxId, int Vout)> AddedInputs = new();
			public Money DecreasedPayment = Money.Zero;
		}

		private static Replacement BuildReplacement(ReplaceRequest req, Network net)
		{
			var original = Transaction.Parse((req.OriginalTxHex ?? "").Trim(), net);
			var known = new Dictionary<OutPoint, (Coin coin, InputDto dto)>();
			foreach (var i in req.Inputs ?? new List<InputDto>())
			{
				var c = ToCoin(i, net);
				known[c.Outpoint] = (c, i);
			}
			var r = new Replacement { OriginalTxId = original.GetHash().ToString() };
			var built = new Built();
			foreach (var txin in original.Inputs)
			{
				if (!known.TryGetValue(txin.PrevOut, out var k))
					throw new InvalidOperationException($"The wallet does not know the coin {txin.PrevOut} that the payment spends");
				built.Coins.Add(k.coin);
				built.Inputs.Add(k.dto);
			}
			var originalTotal = built.Coins.Select(c => c.Amount).Sum();
			r.OriginalFee = originalTotal - original.TotalOut;
			var originalVsize = original.GetVirtualSize();
			r.OriginalFeeRate = Math.Round((decimal)r.OriginalFee.Satoshi / originalVsize, 2);
			if (req.FeeRateSatVb <= r.OriginalFeeRate)
				throw new InvalidOperationException(
					$"The new fee rate must be higher than the current one ({r.OriginalFeeRate.ToString(CultureInfo.InvariantCulture)} sat/vB)");

			// BIP125 rules 3 and 4 (the absolute fee pays the original + the new size at the incremental rate) and
			// Bitcoin Core's rule 6 (a higher rate than the original).
			Func<int, Money> feeFor = vsize =>
			{
				var wanted = (long)Math.Ceiling(req.FeeRateSatVb * vsize);
				var rule4 = r.OriginalFee.Satoshi + (long)Math.Ceiling(IncrementalRelaySatVb * vsize);
				var rule6 = (long)Math.Floor(r.OriginalFeeRate * vsize) + 1;
				return Money.Satoshis(Math.Max(wanted, Math.Max(rule4, rule6)));
			};

			if (req.Cancel)
			{
				var to = string.IsNullOrWhiteSpace(req.CancelAddress) ? req.ChangeAddress : req.CancelAddress;
				if (string.IsNullOrWhiteSpace(to))
					throw new InvalidOperationException("No address of this wallet to send the coins back to");
				var script = BitcoinAddress.Create(to.Trim(), net).ScriptPubKey;
				var vsize = EstimateVsize(built.Coins.Select(c => c.TxOut).ToList(), new List<TxOut> { new TxOut(Money.Zero, script) });
				var fee = feeFor(vsize);
				var back = originalTotal - fee;
				var output = new TxOut(back, script);
				if (back < output.GetDustThreshold())
					throw new InvalidOperationException("The coins do not pay the fee of the cancellation");
				var tx = NewTransaction(net, built.Coins, req.LockTime);
				tx.Outputs.Add(output);
				built.Tx = tx;
				built.ChangeOutput = 0;
				built.ChangeChain = string.IsNullOrWhiteSpace(req.CancelAddress) ? req.ChangeChain : req.CancelChain;
				built.ChangeIndex = string.IsNullOrWhiteSpace(req.CancelAddress) ? req.ChangeIndex : req.CancelIndex;
				built.Fee = fee;
				built.EstimatedVsize = vsize;
				r.MinimumFee = MinimumFee(r, vsize);
				r.Built = built;
				return r;
			}

			// Bump: the payments stay exactly as they are (OP_RETURN included); the change pays the difference.
			var changeSet = new HashSet<int>(req.ChangeOutputs ?? new List<int>());
			var kept = new List<TxOut>();
			Script? changeScript = null;
			for (int n = 0; n < original.Outputs.Count; n++)
			{
				if (changeSet.Contains(n))
				{
					changeScript ??= original.Outputs[n].ScriptPubKey;
					continue;
				}
				kept.Add(original.Outputs[n].Clone());
			}
			int changeChain = req.ChangeChain, changeIndex = req.ChangeIndex;
			if (changeScript == null && !string.IsNullOrWhiteSpace(req.ChangeAddress))
				changeScript = BitcoinAddress.Create(req.ChangeAddress.Trim(), net).ScriptPubKey;
			else if (changeScript != null && !string.IsNullOrWhiteSpace(req.ChangeAddress) &&
				BitcoinAddress.Create(req.ChangeAddress.Trim(), net).ScriptPubKey != changeScript)
			{
				// the path given is of another address: Ruby can not check the change
				changeChain = -1;
				changeIndex = -1;
			}

			var extras = new List<(Coin coin, InputDto dto)>();
			foreach (var e in req.ExtraInputs ?? new List<InputDto>())
			{
				var c = ToCoin(e, net);
				if (known.ContainsKey(c.Outpoint) || extras.Any(x => x.coin.Outpoint == c.Outpoint))
					continue;
				extras.Add((c, e));
			}
			extras = extras.OrderByDescending(x => x.coin.Amount).ToList();

			var paid = kept.Select(o => o.Value).Sum();
			while (true)
			{
				var total = built.Coins.Select(c => c.Amount).Sum();
				var spent = built.Coins.Select(c => c.TxOut).ToList();
				if (changeScript != null)
				{
					var vsize = EstimateVsize(spent, kept.Append(new TxOut(Money.Zero, changeScript)).ToList());
					var fee = feeFor(vsize);
					var change = total - paid - fee;
					if (change >= new TxOut(Money.Zero, changeScript).GetDustThreshold())
					{
						var tx = NewTransaction(net, built.Coins, req.LockTime);
						foreach (var o in kept) tx.Outputs.Add(o);
						var pos = OriginalChangePosition(original, changeSet, tx.Outputs.Count);
						tx.Outputs.Insert(pos, new TxOut(change, changeScript));
						built.Tx = tx;
						built.ChangeOutput = pos;
						built.ChangeChain = changeChain;
						built.ChangeIndex = changeIndex;
						built.Fee = fee;
						built.EstimatedVsize = vsize;
						r.MinimumFee = MinimumFee(r, vsize);
						r.Built = built;
						return r;
					}
				}
				{
					// without change (what is left below the dust limit goes to the fee)
					var vsize = EstimateVsize(spent, kept);
					var fee = feeFor(vsize);
					var left = total - paid - fee;
					if (left >= Money.Zero)
					{
						var tx = NewTransaction(net, built.Coins, req.LockTime);
						foreach (var o in kept) tx.Outputs.Add(o);
						built.Tx = tx;
						built.ChangeOutput = -1;
						built.Fee = fee + left;
						built.EstimatedVsize = vsize;
						r.MinimumFee = MinimumFee(r, vsize);
						r.Built = built;
						return r;
					}
					if (extras.Count > 0 && changeScript != null)
					{
						var next = extras[0];
						extras.RemoveAt(0);
						built.Coins.Add(next.coin);
						built.Inputs.Add(next.dto);
						r.AddedInputs.Add((next.coin.Outpoint.Hash.ToString(), (int)next.coin.Outpoint.N));
						continue;
					}
					if (extras.Count > 0 && changeScript == null)
						throw new InvalidOperationException("A change address is needed to add coins to the payment");
					var payIndexes = kept.Select((o, i) => (o, i)).Where(x => !x.o.ScriptPubKey.IsUnspendable).Select(x => x.i).ToList();
					if (req.AllowDecreasePayment && payIndexes.Count == 1)
					{
						var p = kept[payIndexes[0]];
						var lessBy = -left;
						var newValue = p.Value - lessBy;
						var candidate = new TxOut(newValue, p.ScriptPubKey);
						if (newValue < candidate.GetDustThreshold())
							throw new InvalidOperationException("The payment would be below the dust limit after the new fee");
						p.Value = newValue;
						r.DecreasedPayment = lessBy;
						var tx = NewTransaction(net, built.Coins, req.LockTime);
						foreach (var o in kept) tx.Outputs.Add(o);
						built.Tx = tx;
						built.ChangeOutput = -1;
						built.Fee = fee;
						built.EstimatedVsize = vsize;
						r.MinimumFee = MinimumFee(r, vsize);
						r.Built = built;
						return r;
					}
					throw new InvalidOperationException(
						$"Not enough coins for the new fee: {(-left).ToDecimal(MoneyUnit.BTC).ToString(CultureInfo.InvariantCulture)} BTC more are needed");
				}
			}
		}

		private static Money MinimumFee(Replacement r, int vsize) =>
			Money.Satoshis(Math.Max(r.OriginalFee.Satoshi + (long)Math.Ceiling(IncrementalRelaySatVb * vsize),
				(long)Math.Floor(r.OriginalFeeRate * vsize) + 1));

		// The change goes back where it was in the original (or at the end when there was none).
		private static int OriginalChangePosition(Transaction original, HashSet<int> changeSet, int keptCount)
		{
			if (changeSet.Count == 0)
				return keptCount;
			var first = changeSet.Min();
			var before = Enumerable.Range(0, first).Count(n => !changeSet.Contains(n));
			return Math.Min(before, keptCount);
		}

		private static Transaction NewTransaction(Network net, List<Coin> coins, long lockTime)
		{
			var tx = net.CreateTransaction();
			tx.Version = 2;
			tx.LockTime = lockTime > 0 && lockTime < 500000000 ? new LockTime((uint)lockTime) : LockTime.Zero;
			foreach (var c in coins)
				tx.Inputs.Add(new TxIn(c.Outpoint) { Sequence = RbfSequence });
			return tx;
		}

		private static TxOut? OpReturnOutput(string text, string hex)
		{
			byte[] data;
			if (!string.IsNullOrWhiteSpace(hex))
				data = Encoders.Hex.DecodeData(hex.Trim());
			else if (!string.IsNullOrEmpty(text))
				data = Encoding.UTF8.GetBytes(text);
			else
				return null;
			if (data.Length == 0)
				return null;
			if (data.Length > MaxOpReturnBytes)
				throw new InvalidOperationException($"The OP_RETURN text is {data.Length} bytes; at most {MaxOpReturnBytes} are relayed by every node");
			return new TxOut(Money.Zero, TxNullDataTemplate.Instance.GenerateScriptPubKey(data));
		}

		private static void CheckNotDust(TxOut o, Network net)
		{
			if (o.Value < o.GetDustThreshold())
				throw new InvalidOperationException(
					$"The amount to {o.ScriptPubKey.GetDestinationAddress(net)} is below the dust limit ({o.GetDustThreshold().ToDecimal(MoneyUnit.BTC).ToString(CultureInfo.InvariantCulture)} BTC)");
		}

		/// <summary>
		/// Virtual size from the script type of each coin, without keys (the same table as Wallet.estimateTransactionVsize;
		/// BIP141 weights, the largest DER signature so the estimate never falls short):
		///   P2TR key path         base 41, witness 1 + 1 + 65
		///   P2WPKH                base 41, witness 1 + (1 + 72) + (1 + 33)
		///   P2SH (P2SH-P2WPKH)    base 41 + 23, witness as P2WPKH
		///   P2PKH                 base 41 + 107
		/// </summary>
		internal static int EstimateVsize(List<TxOut> spent, List<TxOut> outputs)
		{
			int baseSize = 0, witSize = 0, nonWitnessInputs = 0;
			bool hasWitness = false;
			foreach (var o in spent)
			{
				var spk = o.ScriptPubKey;
				baseSize += 41;
				if (PayToTaprootTemplate.Instance.CheckScriptPubKey(spk)) { witSize += 1 + 1 + 65; hasWitness = true; }
				else if (PayToWitPubKeyHashTemplate.Instance.CheckScriptPubKey(spk)) { witSize += 1 + 73 + 34; hasWitness = true; }
				else if (PayToScriptHashTemplate.Instance.CheckScriptPubKey(spk)) { baseSize += 23; witSize += 1 + 73 + 34; hasWitness = true; }
				else if (PayToPubkeyHashTemplate.Instance.CheckScriptPubKey(spk)) { baseSize += 107; nonWitnessInputs++; }
				else throw new InvalidOperationException("A coin to spend has a script this wallet does not know: " + spk);
			}
			foreach (var o in outputs)
			{
				var len = o.ScriptPubKey.Length;
				baseSize += 8 + VarIntSize(len) + len;
			}
			baseSize += 4 + 4 + VarIntSize(spent.Count) + VarIntSize(outputs.Count);
			if (hasWitness)
				witSize += 2 + nonWitnessInputs;
			var weight = baseSize * 4 + witSize;
			return (weight + 3) / 4;
		}

		private static int VarIntSize(int n) => n < 0xfd ? 1 : (n <= 0xffff ? 3 : 5);

		// ------------------------------------------------------------------ signing helpers

		private static Plan ReadPlan(string planJson, out Network net, out Transaction tx, out List<Coin> coins)
		{
			var plan = JsonSerializer.Deserialize<Plan>(planJson ?? "", JsonIn) ?? throw new FormatException("Empty plan");
			net = ToNetwork(plan.Network);
			tx = Transaction.Parse(plan.TxHex.Trim(), net);
			var n = net;
			coins = plan.Inputs.Select(i => ToCoin(i, n)).ToList();
			if (coins.Count != tx.Inputs.Count)
				throw new InvalidOperationException("The plan does not match its transaction");
			for (int i = 0; i < coins.Count; i++)
				if (coins[i].Outpoint != tx.Inputs[i].PrevOut)
					throw new InvalidOperationException("The plan does not match its transaction");
			return plan;
		}

		// The signed transaction must be the planned one (same inputs, sequences, outputs, lock time) and valid.
		private static string Finish(TransactionBuilder builder, Plan plan, Transaction unsigned, Transaction signed,
			List<Coin> coins, Network net)
		{
			if (signed.Inputs.Count != unsigned.Inputs.Count || signed.Outputs.Count != unsigned.Outputs.Count ||
				signed.LockTime != unsigned.LockTime || signed.Version != unsigned.Version)
				throw new InvalidOperationException("The signed transaction is not the planned one");
			for (int i = 0; i < signed.Inputs.Count; i++)
				if (signed.Inputs[i].PrevOut != unsigned.Inputs[i].PrevOut || signed.Inputs[i].Sequence != unsigned.Inputs[i].Sequence)
					throw new InvalidOperationException("The signed transaction is not the planned one");
			for (int i = 0; i < signed.Outputs.Count; i++)
				if (signed.Outputs[i].Value != unsigned.Outputs[i].Value || signed.Outputs[i].ScriptPubKey != unsigned.Outputs[i].ScriptPubKey)
					throw new InvalidOperationException("The signed transaction is not the planned one");

			var fee = coins.Select(c => c.Amount).Sum() - signed.TotalOut;
			// The plan travels through GeneXus between PlanPayment and the signature: its fee must still be the planned
			// one (GeneXus keeps the plan on the server and signs in the same request; this is a second check).
			if (fee != Money.Coins(plan.FeeBtc))
				throw new InvalidOperationException("The fee of the transaction is not the planned one");
			if (!builder.Verify(signed, fee, out var errors))
				throw new InvalidOperationException("Transaction is not Verified: " + string.Join("; ", errors.Select(e => e.ToString())));
			var vsize = signed.GetVirtualSize();
			return JsonSerializer.Serialize(new
			{
				success = true,
				error = "",
				hexTransaction = signed.ToHex(),
				txId = signed.GetHash().ToString(),
				virtualSize = vsize,
				feeBtc = fee.ToDecimal(MoneyUnit.BTC),
				feeRateSatVb = Math.Round((decimal)fee.Satoshi / vsize, 2),
				replacesTxId = plan.ReplacesTxId ?? ""
			});
		}

		private static string PlanResult(Built b, string network, string replacesTxId, Network net)
		{
			var plan = new Plan
			{
				Network = network,
				TxHex = b.Tx.ToHex(),
				Inputs = b.Inputs,
				ChangeOutput = b.ChangeOutput,
				ChangeChain = b.ChangeChain,
				ChangeIndex = b.ChangeIndex,
				FeeBtc = b.Fee.ToDecimal(MoneyUnit.BTC),
				ReplacesTxId = replacesTxId
			};
			return JsonSerializer.Serialize(new
			{
				success = true,
				error = "",
				plan = JsonSerializer.Serialize(plan),
				virtualSize = b.EstimatedVsize,
				feeBtc = b.Fee.ToDecimal(MoneyUnit.BTC),
				feeRateSatVb = Math.Round((decimal)b.Fee.Satoshi / b.EstimatedVsize, 2),
				changeOutput = b.ChangeOutput,
				inputs = b.Coins.Select(c => new { txId = c.Outpoint.Hash.ToString(), vout = (int)c.Outpoint.N, amountBtc = c.Amount.ToDecimal(MoneyUnit.BTC) }).ToList(),
				outputs = DescribeOutputs(b.Tx, b.ChangeOutput, net)
			});
		}

		private static List<object> DescribeOutputs(Transaction tx, int changeOutput, Network net)
		{
			var list = new List<object>();
			for (int n = 0; n < tx.Outputs.Count; n++)
			{
				var o = tx.Outputs[n];
				string kind, address = "", text = "", hex = "";
				if (TxNullDataTemplate.Instance.CheckScriptPubKey(o.ScriptPubKey))
				{
					kind = "opreturn";
					var data = TxNullDataTemplate.Instance.ExtractScriptPubKeyParameters(o.ScriptPubKey);
					var bytes = data == null ? Array.Empty<byte>() : data.SelectMany(d => d).ToArray();
					hex = Encoders.Hex.EncodeData(bytes);
					text = PrintableUtf8(bytes);
				}
				else
				{
					kind = n == changeOutput ? "change" : "payment";
					address = o.ScriptPubKey.GetDestinationAddress(net)?.ToString() ?? "";
				}
				list.Add(new { n, address, amountBtc = o.Value.ToDecimal(MoneyUnit.BTC), kind, text, hex });
			}
			return list;
		}

		// The OP_RETURN data as text when it is valid UTF-8 without control characters; "" otherwise (use the hex).
		private static string PrintableUtf8(byte[] bytes)
		{
			try
			{
				var s = new UTF8Encoding(false, true).GetString(bytes);
				return s.Any(ch => char.IsControl(ch)) ? "" : s;
			}
			catch (DecoderFallbackException)
			{
				return "";
			}
		}

		private static Coin ToCoin(InputDto i, Network net)
		{
			var prev = Transaction.Parse((i.TxHex ?? "").Trim(), net);
			if (i.Vout < 0 || i.Vout >= prev.Outputs.Count)
				throw new InvalidOperationException($"The coin {prev.GetHash()}:{i.Vout} does not exist");
			return new Coin(prev, (uint)i.Vout);
		}

		internal static Network ToNetwork(string networkType)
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
					return Network.RegTest;
				default:
					throw new InvalidOperationException("Network Type not supported: " + networkType);
			}
		}

		private static string Err(string message) =>
			JsonSerializer.Serialize(new { success = false, error = message });
	}
}
