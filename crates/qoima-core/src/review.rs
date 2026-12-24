//! What the device shows before signing, and signing after approval.
//!
//! [`review`] turns a PSBT into a [`Review`]: every output with its
//! address and amount, which outputs return to this account (checked by
//! deriving the key ourselves), the fee, an estimate of the fee rate,
//! and warnings. It refuses anything it cannot verify. Signing is only
//! reachable through [`Review::approve`], which consumes the review, so
//! the transaction signed is exactly the one shown.
//!
//! # Rules
//! An input is signed only if all of these hold, otherwise the whole
//! PSBT is refused:
//!
//! * The input carries the full previous transaction
//!   (`PSBT_IN_NON_WITNESS_UTXO`) and its txid matches the outpoint. A
//!   witness UTXO alone is not enough: BIP-143 commits only to the amount
//!   of the input being signed, so a host could lie about the other
//!   inputs' amounts across two signing rounds and hide a fee
//!   (CVE-2020-14199). If a witness UTXO is also present it must agree.
//! * The spent output is P2WPKH, and no redeem or witness script is
//!   attached.
//! * A BIP-32 origin with our master fingerprint names
//!   `m/84'/coin'/account'/{0,1}/i` for this network and account, and
//!   deriving that path gives the listed public key, whose HASH160 is the
//!   witness program.
//! * The hash type is absent or `SIGHASH_ALL`, and the input is not
//!   already finalized.
//!
//! Every input must be ours: there is no co-signing of other people's
//! inputs in this version.
//!
//! An output counts as change (or as one of our receive addresses) only
//! if it carries an origin on our account and the script derived from
//! that origin is the output's script. An output that claims an origin on
//! our account but pays some other script is shown as an external
//! payment with a warning. An output with no origin is external.
//!
//! Keys from the other kind of network (a mainnet coin type on a test
//! network, or the reverse, or a global xpub with the other version) make
//! the PSBT a mixed-network PSBT, which is refused.

use crate::account::{Account, Chain, WatchOnly};
use crate::address;
use crate::amount::MAX_MONEY;
use crate::bip32::{Bip32Error, KeySource};
use crate::network::Network;
use crate::psbt::Psbt;
use crate::script::{self, ScriptKind};
use crate::sighash::{self, SIGHASH_ALL};
use crate::tx::{OutPoint, Txid};
use alloc::collections::BTreeSet;
use alloc::string::String;
use alloc::vec::Vec;
use core::fmt;
use qoima_crypto::ripemd160::hash160;
use qoima_crypto::secp256k1;

/// Thresholds for warnings. They never cause a refusal.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Policy {
    /// Warn when the fee is more than this many thousandths of the input
    /// total.
    pub high_fee_permille: u64,
    /// Warn when the estimated fee rate exceeds this, in satoshi per 1000
    /// virtual bytes.
    pub high_fee_rate: u64,
    /// Warn when a change output uses an index above this. Wallets
    /// usually stay far below; a high index can hide change where the
    /// wallet will not look for it.
    pub max_change_index: u32,
}

impl Default for Policy {
    fn default() -> Self {
        Policy { high_fee_permille: 100, high_fee_rate: 500_000, max_change_index: 1000 }
    }
}

/// Why a PSBT cannot be signed. Indices are 0-based.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Refusal {
    /// The transaction has no inputs.
    NoInputs,
    /// The transaction has no outputs.
    NoOutputs,
    /// Two inputs spend the same output.
    DuplicateInput,
    /// The input lacks the previous transaction.
    MissingPreviousTx(usize),
    /// The previous transaction's txid is not the one the input spends.
    PreviousTxMismatch(usize),
    /// The previous transaction has no output at the spent index.
    PreviousOutputMissing(usize),
    /// The witness UTXO disagrees with the previous transaction.
    WitnessUtxoMismatch(usize),
    /// The spent output is not P2WPKH.
    UnsupportedInputScript(usize),
    /// A redeem or witness script is attached to a P2WPKH input.
    UnexpectedScript(usize),
    /// No verifiable origin on this account for the input's key.
    NotOurs(usize),
    /// The input asks for a hash type other than `SIGHASH_ALL`.
    UnsupportedSighash(usize),
    /// The input is already finalized.
    AlreadyFinalized(usize),
    /// An output script has no address form and is not `OP_RETURN`.
    UnsupportedOutput(usize),
    /// Keys from the other kind of network appear in the PSBT.
    MixedNetworks,
    /// An amount or a sum exceeds 21 million BTC.
    AmountOutOfRange,
    /// Outputs add up to more than the inputs.
    NegativeFee,
}

impl fmt::Display for Refusal {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match *self {
            Refusal::NoInputs => f.write_str("the transaction has no inputs"),
            Refusal::NoOutputs => f.write_str("the transaction has no outputs"),
            Refusal::DuplicateInput => f.write_str("two inputs spend the same coin"),
            Refusal::MissingPreviousTx(i) => write!(f, "input {i}: previous transaction missing"),
            Refusal::PreviousTxMismatch(i) => write!(f, "input {i}: previous transaction does not match"),
            Refusal::PreviousOutputMissing(i) => write!(f, "input {i}: spent output not in previous transaction"),
            Refusal::WitnessUtxoMismatch(i) => write!(f, "input {i}: witness UTXO disagrees with previous transaction"),
            Refusal::UnsupportedInputScript(i) => write!(f, "input {i}: only P2WPKH inputs can be signed"),
            Refusal::UnexpectedScript(i) => write!(f, "input {i}: unexpected redeem or witness script"),
            Refusal::NotOurs(i) => write!(f, "input {i}: not a key of this account"),
            Refusal::UnsupportedSighash(i) => write!(f, "input {i}: only SIGHASH_ALL is supported"),
            Refusal::AlreadyFinalized(i) => write!(f, "input {i}: already finalized"),
            Refusal::UnsupportedOutput(i) => write!(f, "output {i}: script cannot be shown as an address"),
            Refusal::MixedNetworks => f.write_str("the PSBT mixes mainnet and test network keys"),
            Refusal::AmountOutOfRange => f.write_str("an amount is out of range"),
            Refusal::NegativeFee => f.write_str("outputs exceed inputs"),
        }
    }
}

/// Something the user should look at twice. Never a refusal.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Warning {
    /// The fee is high by [`Policy`].
    HighFee,
    /// A change output uses an index above [`Policy::max_change_index`].
    HighChangeIndex {
        /// Output index.
        output: usize,
        /// Address index on the change chain.
        index: u32,
    },
    /// An output claims an origin on this account but pays a different
    /// script. It is shown as external.
    FalseOwnershipClaim {
        /// Output index.
        output: usize,
    },
    /// An output pays a witness version with no defined meaning yet.
    /// Anyone could take those coins.
    FutureWitnessVersion {
        /// Output index.
        output: usize,
    },
    /// An `OP_RETURN` output carries an amount, which is burned.
    BurnsCoins {
        /// Output index.
        output: usize,
    },
}

impl fmt::Display for Warning {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match *self {
            Warning::HighFee => f.write_str("high fee"),
            Warning::HighChangeIndex { output, index } => {
                write!(f, "output {output}: change at unusually high index {index}")
            }
            Warning::FalseOwnershipClaim { output } => {
                write!(f, "output {output}: claims to be ours but pays a different key")
            }
            Warning::FutureWitnessVersion { output } => {
                write!(f, "output {output}: unknown witness version, anyone could spend it")
            }
            Warning::BurnsCoins { output } => write!(f, "output {output}: OP_RETURN with an amount, coins are burned"),
        }
    }
}

/// Where an output's coins go.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Destination {
    /// An address.
    Address(String),
    /// `OP_RETURN` data (without the opcode).
    NullData(Vec<u8>),
}

/// Who controls an output, as far as we could verify.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Owner {
    /// Someone else, or unknown.
    External,
    /// Our change chain, verified.
    Change(u32),
    /// Our receive chain, verified (a payment to ourselves).
    Receive(u32),
}

/// One output as shown.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct OutputInfo {
    /// Position in the transaction.
    pub index: usize,
    /// Amount in satoshi.
    pub amount: u64,
    /// Address or data.
    pub destination: Destination,
    /// Ownership, verified by derivation.
    pub owner: Owner,
}

/// One input as shown.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct InputInfo {
    /// The coin spent.
    pub outpoint: OutPoint,
    /// Its amount in satoshi.
    pub amount: u64,
    /// Our chain for its key.
    pub chain: Chain,
    /// Address index.
    pub index: u32,
}

/// Absolute lock time, if it is in effect.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LockTime {
    /// Not valid before this block height.
    Height(u32),
    /// Not valid before this Unix time (median time past).
    Time(u32),
}

#[derive(Clone, Debug)]
struct SignJob {
    input: usize,
    chain: Chain,
    index: u32,
    pubkey: [u8; 33],
    amount: u64,
}

/// The review of a PSBT. Everything in it is public data.
#[derive(Clone, Debug)]
pub struct Review {
    /// The account's network.
    pub network: Network,
    /// Transaction id of the unsigned transaction. SegWit signatures do
    /// not change it, so it is also the final txid.
    pub txid: Txid,
    /// nVersion.
    pub tx_version: i32,
    /// Lock time, if in effect.
    pub lock_time: Option<LockTime>,
    /// Whether any input signals replaceability (BIP-125).
    pub rbf: bool,
    /// Inputs.
    pub inputs: Vec<InputInfo>,
    /// Outputs, in transaction order.
    pub outputs: Vec<OutputInfo>,
    /// Sum of inputs.
    pub total_in: u64,
    /// Sum of outputs to others.
    pub total_external: u64,
    /// Sum of verified change outputs.
    pub total_change: u64,
    /// Sum of verified outputs to our own receive chain.
    pub total_self: u64,
    /// Inputs minus outputs.
    pub fee: u64,
    /// Estimated virtual size once signed (upper bound: 72-byte
    /// signatures).
    pub vsize: u64,
    /// Fee rate from that estimate, satoshi per 1000 virtual bytes. Never
    /// above the real rate.
    pub fee_rate: u64,
    /// Warnings.
    pub warnings: Vec<Warning>,
    psbt: Psbt,
    watch: WatchOnly,
    jobs: Vec<SignJob>,
}

/// Weight of a P2WPKH witness with a 72-byte signature (DER of at most
/// 71 bytes for a low-S signature, plus the hash type) and a 33-byte key:
/// item count, two length bytes, 72 and 33.
const P2WPKH_WITNESS_WEIGHT: u64 = 1 + 1 + 72 + 1 + 33;

/// Reviews `psbt` for the account `watch` with the default [`Policy`].
pub fn review(psbt: Psbt, watch: &WatchOnly) -> Result<Review, Refusal> {
    review_with_policy(psbt, watch, &Policy::default())
}

fn mentions_other_network(watch: &WatchOnly, entries: &[(Vec<u8>, KeySource)]) -> bool {
    entries.iter().any(|(_, s)| watch.is_other_network_path(s))
}

/// Reviews `psbt` for the account `watch`.
pub fn review_with_policy(psbt: Psbt, watch: &WatchOnly, policy: &Policy) -> Result<Review, Refusal> {
    let tx = &psbt.unsigned_tx;
    if tx.inputs.is_empty() {
        return Err(Refusal::NoInputs);
    }
    if tx.outputs.is_empty() {
        return Err(Refusal::NoOutputs);
    }
    let mut outpoints = BTreeSet::new();
    if !tx.inputs.iter().all(|i| outpoints.insert(i.previous_output)) {
        return Err(Refusal::DuplicateInput);
    }
    for (xpub, source) in &psbt.xpubs {
        if xpub.network != watch.network().kind() || watch.is_other_network_path(source) {
            return Err(Refusal::MixedNetworks);
        }
    }
    if psbt.inputs.iter().any(|i| mentions_other_network(watch, &i.bip32_derivation))
        || psbt.outputs.iter().any(|o| mentions_other_network(watch, &o.bip32_derivation))
    {
        return Err(Refusal::MixedNetworks);
    }

    let mut inputs = Vec::with_capacity(tx.inputs.len());
    let mut jobs = Vec::with_capacity(tx.inputs.len());
    let mut total_in: u64 = 0;
    for (n, (txin, pin)) in tx.inputs.iter().zip(&psbt.inputs).enumerate() {
        if pin.final_script_sig.is_some() || pin.final_script_witness.is_some() {
            return Err(Refusal::AlreadyFinalized(n));
        }
        if pin.sighash_type.is_some_and(|t| t != SIGHASH_ALL) {
            return Err(Refusal::UnsupportedSighash(n));
        }
        let prev = pin.non_witness_utxo.as_ref().ok_or(Refusal::MissingPreviousTx(n))?;
        if prev.txid() != txin.previous_output.txid {
            return Err(Refusal::PreviousTxMismatch(n));
        }
        let utxo = prev.outputs.get(txin.previous_output.vout as usize).ok_or(Refusal::PreviousOutputMissing(n))?;
        if pin.witness_utxo.as_ref().is_some_and(|w| w != utxo) {
            return Err(Refusal::WitnessUtxoMismatch(n));
        }
        let ScriptKind::P2wpkh(program) = script::classify(&utxo.script_pubkey) else {
            return Err(Refusal::UnsupportedInputScript(n));
        };
        if pin.redeem_script.is_some() || pin.witness_script.is_some() {
            return Err(Refusal::UnexpectedScript(n));
        }
        let (chain, index, pubkey) = pin
            .bip32_derivation
            .iter()
            .find_map(|(pk, source)| {
                let (chain, index) = watch.verify_origin(source, pk)?;
                let pk: [u8; 33] = pk.as_slice().try_into().ok()?;
                (hash160(&pk) == program).then_some((chain, index, pk))
            })
            .ok_or(Refusal::NotOurs(n))?;
        if utxo.value > MAX_MONEY {
            return Err(Refusal::AmountOutOfRange);
        }
        total_in = total_in.checked_add(utxo.value).filter(|&t| t <= MAX_MONEY).ok_or(Refusal::AmountOutOfRange)?;
        inputs.push(InputInfo { outpoint: txin.previous_output, amount: utxo.value, chain, index });
        jobs.push(SignJob { input: n, chain, index, pubkey, amount: utxo.value });
    }

    let mut outputs = Vec::with_capacity(tx.outputs.len());
    let mut warnings = Vec::new();
    let (mut total_out, mut total_external, mut total_change, mut total_self) = (0u64, 0u64, 0u64, 0u64);
    for (n, (txout, pout)) in tx.outputs.iter().zip(&psbt.outputs).enumerate() {
        if txout.value > MAX_MONEY {
            return Err(Refusal::AmountOutOfRange);
        }
        total_out = total_out.checked_add(txout.value).filter(|&t| t <= MAX_MONEY).ok_or(Refusal::AmountOutOfRange)?;
        let destination = match script::classify(&txout.script_pubkey) {
            ScriptKind::NullData(data) => {
                if txout.value > 0 {
                    warnings.push(Warning::BurnsCoins { output: n });
                }
                Destination::NullData(data.to_vec())
            }
            ScriptKind::NonStandard => return Err(Refusal::UnsupportedOutput(n)),
            kind => {
                if matches!(kind, ScriptKind::FutureWitness { .. }) {
                    warnings.push(Warning::FutureWitnessVersion { output: n });
                }
                let a =
                    address::from_script(&txout.script_pubkey, watch.network()).ok_or(Refusal::UnsupportedOutput(n))?;
                Destination::Address(a)
            }
        };

        let mut owner = Owner::External;
        let mut claims_ours = false;
        for (pk, source) in &pout.bip32_derivation {
            if watch.parse_own_path(source).is_none() {
                continue;
            }
            claims_ours = true;
            let Some((chain, index)) = watch.verify_origin(source, pk) else { continue };
            let pk33: [u8; 33] = pk.as_slice().try_into().expect("verify_origin checked 33 bytes");
            if script::p2wpkh_for_key(&pk33) == txout.script_pubkey {
                owner = match chain {
                    Chain::Change => Owner::Change(index),
                    Chain::Receive => Owner::Receive(index),
                };
                break;
            }
        }
        match owner {
            Owner::External => {
                if claims_ours {
                    warnings.push(Warning::FalseOwnershipClaim { output: n });
                }
                total_external += txout.value;
            }
            Owner::Change(index) => {
                if index > policy.max_change_index {
                    warnings.push(Warning::HighChangeIndex { output: n, index });
                }
                total_change += txout.value;
            }
            Owner::Receive(_) => total_self += txout.value,
        }
        outputs.push(OutputInfo { index: n, amount: txout.value, destination, owner });
    }

    let fee = total_in.checked_sub(total_out).ok_or(Refusal::NegativeFee)?;
    let base_len = tx.encode_no_witness().len() as u64;
    let weight = base_len * 4 + 2 + P2WPKH_WITNESS_WEIGHT * tx.inputs.len() as u64;
    let vsize = weight.div_ceil(4);
    let fee_rate = fee.saturating_mul(1000) / vsize;
    if fee.saturating_mul(1000) > total_in.saturating_mul(policy.high_fee_permille) || fee_rate > policy.high_fee_rate {
        warnings.insert(0, Warning::HighFee);
    }

    let lock_time_active = tx.lock_time != 0 && tx.inputs.iter().any(|i| i.sequence != 0xffff_ffff);
    let lock_time = lock_time_active.then_some(if tx.lock_time < 500_000_000 {
        LockTime::Height(tx.lock_time)
    } else {
        LockTime::Time(tx.lock_time)
    });
    let rbf = tx.inputs.iter().any(|i| i.sequence < 0xffff_fffe);

    Ok(Review {
        network: watch.network(),
        txid: tx.txid(),
        tx_version: tx.version,
        lock_time,
        rbf,
        inputs,
        outputs,
        total_in,
        total_external,
        total_change,
        total_self,
        fee,
        vsize,
        fee_rate,
        warnings,
        watch: watch.clone(),
        jobs,
        psbt,
    })
}

/// Why signing failed after approval.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SignError {
    /// The account passed to [`Approved::sign`] is not the reviewed one.
    WrongAccount,
    /// Key derivation failed (probability below 2^-127).
    Derivation(Bip32Error),
    /// The private key does not match the reviewed public key, or the
    /// signature did not verify. Either means a fault; nothing is
    /// returned.
    SelfCheckFailed,
}

impl fmt::Display for SignError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            SignError::WrongAccount => f.write_str("not the account that was reviewed"),
            SignError::Derivation(e) => write!(f, "key derivation failed: {e}"),
            SignError::SelfCheckFailed => f.write_str("signature self-check failed"),
        }
    }
}

impl Review {
    /// The reviewed PSBT.
    pub fn psbt(&self) -> &Psbt {
        &self.psbt
    }

    /// Call only after the user confirmed this review on the device.
    /// Consumes the review, so the approval covers exactly what was
    /// shown.
    pub fn approve(self) -> Approved {
        Approved(self)
    }
}

/// A review the user confirmed.
#[derive(Debug)]
pub struct Approved(Review);

impl Approved {
    /// Signs every input with `SIGHASH_ALL` and returns the PSBT with the
    /// signatures added as `PSBT_IN_PARTIAL_SIG`. Each signature is
    /// verified against the reviewed public key before it is added.
    pub fn sign(self, account: &Account) -> Result<Psbt, SignError> {
        let Approved(r) = self;
        if account.watch_only() != &r.watch {
            return Err(SignError::WrongAccount);
        }
        let mut psbt = r.psbt;
        for job in &r.jobs {
            let sk = account.secret_key(job.chain, job.index).map_err(SignError::Derivation)?;
            let pk = sk.public_key();
            if pk.serialize() != job.pubkey {
                return Err(SignError::SelfCheckFailed);
            }
            let code = script::p2wpkh_script_code(&hash160(&job.pubkey));
            let digest = sighash::segwit_v0(&psbt.unsigned_tx, job.input, &code, job.amount, SIGHASH_ALL)
                .map_err(|_| SignError::SelfCheckFailed)?;
            let sig = secp256k1::sign(&sk, &digest);
            if !secp256k1::verify_low_s(&pk, &digest, &sig) {
                return Err(SignError::SelfCheckFailed);
            }
            let mut value = sig.to_der().as_ref().to_vec();
            value.push(SIGHASH_ALL as u8);
            let input = &mut psbt.inputs[job.input];
            input.partial_sigs.retain(|(k, _)| k.as_slice() != job.pubkey);
            input.partial_sigs.push((job.pubkey.to_vec(), value));
        }
        Ok(psbt)
    }
}
