use alloc::vec::Vec;

#[cfg(feature = "serde")]
use alloc::{borrow::ToOwned, string::ToString};
use core::{fmt, mem::size_of};

use alloy_eips::{
    eip2718::{Eip2718Error, Eip2718Result, IsTyped2718},
    eip4844::VERSIONED_HASH_VERSION_KZG,
    eip7594::{Decodable7594, Encodable7594, MAX_BLOBS_PER_TX_FUSAKA},
    eip7623::tokens_in_calldata,
    eip7702::SignedAuthorization,
    eip7825::MAX_TX_GAS_LIMIT_OSAKA,
    eip8141::{
        constants::{
            DOMAIN_FRAME_TX, FRAME_TX_DATA_TOKEN_STANDARD_COST, FRAME_TX_FLOOR_GAS_PER_BYTE,
            FRAME_TX_INTRINSIC_COST, FRAME_TX_PER_FRAME_COST, FRAME_TX_TYPE, MAX_FRAMES,
            PROOF_CLAIM_LENGTH, TX_VALUE_COST,
        },
        ssz::{self, ContainerDecoder, Ssz, OFFSET_LENGTH, UNION_SELECTOR},
        validate_proof_prefix, ApprovalScope, Eip8141Error, Frame, FrameLimits, FrameMode,
        TransactionFees,
    },
    Decodable2718, Encodable2718, Typed2718,
};
use alloy_primitives::{keccak256, Address, Bytes, ChainId, Sealable, TxKind, B256, U256};
use alloy_rlp::{BufMut, Header};

use crate::{transaction::delegate_transaction, Transaction};

/// A structural validation error in an EIP-8141 transaction.
#[derive(Clone, Copy, Debug, PartialEq, Eq, thiserror::Error)]
pub enum TxEip8141ValidationError {
    /// The reserved nonce key list is not empty.
    #[error("invalid reserved nonce keys: {0}")]
    NonceKeys(&'static str),
    /// The number of frames is outside the permitted range.
    #[error("expected between 1 and {MAX_FRAMES} frames, got {0}")]
    FrameCount(usize),
    /// An empty nonce key list selects an exhausted legacy account nonce.
    #[error("account nonce is exhausted")]
    ExhaustedLegacyNonce,
    /// The transaction exceeds the per-transaction blob limit.
    #[error("expected at most {MAX_BLOBS_PER_TX_FUSAKA} blobs, got {0}")]
    BlobCount(usize),
    /// A blob hash uses an unsupported version.
    #[error("blob {index} has unsupported version {version}")]
    BlobVersion {
        /// Index of the blob hash.
        index: usize,
        /// Version byte of the blob hash.
        version: u8,
    },
    /// A proof frame is malformed or follows an ordinary frame.
    #[error("invalid EIP-8141 proof prefix: {0}")]
    Proof(#[source] Eip8141Error),
    /// The number of proofs differs from the number of proof frames.
    #[error("expected {expected} proofs, got {got}")]
    ProofCount {
        /// Number of proof frames.
        expected: usize,
        /// Number of proofs.
        got: usize,
    },
    /// A proof's length differs from the length its frame commits to.
    #[error("proof {index} differs from the length its frame commits to")]
    ProofLength {
        /// Index of the proof and its frame.
        index: usize,
    },
    /// A frame sets reserved flags.
    #[error("frame {index} has reserved flags: {flags}")]
    ReservedFlags {
        /// Index of the frame.
        index: usize,
        /// Frame flags.
        flags: u8,
    },
    /// Only sender frames may carry value.
    #[error("frame {index} carries value outside sender mode")]
    ValueOutsideSenderFrame {
        /// Index of the frame.
        index: usize,
    },
    /// Execution approval is only allowed at the transaction sender.
    #[error("frame {index} allows execution approval at a target other than the sender")]
    ExecutionApprovalTarget {
        /// Index of the frame.
        index: usize,
    },
    /// An atomic batch flag lacks a following non-verify frame or is set on a verify frame.
    #[error("invalid atomic batch flag on frame {index}")]
    AtomicBatch {
        /// Index of the frame.
        index: usize,
    },
    /// Frames in an atomic batch cannot approve execution or payment.
    #[error("frame {index} allows approval inside an atomic batch")]
    ApprovalInAtomicBatch {
        /// Index of the frame, including the terminating frame of a batch.
        index: usize,
    },
    /// An expiry verifier has invalid fields or follows another expiry verifier.
    #[error("invalid or duplicate expiry verifier at frame {index}")]
    ExpiryVerifier {
        /// Index of the frame.
        index: usize,
    },
    /// The sum of frame execution and state budgets overflows a `u64`.
    #[error("total frame gas overflows u64")]
    FrameGasOverflow,
    /// The execution reservation exceeds the transaction execution gas cap.
    #[error("execution gas {0} exceeds {MAX_TX_GAS_LIMIT_OSAKA}")]
    ExecutionGasLimit(u64),
}

static EMPTY_INPUT: Bytes = Bytes::new();

// Byte length of the fixed-size part of a `BasicFrameTransactionPayload`.
const PAYLOAD_FIXED_LENGTH: usize = 32
    + OFFSET_LENGTH
    + 8
    + Address::len_bytes()
    + OFFSET_LENGTH
    + TransactionFees::SSZ_LENGTH
    + OFFSET_LENGTH;

// Byte length of the fixed-size part of a `Transaction`: the payload and proofs offsets.
const TX_FIXED_LENGTH: usize = 2 * OFFSET_LENGTH;

// Byte length of the signing preimage: the payload root and the signing domain.
const SIGNING_PREIMAGE_LENGTH: usize = 64;

#[cfg(any(test, feature = "arbitrary"))]
const fn arbitrary_nonce_keys(
    _u: &mut arbitrary::Unstructured<'_>,
) -> arbitrary::Result<Vec<U256>> {
    Ok(Vec::new())
}

#[cfg(any(test, feature = "arbitrary"))]
fn arbitrary_frames(u: &mut arbitrary::Unstructured<'_>) -> arbitrary::Result<Vec<Frame>> {
    let mut frames = u.arbitrary::<Vec<Frame>>()?;
    frames.truncate(MAX_FRAMES);
    // Generate representable execution, state, and combined budgets for wire roundtrips.
    // Explicit malformed-budget tests construct overflowing transactions separately.
    let limit = u64::MAX / (2 * frames.len().max(1) as u64);
    for frame in &mut frames {
        frame.limits.execution = frame.limits.execution.min(limit);
        frame.limits.state = frame.limits.state.min(limit);
    }
    Ok(frames)
}

#[cfg(any(test, feature = "arbitrary"))]
fn arbitrary_proofs(u: &mut arbitrary::Unstructured<'_>) -> arbitrary::Result<Vec<Bytes>> {
    let mut proofs = u.arbitrary::<Vec<Bytes>>()?;
    proofs.truncate(MAX_FRAMES);
    Ok(proofs)
}

/// An EIP-8141 frame transaction.
///
/// Spec: the payload <https://github.com/ethereum/EIPs/blob/f3d69cfabc2c65607c8d8dd6847bf38418073f4b/EIPS/eip-8141.md#L105-L112> and its proofs <https://github.com/ethereum/EIPs/blob/f3d69cfabc2c65607c8d8dd6847bf38418073f4b/EIPS/eip-8141.md#L119-L121>, from the draft
/// [ethereum/EIPs#12845](https://github.com/ethereum/EIPs/pull/12845) at `f3d69cf`.
#[derive(Clone, Debug, Default, PartialEq, Eq, Hash)]
#[cfg_attr(any(test, feature = "arbitrary"), derive(arbitrary::Arbitrary))]
#[cfg_attr(feature = "borsh", derive(borsh::BorshSerialize, borsh::BorshDeserialize))]
#[doc(alias = "Eip8141Transaction", alias = "TransactionEip8141", alias = "Eip8141Tx")]
pub struct TxEip8141 {
    /// EIP-155 replay protection chain ID.
    pub chain_id: ChainId,
    /// Shared sequence number, or the legacy sender nonce before EIP-8250.
    pub nonce: u64,
    /// Reserved nonce keys, which must be empty, see <https://github.com/ethereum/EIPs/blob/f3d69cfabc2c65607c8d8dd6847bf38418073f4b/EIPS/eip-8141.md#L194>.
    #[cfg_attr(any(test, feature = "arbitrary"), arbitrary(with = arbitrary_nonce_keys))]
    pub nonce_keys: Vec<U256>,
    /// Intended transaction sender.
    pub sender: Address,
    /// Ordered frames to execute.
    #[cfg_attr(any(test, feature = "arbitrary"), arbitrary(with = arbitrary_frames))]
    pub frames: Vec<Frame>,
    /// EIP-8141 fee parameters.
    pub fees: TransactionFees,
    /// Blob versioned hashes.
    pub blob_versioned_hashes: Vec<B256>,
    /// Proofs of the leading proof frames, one per frame and in frame order, see <https://github.com/ethereum/EIPs/blob/f3d69cfabc2c65607c8d8dd6847bf38418073f4b/EIPS/eip-8141.md#L144>.
    #[cfg_attr(any(test, feature = "arbitrary"), arbitrary(with = arbitrary_proofs))]
    pub proofs: Vec<Bytes>,
}

#[cfg(feature = "serde")]
impl serde::Serialize for TxEip8141 {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: serde::Serializer,
    {
        #[derive(serde::Serialize)]
        #[serde(rename_all = "camelCase")]
        struct Frame<'a> {
            #[serde(with = "alloy_serde::quantity")]
            mode: u8,
            #[serde(with = "alloy_serde::quantity")]
            flags: u8,
            #[serde(skip_serializing_if = "Option::is_none")]
            target: Option<Address>,
            #[serde(with = "alloy_serde::quantity")]
            execution_gas: u64,
            #[serde(with = "alloy_serde::quantity")]
            state_gas: u64,
            value: U256,
            data: &'a Bytes,
        }

        #[derive(serde::Serialize)]
        #[serde(rename_all = "camelCase")]
        struct Transaction<'a> {
            #[serde(with = "alloy_serde::quantity")]
            chain_id: ChainId,
            #[serde(with = "alloy_serde::quantity")]
            nonce: u64,
            #[serde(skip_serializing_if = "<[U256]>::is_empty")]
            nonce_keys: &'a [U256],
            #[serde(rename = "from")]
            sender: Address,
            frames: Vec<Frame<'a>>,
            max_priority_fee_per_gas: U256,
            max_fee: U256,
            blob_versioned_hashes: &'a [B256],
            proofs: &'a [Bytes],
        }

        #[derive(serde::Serialize)]
        #[serde(rename_all = "camelCase")]
        struct Legacy<'a> {
            #[serde(with = "alloy_serde::quantity")]
            chain_id: ChainId,
            #[serde(with = "alloy_serde::quantity")]
            nonce: u64,
            nonce_keys: &'a [U256],
            sender: Address,
            frames: &'a [alloy_eips::eip8141::Frame],
            fees: &'a TransactionFees,
            blob_versioned_hashes: &'a [B256],
            proofs: &'a [Bytes],
        }

        if !serializer.is_human_readable() {
            return Legacy {
                chain_id: self.chain_id,
                nonce: self.nonce,
                nonce_keys: &self.nonce_keys,
                sender: self.sender,
                frames: &self.frames,
                fees: &self.fees,
                blob_versioned_hashes: &self.blob_versioned_hashes,
                proofs: &self.proofs,
            }
            .serialize(serializer);
        }

        let frames = self
            .frames
            .iter()
            .map(|frame| Frame {
                mode: frame.mode.into(),
                flags: frame.flags,
                target: frame.target_address(),
                execution_gas: frame.limits.execution,
                state_gas: frame.limits.state,
                value: frame.value,
                data: &frame.data,
            })
            .collect();

        Transaction {
            chain_id: self.chain_id,
            nonce: self.nonce,
            nonce_keys: &self.nonce_keys,
            sender: self.sender,
            frames,
            max_priority_fee_per_gas: self.fees.max_priority_fee_per_gas,
            max_fee: self.fees.max_fee,
            blob_versioned_hashes: &self.blob_versioned_hashes,
            proofs: &self.proofs,
        }
        .serialize(serializer)
    }
}

#[cfg(feature = "serde")]
impl<'de> serde::Deserialize<'de> for TxEip8141 {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        #[derive(serde::Deserialize)]
        #[serde(rename_all = "camelCase")]
        struct Transaction {
            #[serde(with = "alloy_serde::quantity")]
            chain_id: ChainId,
            #[serde(with = "alloy_serde::quantity")]
            nonce: u64,
            #[serde(default)]
            nonce_keys: Vec<U256>,
            sender: Address,
            frames: Vec<Frame>,
            fees: TransactionFees,
            blob_versioned_hashes: Vec<B256>,
            #[serde(default)]
            proofs: Vec<Bytes>,
        }

        /// Maps the flattened RPC frame and fee fields onto the consensus field layout.
        ///
        /// Discriminants and quantities already deserialize from their RPC encodings. A missing or
        /// `null` target becomes the zero address, which resolves to the sender.
        fn normalize_rpc(value: &mut serde_json::Value) -> Result<(), &'static str> {
            let object = value.as_object_mut().ok_or("expected EIP-8141 transaction object")?;
            if let Some(frames) = object.get_mut("frames").and_then(serde_json::Value::as_array_mut)
            {
                for frame in frames {
                    let frame = frame.as_object_mut().ok_or("expected EIP-8141 frame object")?;
                    if frame.get("target").is_none_or(serde_json::Value::is_null) {
                        frame.insert("target".to_owned(), Address::ZERO.to_string().into());
                    }
                    if frame.get("limits").is_none() {
                        let execution = frame
                            .remove("executionGas")
                            .ok_or("missing EIP-8141 frame gas limit")?;
                        let state = frame
                            .remove("stateGas")
                            .ok_or("missing EIP-8141 frame state gas limit")?;
                        let mut limits = serde_json::Map::new();
                        limits.insert("execution".to_owned(), execution);
                        limits.insert("state".to_owned(), state);
                        frame.insert("limits".to_owned(), serde_json::Value::Object(limits));
                    }
                }
            }

            if let Some(sender) = object.remove("from") {
                object.insert("sender".to_owned(), sender);
            }
            if object.contains_key("signatures") {
                return Err("EIP-8141 proof transactions have no signatures field");
            }
            if object.get("fees").is_none() {
                let mut fees = serde_json::Map::new();
                for field in ["maxFee", "maxPriorityFeePerGas"] {
                    fees.insert(
                        field.to_string(),
                        object.remove(field).ok_or("missing EIP-8141 fee field")?,
                    );
                }
                object.insert("fees".to_owned(), serde_json::Value::Object(fees));
            }
            Ok(())
        }

        if !deserializer.is_human_readable() {
            return Transaction::deserialize(deserializer).map(|tx| Self {
                chain_id: tx.chain_id,
                nonce: tx.nonce,
                nonce_keys: tx.nonce_keys,
                sender: tx.sender,
                frames: tx.frames,
                fees: tx.fees,
                blob_versioned_hashes: tx.blob_versioned_hashes,
                proofs: tx.proofs,
            });
        }

        let mut value = serde_json::Value::deserialize(deserializer)?;
        normalize_rpc(&mut value).map_err(serde::de::Error::custom)?;
        let tx = serde_json::from_value::<Transaction>(value).map_err(serde::de::Error::custom)?;
        Ok(Self {
            chain_id: tx.chain_id,
            nonce: tx.nonce,
            nonce_keys: tx.nonce_keys,
            sender: tx.sender,
            frames: tx.frames,
            fees: tx.fees,
            blob_versioned_hashes: tx.blob_versioned_hashes,
            proofs: tx.proofs,
        })
    }
}

/// An EIP-8141 frame transaction paired with its EIP-7594 blob sidecar.
///
/// The sidecar is network data and is excluded from the transaction hash. The network encoding is
/// an RLP list of the SSZ transaction as a byte string, followed by the sidecar fields, see
/// <https://github.com/ethereum/EIPs/blob/f3d69cfabc2c65607c8d8dd6847bf38418073f4b/EIPS/eip-8141.md#L1272-L1278>.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
pub struct TxEip8141WithSidecar<T> {
    /// The canonical EIP-8141 transaction.
    pub tx: TxEip8141,
    /// The EIP-7594 blob sidecar.
    pub sidecar: T,
}

/// The EIP-8141 network representation, with an optional blob sidecar.
///
/// Transactions without blob hashes are propagated in their canonical form. Transactions with
/// blob hashes use the sidecar wrapper.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
#[cfg_attr(feature = "serde", serde(untagged))]
pub enum TxEip8141Variant<T> {
    /// A canonical EIP-8141 transaction without a sidecar.
    TxEip8141(TxEip8141),
    /// An EIP-8141 transaction with its network sidecar.
    TxEip8141WithSidecar(TxEip8141WithSidecar<T>),
}

impl<T> TxEip8141Variant<T> {
    /// Returns the canonical transaction.
    pub const fn tx(&self) -> &TxEip8141 {
        match self {
            Self::TxEip8141(tx) => tx,
            Self::TxEip8141WithSidecar(tx) => tx.tx(),
        }
    }

    /// Returns the sidecar, if present.
    pub const fn sidecar(&self) -> Option<&T> {
        match self {
            Self::TxEip8141(_) => None,
            Self::TxEip8141WithSidecar(tx) => Some(tx.sidecar()),
        }
    }

    /// Returns the sidecar mutably, if present.
    pub const fn sidecar_mut(&mut self) -> Option<&mut T> {
        match self {
            Self::TxEip8141(_) => None,
            Self::TxEip8141WithSidecar(tx) => Some(&mut tx.sidecar),
        }
    }
}

impl<T> From<TxEip8141> for TxEip8141Variant<T> {
    fn from(value: TxEip8141) -> Self {
        Self::TxEip8141(value)
    }
}

impl<T> From<TxEip8141WithSidecar<T>> for TxEip8141Variant<T> {
    fn from(value: TxEip8141WithSidecar<T>) -> Self {
        Self::TxEip8141WithSidecar(value)
    }
}

impl<T> Sealable for TxEip8141Variant<T> {
    fn hash_slow(&self) -> B256 {
        self.tx().tx_hash()
    }
}

impl<T> Typed2718 for TxEip8141Variant<T> {
    fn ty(&self) -> u8 {
        FRAME_TX_TYPE
    }
}

impl<T> IsTyped2718 for TxEip8141Variant<T> {
    fn is_type(type_id: u8) -> bool {
        type_id == FRAME_TX_TYPE
    }
}

impl<T: Encodable7594 + Send + Sync> Encodable2718 for TxEip8141Variant<T> {
    fn encode_2718_len(&self) -> usize {
        match self {
            Self::TxEip8141(tx) => tx.encode_2718_len(),
            Self::TxEip8141WithSidecar(tx) => tx.encode_2718_len(),
        }
    }

    fn encode_2718(&self, out: &mut dyn BufMut) {
        match self {
            Self::TxEip8141(tx) => tx.encode_2718(out),
            Self::TxEip8141WithSidecar(tx) => tx.encode_2718(out),
        }
    }

    fn trie_hash(&self) -> B256 {
        self.tx().trie_hash()
    }

    fn encode_trie_value(&self, out: &mut dyn BufMut) {
        self.tx().encode_trie_value(out);
    }
}

impl<T: Decodable7594> Decodable2718 for TxEip8141Variant<T> {
    fn typed_decode(ty: u8, buf: &mut &[u8]) -> Eip2718Result<Self> {
        // A wrapper starts with an RLP list header, an SSZ transaction with its first offset.
        if buf.first().is_some_and(|byte| *byte >= 0xc0) {
            return TxEip8141WithSidecar::typed_decode(ty, buf).map(Self::TxEip8141WithSidecar);
        }
        let tx = TxEip8141::typed_decode(ty, buf)?;
        if !tx.blob_versioned_hashes.is_empty() {
            return Err(alloy_rlp::Error::Custom(
                "pooled frame transaction requires a blob sidecar",
            )
            .into());
        }
        Ok(Self::TxEip8141(tx))
    }

    fn fallback_decode(_buf: &mut &[u8]) -> Eip2718Result<Self> {
        Err(Eip2718Error::UnexpectedType(FRAME_TX_TYPE))
    }
}

impl<T: fmt::Debug + Send + Sync + 'static> Transaction for TxEip8141Variant<T> {
    delegate_transaction!(self => self.tx());
}

/// Immutable pooled frame transaction with its derived gas limit computed once.
/// Only sidecar mutation is exposed; canonical fields cannot invalidate the gas cache.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct CachedFrameTransaction<T> {
    inner: TxEip8141Variant<T>,
    gas_limit: u64,
}

impl<T> CachedFrameTransaction<T> {
    /// Computes the derived gas limit and freezes the canonical transaction fields.
    pub fn new(inner: TxEip8141Variant<T>) -> Self {
        let gas_limit = inner.tx().calculate_gas_limit();
        Self { inner, gas_limit }
    }

    /// Returns the canonical transaction.
    pub const fn tx(&self) -> &TxEip8141 {
        self.inner.tx()
    }

    /// Returns the sidecar, if any.
    pub const fn sidecar(&self) -> Option<&T> {
        self.inner.sidecar()
    }

    /// Mutates only network data, leaving the canonical transaction and gas cache unchanged.
    pub const fn sidecar_mut(&mut self) -> Option<&mut T> {
        self.inner.sidecar_mut()
    }

    /// Unwraps the transaction, discarding derived metadata.
    pub fn into_inner(self) -> TxEip8141Variant<T> {
        self.inner
    }

    /// Returns the cached gas limit.
    pub const fn gas_limit(&self) -> u64 {
        self.gas_limit
    }
}

impl<T> From<TxEip8141Variant<T>> for CachedFrameTransaction<T> {
    fn from(tx: TxEip8141Variant<T>) -> Self {
        Self::new(tx)
    }
}

impl<T> From<TxEip8141> for CachedFrameTransaction<T> {
    fn from(tx: TxEip8141) -> Self {
        Self::new(tx.into())
    }
}

impl<T> From<TxEip8141WithSidecar<T>> for CachedFrameTransaction<T> {
    fn from(tx: TxEip8141WithSidecar<T>) -> Self {
        Self::new(tx.into())
    }
}

impl<T> Sealable for CachedFrameTransaction<T> {
    fn hash_slow(&self) -> B256 {
        self.inner.hash_slow()
    }
}

#[cfg(any(test, feature = "arbitrary"))]
impl<'a, T: arbitrary::Arbitrary<'a>> arbitrary::Arbitrary<'a> for CachedFrameTransaction<T> {
    fn arbitrary(u: &mut arbitrary::Unstructured<'a>) -> arbitrary::Result<Self> {
        let mut tx = TxEip8141::arbitrary(u)?;
        if u.arbitrary()? {
            Ok(TxEip8141WithSidecar::new(tx, u.arbitrary()?).into())
        } else {
            // A bare pooled transaction cannot advertise blobs without their sidecar.
            tx.blob_versioned_hashes.clear();
            Ok(tx.into())
        }
    }
}

impl<T> Typed2718 for CachedFrameTransaction<T> {
    fn ty(&self) -> u8 {
        FRAME_TX_TYPE
    }
}

impl<T> IsTyped2718 for CachedFrameTransaction<T> {
    fn is_type(ty: u8) -> bool {
        ty == FRAME_TX_TYPE
    }
}

impl<T: Encodable7594 + Send + Sync> Encodable2718 for CachedFrameTransaction<T> {
    fn encode_2718_len(&self) -> usize {
        self.inner.encode_2718_len()
    }
    fn encode_2718(&self, out: &mut dyn BufMut) {
        self.inner.encode_2718(out);
    }

    fn trie_hash(&self) -> B256 {
        self.inner.trie_hash()
    }

    fn encode_trie_value(&self, out: &mut dyn BufMut) {
        self.inner.encode_trie_value(out);
    }
}

impl<T: Decodable7594> Decodable2718 for CachedFrameTransaction<T> {
    fn typed_decode(ty: u8, buf: &mut &[u8]) -> Eip2718Result<Self> {
        TxEip8141Variant::typed_decode(ty, buf).map(Self::new)
    }
    fn fallback_decode(buf: &mut &[u8]) -> Eip2718Result<Self> {
        TxEip8141Variant::fallback_decode(buf).map(Self::new)
    }
}

#[cfg(feature = "serde")]
impl<T: serde::Serialize> serde::Serialize for CachedFrameTransaction<T> {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        self.inner.serialize(serializer)
    }
}

#[cfg(feature = "serde")]
impl<'de, T: serde::Deserialize<'de>> serde::Deserialize<'de> for CachedFrameTransaction<T> {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let inner = TxEip8141Variant::deserialize(deserializer)?;
        if inner.sidecar().is_none() && !inner.tx().blob_versioned_hashes.is_empty() {
            return Err(serde::de::Error::custom(
                "pooled frame transaction requires a blob sidecar",
            ));
        }
        Ok(Self::new(inner))
    }
}

impl<T: fmt::Debug + Send + Sync + 'static> Transaction for CachedFrameTransaction<T> {
    fn frame_transaction(&self) -> Option<&TxEip8141> {
        Some(self.tx())
    }

    fn chain_id(&self) -> Option<ChainId> {
        self.tx().chain_id()
    }

    fn nonce(&self) -> u64 {
        self.tx().nonce()
    }

    fn gas_limit(&self) -> u64 {
        self.gas_limit
    }

    fn gas_price(&self) -> Option<u128> {
        self.tx().gas_price()
    }

    fn max_fee_per_gas(&self) -> u128 {
        self.tx().max_fee_per_gas()
    }

    fn max_fee_per_gas_u256(&self) -> U256 {
        self.tx().max_fee_per_gas_u256()
    }

    fn max_priority_fee_per_gas(&self) -> Option<u128> {
        self.tx().max_priority_fee_per_gas()
    }

    fn max_priority_fee_per_gas_u256(&self) -> Option<U256> {
        self.tx().max_priority_fee_per_gas_u256()
    }

    fn max_fee_per_blob_gas(&self) -> Option<u128> {
        self.tx().max_fee_per_blob_gas()
    }

    fn max_fee_per_blob_gas_u256(&self) -> Option<U256> {
        self.tx().max_fee_per_blob_gas_u256()
    }

    fn priority_fee_or_price(&self) -> u128 {
        self.tx().priority_fee_or_price()
    }

    fn priority_fee_or_price_u256(&self) -> U256 {
        self.tx().priority_fee_or_price_u256()
    }

    fn effective_gas_price(&self, base_fee: Option<u64>) -> u128 {
        self.tx().effective_gas_price(base_fee)
    }

    fn effective_gas_price_u256(&self, base_fee: Option<u64>) -> U256 {
        self.tx().effective_gas_price_u256(base_fee)
    }

    fn is_dynamic_fee(&self) -> bool {
        true
    }

    fn kind(&self) -> TxKind {
        self.tx().kind()
    }

    fn is_create(&self) -> bool {
        false
    }

    fn value(&self) -> U256 {
        U256::ZERO
    }

    fn input(&self) -> &Bytes {
        self.tx().input()
    }

    fn access_list(&self) -> Option<&alloy_eips::eip2930::AccessList> {
        None
    }

    fn blob_versioned_hashes(&self) -> Option<&[B256]> {
        Some(&self.tx().blob_versioned_hashes)
    }

    fn authorization_list(&self) -> Option<&[SignedAuthorization]> {
        None
    }
}

impl<T> TxEip8141WithSidecar<T> {
    /// Creates a frame transaction with a network sidecar.
    pub const fn new(tx: TxEip8141, sidecar: T) -> Self {
        Self { tx, sidecar }
    }

    /// Returns the canonical transaction.
    pub const fn tx(&self) -> &TxEip8141 {
        &self.tx
    }

    /// Returns the sidecar.
    pub const fn sidecar(&self) -> &T {
        &self.sidecar
    }

    /// Splits the transaction and sidecar.
    pub fn into_parts(self) -> (TxEip8141, T) {
        (self.tx, self.sidecar)
    }
}

impl<T> Sealable for TxEip8141WithSidecar<T> {
    fn hash_slow(&self) -> B256 {
        self.tx.tx_hash()
    }
}

impl<T> Typed2718 for TxEip8141WithSidecar<T> {
    fn ty(&self) -> u8 {
        FRAME_TX_TYPE
    }
}

impl<T: Encodable7594> TxEip8141WithSidecar<T> {
    // Returns the header of the RLP list holding the transaction bytes and the sidecar fields.
    fn rlp_header(&self) -> Header {
        let tx = Header { list: false, payload_length: self.tx.ssz_len() }.length_with_payload();
        Header { list: true, payload_length: tx + self.sidecar.encode_7594_len() }
    }
}

impl<T: Encodable7594 + Send + Sync> Encodable2718 for TxEip8141WithSidecar<T> {
    fn encode_2718_len(&self) -> usize {
        1 + self.rlp_header().length_with_payload()
    }

    fn encode_2718(&self, out: &mut dyn BufMut) {
        out.put_u8(FRAME_TX_TYPE);
        self.rlp_header().encode(out);
        Header { list: false, payload_length: self.tx.ssz_len() }.encode(out);
        self.tx.ssz_encode(out);
        self.sidecar.encode_7594(out);
    }

    fn trie_hash(&self) -> B256 {
        self.tx.trie_hash()
    }

    fn encode_trie_value(&self, out: &mut dyn BufMut) {
        self.tx.encode_trie_value(out);
    }
}

impl<T: Decodable7594> Decodable2718 for TxEip8141WithSidecar<T> {
    fn typed_decode(ty: u8, buf: &mut &[u8]) -> Eip2718Result<Self> {
        if ty != FRAME_TX_TYPE {
            return Err(Eip2718Error::UnexpectedType(ty));
        }
        let mut fields = Header::decode_bytes(buf, true)?;
        let mut tx = Header::decode_bytes(&mut fields, false)?;
        let tx = TxEip8141::typed_decode(ty, &mut tx)?;
        let sidecar = T::decode_7594(&mut fields)?;
        if !fields.is_empty() {
            return Err(alloy_rlp::Error::UnexpectedLength.into());
        }
        Ok(Self { tx, sidecar })
    }

    fn fallback_decode(_buf: &mut &[u8]) -> Eip2718Result<Self> {
        Err(Eip2718Error::UnexpectedType(FRAME_TX_TYPE))
    }
}

impl<T: fmt::Debug + Send + Sync + 'static> Transaction for TxEip8141WithSidecar<T> {
    delegate_transaction!(self => &self.tx);
}

impl TxEip8141 {
    /// Get the transaction type.
    #[doc(alias = "transaction_type")]
    pub const fn tx_type() -> u8 {
        FRAME_TX_TYPE
    }

    /// Returns a borrowed view for validation and gas accounting.
    pub fn as_frame_ref(&self) -> TxEip8141Ref<'_> {
        TxEip8141Ref {
            sender: self.sender,
            nonce: self.nonce,
            nonce_keys: &self.nonce_keys,
            frames: &self.frames,
            fees: &self.fees,
            blob_versioned_hashes: &self.blob_versioned_hashes,
            proofs: &self.proofs,
        }
    }

    /// Validates the structural constraints without executing a frame.
    pub fn validate(&self) -> Result<(), TxEip8141ValidationError> {
        self.as_frame_ref().validate()
    }

    /// Returns execution and state reservations, including intrinsic costs and the calldata floor.
    pub fn gas_limits(&self) -> FrameLimits {
        FrameLimits {
            execution: self
                .calculate_execution_gas_limit_with_token_cost(FRAME_TX_DATA_TOKEN_STANDARD_COST)
                .max(self.calculate_calldata_floor()),
            state: self.total_frame_state_gas_limit(),
        }
    }

    /// Returns the total execution and state reservation with saturating arithmetic.
    pub fn gas_limit(&self) -> u64 {
        let limits = self.gas_limits();
        limits.execution.saturating_add(limits.state)
    }

    /// Returns the EIP-2718 encoded transaction length.
    pub fn eip2718_encoded_length(&self) -> usize {
        1 + self.ssz_len()
    }

    /// EIP-2718 encodes the transaction: the type, then the SSZ `Transaction`.
    pub fn eip2718_encode(&self, out: &mut dyn BufMut) {
        out.put_u8(FRAME_TX_TYPE);
        self.ssz_encode(out);
    }

    /// Writes the signing preimage: the payload root, then the EIP-8141 signing domain.
    ///
    /// The [signature hash](Self::signature_hash) is the SHA-256 hash of the preimage.
    pub fn encode_for_signing(&self, out: &mut dyn BufMut) {
        out.put_slice(self.payload_root().as_slice());
        out.put_slice(&DOMAIN_FRAME_TX);
        out.put_bytes(0, B256::len_bytes() - DOMAIN_FRAME_TX.len());
    }

    /// Returns the length of the signing preimage.
    pub const fn payload_len_for_signature(&self) -> usize {
        SIGNING_PREIMAGE_LENGTH
    }

    /// Returns the hash tree root of the payload, the transaction without its proofs.
    pub fn payload_root(&self) -> B256 {
        let nonce_keys: Vec<u8> =
            self.nonce_keys.iter().flat_map(U256::to_le_bytes::<{ U256::BYTES }>).collect();
        let blob_versioned_hashes: Vec<u8> =
            self.blob_versioned_hashes.iter().flat_map(|hash| hash.0).collect();
        ssz::union_root(ssz::progressive_container_root([
            ssz::u256_root(U256::from(self.chain_id)),
            ssz::chunk_list_root(&nonce_keys),
            ssz::u64_root(self.nonce),
            ssz::address_root(self.sender),
            ssz::list_root(&self.frames),
            self.fees.tree_root(),
            ssz::chunk_list_root(&blob_versioned_hashes),
        ]))
    }

    /// Calculates the EIP-8141 signature hash, which covers the payload but not the proofs.
    ///
    /// Spec: <https://github.com/ethereum/EIPs/blob/f3d69cfabc2c65607c8d8dd6847bf38418073f4b/EIPS/eip-8141.md#L382-L391>.
    pub fn signature_hash(&self) -> B256 {
        ssz::signing_hash(self.payload_root())
    }

    /// Calculates the transaction hash, the hash of the type and the hash tree root.
    ///
    /// Spec: <https://github.com/ethereum/EIPs/blob/f3d69cfabc2c65607c8d8dd6847bf38418073f4b/EIPS/eip-8141.md#L393-L404>.
    pub fn tx_hash(&self) -> B256 {
        keccak256(self.trie_value())
    }

    // Returns the value committed to in the transactions trie: the type and the hash tree root.
    fn trie_value(&self) -> [u8; 1 + B256::len_bytes()] {
        let mut value = [FRAME_TX_TYPE; 1 + B256::len_bytes()];
        value[1..].copy_from_slice(self.tree_root().as_slice());
        value
    }

    // Returns the length of the SSZ `TransactionPayload`, its union selector included.
    fn payload_len(&self) -> usize {
        1 + PAYLOAD_FIXED_LENGTH
            + self.nonce_keys.len() * U256::BYTES
            + ssz::list_len(&self.frames)
            + self.blob_versioned_hashes.len() * B256::len_bytes()
    }

    // Writes the SSZ `TransactionPayload`.
    fn encode_payload(&self, out: &mut dyn BufMut) {
        let nonce_keys_end = PAYLOAD_FIXED_LENGTH + self.nonce_keys.len() * U256::BYTES;
        let frames_end = nonce_keys_end + ssz::list_len(&self.frames);
        out.put_u8(UNION_SELECTOR);
        out.put_slice(&U256::from(self.chain_id).to_le_bytes::<{ U256::BYTES }>());
        ssz::put_offset(PAYLOAD_FIXED_LENGTH, out);
        out.put_u64_le(self.nonce);
        out.put_slice(self.sender.as_slice());
        ssz::put_offset(nonce_keys_end, out);
        self.fees.ssz_encode(out);
        ssz::put_offset(frames_end, out);
        for key in &self.nonce_keys {
            out.put_slice(&key.to_le_bytes::<{ U256::BYTES }>());
        }
        ssz::encode_list(&self.frames, out);
        for hash in &self.blob_versioned_hashes {
            out.put_slice(hash.as_slice());
        }
    }

    /// Returns the first sender frame, if present.
    pub fn first_sender_frame(&self) -> Option<&Frame> {
        self.frames.iter().find(|frame| frame.mode == FrameMode::Sender)
    }

    /// Resolves a frame target against this transaction.
    ///
    /// An empty frame target resolves to the transaction sender.
    pub fn resolve_frame_target(&self, frame: &Frame) -> Address {
        frame.resolved_target(self.sender)
    }

    /// Resolves the target for the frame at `index`.
    pub fn resolve_frame_target_at(&self, index: usize) -> Option<Address> {
        self.frames.get(index).map(|frame| self.resolve_frame_target(frame))
    }

    /// Returns whether the frame at `index` is an expiry verifier frame.
    pub fn is_expiry_verifier_frame(&self, index: usize) -> bool {
        self.frames.get(index).is_some_and(Frame::is_expiry_verifier)
    }

    /// See [`TxEip8141Ref::total_frame_gas_limit`].
    pub fn total_frame_gas_limit(&self) -> u64 {
        self.as_frame_ref().total_frame_gas_limit()
    }

    /// See [`TxEip8141Ref::total_frame_execution_gas_limit`].
    pub fn total_frame_execution_gas_limit(&self) -> u64 {
        self.as_frame_ref().total_frame_execution_gas_limit()
    }

    /// See [`TxEip8141Ref::total_frame_state_gas_limit`].
    pub fn total_frame_state_gas_limit(&self) -> u64 {
        self.as_frame_ref().total_frame_state_gas_limit()
    }

    /// See [`TxEip8141Ref::value_transfer_gas`].
    pub fn value_transfer_gas(&self) -> u64 {
        self.as_frame_ref().value_transfer_gas()
    }

    /// See [`TxEip8141Ref::frame_calldata_tokens`].
    pub fn frame_calldata_tokens(&self) -> u64 {
        self.as_frame_ref().frame_calldata_tokens()
    }

    /// See [`TxEip8141Ref::frame_calldata_len`].
    pub fn frame_calldata_len(&self) -> u64 {
        self.as_frame_ref().frame_calldata_len()
    }

    /// See [`TxEip8141Ref::calculate_execution_gas_limit_with_token_cost`].
    pub fn calculate_execution_gas_limit_with_token_cost(&self, data_token_cost: u64) -> u64 {
        self.as_frame_ref().calculate_execution_gas_limit_with_token_cost(data_token_cost)
    }

    /// See [`TxEip8141Ref::calculate_gas_limit_with_token_cost`].
    pub fn calculate_gas_limit_with_token_cost(&self, data_token_cost: u64) -> u64 {
        self.as_frame_ref().calculate_gas_limit_with_token_cost(data_token_cost)
    }

    /// See [`TxEip8141Ref::calculate_gas_limit`].
    pub fn calculate_gas_limit(&self) -> u64 {
        self.as_frame_ref().calculate_gas_limit()
    }

    /// See [`TxEip8141Ref::calculate_calldata_floor`].
    pub fn calculate_calldata_floor(&self) -> u64 {
        self.as_frame_ref().calculate_calldata_floor()
    }

    /// Calculates a heuristic for the in-memory size of the [TxEip8141] transaction.
    #[inline]
    pub fn size(&self) -> usize {
        size_of::<Self>()
            + self.nonce_keys.capacity() * size_of::<U256>()
            + self.frames.capacity() * size_of::<Frame>()
            + self.blob_versioned_hashes.capacity() * size_of::<B256>()
            + self.proofs.capacity() * size_of::<Bytes>()
            + self.frames.iter().map(|frame| frame.data.len()).sum::<usize>()
            + self.proofs.iter().map(|proof| proof.len()).sum::<usize>()
    }
}

/// Borrowed frame fields for allocation-free structural validation and gas accounting.
#[derive(Clone, Copy, Debug)]
pub struct TxEip8141Ref<'a> {
    /// Transaction sender.
    pub sender: Address,
    /// Shared nonce sequence.
    pub nonce: u64,
    /// Reserved nonce keys, which must be empty.
    pub nonce_keys: &'a [U256],
    /// Frame list.
    pub frames: &'a [Frame],
    /// Fee parameters.
    pub fees: &'a TransactionFees,
    /// Blob hashes.
    pub blob_versioned_hashes: &'a [B256],
    /// Proofs of the leading proof frames.
    pub proofs: &'a [Bytes],
}

impl TxEip8141Ref<'_> {
    /// Validates the structural constraints that can be checked without executing a frame.
    ///
    /// Cryptographic proof validity is checked by the selected verifier. This method only rejects
    /// malformed transactions that must not reach signing, pooling, or execution.
    pub fn validate(&self) -> Result<(), TxEip8141ValidationError> {
        if !self.nonce_keys.is_empty() {
            return Err(TxEip8141ValidationError::NonceKeys("nonce keys must be empty"));
        }
        validate_frame_count(self.frames.len())?;
        if self.nonce == u64::MAX {
            return Err(TxEip8141ValidationError::ExhaustedLegacyNonce);
        }
        validate_blobs(self.blob_versioned_hashes)?;
        let proof_frames =
            validate_proof_prefix(self.frames).map_err(TxEip8141ValidationError::Proof)?;
        validate_proofs(&self.frames[..proof_frames], self.proofs)?;
        validate_frames(self.frames, self.sender)?;
        validate_execution_gas(
            self.calculate_execution_gas_limit_with_token_cost(FRAME_TX_DATA_TOKEN_STANDARD_COST)
                .max(self.calculate_calldata_floor()),
        )
    }

    /// Returns the sum of all frame gas limits.
    pub fn total_frame_gas_limit(&self) -> u64 {
        self.frames.iter().fold(0u64, |acc, frame| {
            acc.saturating_add(frame.limits.execution.saturating_add(frame.limits.state))
        })
    }

    /// Returns the sum of all frame execution gas limits.
    pub fn total_frame_execution_gas_limit(&self) -> u64 {
        self.frames.iter().fold(0u64, |acc, frame| acc.saturating_add(frame.limits.execution))
    }

    /// Returns the sum of all frame state gas limits.
    pub fn total_frame_state_gas_limit(&self) -> u64 {
        self.frames.iter().fold(0u64, |acc, frame| acc.saturating_add(frame.limits.state))
    }

    /// Returns the intrinsic value-transfer cost for frames with an explicit non-sender target.
    pub fn value_transfer_gas(&self) -> u64 {
        self.frames.iter().fold(0u64, |acc, frame| {
            let costs =
                if !frame.value.is_zero() && frame.resolved_target(self.sender) != self.sender {
                    TX_VALUE_COST
                } else {
                    0
                };
            acc.saturating_add(costs)
        })
    }

    /// Returns the EIP-7623 token count of the frame transaction's charged byte fields.
    ///
    /// A proof frame's claim is charged as calldata and its proof as four tokens per byte, a price
    /// that depends only on the proof length the signature hash commits to, see <https://github.com/ethereum/EIPs/blob/f3d69cfabc2c65607c8d8dd6847bf38418073f4b/EIPS/eip-8141.md#L591-L597>.
    pub fn frame_calldata_tokens(&self) -> u64 {
        self.frames.iter().enumerate().fold(0u64, |acc, (index, frame)| {
            let tokens = if frame.mode == FrameMode::Proof {
                let claim = &frame.data[..frame.data.len().min(PROOF_CLAIM_LENGTH)];
                tokens_in_calldata(claim).saturating_add(self.proof_len(index).saturating_mul(4))
            } else {
                tokens_in_calldata(&frame.data)
            };
            acc.saturating_add(tokens)
        })
    }

    /// Returns the byte length of the frame transaction's charged byte fields.
    pub fn frame_calldata_len(&self) -> u64 {
        self.frames.iter().enumerate().fold(0u64, |acc, (index, frame)| {
            let len = if frame.mode == FrameMode::Proof {
                let claim_len = frame.data.len().min(PROOF_CLAIM_LENGTH) as u64;
                claim_len.saturating_add(self.proof_len(index))
            } else {
                frame.data.len() as u64
            };
            acc.saturating_add(len)
        })
    }

    // Returns the length of the proof at `index`, or zero if it is missing.
    fn proof_len(&self, index: usize) -> u64 {
        self.proofs.get(index).map_or(0, |proof| proof.len() as u64)
    }

    /// Calculates the execution gas portion with the provided calldata token gas cost.
    pub fn calculate_execution_gas_limit_with_token_cost(&self, data_token_cost: u64) -> u64 {
        FRAME_TX_INTRINSIC_COST
            .saturating_add((self.frames.len() as u64).saturating_mul(FRAME_TX_PER_FRAME_COST))
            .saturating_add(self.frame_calldata_tokens().saturating_mul(data_token_cost))
            .saturating_add(self.value_transfer_gas())
            .saturating_add(self.total_frame_execution_gas_limit())
    }

    /// Calculates the frame transaction gas limit with the provided calldata token gas cost.
    pub fn calculate_gas_limit_with_token_cost(&self, data_token_cost: u64) -> u64 {
        self.calculate_execution_gas_limit_with_token_cost(data_token_cost)
            .saturating_add(self.total_frame_state_gas_limit())
    }

    /// Calculates the derived total gas limit of this frame transaction.
    pub fn calculate_gas_limit(&self) -> u64 {
        let standard = self.calculate_gas_limit_with_token_cost(FRAME_TX_DATA_TOKEN_STANDARD_COST);
        standard
            .max(self.calculate_calldata_floor().saturating_add(self.total_frame_state_gas_limit()))
    }

    /// Calculates the calldata floor gas for this frame transaction.
    ///
    /// Prices every encoded frame byte, counting a proof frame's proof beside it, see
    /// <https://github.com/ethereum/EIPs/blob/4ac9c0fd0/EIPS/eip-8141.md#L557-L559>.
    pub fn calculate_calldata_floor(&self) -> u64 {
        let content_bytes = self.frames.iter().enumerate().fold(0u64, |bytes, (index, frame)| {
            let proof_len = if frame.mode == FrameMode::Proof { self.proof_len(index) } else { 0 };
            bytes.saturating_add(frame.ssz_len() as u64).saturating_add(proof_len)
        });
        FRAME_TX_INTRINSIC_COST
            .saturating_add(content_bytes.saturating_mul(FRAME_TX_FLOOR_GAS_PER_BYTE))
    }
}

impl Typed2718 for TxEip8141 {
    fn ty(&self) -> u8 {
        Self::tx_type()
    }
}

impl IsTyped2718 for TxEip8141 {
    fn is_type(type_id: u8) -> bool {
        matches!(type_id, FRAME_TX_TYPE)
    }
}

impl Sealable for TxEip8141 {
    fn hash_slow(&self) -> B256 {
        self.tx_hash()
    }
}

impl Encodable2718 for TxEip8141 {
    fn encode_2718_len(&self) -> usize {
        self.eip2718_encoded_length()
    }

    fn encode_2718(&self, out: &mut dyn BufMut) {
        self.eip2718_encode(out);
    }

    fn trie_hash(&self) -> B256 {
        self.tx_hash()
    }

    fn encode_trie_value(&self, out: &mut dyn BufMut) {
        out.put_slice(&self.trie_value());
    }
}

impl Decodable2718 for TxEip8141 {
    fn typed_decode(ty: u8, buf: &mut &[u8]) -> Eip2718Result<Self> {
        if ty != Self::tx_type() {
            return Err(Eip2718Error::UnexpectedType(ty));
        }
        // The SSZ transaction spans the rest of the input, which callers bound to one envelope.
        let tx = Self::ssz_decode(buf).map_err(ssz_error)?;
        *buf = &[];

        // Reject malformed budgets before gas-limit derivation can saturate and trigger
        // an unrelated block-capacity error.
        validate_frame_gas_limits(&tx.frames).map_err(alloy_rlp::Error::Custom)?;
        Ok(tx)
    }

    fn fallback_decode(_buf: &mut &[u8]) -> Eip2718Result<Self> {
        Err(Eip2718Error::UnexpectedType(Self::tx_type()))
    }
}

// Spec: <https://github.com/ethereum/EIPs/blob/f3d69cfabc2c65607c8d8dd6847bf38418073f4b/EIPS/eip-8141.md#L119-L126>, with the canonical encoding required by <https://github.com/ethereum/EIPs/blob/f3d69cfabc2c65607c8d8dd6847bf38418073f4b/EIPS/eip-8141.md#L192>.
impl Ssz for TxEip8141 {
    fn ssz_len(&self) -> usize {
        TX_FIXED_LENGTH + self.payload_len() + ssz::list_len(&self.proofs)
    }

    fn ssz_encode(&self, out: &mut dyn BufMut) {
        ssz::put_offset(TX_FIXED_LENGTH, out);
        ssz::put_offset(TX_FIXED_LENGTH + self.payload_len(), out);
        self.encode_payload(out);
        ssz::encode_list(&self.proofs, out);
    }

    fn ssz_decode(bytes: &[u8]) -> Result<Self, Eip8141Error> {
        let mut decoder = ContainerDecoder::new(bytes);
        decoder.offset()?;
        decoder.offset()?;
        let [payload, proofs] = decoder.finish()?;

        let mut decoder = ContainerDecoder::new(ssz::decode_union(payload)?);
        let chain_id = u64::try_from(decoder.u256()?)
            .map_err(|_| Eip8141Error::InvalidSsz("chain ID exceeds 64 bits"))?;
        decoder.offset()?;
        let nonce = decoder.u64()?;
        let sender = decoder.address()?;
        decoder.offset()?;
        let fees =
            TransactionFees::ssz_decode(&decoder.fixed::<{ TransactionFees::SSZ_LENGTH }>()?)?;
        decoder.offset()?;
        let [nonce_keys, frames, blob_versioned_hashes] = decoder.finish()?;

        Ok(Self {
            chain_id,
            nonce,
            nonce_keys: ssz::decode_chunks(nonce_keys)?.map(U256::from_le_bytes).collect(),
            sender,
            frames: ssz::decode_list(frames, MAX_FRAMES)?,
            fees,
            blob_versioned_hashes: ssz::decode_chunks(blob_versioned_hashes)?
                .map(B256::new)
                .collect(),
            proofs: ssz::decode_list(proofs, MAX_FRAMES)?,
        })
    }

    /// The root of the `Transaction`, which covers the payload and the proofs.
    fn tree_root(&self) -> B256 {
        ssz::container_root([self.payload_root(), ssz::list_root(&self.proofs)])
    }
}

impl Transaction for TxEip8141 {
    fn frame_transaction(&self) -> Option<&TxEip8141> {
        Some(self)
    }

    #[inline]
    fn chain_id(&self) -> Option<ChainId> {
        Some(self.chain_id)
    }

    #[inline]
    fn nonce(&self) -> u64 {
        self.nonce
    }

    #[inline]
    fn gas_limit(&self) -> u64 {
        self.calculate_gas_limit()
    }

    #[inline]
    fn gas_price(&self) -> Option<u128> {
        None
    }

    #[inline]
    fn max_fee_per_gas(&self) -> u128 {
        (self.fees.max_fee / U256::from(self.gas_limit().max(1))).saturating_to()
    }

    fn max_fee_per_gas_u256(&self) -> U256 {
        self.fees.max_fee / U256::from(self.gas_limit().max(1))
    }

    #[inline]
    fn max_priority_fee_per_gas(&self) -> Option<u128> {
        Some(self.fees.max_priority_fee_per_gas.saturating_to())
    }

    fn max_priority_fee_per_gas_u256(&self) -> Option<U256> {
        Some(self.fees.max_priority_fee_per_gas)
    }

    #[inline]
    fn max_fee_per_blob_gas(&self) -> Option<u128> {
        (!self.blob_versioned_hashes.is_empty()).then_some(u128::MAX)
    }

    fn max_fee_per_blob_gas_u256(&self) -> Option<U256> {
        (!self.blob_versioned_hashes.is_empty()).then_some(U256::MAX)
    }

    #[inline]
    fn priority_fee_or_price(&self) -> u128 {
        self.fees.max_priority_fee_per_gas.saturating_to()
    }

    fn priority_fee_or_price_u256(&self) -> U256 {
        self.fees.max_priority_fee_per_gas
    }

    fn effective_gas_price(&self, base_fee: Option<u64>) -> u128 {
        self.effective_gas_price_u256(base_fee).saturating_to()
    }

    fn effective_gas_price_u256(&self, base_fee: Option<u64>) -> U256 {
        let cap = self.max_fee_per_gas_u256();
        base_fee.map_or(cap, |base_fee| {
            U256::from(base_fee).saturating_add(self.fees.max_priority_fee_per_gas).min(cap)
        })
    }

    #[inline]
    fn is_dynamic_fee(&self) -> bool {
        true
    }

    #[inline]
    fn kind(&self) -> TxKind {
        self.sender.into()
    }

    #[inline]
    fn is_create(&self) -> bool {
        false
    }

    #[inline]
    fn value(&self) -> U256 {
        U256::ZERO
    }

    #[inline]
    fn input(&self) -> &Bytes {
        &EMPTY_INPUT
    }

    #[inline]
    fn access_list(&self) -> Option<&alloy_eips::eip2930::AccessList> {
        None
    }

    #[inline]
    fn blob_versioned_hashes(&self) -> Option<&[B256]> {
        Some(&self.blob_versioned_hashes)
    }

    #[inline]
    fn authorization_list(&self) -> Option<&[SignedAuthorization]> {
        None
    }
}

// Maps an SSZ decoding error to the RLP error type of EIP-2718 decoding.
pub(crate) const fn ssz_error(error: Eip8141Error) -> alloy_rlp::Error {
    match error {
        Eip8141Error::InvalidSsz(message) => alloy_rlp::Error::Custom(message),
        _ => alloy_rlp::Error::Custom("invalid EIP-8141 field"),
    }
}

fn validate_frame_gas_limits(frames: &[Frame]) -> Result<(), &'static str> {
    let mut execution_gas = 0u64;
    let mut state_gas = 0u64;
    for frame in frames {
        execution_gas = execution_gas
            .checked_add(frame.limits.execution)
            .ok_or("invalid EIP-8141 frame format: total execution gas exceeds 64 bits")?;
        state_gas = state_gas
            .checked_add(frame.limits.state)
            .ok_or("invalid EIP-8141 frame format: total state gas exceeds 64 bits")?;
    }
    execution_gas
        .checked_add(state_gas)
        .ok_or("invalid EIP-8141 frame format: combined execution and state gas exceeds 64 bits")?;
    Ok(())
}

const fn validate_frame_count(count: usize) -> Result<(), TxEip8141ValidationError> {
    if count == 0 || count > MAX_FRAMES {
        return Err(TxEip8141ValidationError::FrameCount(count));
    }
    Ok(())
}

fn validate_blobs(hashes: &[B256]) -> Result<(), TxEip8141ValidationError> {
    use TxEip8141ValidationError as Error;

    if hashes.len() as u64 > MAX_BLOBS_PER_TX_FUSAKA {
        return Err(Error::BlobCount(hashes.len()));
    }
    for (index, hash) in hashes.iter().enumerate() {
        if hash[0] != VERSIONED_HASH_VERSION_KZG {
            return Err(Error::BlobVersion { index, version: hash[0] });
        }
    }
    Ok(())
}

// Checks that each proof frame has a proof of the length it commits to, see <https://github.com/ethereum/EIPs/blob/f3d69cfabc2c65607c8d8dd6847bf38418073f4b/EIPS/eip-8141.md#L201> and
// <https://github.com/ethereum/EIPs/blob/f3d69cfabc2c65607c8d8dd6847bf38418073f4b/EIPS/eip-8141.md#L219>.
fn validate_proofs(
    proof_frames: &[Frame],
    proofs: &[Bytes],
) -> Result<(), TxEip8141ValidationError> {
    if proofs.len() != proof_frames.len() {
        return Err(TxEip8141ValidationError::ProofCount {
            expected: proof_frames.len(),
            got: proofs.len(),
        });
    }
    for (index, (frame, proof)) in proof_frames.iter().zip(proofs).enumerate() {
        if frame.proof().is_none_or(|claim| u32::try_from(proof.len()) != Ok(claim.proof_len)) {
            return Err(TxEip8141ValidationError::ProofLength { index });
        }
    }
    Ok(())
}

/// Checks frame fields and the rules that depend on surrounding frames.
fn validate_frames(frames: &[Frame], sender: Address) -> Result<(), TxEip8141ValidationError> {
    let mut frame_gas = 0;
    let mut seen_expiry_verifier = false;
    let mut previous_atomic = false;
    for (index, frame) in frames.iter().enumerate() {
        validate_frame_fields(frame, sender, index)?;
        validate_atomic_batch(frame, frames.get(index + 1), previous_atomic, index)?;
        validate_expiry_verifier(frame, seen_expiry_verifier, index)?;
        frame_gas = checked_frame_gas(frame_gas, frame.limits)?;
        previous_atomic = frame.is_atomic_batch();
        seen_expiry_verifier |= frame.is_expiry_verifier();
    }
    Ok(())
}

fn validate_frame_fields(
    frame: &Frame,
    sender: Address,
    index: usize,
) -> Result<(), TxEip8141ValidationError> {
    use TxEip8141ValidationError as Error;

    if frame.has_reserved_flags() {
        return Err(Error::ReservedFlags { index, flags: frame.flags });
    }
    if !frame.value.is_zero() && frame.mode != FrameMode::Sender {
        return Err(Error::ValueOutsideSenderFrame { index });
    }
    if matches!(
        frame.allowed_scope(),
        ApprovalScope::Execution | ApprovalScope::ExecutionAndPayment
    ) && frame.resolved_target(sender) != sender
    {
        return Err(Error::ExecutionApprovalTarget { index });
    }
    Ok(())
}

fn validate_atomic_batch(
    frame: &Frame,
    next: Option<&Frame>,
    previous_atomic: bool,
    index: usize,
) -> Result<(), TxEip8141ValidationError> {
    use TxEip8141ValidationError as Error;

    let atomic = frame.is_atomic_batch();
    if atomic
        && (frame.mode == FrameMode::Verify
            || next.is_none_or(|next| next.mode == FrameMode::Verify))
    {
        return Err(Error::AtomicBatch { index });
    }
    if (atomic || previous_atomic) && frame.allowed_scope() != ApprovalScope::None {
        return Err(Error::ApprovalInAtomicBatch { index });
    }
    Ok(())
}

fn validate_expiry_verifier(
    frame: &Frame,
    seen_expiry_verifier: bool,
    index: usize,
) -> Result<(), TxEip8141ValidationError> {
    if frame.is_expiry_verifier()
        && (seen_expiry_verifier || !frame.has_valid_expiry_verifier_fields())
    {
        return Err(TxEip8141ValidationError::ExpiryVerifier { index });
    }
    Ok(())
}

fn checked_frame_gas(total: u64, limits: FrameLimits) -> Result<u64, TxEip8141ValidationError> {
    total
        .checked_add(limits.execution)
        .and_then(|gas| gas.checked_add(limits.state))
        .ok_or(TxEip8141ValidationError::FrameGasOverflow)
}

const fn validate_execution_gas(execution: u64) -> Result<(), TxEip8141ValidationError> {
    if execution > MAX_TX_GAS_LIMIT_OSAKA {
        return Err(TxEip8141ValidationError::ExecutionGasLimit(execution));
    }
    Ok(())
}

/// Bincode-compatible [`TxEip8141`] serde implementation.
#[cfg(all(feature = "serde", feature = "serde-bincode-compat"))]
pub(super) mod serde_bincode_compat {
    use alloc::borrow::Cow;
    use alloy_eips::eip8141::{Frame, TransactionFees};
    use alloy_primitives::{Address, Bytes, ChainId, B256, U256};
    use serde::{Deserialize, Deserializer, Serialize, Serializer};
    use serde_with::{DeserializeAs, SerializeAs};

    /// Bincode-compatible [`super::TxEip8141`] serde implementation.
    ///
    /// Intended to use with the [`serde_with::serde_as`] macro in the following way:
    /// ```rust
    /// use alloy_consensus::{serde_bincode_compat, TxEip8141};
    /// use serde::{Deserialize, Serialize};
    /// use serde_with::serde_as;
    ///
    /// #[serde_as]
    /// #[derive(Serialize, Deserialize)]
    /// struct Data {
    ///     #[serde_as(as = "serde_bincode_compat::transaction::TxEip8141")]
    ///     transaction: TxEip8141,
    /// }
    /// ```
    #[derive(Debug, Serialize, Deserialize)]
    pub struct TxEip8141<'a> {
        chain_id: ChainId,
        nonce: u64,
        nonce_keys: Cow<'a, [U256]>,
        sender: Address,
        frames: Cow<'a, [Frame]>,
        fees: TransactionFees,
        blob_versioned_hashes: Cow<'a, [B256]>,
        proofs: Cow<'a, [Bytes]>,
    }

    impl<'a> From<&'a super::TxEip8141> for TxEip8141<'a> {
        fn from(value: &'a super::TxEip8141) -> Self {
            Self {
                chain_id: value.chain_id,
                nonce: value.nonce,
                nonce_keys: Cow::Borrowed(value.nonce_keys.as_slice()),
                sender: value.sender,
                frames: Cow::Borrowed(value.frames.as_slice()),
                fees: value.fees,
                blob_versioned_hashes: Cow::Borrowed(value.blob_versioned_hashes.as_slice()),
                proofs: Cow::Borrowed(value.proofs.as_slice()),
            }
        }
    }

    impl<'a> From<TxEip8141<'a>> for super::TxEip8141 {
        fn from(value: TxEip8141<'a>) -> Self {
            Self {
                chain_id: value.chain_id,
                nonce: value.nonce,
                nonce_keys: value.nonce_keys.into_owned(),
                sender: value.sender,
                frames: value.frames.into_owned(),
                fees: value.fees,
                blob_versioned_hashes: value.blob_versioned_hashes.into_owned(),
                proofs: value.proofs.into_owned(),
            }
        }
    }

    impl SerializeAs<super::TxEip8141> for TxEip8141<'_> {
        fn serialize_as<S>(source: &super::TxEip8141, serializer: S) -> Result<S::Ok, S::Error>
        where
            S: Serializer,
        {
            TxEip8141::from(source).serialize(serializer)
        }
    }

    impl<'de> DeserializeAs<'de, super::TxEip8141> for TxEip8141<'de> {
        fn deserialize_as<D>(deserializer: D) -> Result<super::TxEip8141, D::Error>
        where
            D: Deserializer<'de>,
        {
            TxEip8141::deserialize(deserializer).map(Into::into)
        }
    }

    #[cfg(test)]
    mod tests {
        use arbitrary::Arbitrary;
        use bincode::config;
        use rand::Rng;
        use serde::{Deserialize, Serialize};
        use serde_with::serde_as;

        use super::super::{serde_bincode_compat, TxEip8141};

        #[test]
        fn test_tx_eip8141_bincode_roundtrip() {
            #[serde_as]
            #[derive(Debug, PartialEq, Eq, Serialize, Deserialize)]
            struct Data {
                #[serde_as(as = "serde_bincode_compat::TxEip8141")]
                transaction: TxEip8141,
            }

            let mut bytes = [0u8; 1024];
            rand::thread_rng().fill(bytes.as_mut_slice());
            let data = Data {
                transaction: TxEip8141::arbitrary(&mut arbitrary::Unstructured::new(&bytes))
                    .unwrap(),
            };

            let encoded = bincode::serde::encode_to_vec(&data, config::legacy()).unwrap();
            let (decoded, _) =
                bincode::serde::decode_from_slice::<Data, _>(&encoded, config::legacy()).unwrap();
            assert_eq!(decoded, data);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{EthereumTxEnvelope, TxEip4844};
    use alloy_eips::eip8141::{
        constants::{ATOMIC_BATCH_FLAG, EXPIRY_DATA_LENGTH, EXPIRY_VERIFIER, PROOF_DATA_LENGTH},
        ApprovalScope, FrameLimits, FrameMode, TransactionFees,
    };
    use alloy_primitives::{Address, Bytes, U256};

    #[test]
    fn arbitrary_frame_budgets_roundtrip() {
        use arbitrary::Arbitrary;
        // Maximal random fields used to generate overflowing sums in wire properties.
        for byte in [0xff, 0x80, 0x55, 0x01, 0x00] {
            let input = vec![byte; 4096];
            let tx = TxEip8141::arbitrary(&mut arbitrary::Unstructured::new(&input)).unwrap();
            validate_frame_gas_limits(&tx.frames).unwrap();
            let mut encoded = Vec::new();
            tx.eip2718_encode(&mut encoded);
            assert_eq!(TxEip8141::decode_2718_exact(&encoded).unwrap(), tx);
        }
    }

    fn valid_tx() -> TxEip8141 {
        TxEip8141 { frames: vec![Frame::default()], ..Default::default() }
    }

    #[test]
    fn decoder_rejects_frame_gas_totals_above_u64() {
        for (limits, reason) in [
            (
                vec![
                    FrameLimits { execution: u64::MAX, state: 0 },
                    FrameLimits { execution: 1, state: 0 },
                ],
                "invalid EIP-8141 frame format: total execution gas exceeds 64 bits",
            ),
            (
                vec![
                    FrameLimits { execution: 0, state: u64::MAX },
                    FrameLimits { execution: 0, state: 1 },
                ],
                "invalid EIP-8141 frame format: total state gas exceeds 64 bits",
            ),
            (
                vec![FrameLimits { execution: 1 << 63, state: 1 << 63 }],
                "invalid EIP-8141 frame format: combined execution and state gas exceeds 64 bits",
            ),
        ] {
            let tx = TxEip8141 {
                frames: limits
                    .into_iter()
                    .map(|limits| Frame { limits, ..Default::default() })
                    .collect(),
                ..Default::default()
            };
            assert_eq!(tx.validate(), Err(TxEip8141ValidationError::FrameGasOverflow));
            let mut typed = Vec::new();
            tx.encode_2718(&mut typed);
            assert!(
                matches!(TxEip8141::decode_2718(&mut typed.as_slice()), Err(Eip2718Error::RlpError(alloy_rlp::Error::Custom(actual))) if actual == reason)
            );
        }
        // The boundary itself is representable; other validity rules are checked later.
        let tx = TxEip8141 {
            frames: vec![Frame {
                limits: FrameLimits { execution: u64::MAX, state: 0 },
                ..Default::default()
            }],
            ..Default::default()
        };
        assert_eq!(TxEip8141::decode_2718_exact(&tx.encoded_2718()).unwrap(), tx);
    }

    #[test]
    fn validates_protocol_signature_structure() {
        let mut tx = valid_tx();
        let mut data = vec![0; PROOF_DATA_LENGTH];
        data[0] = 1;
        data[PROOF_DATA_LENGTH - 1] = 2;
        tx.frames.insert(
            0,
            Frame {
                mode: FrameMode::Proof,
                target: Address::repeat_byte(0x22),
                data: Bytes::from(data),
                ..Default::default()
            },
        );
        assert_eq!(
            tx.validate(),
            Err(TxEip8141ValidationError::ProofCount { expected: 1, got: 0 })
        );
        tx.proofs.push(Bytes::from_static(&[7]));
        assert_eq!(tx.validate(), Err(TxEip8141ValidationError::ProofLength { index: 0 }));
        tx.proofs[0] = Bytes::from_static(&[7, 7]);
        assert_eq!(tx.validate(), Ok(()));
        tx.frames.swap(0, 1);
        assert_eq!(
            tx.validate(),
            Err(TxEip8141ValidationError::Proof(Eip8141Error::InvalidProof(
                "proof frames must form a leading prefix"
            )))
        );
        tx.frames.swap(0, 1);
        tx.frames[0].limits.state = 1;
        assert_eq!(
            tx.validate(),
            Err(TxEip8141ValidationError::Proof(Eip8141Error::InvalidProof(
                "value and state gas must be zero"
            )))
        );
    }

    #[test]
    fn validates_execution_approval_and_atomic_batch_constraints() {
        let mut tx = valid_tx();
        tx.sender = Address::repeat_byte(0x11);
        tx.frames[0].flags = ApprovalScope::Execution.into();
        tx.frames[0].target = Address::repeat_byte(0x22);
        assert!(tx.validate().is_err());

        tx.frames[0].target = tx.sender;
        assert!(tx.validate().is_ok());

        tx.frames = vec![
            Frame { flags: ATOMIC_BATCH_FLAG, ..Default::default() },
            Frame { flags: ApprovalScope::Payment.into(), ..Default::default() },
        ];
        assert!(tx.validate().is_err());

        tx.frames[1].flags = 0;
        tx.frames[1].mode = FrameMode::Verify;
        assert!(tx.validate().is_err());
    }

    #[test]
    fn rejects_multiple_expiry_verifiers() {
        let expiry = Frame {
            mode: FrameMode::Verify,
            target: EXPIRY_VERIFIER,
            data: Bytes::from(vec![0; EXPIRY_DATA_LENGTH]),
            ..Default::default()
        };
        let tx = TxEip8141 { frames: vec![expiry.clone(), expiry], ..Default::default() };

        assert!(tx.validate().is_err());
    }

    #[test]
    fn encode_decode_roundtrip() {
        let tx = TxEip8141 {
            chain_id: 1,
            nonce: 7,
            nonce_keys: Vec::new(),
            sender: Address::from([0x11; 20]),
            frames: vec![Frame {
                mode: FrameMode::Verify,
                flags: ApprovalScope::ExecutionAndPayment.into(),
                target: Address::ZERO,
                limits: FrameLimits { execution: 21_000, state: 0 },
                value: U256::ZERO,
                data: Bytes::new(),
            }],
            fees: TransactionFees {
                max_priority_fee_per_gas: U256::from(1),
                max_fee: U256::from(10),
            },
            blob_versioned_hashes: Vec::new(),
            proofs: Vec::new(),
        };

        let encoded = tx.encoded_2718();
        assert_eq!(encoded.len(), tx.encode_2718_len());
        assert_eq!(TxEip8141::decode_2718_exact(&encoded).unwrap(), tx);
    }

    #[cfg(feature = "serde")]
    #[test]
    fn json_uses_rpc_frame_fields() {
        let tx = TxEip8141 {
            chain_id: 1,
            nonce: 2,
            nonce_keys: Vec::new(),
            sender: Address::repeat_byte(0x11),
            frames: vec![Frame {
                mode: FrameMode::Verify,
                flags: ApprovalScope::Execution.into(),
                target: Address::ZERO,
                limits: FrameLimits { execution: 21, state: 7 },
                value: U256::from(9),
                data: Bytes::from_static(&[0xaa]),
            }],
            fees: TransactionFees {
                max_priority_fee_per_gas: U256::from(1),
                max_fee: U256::from(10),
            },
            blob_versioned_hashes: Vec::new(),
            proofs: vec![Bytes::from_static(&[0xbb])],
        };

        let json = serde_json::to_value(&tx).unwrap();
        let frame = &json["frames"][0];
        assert_eq!(json["chainId"], "0x1");
        assert_eq!(frame["mode"], "0x1");
        assert_eq!(frame["flags"], "0x2");
        assert!(frame.get("target").is_none());
        assert!(frame.get("to").is_none());
        assert_eq!(frame["executionGas"], "0x15");
        assert_eq!(frame["stateGas"], "0x7");
        assert!(frame.get("limits").is_none());
        assert_eq!(json["maxFee"], "0xa");
        assert!(json.get("maxFeePerGas").is_none());
        assert!(json.get("fees").is_none());
        assert!(json.get("signatures").is_none());
        assert_eq!(json["proofs"], serde_json::json!(["0xbb"]));
        assert_eq!(serde_json::from_value::<TxEip8141>(json).unwrap(), tx);
    }

    #[test]
    fn signature_hash_elides_proof_bytes_and_binds_their_length() {
        let mut data = vec![0; PROOF_DATA_LENGTH];
        data[0] = 1;
        data[PROOF_DATA_LENGTH - 1] = 32;
        let mut tx = TxEip8141 {
            frames: vec![Frame { mode: FrameMode::Proof, data: data.into(), ..Default::default() }],
            proofs: vec![Bytes::from(vec![0x22; 32])],
            ..Default::default()
        };
        let first = tx.signature_hash();
        let first_tx = tx.tx_hash();
        let tokens = tx.frame_calldata_tokens();
        tx.proofs[0] = Bytes::from(vec![0; 32]);
        assert_eq!(first, tx.signature_hash());
        assert_ne!(first_tx, tx.tx_hash());
        assert_eq!(tokens, tx.frame_calldata_tokens());
        let mut data = tx.frames[0].data.to_vec();
        data[PROOF_DATA_LENGTH - 1] = 33;
        tx.frames[0].data = data.into();
        assert_ne!(first, tx.signature_hash());
    }

    #[test]
    fn exposes_full_width_fee_values_through_wrappers() {
        let high = U256::from(u128::MAX) + U256::from(1);
        let tx = TxEip8141 {
            fees: TransactionFees {
                max_priority_fee_per_gas: high + U256::from(20),
                max_fee: (high + U256::from(100)) * U256::from(12_000),
            },
            ..Default::default()
        };
        let expected_effective = high + U256::from(30);

        assert_eq!(tx.max_fee_per_gas(), u128::MAX);
        assert_eq!(tx.max_fee_per_gas_u256(), tx.fees.max_fee / U256::from(tx.gas_limit()));
        assert_eq!(tx.max_priority_fee_per_gas_u256(), Some(tx.fees.max_priority_fee_per_gas));
        assert_eq!(tx.max_fee_per_blob_gas_u256(), None);
        assert_eq!(tx.effective_gas_price_u256(Some(10)), expected_effective);
        assert_eq!(tx.effective_tip_per_gas_u256(10), Some(tx.fees.max_priority_fee_per_gas));

        let variant = TxEip8141Variant::<()>::from(tx.clone());
        assert_eq!(variant.effective_gas_price_u256(Some(10)), expected_effective);

        let with_sidecar = TxEip8141WithSidecar::new(tx.clone(), ());
        assert_eq!(with_sidecar.effective_gas_price_u256(Some(10)), expected_effective);

        let envelope: EthereumTxEnvelope<TxEip4844> = EthereumTxEnvelope::Eip8141(tx.seal_slow());
        assert_eq!(envelope.effective_gas_price_u256(Some(10)), expected_effective);
    }

    #[test]
    fn size_includes_nested_frame_bytes() {
        let empty = TxEip8141 { frames: vec![Frame::default()], ..Default::default() };
        let mut populated = empty.clone();
        populated.frames[0].data = Bytes::copy_from_slice(&[0x22; 128]);
        assert_eq!(populated.size() - empty.size(), 128);
        let mut with_proof = empty.clone();
        with_proof.proofs = vec![Bytes::copy_from_slice(&[0x22; 64])];
        assert_eq!(with_proof.size() - empty.size(), size_of::<Bytes>() + 64);
    }

    #[test]
    fn helpers_resolve_targets_and_expose_sender_anchor() {
        let sender = Address::from([0x11; 20]);
        let target = Address::from([0x22; 20]);
        let tx = TxEip8141 {
            sender,
            frames: vec![
                Frame { mode: FrameMode::Default, target: Address::ZERO, ..Default::default() },
                Frame {
                    mode: FrameMode::Sender,
                    target,
                    data: Bytes::copy_from_slice(&[0xaa, 0xbb]),
                    ..Default::default()
                },
            ],
            ..Default::default()
        };

        assert_eq!(tx.resolve_frame_target_at(0), Some(sender));
        assert_eq!(tx.resolve_frame_target_at(1), Some(target));
        assert_eq!(tx.kind(), TxKind::Call(sender));
        assert!(tx.input().is_empty());
    }

    #[test]
    fn calculates_frame_transaction_gas_limit() {
        let tx = TxEip8141 {
            frames: vec![
                Frame {
                    limits: FrameLimits { execution: 10, state: 3 },
                    data: Bytes::copy_from_slice(&[0, 1]),
                    ..Default::default()
                },
                Frame {
                    limits: FrameLimits { execution: 20, state: 4 },
                    data: Bytes::copy_from_slice(&[2]),
                    ..Default::default()
                },
            ],
            ..Default::default()
        };

        let calldata_tokens = tokens_in_calldata(&[0, 1, 2]);
        let calldata_len = 3;
        let expected = FRAME_TX_INTRINSIC_COST
            + 2 * FRAME_TX_PER_FRAME_COST
            + calldata_tokens * FRAME_TX_DATA_TOKEN_STANDARD_COST
            + 37;

        assert_eq!(tx.total_frame_gas_limit(), 37);
        assert_eq!(tx.total_frame_execution_gas_limit(), 30);
        assert_eq!(tx.total_frame_state_gas_limit(), 7);
        assert_eq!(tx.frame_calldata_tokens(), calldata_tokens);
        assert_eq!(tx.frame_calldata_len(), calldata_len);
        // Each frame encodes 75 fixed bytes and its data.
        let floor = FRAME_TX_INTRINSIC_COST + (2 * 75 + 3) * FRAME_TX_FLOOR_GAS_PER_BYTE;
        let floor_with_state = floor + tx.total_frame_state_gas_limit();
        assert_eq!(tx.calculate_gas_limit(), expected.max(floor_with_state));
        assert_eq!(tx.gas_limit(), expected.max(floor_with_state));
        assert_eq!(tx.calculate_calldata_floor(), floor);
    }

    #[test]
    fn floor_prices_encoded_frames_and_excludes_blob_hashes() {
        for length in [0, 1, 255, 256, 65_536] {
            for target in [Address::ZERO, Address::repeat_byte(0x44)] {
                for wide_fields in [false, true] {
                    let mut frame = Frame {
                        mode: FrameMode::Sender,
                        target,
                        data: vec![0x80; length].into(),
                        ..Default::default()
                    };
                    if wide_fields {
                        frame.flags = ApprovalScope::ExecutionAndPayment.into();
                        frame.limits = FrameLimits { execution: u64::MAX, state: u64::MAX };
                        frame.value = U256::MAX;
                    }
                    // Selector, mode, flags, target, limits, value and data offset are fixed size.
                    let encoded_length = frame.ssz_len() as u64;
                    assert_eq!(encoded_length, 75 + length as u64);
                    let mut tx = TxEip8141 { frames: vec![frame], ..Default::default() };
                    let expected =
                        FRAME_TX_INTRINSIC_COST + encoded_length * FRAME_TX_FLOOR_GAS_PER_BYTE;
                    assert_eq!(tx.calculate_calldata_floor(), expected);
                    tx.blob_versioned_hashes = vec![B256::repeat_byte(1); 6];
                    assert_eq!(tx.calculate_calldata_floor(), expected);
                }
            }
        }
    }
}

#[cfg(test)]
mod upstream_tests {
    use super::*;
    use alloy_eips::{
        eip2718::{Decodable2718, Encodable2718},
        eip8141::{constants::PROOF_DATA_LENGTH, EXPIRY_VERIFIER},
    };

    use alloy_primitives::hex;
    use arbitrary::{Arbitrary, Unstructured};
    use rand::{rngs::StdRng, RngCore, SeedableRng};

    fn valid_tx() -> TxEip8141 {
        TxEip8141 { chain_id: 1, frames: vec![Frame::default()], ..Default::default() }
    }

    fn proof_frame(proof_len: u32) -> Frame {
        let mut data = vec![0; PROOF_DATA_LENGTH];
        data[0] = 1;
        data[64..].copy_from_slice(&proof_len.to_be_bytes());
        Frame {
            mode: FrameMode::Proof,
            target: Address::repeat_byte(0x22),
            data: data.into(),
            ..Default::default()
        }
    }

    fn arbitrary_tx(seed: u64) -> TxEip8141 {
        let mut bytes = [0u8; 16 * 1024];
        StdRng::seed_from_u64(seed).fill_bytes(&mut bytes);
        TxEip8141::arbitrary(&mut Unstructured::new(&bytes)).unwrap()
    }

    /// Exercise wire representations even when the transaction is not structurally valid.
    fn populated_tx() -> TxEip8141 {
        let targets = [Address::ZERO, Address::repeat_byte(0x22)];
        let modes = [FrameMode::Default, FrameMode::Verify, FrameMode::Sender];
        let lengths = [0, 1, 55, 56, 255, 256];
        TxEip8141 {
            chain_id: u64::MAX,
            nonce: u64::MAX,
            nonce_keys: vec![U256::ZERO, U256::MAX],
            sender: Address::repeat_byte(0x11),
            frames: (0..MAX_FRAMES)
                .map(|index| Frame {
                    mode: modes[index % modes.len()],
                    flags: (index % 8) as u8,
                    target: targets[index % targets.len()],
                    limits: FrameLimits { execution: u64::MAX, state: u64::MAX },
                    value: U256::MAX,
                    data: vec![index as u8; lengths[index % lengths.len()]].into(),
                })
                .collect(),
            fees: TransactionFees {
                max_priority_fee_per_gas: U256::from(1) << 128,
                max_fee: U256::MAX,
            },
            blob_versioned_hashes: vec![B256::repeat_byte(VERSIONED_HASH_VERSION_KZG); 6],
            proofs: lengths.iter().map(|len| vec![0x33; *len].into()).collect(),
        }
    }

    fn roundtrip_transactions() -> impl Iterator<Item = TxEip8141> {
        [TxEip8141::default(), populated_tx()].into_iter().chain((0..512).map(arbitrary_tx)).map(
            |mut transaction| {
                // Wire roundtrips require representable aggregate budgets; overflow has separate
                // coverage.
                let limit = u64::MAX / (2 * transaction.frames.len().max(1) as u64);
                for frame in &mut transaction.frames {
                    frame.limits.execution = frame.limits.execution.min(limit);
                    frame.limits.state = frame.limits.state.min(limit);
                }
                transaction
            },
        )
    }

    #[test]
    fn arbitrary_2718_and_network_roundtrip() {
        for (case, tx) in roundtrip_transactions().enumerate() {
            let encoded = tx.encoded_2718();
            assert_eq!(tx.encode_2718_len(), encoded.len(), "case {case}");
            let decoded = TxEip8141::decode_2718_exact(&encoded).unwrap();
            assert_eq!(decoded, tx, "case {case}");
            assert_eq!(decoded.encoded_2718(), encoded, "case {case}");
            assert_eq!(tx.tx_hash(), decoded.tx_hash(), "case {case}");
            assert_eq!(decoded.signature_hash(), tx.signature_hash(), "case {case}");

            // The network string bounds the SSZ body, which spans the rest of its input.
            let mut network = Vec::new();
            tx.network_encode(&mut network);
            assert_eq!(tx.network_len(), network.len(), "case {case}");
            let mut buf = network.as_slice();
            assert_eq!(TxEip8141::network_decode(&mut buf).unwrap(), tx, "case {case}");
            assert!(buf.is_empty(), "case {case}");
            network.extend_from_slice(&[0x80, 0xc0]);
            let mut buf = network.as_slice();
            assert_eq!(TxEip8141::network_decode(&mut buf).unwrap(), tx, "case {case}");
            assert_eq!(buf, &[0x80, 0xc0], "case {case}");
        }
    }

    #[test]
    #[cfg(feature = "serde")]
    fn arbitrary_serde_roundtrip() {
        for (case, tx) in roundtrip_transactions().enumerate() {
            let json = serde_json::to_string(&tx).unwrap();
            let decoded: TxEip8141 = serde_json::from_str(&json).unwrap();
            assert_eq!(decoded, tx, "case {case}");
            assert_eq!(serde_json::to_string(&decoded).unwrap(), json, "case {case}");
            // JSON must preserve the exact transaction and signing commitments.
            assert_eq!(decoded.encoded_2718(), tx.encoded_2718(), "case {case}");
            assert_eq!(decoded.tx_hash(), tx.tx_hash(), "case {case}");
            assert_eq!(decoded.signature_hash(), tx.signature_hash(), "case {case}");

            let value = serde_json::to_value(&tx).unwrap();
            assert_eq!(serde_json::from_value::<TxEip8141>(value).unwrap(), tx, "case {case}");
        }
    }

    #[test]
    #[cfg(feature = "serde")]
    fn serde_preserves_rpc_quantities_and_optional_addresses() {
        let tx = populated_tx();
        let json = serde_json::to_value(&tx).unwrap();
        assert_eq!(json["chainId"], "0xffffffffffffffff");
        assert_eq!(json["nonce"], "0xffffffffffffffff");
        assert_eq!(json["frames"][0]["executionGas"], "0xffffffffffffffff");
        assert_eq!(json["frames"][0]["stateGas"], "0xffffffffffffffff");
        assert_eq!(
            json["frames"][0]["value"],
            "0xffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff"
        );
        assert_eq!(json["maxPriorityFeePerGas"], "0x100000000000000000000000000000000");
        assert_eq!(
            json["maxFee"],
            "0xffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff"
        );
        assert!(json["frames"][0].get("target").is_none());
        assert_eq!(json["frames"][1]["target"], "0x2222222222222222222222222222222222222222");
        assert!(json.get("signatures").is_none());
        assert_eq!(serde_json::from_value::<TxEip8141>(json).unwrap(), tx);
    }

    #[test]
    fn proof_bytes_contribute_to_calldata_floor() {
        let mut tx = valid_tx();
        tx.frames[0] = proof_frame(100);
        tx.proofs = vec![vec![0; 100].into()];
        assert_eq!(tx.validate(), Ok(()));
        // The proof frame encodes 75 fixed bytes and its 68-byte claim, then its proof.
        assert_eq!(tx.gas_limit(), 12_000 + (75 + 68 + 100) * 64);
    }

    #[test]
    fn proof_floor_can_exceed_execution_cap() {
        let mut tx = valid_tx();
        tx.frames[0] = proof_frame(262_144);
        tx.proofs = vec![vec![0; 262_144].into()];
        assert_eq!(
            tx.validate(),
            Err(TxEip8141ValidationError::ExecutionGasLimit(tx.calculate_calldata_floor()))
        );
    }

    #[test]
    fn state_gas_is_not_subject_to_execution_cap() {
        let mut tx = valid_tx();
        tx.frames[0].limits.execution = 100;
        tx.frames[0].limits.state = MAX_TX_GAS_LIMIT_OSAKA;
        assert_eq!(tx.validate(), Ok(()));
    }

    #[test]
    #[cfg(feature = "serde")]
    fn serde_uses_alloy_field_names_and_quantities() {
        let json = serde_json::to_value(valid_tx()).unwrap();
        assert_eq!(json["chainId"], "0x1", "serialized {json}");
        assert_eq!(json["nonce"], "0x0");
        assert_eq!(json["blobVersionedHashes"], serde_json::json!([]));
    }

    #[test]
    fn fee_estimates_ignore_blob_budget_and_settlement() {
        let mut tx = valid_tx();
        // A funded sender contract can approve execution and payment in this frame.
        tx.sender = Address::repeat_byte(0x11);
        tx.frames[0].mode = FrameMode::Verify;
        tx.frames[0].flags = ApprovalScope::ExecutionAndPayment as u8;
        // Include intrinsic gas in G, and reserve both execution and state gas.
        tx.frames[0].limits.state = 10_000;
        tx.frames[0].limits.execution =
            100_000 - tx.calculate_gas_limit_with_token_cost(FRAME_TX_DATA_TOKEN_STANDARD_COST);
        tx.fees = TransactionFees {
            max_fee: U256::from(300_000),
            max_priority_fee_per_gas: U256::from(2),
        };
        let mut hash = B256::ZERO;
        hash[0] = VERSIONED_HASH_VERSION_KZG;
        tx.blob_versioned_hashes.push(hash);
        assert_eq!(tx.validate(), Ok(()));
        assert_eq!(tx.gas_limit(), 100_000);

        // EIP-8141 devnet-2 / EELS: escrow first, then settle using charged gas.
        let gas = U256::from(tx.gas_limit());
        let base = U256::from(1);
        let blob_fee = U256::from(tx.blob_gas_used().unwrap()); // blob base fee = 1
        assert_eq!(blob_fee, U256::from(131_072));
        let required = gas * base + blob_fee;
        let reserved_tip = (tx.fees.max_priority_fee_per_gas * gas).min(tx.fees.max_fee - required);
        let escrow = required + reserved_tip;
        let gasprice = base + reserved_tip / gas;
        assert_eq!(required, U256::from(231_072));
        assert_eq!(reserved_tip, U256::from(68_928));
        assert_eq!(escrow, tx.fees.max_fee);
        assert_eq!(gasprice, U256::from(1));

        let used = U256::from(20_000);
        let actual_tip =
            (tx.fees.max_priority_fee_per_gas * used).min(escrow - (used * base + blob_fee));
        let realized_price = base + actual_tip / used;
        assert_eq!(realized_price, U256::from(3));
        assert_ne!(gasprice, realized_price);

        // The transaction-only compatibility estimate has neither missing input.
        assert_eq!(tx.effective_gas_price(Some(1)), 3);
        assert_eq!(tx.effective_tip_per_gas(1), Some(2));
        // At full gas usage, the realized price instead agrees with GASPRICE.
        assert_eq!(base + (escrow - required) / gas, gasprice);
    }

    #[test]
    fn fee_estimates_without_blobs_match_reserved_price() {
        let mut tx = valid_tx();
        let gas = U256::from(tx.gas_limit());
        tx.fees.max_priority_fee_per_gas = U256::from(2);
        for (budget_per_gas, price, tip) in [(1, 1, 0), (2, 2, 1), (3, 3, 2), (4, 3, 2)] {
            tx.fees.max_fee = gas * U256::from(budget_per_gas);
            assert_eq!(tx.validate(), Ok(()));
            let reserved_tip = (tx.fees.max_priority_fee_per_gas * gas).min(tx.fees.max_fee - gas);
            assert_eq!(U256::from(price), U256::from(1) + reserved_tip / gas);
            assert_eq!(tx.effective_gas_price(Some(1)), price);
            assert_eq!(tx.effective_tip_per_gas(1), Some(tip));
            assert_eq!(tx.effective_gas_price(None), budget_per_gas);
        }
        // Division rounds down even when the signed budget is not a multiple of G.
        tx.fees.max_fee = gas * U256::from(2) - U256::from(1);
        assert_eq!(tx.effective_gas_price(Some(1)), 1);
        assert_eq!(tx.effective_tip_per_gas(1), Some(0));
    }

    #[test]
    fn effective_tip_keeps_full_width_until_return() {
        let mut tx = valid_tx();
        let gas = U256::from(tx.gas_limit());
        tx.fees.max_fee = (U256::from(u128::MAX) + U256::from(1)) * gas;
        tx.fees.max_priority_fee_per_gas = U256::MAX;
        // A priority product would overflow U256 before the signed budget caps it.
        assert!(tx.fees.max_priority_fee_per_gas.checked_mul(gas).is_none());
        assert_eq!(tx.validate(), Ok(()));
        assert_eq!(tx.max_fee_per_gas(), u128::MAX);
        assert_eq!(tx.effective_gas_price(Some(1)), u128::MAX);
        assert_eq!(tx.effective_tip_per_gas(1), Some(u128::MAX));
        tx.fees.max_fee = U256::MAX;
        assert_eq!(tx.effective_tip_per_gas(u64::MAX), Some(u128::MAX));
        tx.fees.max_fee = U256::from(100) * gas;
        assert_eq!(tx.effective_tip_per_gas(1), Some(99));
    }

    #[test]
    fn fee_estimates_do_not_validate_affordability() {
        let mut tx = valid_tx();
        tx.fees.max_priority_fee_per_gas = U256::MAX;
        assert_eq!(tx.effective_gas_price(Some(1)), 0);
        assert_eq!(tx.effective_tip_per_gas(1), None);
        assert_eq!(tx.effective_tip_per_gas(0), Some(0));
        assert_eq!(tx.validate(), Ok(()));
        assert_eq!(TxEip8141::decode_2718_exact(&tx.encoded_2718()).unwrap(), tx);
        let mut hash = B256::ZERO;
        hash[0] = VERSIONED_HASH_VERSION_KZG;
        tx.blob_versioned_hashes.push(hash);
        tx.fees.max_fee = U256::from(tx.gas_limit());
        // Covers execution at base fee 1, but cannot also pay any positive blob fee.
        assert_eq!(tx.effective_tip_per_gas(1), Some(0));
        assert_eq!(tx.validate(), Ok(()));
        assert_eq!(TxEip8141::decode_2718_exact(&tx.encoded_2718()).unwrap(), tx);
        // Even an invalid empty frame list still reserves intrinsic gas; no zero divisor.
        tx.frames.clear();
        tx.fees.max_fee = U256::ZERO;
        assert!(tx.gas_limit() > 0);
        assert_eq!(tx.effective_gas_price(None), 0);
        assert_eq!(tx.effective_tip_per_gas(1), None);
    }

    #[test]
    fn effective_gas_price_does_not_overflow() {
        let mut tx = valid_tx();
        let gas = U256::from(tx.gas_limit());
        tx.fees.max_fee = U256::MAX;
        tx.fees.max_priority_fee_per_gas = U256::MAX;
        assert_eq!(tx.validate(), Ok(()));
        assert_eq!(tx.effective_gas_price(Some(u64::MAX)), u128::MAX);
        assert_eq!(tx.effective_gas_price(None), u128::MAX);
        tx.fees.max_fee = U256::from(100) * gas;
        tx.fees.max_priority_fee_per_gas = U256::from(10);
        assert_eq!(tx.max_fee_per_gas(), 100);
        assert_eq!(tx.effective_gas_price(None), 100);
        assert_eq!(tx.effective_gas_price(Some(80)), 90);
        assert_eq!(tx.effective_gas_price(Some(95)), 100);
        tx.fees.max_priority_fee_per_gas = U256::from(101);
        assert_eq!(tx.validate(), Ok(()));
        assert_eq!(tx.effective_gas_price(Some(1)), 100);
    }

    #[test]
    fn canonical_ssz_fixture() {
        let mut tx = valid_tx();
        tx.sender = Address::repeat_byte(0x11);
        // Independently assembled: type, two offsets, then the payload union with one frame.
        let expected = hex!(
            "06" "08000000" "e0000000"
            "01" "0100000000000000000000000000000000000000000000000000000000000000"
            "88000000" "0000000000000000" "1111111111111111111111111111111111111111"
            "88000000"
            "0000000000000000000000000000000000000000000000000000000000000000"
            "0000000000000000000000000000000000000000000000000000000000000000"
            "d7000000"
            "04000000" "01" "00" "00" "0000000000000000000000000000000000000000"
            "00000000000000000000000000000000"
            "0000000000000000000000000000000000000000000000000000000000000000"
            "4a000000"
        );
        assert_eq!(tx.encoded_2718(), expected);
        assert_eq!(tx.encode_2718_len(), expected.len());
        assert_eq!(TxEip8141::decode_2718_exact(&expected).unwrap(), tx);
    }

    #[test]
    fn ssz_size_boundaries_and_signing_elision() {
        for len in [0, 1, 54, 55, 56, 255, 256, 65_535] {
            let mut tx = valid_tx();
            tx.frames[0].data = vec![0x81; len].into();
            tx.frames.insert(0, proof_frame(len as u32));
            tx.proofs = vec![vec![0x82; len].into()];
            let encoded = tx.encoded_2718();
            assert_eq!(tx.encode_2718_len(), encoded.len());
            assert_eq!(TxEip8141::decode_2718_exact(&encoded).unwrap(), tx);
            let hash = tx.signature_hash();
            let gas = tx.gas_limits();
            let mut changed = tx.clone();
            changed.proofs[0] = vec![0; len].into();
            assert_eq!(changed.signature_hash(), hash);
            assert_eq!(changed.gas_limits(), gas);
            changed.frames[0] = proof_frame(len as u32 + 1);
            assert_ne!(changed.signature_hash(), hash);
            let mut network = Vec::new();
            tx.network_encode(&mut network);
            assert_eq!(network.len(), tx.network_len());
            assert_eq!(TxEip8141::network_decode(&mut network.as_slice()).unwrap(), tx);
        }
    }

    #[test]
    fn malformed_ssz_is_rejected() {
        let encoded = valid_tx().encoded_2718();
        for len in 0..encoded.len() {
            assert!(TxEip8141::decode_2718_exact(&encoded[..len]).is_err());
        }
        let mut extra = encoded.clone();
        extra.push(0x80);
        assert!(TxEip8141::decode_2718_exact(&extra).is_err());
        // The payload is a union with one option.
        let mut selector = encoded.clone();
        selector[9] = 2;
        assert!(TxEip8141::decode_2718_exact(&selector).is_err());
        // The chain ID is a little-endian uint256 after the selector, and must fit in 64 bits.
        let mut chain_id = encoded;
        chain_id[10 + 8] = 1;
        assert!(matches!(
            TxEip8141::decode_2718_exact(&chain_id),
            Err(Eip2718Error::RlpError(alloy_rlp::Error::Custom("chain ID exceeds 64 bits")))
        ));
    }

    #[test]
    fn validates_frame_counts() {
        for count in [0, 1, MAX_FRAMES, MAX_FRAMES + 1] {
            let expected = if count == 1 || count == MAX_FRAMES {
                Ok(())
            } else {
                Err(TxEip8141ValidationError::FrameCount(count))
            };
            assert_eq!(validate_frame_count(count), expected);
            let tx = TxEip8141 { frames: vec![Frame::default(); count], ..valid_tx() };
            let decoded = TxEip8141::decode_2718_exact(&tx.encoded_2718());
            if count <= MAX_FRAMES {
                assert_eq!(decoded.unwrap(), tx);
            } else {
                assert!(matches!(
                    decoded,
                    Err(Eip2718Error::RlpError(alloy_rlp::Error::Custom("list exceeds its limit")))
                ));
            }
        }
    }

    #[test]
    fn total_fee_budget_is_independent_of_the_tip_cap() {
        for max_fee in [U256::ZERO, U256::from(1), U256::MAX] {
            let tx = TxEip8141 {
                fees: TransactionFees { max_fee, max_priority_fee_per_gas: U256::MAX },
                ..valid_tx()
            };
            assert_eq!(tx.validate(), Ok(()));
        }
    }

    #[test]
    fn validates_reserved_frame_flags() {
        use TxEip8141ValidationError as Error;
        for flags in 0..=u8::MAX {
            let frame = Frame { flags, ..Default::default() };
            let expected =
                if flags < 8 { Ok(()) } else { Err(Error::ReservedFlags { index: 3, flags }) };
            assert_eq!(validate_frame_fields(&frame, Address::ZERO, 3), expected);
        }
    }

    #[test]
    fn validates_frame_value() {
        use TxEip8141ValidationError as Error;
        for mode in [FrameMode::Default, FrameMode::Verify, FrameMode::Sender] {
            let mut frame = Frame { mode, ..Default::default() };
            assert_eq!(validate_frame_fields(&frame, Address::ZERO, 2), Ok(()));
            frame.value = U256::from(1);
            let expected = if mode == FrameMode::Sender {
                Ok(())
            } else {
                Err(Error::ValueOutsideSenderFrame { index: 2 })
            };
            assert_eq!(validate_frame_fields(&frame, Address::ZERO, 2), expected);
        }
    }

    #[test]
    fn validates_execution_approval_target() {
        use TxEip8141ValidationError as Error;
        let sender = Address::repeat_byte(2);
        let mut frame = Frame::default();
        for scope in [ApprovalScope::Execution, ApprovalScope::ExecutionAndPayment] {
            frame.flags = scope as u8;
            for target in [Address::ZERO, sender] {
                frame.target = target;
                assert_eq!(validate_frame_fields(&frame, sender, 1), Ok(()));
            }
            {
                frame.target = Address::repeat_byte(1);
                assert_eq!(
                    validate_frame_fields(&frame, sender, 1),
                    Err(Error::ExecutionApprovalTarget { index: 1 })
                );
            }
        }
        // Payment approval may target a paymaster, and VERIFY does not require an approval scope.
        frame.flags = ApprovalScope::Payment as u8;
        assert_eq!(validate_frame_fields(&frame, sender, 1), Ok(()));
        frame.mode = FrameMode::Verify;
        frame.flags = 0;
        assert_eq!(validate_frame_fields(&frame, sender, 1), Ok(()));
    }

    #[test]
    fn validates_atomic_batch_context() {
        use TxEip8141ValidationError as Error;
        let next = Frame::default();
        let verify = Frame { mode: FrameMode::Verify, ..Default::default() };
        let mut frame = Frame { flags: 4, ..Default::default() };
        assert_eq!(validate_atomic_batch(&frame, Some(&next), false, 2), Ok(()));
        for next in [None, Some(&verify)] {
            assert_eq!(
                validate_atomic_batch(&frame, next, false, 2),
                Err(Error::AtomicBatch { index: 2 })
            );
        }
        frame.mode = FrameMode::Verify;
        assert_eq!(
            validate_atomic_batch(&frame, Some(&next), false, 2),
            Err(Error::AtomicBatch { index: 2 })
        );
        frame.mode = FrameMode::Default;
        for scope in
            [ApprovalScope::Execution, ApprovalScope::Payment, ApprovalScope::ExecutionAndPayment]
        {
            frame.flags = 4 | scope as u8;
            assert_eq!(
                validate_atomic_batch(&frame, Some(&next), false, 2),
                Err(Error::ApprovalInAtomicBatch { index: 2 })
            );
            // The unflagged terminator is still part of the preceding batch.
            frame.flags = scope as u8;
            assert_eq!(
                validate_atomic_batch(&frame, None, true, 2),
                Err(Error::ApprovalInAtomicBatch { index: 2 })
            );
            assert_eq!(validate_atomic_batch(&frame, None, false, 2), Ok(()));
        }
        frame.flags = 0;
        assert_eq!(validate_atomic_batch(&frame, None, true, 2), Ok(()));
    }

    #[test]
    fn validates_atomic_batch_boundaries() {
        use TxEip8141ValidationError as Error;
        let mut tx = valid_tx();
        tx.frames[0].flags = 4;
        assert_eq!(tx.validate(), Err(Error::AtomicBatch { index: 0 }));
        tx.frames.push(Frame::default());
        assert_eq!(tx.validate(), Ok(()));
        for index in 0..2 {
            tx.frames[index].mode = FrameMode::Verify;
            assert_eq!(tx.validate(), Err(Error::AtomicBatch { index: 0 }));
            tx.frames[index].mode = FrameMode::Sender;
        }
        // A terminating frame belongs to its batch, but the next frame does not.
        tx.frames[1].flags = 1;
        assert_eq!(tx.validate(), Err(Error::ApprovalInAtomicBatch { index: 1 }));
        tx.frames[1].flags = 0;
        tx.frames.push(Frame { flags: 1, ..Default::default() });
        assert_eq!(tx.validate(), Ok(()));
        // Consecutive batches are independently terminated.
        tx.frames[2].flags = 4;
        tx.frames.push(Frame::default());
        assert_eq!(tx.validate(), Ok(()));
    }

    #[test]
    fn validates_expiry_verifiers() {
        use TxEip8141ValidationError as Error;
        let expiry = Frame {
            mode: FrameMode::Verify,
            target: EXPIRY_VERIFIER,
            data: Bytes::from(1_000u64.to_be_bytes().to_vec()),
            ..Default::default()
        };
        assert_eq!(validate_expiry_verifier(&expiry, false, 3), Ok(()));
        assert_eq!(
            validate_expiry_verifier(&expiry, true, 3),
            Err(Error::ExpiryVerifier { index: 3 })
        );
        assert_eq!(validate_expiry_verifier(&Frame::default(), true, 3), Ok(()));
        let mut frame = expiry.clone();
        frame.flags = 1;
        assert_eq!(
            validate_expiry_verifier(&frame, false, 3),
            Err(Error::ExpiryVerifier { index: 3 })
        );
        frame = expiry.clone();
        frame.limits.state = 1;
        assert_eq!(
            validate_expiry_verifier(&frame, false, 3),
            Err(Error::ExpiryVerifier { index: 3 })
        );
        for len in [0, 7, 9] {
            frame = expiry.clone();
            frame.data = vec![0; len].into();
            assert_eq!(
                validate_expiry_verifier(&frame, false, 3),
                Err(Error::ExpiryVerifier { index: 3 })
            );
        }
        let frames = [expiry.clone(), Frame::default(), expiry];
        assert_eq!(
            validate_frames(&frames, Address::ZERO),
            Err(Error::ExpiryVerifier { index: 2 })
        );
    }

    #[test]
    fn validates_blob_fields() {
        use TxEip8141ValidationError as Error;
        assert_eq!(validate_blobs(&[]), Ok(()));
        let mut hashes = vec![B256::repeat_byte(VERSIONED_HASH_VERSION_KZG); 6];
        assert_eq!(validate_blobs(&hashes), Ok(()));
        hashes.push(B256::repeat_byte(VERSIONED_HASH_VERSION_KZG));
        assert_eq!(validate_blobs(&hashes), Err(Error::BlobCount(7)));
        hashes.pop();
        hashes[1] = B256::ZERO;
        assert_eq!(validate_blobs(&hashes), Err(Error::BlobVersion { index: 1, version: 0 }));
    }

    #[test]
    fn validates_frame_gas_sum() {
        use TxEip8141ValidationError as Error;
        assert_eq!(checked_frame_gas(10, FrameLimits { execution: 20, state: 30 }), Ok(60));
        assert_eq!(
            checked_frame_gas(0, FrameLimits { execution: 0, state: u64::MAX }),
            Ok(u64::MAX)
        );
        assert_eq!(
            checked_frame_gas(0, FrameLimits { execution: 1, state: u64::MAX }),
            Err(Error::FrameGasOverflow)
        );
        assert_eq!(
            checked_frame_gas(u64::MAX, FrameLimits { execution: 1, state: 0 }),
            Err(Error::FrameGasOverflow)
        );
    }

    #[test]
    fn validation_reports_first_failure() {
        use TxEip8141ValidationError as Error;
        let mut tx = TxEip8141 {
            fees: TransactionFees { max_priority_fee_per_gas: U256::from(1), ..Default::default() },
            blob_versioned_hashes: vec![B256::ZERO],
            ..Default::default()
        };
        assert_eq!(tx.validate(), Err(Error::FrameCount(0)));
        tx.frames = vec![
            Frame {
                flags: 8,
                limits: FrameLimits { execution: 1, state: u64::MAX },
                ..Default::default()
            },
            Frame { flags: 16, ..Default::default() },
        ];
        tx.fees = TransactionFees::default();
        assert_eq!(tx.validate(), Err(Error::BlobVersion { index: 0, version: 0 }));
        tx.blob_versioned_hashes.clear();
        assert_eq!(tx.validate(), Err(Error::ReservedFlags { index: 0, flags: 8 }));
        tx.frames[0].flags = 0;
        // An overflowing frame is reported before a malformed later frame.
        assert_eq!(tx.validate(), Err(Error::FrameGasOverflow));
        tx.frames[0].limits = FrameLimits { execution: MAX_TX_GAS_LIMIT_OSAKA, state: 0 };
        assert_eq!(tx.validate(), Err(Error::ReservedFlags { index: 1, flags: 16 }));
        tx.frames[1].flags = 0;
        // The execution cap is checked after all frame fields and budgets.
        assert_eq!(tx.validate(), Err(Error::ExecutionGasLimit(MAX_TX_GAS_LIMIT_OSAKA + 12_950)));
        tx.frames[0].limits.execution = 0;
        assert_eq!(tx.validate(), Ok(()));
    }

    #[test]
    fn validates_gas_boundaries() {
        use TxEip8141ValidationError as Error;
        let mut tx = valid_tx();
        tx.frames[0].limits.execution = MAX_TX_GAS_LIMIT_OSAKA - 12_475;
        assert_eq!(tx.gas_limits().execution, MAX_TX_GAS_LIMIT_OSAKA);
        assert_eq!(tx.validate(), Ok(()));
        tx.frames[0].limits.execution += 1;
        assert_eq!(tx.validate(), Err(Error::ExecutionGasLimit(MAX_TX_GAS_LIMIT_OSAKA + 1)));
        tx.frames[0].limits = FrameLimits { execution: 1, state: u64::MAX };
        assert_eq!(tx.validate(), Err(Error::FrameGasOverflow));
        tx.frames[0].limits = FrameLimits { execution: 0, state: u64::MAX };
        tx.frames
            .push(Frame { limits: FrameLimits { execution: 0, state: 1 }, ..Default::default() });
        assert_eq!(tx.validate(), Err(Error::FrameGasOverflow));
        assert_eq!(tx.gas_limit(), u64::MAX);
    }

    #[test]
    fn gas_counts_proof_claims_and_keeps_state_outside_floor() {
        let mut tx = valid_tx();
        tx.frames[0].data = vec![0, 1].into();
        tx.frames[0].limits = FrameLimits { execution: 0, state: 1_000 };
        let mut proof = proof_frame(65);
        let mut data = proof.data.to_vec();
        data[..64].fill(3);
        proof.data = data.into();
        tx.frames.insert(0, proof);
        tx.proofs = vec![vec![3; 65].into()];
        let fixed = 12_000 + 2 * 475;
        // Both frames are encoded, and the proof counts beside its claim.
        let floor = 12_000 + (tx.frames.iter().map(Ssz::ssz_len).sum::<usize>() as u64 + 65) * 64;
        assert_eq!(tx.gas_limits(), FrameLimits { execution: floor, state: 1_000 });
        assert_eq!(tx.gas_limit(), floor + 1_000);
        // Once execution dominates, only the standard intrinsic byte costs apply.
        tx.frames[1].limits.execution = 100_000;
        let intrinsic = fixed + 4 + (1 + 64 + 65) * 16;
        assert_eq!(tx.gas_limit(), intrinsic + 100_000 + 1_000);
    }

    #[test]
    fn gas_charges_value_transfers_only_to_other_accounts() {
        let mut tx = valid_tx();
        tx.frames[0].mode = FrameMode::Sender;
        tx.frames[0].value = U256::from(1);
        // A zero target and the sender encode to the same length, and neither pays a transfer.
        for target in [Address::ZERO, tx.sender] {
            tx.frames[0].target = target;
            assert_eq!(tx.gas_limit(), 16_800);
        }
        tx.frames[0].target = Address::repeat_byte(1);
        assert_eq!(tx.gas_limit(), 18_475);
    }
    #[test]
    fn reserved_nonce_keys_must_be_empty() {
        let mut tx = valid_tx();
        for keys in [vec![U256::ZERO], vec![U256::ONE, U256::from(2)]] {
            tx.nonce_keys = keys;
            assert_eq!(
                tx.validate(),
                Err(TxEip8141ValidationError::NonceKeys("nonce keys must be empty"))
            );
            // Keys still encode, so the EIP-8250 vectors decode.
            assert_eq!(TxEip8141::decode_2718_exact(&tx.encoded_2718()).unwrap(), tx);
        }
    }

    #[test]
    fn matches_spec_hash_vectors() {
        // EIP-8141 and EIP-8250 assets of ethereum/EIPs#12845 at f3d69cf.
        for vectors in [
            include_str!("../../testdata/eip8141/eip8141-transaction-hash-vectors.json"),
            include_str!("../../testdata/eip8141/eip8250-transaction-hash-vectors.json"),
        ] {
            let vectors: serde_json::Value = serde_json::from_str(vectors).unwrap();
            for vector in vectors.as_array().unwrap() {
                let field = |name: &str| vector[name].as_str().unwrap();
                let root = |name: &str| field(name).parse::<B256>().unwrap();
                let name = field("name");
                let raw = hex::decode(field("rawTransaction")).unwrap();
                let tx = TxEip8141::decode_2718_exact(&raw).unwrap();
                assert_eq!(tx.encoded_2718(), raw, "{name}");
                assert_eq!(tx.payload_root(), root("payloadRoot"), "{name}");
                assert_eq!(tx.signature_hash(), root("sigHash"), "{name}");
                assert_eq!(ssz::list_root(&tx.proofs), root("proofsRoot"), "{name}");
                assert_eq!(tx.tree_root(), root("txRoot"), "{name}");
                assert_eq!(tx.tx_hash(), root("txHash"), "{name}");
                if let Some(preimage) = vector["partial"]["signingPreimage"].as_str() {
                    let mut encoded = Vec::new();
                    tx.encode_for_signing(&mut encoded);
                    assert_eq!(encoded, hex::decode(preimage).unwrap(), "{name}");
                }

                let envelope = crate::TxEnvelope::Eip8141(tx.clone().seal_slow());
                assert_eq!(*envelope.tx_hash(), tx.tx_hash(), "{name}");
                let mut trie_value = Vec::new();
                envelope.encode_trie_value(&mut trie_value);
                assert_eq!(keccak256(&trie_value), tx.tx_hash(), "{name}");
            }
        }
    }
}
