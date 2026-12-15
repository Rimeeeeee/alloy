//! EIP-8141 network wrappers for EIP-7594 blob sidecars.

use super::TxEip8141;
use crate::{transaction::delegate_transaction, Transaction};
use alloy_eips::{
    eip2718::{Decodable2718, Eip2718Error, Eip2718Result, Encodable2718, IsTyped2718},
    eip7594::{Decodable7594, Encodable7594},
    eip7702::SignedAuthorization,
    eip8141::FRAME_TX_TYPE,
    Typed2718,
};
use alloy_primitives::{Bytes, ChainId, Sealable, TxKind, B256, U256};
use alloy_rlp::{BufMut, Decodable, Encodable, Header};
use core::fmt;

/// An EIP-8141 frame transaction paired with its EIP-7594 blob sidecar.
///
/// The sidecar is network data and is excluded from the transaction hash. It is encoded after the
/// canonical frame transaction payload when the transaction is propagated over the network.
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

impl<T: Encodable7594> Encodable for TxEip8141Variant<T> {
    fn encode(&self, out: &mut dyn BufMut) {
        match self {
            Self::TxEip8141(tx) => tx.encode(out),
            Self::TxEip8141WithSidecar(tx) => tx.encode(out),
        }
    }

    fn length(&self) -> usize {
        match self {
            Self::TxEip8141(tx) => tx.length(),
            Self::TxEip8141WithSidecar(tx) => tx.length(),
        }
    }
}

impl<T: Encodable7594 + Send + Sync> Encodable2718 for TxEip8141Variant<T> {
    fn encode_2718_len(&self) -> usize {
        self.length() + 1
    }

    fn encode_2718(&self, out: &mut dyn BufMut) {
        out.put_u8(FRAME_TX_TYPE);
        self.encode(out);
    }

    fn trie_hash(&self) -> B256 {
        self.tx().trie_hash()
    }

    fn canonical_hash(&self) -> B256 {
        self.tx().tx_hash()
    }
}

impl<T: Decodable7594> Decodable for TxEip8141Variant<T> {
    fn decode(buf: &mut &[u8]) -> alloy_rlp::Result<Self> {
        // Inspect only this list's payload. A nested first list distinguishes sidecars from chain
        // IDs.
        let mut remaining = *buf;
        let fields = Header::decode_bytes(&mut remaining, true)?;
        if fields.first().is_some_and(|byte| *byte >= 0xc0) {
            return TxEip8141WithSidecar::decode(buf).map(Self::TxEip8141WithSidecar);
        }
        let tx = TxEip8141::decode(buf)?;
        if !tx.blob_versioned_hashes.is_empty() {
            return Err(alloy_rlp::Error::Custom(
                "pooled frame transaction requires a blob sidecar",
            ));
        }
        Ok(Self::TxEip8141(tx))
    }
}

impl<T: Decodable7594> Decodable2718 for TxEip8141Variant<T> {
    fn typed_decode(ty: u8, buf: &mut &[u8]) -> Eip2718Result<Self> {
        if ty != FRAME_TX_TYPE {
            return Err(Eip2718Error::UnexpectedType(ty));
        }
        Self::decode(buf).map_err(Into::into)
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

impl<T: Encodable7594> Encodable for CachedFrameTransaction<T> {
    fn encode(&self, out: &mut dyn BufMut) {
        self.inner.encode(out);
    }
    fn length(&self) -> usize {
        self.inner.length()
    }
}

impl<T: Decodable7594> Decodable for CachedFrameTransaction<T> {
    fn decode(buf: &mut &[u8]) -> alloy_rlp::Result<Self> {
        TxEip8141Variant::decode(buf).map(Self::new)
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

    fn canonical_hash(&self) -> B256 {
        self.inner.canonical_hash()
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

impl<T: Encodable7594> Encodable for TxEip8141WithSidecar<T> {
    fn encode(&self, out: &mut dyn BufMut) {
        let payload_length = self.tx.rlp_encoded_length() + self.sidecar.encode_7594_len();
        Header { list: true, payload_length }.encode(out);
        self.tx.rlp_encode(out);
        self.sidecar.encode_7594(out);
    }

    fn length(&self) -> usize {
        let payload_length = self.tx.rlp_encoded_length() + self.sidecar.encode_7594_len();
        Header { list: true, payload_length }.length_with_payload()
    }
}

impl<T: Encodable7594 + Send + Sync> Encodable2718 for TxEip8141WithSidecar<T> {
    fn encode_2718_len(&self) -> usize {
        self.length() + 1
    }

    fn encode_2718(&self, out: &mut dyn BufMut) {
        out.put_u8(FRAME_TX_TYPE);
        self.encode(out);
    }

    fn trie_hash(&self) -> B256 {
        self.tx.trie_hash()
    }

    fn canonical_hash(&self) -> B256 {
        self.tx.tx_hash()
    }
}

impl<T: Decodable7594> Decodable for TxEip8141WithSidecar<T> {
    fn decode(buf: &mut &[u8]) -> alloy_rlp::Result<Self> {
        let mut fields = Header::decode_bytes(buf, true)?;
        let tx = TxEip8141::decode(&mut fields)?;
        let sidecar = T::decode_7594(&mut fields)?;
        if !fields.is_empty() {
            return Err(alloy_rlp::Error::UnexpectedLength);
        }
        Ok(Self { tx, sidecar })
    }
}

impl<T: Decodable7594> Decodable2718 for TxEip8141WithSidecar<T> {
    fn typed_decode(ty: u8, buf: &mut &[u8]) -> Eip2718Result<Self> {
        if ty != FRAME_TX_TYPE {
            return Err(Eip2718Error::UnexpectedType(ty));
        }
        Self::decode(buf).map_err(Into::into)
    }

    fn fallback_decode(_buf: &mut &[u8]) -> Eip2718Result<Self> {
        Err(Eip2718Error::UnexpectedType(FRAME_TX_TYPE))
    }
}

impl<T: fmt::Debug + Send + Sync + 'static> Transaction for TxEip8141WithSidecar<T> {
    delegate_transaction!(self => &self.tx);
}
