//! Frame sidecar wire formats, trie commitments, and JSON compatibility.

use alloy_consensus::{
    transaction::{
        eip8141::CachedFrameTransaction, PooledTransaction, PooledTransactionWithSidecarVariant,
        TxEip8141Variant, TxEip8141WithSidecar, TxHashRef,
    },
    TxEip8141, TxEnvelope,
};
use alloy_eips::{
    eip2718::{Decodable2718, Encodable2718},
    eip4844::{Blob, Bytes48},
    eip7594::{BlobTransactionSidecarEip7594, Decodable7594, CELLS_PER_EXT_BLOB},
    eip8141::{ssz::Ssz, Frame, FRAME_TX_TYPE},
};
use alloy_primitives::{keccak256, Sealable, B256};
use alloy_rlp::Header;

type Sidecar = BlobTransactionSidecarEip7594;
type Variant = TxEip8141Variant<Sidecar>;
type WithSidecar = TxEip8141WithSidecar<Sidecar>;

fn transaction() -> TxEip8141 {
    TxEip8141 {
        chain_id: 1,
        frames: vec![Frame::default()],
        blob_versioned_hashes: vec![B256::repeat_byte(1)],
        ..Default::default()
    }
}

fn trie_value(item: impl Encodable2718) -> Vec<u8> {
    let mut value = Vec::new();
    item.encode_trie_value(&mut value);
    value
}

// Wraps a typed envelope in the RLP string of the network encoding.
fn network(typed: &[u8], payload_length: usize) -> Vec<u8> {
    let mut out = Vec::new();
    Header { list: false, payload_length }.encode(&mut out);
    out.extend_from_slice(typed);
    out
}

fn sidecar() -> Sidecar {
    Sidecar::new(
        vec![Blob::default()],
        vec![Bytes48::repeat_byte(0x22)],
        vec![Bytes48::repeat_byte(0x33); CELLS_PER_EXT_BLOB],
    )
}

#[test]
fn sidecar_wrapper_roundtrip() {
    let wrapped = WithSidecar::new(transaction(), sidecar());
    let typed = wrapped.encoded_2718();
    assert_eq!(wrapped.encode_2718_len(), typed.len());
    assert_eq!(typed[0], FRAME_TX_TYPE);
    let mut input = &typed[1..];
    let mut fields = Header::decode_bytes(&mut input, true).unwrap();
    let tx = Header::decode_bytes(&mut fields, false).unwrap();
    assert_eq!(tx, &wrapped.tx.encoded_2718()[1..]);
    assert_eq!(Sidecar::decode_7594(&mut fields).unwrap(), wrapped.sidecar);
    assert!(fields.is_empty());
    assert!(input.is_empty());
    assert_eq!(WithSidecar::decode_2718_exact(&typed).unwrap(), wrapped);
    let variant = Variant::from(wrapped);
    assert_eq!(Variant::decode_2718_exact(&typed).unwrap(), variant);
    let cached = CachedFrameTransaction::from(variant);
    assert_eq!(CachedFrameTransaction::<Sidecar>::decode_2718_exact(&typed).unwrap(), cached);
}

#[test]
fn trie_commitments_exclude_sidecars() {
    for has_sidecar in [false, true] {
        let mut tx = transaction();
        if !has_sidecar {
            tx.blob_versioned_hashes.clear();
        }
        assert_eq!(tx.validate(), Ok(()));
        let identity = tx.tx_hash();
        let commitment = [&[FRAME_TX_TYPE][..], tx.tree_root().as_slice()].concat();
        assert_eq!(keccak256(&commitment), identity);
        assert_eq!(trie_value(&tx), commitment);
        assert_eq!(tx.trie_hash(), identity);
        let block = TxEnvelope::Eip8141(tx.clone().seal_slow());
        assert_eq!(trie_value(&block), commitment);
        assert_eq!(*block.tx_hash(), identity);
        let (variant, pooled, cross_fork): (
            Variant,
            PooledTransaction,
            PooledTransactionWithSidecarVariant,
        ) = if has_sidecar {
            let wrapped = WithSidecar::new(tx, sidecar());
            assert_eq!(wrapped.hash_slow(), identity);
            assert_eq!(trie_value(&wrapped), commitment);
            assert_eq!(Encodable2718::seal(wrapped.clone()).hash(), identity);
            (wrapped.clone().into(), wrapped.clone().into(), wrapped.into())
        } else {
            (tx.clone().into(), tx.clone().try_into().unwrap(), tx.try_into().unwrap())
        };
        assert_eq!(variant.hash_slow(), identity);
        assert_eq!(trie_value(&variant), commitment);
        let cached = CachedFrameTransaction::from(variant);
        assert_eq!(cached.hash_slow(), identity);
        assert_eq!(trie_value(&cached), commitment);
        assert_eq!(*pooled.tx_hash(), identity);
        assert_eq!(trie_value(&pooled), commitment);
        assert_eq!(trie_value(&cross_fork), commitment);
    }
}

#[test]
fn clearing_pooled_blobs_preserves_identity_and_trie_commitment() {
    let wrapped = WithSidecar::new(transaction(), sidecar());
    let identity = wrapped.tx.tx_hash();
    let commitment = trie_value(&wrapped.tx);
    let mut pooled: PooledTransaction = wrapped.into();
    let encoded = pooled.encoded_2718();
    pooled.clear_eip7594_blobs();
    assert_ne!(pooled.encoded_2718(), encoded);
    assert_eq!(*pooled.tx_hash(), identity);
    assert_eq!(trie_value(&pooled), commitment);
    let cached = pooled.as_eip8141().unwrap().inner();
    assert_eq!(cached.hash_slow(), identity);
    assert_eq!(trie_value(cached), commitment);
}

#[test]
fn network_decoding_is_bounded_by_its_string() {
    let typed = WithSidecar::new(transaction(), sidecar()).encoded_2718();
    let mut bare = transaction();
    bare.blob_versioned_hashes.clear();
    for typed in [typed, bare.encoded_2718()] {
        let following = network(&bare.encoded_2718(), bare.encode_2718_len());
        let mut encoded = network(&typed, typed.len());
        encoded.extend_from_slice(&following);
        let mut input = encoded.as_slice();
        let decoded = Variant::network_decode(&mut input).unwrap();
        assert_eq!(decoded.encoded_2718(), typed);
        assert_eq!(input, following);

        let short = network(&typed, typed.len() - 1);
        assert!(Variant::network_decode(&mut short.as_slice()).is_err());
        assert!(CachedFrameTransaction::<Sidecar>::network_decode(&mut short.as_slice()).is_err());
    }
}

#[test]
fn rejects_extra_wrapper_fields_and_bare_blob_transactions() {
    let tx = transaction();
    assert!(Variant::decode_2718_exact(&tx.encoded_2718()).is_err());
    let typed = WithSidecar::new(tx, sidecar()).encoded_2718();
    let mut fields = &typed[1..];
    let header = Header::decode(&mut fields).unwrap();
    let mut malformed = vec![FRAME_TX_TYPE];
    Header { list: true, payload_length: header.payload_length + 1 }.encode(&mut malformed);
    malformed.extend_from_slice(fields);
    malformed.push(0x80);
    for result in [
        WithSidecar::decode_2718_exact(&malformed).map(drop),
        Variant::decode_2718_exact(&malformed).map(drop),
    ] {
        assert!(matches!(
            result,
            Err(alloy_eips::eip2718::Eip2718Error::RlpError(alloy_rlp::Error::UnexpectedLength))
        ));
    }
}

#[cfg(feature = "serde")]
#[test]
fn serde_preserves_existing_bare_and_nested_sidecar_formats() {
    let mut bare = transaction();
    bare.blob_versioned_hashes.clear();
    for variant in [Variant::from(bare), WithSidecar::new(transaction(), sidecar()).into()] {
        let json = serde_json::to_value(&variant).unwrap();
        if variant.sidecar().is_some() {
            assert!(json.get("tx").is_some());
            assert!(json.get("sidecar").is_some());
        } else {
            assert!(json.get("chainId").is_some());
        }
        assert_eq!(serde_json::from_value::<Variant>(json.clone()).unwrap(), variant);
        let cached = CachedFrameTransaction::from(variant);
        assert_eq!(serde_json::to_value(&cached).unwrap(), json);
        assert_eq!(
            serde_json::from_value::<CachedFrameTransaction<Sidecar>>(json).unwrap(),
            cached
        );
    }
}
