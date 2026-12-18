//! Bogota frame sidecar wire formats, canonical trie commitments, and JSON compatibility.

use alloy_consensus::{
    TxEip8141, TxEnvelope,
    transaction::{
        PooledTransaction, PooledTransactionWithSidecarVariant, TxEip8141Variant,
        TxEip8141WithSidecar, TxHashRef, eip8141::CachedFrameTransaction,
    },
};
use alloy_eips::{
    eip2718::{Decodable2718, Encodable2718},
    eip4844::{Blob, Bytes48},
    eip7594::{BlobTransactionSidecarEip7594, CELLS_PER_EXT_BLOB, Decodable7594},
    eip8141::{FRAME_TX_TYPE, Frame},
};
use alloy_primitives::{B256, Sealable, keccak256};
use alloy_rlp::{Decodable, Encodable, Header};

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

fn sidecar() -> Sidecar {
    Sidecar::new(
        vec![Blob::default()],
        vec![Bytes48::repeat_byte(0x22)],
        vec![Bytes48::repeat_byte(0x33); CELLS_PER_EXT_BLOB],
    )
}

#[test]
fn sidecar_rlp_and_typed_roundtrip() {
    let wrapped = WithSidecar::new(transaction(), sidecar());
    let encoded = alloy_rlp::encode(&wrapped);
    assert_eq!(wrapped.length(), encoded.len());
    let mut input = encoded.as_slice();
    let mut fields = Header::decode_bytes(&mut input, true).unwrap();
    assert_eq!(TxEip8141::decode(&mut fields).unwrap(), wrapped.tx);
    assert_eq!(Sidecar::decode_7594(&mut fields).unwrap(), wrapped.sidecar);
    assert!(fields.is_empty());
    assert!(input.is_empty());
    let typed = wrapped.encoded_2718();
    assert_eq!(typed[0], FRAME_TX_TYPE);
    assert_eq!(&typed[1..], encoded);
    assert_eq!(WithSidecar::decode_2718_exact(&typed).unwrap(), wrapped);
    let variant = Variant::from(wrapped);
    assert_eq!(Variant::decode_2718_exact(&typed).unwrap(), variant);
    let cached = CachedFrameTransaction::from(variant);
    assert_eq!(CachedFrameTransaction::<Sidecar>::decode_2718_exact(&typed).unwrap(), cached);
}

#[test]
fn trie_commitments_exclude_sidecars_and_preserve_distinct_identity() {
    for has_sidecar in [false, true] {
        let mut tx = transaction();
        if !has_sidecar {
            tx.blob_versioned_hashes.clear();
        }
        assert_eq!(tx.validate(), Ok(()));
        let identity = tx.tx_hash();
        let commitment = keccak256(tx.encoded_2718());
        assert_ne!(identity, commitment);
        assert_eq!(tx.canonical_hash(), identity);
        assert_eq!(tx.trie_hash(), commitment);
        let block = TxEnvelope::Eip8141(tx.clone().seal_slow());
        assert_eq!(block.trie_hash(), commitment);
        assert_eq!(*block.tx_hash(), identity);
        assert_eq!(block.canonical_hash(), identity);
        let (variant, pooled, cross_fork): (
            Variant,
            PooledTransaction,
            PooledTransactionWithSidecarVariant,
        ) = if has_sidecar {
            let wrapped = WithSidecar::new(tx, sidecar());
            assert_eq!(wrapped.hash_slow(), identity);
            assert_eq!(wrapped.canonical_hash(), identity);
            assert_eq!(wrapped.trie_hash(), commitment);
            assert_eq!(Encodable2718::seal(wrapped.clone()).hash(), identity);
            (wrapped.clone().into(), wrapped.clone().into(), wrapped.into())
        } else {
            (tx.clone().into(), tx.clone().try_into().unwrap(), tx.try_into().unwrap())
        };
        assert_eq!(variant.hash_slow(), identity);
        assert_eq!(variant.canonical_hash(), identity);
        assert_eq!(variant.trie_hash(), commitment);
        assert_eq!(Encodable2718::seal(variant.clone()).hash(), identity);
        let cached = CachedFrameTransaction::from(variant);
        assert_eq!(cached.hash_slow(), identity);
        assert_eq!(cached.canonical_hash(), identity);
        assert_eq!(cached.trie_hash(), commitment);
        assert_eq!(Encodable2718::seal(cached).hash(), identity);
        assert_eq!(*pooled.tx_hash(), identity);
        assert_eq!(pooled.canonical_hash(), identity);
        assert_eq!(pooled.trie_hash(), commitment);
        assert_eq!(cross_fork.trie_hash(), commitment);
    }
}

#[test]
fn clearing_pooled_blobs_preserves_identity_and_trie_commitment() {
    let wrapped = WithSidecar::new(transaction(), sidecar());
    let identity = wrapped.tx.tx_hash();
    let commitment = wrapped.tx.trie_hash();
    let mut pooled: PooledTransaction = wrapped.into();
    let encoded = pooled.encoded_2718();
    pooled.clear_eip7594_blobs();
    assert_ne!(pooled.encoded_2718(), encoded);
    assert_eq!(*pooled.tx_hash(), identity);
    assert_eq!(pooled.trie_hash(), commitment);
    let cached = pooled.as_eip8141().unwrap().inner();
    assert_eq!(cached.hash_slow(), identity);
    assert_eq!(cached.trie_hash(), commitment);
    assert_eq!(cached.clone().into_inner().trie_hash(), commitment);
}

#[test]
fn decoder_is_bounded_by_outer_payload() {
    let encoded = alloy_rlp::encode(WithSidecar::new(transaction(), sidecar()));
    let mut fields = encoded.as_slice();
    let header = Header::decode(&mut fields).unwrap();
    let mut malformed = Vec::new();
    Header { list: true, payload_length: header.payload_length - 1 }.encode(&mut malformed);
    malformed.extend_from_slice(fields);
    let mut input = malformed.as_slice();
    assert!(WithSidecar::decode(&mut input).is_err());
    assert_eq!(input, &fields[fields.len() - 1..]);
    let mut input = malformed.as_slice();
    assert!(Variant::decode(&mut input).is_err());
    assert_eq!(input, &fields[fields.len() - 1..]);
    let mut input = malformed.as_slice();
    assert!(CachedFrameTransaction::<Sidecar>::decode(&mut input).is_err());
    assert_eq!(input, &fields[fields.len() - 1..]);
}

#[test]
fn decoding_leaves_following_transaction_untouched() {
    let wrapped = WithSidecar::new(transaction(), sidecar());
    let mut encoded = alloy_rlp::encode(&wrapped);
    let following = alloy_rlp::encode(TxEip8141::default());
    encoded.extend_from_slice(&following);
    let mut input = encoded.as_slice();
    assert_eq!(WithSidecar::decode(&mut input).unwrap(), wrapped);
    assert_eq!(input, following);
    let mut input = encoded.as_slice();
    assert_eq!(Variant::decode(&mut input).unwrap(), wrapped.into());
    assert_eq!(input, following);
}

#[test]
fn rejects_extra_wrapper_fields_and_bare_blob_transactions() {
    let tx = transaction();
    assert!(Variant::decode_2718_exact(&tx.encoded_2718()).is_err());
    let encoded = alloy_rlp::encode(WithSidecar::new(tx, sidecar()));
    let mut fields = encoded.as_slice();
    let header = Header::decode(&mut fields).unwrap();
    let mut malformed = Vec::new();
    Header { list: true, payload_length: header.payload_length + 1 }.encode(&mut malformed);
    malformed.extend_from_slice(fields);
    malformed.push(0x80);
    assert_eq!(
        WithSidecar::decode(&mut malformed.as_slice()),
        Err(alloy_rlp::Error::UnexpectedLength)
    );
    assert_eq!(Variant::decode(&mut malformed.as_slice()), Err(alloy_rlp::Error::UnexpectedLength));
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
