//! Cross-crate regressions for frame transactions and conventional Ethereum transactions.

use alloy_consensus::{
    transaction::{PooledTransaction, Recovered, RlpEcdsaEncodableTx, TxHashRef},
    BlockBody, ReceiptEnvelope, Signed, Transaction, TxEip8141, TxEnvelope, TxType,
    TypedTransaction,
};
use alloy_eips::{
    eip7594::BlobTransactionSidecarEip7594,
    eip8141::{Frame, FrameMode, FrameReceiptPayload, TransactionFees},
    Decodable2718, Encodable2718,
};
use alloy_network::{AnyReceiptEnvelope, AnyTxEnvelope, Ethereum, NetworkTransactionBuilder};
use alloy_network_primitives::{BlockTransactions, TransactionResponse};
use alloy_primitives::{Address, Bloom, Sealable, Signature, B256, U256};
use alloy_rpc_types_eth::TransactionRequest;

fn frame_tx() -> TxEip8141 {
    TxEip8141 {
        chain_id: 1,
        nonce: 7,
        nonce_keys: None,
        sender: Address::repeat_byte(1),
        frames: vec![Frame::default()],
        fees: TransactionFees { max_fee: U256::from(100), max_priority_fee_per_gas: U256::from(1) },
        ..Default::default()
    }
}

fn signature() -> Signature {
    Signature::new(U256::from(1), U256::from(1), false)
}

#[test]
fn frame_blob_hashes_are_included_in_block_order() {
    let mut first = frame_tx();
    first.blob_versioned_hashes = vec![B256::repeat_byte(1)];
    let mut second = frame_tx();
    second.blob_versioned_hashes = vec![B256::repeat_byte(2), B256::repeat_byte(3)];
    let body = BlockBody::<TxEnvelope> {
        transactions: vec![
            TxEnvelope::Eip8141(first.seal_slow()),
            TxEnvelope::Eip8141(second.seal_slow()),
        ],
        ..Default::default()
    };
    assert_eq!(
        body.blob_versioned_hashes_iter().copied().collect::<Vec<_>>(),
        vec![B256::repeat_byte(1), B256::repeat_byte(2), B256::repeat_byte(3)]
    );
}

#[test]
fn typed_frame_and_older_encodings_have_exact_lengths() {
    let txs = [
        TypedTransaction::Eip8141(frame_tx()),
        TypedTransaction::Legacy(Default::default()),
        TypedTransaction::Eip2930(Default::default()),
        TypedTransaction::Eip1559(Default::default()),
        TypedTransaction::Eip4844(alloy_consensus::TxEip4844::default().into()),
        TypedTransaction::Eip7702(Default::default()),
    ];
    for tx in txs {
        let sig = signature();
        let mut encoded = Vec::new();
        tx.rlp_encode_signed(&sig, &mut encoded);
        assert_eq!(encoded.len(), tx.rlp_header_signed(&sig).length_with_payload());
        encoded.clear();
        tx.eip2718_encode(&sig, &mut encoded);
        assert_eq!(encoded.len(), tx.eip2718_encoded_length(&sig));
        encoded.clear();
        tx.network_encode(&sig, &mut encoded);
        assert_eq!(encoded.len(), tx.network_encoded_length(&sig));
        let signed = Signed::new_unhashed(tx, sig);
        encoded.clear();
        Encodable2718::network_encode(&signed, &mut encoded);
        let mut input = encoded.as_slice();
        let envelope = TxEnvelope::network_decode(&mut input).unwrap();
        assert!(input.is_empty());
        let hash = *envelope.tx_hash();
        let rpc = alloy_rpc_types_eth::Transaction::from_transaction(
            Recovered::new_unchecked(envelope, Address::ZERO),
            Default::default(),
        );
        assert_eq!(rpc.tx_hash(), hash);
        assert_eq!(BlockTransactions::Full(vec![rpc]).hashes().collect::<Vec<_>>(), vec![hash]);
    }
}

#[test]
fn frame_only_properties_are_fallible_not_panicking() {
    let mut envelope = TxEnvelope::Eip8141(frame_tx().seal_slow());
    assert!(envelope.signature().is_none());
    assert!(envelope.input_mut().is_none());
    assert!(envelope.into_signed().is_err());
    let receipt: ReceiptEnvelope = ReceiptEnvelope::Eip8141(FrameReceiptPayload::default().into());
    assert_eq!(receipt.logs_bloom(), Bloom::ZERO);
    assert!(receipt.into_receipt().is_err());
    assert!(ReceiptEnvelope::from_typed(
        TxType::Eip8141,
        alloy_consensus::Receipt::<alloy_primitives::Log>::default()
    )
    .is_err());
}

#[test]
fn fee_edits_override_converted_values() {
    let mut request: TransactionRequest = frame_tx().into();
    request.max_fee = Some(U256::from(200));
    assert_eq!(request.build_8141().unwrap().fees.max_fee, U256::from(200));
}

#[test]
fn wide_fees_survive_json_and_rpc_wrappers() {
    let mut tx = frame_tx();
    tx.fees.max_fee = U256::from(1) << 128;
    let request: TransactionRequest = tx.clone().into();
    assert!(request.max_fee_per_gas.is_none());
    let decoded: TransactionRequest =
        serde_json::from_str(&serde_json::to_string(&request).unwrap()).unwrap();
    assert_eq!(decoded.nonce_keys, None);
    assert_eq!(decoded.nonce, Some(7));
    assert_eq!(decoded.build_8141().unwrap(), tx);
    let rpc = alloy_rpc_types_eth::Transaction {
        inner: Recovered::new_unchecked(tx.clone(), tx.sender),
        ..Default::default()
    };
    assert_eq!(rpc.max_fee_per_gas_u256(), tx.fees.max_fee / U256::from(tx.gas_limit()));
    let mut edited = request;
    edited.max_fee = Some(U256::from(200));
    assert_eq!(edited.build_8141().unwrap().fees.max_fee, U256::from(200));
}

#[test]
fn generic_conversion_preserves_frames_through_envelopes() {
    let mut tx = frame_tx();
    tx.frames[0].data = vec![1, 0, 2].into();
    tx.frames.insert(
        0,
        Frame {
            mode: FrameMode::Proof,
            target: alloy_eips::eip8141::SECP256K1_VERIFIER.into(),
            data: [vec![1; 32], vec![0; 32], vec![3; 65]].concat().into(),
            ..Default::default()
        },
    );
    let envelope = AnyTxEnvelope::Ethereum(TxEnvelope::Eip8141(tx.clone().seal_slow()));
    let request = TransactionRequest::from_transaction(envelope.clone());
    assert!(request.from.is_none());
    assert_eq!(request.from(tx.sender).build_8141().unwrap(), tx);
    let hash = tx.tx_hash();
    assert_eq!(envelope.canonical_hash(), hash);
    assert_eq!(envelope.trie_hash(), tx.trie_hash());
    let sealed = Encodable2718::seal(envelope.clone());
    assert_eq!(sealed.hash(), hash);
    assert_eq!(sealed.trie_hash(), tx.trie_hash());
    let rpc = alloy_rpc_types_eth::Transaction::from_transaction(
        Recovered::new_unchecked(envelope, tx.sender),
        Default::default(),
    );
    assert_eq!(rpc.tx_hash(), hash);
    assert_eq!(BlockTransactions::Full(vec![rpc]).hashes().collect::<Vec<_>>(), vec![hash]);
}

#[test]
fn completion_and_build_resolve_frame_requests() {
    let request: TransactionRequest = frame_tx().into();
    let frame_request = &request.frames.as_ref().unwrap()[0];
    assert_eq!(frame_request.execution_gas, Some(0));
    assert_eq!(frame_request.state_gas, Some(0));
    request.complete_8141().unwrap();
    let built = request.build_8141().unwrap();
    assert_eq!(built.frames, vec![Frame::default()]);
}

#[test]
fn frame_receipts_roundtrip_through_any_network() {
    let receipt: ReceiptEnvelope = ReceiptEnvelope::Eip8141(
        FrameReceiptPayload {
            cumulative_gas_used: 12475,
            payer: Address::repeat_byte(1),
            frame_receipts: vec![Default::default()],
        }
        .into(),
    );
    let encoded = receipt.encoded_2718();
    let decoded = AnyReceiptEnvelope::decode_2718_exact(&encoded).unwrap();
    assert_eq!(decoded.encoded_2718(), encoded);
    let json = serde_json::to_value(&receipt).unwrap();
    let decoded: AnyReceiptEnvelope = serde_json::from_value(json.clone()).unwrap();
    assert_eq!(decoded.encoded_2718(), encoded);
    let mut boundary = json.clone();
    let frame = &mut boundary["frameReceipts"][0];
    frame["gasUsed"] = "0xffffffffffffffff".into();
    frame["executionGasUsed"] = "0xfffffffffffffffe".into();
    for (state, valid) in [("0x1", true), ("0x2", false)] {
        boundary["frameReceipts"][0]["stateGasUsed"] = state.into();
        assert_eq!(
            serde_json::from_value::<alloy_consensus::FrameReceiptEnvelope>(boundary.clone())
                .is_ok(),
            valid
        );
        assert_eq!(serde_json::from_value::<ReceiptEnvelope>(boundary.clone()).is_ok(), valid);
        assert_eq!(serde_json::from_value::<AnyReceiptEnvelope>(boundary.clone()).is_ok(), valid);
    }

    let mut invalid = json;
    invalid.as_object_mut().unwrap().remove("payer");
    assert!(serde_json::from_value::<AnyReceiptEnvelope>(invalid).is_err());
}

#[test]
fn any_network_preserves_unknown_conventional_receipts() {
    let receipt = AnyReceiptEnvelope::Other {
        inner: alloy_consensus::Receipt::default().with_bloom(),
        r#type: 0x7f,
    };
    let bytes = receipt.encoded_2718();
    assert_eq!(AnyReceiptEnvelope::decode_2718_exact(&bytes).unwrap(), receipt);
    let json = serde_json::to_value(&receipt).unwrap();
    assert_eq!(serde_json::from_value::<AnyReceiptEnvelope>(json).unwrap(), receipt);
}

#[test]
fn pooled_frame_blobs_require_sidecars() {
    let mut tx = frame_tx();
    tx.blob_versioned_hashes = vec![B256::repeat_byte(1)];
    tx.fees.max_fee = U256::from(1);
    assert!(PooledTransaction::try_from(tx.clone()).is_err());
    assert!(PooledTransaction::decode_2718_exact(&tx.encoded_2718()).is_err());
    let canonical: alloy_consensus::EthereumTxEnvelope<alloy_consensus::TxEip4844> =
        alloy_consensus::EthereumTxEnvelope::Eip8141(tx.clone().seal_slow());
    assert!(canonical.clone().try_into_pooled::<BlobTransactionSidecarEip7594>().is_err());
    assert!(PooledTransaction::try_from(canonical).is_err());
    let envelope = TxEnvelope::Eip8141(tx.seal_slow());
    assert!(envelope.clone().try_into_pooled().is_err());
    assert!(serde_json::from_value::<PooledTransaction>(serde_json::to_value(envelope).unwrap())
        .is_err());
}

#[test]
fn provider_build_path_retains_frame_sidecar() {
    let sidecar = BlobTransactionSidecarEip7594 {
        commitments: vec![Default::default()],
        ..Default::default()
    };
    let expected_hashes: Vec<_> = sidecar.versioned_hashes().collect();
    let mut request: TransactionRequest = frame_tx().into();
    request.blob_versioned_hashes = None;
    request.sidecar = Some(sidecar.clone().into());
    assert!(request.clone().build_typed_tx().is_err());
    assert!(<TransactionRequest as NetworkTransactionBuilder<Ethereum>>::build_unsigned(
        request.clone()
    )
    .is_err());
    let (canonical, encoded) = request.build_presigned_with_sidecar().unwrap();
    assert_eq!(canonical.blob_versioned_hashes().unwrap(), expected_hashes);
    let mut decoded = PooledTransaction::decode_2718_exact(&encoded).unwrap();
    assert_eq!(decoded.as_eip8141().unwrap().sidecar(), Some(&sidecar));
    assert_eq!(decoded.tx_hash(), canonical.tx_hash());
    let cached = decoded.gas_limit();
    assert_eq!(cached, decoded.as_eip8141().unwrap().tx().gas_limit());
    let json = serde_json::to_value(&decoded).unwrap();
    assert_eq!(serde_json::from_value::<PooledTransaction>(json).unwrap(), decoded);
    decoded.clear_eip7594_blobs();
    assert_eq!(decoded.gas_limit(), cached);
    assert_eq!(decoded.tx_hash(), canonical.tx_hash());
}

#[test]
fn frame_receipt_memory_includes_flattened_log_storage() {
    use alloy_consensus::InMemorySize;
    use alloy_eips::eip8141::FrameReceipt;
    use alloy_primitives::Log;
    let frame: FrameReceipt<Log> =
        FrameReceipt { logs: vec![Log::default()], ..Default::default() };
    let per_frame = core::mem::size_of_val(&frame) + frame.logs[0].size();
    let flattened = frame.logs[0].size();
    let receipt: ReceiptEnvelope = ReceiptEnvelope::Eip8141(
        FrameReceiptPayload { frame_receipts: vec![frame], ..Default::default() }.into(),
    );
    assert_eq!(receipt.size(), core::mem::size_of_val(&receipt) + per_frame + flattened);
}

#[test]
fn mismatched_sidecar_hashes_return_the_original_request() {
    let mut request: TransactionRequest = frame_tx().into();
    request.sidecar = Some(
        BlobTransactionSidecarEip7594 {
            commitments: vec![Default::default()],
            ..Default::default()
        }
        .into(),
    );
    request.blob_versioned_hashes = Some(vec![B256::repeat_byte(1)]);
    let original = request.clone();
    assert_eq!(request.build_8141_with_sidecar().unwrap_err().into_value(), original);
}

#[test]
fn older_type_inference_is_unchanged() {
    let request = TransactionRequest {
        transaction_type: Some(0),
        max_fee_per_gas: Some(2),
        max_priority_fee_per_gas: Some(1),
        ..Default::default()
    };
    assert_eq!(request.preferred_type(), TxType::Eip1559);
}

#[test]
fn generic_wallet_support_remains_available() {
    fn check<N: alloy_network::Network>()
    where
        N::TxEnvelope: From<Signed<N::UnsignedTx>>,
        N::UnsignedTx: alloy_consensus::SignableTransaction<Signature>,
    {
        fn wallet<N: alloy_network::Network, W: alloy_network::NetworkWallet<N>>() {}
        wallet::<N, alloy_network::EthereumWallet>();
    }
    check::<Ethereum>();
    check::<alloy_network::AnyNetwork>();
}
