//! Frame gas and aggregate fee filling through `eth_fillTransaction`.

use super::{FillerControlFlow, TxFiller};
use crate::{provider::SendableTx, Provider};
use alloy_consensus::{Transaction, TxEip8141};
use alloy_json_rpc::{RpcError, RpcRecv};
use alloy_network::Network;
use alloy_rpc_types_eth::TransactionRequest;
use alloy_transport::TransportResult;

/// Fills omitted frame gas limits and aggregate fees after the sender, nonce and chain ID are set.
/// Supplied frame contents, gas limits and fees must be preserved by the node's response.
#[derive(Clone, Copy, Debug, Default)]
pub struct FrameGasFiller;

impl<N> TxFiller<N> for FrameGasFiller
where
    N: Network,
    N::TransactionRequest: AsRef<TransactionRequest> + AsMut<TransactionRequest>,
    N::TxEnvelope: RpcRecv,
{
    type Fillable = TxEip8141;

    fn status(&self, tx: &N::TransactionRequest) -> FillerControlFlow {
        let tx = tx.as_ref();
        if !tx.preferred_type().is_eip8141()
            || (tx.max_fee.is_some()
                && tx.frame_priority_fee().is_some()
                && tx.frames.as_ref().is_some_and(|frames| {
                    frames
                        .iter()
                        .all(|frame| frame.execution_gas.is_some() && frame.state_gas.is_some())
                }))
        {
            return FillerControlFlow::Finished;
        }
        let missing = [
            ("from", tx.from.is_none()),
            ("nonce", tx.nonce.is_none()),
            ("chain_id", tx.chain_id.is_none()),
        ]
        .into_iter()
        .filter_map(|(field, missing)| missing.then_some(field))
        .collect::<Vec<_>>();
        if missing.is_empty() {
            FillerControlFlow::Ready
        } else {
            FillerControlFlow::missing("FrameGasFiller", missing)
        }
    }

    fn fill_sync(&self, _tx: &mut SendableTx<N>) {}

    async fn prepare<P>(
        &self,
        provider: &P,
        tx: &N::TransactionRequest,
    ) -> TransportResult<Self::Fillable>
    where
        P: Provider<N>,
    {
        let filled = provider.fill_transaction(tx.clone()).await?;
        filled.tx.frame_transaction().cloned().ok_or_else(|| {
            RpcError::local_usage_str("eth_fillTransaction returned a non-frame transaction")
        })
    }

    async fn fill(
        &self,
        filled: Self::Fillable,
        mut tx: SendableTx<N>,
    ) -> TransportResult<SendableTx<N>> {
        if let Some(builder) = tx.as_mut_builder() {
            apply_fill(builder.as_mut(), filled).map_err(RpcError::local_usage_str)?;
        }
        Ok(tx)
    }
}

fn apply_fill(request: &mut TransactionRequest, filled: TxEip8141) -> Result<(), &'static str> {
    let invalid = "eth_fillTransaction changed supplied frame transaction fields";
    if request.from != Some(filled.sender)
        || request.nonce != Some(filled.nonce)
        || request.chain_id != Some(filled.chain_id)
        || request.nonce_keys.as_deref().unwrap_or_default()
            != filled.nonce_keys.as_deref().unwrap_or_default()
        || request.max_fee.is_some_and(|fee| fee != filled.fees.max_fee)
        || request
            .frame_priority_fee()
            .is_some_and(|fee| fee != filled.fees.max_priority_fee_per_gas)
        || request.frame_blob_hashes()?.as_ref() != filled.blob_versioned_hashes
    {
        return Err(invalid);
    }
    let frames = request.frames.as_mut().ok_or("missing frames")?;
    if frames.len() != filled.frames.len()
        || frames.iter().zip(&filled.frames).any(|(frame, filled)| {
            frame.mode != filled.mode
                || frame.flags != filled.flags
                || frame.target != filled.target
                || frame.value != filled.value
                || frame.data != filled.data
                || frame.execution_gas.is_some_and(|gas| gas != filled.limits.execution)
                || frame.state_gas.is_some_and(|gas| gas != filled.limits.state)
        })
    {
        return Err(invalid);
    }
    for (frame, filled) in frames.iter_mut().zip(filled.frames) {
        frame.execution_gas.get_or_insert(filled.limits.execution);
        frame.state_gas.get_or_insert(filled.limits.state);
    }
    request.max_fee.get_or_insert(filled.fees.max_fee);
    if request.frame_priority_fee().is_none() {
        request.set_frame_priority_fee(filled.fees.max_priority_fee_per_gas);
    }
    request.blob_versioned_hashes.get_or_insert(filled.blob_versioned_hashes);
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ProviderBuilder;
    use alloy_consensus::TxEnvelope;
    use alloy_eips::{
        eip8141::{Frame, FrameLimits, FrameMode, TransactionFees},
        Encodable2718,
    };
    use alloy_primitives::{Address, Sealable, U256};
    use alloy_rpc_types_eth::{FillTransaction, FrameRequest};
    use alloy_transport::mock::Asserter;

    #[tokio::test]
    async fn recommended_fillers_complete_frame_fields_without_overwriting_the_request() {
        let sender = Address::repeat_byte(1);
        let request = TransactionRequest {
            from: Some(sender),
            chain_id: Some(1),
            nonce: Some(0),
            frames: Some(vec![FrameRequest {
                mode: FrameMode::Verify,
                flags: 3,
                ..Default::default()
            }]),
            ..Default::default()
        };
        let tx = TxEip8141 {
            sender,
            chain_id: 1,
            frames: vec![Frame {
                mode: FrameMode::Verify,
                flags: 3,
                limits: FrameLimits { execution: 1000, state: 0 },
                ..Default::default()
            }],
            fees: TransactionFees {
                max_fee: U256::from(100_000),
                max_priority_fee_per_gas: U256::from(1),
            },
            ..Default::default()
        };
        let asserter = Asserter::new();
        let envelope = TxEnvelope::Eip8141(tx.clone().seal_slow());
        asserter
            .push_success(&FillTransaction { raw: envelope.encoded_2718().into(), tx: envelope });
        let provider = ProviderBuilder::new().connect_mocked_client(asserter.clone());
        let filled = provider.fill(request.clone()).await.unwrap();
        let filled = filled.as_builder().unwrap();
        assert_eq!(filled.clone().build_8141().unwrap(), tx);
        assert_eq!(asserter.requests()[0].method(), "eth_fillTransaction");
        assert_eq!(asserter.requests().len(), 1);

        let wrapped = alloy_serde::WithOtherFields::new(request.clone());
        asserter.push_success(&FillTransaction {
            raw: alloy_primitives::Bytes::new(),
            tx: TxEnvelope::Eip8141(tx.clone().seal_slow()),
        });
        let provider = ProviderBuilder::new()
            .network::<alloy_network::AnyNetwork>()
            .connect_mocked_client(asserter.clone());
        let filled = provider.fill(wrapped).await.unwrap();
        assert_eq!(filled.as_builder().unwrap().inner.clone().build_8141().unwrap(), tx);

        let mut missing_nonce = request.clone();
        missing_nonce.nonce = None;
        assert!(matches!(
            <FrameGasFiller as TxFiller<alloy_network::Ethereum>>::status(
                &FrameGasFiller,
                &missing_nonce
            ),
            FillerControlFlow::Missing(_)
        ));

        let mut altered = tx;
        altered.frames[0].target = Address::repeat_byte(2).into();
        let result = <FrameGasFiller as TxFiller<alloy_network::Ethereum>>::fill(
            &FrameGasFiller,
            altered,
            SendableTx::Builder(request),
        )
        .await
        .unwrap_err();
        assert_eq!(
            result.to_string(),
            "local usage error: eth_fillTransaction changed supplied frame transaction fields"
        );
    }

    #[tokio::test]
    async fn completed_proof_transactions_skip_filling_and_preserve_signed_fields() {
        let sender = Address::repeat_byte(1);
        let mut data = sender.into_word().to_vec();
        data.extend_from_slice(&[0; 32]);
        data.extend_from_slice(&[3; 65]);
        let tx = TxEip8141 {
            sender,
            chain_id: 1,
            nonce: 7,
            frames: vec![
                Frame {
                    mode: FrameMode::Proof,
                    target: alloy_eips::eip8141::SECP256K1_VERIFIER.into(),
                    limits: FrameLimits { execution: 3100, state: 0 },
                    data: data.into(),
                    ..Default::default()
                },
                Frame {
                    mode: FrameMode::Verify,
                    flags: 3,
                    limits: FrameLimits { execution: 1000, state: 0 },
                    ..Default::default()
                },
            ],
            fees: TransactionFees {
                max_fee: U256::from(100_000),
                max_priority_fee_per_gas: U256::from(1),
            },
            ..Default::default()
        };
        tx.validate().unwrap();
        let request: TransactionRequest = tx.clone().into();
        assert!(request.has_frame_proofs());
        let asserter = Asserter::new();
        let provider = ProviderBuilder::new().connect_mocked_client(asserter.clone());
        let filled = provider.fill(request.clone()).await.unwrap();
        assert_eq!(filled.as_builder().unwrap(), &request);
        assert!(asserter.requests().is_empty());

        // A fill response must never replace a supplied witness or alter a signed gas limit.
        let mut changed_witness = tx.clone();
        changed_witness.frames[0].data = vec![4; changed_witness.frames[0].data.len()].into();
        let mut changed_gas = tx;
        changed_gas.frames[0].limits.execution += 1;
        for changed in [changed_witness, changed_gas] {
            let mut supplied = request.clone();
            assert_eq!(
                apply_fill(&mut supplied, changed),
                Err("eth_fillTransaction changed supplied frame transaction fields")
            );
            assert_eq!(supplied, request);
        }
    }
}
