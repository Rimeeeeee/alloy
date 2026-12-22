//! Frame transaction request fields.

use alloy_eips::eip8141::{
    protocol_proof_length, Frame, FrameAddress, FrameLimits, FrameMode, ProofClaim,
};
use alloy_primitives::{Bytes, U256};

/// A frame whose omitted gas limits must be filled before consensus encoding.
#[derive(Clone, Debug, Default, PartialEq, Eq, Hash)]
#[cfg_attr(any(test, feature = "arbitrary"), derive(arbitrary::Arbitrary))]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
#[cfg_attr(feature = "serde", serde(rename_all = "camelCase", deny_unknown_fields))]
pub struct FrameRequest {
    /// Frame execution mode.
    pub mode: FrameMode,
    /// Frame flags.
    #[cfg_attr(feature = "serde", serde(default, with = "alloy_serde::quantity"))]
    pub flags: u8,
    /// Target address; omission resolves to the sender.
    #[cfg_attr(feature = "serde", serde(default, skip_serializing_if = "is_sender"))]
    pub target: FrameAddress,
    /// Execution gas limit. Zero is an explicit limit.
    #[cfg_attr(
        feature = "serde",
        serde(
            default,
            with = "alloy_serde::quantity::opt",
            skip_serializing_if = "Option::is_none"
        )
    )]
    pub execution_gas: Option<u64>,
    /// State gas limit. Zero is an explicit limit.
    #[cfg_attr(
        feature = "serde",
        serde(
            default,
            with = "alloy_serde::quantity::opt",
            skip_serializing_if = "Option::is_none"
        )
    )]
    pub state_gas: Option<u64>,
    /// Value transferred by the frame.
    #[cfg_attr(feature = "serde", serde(default))]
    pub value: U256,
    /// Frame input data.
    #[cfg_attr(feature = "serde", serde(default))]
    pub data: Bytes,
}

impl FrameRequest {
    /// Returns the missing witness length for a claim-only protocol proof placeholder.
    /// Returns zero for non-proof frames, contract verifiers, and supplied witnesses.
    pub fn missing_protocol_proof_bytes(&self) -> usize {
        if self.mode != FrameMode::Proof
            || ProofClaim::parse(&self.data).is_none_or(|claim| !claim.proof.is_empty())
        {
            return 0;
        }
        self.target.address().and_then(protocol_proof_length).unwrap_or_default()
    }
}

impl From<Frame> for FrameRequest {
    fn from(frame: Frame) -> Self {
        Self {
            mode: frame.mode,
            flags: frame.flags,
            target: frame.target,
            execution_gas: Some(frame.limits.execution),
            state_gas: Some(frame.limits.state),
            value: frame.value,
            data: frame.data,
        }
    }
}

impl TryFrom<FrameRequest> for Frame {
    type Error = &'static str;

    fn try_from(frame: FrameRequest) -> Result<Self, Self::Error> {
        Ok(Self {
            mode: frame.mode,
            flags: frame.flags,
            target: frame.target,
            limits: FrameLimits {
                execution: frame.execution_gas.ok_or("missing frame executionGas")?,
                state: frame.state_gas.ok_or("missing frame stateGas")?,
            },
            value: frame.value,
            data: frame.data,
        })
    }
}

#[cfg(feature = "serde")]
const fn is_sender(target: &FrameAddress) -> bool {
    target.is_empty()
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloy_eips::eip8141::{
        LEANSPHINCS_SIGNATURE_LENGTH, LEANSPHINCS_VERIFIER, SECP256K1_SIGNATURE_LENGTH,
        SECP256K1_VERIFIER,
    };
    use alloy_primitives::{address, Address};

    #[cfg(feature = "serde")]
    use serde_json::json;

    #[test]
    #[cfg(feature = "serde")]
    fn omitted_limits_stay_distinct_from_zero() {
        let omitted: FrameRequest = serde_json::from_value(json!({"mode":"0x1"})).unwrap();
        assert_eq!(omitted.execution_gas, None);
        assert_eq!(omitted.state_gas, None);
        assert!(serde_json::to_value(&omitted).unwrap().get("executionGas").is_none());
        assert!(Frame::try_from(omitted).is_err());
        let zero: FrameRequest =
            serde_json::from_value(json!({"mode":"0x1", "executionGas":"0x0", "stateGas":"0x0"}))
                .unwrap();
        assert_eq!(
            Frame::try_from(zero.clone()).unwrap().limits,
            FrameLimits { execution: 0, state: 0 }
        );
        assert_eq!(serde_json::to_value(zero).unwrap()["executionGas"], "0x0");
    }

    #[test]
    fn proof_placeholders_preserve_witnesses_and_report_missing_bytes() {
        for (target, length) in [
            (SECP256K1_VERIFIER, SECP256K1_SIGNATURE_LENGTH),
            (address!("00000000000000000000000000000000000081a2"), 0),
            (LEANSPHINCS_VERIFIER, LEANSPHINCS_SIGNATURE_LENGTH),
            (Address::repeat_byte(7), 0),
        ] {
            for supplied in [false, true] {
                let field_len = if target == LEANSPHINCS_VERIFIER { 40 } else { 32 };
                let mut data = vec![1; 2 + 2 * field_len + usize::from(supplied) * length];
                data[..2].fill(field_len as u8);
                let frame = FrameRequest {
                    mode: FrameMode::Proof,
                    target: target.into(),
                    data: data.into(),
                    ..Default::default()
                };
                let missing = if supplied { 0 } else { length };
                assert_eq!(frame.missing_protocol_proof_bytes(), missing);
                let mut request =
                    crate::TransactionRequest { frames: Some(vec![frame]), ..Default::default() };
                assert_eq!(request.has_frame_proofs(), missing == 0);
                request.frames.as_mut().unwrap()[0].mode = FrameMode::Sender;
                assert!(!request.has_frame_proofs());
                assert_eq!(request.frames.as_ref().unwrap()[0].missing_protocol_proof_bytes(), 0);
            }
        }
    }
}
