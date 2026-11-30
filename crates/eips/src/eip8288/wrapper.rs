//! Bounded RLP transport for direct and recursively aggregated dependency witnesses.

use super::{
    DependencyEvidence, ProofError, SignatureDependency, DEPENDENCY_BYTES,
    MAX_AGGREGATE_DEPENDENCIES, MAX_LEANSIG_DEPS_PER_WRAPPER, MAX_WRAPPER_BYTES,
};
use alloy_primitives::Bytes;
use alloy_rlp::{Decodable, Encodable};
use std::sync::Arc;

/// A canonical wire package of complete pooled transaction bytes and shared dependency evidence.
#[derive(Clone, Debug)]
pub struct DependencyWrapper {
    /// Complete EIP-2718 pooled transaction bytes. Transport references are not canonical
    /// wrappers.
    pub transactions: Vec<Bytes>,
    /// Canonical dependency list and direct witnesses or aggregate proof.
    pub evidence: Arc<DependencyEvidence>,
}

impl DependencyWrapper {
    /// Decodes a bounded RLP `[transactions, mode, [dependencies, witnesses_or_proof]]` package.
    /// Consensus transaction-hash ordering and exact dependency coverage must be checked before
    /// admission. Dependencies use the fixed 96-byte encoding, not an RLP list of their fields.
    pub fn decode(bytes: &[u8]) -> Result<Self, ProofError> {
        if bytes.len() > MAX_WRAPPER_BYTES {
            return Err(ProofError::Wrapper);
        }
        let mut bytes = bytes;
        let header = alloy_rlp::Header::decode(&mut bytes).map_err(|_| ProofError::Wrapper)?;
        if !header.list || header.payload_length != bytes.len() {
            return Err(ProofError::Wrapper);
        }
        let transactions = decode_list(&mut bytes, MAX_AGGREGATE_DEPENDENCIES, Bytes::decode)?;
        if transactions.is_empty() || transactions.iter().any(|transaction| transaction.len() <= 32)
        {
            return Err(ProofError::Wrapper);
        }
        let mode = u8::decode(&mut bytes).map_err(|_| ProofError::Wrapper)?;
        let content = alloy_rlp::Header::decode(&mut bytes).map_err(|_| ProofError::Wrapper)?;
        if !content.list || content.payload_length != bytes.len() {
            return Err(ProofError::Wrapper);
        }
        let dependencies = decode_list(&mut bytes, MAX_LEANSIG_DEPS_PER_WRAPPER, |bytes| {
            let encoded = <[u8; DEPENDENCY_BYTES]>::decode(bytes)?;
            if encoded[..31].iter().any(|byte| *byte != 0) {
                return Err(alloy_rlp::Error::Custom("nonzero dependency scheme padding"));
            }
            Ok(SignatureDependency {
                scheme: encoded[31],
                data_hash: encoded[32..64]
                    .try_into()
                    .map_err(|_| alloy_rlp::Error::UnexpectedLength)?,
                verification_key_hash: encoded[64..]
                    .try_into()
                    .map_err(|_| alloy_rlp::Error::UnexpectedLength)?,
            })
        })?;
        if dependencies.is_empty() || dependencies.windows(2).any(|pair| pair[0] >= pair[1]) {
            return Err(ProofError::Wrapper);
        }
        let evidence = match mode {
            0 => DependencyEvidence::direct(
                dependencies,
                decode_list(&mut bytes, MAX_LEANSIG_DEPS_PER_WRAPPER, Bytes::decode)?,
            )?,
            1 => DependencyEvidence::aggregate(
                dependencies,
                Bytes::decode(&mut bytes).map_err(|_| ProofError::Wrapper)?,
            )?,
            _ => return Err(ProofError::Wrapper),
        };
        if !bytes.is_empty() {
            return Err(ProofError::Wrapper);
        }
        Ok(Self { transactions, evidence: Arc::new(evidence) })
    }

    /// Encodes the package without changing any transaction's canonical bytes or hash.
    pub fn encode(&self) -> Result<Bytes, ProofError> {
        if self.transactions.is_empty()
            || self.transactions.len() > MAX_AGGREGATE_DEPENDENCIES
            || self.transactions.iter().any(|transaction| transaction.len() <= 32)
            || self.evidence.dependencies.is_empty()
            || self.evidence.dependencies.len() > MAX_LEANSIG_DEPS_PER_WRAPPER
        {
            return Err(ProofError::Wrapper);
        }
        let (mode, witnesses) = self.evidence.wire_witnesses();
        let direct_length: usize = witnesses.iter().map(Encodable::length).sum();
        let direct_header = alloy_rlp::Header { list: true, payload_length: direct_length };
        let witness_len =
            if mode == 0 { direct_header.length_with_payload() } else { witnesses[0].length() };
        let dependencies = alloy_rlp::Header {
            list: true,
            payload_length: self.evidence.dependencies.len()
                * (DEPENDENCY_BYTES + alloy_rlp::length_of_length(DEPENDENCY_BYTES)),
        };
        let content = alloy_rlp::Header {
            list: true,
            payload_length: dependencies.length_with_payload() + witness_len,
        };
        let outer = alloy_rlp::Header {
            list: true,
            payload_length: self.transactions.length()
                + mode.length()
                + content.length_with_payload(),
        };
        if outer.length_with_payload() > MAX_WRAPPER_BYTES {
            return Err(ProofError::Wrapper);
        }
        let mut bytes = Vec::with_capacity(outer.length_with_payload());
        outer.encode(&mut bytes);
        self.transactions.encode(&mut bytes);
        mode.encode(&mut bytes);
        content.encode(&mut bytes);
        dependencies.encode(&mut bytes);
        for dependency in &self.evidence.dependencies {
            (*dependency).encode().as_slice().encode(&mut bytes);
        }
        if mode == 0 {
            direct_header.encode(&mut bytes);
            for witness in witnesses {
                witness.encode(&mut bytes);
            }
        } else {
            witnesses[0].encode(&mut bytes);
        }
        Ok(bytes.into())
    }
}

fn decode_list<T>(
    bytes: &mut &[u8],
    limit: usize,
    mut decode: impl FnMut(&mut &[u8]) -> alloy_rlp::Result<T>,
) -> Result<Vec<T>, ProofError> {
    let header = alloy_rlp::Header::decode(bytes).map_err(|_| ProofError::Wrapper)?;
    if !header.list || header.payload_length > bytes.len() {
        return Err(ProofError::Wrapper);
    }
    let (mut payload, rest) = bytes.split_at(header.payload_length);
    *bytes = rest;
    let mut values = Vec::new();
    while !payload.is_empty() {
        if values.len() == limit {
            return Err(ProofError::Wrapper);
        }
        values.push(decode(&mut payload).map_err(|_| ProofError::Wrapper)?);
    }
    Ok(values)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::eip8288::LEANSPHINCS_SCHEME;
    use alloy_primitives::B256;

    // Independent wire construction exercises decoding even when encode rejects the wrapper.
    #[derive(alloy_rlp::RlpEncodable)]
    struct WireContent<T: Encodable> {
        dependencies: Vec<Bytes>,
        witnesses: T,
    }

    #[derive(alloy_rlp::RlpEncodable)]
    struct WireWrapper<T: Encodable> {
        transactions: Vec<Bytes>,
        mode: u8,
        content: WireContent<T>,
    }

    #[test]
    fn wrapper_dependency_limit_applies_to_both_modes() {
        for count in [
            MAX_LEANSIG_DEPS_PER_WRAPPER - 1,
            MAX_LEANSIG_DEPS_PER_WRAPPER,
            MAX_LEANSIG_DEPS_PER_WRAPPER + 1,
        ] {
            let dependencies = (0..count)
                .map(|index| SignatureDependency {
                    scheme: LEANSPHINCS_SCHEME,
                    data_hash: B256::repeat_byte(index as u8),
                    verification_key_hash: B256::repeat_byte(1),
                })
                .collect::<Vec<_>>();
            let transactions = vec![Bytes::from(vec![1; 33])];
            let proof = Bytes::from_static(&[1]);
            let direct = alloy_rlp::encode(WireWrapper {
                transactions: transactions.clone(),
                mode: 0,
                content: WireContent {
                    dependencies: dependencies
                        .iter()
                        .map(|dep| Bytes::copy_from_slice(&(*dep).encode()))
                        .collect(),
                    witnesses: vec![Bytes::from(vec![0; lean_vm::lean_sphincs::SIG_SIZE]); count],
                },
            });
            let aggregate = alloy_rlp::encode(WireWrapper {
                transactions: transactions.clone(),
                mode: 1,
                content: WireContent {
                    dependencies: dependencies
                        .iter()
                        .map(|dep| Bytes::copy_from_slice(&(*dep).encode()))
                        .collect(),
                    witnesses: proof.clone(),
                },
            });
            for encoded in [direct, aggregate] {
                if count <= MAX_LEANSIG_DEPS_PER_WRAPPER {
                    let decoded = DependencyWrapper::decode(&encoded).unwrap();
                    assert_eq!(decoded.evidence.dependencies(), dependencies);
                    assert_eq!(decoded.encode().unwrap(), encoded);
                } else {
                    assert_eq!(
                        DependencyWrapper::decode(&encoded).unwrap_err(),
                        ProofError::Wrapper
                    );
                }
            }
            // Block evidence may exceed the wrapper limit, but must not be sent as a wrapper.
            let wrapper = DependencyWrapper {
                transactions,
                evidence: Arc::new(DependencyEvidence::aggregate(dependencies, proof).unwrap()),
            };
            assert_eq!(wrapper.encode().is_ok(), count <= MAX_LEANSIG_DEPS_PER_WRAPPER);
        }
    }

    #[test]
    fn wrapper_encoding_is_bounded_and_canonical() {
        let dependencies = vec![SignatureDependency {
            scheme: LEANSPHINCS_SCHEME,
            data_hash: B256::repeat_byte(1),
            verification_key_hash: B256::repeat_byte(2),
        }];
        let wrapper = DependencyWrapper {
            transactions: vec![Bytes::from(vec![1; 33])],
            evidence: Arc::new(
                DependencyEvidence::aggregate(dependencies, Bytes::from_static(&[1])).unwrap(),
            ),
        };
        let encoded = wrapper.encode().unwrap();
        let decoded = DependencyWrapper::decode(&encoded).unwrap();
        assert_eq!(decoded.transactions, wrapper.transactions);
        assert_eq!(decoded.evidence, wrapper.evidence);
        assert_eq!(decoded.encode().unwrap(), encoded);
        let mut trailing = encoded.to_vec();
        trailing.push(0);
        assert_eq!(DependencyWrapper::decode(&trailing).unwrap_err(), ProofError::Wrapper);
        assert_eq!(
            DependencyWrapper::decode(&vec![0; MAX_WRAPPER_BYTES + 1]).unwrap_err(),
            ProofError::Wrapper
        );
    }

    #[test]
    fn dependency_entries_are_fixed_strings_in_canonical_order() {
        let dependency = SignatureDependency {
            scheme: LEANSPHINCS_SCHEME,
            data_hash: B256::repeat_byte(1),
            verification_key_hash: B256::repeat_byte(2),
        };
        let encoded_dependency = Bytes::copy_from_slice(&dependency.encode());
        let wire = |dependencies, transactions| {
            alloy_rlp::encode(WireWrapper {
                transactions,
                mode: 1,
                content: WireContent { dependencies, witnesses: Bytes::from_static(&[1]) },
            })
        };
        let transactions = vec![Bytes::from(vec![1; 33])];
        let raw = wire(vec![encoded_dependency.clone()], transactions.clone());
        let decoded = DependencyWrapper::decode(&raw).unwrap();
        assert_eq!(decoded.evidence.dependencies(), &[dependency]);
        assert_eq!(decoded.encode().unwrap(), raw);
        for dependencies in [
            vec![],
            vec![encoded_dependency.clone(); 2],
            vec![Bytes::from(alloy_rlp::encode(dependency))],
        ] {
            assert_eq!(
                DependencyWrapper::decode(&wire(dependencies, transactions.clone())).unwrap_err(),
                ProofError::Wrapper
            );
        }
        for transactions in [vec![], vec![Bytes::new()], vec![Bytes::from(vec![1; 32])]] {
            assert_eq!(
                DependencyWrapper::decode(&wire(vec![encoded_dependency.clone()], transactions))
                    .unwrap_err(),
                ProofError::Wrapper
            );
        }
    }
}
