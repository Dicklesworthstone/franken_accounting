use asupersync::fs::Vfs;
use fa_journal::{KernelError, Refusal};
use fa_time::DateDay;
use fgdb_types::context::PurposeContexts;
use fgdb_types::{CommitSeq, VId};

use super::AsyncBook;
use crate::book::{BookError, Outcome};

/// Canonical format prefix for [`CapabilityIssuancePlan`].
pub const CAPABILITY_ISSUANCE_PLAN_FORMAT: &[u8] = b"fa:capability-issuance-plan:v1";

/// Maximum encoded size of a [`CapabilityIssuancePlan`].
const MAX_CAPABILITY_ISSUANCE_PLAN_BYTES: usize = fa_policy::capability::MAX_TOKEN_BYTES * 2;

/// A prepared holder-bound capability issuance bound to its exact sealed
/// `proposal_digest` so independent Human approvers can approve it (plan
/// §14.2–§14.3, `sod_policy.toml#capability-issue-restate`) before publication.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CapabilityIssuancePlan {
    pub book_id: fa_model::Id128,
    pub issuer_commitment: [u8; 32],
    pub issued: fa_policy::Capability,
    pub effective_date: DateDay,
    pub idempotency_key: Vec<u8>,
    pub description: fa_model::Erasable<String>,
    pub proposal_digest: [u8; 32],
}

impl CapabilityIssuancePlan {
    /// Canonical binary encoding of this prepared issuance (no secret material).
    pub fn encode(&self) -> Result<Vec<u8>, KernelError> {
        if self.idempotency_key.is_empty()
            || self.idempotency_key.len() > fa_model::limits::MAX_IDEMPOTENCY_KEY_BYTES
        {
            return Err(KernelError::Corrupt(
                "capability issuance plan has an invalid idempotency key".into(),
            ));
        }
        let issued_bytes = self
            .issued
            .canonical_bytes()
            .map_err(|e| KernelError::Corrupt(format!("capability issuance plan: {e}")))?;
        let mut w = fa_model::Writer::new();
        w.fixed(CAPABILITY_ISSUANCE_PLAN_FORMAT)
            .fixed(&self.book_id.0)
            .fixed(&self.issuer_commitment)
            .bytes(&issued_bytes)
            .i32(self.effective_date.0)
            .bytes(&self.idempotency_key);
        self.description.encode(&mut w);
        w.fixed(&self.proposal_digest);
        let encoded = w.finish()?;
        if encoded.len() > MAX_CAPABILITY_ISSUANCE_PLAN_BYTES {
            return Err(KernelError::Corrupt(
                "capability issuance plan exceeds its registered byte bound".into(),
            ));
        }
        Ok(encoded)
    }

    /// Decode a canonical [`CapabilityIssuancePlan`].
    pub fn decode(bytes: &[u8]) -> Result<Self, KernelError> {
        let decode_err = |e: fa_model::DecodeError| {
            KernelError::Corrupt(format!("capability issuance plan: {e}"))
        };
        if bytes.len() > MAX_CAPABILITY_ISSUANCE_PLAN_BYTES {
            return Err(KernelError::Corrupt(
                "capability issuance plan exceeds its registered byte bound".into(),
            ));
        }
        let mut r = fa_model::Reader::new(bytes);
        let header: [u8; CAPABILITY_ISSUANCE_PLAN_FORMAT.len()] =
            r.fixed("header").map_err(decode_err)?;
        if header != CAPABILITY_ISSUANCE_PLAN_FORMAT {
            return Err(KernelError::Corrupt(
                "capability issuance plan format header mismatch".into(),
            ));
        }
        let book_id: [u8; 16] = r.fixed("book_id").map_err(decode_err)?;
        let issuer_commitment: [u8; 32] = r.fixed("issuer_commitment").map_err(decode_err)?;
        let issued_bytes = r
            .bytes(fa_policy::capability::MAX_TOKEN_BYTES, "issued")
            .map_err(decode_err)?;
        let issued = fa_policy::Capability::decode(issued_bytes)
            .map_err(|e| KernelError::Corrupt(format!("capability issuance plan body: {e}")))?;
        let effective_date = DateDay(r.i32("effective_date").map_err(decode_err)?);
        let idempotency_key = r
            .bytes(
                fa_model::limits::MAX_IDEMPOTENCY_KEY_BYTES,
                "idempotency_key",
            )
            .map_err(decode_err)?
            .to_vec();
        if idempotency_key.is_empty() {
            return Err(KernelError::Corrupt(
                "capability issuance plan has an empty idempotency key".into(),
            ));
        }
        let description =
            fa_model::Erasable::decode(&mut r, fa_model::limits::MAX_DESCRIPTION_BYTES)
                .map_err(decode_err)?;
        let proposal_digest: [u8; 32] = r.fixed("proposal_digest").map_err(decode_err)?;
        r.finish().map_err(decode_err)?;
        Ok(Self {
            book_id: fa_model::Id128(book_id),
            issuer_commitment,
            issued,
            effective_date,
            idempotency_key,
            description,
            proposal_digest,
        })
    }
}

impl<V: Vfs + Clone, B: Vfs + Clone> AsyncBook<V, B> {
    pub async fn approve(
        &mut self,
        cx: &PurposeContexts,
        capability: fa_journal::Capability,
        proposal_digest: [u8; 32],
    ) -> Outcome<fa_journal::Approved> {
        cx.commit().checkpoint().map_err(BookError::Context)?;
        if let Some(key) = self.principal_key.take() {
            let signed = self
                .approve_signed(cx, capability, proposal_digest, &key.0)
                .await;
            self.principal_key = Some(key);
            return signed;
        }
        Ok(fa_journal::record_approval(
            &mut self.db,
            cx,
            &self.context,
            fa_journal::ApprovalRequest {
                capability,
                approved_proposal_digest: proposal_digest,
                role: 0,
            },
        )
        .await?)
    }

    /// Prepare the exact public transcript for an approval signed by an
    /// external client. This performs current approval admission before reading
    /// the policy epoch or registered signing key and publishes nothing.
    ///
    /// The returned body is not an approval or authority. The client must
    /// compare it with its intended book, principal, capability and proposal
    /// before signing `fa_policy::principal_key::approval_message` of its
    /// digest. [`Self::approve_detached`] reconstructs that body and verifies
    /// the signature against the current registered key at publication.
    /// Payload-scoped approvals require their ordinary entry/review route;
    /// an opaque proposal digest cannot establish that scope.
    pub fn prepare_approval_signature(
        &self,
        cx: &PurposeContexts,
        capability: &fa_journal::Capability,
        proposal_digest: [u8; 32],
    ) -> Outcome<crate::book::ApprovalSigningRequest> {
        self.prepare_approval_signature_for(cx, capability, None, || Ok(proposal_digest))
    }

    /// Prepare a client's signing transcript from the complete entry. The
    /// entry supplies both the digest and the scope admitted before key lookup.
    pub fn prepare_entry_approval_signature(
        &self,
        cx: &PurposeContexts,
        capability: &fa_journal::Capability,
        proposal: &fa_model::EntryPayload,
    ) -> Outcome<crate::book::ApprovalSigningRequest> {
        self.prepare_approval_signature_for(cx, capability, Some(proposal), || {
            proposal.proposal_digest().map_err(KernelError::from)
        })
    }

    fn prepare_approval_signature_for(
        &self,
        cx: &PurposeContexts,
        capability: &fa_journal::Capability,
        proposal: Option<&fa_model::EntryPayload>,
        digest: impl FnOnce() -> Result<[u8; 32], KernelError>,
    ) -> Outcome<crate::book::ApprovalSigningRequest> {
        self.query(cx, |db, context| {
            if let Err(refusal) =
                fa_journal::policy::admit_approval(db, context, capability, proposal)?
            {
                return Ok(Err(refusal));
            }
            let proposal_digest = digest()?;
            let current = match fa_journal::principal_key::active_approval_signing_key(
                db,
                context,
                capability.holder(),
            )? {
                Ok(Some(current)) => current,
                Ok(None) => return Ok(Err(fa_journal::Refusal::new(
                    fa_journal::refusal::code::APPROVAL_SIGNATURE,
                    fa_journal::refusal::exit::SAFETY,
                    "the approving principal has no registered signing key",
                    "plan §14.5 (non-repudiation); fa-kae",
                    "register the principal's key with fa principal key add --sign-key <key file> before requesting a detached approval signature",
                ))),
                Err(refusal) => return Ok(Err(refusal)),
            };
            let epoch = fa_journal::security_policy_epoch(db)?;
            let approval = match fa_policy::Approval::by(
                capability,
                fa_policy::Op::Approve,
                context.book_id,
                proposal_digest,
                epoch,
                0,
            )
            .map_err(|error| match error {
                fa_policy::CapabilityError::Encode(error) => KernelError::Model(error.into()),
                fa_policy::CapabilityError::Decode(error) => KernelError::Model(error.into()),
                other => KernelError::Corrupt(format!("capability: {other}")),
            })? {
                Ok(approval) => approval,
                Err(denial) => return Ok(Err(fa_journal::policy::refusal(&denial))),
            };
            Ok(Ok(crate::book::ApprovalSigningRequest {
                approval,
                generation: current.key.generation,
                key_id: current.key.key_id(),
                public_key: current.key.public_key,
            }))
        })
    }

    /// Record a client's detached approval signature. No signing key or
    /// callback is retained on this handle. The native transaction repeats
    /// authority admission, reconstructs the approval from the supplied
    /// capability and proposal digest, and verifies it against the current
    /// policy epoch and registered key before its idempotency lookup.
    pub async fn approve_detached(
        &mut self,
        cx: &PurposeContexts,
        capability: fa_journal::Capability,
        proposal_digest: [u8; 32],
        signature: fa_policy::PrincipalSignature,
    ) -> Outcome<fa_journal::Approved> {
        cx.commit().checkpoint().map_err(BookError::Context)?;
        Ok(fa_journal::record_signed_approval(
            &mut self.db,
            cx,
            &self.context,
            fa_journal::ApprovalRequest {
                capability,
                approved_proposal_digest: proposal_digest,
                role: 0,
            },
            Some(fa_journal::SignedBy {
                signature,
                verifier: &crate::book::PRINCIPAL_SIGNATURES,
            }),
        )
        .await?)
    }

    /// Verify a remote reviewer's signature in the transaction admitting
    /// the full entry, current delegated authority and registered key.
    pub async fn approve_entry_detached(
        &mut self,
        cx: &PurposeContexts,
        capability: fa_journal::Capability,
        proposal: &fa_model::EntryPayload,
        signature: fa_policy::PrincipalSignature,
    ) -> Outcome<fa_journal::Approved> {
        cx.commit().checkpoint().map_err(BookError::Context)?;
        Ok(fa_journal::record_signed_approval_for(
            &mut self.db,
            cx,
            &self.context,
            capability,
            proposal,
            0,
            Some(fa_journal::SignedBy {
                signature,
                verifier: &crate::book::PRINCIPAL_SIGNATURES,
            }),
        )
        .await?)
    }

    /// Admit an exact entry approval without publishing or reading its
    /// signing key. This checks current authority and the complete payload
    /// scope; recording repeats the checks in the publication transaction.
    pub fn admit_entry_approval(
        &self,
        cx: &PurposeContexts,
        capability: &fa_journal::Capability,
        proposal: &fa_model::EntryPayload,
    ) -> Outcome<()> {
        self.query(cx, |db, context| {
            Ok(fa_journal::policy::admit_approval(
                db,
                context,
                capability,
                Some(proposal),
            )?)
        })
    }

    /// Approve the exact canonical entry payload. Issued capability
    /// caveats admit its class and, for ordinary Original/Adjusting entries,
    /// every account, period, effective date and leg amount. An opaque
    /// digest alone cannot establish those coordinates or effects.
    pub async fn approve_entry(
        &mut self,
        cx: &PurposeContexts,
        capability: fa_journal::Capability,
        proposal: &fa_model::EntryPayload,
    ) -> Outcome<fa_journal::Approved> {
        cx.commit().checkpoint().map_err(BookError::Context)?;
        if let Some(key) = self.principal_key.take() {
            let signed = self
                .approve_entry_signed(cx, capability, proposal, &key.0)
                .await;
            self.principal_key = Some(key);
            return signed;
        }
        Ok(fa_journal::record_approval_for(
            &mut self.db,
            cx,
            &self.context,
            capability,
            proposal,
            0,
        )
        .await?)
    }

    /// Sign every approval and attestation this handle records with `key`,
    /// the client's principal key (plan §14.5, fa-kae):
    /// - proposal approvals and every review approval (allocation, balance
    ///   allocation, settlement and settlement group), which all record
    ///   through [`Self::approve`];
    /// - every attestation: review, confirmation, representation, manual
    ///   assertion, RegisterEquals, exhibit marking and bank reconciliation.
    ///
    /// The key lives as long as this handle and is never journaled.
    pub fn sign_with_principal_key(&mut self, key: fa_notary::SigningKey) {
        self.principal_key = Some(crate::book::ClientKey(key));
    }

    /// Record an Appendix A scoped approval binding `proposal_digest` together
    /// with optional `effects_digest` and/or `target_coordinate` branch id.
    /// Configured principal signing applies as it does to [`Self::approve`].
    pub async fn approve_scoped(
        &mut self,
        cx: &PurposeContexts,
        capability: fa_journal::Capability,
        proposal_digest: [u8; 32],
        effects_digest: Option<[u8; 32]>,
        target_coordinate: Option<fa_model::Id128>,
    ) -> Outcome<fa_journal::Approved> {
        cx.commit().checkpoint().map_err(BookError::Context)?;
        if let Some(key) = self.principal_key.take() {
            let signed = self
                .approve_scoped_signed(
                    cx,
                    capability,
                    proposal_digest,
                    effects_digest,
                    target_coordinate,
                    &key.0,
                )
                .await;
            self.principal_key = Some(key);
            return signed;
        }
        Ok(fa_journal::record_scoped_approval(
            &mut self.db,
            cx,
            &self.context,
            fa_journal::ApprovalRequest {
                capability,
                approved_proposal_digest: proposal_digest,
                role: 0,
            },
            effects_digest,
            target_coordinate,
            None,
        )
        .await?)
    }

    /// [`Self::approve_scoped`] signed with the approver's registered key.
    #[allow(clippy::too_many_arguments)]
    pub async fn approve_scoped_signed(
        &mut self,
        cx: &PurposeContexts,
        capability: fa_journal::Capability,
        proposal_digest: [u8; 32],
        effects_digest: Option<[u8; 32]>,
        target_coordinate: Option<fa_model::Id128>,
        key: &fa_notary::SigningKey,
    ) -> Outcome<fa_journal::Approved> {
        cx.commit().checkpoint().map_err(BookError::Context)?;
        let signature = match self.approval_signature(
            cx,
            &capability,
            proposal_digest,
            None,
            effects_digest,
            target_coordinate,
            key,
        )? {
            Ok(signature) => signature,
            Err(refusal) => return Ok(Err(refusal)),
        };
        Ok(fa_journal::record_scoped_approval(
            &mut self.db,
            cx,
            &self.context,
            fa_journal::ApprovalRequest {
                capability,
                approved_proposal_digest: proposal_digest,
                role: 0,
            },
            effects_digest,
            target_coordinate,
            Some(fa_journal::SignedBy {
                signature,
                verifier: &crate::book::PRINCIPAL_SIGNATURES,
            }),
        )
        .await?)
    }

    /// [`Self::approve`] as a principal that signs with `key` (plan §14.5,
    /// fa-kae). The approval is built at the current policy epoch and its
    /// digest signed here, by the client; the kernel checks the signature
    /// against the principal's current key inside the approval's
    /// transaction. A key the principal has not registered is refused.
    pub async fn approve_signed(
        &mut self,
        cx: &PurposeContexts,
        capability: fa_journal::Capability,
        proposal_digest: [u8; 32],
        key: &fa_notary::SigningKey,
    ) -> Outcome<fa_journal::Approved> {
        cx.commit().checkpoint().map_err(BookError::Context)?;
        let signature = match self.approval_signature(
            cx,
            &capability,
            proposal_digest,
            None,
            None,
            None,
            key,
        )? {
            Ok(signature) => signature,
            Err(refusal) => return Ok(Err(refusal)),
        };
        Ok(fa_journal::record_signed_approval(
            &mut self.db,
            cx,
            &self.context,
            fa_journal::ApprovalRequest {
                capability,
                approved_proposal_digest: proposal_digest,
                role: 0,
            },
            Some(fa_journal::SignedBy {
                signature,
                verifier: &crate::book::PRINCIPAL_SIGNATURES,
            }),
        )
        .await?)
    }

    /// [`Self::approve_entry`] signed by the approver's registered key.
    /// The entry supplies both its complete approval scope and its digest;
    /// neither can be substituted independently by a caller.
    pub async fn approve_entry_signed(
        &mut self,
        cx: &PurposeContexts,
        capability: fa_journal::Capability,
        proposal: &fa_model::EntryPayload,
        key: &fa_notary::SigningKey,
    ) -> Outcome<fa_journal::Approved> {
        cx.commit().checkpoint().map_err(BookError::Context)?;
        if proposal.book_id != self.context.book_id {
            // Keep the kernel's coordinate refusal and avoid reading a key
            // or policy epoch for a proposal belonging to another book.
            return Ok(fa_journal::record_approval_for(
                &mut self.db,
                cx,
                &self.context,
                capability,
                proposal,
                0,
            )
            .await?);
        }
        let proposal_digest = proposal.proposal_digest().map_err(KernelError::from)?;
        let signature = match self.approval_signature(
            cx,
            &capability,
            proposal_digest,
            Some(proposal),
            None,
            None,
            key,
        )? {
            Ok(signature) => signature,
            Err(refusal) => return Ok(Err(refusal)),
        };
        Ok(fa_journal::record_signed_approval_for(
            &mut self.db,
            cx,
            &self.context,
            capability,
            proposal,
            0,
            Some(fa_journal::SignedBy {
                signature,
                verifier: &crate::book::PRINCIPAL_SIGNATURES,
            }),
        )
        .await?)
    }

    /// Admit the approval before reading its signing coordinates. The
    /// kernel repeats these checks in its publication transaction, so a
    /// changed key, policy epoch or authority cannot authorize a stale
    /// signature.
    #[allow(clippy::too_many_arguments)]
    fn approval_signature(
        &self,
        cx: &PurposeContexts,
        capability: &fa_journal::Capability,
        proposal_digest: [u8; 32],
        proposal: Option<&fa_model::EntryPayload>,
        effects_digest: Option<[u8; 32]>,
        target_coordinate: Option<fa_model::Id128>,
        key: &fa_notary::SigningKey,
    ) -> Outcome<fa_policy::PrincipalSignature> {
        fn capability_error(error: fa_policy::CapabilityError) -> KernelError {
            match error {
                fa_policy::CapabilityError::Encode(error) => KernelError::Model(error.into()),
                fa_policy::CapabilityError::Decode(error) => KernelError::Model(error.into()),
                other => KernelError::Corrupt(format!("capability: {other}")),
            }
        }
        let coordinates = self.query(cx, |db, context| {
            if let Err(refusal) = fa_journal::policy::admit_approval_scoped(
                db,
                context,
                capability,
                proposal,
                target_coordinate,
            )? {
                return Ok(Err(refusal));
            }
            let current = match fa_journal::principal_key::active_approval_signing_key(
                db,
                context,
                capability.holder(),
            )? {
                Ok(current) => current,
                Err(refusal) => return Ok(Err(refusal)),
            };
            Ok(Ok((
                fa_journal::security_policy_epoch(db)?,
                current.map_or(0, |generation| generation.key.generation),
            )))
        })?;
        let (epoch, generation) = match coordinates {
            Ok(coordinates) => coordinates,
            Err(refusal) => return Ok(Err(refusal)),
        };
        let mut approval = match fa_policy::Approval::by(
            capability,
            fa_policy::Op::Approve,
            self.context.book_id,
            proposal_digest,
            epoch,
            0,
        )
        .map_err(capability_error)?
        {
            Ok(approval) => approval,
            Err(denial) => return Ok(Err(fa_journal::policy::refusal(&denial))),
        };
        if let Some(effects) = effects_digest {
            approval = approval.with_effects_digest(effects);
        }
        if let Some(coord) = target_coordinate {
            approval = approval.with_target_coordinate(coord);
        }
        let digest = approval
            .digest()
            .map_err(|error| KernelError::Model(error.into()))?;
        Ok(Ok(fa_policy::PrincipalSignature {
            scheme: fa_policy::principal_key::SCHEME_ED25519,
            generation,
            key_id: fa_policy::principal_key::key_id(&key.public_key()),
            bytes: key.sign(&fa_policy::principal_key::approval_message(&digest)),
        }))
    }

    /// Register `key` as the next generation of the capability holder's
    /// signing-key chain (plan §14.5, fa-kae), endorsed by `endorse` (the
    /// current key) when the chain already has one.
    #[allow(clippy::too_many_arguments)]
    pub async fn register_principal_key(
        &mut self,
        cx: &PurposeContexts,
        capability: fa_journal::Capability,
        key: &fa_notary::SigningKey,
        endorse: Option<&fa_notary::SigningKey>,
        effective_date: DateDay,
        idempotency_key: &[u8],
        description: &str,
    ) -> Outcome<fa_journal::KeyRegistered> {
        let principal = capability.holder();
        if let Err(refusal) = self.admit_principal_key_control(cx, &capability)? {
            return Ok(Err(refusal));
        }
        let public_key = key.public_key();
        let chain = self.read_principal_key_chain(cx, principal)?;
        // A key the chain already holds is a retry of its own generation,
        // resubmitted with the endorsement it was recorded with; any other
        // key is the chain's next generation.
        let existing = chain.iter().find(|g| g.key.public_key == public_key);
        let generation = match existing {
            Some(g) => g.key.generation,
            None => u32::try_from(chain.len()).map_err(|_| {
                BookError::Kernel(fa_journal::KernelError::Corrupt(
                    "a principal key chain beyond u32".into(),
                ))
            })?,
        };
        let message = fa_policy::principal_key::registration_message(
            self.context.book_id,
            principal,
            generation,
            &public_key,
        );
        let registered = fa_policy::PrincipalKey {
            book_id: self.context.book_id,
            principal,
            generation,
            public_key,
            possession: key.sign(&message),
            endorsement: match (endorse, existing) {
                (Some(current), _) => Some(current.sign(&message)),
                (None, Some(g)) => g.key.endorsement,
                (None, None) => None,
            },
        };
        let description = self.seal_text(cx, description)?;
        Ok(fa_journal::register_principal_key(
            &mut self.db,
            cx,
            &self.context,
            fa_journal::PrincipalKeyRequest {
                capability,
                key: registered,
                effective_date,
                idempotency_key: idempotency_key.to_vec(),
                description,
                verifier: &crate::book::PRINCIPAL_SIGNATURES,
            },
        )
        .await?)
    }

    /// Sign and publish retirement of the capability holder's current key.
    /// The native writer rechecks authority and the signed generation at
    /// publication. The signing key is only borrowed for this operation.
    pub async fn retire_principal_key(
        &mut self,
        cx: &PurposeContexts,
        capability: fa_journal::Capability,
        key: &fa_notary::SigningKey,
        effective_date: DateDay,
        idempotency_key: &[u8],
        description: &str,
    ) -> Outcome<fa_journal::principal_key::KeyControlRecorded> {
        use fa_policy::principal_key::{PrincipalKeyRetirement, retirement_message};

        if let Err(refusal) = self.admit_principal_key_control(cx, &capability)? {
            return Ok(Err(refusal));
        }
        let principal = capability.holder();
        let book_id = self.context.book_id;
        // Read retained history so the same signer can recover the outcome
        // of an exact retry after the generation has already been retired.
        let chain = self.read_principal_key_chain(cx, principal)?;
        let public_key = key.public_key();
        // As in the journal's signer check, accumulate differences across
        // the full fixed-width identifier before deciding whether to sign.
        let Some(current) = chain.last().filter(|generation| {
            let mut mismatch = 0_u8;
            for (registered, supplied) in generation.key.public_key.iter().zip(&public_key) {
                mismatch |= registered ^ supplied;
            }
            mismatch == 0
        }) else {
            return Ok(Err(fa_journal::Refusal::new(
                fa_journal::refusal::code::PRINCIPAL_KEY,
                fa_journal::refusal::exit::USAGE,
                "the supplied signer does not hold the principal's latest key generation",
                "plan §14.5 (non-repudiation); fa-668r",
                "supply the principal's current signing key or repeat the exact retirement request",
            )));
        };
        let generation = current.key.generation;
        let key_id = current.key.key_id();
        let retirement = PrincipalKeyRetirement {
            book_id,
            principal,
            generation,
            key_id,
            signature: key.sign(&retirement_message(book_id, principal, generation, &key_id)),
        };
        self.retire_principal_key_detached(
            cx,
            capability,
            retirement,
            effective_date,
            idempotency_key,
            description,
        )
        .await
    }

    /// Publish a client-signed retirement without holding its signing key.
    /// The journal checks the named principal, book, generation and signature
    /// under current authority and returns the existing receipt on exact retry.
    pub async fn retire_principal_key_detached(
        &mut self,
        cx: &PurposeContexts,
        capability: fa_journal::Capability,
        retirement: fa_policy::principal_key::PrincipalKeyRetirement,
        effective_date: DateDay,
        idempotency_key: &[u8],
        description: &str,
    ) -> Outcome<fa_journal::principal_key::KeyControlRecorded> {
        if let Err(refusal) = self.admit_principal_key_control(cx, &capability)? {
            return Ok(Err(refusal));
        }
        let description = self.seal_text(cx, description)?;
        Ok(fa_journal::principal_key::retire_principal_key(
            &mut self.db,
            cx,
            &self.context,
            fa_journal::principal_key::PrincipalKeyRetirementRequest {
                capability,
                retirement,
                effective_date,
                idempotency_key: idempotency_key.to_vec(),
                description,
                verifier: &crate::book::PRINCIPAL_SIGNATURES,
            },
        )
        .await?)
    }

    fn admit_principal_key_control(
        &self,
        cx: &PurposeContexts,
        capability: &fa_journal::Capability,
    ) -> Outcome<()> {
        if let Err(denial) = self.principal_key_control_scope(capability) {
            return Ok(Err(fa_journal::policy::refusal(&denial)));
        }
        self.query(cx, |db, book| {
            Ok(fa_journal::policy::current_at(db, book, capability)?.map(|_| ()))
        })
    }

    fn principal_key_control_scope(
        &self,
        capability: &fa_journal::Capability,
    ) -> Result<(), fa_policy::Denial> {
        fa_policy::admit_class(
            capability,
            &fa_policy::Intent {
                principal: capability.holder(),
                trunk: true,
                op: fa_policy::Op::Approve,
                book: self.context.book_id,
                legs: &[],
            },
            fa_model::EntryClass::POLICY_CONTROL,
        )
    }

    /// Read `principal`'s key history under current whole-book `Read` or
    /// the principal's own current `Approve` authority for key controls.
    pub fn principal_keys(
        &self,
        cx: &PurposeContexts,
        capability: &fa_policy::Capability,
        principal: VId,
    ) -> Outcome<Vec<fa_journal::KeyGeneration>> {
        if let Err(read_refusal) = self.admit_whole_book_read(cx, capability)? {
            if principal != capability.holder()
                || self.principal_key_control_scope(capability).is_err()
            {
                return Ok(Err(read_refusal));
            }
            if let Err(refusal) = self.admit_principal_key_control(cx, capability)? {
                return Ok(Err(refusal));
            }
        }
        Ok(Ok(self.read_principal_key_chain(cx, principal)?))
    }

    fn read_principal_key_chain(
        &self,
        cx: &PurposeContexts,
        principal: VId,
    ) -> Result<Vec<fa_journal::KeyGeneration>, BookError> {
        self.query(cx, |db, context| {
            Ok(fa_journal::read_principal_keys(db, context, principal)?)
        })
    }

    pub async fn revoke_capability(
        &mut self,
        cx: &PurposeContexts,
        capability: fa_journal::Capability,
        revoked_commitment: [u8; 32],
        effective_date: DateDay,
        idempotency_key: &[u8],
        description: &str,
    ) -> Outcome<fa_journal::Revoked> {
        let description = self.seal_text(cx, description)?;
        Ok(fa_journal::revoke_capability(
            &mut self.db,
            cx,
            &self.context,
            fa_journal::RevocationRequest {
                capability,
                revoked: revoked_commitment,
                effective_date,
                idempotency_key: idempotency_key.to_vec(),
                description,
            },
        )
        .await?)
    }

    /// Prepare a holder-bound capability issuance without writing, returning the
    /// exact sealed `proposal_digest` that independent Human approvers bind
    /// before [`Self::issue_capability_approved`] commits it (plan §14.2–§14.3).
    pub fn prepare_capability_issuance(
        &mut self,
        cx: &PurposeContexts,
        capability: fa_journal::Capability,
        issued: fa_journal::Capability,
        effective_date: DateDay,
        idempotency_key: &[u8],
        description: &str,
    ) -> Outcome<CapabilityIssuancePlan> {
        if let Err(d) = fa_policy::admit_class(
            &capability,
            &fa_policy::Intent {
                principal: capability.holder(),
                trunk: true,
                op: fa_policy::Op::IssueCapability,
                book: self.context.book_id,
                legs: &[],
            },
            fa_model::EntryClass::POLICY_CONTROL,
        ) {
            return Ok(Err(fa_journal::policy::refusal(&d)));
        }
        if let Err(d) = fa_policy::admit_direct_write(&capability) {
            return Ok(Err(fa_journal::policy::refusal(&d)));
        }
        if let Err(r) = fa_journal::policy::current_at(&self.db, &self.context, &capability)? {
            return Ok(Err(r));
        }
        let issuer_commitment = capability
            .commitment()
            .map_err(|e| KernelError::Corrupt(format!("capability: {e}")))?;
        let sealed_description = self.seal_text(cx, description)?;
        let req = fa_journal::IssuanceRequest {
            capability,
            issued: issued.clone(),
            effective_date,
            idempotency_key: idempotency_key.to_vec(),
            description: sealed_description.clone(),
            approvals: Vec::new(),
        };
        let proposal_digest = match req.proposal_digest(&self.context)? {
            Ok(digest) => digest,
            Err(r) => return Ok(Err(r)),
        };
        Ok(Ok(CapabilityIssuancePlan {
            book_id: self.context.book_id,
            issuer_commitment,
            issued,
            effective_date,
            idempotency_key: idempotency_key.to_vec(),
            description: sealed_description,
            proposal_digest,
        }))
    }

    /// Issue a holder-bound capability from a prepared [`CapabilityIssuancePlan`]
    /// with independent Human `approvals` binding `plan.proposal_digest`
    /// (required by `sod_policy.toml#capability-issue-restate` when the issued
    /// capability holds `Op::Restate`).
    pub async fn issue_capability_approved(
        &mut self,
        cx: &PurposeContexts,
        capability: fa_journal::Capability,
        plan: &CapabilityIssuancePlan,
        approvals: Vec<fa_model::ApprovalRef>,
    ) -> Outcome<fa_journal::Issued> {
        if plan.book_id != self.context.book_id {
            return Ok(Err(Refusal::new(
                fa_journal::refusal::code::COORDINATE,
                fa_journal::exit::USAGE,
                "capability issuance plan belongs to another book",
                "plan §14.2 (book-bound capability issuance)",
                "prepare the capability issuance plan against this book",
            )));
        }
        let issuer_commitment = capability
            .commitment()
            .map_err(|e| KernelError::Corrupt(format!("capability: {e}")))?;
        if issuer_commitment != plan.issuer_commitment {
            return Ok(Err(Refusal::new(
                fa_journal::refusal::code::CAPABILITY,
                fa_journal::exit::SAFETY,
                "the presenting issuer capability does not match the prepared issuance plan",
                "plan §14.2 (capability issuance binds its preparing issuer)",
                "present the exact issuer capability that prepared the plan, or prepare a new plan",
            )));
        }
        let req = fa_journal::IssuanceRequest {
            capability,
            issued: plan.issued.clone(),
            effective_date: plan.effective_date,
            idempotency_key: plan.idempotency_key.clone(),
            description: plan.description.clone(),
            approvals,
        };
        match req.proposal_digest(&self.context)? {
            Ok(actual) if actual == plan.proposal_digest => {}
            Ok(_) => {
                return Ok(Err(Refusal::new(
                    fa_journal::refusal::code::STRUCTURE,
                    fa_journal::exit::USAGE,
                    "capability issuance plan proposal_digest disagrees with its sealed payload",
                    "plan §14.2–§14.3 (integrity of prepared issuance plans)",
                    "prepare a fresh capability issuance plan",
                )));
            }
            Err(r) => return Ok(Err(r)),
        }
        Ok(fa_journal::issue_capability(&mut self.db, cx, &self.context, req).await?)
    }

    /// Issue a holder-bound capability under `capability` (plan §14.2,
    /// fa-v62): one `PolicyControl` entry carrying `CapabilityEvent { Issue }`
    /// and the issued capability's canonical body.
    pub async fn issue_capability(
        &mut self,
        cx: &PurposeContexts,
        capability: fa_journal::Capability,
        issued: fa_journal::Capability,
        effective_date: DateDay,
        idempotency_key: &[u8],
        description: &str,
    ) -> Outcome<fa_journal::Issued> {
        let description = self.seal_text(cx, description)?;
        Ok(fa_journal::issue_capability(
            &mut self.db,
            cx,
            &self.context,
            fa_journal::IssuanceRequest {
                capability,
                issued,
                effective_date,
                idempotency_key: idempotency_key.to_vec(),
                description,
                approvals: Vec::new(),
            },
        )
        .await?)
    }

    /// Every capability this book issued, from the journal, with its
    /// revocation state.
    pub fn issued_capabilities(
        &self,
        cx: &PurposeContexts,
    ) -> Result<Vec<fa_journal::IssuedCapability>, BookError> {
        self.query(cx, |db, context| Ok(fa_journal::list_issued(db, context)?))
    }

    /// The capability issued at `commitment`, from the journal.
    pub fn issued_capability(
        &self,
        cx: &PurposeContexts,
        commitment: &[u8; 32],
    ) -> Result<Option<fa_journal::IssuedCapability>, BookError> {
        self.query(cx, |db, context| {
            Ok(fa_journal::read_issued(db, context, commitment)?)
        })
    }

    /// Journal a new `Principal` metadata generation (plan §4.6, §14.3,
    /// bead fa-651f), materializing its immutable `PolicyControl` entry and
    /// `label::PRINCIPAL` graph vertex atomically.
    pub async fn register_principal(
        &mut self,
        cx: &PurposeContexts,
        capability: fa_journal::Capability,
        record: fa_policy::PrincipalRecord,
        effective_date: DateDay,
        idempotency_key: &[u8],
        description: &str,
    ) -> Outcome<fa_journal::PrincipalRecorded> {
        let description = self.seal_text(cx, description)?;
        Ok(fa_journal::register_principal(
            &mut self.db,
            cx,
            &self.context,
            fa_journal::PrincipalRegistrationRequest {
                capability,
                record,
                effective_date,
                idempotency_key: idempotency_key.to_vec(),
                description,
            },
        )
        .await?)
    }

    /// The latest journaled `Principal` metadata generation for `principal` at
    /// the current frontier.
    pub fn current_principal(
        &self,
        cx: &PurposeContexts,
        principal: VId,
    ) -> Result<Option<fa_journal::RegisteredPrincipal>, BookError> {
        self.query(cx, |db, context| {
            Ok(fa_journal::current_principal(db, context, principal)?)
        })
    }

    /// The latest journaled `Principal` metadata generation for `principal` as
    /// of `at`.
    pub fn principal_at(
        &self,
        cx: &PurposeContexts,
        principal: VId,
        at: CommitSeq,
    ) -> Result<Option<fa_journal::RegisteredPrincipal>, BookError> {
        self.query(cx, |db, context| {
            Ok(fa_journal::current_principal_at(
                db, context, principal, at,
            )?)
        })
    }

    /// Doctrine-8 capability-admitted read of `principal`'s latest journaled
    /// metadata generation at the current frontier.
    pub fn current_principal_for(
        &self,
        cx: &PurposeContexts,
        capability: &fa_policy::Capability,
        principal: VId,
    ) -> Outcome<Option<fa_journal::RegisteredPrincipal>> {
        let reach = fa_policy::Reach::whole_book(true);
        if let Err(denial) =
            fa_policy::admit_read(capability, capability.holder(), self.context.book_id)
                .and_then(|()| fa_policy::reach(capability, &reach, None))
        {
            return Ok(Err(fa_journal::policy::refusal(&denial)));
        }
        self.query(cx, |db, context| {
            if let Err(refusal) = fa_journal::policy::current_at(db, context, capability)? {
                return Ok(Err(refusal));
            }
            Ok(Ok(fa_journal::current_principal(db, context, principal)?))
        })
    }

    /// Doctrine-8 capability-admitted read of `principal`'s journaled metadata
    /// generation as of recorded sequence `at`.
    pub fn principal_at_for(
        &self,
        cx: &PurposeContexts,
        capability: &fa_policy::Capability,
        principal: VId,
        at: CommitSeq,
    ) -> Outcome<Option<fa_journal::RegisteredPrincipal>> {
        let mut reach = fa_policy::Reach::whole_book(true);
        reach.observes = fa_policy::Observes::At(at);
        if let Err(denial) =
            fa_policy::admit_read(capability, capability.holder(), self.context.book_id)
                .and_then(|()| fa_policy::reach(capability, &reach, None))
        {
            return Ok(Err(fa_journal::policy::refusal(&denial)));
        }
        self.query(cx, |db, context| {
            let head = match fa_journal::policy::current_at(db, context, capability)? {
                Ok(current) => current.at(),
                Err(refusal) => return Ok(Err(refusal)),
            };
            if at > head {
                return Ok(Err(Refusal::new(
                    fa_journal::refusal::code::COORDINATE,
                    fa_journal::exit::REFUSAL,
                    format!(
                        "recorded sequence {} is beyond the book's current head {}",
                        at.0, head.0
                    ),
                    "plan §7.1 (known-at cannot exceed the book's committed frontier)",
                    format!("select --as-known-at <= {}", head.0),
                )));
            }
            Ok(Ok(fa_journal::current_principal_at(
                db, context, principal, at,
            )?))
        })
    }

    /// Build the canonical `PolicyControl` proposal to activate or rotate a
    /// book-level [`fa_journal::WitnessPolicyRecord`] (`fa-qtfd`). Two
    /// independent Human approvers bind its `proposal_digest()` before
    /// [`Self::activate_witness_policy`] commits it.
    pub fn prepare_witness_policy(
        &self,
        preparer: VId,
        record: &fa_journal::WitnessPolicyRecord,
        effective_date: fa_time::DateDay,
        idempotency_key: &[u8],
        description: fa_model::Erasable<String>,
    ) -> Result<fa_model::EntryPayload, BookError> {
        Ok(fa_journal::witness_policy_proposal(
            &self.context,
            preparer,
            record,
            effective_date,
            idempotency_key,
            description,
        )?)
    }

    /// Activate or rotate the book's journaled `WitnessPolicy` under dual Human
    /// control (`policy-activate` SoD), validating every Ed25519 trust anchor
    /// key and rejecting publisher-key reuse before commit (`fa-qtfd`).
    #[allow(clippy::too_many_arguments)]
    pub async fn activate_witness_policy(
        &mut self,
        cx: &PurposeContexts,
        capability: fa_journal::Capability,
        record: fa_journal::WitnessPolicyRecord,
        proposal: fa_model::EntryPayload,
        approvals: Vec<fa_model::ApprovalRef>,
    ) -> Outcome<fa_journal::WitnessPolicyActivated> {
        cx.commit().checkpoint().map_err(BookError::Context)?;
        let publisher_public_key = self.checkpoint_public_key();
        let req = fa_journal::WitnessPolicyActivationRequest {
            record,
            proposal,
            capability,
            approvals,
            publisher_public_key,
        };
        Ok(
            fa_journal::activate_witness_policy(&mut self.db, cx, &self.context, req, |pk| {
                fa_notary::sign::ed25519::check_public_key(pk).map_err(|e| e.to_string())
            })
            .await?,
        )
    }

    /// Doctrine-8 capability-admitted read of the active `WitnessPolicy` at the
    /// current frontier (`None` before first activation).
    pub fn current_witness_policy_for(
        &self,
        cx: &PurposeContexts,
        capability: &fa_policy::Capability,
    ) -> Outcome<Option<fa_journal::ActiveWitnessPolicy>> {
        let reach = fa_policy::Reach::whole_book(true);
        if let Err(denial) =
            fa_policy::admit_read(capability, capability.holder(), self.context.book_id)
                .and_then(|()| fa_policy::reach(capability, &reach, None))
        {
            return Ok(Err(fa_journal::policy::refusal(&denial)));
        }
        self.query(cx, |db, context| {
            if let Err(refusal) = fa_journal::policy::current_at(db, context, capability)? {
                return Ok(Err(refusal));
            }
            Ok(Ok(fa_journal::witness_policy(db, context)?))
        })
    }

    /// Doctrine-8 capability-admitted read of the active `WitnessPolicy` as
    /// known at recorded sequence `at`.
    pub fn witness_policy_at_for(
        &self,
        cx: &PurposeContexts,
        capability: &fa_policy::Capability,
        at: CommitSeq,
    ) -> Outcome<Option<fa_journal::ActiveWitnessPolicy>> {
        let mut reach = fa_policy::Reach::whole_book(true);
        reach.observes = fa_policy::Observes::At(at);
        if let Err(denial) =
            fa_policy::admit_read(capability, capability.holder(), self.context.book_id)
                .and_then(|()| fa_policy::reach(capability, &reach, None))
        {
            return Ok(Err(fa_journal::policy::refusal(&denial)));
        }
        self.query(cx, |db, context| {
            let head = match fa_journal::policy::current_at(db, context, capability)? {
                Ok(current) => current.at(),
                Err(refusal) => return Ok(Err(refusal)),
            };
            if at > head {
                return Ok(Err(Refusal::new(
                    fa_journal::refusal::code::COORDINATE,
                    fa_journal::exit::REFUSAL,
                    format!(
                        "recorded sequence {} is beyond the book's current head {}",
                        at.0, head.0
                    ),
                    "plan §7.1 (known-at cannot exceed the book's committed frontier)",
                    format!("select --as-known-at <= {}", head.0),
                )));
            }
            Ok(Ok(fa_journal::witness_policy_at(db, context, at)?))
        })
    }

    /// Doctrine-8 capability-admitted read of the complete `WitnessPolicy`
    /// generation chain as known at recorded sequence `at`.
    pub fn witness_policy_history_at_for(
        &self,
        cx: &PurposeContexts,
        capability: &fa_policy::Capability,
        at: CommitSeq,
    ) -> Outcome<Vec<fa_journal::ActiveWitnessPolicy>> {
        let mut reach = fa_policy::Reach::whole_book(true);
        reach.observes = fa_policy::Observes::At(at);
        if let Err(denial) =
            fa_policy::admit_read(capability, capability.holder(), self.context.book_id)
                .and_then(|()| fa_policy::reach(capability, &reach, None))
        {
            return Ok(Err(fa_journal::policy::refusal(&denial)));
        }
        self.query(cx, |db, context| {
            let head = match fa_journal::policy::current_at(db, context, capability)? {
                Ok(current) => current.at(),
                Err(refusal) => return Ok(Err(refusal)),
            };
            if at > head {
                return Ok(Err(Refusal::new(
                    fa_journal::refusal::code::COORDINATE,
                    fa_journal::exit::REFUSAL,
                    format!(
                        "recorded sequence {} is beyond the book's current head {}",
                        at.0, head.0
                    ),
                    "plan §7.1 (known-at cannot exceed the book's committed frontier)",
                    format!("select --as-known-at <= {}", head.0),
                )));
            }
            Ok(Ok(fa_journal::witness_policy_chain_at(db, context, at)?))
        })
    }
}
