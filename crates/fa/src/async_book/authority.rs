use asupersync::fs::Vfs;
use fa_journal::KernelError;
use fa_time::DateDay;
use fgdb_types::VId;
use fgdb_types::context::PurposeContexts;

use super::AsyncBook;
use crate::book::{BookError, Outcome};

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
}
