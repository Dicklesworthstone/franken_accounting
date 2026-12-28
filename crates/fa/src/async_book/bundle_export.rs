use std::collections::{BTreeMap, BTreeSet};

use asupersync::fs::Vfs;
use fa_journal::KernelError;
use fgdb_types::context::PurposeContexts;
use fgdb_types::{CommitSeq, VId};

use super::{AsyncBook, bundle_basis_at};
use crate::book::{BookError, BundleExtras, Outcome, ProducedBundle};

impl<V: Vfs + Clone, B: Vfs + Clone> AsyncBook<V, B> {
    /// What lets an outsider recompute a scenario's values in another
    /// currency (fa-9wvf): the trunk certificate's own registry closure, which
    /// states each unit's scale, and the book's version-2 parameters as they
    /// stood at the certificate's known-at. Stock digests bind those exact
    /// bytes elsewhere, so a legacy BookSpec is refused, never re-encoded.
    pub(crate) fn scenario_valuation_closure(
        &self,
        cx: &PurposeContexts,
        trunk: &crate::ReportCertificate,
    ) -> Outcome<crate::scenario::portable::ValuationClosure> {
        cx.query().checkpoint().map_err(BookError::Context)?;
        let registries = match crate::certificate::offline_report_registries_at(
            &self.db,
            &cx.query(),
            &self.context,
            trunk,
        )? {
            Ok(registries) => registries,
            Err(refusal) => return Ok(Err(refusal)),
        };
        let book_spec = self.query(cx, |db, _| {
            let row = db
                .vertex_at(fa_journal::rows::book_root(), trunk.known_at)
                .map_err(KernelError::from)?
                .filter(|row| row.labels.contains(&fa_model::symbols::label::BOOK))
                .ok_or_else(|| {
                    KernelError::Corrupt("scenario trunk has no historical Book root".into())
                })?;
            Ok(fa_journal::rows::bytes(
                &row,
                fa_model::symbols::property::FA_PAYLOAD,
                "scenario BookSpec",
            )?)
        })?;
        if !book_spec.starts_with(&2u16.to_le_bytes())
            || book_spec.len() > fa_notary::report::MAX_FUNCTIONAL_BOOK_BYTES
        {
            return Ok(Err(fa_journal::Refusal::new(
                fa_notary::code::SCOPE_UNSUPPORTED,
                fa_journal::exit::REFUSAL,
                "a scenario with foreign money needs the book's canonical version-2 parameters",
                "plan §13.3 (preserve the original historical source bytes)",
                "replay the scenario locally with `fa replay C:<certificate>`; do not rewrite the book's genesis metadata",
            )));
        }
        Ok(Ok((registries, book_spec)))
    }

    pub(crate) fn scenario_dimension_history_at(
        &self,
        cx: &PurposeContexts,
        fork_at: CommitSeq,
        selected_plans: &[fa_journal::PlannedIntent],
    ) -> Outcome<fa_notary::scenario::ScenarioDimensionHistory> {
        cx.query().checkpoint().map_err(BookError::Context)?;
        self.query(cx, |db, book| {
            let book_id = book.book_id;
            let mut entries = Vec::new();
            for row in
                fa_journal::op_witness::vertices_at(db, fork_at).map_err(KernelError::from)?
            {
                if !row.labels.contains(&fa_model::symbols::label::ENTRY) {
                    continue;
                }
                let entry = fa_journal::entry_storage::decode_at(db, &row, fork_at)?;
                if entry.proposal.book_id != book_id
                    || entry.proposal.branch_id != fa_model::Id128::TRUNK
                {
                    continue;
                }
                entries.push((row.created_at, row.vid, entry));
            }
            entries.sort_by_key(|(created_at, vid, _)| (*created_at, *vid));

            let mut values_by_key: BTreeMap<
                (u32, String),
                fa_notary::scenario::ScenarioDimensionValue,
            > = BTreeMap::new();
            let mut value_vid_to_key: BTreeMap<VId, (u32, String)> = BTreeMap::new();
            let mut requirements: BTreeSet<(VId, u32)> = BTreeSet::new();
            let mut constraints = BTreeMap::new();
            let mut parties: BTreeMap<String, fa_notary::scenario::ScenarioPartyDefinition> =
                BTreeMap::new();
            let mut party_by_value_vid: BTreeMap<VId, String> = BTreeMap::new();
            let mut subledger_controls: BTreeSet<VId> = BTreeSet::new();

            for (_, _, entry) in &entries {
                let Some(fa_model::ControlPayload::SchemaChange {
                    kind,
                    canonical_bytes,
                }) = &entry.proposal.control
                else {
                    continue;
                };
                match *kind {
                    fa_model::rea::SCHEMA_CHANGE_CREATE_PARTY => {
                        let spec = fa_model::rea::PartySpec::decode(canonical_bytes)
                            .map_err(|error| KernelError::Model(error.into()))?;
                        let party_vid = fa_model::party_vid(book_id, &spec.code);
                        let value_vid = fa_model::party_value_vid(book_id, &spec.code);
                        party_by_value_vid.insert(value_vid, spec.code.clone());
                        parties.insert(
                            spec.code.clone(),
                            fa_notary::scenario::ScenarioPartyDefinition {
                                code: spec.code,
                                party_vid,
                                value_vid,
                            },
                        );
                    }
                    fa_journal::subledger::SCHEMA_CHANGE_NATIVE_SUBLEDGER => {
                        let spec =
                            fa_journal::subledger::NativeSubledgerSpec::decode(canonical_bytes)?;
                        subledger_controls.insert(spec.control_account);
                    }
                    fa_journal::dimension::SCHEMA_CHANGE_DIMENSION_VALUE => {
                        let spec =
                            fa_journal::dimension::DimensionValueSpec::decode(canonical_bytes)?;
                        let kind = fa_model::dimension_kind(&spec.dimension).ok_or_else(|| {
                            KernelError::Corrupt(format!(
                                "dimension control names unregistered kind `{}`",
                                spec.dimension
                            ))
                        })?;
                        let value_vid =
                            fa_model::dimension_value_vid(book_id, kind.code, &spec.code);
                        let key = (kind.id, spec.code.clone());
                        value_vid_to_key.insert(value_vid, key.clone());
                        values_by_key.insert(
                            key,
                            fa_notary::scenario::ScenarioDimensionValue {
                                dimension_id: kind.id,
                                dimension: spec.dimension,
                                code: spec.code,
                                name: spec.name,
                                value_vid,
                                parent: spec.parent,
                                valid_from: spec.valid_from.map(|day| day.0),
                                valid_to: spec.valid_to.map(|day| day.0),
                            },
                        );
                    }
                    fa_journal::dimension::SCHEMA_CHANGE_DIMENSION_CLOSE => {
                        let spec =
                            fa_journal::dimension::DimensionCloseSpec::decode(canonical_bytes)?;
                        let kind = fa_model::dimension_kind(&spec.dimension).ok_or_else(|| {
                            KernelError::Corrupt(format!(
                                "dimension close names unregistered kind `{}`",
                                spec.dimension
                            ))
                        })?;
                        let value = values_by_key
                            .get_mut(&(kind.id, spec.code))
                            .ok_or_else(|| {
                                KernelError::Corrupt(
                                    "dimension close names an undeclared value".into(),
                                )
                            })?;
                        value.valid_to = Some(spec.closed_on.0);
                    }
                    fa_journal::dimension::SCHEMA_CHANGE_DIMENSION_REQUIREMENT => {
                        let spec = fa_journal::dimension::DimensionRequirementSpec::decode(
                            canonical_bytes,
                        )?;
                        let dim_id = fa_model::dimension_kind(&spec.dimension)
                            .map(|kind| kind.id)
                            .or_else(|| {
                                (spec.dimension == fa_model::PARTY_DIMENSION_CODE)
                                    .then_some(fa_model::PARTY_DIMENSION)
                            })
                            .ok_or_else(|| {
                                KernelError::Corrupt(format!(
                                    "dimension requirement names unregistered kind `{}`",
                                    spec.dimension
                                ))
                            })?;
                        if spec.required {
                            requirements.insert((spec.account, dim_id));
                        } else {
                            requirements.remove(&(spec.account, dim_id));
                        }
                    }
                    fa_journal::dimension::SCHEMA_CHANGE_DIMENSION_CONSTRAINT => {
                        let spec = fa_journal::dimension::DimensionConstraintSpec::decode(
                            canonical_bytes,
                        )?;
                        let kind = fa_model::dimension_kind(&spec.dimension).ok_or_else(|| {
                            KernelError::Corrupt(format!(
                                "dimension constraint names unregistered kind `{}`",
                                spec.dimension
                            ))
                        })?;
                        if spec.allowed.is_none() && spec.forbidden.is_empty() {
                            constraints.remove(&(spec.account, kind.id));
                        } else {
                            constraints.insert(
                                (spec.account, kind.id),
                                fa_notary::scenario::ScenarioDimensionConstraint {
                                    account: spec.account,
                                    dimension_id: kind.id,
                                    allowed: spec.allowed,
                                    forbidden: spec.forbidden,
                                },
                            );
                        }
                    }
                    _ => {}
                }
            }

            let mut prefix_associations = Vec::new();
            for (created_at, _, entry) in &entries {
                if entry.proposal.legs.is_empty() {
                    continue;
                }
                for (ordinal, leg) in entry.proposal.legs.iter().enumerate() {
                    if leg.dimension_set.is_empty() {
                        continue;
                    }
                    let Ok(leg_ordinal) = u16::try_from(ordinal) else {
                        return Ok(Err(crate::scenario::portable::refused(
                            "prefix leg ordinal exceeds u16 bound",
                        )));
                    };
                    for &(dim_id, value_vid) in &leg.dimension_set {
                        if dim_id == fa_model::LEGAL_ENTITY_DIMENSION {
                            return Ok(Err(crate::scenario::portable::refused(
                                "legal-entity dimensions rely on genesis BookSpec, outside native-original-additive-dimensioned:v1",
                            )));
                        } else if fa_model::dimension_kind_of(dim_id).is_some() {
                            if !value_vid_to_key
                                .get(&value_vid)
                                .is_some_and(|(id, _)| *id == dim_id)
                            {
                                return Ok(Err(crate::scenario::portable::refused(
                                    "prefix leg names a dimension value absent at the fork",
                                )));
                            }
                        } else if dim_id == fa_model::PARTY_DIMENSION {
                            if !party_by_value_vid.contains_key(&value_vid) {
                                return Ok(Err(crate::scenario::portable::refused(
                                    "prefix leg names a party absent at the fork",
                                )));
                            }
                        } else {
                            return Ok(Err(crate::scenario::portable::refused(
                                "prefix leg names an unsupported dimension identifier",
                            )));
                        }
                    }
                    prefix_associations.push(
                        fa_notary::scenario::ScenarioPrefixDimensionAssociation {
                            commit_seq: created_at.0,
                            entry_digest: entry.entry_digest,
                            leg_ordinal,
                            dimensions: leg.dimension_set.clone(),
                        },
                    );
                }
            }
            prefix_associations.sort_by(|a, b| {
                (a.commit_seq, a.entry_digest, a.leg_ordinal).cmp(&(
                    b.commit_seq,
                    b.entry_digest,
                    b.leg_ordinal,
                ))
            });

            let mut plan_associations = Vec::new();
            for planned in selected_plans {
                let proposal = planned.intent.proposal();
                let day = proposal.effective_date.0;
                for (ordinal, leg) in proposal.legs.iter().enumerate() {
                    let Ok(leg_ordinal) = u16::try_from(ordinal) else {
                        return Ok(Err(crate::scenario::portable::refused(
                            "planned leg ordinal exceeds u16 bound",
                        )));
                    };
                    for &(dim_id, value_vid) in &leg.dimension_set {
                        if dim_id == fa_model::LEGAL_ENTITY_DIMENSION {
                            return Ok(Err(crate::scenario::portable::refused(
                                "legal-entity dimensions rely on genesis BookSpec, outside native-original-additive-dimensioned:v1",
                            )));
                        } else if fa_model::dimension_kind_of(dim_id).is_some() {
                            let Some(key) = value_vid_to_key
                                .get(&value_vid)
                                .filter(|(id, _)| *id == dim_id)
                            else {
                                return Ok(Err(crate::scenario::portable::refused(
                                    "selected Plan leg names a dimension value absent at the fork",
                                )));
                            };
                            let declared = &values_by_key[key];
                            if declared.valid_from.is_some_and(|from| day < from)
                                || declared.valid_to.is_some_and(|to| day >= to)
                            {
                                return Ok(Err(crate::scenario::portable::refused(
                                    "selected Plan leg names a dimension value outside its effective window at the fork",
                                )));
                            }
                            if let Some(constraint) = constraints.get(&(leg.account_ref, dim_id))
                            {
                                let permitted = constraint
                                    .allowed
                                    .as_ref()
                                    .is_none_or(|list| list.binary_search(&declared.code).is_ok())
                                    && constraint.forbidden.binary_search(&declared.code).is_err();
                                if !permitted {
                                    return Ok(Err(crate::scenario::portable::refused(
                                        "selected Plan leg violates an account dimension constraint at the fork",
                                    )));
                                }
                            }
                        } else if dim_id == fa_model::PARTY_DIMENSION {
                            if !party_by_value_vid.contains_key(&value_vid) {
                                return Ok(Err(crate::scenario::portable::refused(
                                    "selected Plan leg names a party absent at the fork",
                                )));
                            }
                        } else {
                            return Ok(Err(crate::scenario::portable::refused(
                                "selected Plan leg names an unsupported dimension identifier",
                            )));
                        }
                    }
                    for &(req_account, req_dim) in &requirements {
                        if req_account == leg.account_ref
                            && !leg.dimension_set.iter().any(|(id, _)| *id == req_dim)
                        {
                            return Ok(Err(crate::scenario::portable::refused(
                                "selected Plan leg omits a dimension required on its account at the fork",
                            )));
                        }
                    }
                    if subledger_controls.contains(&leg.account_ref)
                        && !leg
                            .dimension_set
                            .iter()
                            .any(|(id, _)| *id == fa_model::PARTY_DIMENSION)
                    {
                        return Ok(Err(crate::scenario::portable::refused(
                            "selected Plan leg on a native subledger control omits its party dimension at the fork",
                        )));
                    }
                    if !leg.dimension_set.is_empty() {
                        plan_associations.push(
                            fa_notary::scenario::ScenarioPlanDimensionAssociation {
                                plan_record: planned.record,
                                leg_ordinal,
                                dimensions: leg.dimension_set.clone(),
                            },
                        );
                    }
                }
            }

            Ok(Ok(fa_notary::scenario::ScenarioDimensionHistory {
                book_id,
                fork_at: fork_at.0,
                values: values_by_key.into_values().collect(),
                requirements: requirements.into_iter().collect(),
                constraints: constraints.into_values().collect(),
                parties: parties.into_values().collect(),
                subledger_controls: subledger_controls.into_iter().collect(),
                prefix_associations,
                plan_associations,
            }))
        })
    }

    pub(crate) fn finish_scenario_math_bundle(
        &self,
        cx: &PurposeContexts,
        principal: VId,
        capability: &fa_policy::Capability,
        prepared: crate::scenario::portable::PreparedScenarioMath,
    ) -> Outcome<ProducedBundle> {
        cx.query().checkpoint().map_err(BookError::Context)?;
        if let Err(denial) = fa_policy::admit_read(capability, principal, self.context.book_id)
            .and_then(|()| {
                fa_policy::require(
                    capability,
                    fa_policy::Op::Produce,
                    "producing conditional scenario mathematics",
                )
            })
            .and_then(|()| fa_policy::reach(capability, &fa_policy::Reach::whole_book(true), None))
        {
            return Ok(Err(fa_journal::policy::refusal(&denial)));
        }
        let at = match self.query(cx, |db, book| {
            Ok(fa_journal::policy::current_at(db, book, capability)?.map(|current| current.at()))
        })? {
            Ok(at) => at,
            Err(refusal) => return Ok(Err(refusal)),
        };
        let commitment = capability
            .commitment()
            .map_err(|error| KernelError::Corrupt(format!("capability commitment: {error}")))?;
        Ok(Ok(prepared.sign(
            principal,
            at,
            commitment,
            &self.signer,
        )?))
    }

    pub(crate) fn scenario_package_basis(
        &self,
        cx: &PurposeContexts,
        principal: VId,
        capability: &fa_policy::Capability,
        state: Option<fa_model::Oid>,
    ) -> Outcome<Option<(fa_notary::Journal, fa_notary::StoredCheckpoint)>> {
        cx.query().checkpoint().map_err(BookError::Context)?;
        let reach = fa_policy::Reach::whole_book(true);
        if let Err(denial) = fa_policy::admit_read(capability, principal, self.context.book_id)
            .and_then(|()| {
                fa_policy::require(
                    capability,
                    fa_policy::Op::Produce,
                    "producing a privilege-safe scenario package",
                )
            })
            .and_then(|()| fa_policy::reach(capability, &reach, None))
        {
            return Ok(Err(fa_journal::policy::refusal(&denial)));
        }
        let at = self.head(cx)?;
        if let Err(denial) = fa_policy::current(capability, at) {
            return Ok(Err(fa_journal::policy::refusal(&denial)));
        }
        if let Err(refusal) = self.query(cx, |db, book| {
            Ok(fa_journal::policy::capability_admitted(
                db, book, capability,
            )?)
        })? {
            return Ok(Err(refusal));
        }
        let pin = capability.known_at_pin();
        let basis = self.query(cx, |db, book| {
            Ok(bundle_basis_at(db, cx, book, &self.signer, state, pin)?)
        })?;
        match basis {
            None => Ok(Ok(None)),
            Some(Err(refusal)) => Ok(Err(refusal)),
            Some(Ok(pair)) => Ok(Ok(Some(pair))),
        }
    }

    pub(crate) fn finish_scenario_package(
        &self,
        cx: &PurposeContexts,
        principal: VId,
        capability: &fa_policy::Capability,
        prepared: crate::scenario::package::PreparedScenarioPackage,
    ) -> Outcome<ProducedBundle> {
        cx.query().checkpoint().map_err(BookError::Context)?;
        if let Err(denial) = fa_policy::admit_read(capability, principal, self.context.book_id)
            .and_then(|()| {
                fa_policy::require(
                    capability,
                    fa_policy::Op::Produce,
                    "producing a privilege-safe scenario package",
                )
            })
            .and_then(|()| fa_policy::reach(capability, &fa_policy::Reach::whole_book(true), None))
        {
            return Ok(Err(fa_journal::policy::refusal(&denial)));
        }
        let at = match self.query(cx, |db, book| {
            Ok(fa_journal::policy::current_at(db, book, capability)?.map(|current| current.at()))
        })? {
            Ok(at) => at,
            Err(refusal) => return Ok(Err(refusal)),
        };
        let commitment = capability
            .commitment()
            .map_err(|error| KernelError::Corrupt(format!("capability commitment: {error}")))?;
        Ok(Ok(prepared.sign(
            principal,
            at,
            commitment,
            &self.signer,
        )?))
    }

    /// Produce an evidence bundle against the journaled state `state`
    /// (default: the latest) and its detached production receipt
    /// ([`crate::Book::produce_bundle`] states the contract). `produce`
    /// admission, currency and revocation are checked before the journal is
    /// read; each cited document is read as `capability` may see it,
    /// decided before any read of its bytes.
    pub async fn produce_bundle(
        &mut self,
        cx: &PurposeContexts,
        principal: VId,
        capability: &fa_policy::Capability,
        state: Option<fa_model::Oid>,
        request: &fa_notary::BundleRequest,
    ) -> Outcome<Option<ProducedBundle>> {
        self.produce_bundle_with(
            cx,
            principal,
            capability,
            state,
            request,
            BundleExtras::default(),
        )
        .await
    }

    /// [`AsyncBook::produce_bundle`] with the `extras` its recipient gets
    /// only when asked.
    pub async fn produce_bundle_with(
        &mut self,
        cx: &PurposeContexts,
        principal: VId,
        capability: &fa_policy::Capability,
        state: Option<fa_model::Oid>,
        request: &fa_notary::BundleRequest,
        extras: BundleExtras,
    ) -> Outcome<Option<ProducedBundle>> {
        cx.query().checkpoint().map_err(BookError::Context)?;
        // Admission judges the operation's actual reads, not just its
        // output scope (doctrine 8). Even an account interval or an older
        // state verifies the complete checkpointed journal and checkpoint
        // against HEAD; cited-document reads also inspect current metadata.
        // Until those paths can be bounded, every scope caveat must be
        // judged against whole-book HEAD before any storage observation.
        let reach = fa_policy::Reach::whole_book(true);
        // A production writes nothing, so it is admitted as a read: an
        // Agent-profile capability holding `produce` may produce.
        if let Err(denial) = fa_policy::admit_read(capability, principal, self.context.book_id)
            .and_then(|()| {
                fa_policy::require(
                    capability,
                    fa_policy::Op::Produce,
                    "producing a proof bundle",
                )
            })
            .and_then(|()| fa_policy::reach(capability, &reach, None))
        {
            return Ok(Err(fa_journal::policy::refusal(&denial)));
        }
        if let Some(Err(refusal)) = extras.certification.as_ref().map(|wanted| wanted.admit()) {
            return Ok(Err(refusal));
        }
        // A bundle discloses its scope's entries (every leaf of a Prefix
        // scope), so producing one also needs whole-book read authority, as
        // a proof export does: `produce` alone never discloses the journal.
        let at = self.head(cx)?;
        if let Err(denial) = fa_policy::current(capability, at) {
            return Ok(Err(fa_journal::policy::refusal(&denial)));
        }
        // Not revoked (fa-bcd), before the journal is read.
        if let Err(refusal) = self.query(cx, |db, book| {
            Ok(fa_journal::policy::capability_admitted(
                db, book, capability,
            )?)
        })? {
            return Ok(Err(refusal));
        }
        let commitment = capability
            .commitment()
            .map_err(|e| KernelError::Corrupt(format!("capability commitment: {e}")))?;
        let pin = capability.known_at_pin();
        let basis = self.query(cx, |db, book| {
            Ok(bundle_basis_at(db, cx, book, &self.signer, state, pin)?)
        })?;
        let (journal, checkpoint) = match basis {
            None => return Ok(Ok(None)),
            Some(Err(refusal)) => return Ok(Err(refusal)),
            Some(Ok(basis)) => basis,
        };
        let cited = match fa_notary::bundle::cited_documents(&journal, request)? {
            Ok(cited) => cited,
            Err(refusal) => return Ok(Err(refusal)),
        };
        let cited_order = cited.clone();
        let mut documents = BTreeMap::new();
        let inline_documents = request.inline_documents;
        let query = cx.query();
        for oid in cited {
            query.checkpoint().map_err(BookError::Context)?;
            let read = query
                .with_restriction_async(fa_journal::read_document_for_with(
                    &mut self.db,
                    cx,
                    &self.context,
                    capability,
                    &reach,
                    &self.blobs,
                    oid,
                    |record| {
                        if inline_documents
                            && record.size > fa_notary::MAX_INLINE_DOCUMENT_BYTES as u64
                        {
                            return Err(fa_notary::bundle::inline_document_limit(
                                &oid,
                                record.size,
                            ));
                        }
                        Ok(())
                    },
                ))
                .await?;
            match read {
                Ok(read) => {
                    documents.insert(oid, read);
                }
                Err(refusal) => return Ok(Err(refusal)),
            }
        }
        // A balance over migration-run entries is proved in v2, which needs
        // each run's immutable body (fa-e00).
        let run_bodies = match self.query(cx, |db, _book| {
            Ok(fa_notary::migration_balance::bundle_run_bodies(
                db, &journal, request,
            )?)
        })? {
            Ok(bodies) => bodies,
            Err(refusal) => return Ok(Err(refusal)),
        };
        // The approvals the in-scope entries cite ride the bundle (format
        // 1.1, fa-kae): whole-book read, admitted above, covers them.
        let cited_approvals = match fa_notary::bundle::cited_approvals(&journal, request)? {
            Ok(cited) => cited,
            Err(refusal) => return Ok(Err(refusal)),
        };
        let approvals = self.query(cx, |db, _book| {
            Ok(fa_journal::policy::approval_records(db, &cited_approvals)?)
        })?;
        let closures = if extras.closures {
            let entry_vids = match fa_notary::bundle::in_scope_entry_vids(&journal, request)? {
                Ok(vids) => vids,
                Err(refusal) => return Ok(Err(refusal)),
            };
            let through_seq = checkpoint.checkpoint.body.statement.through_seq;
            let map = self.query(cx, |db, book| {
                let mut out = BTreeMap::new();
                for vid in &entry_vids {
                    let closure =
                        fa_journal::evidence::provenance_closure_at(db, book, *vid, through_seq)?
                            .ok_or_else(|| {
                                KernelError::Corrupt(format!(
                                    "entry {:032x} in checkpoint prefix through {} has no provenance closure",
                                    vid.0, through_seq.0
                                ))
                            })?;
                    out.insert(*vid, closure);
                }
                Ok(out)
            })?;
            Some(map)
        } else {
            None
        };
        // What intake kept of each cited document's grade: a connector's
        // signed attestation, or a document signer's signature. With it the
        // recipient checks the `Connector` or `ThirdPartySigned` grade
        // offline. Both name parties (a connector's also an account) outside
        // the bundle's scope, and so does the witness policy they are checked
        // against, so a bundle made without them only counts what it left out.
        // A document graded `ThirdPartySigned` before the book kept the
        // signature has none to carry; it is counted, never passed over.
        let signed_grade = fa_registry::evidence_policy::EvidencePolicy::embedded()
            .map_err(|e| KernelError::Corrupt(e.to_string()))?
            .grade_by_name("ThirdPartySigned")
            .map(|grade| grade.tag);
        let (mut connector_proofs, mut signer_proofs, signer_proofs_unretained) =
            self.query(cx, |db, book| {
                let mut connectors = BTreeMap::new();
                let mut signers = BTreeMap::new();
                let mut unretained = 0usize;
                for (oid, read) in &documents {
                    let commit = match read {
                        fa_journal::redaction::DocumentRead::Full(document) => {
                            document.doc_commit()
                        }
                        fa_journal::redaction::DocumentRead::Redacted(view) => view.doc_commit,
                    };
                    if let Some(attestation) =
                        fa_journal::evidence::read_connector_attestation(db, book.book_id, &commit)?
                    {
                        connectors.insert(commit, attestation.canonical_bytes()?);
                    }
                    if let Some(signature) =
                        fa_journal::evidence::read_document_signature(db, book.book_id, &commit)?
                    {
                        signers.insert(commit, signature.canonical_bytes()?);
                    } else if signed_grade.is_some()
                        && fa_journal::evidence::document_record(db, oid)?
                            .is_some_and(|record| Some(record.grade) == signed_grade)
                    {
                        unretained += 1;
                    }
                }
                Ok((connectors, signers, unretained))
            })?;
        let connector_proofs_omitted = if extras.connector_proofs {
            0
        } else {
            std::mem::take(&mut connector_proofs).len()
        };
        let signer_proofs_omitted = if extras.signer_proofs {
            0
        } else {
            std::mem::take(&mut signer_proofs).len()
        };
        let bundle = match fa_notary::bundle::assemble_with_provenance_proofs(
            &journal,
            &checkpoint,
            request,
            &documents,
            &run_bodies,
            &approvals,
            closures.as_ref(),
            &connector_proofs,
            &signer_proofs,
            extras.certification.as_ref().map(|wanted| &wanted.withheld),
        )? {
            Ok(bundle) => bundle,
            Err(refusal) => return Ok(Err(refusal)),
        };
        let receipt = fa_notary::ProductionReceipt::sign(
            fa_notary::ReceiptBody {
                bundle_digest: bundle.digest,
                producer_principal: principal,
                produced_at_seq: at,
                capability_commitment: commitment,
                time_evidence_oid: checkpoint.checkpoint.body.time_evidence_oid,
            },
            &self.signer,
        )
        .map_err(|e| KernelError::Corrupt(e.to_string()))?;
        let certification = match extras.certification {
            None => None,
            Some(wanted) => {
                let entries = match fa_notary::bundle::in_scope_entry_vids(&journal, request)? {
                    Ok(vids) => vids.into_iter().collect(),
                    Err(refusal) => return Ok(Err(refusal)),
                };
                Some(
                    fa_notary::Fre90211Certification::generate(
                        wanted.matter,
                        &journal,
                        Some(&entries),
                        &bundle,
                        &checkpoint,
                        &receipt,
                        &documents,
                        &wanted.withheld,
                        wanted.counsel_review,
                    )
                    .map_err(|e| KernelError::Corrupt(format!("FRE 902(11) certification: {e}")))?,
                )
            }
        };
        let receipt = receipt
            .canonical_bytes()
            .map_err(|e| KernelError::Model(e.into()))?;
        Ok(Ok(Some(ProducedBundle {
            bundle,
            receipt,
            checkpoint,
            documents: cited_order,
            connector_proofs_omitted,
            signer_proofs_omitted,
            signer_proofs_unretained,
            certification,
        })))
    }

    /// Produce a self-contained single-account totals-only balance proof bundle
    /// (`fa:totals-bundle:v1`, `fa-r8zg.55`) against a minor-1 checkpoint.
    /// Older minor-0 checkpoints are refused with `CHECKPOINT_NO_TOTALS_INDEX`
    /// naming `fa checkpoint` as the next step.
    #[allow(clippy::too_many_arguments)]
    pub async fn produce_totals_only_bundle(
        &mut self,
        cx: &PurposeContexts,
        principal: VId,
        capability: &fa_policy::Capability,
        state: Option<fa_model::Oid>,
        account_code: &str,
        unit_code: &str,
        day: i32,
        with_movements: bool,
    ) -> Outcome<Option<ProducedBundle>> {
        cx.query().checkpoint().map_err(BookError::Context)?;
        let reach = fa_policy::Reach::whole_book(true);
        if let Err(denial) = fa_policy::admit_read(capability, principal, self.context.book_id)
            .and_then(|()| {
                fa_policy::require(
                    capability,
                    fa_policy::Op::Produce,
                    "producing a totals-only proof bundle",
                )
            })
            .and_then(|()| fa_policy::reach(capability, &reach, None))
        {
            return Ok(Err(fa_journal::policy::refusal(&denial)));
        }
        let at = self.head(cx)?;
        if let Err(denial) = fa_policy::current(capability, at) {
            return Ok(Err(fa_journal::policy::refusal(&denial)));
        }
        if let Err(refusal) = self.query(cx, |db, book| {
            Ok(fa_journal::policy::capability_admitted(
                db, book, capability,
            )?)
        })? {
            return Ok(Err(refusal));
        }
        let commitment = capability
            .commitment()
            .map_err(|e| KernelError::Corrupt(format!("capability commitment: {e}")))?;
        let pin = capability.known_at_pin();
        let basis = self.query(cx, |db, book| {
            Ok(bundle_basis_at(db, cx, book, &self.signer, state, pin)?)
        })?;
        let (journal, checkpoint) = match basis {
            None => return Ok(Ok(None)),
            Some(Err(refusal)) => return Ok(Err(refusal)),
            Some(Ok(basis)) => basis,
        };
        let k_book = super::totals_index_key(&self.context);
        let totals_bundle = match self.query(cx, |db, book| {
            Ok(fa_notary::totals::produce_totals_only_bundle(
                db,
                book,
                &journal,
                &checkpoint,
                &k_book,
                account_code,
                unit_code,
                day,
                with_movements,
            )?)
        })? {
            Ok(bundle) => bundle,
            Err(refusal) => return Ok(Err(refusal)),
        };
        let bytes = totals_bundle
            .encode()
            .map_err(|e| KernelError::Corrupt(e.to_string()))?;
        let digest = fa_notary::totals::totals_bundle_digest(&bytes);
        let bundle = fa_notary::Bundle { bytes, digest };
        let receipt = fa_notary::ProductionReceipt::sign(
            fa_notary::ReceiptBody {
                bundle_digest: bundle.digest,
                producer_principal: principal,
                produced_at_seq: at,
                capability_commitment: commitment,
                time_evidence_oid: checkpoint.checkpoint.body.time_evidence_oid,
            },
            &self.signer,
        )
        .map_err(|e| KernelError::Corrupt(e.to_string()))?
        .canonical_bytes()
        .map_err(|e| KernelError::Model(e.into()))?;
        Ok(Ok(Some(ProducedBundle {
            bundle,
            receipt,
            checkpoint,
            documents: Vec::new(),
            connector_proofs_omitted: 0,
            signer_proofs_omitted: 0,
            signer_proofs_unretained: 0,
            certification: None,
        })))
    }

    /// Export a portable proof from a supported recorded checkpoint, under
    /// current read and produce authority. Export never mutates the book.
    pub fn export_proof(
        &self,
        cx: &PurposeContexts,
        principal: VId,
        capability: &fa_policy::Capability,
        request: crate::ProofRequest,
    ) -> Outcome<crate::ProofArtifact> {
        self.query(cx, |db, book| {
            crate::proof::export(db, cx, book, &self.signer, principal, capability, request)
        })
    }

    /// Derive migration visibility witness cells at an exact recorded state.
    /// [`crate::Book::migration_balance_requests`] states the disclosure and
    /// admission contract; this read never changes the journal.
    pub fn migration_balance_requests(
        &self,
        cx: &PurposeContexts,
        principal: VId,
        capability: &fa_policy::Capability,
        state: fa_model::Oid,
        account: Option<VId>,
        effective_through: fa_time::DateDay,
    ) -> Outcome<Vec<fa_notary::BalanceRequest>> {
        self.query(cx, |db, book| {
            crate::proof::migration_balance_requests(
                db,
                cx,
                book,
                &self.signer,
                principal,
                capability,
                crate::proof::MigrationBalanceSelection {
                    state,
                    account,
                    effective_through,
                },
            )
        })
    }

    /// Export the complete record-bearing suffix between two recorded
    /// states (plan §13.2); [`crate::Book::export_suffix`] states the contract.
    pub fn export_suffix(
        &self,
        cx: &PurposeContexts,
        principal: VId,
        capability: &fa_policy::Capability,
        request: crate::SuffixRequest,
    ) -> Outcome<crate::SuffixArtifact> {
        self.query(cx, |db, book| {
            crate::proof::export_suffix(db, cx, book, &self.signer, principal, capability, request)
        })
    }

    /// Cosign a recorded state's signed checkpoint with `witness` (plan
    /// §13.5); [`crate::Book::witness_checkpoint`] states the contract.
    pub fn witness_checkpoint(
        &self,
        cx: &PurposeContexts,
        principal: VId,
        capability: &fa_policy::Capability,
        witness: &fa_notary::SigningKey,
        request: crate::WitnessRequest<'_>,
    ) -> Outcome<crate::Witnessed> {
        self.query(cx, |db, book| {
            crate::proof::witness(
                db,
                cx,
                book,
                &self.signer,
                principal,
                capability,
                witness,
                request,
            )
        })
    }
}
