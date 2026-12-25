//! Matches a person selected because the bank's words are not the ledger's:
//! exact sums, a second person, whole and partly used legs, and what a
//! statement close then says about them.

use super::outstanding_tests::{cash, close, close_request};
use super::*;
use fa_journal::attestation::{AttestationClaim, read_attestation};
use fa_journal::bank::{
    BankLegPart, BankOutstandingItem, BankOutstandingLeg, BankProposal, BankProposalLeg,
    BankProposalRecorded, BankProposalRequest, BankSelectionRequest, BankSelfConfirmationRecorded,
    SelectedBankMatch, SelectedMatchCounts, bank_self_confirmations_at, confirm_bank_proposal,
    draft_bank_proposals, open_bank_proposals, propose_bank_match, propose_bank_match_in_draft,
    read_bank_proposal, record_bank_self_confirmation,
};
use fa_journal::evidence::hex;
use fa_journal::refusal::{code, exit};
use fa_policy::bank_matching::PersonSelectedMatch;
use fa_policy::denial::code::SOD;

const REASON: &str = "the bank prints its own reference";

/// All of a cash leg, or `part` of it in cents.
pub(super) fn leg(entry: EntryRef, leg_ordinal: u16, part: Option<i128>) -> BankProposalLeg {
    BankProposalLeg {
        entry: entry.vid,
        leg_ordinal,
        part: part.map(|cents| Amount::new(unit("USD"), cents)),
    }
}

fn unit(code: &str) -> UnitId {
    UnitRegistry::with_defaults().lookup(code).unwrap()
}

fn selected(recorded: &BankMatchRecorded) -> &SelectedBankMatch {
    recorded.confirmation.selected().unwrap()
}

impl Harness {
    pub(super) fn propose(
        &mut self,
        capability: &Capability,
        import: &BankImportWitness,
        lines: &[Document],
        legs: &[BankProposalLeg],
    ) -> Result<BankProposalRecorded, Refusal> {
        let cx = self.cx();
        let request = BankProposalRequest {
            import: import.clone(),
            predecessors: Vec::new(),
            lines: lines.to_vec(),
            legs: legs.to_vec(),
            reason: REASON.into(),
            description: seal(&self.book, "bank match proposal"),
        };
        self.runtime
            .block_on(propose_bank_match(
                &mut self.db,
                &cx,
                &self.book,
                capability,
                request,
            ))
            .unwrap()
    }

    fn propose_in_draft(
        &mut self,
        capability: &Capability,
        draft: &str,
        import: &BankImportWitness,
        lines: &[Document],
        legs: &[BankProposalLeg],
    ) -> Result<BankProposalRecorded, Refusal> {
        let cx = self.cx();
        let request = BankProposalRequest {
            import: import.clone(),
            predecessors: Vec::new(),
            lines: lines.to_vec(),
            legs: legs.to_vec(),
            reason: REASON.into(),
            description: seal(&self.book, REASON),
        };
        self.runtime
            .block_on(propose_bank_match_in_draft(
                &mut self.db,
                &cx,
                &self.book,
                capability,
                draft,
                request,
            ))
            .unwrap()
    }

    fn drafted(&mut self, draft: &str) -> Vec<BankProposal> {
        let cx = self.cx();
        self.runtime
            .block_on(draft_bank_proposals(
                &mut self.db,
                &cx,
                &self.book,
                &cap(CONFIRMER),
                draft,
            ))
            .unwrap()
            .unwrap()
    }

    pub(super) fn confirm_proposal(
        &mut self,
        capability: &Capability,
        import: &BankImportWitness,
        lines: &[Document],
        proposal: VId,
    ) -> Result<Vec<BankMatchRecorded>, Refusal> {
        let cx = self.cx();
        let request = BankSelectionRequest {
            import: import.clone(),
            predecessors: Vec::new(),
            lines: lines.to_vec(),
            proposal,
        };
        self.runtime
            .block_on(confirm_bank_proposal(
                &mut self.db,
                &cx,
                &self.book,
                capability,
                request,
            ))
            .unwrap()
    }

    /// One person proposes the selection and a second one confirms it.
    pub(super) fn select(
        &mut self,
        import: &BankImportWitness,
        lines: &[Document],
        legs: &[BankProposalLeg],
    ) -> Vec<BankMatchRecorded> {
        let proposed = self.propose(&cap(OWNER), import, lines, legs).unwrap();
        let proposal = proposed.proposal.entry;
        self.confirm_proposal(&cap(CONFIRMER), import, lines, proposal)
            .unwrap()
    }

    /// The selection that a proposal's retained document states.
    pub(super) fn stated(&self, document: Option<Oid>) -> PersonSelectedMatch {
        let document = document.expect("a proposal on trunk has a document");
        let record = document_record(&self.db, &document).unwrap().unwrap();
        let Storage::Inline(bytes) = &record.storage else {
            panic!("a proposal is stored inline: {:?}", record.storage);
        };
        PersonSelectedMatch::decode(bytes).unwrap()
    }

    fn waiting(&mut self, bank_import: Oid, at: Option<CommitSeq>) -> Vec<BankProposal> {
        let cx = self.cx();
        self.runtime
            .block_on(open_bank_proposals(
                &mut self.db,
                &cx,
                &self.book,
                &cap(CONFIRMER),
                bank_import,
                at,
            ))
            .unwrap()
            .unwrap()
    }

    fn proposal(&mut self, entry: VId) -> Result<BankProposal, Refusal> {
        let cx = self.cx();
        self.runtime
            .block_on(read_bank_proposal(
                &mut self.db,
                &cx,
                &self.book,
                &cap(CONFIRMER),
                entry,
            ))
            .unwrap()
    }

    fn allow_one_person(
        &mut self,
        capability: &Capability,
        allowed: bool,
        reason: &str,
        key: &[u8],
    ) -> Result<BankSelfConfirmationRecorded, Refusal> {
        let cx = self.cx();
        self.runtime
            .block_on(record_bank_self_confirmation(
                &mut self.db,
                &cx,
                &self.book,
                allowed,
                reason.into(),
                key,
                seal(&self.book, "who confirms bank matches"),
                capability,
            ))
            .unwrap()
    }
}

/// The bank paid out less than the customer did and used words the book does
/// not know. The difference is named, not tolerated; once it is posted, both
/// legs explain the line.
#[test]
fn a_selection_explains_the_line_to_the_cent_or_names_what_is_missing() {
    let mut h = Harness::new();
    let sale = h.entry(&[10_000], "INVOICE 17", b"sale");
    let (import, line) = h.imported("PAYOUT 88-1", 9_750, b"payout");
    let lines = [line];
    let before = h.head();
    let refused = h
        .propose(&cap(OWNER), &import, &lines, &[leg(sale, 0, None)])
        .unwrap_err();
    assert_eq!(
        (refused.code, refused.exit),
        (code::BANK_MATCH, exit::REFUSAL)
    );
    for stated in ["97.50 USD", "100.00 USD", "-2.50 USD is unexplained"] {
        assert!(refused.message.contains(stated), "{}", refused.message);
    }
    assert!(refused.fix.contains("post that amount"), "{}", refused.fix);
    let euros = BankProposalLeg {
        part: Some(Amount::new(unit("EUR"), 9_750)),
        ..leg(sale, 0, None)
    };
    let refused = h
        .propose(&cap(OWNER), &import, &lines, &[euros])
        .unwrap_err();
    assert!(
        refused
            .message
            .contains("is stated in EUR, and the statement is in USD"),
        "{}",
        refused.message
    );
    assert_eq!(h.head(), before, "a refused proposal records nothing");

    let fee = cash(&mut h, -250, "FEE", b"fee");
    let proposed = h
        .propose(
            &cap(OWNER),
            &import,
            &lines,
            &[leg(sale, 0, None), leg(fee, 0, None)],
        )
        .unwrap()
        .proposal;
    assert_eq!(proposed.reason, REASON);
    let recorded = h
        .confirm_proposal(&cap(CONFIRMER), &import, &lines, proposed.entry)
        .unwrap();
    assert_eq!(recorded.len(), 1);
    let confirmation = &recorded[0].confirmation;
    assert_eq!(
        (confirmation.proposer, confirmation.confirmed_by),
        (OWNER, CONFIRMER)
    );
    assert_eq!(confirmation.source_known_at, proposed.recorded_at);
    assert_eq!(confirmation.proposal_digest, proposed.digest);
    let value = selected(&recorded[0]);
    assert_eq!(value.proposal_entry, proposed.entry);
    assert!(value.proposal_document.is_some());
    assert_eq!(value.proposal_document, proposed.document);
    assert_eq!(value.line_amount, Amount::new(unit("USD"), 9_750));
    assert_eq!(value.self_confirmed_under, None);
    let legs: Vec<_> = value
        .legs
        .iter()
        .map(|leg| (leg.entry_ref, leg.leg_ordinal, leg.part))
        .collect();
    let whole = |amount| BankLegPart {
        leg: amount,
        taken: amount,
    };
    assert_eq!(legs, [(sale, 0, whole(10_000)), (fee, 0, whole(-250))]);
    assert_eq!(
        h.read(recorded[0].match_vid, None).unwrap().unwrap(),
        recorded[0]
    );
}

/// One cheque that the bank credited in three parts. Whoever names the parts
/// in another order selects the same, and each part claims the cheque in
/// statement order, which is how the book reads its history back.
#[test]
fn lines_that_share_a_leg_claim_it_in_statement_order_however_they_are_named() {
    let mut h = Harness::new();
    let cheque = h.entry(&[10_000], "INVOICE 17", b"cheque");
    let (import, lines) = h.imported_lines("PART", &[5_000, 3_000, 2_000], b"statement");
    let legs = [leg(cheque, 0, None)];
    let backwards: Vec<_> = lines.iter().rev().cloned().collect();
    let proposed = h
        .propose(&cap(OWNER), &import, &backwards, &legs)
        .unwrap()
        .proposal;
    let amounts: Vec<_> = proposed.lines.iter().map(|(_, amount)| *amount).collect();
    assert_eq!(amounts, [5_000, 3_000, 2_000]);
    let in_order = h.propose(&cap(OWNER), &import, &lines, &legs).unwrap();
    assert!(in_order.already_recorded);
    assert_eq!(in_order.proposal, proposed);

    let recorded = h
        .confirm_proposal(&cap(CONFIRMER), &import, &backwards, proposed.entry)
        .unwrap();
    let claimed: Vec<_> = recorded
        .iter()
        .map(|matched| {
            let line = matched.confirmation.line_ordinal;
            let amount = selected(matched).line_amount.mantissa;
            (line, amount, generations(matched))
        })
        .collect();
    assert_eq!(
        claimed,
        [(1, 5_000, (0, 0)), (2, 3_000, (0, 1)), (3, 2_000, (0, 2))]
    );
    let history = h.history(&metadata_cap(OWNER), None).unwrap();
    assert_eq!(history.active.len(), 3);

    h.unmatch(&metadata_cap(CONFIRMER), decision_ref(&recorded[1]))
        .unwrap();
    let anew = h.select(&import, &lines[1..2], &[leg(cheque, 0, Some(3_000))]);
    assert_eq!(generations(&anew[0]), (1, 3));
}

/// The person who selected the legs cannot confirm them, and neither can an
/// agent. Only the setting that they recorded in the book themselves lets one
/// person do both, and the match then says so.
#[test]
fn one_person_confirms_their_own_selection_only_under_the_books_setting() {
    let mut h = Harness::new();
    let entry = h.entry(&[10_000, 2_000, 3_000], "INVOICE 17", b"cash");
    let (import, lines) = h.imported_lines("CARD 4411", &[10_000, 2_000, 3_000], b"statement");
    let mut proposals = Vec::new();
    for (ordinal, line) in (0_u16..).zip(&lines) {
        let line = std::slice::from_ref(line);
        let legs = [leg(entry, ordinal, None)];
        let proposed = h.propose(&cap(OWNER), &import, line, &legs).unwrap();
        proposals.push(proposed.proposal.entry);
    }
    // An agent can hold neither authority. A program of the book's own can,
    // and is still no person.
    let keeper = Capability::embedded(OWNER, &["schema_change"]).unwrap();
    for authority in [cap(CONFIRMER), keeper.clone()] {
        assert!(
            authority
                .with_operator_kind(fa_policy::OperatorKind::Agent)
                .is_err()
        );
    }
    let program = |ops: &[Op]| Capability::new(CONFIRMER, Profile::System, ops, OWNER).unwrap();
    let refused_alone = |h: &mut Harness, line: usize| {
        let before = h.head();
        let line_document = std::slice::from_ref(&lines[line]);
        let refused = h
            .confirm_proposal(&cap(OWNER), &import, line_document, proposals[line])
            .unwrap_err();
        assert_eq!((refused.code, refused.exit), (SOD, exit::SAFETY));
        assert!(
            refused.message.contains("needs a second person"),
            "{}",
            refused.message
        );
        assert!(
            refused
                .fix
                .contains("`fa bank self-confirmation --allow true --reason"),
            "{}",
            refused.fix
        );
        assert_eq!(h.head(), before);
    };
    refused_alone(&mut h, 0);
    let before = h.head();
    let clerk = program(&[Op::Read, Op::Reconcile, Op::Privileged]);
    let refused = h
        .confirm_proposal(&clerk, &import, &lines[..1], proposals[0])
        .unwrap_err();
    assert_eq!((refused.code, refused.exit), (SOD, exit::SAFETY));
    assert!(
        refused.message.contains("System-profile capability"),
        "{refused}"
    );
    assert_eq!(h.head(), before);

    let reason = "one person keeps this book";
    let settings_before = h.head();
    let blank = h
        .allow_one_person(&keeper, true, " ", b"alone")
        .unwrap_err();
    assert_eq!((blank.code, blank.exit), (code::STRUCTURE, exit::USAGE));
    let nothing = h
        .allow_one_person(&keeper, false, reason, b"alone")
        .unwrap_err();
    assert_eq!((nothing.code, nothing.exit), (code::STRUCTURE, exit::USAGE));
    let not_a_person = h
        .allow_one_person(&program(&[Op::SchemaChange]), true, reason, b"alone")
        .unwrap_err();
    assert_eq!(
        (not_a_person.code, not_a_person.exit),
        (code::CAPABILITY, exit::SAFETY)
    );
    assert!(
        not_a_person.message.contains("only a person may decide"),
        "{not_a_person}"
    );
    assert_eq!(h.head(), settings_before);

    let allowed = h.allow_one_person(&keeper, true, reason, b"alone").unwrap();
    assert!(allowed.setting.allowed && !allowed.already_recorded);
    let retried = h.allow_one_person(&keeper, true, reason, b"alone").unwrap();
    assert!(retried.already_recorded);
    assert_eq!(retried.entry, allowed.entry);
    let reworded = h
        .allow_one_person(&keeper, true, "another reason", b"alone")
        .unwrap_err();
    assert_eq!(reworded.code, code::IDEMPOTENCY_CONFLICT);

    let alone = h
        .confirm_proposal(&cap(OWNER), &import, &lines[..1], proposals[0])
        .unwrap();
    assert_eq!(
        selected(&alone[0]).self_confirmed_under,
        Some(allowed.entry)
    );
    let together = h
        .confirm_proposal(&cap(CONFIRMER), &import, &lines[1..2], proposals[1])
        .unwrap();
    assert_eq!(
        selected(&together[0]).self_confirmed_under,
        None,
        "two people need no setting"
    );

    // Whoever is not the keeper has the keeper for a second person.
    let third = [leg(entry, 2, None)];
    let own = h
        .propose(&cap(CONFIRMER), &import, &lines[2..], &third)
        .unwrap()
        .proposal;
    let before = h.head();
    let refused = h
        .confirm_proposal(&cap(CONFIRMER), &import, &lines[2..], own.entry)
        .unwrap_err();
    assert_eq!((refused.code, refused.exit), (SOD, exit::SAFETY));
    let bookkeeper = Capability::embedded(CONFIRMER, &["schema_change"]).unwrap();
    let refused = h
        .allow_one_person(&bookkeeper, true, reason, b"alone too")
        .unwrap_err();
    assert_eq!((refused.code, refused.exit), (code::STRUCTURE, exit::USAGE));
    assert!(
        refused.message.contains("another person already confirms"),
        "{refused}"
    );
    assert_eq!(h.head(), before);

    let withdrawn = h
        .allow_one_person(&keeper, false, "a bookkeeper joined", b"together")
        .unwrap();
    refused_alone(&mut h, 2);
    let mut history = h.history(&metadata_cap(OWNER), None).unwrap();
    history.active.sort_by_key(|matched| matched.recorded_at);
    assert_eq!(
        history.active,
        [alone[0].clone(), together[0].clone()],
        "a match stays what it was when the setting is taken back"
    );
    let settings = bank_self_confirmations_at(&h.db, &h.book, h.head()).unwrap();
    let recorded: Vec<_> = settings
        .iter()
        .map(|setting| (setting.entry, setting.setting.allowed))
        .collect();
    assert_eq!(recorded, [(allowed.entry, true), (withdrawn.entry, false)]);
}

/// A close with selected matches says how many there are and how many of them
/// one person confirmed alone, and what is left of a partly used leg is an
/// outstanding item of exactly that amount.
#[test]
fn a_statement_close_counts_selected_matches_and_carries_the_rest_of_a_leg() {
    let mut h = Harness::new();
    let wire = h.entry(&[10_000], "WIRE", b"wire");
    let (import, lines) = reconciliation_tests::statement(
        &mut h,
        "WIRE",
        &[10_000, 5_000, 2_000],
        day(),
        day(),
        0,
        b"march",
    );
    let mut request = h.request(import.clone(), lines[0].clone(), wire, 0);
    request.lines = lines.clone();
    let matched = h.confirm(&cap(CONFIRMER), request).unwrap();

    let till = h.entry(&[3_000, 2_000], "TILL", b"till");
    let card = h.entry(&[2_500], "CARD", b"card");
    let batch = h.select(
        &import,
        &lines[1..2],
        &[leg(till, 0, None), leg(till, 1, None)],
    );
    let keeper = Capability::embedded(OWNER, &["schema_change"]).unwrap();
    h.allow_one_person(&keeper, true, "one person keeps this book", b"alone")
        .unwrap();
    let part = [leg(card, 0, Some(2_000))];
    let proposed = h.propose(&cap(OWNER), &import, &lines[2..], &part).unwrap();
    let proposal = proposed.proposal.entry;
    let alone = h
        .confirm_proposal(&cap(OWNER), &import, &lines[2..], proposal)
        .unwrap();

    let whole_card = BankOutstandingLeg {
        entry_ref: card,
        leg_ordinal: 0,
    };
    let closing = close_request(&h, import.clone());
    let unexplained = close(&mut h, closing, Vec::new()).unwrap_err();
    assert_eq!(unexplained.code, code::BANK_MATCH);
    let closing = close_request(&h, import);
    let recorded = close(&mut h, closing, vec![whole_card]).unwrap();
    assert_eq!(
        recorded.claim.outstanding,
        [BankOutstandingItem {
            entry_ref: card,
            leg_ordinal: 0,
            signed_amount: 500,
        }]
    );
    assert_eq!(recorded.claim.cash_balance, 17_500);
    assert_eq!(recorded.claim.adjusted_cash_balance(), Some(17_000));
    assert_eq!(
        recorded.claim.selected,
        SelectedMatchCounts {
            selected: 2,
            self_confirmed: 1,
        }
    );
    let mut matches = [&matched, &batch[0], &alone[0]].map(decision_ref);
    matches.sort_by_key(|reference| (reference.vid, reference.digest));
    assert_eq!(recorded.claim.matches, matches);
    let (stored, _) = read_attestation(&h.db, recorded.attestation_vid)
        .unwrap()
        .unwrap();
    assert_eq!(stored.attestation.claim.tag(), 13);
    assert_eq!(
        stored.attestation.claim,
        AttestationClaim::Reconciled(Box::new(recorded.claim))
    );
}

/// An agent's selection is a record of its own open draft: it needs neither
/// trunk nor the statement's bytes, is confirmed like any other, and leaves
/// with a draft that is discarded before anyone confirms it.
#[test]
fn an_agent_proposes_in_its_own_draft_and_a_discarded_draft_withdraws_it() {
    let mut h = Harness::new();
    let entry = h.entry(&[10_000, 700], "INVOICE 17", b"cash");
    let (import, line) = h.imported("CARD 4411", 10_000, b"statement");
    let (other, other_line) = h.imported("CARD 4412", 700, b"next-statement");
    let (lines, other_lines) = ([line], [other_line]);
    let legs = [leg(entry, 0, None)];
    let agent = VId(21);
    let ops = |names: &[&str]| {
        Capability::embedded(agent, names)
            .unwrap()
            .with_operator_kind(fa_policy::OperatorKind::Agent)
            .unwrap()
    };
    let may = ops(&["read", "post", "reconcile"]);
    let control = |h: &Harness, text: &str| DraftRequest {
        capability: ops(&["read", "post", "reconcile"]),
        effective_date: day(),
        description: seal(&h.book, text),
    };
    let cx = h.cx();
    for name in ["march", "withdrawn"] {
        let open = control(&h, name);
        h.runtime
            .block_on(open_draft(&mut h.db, &cx, &h.book, name, open))
            .unwrap()
            .unwrap();
    }

    let before = h.head();
    for (capability, draft, why) in [
        (
            ops(&["read", "post"]),
            "march",
            "reconciling needs its own authority",
        ),
        (cap(OWNER), "march", "the draft is somebody else's"),
        (may.clone(), "april", "there is no such draft"),
    ] {
        h.propose_in_draft(&capability, draft, &import, &lines, &legs)
            .expect_err(why);
    }
    let short = [leg(entry, 0, Some(9_999))];
    let refused = h
        .propose_in_draft(&may, "march", &import, &lines, &short)
        .unwrap_err();
    assert_eq!(refused.code, code::BANK_MATCH);
    assert_eq!(h.head(), before, "no refusal wrote anything");

    let first = h
        .propose_in_draft(&may, "march", &import, &lines, &legs)
        .unwrap();
    assert!(!first.already_recorded);
    let first = first.proposal;
    assert_eq!((first.proposer, first.document), (agent, None));
    assert_eq!(first.draft.as_deref(), Some("march"));
    assert_eq!(first.reason, REASON);
    let recorded_at = h.head();
    let repeated = h
        .propose_in_draft(&may, "march", &import, &lines, &legs)
        .unwrap();
    assert!(repeated.already_recorded);
    assert_eq!(repeated.proposal, first);
    assert_eq!(h.head(), recorded_at);
    let (record, _) = read_entry(&h.db, first.entry).unwrap().unwrap();
    assert_eq!(record.proposal.class, EntryClass::DRAFT_CONTROL);
    assert!(record.proposal.legs.is_empty());
    let manifest = import.manifest_oid();
    assert_eq!(h.waiting(manifest, None), std::slice::from_ref(&first));
    assert_eq!(h.drafted("march"), std::slice::from_ref(&first));

    let confirmed = h
        .confirm_proposal(&cap(CONFIRMER), &import, &lines, first.entry)
        .unwrap();
    let selected_match = selected(&confirmed[0]);
    assert_eq!(confirmed[0].confirmation.proposer, agent);
    assert_eq!(selected_match.proposal_entry, first.entry);
    assert_eq!(selected_match.proposal_document, None);
    assert!(h.waiting(manifest, None).is_empty());
    assert_eq!(h.drafted("march"), [first]);

    let withdrawn = h
        .propose_in_draft(
            &may,
            "withdrawn",
            &other,
            &other_lines,
            &[leg(entry, 1, None)],
        )
        .unwrap()
        .proposal;
    for name in ["march", "withdrawn"] {
        let discard = control(&h, "no longer needed");
        h.runtime
            .block_on(discard_draft(&mut h.db, &cx, &h.book, name, discard))
            .unwrap()
            .unwrap();
    }
    assert!(h.waiting(other.manifest_oid(), None).is_empty());
    let before = h.head();
    let refused = h
        .confirm_proposal(&cap(CONFIRMER), &other, &other_lines, withdrawn.entry)
        .unwrap_err();
    assert_eq!(refused.code, code::BANK_MATCH);
    assert!(
        refused.message.contains("`withdrawn` was discarded"),
        "{}",
        refused.message
    );
    let retried = h
        .confirm_proposal(
            &cap(CONFIRMER),
            &import,
            &lines,
            confirmed_entry(&confirmed),
        )
        .unwrap();
    assert!(retried[0].already_recorded, "a confirmed match stands");
    assert_eq!(h.head(), before);
}

/// The proposal that `recorded` confirmed.
fn confirmed_entry(recorded: &[BankMatchRecorded]) -> VId {
    selected(&recorded[0]).proposal_entry
}

/// A proposal waits for its second person, is confirmed once however often it
/// is asked, and after a release has to be proposed and confirmed again.
#[test]
fn a_proposal_waits_is_confirmed_once_and_is_made_anew_after_a_release() {
    let mut h = Harness::new();
    let entry = h.entry(&[10_000], "INVOICE 17", b"cash");
    let (import, line) = h.imported("CARD 4411", 10_000, b"statement");
    let lines = [line];
    let legs = [leg(entry, 0, None)];
    let manifest = import.manifest_oid();
    let first = h.propose(&cap(OWNER), &import, &lines, &legs).unwrap();
    assert!(!first.already_recorded);
    let first = first.proposal;
    let before = h.head();
    let repeated = h.propose(&cap(OWNER), &import, &lines, &legs).unwrap();
    assert!(repeated.already_recorded);
    assert_eq!(repeated.proposal, first);
    assert_eq!(h.head(), before);

    let waiting = h.waiting(manifest, None);
    assert_eq!(waiting, std::slice::from_ref(&first));
    let whole = BankLegPart {
        leg: 10_000,
        taken: 10_000,
    };
    assert_eq!((first.proposer, first.unit), (OWNER, unit("USD")));
    assert_eq!(first.reason, REASON);
    assert_eq!(first.legs, [(entry, 0, whole)]);
    assert_eq!(h.proposal(first.entry).unwrap(), first);

    let recorded = h
        .confirm_proposal(&cap(CONFIRMER), &import, &lines, first.entry)
        .unwrap();
    let line_id = recorded[0].confirmation.bank_line_oid;
    assert_eq!(first.lines, [(line_id, 10_000)]);
    assert!(h.waiting(manifest, None).is_empty());
    assert_eq!(h.waiting(manifest, Some(first.recorded_at)), waiting);

    h.unmatch(&metadata_cap(CONFIRMER), decision_ref(&recorded[0]))
        .unwrap();
    let before = h.head();
    let retried = h
        .confirm_proposal(&cap(VId(9)), &import, &lines, first.entry)
        .unwrap();
    assert!(retried[0].already_recorded);
    assert_eq!(retried[0].confirmation, recorded[0].confirmation);
    assert_eq!(h.head(), before, "a retry does not undo a release");
    assert!(h.waiting(manifest, None).is_empty());

    let second = h.propose(&cap(OWNER), &import, &lines, &legs).unwrap();
    assert!(!second.already_recorded);
    let second = second.proposal;
    assert_ne!(second.entry, first.entry);
    assert_eq!(second.document, first.document);
    let again = h
        .confirm_proposal(&cap(CONFIRMER), &import, &lines, second.entry)
        .unwrap();
    assert_eq!(generations(&recorded[0]), (0, 0));
    assert_eq!(generations(&again[0]), (1, 1));

    let import_run = recorded[0].confirmation.import_run;
    let refused = h
        .confirm_proposal(&cap(CONFIRMER), &import, &lines, import_run)
        .unwrap_err();
    assert_eq!(refused.code, code::BANK_MATCH);
    assert!(
        refused.message.contains("did not record a bank match"),
        "{}",
        refused.message
    );
}

/// A cheque bounced: the bank shows the money coming and going, the book an
/// entry and its reversal. Neither the bank's words nor a proposal made before
/// the reversal may match the first line, but a person who knows of it may,
/// and then the statement closes.
#[test]
fn a_returned_deposit_is_matched_as_the_two_movements_it_was() {
    let mut h = Harness::new();
    let cheque = h.entry(&[10_000], "CHEQUE 88", b"cheque");
    let (import, lines) = reconciliation_tests::statement(
        &mut h,
        "CHEQUE 88",
        &[10_000, -10_000],
        day(),
        day(),
        0,
        b"bounced",
    );
    let manifest = import.manifest_oid();
    let (came, went) = lines.split_at(1);
    let came_in = [leg(cheque, 0, None)];
    let early = h.propose(&cap(OWNER), &import, came, &came_in).unwrap();
    let early = early.proposal;
    assert!(early.reversed.is_empty());
    let returned = h.reverse(cheque);

    let mut exact = h.request(import.clone(), came[0].clone(), cheque, 0);
    exact.lines = lines.clone();
    let before = h.head();
    let too_early = h
        .confirm_proposal(&cap(CONFIRMER), &import, came, early.entry)
        .unwrap_err();
    let by_words = h.confirm(&cap(CONFIRMER), exact).unwrap_err();
    for (refused, why) in [
        (
            &too_early,
            "was reversed after this match was proposed".to_string(),
        ),
        (
            &by_words,
            format!(
                "cash entry {:032x} was reversed, so its words alone",
                cheque.vid.0
            ),
        ),
    ] {
        assert_eq!(refused.code, code::BANK_MATCH);
        assert!(refused.message.contains(&why), "{}", refused.message);
    }
    let command = format!("`fa bank match --import {} ", hex(&manifest.0));
    assert!(by_words.fix.contains(&command), "{}", by_words.fix);
    assert_eq!(h.head(), before);
    assert_eq!(
        h.waiting(manifest, None),
        [],
        "nobody could confirm it any more"
    );
    assert_eq!(
        h.waiting(manifest, Some(early.recorded_at)),
        std::slice::from_ref(&early)
    );

    let informed = h.propose(&cap(OWNER), &import, came, &came_in).unwrap();
    assert!(!informed.already_recorded);
    let informed = informed.proposal;
    assert_eq!(informed.document, early.document);
    assert_eq!(informed.reversed, [cheque.vid].into());
    assert_eq!(h.proposal(informed.entry).unwrap(), informed);
    assert_eq!(h.waiting(manifest, None), std::slice::from_ref(&informed));
    h.confirm_proposal(&cap(CONFIRMER), &import, came, informed.entry)
        .unwrap();
    h.select(&import, went, &[leg(returned, 0, None)]);

    let closing = close_request(&h, import);
    let recorded = close(&mut h, closing, Vec::new()).unwrap();
    assert_eq!(recorded.claim.cash_balance, 0);
    assert_eq!(recorded.claim.matches.len(), 2);
    assert_eq!(recorded.claim.outstanding, []);
}

/// The bank did move money that a match explains, so a later reversal of the
/// entry leaves the match alone. The reversal's own leg is cash that no bank
/// line shows yet, and the close names it.
#[test]
fn a_reversal_leaves_a_confirmed_match_and_its_own_leg_is_outstanding() {
    let mut h = Harness::new();
    let receipt = h.entry(&[7_000], "INVOICE 18", b"receipt");
    let (import, line) = h.imported("CARD 4412", 7_000, b"statement");
    let matched = h.select(&import, &[line], &[leg(receipt, 0, None)]);
    let reversal = h.reverse(receipt);
    let history = h.history(&metadata_cap(OWNER), None).unwrap();
    assert_eq!(history.active, matched);

    let closing = close_request(&h, import.clone());
    let unexplained = close(&mut h, closing, Vec::new()).unwrap_err();
    assert_eq!(unexplained.code, code::BANK_MATCH);
    let open = BankOutstandingLeg {
        entry_ref: reversal,
        leg_ordinal: 0,
    };
    let closing = close_request(&h, import);
    let recorded = close(&mut h, closing, vec![open]).unwrap();
    assert_eq!(recorded.claim.cash_balance, 0);
    assert_eq!(recorded.claim.adjusted_cash_balance(), Some(7_000));
    assert_eq!(
        recorded.claim.outstanding,
        [BankOutstandingItem {
            entry_ref: reversal,
            leg_ordinal: 0,
            signed_amount: -7_000,
        }]
    );
}
