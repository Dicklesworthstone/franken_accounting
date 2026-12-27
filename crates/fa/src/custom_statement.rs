//! Company-defined statements over the same historical journal folds as the
//! built-in reports. The selection pins the reviewed activation, exact layout,
//! comparative columns and optional presentation law for native replay.

use asupersync::fs::Vfs;
use fa_journal::genesis::BookContext;
use fa_journal::refusal::Refusal;
use fa_model::{DecodeError, EncodeError, Reader, Writer};
use fa_statements::custom::{
    CustomStatementDefinition, PresentationRoundingSpec, PresentedStatement,
    apply_presentation_rounding, evaluate_custom_with_roles, verify_presented_footing,
};
use fa_statements::{Statement, StatementError};
use fgdb::Database;
use fgdb_types::context::PurposeContexts;
use fgdb_types::{CommitSeq, QueryCx, VId};

use crate::{AsyncBook, BookError, Outcome};

pub const OUTPUT_FORMAT: &str = "fa:custom-statement-report:v1";
pub const FUNCTIONAL_OUTPUT_FORMAT: &str = "fa:functional-custom-statement:v1";

/// One approved layout applied to current and optional comparative columns.
/// The current column's cutoff selects the activation's effective date. A
/// comparative uses the same layout, with its own independently folded column.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CustomStatementSelection {
    pub definition: CustomStatementDefinition,
    pub activation: VId,
    /// The activation's original native commit, which selects its approval
    /// and chart evidence independently of the report's later known-at.
    pub activated_at: CommitSeq,
    /// Fold immutable retained base valuations into the historical functional
    /// currency. The enclosing certificate selector distinguishes this basis;
    /// the original native selection payload keeps its exact v11 bytes.
    pub functional: bool,
    pub periods: Vec<String>,
    pub comparative: Vec<String>,
    pub presentation: Option<PresentationRoundingSpec>,
}

impl CustomStatementSelection {
    pub(crate) fn normalize(mut self) -> Self {
        self.periods.sort();
        self.periods.dedup();
        self.comparative.sort();
        self.comparative.dedup();
        self
    }

    pub(crate) fn is_canonical(&self) -> bool {
        let periods = |values: &[String]| {
            values.len() <= 65_536
                && values.iter().all(|v| !v.is_empty() && v.len() <= 128)
                && values.windows(2).all(|p| p[0] < p[1])
        };
        self.activated_at.0 > 0
            && !self.periods.is_empty()
            && periods(&self.periods)
            && periods(&self.comparative)
            && self.definition.validate().is_ok()
            && self
                .definition
                .canonical_bytes()
                .is_ok_and(|b| b.len() <= fa_statements::MAX_DEFINITION_BYTES)
            && self
                .presentation
                .as_ref()
                .is_none_or(|p| p.validate().is_ok())
    }

    pub(crate) fn write(&self, w: &mut Writer) -> Result<(), EncodeError> {
        w.bytes(&self.definition.canonical_bytes()?)
            .u128(self.activation.0)
            .u64(self.activated_at.0)
            .list(&self.periods, |w, p| {
                w.str(p);
            })
            .list(&self.comparative, |w, p| {
                w.str(p);
            });
        match &self.presentation {
            None => {
                w.u8(0);
            }
            Some(spec) => {
                w.u8(1).bytes(&spec.canonical_bytes()?);
            }
        }
        Ok(())
    }

    pub(crate) fn read(r: &mut Reader<'_>, functional: bool) -> Result<Self, DecodeError> {
        let definition = CustomStatementDefinition::decode(r.bytes(
            fa_statements::MAX_DEFINITION_BYTES,
            "custom statement definition",
        )?)
        .map_err(|_| r.invalid("custom statement definition"))?;
        let activation = VId(r.u128("statement activation")?);
        let activated_at = CommitSeq(r.u64("statement activated-at")?);
        let periods = r.list(65_536, "statement periods", |r| {
            Ok(r.str(128, "period")?.to_string())
        })?;
        let comparative = r.list(65_536, "statement comparative", |r| {
            Ok(r.str(128, "period")?.to_string())
        })?;
        let presentation = r.opt("presentation rounding", |r| {
            PresentationRoundingSpec::decode(r.bytes(1024, "presentation spec")?)
                .map_err(|_| r.invalid("presentation rounding spec"))
        })?;
        let selection = Self {
            definition,
            activation,
            activated_at,
            functional,
            periods,
            comparative,
            presentation,
        };
        if !selection.is_canonical() {
            return Err(r.invalid("canonical custom statement selection"));
        }
        Ok(selection)
    }
}

/// Exact accounting rows and, when requested, their explicitly rounded view.
/// Both outputs are covered by the certificate; presentation never changes the
/// exact amounts or hides a rounding residual.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CustomStatementReport {
    pub activation: VId,
    /// None for separate native-unit columns, or the one historical unit of
    /// the retained base valuations. Functional reports use a distinct format.
    pub functional_unit: Option<fa_money::UnitId>,
    pub statement: Statement,
    pub presented: Option<PresentedStatement>,
}

impl<V: Vfs + Clone, B: Vfs + Clone> AsyncBook<V, B> {
    /// Read an explicitly approved layout under current whole-book authority.
    /// The layout remains pinned when another version is later activated.
    pub fn custom_statement(
        &self,
        cx: &PurposeContexts,
        capability: &fa_policy::Capability,
        selection: CustomStatementSelection,
        known_at: Option<CommitSeq>,
    ) -> Outcome<CustomStatementReport> {
        self.query(cx, |db, book| {
            let at = match admit(db, book, capability, known_at)? {
                Ok(at) => at,
                Err(refusal) => return Ok(Err(refusal)),
            };
            let historical = crate::certificate::context_at(db, book, at)?;
            let book = historical.book();
            if selection.functional
                && let Err(refusal) =
                    crate::certificate::verify_functional_sources(db, cx, book, at)?
            {
                return Ok(Err(refusal));
            }
            report_at(db, &cx.query(), book, &selection.normalize(), at)
        })
    }

    /// Certify both exact rows and any requested presentation rounding.
    pub fn certify_custom_statement(
        &self,
        cx: &PurposeContexts,
        capability: &fa_policy::Capability,
        selection: CustomStatementSelection,
        known_at: Option<CommitSeq>,
    ) -> Outcome<crate::CertifiedReport> {
        if let Err(denial) = fa_policy::require(
            capability,
            fa_policy::Op::Produce,
            "certify custom statement",
        ) {
            return Ok(Err(fa_journal::policy::refusal(&denial)));
        }
        self.query(cx, |db, book| {
            let at = match admit(db, book, capability, known_at)? {
                Ok(at) => at,
                Err(refusal) => return Ok(Err(refusal)),
            };
            crate::certificate::certify_report(
                db,
                cx,
                book,
                crate::ReportSelection::CustomStatement(Box::new(selection)),
                Some(at),
            )
        })
    }

    /// Read an approved layout in the historical functional currency. Current
    /// whole-book authority is checked before hydrating retained history and
    /// again after evaluation. No current rate or monetary entry is created.
    pub async fn functional_custom_statement(
        &mut self,
        cx: &PurposeContexts,
        capability: &fa_policy::Capability,
        mut selection: CustomStatementSelection,
        known_at: Option<CommitSeq>,
    ) -> Outcome<CustomStatementReport> {
        let at = match self
            .prepare_functional_report(cx, capability.holder(), capability, known_at, false)
            .await?
        {
            Ok(at) => at,
            Err(refusal) => return Ok(Err(refusal)),
        };
        selection.functional = true;
        let result = self.custom_statement(cx, capability, selection, Some(at))?;
        if let Err(refusal) =
            self.admit_functional_report(cx, capability.holder(), capability, Some(at), false)?
        {
            return Ok(Err(refusal));
        }
        Ok(result)
    }

    /// Certify an approved functional layout, its retained valuation evidence,
    /// and any explicit presentation rounding under current Read + Produce.
    pub async fn certify_functional_custom_statement(
        &mut self,
        cx: &PurposeContexts,
        capability: &fa_policy::Capability,
        mut selection: CustomStatementSelection,
        known_at: Option<CommitSeq>,
    ) -> Outcome<crate::CertifiedReport> {
        let at = match self
            .prepare_functional_report(cx, capability.holder(), capability, known_at, true)
            .await?
        {
            Ok(at) => at,
            Err(refusal) => return Ok(Err(refusal)),
        };
        selection.functional = true;
        let result = self.certify_custom_statement(cx, capability, selection, Some(at))?;
        if let Err(refusal) =
            self.admit_functional_report(cx, capability.holder(), capability, Some(at), true)?
        {
            return Ok(Err(refusal));
        }
        Ok(result)
    }
}

fn admit<V: Vfs + Clone>(
    db: &Database<V>,
    book: &BookContext,
    capability: &fa_policy::Capability,
    known_at: Option<CommitSeq>,
) -> Outcome<CommitSeq> {
    let reach = fa_policy::Reach {
        observes: known_at.map_or(fa_policy::Observes::Head, fa_policy::Observes::At),
        ..fa_policy::Reach::whole_book(true)
    };
    if let Err(denial) = fa_policy::admit_read(capability, capability.holder(), book.book_id)
        .and_then(|()| fa_policy::reach(capability, &reach, None))
    {
        return Ok(Err(fa_journal::policy::refusal(&denial)));
    }
    if let Err(refusal) =
        fa_journal::policy::admit_reads(db, book, capability.holder(), capability)?
    {
        return Ok(Err(refusal));
    }
    let head = db.frontier().map_err(fa_journal::KernelError::from)?;
    let at = known_at.unwrap_or(head);
    if at > head {
        return Ok(Err(crate::statements::invalid(
            "custom statement known-at is beyond the book head",
        )));
    }
    Ok(Ok(at))
}

impl CustomStatementReport {
    #[must_use]
    pub const fn output_format(&self) -> &'static str {
        if self.functional_unit.is_some() {
            FUNCTIONAL_OUTPUT_FORMAT
        } else {
            OUTPUT_FORMAT
        }
    }

    pub fn canonical_bytes(&self) -> Result<Vec<u8>, EncodeError> {
        let mut w = Writer::new();
        w.fixed(self.output_format().as_bytes());
        if let Some(unit) = self.functional_unit {
            w.str("retained-base-amounts").u32(unit.0);
        }
        w.u128(self.activation.0)
            .bytes(&self.statement.canonical_bytes()?);
        match &self.presented {
            None => {
                w.u8(0);
            }
            Some(statement) => {
                w.u8(1).bytes(&statement.canonical_bytes()?);
            }
        }
        w.finish()
    }

    pub(crate) fn set_known_at(&mut self, at: CommitSeq) {
        self.statement.known_at = at.0;
        if let Some(presented) = &mut self.presented {
            presented.known_at = at.0;
        }
    }
}

/// Why an approved layout gives no statement at `at`. An account opened or a
/// role changed since the approval can leave an account without a line of its
/// own; the fix then names what shows that account and what repairs it.
fn not_evaluated(error: &StatementError, at: CommitSeq) -> Refusal {
    let mut refusal = crate::statements::invalid(error.to_string());
    if matches!(
        error,
        StatementError::Partition { .. } | StatementError::Definition(_)
    ) {
        refusal.fix = format!(
            "`fa statement lint --file <layout.toml> --as-known-at {}` lists every account and its line; give a posting account another role with `fa chart role <account> <role>`, or take one away by adding `--remove`; or approve a layout that fits with `fa statement define --file <layout.toml> --from <date> --key <key>`",
            at.0
        );
    }
    refusal
}

pub(crate) fn report_at<V: Vfs + Clone>(
    db: &Database<V>,
    cx: &QueryCx,
    book: &BookContext,
    selection: &CustomStatementSelection,
    at: CommitSeq,
) -> Outcome<CustomStatementReport> {
    cx.checkpoint().map_err(BookError::Context)?;
    if !selection.is_canonical() {
        return Ok(Err(crate::statements::invalid(
            "invalid custom statement selection",
        )));
    }
    let source = match crate::statements::statement_source(
        db,
        book,
        selection.definition.kind,
        [&selection.periods, &selection.comparative],
        at,
        selection.functional,
    )? {
        Ok(source) => source,
        Err(refusal) => return Ok(Err(refusal)),
    };
    let functional_unit = if selection.functional {
        let [unit] = source.units.as_slice() else {
            return Err(fa_journal::KernelError::Corrupt(
                "a functional custom statement must have one historical base unit".into(),
            )
            .into());
        };
        Some(fa_money::UnitId(*unit))
    } else {
        None
    };
    let Some(current) = source.columns.first() else {
        return Ok(Err(crate::statements::invalid(
            "custom statement needs a current column",
        )));
    };
    let activated = match crate::statement_definition::validate_active_at(
        db,
        cx,
        book,
        &selection.definition,
        selection.activation,
        current.effective_through,
        at,
    )? {
        Ok(activated) => activated,
        Err(refusal) => return Ok(Err(refusal)),
    };
    if activated.recorded_at != selection.activated_at {
        return Ok(Err(crate::statements::invalid(
            "the selected activation does not have the declared original commit",
        )));
    }
    let roles = crate::statements::roles_read_by(db, book, &selection.definition, at)?;
    let statement = match source.evaluate(&selection.definition.named_codes(), |input| {
        evaluate_custom_with_roles(&selection.definition, input, &roles)
    }) {
        Ok(statement) => statement,
        Err(error) => return Ok(Err(not_evaluated(&error, at))),
    };
    let presented = match &selection.presentation {
        None => None,
        Some(spec) => match apply_presentation_rounding(&statement, &selection.definition, spec) {
            Ok(statement) => {
                // A second calculation of the footing and every rounding
                // error, before anyone can read or certify the rounded lines.
                verify_presented_footing(&statement, &selection.definition, spec).map_err(
                    |error| {
                        fa_journal::KernelError::Corrupt(format!(
                            "the rounded statement does not foot: {error}"
                        ))
                    },
                )?;
                Some(statement)
            }
            Err(error) => return Ok(Err(crate::statements::invalid(error.to_string()))),
        },
    };
    Ok(Ok(CustomStatementReport {
        activation: selection.activation,
        functional_unit,
        statement,
        presented,
    }))
}
