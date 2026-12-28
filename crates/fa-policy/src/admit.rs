//! Admission (plan §5.1 step 1, FA-INV-10 "authorization before
//! observation"): decided from the capability and the intent's explicit
//! inputs alone, before the kernel reads anything from storage.
//!
//! **Scope caveats** (`accounts`, `periods`, `effective ≤ date`,
//! `known_at ≤ seq`, `branch`, `classes`) are judged by [`reach`] against what an act
//! reaches, before any query is constructed and never by filtering a result
//! (plan §14.2, interim posture of Appendix H R-WARDEN). [`admit`] judges
//! an act on the whole book, so a scoped token is refused there; only acts
//! that name their accounts and periods (a post, a period transition, a
//! scoped read) call [`admit_within`] or [`reach`] with a narrower reach.
//! A class-scoped act additionally uses [`admit_within_class`] or
//! [`reach_class`] with the class derived from its actual payload.

use std::collections::{BTreeMap, BTreeSet};

use fa_model::{EntryClass, Id128, LEGAL_ENTITY_DIMENSION, dimension_value_vid, entity_value_vid};
use fa_money::UnitId;
use fa_time::DateDay;
use fgdb_types::{CommitSeq, VId};

use crate::capability::{Capability, Profile, resolve_dimension_id};
use crate::denial::Denial;
use crate::op::Op;

/// Where an act observes the book's recorded history.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Observes {
    /// The head: every write, which reads and extends the current state.
    Head,
    /// A fixed recorded frontier a read selected (`AS KNOWN AT`).
    At(CommitSeq),
}

/// What an act reaches, judged against the scope caveats by [`reach`].
/// `None` in a dimension means the act reaches all of it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Reach<'a> {
    /// The branch acted on; `None` when the act names none.
    pub branch: Option<Id128>,
    pub observes: Observes,
    /// The periods reached, by code; `None` is every period.
    pub periods: Option<&'a [&'a str]>,
    /// The last effective day reached; `None` is unbounded, or not known
    /// before the read (fail closed under an `effective` caveat).
    pub through: Option<DateDay>,
    /// The accounts reached; `None` is every account.
    pub accounts: Option<&'a [VId]>,
}

impl Reach<'static> {
    /// The whole book at the head: every act that is not decomposed into
    /// accounts and periods (ticks, sweeps, approvals, attestations,
    /// evidence, checkpoints, revocations, activations).
    #[must_use]
    pub fn whole_book(trunk: bool) -> Self {
        Self {
            branch: trunk.then_some(Id128::TRUNK),
            observes: Observes::Head,
            periods: None,
            through: None,
            accounts: None,
        }
    }
}

/// The `accounts` caveat compiled for one book: each root's account vid and
/// every `CHILD_OF` descendant. The kernel compiles it from the caveat's own
/// roots downward, so compiling observes nothing outside the scope; an
/// unknown root contributes nothing.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct AccountScope {
    members: BTreeSet<VId>,
}

impl AccountScope {
    #[must_use]
    pub fn compiled(members: BTreeSet<VId>) -> Self {
        Self { members }
    }

    #[must_use]
    pub fn contains(&self, account: VId) -> bool {
        self.members.contains(&account)
    }

    #[must_use]
    pub fn members(&self) -> &BTreeSet<VId> {
        &self.members
    }
}

/// The `entities` and `dimensions` caveats compiled deterministically for one
/// book (plan §14.2, `fa-0x0`): maps each constrained `dimension_id` to the
/// exact allowed `DimensionValue` VIds derived purely from `book_id` and the
/// caveat's registered codes (zero storage observation).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct DimensionScope {
    required: BTreeMap<u32, BTreeSet<VId>>,
    has_entities: bool,
    has_dimensions: bool,
    unsatisfiable: bool,
}

impl DimensionScope {
    /// Compile `cap`'s `entities` and `dimensions` caveats for `book`.
    /// Returns `None` when the capability carries neither caveat.
    #[must_use]
    pub fn compile(book: Id128, cap: &Capability) -> Option<Self> {
        if cap.entities().is_none() && cap.dimensions().is_none() {
            return None;
        }
        let mut required: BTreeMap<u32, BTreeSet<VId>> = BTreeMap::new();
        let mut unsatisfiable = false;
        let has_entities = cap.entities().is_some();
        let has_dimensions = cap.dimensions().is_some();
        if let Some(entities) = cap.entities() {
            let allowed: BTreeSet<VId> = entities
                .iter()
                .map(|code| entity_value_vid(book, code))
                .collect();
            if allowed.is_empty() {
                unsatisfiable = true;
            }
            required.insert(LEGAL_ENTITY_DIMENSION, allowed);
        }
        if let Some(dimensions) = cap.dimensions() {
            for (dim, values) in dimensions {
                let Some(dim_id) = resolve_dimension_id(dim) else {
                    unsatisfiable = true;
                    continue;
                };
                let allowed: BTreeSet<VId> = values
                    .iter()
                    .map(|val| dimension_value_vid(book, dim, val))
                    .collect();
                if let Some(existing) = required.get_mut(&dim_id) {
                    existing.retain(|v| allowed.contains(v));
                    if existing.is_empty() {
                        unsatisfiable = true;
                    }
                } else {
                    if allowed.is_empty() {
                        unsatisfiable = true;
                    }
                    required.insert(dim_id, allowed);
                }
            }
        }
        Some(Self {
            required,
            has_entities,
            has_dimensions,
            unsatisfiable,
        })
    }

    /// The required `(dimension_id -> allowed DimensionValue VIds)` constraints.
    #[must_use]
    pub fn required(&self) -> &BTreeMap<u32, BTreeSet<VId>> {
        &self.required
    }

    /// True when the conjunction of `entities` and `dimensions` admits no leg.
    #[must_use]
    pub fn is_unsatisfiable(&self) -> bool {
        self.unsatisfiable
    }

    /// Whether a single leg's `(dimension_id, dimension_value_vid)` tags satisfy
    /// every compiled `entities` and `dimensions` constraint.
    pub fn admits_leg(&self, leg_dims: &[(u32, VId)]) -> Result<(), Denial> {
        if self.unsatisfiable {
            let caveat = if self.has_entities {
                "entities"
            } else {
                "dimensions"
            };
            return Err(out_of_scope(
                caveat,
                "disjoint entity/dimension scope admits no entry".into(),
            ));
        }
        for (dim_id, allowed) in &self.required {
            let caveat = if *dim_id == LEGAL_ENTITY_DIMENSION && self.has_entities {
                "entities"
            } else {
                "dimensions"
            };
            let mut matched_any = false;
            for (d, v) in leg_dims {
                if d == dim_id {
                    matched_any = true;
                    if !allowed.contains(v) {
                        return Err(out_of_scope(
                            caveat,
                            format!("dimension {dim_id} value {:032x}", v.0),
                        ));
                    }
                }
            }
            if !matched_any {
                return Err(out_of_scope(
                    caveat,
                    format!("a leg missing required dimension {dim_id}"),
                ));
            }
        }
        Ok(())
    }

    /// Whether a leg's metadata `relation::FOR` neighbours satisfy this scope.
    /// `for_targets` maps each `FOR`-linked `DimensionValue` VId to its
    /// `property::DIMENSION_ID` (when known). Any target lacking a known
    /// `DIMENSION_ID` fails closed.
    #[must_use]
    pub fn admits_metadata_leg(&self, for_targets: &[(Option<u32>, VId)]) -> bool {
        if self.unsatisfiable {
            return false;
        }
        if for_targets.iter().any(|(edge_dim, _)| edge_dim.is_none()) {
            return false;
        }
        for (dim_id, allowed) in &self.required {
            let mut matched_allowed = false;
            for (edge_dim, vid) in for_targets {
                let d = edge_dim.expect("checked none above");
                if d == *dim_id {
                    if allowed.contains(vid) {
                        matched_allowed = true;
                    } else {
                        return false;
                    }
                } else if allowed.contains(vid) {
                    return false;
                }
            }
            if !matched_allowed {
                return false;
            }
        }
        true
    }
}

/// What admission sees of a write intent: who acts, where it writes, and
/// the explicit legs `(unit, mantissa)` in payload order.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Intent<'a> {
    pub principal: VId,
    /// True when the intent writes trunk (the only writable coordinate
    /// until branches land; an Agent may never write it).
    pub trunk: bool,
    /// The op the write needs before any read: `post` for a posting entry,
    /// the control row's preparer op for a control.
    pub op: Op,
    /// The book the intent writes (the `books` caveat is judged against it).
    pub book: Id128,
    pub legs: &'a [(UnitId, i128)],
}

/// Admit or deny an act on the whole book before any storage observation.
/// Order: the capability is the actor's; an Agent never writes trunk; the
/// op is held; the book is in scope; every leg is within its unit's
/// ceiling; unrehearsed controls cannot carry `requires_dry_run`; the scope
/// caveats admit the whole book (a scoped token is refused).
pub fn admit(cap: &Capability, intent: &Intent<'_>) -> Result<(), Denial> {
    admit_within(cap, intent, &Reach::whole_book(intent.trunk), None)
}

/// [`admit`] for a write whose canonical payload determines its class.
/// The remaining reach is still the whole book: naming a class does not
/// authorize accounts, periods, or another caveat's wider scope.
pub fn admit_class(cap: &Capability, intent: &Intent<'_>, class: EntryClass) -> Result<(), Denial> {
    admit_within_class(cap, intent, &Reach::whole_book(intent.trunk), None, class)
}

/// [`admit`] for an act that names what it reaches: [`admit_base`], then
/// [`reach`] over `r` with the compiled `accounts` scope.
pub fn admit_within(
    cap: &Capability,
    intent: &Intent<'_>,
    r: &Reach<'_>,
    accounts: Option<&AccountScope>,
) -> Result<(), Denial> {
    admit_base(cap, intent)?;
    reach(cap, r, accounts)
}

/// [`admit_within`] with the class of the actual canonical write payload.
/// A caller must not infer this from the operation: one operation can
/// publish several different entry classes.
pub fn admit_within_class(
    cap: &Capability,
    intent: &Intent<'_>,
    r: &Reach<'_>,
    accounts: Option<&AccountScope>,
    class: EntryClass,
) -> Result<(), Denial> {
    admit_base(cap, intent)?;
    reach_class(cap, r, accounts, class)
}

/// The checks that precede every reach: the capability is the actor's, an
/// Agent never writes trunk, the op is held, the book is in scope, and
/// every leg is within its unit's ceiling. A kernel that compiles the
/// `accounts` caveat (compiling reads the chart) runs this first, so
/// nothing is read for a token that may not act here at all, then [`reach`].
pub fn admit_base(cap: &Capability, intent: &Intent<'_>) -> Result<(), Denial> {
    admit_base_as(cap, intent, false)?;
    admit_direct_write(cap)
}

/// Authority and reach for nonpublishing control preparation. A preview does
/// not discharge `requires_dry_run`: publication must independently call
/// [`admit_direct_write`] on the original capability before observing storage.
/// Unlike posting-plan previews, this does not permit an Agent on trunk.
pub fn admit_preparation(
    cap: &Capability,
    intent: &Intent<'_>,
    r: &Reach<'_>,
    accounts: Option<&AccountScope>,
    class: Option<EntryClass>,
) -> Result<(), Denial> {
    admit_base_as(cap, intent, false)?;
    match class {
        Some(class) => reach_class(cap, r, accounts, class),
        None => reach(cap, r, accounts),
    }
}

/// Base authority checks for the posting kernel, which separately verifies
/// the posting plan certificate at commit. This does not admit a control or
/// establish that a posting has been rehearsed.
pub fn admit_base_for_post(cap: &Capability, intent: &Intent<'_>) -> Result<(), Denial> {
    if intent.op != Op::Post {
        return admit_base(cap, intent);
    }
    admit_base_as(cap, intent, false)
}

/// Whole-book posting authority for nonpublishing source factories. Planning
/// and publication still use the posting kernel's certificate protocol.
/// A control operation receives ordinary control admission instead.
pub fn admit_for_post(cap: &Capability, intent: &Intent<'_>) -> Result<(), Denial> {
    admit_base_for_post(cap, intent)?;
    reach(cap, &Reach::whole_book(intent.trunk), None)
}

/// Base posting checks for a dry run, which writes nothing. Unlike control
/// admission, this allows a required rehearsal and the Agent's trunk preview
/// (plan §15.3). The plan binds this capability; committing it runs the posting
/// kernel's certificate checks and [`admit_base_for_post`], which still refuses
/// an Agent on trunk, so no Agent plan can publish.
pub fn admit_base_for_plan(cap: &Capability, intent: &Intent<'_>) -> Result<(), Denial> {
    admit_base_as(cap, intent, true)
}

fn admit_base_as(cap: &Capability, intent: &Intent<'_>, planning: bool) -> Result<(), Denial> {
    if cap.holder() != intent.principal {
        return Err(Denial::NotHolder {
            holder: cap.holder(),
            principal: intent.principal,
        });
    }
    if cap.profile() == Profile::Agent && intent.trunk && !planning {
        return Err(Denial::AgentOnTrunk);
    }
    require(
        cap,
        intent.op,
        &format!("writing this intent (`{}`)", intent.op),
    )?;
    scope(cap, intent.book)?;
    if !cap.ceilings().is_empty() {
        for (leg, (unit, mantissa)) in intent.legs.iter().enumerate() {
            match cap.ceilings().get(unit) {
                None => {
                    return Err(Denial::UnboundedUnit { leg, unit: *unit });
                }
                // Check negative magnitudes separately so the MUT-031 anchor in
                // registries/mutants.toml stays live for positive legs.
                Some(ceiling)
                    if *mantissa < 0 && mantissa.unsigned_abs() > ceiling.unsigned_abs() =>
                {
                    return Err(Denial::CeilingExceeded {
                        leg,
                        unit: *unit,
                        mantissa: *mantissa,
                        ceiling: *ceiling,
                    });
                }
                Some(ceiling) if mantissa > ceiling => {
                    return Err(Denial::CeilingExceeded {
                        leg,
                        unit: *unit,
                        mantissa: *mantissa,
                        ceiling: *ceiling,
                    });
                }
                Some(_) => {}
            }
        }
    }
    Ok(())
}

/// The scope caveats admit `r` (plan §14.2): every caveat the capability
/// carries covers its dimension of the act. Decided from the request alone
/// (and the compiled `accounts` scope), before any query is constructed.
/// A capability with an `accounts` caveat and no compiled scope is refused.
pub fn reach(
    cap: &Capability,
    r: &Reach<'_>,
    accounts: Option<&AccountScope>,
) -> Result<(), Denial> {
    require_class(cap, None)?;
    reach_coordinates(cap, r, accounts)
}

/// Judge every reach caveat when the request determines one entry class.
/// Unknown or whole-book class reach uses [`reach`] and fails closed for a
/// class-scoped capability. This does not narrow any other coordinate.
pub fn reach_class(
    cap: &Capability,
    r: &Reach<'_>,
    accounts: Option<&AccountScope>,
    class: EntryClass,
) -> Result<(), Denial> {
    require_class(cap, Some(class))?;
    reach_coordinates(cap, r, accounts)
}

/// Judge every reach caveat when the request determines one entry class and
/// every leg's explicit `(dimension_id, dimension_value_vid)` tags (`fa-0x0`).
pub fn reach_for_legs(
    cap: &Capability,
    r: &Reach<'_>,
    accounts: Option<&AccountScope>,
    class: EntryClass,
    book: Id128,
    leg_dimensions: &[&[(u32, VId)]],
) -> Result<(), Denial> {
    require_class(cap, Some(class))?;
    reach_base_coordinates(cap, r, accounts)?;
    require_entities_and_dimensions(cap, book, Some(leg_dimensions))
}

/// Judge every reach caveat from pre-decode leg metadata (`relation::FOR`
/// targets per leg) before loading an entry's canonical payload (`fa-0x0`).
pub fn reach_for_metadata_legs(
    cap: &Capability,
    r: &Reach<'_>,
    accounts: Option<&AccountScope>,
    class: Option<EntryClass>,
    book: Id128,
    leg_for_targets: &[&[(Option<u32>, VId)]],
) -> Result<(), Denial> {
    require_class(cap, class)?;
    reach_base_coordinates(cap, r, accounts)?;
    let Some(scope) = DimensionScope::compile(book, cap) else {
        return Ok(());
    };
    let caveat = if cap.entities().is_some() {
        "entities"
    } else {
        "dimensions"
    };
    if leg_for_targets.is_empty() {
        return Err(out_of_scope(
            caveat,
            "an entry with no legs cannot satisfy an entity or dimension scope".into(),
        ));
    }
    for targets in leg_for_targets {
        if !scope.admits_metadata_leg(targets) {
            return Err(out_of_scope(
                caveat,
                "a leg outside the capability's entity or dimension scope".into(),
            ));
        }
    }
    Ok(())
}

/// Admit `entities` and `dimensions` caveats before observing storage (`fa-0x0`).
/// `None` means the act does not establish leg dimensions before reading and
/// fails closed whenever either caveat is present.
pub fn require_entities_and_dimensions(
    cap: &Capability,
    book: Id128,
    leg_dimensions: Option<&[&[(u32, VId)]]>,
) -> Result<(), Denial> {
    let Some(scope) = DimensionScope::compile(book, cap) else {
        return Ok(());
    };
    let caveat = if cap.entities().is_some() {
        "entities"
    } else {
        "dimensions"
    };
    let Some(legs) = leg_dimensions else {
        return Err(out_of_scope(
            caveat,
            "an act whose entities and dimensions are not established before observation".into(),
        ));
    };
    if legs.is_empty() {
        return Err(out_of_scope(
            caveat,
            "an entry with no legs cannot satisfy an entity or dimension scope".into(),
        ));
    }
    for leg in legs {
        scope.admits_leg(leg)?;
    }
    Ok(())
}

/// Admit a class from explicit request data before observing storage.
/// `None` means the act does not establish its class, including approvals
/// over opaque digests and global controls whose effects are not named.
pub fn require_class(cap: &Capability, class: Option<EntryClass>) -> Result<(), Denial> {
    let Some(held) = cap.classes() else {
        return Ok(());
    };
    match class {
        Some(class) if held.contains(&class) => Ok(()),
        Some(class) => Err(out_of_scope(
            "classes",
            format!("class `{}`", class.name().unwrap_or("unknown")),
        )),
        None => Err(out_of_scope(
            "classes",
            "an act whose entry class is not established before the read".into(),
        )),
    }
}

fn reach_coordinates(
    cap: &Capability,
    r: &Reach<'_>,
    accounts: Option<&AccountScope>,
) -> Result<(), Denial> {
    reach_base_coordinates(cap, r, accounts)?;
    if cap.entities().is_some() {
        return Err(out_of_scope(
            "entities",
            "an act whose legal entities are not established before observation".into(),
        ));
    }
    if cap.dimensions().is_some() {
        return Err(out_of_scope(
            "dimensions",
            "an act whose dimensions are not established before observation".into(),
        ));
    }
    Ok(())
}

fn reach_base_coordinates(
    cap: &Capability,
    r: &Reach<'_>,
    accounts: Option<&AccountScope>,
) -> Result<(), Denial> {
    if let Some(held) = cap.branch()
        && r.branch != Some(held)
    {
        let value = match r.branch {
            Some(b) => format!("branch {}", b.to_hex()),
            None => "an act that names no branch".into(),
        };
        return Err(out_of_scope("branch", value));
    }
    reach_recorded(cap, r.observes)?;
    reach_periods(cap, r.periods)?;
    if let Some(bound) = cap.effective_bound() {
        match r.through {
            None => {
                return Err(out_of_scope(
                    "effective",
                    format!(
                        "an effective range not bounded before the read (the token reaches effective <= {})",
                        bound.render()
                    ),
                ));
            }
            Some(day) if day > bound => {
                return Err(out_of_scope(
                    "effective",
                    format!(
                        "effective date {} (the token reaches <= {})",
                        day.render(),
                        bound.render()
                    ),
                ));
            }
            Some(_) => {}
        }
    }
    reach_accounts(cap, r.accounts, accounts)
}

/// Check the accounts a request names before asking the book about them, so
/// that a hidden account and a missing one get the same answer. The caller
/// still has to admit the operation and its remaining reach caveats.
pub fn reach_accounts(
    cap: &Capability,
    reached: Option<&[VId]>,
    scope: Option<&AccountScope>,
) -> Result<(), Denial> {
    if cap.accounts().is_none() {
        return Ok(());
    }
    let Some(reached) = reached else {
        return Err(out_of_scope("accounts", "every account of the book".into()));
    };
    let Some(scope) = scope else {
        return Err(out_of_scope(
            "accounts",
            "an act whose account scope was not compiled for this book".into(),
        ));
    };
    match reached.iter().find(|v| !scope.contains(**v)) {
        Some(v) => Err(out_of_scope("accounts", format!("account {:032x}", v.0))),
        None => Ok(()),
    }
}

/// Check the recorded selector before resolving HEAD to a sequence. The
/// caller still has to admit the operation and its remaining reach caveats.
pub fn reach_recorded(cap: &Capability, observes: Observes) -> Result<(), Denial> {
    let Some(pin) = cap.known_at_pin() else {
        return Ok(());
    };
    match observes {
        Observes::Head => Err(out_of_scope(
            "known_at",
            format!(
                "an act at the book head (the token is pinned at <= {})",
                pin.0
            ),
        )),
        Observes::At(seq) if seq > pin => Err(out_of_scope(
            "known_at",
            format!("known-at {} (the token is pinned at <= {})", seq.0, pin.0),
        )),
        Observes::At(_) => Ok(()),
    }
}

/// Check explicitly selected period codes before resolving the report's data.
/// The caller still has to admit the operation and its remaining reach caveats.
pub fn reach_periods(cap: &Capability, periods: Option<&[impl AsRef<str>]>) -> Result<(), Denial> {
    let Some(held) = cap.periods() else {
        return Ok(());
    };
    let Some(codes) = periods else {
        return Err(out_of_scope("periods", "every period of the book".into()));
    };
    if let Some(code) = codes.iter().map(AsRef::as_ref).find(|c| !held.contains(*c)) {
        return Err(out_of_scope("periods", format!("period `{code}`")));
    }
    Ok(())
}

/// Admit a read before any storage observation: the capability belongs to
/// the actor, holds `read`, and admits the book. Reading trunk is permitted
/// for an Agent; the trunk and amount laws govern writes only.
///
/// The kernel must then apply [`current`] at its current authority frontier
/// and check revocation before observing the requested data. Keeping those
/// checks separate lets a wrong actor, missing op, or excluded book refuse
/// before the kernel even reads its frontier. A historical report coordinate
/// never replaces the current authority frontier.
pub fn admit_read(cap: &Capability, principal: VId, book: Id128) -> Result<(), Denial> {
    if cap.holder() != principal {
        return Err(Denial::NotHolder {
            holder: cap.holder(),
            principal,
        });
    }
    require(cap, Op::Read, "reading this book")?;
    scope(cap, book)
}

/// Admit a lifecycle or container operation (`open`, `plan`, `discard`, `show`,
/// `list`) on the logical draft branch `draft_branch` before storage observation.
///
/// When `cap` explicitly carries `branch = Some(draft_branch)` (with
/// `draft_branch != Id128::TRUNK`), the capability is confined to this named
/// draft container: container lifecycle records do not publish trunk postings,
/// while every proposal planned into or promoted from the draft is separately
/// checked against `cap`'s `accounts`, `periods`, `effective`, `classes`, and
/// amount ceilings prior to observation (`FA-INV-10`, bead `fa-0hs4.24`).
/// Unbranched capabilities continue to require whole-book reach so an
/// unconfined scoped token cannot probe arbitrary draft containers.
pub fn admit_draft_container(
    cap: &Capability,
    principal: VId,
    op: Op,
    book: Id128,
    draft_branch: Id128,
) -> Result<(), Denial> {
    if cap.holder() != principal {
        return Err(Denial::NotHolder {
            holder: cap.holder(),
            principal,
        });
    }
    require(cap, op, &format!("draft operation ({op})"))?;
    if op != Op::Read {
        admit_direct_write(cap)?;
    }
    scope(cap, book)?;
    if draft_branch == Id128::TRUNK {
        return Err(out_of_scope(
            "branch",
            format!("branch {}", draft_branch.to_hex()),
        ));
    }
    reach_recorded(cap, Observes::Head)?;
    if cap.branch() == Some(draft_branch) {
        return Ok(());
    }
    let requested = Reach {
        branch: Some(draft_branch),
        ..Reach::whole_book(op == Op::Read)
    };
    // A draft name alone establishes no class for its retained members.
    reach(cap, &requested, None)
}

/// Admit a write that has no verified rehearsal certificate. This is
/// separate from actor, operation, and reach admission: those checks also
/// serve read-only preparation, which a rehearsal-required token may do.
/// Control commit paths call this before staging any publication. A
/// posting plan satisfies the caveat only through its authenticated,
/// effect-revalidated commit path, never by skipping this check at a
/// caller's request.
pub fn admit_direct_write(cap: &Capability) -> Result<(), Denial> {
    if cap.has_requires_dry_run_caveat() {
        Err(out_of_scope(
            "requires_dry_run",
            "a write without a verified rehearsal certificate; this commit path does not verify one"
                .into(),
        ))
    } else {
        Ok(())
    }
}

fn out_of_scope(caveat: &'static str, value: String) -> Denial {
    Denial::OutOfScope { caveat, value }
}

/// The capability is current at the admission point `at` (plan §14.2): a
/// declared bound `expires_at = n` admits iff `at < n`. `at` is an explicit
/// input; this crate never reads a clock or the book.
pub fn current(cap: &Capability, at: CommitSeq) -> Result<(), Denial> {
    match cap.expires_at() {
        Some(expires_at) if at >= expires_at => Err(Denial::Expired { expires_at, at }),
        _ => Ok(()),
    }
}

/// The capability's `books` caveat admits `book` (plan §14.2): caveats are
/// conjunctive, so a token confined to other books authorizes nothing here.
pub fn scope(cap: &Capability, book: Id128) -> Result<(), Denial> {
    if cap.admits_book(book) {
        Ok(())
    } else {
        Err(Denial::OutOfScope {
            caveat: "books",
            value: book.to_hex(),
        })
    }
}

/// The capability holds `op`; `what` names the act for the refusal.
pub fn require(cap: &Capability, op: Op, what: &str) -> Result<(), Denial> {
    if cap.holds(op) {
        Ok(())
    } else {
        Err(Denial::MissingOp {
            op,
            what: what.to_string(),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const USD: UnitId = UnitId(0);
    const EUR: UnitId = UnitId(1);
    const BOOK: Id128 = Id128([4; 16]);

    fn intent(principal: VId, legs: &[(UnitId, i128)]) -> Intent<'_> {
        Intent {
            principal,
            trunk: true,
            op: Op::Post,
            book: BOOK,
            legs,
        }
    }

    #[test]
    fn class_caveats_require_a_known_matching_class_without_widening_other_scopes() {
        let base = Capability::embedded(VId(1), &["post", "close"]).unwrap();
        let scoped = base
            .clone()
            .for_classes(&[EntryClass::PERIOD_CONTROL])
            .unwrap();
        let mut control = intent(VId(1), &[]);
        control.op = Op::Close;
        let whole = Reach::whole_book(true);
        assert!(scoped.is_scoped());
        for denied in [
            admit(&scoped, &control),
            admit_within(&scoped, &control, &whole, None),
            reach(&scoped, &whole, None),
            admit_class(&scoped, &control, EntryClass::ORIGINAL),
        ] {
            assert!(matches!(
                denied,
                Err(Denial::OutOfScope {
                    caveat: "classes",
                    ..
                })
            ));
        }
        assert_eq!(admit(&base, &control), Ok(()));
        assert_eq!(
            admit_class(&scoped, &control, EntryClass::PERIOD_CONTROL),
            Ok(())
        );
        let periods = scoped.for_periods(&["FY2026-P03"]).unwrap();
        assert!(matches!(
            admit_class(&periods, &control, EntryClass::PERIOD_CONTROL),
            Err(Denial::OutOfScope {
                caveat: "periods",
                ..
            })
        ));
        let codes = ["FY2026-P03"];
        let reached = Reach {
            periods: Some(&codes),
            ..whole
        };
        assert_eq!(
            admit_within_class(
                &periods,
                &control,
                &reached,
                None,
                EntryClass::PERIOD_CONTROL
            ),
            Ok(())
        );
        let other = ["FY2026-P04"];
        assert!(matches!(
            admit_within_class(
                &periods,
                &control,
                &Reach {
                    periods: Some(&other),
                    ..whole
                },
                None,
                EntryClass::PERIOD_CONTROL,
            ),
            Err(Denial::OutOfScope {
                caveat: "periods",
                ..
            })
        ));
    }

    #[test]
    fn class_admission_keeps_holder_operation_amount_and_rehearsal_laws() {
        let cap = Capability::embedded(VId(1), &["post"])
            .unwrap()
            .for_classes(&[EntryClass::ORIGINAL])
            .unwrap()
            .with_ceiling(USD, 100)
            .unwrap()
            .with_requires_dry_run();
        assert_eq!(
            admit_preparation(
                &cap,
                &intent(VId(1), &[(USD, 100)]),
                &Reach::whole_book(true),
                None,
                Some(EntryClass::ORIGINAL),
            ),
            Ok(())
        );
        assert!(matches!(
            admit_class(&cap, &intent(VId(1), &[(USD, 100)]), EntryClass::ORIGINAL),
            Err(Denial::OutOfScope {
                caveat: "requires_dry_run",
                ..
            })
        ));
        assert!(matches!(
            admit_preparation(
                &cap,
                &intent(VId(1), &[(USD, 100)]),
                &Reach::whole_book(true),
                None,
                Some(EntryClass::PERIOD_CONTROL),
            ),
            Err(Denial::OutOfScope {
                caveat: "classes",
                ..
            })
        ));
        assert!(matches!(
            admit_class(&cap, &intent(VId(2), &[]), EntryClass::ORIGINAL),
            Err(Denial::NotHolder { .. })
        ));
        assert!(matches!(
            admit_class(
                &cap,
                &Intent {
                    op: Op::Close,
                    ..intent(VId(1), &[])
                },
                EntryClass::ORIGINAL
            ),
            Err(Denial::MissingOp { .. })
        ));
        assert!(matches!(
            admit_class(&cap, &intent(VId(1), &[(USD, 101)]), EntryClass::ORIGINAL),
            Err(Denial::CeilingExceeded { .. })
        ));
        assert!(matches!(
            admit_direct_write(&cap),
            Err(Denial::OutOfScope {
                caveat: "requires_dry_run",
                ..
            })
        ));
    }

    #[test]
    fn required_rehearsal_refuses_direct_writes_without_blocking_read_or_plan_admission() {
        let cap = Capability::embedded(VId(1), &["read", "post", "close"]).unwrap();
        assert_eq!(admit_direct_write(&cap), Ok(()));
        let cap = cap.with_requires_dry_run();
        let denial = admit_direct_write(&cap).unwrap_err();
        assert!(matches!(
            denial,
            Denial::OutOfScope {
                caveat: "requires_dry_run",
                ..
            }
        ));
        assert_eq!(admit_read(&cap, VId(1), BOOK), Ok(()));
        assert_eq!(admit_base_for_plan(&cap, &intent(VId(1), &[])), Ok(()));
        // Controls prepare proposal digests for review without publishing.
        let mut control = intent(VId(1), &[]);
        control.op = Op::Close;
        assert_eq!(
            admit_preparation(&cap, &control, &Reach::whole_book(true), None, None),
            Ok(())
        );
        assert!(matches!(
            admit(&cap, &control),
            Err(Denial::OutOfScope {
                caveat: "requires_dry_run",
                ..
            })
        ));
        let agent = Capability::new(VId(1), Profile::Agent, &[Op::Post], VId(1))
            .unwrap()
            .with_requires_dry_run();
        let agent_intent = intent(VId(1), &[]);
        assert_eq!(
            admit_preparation(&agent, &agent_intent, &Reach::whole_book(true), None, None),
            Err(Denial::AgentOnTrunk)
        );
    }

    #[test]
    fn admission_order_is_holder_then_agent_then_op_then_ceilings() {
        let legs = [(USD, 10), (USD, 10)];
        let human = Capability::embedded(VId(1), &["post"]).unwrap();
        assert_eq!(admit(&human, &intent(VId(1), &legs)), Ok(()));
        assert_eq!(
            admit(&human, &intent(VId(2), &legs)).unwrap_err().kind(),
            "not_holder"
        );
        let reader = Capability::embedded(VId(1), &["read"]).unwrap();
        let d = admit(&reader, &intent(VId(1), &legs)).unwrap_err();
        assert_eq!((d.code(), d.kind()), ("FA-REF-011", "missing_op"));

        // An Agent holding `post` is still refused on trunk, before the op check.
        let agent = Capability::new(VId(5), Profile::Agent, &[Op::Read], VId(1)).unwrap();
        let d = admit(&agent, &intent(VId(5), &legs)).unwrap_err();
        assert_eq!((d.code(), d.exit()), ("FA-REF-013", 7));
        assert!(d.cite().contains("fa-s7x"), "{}", d.cite());
        // Drafts exist (fa-s7x): the fix names the command an Agent runs.
        assert!(d.fix().contains("fa draft new"), "{}", d.fix());
        let off_trunk = Intent {
            trunk: false,
            ..intent(VId(5), &legs)
        };
        assert_eq!(admit(&agent, &off_trunk).unwrap_err().kind(), "missing_op");
    }

    #[test]
    fn ceilings_bound_every_leg_and_a_bounded_token_admits_only_its_units() {
        let cap = Capability::embedded(VId(1), &["post"])
            .unwrap()
            .with_ceiling(USD, 100)
            .unwrap();
        assert_eq!(
            admit(&cap, &intent(VId(1), &[(USD, 100), (USD, 100)])),
            Ok(())
        );
        let d = admit(&cap, &intent(VId(1), &[(USD, 100), (USD, 101)])).unwrap_err();
        assert_eq!(
            d,
            Denial::CeilingExceeded {
                leg: 1,
                unit: USD,
                mantissa: 101,
                ceiling: 100
            }
        );
        assert_eq!(d.code(), "FA-REF-015");
        for negative in [-101, i128::MIN] {
            assert_eq!(
                admit(&cap, &intent(VId(1), &[(USD, negative)])).unwrap_err(),
                Denial::CeilingExceeded {
                    leg: 0,
                    unit: USD,
                    mantissa: negative,
                    ceiling: 100
                }
            );
        }
        assert_eq!(
            admit(&cap, &intent(VId(1), &[(EUR, 1), (EUR, 1)])).unwrap_err(),
            Denial::UnboundedUnit { leg: 0, unit: EUR }
        );
    }

    #[test]
    fn a_books_caveat_refuses_other_books_after_the_op_check() {
        let legs = [(USD, 10), (USD, 10)];
        let scoped = Capability::embedded(VId(1), &["post"])
            .unwrap()
            .for_books(&[BOOK])
            .unwrap();
        assert_eq!(admit(&scoped, &intent(VId(1), &legs)), Ok(()));
        let elsewhere = Intent {
            book: Id128([5; 16]),
            ..intent(VId(1), &legs)
        };
        let d = admit(&scoped, &elsewhere).unwrap_err();
        assert_eq!(
            (d.code(), d.kind(), d.exit()),
            ("FA-REF-011", "out_of_scope", 7)
        );
        assert!(
            d.message().contains(&Id128([5; 16]).to_hex()),
            "{}",
            d.message()
        );
        // The op is judged first: a reader confined elsewhere is told about the op.
        let reader = Capability::embedded(VId(1), &["read"])
            .unwrap()
            .for_books(&[BOOK])
            .unwrap();
        assert_eq!(admit(&reader, &elsewhere).unwrap_err().kind(), "missing_op");
        assert_eq!(scope(&scoped, BOOK), Ok(()));
    }

    #[test]
    fn reach_judges_every_scope_caveat_from_the_request_alone() {
        let base = Capability::embedded(VId(1), &["read", "post"]).unwrap();
        let book_wide = Reach::whole_book(true);
        assert_eq!(reach(&base, &book_wide, None), Ok(()), "no scope caveat");
        let march = ["FY2026-P03"];
        let named = Reach {
            branch: Some(Id128::TRUNK),
            observes: Observes::At(CommitSeq(5)),
            periods: Some(&march),
            through: Some(DateDay(100)),
            accounts: None,
        };

        // known_at: an act at the head is refused (a write observes it); a
        // frontier at or below the pin admits.
        let pinned = base.clone().known_at_most(CommitSeq(5));
        let d = reach(&pinned, &book_wide, None).unwrap_err();
        assert_eq!(
            (d.code(), d.kind(), d.exit()),
            ("FA-REF-011", "out_of_scope", 7)
        );
        assert!(d.message().contains("`known_at` caveat"), "{}", d.message());
        assert!(d.fix().contains("--as-known-at <seq>"), "{}", d.fix());
        assert_eq!(reach(&pinned, &named, None), Ok(()));
        let later = Reach {
            observes: Observes::At(CommitSeq(6)),
            ..named
        };
        let d = reach(&pinned, &later, None).unwrap_err();
        assert!(d.message().contains("known-at 6"), "{}", d.message());

        // periods: named codes inside the caveat; the whole book is refused.
        let march_only = base.clone().for_periods(&["FY2026-P03"]).unwrap();
        assert_eq!(reach(&march_only, &named, None), Ok(()));
        let d = reach(&march_only, &book_wide, None).unwrap_err();
        assert!(d.message().contains("every period"), "{}", d.message());
        let april = ["FY2026-P04"];
        let d = reach(
            &march_only,
            &Reach {
                periods: Some(&april),
                ..named
            },
            None,
        )
        .unwrap_err();
        assert!(d.message().contains("`FY2026-P04`"), "{}", d.message());

        // effective: a bounded reach at or before the date; unbounded refuses.
        let through_100 = base.clone().effective_through(DateDay(100));
        assert_eq!(reach(&through_100, &named, None), Ok(()));
        for through in [Some(DateDay(101)), None] {
            let d = reach(&through_100, &Reach { through, ..named }, None).unwrap_err();
            assert!(
                d.message().contains("`effective` caveat"),
                "{}",
                d.message()
            );
        }

        // branch: the named branch only; a trunk-confined token reaches trunk.
        let drafted = base.clone().on_branch(Id128([7; 16])).unwrap();
        let d = reach(&drafted, &named, None).unwrap_err();
        // Drafts exist (fa-s7x): the fix names the command the Agent runs
        // and the one its independent approver runs.
        assert!(
            d.fix().contains("fa draft plan <name> --intent <file>")
                && d.fix()
                    .contains("fa draft promote <name> --as <approver> --yes"),
            "{}",
            d.fix()
        );
        let on_draft = Reach {
            branch: Some(Id128([7; 16])),
            ..named
        };
        assert_eq!(reach(&drafted, &on_draft, None), Ok(()));
        assert!(
            reach(
                &drafted,
                &Reach {
                    branch: None,
                    ..named
                },
                None
            )
            .is_err()
        );
        let trunk_only = base.clone().on_branch(Id128::TRUNK).unwrap();
        assert_eq!(reach(&trunk_only, &book_wide, None), Ok(()));

        // accounts: judged against the compiled scope; uncompiled admits nothing.
        let tree = base.for_accounts(&["6100"]).unwrap();
        let scope = AccountScope::compiled([VId(61), VId(611)].into_iter().collect());
        let legs = [VId(611), VId(61)];
        let in_tree = Reach {
            accounts: Some(&legs),
            ..named
        };
        assert_eq!(reach(&tree, &in_tree, Some(&scope)), Ok(()));
        assert!(reach(&tree, &in_tree, None).is_err());
        let cross = [VId(611), VId(10)];
        let d = reach(
            &tree,
            &Reach {
                accounts: Some(&cross),
                ..named
            },
            Some(&scope),
        )
        .unwrap_err();
        assert!(
            d.message().contains(&format!("account {:032x}", 10)),
            "{}",
            d.message()
        );
        let d = reach(&tree, &named, Some(&scope)).unwrap_err();
        assert!(d.message().contains("every account"), "{}", d.message());
    }

    #[test]
    fn admit_refuses_a_scoped_token_on_the_whole_book_after_the_base_checks() {
        let legs = [(USD, 10), (USD, 10)];
        let scoped = Capability::embedded(VId(1), &["post"])
            .unwrap()
            .for_periods(&["FY2026-P03"])
            .unwrap();
        let d = admit(&scoped, &intent(VId(1), &legs)).unwrap_err();
        assert_eq!((d.code(), d.kind()), ("FA-REF-011", "out_of_scope"));
        // The holder and the op are judged before the reach.
        assert_eq!(
            admit(&scoped, &intent(VId(2), &legs)).unwrap_err().kind(),
            "not_holder"
        );
        let march = ["FY2026-P03"];
        let r = Reach {
            branch: Some(Id128::TRUNK),
            observes: Observes::Head,
            periods: Some(&march),
            through: Some(DateDay(0)),
            accounts: None,
        };
        assert_eq!(
            admit_within(&scoped, &intent(VId(1), &legs), &r, None),
            Ok(())
        );
    }

    #[test]
    fn reads_are_admitted_for_the_holder_holding_read_in_its_books() {
        let reader = Capability::embedded(VId(1), &["read"]).unwrap();
        assert_eq!(admit_read(&reader, VId(1), BOOK), Ok(()));
        assert_eq!(
            admit_read(&reader, VId(2), BOOK).unwrap_err().kind(),
            "not_holder"
        );
        let poster = Capability::embedded(VId(1), &["post"]).unwrap();
        assert_eq!(
            admit_read(&poster, VId(1), BOOK).unwrap_err().kind(),
            "missing_op"
        );
        let elsewhere = reader.for_books(&[Id128([5; 16])]).unwrap();
        assert_eq!(
            admit_read(&elsewhere, VId(1), BOOK).unwrap_err().kind(),
            "out_of_scope"
        );
        // An Agent reads trunk: its confinement is on writes.
        let agent = Capability::new(VId(1), Profile::Agent, &[Op::Read], VId(9)).unwrap();
        assert_eq!(admit_read(&agent, VId(1), BOOK), Ok(()));
    }

    #[test]
    fn expiry_is_a_strict_commit_sequence_bound() {
        let cap = Capability::embedded(VId(1), &["post"])
            .unwrap()
            .expiring_at(CommitSeq(10));
        assert_eq!(current(&cap, CommitSeq(9)), Ok(()));
        let d = current(&cap, CommitSeq(10)).unwrap_err();
        assert_eq!((d.code(), d.kind()), ("FA-REF-014", "expired"));
        assert!(current(&cap, CommitSeq(11)).is_err());
        let forever = Capability::embedded(VId(1), &["post"]).unwrap();
        assert_eq!(current(&forever, CommitSeq(u64::MAX)), Ok(()));
    }

    #[test]
    fn an_agent_can_read_trunk_but_still_cannot_write_it() {
        // A ceiling must be positive (`BadCeiling` otherwise); the trunk
        // refusal below is the Agent profile's, not the ceiling's.
        let agent = Capability::new(VId(5), Profile::Agent, &[Op::Read, Op::Post], VId(1))
            .unwrap()
            .for_books(&[BOOK])
            .unwrap()
            .with_ceiling(USD, 1)
            .unwrap();
        assert_eq!(admit_read(&agent, VId(5), BOOK), Ok(()));
        assert_eq!(current(&agent, CommitSeq(42)), Ok(()));
        assert_eq!(
            admit(&agent, &intent(VId(5), &[(USD, 1)])).unwrap_err(),
            Denial::AgentOnTrunk
        );
    }

    /// Planning lifts only the Agent's trunk denial (plan §15.3): the
    /// holder, op, book and ceiling checks still run in the same order, and
    /// committing re-admits through [`admit_base_for_post`], which still refuses.
    #[test]
    fn an_agent_may_plan_on_trunk_within_every_other_admission_check() {
        let agent = Capability::new(VId(5), Profile::Agent, &[Op::Read, Op::Post], VId(1))
            .unwrap()
            .for_books(&[BOOK])
            .unwrap()
            .with_ceiling(USD, 10)
            .unwrap();
        assert_eq!(
            admit_base_for_plan(&agent, &intent(VId(5), &[(USD, 10)])),
            Ok(())
        );
        assert_eq!(
            admit_base(&agent, &intent(VId(5), &[(USD, 10)])).unwrap_err(),
            Denial::AgentOnTrunk
        );
        assert_eq!(
            admit_base_for_plan(&agent, &intent(VId(6), &[(USD, 10)])).unwrap_err(),
            Denial::NotHolder {
                holder: VId(5),
                principal: VId(6),
            }
        );
        assert!(matches!(
            admit_base_for_plan(&agent, &intent(VId(5), &[(USD, 11)])).unwrap_err(),
            Denial::CeilingExceeded { leg: 0, .. }
        ));
        let reader = Capability::new(VId(5), Profile::Agent, &[Op::Read], VId(1))
            .unwrap()
            .for_books(&[BOOK])
            .unwrap();
        assert_eq!(
            admit_base_for_plan(&reader, &intent(VId(5), &[(USD, 1)]))
                .unwrap_err()
                .kind(),
            "missing_op"
        );
    }

    #[test]
    fn requires_dry_run_admits_reads_and_posting_rehearsal_but_no_unrehearsed_control() {
        let ordinary = Capability::new(VId(5), Profile::Human, &Op::ALL, VId(1)).unwrap();
        let capability = ordinary.clone().with_requires_dry_run();
        assert_eq!(admit_read(&capability, VId(5), BOOK), Ok(()));
        for op in Op::ALL {
            let intent = Intent {
                op,
                ..intent(VId(5), &[])
            };
            assert_eq!(admit(&ordinary, &intent), Ok(()), "unflagged {op}");
            let denial = admit(&capability, &intent).unwrap_err();
            assert!(matches!(
                denial,
                Denial::OutOfScope {
                    caveat: "requires_dry_run",
                    ..
                }
            ));
            assert!(denial.fix().contains("verified plan"));
            if op == Op::Post {
                assert_eq!(admit_base_for_post(&capability, &intent), Ok(()));
                assert_eq!(admit_for_post(&capability, &intent), Ok(()));
                assert_eq!(admit_base_for_plan(&capability, &intent), Ok(()));
            } else {
                for denied in [
                    admit_base_for_post(&capability, &intent).unwrap_err(),
                    admit_for_post(&capability, &intent).unwrap_err(),
                ] {
                    assert_eq!((denied.code(), denied.exit()), ("FA-REF-011", 7));
                    assert!(denied.message().contains("requires_dry_run"));
                }
            }
        }
        let agent = Capability::new(VId(5), Profile::Agent, &[Op::Read, Op::Post], VId(1)).unwrap();
        assert_eq!(admit_read(&agent, VId(5), BOOK), Ok(()));
        assert_eq!(admit_base_for_plan(&agent, &intent(VId(5), &[])), Ok(()));
        assert_eq!(
            admit_for_post(&agent, &intent(VId(5), &[])),
            Err(Denial::AgentOnTrunk)
        );
    }

    #[test]
    fn read_admission_requires_the_actor_read_op_and_book_in_that_order() {
        let other = Id128([5; 16]);
        let writer = Capability::new(VId(5), Profile::Agent, &[Op::Post], VId(1))
            .unwrap()
            .for_books(&[BOOK])
            .unwrap();
        assert_eq!(
            admit_read(&writer, VId(6), other).unwrap_err(),
            Denial::NotHolder {
                holder: VId(5),
                principal: VId(6),
            }
        );
        let missing = admit_read(&writer, VId(5), other).unwrap_err();
        assert_eq!(
            (missing.code(), missing.kind()),
            ("FA-REF-011", "missing_op")
        );
        let reader = Capability::new(VId(5), Profile::Agent, &[Op::Read], VId(1))
            .unwrap()
            .for_books(&[BOOK])
            .unwrap()
            .expiring_at(CommitSeq(10));
        assert_eq!(
            admit_read(&reader, VId(5), other).unwrap_err(),
            Denial::OutOfScope {
                caveat: "books",
                value: other.to_hex(),
            }
        );
        assert_eq!(admit_read(&reader, VId(5), BOOK), Ok(()));
        assert_eq!(current(&reader, CommitSeq(9)), Ok(()));
        assert_eq!(
            current(&reader, CommitSeq(10)).unwrap_err(),
            Denial::Expired {
                expires_at: CommitSeq(10),
                at: CommitSeq(10),
            }
        );
    }
}
