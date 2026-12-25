//! XBRL instance emission, in-house taxonomy/linkbase XML parsing, statement
//! concept mapping, and calculation-linkbase validation (plan §12.1, §12.6,
//! §16.3, beads `fa-npi` and `fa-faim`).
//!
//! Validates every summation-item arc (`weight ∈ {-1, +1}`) in a statement's
//! calculation linkbase against the reported XBRL instance facts in exact
//! fixed-scale integer arithmetic. A failed calculation check is a
//! statement-definition or concept-mapping defect and fails the gate.

mod activity;
pub use activity::{XbrlIncomeAttribution, XbrlReportInputs, read_xbrl_income_attribution};

use std::collections::{BTreeMap, BTreeSet};

use fa_model::{AccountType, DecodeError, EncodeError, Oid, Reader, Writer, domain_digest};
use fa_money::UnitId;
use fa_time::DateDay;

use crate::{
    ExportCoordinate, FormatError, FormatJournal, UnitCatalog, format_exact_decimal, hex_decode,
    hex_encode, parse_exact_decimal,
    saft::{xml_escape, xml_unescape},
};

/// Vendored US-GAAP 2026 small-company taxonomy schema (`us_gaap_2026_small_company.xsd`).
pub const EMBEDDED_US_GAAP_2026_SMALL_COMPANY_XSD: &str =
    include_str!("../corpora/us_gaap_2026_small_company.xsd");

/// Vendored US-GAAP 2026 small-company calculation linkbase (`us_gaap_2026_small_company_cal.xml`).
pub const EMBEDDED_US_GAAP_2026_SMALL_COMPANY_CAL_XML: &str =
    include_str!("../corpora/us_gaap_2026_small_company_cal.xml");

const EQUITY_PROFILE: &str = "parent-minority-v1";
const EQUITY_ROLE: &str = "http://frankenaccounting.org/role/TypeLevelStatementsEquityV2";

/// The accounts assigned the registered `noncontrolling_interest` role at
/// the journal's recorded coordinate. Account codes and names never imply
/// this attribution. The caller supplies the historical, authorized role fold.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct XbrlEquityAttribution {
    pub noncontrolling_accounts: BTreeSet<String>,
}

impl XbrlEquityAttribution {
    fn encoded_accounts(&self) -> String {
        self.noncontrolling_accounts
            .iter()
            .map(|code| hex_encode(code.as_bytes()))
            .collect::<Vec<_>>()
            .join(",")
    }

    fn digest(&self, coordinate: &ExportCoordinate) -> [u8; 32] {
        fa_model::domain_digest(
            b"fa:xbrl-equity-attribution:v1",
            &[
                &coordinate.certificate_digest,
                self.encoded_accounts().as_bytes(),
            ],
        )
    }

    fn validate(&self, journal: &FormatJournal) -> Result<(), FormatError> {
        for code in &self.noncontrolling_accounts {
            let account = journal
                .accounts
                .iter()
                .find(|account| account.code == *code)
                .ok_or_else(|| FormatError::UnknownAccount {
                    format: "xbrl_equity_attribution_v1",
                    account_code: code.clone(),
                })?;
            if account.account_type != AccountType::EQUITY {
                return Err(equity_error(format!(
                    "noncontrolling interest account {code:?} is not an Equity account"
                )));
            }
        }
        Ok(())
    }
}

fn equity_error(detail: impl Into<String>) -> FormatError {
    FormatError::Parse {
        format: "xbrl_equity_attribution_v1",
        detail: detail.into(),
    }
}

fn coordinate_comment(xml: &str) -> Result<&str, FormatError> {
    // Book names are escaped text, not physical-line delimiters. Preserve
    // their embedded newlines in the existing certificate encoding.
    let mut start = None;
    let mut line_start = 0;
    for raw_line in xml.split_inclusive('\n') {
        let line = raw_line.trim_start();
        if line.starts_with("<!-- fa:xbrl-coordinate ") {
            if start.is_some() {
                return Err(equity_error(
                    "multiple fa:xbrl-coordinate certificate comments",
                ));
            }
            start = Some(line_start + raw_line.len() - line.len());
        }
        line_start += raw_line.len();
    }
    let start =
        start.ok_or_else(|| equity_error("missing fa:xbrl-coordinate certificate comment"))?;
    let end = xml[start..]
        .find("-->")
        .ok_or_else(|| equity_error("unterminated fa:xbrl-coordinate certificate comment"))?;
    Ok(&xml[start..start + end + 3])
}

/// Read the export's declared equity profile. This is content, not authority:
/// verification against a book must obtain its own role fold at the saved
/// coordinate. `None` identifies the historical type-level encoding.
pub fn read_xbrl_equity_attribution(
    xml: &str,
) -> Result<Option<XbrlEquityAttribution>, FormatError> {
    let comment = coordinate_comment(xml)?;
    let Some(profile) = extract_xml_attr(comment, "equity_profile") else {
        if extract_xml_attr(comment, "noncontrolling_accounts").is_some()
            || extract_xml_attr(comment, "equity_attribution_digest").is_some()
        {
            return Err(equity_error("equity metadata has no versioned profile"));
        }
        return Ok(None);
    };
    if profile != EQUITY_PROFILE {
        return Err(equity_error(format!(
            "unsupported equity profile {profile:?}"
        )));
    }
    let encoded = extract_xml_attr(comment, "noncontrolling_accounts")
        .ok_or_else(|| equity_error("missing noncontrolling_accounts"))?;
    let mut attribution = XbrlEquityAttribution::default();
    if !encoded.is_empty() {
        for item in encoded.split(',') {
            if item.is_empty() || !item.len().is_multiple_of(2) || !item.is_ascii() {
                return Err(equity_error("noncanonical noncontrolling account encoding"));
            }
            let bytes = item
                .as_bytes()
                .as_chunks::<2>()
                .0
                .iter()
                .map(|pair| {
                    let hi = (pair[0] as char).to_digit(16);
                    let lo = (pair[1] as char).to_digit(16);
                    match (hi, lo) {
                        (Some(hi), Some(lo)) => Ok((hi * 16 + lo) as u8),
                        _ => Err(equity_error("noncontrolling account is not hex")),
                    }
                })
                .collect::<Result<Vec<_>, _>>()?;
            let code = String::from_utf8(bytes)
                .map_err(|_| equity_error("noncontrolling account is not UTF-8"))?;
            if !attribution.noncontrolling_accounts.insert(code) {
                return Err(equity_error("duplicate noncontrolling account"));
            }
        }
    }
    if attribution.encoded_accounts() != encoded {
        return Err(equity_error(
            "noncontrolling accounts are not canonically ordered",
        ));
    }
    Ok(Some(attribution))
}

pub const STATEMENT_XBRL_MAPPING_FORMAT: &[u8] = b"fa:statement-xbrl-mapping:v1";
const MAX_XBRL_CONCEPT_BINDINGS: usize = 128;

/// XBRL 2.1 period type for a monetary taxonomy concept (`instant` or `duration`, plan §12.6, `fa-faim`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum XbrlPeriodType {
    Instant,
    Duration,
}

impl XbrlPeriodType {
    #[must_use]
    pub const fn tag(self) -> u8 {
        match self {
            Self::Instant => 1,
            Self::Duration => 2,
        }
    }

    pub fn from_tag(tag: u8, r: &Reader<'_>) -> Result<Self, DecodeError> {
        match tag {
            1 => Ok(Self::Instant),
            2 => Ok(Self::Duration),
            _ => Err(r.bad_tag("xbrl_period_type", tag)),
        }
    }
}

/// XBRL 2.1 natural balance attribute (`debit` or `credit`) on a monetary concept.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum XbrlBalanceSide {
    Debit,
    Credit,
}

impl XbrlBalanceSide {
    #[must_use]
    pub const fn tag(self) -> u8 {
        match self {
            Self::Debit => 1,
            Self::Credit => 2,
        }
    }

    pub fn from_tag(tag: u8, r: &Reader<'_>) -> Result<Self, DecodeError> {
        match tag {
            1 => Ok(Self::Debit),
            2 => Ok(Self::Credit),
            _ => Err(r.bad_tag("xbrl_balance_side", tag)),
        }
    }
}

/// Maps one statement definition line (`line_code`) to an XBRL taxonomy concept QName (`us-gaap:...`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct XbrlConceptBinding {
    pub line_code: String,
    pub concept: String,
    pub period_type: XbrlPeriodType,
    pub balance_side: Option<XbrlBalanceSide>,
}

/// Mapping from a statement definition's line codes to XBRL taxonomy concepts
/// and calculation-linkbase role URI (plan §12.6, §16.3, bead `fa-faim`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct StatementXbrlMapping {
    pub mapping_id: String,
    pub statement_definition_name: String,
    pub taxonomy_namespace: String,
    pub taxonomy_schema_href: String,
    pub role_uri: String,
    pub bindings: Vec<XbrlConceptBinding>,
}

impl StatementXbrlMapping {
    pub fn canonical_bytes(&self) -> Result<Vec<u8>, EncodeError> {
        let mut w = Writer::new();
        w.fixed(STATEMENT_XBRL_MAPPING_FORMAT)
            .str(&self.mapping_id)
            .str(&self.statement_definition_name)
            .str(&self.taxonomy_namespace)
            .str(&self.taxonomy_schema_href)
            .str(&self.role_uri)
            .list(&self.bindings, |w, b| {
                w.str(&b.line_code)
                    .str(&b.concept)
                    .u8(b.period_type.tag())
                    .opt(b.balance_side.as_ref(), |w, side| {
                        w.u8(side.tag());
                    });
            });
        w.finish()
    }

    pub fn digest(&self) -> Result<Oid, EncodeError> {
        Ok(Oid(domain_digest(
            STATEMENT_XBRL_MAPPING_FORMAT,
            &[&self.canonical_bytes()?],
        )))
    }

    pub fn decode_canonical(bytes: &[u8]) -> Result<Self, FormatError> {
        let map_decode = |e: DecodeError| FormatError::Parse {
            format: "statement_xbrl_mapping_v1",
            detail: e.to_string(),
        };
        let mut r = Reader::new(bytes);
        let magic = r
            .fixed::<{ STATEMENT_XBRL_MAPPING_FORMAT.len() }>("xbrl_mapping.magic")
            .map_err(map_decode)?;
        if magic != STATEMENT_XBRL_MAPPING_FORMAT {
            return Err(FormatError::Parse {
                format: "statement_xbrl_mapping_v1",
                detail: "unknown statement XBRL mapping header".into(),
            });
        }
        let mapping_id = r.str(256, "mapping_id").map_err(map_decode)?.to_string();
        let statement_definition_name = r
            .str(256, "statement_definition_name")
            .map_err(map_decode)?
            .to_string();
        let taxonomy_namespace = r
            .str(256, "taxonomy_namespace")
            .map_err(map_decode)?
            .to_string();
        let taxonomy_schema_href = r
            .str(256, "taxonomy_schema_href")
            .map_err(map_decode)?
            .to_string();
        let role_uri = r.str(256, "role_uri").map_err(map_decode)?.to_string();
        let bindings = r
            .list(MAX_XBRL_CONCEPT_BINDINGS, "bindings", |r| {
                let line_code = r.str(64, "line_code")?.to_string();
                let concept = r.str(256, "concept")?.to_string();
                let period_type_tag = r.u8("period_type")?;
                let period_type = XbrlPeriodType::from_tag(period_type_tag, r)?;
                let balance_side = r.opt("balance_side", |r| {
                    let tag = r.u8("balance_side.tag")?;
                    XbrlBalanceSide::from_tag(tag, r)
                })?;
                Ok(XbrlConceptBinding {
                    line_code,
                    concept,
                    period_type,
                    balance_side,
                })
            })
            .map_err(map_decode)?;
        r.finish().map_err(map_decode)?;
        Ok(Self {
            mapping_id,
            statement_definition_name,
            taxonomy_namespace,
            taxonomy_schema_href,
            role_uri,
            bindings,
        })
    }
    /// Standard US-GAAP concept mapping for FrankenAccounting's built-in type-level Balance Sheet.
    ///
    /// Element names are cited from the published FASB US-GAAP Financial Reporting Taxonomy
    /// (`http://fasb.org/us-gaap/2026`, Statement of Financial Position — Classified `104000`):
    /// - `unclosed_earnings` binds to `us-gaap:RetainedEarningsAccumulatedDeficit`
    ///   (`xbrli:monetaryItemType`, `xbrli:periodType="instant"`, `xbrli:balance="credit"`).
    pub fn us_gaap_type_level_balance_sheet() -> Self {
        let b = |line_code: &str, concept: &str, side: XbrlBalanceSide| XbrlConceptBinding {
            line_code: line_code.into(),
            concept: concept.into(),
            period_type: XbrlPeriodType::Instant,
            balance_side: Some(side),
        };
        Self {
            mapping_id: "fa_xbrl_us_gaap_type_level_balance_sheet_v1".into(),
            statement_definition_name: "balance-sheet".into(),
            taxonomy_namespace: "http://fasb.org/us-gaap/2026".into(),
            taxonomy_schema_href: "us_gaap_2026_small_company.xsd".into(),
            role_uri: "http://frankenaccounting.org/role/TypeLevelStatements".into(),
            bindings: vec![
                b("assets", "us-gaap:Assets", XbrlBalanceSide::Debit),
                b(
                    "liabilities",
                    "us-gaap:Liabilities",
                    XbrlBalanceSide::Credit,
                ),
                b(
                    "equity",
                    "us-gaap:StockholdersEquity",
                    XbrlBalanceSide::Credit,
                ),
                b(
                    "unclosed_earnings",
                    "us-gaap:RetainedEarningsAccumulatedDeficit",
                    XbrlBalanceSide::Credit,
                ),
                b(
                    "total_equity",
                    "us-gaap:StockholdersEquityIncludingPortionAttributableToNoncontrollingInterest",
                    XbrlBalanceSide::Credit,
                ),
                b(
                    "liabilities_and_equity",
                    "us-gaap:LiabilitiesAndStockholdersEquity",
                    XbrlBalanceSide::Credit,
                ),
            ],
        }
    }

    /// Parent equity includes the unclosed earnings; minority equity is a
    /// separate registered-role fold. Unclosed earnings alone are not an
    /// accumulated retained-earnings balance and have no standalone fact here.
    pub fn us_gaap_attributed_balance_sheet() -> Self {
        let mut mapping = Self::us_gaap_type_level_balance_sheet();
        mapping.mapping_id = "fa_xbrl_us_gaap_attributed_balance_sheet_v1".into();
        mapping.role_uri = EQUITY_ROLE.into();
        mapping
            .bindings
            .retain(|binding| binding.line_code != "unclosed_earnings");
        mapping.bindings.push(XbrlConceptBinding {
            line_code: "noncontrolling_interest".into(),
            concept: "us-gaap:MinorityInterest".into(),
            period_type: XbrlPeriodType::Instant,
            balance_side: Some(XbrlBalanceSide::Credit),
        });
        mapping
    }

    /// Standard US-GAAP concept mapping for FrankenAccounting's built-in type-level Income Statement.
    pub fn us_gaap_type_level_income_statement() -> Self {
        let b = |line_code: &str, concept: &str, side: XbrlBalanceSide| XbrlConceptBinding {
            line_code: line_code.into(),
            concept: concept.into(),
            period_type: XbrlPeriodType::Duration,
            balance_side: Some(side),
        };
        Self {
            mapping_id: "fa_xbrl_us_gaap_type_level_income_statement_v1".into(),
            statement_definition_name: "income-statement".into(),
            taxonomy_namespace: "http://fasb.org/us-gaap/2026".into(),
            taxonomy_schema_href: "us_gaap_2026_small_company.xsd".into(),
            role_uri: "http://frankenaccounting.org/role/TypeLevelStatements".into(),
            bindings: vec![
                b("revenue", "us-gaap:Revenues", XbrlBalanceSide::Credit),
                b(
                    "expense",
                    "us-gaap:OperatingExpenses",
                    XbrlBalanceSide::Debit,
                ),
                b(
                    "net_income",
                    "us-gaap:NetIncomeLoss",
                    XbrlBalanceSide::Credit,
                ),
            ],
        }
    }

    /// Income activity with the NCI allocation presented separately. FASB's
    /// Other Comprehensive Income implementation guide identifies ProfitLoss
    /// as group profit, NetIncomeLoss as parent profit, and the NCI amount as
    /// a debit-normal attribution, not an operating expense.
    pub fn us_gaap_income_activity() -> Self {
        let mut mapping = Self::us_gaap_type_level_income_statement();
        mapping.mapping_id = "fa_xbrl_us_gaap_income_activity_v2".into();
        mapping.role_uri = activity::INCOME_ROLE.into();
        mapping.bindings.extend([
            XbrlConceptBinding {
                line_code: "group_profit".into(),
                concept: "us-gaap:ProfitLoss".into(),
                period_type: XbrlPeriodType::Duration,
                balance_side: Some(XbrlBalanceSide::Credit),
            },
            XbrlConceptBinding {
                line_code: "noncontrolling_income".into(),
                concept: "us-gaap:NetIncomeLossAttributableToNoncontrollingInterest".into(),
                period_type: XbrlPeriodType::Duration,
                balance_side: Some(XbrlBalanceSide::Debit),
            },
        ]);
        mapping
    }

    /// US-GAAP small-company classified Balance Sheet concept mapping (`StatementOfFinancialPositionClassified`).
    pub fn us_gaap_small_company_balance_sheet() -> Self {
        let b = |line_code: &str, concept: &str, side: XbrlBalanceSide| XbrlConceptBinding {
            line_code: line_code.into(),
            concept: concept.into(),
            period_type: XbrlPeriodType::Instant,
            balance_side: Some(side),
        };
        Self {
            mapping_id: "fa_xbrl_us_gaap_small_company_balance_sheet_v1".into(),
            statement_definition_name: "us_gaap_small_company_balance_sheet".into(),
            taxonomy_namespace: "http://fasb.org/us-gaap/2026".into(),
            taxonomy_schema_href: "us_gaap_2026_small_company.xsd".into(),
            role_uri:
                "http://fasb.org/us-gaap/role/statement/StatementOfFinancialPositionClassified"
                    .into(),
            bindings: vec![
                b(
                    "cash",
                    "us-gaap:CashAndCashEquivalentsAtCarryingValue",
                    XbrlBalanceSide::Debit,
                ),
                b(
                    "accounts_receivable",
                    "us-gaap:AccountsReceivableNetCurrent",
                    XbrlBalanceSide::Debit,
                ),
                b("inventory", "us-gaap:InventoryNet", XbrlBalanceSide::Debit),
                b(
                    "current_assets",
                    "us-gaap:AssetsCurrent",
                    XbrlBalanceSide::Debit,
                ),
                b(
                    "ppe_net",
                    "us-gaap:PropertyPlantAndEquipmentNet",
                    XbrlBalanceSide::Debit,
                ),
                b(
                    "noncurrent_assets",
                    "us-gaap:AssetsNoncurrent",
                    XbrlBalanceSide::Debit,
                ),
                b("total_assets", "us-gaap:Assets", XbrlBalanceSide::Debit),
                b(
                    "accounts_payable",
                    "us-gaap:AccountsPayableCurrent",
                    XbrlBalanceSide::Credit,
                ),
                b(
                    "accrued_liabilities",
                    "us-gaap:AccruedLiabilitiesCurrent",
                    XbrlBalanceSide::Credit,
                ),
                b(
                    "current_liabilities",
                    "us-gaap:LiabilitiesCurrent",
                    XbrlBalanceSide::Credit,
                ),
                b(
                    "long_term_debt",
                    "us-gaap:LongTermDebtNoncurrent",
                    XbrlBalanceSide::Credit,
                ),
                b(
                    "noncurrent_liabilities",
                    "us-gaap:LiabilitiesNoncurrent",
                    XbrlBalanceSide::Credit,
                ),
                b(
                    "total_liabilities",
                    "us-gaap:Liabilities",
                    XbrlBalanceSide::Credit,
                ),
                b(
                    "common_stock",
                    "us-gaap:CommonStockValue",
                    XbrlBalanceSide::Credit,
                ),
                b(
                    "retained_earnings",
                    "us-gaap:RetainedEarningsAccumulatedDeficit",
                    XbrlBalanceSide::Credit,
                ),
                b(
                    "total_equity",
                    "us-gaap:StockholdersEquity",
                    XbrlBalanceSide::Credit,
                ),
                b(
                    "liabilities_and_equity",
                    "us-gaap:LiabilitiesAndStockholdersEquity",
                    XbrlBalanceSide::Credit,
                ),
            ],
        }
    }

    /// US-GAAP small-company multi-step Income Statement concept mapping (`StatementOfIncome`).
    pub fn us_gaap_small_company_income_statement() -> Self {
        let b = |line_code: &str, concept: &str, side: XbrlBalanceSide| XbrlConceptBinding {
            line_code: line_code.into(),
            concept: concept.into(),
            period_type: XbrlPeriodType::Duration,
            balance_side: Some(side),
        };
        Self {
            mapping_id: "fa_xbrl_us_gaap_small_company_income_statement_v1".into(),
            statement_definition_name: "us_gaap_small_company_income_statement".into(),
            taxonomy_namespace: "http://fasb.org/us-gaap/2026".into(),
            taxonomy_schema_href: "us_gaap_2026_small_company.xsd".into(),
            role_uri: "http://fasb.org/us-gaap/role/statement/StatementOfIncome".into(),
            bindings: vec![
                b("revenues", "us-gaap:Revenues", XbrlBalanceSide::Credit),
                b(
                    "cogs",
                    "us-gaap:CostOfGoodsAndServicesSold",
                    XbrlBalanceSide::Debit,
                ),
                b(
                    "gross_profit",
                    "us-gaap:GrossProfit",
                    XbrlBalanceSide::Credit,
                ),
                b(
                    "operating_expenses",
                    "us-gaap:OperatingExpenses",
                    XbrlBalanceSide::Debit,
                ),
                b(
                    "operating_income",
                    "us-gaap:OperatingIncomeLoss",
                    XbrlBalanceSide::Credit,
                ),
                b(
                    "income_tax_expense",
                    "us-gaap:IncomeTaxExpenseBenefit",
                    XbrlBalanceSide::Debit,
                ),
                b(
                    "net_income",
                    "us-gaap:NetIncomeLoss",
                    XbrlBalanceSide::Credit,
                ),
            ],
        }
    }
}

/// One evaluated statement line (`(line_code, unit_id) -> amounts per column`) ready for XBRL mapping.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EvaluatedStatementLine {
    pub code: String,
    pub unit_id: u32,
    pub amounts: Vec<i128>,
}

/// Evaluated statement input for [`export_statement_lines_to_xbrl`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EvaluatedStatementForXbrl {
    pub definition_name: String,
    pub column_labels: Vec<String>,
    pub period_end: DateDay,
    pub lines: Vec<EvaluatedStatementLine>,
}

/// One weighted summation arc in an XBRL calculation linkbase (`parent = Σ weight_i * child_i`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct XbrlCalculationArc {
    pub parent_concept: String,
    pub child_concept: String,
    /// XBRL 2.1 calculation weight (`+1` or `-1`).
    pub weight: i8,
    pub order: u32,
}

/// An XBRL calculation linkbase for a financial statement role.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct XbrlCalculationLinkbase {
    pub role_uri: String,
    pub arcs: Vec<XbrlCalculationArc>,
}

/// One monetary concept element parsed from a vendored XBRL taxonomy schema (`.xsd`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct XbrlTaxonomyConcept {
    pub id: String,
    pub name: String,
    pub qname: String,
    pub period_type: XbrlPeriodType,
    pub balance_side: Option<XbrlBalanceSide>,
}

/// Parsed XBRL taxonomy schema (`.xsd`) holding target namespace and declared monetary concepts.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct XbrlTaxonomySchema {
    pub target_namespace: String,
    pub prefix: String,
    pub concepts: BTreeMap<String, XbrlTaxonomyConcept>,
}

/// One reported monetary fact in an XBRL instance document.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct XbrlFact {
    pub concept: String,
    pub context_ref: String,
    pub unit_code: String,
    pub scale: u8,
    pub mantissa: i128,
}

/// An XBRL instance document with its reported facts.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct XbrlInstance {
    pub entity_identifier: String,
    pub period_start: Option<String>,
    pub period_end: String,
    pub facts: Vec<XbrlFact>,
}

/// Detailed audit log row for one parent concept calculation check (`fa-faim`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct XbrlCalculationCheckRow {
    pub role_uri: String,
    pub context_ref: String,
    pub unit_code: String,
    pub concept: String,
    /// Common decimal scale of all three mantissas in this check.
    pub scale: u8,
    pub computed_mantissa: i128,
    pub reported_mantissa: i128,
    pub delta_mantissa: i128,
    pub passed: bool,
}

impl XbrlCalculationCheckRow {
    /// Deterministic greppable log line (`concept=... computed=... reported=... delta=...`).
    pub fn to_log_line(&self) -> String {
        format!(
            "xbrl_calc_check role={} context={} unit={} concept={} scale={} computed={} reported={} delta={} status={}",
            self.role_uri,
            self.context_ref,
            self.unit_code,
            self.concept,
            self.scale,
            self.computed_mantissa,
            self.reported_mantissa,
            self.delta_mantissa,
            if self.passed { "PASS" } else { "FAIL" }
        )
    }
}

/// Detailed validation report produced by [`validate_calculation_linkbase_detailed`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct XbrlValidationReport {
    pub role_uri: String,
    pub checks_passed: usize,
    pub rows: Vec<XbrlCalculationCheckRow>,
}

impl XbrlValidationReport {
    pub fn log_lines(&self) -> Vec<String> {
        self.rows
            .iter()
            .map(XbrlCalculationCheckRow::to_log_line)
            .collect()
    }
}

impl XbrlTaxonomySchema {
    /// Parse the vendored US-GAAP 2026 small-company taxonomy schema (`us_gaap_2026_small_company.xsd`).
    pub fn embedded_us_gaap_small_company() -> Result<Self, FormatError> {
        parse_xbrl_taxonomy_schema_xml(EMBEDDED_US_GAAP_2026_SMALL_COMPANY_XSD)
    }
}

impl XbrlCalculationLinkbase {
    /// Parse all calculation linkbases from the vendored US-GAAP 2026 small-company linkbase XML.
    pub fn embedded_us_gaap_small_company() -> Result<Vec<Self>, FormatError> {
        parse_xbrl_calculation_linkbase_xml(EMBEDDED_US_GAAP_2026_SMALL_COMPANY_CAL_XML)
    }

    /// Look up one calculation linkbase role from the vendored US-GAAP 2026 small-company linkbase XML.
    pub fn embedded_for_role(role_uri: &str) -> Result<Self, FormatError> {
        let all = Self::embedded_us_gaap_small_company()?;
        all.into_iter()
            .find(|lb| lb.role_uri == role_uri)
            .ok_or_else(|| FormatError::Parse {
                format: "xbrl_calculation_linkbase",
                detail: format!("unknown calculation linkbase role URI {role_uri:?}"),
            })
    }

    /// Standard US-GAAP / IFRS Balance Sheet calculation linkbase:
    /// - `Assets = CurrentAssets + NoncurrentAssets`
    /// - `LiabilitiesAndStockholdersEquity = Liabilities + StockholdersEquity`
    pub fn standard_balance_sheet() -> Self {
        Self {
            role_uri: "http://frankenaccounting.org/role/BalanceSheet".to_owned(),
            arcs: vec![
                XbrlCalculationArc {
                    parent_concept: "us-gaap:Assets".to_owned(),
                    child_concept: "us-gaap:CurrentAssets".to_owned(),
                    weight: 1,
                    order: 10,
                },
                XbrlCalculationArc {
                    parent_concept: "us-gaap:Assets".to_owned(),
                    child_concept: "us-gaap:NoncurrentAssets".to_owned(),
                    weight: 1,
                    order: 20,
                },
                XbrlCalculationArc {
                    parent_concept: "us-gaap:LiabilitiesAndStockholdersEquity".to_owned(),
                    child_concept: "us-gaap:Liabilities".to_owned(),
                    weight: 1,
                    order: 10,
                },
                XbrlCalculationArc {
                    parent_concept: "us-gaap:LiabilitiesAndStockholdersEquity".to_owned(),
                    child_concept: "us-gaap:StockholdersEquity".to_owned(),
                    weight: 1,
                    order: 20,
                },
            ],
        }
    }

    /// Standard US-GAAP / IFRS Income Statement calculation linkbase:
    /// - `GrossProfit = Revenues - CostOfGoodsAndServicesSold`
    /// - `NetIncomeLoss = GrossProfit - OperatingExpenses`
    pub fn standard_income_statement() -> Self {
        Self {
            role_uri: "http://frankenaccounting.org/role/IncomeStatement".to_owned(),
            arcs: vec![
                XbrlCalculationArc {
                    parent_concept: "us-gaap:GrossProfit".to_owned(),
                    child_concept: "us-gaap:Revenues".to_owned(),
                    weight: 1,
                    order: 10,
                },
                XbrlCalculationArc {
                    parent_concept: "us-gaap:GrossProfit".to_owned(),
                    child_concept: "us-gaap:CostOfGoodsAndServicesSold".to_owned(),
                    weight: -1,
                    order: 20,
                },
                XbrlCalculationArc {
                    parent_concept: "us-gaap:NetIncomeLoss".to_owned(),
                    child_concept: "us-gaap:GrossProfit".to_owned(),
                    weight: 1,
                    order: 10,
                },
                XbrlCalculationArc {
                    parent_concept: "us-gaap:NetIncomeLoss".to_owned(),
                    child_concept: "us-gaap:OperatingExpenses".to_owned(),
                    weight: -1,
                    order: 20,
                },
            ],
        }
    }
}

/// Extract an XML attribute `attr="value"` from an opening/self-closing XML tag string.
fn extract_xml_attr<'a>(tag: &'a str, attr: &str) -> Option<&'a str> {
    let mut search_from = 0usize;
    while let Some(rel) = tag[search_from..].find(attr) {
        let pos = search_from + rel;
        let prev_ok = pos == 0
            || tag.as_bytes()[pos - 1].is_ascii_whitespace()
            || tag.as_bytes()[pos - 1] == b'<';
        let after_name = pos + attr.len();
        if prev_ok && tag[after_name..].starts_with("=\"") {
            let val_start = after_name + 2;
            let val_end = tag[val_start..].find('"')? + val_start;
            return Some(&tag[val_start..val_end]);
        }
        search_from = after_name;
    }
    None
}

/// Iterate over `<...>` XML tags (excluding `<?...?>` processing instructions and `<!--...-->` comments).
fn iter_xml_tags(xml: &str) -> Result<Vec<&str>, FormatError> {
    let mut tags = Vec::new();
    let mut rest = xml;
    while let Some(start) = rest.find('<') {
        rest = &rest[start..];
        if rest.starts_with("<!--") {
            let end = rest.find("-->").ok_or_else(|| FormatError::Parse {
                format: "xbrl_xml",
                detail: "unclosed XML comment".into(),
            })?;
            rest = &rest[end + 3..];
            continue;
        }
        if rest.starts_with("<?") {
            let end = rest.find("?>").ok_or_else(|| FormatError::Parse {
                format: "xbrl_xml",
                detail: "unclosed XML processing instruction".into(),
            })?;
            rest = &rest[end + 2..];
            continue;
        }
        let end = rest.find('>').ok_or_else(|| FormatError::Parse {
            format: "xbrl_xml",
            detail: "unclosed XML tag".into(),
        })?;
        tags.push(&rest[..=end]);
        rest = &rest[end + 1..];
    }
    Ok(tags)
}

/// In-house parser for a vendored XBRL 2.1 taxonomy schema (`.xsd`, plan §12.6, `fa-faim`).
pub fn parse_xbrl_taxonomy_schema_xml(xsd: &str) -> Result<XbrlTaxonomySchema, FormatError> {
    let tags = iter_xml_tags(xsd)?;
    let mut target_namespace = String::new();
    let mut prefix = "us-gaap".to_owned();
    let mut concepts = BTreeMap::new();

    for tag in tags {
        if tag.starts_with("<xs:schema") {
            if let Some(ns) = extract_xml_attr(tag, "targetNamespace") {
                target_namespace = xml_unescape(ns);
            }
        } else if tag.starts_with("<xs:element") {
            let id = extract_xml_attr(tag, "id")
                .ok_or_else(|| FormatError::Parse {
                    format: "xbrl_taxonomy_xsd",
                    detail: format!("xs:element missing id attribute: {tag}"),
                })?
                .to_owned();
            let name = extract_xml_attr(tag, "name")
                .ok_or_else(|| FormatError::Parse {
                    format: "xbrl_taxonomy_xsd",
                    detail: format!("xs:element missing name attribute: {tag}"),
                })?
                .to_owned();
            let period_type = match extract_xml_attr(tag, "xbrli:periodType") {
                Some("instant") => XbrlPeriodType::Instant,
                Some("duration") => XbrlPeriodType::Duration,
                other => {
                    return Err(FormatError::Parse {
                        format: "xbrl_taxonomy_xsd",
                        detail: format!(
                            "xs:element {id} has unsupported xbrli:periodType {other:?}"
                        ),
                    });
                }
            };
            let balance_side = match extract_xml_attr(tag, "xbrli:balance") {
                Some("debit") => Some(XbrlBalanceSide::Debit),
                Some("credit") => Some(XbrlBalanceSide::Credit),
                None => None,
                Some(other) => {
                    return Err(FormatError::Parse {
                        format: "xbrl_taxonomy_xsd",
                        detail: format!("xs:element {id} has invalid xbrli:balance {other:?}"),
                    });
                }
            };
            if let Some((pfx, _)) = id.split_once('_') {
                prefix = pfx.to_owned();
            }
            let qname = format!("{prefix}:{name}");
            let concept = XbrlTaxonomyConcept {
                id,
                name,
                qname: qname.clone(),
                period_type,
                balance_side,
            };
            if concepts.insert(qname.clone(), concept).is_some() {
                return Err(FormatError::Parse {
                    format: "xbrl_taxonomy_xsd",
                    detail: format!("duplicate concept {qname} in taxonomy schema"),
                });
            }
        }
    }

    if target_namespace.is_empty() || concepts.is_empty() {
        return Err(FormatError::Parse {
            format: "xbrl_taxonomy_xsd",
            detail: "taxonomy schema missing targetNamespace or concepts".into(),
        });
    }

    Ok(XbrlTaxonomySchema {
        target_namespace,
        prefix,
        concepts,
    })
}

/// In-house parser for a vendored XBRL 2.1 calculation linkbase (`_cal.xml`, plan §12.6, `fa-faim`).
pub fn parse_xbrl_calculation_linkbase_xml(
    xml: &str,
) -> Result<Vec<XbrlCalculationLinkbase>, FormatError> {
    let tags = iter_xml_tags(xml)?;
    let mut linkbases = Vec::new();
    let mut current_role: Option<String> = None;
    let mut locators: BTreeMap<String, String> = BTreeMap::new();
    let mut arcs: Vec<XbrlCalculationArc> = Vec::new();

    for tag in tags {
        if tag.starts_with("<link:calculationLink") {
            if current_role.is_some() {
                return Err(FormatError::Parse {
                    format: "xbrl_calculation_linkbase",
                    detail: "nested or unclosed <link:calculationLink>".into(),
                });
            }
            let role = extract_xml_attr(tag, "xlink:role").ok_or_else(|| FormatError::Parse {
                format: "xbrl_calculation_linkbase",
                detail: "link:calculationLink missing xlink:role".into(),
            })?;
            current_role = Some(xml_unescape(role));
            locators.clear();
            arcs.clear();
        } else if tag.starts_with("</link:calculationLink") {
            let role_uri = current_role.take().ok_or_else(|| FormatError::Parse {
                format: "xbrl_calculation_linkbase",
                detail: "unexpected </link:calculationLink>".into(),
            })?;
            arcs.sort_by(|a, b| {
                (&a.parent_concept, a.order, &a.child_concept).cmp(&(
                    &b.parent_concept,
                    b.order,
                    &b.child_concept,
                ))
            });
            linkbases.push(XbrlCalculationLinkbase {
                role_uri,
                arcs: std::mem::take(&mut arcs),
            });
        } else if tag.starts_with("<link:loc") && current_role.is_some() {
            let href = extract_xml_attr(tag, "xlink:href").ok_or_else(|| FormatError::Parse {
                format: "xbrl_calculation_linkbase",
                detail: format!("link:loc missing xlink:href: {tag}"),
            })?;
            let label = extract_xml_attr(tag, "xlink:label").ok_or_else(|| FormatError::Parse {
                format: "xbrl_calculation_linkbase",
                detail: format!("link:loc missing xlink:label: {tag}"),
            })?;
            let (_, fragment) = href.split_once('#').ok_or_else(|| FormatError::Parse {
                format: "xbrl_calculation_linkbase",
                detail: format!("link:loc xlink:href {href:?} missing #fragment"),
            })?;
            let qname = if let Some((pfx, name)) = fragment.split_once('_') {
                format!("{pfx}:{name}")
            } else {
                fragment.to_owned()
            };
            if locators.insert(label.to_owned(), qname).is_some() {
                return Err(FormatError::Parse {
                    format: "xbrl_calculation_linkbase",
                    detail: format!("duplicate link:loc xlink:label {label:?}"),
                });
            }
        } else if tag.starts_with("<link:calculationArc") && current_role.is_some() {
            let from_label =
                extract_xml_attr(tag, "xlink:from").ok_or_else(|| FormatError::Parse {
                    format: "xbrl_calculation_linkbase",
                    detail: format!("link:calculationArc missing xlink:from: {tag}"),
                })?;
            let to_label = extract_xml_attr(tag, "xlink:to").ok_or_else(|| FormatError::Parse {
                format: "xbrl_calculation_linkbase",
                detail: format!("link:calculationArc missing xlink:to: {tag}"),
            })?;
            let weight_str = extract_xml_attr(tag, "weight").ok_or_else(|| FormatError::Parse {
                format: "xbrl_calculation_linkbase",
                detail: format!("link:calculationArc missing weight: {tag}"),
            })?;
            let order_str = extract_xml_attr(tag, "order").unwrap_or("1");
            let weight: i8 = match weight_str.trim() {
                "1" | "+1" | "1.0" => 1,
                "-1" | "-1.0" => -1,
                other => {
                    return Err(FormatError::Parse {
                        format: "xbrl_calculation_linkbase",
                        detail: format!("invalid calculationArc weight {other:?}"),
                    });
                }
            };
            let order: u32 = order_str.trim().parse().map_err(|_| FormatError::Parse {
                format: "xbrl_calculation_linkbase",
                detail: format!("invalid calculationArc order {order_str:?}"),
            })?;
            let parent_concept = locators
                .get(from_label)
                .ok_or_else(|| FormatError::Parse {
                    format: "xbrl_calculation_linkbase",
                    detail: format!("unknown calculationArc xlink:from locator {from_label:?}"),
                })?
                .clone();
            let child_concept = locators
                .get(to_label)
                .ok_or_else(|| FormatError::Parse {
                    format: "xbrl_calculation_linkbase",
                    detail: format!("unknown calculationArc xlink:to locator {to_label:?}"),
                })?
                .clone();
            arcs.push(XbrlCalculationArc {
                parent_concept,
                child_concept,
                weight,
                order,
            });
        }
    }

    if current_role.is_some() {
        return Err(FormatError::Parse {
            format: "xbrl_calculation_linkbase",
            detail: "unclosed <link:calculationLink> in calculation linkbase XML".into(),
        });
    }

    if linkbases.is_empty() {
        return Err(FormatError::Parse {
            format: "xbrl_calculation_linkbase",
            detail: "no <link:calculationLink> found in calculation linkbase XML".into(),
        });
    }

    Ok(linkbases)
}

/// Emit an XBRL 2.1 instance XML document for the given [`XbrlInstance`].
pub fn write_xbrl_instance_xml(instance: &XbrlInstance) -> String {
    let mut xml = String::new();
    xml.push_str("<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n");
    xml.push_str(
        "<xbrli:xbrl xmlns:xbrli=\"http://www.xbrl.org/2003/instance\" xmlns:link=\"http://www.xbrl.org/2003/linkbase\" xmlns:xlink=\"http://www.w3.org/1999/xlink\" xmlns:iso4217=\"http://www.xbrl.org/2003/iso4217\" xmlns:us-gaap=\"http://fasb.org/us-gaap/2026\">\n",
    );
    xml.push_str(
        "  <link:schemaRef xlink:type=\"simple\" xlink:href=\"us_gaap_2026_small_company.xsd\"/>\n",
    );

    let mut contexts: BTreeSet<&str> = BTreeSet::new();
    let mut units: BTreeSet<&str> = BTreeSet::new();
    for fact in &instance.facts {
        contexts.insert(fact.context_ref.as_str());
        units.insert(fact.unit_code.as_str());
    }
    if contexts.is_empty() {
        contexts.insert("ctx_current");
    }

    let has_explicit_duration_ctx = contexts.iter().any(|c| c.starts_with("ctx_duration"));
    for ctx_id in contexts {
        xml.push_str(&format!(
            "  <xbrli:context id=\"{}\">\n",
            xml_escape(ctx_id)
        ));
        xml.push_str("    <xbrli:entity>\n");
        xml.push_str(&format!(
            "      <xbrli:identifier scheme=\"http://frankenaccounting.org/entity\">{}</xbrli:identifier>\n",
            xml_escape(&instance.entity_identifier)
        ));
        xml.push_str("    </xbrli:entity>\n");
        xml.push_str("    <xbrli:period>\n");
        let is_duration = ctx_id.starts_with("ctx_duration")
            || (instance.period_start.is_some() && !has_explicit_duration_ctx);
        if is_duration {
            let start = instance
                .period_start
                .as_deref()
                .unwrap_or(&instance.period_end);
            xml.push_str(&format!(
                "      <xbrli:startDate>{}</xbrli:startDate>\n      <xbrli:endDate>{}</xbrli:endDate>\n",
                xml_escape(start),
                xml_escape(&instance.period_end)
            ));
        } else {
            xml.push_str(&format!(
                "      <xbrli:instant>{}</xbrli:instant>\n",
                xml_escape(&instance.period_end)
            ));
        }
        xml.push_str("    </xbrli:period>\n");
        xml.push_str("  </xbrli:context>\n");
    }

    for unit_code in units {
        xml.push_str(&format!(
            "  <xbrli:unit id=\"{}\">\n    <xbrli:measure>iso4217:{}</xbrli:measure>\n  </xbrli:unit>\n",
            xml_escape(unit_code),
            xml_escape(unit_code)
        ));
    }

    for fact in &instance.facts {
        let amt = format_exact_decimal(fact.mantissa, fact.scale);
        xml.push_str(&format!(
            "  <{} contextRef=\"{}\" unitRef=\"{}\" decimals=\"{}\">{}</{}>\n",
            fact.concept,
            xml_escape(&fact.context_ref),
            xml_escape(&fact.unit_code),
            fact.scale,
            amt,
            fact.concept
        ));
    }
    xml.push_str("</xbrli:xbrl>\n");
    xml
}

/// Read an XBRL 2.1 instance XML document emitted by [`write_xbrl_instance_xml`]
/// back into an [`XbrlInstance`] using the in-house XML parser (zero third-party crates).
pub fn read_xbrl_instance_xml(xml: &str) -> Result<XbrlInstance, FormatError> {
    let identifier_open = "<xbrli:identifier scheme=\"http://frankenaccounting.org/entity\">";
    let mut entity_identifier = String::new();
    let mut line_start = 0;
    for raw_line in xml.split_inclusive('\n') {
        let line = raw_line.trim_start();
        if line.starts_with(identifier_open) {
            // Keep the opening-tag boundary of our writer's profile: an
            // inline XML comment containing a tag is not the entity. Only
            // its text may continue across physical lines.
            let text_start = line_start + raw_line.len() - line.len() + identifier_open.len();
            let (inner, _) = xml[text_start..]
                .split_once("</xbrli:identifier>")
                .ok_or_else(|| FormatError::Parse {
                    format: "xbrl_gl_instance_v1",
                    detail: "unterminated XBRL entity identifier".into(),
                })?;
            entity_identifier = xml_unescape(inner);
            if !entity_identifier.is_empty() {
                break;
            }
        }
        line_start += raw_line.len();
    }
    let mut period_start: Option<String> = None;
    let mut period_end = String::new();
    let mut saw_end_date = false;
    let mut facts = Vec::new();

    for raw_line in xml.lines() {
        let line = raw_line.trim();
        if let Some(rest) = line.strip_prefix("<xbrli:startDate>") {
            if let Some(inner) = rest.strip_suffix("</xbrli:startDate>")
                && period_start.is_none()
            {
                period_start = Some(xml_unescape(inner));
            }
        } else if let Some(rest) = line.strip_prefix("<xbrli:endDate>") {
            if let Some(inner) = rest.strip_suffix("</xbrli:endDate>") {
                saw_end_date = true;
                if period_end.is_empty() {
                    period_end = xml_unescape(inner);
                }
            }
        } else if let Some(rest) = line.strip_prefix("<xbrli:instant>") {
            if let Some(inner) = rest.strip_suffix("</xbrli:instant>")
                && period_end.is_empty()
            {
                period_end = xml_unescape(inner);
            }
        } else if line.starts_with("<us-gaap:") {
            let open_end = line.find('>').ok_or_else(|| FormatError::Parse {
                format: "xbrl_gl_instance_v1",
                detail: format!("malformed fact line: {line}"),
            })?;
            let open_tag = &line[..=open_end];
            let concept_end = open_tag[1..]
                .find(|c: char| c.is_ascii_whitespace() || c == '>')
                .ok_or_else(|| FormatError::Parse {
                    format: "xbrl_gl_instance_v1",
                    detail: format!("malformed fact tag: {open_tag}"),
                })?
                + 1;
            let concept = open_tag[1..concept_end].to_owned();
            let close_tag = format!("</{concept}>");
            let value_str = line[open_end + 1..]
                .strip_suffix(&close_tag)
                .ok_or_else(|| FormatError::Parse {
                    format: "xbrl_gl_instance_v1",
                    detail: format!("mismatched closing tag on fact line: {line}"),
                })?;
            let context_ref =
                xml_unescape(extract_xml_attr(open_tag, "contextRef").ok_or_else(|| {
                    FormatError::Parse {
                        format: "xbrl_gl_instance_v1",
                        detail: format!("fact {concept} missing contextRef"),
                    }
                })?);
            let unit_code =
                xml_unescape(extract_xml_attr(open_tag, "unitRef").ok_or_else(|| {
                    FormatError::Parse {
                        format: "xbrl_gl_instance_v1",
                        detail: format!("fact {concept} missing unitRef"),
                    }
                })?);
            let decimals_str =
                extract_xml_attr(open_tag, "decimals").ok_or_else(|| FormatError::Parse {
                    format: "xbrl_gl_instance_v1",
                    detail: format!("fact {concept} missing decimals"),
                })?;
            let scale: u8 = decimals_str.parse().map_err(|_| FormatError::Parse {
                format: "xbrl_gl_instance_v1",
                detail: format!("fact {concept} invalid decimals {decimals_str:?}"),
            })?;
            let mantissa = parse_exact_decimal("xbrl_gl_instance_v1", value_str.trim(), scale)?;
            facts.push(XbrlFact {
                concept,
                context_ref,
                unit_code,
                scale,
                mantissa,
            });
        }
    }

    if entity_identifier.is_empty() || period_end.is_empty() {
        return Err(FormatError::Parse {
            format: "xbrl_gl_instance_v1",
            detail: "XBRL instance missing entity identifier or period instant/endDate".into(),
        });
    }
    if period_start.is_some() != saw_end_date {
        return Err(FormatError::Parse {
            format: "xbrl_gl_instance_v1",
            detail: "XBRL duration context must specify both startDate and endDate".into(),
        });
    }

    Ok(XbrlInstance {
        entity_identifier,
        period_start,
        period_end,
        facts,
    })
}

/// Express a fact at a finer common scale without rounding or changing its value.
fn calculation_mantissa(fact: &XbrlFact, scale: u8) -> Result<i128, FormatError> {
    let places = scale
        .checked_sub(fact.scale)
        .ok_or_else(|| FormatError::Parse {
            format: "xbrl_gl_instance_v1",
            detail: "calculation cannot reduce a fact's decimal scale".into(),
        })?;
    if fact.mantissa == 0 {
        return Ok(0);
    }
    10i128
        .checked_pow(u32::from(places))
        .and_then(|factor| fact.mantissa.checked_mul(factor))
        .ok_or_else(|| FormatError::Overflow {
            format: "xbrl_gl_instance_v1",
            detail: format!(
                "calculation fact {} in context {} ({}) cannot be represented exactly at scale {}",
                fact.concept, fact.context_ref, fact.unit_code, scale
            ),
        })
}

/// Validate an [`XbrlInstance`] against an [`XbrlCalculationLinkbase`] and optional
/// [`XbrlTaxonomySchema`], returning a structured [`XbrlValidationReport`] logging
/// `concept`, `scale`, `computed`, `reported`, and `delta` for every parent check.
///
/// Values are compared at their finest common decimal scale. Numerically exact
/// duplicate facts are counted once; conflicting duplicates are refused before
/// any summation, independently of their order. This exact-value profile does
/// not infer rounding intervals or choose between merely rounding-consistent
/// duplicates in a general-purpose XBRL filing.
pub fn validate_calculation_linkbase_detailed(
    instance: &XbrlInstance,
    linkbase: &XbrlCalculationLinkbase,
    schema: Option<&XbrlTaxonomySchema>,
) -> Result<XbrlValidationReport, FormatError> {
    let mut fact_map: BTreeMap<(String, String, String), &XbrlFact> = BTreeMap::new();
    let mut contexts_and_units: BTreeSet<(String, String)> = BTreeSet::new();
    let has_explicit_duration_ctx = instance
        .facts
        .iter()
        .any(|f| f.context_ref.starts_with("ctx_duration"));

    for fact in &instance.facts {
        if fact.weight_check_invalid() {
            return Err(FormatError::Parse {
                format: "xbrl_gl_instance_v1",
                detail: format!("empty concept or unit on fact {:?}", fact.concept),
            });
        }
        if let Some(tax) = schema {
            let Some(tax_concept) = tax.concepts.get(&fact.concept) else {
                return Err(FormatError::Parse {
                    format: "xbrl_gl_instance_v1",
                    detail: format!(
                        "fact concept {:?} is not declared in taxonomy {}",
                        fact.concept, tax.target_namespace
                    ),
                });
            };
            let is_duration_ctx = fact.context_ref.starts_with("ctx_duration")
                || (instance.period_start.is_some() && !has_explicit_duration_ctx);
            let ctx_period_type = if is_duration_ctx {
                XbrlPeriodType::Duration
            } else {
                XbrlPeriodType::Instant
            };
            if tax_concept.period_type != ctx_period_type {
                return Err(FormatError::Parse {
                    format: "xbrl_gl_instance_v1",
                    detail: format!(
                        "xbrl_period_type_check concept={} binding_period_type={:?} taxonomy_period_type={:?} context={} status=FAIL: fact concept `{}` period_type {:?} mismatches context `{}` ({:?})",
                        fact.concept,
                        ctx_period_type,
                        tax_concept.period_type,
                        fact.context_ref,
                        fact.concept,
                        tax_concept.period_type,
                        fact.context_ref,
                        ctx_period_type,
                    ),
                });
            }
        }
        let key = (
            fact.concept.clone(),
            fact.context_ref.clone(),
            fact.unit_code.clone(),
        );
        if let Some(previous) = fact_map.get(&key) {
            let scale = fact.scale.max(previous.scale);
            if calculation_mantissa(fact, scale)? != calculation_mantissa(previous, scale)? {
                return Err(FormatError::Parse {
                    format: "xbrl_gl_instance_v1",
                    detail: format!(
                        "conflicting duplicate fact {} in context {} ({})",
                        fact.concept, fact.context_ref, fact.unit_code
                    ),
                });
            }
            // Keep a deterministic representation even when equal values use
            // different scales. Never let a later fact silently replace a value.
            if fact.scale > previous.scale {
                fact_map.insert(key, fact);
            }
        } else {
            fact_map.insert(key, fact);
        }
        contexts_and_units.insert((fact.context_ref.clone(), fact.unit_code.clone()));
    }

    let mut parents: BTreeMap<&str, Vec<&XbrlCalculationArc>> = BTreeMap::new();
    for arc in &linkbase.arcs {
        if arc.weight != 1 && arc.weight != -1 {
            return Err(FormatError::Parse {
                format: "xbrl_gl_instance_v1",
                detail: format!(
                    "invalid calculation weight {} on {} -> {} (must be +1 or -1)",
                    arc.weight, arc.parent_concept, arc.child_concept
                ),
            });
        }
        if let Some(tax) = schema {
            for c in [&arc.parent_concept, &arc.child_concept] {
                if !tax.concepts.contains_key(c) {
                    return Err(FormatError::Parse {
                        format: "xbrl_calculation_linkbase",
                        detail: format!(
                            "calculation arc concept {c:?} is not declared in taxonomy {}",
                            tax.target_namespace
                        ),
                    });
                }
            }
        }
        parents
            .entry(arc.parent_concept.as_str())
            .or_default()
            .push(arc);
    }

    let mut rows = Vec::new();
    let mut first_failure: Option<FormatError> = None;

    for (ctx, unit) in &contexts_and_units {
        for (parent_concept, arcs) in &parents {
            let Some(&parent_fact) =
                fact_map.get(&((*parent_concept).to_owned(), ctx.clone(), unit.clone()))
            else {
                continue;
            };
            let scale = arcs
                .iter()
                .filter_map(|arc| {
                    fact_map.get(&(arc.child_concept.clone(), ctx.clone(), unit.clone()))
                })
                .fold(parent_fact.scale, |scale, child| scale.max(child.scale));
            let reported_parent = calculation_mantissa(parent_fact, scale)?;
            let mut sum_pos = fa_money::wide::U256::ZERO;
            let mut sum_neg = fa_money::wide::U256::ZERO;
            let mut any_child_present = false;
            for arc in arcs {
                if let Some(&child_fact) =
                    fact_map.get(&(arc.child_concept.clone(), ctx.clone(), unit.clone()))
                {
                    any_child_present = true;
                    let child_mantissa = calculation_mantissa(child_fact, scale)?;
                    let negative = (child_mantissa < 0) != (arc.weight < 0);
                    let mag = fa_money::wide::U256::from_u128(child_mantissa.unsigned_abs());
                    if negative {
                        sum_neg =
                            sum_neg
                                .checked_add(mag)
                                .ok_or_else(|| FormatError::Overflow {
                                    format: "xbrl_gl_instance_v1",
                                    detail: "calculation child summation overflow".to_owned(),
                                })?;
                    } else {
                        sum_pos =
                            sum_pos
                                .checked_add(mag)
                                .ok_or_else(|| FormatError::Overflow {
                                    format: "xbrl_gl_instance_v1",
                                    detail: "calculation child summation overflow".to_owned(),
                                })?;
                    }
                }
            }
            if any_child_present {
                let sum = if sum_pos >= sum_neg {
                    sum_pos
                        .checked_sub(sum_neg)
                        .and_then(|v| v.to_u128())
                        .and_then(|v| i128::try_from(v).ok())
                } else {
                    sum_neg
                        .checked_sub(sum_pos)
                        .and_then(|v| v.to_u128())
                        .and_then(|mag| {
                            if mag == i128::MIN.unsigned_abs() {
                                Some(i128::MIN)
                            } else {
                                i128::try_from(mag).ok().and_then(i128::checked_neg)
                            }
                        })
                }
                .ok_or_else(|| FormatError::Overflow {
                    format: "xbrl_gl_instance_v1",
                    detail: "calculation child summation overflow".to_owned(),
                })?;
                let delta =
                    reported_parent
                        .checked_sub(sum)
                        .ok_or_else(|| FormatError::Overflow {
                            format: "xbrl_gl_instance_v1",
                            detail: "calculation delta subtraction overflow".to_owned(),
                        })?;
                let passed = delta == 0;
                rows.push(XbrlCalculationCheckRow {
                    role_uri: linkbase.role_uri.clone(),
                    context_ref: ctx.clone(),
                    unit_code: unit.clone(),
                    concept: (*parent_concept).to_owned(),
                    scale,
                    computed_mantissa: sum,
                    reported_mantissa: reported_parent,
                    delta_mantissa: delta,
                    passed,
                });
                if !passed && first_failure.is_none() {
                    first_failure = Some(FormatError::XbrlCalculationInconsistency {
                        parent_concept: (*parent_concept).to_owned(),
                        unit_code: unit.clone(),
                        scale,
                        reported_mantissa: reported_parent,
                        computed_children_mantissa: sum,
                    });
                }
            }
        }
    }

    if let Some(err) = first_failure {
        return Err(err);
    }

    Ok(XbrlValidationReport {
        role_uri: linkbase.role_uri.clone(),
        checks_passed: rows.len(),
        rows,
    })
}

/// Validate an [`XbrlInstance`] against an [`XbrlCalculationLinkbase`].
///
/// Every parent concept that has at least one present child fact in a given
/// `(context_ref, unit_code)` must equal the exact weighted sum of its children
/// (`Σ weight_i * child_i`). Any discrepancy returns
/// `Err(FormatError::XbrlCalculationInconsistency)`.
pub fn validate_calculation_linkbase(
    instance: &XbrlInstance,
    linkbase: &XbrlCalculationLinkbase,
) -> Result<usize, FormatError> {
    let report = validate_calculation_linkbase_detailed(instance, linkbase, None)?;
    Ok(report.checks_passed)
}

/// Export evaluated statement lines ([`EvaluatedStatementForXbrl`]) to an [`XbrlInstance`]
/// using a [`StatementXbrlMapping`], validating every mapped concept against the
/// [`XbrlTaxonomySchema`] and [`XbrlCalculationLinkbase`] before returning (`fa-faim`).
pub fn export_statement_lines_to_xbrl(
    statement: &EvaluatedStatementForXbrl,
    mapping: &StatementXbrlMapping,
    entity_identifier: &str,
    unit_catalog: &UnitCatalog,
    schema: &XbrlTaxonomySchema,
    linkbase: &XbrlCalculationLinkbase,
) -> Result<(XbrlInstance, XbrlValidationReport), FormatError> {
    if statement.definition_name != mapping.statement_definition_name {
        return Err(FormatError::Parse {
            format: "xbrl_gl_instance_v1",
            detail: format!(
                "statement definition {:?} does not match XBRL mapping target {:?}",
                statement.definition_name, mapping.statement_definition_name
            ),
        });
    }
    if mapping.role_uri != linkbase.role_uri {
        return Err(FormatError::Parse {
            format: "xbrl_gl_instance_v1",
            detail: format!(
                "XBRL mapping role URI {:?} does not match calculation linkbase role URI {:?}",
                mapping.role_uri, linkbase.role_uri
            ),
        });
    }
    if statement.column_labels.is_empty() {
        return Err(FormatError::Parse {
            format: "xbrl_gl_instance_v1",
            detail: "statement has no columns to export".into(),
        });
    }

    let mut binding_by_line: BTreeMap<&str, _> = BTreeMap::new();
    let mut used_concepts: BTreeSet<&str> = BTreeSet::new();
    for b in &mapping.bindings {
        let tax_concept = schema
            .concepts
            .get(&b.concept)
            .ok_or_else(|| FormatError::Parse {
                format: "xbrl_gl_instance_v1",
                detail: format!(
                    "line `{}` maps to unknown taxonomy concept `{}`",
                    b.line_code, b.concept
                ),
            })?;
        if tax_concept.period_type != b.period_type {
            let ctx_ref = match b.period_type {
                XbrlPeriodType::Instant => "ctx_current",
                XbrlPeriodType::Duration => "ctx_duration_current",
            };
            return Err(FormatError::Parse {
                format: "xbrl_gl_instance_v1",
                detail: format!(
                    "xbrl_period_type_check concept={} binding_period_type={:?} taxonomy_period_type={:?} context={} status=FAIL: line `{}` concept `{}` period_type {:?} mismatches taxonomy {:?} in context `{}`",
                    b.concept,
                    b.period_type,
                    tax_concept.period_type,
                    ctx_ref,
                    b.line_code,
                    b.concept,
                    b.period_type,
                    tax_concept.period_type,
                    ctx_ref,
                ),
            });
        }
        if b.balance_side != tax_concept.balance_side {
            return Err(FormatError::Parse {
                format: "xbrl_gl_instance_v1",
                detail: format!(
                    "line `{}` concept `{}` balance_side {:?} mismatches taxonomy {:?}",
                    b.line_code, b.concept, b.balance_side, tax_concept.balance_side
                ),
            });
        }
        if !used_concepts.insert(b.concept.as_str()) {
            return Err(FormatError::Parse {
                format: "xbrl_gl_instance_v1",
                detail: format!(
                    "duplicate taxonomy concept `{}` in statement mapping `{}`",
                    b.concept, mapping.mapping_id
                ),
            });
        }
        if binding_by_line.insert(b.line_code.as_str(), b).is_some() {
            return Err(FormatError::Parse {
                format: "xbrl_gl_instance_v1",
                detail: format!(
                    "duplicate line_code `{}` in statement mapping `{}`",
                    b.line_code, mapping.mapping_id
                ),
            });
        }
    }

    for line in &statement.lines {
        if line.amounts.len() != statement.column_labels.len() {
            return Err(FormatError::Parse {
                format: "xbrl_gl_instance_v1",
                detail: format!(
                    "statement line `{}` (unit {}) has {} amounts, expected {} columns",
                    line.code,
                    line.unit_id,
                    line.amounts.len(),
                    statement.column_labels.len()
                ),
            });
        }
    }

    let mut facts = Vec::new();
    for (col_idx, col_label) in statement.column_labels.iter().enumerate() {
        for line in &statement.lines {
            let Some(binding) = binding_by_line.get(line.code.as_str()) else {
                continue;
            };
            let context_ref = match binding.period_type {
                XbrlPeriodType::Instant => {
                    if col_idx == 0 {
                        "ctx_current".to_owned()
                    } else {
                        format!("ctx_col_{col_idx}_{col_label}")
                    }
                }
                XbrlPeriodType::Duration => {
                    if col_idx == 0 {
                        "ctx_duration_current".to_owned()
                    } else {
                        format!("ctx_duration_col_{col_idx}_{col_label}")
                    }
                }
            };
            let (unit_code, scale) =
                unit_catalog
                    .lookup_id(UnitId(line.unit_id))
                    .ok_or_else(|| FormatError::UnknownUnit {
                        format: "xbrl_gl_instance_v1",
                        unit: line.unit_id.to_string(),
                    })?;
            facts.push(XbrlFact {
                concept: binding.concept.clone(),
                context_ref,
                unit_code: unit_code.to_owned(),
                scale,
                mantissa: line.amounts[col_idx],
            });
        }
    }

    let has_duration = mapping
        .bindings
        .iter()
        .any(|b| b.period_type == XbrlPeriodType::Duration);
    let period_start = if has_duration {
        Some(
            DateDay::from_ymd(statement.period_end.year(), 1, 1)
                .unwrap_or(statement.period_end)
                .render(),
        )
    } else {
        None
    };
    let period_end = statement.period_end.render();
    let instance = XbrlInstance {
        entity_identifier: entity_identifier.to_owned(),
        period_start,
        period_end,
        facts,
    };

    let report = validate_calculation_linkbase_detailed(&instance, linkbase, Some(schema))?;
    Ok((instance, report))
}

/// Fold a [`FormatJournal`] at its coordinate into the certified type-level Balance Sheet
/// and Income Statement lines, map every line to the vendored US-GAAP taxonomy, validate
/// the calculation linkbase, and emit a deterministic XBRL 2.1 instance XML document
/// carrying the [`ExportCoordinate`] certificate (`fa export xbrl`, bead `fa-faim`).
pub fn write_format_journal_xbrl_xml(journal: &FormatJournal) -> Result<String, FormatError> {
    let noncontrolling_accounts = journal
        .accounts
        .iter()
        .filter(|account| {
            account
                .roles
                .iter()
                .any(|role| role == "noncontrolling_interest")
        })
        .map(|account| account.code.clone())
        .collect::<BTreeSet<_>>();
    write_format_journal_xbrl_xml_with_equity(
        journal,
        &XbrlEquityAttribution {
            noncontrolling_accounts,
        },
    )
}

/// Export parent and noncontrolling equity separately under the supplied
/// historical role selection. The selection and its coordinate-bound digest
/// are retained in the export. Its digest is not a signature or proof that
/// a caller's role declarations were authorized.
pub fn write_format_journal_xbrl_xml_with_equity(
    journal: &FormatJournal,
    attribution: &XbrlEquityAttribution,
) -> Result<String, FormatError> {
    attribution.validate(journal)?;
    write_format_journal_xbrl_profile(journal, Some(attribution), None)
}

/// Export v2 using independently selected historical income activity.
/// Closing transfers remain in balance-sheet stock but cannot erase revenue
/// and expense activity. The published default and equity-v1 writers retain
/// their exact encodings for callers and historical export verification.
pub fn write_format_journal_xbrl_xml_with_activity(
    journal: &FormatJournal,
    inputs: &XbrlReportInputs,
) -> Result<String, FormatError> {
    inputs.validate(journal)?;
    write_format_journal_xbrl_profile(journal, Some(&inputs.equity), Some(inputs))
}

/// Reproduce the historical type-level encoding when verifying an existing
/// export. New CLI exports use the explicitly versioned activity profile.
pub fn write_legacy_format_journal_xbrl_xml(
    journal: &FormatJournal,
) -> Result<String, FormatError> {
    write_format_journal_xbrl_profile(journal, None, None)
}

fn write_format_journal_xbrl_profile(
    journal: &FormatJournal,
    attribution: Option<&XbrlEquityAttribution>,
    activity: Option<&XbrlReportInputs>,
) -> Result<String, FormatError> {
    if let Some(code) = &journal.coordinate.account_scope {
        return Err(FormatError::Parse {
            format: "xbrl_gl_instance_v1",
            detail: format!(
                "XBRL financial statements require a whole-book journal, not a single-account extract scoped to {code:?}"
            ),
        });
    }
    journal
        .coordinate
        .verify(&FormatJournal::compute_content_digest(
            &journal.accounts,
            &journal.entries,
            &journal.assertions,
        ))?;
    let unit_catalog = UnitCatalog::embedded()?;
    // Statement rendering takes its decimal scale from this catalog. Check
    // the journal's source definitions before treating its mantissas as facts.
    let check_unit = |code: &str, unit: Option<UnitId>, scale: u8| {
        let (registered, registered_scale) =
            unit_catalog
                .lookup_code(code)
                .ok_or_else(|| FormatError::UnknownUnit {
                    format: "xbrl_gl_instance_v1",
                    unit: code.to_owned(),
                })?;
        if scale != registered_scale || unit.is_some_and(|id| id != registered) {
            return Err(FormatError::Parse {
                format: "xbrl_gl_instance_v1",
                detail: format!(
                    "journal unit {code:?} carries {unit:?} at scale {scale}, expected {registered} at scale {registered_scale}"
                ),
            });
        }
        Ok(registered)
    };
    let base_unit = check_unit(
        &journal.coordinate.base_unit_code,
        None,
        journal.coordinate.base_unit_scale,
    )?;
    for leg in journal.entries.iter().flat_map(|entry| &entry.legs) {
        check_unit(&leg.unit_code, Some(leg.amount.unit), leg.unit_scale)?;
    }
    for assertion in &journal.assertions {
        check_unit(
            &assertion.unit_code,
            Some(assertion.amount.unit),
            assertion.unit_scale,
        )?;
    }
    let schema = XbrlTaxonomySchema::embedded_us_gaap_small_company()?;
    let role = if activity.is_some() {
        activity::INCOME_ROLE
    } else if attribution.is_some() {
        EQUITY_ROLE
    } else {
        "http://frankenaccounting.org/role/TypeLevelStatements"
    };
    let linkbase = XbrlCalculationLinkbase::embedded_for_role(role)?;

    let mut acct_type_by_code: BTreeMap<&str, AccountType> = BTreeMap::new();
    for acc in &journal.accounts {
        acct_type_by_code.insert(acc.code.as_str(), acc.account_type);
    }

    let balances = journal.fold_balances()?;
    let mut units_seen = BTreeSet::from([base_unit.0]);

    // Per unit, fold signed (Dr - Cr) balances by AccountType:
    // Asset: Dr - Cr; Liability: Cr - Dr; Equity: Cr - Dr; Revenue: Cr - Dr; Expense: Dr - Cr.
    let mut type_sums: BTreeMap<(u32, u8), i128> = BTreeMap::new();
    let mut minority_sums: BTreeMap<u32, i128> = BTreeMap::new();
    for ((code, unit_code), &dr_minus_cr) in &balances {
        let (uid, _) =
            unit_catalog
                .lookup_code(unit_code)
                .ok_or_else(|| FormatError::UnknownUnit {
                    format: "xbrl_gl_instance_v1",
                    unit: unit_code.clone(),
                })?;
        units_seen.insert(uid.0);
        let acct_ty = acct_type_by_code
            .get(code.as_str())
            .copied()
            .ok_or_else(|| FormatError::UnknownAccount {
                format: "xbrl_gl_instance_v1",
                account_code: code.clone(),
            })?;
        let natural = match acct_ty {
            AccountType::ASSET | AccountType::EXPENSE => dr_minus_cr,
            AccountType::LIABILITY | AccountType::EQUITY | AccountType::REVENUE => dr_minus_cr
                .checked_neg()
                .ok_or_else(|| FormatError::Overflow {
                    format: "xbrl_gl_instance_v1",
                    detail: "negation overflow in natural balance".into(),
                })?,
            _ => continue,
        };
        let cell = type_sums.entry((uid.0, acct_ty.0)).or_insert(0);
        *cell = cell
            .checked_add(natural)
            .ok_or_else(|| FormatError::Overflow {
                format: "xbrl_gl_instance_v1",
                detail: "account type summation overflow".into(),
            })?;
        if attribution.is_some_and(|roles| roles.noncontrolling_accounts.contains(code)) {
            let minority = minority_sums.entry(uid.0).or_default();
            *minority = minority
                .checked_add(natural)
                .ok_or_else(|| FormatError::Overflow {
                    format: "xbrl_equity_attribution_v1",
                    detail: "noncontrolling equity summation overflow".into(),
                })?;
        }
    }

    let income_totals = activity
        .map(|input| input.totals(journal))
        .transpose()?
        .unwrap_or_default();
    units_seen.extend(income_totals.keys().copied());
    let mut bs_lines = Vec::new();
    let mut is_lines = Vec::new();
    for uid in units_seen {
        let assets = *type_sums.get(&(uid, AccountType::ASSET.0)).unwrap_or(&0);
        let liabilities = *type_sums
            .get(&(uid, AccountType::LIABILITY.0))
            .unwrap_or(&0);
        let equity = *type_sums.get(&(uid, AccountType::EQUITY.0)).unwrap_or(&0);
        let revenue = *type_sums.get(&(uid, AccountType::REVENUE.0)).unwrap_or(&0);
        let expense = *type_sums.get(&(uid, AccountType::EXPENSE.0)).unwrap_or(&0);
        let unclosed_earnings =
            revenue
                .checked_sub(expense)
                .ok_or_else(|| FormatError::Overflow {
                    format: "xbrl_gl_instance_v1",
                    detail: "unclosed earnings overflow".into(),
                })?;
        let total_equity =
            equity
                .checked_add(unclosed_earnings)
                .ok_or_else(|| FormatError::Overflow {
                    format: "xbrl_gl_instance_v1",
                    detail: "total equity overflow".into(),
                })?;
        let liabilities_and_equity =
            liabilities
                .checked_add(total_equity)
                .ok_or_else(|| FormatError::Overflow {
                    format: "xbrl_gl_instance_v1",
                    detail: "liabilities and equity overflow".into(),
                })?;

        let minority = minority_sums.get(&uid).copied().unwrap_or_default();
        let parent_equity =
            total_equity
                .checked_sub(minority)
                .ok_or_else(|| FormatError::Overflow {
                    format: "xbrl_equity_attribution_v1",
                    detail: "parent equity subtraction overflow".into(),
                })?;

        for (code, val) in [
            ("assets", assets),
            ("liabilities", liabilities),
            (
                "equity",
                if attribution.is_some() {
                    parent_equity
                } else {
                    equity
                },
            ),
            ("unclosed_earnings", unclosed_earnings),
            ("total_equity", total_equity),
            ("liabilities_and_equity", liabilities_and_equity),
        ] {
            bs_lines.push(EvaluatedStatementLine {
                code: code.into(),
                unit_id: uid,
                amounts: vec![val],
            });
        }

        if attribution.is_some_and(|roles| !roles.noncontrolling_accounts.is_empty()) {
            bs_lines.push(EvaluatedStatementLine {
                code: "noncontrolling_interest".into(),
                unit_id: uid,
                amounts: vec![minority],
            });
        }

        let (income_revenue, income_expense, parent_income) = if activity.is_some() {
            let (income_revenue, income_expense, nci_income) =
                income_totals.get(&uid).copied().unwrap_or_default();
            let group_profit = income_revenue.checked_sub(income_expense).ok_or_else(|| {
                FormatError::Overflow {
                    format: "xbrl_income_activity_v2",
                    detail: "group profit subtraction overflow".into(),
                }
            })?;
            let parent_income =
                group_profit
                    .checked_sub(nci_income)
                    .ok_or_else(|| FormatError::Overflow {
                        format: "xbrl_income_activity_v2",
                        detail: "parent profit subtraction overflow".into(),
                    })?;
            for (code, value) in [
                ("group_profit", group_profit),
                ("noncontrolling_income", nci_income),
            ] {
                is_lines.push(EvaluatedStatementLine {
                    code: code.into(),
                    unit_id: uid,
                    amounts: vec![value],
                });
            }
            (income_revenue, income_expense, parent_income)
        } else {
            (revenue, expense, unclosed_earnings)
        };
        for (code, val) in [
            ("revenue", income_revenue),
            ("expense", income_expense),
            ("net_income", parent_income),
        ] {
            is_lines.push(EvaluatedStatementLine {
                code: code.into(),
                unit_id: uid,
                amounts: vec![val],
            });
        }
    }

    let bs_stmt = EvaluatedStatementForXbrl {
        definition_name: "balance-sheet".into(),
        column_labels: vec!["current".into()],
        period_end: journal.coordinate.effective_through,
        lines: bs_lines,
    };
    let is_stmt = EvaluatedStatementForXbrl {
        definition_name: "income-statement".into(),
        column_labels: vec!["current".into()],
        period_end: journal.coordinate.effective_through,
        lines: is_lines,
    };

    let mut bs_mapping = if attribution.is_some() {
        StatementXbrlMapping::us_gaap_attributed_balance_sheet()
    } else {
        StatementXbrlMapping::us_gaap_type_level_balance_sheet()
    };
    bs_mapping.role_uri = role.into();
    let mut is_mapping = if activity.is_some() {
        StatementXbrlMapping::us_gaap_income_activity()
    } else {
        StatementXbrlMapping::us_gaap_type_level_income_statement()
    };
    is_mapping.role_uri = role.into();
    let (bs_inst, _) = export_statement_lines_to_xbrl(
        &bs_stmt,
        &bs_mapping,
        &journal.coordinate.book_name,
        &unit_catalog,
        &schema,
        &linkbase,
    )?;
    let (mut is_inst, _) = export_statement_lines_to_xbrl(
        &is_stmt,
        &is_mapping,
        &journal.coordinate.book_name,
        &unit_catalog,
        &schema,
        &linkbase,
    )?;

    // This producer folds every exported entry, including prior-year activity.
    // Extend the existing January start only when that cumulative fold needs it;
    // same-year and empty exports retain their existing bytes.
    if let Some(earliest) = journal
        .entries
        .iter()
        .map(|entry| entry.effective_date)
        .min()
        && earliest.year() < journal.coordinate.effective_through.year()
    {
        is_inst.period_start = Some(earliest.render());
    }

    let mut combined_facts = bs_inst.facts;
    combined_facts.extend(is_inst.facts);
    let combined = XbrlInstance {
        entity_identifier: journal.coordinate.book_name.clone(),
        period_start: is_inst.period_start,
        period_end: journal.coordinate.effective_through.render(),
        facts: combined_facts,
    };

    let _ = validate_calculation_linkbase_detailed(&combined, &linkbase, Some(&schema))?;

    let mut xml = write_xbrl_instance_xml(&combined);
    let mut equity_metadata = attribution.map_or_else(String::new, |roles| {
        format!(
            " equity_profile=\"{EQUITY_PROFILE}\" noncontrolling_accounts=\"{}\" equity_attribution_digest=\"{}\"",
            roles.encoded_accounts(),
            hex_encode(&roles.digest(&journal.coordinate)),
        )
    });
    if let Some(activity) = activity {
        equity_metadata.push_str(&activity.metadata(&journal.coordinate)?);
    }
    let cert_comment = format!(
        "<!-- fa:xbrl-coordinate book_name=\"{}\" base_unit=\"{}\" base_unit_scale=\"{}\" effective_through=\"{}\" known_at_seq=\"{}\" entry_count=\"{}\" content_digest=\"{}\" certificate_digest=\"{}\"{equity_metadata} -->\n",
        xml_escape(&journal.coordinate.book_name),
        xml_escape(&journal.coordinate.base_unit_code),
        journal.coordinate.base_unit_scale,
        journal.coordinate.effective_through.render(),
        journal.coordinate.known_at_seq,
        journal.coordinate.entry_count,
        hex_encode(&journal.coordinate.content_digest),
        hex_encode(&journal.coordinate.certificate_digest),
    );
    if let Some(pos) = xml.find('\n') {
        xml.insert_str(pos + 1, &cert_comment);
    }
    Ok(xml)
}

/// Validate a published XBRL profile's canonical XML, taxonomy calculations,
/// coordinate and attribution metadata integrity. These checks do not prove
/// historical roles or complete income activity: book-backed verification
/// independently reconstructs the selected sources and compares exact bytes.
pub fn verify_format_journal_xbrl_xml(
    xml: &str,
) -> Result<(ExportCoordinate, XbrlValidationReport), FormatError> {
    let attribution = read_xbrl_equity_attribution(xml)?;
    let income_attribution = read_xbrl_income_attribution(xml)?;
    let instance = read_xbrl_instance_xml(xml)?;
    let schema = XbrlTaxonomySchema::embedded_us_gaap_small_company()?;
    let linkbase = XbrlCalculationLinkbase::embedded_for_role(if income_attribution.is_some() {
        activity::INCOME_ROLE
    } else if attribution.is_some() {
        EQUITY_ROLE
    } else {
        "http://frankenaccounting.org/role/TypeLevelStatements"
    })?;
    let report = validate_calculation_linkbase_detailed(&instance, &linkbase, Some(&schema))?;

    let comment_line = coordinate_comment(xml)?;
    let stripped_xml = xml.replacen(&format!("{comment_line}\n"), "", 1);
    if write_xbrl_instance_xml(&instance) != stripped_xml {
        return Err(FormatError::Parse {
            format: "xbrl_gl_instance_v1",
            detail: "XBRL instance did not round-trip byte-for-byte".into(),
        });
    }

    let attr = |name: &str| -> Result<String, FormatError> {
        extract_xml_attr(comment_line, name)
            .map(xml_unescape)
            .ok_or_else(|| FormatError::Parse {
                format: "xbrl_gl_instance_v1",
                detail: format!("fa:xbrl-coordinate missing attribute {name}"),
            })
    };
    let book_name = attr("book_name")?;
    let base_unit_code = attr("base_unit")?;
    let base_unit_scale: u8 = attr("base_unit_scale")?
        .parse()
        .map_err(|_| FormatError::Parse {
            format: "xbrl_gl_instance_v1",
            detail: "invalid base_unit_scale".into(),
        })?;
    let effective_through =
        DateDay::parse(&attr("effective_through")?).map_err(|e| FormatError::Parse {
            format: "xbrl_gl_instance_v1",
            detail: format!("invalid effective_through: {e}"),
        })?;
    let known_at_seq: u64 = attr("known_at_seq")?
        .parse()
        .map_err(|_| FormatError::Parse {
            format: "xbrl_gl_instance_v1",
            detail: "invalid known_at_seq".into(),
        })?;
    let entry_count: u64 = attr("entry_count")?
        .parse()
        .map_err(|_| FormatError::Parse {
            format: "xbrl_gl_instance_v1",
            detail: "invalid entry_count".into(),
        })?;
    let content_digest = hex_decode("xbrl_gl_instance_v1", &attr("content_digest")?)?;
    let certificate_digest = hex_decode("xbrl_gl_instance_v1", &attr("certificate_digest")?)?;

    let coordinate = ExportCoordinate {
        book_name,
        base_unit_code,
        base_unit_scale,
        effective_through,
        known_at_seq,
        entry_count,
        content_digest,
        certificate_digest,
        account_scope: None,
    };
    coordinate.verify(&content_digest)?;
    if let Some(attribution) = &attribution {
        let declared: [u8; 32] = hex_decode(
            "xbrl_equity_attribution_v1",
            &attr("equity_attribution_digest")?,
        )?;
        if declared != attribution.digest(&coordinate) {
            return Err(equity_error(
                "equity attribution digest differs from its coordinate",
            ));
        }
    }
    if let Some(income) = income_attribution {
        let equity = attribution
            .as_ref()
            .ok_or_else(|| equity_error("income activity profile has no equity attribution"))?;
        income.verify(xml, &coordinate, equity)?;
    }
    Ok((coordinate, report))
}

impl XbrlFact {
    fn weight_check_invalid(&self) -> bool {
        self.concept.trim().is_empty() || self.unit_code.trim().is_empty()
    }
}

// =============================================================================
// Real-filing XBRL 2.1 & Inline XBRL (iXBRL) reader and decimals-aware tie-out
// (plan §12.1 `tieout.filing`, bead `fa-r8zg.47`)
// =============================================================================

/// Maximum filing size accepted by [`read_xbrl_filing`] (32 MiB).
pub const MAX_FILING_BYTES: usize = 32 * 1024 * 1024;
/// Maximum contexts accepted in a single filing.
pub const MAX_FILING_CONTEXTS: usize = 65_536;
/// Maximum units accepted in a single filing.
pub const MAX_FILING_UNITS: usize = 4_096;
/// Maximum facts (readable + unreadable) accepted in a single filing.
pub const MAX_FILING_FACTS: usize = 262_144;
/// Maximum explicit/typed dimensions per context.
pub const MAX_FILING_DIMENSIONS_PER_CONTEXT: usize = 32;
/// How many inline facts may be open at once. The text inside belongs to every
/// one of them, so the memory a filing needs grows with this depth; a real
/// annual report reaches four.
const MAX_FILING_NESTED_FACTS: usize = 16;

/// Whether a parsed filing was an XBRL 2.1 instance XML, Inline XBRL (XHTML),
/// or CSV with a declared layout.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FilingFormat {
    Xbrl21Instance,
    InlineXbrl,
    CsvDeclared,
}

impl FilingFormat {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Xbrl21Instance => "xbrl_2_1",
            Self::InlineXbrl => "inline_xbrl",
            Self::CsvDeclared => "csv_declared",
        }
    }
}

/// 1-indexed source location of a fact or unreadable fact inside the filing text.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct FilingLocation {
    pub line: usize,
    pub column: usize,
    pub byte_offset: usize,
}

/// XBRL 2.1 `decimals` attribute: either `"INF"` (exact) or a signed integer
/// (e.g. `-6` for millions, `-3` for thousands, `0` for whole units, `2` for cents).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FilingDecimals {
    Finite(i32),
    Inf,
}

/// Context period in a real XBRL/iXBRL/CSV filing.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum FilingPeriod {
    Instant {
        date: String,
    },
    Duration {
        start_date: String,
        end_date: String,
    },
    Forever,
}

impl FilingPeriod {
    #[must_use]
    pub fn render(&self) -> String {
        match self {
            Self::Instant { date } => date.clone(),
            Self::Duration {
                start_date,
                end_date,
            } => format!("{start_date}..{end_date}"),
            Self::Forever => "forever".to_owned(),
        }
    }
}

/// One explicit or typed XBRL dimension member on a context.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct FilingDimension {
    pub axis: String,
    pub member: String,
    pub typed_value: Option<String>,
}

/// Parsed `<xbrli:context>` (or unprefixed `<context>`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FilingContext {
    pub id: String,
    pub entity_scheme: String,
    pub entity_identifier: String,
    pub period: FilingPeriod,
    pub dimensions: Vec<FilingDimension>,
}

/// Parsed `<xbrli:unit>` (or unprefixed `<unit>`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FilingUnit {
    pub id: String,
    pub measures: Vec<String>,
    pub numerator: Vec<String>,
    pub denominator: Vec<String>,
}

impl FilingUnit {
    /// Canonical short display code (e.g. `USD`, `shares`, `USD/shares`).
    #[must_use]
    pub fn display_code(&self) -> String {
        fn strip(m: &str) -> &str {
            m.rsplit_once(':').map_or(m, |(_, local)| local)
        }
        if !self.measures.is_empty() {
            self.measures
                .iter()
                .map(|m| strip(m))
                .collect::<Vec<_>>()
                .join("*")
        } else if !self.numerator.is_empty() && !self.denominator.is_empty() {
            let num = self
                .numerator
                .iter()
                .map(|m| strip(m))
                .collect::<Vec<_>>()
                .join("*");
            let den = self
                .denominator
                .iter()
                .map(|m| strip(m))
                .collect::<Vec<_>>()
                .join("*");
            format!("{num}/{den}")
        } else {
            self.id.clone()
        }
    }
}

/// Exact fixed-scale decimal value after applying `scale` and `sign` attributes.
/// Value is `mantissa * 10^(-scale)` with zero floating-point conversion.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct FilingValue {
    pub mantissa: i128,
    pub scale: u8,
}

impl FilingValue {
    #[must_use]
    pub fn format_exact(self) -> String {
        format_exact_decimal(self.mantissa, self.scale)
    }
}

/// One readable fact from a real XBRL 2.1 or Inline XBRL filing.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FilingFact {
    pub concept: String,
    pub namespace_prefix: String,
    pub local_name: String,
    pub context_ref: String,
    pub unit_ref: Option<String>,
    pub unit_code: Option<String>,
    pub decimals: Option<FilingDecimals>,
    pub scale_attr: Option<i32>,
    pub sign_attr: Option<String>,
    pub is_nil: bool,
    pub value: Option<FilingValue>,
    pub raw_text: String,
    pub location: FilingLocation,
}

/// A fact encountered in the filing that could not be parsed cleanly. Reported
/// with its exact 1-indexed line/column location — never silently skipped.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct UnreadableFact {
    pub concept: String,
    pub context_ref: Option<String>,
    pub raw_snippet: String,
    pub reason: String,
    pub location: FilingLocation,
}

/// Two facts of one filing for the same concept, context and unit whose numbers
/// cannot both be right. A filing often repeats a number at a coarser rounding
/// (`169,674` thousand in a table, `169.7` million in the text); that is not a
/// conflict.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ConflictingRepeat {
    pub concept: String,
    pub context_ref: String,
    pub unit_ref: Option<String>,
    pub first_location: FilingLocation,
    pub first_value: FilingValue,
    pub second_location: FilingLocation,
    pub second_value: FilingValue,
}

/// Full parsed real-world XBRL 2.1 or Inline XBRL filing.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FilingDocument {
    pub format: FilingFormat,
    pub contexts: BTreeMap<String, FilingContext>,
    pub units: BTreeMap<String, FilingUnit>,
    pub facts: Vec<FilingFact>,
    pub unreadable_facts: Vec<UnreadableFact>,
    pub conflicting_repeats: Vec<ConflictingRepeat>,
}

/// Outcome of comparing one filed numeric fact against an exact certified book
/// amount using the filing's own `decimals` rounding (never an arbitrary tolerance).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FilingValueComparison {
    /// Exact numeric equality (`filed == book`).
    Agrees,
    /// Exact book value rounds to the filed value under the filing's own
    /// `decimals` quantum (`|book - filed| <= 0.5 * 10^(-decimals)`).
    AgreesAfterStatedRounding {
        decimals: i32,
        delta_mantissa: i128,
        delta_scale: u8,
    },
    /// Filed value disagrees with the certified book value beyond the filing's
    /// stated rounding quantum (or `decimals = INF`).
    Differs {
        filed: FilingValue,
        book: FilingValue,
        delta_mantissa: i128,
        delta_scale: u8,
    },
}

fn align_filing_values(a: FilingValue, b: FilingValue) -> Result<(i128, i128, u8), FormatError> {
    let scale = a.scale.max(b.scale);
    let scale_up = |v: FilingValue| -> Result<i128, FormatError> {
        let diff = u32::from(scale.saturating_sub(v.scale));
        if diff == 0 || v.mantissa == 0 {
            return Ok(v.mantissa);
        }
        10i128
            .checked_pow(diff)
            .and_then(|f| v.mantissa.checked_mul(f))
            .ok_or_else(|| FormatError::Overflow {
                format: "xbrl_filing_v1",
                detail: "filing value alignment overflowed i128".into(),
            })
    };
    Ok((scale_up(a)?, scale_up(b)?, scale))
}

/// A number as a filing states it: rounded to the place `decimals` names.
#[derive(Clone, Copy)]
struct StatedNumber {
    value: FilingValue,
    decimals: FilingDecimals,
    location: FilingLocation,
}

impl StatedNumber {
    /// Can both be one exact number, each rounded to its own place? This is
    /// XBRL's rule for consistent duplicates: the intervals
    /// `value ± 0.5 * 10^(-decimals)`, ends included, have a point in common,
    /// and numbers stated to the same place are equal.
    fn restates(self, other: Self) -> Result<bool, FormatError> {
        let (a, b, scale) = align_filing_values(self.value, other.value)?;
        let distance = a.abs_diff(b);
        if distance == 0 || self.decimals == other.decimals {
            return Ok(distance == 0);
        }
        // `2 * distance <= 10^(-decimals) + 10^(-other.decimals)`, counted in
        // steps of the common scale. A place finer than that scale adds less
        // than one step to the right side, which cannot reach the next whole
        // number.
        let mut reach = 0u128;
        for decimals in [self.decimals, other.decimals] {
            let FilingDecimals::Finite(place) = decimals else {
                continue;
            };
            let Ok(zeros) = u32::try_from(i32::from(scale) - place) else {
                continue;
            };
            // 10^39 is more than twice the largest distance of two i128s.
            let Some(step) = 10u128.checked_pow(zeros) else {
                return Ok(true);
            };
            reach = reach.saturating_add(step);
        }
        Ok(distance <= reach / 2)
    }
}

/// The numbers a filing has stated so far for each concept, context and unit:
/// the first one at every place it was rounded to, and the repeats that
/// contradict one of them.
#[derive(Default)]
struct StatedNumbers {
    seen: BTreeMap<(String, String, Option<String>), Vec<StatedNumber>>,
    conflicts: Vec<ConflictingRepeat>,
}

impl StatedNumbers {
    fn record(&mut self, fact: &FilingFact) -> Result<(), FormatError> {
        let Some(value) = fact.value else {
            return Ok(());
        };
        let number = StatedNumber {
            value,
            // A number without `decimals` states every digit.
            decimals: fact.decimals.unwrap_or(FilingDecimals::Inf),
            location: fact.location,
        };
        let stated = self
            .seen
            .entry((
                fact.concept.clone(),
                fact.context_ref.clone(),
                fact.unit_code.clone(),
            ))
            .or_default();
        for first in stated.iter() {
            if !first.restates(number)? {
                self.conflicts.push(ConflictingRepeat {
                    concept: fact.concept.clone(),
                    context_ref: fact.context_ref.clone(),
                    unit_ref: fact.unit_ref.clone(),
                    first_location: first.location,
                    first_value: first.value,
                    second_location: number.location,
                    second_value: number.value,
                });
                return Ok(());
            }
        }
        if stated.iter().all(|first| first.decimals != number.decimals) {
            stated.push(number);
        }
        Ok(())
    }
}

/// Compare a filed fact value against an exact book value using ONLY the
/// filing's own `decimals` attribute (plan §12.1, bead `fa-r8zg.47`).
pub fn compare_filed_vs_book_value(
    filed: FilingValue,
    decimals: FilingDecimals,
    book: FilingValue,
) -> Result<FilingValueComparison, FormatError> {
    let (f_int, b_int, scale) = align_filing_values(filed, book)?;
    let delta = f_int
        .checked_sub(b_int)
        .ok_or_else(|| FormatError::Overflow {
            format: "xbrl_filing_v1",
            detail: "filed-vs-book delta overflowed i128".into(),
        })?;
    if delta == 0 {
        return Ok(FilingValueComparison::Agrees);
    }
    let FilingDecimals::Finite(d) = decimals else {
        return Ok(FilingValueComparison::Differs {
            filed,
            book,
            delta_mantissa: delta,
            delta_scale: scale,
        });
    };
    // Exact half-ulp check in U256:
    // |delta| * 10^(-scale) <= 0.5 * 10^(-d)
    // <=> 2 * |delta| * 10^max(0, d - scale) <= 10^max(0, scale - d)
    let abs_delta = fa_money::wide::U256::from_u128(delta.unsigned_abs());
    let two_abs = abs_delta
        .checked_mul_u128(2)
        .ok_or_else(|| FormatError::Overflow {
            format: "xbrl_filing_v1",
            detail: "rounding comparison overflowed U256".into(),
        })?;
    let scale_i32 = i32::from(scale);
    let pow10_u256 = |exp: u32| -> Result<fa_money::wide::U256, FormatError> {
        let mut acc = fa_money::wide::U256::from_u128(1);
        for _ in 0..exp {
            acc = acc
                .checked_mul_u128(10)
                .ok_or_else(|| FormatError::Overflow {
                    format: "xbrl_filing_v1",
                    detail: "decimals power-of-10 overflowed U256".into(),
                })?;
        }
        Ok(acc)
    };
    let within_half_ulp = if scale_i32 >= d {
        let shift = u32::try_from(scale_i32 - d).unwrap_or(0);
        if shift > 75 {
            false
        } else {
            two_abs <= pow10_u256(shift)?
        }
    } else {
        // Since `delta != 0` and `d > scale`, `|delta| * 10^(-scale) >= 10 * 10^(-d) > 0.5 * 10^(-d)`.
        false
    };
    if within_half_ulp {
        Ok(FilingValueComparison::AgreesAfterStatedRounding {
            decimals: d,
            delta_mantissa: delta,
            delta_scale: scale,
        })
    } else {
        Ok(FilingValueComparison::Differs {
            filed,
            book,
            delta_mantissa: delta,
            delta_scale: scale,
        })
    }
}

struct LineIndex {
    starts: Vec<usize>,
}

impl LineIndex {
    fn new(text: &str) -> Self {
        let mut starts = vec![0usize];
        for (idx, b) in text.bytes().enumerate() {
            if b == b'\n' {
                starts.push(idx + 1);
            }
        }
        Self { starts }
    }

    fn locate(&self, byte_offset: usize) -> FilingLocation {
        let idx = match self.starts.binary_search(&byte_offset) {
            Ok(i) => i,
            Err(i) => i.saturating_sub(1),
        };
        let line_start = self.starts.get(idx).copied().unwrap_or(0);
        FilingLocation {
            line: idx + 1,
            column: byte_offset.saturating_sub(line_start) + 1,
            byte_offset,
        }
    }
}

#[derive(Debug)]
enum XmlToken {
    Start {
        name: String,
        attrs: Vec<(String, String)>,
        self_closing: bool,
        offset: usize,
    },
    End {
        name: String,
    },
    Text {
        text: String,
    },
}

fn unescape_xml_entities(input: &str) -> String {
    if !input.contains('&') {
        return input.to_owned();
    }
    let mut out = String::with_capacity(input.len());
    let mut rest = input;
    while let Some(amp) = rest.find('&') {
        out.push_str(&rest[..amp]);
        rest = &rest[amp + 1..];
        let Some(semi) = rest.find(';') else {
            out.push('&');
            out.push_str(rest);
            return out;
        };
        let entity = &rest[..semi];
        rest = &rest[semi + 1..];
        let decoded = match entity {
            "amp" => Some('&'),
            "lt" => Some('<'),
            "gt" => Some('>'),
            "quot" => Some('"'),
            "apos" => Some('\''),
            "nbsp" => Some(' '),
            _ => entity
                .strip_prefix('#')
                .and_then(|number| match number.strip_prefix(['x', 'X']) {
                    Some(hex) => u32::from_str_radix(hex, 16).ok(),
                    None => number.parse().ok(),
                })
                .and_then(char::from_u32),
        };
        // An unknown reference stays as it is written: a number around it is
        // then unreadable, not a different number.
        if let Some(ch) = decoded {
            out.push(ch);
        } else {
            out.push('&');
            out.push_str(entity);
            out.push(';');
        }
    }
    out.push_str(rest);
    out
}

fn tokenize_filing_xml(xml: &str) -> Result<Vec<XmlToken>, FormatError> {
    let bytes = xml.as_bytes();
    let len = bytes.len();
    let mut i = 0usize;
    let mut tokens = Vec::new();
    while i < len {
        if bytes[i] != b'<' {
            let start = i;
            while i < len && bytes[i] != b'<' {
                i += 1;
            }
            tokens.push(XmlToken::Text {
                text: unescape_xml_entities(&xml[start..i]),
            });
            continue;
        }
        let offset = i;
        if xml[i..].starts_with("<!--") {
            let Some(end) = xml[i + 4..].find("-->") else {
                return Err(FormatError::Parse {
                    format: "xbrl_filing_v1",
                    detail: format!("unterminated XML comment at byte {offset}"),
                });
            };
            i = i + 4 + end + 3;
            continue;
        }
        if xml[i..].starts_with("<![CDATA[") {
            let Some(end) = xml[i + 9..].find("]]>") else {
                return Err(FormatError::Parse {
                    format: "xbrl_filing_v1",
                    detail: format!("unterminated CDATA section at byte {offset}"),
                });
            };
            tokens.push(XmlToken::Text {
                text: xml[i + 9..i + 9 + end].to_owned(),
            });
            i = i + 9 + end + 3;
            continue;
        }
        if xml[i..].starts_with("<?") {
            let Some(end) = xml[i + 2..].find("?>") else {
                return Err(FormatError::Parse {
                    format: "xbrl_filing_v1",
                    detail: format!("unterminated processing instruction at byte {offset}"),
                });
            };
            i = i + 2 + end + 2;
            continue;
        }
        if xml[i..].starts_with("<!") {
            let Some(end) = xml[i + 2..].find('>') else {
                return Err(FormatError::Parse {
                    format: "xbrl_filing_v1",
                    detail: format!("unterminated XML declaration at byte {offset}"),
                });
            };
            i = i + 2 + end + 1;
            continue;
        }
        if i + 1 < len && bytes[i + 1] == b'/' {
            i += 2;
            while i < len && bytes[i].is_ascii_whitespace() {
                i += 1;
            }
            let name_start = i;
            while i < len && !bytes[i].is_ascii_whitespace() && bytes[i] != b'>' {
                i += 1;
            }
            let name = xml[name_start..i].to_owned();
            while i < len && bytes[i] != b'>' {
                i += 1;
            }
            if i >= len {
                return Err(FormatError::Parse {
                    format: "xbrl_filing_v1",
                    detail: format!("unterminated closing tag </{name} at byte {offset}"),
                });
            }
            i += 1;
            tokens.push(XmlToken::End { name });
            continue;
        }
        // Opening or self-closing tag.
        i += 1;
        while i < len && bytes[i].is_ascii_whitespace() {
            i += 1;
        }
        let name_start = i;
        while i < len && !bytes[i].is_ascii_whitespace() && bytes[i] != b'>' && bytes[i] != b'/' {
            i += 1;
        }
        let name = xml[name_start..i].to_owned();
        if name.is_empty() {
            return Err(FormatError::Parse {
                format: "xbrl_filing_v1",
                detail: format!("empty XML tag name at byte {offset}"),
            });
        }
        let mut attrs = Vec::new();
        let mut self_closing = false;
        loop {
            while i < len && bytes[i].is_ascii_whitespace() {
                i += 1;
            }
            if i >= len {
                return Err(FormatError::Parse {
                    format: "xbrl_filing_v1",
                    detail: format!("unterminated start tag <{name} at byte {offset}"),
                });
            }
            if bytes[i] == b'>' {
                i += 1;
                break;
            }
            if bytes[i] == b'/' && i + 1 < len && bytes[i + 1] == b'>' {
                self_closing = true;
                i += 2;
                break;
            }
            let attr_start = i;
            while i < len
                && !bytes[i].is_ascii_whitespace()
                && bytes[i] != b'='
                && bytes[i] != b'>'
                && bytes[i] != b'/'
            {
                i += 1;
            }
            let attr_name = xml[attr_start..i].to_owned();
            while i < len && bytes[i].is_ascii_whitespace() {
                i += 1;
            }
            let attr_val = if i < len && bytes[i] == b'=' {
                i += 1;
                while i < len && bytes[i].is_ascii_whitespace() {
                    i += 1;
                }
                if i < len && (bytes[i] == b'"' || bytes[i] == b'\'') {
                    let quote = bytes[i];
                    i += 1;
                    let val_start = i;
                    while i < len && bytes[i] != quote {
                        i += 1;
                    }
                    if i >= len {
                        return Err(FormatError::Parse {
                            format: "xbrl_filing_v1",
                            detail: format!(
                                "unterminated attribute `{attr_name}` on <{name}> at byte {offset}"
                            ),
                        });
                    }
                    let v = unescape_xml_entities(&xml[val_start..i]);
                    i += 1;
                    v
                } else {
                    let val_start = i;
                    while i < len && !bytes[i].is_ascii_whitespace() && bytes[i] != b'>' {
                        i += 1;
                    }
                    unescape_xml_entities(&xml[val_start..i])
                }
            } else {
                String::new()
            };
            if !attr_name.is_empty() {
                attrs.push((attr_name, attr_val));
            } else if i == attr_start {
                // A `/` that does not close the tag.
                i += 1;
            }
        }
        tokens.push(XmlToken::Start {
            name,
            attrs,
            self_closing,
            offset,
        });
    }
    Ok(tokens)
}

fn split_qname(qname: &str) -> (&str, &str) {
    qname.split_once(':').unwrap_or(("", qname))
}

fn find_attr<'a>(attrs: &'a [(String, String)], wanted: &str) -> Option<&'a str> {
    attrs
        .iter()
        .find(|(k, _)| k == wanted)
        .map(|(_, v)| v.as_str())
}

fn find_attr_local<'a>(attrs: &'a [(String, String)], wanted_local: &str) -> Option<&'a str> {
    attrs
        .iter()
        .find(|(k, _)| split_qname(k).1 == wanted_local)
        .map(|(_, v)| v.as_str())
}

fn parse_filing_decimals(raw: &str) -> Result<FilingDecimals, String> {
    let trimmed = raw.trim();
    if trimmed == "INF" {
        return Ok(FilingDecimals::Inf);
    }
    let val: i32 = trimmed
        .parse()
        .map_err(|_| format!("invalid decimals attribute `{trimmed}` (expected integer or INF)"))?;
    if !(-30..=30).contains(&val) {
        return Err(format!("decimals attribute `{val}` out of bounds -30..=30"));
    }
    Ok(FilingDecimals::Finite(val))
}

/// The start of a fact's text, for a message about it.
fn text_snippet(text: &str) -> String {
    const SHOWN: usize = 120;
    if text.len() <= SHOWN {
        return text.to_owned();
    }
    format!("{}...", &text[..text.floor_char_boundary(SHOWN)])
}

/// How a fact's text writes its number.
#[derive(Clone, Copy)]
enum NumberStyle {
    /// Digits with this decimal mark and this thousands separator; spaces also
    /// separate thousands.
    Digits { mark: char, separator: char },
    /// Any text; the number is zero.
    Zero,
    /// One dash; the number is zero.
    Dash,
    /// A whole number in English words.
    EnglishWords,
}

/// Look up an inline fact's `format`. The XBRL transformation registries
/// renamed their formats (`numdotdecimal` became `num-dot-decimal`), so hyphens
/// do not count; `numwordsen` is the SEC's. A format that is not listed makes
/// the fact unreadable: the same digits mean another number under another one.
fn number_style(format: Option<&str>) -> Result<NumberStyle, String> {
    let name = format.map_or("", str::trim);
    let local = split_qname(name).1.to_ascii_lowercase().replace('-', "");
    match local.as_str() {
        "" | "numdotdecimal" | "numdotdecimalin" | "numcommadot" | "numspacedot" => {
            Ok(NumberStyle::Digits {
                mark: '.',
                separator: ',',
            })
        }
        "numcommadecimal" | "numcomma" | "numdotcomma" | "numspacecomma" => {
            Ok(NumberStyle::Digits {
                mark: ',',
                separator: '.',
            })
        }
        "fixedzero" => Ok(NumberStyle::Zero),
        "zerodash" | "numdash" => Ok(NumberStyle::Dash),
        "numwordsen" => Ok(NumberStyle::EnglishWords),
        _ => Err(format!(
            "number format `{}` is not supported",
            text_snippet(name)
        )),
    }
}

/// Split a written number into its sign, its digits and how many of them stand
/// behind the decimal mark.
fn written_digits(text: &str, mark: char, separator: char) -> Result<(bool, String, i32), String> {
    let (negative, body) = if let Some(inner) = text
        .strip_prefix('(')
        .and_then(|rest| rest.strip_suffix(')'))
    {
        (true, inner)
    } else if let Some(rest) = text.strip_prefix(['-', '\u{2212}']) {
        (true, rest)
    } else {
        (false, text.strip_prefix('+').unwrap_or(text))
    };
    let mut digits = String::with_capacity(body.len());
    let mut whole_digits = None;
    for ch in body.chars() {
        if ch.is_ascii_digit() {
            digits.push(ch);
        } else if ch == mark {
            if whole_digits.replace(digits.len()).is_some() {
                return Err(format!("more than one `{mark}`"));
            }
        } else if ch != separator && !ch.is_whitespace() {
            return Err(format!("unexpected character `{ch}`"));
        }
    }
    if digits.is_empty() {
        return Err("no digits".into());
    }
    let behind = digits.len() - whole_digits.unwrap_or(digits.len());
    let behind = i32::try_from(behind).map_err(|_| "too many digits".to_owned())?;
    Ok((negative, digits, behind))
}

/// A whole number in English words, as filings write small counts: `two`,
/// `Twenty-five`, `one hundred and five thousand`; `no` and `none` are zero.
/// `None` when the words are not one number.
fn english_number(text: &str) -> Option<u64> {
    const ONES: [&str; 19] = [
        "one",
        "two",
        "three",
        "four",
        "five",
        "six",
        "seven",
        "eight",
        "nine",
        "ten",
        "eleven",
        "twelve",
        "thirteen",
        "fourteen",
        "fifteen",
        "sixteen",
        "seventeen",
        "eighteen",
        "nineteen",
    ];
    const TENS: [&str; 8] = [
        "twenty", "thirty", "forty", "fifty", "sixty", "seventy", "eighty", "ninety",
    ];
    const GROUPS: [(&str, u64); 4] = [
        ("thousand", 1_000),
        ("million", 1_000_000),
        ("billion", 1_000_000_000),
        ("trillion", 1_000_000_000_000),
    ];
    let lower = text.to_lowercase();
    let words: Vec<&str> = lower
        .split(|c: char| c.is_whitespace() || matches!(c, ',' | '-' | '\u{2011}'))
        .filter(|word| !word.is_empty() && *word != "and")
        .collect();
    match words.as_slice() {
        [] => return None,
        ["no" | "none" | "zero"] => return Some(0),
        _ => {}
    }
    // `room` is what the group being read can still take: after `twenty` only
    // a number below ten, after `hundred` one below a hundred.
    let (mut total, mut group, mut room, mut last_size) = (0u64, 0u64, 1_000u64, u64::MAX);
    for word in words {
        let small = (1..)
            .zip(ONES)
            .find(|&(_, name)| name == word)
            .map(|(value, _)| (value, 1))
            .or_else(|| {
                (2..)
                    .zip(TENS)
                    .find(|&(_, name)| name == word)
                    .map(|(tens, _)| (tens * 10, 10))
            });
        if let Some((value, left)) = small {
            if value >= room {
                return None;
            }
            group += value;
            room = left;
        } else if word == "hundred" && (1..100).contains(&group) {
            group *= 100;
            room = 100;
        } else {
            let &(_, size) = GROUPS.iter().find(|(name, _)| *name == word)?;
            if group == 0 || size >= last_size {
                return None;
            }
            total += group * size;
            (group, room, last_size) = (0, 1_000, size);
        }
    }
    Some(total + group)
}

fn parse_filing_numeric_value(
    raw_text: &str,
    scale_attr: Option<i32>,
    sign_attr: Option<&str>,
    format_attr: Option<&str>,
) -> Result<FilingValue, String> {
    let scale_shift = scale_attr.unwrap_or(0);
    if !(-18..=18).contains(&scale_shift) {
        return Err(format!(
            "inline XBRL scale attribute `{scale_shift}` out of bounds -18..=18"
        ));
    }
    let negate_from_sign = match sign_attr {
        None | Some("") => false,
        Some("-") => true,
        Some(other) => {
            return Err(format!(
                "invalid sign attribute `{other}` (expected `-` or omitted)"
            ));
        }
    };
    let trimmed = raw_text.trim();
    let shown = text_snippet(trimmed);
    let (text_negative, digits, raw_scale) = match number_style(format_attr)? {
        NumberStyle::Zero => (false, "0".to_owned(), 0),
        NumberStyle::Dash => {
            if !matches!(trimmed, "-" | "\u{2013}" | "\u{2014}" | "\u{2212}") {
                return Err(format!(
                    "unreadable numeric text `{shown}` (expected a dash)"
                ));
            }
            (false, "0".to_owned(), 0)
        }
        NumberStyle::EnglishWords => {
            let count = english_number(trimmed).ok_or_else(|| {
                format!("unreadable numeric text `{shown}` (expected a number in words)")
            })?;
            (false, count.to_string(), 0)
        }
        NumberStyle::Digits { mark, separator } => written_digits(trimmed, mark, separator)
            .map_err(|reason| format!("unreadable numeric text `{shown}` ({reason})"))?,
    };
    let mut mag: i128 = digits
        .parse()
        .map_err(|_| format!("numeric value `{shown}` exceeds exact i128 bounds"))?;
    let eff_exp = scale_shift - raw_scale;
    let final_scale: u8 = if eff_exp >= 0 {
        let shift = u32::try_from(eff_exp).map_err(|_| "scale exponent overflow")?;
        if mag != 0 {
            let factor = 10i128
                .checked_pow(shift)
                .ok_or_else(|| format!("scale shift 10^{shift} overflows i128"))?;
            mag = mag
                .checked_mul(factor)
                .ok_or_else(|| format!("scaled value `{shown}` * 10^{shift} overflows i128"))?;
        }
        0
    } else {
        let neg_exp = u32::try_from(-eff_exp).map_err(|_| "negative scale overflow")?;
        u8::try_from(neg_exp)
            .ok()
            .filter(|&s| s <= 30)
            .ok_or_else(|| format!("effective decimal scale {neg_exp} exceeds maximum 30"))?
    };
    let is_neg = text_negative ^ negate_from_sign;
    let mantissa = if is_neg && mag != 0 {
        mag.checked_neg()
            .ok_or_else(|| "negated value overflows i128".to_owned())?
    } else {
        mag
    };
    Ok(FilingValue {
        mantissa,
        scale: final_scale,
    })
}

/// A fact element as the filing writes it, before its number is read.
struct WrittenFact {
    concept: String,
    context_ref: Option<String>,
    unit_ref: Option<String>,
    decimals: Option<String>,
    scale: Option<String>,
    sign: Option<String>,
    format: Option<String>,
    is_nil: bool,
    /// The element is for numbers only, whatever its attributes say.
    is_numeric: bool,
    /// It holds a numerator and a denominator instead of one number.
    is_fraction: bool,
    text: String,
    offset: usize,
}

impl WrittenFact {
    /// What the attributes of the element at `offset` say; its concept and its
    /// text are the caller's.
    fn from_attrs(attrs: &[(String, String)], offset: usize) -> Self {
        let attr = |name| find_attr(attrs, name).map(|value| value.trim().to_owned());
        Self {
            concept: String::new(),
            context_ref: attr("contextRef"),
            unit_ref: attr("unitRef"),
            decimals: attr("decimals"),
            scale: attr("scale"),
            sign: attr("sign"),
            format: attr("format"),
            is_nil: matches!(
                find_attr_local(attrs, "nil").map(str::trim),
                Some("true" | "1")
            ),
            is_numeric: false,
            is_fraction: false,
            text: String::new(),
            offset,
        }
    }
}

/// Read a real-world XBRL 2.1 instance XML or Inline XBRL (XHTML) filing whole
/// (plan §12.1, bead `fa-r8zg.47`).
///
/// Supports arbitrary namespaces and company extension concepts, explicit and
/// typed dimensions, negative and `INF` decimals, inline `scale`/`sign`/`format`
/// attributes, multiple contexts and units, and repeated facts. Unreadable facts
/// are reported with their exact 1-indexed line and column in
/// [`FilingDocument::unreadable_facts`] and are never silently skipped.
pub fn read_xbrl_filing(xml: &str) -> Result<FilingDocument, FormatError> {
    if xml.len() > MAX_FILING_BYTES {
        return Err(FormatError::Parse {
            format: "xbrl_filing_v1",
            detail: format!(
                "XBRL filing size {} exceeds maximum {} bytes",
                xml.len(),
                MAX_FILING_BYTES
            ),
        });
    }
    let line_index = LineIndex::new(xml);
    let tokens = tokenize_filing_xml(xml)?;

    let mut ix_prefixes: BTreeSet<String> = BTreeSet::from(["ix".to_owned()]);
    let mut is_inline = false;
    for tok in &tokens {
        if let XmlToken::Start { name, attrs, .. } = tok {
            let (prefix, local) = split_qname(name);
            if local.eq_ignore_ascii_case("html")
                || local.eq_ignore_ascii_case("nonfraction")
                || local.eq_ignore_ascii_case("nonnumeric")
                || local.eq_ignore_ascii_case("header") && prefix == "ix"
            {
                is_inline = true;
            }
            for (k, v) in attrs {
                let bound = if k == "xmlns" {
                    Some("")
                } else {
                    k.strip_prefix("xmlns:")
                };
                if let Some(prefix) = bound
                    && v.contains("inlineXBRL")
                {
                    ix_prefixes.insert(prefix.to_owned());
                    is_inline = true;
                }
            }
        }
    }

    let mut contexts: BTreeMap<String, FilingContext> = BTreeMap::new();
    let mut units: BTreeMap<String, FilingUnit> = BTreeMap::new();

    // Pass 1: extract every context and unit definition (anywhere in XBRL 2.1
    // root or inside Inline XBRL `<ix:resources>`).
    let mut idx = 0usize;
    while idx < tokens.len() {
        let XmlToken::Start {
            name,
            attrs,
            self_closing,
            offset,
        } = &tokens[idx]
        else {
            idx += 1;
            continue;
        };
        let (_, local) = split_qname(name);
        if local == "context" && !*self_closing {
            if contexts.len() >= MAX_FILING_CONTEXTS {
                return Err(FormatError::Parse {
                    format: "xbrl_filing_v1",
                    detail: format!("filing exceeds maximum {MAX_FILING_CONTEXTS} contexts"),
                });
            }
            let ctx_id = find_attr(attrs, "id").unwrap_or("").trim().to_owned();
            let mut entity_scheme = String::new();
            let mut entity_identifier = String::new();
            let mut instant: Option<String> = None;
            let mut start_date: Option<String> = None;
            let mut end_date: Option<String> = None;
            let mut forever = false;
            let mut dimensions: Vec<FilingDimension> = Vec::new();
            let mut depth = 1usize;
            let mut active_leaf: Option<&str> = None;
            let mut active_explicit_axis: Option<String> = None;
            let mut active_typed_axis: Option<String> = None;
            let mut typed_member_tag: Option<String> = None;
            let mut text_buf = String::new();
            idx += 1;
            while idx < tokens.len() && depth > 0 {
                match &tokens[idx] {
                    XmlToken::Start {
                        name: cname,
                        attrs: cattrs,
                        self_closing: csc,
                        ..
                    } => {
                        let (_, clocal) = split_qname(cname);
                        if !*csc {
                            depth += 1;
                        }
                        if clocal == "identifier" {
                            entity_scheme = find_attr(cattrs, "scheme").unwrap_or("").to_owned();
                            active_leaf = Some("identifier");
                            text_buf.clear();
                        } else if clocal == "instant" {
                            active_leaf = Some("instant");
                            text_buf.clear();
                        } else if clocal == "startDate" {
                            active_leaf = Some("startDate");
                            text_buf.clear();
                        } else if clocal == "endDate" {
                            active_leaf = Some("endDate");
                            text_buf.clear();
                        } else if clocal == "forever" {
                            forever = true;
                        } else if clocal == "explicitMember" {
                            active_explicit_axis =
                                find_attr(cattrs, "dimension").map(|axis| axis.trim().to_owned());
                            text_buf.clear();
                        } else if clocal == "typedMember" {
                            active_typed_axis =
                                find_attr(cattrs, "dimension").map(|axis| axis.trim().to_owned());
                            typed_member_tag = None;
                            text_buf.clear();
                        } else if active_typed_axis.is_some() && typed_member_tag.is_none() {
                            typed_member_tag = Some(cname.clone());
                            text_buf.clear();
                        }
                    }
                    XmlToken::Text { text } => {
                        text_buf.push_str(text);
                    }
                    XmlToken::End { name: ename } => {
                        let (_, elocal) = split_qname(ename);
                        if elocal == "identifier" && active_leaf == Some("identifier") {
                            entity_identifier = text_buf.trim().to_owned();
                            active_leaf = None;
                        } else if elocal == "instant" && active_leaf == Some("instant") {
                            instant = Some(text_buf.trim().to_owned());
                            active_leaf = None;
                        } else if elocal == "startDate" && active_leaf == Some("startDate") {
                            start_date = Some(text_buf.trim().to_owned());
                            active_leaf = None;
                        } else if elocal == "endDate" && active_leaf == Some("endDate") {
                            end_date = Some(text_buf.trim().to_owned());
                            active_leaf = None;
                        } else if elocal == "explicitMember" {
                            if let Some(axis) = active_explicit_axis.take() {
                                dimensions.push(FilingDimension {
                                    axis,
                                    member: text_buf.trim().to_owned(),
                                    typed_value: None,
                                });
                            }
                            text_buf.clear();
                        } else if elocal == "typedMember" {
                            if let Some(axis) = active_typed_axis.take() {
                                dimensions.push(FilingDimension {
                                    axis,
                                    member: typed_member_tag.take().unwrap_or_default(),
                                    typed_value: Some(text_buf.trim().to_owned()),
                                });
                            }
                            text_buf.clear();
                        }
                        depth = depth.saturating_sub(1);
                    }
                }
                idx += 1;
            }
            if dimensions.len() > MAX_FILING_DIMENSIONS_PER_CONTEXT {
                return Err(FormatError::Parse {
                    format: "xbrl_filing_v1",
                    detail: format!(
                        "context `{ctx_id}` has more than {MAX_FILING_DIMENSIONS_PER_CONTEXT} dimensions"
                    ),
                });
            }
            if !ctx_id.is_empty() {
                dimensions.sort();
                let period = if let Some(date) = instant {
                    FilingPeriod::Instant { date }
                } else if let (Some(start_date), Some(end_date)) = (start_date, end_date) {
                    FilingPeriod::Duration {
                        start_date,
                        end_date,
                    }
                } else if forever {
                    FilingPeriod::Forever
                } else {
                    let loc = line_index.locate(*offset);
                    return Err(FormatError::Parse {
                        format: "xbrl_filing_v1",
                        detail: format!(
                            "context `{ctx_id}` at line {}, column {} has no valid period",
                            loc.line, loc.column
                        ),
                    });
                };
                contexts.insert(
                    ctx_id.clone(),
                    FilingContext {
                        id: ctx_id,
                        entity_scheme,
                        entity_identifier,
                        period,
                        dimensions,
                    },
                );
            }
            continue;
        }
        if local == "unit" && !*self_closing {
            if units.len() >= MAX_FILING_UNITS {
                return Err(FormatError::Parse {
                    format: "xbrl_filing_v1",
                    detail: format!("filing exceeds maximum {MAX_FILING_UNITS} units"),
                });
            }
            let unit_id = find_attr(attrs, "id").unwrap_or("").trim().to_owned();
            let mut measures = Vec::new();
            let mut numerator = Vec::new();
            let mut denominator = Vec::new();
            let mut in_num = false;
            let mut in_den = false;
            let mut in_measure = false;
            let mut text_buf = String::new();
            let mut depth = 1usize;
            idx += 1;
            while idx < tokens.len() && depth > 0 {
                match &tokens[idx] {
                    XmlToken::Start {
                        name: cname,
                        self_closing: csc,
                        ..
                    } => {
                        let (_, clocal) = split_qname(cname);
                        if !*csc {
                            depth += 1;
                        }
                        if clocal == "unitNumerator" {
                            in_num = true;
                        } else if clocal == "unitDenominator" {
                            in_den = true;
                        } else if clocal == "measure" {
                            in_measure = true;
                            text_buf.clear();
                        }
                    }
                    XmlToken::Text { text } => {
                        if in_measure {
                            text_buf.push_str(text);
                        }
                    }
                    XmlToken::End { name: ename } => {
                        let (_, elocal) = split_qname(ename);
                        if elocal == "measure" && in_measure {
                            let val = text_buf.trim().to_owned();
                            if !val.is_empty() {
                                if in_num {
                                    numerator.push(val);
                                } else if in_den {
                                    denominator.push(val);
                                } else {
                                    measures.push(val);
                                }
                            }
                            in_measure = false;
                        } else if elocal == "unitNumerator" {
                            in_num = false;
                        } else if elocal == "unitDenominator" {
                            in_den = false;
                        }
                        depth = depth.saturating_sub(1);
                    }
                }
                idx += 1;
            }
            if !unit_id.is_empty() {
                units.insert(
                    unit_id.clone(),
                    FilingUnit {
                        id: unit_id,
                        measures,
                        numerator,
                        denominator,
                    },
                );
            }
            continue;
        }
        idx += 1;
    }

    // Pass 2: extract facts (never skipping unreadable facts).
    let mut facts: Vec<FilingFact> = Vec::new();
    let mut unreadable_facts: Vec<UnreadableFact> = Vec::new();
    let mut numbers = StatedNumbers::default();

    let mut record_fact = |unreadable_facts: &mut Vec<UnreadableFact>,
                           written: WrittenFact|
     -> Result<(), FormatError> {
        let WrittenFact {
            concept,
            context_ref: context_ref_opt,
            unit_ref: unit_ref_opt,
            decimals: decimals_opt,
            scale: scale_opt,
            sign: sign_opt,
            format: format_opt,
            is_nil,
            is_numeric: is_numeric_tag,
            is_fraction,
            text: raw_text,
            offset,
        } = written;
        if facts.len().saturating_add(unreadable_facts.len()) >= MAX_FILING_FACTS {
            return Err(FormatError::Parse {
                format: "xbrl_filing_v1",
                detail: format!("filing exceeds maximum {MAX_FILING_FACTS} facts"),
            });
        }
        let location = line_index.locate(offset);
        let snippet = text_snippet(&raw_text);
        let push_bad = |unreadable: &mut Vec<UnreadableFact>, reason: String| {
            unreadable.push(UnreadableFact {
                concept: concept.clone(),
                context_ref: context_ref_opt.clone(),
                raw_snippet: snippet.clone(),
                reason,
                location,
            });
        };

        if concept.trim().is_empty() {
            push_bad(unreadable_facts, "fact is missing concept name".into());
            return Ok(());
        }
        let Some(context_ref) = context_ref_opt
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_owned)
        else {
            push_bad(
                unreadable_facts,
                format!("fact `{concept}` is missing required contextRef"),
            );
            return Ok(());
        };
        if !contexts.contains_key(&context_ref) {
            push_bad(
                unreadable_facts,
                format!("fact `{concept}` references unknown contextRef `{context_ref}`"),
            );
            return Ok(());
        }
        let unit_code = if let Some(ref uref) = unit_ref_opt {
            let Some(unit) = units.get(uref) else {
                push_bad(
                    unreadable_facts,
                    format!("fact `{concept}` references unknown unitRef `{uref}`"),
                );
                return Ok(());
            };
            Some(unit.display_code())
        } else {
            None
        };
        let parsed_scale: Option<i32> = match scale_opt.as_deref().map(str::trim) {
            None | Some("") => None,
            Some(s) => match s.parse::<i32>() {
                Ok(v) if (-18..=18).contains(&v) => Some(v),
                Ok(v) => {
                    push_bad(
                        unreadable_facts,
                        format!("fact `{concept}` has out-of-range scale `{v}`"),
                    );
                    return Ok(());
                }
                Err(_) => {
                    push_bad(
                        unreadable_facts,
                        format!("fact `{concept}` has invalid scale `{s}`"),
                    );
                    return Ok(());
                }
            },
        };
        let parsed_decimals = match decimals_opt.as_deref() {
            None => None,
            Some(d) => match parse_filing_decimals(d) {
                Ok(dec) => Some(dec),
                Err(reason) => {
                    push_bad(unreadable_facts, format!("fact `{concept}`: {reason}"));
                    return Ok(());
                }
            },
        };
        let expects_numeric = is_numeric_tag || unit_ref_opt.is_some() || decimals_opt.is_some();
        let value = if is_nil || !expects_numeric {
            None
        } else {
            let number = if is_fraction {
                Err("a number written as a fraction is not supported".to_owned())
            } else {
                parse_filing_numeric_value(
                    &raw_text,
                    parsed_scale,
                    sign_opt.as_deref(),
                    format_opt.as_deref(),
                )
            };
            match number {
                Ok(val) => Some(val),
                Err(reason) => {
                    push_bad(unreadable_facts, format!("fact `{concept}`: {reason}"));
                    return Ok(());
                }
            }
        };

        let (ns_prefix, local_name) = split_qname(&concept);
        let fact = FilingFact {
            concept: concept.clone(),
            namespace_prefix: ns_prefix.to_owned(),
            local_name: local_name.to_owned(),
            context_ref,
            unit_ref: unit_ref_opt,
            unit_code,
            decimals: parsed_decimals,
            scale_attr: parsed_scale,
            sign_attr: sign_opt,
            is_nil,
            value,
            raw_text: raw_text.trim().to_owned(),
            location,
        };
        numbers.record(&fact)?;
        facts.push(fact);
        Ok(())
    };

    if is_inline {
        // Inline XBRL extraction: support nested HTML tags, `<ix:exclude>`,
        // `<ix:nonFraction>`, `<ix:nonNumeric>` and `<ix:fraction>`.
        struct OpenInlineFact {
            tag_name: String,
            written: WrittenFact,
        }
        let mut stack: Vec<OpenInlineFact> = Vec::new();
        let mut exclude_depth = 0usize;
        for tok in &tokens {
            match tok {
                XmlToken::Start {
                    name,
                    attrs,
                    self_closing,
                    offset,
                } => {
                    let (prefix, local) = split_qname(name);
                    if ix_prefixes.contains(prefix) && local.eq_ignore_ascii_case("exclude") {
                        if !*self_closing {
                            exclude_depth += 1;
                        }
                        continue;
                    }
                    let is_fraction = local.eq_ignore_ascii_case("fraction");
                    let is_numeric = is_fraction || local.eq_ignore_ascii_case("nonfraction");
                    if ix_prefixes.contains(prefix)
                        && (is_numeric || local.eq_ignore_ascii_case("nonnumeric"))
                    {
                        let written = WrittenFact {
                            concept: find_attr(attrs, "name").unwrap_or("").trim().to_owned(),
                            is_numeric,
                            is_fraction,
                            ..WrittenFact::from_attrs(attrs, *offset)
                        };
                        if *self_closing {
                            record_fact(&mut unreadable_facts, written)?;
                        } else if stack.len() < MAX_FILING_NESTED_FACTS {
                            stack.push(OpenInlineFact {
                                tag_name: name.clone(),
                                written,
                            });
                        } else {
                            let loc = line_index.locate(*offset);
                            return Err(FormatError::Parse {
                                format: "xbrl_filing_v1",
                                detail: format!(
                                    "the fact at line {}, column {} stands inside {MAX_FILING_NESTED_FACTS} open facts",
                                    loc.line, loc.column
                                ),
                            });
                        }
                    }
                }
                XmlToken::Text { text } => {
                    if exclude_depth == 0 {
                        for open in &mut stack {
                            open.written.text.push_str(text);
                        }
                    }
                }
                XmlToken::End { name } => {
                    let (prefix, local) = split_qname(name);
                    if ix_prefixes.contains(prefix) && local.eq_ignore_ascii_case("exclude") {
                        exclude_depth = exclude_depth.saturating_sub(1);
                        continue;
                    }
                    if let Some(pos) = stack.iter().rposition(|o| o.tag_name == *name) {
                        let finished = stack.remove(pos);
                        record_fact(&mut unreadable_facts, finished.written)?;
                    }
                }
            }
        }
        // Any unclosed inline fact tag is reported with its location.
        for OpenInlineFact { tag_name, written } in stack {
            unreadable_facts.push(UnreadableFact {
                concept: written.concept,
                context_ref: written.context_ref,
                raw_snippet: text_snippet(&written.text),
                reason: format!("unclosed inline XBRL tag <{tag_name}>"),
                location: line_index.locate(written.offset),
            });
        }
    } else {
        // XBRL 2.1 instance extraction: every direct/nested fact element carrying
        // `contextRef` (or malformed numeric fact carrying `unitRef`/`decimals`)
        // across ANY namespace, skipping structural metadata subtrees.
        let mut skip_depth = 0usize;
        let mut i = 0usize;
        while i < tokens.len() {
            match &tokens[i] {
                XmlToken::Start {
                    name,
                    attrs,
                    self_closing,
                    offset,
                } => {
                    let (_, local) = split_qname(name);
                    if skip_depth > 0 {
                        if !*self_closing {
                            skip_depth += 1;
                        }
                        i += 1;
                        continue;
                    }
                    if matches!(
                        local,
                        "context"
                            | "unit"
                            | "schemaRef"
                            | "linkbaseRef"
                            | "roleRef"
                            | "arcroleRef"
                            | "footnoteLink"
                    ) {
                        if !*self_closing {
                            skip_depth = 1;
                        }
                        i += 1;
                        continue;
                    }
                    let mut written = WrittenFact {
                        concept: name.clone(),
                        // Only an inline fact has these; here the element's
                        // text is the number itself.
                        scale: None,
                        sign: None,
                        format: None,
                        ..WrittenFact::from_attrs(attrs, *offset)
                    };
                    let is_fact = written.context_ref.is_some()
                        || written.unit_ref.is_some()
                        || written.decimals.is_some();
                    if is_fact {
                        if !*self_closing {
                            let mut depth = 1usize;
                            i += 1;
                            while i < tokens.len() && depth > 0 {
                                match &tokens[i] {
                                    XmlToken::Start {
                                        self_closing: csc, ..
                                    } => {
                                        // The only elements a number may hold
                                        // are a numerator and a denominator.
                                        written.is_fraction = true;
                                        if !*csc {
                                            depth += 1;
                                        }
                                    }
                                    XmlToken::Text { text } => written.text.push_str(text),
                                    XmlToken::End { .. } => {
                                        depth = depth.saturating_sub(1);
                                    }
                                }
                                i += 1;
                            }
                            if depth > 0 {
                                unreadable_facts.push(UnreadableFact {
                                    concept: written.concept,
                                    context_ref: written.context_ref,
                                    raw_snippet: text_snippet(&written.text),
                                    reason: "unclosed XBRL fact element".into(),
                                    location: line_index.locate(written.offset),
                                });
                                continue;
                            }
                        } else {
                            i += 1;
                        }
                        record_fact(&mut unreadable_facts, written)?;
                        continue;
                    }
                }
                XmlToken::End { .. } => {
                    if skip_depth > 0 {
                        skip_depth = skip_depth.saturating_sub(1);
                    }
                }
                XmlToken::Text { .. } => {}
            }
            i += 1;
        }
    }

    Ok(FilingDocument {
        format: if is_inline {
            FilingFormat::InlineXbrl
        } else {
            FilingFormat::Xbrl21Instance
        },
        contexts,
        units,
        facts,
        unreadable_facts,
        conflicting_repeats: numbers.conflicts,
    })
}

// =============================================================================
// Declared-layout CSV filing reader & two-directional filing tie-out engine
// (plan §12.1 `tieout.filing`, bead `fa-r8zg.47`)
// =============================================================================

/// Declared column layout for reading a tabular filing exported as CSV
/// (`fa-r8zg.47` item 7). Every column index is 0-based; messages count
/// columns from 1, as a spreadsheet shows them.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CsvFilingLayout {
    pub delimiter: char,
    pub has_header: bool,
    pub concept_col: usize,
    pub period_col: usize,
    pub unit_col: Option<usize>,
    pub value_col: usize,
    pub decimals_col: Option<usize>,
    pub scale_col: Option<usize>,
    pub sign_col: Option<usize>,
    /// Optional explicit dimensions as `(axis_name, column_index)`.
    pub dimension_cols: Vec<(String, usize)>,
}

fn parse_csv_period(raw: &str) -> Result<FilingPeriod, String> {
    let trimmed = raw.trim();
    if trimmed.eq_ignore_ascii_case("forever") {
        return Ok(FilingPeriod::Forever);
    }
    if let Some((start, end)) = trimmed.split_once("..") {
        let s = start.trim();
        let e = end.trim();
        let s_day = DateDay::parse(s).map_err(|_| format!("invalid start date `{s}`"))?;
        let e_day = DateDay::parse(e).map_err(|_| format!("invalid end date `{e}`"))?;
        if e_day < s_day {
            return Err(format!("duration end `{e}` precedes start `{s}`"));
        }
        return Ok(FilingPeriod::Duration {
            start_date: s.to_owned(),
            end_date: e.to_owned(),
        });
    }
    DateDay::parse(trimmed).map_err(|_| format!("invalid instant date `{trimmed}`"))?;
    Ok(FilingPeriod::Instant {
        date: trimmed.to_owned(),
    })
}

fn split_csv_logical_rows(
    text: &str,
    delimiter: char,
) -> Vec<(usize, Result<Vec<String>, String>)> {
    let mut rows = Vec::new();
    let bytes = text.as_bytes();
    let mut pos = 0usize;
    while pos < bytes.len() {
        let row_offset = pos;
        let mut fields = Vec::new();
        let mut field = String::new();
        let mut in_quotes = false;
        let mut field_started_quoted = false;
        let mut at_field_start = true;
        let mut row_error: Option<String> = None;

        while pos < bytes.len() {
            let ch = text[pos..].chars().next().unwrap_or('\0');
            let ch_len = ch.len_utf8();
            if in_quotes {
                if ch == '"' {
                    let next_pos = pos + ch_len;
                    if text[next_pos..].starts_with('"') {
                        field.push('"');
                        pos = next_pos + 1;
                    } else {
                        in_quotes = false;
                        pos = next_pos;
                    }
                } else {
                    field.push(ch);
                    pos += ch_len;
                }
            } else if ch == '"' && at_field_start {
                in_quotes = true;
                field_started_quoted = true;
                at_field_start = false;
                pos += ch_len;
            } else if ch == delimiter {
                fields.push(core::mem::take(&mut field));
                at_field_start = true;
                field_started_quoted = false;
                pos += ch_len;
            } else if ch == '\n' {
                pos += ch_len;
                break;
            } else if ch == '\r' {
                pos += ch_len;
                if text[pos..].starts_with('\n') {
                    pos += 1;
                }
                break;
            } else {
                if field_started_quoted && !ch.is_whitespace() && row_error.is_none() {
                    row_error = Some("unexpected characters after closing quote".into());
                }
                field.push(ch);
                at_field_start = false;
                pos += ch_len;
            }
        }
        if in_quotes && row_error.is_none() {
            row_error = Some("unclosed quoted CSV field".into());
        }
        fields.push(field);
        let is_blank = fields.len() == 1 && fields[0].trim().is_empty() && row_error.is_none();
        if !is_blank {
            rows.push((
                row_offset,
                match row_error {
                    Some(err) => Err(err),
                    None => Ok(fields),
                },
            ));
        }
    }
    rows
}

/// Read a CSV filing under a caller-declared [`CsvFilingLayout`] into the same
/// [`FilingDocument`] model used by XBRL 2.1 and Inline XBRL (`fa-r8zg.47` item 7).
/// Every unreadable row is reported with its 1-indexed line/column location —
/// never silently skipped.
pub fn read_csv_filing(csv: &str, layout: &CsvFilingLayout) -> Result<FilingDocument, FormatError> {
    if csv.len() > MAX_FILING_BYTES {
        return Err(FormatError::Parse {
            format: "csv_filing_v1",
            detail: format!("CSV filing exceeds maximum size of {MAX_FILING_BYTES} bytes"),
        });
    }
    if matches!(layout.delimiter, '"' | '\n' | '\r') {
        return Err(FormatError::Parse {
            format: "csv_filing_v1",
            detail: "CSV delimiter cannot be quote or newline".into(),
        });
    }
    if layout.dimension_cols.len() > MAX_FILING_DIMENSIONS_PER_CONTEXT {
        return Err(FormatError::Parse {
            format: "csv_filing_v1",
            detail: format!(
                "layout exceeds maximum {MAX_FILING_DIMENSIONS_PER_CONTEXT} dimensions per context"
            ),
        });
    }

    let source = csv.strip_prefix('\u{feff}').unwrap_or(csv);
    let line_index = LineIndex::new(source);
    let rows = split_csv_logical_rows(source, layout.delimiter);

    let mut contexts: BTreeMap<String, FilingContext> = BTreeMap::new();
    let mut context_keys: BTreeMap<(FilingPeriod, Vec<FilingDimension>), String> = BTreeMap::new();
    let mut units: BTreeMap<String, FilingUnit> = BTreeMap::new();
    let mut facts: Vec<FilingFact> = Vec::new();
    let mut unreadable_facts: Vec<UnreadableFact> = Vec::new();
    let mut numbers = StatedNumbers::default();

    for (row_idx, (offset, parsed_row)) in rows.into_iter().enumerate() {
        if layout.has_header && row_idx == 0 {
            continue;
        }
        if facts.len().saturating_add(unreadable_facts.len()) >= MAX_FILING_FACTS {
            return Err(FormatError::Parse {
                format: "csv_filing_v1",
                detail: format!("CSV filing exceeds maximum {MAX_FILING_FACTS} facts"),
            });
        }
        let location = line_index.locate(offset);
        let fields = match parsed_row {
            Ok(f) => f,
            Err(reason) => {
                unreadable_facts.push(UnreadableFact {
                    concept: String::new(),
                    context_ref: None,
                    raw_snippet: String::new(),
                    reason,
                    location,
                });
                continue;
            }
        };
        let get_col = |col: usize| -> Option<&str> { fields.get(col).map(String::as_str) };
        let concept = get_col(layout.concept_col).unwrap_or("").trim().to_owned();
        let raw_value = get_col(layout.value_col).unwrap_or("").trim().to_owned();
        let snippet = text_snippet(&raw_value);
        let push_bad = |unreadable: &mut Vec<UnreadableFact>, reason: String| {
            unreadable.push(UnreadableFact {
                concept: concept.clone(),
                context_ref: None,
                raw_snippet: snippet.clone(),
                reason,
                location,
            });
        };

        if concept.is_empty() {
            push_bad(
                &mut unreadable_facts,
                format!(
                    "CSV row is missing concept column {}",
                    layout.concept_col + 1
                ),
            );
            continue;
        }
        let Some(period_raw) = get_col(layout.period_col) else {
            push_bad(
                &mut unreadable_facts,
                format!("CSV row is missing period column {}", layout.period_col + 1),
            );
            continue;
        };
        let period = match parse_csv_period(period_raw) {
            Ok(p) => p,
            Err(reason) => {
                push_bad(&mut unreadable_facts, format!("fact `{concept}`: {reason}"));
                continue;
            }
        };
        let Some(value_raw) = get_col(layout.value_col) else {
            push_bad(
                &mut unreadable_facts,
                format!("CSV row is missing value column {}", layout.value_col + 1),
            );
            continue;
        };
        let mut dimensions = Vec::new();
        let mut dim_error = false;
        for (axis, col) in &layout.dimension_cols {
            let Some(raw) = get_col(*col) else {
                push_bad(
                    &mut unreadable_facts,
                    format!(
                        "fact `{concept}`: missing dimension column {} for `{axis}`",
                        col + 1
                    ),
                );
                dim_error = true;
                break;
            };
            let trimmed = raw.trim();
            if !trimmed.is_empty() {
                dimensions.push(FilingDimension {
                    axis: axis.clone(),
                    member: trimmed.to_owned(),
                    typed_value: None,
                });
            }
        }
        if dim_error {
            continue;
        }
        dimensions.sort();

        let unit_code = match layout.unit_col {
            None => None,
            Some(col) => match get_col(col) {
                None => {
                    push_bad(
                        &mut unreadable_facts,
                        format!("fact `{concept}`: missing unit column {}", col + 1),
                    );
                    continue;
                }
                Some(raw) => {
                    let trimmed = raw.trim();
                    if trimmed.is_empty() {
                        None
                    } else {
                        Some(trimmed.to_owned())
                    }
                }
            },
        };
        let parsed_decimals = match layout.decimals_col {
            None => None,
            Some(col) => match get_col(col).map(str::trim) {
                None => {
                    push_bad(
                        &mut unreadable_facts,
                        format!("fact `{concept}`: missing decimals column {}", col + 1),
                    );
                    continue;
                }
                Some("") => None,
                Some(d) => match parse_filing_decimals(d) {
                    Ok(dec) => Some(dec),
                    Err(reason) => {
                        push_bad(&mut unreadable_facts, format!("fact `{concept}`: {reason}"));
                        continue;
                    }
                },
            },
        };
        let parsed_scale = match layout.scale_col {
            None => None,
            Some(col) => match get_col(col).map(str::trim) {
                None => {
                    push_bad(
                        &mut unreadable_facts,
                        format!("fact `{concept}`: missing scale column {}", col + 1),
                    );
                    continue;
                }
                Some("") => None,
                Some(s) => match s.parse::<i32>() {
                    Ok(v) if (-18..=18).contains(&v) => Some(v),
                    Ok(v) => {
                        push_bad(
                            &mut unreadable_facts,
                            format!("fact `{concept}`: out-of-range scale `{v}`"),
                        );
                        continue;
                    }
                    Err(_) => {
                        push_bad(
                            &mut unreadable_facts,
                            format!("fact `{concept}`: invalid scale `{s}`"),
                        );
                        continue;
                    }
                },
            },
        };
        let sign_attr = match layout.sign_col {
            None => None,
            Some(col) => match get_col(col).map(str::trim) {
                None => {
                    push_bad(
                        &mut unreadable_facts,
                        format!("fact `{concept}`: missing sign column {}", col + 1),
                    );
                    continue;
                }
                Some("") => None,
                Some(s) => Some(s.to_owned()),
            },
        };

        let is_nil = value_raw.trim().eq_ignore_ascii_case("nil");
        let value = if is_nil {
            None
        } else {
            match parse_filing_numeric_value(value_raw, parsed_scale, sign_attr.as_deref(), None) {
                Ok(val) => Some(val),
                Err(reason) => {
                    push_bad(&mut unreadable_facts, format!("fact `{concept}`: {reason}"));
                    continue;
                }
            }
        };

        let ctx_key = (period.clone(), dimensions.clone());
        let context_ref = if let Some(existing) = context_keys.get(&ctx_key) {
            existing.clone()
        } else {
            if contexts.len() >= MAX_FILING_CONTEXTS {
                return Err(FormatError::Parse {
                    format: "csv_filing_v1",
                    detail: format!("CSV filing exceeds maximum {MAX_FILING_CONTEXTS} contexts"),
                });
            }
            let id = format!("csv_ctx_{:06}", contexts.len() + 1);
            contexts.insert(
                id.clone(),
                FilingContext {
                    id: id.clone(),
                    entity_scheme: "csv".to_owned(),
                    entity_identifier: "declared".to_owned(),
                    period,
                    dimensions,
                },
            );
            context_keys.insert(ctx_key, id.clone());
            id
        };

        let unit_ref = if let Some(ref code) = unit_code {
            if !units.contains_key(code) {
                if units.len() >= MAX_FILING_UNITS {
                    return Err(FormatError::Parse {
                        format: "csv_filing_v1",
                        detail: format!("CSV filing exceeds maximum {MAX_FILING_UNITS} units"),
                    });
                }
                units.insert(
                    code.clone(),
                    FilingUnit {
                        id: code.clone(),
                        measures: vec![code.clone()],
                        numerator: Vec::new(),
                        denominator: Vec::new(),
                    },
                );
            }
            Some(code.clone())
        } else {
            None
        };

        let (namespace_prefix, local_name) = split_qname(&concept);
        let fact = FilingFact {
            concept: concept.clone(),
            namespace_prefix: namespace_prefix.to_owned(),
            local_name: local_name.to_owned(),
            context_ref,
            unit_ref,
            unit_code,
            decimals: parsed_decimals,
            scale_attr: parsed_scale,
            sign_attr,
            is_nil,
            value,
            raw_text: value_raw.trim().to_owned(),
            location,
        };
        numbers.record(&fact)?;
        facts.push(fact);
    }

    Ok(FilingDocument {
        format: FilingFormat::CsvDeclared,
        contexts,
        units,
        facts,
        unreadable_facts,
        conflicting_repeats: numbers.conflicts,
    })
}

/// One certified row produced by the books (e.g. a line of a certified
/// statement or regulatory schedule) pinned to its recorded `known_at`
/// sequence and certificate digest (`fa-r8zg.47` items 2, 4, 5).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CertifiedBookRow {
    pub row_key: String,
    pub label: String,
    pub period: FilingPeriod,
    pub unit_code: String,
    pub value: FilingValue,
    pub known_at: u64,
    pub certificate_digest: [u8; 32],
}

/// How a filing fact maps to one or more certified book rows: either a direct
/// signed row reference or an exact signed linear combination over certified rows.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum FilingMappingTarget {
    Row {
        row_key: String,
        /// `+1` or `-1` (explicit presentation sign; never guessed).
        sign: i8,
    },
    Formula {
        /// Non-empty list of `(sign ∈ {-1, +1}, row_key)` terms summed in exact aligned `i128`.
        terms: Vec<(i8, String)>,
    },
}

/// One mapping rule linking a filing fact `(concept, optional period, optional
/// unit, exact sorted dimensions)` to a [`FilingMappingTarget`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FilingMappingRule {
    pub concept: String,
    pub period: Option<FilingPeriod>,
    pub unit_code: Option<String>,
    pub dimensions: Vec<FilingDimension>,
    pub target: FilingMappingTarget,
}

/// Per-fact tie-out outcome (`fa-r8zg.47` item 3).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum FilingFactOutcome {
    Agrees,
    AgreesAfterStatedRounding {
        decimals: i32,
        delta_mantissa: i128,
        delta_scale: u8,
    },
    Differs {
        filed: FilingValue,
        book: FilingValue,
        delta_mantissa: i128,
        delta_scale: u8,
    },
    NotMapped,
    NoCertifiedRow {
        missing_row_keys: Vec<String>,
    },
    NilFact,
    NonNumeric,
}

impl FilingFactOutcome {
    #[must_use]
    pub const fn label(&self) -> &'static str {
        match self {
            Self::Agrees => "agrees",
            Self::AgreesAfterStatedRounding { .. } => "agrees_after_stated_rounding",
            Self::Differs { .. } => "differs",
            Self::NotMapped => "not_mapped",
            Self::NoCertifiedRow { .. } => "no_certified_row",
            Self::NilFact => "nil_fact",
            Self::NonNumeric => "non_numeric",
        }
    }
}

/// One compared filing fact with its full coordinate, values, rounding, and outcome.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FilingFactTieOut {
    pub concept: String,
    pub context_ref: String,
    pub period: Option<FilingPeriod>,
    pub unit_code: Option<String>,
    pub dimensions: Vec<FilingDimension>,
    pub filed_value: Option<FilingValue>,
    pub decimals: Option<FilingDecimals>,
    pub book_value: Option<FilingValue>,
    pub target_rows: Vec<String>,
    pub outcome: FilingFactOutcome,
    pub location: FilingLocation,
}

/// A certified row from the books that the filing left out (`fa-r8zg.47` item 4).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MissingFiledRow {
    pub row_key: String,
    pub label: String,
    pub period: FilingPeriod,
    pub unit_code: String,
    pub value: FilingValue,
    pub known_at: u64,
    pub certificate_digest: [u8; 32],
}

/// Complete, deterministic, two-directional filing tie-out report (`fa-r8zg.47`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FilingTieOutReport {
    pub format: FilingFormat,
    /// Distinct sorted `known_at` sequences pinned across the certified book rows.
    pub book_known_ats: Vec<u64>,
    pub total_facts: u64,
    pub mapped_facts: u64,
    pub agrees: u64,
    pub agrees_after_rounding: u64,
    pub differs: u64,
    pub not_mapped: u64,
    pub no_certified_row: u64,
    pub unreadable_facts: Vec<UnreadableFact>,
    pub conflicting_repeats: Vec<ConflictingRepeat>,
    pub fact_results: Vec<FilingFactTieOut>,
    pub missing_filed_rows: Vec<MissingFiledRow>,
    pub digest: [u8; 32],
}

impl FilingTieOutReport {
    /// Exact integer share of numeric filing facts covered by the mapping, in
    /// basis points (`0..=10_000`, zero floats).
    #[must_use]
    pub fn mapped_share_bps(&self) -> u32 {
        if self.total_facts == 0 {
            return 0;
        }
        let bps =
            u128::from(self.mapped_facts).saturating_mul(10_000) / u128::from(self.total_facts);
        u32::try_from(bps).unwrap_or(10_000)
    }

    /// True only when there are zero differences, zero missing certified rows,
    /// zero unreadable facts, zero conflicting repeats, and zero omitted book rows.
    #[must_use]
    pub fn is_clean(&self) -> bool {
        self.differs == 0
            && self.no_certified_row == 0
            && self.unreadable_facts.is_empty()
            && self.conflicting_repeats.is_empty()
            && self.missing_filed_rows.is_empty()
    }

    /// Per-fact audit log lines (`concept`, `context`, `unit`, `filed`, `book`,
    /// `rounding`, `outcome`) matching `fa-r8zg.47` logging requirements.
    #[must_use]
    pub fn log_lines(&self) -> Vec<String> {
        self.fact_results
            .iter()
            .map(|r| {
                let rounding = match r.decimals {
                    Some(FilingDecimals::Finite(d)) => format!("decimals={d}"),
                    Some(FilingDecimals::Inf) => "decimals=INF".to_owned(),
                    None => "decimals=exact".to_owned(),
                };
                format!(
                    "tieout concept={} context={} unit={} filed={} book={} rounding={} outcome={}",
                    r.concept,
                    r.context_ref,
                    r.unit_code.as_deref().unwrap_or("none"),
                    r.filed_value
                        .map_or_else(|| "none".to_owned(), FilingValue::format_exact),
                    r.book_value
                        .map_or_else(|| "none".to_owned(), FilingValue::format_exact),
                    rounding,
                    r.outcome.label(),
                )
            })
            .collect()
    }
}

/// A certified book row's key: its row key, period and unit code.
type RowKey = (String, FilingPeriod, String);

/// A mapping target's value and the rows it read, or the row keys the book
/// lacks.
type TargetValue = Result<(FilingValue, Vec<RowKey>), Vec<String>>;

fn evaluate_target_value(
    target: &FilingMappingTarget,
    period: &FilingPeriod,
    unit_code: &str,
    row_index: &BTreeMap<RowKey, &CertifiedBookRow>,
) -> Result<TargetValue, FormatError> {
    let terms: Vec<(i8, &str)> = match target {
        FilingMappingTarget::Row { row_key, sign } => vec![(*sign, row_key.as_str())],
        FilingMappingTarget::Formula { terms } => {
            terms.iter().map(|(s, k)| (*s, k.as_str())).collect()
        }
    };
    let mut missing = Vec::new();
    let mut resolved = Vec::with_capacity(terms.len());
    let mut covered_keys = Vec::with_capacity(terms.len());
    for (sign, row_key) in terms {
        let key = (row_key.to_owned(), period.clone(), unit_code.to_owned());
        match row_index.get(&key) {
            Some(row) => {
                resolved.push((sign, row.value));
                covered_keys.push(key);
            }
            None => missing.push(row_key.to_owned()),
        }
    }
    if !missing.is_empty() {
        missing.sort();
        missing.dedup();
        return Ok(Err(missing));
    }
    let scale = resolved.iter().map(|(_, v)| v.scale).max().unwrap_or(0);
    let mut acc = 0i128;
    for (sign, v) in resolved {
        let diff = u32::from(scale.saturating_sub(v.scale));
        let scaled = if diff == 0 || v.mantissa == 0 {
            v.mantissa
        } else {
            10i128
                .checked_pow(diff)
                .and_then(|f| v.mantissa.checked_mul(f))
                .ok_or_else(|| FormatError::Overflow {
                    format: "filing_tieout_v1",
                    detail: "formula row alignment overflowed i128".into(),
                })?
        };
        let signed = if sign < 0 {
            scaled.checked_neg().ok_or_else(|| FormatError::Overflow {
                format: "filing_tieout_v1",
                detail: "formula sign negation overflowed i128".into(),
            })?
        } else {
            scaled
        };
        acc = acc
            .checked_add(signed)
            .ok_or_else(|| FormatError::Overflow {
                format: "filing_tieout_v1",
                detail: "formula sum overflowed i128".into(),
            })?;
    }
    Ok(Ok((
        FilingValue {
            mantissa: acc,
            scale,
        },
        covered_keys,
    )))
}

/// Compare every fact of a parsed [`FilingDocument`] against certified book
/// rows under `mapping` in both directions (`fa-r8zg.47`), using ONLY the
/// filing's own `decimals` rounding (never an arbitrary tolerance).
pub fn tie_out_filing(
    filing: &FilingDocument,
    mapping: &[FilingMappingRule],
    certified_rows: &[CertifiedBookRow],
) -> Result<FilingTieOutReport, FormatError> {
    for rule in mapping {
        if rule.concept.trim().is_empty() {
            return Err(FormatError::Parse {
                format: "filing_tieout_v1",
                detail: "mapping rule has empty concept".into(),
            });
        }
        match &rule.target {
            FilingMappingTarget::Row { row_key, sign } => {
                if row_key.trim().is_empty() || !matches!(sign, -1 | 1) {
                    return Err(FormatError::Parse {
                        format: "filing_tieout_v1",
                        detail: format!(
                            "mapping rule for `{}` has invalid row target or sign `{sign}`",
                            rule.concept
                        ),
                    });
                }
            }
            FilingMappingTarget::Formula { terms } => {
                if terms.is_empty()
                    || terms
                        .iter()
                        .any(|(s, k)| k.trim().is_empty() || !matches!(s, -1 | 1))
                {
                    return Err(FormatError::Parse {
                        format: "filing_tieout_v1",
                        detail: format!(
                            "mapping rule for `{}` has empty or invalid formula terms",
                            rule.concept
                        ),
                    });
                }
            }
        }
    }

    let mut row_index: BTreeMap<RowKey, &CertifiedBookRow> = BTreeMap::new();
    let mut book_known_ats_set = BTreeSet::new();
    for row in certified_rows {
        let key = (
            row.row_key.clone(),
            row.period.clone(),
            row.unit_code.clone(),
        );
        if row_index.insert(key, row).is_some() {
            return Err(FormatError::Parse {
                format: "filing_tieout_v1",
                detail: format!(
                    "duplicate certified book row `{}` for period `{}` unit `{}`",
                    row.row_key,
                    row.period.render(),
                    row.unit_code
                ),
            });
        }
        book_known_ats_set.insert(row.known_at);
    }
    let book_known_ats: Vec<u64> = book_known_ats_set.into_iter().collect();

    let mut covered_rows: BTreeSet<RowKey> = BTreeSet::new();
    let mut fact_results = Vec::with_capacity(filing.facts.len());
    let mut total_facts = 0u64;
    let mut mapped_facts = 0u64;
    let mut agrees = 0u64;
    let mut agrees_after_rounding = 0u64;
    let mut differs = 0u64;
    let mut not_mapped = 0u64;
    let mut no_certified_row = 0u64;

    for fact in &filing.facts {
        let ctx = filing.contexts.get(&fact.context_ref);
        let period = ctx.map(|c| c.period.clone());
        let mut fact_dims = ctx.map(|c| c.dimensions.clone()).unwrap_or_default();
        fact_dims.sort();

        let matched: Vec<&FilingMappingRule> = mapping
            .iter()
            .filter(|rule| {
                if rule.concept != fact.concept {
                    return false;
                }
                if let Some(ref want_period) = rule.period
                    && period.as_ref() != Some(want_period)
                {
                    return false;
                }
                if let Some(ref want_unit) = rule.unit_code
                    && fact.unit_code.as_deref() != Some(want_unit.as_str())
                {
                    return false;
                }
                let mut rule_dims = rule.dimensions.clone();
                rule_dims.sort();
                rule_dims == fact_dims
            })
            .collect();
        if matched.len() > 1 {
            return Err(FormatError::Parse {
                format: "filing_tieout_v1",
                detail: format!(
                    "ambiguous mapping: {} rules match fact `{}` in context `{}`",
                    matched.len(),
                    fact.concept,
                    fact.context_ref
                ),
            });
        }
        let rule = matched.first().copied();
        let target_rows: Vec<String> = match rule.map(|r| &r.target) {
            Some(FilingMappingTarget::Row { row_key, .. }) => vec![row_key.clone()],
            Some(FilingMappingTarget::Formula { terms }) => {
                terms.iter().map(|(_, k)| k.clone()).collect()
            }
            None => Vec::new(),
        };

        if fact.is_nil {
            fact_results.push(FilingFactTieOut {
                concept: fact.concept.clone(),
                context_ref: fact.context_ref.clone(),
                period,
                unit_code: fact.unit_code.clone(),
                dimensions: fact_dims,
                filed_value: None,
                decimals: fact.decimals,
                book_value: None,
                target_rows,
                outcome: FilingFactOutcome::NilFact,
                location: fact.location,
            });
            continue;
        }
        let Some(filed_value) = fact.value else {
            fact_results.push(FilingFactTieOut {
                concept: fact.concept.clone(),
                context_ref: fact.context_ref.clone(),
                period,
                unit_code: fact.unit_code.clone(),
                dimensions: fact_dims,
                filed_value: None,
                decimals: fact.decimals,
                book_value: None,
                target_rows,
                outcome: FilingFactOutcome::NonNumeric,
                location: fact.location,
            });
            continue;
        };

        total_facts += 1;
        let Some(rule) = rule else {
            not_mapped += 1;
            fact_results.push(FilingFactTieOut {
                concept: fact.concept.clone(),
                context_ref: fact.context_ref.clone(),
                period,
                unit_code: fact.unit_code.clone(),
                dimensions: fact_dims,
                filed_value: Some(filed_value),
                decimals: fact.decimals,
                book_value: None,
                target_rows,
                outcome: FilingFactOutcome::NotMapped,
                location: fact.location,
            });
            continue;
        };
        mapped_facts += 1;

        let (Some(p), Some(u)) = (&period, fact.unit_code.as_deref()) else {
            no_certified_row += 1;
            fact_results.push(FilingFactTieOut {
                concept: fact.concept.clone(),
                context_ref: fact.context_ref.clone(),
                period,
                unit_code: fact.unit_code.clone(),
                dimensions: fact_dims,
                filed_value: Some(filed_value),
                decimals: fact.decimals,
                book_value: None,
                target_rows: target_rows.clone(),
                outcome: FilingFactOutcome::NoCertifiedRow {
                    missing_row_keys: target_rows,
                },
                location: fact.location,
            });
            continue;
        };

        match evaluate_target_value(&rule.target, p, u, &row_index)? {
            Err(missing_row_keys) => {
                no_certified_row += 1;
                fact_results.push(FilingFactTieOut {
                    concept: fact.concept.clone(),
                    context_ref: fact.context_ref.clone(),
                    period,
                    unit_code: fact.unit_code.clone(),
                    dimensions: fact_dims,
                    filed_value: Some(filed_value),
                    decimals: fact.decimals,
                    book_value: None,
                    target_rows,
                    outcome: FilingFactOutcome::NoCertifiedRow { missing_row_keys },
                    location: fact.location,
                });
            }
            Ok((book_value, used_keys)) => {
                for key in used_keys {
                    covered_rows.insert(key);
                }
                // Absent decimals means exact comparison (`Inf`), never an arbitrary tolerance.
                let decimals = fact.decimals.unwrap_or(FilingDecimals::Inf);
                let outcome = match compare_filed_vs_book_value(filed_value, decimals, book_value)?
                {
                    FilingValueComparison::Agrees => {
                        agrees += 1;
                        FilingFactOutcome::Agrees
                    }
                    FilingValueComparison::AgreesAfterStatedRounding {
                        decimals,
                        delta_mantissa,
                        delta_scale,
                    } => {
                        agrees_after_rounding += 1;
                        FilingFactOutcome::AgreesAfterStatedRounding {
                            decimals,
                            delta_mantissa,
                            delta_scale,
                        }
                    }
                    FilingValueComparison::Differs {
                        filed,
                        book,
                        delta_mantissa,
                        delta_scale,
                    } => {
                        differs += 1;
                        FilingFactOutcome::Differs {
                            filed,
                            book,
                            delta_mantissa,
                            delta_scale,
                        }
                    }
                };
                fact_results.push(FilingFactTieOut {
                    concept: fact.concept.clone(),
                    context_ref: fact.context_ref.clone(),
                    period,
                    unit_code: fact.unit_code.clone(),
                    dimensions: fact_dims,
                    filed_value: Some(filed_value),
                    decimals: fact.decimals,
                    book_value: Some(book_value),
                    target_rows,
                    outcome,
                    location: fact.location,
                });
            }
        }
    }

    let mut missing_filed_rows = Vec::new();
    for row in certified_rows {
        let key = (
            row.row_key.clone(),
            row.period.clone(),
            row.unit_code.clone(),
        );
        if !covered_rows.contains(&key) {
            missing_filed_rows.push(MissingFiledRow {
                row_key: row.row_key.clone(),
                label: row.label.clone(),
                period: row.period.clone(),
                unit_code: row.unit_code.clone(),
                value: row.value,
                known_at: row.known_at,
                certificate_digest: row.certificate_digest,
            });
        }
    }

    let mut w = Writer::new();
    w.str(filing.format.as_str());
    w.list(&book_known_ats, |w, &seq| {
        w.u64(seq);
    });
    w.u64(total_facts)
        .u64(mapped_facts)
        .u64(agrees)
        .u64(agrees_after_rounding)
        .u64(differs)
        .u64(not_mapped)
        .u64(no_certified_row);
    w.list(&fact_results, |w, r| {
        w.str(&r.concept)
            .str(&r.context_ref)
            .str(r.unit_code.as_deref().unwrap_or(""))
            .str(r.outcome.label())
            .u64(r.location.line as u64)
            .u64(r.location.column as u64);
        w.opt(r.filed_value.as_ref(), |w, v| {
            w.i128(v.mantissa).u8(v.scale);
        });
        w.opt(r.book_value.as_ref(), |w, v| {
            w.i128(v.mantissa).u8(v.scale);
        });
    });
    w.list(&missing_filed_rows, |w, m| {
        w.str(&m.row_key)
            .str(&m.period.render())
            .str(&m.unit_code)
            .i128(m.value.mantissa)
            .u8(m.value.scale)
            .u64(m.known_at)
            .fixed(&m.certificate_digest);
    });
    w.list(&filing.unreadable_facts, |w, u| {
        w.str(&u.concept)
            .str(&u.reason)
            .u64(u.location.line as u64)
            .u64(u.location.column as u64);
    });
    w.list(&filing.conflicting_repeats, |w, c| {
        w.str(&c.concept)
            .str(&c.context_ref)
            .i128(c.first_value.mantissa)
            .u8(c.first_value.scale)
            .i128(c.second_value.mantissa)
            .u8(c.second_value.scale);
    });
    let canonical = w.finish().map_err(|e| FormatError::Parse {
        format: "filing_tieout_v1",
        detail: format!("tie-out digest encoding failed: {e}"),
    })?;
    let digest = domain_digest(b"fa:filing-tieout:v1", &[&canonical]);

    Ok(FilingTieOutReport {
        format: filing.format,
        book_known_ats,
        total_facts,
        mapped_facts,
        agrees,
        agrees_after_rounding,
        differs,
        not_mapped,
        no_certified_row,
        unreadable_facts: filing.unreadable_facts.clone(),
        conflicting_repeats: filing.conflicting_repeats.clone(),
        fact_results,
        missing_filed_rows,
        digest,
    })
}

/// Canonical wire magic for offline-verifiable filing tie-out certificates
/// (`fa-r8zg.47` item 6, verified independently by `fa-verify filing-tieout`).
pub const FILING_TIEOUT_CERTIFICATE_FORMAT: &[u8] = b"fa:filing-tieout-certificate:v1";
const FILING_TIEOUT_CERTIFICATE_DIGEST_DOMAIN: &[u8] = b"fa:filing-tieout-certificate-digest:v1";

/// Inputs needed to emit a canonical `fa:filing-tieout-certificate:v1` artifact.
#[derive(Clone, Debug)]
pub struct FilingTieOutCertificateInput<'a> {
    pub book_id: [u8; 16],
    pub branch_id: [u8; 16],
    pub filing_document_oid: [u8; 32],
    pub filing_doc_kind: u8,
    pub filing_doc_commit: [u8; 32],
    /// When `Some`, embeds the filing's raw bytes (`filing_bytes_and_arithmetic`).
    /// When `None`, marks the certificate `arithmetic_only`.
    pub embedded_filing_bytes: Option<&'a [u8]>,
    pub csv_layout: Option<&'a CsvFilingLayout>,
    pub certified_rows: &'a [CertifiedBookRow],
    pub mapping: &'a [FilingMappingRule],
    pub report: &'a FilingTieOutReport,
}

fn write_period(w: &mut Writer, p: &FilingPeriod) {
    match p {
        FilingPeriod::Instant { date } => {
            w.u8(1).str(date);
        }
        FilingPeriod::Duration {
            start_date,
            end_date,
        } => {
            w.u8(2).str(start_date).str(end_date);
        }
        FilingPeriod::Forever => {
            w.u8(3);
        }
    }
}

fn write_decimals(w: &mut Writer, d: FilingDecimals) {
    match d {
        FilingDecimals::Inf => {
            w.u8(0);
        }
        FilingDecimals::Finite(v) => {
            w.u8(1).i32(v);
        }
    }
}

fn write_dims(w: &mut Writer, dims: &[FilingDimension]) {
    let mut sorted: Vec<(&str, &str)> = dims
        .iter()
        .map(|d| {
            (
                d.axis.as_str(),
                d.typed_value.as_deref().unwrap_or(d.member.as_str()),
            )
        })
        .collect();
    sorted.sort();
    w.list(&sorted, |w, (axis, member)| {
        w.str(axis).str(member);
    });
}

/// Encode a canonical `fa:filing-tieout-certificate:v1` and its BLAKE3 digest.
pub fn encode_filing_tieout_certificate(
    input: &FilingTieOutCertificateInput<'_>,
) -> Result<(Vec<u8>, [u8; 32]), FormatError> {
    let format_tag: u8 = match input.report.format {
        FilingFormat::Xbrl21Instance => 1,
        FilingFormat::InlineXbrl => 2,
        FilingFormat::CsvDeclared => 3,
    };
    let scope_tag: u8 = if input.embedded_filing_bytes.is_some() {
        1
    } else {
        2
    };
    let mut w = Writer::new();
    w.fixed(FILING_TIEOUT_CERTIFICATE_FORMAT)
        .fixed(&input.book_id)
        .fixed(&input.branch_id);
    w.list(&input.report.book_known_ats, |w, &seq| {
        w.u64(seq);
    });
    w.fixed(&input.filing_document_oid)
        .u8(input.filing_doc_kind)
        .fixed(&input.filing_doc_commit)
        .u8(format_tag)
        .u8(scope_tag);
    w.opt(input.embedded_filing_bytes.as_ref(), |w, bytes| {
        w.bytes(bytes);
    });
    if let Some(layout) = input.csv_layout {
        let delim_byte = u8::try_from(layout.delimiter).map_err(|_| FormatError::Parse {
            format: "filing_tieout_certificate_v1",
            detail: format!("CSV delimiter `{}` must be ASCII", layout.delimiter),
        })?;
        w.u8(1)
            .u8(delim_byte)
            .u8(u8::from(layout.has_header))
            .u32(layout.concept_col as u32)
            .u32(layout.period_col as u32);
        w.opt(layout.unit_col.as_ref(), |w, &c| {
            w.u32(c as u32);
        });
        w.u32(layout.value_col as u32);
        w.opt(layout.decimals_col.as_ref(), |w, &c| {
            w.u32(c as u32);
        });
        w.opt(layout.scale_col.as_ref(), |w, &c| {
            w.u32(c as u32);
        });
        w.opt(layout.sign_col.as_ref(), |w, &c| {
            w.u32(c as u32);
        });
        w.list(&layout.dimension_cols, |w, (axis, col)| {
            w.str(axis).u32(*col as u32);
        });
    } else {
        w.u8(0);
    }
    w.list(input.certified_rows, |w, row| {
        w.str(&row.row_key).str(&row.label);
        write_period(w, &row.period);
        w.str(&row.unit_code)
            .i128(row.value.mantissa)
            .u8(row.value.scale)
            .u64(row.known_at)
            .fixed(&row.certificate_digest);
    });
    w.list(input.mapping, |w, rule| {
        w.str(&rule.concept);
        w.opt(rule.period.as_ref(), write_period);
        w.opt(rule.unit_code.as_ref(), |w, u| {
            w.str(u);
        });
        write_dims(w, &rule.dimensions);
        match &rule.target {
            FilingMappingTarget::Row { row_key, sign } => {
                w.u8(1).u8(u8::from(*sign >= 0)).str(row_key);
            }
            FilingMappingTarget::Formula { terms } => {
                w.u8(2);
                w.list(terms, |w, (sign, key)| {
                    w.u8(u8::from(*sign >= 0)).str(key);
                });
            }
        }
    });
    w.list(&input.report.fact_results, |w, fact| {
        w.str(&fact.concept).str(&fact.context_ref);
        w.opt(fact.period.as_ref(), write_period);
        w.opt(fact.unit_code.as_ref(), |w, u| {
            w.str(u);
        });
        write_dims(w, &fact.dimensions);
        w.u8(u8::from(matches!(fact.outcome, FilingFactOutcome::NilFact)));
        w.opt(fact.filed_value.as_ref(), |w, v| {
            w.i128(v.mantissa).u8(v.scale);
        });
        w.opt(fact.decimals.as_ref(), |w, &d| {
            write_decimals(w, d);
        });
        w.opt(fact.book_value.as_ref(), |w, v| {
            w.i128(v.mantissa).u8(v.scale);
        });
        match &fact.outcome {
            FilingFactOutcome::Agrees => {
                w.u8(1);
            }
            FilingFactOutcome::AgreesAfterStatedRounding {
                decimals,
                delta_mantissa,
                delta_scale,
            } => {
                w.u8(2)
                    .i32(*decimals)
                    .i128(*delta_mantissa)
                    .u8(*delta_scale);
            }
            FilingFactOutcome::Differs {
                delta_mantissa,
                delta_scale,
                ..
            } => {
                w.u8(3).i128(*delta_mantissa).u8(*delta_scale);
            }
            FilingFactOutcome::NotMapped => {
                w.u8(4);
            }
            FilingFactOutcome::NoCertifiedRow { missing_row_keys } => {
                w.u8(5);
                w.list(missing_row_keys, |w, k| {
                    w.str(k);
                });
            }
            FilingFactOutcome::NilFact => {
                w.u8(6);
            }
            FilingFactOutcome::NonNumeric => {
                w.u8(7);
            }
        }
        w.u64(fact.location.line as u64)
            .u64(fact.location.column as u64);
    });
    w.list(&input.report.missing_filed_rows, |w, m| {
        w.str(&m.row_key).str(&m.label);
        write_period(w, &m.period);
        w.str(&m.unit_code)
            .i128(m.value.mantissa)
            .u8(m.value.scale)
            .u64(m.known_at)
            .fixed(&m.certificate_digest);
    });
    w.list(&input.report.unreadable_facts, |w, u| {
        w.str(&u.concept)
            .str(&u.reason)
            .u64(u.location.line as u64)
            .u64(u.location.column as u64);
    });
    w.list(&input.report.conflicting_repeats, |w, c| {
        w.str(&c.concept)
            .str(&c.context_ref)
            .i128(c.first_value.mantissa)
            .u8(c.first_value.scale)
            .i128(c.second_value.mantissa)
            .u8(c.second_value.scale);
    });
    w.u64(input.report.total_facts)
        .u64(input.report.mapped_facts)
        .u64(input.report.agrees)
        .u64(input.report.agrees_after_rounding)
        .u64(input.report.differs)
        .u64(input.report.not_mapped)
        .u64(input.report.no_certified_row)
        .fixed(&input.report.digest);
    let bytes = w.finish().map_err(|e| FormatError::Parse {
        format: "filing_tieout_certificate_v1",
        detail: format!("certificate encoding failed: {e}"),
    })?;
    let digest = domain_digest(FILING_TIEOUT_CERTIFICATE_DIGEST_DOMAIN, &[&bytes]);
    Ok((bytes, digest))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn us_gaap_small_company_fixture_validates_against_vendored_taxonomy_and_planted_mapping_error_fails()
     {
        let unit_catalog = UnitCatalog::embedded().unwrap();
        let schema = XbrlTaxonomySchema::embedded_us_gaap_small_company().unwrap();
        let bs_linkbase = XbrlCalculationLinkbase::embedded_for_role(
            "http://fasb.org/us-gaap/role/statement/StatementOfFinancialPositionClassified",
        )
        .unwrap();
        let is_linkbase = XbrlCalculationLinkbase::embedded_for_role(
            "http://fasb.org/us-gaap/role/statement/StatementOfIncome",
        )
        .unwrap();

        // US-GAAP small-company classified Balance Sheet & multi-step Income Statement fixture:
        // Assets: Cash 45_000, AR 22_000, Inv 18_000 => CurrentAssets = 85_000
        //         PPE 65_000 => NoncurrentAssets = 65_000 => TotalAssets = 150_000
        // Liabilities: AP 14_000, Accrued 6_000 => CurrentLiabilities = 20_000
        //              Term Loan 40_000 => NoncurrentLiabilities = 40_000 => TotalLiabilities = 60_000
        // Equity: Common Stock 50_000, Retained Earnings (incl. NI) 40_000 => TotalEquity = 90_000
        //         L+E = 150_000
        let bs_stmt = EvaluatedStatementForXbrl {
            definition_name: "us_gaap_small_company_balance_sheet".into(),
            column_labels: vec!["FY2026".into()],
            period_end: DateDay(20_543),
            lines: vec![
                ("cash", 45_000),
                ("accounts_receivable", 22_000),
                ("inventory", 18_000),
                ("current_assets", 85_000),
                ("ppe_net", 65_000),
                ("noncurrent_assets", 65_000),
                ("total_assets", 150_000),
                ("accounts_payable", 14_000),
                ("accrued_liabilities", 6_000),
                ("current_liabilities", 20_000),
                ("long_term_debt", 40_000),
                ("noncurrent_liabilities", 40_000),
                ("total_liabilities", 60_000),
                ("common_stock", 50_000),
                ("retained_earnings", 40_000),
                ("total_equity", 90_000),
                ("liabilities_and_equity", 150_000),
            ]
            .into_iter()
            .map(|(code, amt)| EvaluatedStatementLine {
                code: code.into(),
                unit_id: 1,
                amounts: vec![amt],
            })
            .collect(),
        };

        // Income Statement: Revenues 100_000, COGS 45_000 => GrossProfit = 55_000
        //                   OpEx 22_000 => OperatingIncome = 33_000
        //                   Tax 8_000 => NetIncome = 25_000
        let is_stmt = EvaluatedStatementForXbrl {
            definition_name: "us_gaap_small_company_income_statement".into(),
            column_labels: vec!["FY2026".into()],
            period_end: DateDay(20_543),
            lines: vec![
                ("revenues", 100_000),
                ("cogs", 45_000),
                ("gross_profit", 55_000),
                ("operating_expenses", 22_000),
                ("operating_income", 33_000),
                ("income_tax_expense", 8_000),
                ("net_income", 25_000),
            ]
            .into_iter()
            .map(|(code, amt)| EvaluatedStatementLine {
                code: code.into(),
                unit_id: 1,
                amounts: vec![amt],
            })
            .collect(),
        };

        let bs_mapping = StatementXbrlMapping::us_gaap_small_company_balance_sheet();
        let is_mapping = StatementXbrlMapping::us_gaap_small_company_income_statement();

        let (bs_instance, bs_report) = export_statement_lines_to_xbrl(
            &bs_stmt,
            &bs_mapping,
            "ACME-SMALL-CO",
            &unit_catalog,
            &schema,
            &bs_linkbase,
        )
        .unwrap();
        assert_eq!(bs_report.checks_passed, 8);
        for line in bs_report.log_lines() {
            println!("{line}");
            assert!(line.contains("delta=0 status=PASS"));
        }

        let (is_instance, is_report) = export_statement_lines_to_xbrl(
            &is_stmt,
            &is_mapping,
            "ACME-SMALL-CO",
            &unit_catalog,
            &schema,
            &is_linkbase,
        )
        .unwrap();
        assert_eq!(is_report.checks_passed, 3);
        for line in is_report.log_lines() {
            println!("{line}");
            assert!(line.contains("delta=0 status=PASS"));
        }

        // Write and round-trip parse the XBRL 2.1 instance XML.
        let xml = write_xbrl_instance_xml(&bs_instance);
        let parsed = read_xbrl_instance_xml(&xml).unwrap();
        assert_eq!(parsed, bs_instance);
        let is_xml = write_xbrl_instance_xml(&is_instance);
        assert_eq!(read_xbrl_instance_xml(&is_xml).unwrap(), is_instance);

        // Planted mapping error: swap `gross_profit` and `operating_income` concept bindings in the IS mapping.
        // The calculation linkbase evaluator must detect the discrepancy (`GrossProfit != Revenues - COGS`) and fail!
        let mut defective_mapping = is_mapping;
        defective_mapping.bindings[2].concept = "us-gaap:OperatingIncomeLoss".into();
        defective_mapping.bindings[4].concept = "us-gaap:GrossProfit".into();
        let err = export_statement_lines_to_xbrl(
            &is_stmt,
            &defective_mapping,
            "ACME-SMALL-CO",
            &unit_catalog,
            &schema,
            &is_linkbase,
        )
        .unwrap_err();
        println!("xbrl_calc_check planted_mapping_error_caught={err}");
        assert!(matches!(
            err,
            FormatError::XbrlCalculationInconsistency {
                ref parent_concept,
                reported_mantissa: 33_000,
                computed_children_mantissa: 55_000,
                ..
            } if parent_concept == "us-gaap:GrossProfit"
        ));
    }

    #[test]
    fn income_statement_facts_are_written_in_duration_contexts() {
        let unit_catalog = UnitCatalog::embedded().unwrap();
        let schema = XbrlTaxonomySchema::embedded_us_gaap_small_company().unwrap();
        let linkbase = XbrlCalculationLinkbase::embedded_for_role(
            "http://frankenaccounting.org/role/TypeLevelStatements",
        )
        .unwrap();

        let is_stmt = EvaluatedStatementForXbrl {
            definition_name: "income-statement".into(),
            column_labels: vec!["current".into()],
            period_end: DateDay::from_ymd(2026, 3, 31).unwrap(),
            lines: vec![
                ("revenue", 100_000),
                ("expense", 40_000),
                ("net_income", 60_000),
            ]
            .into_iter()
            .map(|(code, amt)| EvaluatedStatementLine {
                code: code.into(),
                unit_id: 1,
                amounts: vec![amt],
            })
            .collect(),
        };

        let (instance, report) = export_statement_lines_to_xbrl(
            &is_stmt,
            &StatementXbrlMapping::us_gaap_type_level_income_statement(),
            "ACME-CORP",
            &unit_catalog,
            &schema,
            &linkbase,
        )
        .unwrap();
        assert_eq!(instance.period_start.as_deref(), Some("2026-01-01"));
        assert_eq!(instance.period_end, "2026-03-31");
        assert_eq!(report.checks_passed, 1);

        let xml = write_xbrl_instance_xml(&instance);
        assert!(
            xml.contains("<xbrli:startDate>2026-01-01</xbrli:startDate>"),
            "missing startDate in {xml}"
        );
        assert!(
            xml.contains("<xbrli:endDate>2026-03-31</xbrli:endDate>"),
            "missing endDate in {xml}"
        );
        assert!(
            !xml.contains("<xbrli:instant>"),
            "pure duration instance must not emit instant context: {xml}"
        );

        let round_tripped = read_xbrl_instance_xml(&xml).unwrap();
        assert_eq!(round_tripped, instance);
        assert_eq!(write_xbrl_instance_xml(&round_tripped), xml);
    }

    #[test]
    fn no_binding_names_a_concept_outside_the_published_taxonomy_list() {
        // Published FASB US-GAAP Financial Reporting Taxonomy (http://fasb.org/us-gaap/2026):
        // - Statement of Financial Position — Classified (104000):
        //   Assets, AssetsCurrent, AssetsNoncurrent, CashAndCashEquivalentsAtCarryingValue,
        //   AccountsReceivableNetCurrent, InventoryNet, PropertyPlantAndEquipmentNet,
        //   Liabilities, LiabilitiesCurrent, LiabilitiesNoncurrent, AccountsPayableCurrent,
        //   AccruedLiabilitiesCurrent, LongTermDebtNoncurrent, CommonStockValue,
        //   RetainedEarningsAccumulatedDeficit, StockholdersEquity,
        //   StockholdersEquityIncludingPortionAttributableToNoncontrollingInterest,
        //   LiabilitiesAndStockholdersEquity.
        // - Statement of Income (124000):
        //   Revenues, CostOfGoodsAndServicesSold, GrossProfit, OperatingExpenses,
        //   OperatingIncomeLoss, IncomeTaxExpenseBenefit, NetIncomeLoss.
        let published_us_gaap: BTreeSet<&str> = [
            "us-gaap:Assets",
            "us-gaap:AssetsCurrent",
            "us-gaap:AssetsNoncurrent",
            "us-gaap:CashAndCashEquivalentsAtCarryingValue",
            "us-gaap:AccountsReceivableNetCurrent",
            "us-gaap:InventoryNet",
            "us-gaap:PropertyPlantAndEquipmentNet",
            "us-gaap:Liabilities",
            "us-gaap:LiabilitiesCurrent",
            "us-gaap:LiabilitiesNoncurrent",
            "us-gaap:AccountsPayableCurrent",
            "us-gaap:AccruedLiabilitiesCurrent",
            "us-gaap:LongTermDebtNoncurrent",
            "us-gaap:CommonStockValue",
            "us-gaap:RetainedEarningsAccumulatedDeficit",
            "us-gaap:StockholdersEquity",
            "us-gaap:MinorityInterest",
            "us-gaap:StockholdersEquityIncludingPortionAttributableToNoncontrollingInterest",
            "us-gaap:LiabilitiesAndStockholdersEquity",
            "us-gaap:Revenues",
            "us-gaap:CostOfGoodsAndServicesSold",
            "us-gaap:GrossProfit",
            "us-gaap:OperatingExpenses",
            "us-gaap:OperatingIncomeLoss",
            "us-gaap:IncomeTaxExpenseBenefit",
            "us-gaap:NetIncomeLoss",
            "us-gaap:ProfitLoss",
            "us-gaap:NetIncomeLossAttributableToNoncontrollingInterest",
        ]
        .into_iter()
        .collect();

        let check_mapping = |m: &StatementXbrlMapping| -> Result<(), String> {
            for b in &m.bindings {
                if b.concept.starts_with("us-gaap:")
                    && !published_us_gaap.contains(b.concept.as_str())
                {
                    return Err(format!(
                        "xbrl_taxonomy_membership_check mapping={} line={} concept={} status=FAIL (not in published US-GAAP list)",
                        m.mapping_id, b.line_code, b.concept
                    ));
                }
            }
            Ok(())
        };

        for mapping in [
            StatementXbrlMapping::us_gaap_type_level_balance_sheet(),
            StatementXbrlMapping::us_gaap_attributed_balance_sheet(),
            StatementXbrlMapping::us_gaap_type_level_income_statement(),
            StatementXbrlMapping::us_gaap_income_activity(),
            StatementXbrlMapping::us_gaap_small_company_balance_sheet(),
            StatementXbrlMapping::us_gaap_small_company_income_statement(),
        ] {
            if let Err(msg) = check_mapping(&mapping) {
                panic!("{msg}");
            }
        }

        // Cross-check the fa-statements copy of the mappings so the two crates never drift.
        let statements_custom_rs = include_str!("../../fa-statements/src/custom.rs");
        for line in statements_custom_rs.lines() {
            let mut rest = line;
            while let Some(pos) = rest.find("\"us-gaap:") {
                let after = &rest[pos + 1..];
                if let Some(end) = after.find('"') {
                    let qname = &after[..end];
                    assert!(
                        published_us_gaap.contains(qname),
                        "fa-statements/src/custom.rs binds non-published US-GAAP concept `{qname}`"
                    );
                    rest = &after[end + 1..];
                } else {
                    break;
                }
            }
        }

        // Check every calculation arc in the vendored TypeLevelStatements role.
        let tl_linkbase = XbrlCalculationLinkbase::embedded_for_role(
            "http://frankenaccounting.org/role/TypeLevelStatements",
        )
        .unwrap();
        for arc in &tl_linkbase.arcs {
            for c in [&arc.parent_concept, &arc.child_concept] {
                assert!(
                    published_us_gaap.contains(c.as_str()),
                    "TypeLevelStatements calculation arc references non-published concept `{c}`"
                );
            }
        }

        // Planted negative: a mapping copy binding `us-gaap:CurrentPeriodNetIncome` must fail
        // both the published-taxonomy membership list and the vendored schema check.
        let mut planted = StatementXbrlMapping::us_gaap_type_level_balance_sheet();
        planted.bindings[3].concept = "us-gaap:CurrentPeriodNetIncome".into();
        let err_msg =
            check_mapping(&planted).expect_err("planted CurrentPeriodNetIncome must fail");
        println!("{err_msg}");
        assert!(err_msg.contains("us-gaap:CurrentPeriodNetIncome"));
    }

    #[test]
    fn an_activity_concept_in_an_instant_context_fails() {
        let unit_catalog = UnitCatalog::embedded().unwrap();
        let schema = XbrlTaxonomySchema::embedded_us_gaap_small_company().unwrap();
        let linkbase = XbrlCalculationLinkbase::embedded_for_role(
            "http://frankenaccounting.org/role/TypeLevelStatements",
        )
        .unwrap();

        let is_stmt = EvaluatedStatementForXbrl {
            definition_name: "income-statement".into(),
            column_labels: vec!["current".into()],
            period_end: DateDay::from_ymd(2026, 3, 31).unwrap(),
            lines: vec![
                ("revenue", 100_000),
                ("expense", 40_000),
                ("net_income", 60_000),
            ]
            .into_iter()
            .map(|(code, amt)| EvaluatedStatementLine {
                code: code.into(),
                unit_id: 1,
                amounts: vec![amt],
            })
            .collect(),
        };

        // Planted negative: bind activity concept `us-gaap:NetIncomeLoss` with `XbrlPeriodType::Instant`.
        let mut bad_mapping = StatementXbrlMapping::us_gaap_type_level_income_statement();
        bad_mapping.bindings[2].period_type = XbrlPeriodType::Instant;
        let err = export_statement_lines_to_xbrl(
            &is_stmt,
            &bad_mapping,
            "ACME-CORP",
            &unit_catalog,
            &schema,
            &linkbase,
        )
        .expect_err("NetIncomeLoss with Instant period_type must be refused");
        let msg = err.to_string();
        println!("{msg}");
        assert!(msg.contains("us-gaap:NetIncomeLoss"), "{msg}");
        assert!(msg.contains("Instant"), "{msg}");
        assert!(msg.contains("ctx_current"), "{msg}");
    }

    #[test]
    fn noncontrolling_interest_is_not_parent_equity() {
        use crate::{FormatAccount, FormatEntry, FormatLeg};
        use fa_model::EntryClass;
        use fa_money::{Amount, Side};

        let day = DateDay::from_ymd(2026, 3, 31).unwrap();
        let (usd, scale) = UnitCatalog::embedded().unwrap().lookup_code("USD").unwrap();
        let journal = |earnings: i128| {
            let leg = |code: &str, side, amount| FormatLeg {
                account_code: code.into(),
                side,
                amount: Amount::new(usd, amount),
                unit_code: "USD".into(),
                unit_scale: scale,
                memo: None,
                dimensions: Vec::new(),
            };
            let mut entries = vec![FormatEntry {
                entry_id: "opening".into(),
                effective_date: day,
                recorded_seq: 1,
                class: EntryClass::ORIGINAL,
                description: "capital".into(),
                migrated_from: None,
                legs: vec![
                    leg("1000", Side::Debit, 100_000),
                    leg("3000", Side::Credit, 60_000),
                    leg("3100", Side::Credit, 40_000),
                ],
            }];
            if earnings != 0 {
                entries.push(FormatEntry {
                    entry_id: "income".into(),
                    effective_date: day,
                    recorded_seq: 2,
                    class: EntryClass::ORIGINAL,
                    description: "unclosed income".into(),
                    migrated_from: None,
                    legs: vec![
                        leg("1000", Side::Debit, earnings),
                        leg("4000", Side::Credit, earnings),
                    ],
                });
            }
            FormatJournal::new(
                "parent and minority",
                "USD",
                scale,
                day,
                2,
                [
                    ("1000", AccountType::ASSET, Side::Debit),
                    ("3000", AccountType::EQUITY, Side::Credit),
                    ("3100", AccountType::EQUITY, Side::Credit),
                    ("4000", AccountType::REVENUE, Side::Credit),
                ]
                .into_iter()
                .map(|(code, account_type, normal_side)| FormatAccount {
                    code: code.into(),
                    name: code.into(),
                    account_type,
                    normal_side,

                    roles: Vec::new(),
                })
                .collect(),
                entries,
                Vec::new(),
            )
            .unwrap()
        };
        let attribution = XbrlEquityAttribution {
            noncontrolling_accounts: BTreeSet::from(["3100".into()]),
        };
        let fact = |xml: &str, concept: &str| {
            read_xbrl_instance_xml(xml)
                .unwrap()
                .facts
                .into_iter()
                .find(|fact| fact.concept == concept)
                .map(|fact| fact.mantissa)
        };
        for earnings in [0, 20_000] {
            let journal = journal(earnings);
            let xml = write_format_journal_xbrl_xml_with_equity(&journal, &attribution).unwrap();
            assert_eq!(
                fact(&xml, "us-gaap:StockholdersEquity"),
                Some(60_000 + earnings)
            );
            assert_eq!(fact(&xml, "us-gaap:MinorityInterest"), Some(40_000));
            assert_eq!(
                fact(
                    &xml,
                    "us-gaap:StockholdersEquityIncludingPortionAttributableToNoncontrollingInterest"
                ),
                Some(100_000 + earnings)
            );
            assert_eq!(
                fact(&xml, "us-gaap:LiabilitiesAndStockholdersEquity"),
                Some(100_000 + earnings)
            );
            assert_eq!(
                fact(&xml, "us-gaap:RetainedEarningsAccumulatedDeficit"),
                None
            );
            let (coordinate, checks) = verify_format_journal_xbrl_xml(&xml).unwrap();
            assert_eq!(coordinate, journal.coordinate);
            assert_eq!(checks.checks_passed, 3);
            assert_eq!(
                read_xbrl_equity_attribution(&xml).unwrap(),
                Some(attribution.clone())
            );

            // Without journaled attribution all equity belongs to the parent;
            // no account code or label is treated as a minority-interest hint.
            let unclassified = write_format_journal_xbrl_xml(&journal).unwrap();
            assert_eq!(
                fact(&unclassified, "us-gaap:StockholdersEquity"),
                Some(100_000 + earnings)
            );
            assert_eq!(fact(&unclassified, "us-gaap:MinorityInterest"), None);
            assert!(verify_format_journal_xbrl_xml(&unclassified).is_ok());

            // The previous durable profile is still reproducible and verifiable,
            // with its original type-level semantics rather than new facts.
            let legacy = write_legacy_format_journal_xbrl_xml(&journal).unwrap();
            assert_eq!(read_xbrl_equity_attribution(&legacy).unwrap(), None);
            assert_eq!(fact(&legacy, "us-gaap:StockholdersEquity"), Some(100_000));
            assert!(verify_format_journal_xbrl_xml(&legacy).is_ok());
            let mut changed_legacy = read_xbrl_instance_xml(&legacy).unwrap();
            let earnings_fact = changed_legacy
                .facts
                .iter_mut()
                .find(|fact| fact.concept == "us-gaap:RetainedEarningsAccumulatedDeficit")
                .unwrap();
            earnings_fact.mantissa = earnings_fact.mantissa.checked_add(1).unwrap();
            assert!(matches!(
                validate_calculation_linkbase_detailed(
                    &changed_legacy,
                    &XbrlCalculationLinkbase::embedded_for_role(
                        "http://frankenaccounting.org/role/TypeLevelStatements",
                    )
                    .unwrap(),
                    Some(&XbrlTaxonomySchema::embedded_us_gaap_small_company().unwrap()),
                ),
                Err(FormatError::XbrlCalculationInconsistency { .. })
            ));

            let altered = xml.replace(
                "noncontrolling_accounts=\"33313030\"",
                "noncontrolling_accounts=\"33303030\"",
            );
            assert!(verify_format_journal_xbrl_xml(&altered).is_err());
            let unknown = xml.replace("parent-minority-v1", "parent-minority-v999");
            assert!(verify_format_journal_xbrl_xml(&unknown).is_err());
        }
        let journal = journal(0);
        for invalid in ["9999", "1000"] {
            let bad = XbrlEquityAttribution {
                noncontrolling_accounts: BTreeSet::from([invalid.into()]),
            };
            assert!(write_format_journal_xbrl_xml_with_equity(&journal, &bad).is_err());
        }
    }

    #[test]
    fn cumulative_export_duration_covers_prior_year_and_preserves_same_year_and_empty_bytes() {
        use crate::{FormatAccount, FormatEntry, FormatLeg};
        use fa_model::EntryClass;
        use fa_money::{Amount, Side};

        let cutoff = DateDay::from_ymd(2026, 3, 31).unwrap();
        let current = DateDay::from_ymd(2026, 3, 15).unwrap();
        let prior = DateDay::from_ymd(2025, 12, 15).unwrap();
        let (usd, scale) = UnitCatalog::embedded().unwrap().lookup_code("USD").unwrap();
        let journal = |dates: &[DateDay]| {
            FormatJournal::new(
                "xbrl-cumulative-interval",
                "USD",
                scale,
                cutoff,
                u64::try_from(dates.len()).unwrap(),
                [
                    ("1000", AccountType::ASSET, Side::Debit),
                    ("4000", AccountType::REVENUE, Side::Credit),
                ]
                .into_iter()
                .map(|(code, account_type, normal_side)| FormatAccount {
                    code: code.into(),
                    name: code.into(),
                    account_type,
                    normal_side,

                    roles: Vec::new(),
                })
                .collect(),
                dates
                    .iter()
                    .enumerate()
                    .map(|(index, &effective_date)| FormatEntry {
                        entry_id: format!("entry-{index}"),
                        effective_date,
                        recorded_seq: u64::try_from(index).unwrap().checked_add(1).unwrap(),
                        class: EntryClass::ORIGINAL,
                        description: "cash revenue".into(),
                        migrated_from: None,
                        legs: [("1000", Side::Debit), ("4000", Side::Credit)]
                            .into_iter()
                            .map(|(account, side)| FormatLeg {
                                account_code: account.into(),
                                side,
                                amount: Amount::new(usd, 100),
                                unit_code: "USD".into(),
                                unit_scale: scale,
                                memo: None,
                                dimensions: Vec::new(),
                            })
                            .collect(),
                    })
                    .collect(),
                Vec::new(),
            )
            .unwrap()
        };

        for (dates, start, earnings) in [
            (vec![current], "2026-01-01", 100),
            (Vec::new(), "2026-01-01", 0),
            (vec![prior, current], "2025-12-15", 200),
        ] {
            let journal = journal(&dates);
            let xml = write_format_journal_xbrl_xml(&journal).unwrap();
            let (coordinate, report) = verify_format_journal_xbrl_xml(&xml).unwrap();
            assert_eq!(coordinate, journal.coordinate);
            assert_eq!(report.checks_passed, 3);

            // Pin the corrected parent-equity body, including concept/context
            // spelling, ordering and exact amounts. Cross-year also pins the
            // extended lower bound and both entries' amounts.
            let expected = XbrlInstance {
                entity_identifier: "xbrl-cumulative-interval".into(),
                period_start: Some(start.into()),
                period_end: "2026-03-31".into(),
                facts: [
                    ("us-gaap:Assets", earnings, false),
                    ("us-gaap:Liabilities", 0, false),
                    ("us-gaap:StockholdersEquity", earnings, false),
                    (
                        "us-gaap:StockholdersEquityIncludingPortionAttributableToNoncontrollingInterest",
                        earnings,
                        false,
                    ),
                    ("us-gaap:LiabilitiesAndStockholdersEquity", earnings, false),
                    ("us-gaap:Revenues", earnings, true),
                    ("us-gaap:OperatingExpenses", 0, true),
                    ("us-gaap:NetIncomeLoss", earnings, true),
                ]
                .into_iter()
                .map(|(concept, mantissa, duration)| XbrlFact {
                    concept: concept.into(),
                    context_ref: if duration {
                        "ctx_duration_current".into()
                    } else {
                        "ctx_current".into()
                    },
                    unit_code: "USD".into(),
                    scale,
                    mantissa,
                })
                .collect(),
            };
            let body: String = xml
                .lines()
                .filter(|line| !line.trim().starts_with("<!-- fa:xbrl-coordinate "))
                .map(|line| format!("{line}\n"))
                .collect();
            assert_eq!(body, write_xbrl_instance_xml(&expected));
        }
    }

    /// Local role fold: a journal that already carries the registered
    /// noncontrolling_interest role splits parent equity without a second
    /// attribution argument. Explicit with_equity remains the historical API.
    fn equity_journal(classified: bool, income: i128) -> FormatJournal {
        use crate::{FormatAccount, FormatEntry, FormatLeg};
        use fa_model::EntryClass;
        use fa_money::{Amount, Side};

        let day = DateDay::from_ymd(2026, 3, 31).unwrap();
        let (usd, scale) = UnitCatalog::embedded().unwrap().lookup_code("USD").unwrap();
        let leg = |code: &str, side, amount| FormatLeg {
            account_code: code.into(),
            side,
            amount: Amount::new(usd, amount),
            unit_code: "USD".into(),
            unit_scale: scale,
            memo: None,
            dimensions: Vec::new(),
        };
        let mut entries = vec![FormatEntry {
            entry_id: "capital".into(),
            effective_date: day,
            recorded_seq: 1,
            class: EntryClass::ORIGINAL,
            description: "parent and minority capital".into(),
            migrated_from: None,
            legs: vec![
                leg("1000", Side::Debit, 100_000),
                leg("3000", Side::Credit, 60_000),
                leg("3100", Side::Credit, 40_000),
            ],
        }];
        if income != 0 {
            let (asset_side, revenue_side) = if income > 0 {
                (Side::Debit, Side::Credit)
            } else {
                (Side::Credit, Side::Debit)
            };
            entries.push(FormatEntry {
                entry_id: "income".into(),
                effective_date: day,
                recorded_seq: 2,
                class: EntryClass::ORIGINAL,
                description: "unclosed parent income or reversal".into(),
                migrated_from: None,
                legs: vec![
                    leg("1000", asset_side, income.checked_abs().unwrap()),
                    leg("4000", revenue_side, income.checked_abs().unwrap()),
                ],
            });
        }
        FormatJournal::new(
            "parent-and-minority",
            "USD",
            scale,
            day,
            entries.len() as u64,
            [
                ("1000", AccountType::ASSET, Side::Debit),
                ("3000", AccountType::EQUITY, Side::Credit),
                ("3100", AccountType::EQUITY, Side::Credit),
                ("4000", AccountType::REVENUE, Side::Credit),
            ]
            .into_iter()
            .map(|(code, account_type, normal_side)| FormatAccount {
                code: code.into(),
                name: code.into(),
                account_type,
                normal_side,
                roles: if classified && code == "3100" {
                    vec!["noncontrolling_interest".into()]
                } else {
                    Vec::new()
                },
            })
            .collect(),
            entries,
            Vec::new(),
        )
        .unwrap()
    }

    #[test]
    fn parent_equity_includes_unclosed_income_and_roles_are_coordinate_bound() {
        for income in [2_500, -2_500] {
            let journal = equity_journal(true, income);
            let xml = write_format_journal_xbrl_xml(&journal).unwrap();
            let instance = read_xbrl_instance_xml(&xml).unwrap();
            assert_eq!(
                instance
                    .facts
                    .iter()
                    .find(|f| f.concept == "us-gaap:StockholdersEquity")
                    .unwrap()
                    .mantissa,
                60_000 + income
            );
            verify_format_journal_xbrl_xml(&xml).unwrap();
            let schema = XbrlTaxonomySchema::embedded_us_gaap_small_company().unwrap();
            let linkbase = XbrlCalculationLinkbase::embedded_for_role(EQUITY_ROLE).unwrap();
            validate_calculation_linkbase_detailed(&instance, &linkbase, Some(&schema)).unwrap();
            // A legacy profile rejects even this unmodified attributed instance;
            // it cannot establish that the omitted-income mutation is detected.
            assert!(matches!(
                validate_calculation_linkbase_detailed(
                    &instance,
                    &XbrlCalculationLinkbase::embedded_for_role(
                        "http://frankenaccounting.org/role/TypeLevelStatements",
                    )
                    .unwrap(),
                    Some(&schema),
                ),
                Err(FormatError::XbrlCalculationInconsistency { .. })
            ));
            let mut omitted_income = instance;
            omitted_income
                .facts
                .iter_mut()
                .find(|fact| fact.concept == "us-gaap:StockholdersEquity")
                .unwrap()
                .mantissa = 60_000;
            assert!(matches!(
                validate_calculation_linkbase_detailed(&omitted_income, &linkbase, Some(&schema)),
                Err(FormatError::XbrlCalculationInconsistency { .. })
            ));
            let mut substituted = journal;
            substituted
                .accounts
                .iter_mut()
                .find(|a| a.code == "3100")
                .unwrap()
                .roles
                .clear();
            assert!(matches!(
                write_format_journal_xbrl_xml(&substituted),
                Err(FormatError::CertificateMismatch { .. })
            ));
            assert!(matches!(
                write_legacy_format_journal_xbrl_xml(&substituted),
                Err(FormatError::CertificateMismatch { .. })
            ));
            assert!(matches!(
                write_format_journal_xbrl_xml_with_equity(
                    &substituted,
                    &XbrlEquityAttribution {
                        noncontrolling_accounts: BTreeSet::from(["3100".into()]),
                    },
                ),
                Err(FormatError::CertificateMismatch { .. })
            ));
        }
    }

    #[test]
    fn minority_partition_is_per_unit_and_rejects_a_non_equity_role() {
        use fa_money::Amount;

        let mut journal = equity_journal(true, 0);
        let (eur, _) = UnitCatalog::embedded().unwrap().lookup_code("EUR").unwrap();
        let mut euro = journal.entries[0].clone();
        euro.entry_id = "euro-capital".into();
        euro.recorded_seq = 2;
        for leg in &mut euro.legs {
            leg.amount = Amount::new(eur, leg.amount.mantissa.checked_mul(2).unwrap());
            leg.unit_code = "EUR".into();
        }
        journal.entries.push(euro);
        let c = &journal.coordinate;
        let journal = FormatJournal::new(
            &c.book_name,
            &c.base_unit_code,
            c.base_unit_scale,
            c.effective_through,
            2,
            journal.accounts,
            journal.entries,
            Vec::new(),
        )
        .unwrap();
        let xml = write_format_journal_xbrl_xml(&journal).unwrap();
        let instance = read_xbrl_instance_xml(&xml).unwrap();
        for (unit, parent, minority) in [("USD", 60_000, 40_000), ("EUR", 120_000, 80_000)] {
            for (concept, expected) in [
                ("us-gaap:StockholdersEquity", parent),
                ("us-gaap:MinorityInterest", minority),
            ] {
                assert_eq!(
                    instance
                        .facts
                        .iter()
                        .find(|f| f.concept == concept && f.unit_code == unit)
                        .unwrap()
                        .mantissa,
                    expected
                );
            }
        }
        verify_format_journal_xbrl_xml(&xml).unwrap();
        let mut wrong_type = journal;
        wrong_type
            .accounts
            .iter_mut()
            .find(|a| a.code == "1000")
            .unwrap()
            .roles
            .push("noncontrolling_interest".into());
        assert!(matches!(
            wrong_type.fold_balances(),
            Err(FormatError::Parse { .. })
        ));
    }

    #[test]
    fn xbrl_journal_writer_validates_native_unit_identity_and_scale() {
        let units = UnitCatalog::embedded().unwrap();
        let (eur, scale) = units.lookup_code("EUR").unwrap();
        let (usd, _) = units.lookup_code("USD").unwrap();
        let foreign = |unit, scale| {
            let mut journal = equity_journal(false, 0);
            for leg in journal.entries.iter_mut().flat_map(|entry| &mut entry.legs) {
                leg.amount.unit = unit;
                leg.unit_code = "EUR".into();
                leg.unit_scale = scale;
            }
            let c = &journal.coordinate;
            FormatJournal::new(
                &c.book_name,
                &c.base_unit_code,
                c.base_unit_scale,
                c.effective_through,
                c.known_at_seq,
                journal.accounts,
                journal.entries,
                journal.assertions,
            )
            .unwrap()
        };
        let valid = write_format_journal_xbrl_xml(&foreign(eur, scale)).unwrap();
        verify_format_journal_xbrl_xml(&valid).unwrap();
        let instance = read_xbrl_instance_xml(&valid).unwrap();
        let assets = instance
            .facts
            .iter()
            .find(|fact| fact.concept == "us-gaap:Assets" && fact.unit_code == "EUR")
            .unwrap();
        assert_eq!((assets.mantissa, assets.scale), (100_000, 2));

        for journal in [foreign(eur, scale + 1), foreign(usd, scale)] {
            assert!(matches!(
                write_format_journal_xbrl_xml(&journal),
                Err(FormatError::Parse { detail, .. })
                    if detail.contains("journal unit \"EUR\"") && detail.contains("expected unit#")
            ));
        }
    }

    #[test]
    fn statement_xbrl_mappings_round_trip_canonical_bytes_and_refuse_corrupt_headers() {
        for mapping in [
            StatementXbrlMapping::us_gaap_type_level_balance_sheet(),
            StatementXbrlMapping::us_gaap_attributed_balance_sheet(),
            StatementXbrlMapping::us_gaap_type_level_income_statement(),
            StatementXbrlMapping::us_gaap_income_activity(),
            StatementXbrlMapping::us_gaap_small_company_balance_sheet(),
            StatementXbrlMapping::us_gaap_small_company_income_statement(),
        ] {
            let bytes = mapping.canonical_bytes().unwrap();
            assert_eq!(
                StatementXbrlMapping::decode_canonical(&bytes).unwrap(),
                mapping
            );
            assert_eq!(
                mapping.digest().unwrap(),
                StatementXbrlMapping::decode_canonical(&bytes)
                    .unwrap()
                    .digest()
                    .unwrap()
            );
        }
        assert!(matches!(
            StatementXbrlMapping::decode_canonical(b"fa:statement-xbrl-mapping:v0"),
            Err(FormatError::Parse { .. })
        ));
    }

    #[test]
    fn xbrl_hardening_refuses_unclosed_linkbase_duplicate_locator_ragged_lines_and_handles_cancelling_extremes()
     {
        // Unclosed <link:calculationLink> must be refused instead of silently dropped.
        let unclosed = r#"<link:linkbase>
          <link:calculationLink xlink:role="http://example.org/role">
            <link:loc xlink:href="t.xsd#us-gaap_Assets" xlink:label="a"/>
        </link:linkbase>"#;
        assert!(parse_xbrl_calculation_linkbase_xml(unclosed).is_err());

        // Duplicate xlink:label in the same linkbase role must be refused.
        let dup_loc = r#"<link:linkbase>
          <link:calculationLink xlink:role="http://example.org/role">
            <link:loc xlink:href="t.xsd#us-gaap_Assets" xlink:label="a"/>
            <link:loc xlink:href="t.xsd#us-gaap_Liabilities" xlink:label="a"/>
          </link:calculationLink>
        </link:linkbase>"#;
        assert!(parse_xbrl_calculation_linkbase_xml(dup_loc).is_err());

        // Ragged EvaluatedStatementForXbrl line amounts must return Err, never panic.
        let unit_catalog = UnitCatalog::embedded().unwrap();
        let schema = XbrlTaxonomySchema::embedded_us_gaap_small_company().unwrap();
        let linkbase = XbrlCalculationLinkbase::embedded_for_role(
            "http://frankenaccounting.org/role/TypeLevelStatements",
        )
        .unwrap();
        let ragged_stmt = EvaluatedStatementForXbrl {
            definition_name: "income-statement".into(),
            column_labels: vec!["current".into(), "prior".into()],
            period_end: DateDay::from_ymd(2026, 3, 31).unwrap(),
            lines: vec![EvaluatedStatementLine {
                code: "revenue".into(),
                unit_id: 1,
                amounts: vec![100_000],
            }],
        };
        let err = export_statement_lines_to_xbrl(
            &ragged_stmt,
            &StatementXbrlMapping::us_gaap_type_level_income_statement(),
            "ACME-CORP",
            &unit_catalog,
            &schema,
            &linkbase,
        )
        .unwrap_err();
        assert!(
            err.to_string().contains("expected 2 columns"),
            "unexpected error: {err}"
        );

        // Wide U256 child summation avoids order-dependent overflow on cancelling extremes.
        let cancelling_lb = XbrlCalculationLinkbase {
            role_uri: "http://example.org/cancelling".into(),
            arcs: vec![
                XbrlCalculationArc {
                    parent_concept: "us-gaap:Assets".into(),
                    child_concept: "us-gaap:CashAndCashEquivalentsAtCarryingValue".into(),
                    weight: 1,
                    order: 10,
                },
                XbrlCalculationArc {
                    parent_concept: "us-gaap:Assets".into(),
                    child_concept: "us-gaap:AccountsReceivableNetCurrent".into(),
                    weight: 1,
                    order: 20,
                },
                XbrlCalculationArc {
                    parent_concept: "us-gaap:Assets".into(),
                    child_concept: "us-gaap:InventoryNet".into(),
                    weight: -1,
                    order: 30,
                },
            ],
        };
        let instance = XbrlInstance {
            entity_identifier: "EXTREME".into(),
            period_start: None,
            period_end: "2026-03-31".into(),
            facts: vec![
                XbrlFact {
                    concept: "us-gaap:Assets".into(),
                    context_ref: "ctx_current".into(),
                    unit_code: "USD".into(),
                    scale: 2,
                    mantissa: i128::MAX,
                },
                XbrlFact {
                    concept: "us-gaap:CashAndCashEquivalentsAtCarryingValue".into(),
                    context_ref: "ctx_current".into(),
                    unit_code: "USD".into(),
                    scale: 2,
                    mantissa: i128::MAX,
                },
                XbrlFact {
                    concept: "us-gaap:AccountsReceivableNetCurrent".into(),
                    context_ref: "ctx_current".into(),
                    unit_code: "USD".into(),
                    scale: 2,
                    mantissa: 50,
                },
                XbrlFact {
                    concept: "us-gaap:InventoryNet".into(),
                    context_ref: "ctx_current".into(),
                    unit_code: "USD".into(),
                    scale: 2,
                    mantissa: 50,
                },
            ],
        };
        let report = validate_calculation_linkbase_detailed(&instance, &cancelling_lb, None)
            .expect("cancelling intermediate above i128::MAX must succeed");
        assert_eq!(report.checks_passed, 1);
        assert_eq!(report.rows[0].computed_mantissa, i128::MAX);
    }

    #[test]
    fn xbrl_refuses_single_account_scoped_journals_across_all_profiles() {
        let journal = equity_journal(true, 2_500);
        let scoped = journal.scoped_to_account("1000").unwrap();
        let empty_equity = XbrlEquityAttribution::default();
        assert!(matches!(
            write_format_journal_xbrl_xml(&scoped),
            Err(FormatError::Parse { ref detail, .. }) if detail.contains("whole-book journal")
        ));
        assert!(matches!(
            write_format_journal_xbrl_xml_with_equity(&scoped, &empty_equity),
            Err(FormatError::Parse { ref detail, .. }) if detail.contains("whole-book journal")
        ));
        assert!(matches!(
            write_legacy_format_journal_xbrl_xml(&scoped),
            Err(FormatError::Parse { ref detail, .. }) if detail.contains("whole-book journal")
        ));
    }

    #[test]
    fn a_real_filing_with_extensions_negative_decimals_and_inline_facts_is_read_whole() {
        // 1. Real-world XBRL 2.1 filing with SEC CIK scheme, company extension
        //    concepts (`acme:*`), IFRS concepts (`ifrs-full:*`), explicit and
        //    typed dimensions, negative decimals (-6, -3), INF decimals, nil,
        //    and a conflicting repeat.
        let xbrl_21 = r#"<?xml version="1.0" encoding="UTF-8"?>
<xbrli:xbrl
  xmlns:xbrli="http://www.xbrl.org/2003/instance"
  xmlns:xbrldi="http://xbrl.org/2006/xbrldi"
  xmlns:iso4217="http://www.xbrl.org/2003/iso4217"
  xmlns:xsi="http://www.w3.org/2001/XMLSchema-instance"
  xmlns:us-gaap="http://fasb.org/us-gaap/2026"
  xmlns:ifrs-full="http://xbrl.ifrs.org/taxonomy/2026"
  xmlns:acme="http://acme.example.com/2026">
  <xbrli:context id="c_fy2025">
    <xbrli:entity>
      <xbrli:identifier scheme="http://www.sec.gov/CIK">0001234567</xbrli:identifier>
    </xbrli:entity>
    <xbrli:period>
      <xbrli:startDate>2025-01-01</xbrli:startDate>
      <xbrli:endDate>2025-12-31</xbrli:endDate>
    </xbrli:period>
  </xbrli:context>
  <xbrli:context id="c_fy2025_emea">
    <xbrli:entity>
      <xbrli:identifier scheme="http://www.sec.gov/CIK">0001234567</xbrli:identifier>
      <xbrli:segment>
        <xbrldi:explicitMember dimension="us-gaap:StatementGeographicalAxis">acme:EmeaMember</xbrldi:explicitMember>
        <xbrldi:typedMember dimension="acme:ContractDimensionAxis"><acme:ContractId>C-88</acme:ContractId></xbrldi:typedMember>
      </xbrli:segment>
    </xbrli:entity>
    <xbrli:period>
      <xbrli:instant>2025-12-31</xbrli:instant>
    </xbrli:period>
  </xbrli:context>
  <xbrli:unit id="u_usd">
    <xbrli:measure>iso4217:USD</xbrli:measure>
  </xbrli:unit>
  <xbrli:unit id="u_eps">
    <xbrli:divide>
      <xbrli:unitNumerator><xbrli:measure>iso4217:USD</xbrli:measure></xbrli:unitNumerator>
      <xbrli:unitDenominator><xbrli:measure>xbrli:shares</xbrli:measure></xbrli:unitDenominator>
    </xbrli:divide>
  </xbrli:unit>
  <us-gaap:Revenues contextRef="c_fy2025" unitRef="u_usd" decimals="-6">425000000</us-gaap:Revenues>
  <acme:SubscriptionBacklog contextRef="c_fy2025_emea" unitRef="u_usd" decimals="-3">1250000</acme:SubscriptionBacklog>
  <ifrs-full:BasicEarningsLossPerShare contextRef="c_fy2025" unitRef="u_eps" decimals="INF">4.125</ifrs-full:BasicEarningsLossPerShare>
  <acme:OptionalDisclosure contextRef="c_fy2025" unitRef="u_usd" xsi:nil="true"/>
  <!-- Exact duplicate repeat is accepted; conflicting repeat is reported -->
  <us-gaap:Revenues contextRef="c_fy2025" unitRef="u_usd" decimals="-6">425000000</us-gaap:Revenues>
  <acme:SubscriptionBacklog contextRef="c_fy2025_emea" unitRef="u_usd" decimals="-3">1255000</acme:SubscriptionBacklog>
</xbrli:xbrl>"#;
        let doc = read_xbrl_filing(xbrl_21).expect("read XBRL 2.1 filing");
        assert_eq!(doc.format, FilingFormat::Xbrl21Instance);
        assert!(
            doc.unreadable_facts.is_empty(),
            "{:?}",
            doc.unreadable_facts
        );
        assert_eq!(doc.contexts.len(), 2);
        assert_eq!(doc.contexts["c_fy2025_emea"].dimensions.len(), 2);
        assert_eq!(doc.units["u_eps"].display_code(), "USD/shares");
        assert_eq!(doc.facts.len(), 6);
        assert_eq!(doc.facts[0].concept, "us-gaap:Revenues");
        assert_eq!(doc.facts[0].decimals, Some(FilingDecimals::Finite(-6)));
        assert_eq!(
            doc.facts[0].value,
            Some(FilingValue {
                mantissa: 425_000_000,
                scale: 0
            })
        );
        assert_eq!(doc.facts[1].concept, "acme:SubscriptionBacklog");
        assert_eq!(doc.facts[1].decimals, Some(FilingDecimals::Finite(-3)));
        assert_eq!(doc.facts[2].decimals, Some(FilingDecimals::Inf));
        assert_eq!(
            doc.facts[2].value,
            Some(FilingValue {
                mantissa: 4_125,
                scale: 3
            })
        );
        assert!(doc.facts[3].is_nil);
        assert_eq!(doc.conflicting_repeats.len(), 1);
        assert_eq!(
            doc.conflicting_repeats[0].concept,
            "acme:SubscriptionBacklog"
        );

        // Exact decimals-aware comparison (zero arbitrary tolerance):
        // 425,499,999.99 agrees with 425,000,000 at decimals=-6, while
        // 425,500,001.00 differs; INF demands exact equality.
        assert!(matches!(
            compare_filed_vs_book_value(
                FilingValue {
                    mantissa: 425_000_000,
                    scale: 0
                },
                FilingDecimals::Finite(-6),
                FilingValue {
                    mantissa: 42_549_999_999,
                    scale: 2
                },
            )
            .unwrap(),
            FilingValueComparison::AgreesAfterStatedRounding { decimals: -6, .. }
        ));
        assert!(matches!(
            compare_filed_vs_book_value(
                FilingValue {
                    mantissa: 425_000_000,
                    scale: 0
                },
                FilingDecimals::Finite(-6),
                FilingValue {
                    mantissa: 42_550_000_100,
                    scale: 2
                },
            )
            .unwrap(),
            FilingValueComparison::Differs { .. }
        ));
        assert_eq!(
            compare_filed_vs_book_value(
                FilingValue {
                    mantissa: 4_125,
                    scale: 3
                },
                FilingDecimals::Inf,
                FilingValue {
                    mantissa: 4_125,
                    scale: 3
                },
            )
            .unwrap(),
            FilingValueComparison::Agrees
        );
        assert!(matches!(
            compare_filed_vs_book_value(
                FilingValue {
                    mantissa: 4_125,
                    scale: 3
                },
                FilingDecimals::Inf,
                FilingValue {
                    mantissa: 4_126,
                    scale: 3
                },
            )
            .unwrap(),
            FilingValueComparison::Differs { .. }
        ));

        // 2. Real Inline XBRL (XHTML) filing with scale, sign="-", formatting
        //    commas, nested HTML spans, <ix:exclude>, and extension concepts.
        let ixbrl = r#"<?xml version="1.0" encoding="UTF-8"?>
<html xmlns="http://www.w3.org/1999/xhtml"
      xmlns:ix="http://www.xbrl.org/2013/inlineXBRL"
      xmlns:xbrli="http://www.xbrl.org/2003/instance"
      xmlns:iso4217="http://www.xbrl.org/2003/iso4217"
      xmlns:us-gaap="http://fasb.org/us-gaap/2026"
      xmlns:acme="http://acme.example.com/2026">
<head><title>Acme 10-K</title></head>
<body>
  <ix:header>
    <ix:resources>
      <xbrli:context id="c_2025">
        <xbrli:entity>
          <xbrli:identifier scheme="http://www.sec.gov/CIK">0001234567</xbrli:identifier>
        </xbrli:entity>
        <xbrli:period>
          <xbrli:startDate>2025-01-01</xbrli:startDate>
          <xbrli:endDate>2025-12-31</xbrli:endDate>
        </xbrli:period>
      </xbrli:context>
      <xbrli:unit id="usd"><xbrli:measure>iso4217:USD</xbrli:measure></xbrli:unit>
    </ix:resources>
  </ix:header>
  <table>
    <tr>
      <td>Adjusted loss (in thousands)</td>
      <td>(<ix:nonFraction name="acme:AdjustedOperatingLoss" contextRef="c_2025" unitRef="usd" decimals="-3" scale="3" sign="-" format="ixt:numdotdecimal"><span>1,250.5</span><ix:exclude> note 4</ix:exclude></ix:nonFraction>)</td>
    </tr>
    <tr>
      <td>Zero impairment</td>
      <td><ix:nonFraction name="us-gaap:AssetImpairmentCharges" contextRef="c_2025" unitRef="usd" decimals="-3" scale="3" format="ixt:zerodash">-</ix:nonFraction></td>
    </tr>
  </table>
</body>
</html>"#;
        let idoc = read_xbrl_filing(ixbrl).expect("read inline XBRL filing");
        assert_eq!(idoc.format, FilingFormat::InlineXbrl);
        assert!(
            idoc.unreadable_facts.is_empty(),
            "{:?}",
            idoc.unreadable_facts
        );
        assert_eq!(idoc.facts.len(), 2);
        assert_eq!(idoc.facts[0].concept, "acme:AdjustedOperatingLoss");
        assert_eq!(
            idoc.facts[0].value,
            Some(FilingValue {
                mantissa: -1_250_500,
                scale: 0
            })
        );
        assert_eq!(idoc.facts[0].decimals, Some(FilingDecimals::Finite(-3)));
        assert_eq!(idoc.facts[0].scale_attr, Some(3));
        assert_eq!(idoc.facts[0].sign_attr.as_deref(), Some("-"));
        assert_eq!(
            idoc.facts[1].value,
            Some(FilingValue {
                mantissa: 0,
                scale: 0
            })
        );
    }

    #[test]
    fn an_unreadable_fact_is_reported_with_its_location_never_skipped() {
        let xml_with_errors = "<xbrli:xbrl xmlns:xbrli=\"http://www.xbrl.org/2003/instance\" xmlns:iso4217=\"http://www.xbrl.org/2003/iso4217\" xmlns:acme=\"http://acme.example.com/2026\">\n\
  <xbrli:context id=\"c1\"><xbrli:entity><xbrli:identifier scheme=\"http://www.sec.gov/CIK\">0001</xbrli:identifier></xbrli:entity><xbrli:period><xbrli:instant>2025-12-31</xbrli:instant></xbrli:period></xbrli:context>\n\
  <xbrli:unit id=\"usd\"><xbrli:measure>iso4217:USD</xbrli:measure></xbrli:unit>\n\
  <acme:GoodFact contextRef=\"c1\" unitRef=\"usd\" decimals=\"0\">500</acme:GoodFact>\n\
\x20 <acme:BadNumber contextRef=\"c1\" unitRef=\"usd\" decimals=\"0\">N/A</acme:BadNumber>\n\
  <acme:BadDecimals contextRef=\"c1\" unitRef=\"usd\" decimals=\"approx\">500</acme:BadDecimals>\n\
  <acme:MissingContext contextRef=\"c_missing\" unitRef=\"usd\" decimals=\"0\">500</acme:MissingContext>\n\
</xbrli:xbrl>\n";
        let doc = read_xbrl_filing(xml_with_errors)
            .expect("filing parses with unreadable facts reported");
        assert_eq!(doc.facts.len(), 1);
        assert_eq!(doc.facts[0].concept, "acme:GoodFact");
        assert_eq!(doc.unreadable_facts.len(), 3, "{:?}", doc.unreadable_facts);
        assert_eq!(doc.unreadable_facts[0].concept, "acme:BadNumber");
        assert_eq!(doc.unreadable_facts[0].location.line, 5);
        assert_eq!(doc.unreadable_facts[0].location.column, 3);
        assert_eq!(doc.unreadable_facts[1].concept, "acme:BadDecimals");
        assert_eq!(doc.unreadable_facts[1].location.line, 6);
        assert_eq!(doc.unreadable_facts[2].concept, "acme:MissingContext");
        assert_eq!(doc.unreadable_facts[2].location.line, 7);

        let ixbrl_with_errors = "<html xmlns:ix=\"http://www.xbrl.org/2013/inlineXBRL\" xmlns:xbrli=\"http://www.xbrl.org/2003/instance\" xmlns:iso4217=\"http://www.xbrl.org/2003/iso4217\" xmlns:acme=\"http://acme.example.com/2026\">\n\
<body>\n\
  <ix:header><ix:resources>\n\
    <xbrli:context id=\"c1\"><xbrli:entity><xbrli:identifier scheme=\"s\">1</xbrli:identifier></xbrli:entity><xbrli:period><xbrli:instant>2025-12-31</xbrli:instant></xbrli:period></xbrli:context>\n\
    <xbrli:unit id=\"usd\"><xbrli:measure>iso4217:USD</xbrli:measure></xbrli:unit>\n\
  </ix:resources></ix:header>\n\
  <ix:nonFraction name=\"acme:BadScale\" contextRef=\"c1\" unitRef=\"usd\" decimals=\"0\" scale=\"999\">10</ix:nonFraction>\n\
  <ix:nonFraction name=\"acme:BadSign\" contextRef=\"c1\" unitRef=\"usd\" decimals=\"0\" sign=\"+\">10</ix:nonFraction>\n\
</body></html>\n";
        let idoc =
            read_xbrl_filing(ixbrl_with_errors).expect("inline filing reports unreadable facts");
        assert!(idoc.facts.is_empty());
        assert_eq!(
            idoc.unreadable_facts.len(),
            2,
            "{:?}",
            idoc.unreadable_facts
        );
        assert_eq!(idoc.unreadable_facts[0].concept, "acme:BadScale");
        assert_eq!(idoc.unreadable_facts[0].location.line, 7);
        assert_eq!(idoc.unreadable_facts[1].concept, "acme:BadSign");
        assert_eq!(idoc.unreadable_facts[1].location.line, 8);

        // Multi-byte UTF-8 unreadable snippet > 120 bytes must truncate cleanly on char boundary.
        let wide_bad = "€".repeat(60); // 180 UTF-8 bytes
        let utf8_xml = format!(
            "<xbrli:xbrl xmlns:xbrli=\"http://www.xbrl.org/2003/instance\" xmlns:iso4217=\"http://www.xbrl.org/2003/iso4217\" xmlns:acme=\"http://acme.example.com/2026\">\n\
  <xbrli:context id=\"c1\"><xbrli:entity><xbrli:identifier scheme=\"s\">1</xbrli:identifier></xbrli:entity><xbrli:period><xbrli:instant>2025-12-31</xbrli:instant></xbrli:period></xbrli:context>\n\
  <xbrli:unit id=\"usd\"><xbrli:measure>iso4217:USD</xbrli:measure></xbrli:unit>\n\
  <acme:WideBad contextRef=\"c1\" unitRef=\"usd\" decimals=\"0\">{wide_bad}</acme:WideBad>\n\
</xbrli:xbrl>\n"
        );
        let udoc =
            read_xbrl_filing(&utf8_xml).expect("multi-byte UTF-8 unreadable fact never panics");
        assert_eq!(udoc.unreadable_facts.len(), 1);
        assert!(udoc.unreadable_facts[0].raw_snippet.ends_with("..."));
    }

    #[test]
    fn filing_tieout_checks_agree_rounding_differ_not_mapped_no_certified_row_and_missing_both_directions()
     {
        let xbrl = r#"<?xml version="1.0" encoding="UTF-8"?>
<xbrli:xbrl
  xmlns:xbrli="http://www.xbrl.org/2003/instance"
  xmlns:iso4217="http://www.xbrl.org/2003/iso4217"
  xmlns:us-gaap="http://fasb.org/us-gaap/2026"
  xmlns:acme="http://acme.example.com/2026">
  <xbrli:context id="c_fy2025">
    <xbrli:entity><xbrli:identifier scheme="http://www.sec.gov/CIK">0001</xbrli:identifier></xbrli:entity>
    <xbrli:period><xbrli:startDate>2025-01-01</xbrli:startDate><xbrli:endDate>2025-12-31</xbrli:endDate></xbrli:period>
  </xbrli:context>
  <xbrli:context id="c_end2025">
    <xbrli:entity><xbrli:identifier scheme="http://www.sec.gov/CIK">0001</xbrli:identifier></xbrli:entity>
    <xbrli:period><xbrli:instant>2025-12-31</xbrli:instant></xbrli:period>
  </xbrli:context>
  <xbrli:unit id="usd"><xbrli:measure>iso4217:USD</xbrli:measure></xbrli:unit>
  <us-gaap:Revenues contextRef="c_fy2025" unitRef="usd" decimals="-3">1000000</us-gaap:Revenues>
  <us-gaap:GrossProfit contextRef="c_fy2025" unitRef="usd" decimals="INF">600000.00</us-gaap:GrossProfit>
  <us-gaap:Assets contextRef="c_end2025" unitRef="usd" decimals="-3">500000</us-gaap:Assets>
  <acme:CustomMetric contextRef="c_fy2025" unitRef="usd" decimals="0">42</acme:CustomMetric>
  <us-gaap:Debt contextRef="c_end2025" unitRef="usd" decimals="0">250000</us-gaap:Debt>
</xbrli:xbrl>"#;
        let doc = read_xbrl_filing(xbrl).expect("parse XBRL filing");
        let fy2025 = FilingPeriod::Duration {
            start_date: "2025-01-01".into(),
            end_date: "2025-12-31".into(),
        };
        let end2025 = FilingPeriod::Instant {
            date: "2025-12-31".into(),
        };
        let mapping = vec![
            FilingMappingRule {
                concept: "us-gaap:Revenues".into(),
                period: None,
                unit_code: Some("USD".into()),
                dimensions: Vec::new(),
                target: FilingMappingTarget::Row {
                    row_key: "revenue".into(),
                    sign: 1,
                },
            },
            FilingMappingRule {
                concept: "us-gaap:GrossProfit".into(),
                period: None,
                unit_code: Some("USD".into()),
                dimensions: Vec::new(),
                target: FilingMappingTarget::Formula {
                    terms: vec![(1, "revenue".into()), (-1, "cogs".into())],
                },
            },
            FilingMappingRule {
                concept: "us-gaap:Assets".into(),
                period: None,
                unit_code: Some("USD".into()),
                dimensions: Vec::new(),
                target: FilingMappingTarget::Row {
                    row_key: "total_assets".into(),
                    sign: 1,
                },
            },
            FilingMappingRule {
                concept: "us-gaap:Debt".into(),
                period: None,
                unit_code: Some("USD".into()),
                dimensions: Vec::new(),
                target: FilingMappingTarget::Row {
                    row_key: "long_term_debt".into(),
                    sign: 1,
                },
            },
        ];
        // Certified book rows at known_at = 10:
        // - revenue = 1,000,400.00 (agrees with 1,000,000 at decimals=-3 after stated rounding)
        // - cogs    =   400,400.00 (revenue - cogs = 600,000.00 exact match for GrossProfit INF)
        // - total_assets = 500,600.00 (differs from 500,000 at decimals=-3 by 600 > 500 half-ulp!)
        // - total_equity = 250,000.00 (omitted from filing -> reported in missing_filed_rows!)
        // - long_term_debt not present in certified_rows -> NoCertifiedRow!
        let rows = vec![
            CertifiedBookRow {
                row_key: "revenue".into(),
                label: "Total Revenue".into(),
                period: fy2025.clone(),
                unit_code: "USD".into(),
                value: FilingValue {
                    mantissa: 100_040_000,
                    scale: 2,
                },
                known_at: 10,
                certificate_digest: [0x11; 32],
            },
            CertifiedBookRow {
                row_key: "cogs".into(),
                label: "Cost of Sales".into(),
                period: fy2025,
                unit_code: "USD".into(),
                value: FilingValue {
                    mantissa: 40_040_000,
                    scale: 2,
                },
                known_at: 10,
                certificate_digest: [0x11; 32],
            },
            CertifiedBookRow {
                row_key: "total_assets".into(),
                label: "Total Assets".into(),
                period: end2025.clone(),
                unit_code: "USD".into(),
                value: FilingValue {
                    mantissa: 50_060_000,
                    scale: 2,
                },
                known_at: 10,
                certificate_digest: [0x22; 32],
            },
            CertifiedBookRow {
                row_key: "total_equity".into(),
                label: "Total Equity".into(),
                period: end2025,
                unit_code: "USD".into(),
                value: FilingValue {
                    mantissa: 25_000_000,
                    scale: 2,
                },
                known_at: 10,
                certificate_digest: [0x22; 32],
            },
        ];

        let report = tie_out_filing(&doc, &mapping, &rows).expect("tie out filing");
        assert_eq!(report.book_known_ats, vec![10]);
        assert_eq!(report.total_facts, 5);
        assert_eq!(report.mapped_facts, 4);
        assert_eq!(report.mapped_share_bps(), 8_000);
        assert_eq!(report.agrees, 1);
        assert_eq!(report.agrees_after_rounding, 1);
        assert_eq!(report.differs, 1);
        assert_eq!(report.not_mapped, 1);
        assert_eq!(report.no_certified_row, 1);
        assert!(!report.is_clean());
        assert_eq!(report.missing_filed_rows.len(), 1);
        assert_eq!(report.missing_filed_rows[0].row_key, "total_equity");
        assert_eq!(
            report.fact_results[0].outcome,
            FilingFactOutcome::AgreesAfterStatedRounding {
                decimals: -3,
                delta_mantissa: -40_000,
                delta_scale: 2,
            }
        );
        assert_eq!(report.fact_results[1].outcome, FilingFactOutcome::Agrees);
        assert!(matches!(
            report.fact_results[2].outcome,
            FilingFactOutcome::Differs {
                delta_mantissa: -60_000,
                delta_scale: 2,
                ..
            }
        ));
        assert_eq!(report.fact_results[3].outcome, FilingFactOutcome::NotMapped);
        assert_eq!(
            report.fact_results[4].outcome,
            FilingFactOutcome::NoCertifiedRow {
                missing_row_keys: vec!["long_term_debt".into()]
            }
        );
        assert_eq!(report.log_lines().len(), 5);

        // Restatement version pinning: after restatement at known_at = 25 moving
        // total_assets to 500,000.00, the filing now agrees at known_at = 25.
        let mut restated = rows.clone();
        restated[2].value = FilingValue {
            mantissa: 50_000_000,
            scale: 2,
        };
        restated[2].known_at = 25;
        let report_v2 = tie_out_filing(&doc, &mapping, &restated).expect("restated tie out");
        assert_eq!(report_v2.book_known_ats, vec![10, 25]);
        assert_eq!(report_v2.differs, 0);
        assert_eq!(report_v2.fact_results[2].outcome, FilingFactOutcome::Agrees);
    }

    #[test]
    fn csv_declared_layout_filing_reads_and_reports_unreadable_rows_with_location() {
        let csv = "\
concept,period,unit,amount,decimals,scale,sign,segment\n\
us-gaap:Revenues,2025-01-01..2025-12-31,USD,\"1,250.5\",-3,3,,EMEA\n\
us-gaap:Assets,2025-12-31,USD,500,-3,3,,\n\
acme:BadNumber,2025-12-31,USD,TBD,0,0,,\n\
us-gaap:Assets,2025-12-31,USD,505,-3,3,,\n";
        let layout = CsvFilingLayout {
            delimiter: ',',
            has_header: true,
            concept_col: 0,
            period_col: 1,
            unit_col: Some(2),
            value_col: 3,
            decimals_col: Some(4),
            scale_col: Some(5),
            sign_col: Some(6),
            dimension_cols: vec![("us-gaap:StatementGeographicalAxis".into(), 7)],
        };
        let doc = read_csv_filing(csv, &layout).expect("read CSV filing");
        assert_eq!(doc.format, FilingFormat::CsvDeclared);
        assert_eq!(doc.facts.len(), 3);
        assert_eq!(
            doc.facts[0].value,
            Some(FilingValue {
                mantissa: 1_250_500,
                scale: 0,
            })
        );
        assert_eq!(doc.unreadable_facts.len(), 1);
        assert_eq!(doc.unreadable_facts[0].concept, "acme:BadNumber");
        assert_eq!(doc.unreadable_facts[0].location.line, 4);
        assert_eq!(doc.conflicting_repeats.len(), 1);
        assert_eq!(doc.conflicting_repeats[0].concept, "us-gaap:Assets");
    }

    #[test]
    fn public_record_fixture_instance_xml_ties_out_with_honest_mapped_share() {
        let xml = include_str!("../../../tools/case-fetch/fixtures/docs/instance.xml");
        let doc = read_xbrl_filing(xml).expect("parse public-record XBRL fixture");
        assert!(doc.unreadable_facts.is_empty());
        assert_eq!(doc.facts.len(), 2);

        let end2022 = FilingPeriod::Instant {
            date: "2022-12-31".into(),
        };
        // Mapping only the undimensioned us-gaap:Assets leaves the dimensioned
        // restatement adjustment unmapped (50.00% mapped share = 5000 bps).
        let partial_map = vec![FilingMappingRule {
            concept: "us-gaap:Assets".into(),
            period: None,
            unit_code: Some("USD".into()),
            dimensions: Vec::new(),
            target: FilingMappingTarget::Row {
                row_key: "total_assets".into(),
                sign: 1,
            },
        }];
        let rows = vec![CertifiedBookRow {
            row_key: "total_assets".into(),
            label: "Total Assets".into(),
            period: end2022,
            unit_code: "USD".into(),
            value: FilingValue {
                mantissa: 161_633_410_000,
                scale: 2,
            },
            known_at: 42,
            certificate_digest: [0x33; 32],
        }];
        let report = tie_out_filing(&doc, &partial_map, &rows).expect("tie out public fixture");
        assert_eq!(report.total_facts, 2);
        assert_eq!(report.mapped_facts, 1);
        assert_eq!(report.mapped_share_bps(), 5_000);
        assert_eq!(report.agrees_after_rounding, 1);
        assert_eq!(report.not_mapped, 1);
        assert!(report.is_clean());
    }

    #[test]
    fn a_filed_number_is_read_in_the_format_its_fact_names() {
        for (text, scale, sign, format, expected) in [
            ("1,250.50", 0, None, None, Some((125_050, 2))),
            (" 1\u{a0}250.5 ", 3, None, None, Some((1_250_500, 0))),
            ("(12)", 6, None, None, Some((-12_000_000, 0))),
            ("(12)", 0, Some("-"), None, Some((12, 0))),
            ("5", -2, None, None, Some((5, 2))),
            (
                "1.250",
                0,
                None,
                Some("ixt:num-dot-decimal"),
                Some((1_250, 3)),
            ),
            (
                "1.250",
                0,
                None,
                Some("ixt:num-comma-decimal"),
                Some((1_250, 0)),
            ),
            (
                "1.250,5",
                0,
                None,
                Some("ixt:numdotcomma"),
                Some((12_505, 1)),
            ),
            ("no debt", 6, None, Some("ixt:fixed-zero"), Some((0, 0))),
            ("\u{2014}", 3, None, Some("ixt:numdash"), Some((0, 0))),
            (
                "Twenty-five",
                0,
                None,
                Some("ixt-sec:numwordsen"),
                Some((25, 0)),
            ),
            (
                "twelve hundred",
                3,
                None,
                Some("ixt-sec:numwordsen"),
                Some((1_200_000, 0)),
            ),
            (
                "two million three hundred thousand and six",
                0,
                Some("-"),
                Some("ixt-sec:numwordsen"),
                Some((-2_300_006, 0)),
            ),
            ("None", 0, None, Some("ixt-sec:numwordsen"), Some((0, 0))),
            // A dash is a zero only where the format says so.
            ("\u{2014}", 0, None, None, None),
            ("5", 0, None, Some("ixt:numdash"), None),
            ("1.2.3", 0, None, None, None),
            ("12 USD", 0, None, None, None),
            ("", 0, None, None, None),
            // The same digits mean another number under a format not listed.
            ("5", 0, None, Some("ixt:num-wan"), None),
            ("1", 0, None, Some("ixt-sec:numwordsen"), None),
            ("five five", 0, None, Some("ixt-sec:numwordsen"), None),
            ("twenty ten", 0, None, Some("ixt-sec:numwordsen"), None),
            ("hundred", 0, None, Some("ixt-sec:numwordsen"), None),
            (
                "one thousand two million",
                0,
                None,
                Some("ixt-sec:numwordsen"),
                None,
            ),
            // One digit more than an i128 holds.
            (
                "1000000000000000000000000000000000000000",
                0,
                None,
                None,
                None,
            ),
        ] {
            let read = parse_filing_numeric_value(text, Some(scale), sign, format);
            let expected = expected.map(|(mantissa, scale)| FilingValue { mantissa, scale });
            assert_eq!(
                read.clone().ok(),
                expected,
                "{text:?} as {format:?}: {read:?}"
            );
        }
    }

    #[test]
    fn a_number_repeated_at_another_rounding_is_no_conflict() {
        let conflicts = |stated: &[(&str, &str)]| {
            let facts: String = stated
                .iter()
                .map(|(number, decimals)| {
                    format!(
                        r#"<a:Debt contextRef="now" unitRef="usd" decimals="{decimals}">{number}</a:Debt>"#
                    )
                })
                .collect();
            let filing = read_xbrl_filing(&format!(
                r#"<xbrl><context id="now"><period><instant>2026-12-31</instant></period></context><unit id="usd"><measure>iso4217:USD</measure></unit>{facts}</xbrl>"#
            ))
            .expect("the filing is read");
            assert_eq!(filing.facts.len(), stated.len());
            filing
                .conflicting_repeats
                .iter()
                .map(|pair| (pair.first_value.mantissa, pair.second_value.mantissa))
                .collect::<Vec<_>>()
        };
        // Thousands in the table, hundreds of thousands in the text.
        assert!(conflicts(&[("169674000", "-3"), ("169700000", "-5")]).is_empty());
        // The same rounding cannot give two numbers.
        let same_place = [("169674000", "-3"), ("169675000", "-3")];
        assert_eq!(conflicts(&same_place), [(169_674_000, 169_675_000)]);
        // The ends of a rounding belong to it.
        assert!(conflicts(&[("150", "INF"), ("200", "-2")]).is_empty());
        let below = [("149", "INF"), ("200", "-2")];
        assert_eq!(conflicts(&below), [(149, 200)]);
        // 172 agrees with the first number but not with the second.
        let three = [("170", "-1"), ("174", "0"), ("172", "INF")];
        assert_eq!(conflicts(&three), [(174, 172)]);
    }

    #[test]
    fn inline_facts_are_read_wherever_the_page_puts_them() {
        // Facts without a prefix, inside a text block and inside each other,
        // with a footnote mark to leave out and contexts behind the facts.
        let page = r#"<html><body title="a > b">
<x xmlns="http://www.xbrl.org/2013/inlineXBRL"><nonNumeric name="a:Note" contextRef="now">We owe
<b><nonFraction name=" a:Debt " contextRef=" now " unitRef="usd" decimals="-3" scale="3" format="ixt:num-comma-decimal">1.250<exclude> (1)</exclude></nonFraction></b>,
<nonFraction name="a:Total" contextRef="now" unitRef="usd" decimals="0"><nonFraction name="a:Part" contextRef="now" unitRef="usd" decimals="0">7</nonFraction>,500</nonFraction>
</nonNumeric>
<nonFraction name="a:Fees" contextRef="now" unitRef="usd" decimals="0" format="ixt:fixed-zero">none</nonFraction>
<nonFraction name="a:Odd" contextRef="now" unitRef="usd" decimals="0" format="ixt:num-wan">5</nonFraction>
<fraction name="a:Share" contextRef="now" unitRef="usd"><numerator>1</numerator><denominator>3</denominator></fraction>
<nonFraction name="a:Mark" contextRef="now" unitRef="usd" decimals="0">1&#xZZ;5</nonFraction>
<!-- <nonFraction name="a:Hidden" contextRef="now" unitRef="usd" decimals="0">1</nonFraction> -->
<header><context id="now"><period><instant>2026-12-31</instant></period></context>
<unit id="usd"><measure>iso4217:USD</measure></unit></header></x></body></html>"#;
        let filing = read_xbrl_filing(page).expect("the page is read");
        assert_eq!(filing.format, FilingFormat::InlineXbrl);
        let read: Vec<_> = filing
            .facts
            .iter()
            .map(|fact| {
                let number = fact.value.map(FilingValue::format_exact);
                (fact.concept.as_str(), number, fact.location.line)
            })
            .collect();
        let number = |text: &str| Some(text.to_owned());
        assert_eq!(
            read,
            [
                ("a:Debt", number("1250000"), 3),
                ("a:Part", number("7"), 4),
                ("a:Total", number("7500"), 4),
                ("a:Note", None, 2),
                ("a:Fees", number("0"), 6),
            ]
        );
        let unreadable: Vec<_> = filing
            .unreadable_facts
            .iter()
            .map(|fact| (fact.concept.as_str(), fact.location.line))
            .collect();
        assert_eq!(unreadable, [("a:Odd", 7), ("a:Share", 8), ("a:Mark", 9)]);

        // What would cost memory out of proportion is refused as a whole.
        let deep = r#"<nonNumeric name="a:Note" contextRef="now">"#.repeat(MAX_FILING_NESTED_FACTS);
        assert!(read_xbrl_filing(&page.replace("We owe", &deep)).is_err());
        let axes: String = (0..=MAX_FILING_DIMENSIONS_PER_CONTEXT)
            .map(|axis| format!(r#"<explicitMember dimension="a:{axis}">a:M</explicitMember>"#))
            .collect();
        let crowded = page.replace("<period>", &format!("<segment>{axes}</segment><period>"));
        assert!(read_xbrl_filing(&crowded).is_err());
        // A character of two bytes where the tag reader expects one.
        assert!(read_xbrl_filing("<xbrl><a =\"x\"\u{e9}></xbrl>").is_ok());
    }
}
