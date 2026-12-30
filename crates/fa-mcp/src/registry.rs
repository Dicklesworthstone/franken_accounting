//! The `[mcp]` section of `registries/verbs.toml` (plan §15.4): the tool
//! clusters, the registered exclusions, and each tool's positionals, read
//! beside the verb registry [`fa_cli::verbs`] parses. Everything a host sees
//! — wire names, input schemas, the Do / Don't / Discovery / Examples /
//! Common-mistakes documentation, the argv a call becomes — is derived here
//! from the registry rows; nothing about a verb is hand-maintained in a
//! second place.
//!
//! [`McpRegistry::parse`] refuses an inconsistent section: a tool naming a
//! verb or subcommand the registry lacks, a cluster over the limit, a verb or
//! subcommand that is neither a tool nor a registered exclusion, one that is
//! both, or one covered by two tools. The parity test runs it over the
//! embedded registry and over planted defects.

use std::collections::{BTreeMap, BTreeSet};

use fa_cli::args;
use fa_cli::verbs::{Registry, Verb};
use fa_registry::toml::{self, Table, Value};
use fastmcp_rust::{JsonMap, JsonValue, json};

/// The registry text this build embeds (the same bytes `fa` embeds).
pub const SOURCE: &str = fa_cli::verbs::SOURCE;

/// Authority and transport are fixed at launch, never by a tool call.
pub const FORBIDDEN_ARGUMENTS: &[&str] = &[
    "as",
    "grant",
    "yes",
    "keys",
    "book",
    "principal",
    "profile",
    "via",
    "token",
];

/// Presence is forbidden, including `null` or `false`; it is never ignored.
#[must_use]
pub fn forbidden_argument(arguments: &JsonValue) -> Option<&'static str> {
    FORBIDDEN_ARGUMENTS
        .iter()
        .copied()
        .find(|argument| arguments.get(*argument).is_some())
}

/// The resources the server exposes (plan §15.4).
pub const RESOURCES: &[(&str, &str)] = &[
    (
        "resource://fa/book",
        "the served book's identity and size (`fa book info`)",
    ),
    (
        "resource://fa/chart/{book}",
        "the launch-bound book's chart (`fa chart list`); `{book}` is `default` or the exact launch book path, percent-encoded; another book is refused",
    ),
    (
        "resource://fa/periods/{book}",
        "the launch-bound book's periods (`fa period list`); `{book}` as above",
    ),
    (
        "resource://fa/laws",
        "the law registries this build enforces, verbatim TOML: entry classes, the admissibility matrix, capability caveats, rounding laws, units, the evidence policy, the SoD policy, reason codes, the refusal catalog, account types, limits",
    ),
    (
        "resource://fa/exit-codes",
        "the exit-code dictionary (`fa capabilities` → exit_codes)",
    ),
    (
        "resource://fa/intents",
        "the registered input schemas and worked examples for inline intent tools, including atomic batches and portable plans; schemas describe tool arguments, while the kernel validates each accounting proposal",
    ),
    (
        "resource://fa/open-items/{book}/{party}",
        "the launch-bound book's open items (`fa open-items`); `{book}` as above; `{party}` is `all` or an account code",
    ),
    (
        "resource://fa/findings/{book}",
        "the launch-bound book's forensic procedures and a fresh, unrecorded jet.round_amounts preview; discover recorded runs with cursor-paged fa_findings_runs in on-demand fa.findings, then select a certificate with fa_findings_list for its observations and review history; recorded-run discovery does not establish detector coverage or current review status; `{book}` as above",
    ),
    (
        "resource://fa/drafts/{book}",
        "the launch-bound book's recorded drafts, including owners, states, intent counts and promotion outcomes (`fa draft list`); `{book}` as above",
    ),
    (
        "resource://fa/draft/{book}/{name}",
        "the review of one draft (`fa draft show`): what needs attention, the effect on every balance it changes, and its first 50 entries with their legs, parties, memos and evidence grades; `next_offset` is not null when there are more, which `fa_draft_manage` shows with action show and offset or all; `{book}` as above; `{name}` is the draft's name, percent-encoded",
    ),
    (
        "resource://fa/cases/{book}",
        "the launch-bound book's journaled restatement cases: kind, affected periods, state, determination, rehearsal, approved manifest and every transition (`fa case list`); `{book}` as above",
    ),
    (
        "resource://fa/certificates/{id}",
        "the status of retained report certificate `{id}` (`fa certificate status`); `{id}` is `C:<oid>`, a 64-hex digest, or complete canonical hex bytes",
    ),
    (
        "resource://fa/capabilities/{token}",
        "the launch-bound book's issued capability or the session's bound capability (`fa capability show|list`); `{token}` is `session`, `current`, `list`, or a 64-hex commitment digest",
    ),
];

/// Unimplemented resources are not advertised as successful empty inventories.
/// Keep the reason beside the live resource registry so discovery and direct
/// adapter calls give the same account of the available functionality.
pub const UNAVAILABLE_RESOURCES: &[(&str, &str)] = &[(
    "resource://fa/bundles/{id}",
    "Bundles are returned inline by fa_notary_bundle and are not retained in a searchable bundle inventory; an identifier cannot be resolved by this build. Use the returned bytes, receipt and checkpoint public key with fa-verify.",
)];

/// A deterministic multi-step workflow macro (plan §15.4) composed from
/// existing dispatcher invocations with step-by-step provenance.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct MacroSpec {
    pub id: &'static str,
    pub name: &'static str,
    pub summary: &'static str,
    pub properties: &'static [(&'static str, MacroProperty, &'static str)],
    pub required: &'static [&'static str],
    pub example: &'static str,
    /// Whether a successful run retains certificates in the book.
    pub publishes: bool,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum MacroProperty {
    Text,
    Boolean,
    TextList,
}

/// The workflow macros the server exposes (plan §15.4).
pub const MACROS: &[MacroSpec] = &[
    MacroSpec {
        id: "fa.macro.prepare_close",
        name: "prepare_close",
        summary: "Inspect the period, trial balance and registers. Rehearse a named run's remaining tasks or preview a Scheduled close and discover due asset charges. Optional standalone steps use the trial balance sequence. Stage charges with fa_close_stage_assets and explicit evidence. Retain a run review with fa_close_dry_run and certify: true.",
        properties: &[
            (
                "period",
                MacroProperty::Text,
                "fiscal period code to prepare for close (for example `FY2026-P03`); must match the immutable period when run is supplied",
            ),
            (
                "run",
                MacroProperty::Text,
                "optional existing close-run name; rehearse its complete remaining task graph, preserving dependencies and completed receipts (for example `march-close`)",
            ),
            (
                "include_recurring",
                MacroProperty::Boolean,
                "preview due recurring entries at the normal period's inventory snapshot; omit run",
            ),
            (
                "staged_draft",
                MacroProperty::TextList,
                "optional ordered list of distinct staged draft names to rehearse after recurring entries; requires include_recurring",
            ),
            (
                "include_bank_coverage",
                MacroProperty::Boolean,
                "verify the complete retained bank reconciliation coverage at the period inventory sequence; requires Read and Reconcile; omit run",
            ),
            (
                "include_fx_rates",
                MacroProperty::Boolean,
                "list the accounts and legal entities that need explicit FX Rate bindings; requires Read and Post; omit run",
            ),
        ],
        required: &["period"],
        example: r#"{"period":"FY2026-P03"}"#,
        publishes: false,
    },
    MacroSpec {
        id: "fa.macro.inspect_cash_matching",
        name: "inspect_cash_matching",
        summary: "Inspect open items for an account, verify the open-item mirror against the fold, and optionally compute the period's trial balance with step-by-step provenance.",
        properties: &[
            (
                "account",
                MacroProperty::Text,
                "account code to inspect for open items and cash matching (for example `1000` or `1200`)",
            ),
            (
                "period",
                MacroProperty::Text,
                "optional fiscal period code for a trial-balance check (for example `FY2026-P03`)",
            ),
        ],
        required: &["account"],
        example: r#"{"account":"1200","period":"FY2026-P03"}"#,
        publishes: false,
    },
    MacroSpec {
        id: "fa.macro.investigate_account",
        name: "investigate_account",
        summary: "Retain a certified balance explanation for an account and period, inspect its open items, and run the round-amount forensic procedure (`jet.round_amounts`) over the account with step-by-step provenance.",
        properties: &[
            (
                "account",
                MacroProperty::Text,
                "leaf account code to investigate (for example `1000`)",
            ),
            (
                "period",
                MacroProperty::Text,
                "fiscal period code to explain (for example `FY2026-P03`)",
            ),
        ],
        required: &["account", "period"],
        example: r#"{"account":"1000","period":"FY2026-P03"}"#,
        publishes: true,
    },
    MacroSpec {
        id: "fa.macro.certify_period_reports",
        name: "certify_period_reports",
        summary: "Retain certified trial-balance, balance-sheet, and income-statement reports at the trial balance's recorded frontier, then verify the current entry accumulator. Each step records its coordinate and provenance.",
        properties: &[(
            "period",
            MacroProperty::Text,
            "fiscal period code for the certified audit package (for example `FY2026-P03`)",
        )],
        required: &["period"],
        example: r#"{"period":"FY2026-P03"}"#,
        publishes: true,
    },
];

#[must_use]
pub fn macro_by_wire(wire: &str) -> Option<&'static MacroSpec> {
    MACROS.iter().find(|m| m.wire_name() == wire)
}

impl MacroSpec {
    #[must_use]
    pub fn wire_name(&self) -> String {
        format!("fa_macro_{}", self.name)
    }

    #[must_use]
    pub fn is_host_path_property(&self, property: &str) -> bool {
        matches!(
            property,
            "file"
                | "intent_file"
                | "plan_file"
                | "plan_out"
                | "review_out"
                | "certificate_out"
                | "out"
                | "output"
        )
    }

    #[must_use]
    pub fn forbidden_path_argument(&self, arguments: &JsonValue) -> Option<(String, String)> {
        let object = arguments.as_object()?;
        object
            .keys()
            .find(|key| self.is_host_path_property(key))
            .map(|argument| {
                (
                    argument.clone(),
                    format!(
                        "omit {argument}; workflow macros return plans, certificates, and findings inline and accept no caller filesystem paths or --files root (fa-yha)"
                    ),
                )
            })
    }

    #[must_use]
    pub fn input_schema(&self) -> JsonValue {
        let mut props = JsonMap::new();
        for (name, property, desc) in self.properties {
            let schema = match property {
                MacroProperty::Text => json!({"type": "string", "description": desc}),
                MacroProperty::Boolean => json!({"type": "boolean", "description": desc}),
                MacroProperty::TextList => json!({
                    "type": "array", "items": {"type": "string"}, "description": desc,
                }),
            };
            props.insert((*name).to_string(), schema);
        }
        let required: Vec<String> = self.required.iter().map(|s| (*s).to_string()).collect();
        json!({
            "type": "object",
            "properties": props,
            "required": required,
        })
    }

    #[must_use]
    pub fn description(&self) -> String {
        let wire = self.wire_name();
        format!(
            "Do: {} (`{}`). Authority and book are fixed at server launch.\n\
             Don't: Don't pass as, grant, yes, keys, book, principal, profile, via or token; per-call authority overrides and host filesystem paths (file, plan_out, certificate_out) are refused before dispatch. An argument the input schema does not declare: the server refuses it.\n\
             Discovery: `fa_orient_capabilities` lists the session's bound operations; each step in the macro output records the underlying `fa` command and MCP tool.\n\
             Examples: `{wire}` with `{}`\n\
             Common mistakes: Supplying a placeholder or option-shaped string (`--...`) for `period` or `account`.\n\
             Exits: 0 ok · 2 usage · 3 refusal · 4 environment · 5 foundation · 6 conflict · 7 safety · 8 verification.",
            self.summary, self.id, self.example,
        )
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Cluster {
    pub name: String,
    pub doc: String,
    /// Discoverable on demand (plan §15.4): the cluster's tools are
    /// registered only when the operator launches with `--cluster <name>`,
    /// so the default surface stays within its tool budget.
    pub on_demand: bool,
}

/// Security-taxonomy tier for a CLI verb excluded from the MCP surface
/// (plan §15.4, §14.2, §14.4, §14.5; bead fa-r8zg.10).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum ExclusionTier {
    /// Constitutional host-only boundary (secret keys, host filesystem,
    /// connector subprocess credentials, daemon lifecycle, intrinsic System
    /// sweeps, or §14.4 Human-only governance). Never exposed to launch-bound
    /// MCP sessions.
    PermanentHostOnly,
    /// Temporarily excluded awaiting `confirm_plan` (`fa-we7`) or `fad`-hosted
    /// MCP session governance (`fa-z5u`). Must cite a live non-closed
    /// `owner_bead` verified by `registry-check`.
    PendingConfirmPlan,
}

impl ExclusionTier {
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::PermanentHostOnly => "permanent_host_only",
            Self::PendingConfirmPlan => "pending_confirm_plan",
        }
    }

    pub fn parse(raw: &str) -> Result<Self, String> {
        match raw {
            "permanent_host_only" => Ok(Self::PermanentHostOnly),
            "pending_confirm_plan" => Ok(Self::PendingConfirmPlan),
            other => Err(format!(
                "unknown exclusion tier `{other}` (expected `permanent_host_only` or `pending_confirm_plan`)"
            )),
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Excluded {
    pub verb: String,
    pub subcommand: Option<String>,
    pub tier: ExclusionTier,
    pub owner_bead: Option<String>,
    pub reason: String,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Positional {
    pub name: String,
    pub required: bool,
}

/// What kind of JSON a forwarded stdin property holds.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum StdinKind {
    /// A JSON object, forwarded as its JSON text.
    Object,
    /// A string, forwarded as its bytes.
    Text,
}

/// A JSON property the server forwards on stdin as the `-` argument of
/// `via` (a value flag spelled `--flag`, or a positional's name).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct StdinSpec {
    pub property: String,
    pub kind: StdinKind,
    pub via: String,
}

/// One tool: a verb, or some of a verb's subcommands.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ToolSpec {
    pub cluster: String,
    pub name: String,
    pub verb: String,
    /// The subcommands this tool covers (empty for a verb without any).
    pub subcommands: Vec<String>,
    /// The property that picks the subcommand when several are covered.
    pub selector: Option<String>,
    pub positionals: Vec<Positional>,
    /// The verb's value flags this tool exposes (`--spelling`).
    pub flags: Vec<String>,
    /// The verb's switches this tool exposes (`--spelling`).
    pub switches: Vec<String>,
    /// Flags (`--spelling`), positionals and stdin properties the host must supply.
    pub required: Vec<String>,
    pub stdin: Option<StdinSpec>,
    pub dont: Vec<String>,
    pub mistakes: Vec<String>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct McpRegistry {
    pub server: String,
    pub max_tools_per_cluster: usize,
    pub hidden_flags: Vec<String>,
    pub repeat_flags: Vec<String>,
    pub integer_flags: Vec<String>,
    pub clusters: Vec<Cluster>,
    pub tools: Vec<ToolSpec>,
    pub excluded: Vec<Excluded>,
}

/// A tool call as the structured error's `suggested_tool_calls`, the
/// envelope's `next_actions` and the generated examples spell one.
#[derive(Clone, Debug, PartialEq)]
pub struct ToolCall {
    pub tool: String,
    pub arguments: JsonValue,
    /// The `fa …` command line it was derived from.
    pub command: String,
}

impl ToolCall {
    #[must_use]
    pub fn to_json(&self) -> JsonValue {
        json!({
            "tool": self.tool,
            "arguments": self.arguments,
            "command": self.command,
        })
    }
}

/// The argv and stdin one tool call becomes.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Invocation {
    pub argv: Vec<String>,
    pub stdin: Option<Vec<u8>>,
}

/// An argument the mapping cannot accept (usage class).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ArgError {
    pub message: String,
    pub fix: String,
}

fn get_str<'a>(t: &'a Table, key: &str, what: &str) -> Result<&'a str, String> {
    t.get(key)
        .and_then(Value::as_str)
        .ok_or_else(|| format!("verbs.toml [mcp]: {what}: missing string `{key}`"))
}

fn get_strs(t: &Table, key: &str, what: &str) -> Result<Vec<String>, String> {
    let items = t
        .get(key)
        .and_then(Value::as_array)
        .ok_or_else(|| format!("verbs.toml [mcp]: {what}: missing array `{key}`"))?;
    items
        .iter()
        .map(|v| {
            v.as_str()
                .map(str::to_string)
                .ok_or_else(|| format!("verbs.toml [mcp]: {what}: `{key}` must hold strings"))
        })
        .collect()
}

fn opt_strs(t: &Table, key: &str, what: &str) -> Result<Option<Vec<String>>, String> {
    if t.contains_key(key) {
        get_strs(t, key, what).map(Some)
    } else {
        Ok(None)
    }
}

/// `--as-known-at` → `as_known_at`: a flag's property name.
#[must_use]
pub fn property(flag: &str) -> String {
    flag.trim_start_matches("--").replace('-', "_")
}

/// Preserve a string as one flag value through the CLI's alias and correction
/// passes. Those passes inspect standalone option-shaped tokens.
pub(crate) fn push_value_flag(argv: &mut Vec<String>, flag: &str, value: &str) {
    if value.starts_with("--") {
        argv.push(format!("{flag}={value}"));
    } else {
        argv.extend([flag.to_owned(), value.to_owned()]);
    }
}

impl McpRegistry {
    /// The `[mcp]` section of the embedded registry, validated against the
    /// embedded verb registry.
    pub fn embedded() -> Result<Self, String> {
        let reg = fa_cli::verbs::registry().map_err(str::to_string)?;
        Self::parse(SOURCE, reg)
    }

    /// Parse and validate the `[mcp]` section of `text` against `reg` (the
    /// verb registry parsed from the same text, or a planted variant).
    pub fn parse(text: &str, reg: &Registry) -> Result<Self, String> {
        let doc = toml::parse(text).map_err(|e| format!("verbs.toml: {e}"))?;
        let m = doc.tables.get("mcp").ok_or("verbs.toml: missing [mcp]")?;
        let hidden_flags = get_strs(m, "hidden_flags", "mcp")?;
        let max = m
            .get("max_tools_per_cluster")
            .and_then(Value::as_int)
            .and_then(|n| usize::try_from(n).ok())
            .filter(|n| *n > 0)
            .ok_or("verbs.toml [mcp]: missing positive integer `max_tools_per_cluster`")?;
        let mut clusters = Vec::new();
        for t in doc
            .arrays
            .get("mcp.cluster")
            .map(Vec::as_slice)
            .unwrap_or_default()
        {
            let on_demand = match t.get("on_demand") {
                None => false,
                Some(v) => v
                    .as_bool()
                    .ok_or("verbs.toml [mcp]: cluster: `on_demand` must be a boolean")?,
            };
            clusters.push(Cluster {
                name: get_str(t, "name", "cluster")?.to_string(),
                doc: get_str(t, "doc", "cluster")?.to_string(),
                on_demand,
            });
        }
        let mut excluded = Vec::new();
        for t in doc
            .arrays
            .get("mcp.excluded")
            .map(Vec::as_slice)
            .unwrap_or_default()
        {
            let verb = get_str(t, "verb", "excluded")?.to_string();
            let what = format!("excluded {verb}");
            let tier_raw = get_str(t, "tier", &what)?;
            let tier = ExclusionTier::parse(tier_raw)
                .map_err(|e| format!("verbs.toml [mcp]: {what}: {e}"))?;
            let owner_bead = match t.get("owner_bead") {
                None => None,
                Some(v) => Some(
                    v.as_str()
                        .ok_or_else(|| {
                            format!("verbs.toml [mcp]: {what}: `owner_bead` must be a string")
                        })?
                        .to_string(),
                ),
            };
            excluded.push(Excluded {
                subcommand: match t.get("subcommand") {
                    None => None,
                    Some(v) => Some(
                        v.as_str()
                            .ok_or_else(|| {
                                format!("verbs.toml [mcp]: {what}: `subcommand` must be a string")
                            })?
                            .to_string(),
                    ),
                },
                tier,
                owner_bead,
                reason: get_str(t, "reason", &what)?.to_string(),
                verb,
            });
        }
        let mut tools = Vec::new();
        for t in doc
            .arrays
            .get("mcp.tool")
            .map(Vec::as_slice)
            .unwrap_or_default()
        {
            let cluster = get_str(t, "cluster", "tool")?.to_string();
            let name = get_str(t, "name", "tool")?.to_string();
            let what = format!("tool {cluster}.{name}");
            let verb = get_str(t, "verb", &what)?.to_string();
            let positionals = get_strs(t, "positionals", &what)?
                .into_iter()
                .map(|p| match p.strip_suffix('?') {
                    Some(n) => Positional {
                        name: n.to_string(),
                        required: false,
                    },
                    None => Positional {
                        name: p,
                        required: true,
                    },
                })
                .collect();
            let stdin = match t.get("stdin_property") {
                None => None,
                Some(_) => {
                    let kind = match get_str(t, "stdin_kind", &what)? {
                        "object" => StdinKind::Object,
                        "string" => StdinKind::Text,
                        other => {
                            return Err(format!(
                                "verbs.toml [mcp]: {what}: stdin_kind `{other}` is not object|string"
                            ));
                        }
                    };
                    Some(StdinSpec {
                        property: get_str(t, "stdin_property", &what)?.to_string(),
                        kind,
                        via: get_str(t, "stdin_via", &what)?.to_string(),
                    })
                }
            };
            let subcommands = get_strs(t, "subcommands", &what)?;
            let selector = match t.get("selector") {
                None => None,
                Some(v) => Some(
                    v.as_str()
                        .ok_or_else(|| {
                            format!("verbs.toml [mcp]: {what}: `selector` must be a string")
                        })?
                        .to_string(),
                ),
            };
            let verb_row = reg
                .verb(&verb)
                .ok_or_else(|| format!("verbs.toml [mcp]: {what}: names unknown verb `{verb}`"))?;
            // Without a list of its own a tool offers what its commands take,
            // not every flag of the verb.
            let offered = |registered: &[String]| -> Vec<String> {
                registered
                    .iter()
                    .filter(|f| {
                        !hidden_flags.contains(f) && covered_takes(verb_row, &subcommands, f)
                    })
                    .cloned()
                    .collect()
            };
            let flags = opt_strs(t, "flags", &what)?.unwrap_or_else(|| offered(&verb_row.flags));
            let switches =
                opt_strs(t, "switches", &what)?.unwrap_or_else(|| offered(&verb_row.switches));
            tools.push(ToolSpec {
                cluster,
                name,
                verb,
                subcommands,
                selector,
                positionals,
                flags,
                switches,
                required: get_strs(t, "required", &what)?,
                stdin,
                dont: get_strs(t, "dont", &what)?,
                mistakes: get_strs(t, "mistakes", &what)?,
            });
        }
        let mcp = Self {
            server: get_str(m, "server", "mcp")?.to_string(),
            max_tools_per_cluster: max,
            hidden_flags,
            repeat_flags: get_strs(m, "repeat_flags", "mcp")?,
            integer_flags: get_strs(m, "integer_flags", "mcp")?,
            clusters,
            tools,
            excluded,
        };
        mcp.validate(reg)?;
        Ok(mcp)
    }

    fn validate(&self, reg: &Registry) -> Result<(), String> {
        let err = |m: String| Err(format!("verbs.toml [mcp]: {m}"));
        let global: BTreeSet<&str> = reg
            .global
            .flags
            .iter()
            .chain(&reg.global.switches)
            .map(String::as_str)
            .collect();
        for g in ["--book", "--as", "--keys", "--yes", "--grant"] {
            if !self.hidden_flags.iter().any(|h| h == g) {
                return err(format!(
                    "authority flag {g} must be hidden from MCP callers"
                ));
            }
        }
        let value_flags: BTreeSet<&str> = reg.value_flags().into_iter().collect();
        let switches: BTreeSet<&str> = reg.switches().into_iter().collect();
        for h in &self.hidden_flags {
            if !global.contains(h.as_str())
                && !value_flags.contains(h.as_str())
                && !switches.contains(h.as_str())
            {
                return err(format!(
                    "hidden flag {h} is not a registered flag or switch"
                ));
            }
        }
        for f in self.repeat_flags.iter().chain(&self.integer_flags) {
            if !value_flags.contains(f.as_str()) {
                return err(format!(
                    "{f} (repeat/integer) is not a registered value flag"
                ));
            }
        }
        let mut cluster_names = BTreeSet::new();
        for c in &self.clusters {
            let ok = c
                .name
                .strip_prefix("fa.")
                .is_some_and(|w| !w.is_empty() && w.bytes().all(|b| b.is_ascii_lowercase()));
            if !ok || !cluster_names.insert(c.name.as_str()) || c.doc.is_empty() {
                return err(format!(
                    "cluster `{}`: a unique `fa.<word>` name with a doc",
                    c.name
                ));
            }
        }
        let mut per_cluster: BTreeMap<&str, usize> = BTreeMap::new();
        let mut wire_names = BTreeSet::new();
        // (verb, subcommand) → how many tools cover it.
        let mut covered: BTreeMap<(String, Option<String>), usize> = BTreeMap::new();
        for t in &self.tools {
            let what = format!("tool {}.{}", t.cluster, t.name);
            if !cluster_names.contains(t.cluster.as_str()) {
                return err(format!("{what}: unknown cluster"));
            }
            if t.name.is_empty()
                || !t
                    .name
                    .bytes()
                    .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_')
            {
                return err(format!(
                    "{what}: a tool name is lowercase words joined by `_`"
                ));
            }
            if !wire_names.insert(t.wire_name()) {
                return err(format!("{what}: duplicate tool"));
            }
            *per_cluster.entry(t.cluster.as_str()).or_default() += 1;
            let verb = reg
                .verb(&t.verb)
                .ok_or_else(|| format!("verbs.toml [mcp]: {what}: unknown verb `{}`", t.verb))?;
            if verb.subcommands.is_empty() {
                if !t.subcommands.is_empty() || t.selector.is_some() {
                    return err(format!("{what}: verb `{}` has no subcommands", t.verb));
                }
                *covered.entry((t.verb.clone(), None)).or_default() += 1;
            } else {
                if t.subcommands.is_empty() {
                    return err(format!(
                        "{what}: name the subcommands of `{}` it covers",
                        t.verb
                    ));
                }
                let mut seen = BTreeSet::new();
                for sc in &t.subcommands {
                    if !verb.subcommands.contains(sc) || !seen.insert(sc) {
                        return err(format!(
                            "{what}: `{sc}` is not a subcommand of `{}` (or repeats)",
                            t.verb
                        ));
                    }
                    *covered
                        .entry((t.verb.clone(), Some(sc.clone())))
                        .or_default() += 1;
                }
                if (t.subcommands.len() > 1) != t.selector.is_some() {
                    return err(format!(
                        "{what}: a selector exactly when several subcommands are covered"
                    ));
                }
            }
            let taken = |f: &str| covered_takes(verb, &t.subcommands, f);
            for f in &t.flags {
                if self.hidden_flags.contains(f) {
                    return err(format!("{what}: hidden flag {f} cannot be exposed"));
                }
                if !verb.flags.contains(f) || !taken(f) {
                    return err(format!("{what}: {f} is not a flag of `{}`", t.verb));
                }
            }
            for f in &t.switches {
                if self.hidden_flags.contains(f) {
                    return err(format!("{what}: hidden switch {f} cannot be exposed"));
                }
                if !verb.switches.contains(f) || !taken(f) {
                    return err(format!("{what}: {f} is not a switch of `{}`", t.verb));
                }
            }
            // Property names: unique, and never one of the server's own.
            let mut props: BTreeSet<String> = BTreeSet::new();
            let mut add = |p: String| -> Result<(), String> {
                if FORBIDDEN_ARGUMENTS.contains(&p.as_str()) || !props.insert(p.clone()) {
                    return Err(format!(
                        "verbs.toml [mcp]: {what}: property `{p}` repeats or is reserved"
                    ));
                }
                Ok(())
            };
            if let Some(sel) = &t.selector {
                add(sel.clone())?;
            }
            for p in &t.positionals {
                add(p.name.clone())?;
            }
            for f in t.flags.iter().chain(&t.switches) {
                add(t.flag_property(f))?;
            }
            if let Some(s) = &t.stdin {
                add(s.property.clone())?;
                let via_ok =
                    t.flags.contains(&s.via) || t.positionals.iter().any(|p| p.name == s.via);
                if !via_ok {
                    return err(format!(
                        "{what}: stdin_via `{}` is neither an exposed flag nor a positional",
                        s.via
                    ));
                }
            }
            for r in &t.required {
                let known = t.flags.contains(r)
                    || t.positionals.iter().any(|p| &p.name == r)
                    || t.stdin.as_ref().is_some_and(|s| &s.property == r);
                if !known {
                    return err(format!(
                        "{what}: required `{r}` is not an exposed flag, positional or stdin property"
                    ));
                }
            }
        }
        for (name, n) in &per_cluster {
            if *n > self.max_tools_per_cluster {
                return err(format!(
                    "cluster `{name}` has {n} tools; at most {} (plan §15.4)",
                    self.max_tools_per_cluster
                ));
            }
        }
        for c in &self.clusters {
            if !per_cluster.contains_key(c.name.as_str()) {
                return err(format!("cluster `{}` has no tools", c.name));
            }
        }
        // Exclusions name a verb (and one of its subcommands, when it has
        // them) or a daemon verb, with a reason; never twice.
        let mut excluded: BTreeSet<(String, Option<String>)> = BTreeSet::new();
        for e in &self.excluded {
            let what = format!("excluded {} {:?}", e.verb, e.subcommand);
            let ok = if e.verb == reg.daemon.binary {
                e.subcommand
                    .as_ref()
                    .is_some_and(|s| reg.daemon.verbs.contains(s))
            } else {
                match (reg.verb(&e.verb), &e.subcommand) {
                    (Some(v), None) => v.subcommands.is_empty(),
                    (Some(v), Some(s)) => v.subcommands.contains(s),
                    (None, _) => false,
                }
            };
            if !ok
                || e.reason.is_empty()
                || !excluded.insert((e.verb.clone(), e.subcommand.clone()))
            {
                return err(format!(
                    "{what}: a registered verb/subcommand (or daemon verb), a reason, no repeat"
                ));
            }
            match e.tier {
                ExclusionTier::PermanentHostOnly => {
                    if e.owner_bead.is_some() {
                        return err(format!(
                            "{what}: `permanent_host_only` exclusions must not set `owner_bead`"
                        ));
                    }
                }
                ExclusionTier::PendingConfirmPlan => {
                    if e.owner_bead.as_deref().is_none_or(|b| b.trim().is_empty()) {
                        return err(format!(
                            "{what}: `pending_confirm_plan` exclusions must set non-empty `owner_bead`"
                        ));
                    }
                }
            }
        }
        // Coverage: every verb and subcommand is a tool in exactly one
        // cluster, or a registered exclusion — never neither, never both.
        for v in &reg.verbs {
            let units: Vec<(String, Option<String>)> = if v.subcommands.is_empty() {
                vec![(v.name.clone(), None)]
            } else {
                v.subcommands
                    .iter()
                    .map(|s| (v.name.clone(), Some(s.clone())))
                    .collect()
            };
            for unit in units {
                let n = covered.get(&unit).copied().unwrap_or(0);
                let ex = excluded.contains(&unit);
                let spelled = match &unit.1 {
                    Some(s) => format!("{} {s}", unit.0),
                    None => unit.0.clone(),
                };
                match (n, ex) {
                    (0, false) => {
                        return err(format!(
                            "`{spelled}` is neither a tool nor a registered exclusion"
                        ));
                    }
                    (1, false) | (0, true) => {}
                    (_, true) => {
                        return err(format!("`{spelled}` is both a tool and an exclusion"));
                    }
                    (n, false) => return err(format!("`{spelled}` is covered by {n} tools")),
                }
            }
        }
        Ok(())
    }

    #[must_use]
    pub fn cluster(&self, name: &str) -> Option<&Cluster> {
        self.clusters.iter().find(|c| c.name == name)
    }

    /// The tools of one cluster, in registry order.
    pub fn tools_of<'a>(&'a self, cluster: &'a str) -> impl Iterator<Item = &'a ToolSpec> + 'a {
        self.tools.iter().filter(move |t| t.cluster == cluster)
    }

    /// The tools a session exposes (plan §15.4): every default cluster's,
    /// and each on-demand cluster's that `enabled` names.
    pub fn exposed<'a>(&'a self, enabled: &'a [String]) -> impl Iterator<Item = &'a ToolSpec> + 'a {
        self.tools.iter().filter(move |t| {
            self.cluster(&t.cluster)
                .is_some_and(|c| !c.on_demand || enabled.contains(&c.name))
        })
    }

    #[must_use]
    pub fn tool_by_wire(&self, wire: &str) -> Option<&ToolSpec> {
        self.tools.iter().find(|t| t.wire_name() == wire)
    }

    /// The tool covering `verb` (and `subcommand`, for a verb that has them).
    #[must_use]
    pub fn tool_for(&self, verb: &str, subcommand: Option<&str>) -> Option<&ToolSpec> {
        self.tools.iter().find(|t| {
            t.verb == verb
                && match subcommand {
                    None => t.subcommands.is_empty(),
                    Some(s) => t.subcommands.iter().any(|x| x == s),
                }
        })
    }

    #[must_use]
    pub fn is_repeat(&self, flag: &str) -> bool {
        self.repeat_flags.iter().any(|f| f == flag)
    }

    #[must_use]
    pub fn is_integer(&self, flag: &str) -> bool {
        self.integer_flags.iter().any(|f| f == flag)
    }

    /// Translate an `fa …` command line (a refusal's fix, a next action, a
    /// registry example) into the tool call that runs it. `None` when the
    /// line is not an `fa` command this server exposes (`fad …`, prose).
    #[must_use]
    pub fn command_to_call(&self, reg: &Registry, command: &str) -> Option<ToolCall> {
        let tokens = shell_split(command);
        let (first, rest) = tokens.split_first()?;
        if first != "fa" {
            return None;
        }
        let parsed = args::parse(rest, &reg.value_flags(), &reg.switches()).ok()?;
        if parsed
            .flags
            .keys()
            .chain(&parsed.switches)
            .any(|flag| FORBIDDEN_ARGUMENTS.contains(&property(flag).as_str()))
        {
            return None;
        }
        if [
            "--plan-out",
            "--certificate-out",
            "--review-out",
            "--request-out",
            "--privilege-manifest-out",
            "--expect-request",
            "--output",
            "--csv-out",
            "--applications-csv-out",
        ]
        .iter()
        .any(|flag| parsed.flag(flag).is_some())
        {
            return None;
        }
        let positional = reg.expand_alias(&parsed.positional);
        let verb = reg.verb(positional.first()?)?;
        let (sub, rest_from) = if verb.subcommands.is_empty() {
            (None, 1)
        } else {
            (positional.get(1).map(String::as_str), 2)
        };
        let tool = self.tool_for(&verb.name, sub)?;
        let mut arguments = JsonMap::new();
        if let (Some(sel), Some(s)) = (&tool.selector, sub) {
            arguments.insert(sel.clone(), JsonValue::String(s.to_string()));
        }
        for (i, p) in tool.positionals.iter().enumerate() {
            if let Some(v) = positional.get(rest_from + i) {
                // replay/status accept a local path OR a retained digest.
                // Forward only the exact digest syntax over inline stdin.
                if p.name == "file"
                    && tool
                        .stdin
                        .as_ref()
                        .is_some_and(|s| s.property == "certificate")
                {
                    let digits = v.strip_prefix("C:").unwrap_or(v);
                    if digits.len() != 64
                        || !digits.bytes().all(|b| b.is_ascii_hexdigit())
                        || positional.len() != rest_from + i + 1
                    {
                        return None;
                    }
                    arguments.insert("certificate".into(), JsonValue::String(v.clone()));
                    continue;
                }
                arguments.insert(p.name.clone(), JsonValue::String(v.clone()));
            }
        }
        for (flag, values) in &parsed.flags {
            let prop = match flag.as_str() {
                f if self.hidden_flags.iter().any(|h| h == f) => continue,
                f if tool.flags.iter().any(|x| x == f) => tool.flag_property(f),
                // A suggested tool call must never silently switch a read
                // from a branch or historical prefix to trunk at HEAD.
                "--branch" | "--as-known-at" | "--known-at" => return None,
                _ => continue,
            };
            let value = if self.is_repeat(flag) {
                JsonValue::Array(
                    values
                        .iter()
                        .map(|v| JsonValue::String(v.clone()))
                        .collect(),
                )
            } else {
                JsonValue::String(values.last().cloned().unwrap_or_default())
            };
            arguments.insert(prop, value);
        }
        for sw in &parsed.switches {
            match sw.as_str() {
                f if tool.switches.iter().any(|x| x == f) => {
                    arguments.insert(property(f), JsonValue::Bool(true));
                }
                _ => {}
            }
        }
        let arguments = JsonValue::Object(arguments);
        if tool.forbidden_path_argument(&arguments).is_some() {
            return None;
        }
        Some(ToolCall {
            tool: tool.wire_name(),
            arguments,
            command: command.to_string(),
        })
    }

    /// The tool calls named in free text: every backticked `fa …` command,
    /// and a line that is itself an `fa …` command. A bare verb that needs
    /// input (`fa post`) is a name in the text, not a call to make.
    #[must_use]
    pub fn calls_in_text(&self, reg: &Registry, text: &str) -> Vec<ToolCall> {
        let mut out = Vec::new();
        let mut push = |cmd: &str| {
            if !lacks_input(reg, cmd)
                && let Some(call) = self.command_to_call(reg, cmd.trim())
                && !out.iter().any(|c: &ToolCall| c.command == call.command)
            {
                out.push(call);
            }
        };
        let mut rest = text;
        while let Some(start) = rest.find('`') {
            let after = &rest[start + 1..];
            let Some(end) = after.find('`') else { break };
            push(&after[..end]);
            rest = &after[end + 1..];
        }
        for line in text.lines() {
            let line = line.trim();
            if line.starts_with("fa ") {
                // A bare command ends at a comment, a `;` or a `, then …` clause.
                let cmd = line.split(" #").next().unwrap_or(line);
                let cmd = cmd.split("; ").next().unwrap_or(cmd);
                let cmd = cmd.split(", ").next().unwrap_or(cmd);
                push(cmd);
            }
        }
        out
    }

    /// Whether `call` is admissible on the launch-bound MCP surface under
    /// `authority` (fa-na8). Used to filter `suggested_tool_calls` and
    /// `next_actions` so read-only or Agent sessions are never told to invoke
    /// tools that their launch authority will refuse.
    #[must_use]
    pub fn is_call_admissible(
        &self,
        reg: &Registry,
        call: &ToolCall,
        authority: &fa_cli::authority::LaunchAuthority,
    ) -> bool {
        if self.tool_by_wire(&call.tool).is_none() {
            return false;
        }
        let tokens = shell_split(&call.command);
        let Some((first, rest)) = tokens.split_first() else {
            return false;
        };
        if first != "fa" {
            return false;
        }
        let Ok(mut parsed) = args::parse(rest, &reg.value_flags(), &reg.switches()) else {
            return false;
        };
        parsed.positional = reg.expand_alias(&parsed.positional);
        let Some(verb) = parsed.positional.first().cloned() else {
            return false;
        };
        fa_cli::cli::bound_command_admissible(reg, &verb, &parsed, authority).is_ok()
    }

    /// The server's instructions text: the clusters, the rules every call
    /// obeys, and the resources.
    #[must_use]
    pub fn instructions(&self) -> String {
        let mut text = String::from(
            "FrankenAccounting over MCP: each call runs the accounting dispatcher under one trusted launch-bound principal, profile, capability and book. Start with `fa_orient_capabilities`. Tool arguments cannot contain as, grant, yes, keys, book, principal, profile, via or token; even null or false is refused as forbidden_argument. Input content travels inline: file, intent_file, plan_file, plan_out, review_out and certificate_out are refused as forbidden_path before dispatch unless the operator launched the server with an explicit --files <dir> containment root (fa-yha). Use dry_run: true on a period transition to receive its sealed proposal bytes without writing a file or changing the book. The Agent default reads but cannot publish accounting entries to trunk (FA-REF-013); it may rehearse a post, reverse, reserve or resolve with dry_run: true, and that plan commits for no one; or it may plan the same call into its own draft with draft: \"<name>\" (open one with fa_draft_manage, action new), which reaches trunk only when a Human approver promotes the draft on the host. An operator may explicitly launch the bounded Preparer profile. Dangerous commits remain unavailable through MCP until a separate confirmation exchange exists; planning does not authorize a commit. This is launch-time trust unless the operator launched the session with --token, an issued capability the kernel admits only against its journaled issuance. With a fad-held book, --token routes calls through daemon admission; launch-config sessions are refused. Rules: amounts are strings with their unit (\"1500.00 USD\"), never JSON numbers; effective dates are civil YYYY-MM-DD; historical report instant selectors remain available; recorded time is assigned by the journal; corrections are new entries — nothing is edited in place; never invent balancing legs, re-date entries to dodge period law, approve your own proposal, or cite a placeholder. A tool's first content block is the robot envelope's data; the second adds book, coordinate, certificate, warnings, next_actions and authority. Resources retain their data first and return launch authority in a second JSON block. Tool errors carry {type, message, recoverable, fix_hint, suggested_tool_calls, exit, refusal_id, cite, detail, authority}. A different identity or stronger authority requires an operator to launch a separate appropriately bound session.\n\nClusters:\n",
        );
        text.push_str("Use tools/list for full tool schemas and guidance, and resources/list for resource descriptions.\n");
        text.push_str(
            "The operator enables on-demand clusters at launch with the indicated fa-mcp flags.\n",
        );
        for c in &self.clusters {
            let on_demand = if c.on_demand {
                format!(" (on demand: --cluster {})", c.name)
            } else {
                String::new()
            };
            text.push_str(&format!("- {}{on_demand} — {}\n", c.name, c.doc));
        }
        text.push_str("\nExit classes (an error's `type`): ");
        let exits = fa_registry::ExitCodes::embedded()
            .map(|e| e.rows)
            .unwrap_or_default();
        let classes: Vec<String> = exits
            .iter()
            .filter(|r| r.code != 0)
            .map(|r| format!("{} ({})", r.name, r.code))
            .collect();
        text.push_str(&classes.join(" · "));
        text.push_str(".\n\nWorkflow macros:\n");
        for m in MACROS {
            text.push_str(&format!(
                "- {} (`{}`) — {}\n",
                m.wire_name(),
                m.id,
                m.summary
            ));
        }
        text.push_str("\nResources:\n");
        for (uri, _) in RESOURCES {
            text.push_str(&format!("- {uri}\n"));
        }
        text.push_str("\nUnavailable resources (not advertised):\n");
        for (uri, reason) in UNAVAILABLE_RESOURCES {
            text.push_str(&format!("- {uri} — {reason}\n"));
        }
        text
    }
}

impl ToolSpec {
    /// `fa.read` + `trial_balance` → `fa_read_trial_balance`.
    #[must_use]
    pub fn wire_name(&self) -> String {
        format!("{}_{}", self.cluster.replace('.', "_"), self.name)
    }

    /// Whether any covered subcommand has a `[[dangerous]]` row, for tool annotations.
    #[must_use]
    pub fn is_dangerous(&self, reg: &Registry) -> bool {
        if self.subcommands.is_empty() {
            reg.dangerous_for(&self.verb, None).next().is_some()
        } else {
            self.subcommands
                .iter()
                .any(|s| reg.dangerous_for(&self.verb, Some(s)).next().is_some())
        }
    }

    /// The property that carries a flag: `--intent` → `intent`, or
    /// `intent_file` when the flag is the stdin property's `via`.
    #[must_use]
    pub fn flag_property(&self, flag: &str) -> String {
        if self.verb == "migrate"
            && self.selector.as_deref() == Some("action")
            && flag == "--action"
        {
            "import_action".into()
        } else if self.stdin.as_ref().is_some_and(|s| s.via == flag) {
            format!("{}_file", property(flag))
        } else {
            property(flag)
        }
    }

    /// Whether `property` names a host filesystem path: never exposed in the
    /// tool's input schema and refused before any observation.
    #[must_use]
    pub fn is_host_path_property(&self, property: &str) -> bool {
        matches!(
            property,
            "file"
                | "intent_file"
                | "plan_file"
                | "plan_out"
                | "review_out"
                | "certificate_out"
                | "output"
        ) || self
            .stdin
            .as_ref()
            .is_some_and(|stdin| self.via_property(stdin) == property)
    }

    /// Presence of a host-file alternative is refused before detectors,
    /// input normalization or protected observations. Inline content is not
    /// interpreted as a pathname, even when its text happens to look like one.
    #[must_use]
    pub fn forbidden_path_argument(&self, arguments: &JsonValue) -> Option<(String, String)> {
        let object = arguments.as_object()?;
        object.keys().find(|key| self.is_host_path_property(key)).map(|argument| {
            let fix = match argument.as_str() {
                "plan_out" => "omit plan_out; use dry_run: true to receive the complete plan bytes inline".to_string(),
                "review_out" => "omit review_out; use review_only: true to receive the complete review bytes inline".to_string(),
                "certificate_out" => "omit certificate_out; use certify: true and receive the retained certificate oid and bytes inline".to_string(),
                "output" => "omit output; MCP returns the replay result inline and does not write canonical report bytes to a host file".to_string(),
                _ => self.stdin.as_ref().map_or_else(
                    || "supply the content inline; host filesystem paths are unavailable".to_string(),
                    |stdin| format!("omit {argument}; pass the complete content in the inline `{}` property", stdin.property),
                ),
            };
            (argument.clone(), format!("{fix}; this server accepts no caller filesystem paths or --files root (fa-yha)"))
        })
    }

    /// Every property the input schema declares, in schema order.
    #[must_use]
    pub fn property_names(&self, reg: &Registry) -> Vec<String> {
        self.property_names_with_files(reg, false)
    }

    /// Every property the tool accepts, optionally including host-path
    /// properties when the server was launched with `--files <dir>` (fa-yha).
    #[must_use]
    pub fn property_names_with_files(&self, _reg: &Registry, allow_files: bool) -> Vec<String> {
        let mut names = Vec::new();
        if let Some(sel) = &self.selector {
            names.push(sel.clone());
        }
        names.extend(
            self.positionals
                .iter()
                .filter(|p| allow_files || !self.is_host_path_property(&p.name))
                .map(|p| p.name.clone()),
        );
        if let Some(s) = &self.stdin {
            names.push(s.property.clone());
        }
        names.extend(
            self.flags
                .iter()
                .map(|f| self.flag_property(f))
                .filter(|p| allow_files || !self.is_host_path_property(p)),
        );
        names.extend(self.switches.iter().map(|f| property(f)));
        names
    }

    /// The JSON Schema of the tool's arguments, derived from the registry.
    #[must_use]
    pub fn input_schema(&self, mcp: &McpRegistry, reg: &Registry) -> JsonValue {
        self.input_schema_with_files(mcp, reg, false)
    }

    /// The JSON Schema of the tool's arguments, optionally relaxing inline-only
    /// `required` constraints when `--files <dir>` is active so path
    /// alternatives (`file`, `plan_file`, `intent_file`) reach the handler.
    #[must_use]
    pub fn input_schema_with_files(
        &self,
        mcp: &McpRegistry,
        reg: &Registry,
        allow_files: bool,
    ) -> JsonValue {
        let verb = reg.verb(&self.verb);
        let mut props = JsonMap::new();
        let mut required: Vec<String> = Vec::new();
        if let Some(sel) = &self.selector {
            props.insert(
                sel.clone(),
                json!({
                    "type": "string",
                    "enum": self.subcommands,
                    "description": format!("which `fa {}` subcommand to run", self.verb),
                }),
            );
            if self.name != "advance_registers" {
                required.push(sel.clone());
            }
        }
        for p in &self.positionals {
            if self.is_host_path_property(&p.name) {
                continue;
            }
            let doc = format!("the `<{}>` argument of `fa {}`", p.name, self.verb);
            props.insert(
                p.name.clone(),
                json!({ "type": "string", "description": doc }),
            );
            if p.required {
                required.push(p.name.clone());
            }
        }
        if let Some(s) = &self.stdin {
            let (ty, what) = match s.kind {
                StdinKind::Object => ("object", "the document, inline"),
                StdinKind::Text if s.property == "certificate" => (
                    "string",
                    "a retained certificate oid (C: prefixed or bare 64-hex), or the complete canonical bytes in hex",
                ),
                StdinKind::Text if s.property == "plan" && self.verb == "period" => (
                    "string",
                    "the complete canonical period-plan bytes in hex from dry_run; supplying them does not authorize a dangerous commit through MCP",
                ),
                StdinKind::Text if s.property == "plan" => (
                    "string",
                    "the complete canonical plan bytes in hex from a successful dry_run under the same launch authority; dangerous void commits still require an unavailable separate confirmation exchange",
                ),
                StdinKind::Text => ("string", "the text, inline"),
            };
            props.insert(
                s.property.clone(),
                json!({
                    "type": ty,
                    "description": format!("{what}; forwarded on stdin as `{} -`. Host filesystem paths are not accepted.", s.via),
                }),
            );
        }
        let usage = verb.map(|v| v.usage.join(" · ")).unwrap_or_default();
        for f in &self.flags {
            let prop = self.flag_property(f);
            if self.is_host_path_property(&prop) {
                continue;
            }
            let mut schema = JsonMap::new();
            if mcp.is_repeat(f) && mcp.is_integer(f) {
                schema.insert("type".into(), json!(["string", "integer", "array"]));
                schema.insert("items".into(), json!({ "type": ["string", "integer"] }));
            } else if mcp.is_repeat(f) {
                schema.insert("type".into(), json!(["string", "array"]));
                schema.insert("items".into(), json!({ "type": "string" }));
            } else if mcp.is_integer(f) {
                schema.insert("type".into(), json!(["string", "integer"]));
            } else {
                schema.insert("type".into(), json!("string"));
            }
            let doc = format!("`{f}` of `fa {}` ({})", self.verb, flag_hint(f, &usage));
            schema.insert("description".into(), JsonValue::String(doc));
            props.insert(prop, JsonValue::Object(schema));
        }
        for f in &self.switches {
            props.insert(
                property(f),
                json!({ "type": "boolean", "description": format!("`{f}` of `fa {}`", self.verb) }),
            );
        }
        for r in &self.required {
            if let Some(stdin) = self.stdin.as_ref().filter(|s| &s.via == r) {
                if !allow_files && !required.contains(&stdin.property) {
                    required.push(stdin.property.clone());
                }
                continue;
            }
            let prop = if r.starts_with("--") {
                property(r)
            } else {
                r.clone()
            };
            if !required.contains(&prop) {
                required.push(prop);
            }
        }
        // No `additionalProperties: false` (fa-23r): the fastmcp router
        // validates every call against this schema before the handler runs
        // (fastmcp-server 0.12.0 router.rs:5575, strict or not), so a closed
        // schema answers an undeclared key with a bare JSON-RPC -32602 and
        // the server's structured refusals never reach the host.
        // `ToolSpec::invocation` is the one refusal point for undeclared keys:
        // `forbidden_argument` for FORBIDDEN_ARGUMENTS, the `arguments` usage
        // error otherwise, with a spelling hint or the tool's declared
        // properties.
        let mut schema = json!({
            "type": "object",
            "properties": props,
            "required": required,
        });
        if self.verb == "bank" {
            for key in ["expect_manifest", "previous_import"] {
                if let Some(field) = schema["properties"].get_mut(key) {
                    field["pattern"] = json!("^(D:)?[0-9a-fA-F]{64}$");
                }
            }
        }
        if self.wire_name() == "fa_bank_import" {
            schema["oneOf"] = json!([{"required": ["account"]}, {"required": ["instrument"]}]);
            schema["allOf"] = json!([{
                "if": {"required":["draft"]},
                "then": {"required":["instrument"],
                    "properties":{"draft":{"pattern":"\\S"},"bank_format":{"const":"camt053"}},
                    "not":{"anyOf":[{"required":["previous_import"]},{"required":["layout"]}]}}
            }]);
        } else if self.wire_name() == "fa_bank_match" {
            schema["allOf"] = json!([{
                "if": {"required":["import"],"properties":{"import":{"pattern":"^draft:"}}},
                "then": {"required":["draft","instrument"],
                    "properties":{"import":{"pattern":"^draft:[0-9a-fA-F]{64}$"},
                        "draft":{"pattern":"\\S"},"instrument":{"pattern":"\\S"}}}
            }]);
            schema["oneOf"] = json!([
                {"required": ["draft"],
                 "properties":{"draft":{"pattern":"\\S"},"instrument":{"pattern":"\\S"}},
                 "not": {"anyOf":[{"required":["import"]},{"required":["text"]},{"required":["bank_format"]},
                    {"required":["layout"]},{"required":["expect_manifest"]},{"required":["previous_import"]}]}},
                {"required": ["import"], "not": {"anyOf": [{"required":["text"]}, {"required":["bank_format"]}, {"required":["layout"]},
                    {"required":["expect_manifest"]}, {"required":["previous_import"]}, {"required":["instrument"], "not":{"required":["draft"]}}]}},
                {"required": ["text", "bank_format", "draft", "instrument"],
                 "not": {"anyOf": [{"required":["import"]}, {"required":["as_known_at"]}, {"required":["expect_manifest"]}]}},
                {"required": ["text", "bank_format", "draft", "instrument", "as_known_at", "expect_manifest"],
                 "not": {"required":["import"]}}
            ]);
        }
        if self.wire_name() == "fa_close_consolidate" {
            schema["oneOf"] = json!([{"required": ["period"]}, {"required": ["for"]}]);
        }
        if self.verb == "bank" && self.flags.iter().any(|flag| flag == "--layout") {
            schema["if"] = json!({"required":["layout"]});
            schema["then"] =
                json!({"required":["bank_format"], "properties":{"bank_format":{"const":"csv"}}});
        }
        schema
    }

    /// The `[[dangerous]]` rows the covered subcommands carry.
    pub fn dangerous_rows<'a>(
        &'a self,
        reg: &'a Registry,
    ) -> impl Iterator<Item = &'a fa_cli::verbs::Dangerous> + 'a {
        reg.dangerous.iter().filter(move |d| {
            d.verb == self.verb
                && match &d.subcommand {
                    None => self.subcommands.is_empty(),
                    Some(s) => self.subcommands.contains(s),
                }
        })
    }

    /// The events the covered verb emits (the robot schemas of `data`).
    #[must_use]
    pub fn events<'a>(&self, reg: &'a Registry) -> Vec<&'a str> {
        reg.verb(&self.verb)
            .map(|v| v.events.iter().map(String::as_str).collect())
            .unwrap_or_default()
    }

    /// Launch-authority admission summary for this tool under `authority` (fa-na8).
    #[must_use]
    pub fn launch_admission_note(
        &self,
        reg: &Registry,
        authority: &fa_cli::authority::LaunchAuthority,
    ) -> String {
        let profile = authority.profile().name();
        let held: Vec<&str> = authority
            .capability()
            .ops()
            .iter()
            .map(|op| op.name())
            .collect();
        let units: Vec<Option<&str>> = if self.subcommands.is_empty() {
            vec![None]
        } else {
            self.subcommands.iter().map(|s| Some(s.as_str())).collect()
        };
        let mut admitted = Vec::new();
        let mut refused = Vec::new();
        for sub in units {
            let mut argv = vec![self.verb.clone()];
            if let Some(sub) = sub {
                argv.push(sub.to_string());
            }
            if let Ok(args) = args::parse(&argv, &reg.value_flags(), &reg.switches()) {
                match fa_cli::cli::bound_command_admissible(reg, &self.verb, &args, authority) {
                    Ok(ops) => {
                        let req = if ops.is_empty() {
                            "none".to_string()
                        } else {
                            ops.iter()
                                .map(|op| op.name())
                                .collect::<Vec<_>>()
                                .join(", ")
                        };
                        let label = sub.unwrap_or(self.verb.as_str());
                        admitted.push(format!("{label} (ops: {req})"));
                    }
                    Err(reason) => {
                        let transition = self.verb == "period"
                            && matches!(
                                sub,
                                Some("open" | "soft-close" | "close" | "lock" | "reopen")
                            );
                        // An Agent may rehearse a trunk post (plan §15.3).
                        let rehearsal = matches!(
                            self.verb.as_str(),
                            "post" | "reverse" | "reserve" | "resolve"
                        );
                        if transition || rehearsal {
                            let mut dry = argv.clone();
                            dry.push("--dry-run".into());
                            if let Ok(dry_args) =
                                args::parse(&dry, &reg.value_flags(), &reg.switches())
                                && let Ok(ops) = fa_cli::cli::bound_command_admissible(
                                    reg, &self.verb, &dry_args, authority,
                                )
                            {
                                let req = if transition {
                                    "read".to_string()
                                } else {
                                    ops.iter()
                                        .map(|op| op.name())
                                        .collect::<Vec<_>>()
                                        .join(", ")
                                };
                                // ... or plan it into its draft (plan §15.2).
                                admitted.push(format!(
                                    "{} with dry_run=true{} (ops: {req}; live commit refused: {reason})",
                                    sub.unwrap_or(if transition {
                                        "transition"
                                    } else {
                                        self.verb.as_str()
                                    }),
                                    if transition {
                                        ""
                                    } else {
                                        " or draft=<name> (a Human approver promotes the draft)"
                                    }
                                ));
                                continue;
                            }
                        }
                        refused.push(reason);
                    }
                }
            }
        }
        let status = match (admitted.is_empty(), refused.is_empty()) {
            (false, true) => format!("admitted for {}", admitted.join("; ")),
            (false, false) => format!(
                "partially admitted ({}) — refused modes: {}",
                admitted.join("; "),
                refused.join("; ")
            ),
            (true, _) => format!("not admitted in this session ({})", refused.join("; ")),
        };
        format!(
            "\nLaunch admission (profile `{profile}`, ops [{}]): {status}.",
            held.join(", ")
        )
    }

    /// The tool's documentation in the Do / Don't / Discovery / Examples /
    /// Common-mistakes form, generated from the registry rows.
    #[must_use]
    pub fn description(&self, mcp: &McpRegistry, reg: &Registry) -> String {
        let Some(verb) = reg.verb(&self.verb) else {
            return String::new();
        };
        let mut d = String::new();
        if self.subcommands.is_empty() || self.subcommands.len() == verb.subcommands.len() {
            d.push_str(&verb.summary);
        } else {
            d.push_str(&format!(
                "`fa {} {}`: {}",
                self.verb,
                self.subcommands.join("|"),
                verb.summary
            ));
        }
        d.push_str("\n\nDo:\n");
        d.push_str(&format!(
            "- Call `{}` with the properties its input schema names: {}. Input content travels inline; caller filesystem paths are refused.\n",
            self.wire_name(),
            self.property_names(reg).join(", "),
        ));
        d.push_str("- Use only the identity, capability, book and keys fixed at server launch; a call cannot select or expand them.\n");
        d.push_str("Don't:\n");
        for row in self.dangerous_rows(reg) {
            let when = match &row.condition {
                fa_cli::verbs::Condition::Always => String::new(),
                c => format!(" when {}", condition_phrase(c)),
            };
            let op = match &row.subcommand {
                Some(s) => format!("`{s}`"),
                None => "this".to_string(),
            };
            d.push_str(&format!(
                "- Don't commit {op}{when} through MCP: dangerous confirmation is unavailable (FA-REF-007). A plan is not confirmation and cannot bypass this boundary. The safe alternative: {}\n",
                row.safe
            ));
        }
        for line in &self.dont {
            d.push_str(&format!("- {line}\n"));
        }
        if verb.writes && self.dont.is_empty() && self.dangerous_rows(reg).next().is_none() {
            d.push_str("- Don't retry a refusal unchanged: do the fix it names.\n");
        }
        d.push_str("Discovery:\n");
        let mut any = false;
        for ev in &verb.events {
            for n in reg.next_actions_for(ev) {
                let call = mcp.command_to_call(reg, &n.command);
                let target = call.map_or_else(
                    || format!("`{}`", n.command),
                    |c| format!("`{}` ({})", c.tool, n.command),
                );
                d.push_str(&format!("- after `{ev}`: {target} — {}\n", n.why));
                any = true;
            }
        }
        if !any {
            d.push_str("- `fa_orient_capabilities` lists every verb, exit code and dangerous operation; `fa_orient_robot_docs` (topic `schema`, name an event) prints the fields of `data`.\n");
        }
        let resources: Vec<&str> = RESOURCES.iter().map(|(u, _)| *u).collect();
        d.push_str(&format!("- resources: {}\n", resources.join(", ")));
        d.push_str("Examples:\n");
        let mut examples = Vec::new();
        if let Some(call) = mcp.command_to_call(reg, &verb.example)
            && call.tool == self.wire_name()
        {
            examples.push(call);
        }
        for u in self.usage_lines(verb) {
            if examples.len() >= 2 {
                break;
            }
            let cmd = format!("fa {}", strip_usage_decoration(&u));
            if let Some(call) = mcp.command_to_call(reg, &cmd)
                && call.tool == self.wire_name()
                && !examples.iter().any(|e| e.arguments == call.arguments)
            {
                examples.push(call);
            }
        }
        for e in &examples {
            d.push_str(&format!("- {} {}   ← {}\n", e.tool, e.arguments, e.command));
        }
        if examples.is_empty() {
            d.push_str(&format!(
                "- `{}`: supply the required fields from its input schema.\n",
                self.wire_name()
            ));
        }
        d.push_str("Common mistakes:\n");
        for m in &self.mistakes {
            d.push_str(&format!("- {m}\n"));
        }
        d.push_str("- Amounts as JSON numbers (write \"1500.00 USD\"); instants where a civil date is required (write YYYY-MM-DD); placeholders such as \"<document oid>\" or TODO — all refused before dispatch.\n");
        d.push_str(&format!(
            "- An argument the input schema does not declare: the server refuses it before dispatch — {} with `forbidden_argument` (fixed when the server starts), any other with a spelling hint or the tool's declared properties.\n",
            FORBIDDEN_ARGUMENTS
                .iter()
                .map(|a| format!("`{a}`"))
                .collect::<Vec<_>>()
                .join(", ")
        ));
        let exits = fa_registry::ExitCodes::embedded()
            .map(|e| e.rows)
            .unwrap_or_default();
        let codes: Vec<String> = verb
            .exits
            .iter()
            .map(|c| {
                let name = exits
                    .iter()
                    .find(|r| r.code == *c)
                    .map_or("?", |r| r.name.as_str());
                format!("{c} {name}")
            })
            .collect();
        d.push_str(&format!("Exits: {}.\n", codes.join(" · ")));
        d.push_str(&format!(
            "Returns: `data` of event {} (fields: `fa_orient_robot_docs` topic schema).",
            verb.events
                .iter()
                .map(|e| format!("`{e}`"))
                .collect::<Vec<_>>()
                .join(" or ")
        ));
        d
    }

    /// The verb's usage lines this tool covers.
    fn usage_lines(&self, verb: &Verb) -> Vec<String> {
        verb.usage
            .iter()
            .filter(|u| {
                if self.subcommands.is_empty() || !u.starts_with(&verb.name) {
                    // Prose lines ("Stock balances include …") belong to every tool of the verb.
                    return true;
                }
                // `period lock|reopen <code> …`: the word after the verb names the subcommands.
                let after = u[verb.name.len()..].trim_start();
                let head = after.split(' ').next().unwrap_or("");
                head.split('|')
                    .any(|w| self.subcommands.iter().any(|s| s == w))
            })
            .cloned()
            .collect()
    }

    /// Map a call's arguments to the argv and stdin the front door runs.
    pub fn invocation(
        &self,
        mcp: &McpRegistry,
        reg: &Registry,
        arguments: &JsonValue,
    ) -> Result<Invocation, ArgError> {
        self.invocation_with_files(mcp, reg, arguments, false)
    }

    /// Map a call's arguments to the argv and stdin the front door runs,
    /// optionally admitting confined `--files` path properties when
    /// `allow_files` is `true` (fa-yha).
    pub fn invocation_with_files(
        &self,
        mcp: &McpRegistry,
        reg: &Registry,
        arguments: &JsonValue,
        allow_files: bool,
    ) -> Result<Invocation, ArgError> {
        let wire = self.wire_name();
        if let Some(argument) = forbidden_argument(arguments) {
            return Err(ArgError {
                message: format!("{wire}: forbidden argument `{argument}`"),
                fix: "omit it; authority and book selection are fixed by the trusted server launch"
                    .into(),
            });
        }
        if !allow_files && let Some((argument, fix)) = self.forbidden_path_argument(arguments) {
            return Err(ArgError {
                message: format!("{wire}: host filesystem argument `{argument}` is forbidden"),
                fix,
            });
        }
        let empty = JsonMap::new();
        let obj = match arguments {
            JsonValue::Null => &empty,
            JsonValue::Object(o) => o,
            other => {
                return Err(ArgError {
                    message: format!(
                        "{wire}: arguments must be a JSON object, not {}",
                        kind_of(other)
                    ),
                    fix: format!("{wire} {{ … }} with the properties its input schema names"),
                });
            }
        };
        let known = self.property_names_with_files(reg, allow_files);
        for (key, value) in obj {
            if !known.iter().any(|k| k == key) {
                let candidates: Vec<&str> = known.iter().map(String::as_str).collect();
                let fix = match args::nearest(key, &candidates) {
                    Some(n) => format!("did you mean `{n}`?"),
                    None => format!("the properties of {wire}: {}", known.join(", ")),
                };
                return Err(ArgError {
                    message: format!("{wire}: unknown argument `{key}`"),
                    fix,
                });
            }
            // The generic argv builder omits nulls. Dropping a bank selector
            // could silently change the draft, prefix or matching window.
            if matches!(wire.as_str(), "fa_bank_match" | "fa_bank_import") && value.is_null() {
                return Err(ArgError {
                    message: format!("{wire}: bank argument `{key}` cannot be null"),
                    fix: format!("supply a value for `{key}` or omit it if optional"),
                });
            }
        }
        let str_of = |name: &str| -> Result<Option<String>, ArgError> {
            match obj.get(name) {
                None | Some(JsonValue::Null) => Ok(None),
                Some(JsonValue::String(s)) => Ok(Some(s.clone())),
                Some(JsonValue::Number(n))
                    if (n.is_i64() || n.is_u64())
                        && mcp.integer_flags.iter().any(|f| property(f) == name) =>
                {
                    Ok(Some(n.to_string()))
                }
                Some(other) => Err(ArgError {
                    message: format!("{wire}: `{name}` must be a string, not {}", kind_of(other)),
                    fix: format!("`{name}`: \"…\""),
                }),
            }
        };
        let supplied = |name: &str| {
            obj.get(name).is_some_and(|value| match value {
                JsonValue::Null => false,
                JsonValue::Array(items) => !items.is_empty(),
                _ => true,
            })
        };
        // An omitted intent selects whole-draft validation. Never turn
        // malformed append input into a successful preview by dropping it.
        if wire == "fa_draft_manage" && str_of("action")?.as_deref() == Some("plan") {
            let append = supplied("intent") || supplied("intent_file");
            for key in [
                "intent",
                "intent_file",
                "evidence",
                "event",
                "description",
                "reason",
            ] {
                if obj.contains_key(key) && (!append || !supplied(key)) {
                    return Err(ArgError {
                        message: format!("{wire}: invalid draft plan argument `{key}`"),
                        fix: "pass just action and name to validate, or supply a complete intent to append".into(),
                    });
                }
            }
        }
        if wire == "fa_bank_import"
            && !matches!((str_of("account")?, str_of("instrument")?),
                (Some(code), None) | (None, Some(code)) if !code.trim().is_empty())
        {
            return Err(ArgError {
                message: "fa_bank_import requires exactly one ledger destination".into(),
                fix: "pass either account or a registered BankAccount instrument code".into(),
            });
        }
        if wire == "fa_bank_import"
            && obj.contains_key("draft")
            && (!str_of("draft")?.is_some_and(|s| !s.trim().is_empty())
                || !obj.contains_key("instrument")
                || str_of("bank_format")?.as_deref() != Some("camt053")
                || obj.contains_key("previous_import")
                || obj.contains_key("layout"))
        {
            return Err(ArgError {
                message: "draft bank intake requires an unlinked CAMT.053 statement".into(),
                fix: "pass text, bank_format camt053, instrument and a draft you own".into(),
            });
        }
        if self.verb == "bank" {
            for (key, source) in [
                ("expect_manifest", "review"),
                ("previous_import", "prior import"),
            ] {
                if obj.contains_key(key)
                    && !str_of(key)?.is_some_and(|oid| {
                        let hex = oid.strip_prefix("D:").unwrap_or(&oid);
                        hex.len() == 64 && hex.bytes().all(|b| b.is_ascii_hexdigit())
                    })
                {
                    return Err(ArgError {
                        message: format!("{wire} requires a valid {key} when supplied"),
                        fix: format!("copy the 64 hex digits of manifest_oid from the {source}"),
                    });
                }
            }
        }
        if self.verb == "bank"
            && obj.contains_key("layout")
            && (str_of("bank_format")?.as_deref() != Some("csv") || !supplied("layout"))
        {
            return Err(ArgError {
                message: format!("{wire}: layout requires a supplied CSV statement"),
                fix: "pass bank_format csv and the complete layout as an inline JSON string".into(),
            });
        }
        if wire == "fa_bank_match" {
            let nonempty = |key: &str| {
                obj.get(key)
                    .and_then(JsonValue::as_str)
                    .is_some_and(|s| !s.trim().is_empty())
            };
            if let Some(oid) = obj
                .get("import")
                .and_then(JsonValue::as_str)
                .and_then(|s| s.strip_prefix("draft:"))
                && (!nonempty("draft")
                    || !nonempty("instrument")
                    || oid.len() != 64
                    || !oid.bytes().all(|b| b.is_ascii_hexdigit()))
            {
                return Err(ArgError {
                    message: "incomplete draft statement selector".into(),
                    fix: "pass the original draft, instrument and draft:<manifest_oid> under full source authority".into(),
                });
            }
            let sealed = !obj.contains_key("import") && nonempty("draft");
            let retained = (nonempty("import") || sealed)
                && !obj.contains_key("text")
                && !obj.contains_key("bank_format")
                && !obj.contains_key("layout")
                && !obj.contains_key("expect_manifest")
                && !obj.contains_key("previous_import")
                && (!obj.contains_key("draft") || nonempty("draft"))
                && (!obj.contains_key("instrument")
                    || (nonempty("instrument") && nonempty("draft")));
            let preview = !obj.contains_key("import")
                && obj.contains_key("as_known_at") == obj.contains_key("expect_manifest")
                && ["text", "bank_format", "instrument", "draft"]
                    .into_iter()
                    .all(nonempty);
            if (!retained && !preview)
                || (obj.contains_key("as_known_at") && !nonempty("as_known_at"))
            {
                return Err(ArgError {
                    message: "fa_bank_match requires one sealed, retained or supplied source".into(),
                    fix: "pass draft for a unique sealed statement, import for retained evidence, or text, bank_format, instrument and draft for a preview. Only supplied input accepts previous_import. To repeat a preview add both as_known_at and expect_manifest".into(),
                });
            }
        }
        let mut argv = vec![self.verb.clone()];
        let mut stdin: Option<Vec<u8>> = None;
        if let Some(sel) = &self.selector {
            let subs = &self.subcommands;
            let choice = match str_of(sel)? {
                Some(choice) => choice,
                None if self.name == "advance_registers" => subs[0].clone(),
                None => {
                    return Err(ArgError {
                        message: format!("{wire}: `{sel}` is required"),
                        fix: format!("`{sel}`: one of {}", subs.join("|")),
                    });
                }
            };
            if !subs.contains(&choice) {
                let candidates: Vec<&str> = subs.iter().map(String::as_str).collect();
                return Err(ArgError {
                    message: format!(
                        "{wire}: `{sel}` `{choice}` is not one of {}",
                        subs.join("|")
                    ),
                    fix: args::nearest(&choice, &candidates).map_or_else(
                        || format!("`{sel}`: one of {}", subs.join("|")),
                        |n| format!("did you mean `{n}`?"),
                    ),
                });
            }
            argv.push(choice);
        } else if let [one] = self.subcommands.as_slice() {
            // Validated: a selector exactly when several subcommands are covered.
            argv.push(one.clone());
        }
        // The stdin property, when given, is forwarded as `-` for its via.
        let forwarded = match &self.stdin {
            Some(s) => match obj.get(&s.property) {
                None | Some(JsonValue::Null) => None,
                Some(v) => {
                    let bytes = match (s.kind, v) {
                        (StdinKind::Object, JsonValue::Object(_)) => v.to_string().into_bytes(),
                        (StdinKind::Text, JsonValue::String(t)) => t.clone().into_bytes(),
                        (StdinKind::Object, other) => {
                            return Err(ArgError {
                                message: format!(
                                    "{wire}: `{}` must be a JSON object, not {}",
                                    s.property,
                                    kind_of(other)
                                ),
                                fix: format!(
                                    "`{}`: {{ … }} (the document itself, inline)",
                                    s.property,
                                ),
                            });
                        }
                        (StdinKind::Text, other) => {
                            return Err(ArgError {
                                message: format!(
                                    "{wire}: `{}` must be a string, not {}",
                                    s.property,
                                    kind_of(other)
                                ),
                                fix: format!("`{}`: \"…\" (the text itself, inline)", s.property,),
                            });
                        }
                    };
                    stdin = Some(bytes);
                    Some(s)
                }
            },
            None => None,
        };
        for p in &self.positionals {
            let via_here = forwarded.is_some_and(|s| s.via == p.name);
            let value = str_of(&p.name)?;
            match (via_here, value) {
                (true, Some(_)) => {
                    let s = forwarded.map_or("", |s| s.property.as_str());
                    return Err(ArgError {
                        message: format!("{wire}: both `{s}` and `{}` were given", p.name),
                        fix: format!("exactly one of `{s}` (inline) and `{}` (a path)", p.name),
                    });
                }
                (true, None) => argv.push("-".into()),
                (false, Some(v)) if v.starts_with("--") => {
                    return Err(ArgError {
                        message: format!(
                            "{wire}: `{}` cannot be an option-shaped positional",
                            p.name
                        ),
                        fix: "supply the literal identifier; host file paths are not accepted"
                            .into(),
                    });
                }
                (false, Some(v)) => argv.push(v),
                (false, None) if p.required => {
                    return Err(ArgError {
                        message: format!("{wire}: `{}` is required", p.name),
                        fix: format!(
                            "`{}`: \"…\" (the `<{}>` of `fa {}`)",
                            p.name, p.name, self.verb
                        ),
                    });
                }
                (false, None) => {
                    if self
                        .positionals
                        .iter()
                        .skip_while(|q| q.name != p.name)
                        .skip(1)
                        .any(|q| supplied(&q.name))
                    {
                        return Err(ArgError {
                            message: format!(
                                "{wire}: `{}` is needed before the arguments after it",
                                p.name
                            ),
                            fix: format!("`{}`: \"…\"", p.name),
                        });
                    }
                }
            }
        }
        for f in &self.flags {
            let prop = self.flag_property(f);
            let via_here = forwarded.is_some_and(|s| &s.via == f);
            match obj.get(&prop) {
                Some(JsonValue::Null) if matches!(f.as_str(), "--timeout-ns" | "--reverse-on") => {
                    return Err(ArgError {
                        message: format!("{wire}: timing argument {prop} cannot be null"),
                        fix: format!(
                            "supply an explicit {prop} value, or omit it to request no timing"
                        ),
                    });
                }
                None | Some(JsonValue::Null) => {
                    if via_here {
                        argv.push(f.clone());
                        argv.push("-".into());
                    }
                }
                Some(_) if via_here => {
                    let s = forwarded.map_or("", |s| s.property.as_str());
                    return Err(ArgError {
                        message: format!("{wire}: both `{s}` and `{prop}` were given"),
                        fix: format!("exactly one of `{s}` (inline) and `{prop}` (a path)"),
                    });
                }
                Some(JsonValue::Array(items)) if mcp.is_repeat(f) => {
                    for item in items {
                        match item {
                            JsonValue::String(v) => push_value_flag(&mut argv, f, v),
                            JsonValue::Number(n)
                                if mcp.is_integer(f) && (n.is_i64() || n.is_u64()) =>
                            {
                                argv.push(f.clone());
                                argv.push(n.to_string());
                            }
                            _ => {
                                let want = if mcp.is_integer(f) {
                                    "a string or integer"
                                } else {
                                    "a string"
                                };
                                return Err(ArgError {
                                    message: format!(
                                        "{wire}: `{prop}` holds a {} where {want} is required",
                                        kind_of(item)
                                    ),
                                    fix: format!("`{prop}`: [\"…\", …]"),
                                });
                            }
                        }
                    }
                }
                Some(JsonValue::Array(_)) => {
                    return Err(ArgError {
                        message: format!("{wire}: `{prop}` takes one value"),
                        fix: format!("`{prop}`: \"…\""),
                    });
                }
                Some(JsonValue::Number(n)) if mcp.is_integer(f) && (n.is_i64() || n.is_u64()) => {
                    argv.push(f.clone());
                    argv.push(n.to_string());
                }
                Some(JsonValue::String(v)) => {
                    if self.verb == "bank" && f == "--layout" && !v.trim_start().starts_with('{') {
                        return Err(ArgError {
                            message: format!("{wire}: layout must contain an inline JSON object"),
                            fix: "supply the complete declared CSV layout as a JSON string; host layout paths and stdin aliases are not accepted".into(),
                        });
                    }
                    push_value_flag(&mut argv, f, v);
                }
                Some(other) => {
                    return Err(ArgError {
                        message: format!(
                            "{wire}: `{prop}` must be a string, not {}",
                            kind_of(other)
                        ),
                        fix: format!("`{prop}`: \"…\""),
                    });
                }
            }
        }
        for f in &self.switches {
            let prop = property(f);
            match obj.get(&prop) {
                None | Some(JsonValue::Null) | Some(JsonValue::Bool(false)) => {}
                Some(JsonValue::Bool(true)) => argv.push(f.clone()),
                Some(other) => {
                    return Err(ArgError {
                        message: format!(
                            "{wire}: `{prop}` must be a boolean, not {}",
                            kind_of(other)
                        ),
                        fix: format!("`{prop}`: true"),
                    });
                }
            }
        }
        // What the host must supply.
        for r in &self.required {
            if let Some(spec) = self
                .stdin
                .as_ref()
                .filter(|spec| &spec.via == r || &spec.property == r)
            {
                let via_prop = self.via_property(spec);
                let has_path = allow_files && obj.get(&via_prop).is_some_and(|v| !v.is_null());
                if stdin.is_none() && !has_path {
                    let fix = if allow_files {
                        format!(
                            "pass the complete content in `{}`, or a relative path inside the launch --files root in `{via_prop}`",
                            spec.property
                        )
                    } else {
                        format!(
                            "pass the complete content in `{}`; host filesystem paths are not accepted",
                            spec.property
                        )
                    };
                    return Err(ArgError {
                        message: format!("{wire}: inline `{}` is required", spec.property),
                        fix,
                    });
                }
                continue;
            }
            let present = if r.starts_with("--") {
                let via = self.stdin.as_ref().filter(|s| &s.via == r);
                supplied(&self.flag_property(r)) || via.is_some_and(|s| supplied(&s.property))
            } else {
                supplied(r)
                    || self
                        .stdin
                        .as_ref()
                        .is_some_and(|s| &s.via == r && supplied(&s.property))
            };
            if !present {
                let spelled = if r.starts_with("--") {
                    self.flag_property(r)
                } else {
                    r.clone()
                };
                let alt = self
                    .stdin
                    .as_ref()
                    .filter(|s| &s.via == r)
                    .map(|s| format!(" (or `{}` inline)", s.property))
                    .unwrap_or_default();
                return Err(ArgError {
                    message: format!("{wire}: `{spelled}` is required{alt}"),
                    fix: format!("`{spelled}`: …{alt}"),
                });
            }
        }
        // A group report names one month or one range (fa-zynl).
        if wire == "fa_close_consolidate" && !supplied("period") && !supplied("for") {
            return Err(ArgError {
                message: format!(
                    "{wire}: `period` (one month) or `for` (a fiscal year, quarter or range) is required"
                ),
                fix: "`period`: \"FY2026-P03\", or `for`: \"FY2026\" with `compare`: \"FY2025\""
                    .into(),
            });
        }
        if let Some(s) = &self.stdin
            && self.required.iter().any(|r| r == &s.property)
            && stdin.is_none()
            && !obj.contains_key(&self.via_property(s))
        {
            return Err(ArgError {
                message: format!(
                    "{wire}: `{}` (inline) or `{}` (a path) is required",
                    s.property,
                    self.via_property(s)
                ),
                fix: format!("`{}`: {{ … }}", s.property),
            });
        }
        argv.push("--json".into());
        Ok(Invocation { argv, stdin })
    }

    /// The path-form property beside a stdin property (`intent_file`, `file`).
    #[must_use]
    pub fn via_property(&self, s: &StdinSpec) -> String {
        if s.via.starts_with("--") {
            self.flag_property(&s.via)
        } else {
            s.via.clone()
        }
    }
}

fn kind_of(v: &JsonValue) -> &'static str {
    match v {
        JsonValue::Null => "null",
        JsonValue::Bool(_) => "a boolean",
        JsonValue::Number(_) => "a number",
        JsonValue::String(_) => "a string",
        JsonValue::Array(_) => "an array",
        JsonValue::Object(_) => "an object",
    }
}

fn condition_phrase(c: &fa_cli::verbs::Condition) -> String {
    match c {
        fa_cli::verbs::Condition::Always => "always".into(),
        fa_cli::verbs::Condition::Grant(op) => format!("the launch capability includes `{op}`"),
        fa_cli::verbs::Condition::Voids => "the intent's `disposition` is `voids`".into(),
        fa_cli::verbs::Condition::ExistingCells => {
            "the period already has materialized register cells".into()
        }
    }
}

/// `--as-known-at` → `--as-known-at HEAD`: the flag's fragment of the usage text.
fn flag_hint(flag: &str, usage: &str) -> String {
    let Some(at) = usage.find(flag) else {
        return "see usage".into();
    };
    let tail = &usage[at..];
    let end = tail.find([')', ']', '|']).unwrap_or(tail.len());
    let frag = tail[..end].trim();
    frag.split(" --").next().unwrap_or(frag).trim().to_string()
}

/// `tb ((--period <code>)... | --fiscal-year N) [--activity]` → a runnable-ish
/// line: the first alternative of each group, the brackets dropped.
fn strip_usage_decoration(u: &str) -> String {
    let mut out = String::new();
    let mut chars = u.chars().peekable();
    while let Some(c) = chars.next() {
        match c {
            '(' | ')' | '[' | ']' => {}
            '|' => {
                // Skip the alternative up to the group's close.
                while let Some(&n) = chars.peek() {
                    if n == ')' || n == ']' {
                        break;
                    }
                    chars.next();
                }
            }
            '.' if chars.peek() == Some(&'.') => {
                chars.next();
                chars.next();
            }
            c => out.push(c),
        }
    }
    out.split_whitespace().collect::<Vec<_>>().join(" ")
}

/// Whether one of the commands a tool covers takes `flag`. A command refuses
/// a flag its subcommand does not take, so a property that none of them takes
/// could never be used.
fn covered_takes(verb: &Verb, subcommands: &[String], flag: &str) -> bool {
    subcommands.is_empty() || subcommands.iter().any(|sub| verb.takes(Some(sub), flag))
}

/// Whether `command` names an `fa` verb and gives nothing of what it needs.
fn lacks_input(reg: &Registry, command: &str) -> bool {
    let tokens = shell_split(command);
    let Some((_, rest)) = tokens.split_first() else {
        return false;
    };
    args::parse(rest, &reg.value_flags(), &reg.switches()).is_ok_and(|parsed| {
        reg.lacks_input(
            &reg.expand_alias(&parsed.positional),
            parsed.flags.keys().chain(&parsed.switches),
        )
    })
}

/// Split a command line the way a shell would for double and single quotes
/// and backslashes; good enough for the registry's own examples and fixes.
#[must_use]
pub fn shell_split(line: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut cur = String::new();
    let mut in_word = false;
    let mut quote: Option<char> = None;
    let mut chars = line.chars();
    while let Some(c) = chars.next() {
        match (quote, c) {
            (Some(q), c) if c == q => quote = None,
            (Some('"'), '\\') => {
                if let Some(n) = chars.next() {
                    cur.push(n);
                }
            }
            (Some(_), c) => cur.push(c),
            (None, '"' | '\'') => {
                quote = Some(c);
                in_word = true;
            }
            (None, '\\') => {
                if let Some(n) = chars.next() {
                    cur.push(n);
                    in_word = true;
                }
            }
            (None, c) if c.is_whitespace() => {
                if in_word {
                    out.push(std::mem::take(&mut cur));
                    in_word = false;
                }
            }
            (None, c) => {
                cur.push(c);
                in_word = true;
            }
        }
    }
    if in_word {
        out.push(cur);
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn embedded() -> (McpRegistry, &'static Registry) {
        let reg = fa_cli::verbs::registry().expect("verbs.toml");
        (McpRegistry::embedded().expect("[mcp]"), reg)
    }

    #[test]
    fn command_discovery_matches_every_registered_mcp_route() {
        let (mcp, reg) = embedded();
        let help = mcp.tool_by_wire("fa_orient_help").unwrap();
        let inv = help
            .invocation(&mcp, reg, &json!({"verb":"explain","subcommand":"entry"}))
            .unwrap();
        assert_eq!(inv.argv, ["help", "explain", "entry", "--json"]);
        assert!(
            help.invocation(&mcp, reg, &json!({"subcommand":"entry"}))
                .is_err()
        );
        let caps = mcp.tool_by_wire("fa_orient_capabilities").unwrap();
        let inv = caps
            .invocation(&mcp, reg, &json!({"summary":true}))
            .unwrap();
        assert!(inv.argv.iter().any(|a| a == "--summary"));
        assert_eq!(reg.tool_routes.len(), mcp.tools.len());
        for tool in &mcp.tools {
            let wire = tool.wire_name();
            let route = reg
                .tool_routes
                .iter()
                .find(|r| r.wire == wire)
                .expect("CLI route");
            assert_eq!(route.cluster, tool.cluster);
            assert_eq!(
                route.on_demand,
                mcp.cluster(&tool.cluster).unwrap().on_demand
            );
            assert_eq!(route.verb, tool.verb);
            assert_eq!(route.subcommands, tool.subcommands);
            assert_eq!(route.selector, tool.selector);
        }
    }

    #[test]
    fn the_embedded_mcp_section_is_valid_and_maps_every_verb() {
        let (mcp, reg) = embedded();
        assert_eq!(mcp.server, "fa-mcp");
        assert_eq!(mcp.max_tools_per_cluster, 7);
        for c in &mcp.clusters {
            assert!(mcp.tools_of(&c.name).count() <= 7, "{}", c.name);
        }
        let is_excluded = |verb: &str, sub: Option<&str>| {
            mcp.excluded
                .iter()
                .any(|e| e.verb == verb && e.subcommand.as_deref() == sub)
        };
        for v in &reg.verbs {
            if v.subcommands.is_empty() {
                assert!(
                    mcp.tool_for(&v.name, None).is_some() || is_excluded(&v.name, None),
                    "{}",
                    v.name
                );
            } else {
                for s in &v.subcommands {
                    assert!(
                        mcp.tool_for(&v.name, Some(s)).is_some() || is_excluded(&v.name, Some(s)),
                        "{} {s}",
                        v.name
                    );
                }
            }
        }
        let names: BTreeSet<String> = mcp.tools.iter().map(ToolSpec::wire_name).collect();
        assert_eq!(names.len(), mcp.tools.len());
        for n in &names {
            assert!(
                n.bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-'),
                "{n}"
            );
        }
        assert!(names.contains("fa_orient_capabilities"));
        assert!(names.contains("fa_read_trial_balance"));
    }

    fn with(edit: impl Fn(&str) -> String) -> Result<McpRegistry, String> {
        let text = edit(SOURCE);
        let reg = Registry::parse(&text)?;
        McpRegistry::parse(&text, &reg)
    }

    #[test]
    fn inconsistent_mcp_sections_are_refused() {
        let cases: Vec<(&str, Result<McpRegistry, String>)> = vec![
            (
                "a tool naming an unknown verb",
                with(|s| s.replace("verb = \"tb\"", "verb = \"tbx\"")),
            ),
            (
                "a tool naming an unknown subcommand",
                with(|s| {
                    s.replace(
                        "verb = \"entry\"\nsubcommands = [\"show\"]",
                        "verb = \"entry\"\nsubcommands = [\"shows\"]",
                    )
                }),
            ),
            (
                "a verb neither a tool nor excluded",
                with(|s| {
                    s.replace("[[mcp.tool]]\ncluster = \"fa.read\"\nname = \"open_items\"\nverb = \"open-items\"", "[[mcp.tool]]\ncluster = \"fa.read\"\nname = \"open_items\"\nverb = \"tb\"")
                }),
            ),
            (
                "a verb both a tool and excluded",
                with(|s| {
                    s.replace(
                        "[[mcp.excluded]]\nverb = \"fad\"\nsubcommand = \"stop\"",
                        "[[mcp.excluded]]\nverb = \"tb\"",
                    )
                }),
            ),
            (
                "a cluster over the limit",
                with(|s| s.replace("max_tools_per_cluster = 7", "max_tools_per_cluster = 4")),
            ),
            (
                "a tool covered twice",
                with(|s| {
                    s.replace("name = \"period_status\"\nverb = \"period\"\nsubcommands = [\"list\"]", "name = \"period_status\"\nverb = \"period\"\nsubcommands = [\"list\", \"create\"]\nselector = \"which\"")
                }),
            ),
            (
                "an exclusion without a reason",
                with(|s| {
                    s.replace("reason = \"host-only: stops the daemon process that will host fa-mcp (plan §15.4 registered exclusion)\"", "reason = \"\"")
                }),
            ),
            (
                "an exclusion missing tier",
                with(|s| {
                    s.replace(
                        "verb = \"fad\"\nsubcommand = \"stop\"\ntier = \"permanent_host_only\"",
                        "verb = \"fad\"\nsubcommand = \"stop\"",
                    )
                }),
            ),
            (
                "a pending_confirm_plan exclusion missing owner_bead",
                with(|s| {
                    s.replace(
                        "verb = \"void-reserve\"\ntier = \"pending_confirm_plan\"\nowner_bead = \"fa-we7\"",
                        "verb = \"void-reserve\"\ntier = \"pending_confirm_plan\"",
                    )
                }),
            ),
            (
                "a selector on a single subcommand",
                with(|s| {
                    s.replace("subcommands = [\"create\"]\npositionals = []\nflags = [\"--fiscal-year\"]", "subcommands = [\"create\"]\nselector = \"x\"\npositionals = []\nflags = [\"--fiscal-year\"]")
                }),
            ),
            (
                "a required name that is nothing",
                with(|s| {
                    s.replace(
                        "required = [\"--period\", \"account\"]",
                        "required = [\"--period\", \"acount\"]",
                    )
                }),
            ),
            (
                "a reserved property name",
                with(|s| s.replace("positionals = [\"vid\"]", "positionals = [\"book\"]")),
            ),
        ];
        for (what, result) in cases {
            assert!(result.is_err(), "{what} was accepted");
        }
        assert!(
            with(|s| s.to_string()).is_ok(),
            "the unedited source parses"
        );
    }

    #[test]
    fn wire_names_schemas_and_docs_derive_from_the_registry() {
        let (mcp, reg) = embedded();
        let tb = mcp.tool_by_wire("fa_read_trial_balance").expect("tb tool");
        let schema = tb.input_schema(&mcp, reg);
        let props = schema["properties"].as_object().expect("properties");
        for p in ["period", "fiscal_year", "as_of", "as_known_at", "activity"] {
            assert!(props.contains_key(p), "{p}");
        }
        for tool in &mcp.tools {
            let schema = tool.input_schema(&mcp, reg);
            for property in FORBIDDEN_ARGUMENTS {
                assert!(
                    schema["properties"].get(*property).is_none(),
                    "{} exposes {property}",
                    tool.wire_name()
                );
            }
        }
        assert_eq!(props["period"]["type"], json!(["string", "array"]));
        assert_eq!(props["fiscal_year"]["type"], json!(["string", "integer"]));
        assert_eq!(props["activity"]["type"], json!("boolean"));
        // Was `additionalProperties == false` (fa-23r): a closed schema makes
        // fastmcp refuse an undeclared key with a bare -32602 before
        // `invocation` can answer it with a structured error, so no schema
        // closes itself; tests/e2e_stdio.rs proves both refusals (forbidden
        // and ordinary unknown keys) over stdio.
        assert!(schema.get("additionalProperties").is_none(), "{schema}");
        let doc = tb.description(&mcp, reg);
        assert!(
            doc.contains("An argument the input schema does not declare: the server refuses it"),
            "{doc}"
        );
        for section in [
            "Do:",
            "Don't:",
            "Discovery:",
            "Examples:",
            "Common mistakes:",
            "Exits:",
        ] {
            assert!(doc.contains(section), "{section} missing in:\n{doc}");
        }
        assert!(
            doc.contains("fa_read_trial_balance") && doc.contains("fixed at server launch"),
            "{doc}"
        );
        let period = mcp
            .tool_by_wire("fa_time_period_transition")
            .expect("period tool");
        let schema = period.input_schema(&mcp, reg);
        assert_eq!(
            schema["properties"]["transition"]["enum"],
            json!(["open", "soft-close", "close", "lock", "reopen"])
        );
        assert!(
            schema["properties"].get("yes").is_none(),
            "dangerous confirmation is unavailable through MCP"
        );
        assert!(
            schema["properties"].get("fiscal_year").is_none(),
            "narrowed flags"
        );
        let required = schema["required"].as_array().expect("required");
        assert!(required.contains(&json!("transition")) && required.contains(&json!("code")));
        let doc = period.description(&mcp, reg);
        assert!(
            doc.contains("soft-close"),
            "the dangerous rows' safe alternatives:\n{doc}"
        );
        let post = mcp.tool_by_wire("fa_post_post").expect("post tool");
        let schema = post.input_schema(&mcp, reg);
        assert_eq!(schema["properties"]["intent"]["type"], json!("object"));
        assert!(schema["properties"].get("intent_file").is_none());
        assert!(schema["properties"].get("grant").is_none());
        assert!(schema["properties"].get("yes").is_none());
    }

    #[test]
    fn commands_become_tool_calls_and_back() {
        let (mcp, reg) = embedded();
        let call = mcp
            .command_to_call(reg, "fa period soft-close FY2026-P03 --json")
            .expect("a call");
        assert_eq!(call.tool, "fa_time_period_transition");
        assert_eq!(
            call.arguments,
            json!({"transition": "soft-close", "code": "FY2026-P03"})
        );
        let call = mcp
            .command_to_call(reg, "fa trial-balance --period P1 --period P2 --activity")
            .expect("alias");
        assert_eq!(call.tool, "fa_read_trial_balance");
        assert_eq!(
            call.arguments,
            json!({"period": ["P1", "P2"], "activity": true})
        );
        assert!(
            mcp.command_to_call(reg, "fa post --intent entry.json --evidence ab")
                .is_none()
        );
        let dry_run = mcp
            .command_to_call(reg, "fa period close FY2026-P03 --dry-run")
            .expect("safe inline plan");
        assert_eq!(
            dry_run.arguments,
            json!({"transition": "close", "code": "FY2026-P03", "dry_run": true})
        );
        for command in [
            "fa period close P --plan-out /host/file",
            "fa replay /host/certificate",
            "fa commit --plan /host/plan",
            "fa tb --certificate-out /host/file",
        ] {
            assert!(
                mcp.command_to_call(reg, command).is_none(),
                "must not suggest a host path: {command}"
            );
        }
        for command in [
            "fa post --intent e.json --yes",
            "fa post --intent e.json --grant post_closed",
            "fa approve --proposal abc --as controller",
            "fa tb --period P --book ./b",
            "fa tb --period P --keys k",
            "fa tb --period P --via fad",
        ] {
            assert!(
                mcp.command_to_call(reg, command).is_none(),
                "must not suggest authority override: {command}"
            );
        }
        assert!(mcp.command_to_call(reg, "fad status --book ./b").is_none());
        assert!(
            mcp.command_to_call(reg, "leave the period Closed")
                .is_none()
        );
        let calls = mcp.calls_in_text(
            reg,
            "`fa period soft-close <code>` stops ordinary postings; see `fa period list --json`",
        );
        assert_eq!(calls.len(), 2);
        assert_eq!(calls[1].tool, "fa_time_period_status");
        let calls = mcp.calls_in_text(
            reg,
            "`fa entry show 00ab` shows the entry; `fa post`, `fa post --json` and `fa chart import` are named only",
        );
        assert_eq!(calls.len(), 1, "{calls:?}");
        assert_eq!(calls[0].tool, "fa_read_show_entry");
        // Round trip: the call's invocation is the command's argv plus --json.
        let tool = mcp.tool_by_wire("fa_time_period_transition").expect("tool");
        let inv = tool
            .invocation(
                &mcp,
                reg,
                &json!({"transition": "soft-close", "code": "FY2026-P03"}),
            )
            .expect("invocation");
        assert_eq!(
            inv.argv,
            vec!["period", "soft-close", "FY2026-P03", "--json"]
        );
        assert_eq!(inv.stdin, None);
    }

    #[test]
    fn selected_rule_drafts_forward_without_implicit_dry_run() {
        let (mcp, reg) = embedded();
        let tool = mcp.tool_by_wire("fa_rules_derive").unwrap();
        let schema = tool.input_schema(&mcp, reg);
        assert_eq!(schema["properties"]["draft"]["type"], json!("string"));
        let digest = "12".repeat(32);
        let inv = tool
            .invocation(
                &mcp,
                reg,
                &json!({
                    "rule": digest.clone(),
                    "event": "EV-1",
                    "draft": "rule-review",
                }),
            )
            .unwrap();
        assert!(
            inv.argv
                .windows(2)
                .any(|pair| pair[0] == "--draft" && pair[1] == "rule-review")
        );
        assert!(
            inv.argv
                .windows(2)
                .any(|pair| pair[0] == "--rule" && pair[1] == digest)
        );
        assert!(!inv.argv.iter().any(|arg| arg == "--dry-run"));
        assert!(inv.stdin.is_none());

        // Forward an explicit conflicting request unchanged so the CLI's
        // pre-observation option check refuses it on every surface.
        let conflict = tool
            .invocation(
                &mcp,
                reg,
                &json!({
                    "rule": digest,
                    "event": "EV-1",
                    "draft": "rule-review",
                    "dry_run": true,
                }),
            )
            .unwrap();
        assert!(conflict.argv.iter().any(|arg| arg == "--draft"));
        assert!(conflict.argv.iter().any(|arg| arg == "--dry-run"));
    }

    #[test]
    fn selected_rule_draft_tools_admit_post_only_preparation_but_keep_direct_reads() {
        let (mcp, reg) = embedded();
        let authority = fa_cli::authority::LaunchAuthority::new(
            std::path::PathBuf::from("unopened-rule-draft-book"),
            None,
            "confined-rule-preparer",
            fa_cli::authority::LaunchProfile::Agent,
            &["post"],
        )
        .unwrap();
        for (wire, verb) in [
            ("fa_rules_derive", "rule"),
            ("fa_adjust_accrue", "accrue"),
            ("fa_adjust_defer", "defer"),
        ] {
            let tool = mcp.tool_by_wire(wire).unwrap();
            let invocation = tool
                .invocation(
                    &mcp,
                    reg,
                    &json!({"rule": "12".repeat(32), "event": "EV-1", "draft": "review"}),
                )
                .unwrap();
            let parsed =
                fa_cli::args::parse(&invocation.argv, &reg.value_flags(), &reg.switches()).unwrap();
            // The source factory subsequently requires a real issued
            // capability confined to the owned draft before any source read.
            assert_eq!(
                fa_cli::cli::bound_command_ops(verb, &parsed)
                    .unwrap()
                    .iter()
                    .map(ToString::to_string)
                    .collect::<Vec<_>>(),
                ["post"]
            );
            assert!(
                fa_cli::cli::bound_command_admissible(reg, verb, &parsed, &authority).is_ok(),
                "{wire}"
            );
            let direct = tool
                .invocation(
                    &mcp,
                    reg,
                    &json!({"rule": "12".repeat(32), "event": "EV-1"}),
                )
                .unwrap();
            let direct =
                fa_cli::args::parse(&direct.argv, &reg.value_flags(), &reg.switches()).unwrap();
            assert!(
                fa_cli::cli::bound_command_admissible(reg, verb, &direct, &authority).is_err(),
                "{wire} must retain its direct read requirement"
            );
        }
    }

    #[test]
    fn automatic_rule_drafts_forward_the_complete_event_under_post_only_preflight() {
        let (mcp, reg) = embedded();
        let tool = mcp.tool_by_wire("fa_rules_derive").unwrap();
        let authority = fa_cli::authority::LaunchAuthority::new(
            std::path::PathBuf::from("unopened-automatic-rule-draft-book"),
            None,
            "automatic-rule-preparer",
            fa_cli::authority::LaunchProfile::Agent,
            &["post"],
        )
        .unwrap();
        let invocation = tool
            .invocation(
                &mcp,
                reg,
                &json!({"event": "EV-1", "draft": "complete-review"}),
            )
            .unwrap();
        assert!(invocation.stdin.is_none());
        assert!(!invocation.argv.iter().any(|arg| arg == "--rule"));
        assert!(!invocation.argv.iter().any(|arg| arg == "--dry-run"));
        let parsed =
            fa_cli::args::parse(&invocation.argv, &reg.value_flags(), &reg.switches()).unwrap();
        assert_eq!(
            fa_cli::cli::bound_command_ops("rule", &parsed)
                .unwrap()
                .iter()
                .map(ToString::to_string)
                .collect::<Vec<_>>(),
            ["post"]
        );
        // The factory subsequently admits the real issued capability's
        // exact owned draft before observing the event or rule catalog.
        assert!(fa_cli::cli::bound_command_admissible(reg, "rule", &parsed, &authority).is_ok());
        let direct = tool
            .invocation(&mcp, reg, &json!({"event": "EV-1"}))
            .unwrap();
        let direct =
            fa_cli::args::parse(&direct.argv, &reg.value_flags(), &reg.switches()).unwrap();
        assert!(fa_cli::cli::bound_command_admissible(reg, "rule", &direct, &authority).is_err());
    }

    #[test]
    fn posting_tools_plan_inline_and_commit_exact_artifacts_under_launch_authority() {
        let (mcp, reg) = embedded();
        for wire in [
            "fa_post_post",
            "fa_post_reverse",
            "fa_post_reserve",
            "fa_post_resolve",
        ] {
            let tool = mcp.tool_by_wire(wire).expect("posting tool");
            let schema = tool.input_schema(&mcp, reg);
            assert_eq!(schema["properties"]["dry_run"]["type"], json!("boolean"));
            assert!(schema["properties"].get("plan_out").is_none(), "{wire}");
            for argument in FORBIDDEN_ARGUMENTS {
                assert!(
                    schema["properties"].get(*argument).is_none(),
                    "{wire}: {argument}"
                );
            }
        }
        let post = mcp.tool_by_wire("fa_post_post").unwrap();
        let planned = post
            .invocation(
                &mcp,
                reg,
                &json!({
                    "intent": {"idempotency_key": "same-key", "legs": []},
                    "dry_run": true,
                }),
            )
            .expect("inline dry run");
        assert_eq!(
            planned.argv,
            vec!["post", "--intent", "-", "--dry-run", "--json"]
        );
        assert!(planned.stdin.is_some());
        assert!(
            post.invocation(
                &mcp,
                reg,
                &json!({"intent": {}, "dry_run": true, "plan_out": "host.plan"}),
            )
            .is_err()
        );

        let commit = mcp
            .tool_by_wire("fa_post_commit_plan")
            .expect("commit tool");
        let schema = commit.input_schema(&mcp, reg);
        assert_eq!(schema["properties"]["plan"]["type"], json!("string"));
        assert_eq!(
            schema["properties"]["confirm_plan"]["type"],
            json!("string")
        );
        assert!(schema["properties"].get("plan_file").is_none());
        assert_eq!(schema["required"], json!(["plan"]));
        let inline = commit
            .invocation(&mcp, reg, &json!({"plan": "abcd"}))
            .expect("hex plan stdin");
        assert_eq!(inline.argv, vec!["commit", "--plan", "-", "--json"]);
        assert_eq!(inline.stdin, Some(b"abcd".to_vec()));
        let digest = "a".repeat(64);
        let confirmed = commit
            .invocation(&mcp, reg, &json!({"plan": "abcd", "confirm_plan": digest}))
            .expect("hex plan with confirm_plan");
        assert_eq!(
            confirmed.argv,
            vec!["commit", "--plan", "-", "--confirm-plan", &digest, "--json"]
        );
        assert_eq!(confirmed.stdin, Some(b"abcd".to_vec()));
        let file = commit
            .invocation(&mcp, reg, &json!({"plan_file": "saved.plan"}))
            .expect_err("host file refused");
        assert!(file.message.contains("filesystem"));
        assert!(file.fix.contains("inline `plan`"));
        for args in [
            json!({}),
            json!({"plan": null}),
            json!({"plan": {}}),
            json!({"plan": "ab", "plan_file": "saved.plan"}),
        ] {
            assert!(commit.invocation(&mcp, reg, &args).is_err(), "{args}");
        }
        for argument in FORBIDDEN_ARGUMENTS {
            for value in [JsonValue::Null, json!(false), json!("operator")] {
                let mut arguments = json!({"plan": "abcd"});
                arguments[*argument] = value;
                let refused = commit.invocation(&mcp, reg, &arguments).unwrap_err();
                assert!(
                    refused.message.contains("forbidden argument"),
                    "{refused:?}"
                );
            }
        }
    }

    #[test]
    fn report_tools_expose_inline_certification_without_external_output_paths() {
        let (mcp, reg) = embedded();
        for (wire, arguments, verb) in [
            (
                "fa_read_trial_balance",
                json!({"period": "P", "certify": true}),
                "tb",
            ),
            (
                "fa_read_trial_balance",
                json!({"period": "P", "functional": true, "certify": true}),
                "tb",
            ),
            (
                "fa_read_trial_balance",
                json!({"period": "P", "functional": true, "activity": true, "certify": true}),
                "tb",
            ),
            (
                "fa_read_trial_balance",
                json!({"as_of": "2026-02-28", "functional": true, "certify": true}),
                "tb",
            ),
            (
                "fa_read_explain_balance",
                json!({"account": "1000", "period": "P", "certify": true}),
                "explain",
            ),
            (
                "fa_read_open_items",
                json!({"account": "1000", "certify": true}),
                "open-items",
            ),
            (
                "fa_read_statement",
                json!({"name": "balance-sheet", "for": "P", "compare": "Q", "certify": true}),
                "statement",
            ),
            (
                "fa_read_statement",
                json!({"name": "diff", "definition": "income-statement", "for": "P", "before": "5", "after": "9", "certify": true}),
                "statement",
            ),
            (
                "fa_read_statement",
                json!({"name": "diff", "definition": "income-statement", "for": "P", "before": "5", "after": "9", "functional": true, "certify": true}),
                "statement",
            ),
            (
                "fa_read_statement",
                json!({"name": "trace", "definition": "income-statement", "for": "P", "before": "5", "after": "9", "certify": true}),
                "statement",
            ),
            (
                "fa_scenario_diff",
                json!({"name": "but-for", "period": "P", "certify": true}),
                "scenario",
            ),
            (
                "fa_query_gql",
                json!({"statement": "MATCH (a:Account) RETURN a.code", "certify": true}),
                "query",
            ),
            (
                "fa_close_consolidate",
                json!({"period": "FY2026-P03", "as_known_at": "42", "certify": true}),
                "consolidate",
            ),
            (
                "fa_close_consolidate",
                json!({"period": "FY2026-P03", "functional": true, "certify": true}),
                "consolidate",
            ),
        ] {
            let tool = mcp.tool_by_wire(wire).expect("certifiable report");
            let schema = tool.input_schema(&mcp, reg);
            assert_eq!(schema["properties"]["certify"]["type"], json!("boolean"));
            assert!(
                schema["properties"].get("certificate_out").is_none(),
                "MCP returns retained certificate identities and bytes: {wire}"
            );
            let invocation = tool
                .invocation(&mcp, reg, &arguments)
                .expect("inline report certification");
            assert_eq!(invocation.argv[0], verb);
            assert!(invocation.argv.iter().any(|arg| arg == "--certify"));
            if arguments.get("functional") == Some(&json!(true)) {
                assert_eq!(schema["properties"]["functional"]["type"], json!("boolean"));
                assert!(invocation.argv.iter().any(|arg| arg == "--functional"));
            }
            assert!(invocation.stdin.is_none());
            let mut disallowed = arguments;
            disallowed["certificate_out"] = json!("/tmp/report.cert");
            assert!(
                tool.invocation(&mcp, reg, &disallowed).is_err(),
                "unregistered output path must refuse: {wire}"
            );
        }
    }

    #[test]
    fn statements_normalize_period_comparatives_without_caller_authority_or_paths() {
        let (mcp, reg) = embedded();
        let tool = mcp
            .tool_by_wire("fa_read_statement")
            .expect("statement tool");
        let schema = tool.input_schema(&mcp, reg);
        // `for` is not schema-required: `name: lint` takes none (fa-qh60), and
        // the CLI refuses a statement without one (exit 2).
        assert_eq!(schema["required"], json!(["name"]));
        let lint = tool
            .invocation(
                &mcp,
                reg,
                &json!({"name": "lint", "definition": "balance-sheet"}),
            )
            .unwrap();
        assert_eq!(
            lint.argv,
            vec![
                "statement",
                "lint",
                "--definition",
                "balance-sheet",
                "--json"
            ]
        );
        let args = json!({
            "name": "income-statement",
            "for": "FY2026-P03",
            "compare": "FY2026-P02",
            "known_at": "42",
            "certify": true,
        });
        let invocation = tool.invocation(&mcp, reg, &args).unwrap();
        assert_eq!(
            invocation.argv,
            vec![
                "statement",
                "income-statement",
                "--for",
                "FY2026-P03",
                "--compare",
                "FY2026-P02",
                "--known-at",
                "42",
                "--certify",
                "--json",
            ]
        );
        assert!(invocation.stdin.is_none());
        for property in ["book", "as", "grant", "certificate_out"] {
            assert!(schema["properties"].get(property).is_none());
            let mut forbidden = args.clone();
            forbidden[property] = JsonValue::Null;
            assert!(
                tool.invocation(&mcp, reg, &forbidden).is_err(),
                "{property}"
            );
        }
        assert!(tool.invocation(&mcp, reg, &json!({"for": "P"})).is_err());
        let suggested = mcp
            .command_to_call(
                reg,
                "fa statement balance-sheet --for FY2026-P03 --compare FY2026-P02 --json",
            )
            .expect("statement command translates without authority or paths");
        assert_eq!(suggested.tool, "fa_read_statement");
        assert_eq!(
            suggested.arguments,
            json!({"name":"balance-sheet", "for":"FY2026-P03", "compare":"FY2026-P02"})
        );
    }

    #[test]
    fn period_planning_and_plan_input_are_inline_only() {
        let (mcp, reg) = embedded();
        let tool = mcp
            .tool_by_wire("fa_time_period_transition")
            .expect("period tool");
        let schema = tool.input_schema(&mcp, reg);
        assert_eq!(schema["properties"]["dry_run"]["type"], "boolean");
        assert_eq!(schema["properties"]["plan"]["type"], "string");
        assert!(schema["properties"].get("plan_out").is_none());
        assert!(schema["properties"].get("plan_file").is_none());
        let dry_run = tool
            .invocation(
                &mcp,
                reg,
                &json!({"transition": "close", "code": "P", "dry_run": true}),
            )
            .unwrap();
        assert_eq!(
            dry_run.argv,
            vec!["period", "close", "P", "--dry-run", "--json"]
        );
        assert!(dry_run.stdin.is_none());
        let inline = tool
            .invocation(
                &mcp,
                reg,
                &json!({"transition": "close", "code": "P", "plan": "abcd"}),
            )
            .unwrap();
        assert_eq!(
            inline.argv,
            vec!["period", "close", "P", "--plan", "-", "--json"]
        );
        assert_eq!(inline.stdin, Some(b"abcd".to_vec()));
        for arguments in [
            json!({"transition": "close", "code": "P", "plan_out": "target"}),
            json!({"transition": "close", "code": "P", "plan_file": "target"}),
        ] {
            assert!(
                tool.invocation(&mcp, reg, &arguments)
                    .unwrap_err()
                    .message
                    .contains("filesystem")
            );
        }
    }

    #[test]
    fn investigation_actions_preserve_entry_prefix_and_inline_only_retained_certificates() {
        let (mcp, reg) = embedded();
        for stage in ["trace", "intake", "verify", "resume"] {
            let call = mcp
                .command_to_call(reg, &format!("fa robot-docs investigate {stage} --json"))
                .unwrap();
            assert_eq!(call.tool, "fa_orient_robot_docs");
            assert_eq!(call.arguments, json!({"topic":"investigate","name":stage}));
        }
        for page in ["month", "correct", "move", "year"] {
            let call = mcp
                .command_to_call(reg, &format!("fa robot-docs bookkeeping {page} --json"))
                .unwrap();
            assert_eq!(call.tool, "fa_orient_robot_docs");
            assert_eq!(call.arguments, json!({"topic":"bookkeeping","name":page}));
        }
        let page = mcp.command_to_call(reg,
            "fa explain balance 1000 --period FY2026-P03 --as-known-at 21 --summary --offset 4 --json").unwrap();
        assert_eq!(page.tool, "fa_read_explain_balance");
        let round_trip = mcp
            .tool_by_wire(&page.tool)
            .unwrap()
            .invocation(&mcp, reg, &page.arguments)
            .unwrap();
        let parsed =
            fa_cli::args::parse(&round_trip.argv, &reg.value_flags(), &reg.switches()).unwrap();
        assert_eq!(parsed.flag("--as-known-at"), Some("21"));
        assert_eq!(parsed.flag("--offset"), Some("4"));
        assert!(parsed.switch("--summary"));
        let entry = format!("E:{}", "a".repeat(32));
        for subject in ["entry", "lineage"] {
            let action = format!("fa explain {subject} {entry} --as-known-at 21 --json");
            let call = mcp.command_to_call(reg, &action).expect("pinned read");
            assert_eq!(call.tool, "fa_orient_explain");
            assert_eq!(
                call.arguments,
                json!({"subject": subject, "target": entry, "as_known_at": "21"})
            );
            let invocation = mcp
                .tool_by_wire(&call.tool)
                .unwrap()
                .invocation(&mcp, reg, &call.arguments)
                .unwrap();
            assert_eq!(
                invocation.argv,
                [
                    "explain",
                    subject,
                    entry.as_str(),
                    "--as-known-at",
                    "21",
                    "--json"
                ]
            );
            let branch = format!("fa explain {subject} {entry} --branch draft:review --json");
            assert!(mcp.command_to_call(reg, &branch).is_none());
        }
        for (prefix, wire) in [
            ("replay", "fa_read_replay"),
            ("certificate status", "fa_read_certificate_status"),
        ] {
            for handle in ["f".repeat(64), format!("C:{}", "B".repeat(64))] {
                let action = format!("fa {prefix} {handle} --json");
                let call = mcp
                    .command_to_call(reg, &action)
                    .expect("inline retained certificate");
                assert_eq!(call.tool, wire);
                assert_eq!(call.arguments, json!({"certificate": handle}));
                let invocation = mcp
                    .tool_by_wire(wire)
                    .unwrap()
                    .invocation(&mcp, reg, &call.arguments)
                    .unwrap();
                assert_eq!(invocation.stdin, Some(handle.into_bytes()));
            }
            for invalid in [
                "C:1234",
                "/host/file",
                "./file",
                "-",
                &"g".repeat(64),
                &format!("C:{} extra", "a".repeat(64)),
            ] {
                assert!(
                    mcp.command_to_call(reg, &format!("fa {prefix} {invalid} --json"))
                        .is_none()
                );
            }
        }
    }

    #[test]
    fn certificate_tools_accept_inline_digests_and_bytes_but_refuse_host_files() {
        let (mcp, reg) = embedded();
        for (wire, prefix) in [
            ("fa_read_replay", vec!["replay"]),
            ("fa_read_certificate_status", vec!["certificate", "status"]),
        ] {
            let tool = mcp.tool_by_wire(wire).expect("certificate tool");
            let schema = tool.input_schema(&mcp, reg);
            assert_eq!(schema["properties"]["certificate"]["type"], json!("string"));
            assert!(schema["properties"].get("file").is_none());
            assert!(schema["properties"].get("output").is_none());
            assert_eq!(schema["required"], json!(["certificate"]));
            let inline = tool
                .invocation(&mcp, reg, &json!({"certificate": "abcd"}))
                .expect("inline bytes");
            let mut expected = prefix.clone();
            expected.extend(["-", "--json"]);
            assert_eq!(inline.argv, expected);
            assert_eq!(inline.stdin, Some(b"abcd".to_vec()));
            let digest = format!("C:{}", "b".repeat(64));
            let by_digest = tool
                .invocation(&mcp, reg, &json!({"certificate": digest}))
                .expect("retained digest");
            assert_eq!(by_digest.argv, expected);
            assert_eq!(by_digest.stdin, Some(digest.into_bytes()));
            let file = tool
                .invocation(&mcp, reg, &json!({"file": "report.cert"}))
                .expect_err("host file refused");
            assert!(file.message.contains("filesystem"));
            assert!(file.fix.contains("inline `certificate`"));
            for args in [
                json!({}),
                json!({"file": "report.cert", "certificate": "abcd"}),
                json!({"output": "/host/report.bin", "certificate": "abcd"}),
            ] {
                assert!(tool.invocation(&mcp, reg, &args).is_err());
            }
        }
    }

    #[test]
    fn replay_expectations_are_separate_from_certificate_stdin() {
        let (mcp, reg) = embedded();
        let expectation = r#"{"kind":"aging-reconciliation","account":"1200","through":"2026-03-31","known_at":42,"buckets":[0,30,60,90]}"#;
        for (wire, prefix) in [
            ("fa_read_replay", vec!["replay"]),
            ("fa_read_certificate_status", vec!["certificate", "status"]),
        ] {
            let tool = mcp.tool_by_wire(wire).expect("report artifact tool");
            let schema = tool.input_schema(&mcp, reg);
            assert_eq!(schema["properties"]["expect"]["type"], json!("string"));
            assert!(schema["properties"].get("expect_file").is_none());
            assert_eq!(schema["required"], json!(["certificate"]));

            let digest = format!("C:{}", "c".repeat(64));
            let invocation = tool
                .invocation(
                    &mcp,
                    reg,
                    &json!({"certificate": digest, "expect": expectation}),
                )
                .expect("independent inline request and certificate");
            let mut expected = prefix.clone();
            expected.extend(["-", "--expect", expectation, "--json"]);
            assert_eq!(invocation.argv, expected);
            assert_eq!(invocation.stdin, Some(digest.into_bytes()));
            let parsed = args::parse(&invocation.argv, &reg.value_flags(), &reg.switches())
                .expect("registered report expectation");
            assert_eq!(parsed.flag("--expect"), Some(expectation));
            assert_eq!(
                fa_cli::cli::bound_command_ops(prefix[0], &parsed)
                    .map(|ops| ops.iter().map(|op| op.name()).collect::<Vec<_>>()),
                Some(vec!["read"])
            );

            for arguments in [
                json!({"certificate": "abcd", "expect": {"known_at": 42}}),
                json!({"certificate": "abcd", "expect": ["{}"]}),
                json!({"certificate": "abcd", "expect_file": "/host/request.json"}),
                json!({"certificate": "abcd", "expect": expectation, "output": "/host/result"}),
                json!({"certificate": "abcd", "expect": expectation, "file": "/host/report.cert"}),
                json!({"certificate": "abcd", "expect": expectation, "grant": ["produce"]}),
            ] {
                assert!(
                    tool.invocation(&mcp, reg, &arguments).is_err(),
                    "{wire}: {arguments:?}"
                );
            }
        }
    }

    #[test]
    fn bank_drift_procedure_preserves_launch_reconciliation_authority() {
        let (mcp, reg) = embedded();
        let tool = mcp
            .tool_by_wire("fa_forensics_procedure")
            .expect("procedure tool");
        for (id, expected) in [
            ("jet.round_amounts", vec!["read"]),
            ("recon.bank_statement_drift", vec!["read", "reconcile"]),
            ("graph.kiting", vec!["read", "reconcile", "privileged"]),
            ("graph.kiting@1", vec!["read", "reconcile", "privileged"]),
        ] {
            let invocation = tool
                .invocation(&mcp, reg, &json!({"action": "run", "id": id}))
                .expect("registered procedure invocation");
            let parsed = args::parse(&invocation.argv, &reg.value_flags(), &reg.switches())
                .expect("registered procedure arguments");
            assert_eq!(
                fa_cli::cli::bound_command_ops("procedure", &parsed)
                    .map(|ops| ops.iter().map(|op| op.name()).collect::<Vec<_>>()),
                Some(expected)
            );
        }
        for selector in ["graph.kiting", "graph.kiting@1"] {
            let invocation = tool
                .invocation(
                    &mcp,
                    reg,
                    &json!({"action": "run", "id": selector, "certify": true}),
                )
                .expect("certified kiting invocation");
            let parsed =
                args::parse(&invocation.argv, &reg.value_flags(), &reg.switches()).unwrap();
            assert_eq!(
                fa_cli::cli::bound_command_ops("procedure", &parsed)
                    .map(|ops| ops.iter().map(|op| op.name()).collect::<Vec<_>>()),
                Some(vec!["read", "reconcile", "privileged", "produce"])
            );
        }
        let parsed = args::parse(
            &[
                "finding".to_string(),
                "record".to_string(),
                "recon.bank_statement_drift".to_string(),
            ],
            &reg.value_flags(),
            &reg.switches(),
        )
        .unwrap();
        assert_eq!(
            fa_cli::cli::bound_command_ops("finding", &parsed)
                .map(|ops| ops.iter().map(|op| op.name()).collect::<Vec<_>>()),
            Some(vec!["read", "reconcile", "produce"])
        );
        assert!(
            tool.invocation(
                &mcp,
                reg,
                &json!({"action": "run", "id": "recon.bank_statement_drift", "grant": ["reconcile"]}),
            )
            .is_err()
        );
    }

    #[test]
    fn intercompany_reconciliation_preserves_selectors_and_certification_authority() {
        let (mcp, reg) = embedded();
        let tool = mcp
            .tool_by_wire("fa_match_intercompany")
            .expect("intercompany reconciliation tool");
        let schema = tool.input_schema(&mcp, reg);
        assert!(schema["properties"].get("known_at").is_some());
        assert!(schema["properties"].get("effective_through").is_some());
        assert!(schema["properties"].get("certify").is_some());
        assert!(schema["properties"].get("parent_book").is_none());
        for certify in [false, true] {
            let invocation = tool
                .invocation(
                    &mcp,
                    reg,
                    &json!({
                        "known_at": "17",
                        "effective_through": "2026-03-31",
                        "budget": "1000",
                        "certify": certify
                    }),
                )
                .expect("registered intercompany invocation");
            let parsed =
                args::parse(&invocation.argv, &reg.value_flags(), &reg.switches()).unwrap();
            assert_eq!(parsed.positional, vec!["recon", "intercompany"]);
            assert_eq!(parsed.flag("--known-at"), Some("17"));
            assert_eq!(parsed.flag("--effective-through"), Some("2026-03-31"));
            assert_eq!(parsed.flag("--budget"), Some("1000"));
            assert_eq!(parsed.switch("--certify"), certify);
            assert_eq!(
                fa_cli::cli::bound_command_ops("recon", &parsed)
                    .map(|ops| ops.iter().map(|op| op.name()).collect::<Vec<_>>()),
                Some(if certify {
                    vec!["read", "produce"]
                } else {
                    vec!["read"]
                })
            );
        }
        for forbidden in [
            json!({"grant": ["produce"]}),
            json!({"certificate_out": "/tmp/intercompany.cert"}),
            json!({"parent_book": "/other/book"}),
            json!({"period": "FY2026-P03"}),
        ] {
            assert!(tool.invocation(&mcp, reg, &forbidden).is_err());
        }
    }

    #[test]
    fn post_reserve_proportion_schema_preserves_exact_strings_and_scalar_compatibility() {
        let (mcp, reg) = embedded();
        let tool = mcp
            .tool_by_wire("fa_adjust_post_reserve")
            .expect("post-reserve tool");
        let schema = tool.input_schema(&mcp, reg);
        assert_eq!(schema["properties"]["proportion"]["type"], json!("string"));
        assert_eq!(schema["properties"]["law"]["type"], json!("string"));
        assert!(
            !schema["required"]
                .as_array()
                .expect("required fields")
                .contains(&json!("amount"))
        );
        let invocation = tool
            .invocation(
                &mcp,
                reg,
                &json!({
                    "hold": "00000000000000000000000000000001",
                    "date": "2026-03-20",
                    "proportion": "37/100",
                    "law": "BalancedLargestRemainder",
                    "dry_run": true
                }),
            )
            .expect("exact proportional rehearsal");
        let parsed = args::parse(&invocation.argv, &reg.value_flags(), &reg.switches())
            .expect("registered command");
        assert_eq!(parsed.positional[0], "post-reserve");
        assert_eq!(parsed.flag("--proportion"), Some("37/100"));
        assert_eq!(parsed.flag("--law"), Some("BalancedLargestRemainder"));
        assert!(parsed.flag("--amount").is_none());
        assert!(parsed.switch("--dry-run"));
        let scalar = tool
            .invocation(
                &mcp,
                reg,
                &json!({
                    "hold": "00000000000000000000000000000001",
                    "date": "2026-03-20",
                    "amount": "60.00 USD"
                }),
            )
            .expect("existing scalar form");
        let parsed = args::parse(&scalar.argv, &reg.value_flags(), &reg.switches())
            .expect("registered scalar command");
        assert_eq!(parsed.flag("--amount"), Some("60.00 USD"));
        assert!(parsed.flag("--proportion").is_none());
        let refused = tool
            .invocation(
                &mcp,
                reg,
                &json!({
                    "hold": "00000000000000000000000000000001",
                    "date": "2026-03-20",
                    "proportion": 0.37,
                    "law": "BalancedLargestRemainder"
                }),
            )
            .expect_err("binary floating-point input is not an exact rate string");
        assert!(refused.message.contains("proportion"), "{refused:?}");
    }

    #[test]
    fn gl_certification_schema_routes_inline_and_requires_produce() {
        let (mcp, reg) = embedded();
        let tool = mcp.tool_by_wire("fa_proof_gl").expect("GL tool");
        let schema = tool.input_schema(&mcp, reg);
        assert_eq!(schema["properties"]["certify"]["type"], json!("boolean"));
        assert!(schema["properties"].get("certificate_out").is_none());
        for view in ["detail", "roll-forward", "aging", "cash-flow"] {
            let invocation = tool
                .invocation(&mcp, reg, &json!({"view": view, "certify": true}))
                .expect("inline certification");
            let parsed = args::parse(&invocation.argv, &reg.value_flags(), &reg.switches())
                .expect("registered command");
            assert_eq!(&parsed.positional[..2], &["gl", view]);
            assert!(parsed.switch("--certify"));
            assert_eq!(
                fa_cli::cli::bound_command_ops("gl", &parsed)
                    .map(|ops| ops.iter().map(|op| op.name()).collect::<Vec<_>>()),
                Some(vec!["read", "produce"])
            );
            let ordinary = tool
                .invocation(&mcp, reg, &json!({"view": view}))
                .expect("ordinary read");
            let parsed = args::parse(&ordinary.argv, &reg.value_flags(), &reg.switches())
                .expect("registered read");
            assert_eq!(
                fa_cli::cli::bound_command_ops("gl", &parsed)
                    .map(|ops| ops.iter().map(|op| op.name()).collect::<Vec<_>>()),
                Some(vec!["read"])
            );
        }
        assert!(
            tool.invocation(
                &mcp,
                reg,
                &json!({"view": "detail", "certificate_out": "/host/private"})
            )
            .is_err()
        );
    }

    #[test]
    fn arguments_map_to_argv_with_stdin_forwarding_and_usage_errors() {
        let (mcp, reg) = embedded();
        let post = mcp.tool_by_wire("fa_post_post").expect("post");
        let inv = post
            .invocation(
                &mcp,
                reg,
                &json!({"intent": {"idempotency_key": "k", "legs": []}}),
            )
            .expect("ok");
        assert_eq!(inv.argv, vec!["post", "--intent", "-", "--json"]);
        let stdin = String::from_utf8(inv.stdin.expect("stdin")).unwrap();
        assert!(stdin.contains("\"idempotency_key\":\"k\""));
        let refused = post
            .invocation(&mcp, reg, &json!({"intent_file": "e.json"}))
            .expect_err("path form refused");
        assert!(refused.message.contains("filesystem"));
        assert!(refused.fix.contains("inline `intent`"));
        for (what, args) in [
            (
                "both inline and path",
                json!({"intent": {}, "intent_file": "e.json"}),
            ),
            (
                "an unknown argument",
                json!({"intent": {}, "evidnce": ["x"]}),
            ),
            ("a non-object intent", json!({"intent": "entry.json"})),
            ("a non-boolean yes", json!({"intent": {}, "yes": "true"})),
            (
                "a number in a repeat flag",
                json!({"intent": {}, "evidence": [1]}),
            ),
        ] {
            assert!(post.invocation(&mcp, reg, &args).is_err(), "{what}");
        }
        let e = post
            .invocation(&mcp, reg, &json!({"intent": {}, "evidnce": ["x"]}))
            .unwrap_err();
        assert!(e.fix.contains("evidence"), "{e:?}");
        let explain = mcp
            .tool_by_wire("fa_read_explain_balance")
            .expect("explain");
        let e = explain
            .invocation(&mcp, reg, &json!({"period": "P"}))
            .unwrap_err();
        assert!(e.message.contains("`account` is required"), "{e:?}");
        let inv = explain
            .invocation(&mcp, reg, &json!({"period": "P", "account": "1000"}))
            .expect("ok");
        assert_eq!(
            inv.argv,
            vec!["explain", "balance", "1000", "--period", "P", "--json"]
        );
        let inv = explain
            .invocation(&mcp, reg, &json!({"period": ["P"], "account": "1000"}))
            .expect("a nonempty required list emits its flag");
        assert_eq!(
            inv.argv,
            vec!["explain", "balance", "1000", "--period", "P", "--json"]
        );
        let mut unexpectedly_accepted = Vec::new();
        for args in [
            json!({"account": "1000"}),
            json!({"account": "1000", "period": null}),
            json!({"account": "1000", "period": []}),
        ] {
            match explain.invocation(&mcp, reg, &args) {
                Ok(inv) => unexpectedly_accepted.push((args, inv.argv)),
                Err(error) => {
                    assert!(error.message.contains("`period` is required"), "{error:?}");
                    assert!(error.fix.contains("`period`"), "{error:?}");
                }
            }
        }
        let docs = mcp.tool_by_wire("fa_orient_robot_docs").expect("docs");
        let inv = docs
            .invocation(&mcp, reg, &json!({"topic": "schema", "name": "posted"}))
            .expect("ok");
        assert_eq!(inv.argv, vec!["robot-docs", "schema", "posted", "--json"]);
        let e = docs
            .invocation(&mcp, reg, &json!({"topic": "shema"}))
            .unwrap_err();
        assert!(e.fix.contains("schema"), "{e:?}");
        let chart = mcp.tool_by_wire("fa_chart_import_chart").expect("chart");
        let inv = chart
            .invocation(&mcp, reg, &json!({"chart": {"accounts": []}}))
            .expect("ok");
        assert_eq!(inv.argv, vec!["chart", "import", "-", "--json"]);
        let fy = mcp.tool_by_wire("fa_time_create_periods").expect("periods");
        let inv = fy
            .invocation(&mcp, reg, &json!({"fiscal_year": 2026}))
            .expect("integer flag");
        assert_eq!(
            inv.argv,
            vec!["period", "create", "--fiscal-year", "2026", "--json"]
        );
        for args in [json!({}), json!({"fiscal_year": null})] {
            match fy.invocation(&mcp, reg, &args) {
                Ok(inv) => unexpectedly_accepted.push((args, inv.argv)),
                Err(error) => {
                    assert!(
                        error.message.contains("`fiscal_year` is required"),
                        "{error:?}"
                    );
                    assert!(error.fix.contains("`fiscal_year`"), "{error:?}");
                }
            }
        }
        let tb = mcp
            .tool_by_wire("fa_read_trial_balance")
            .expect("trial balance");
        for args in [json!({"period": null}), json!({"period": []})] {
            let inv = tb
                .invocation(&mcp, reg, &args)
                .expect("an optional empty list retains the default selection");
            assert_eq!(inv.argv, vec!["tb", "--json"]);
        }
        let dimension = mcp
            .tool_by_wire("fa_dimensions_dimension")
            .expect("dimensions");
        let inv = dimension
            .invocation(
                &mcp,
                reg,
                &json!({"action": "list", "dimension": null, "code": null}),
            )
            .expect("null optional positionals are omitted consistently");
        assert_eq!(inv.argv, vec!["dimension", "list", "--json"]);
        let error = dimension
            .invocation(
                &mcp,
                reg,
                &json!({"action": "list", "dimension": null, "code": "retail"}),
            )
            .expect_err("a later value cannot shift into an omitted positional");
        assert!(error.message.contains("`dimension` is needed"), "{error:?}");
        assert!(
            unexpectedly_accepted.is_empty(),
            "required values emitted no flag: {unexpectedly_accepted:?}"
        );
    }

    #[test]
    fn proof_normalization_preserves_each_scope_without_file_or_authority_overrides() {
        let (mcp, reg) = embedded();
        let tool = mcp.tool_by_wire("fa_notary_export").expect("proof export");
        let schema = tool.input_schema(&mcp, reg);
        assert_eq!(
            schema["properties"]["kind"]["enum"],
            json!([
                "signed-checkpoint",
                "checkpoint",
                "state",
                "inclusion",
                "consistency",
                "suffix",
                "prefix",
                "access-log",
                "balance",
                "evidence-disclosure"
            ])
        );
        assert_eq!(
            tool.events(reg),
            vec![
                "proof_exported",
                "proof_suffix_exported",
                "evidence_disclosure_exported"
            ]
        );
        assert!(!reg.verb("proof").unwrap().writes);
        let state = "a".repeat(64);
        let next = "b".repeat(64);
        let entry = "c".repeat(32);
        let doc = "d".repeat(64);
        for (arguments, expected) in [
            (
                json!({"kind": "signed-checkpoint"}),
                vec!["proof", "signed-checkpoint", "--json"],
            ),
            (
                json!({"kind": "checkpoint"}),
                vec!["proof", "checkpoint", "--json"],
            ),
            (
                json!({"kind": "state", "state": state}),
                vec!["proof", "state", "--state", &state, "--json"],
            ),
            (
                json!({"kind": "inclusion", "state": state, "entry": entry, "with_record": true}),
                vec![
                    "proof",
                    "inclusion",
                    "--state",
                    &state,
                    "--entry",
                    &entry,
                    "--with-record",
                    "--json",
                ],
            ),
            (
                json!({"kind": "consistency", "state": state, "next_state": next}),
                vec![
                    "proof",
                    "consistency",
                    "--state",
                    &state,
                    "--next-state",
                    &next,
                    "--json",
                ],
            ),
            (
                json!({"kind": "suffix", "state": state, "next_state": next}),
                vec![
                    "proof",
                    "suffix",
                    "--state",
                    &state,
                    "--next-state",
                    &next,
                    "--json",
                ],
            ),
            (
                json!({"kind": "prefix", "state": "latest"}),
                vec!["proof", "prefix", "--state", "latest", "--json"],
            ),
            (
                json!({"kind": "access-log", "state": state}),
                vec!["proof", "access-log", "--state", &state, "--json"],
            ),
            (
                json!({"kind": "balance", "state": state, "account": "1000", "unit": "USD", "as_of": "2026-03-31"}),
                vec![
                    "proof",
                    "balance",
                    "--state",
                    &state,
                    "--account",
                    "1000",
                    "--unit",
                    "USD",
                    "--as-of",
                    "2026-03-31",
                    "--json",
                ],
            ),
            (
                json!({"kind": "evidence-disclosure", "state": state, "entry": entry, "document": doc, "role": "source_document", "chunk": ["0"]}),
                vec![
                    "proof",
                    "evidence-disclosure",
                    "--state",
                    &state,
                    "--entry",
                    &entry,
                    "--document",
                    &doc,
                    "--role",
                    "source_document",
                    "--chunk",
                    "0",
                    "--json",
                ],
            ),
        ] {
            let invocation = tool
                .invocation(&mcp, reg, &arguments)
                .expect("proof arguments");
            assert_eq!(invocation.argv, expected);
            assert_eq!(
                invocation.stdin, None,
                "export takes selectors, not a supplied proof"
            );
        }
        for property in ["out", "grant", "as", "book", "keys", "yes"] {
            assert!(schema["properties"].get(property).is_none(), "{property}");
            for value in [json!("caller-supplied"), JsonValue::Null] {
                let mut arguments = json!({"kind": "checkpoint"});
                arguments[property] = value;
                assert!(
                    tool.invocation(&mcp, reg, &arguments).is_err(),
                    "{property} must never create a file or expand export authority"
                );
            }
        }
        for arguments in [
            json!({}),
            json!({"kind": "financial_statement"}),
            json!({"kind": "inclusion", "entry": entry, "with_record": "true"}),
            json!({"kind": "balance", "account": ["1000"], "unit": "USD"}),
        ] {
            assert!(
                tool.invocation(&mcp, reg, &arguments).is_err(),
                "{arguments}"
            );
        }
        let description = tool.description(&mcp, reg);
        assert!(description.contains("read and produce"));
        assert!(description.contains("whole-book read authority"));
        assert!(description.contains("trust") && description.contains("independently"));
    }

    #[test]
    fn timed_arguments_keep_unsigned_nanoseconds_exact_and_refuse_float_or_null_values() {
        let (mcp, reg) = embedded();
        for wire in ["fa_post_post", "fa_post_reserve"] {
            let tool = mcp.tool_by_wire(wire).expect("timed posting tool");
            let invocation = tool
                .invocation(&mcp, reg, &json!({"intent": {}, "timeout_ns": u64::MAX}))
                .expect("an exact u64 is forwarded without an i64 or float conversion");
            assert!(
                invocation
                    .argv
                    .windows(2)
                    .any(|pair| { pair[0] == "--timeout-ns" && pair[1] == "18446744073709551615" }),
                "{invocation:?}"
            );
            assert_eq!(invocation.stdin.unwrap(), b"{}");
            for value in [json!(1.0), json!(1.5), JsonValue::Null] {
                let error = tool
                    .invocation(&mcp, reg, &json!({"intent": {}, "timeout_ns": value}))
                    .expect_err("a malformed duration must not become a permanent hold");
                assert!(error.message.contains("timeout_ns"), "{error:?}");
            }
        }
        let post = mcp.tool_by_wire("fa_post_post").expect("post");
        let error = post
            .invocation(&mcp, reg, &json!({"intent": {}, "reverse_on": null}))
            .expect_err("an explicit null must not silently drop a reversal request");
        assert!(error.message.contains("reverse_on"), "{error:?}");
    }

    #[test]
    fn normalizer_never_builds_caller_authority_flags() {
        let (mcp, reg) = embedded();
        for tool in &mcp.tools {
            for argument in FORBIDDEN_ARGUMENTS {
                for value in [JsonValue::Null, json!(false), json!("operator")] {
                    let mut arguments = json!({});
                    arguments[*argument] = value;
                    let error = tool
                        .invocation(&mcp, reg, &arguments)
                        .expect_err("forbidden presence");
                    assert!(error.message.contains("forbidden argument"), "{error:?}");
                }
            }
        }
        let show = mcp.tool_by_wire("fa_read_show_entry").unwrap();
        for value in [
            "--as=operator",
            "--grant=post_closed",
            "--yes",
            "--book=/other",
            "--",
        ] {
            assert!(
                show.invocation(&mcp, reg, &json!({"vid": value})).is_err(),
                "{value}"
            );
        }
        // A flag-like value remains data, never a parsed option.
        let reverse = mcp.tool_by_wire("fa_post_reverse").unwrap();
        let invocation = reverse
            .invocation(
                &mcp,
                reg,
                &json!({
                    "vid": "ab".repeat(16), "reason": "Other", "description": "--as=controller",
                }),
            )
            .unwrap();
        let parsed =
            fa_cli::args::parse(&invocation.argv, &reg.value_flags(), &reg.switches()).unwrap();
        assert_eq!(parsed.flag("--description"), Some("--as=controller"));
        for flag in ["--as", "--grant", "--book", "--keys", "--via"] {
            assert!(parsed.flag(flag).is_none());
        }
        assert!(!parsed.switch("--yes"));
    }

    #[test]
    fn shell_split_handles_quotes() {
        assert_eq!(
            shell_split(r#"fa book create --name "My Co" --book ./books/myco --json"#),
            vec![
                "fa",
                "book",
                "create",
                "--name",
                "My Co",
                "--book",
                "./books/myco",
                "--json"
            ]
        );
        assert_eq!(shell_split("a 'b c' d\\ e"), vec!["a", "b c", "d e"]);
        assert_eq!(
            strip_usage_decoration(
                "tb ((--period <code>)... | --fiscal-year N) [--activity] [--as-known-at HEAD|<seq>]"
            ),
            "tb --period <code> --activity --as-known-at HEAD"
        );
    }

    #[test]
    fn draft_validation_cannot_absorb_a_malformed_append() {
        let (mcp, reg) = embedded();
        let tool = mcp.tool_by_wire("fa_draft_manage").unwrap();
        let request = json!({"action":"plan","name":"march"});
        let preview = tool.invocation(&mcp, reg, &request).unwrap();
        assert!(preview.stdin.is_none());
        assert!(!preview.argv.iter().any(|arg| arg == "--intent"));
        for (key, value) in [
            ("intent", JsonValue::Null),
            ("intent", json!([])),
            ("intent", json!("")),
            ("event", JsonValue::Null),
            ("evidence", json!([])),
            ("evidence", json!(["D:sample"])),
            ("reason", json!("missing intent")),
        ] {
            let mut invalid = request.clone();
            invalid[key] = value;
            assert!(tool.invocation(&mcp, reg, &invalid).is_err(), "{invalid}");
        }
        let append = tool
            .invocation(
                &mcp,
                reg,
                &json!({
                    "action":"plan","name":"march","intent":{"class":"Original"}
                }),
            )
            .unwrap();
        assert!(append.stdin.is_some());
        assert!(append.argv.iter().any(|arg| arg == "--intent"));
    }

    #[test]
    fn bank_tools_forward_complete_sources_and_bind_reconciliation_authority() {
        let (mcp, reg) = embedded();
        let import = mcp.tool_by_wire("fa_bank_import").expect("bank import");
        let schema = import.input_schema(&mcp, reg);
        assert_eq!(schema["properties"]["draft"]["type"], json!("string"));
        assert_eq!(
            schema["allOf"][0]["then"]["properties"]["bank_format"]["const"],
            json!("camt053")
        );
        let args = json!({"text":"source","draft":"march","instrument":"OPERATING","bank_format":"camt053"});
        let call = import.invocation(&mcp, reg, &args).unwrap();
        assert!(
            call.argv
                .windows(2)
                .any(|pair| pair == ["--draft", "march"])
        );
        for invalid in [
            json!({"text":"source","bank_format":"camt053","instrument":"OPERATING","draft":" "}),
            json!({"text":"source","bank_format":"camt053","account":"1000","draft":"march"}),
            json!({"text":"source","bank_format":"csv","instrument":"OPERATING","draft":"march"}),
            json!({"text":"source","bank_format":"camt053","instrument":"OPERATING","draft":"march","previous_import":"cd".repeat(32)}),
        ] {
            assert!(import.invocation(&mcp, reg, &invalid).is_err(), "{invalid}");
        }
        assert_eq!(schema["properties"]["text"]["type"], json!("string"));
        assert!(schema["properties"].get("file").is_none());
        assert_eq!(schema["properties"]["instrument"]["type"], json!("string"));
        assert_eq!(
            schema["properties"]["expect_manifest"]["type"],
            json!("string")
        );
        for invalid in [
            JsonValue::Null,
            json!(""),
            json!("D:bad"),
            json!("f".repeat(63)),
            json!("z".repeat(64)),
        ] {
            let args = json!({"text":"source", "bank_format":"csv", "account":"1000", "expect_manifest":invalid});
            assert!(import.invocation(&mcp, reg, &args).is_err(), "{args}");
            let args = json!({"text":"source", "bank_format":"csv", "account":"1000", "previous_import":invalid});
            assert!(import.invocation(&mcp, reg, &args).is_err(), "{args}");
        }
        assert!(
            !schema["required"]
                .as_array()
                .unwrap()
                .contains(&json!("account"))
        );
        assert_eq!(
            schema["oneOf"],
            json!([{"required": ["account"]}, {"required": ["instrument"]}])
        );
        let by_bank = import
            .invocation(
                &mcp,
                reg,
                &json!({"text":"source","bank_format":"csv","instrument":"OPERATING"}),
            )
            .expect("registered bank selector");
        let by_bank_args =
            fa_cli::args::parse(&by_bank.argv, &reg.value_flags(), &reg.switches()).unwrap();
        assert_eq!(by_bank_args.flag("--instrument"), Some("OPERATING"));
        assert_eq!(by_bank_args.flag("--account"), None);
        assert_eq!(by_bank.stdin.as_deref(), Some(b"source".as_slice()));
        let invocation = import
            .invocation(
                &mcp,
                reg,
                &json!({"text": "<Document>source</Document>", "bank_format": "camt053", "account": "1000"}),
            )
            .expect("inline bank source");
        assert_eq!(
            invocation.stdin,
            Some(b"<Document>source</Document>".to_vec())
        );
        let parsed = fa_cli::args::parse(&invocation.argv, &reg.value_flags(), &reg.switches())
            .expect("parse forwarded bank import");
        assert_eq!(parsed.positional, vec!["bank", "import", "-"]);
        assert_eq!(
            fa_cli::cli::bound_command_ops("bank", &parsed)
                .map(|ops| ops.iter().map(|op| op.name()).collect::<Vec<_>>()),
            Some(vec!["read", "post", "reconcile"]),
        );
        for arguments in [
            json!({"text":"source", "bank_format":"camt053"}),
            json!({"text":"source", "bank_format":"camt053", "account":"1000", "instrument":"OPERATING"}),
            json!({"text":"source", "bank_format":"camt053", "account":"1000", "instrument":null}),
            json!({"text":"source", "bank_format":"camt053", "account":null, "instrument":"OPERATING"}),
            json!({"text":"source", "bank_format":"camt053", "instrument":" "}),
            json!({"bank_format": "camt053", "account": "1000"}),
            json!({"file": "/etc/passwd", "bank_format": "camt053", "account": "1000"}),
            json!({"text": "source", "bank_format": "camt053", "account": "1000", "grant": ["reconcile"]}),
        ] {
            assert!(
                import.invocation(&mcp, reg, &arguments).is_err(),
                "{arguments}"
            );
        }
        let matching = mcp.tool_by_wire("fa_bank_match").expect("bank match");
        let schema = matching.input_schema(&mcp, reg);
        let lookup = matching
            .invocation(&mcp, reg, &json!({"draft":"march"}))
            .unwrap();
        assert_eq!(lookup.argv, ["bank", "match", "--draft", "march", "--json"]);
        assert!(lookup.stdin.is_none());
        assert_eq!(schema["oneOf"][0]["required"], json!(["draft"]));
        assert!(
            matching
                .invocation(
                    &mcp,
                    reg,
                    &json!({"draft":"march","instrument":"OPERATING","as_known_at":"15"})
                )
                .is_ok()
        );
        assert_eq!(
            schema["properties"]["previous_import"]["pattern"],
            json!("^(D:)?[0-9a-fA-F]{64}$")
        );
        assert!(schema["properties"].get("file").is_none());
        assert_eq!(schema["properties"]["layout"]["type"], json!("string"));
        assert_eq!(
            schema["properties"]["expect_manifest"]["pattern"],
            json!("^(D:)?[0-9a-fA-F]{64}$")
        );
        for invalid in [
            json!({"draft":" "}),
            json!({"draft":"march","instrument":""}),
            json!({"draft":"march","import":""}),
            json!({"draft":"march","text":"partial"}),
            json!({"draft":"march","expect_manifest":"ab".repeat(32)}),
            json!({"draft":"march","previous_import":"cd".repeat(32)}),
            json!({"import":"  "}),
            json!({"import":"draft:bad","draft":"march","instrument":"OPERATING"}),
            json!({"import":format!("draft:{}", "dd".repeat(32)), "draft":"march"}),
            json!({"import":"ab".repeat(32), "as_known_at":null}),
            json!({"import":"ab".repeat(32), "as_known_at":" "}),
            json!({"import":"ab".repeat(32), "draft":null}),
            json!({"import":"ab".repeat(32), "draft":"march", "instrument":null}),
            json!({"import":"ab".repeat(32), "date_window":null}),
            json!({"import":"ab".repeat(32), "draft":"  "}),
            json!({"import":"ab".repeat(32), "draft":"march", "instrument":" "}),
            json!({"import":"ab".repeat(32), "layout":"{}"}),
            json!({"import":"ab".repeat(32), "previous_import":"cd".repeat(32)}),
            json!({"text":"source","bank_format":"csv","instrument":"OPERATING","draft":"march","previous_import":"bad"}),
            json!({"text":"source","bank_format":"csv","instrument":"OPERATING","draft":"march","layout":"layout.json"}),
            json!({"text":"source","bank_format":"ofx","instrument":"OPERATING","draft":"march","layout":"{}"}),
        ] {
            assert!(
                matching.invocation(&mcp, reg, &invalid).is_err(),
                "{invalid}"
            );
        }
        assert!(
            matching
                .invocation(
                    &mcp,
                    reg,
                    &json!({"import":"ab".repeat(32), "instrument":"OPERATING"}),
                )
                .is_err()
        );
        let inline = json!({"text":"source", "bank_format":"csv", "instrument":"OPERATING", "draft":"march"});
        let mut linked = inline.clone();
        let previous = "ab".repeat(32);
        linked["previous_import"] = json!(previous);
        let linked_preview = matching.invocation(&mcp, reg, &linked).unwrap();
        let linked_args =
            fa_cli::args::parse(&linked_preview.argv, &reg.value_flags(), &reg.switches()).unwrap();
        assert_eq!(
            linked_args.flag("--previous-import"),
            Some(previous.as_str())
        );
        assert_eq!(linked_preview.stdin.as_deref(), Some(b"source".as_slice()));
        let preview = matching.invocation(&mcp, reg, &inline).expect("preview");
        assert_eq!(preview.stdin.as_deref(), Some(b"source".as_slice()));
        let parsed =
            fa_cli::args::parse(&preview.argv, &reg.value_flags(), &reg.switches()).unwrap();
        assert_eq!(parsed.positional, vec!["bank", "match", "-"]);
        assert_eq!(parsed.flag("--instrument"), Some("OPERATING"));
        assert_eq!(parsed.flag("--draft"), Some("march"));
        for field in ["instrument", "bank_format", "draft", "text"] {
            let mut missing = inline.clone();
            missing.as_object_mut().unwrap().remove(field);
            assert!(
                matching.invocation(&mcp, reg, &missing).is_err(),
                "{missing}"
            );
        }
        for field in ["import", "as_known_at", "file"] {
            let mut mixed = inline.clone();
            mixed[field] = json!("17");
            assert!(matching.invocation(&mcp, reg, &mixed).is_err(), "{mixed}");
        }
        let mut replay = inline.clone();
        replay["expect_manifest"] = json!("ab".repeat(32));
        assert!(matching.invocation(&mcp, reg, &replay).is_err());
        replay["as_known_at"] = json!("17");
        let mut no_window = replay.clone();
        no_window["date_window"] = JsonValue::Null;
        assert!(matching.invocation(&mcp, reg, &no_window).is_err());
        let checked = matching.invocation(&mcp, reg, &replay).unwrap();
        assert_eq!(checked.stdin, preview.stdin);
        let parsed =
            fa_cli::args::parse(&checked.argv, &reg.value_flags(), &reg.switches()).unwrap();
        assert_eq!(parsed.flag("--as-known-at"), Some("17"));
        assert_eq!(
            parsed.flag("--expect-manifest"),
            Some("ab".repeat(32).as_str())
        );
        for key in ["as_known_at", "expect_manifest"] {
            for invalid in [JsonValue::Null, json!(""), json!(" ")] {
                let mut bad = replay.clone();
                bad[key] = invalid;
                assert!(matching.invocation(&mcp, reg, &bad).is_err(), "{bad}");
            }
        }
        replay["expect_manifest"] = json!("not-an-oid");
        assert!(matching.invocation(&mcp, reg, &replay).is_err());
        let mixed =
            json!({"import":"ab".repeat(32),"expect_manifest":"ab".repeat(32),"as_known_at":"17"});
        assert!(matching.invocation(&mcp, reg, &mixed).is_err());
        let invocation = matching
            .invocation(
                &mcp,
                reg,
                &json!({"import": "ab".repeat(32), "date_window": 3, "as_known_at": "17"}),
            )
            .expect("pinned match");
        let parsed = fa_cli::args::parse(&invocation.argv, &reg.value_flags(), &reg.switches())
            .expect("parse bank match");
        assert_eq!(parsed.flag("--date-window"), Some("3"));
        assert_eq!(parsed.flag("--as-known-at"), Some("17"));
        assert_eq!(
            fa_cli::cli::bound_command_ops("bank", &parsed)
                .map(|ops| ops.iter().map(|op| op.name()).collect::<Vec<_>>()),
            Some(vec!["read", "reconcile"]),
        );
        assert!(invocation.stdin.is_none());
    }

    #[test]
    fn three_way_matching_forwards_only_retained_source_selection_and_pinned_replay() {
        let (mcp, reg) = embedded();
        let matching = mcp
            .tool_by_wire("fa_match_three_way")
            .expect("three-way matching");
        let schema = matching.input_schema(&mcp, reg);
        for field in ["purchase_order", "receiving_report", "invoice_document"] {
            assert!(
                schema["required"]
                    .as_array()
                    .unwrap()
                    .contains(&json!(field))
            );
        }
        let arguments = json!({
            "purchase_order": format!("D:{}", "ab".repeat(32)),
            "receiving_report": format!("D:{}", "bc".repeat(32)),
            "invoice_document": format!("D:{}", "cd".repeat(32)),
            "item": "SKU-1",
            "as_known_at": "17",
            "expect_digest": "ef".repeat(32),
        });
        let invocation = matching
            .invocation(&mcp, reg, &arguments)
            .expect("retained matching replay");
        assert!(invocation.stdin.is_none());
        let parsed = fa_cli::args::parse(&invocation.argv, &reg.value_flags(), &reg.switches())
            .expect("matching command");
        assert_eq!(parsed.positional, vec!["match", "three-way"]);
        assert_eq!(parsed.flag("--as-known-at"), Some("17"));
        assert_eq!(
            parsed.flag("--expect-digest"),
            Some("ef".repeat(32).as_str())
        );
        assert_eq!(
            fa_cli::cli::bound_command_ops("match", &parsed)
                .map(|ops| ops.iter().map(|op| op.name()).collect::<Vec<_>>()),
            Some(vec!["read", "reconcile"])
        );
        for field in ["file", "grant", "amount", "base_amount", "confirm"] {
            let mut unsupported = arguments.clone();
            unsupported[field] = json!("untrusted override");
            assert!(
                matching.invocation(&mcp, reg, &unsupported).is_err(),
                "{field}"
            );
        }
    }

    #[test]
    fn complete_three_way_matching_forwards_the_all_items_switch_without_a_selected_item() {
        let (mcp, reg) = embedded();
        let matching = mcp.tool_by_wire("fa_match_three_way").unwrap();
        let arguments = json!({
            "purchase_order": format!("D:{}", "ab".repeat(32)),
            "receiving_report": format!("D:{}", "bc".repeat(32)),
            "invoice_document": format!("D:{}", "cd".repeat(32)),
            "all_items": true,
            "as_known_at": "17",
            "expect_digest": "ef".repeat(32),
        });
        let invocation = matching.invocation(&mcp, reg, &arguments).unwrap();
        let parsed =
            fa_cli::args::parse(&invocation.argv, &reg.value_flags(), &reg.switches()).unwrap();
        assert_eq!(parsed.positional, vec!["match", "three-way"]);
        assert!(parsed.switch("--all-items"));
        assert_eq!(parsed.flag("--item"), None);
        assert_eq!(parsed.flag("--as-known-at"), Some("17"));
        assert_eq!(
            fa_cli::cli::bound_command_ops("match", &parsed)
                .map(|ops| ops.iter().map(|op| op.name()).collect::<Vec<_>>()),
            Some(vec!["read", "reconcile"]),
        );
        assert!(invocation.stdin.is_none());
    }

    #[test]
    fn bank_csv_layout_is_inline_only_even_when_statement_files_are_enabled() {
        let (mcp, reg) = embedded();
        let import = mcp.tool_by_wire("fa_bank_import").expect("bank import");
        let schema = import.input_schema(&mcp, reg);
        assert_eq!(schema["properties"]["layout"]["type"], json!("string"));
        let layout = r#"{"version":1,"name":"declared"}"#;
        let invocation = import
            .invocation(
                &mcp,
                reg,
                &json!({
                    "text":"Date,Amount\\n2026-03-31,1.00\\n",
                    "bank_format":"csv", "account":"1000", "layout":layout,
                }),
            )
            .expect("inline layout passes unchanged for CLI validation");
        let parsed =
            fa_cli::args::parse(&invocation.argv, &reg.value_flags(), &reg.switches()).unwrap();
        assert_eq!(parsed.flag("--layout"), Some(layout));
        for layout in ["/etc/passwd", "layout.json", "-", "[{}]", ""] {
            for allow_files in [false, true] {
                assert!(import.invocation_with_files(&mcp, reg, &json!({
                    "text":"source", "bank_format":"csv", "account":"1000", "layout":layout,
                }), allow_files).is_err(), "{layout}");
            }
        }
    }

    #[test]
    fn bank_confirmation_tools_preserve_selection_and_launch_authority() {
        let (mcp, reg) = embedded();
        let confirm = mcp.tool_by_wire("fa_bank_confirm").expect("bank confirm");
        let schema = confirm.input_schema(&mcp, reg);
        assert_eq!(
            schema["properties"]["source_known_at"]["type"],
            json!(["string", "integer"])
        );
        let selection = json!({
            "import": "ab".repeat(32), "line_ordinal": 2,
            "proposal_digest": "cd".repeat(32), "source_known_at": 17,
            "date_window": 3, "proposer": "ef".repeat(16),
        });
        let invocation = confirm
            .invocation(&mcp, reg, &selection)
            .expect("exact selection");
        let parsed =
            fa_cli::args::parse(&invocation.argv, &reg.value_flags(), &reg.switches()).unwrap();
        assert_eq!(parsed.positional, vec!["bank", "confirm"]);
        assert_eq!(parsed.flag("--line-ordinal"), Some("2"));
        assert_eq!(parsed.flag("--source-known-at"), Some("17"));
        assert_eq!(parsed.flag("--proposer"), Some("ef".repeat(16).as_str()));
        assert_eq!(
            fa_cli::cli::bound_command_ops("bank", &parsed)
                .map(|ops| ops.iter().map(|op| op.name()).collect::<Vec<_>>()),
            Some(vec!["read", "reconcile"])
        );
        assert!(invocation.stdin.is_none());
        for authority in ["grant", "as", "principal", "profile", "token", "book"] {
            let mut altered = selection.clone();
            altered[authority] = json!("caller-controlled");
            assert!(
                confirm.invocation(&mcp, reg, &altered).is_err(),
                "{authority}"
            );
        }
        let mut incomplete = selection.clone();
        incomplete
            .as_object_mut()
            .unwrap()
            .remove("proposal_digest");
        assert!(confirm.invocation(&mcp, reg, &incomplete).is_err());
        let mut input_path = selection;
        input_path["file"] = json!("/etc/passwd");
        assert!(confirm.invocation(&mcp, reg, &input_path).is_err());

        let status = mcp.tool_by_wire("fa_bank_status").expect("bank status");
        let invocation = status
            .invocation(
                &mcp,
                reg,
                &json!({
                    "import": "ab".repeat(32), "as_known_at": "17",
                }),
            )
            .unwrap();
        let parsed =
            fa_cli::args::parse(&invocation.argv, &reg.value_flags(), &reg.switches()).unwrap();
        assert_eq!(parsed.positional, vec!["bank", "status"]);
        assert_eq!(parsed.flag("--as-known-at"), Some("17"));
        assert_eq!(
            fa_cli::cli::bound_command_ops("bank", &parsed)
                .map(|ops| ops.iter().map(|op| op.name()).collect::<Vec<_>>()),
            Some(vec!["read", "reconcile"])
        );
        assert!(
            status
                .invocation(
                    &mcp,
                    reg,
                    &json!({
                        "import": "ab".repeat(32), "grant": ["privileged"],
                    })
                )
                .is_err()
        );
    }

    #[test]
    fn bank_reconciliation_metadata_tool_preserves_scope_without_exposing_the_close_write() {
        let (mcp, reg) = embedded();
        let tool = mcp
            .tool_by_wire("fa_bank_reconciliation")
            .expect("bank reconciliation metadata");
        assert!(
            mcp.tool_by_wire("fa_bank_reconcile").is_none(),
            "statement closing remains a host operation"
        );
        let selection = json!({"import": "ab".repeat(32), "as_known_at": "17"});
        let invocation = tool
            .invocation(&mcp, reg, &selection)
            .expect("historical reconciliation metadata");
        let parsed =
            fa_cli::args::parse(&invocation.argv, &reg.value_flags(), &reg.switches()).unwrap();
        assert_eq!(parsed.positional, vec!["bank", "reconciliation"]);
        assert_eq!(parsed.flag("--import"), Some("ab".repeat(32).as_str()));
        assert_eq!(parsed.flag("--as-known-at"), Some("17"));
        assert_eq!(
            fa_cli::cli::bound_command_ops("bank", &parsed)
                .map(|ops| ops.iter().map(|op| op.name()).collect::<Vec<_>>()),
            Some(vec!["read", "reconcile"])
        );
        assert!(invocation.stdin.is_none());
        for authority in [
            "grant",
            "as",
            "principal",
            "profile",
            "token",
            "book",
            "yes",
            "file",
            "source_known_at",
        ] {
            let mut injected = selection.clone();
            injected[authority] = json!("caller-controlled");
            assert!(
                tool.invocation(&mcp, reg, &injected).is_err(),
                "{authority}"
            );
        }
        assert!(
            tool.invocation(&mcp, reg, &json!({"as_known_at": "17"}))
                .is_err(),
            "the retained manifest is required"
        );
    }

    #[test]
    fn findings_route_review_actions_and_complete_inline_workpapers_with_bound_ops() {
        let (mcp, reg) = embedded();
        let cases: &[(&str, JsonValue, &[&str])] = &[
            (
                "fa_findings_record",
                json!({"certificate": "ab".repeat(32)}),
                &["read", "produce"],
            ),
            (
                "fa_findings_runs",
                json!({"page_size": 2, "known_at": "17"}),
                &["read"],
            ),
            (
                "fa_findings_list",
                json!({"certificate": "ab".repeat(32), "known_at": "17"}),
                &["read"],
            ),
            (
                "fa_findings_show",
                json!({"finding": format!("F:{}", "ab".repeat(16))}),
                &["read"],
            ),
            (
                "fa_findings_review",
                json!({"finding": format!("F:{}", "ab".repeat(16)), "action": "acknowledge", "note": "--as=another-reviewer"}),
                &["read", "approve"],
            ),
            (
                "fa_findings_export",
                json!({"certificate": "ab".repeat(32), "export_format": "canonical", "include_reviews": true, "known_at": "17"}),
                &["read", "produce"],
            ),
            (
                "fa_findings_replay",
                json!({"workpaper": "aabb", "certificate": "ab".repeat(32), "known_at": "17"}),
                &["read"],
            ),
        ];
        for (wire, arguments, required) in cases {
            let tool = mcp.tool_by_wire(wire).expect("finding tool");
            let schema = tool.input_schema(&mcp, reg);
            for path in ["file", "out", "output"] {
                assert!(schema["properties"].get(path).is_none(), "{wire}: {path}");
            }
            let invocation = tool
                .invocation(&mcp, reg, arguments)
                .expect("finding invocation");
            let parsed = args::parse(&invocation.argv, &reg.value_flags(), &reg.switches())
                .expect("registered finding command");
            assert_eq!(parsed.positional[0], "finding");
            assert_eq!(
                fa_cli::cli::bound_command_ops("finding", &parsed)
                    .expect("admitted command")
                    .iter()
                    .map(|op| op.name())
                    .collect::<Vec<_>>(),
                *required,
                "{wire}",
            );
            assert!(parsed.flag("--as").is_none());
            if *wire == "fa_findings_review" {
                assert_eq!(parsed.positional[1], "review");
                assert_eq!(parsed.flag("--action"), Some("acknowledge"));
                assert_eq!(parsed.flag("--note"), Some("--as=another-reviewer"));
            }
            if *wire == "fa_findings_replay" {
                assert_eq!(parsed.positional[2], "-");
                assert_eq!(invocation.stdin, Some(b"aabb".to_vec()));
            } else {
                assert!(invocation.stdin.is_none());
            }
            for (key, value) in [
                ("out", json!("/host/findings")),
                ("grant", json!(["approve"])),
            ] {
                let mut invalid = arguments.clone();
                invalid[key] = value;
                assert!(
                    tool.invocation(&mcp, reg, &invalid).is_err(),
                    "{wire}: {key}"
                );
            }
        }
        let list = mcp.tool_by_wire("fa_findings_list").unwrap();
        assert_eq!(
            list.input_schema(&mcp, reg)["required"],
            json!(["certificate"])
        );
        assert!(list.invocation(&mcp, reg, &json!({})).is_err());
        let replay = mcp.tool_by_wire("fa_findings_replay").unwrap();
        assert!(
            replay
                .invocation(&mcp, reg, &json!({"file": "/host/workpaper"}))
                .is_err()
        );
    }

    #[test]
    fn finding_run_discovery_preserves_cursor_and_cutoff_under_read_only_authority() {
        use fa_cli::authority::{LaunchAuthority, LaunchProfile};

        let (mcp, reg) = embedded();
        let tool = mcp
            .tool_by_wire("fa_findings_runs")
            .expect("recorded run discovery");
        assert_eq!(mcp.tools_of("fa.findings").count(), 7);
        // Principal registration added a seventh default book tool.
        let defaults: Vec<_> = mcp.exposed(&[]).collect();
        assert_eq!(defaults.len(), 36);
        assert!(
            defaults
                .iter()
                .any(|t| t.wire_name() == "fa_book_principal")
        );
        for (cluster, expected) in [
            ("fa.orient", 7),
            ("fa.book", 7),
            ("fa.chart", 4),
            ("fa.post", 7),
            ("fa.read", 7),
            ("fa.time", 4),
        ] {
            assert_eq!(
                defaults.iter().filter(|t| t.cluster == cluster).count(),
                expected,
                "{cluster}"
            );
        }
        assert!(mcp.cluster("fa.findings").unwrap().on_demand);
        assert!(
            !mcp.exposed(&[])
                .any(|item| item.wire_name() == tool.wire_name())
        );
        assert!(!tool.is_dangerous(reg));

        let schema = tool.input_schema(&mcp, reg);
        assert_eq!(schema["required"], json!([]));
        assert_eq!(
            schema["properties"]["page_size"]["type"],
            json!(["string", "integer"])
        );
        assert_eq!(schema["properties"]["cursor"]["type"], json!("string"));
        let initial = tool.invocation(&mcp, reg, &json!({})).unwrap();
        assert_eq!(initial.argv, vec!["finding", "runs", "--json"]);
        assert!(initial.stdin.is_none());

        let cursor = "ab".repeat(96);
        for (size, cutoff_flag) in [(json!(1), "known_at"), (json!("32"), "as_known_at")] {
            let mut arguments = json!({"page_size": size, "cursor": cursor});
            arguments[cutoff_flag] = json!("17");
            let invocation = tool.invocation(&mcp, reg, &arguments).unwrap();
            let parsed = args::parse(&invocation.argv, &reg.value_flags(), &reg.switches())
                .expect("registered continuation");
            assert_eq!(parsed.positional, vec!["finding", "runs"]);
            assert_eq!(parsed.flag("--cursor"), Some(cursor.as_str()));
            assert_eq!(
                parsed.flag(&format!("--{}", cutoff_flag.replace('_', "-"))),
                Some("17")
            );
            assert!(matches!(parsed.flag("--page-size"), Some("1" | "32")));
            assert!(parsed.flag("--as").is_none());
            assert!(invocation.stdin.is_none());
            let round_trip = mcp
                .command_to_call(reg, &format!("fa {}", invocation.argv.join(" ")))
                .expect("continuation discovery round trip");
            assert_eq!(round_trip.tool, tool.wire_name());
            assert_eq!(round_trip.arguments["cursor"], json!(cursor));
            assert_eq!(round_trip.arguments[cutoff_flag], json!("17"));
            assert_eq!(
                tool.invocation(&mcp, reg, &round_trip.arguments)
                    .unwrap()
                    .argv,
                invocation.argv
            );
        }

        let continuation = tool
            .invocation(&mcp, reg, &json!({"cursor": cursor, "known_at": "HEAD"}))
            .unwrap();
        let parsed = args::parse(&continuation.argv, &reg.value_flags(), &reg.switches()).unwrap();
        assert_eq!(parsed.flag("--known-at"), Some("HEAD"));
        assert_eq!(parsed.flag("--cursor"), Some(cursor.as_str()));
        // The native cursor owns the cutoff; normalization does not replace
        // HEAD, strip the cursor, or turn it into a host input file.
        assert!(continuation.stdin.is_none());

        let call = mcp
            .command_to_call(reg, "fa finding runs --page-size 2 --known-at 17")
            .unwrap();
        for (grants, allowed) in [(&["read"][..], true), (&["post"][..], false)] {
            let authority = LaunchAuthority::new(
                std::path::PathBuf::from("unopened-finding-run-discovery-book"),
                None,
                "finding-run-reader",
                LaunchProfile::Agent,
                grants,
            )
            .unwrap();
            assert_eq!(mcp.is_call_admissible(reg, &call, &authority), allowed);
        }

        for arguments in [
            json!({"page_size": 1.5}),
            json!({"page_size": [1, 2]}),
            json!({"cursor": [cursor]}),
            json!({"cursor": false}),
            json!({"file": "/host/private"}),
            json!({"out": "/host/overwrite"}),
            json!({"output": "/host/overwrite"}),
            json!({"cursor": cursor, "grant": ["read"]}),
            json!({"cursor": cursor, "token": null}),
            json!({"cursor": cursor, "book": null}),
        ] {
            assert!(
                tool.invocation(&mcp, reg, &arguments).is_err(),
                "{arguments}"
            );
        }
    }

    #[test]
    fn projection_verification_is_a_read_only_target_with_a_cli_round_trip() {
        let (mcp, reg) = embedded();
        let tool = mcp
            .tool_for("verify", Some("projections"))
            .expect("projection verifier target");
        assert_eq!(tool.wire_name(), "fa_book_verify");
        assert!(!reg.verb("verify").unwrap().writes);
        assert!(!tool.is_dangerous(reg));
        let schema = tool.input_schema(&mcp, reg);
        assert!(
            schema["properties"]["target"]["enum"]
                .as_array()
                .unwrap()
                .contains(&json!("projections"))
        );
        let invocation = tool
            .invocation(&mcp, reg, &json!({"target": "projections"}))
            .expect("read-only verification");
        assert_eq!(invocation.argv, vec!["verify", "projections", "--json"]);
        assert!(invocation.stdin.is_none());
        let call = mcp
            .command_to_call(reg, "fa verify projections --json")
            .expect("projection verification tool call");
        assert_eq!(call.tool, "fa_book_verify");
        assert_eq!(call.arguments, json!({"target": "projections"}));
    }

    #[test]
    fn daily_usage_verification_preserves_its_historical_selector() {
        let (mcp, reg) = embedded();
        let tool = mcp
            .tool_for("verify", Some("usage"))
            .expect("usage verifier");
        let invocation = tool
            .invocation(
                &mcp,
                reg,
                &json!({
                    "target": "usage", "as_known_at": "42"
                }),
            )
            .expect("historical usage verification");
        assert_eq!(
            invocation.argv,
            vec!["verify", "usage", "--as-known-at", "42", "--json"]
        );
        assert!(invocation.stdin.is_none());
        let call = mcp
            .command_to_call(reg, "fa verify usage --as-known-at 42 --json")
            .expect("usage verification round trip");
        assert_eq!(
            call.arguments,
            json!({"target": "usage", "as_known_at": "42"})
        );
    }

    #[test]
    fn migration_import_phase_does_not_collide_with_the_legacy_action_selector() {
        use fa_cli::authority::{LaunchAuthority, LaunchProfile};

        let (mcp, reg) = embedded();
        let tool = mcp.tool_by_wire("fa_book_migrate").expect("migration tool");
        let package = format!("D:{}", "ab".repeat(32));
        let arguments = json!({"action": "import", "import_action": "show", "package": package});
        let schema = tool.input_schema(&mcp, reg);
        assert!(schema["properties"].get("action").is_some());
        assert!(schema["properties"].get("import_action").is_some());
        let invocation = tool
            .invocation(&mcp, reg, &arguments)
            .expect("retained package show");
        assert_eq!(
            invocation.argv,
            vec![
                "migrate",
                "import",
                "--action",
                "show",
                "--package",
                &package,
                "--json"
            ]
        );
        assert!(invocation.stdin.is_none());
        let call = mcp
            .command_to_call(
                reg,
                &format!("fa migrate import --action show --package {package} --json"),
            )
            .expect("package show round trip");
        assert_eq!(call.arguments, arguments);
        let authority = LaunchAuthority::new(
            std::path::PathBuf::from("/tmp/fa-migration-mcp-scope"),
            None,
            "migration-reader",
            LaunchProfile::Preparer,
            &["read", "post"],
        )
        .unwrap();
        assert!(mcp.is_call_admissible(reg, &call, &authority));
        for phase in ["prepare", "stage"] {
            let arguments = if phase == "prepare" {
                json!({"action": "import", "import_action": phase, "intent": {"run": "opening-run", "source": package, "format": "quickbooks-csv", "account_map": {"Cash": "1000"}}})
            } else {
                json!({"action": "import", "import_action": phase, "package": package, "chunk": 0, "approval": ["11".repeat(16), "22".repeat(16)]})
            };
            tool.invocation(&mcp, reg, &arguments)
                .expect("valid import phase shape");
            let write = ToolCall {
                tool: call.tool.clone(),
                arguments,
                command: format!("fa migrate import --action {phase}"),
            };
            assert!(
                !mcp.is_call_admissible(reg, &write, &authority),
                "{phase} must retain operator migration authority"
            );
        }
        let selected = json!({
            "chunks": [
                {"index": 0, "approvals": ["11".repeat(16), "22".repeat(16)]},
                {"index": 1, "approvals": ["33".repeat(16), "44".repeat(16)]}
            ]
        });
        let arguments = json!({
            "action": "import", "import_action": "stage", "package": package,
            "intent": selected
        });
        let invocation = tool
            .invocation(&mcp, reg, &arguments)
            .expect("grouped staging forwards the per-chunk selection on stdin");
        assert!(
            invocation
                .argv
                .windows(2)
                .any(|pair| pair == ["--intent", "-"])
        );
        assert_eq!(invocation.stdin, Some(selected.to_string().into_bytes()));
        assert!(!mcp.is_call_admissible(
            reg,
            &ToolCall {
                tool: call.tool.clone(),
                arguments,
                command: "fa migrate import --action stage".into(),
            },
            &authority
        ));
    }

    #[test]
    fn customer_and_vendor_credit_tools_pass_each_native_open_item_allocation() {
        let (mcp, reg) = embedded();
        assert!(mcp.is_repeat("--credit-against"));
        for (verb, control, account) in [
            ("invoice", "receivable", "1200"),
            ("bill", "payable", "2000"),
        ] {
            let tool = mcp.tool_for(verb, None).unwrap();
            let schema = tool.input_schema(&mcp, reg);
            assert_eq!(
                schema["properties"]["credit_against"]["items"]["type"],
                json!("string")
            );
            let targets = [
                format!("{}:0=10.00 USD", "ab".repeat(16)),
                format!("{}:0=15.00 USD", "cd".repeat(16)),
            ];
            let mut arguments = json!({
                "party": "C-1", "number": "CM-1", "date": "2026-03-20",
                "line": r#"amount="25.00 USD" account=4000"#,
                "credit_against": targets, "dry_run": true,
            });
            arguments[control] = json!(account);
            let call = tool.invocation(&mcp, reg, &arguments).unwrap();
            let parsed = args::parse(&call.argv, &reg.value_flags(), &reg.switches()).unwrap();
            assert_eq!(
                parsed.flag_all("--credit-against"),
                [targets[0].as_str(), targets[1].as_str()]
            );
            assert!(parsed.switch("--dry-run"));
            arguments["credit_against"] = json!([5]);
            assert!(tool.invocation(&mcp, reg, &arguments).is_err());
        }
    }

    #[test]
    fn typed_settlements_preserve_every_explicit_difference_in_registry_invocations() {
        let (mcp, reg) = embedded();
        assert!(mcp.is_repeat("--difference"));
        let differences = [
            r#"kind=Discount account=4900 amount="10.00 USD""#,
            r#"kind=Writeoff account=5900 amount="5.00 USD""#,
            r#"kind=BankCharge account=5910 amount="2.00 USD""#,
        ];
        for (verb, control, applied) in [
            ("receipt", "receivable", "1017.00 USD"),
            ("payment", "payable", "1013.00 USD"),
        ] {
            let tool = mcp.tool_for(verb, None).expect("typed settlement tool");
            let schema = tool.input_schema(&mcp, reg);
            assert_eq!(
                schema["properties"]["difference"]["type"],
                json!(["string", "array"])
            );
            assert_eq!(
                schema["properties"]["difference"]["items"]["type"],
                json!("string")
            );
            let mut arguments = json!({
                "party": "counterparty",
                "date": "2026-03-31",
                "cash": "1000",
                "amount": "1000.00 USD",
                "applies": [format!("{}:0={applied}", "ab".repeat(16))],
                "difference": differences,
                "key": "explicit-differences",
                "dry_run": true
            });
            arguments[control] = json!(if verb == "receipt" { "1100" } else { "2100" });
            let invocation = tool
                .invocation(&mcp, reg, &arguments)
                .expect("registered explicit differences");
            assert_eq!(invocation.argv[0], verb);
            assert!(invocation.stdin.is_none());
            let parsed = args::parse(&invocation.argv, &reg.value_flags(), &reg.switches())
                .expect("difference is a registered value flag");
            assert_eq!(parsed.flag_all("--difference"), differences);
            assert_eq!(parsed.flag("--amount"), Some("1000.00 USD"));
            assert!(parsed.switch("--dry-run"));

            arguments["difference"] = json!(differences[0]);
            let single = tool
                .invocation(&mcp, reg, &arguments)
                .expect("one exact declaration also accepts a string");
            let parsed = args::parse(&single.argv, &reg.value_flags(), &reg.switches()).unwrap();
            assert_eq!(parsed.flag_all("--difference"), [differences[0]]);

            for invalid in [
                json!([null]),
                json!([true]),
                json!([10]),
                json!([differences[0], 10]),
                json!({"kind": "Discount", "amount": 10}),
                json!(10),
            ] {
                arguments["difference"] = invalid;
                assert!(
                    tool.invocation(&mcp, reg, &arguments).is_err(),
                    "{verb} must preserve exact string declarations: {arguments}"
                );
            }
        }
    }

    #[test]
    fn completed_close_status_round_trips_an_optional_audience_and_exact_commitment() {
        let (mcp, reg) = embedded();
        let tool = mcp.tool_by_wire("fa_close_status").unwrap();
        let schema = tool.input_schema(&mcp, reg);
        assert_eq!(schema["required"], json!(["run"]));
        assert_eq!(
            schema["properties"]["package_audience"]["type"],
            json!("string")
        );
        assert_eq!(schema["properties"]["digest"]["type"], json!("string"));
        assert!(!tool.is_dangerous(reg));
        let digest = "17".repeat(32);
        let command =
            format!("fa close status --run march --package-audience auditor --digest {digest}");
        let call = mcp.command_to_call(reg, &command).unwrap();
        let arguments = json!({"run":"march","package_audience":"auditor","digest":digest});
        assert_eq!(call.tool, "fa_close_status");
        assert_eq!(call.arguments, arguments);
        let invocation = tool.invocation(&mcp, reg, &arguments).unwrap();
        assert_eq!(
            invocation.argv,
            [
                "close",
                "status",
                "--run",
                "march",
                "--package-audience",
                "auditor",
                "--digest",
                digest.as_str(),
                "--json"
            ]
        );
        assert!(invocation.stdin.is_none());
        for invalid in [
            json!({"run":"march","digest":17}),
            json!({"run":"march","package_audience":["auditor"]}),
        ] {
            assert!(tool.invocation(&mcp, reg, &invalid).is_err());
        }
    }

    #[test]
    fn year_end_close_reviews_and_singleton_drafts_use_agent_read_and_post() {
        use fa_cli::authority::{LaunchAuthority, LaunchProfile};

        let (mcp, reg) = embedded();
        let tool = mcp
            .tool_by_wire("fa_close_year_end")
            .expect("governed year-end draft tool");
        assert!(mcp.cluster("fa.close").unwrap().on_demand);
        assert_eq!(mcp.tools_of("fa.close").count(), 7);
        assert_eq!(
            mcp.tool_for("close", Some("status")).unwrap().wire_name(),
            "fa_close_status"
        );
        assert!(
            !mcp.exposed(&[])
                .any(|item| item.wire_name() == tool.wire_name())
        );
        // The underlying command is dangerous when publishing; only the
        // complete review and retained-draft modes pass the bound gate.
        assert!(tool.is_dangerous(reg));
        let schema = tool.input_schema(&mcp, reg);
        assert_eq!(schema["required"], json!([]));
        for name in [
            "fiscal_year",
            "period",
            "key",
            "review_only",
            "review",
            "digest",
            "draft",
            "approval",
        ] {
            assert!(schema["properties"].get(name).is_some(), "{name}");
        }
        for name in [
            "grant",
            "yes",
            "as",
            "dry_run",
            "plan_out",
            "review_out",
            "certificate_out",
        ] {
            assert!(schema["properties"].get(name).is_none(), "{name}");
        }
        let authority = LaunchAuthority::new(
            std::path::PathBuf::from("unopened-year-end-draft-book"),
            None,
            "close-preparer",
            LaunchProfile::Agent,
            &["read", "post"],
        )
        .unwrap();
        let review = "ab".repeat(48);
        let digest = "cd".repeat(32);
        for arguments in [
            json!({
                "fiscal_year": "2026",
                "period": "FY2026-CLOSE",
                "key": "annual-close",
                "review_only": true
            }),
            json!({
                "review": review,
                "digest": digest,
                "draft": "annual",
                "approval": ["11".repeat(16), "22".repeat(16)]
            }),
        ] {
            let invocation = tool.invocation(&mcp, reg, &arguments).unwrap();
            assert!(invocation.stdin.is_none());
            let parsed =
                args::parse(&invocation.argv, &reg.value_flags(), &reg.switches()).unwrap();
            assert_eq!(parsed.positional, vec!["close", "year-end"]);
            assert!(parsed.flag("--grant").is_none());
            assert!(!parsed.switch("--yes"));
            let ops = fa_cli::cli::bound_command_ops("close", &parsed).unwrap();
            assert_eq!(
                ops.iter().map(ToString::to_string).collect::<Vec<_>>(),
                ["read", "post"]
            );
            assert!(
                fa_cli::cli::bound_command_admissible(reg, "close", &parsed, &authority).is_ok()
            );
            let command = format!("fa {}", invocation.argv.join(" "));
            let round_trip = mcp.command_to_call(reg, &command).unwrap();
            assert_eq!(round_trip.tool, tool.wire_name());
            assert_eq!(
                tool.invocation(&mcp, reg, &round_trip.arguments)
                    .unwrap()
                    .argv,
                invocation.argv
            );
            assert!(mcp.is_call_admissible(reg, &round_trip, &authority));
            for grants in [&["read"][..], &["post"][..]] {
                let insufficient = LaunchAuthority::new(
                    std::path::PathBuf::from("unopened-year-end-draft-book"),
                    None,
                    "insufficient-close-preparer",
                    LaunchProfile::Agent,
                    grants,
                )
                .unwrap();
                assert!(!mcp.is_call_admissible(reg, &round_trip, &insufficient));
            }
        }

        for arguments in [
            json!({
                "fiscal_year": "2026",
                "period": "FY2026-CLOSE",
                "key": "native-close"
            }),
            json!({"review": review, "digest": digest}),
            json!({"review": review, "draft": "annual"}),
            json!({"draft": "annual"}),
        ] {
            let invocation = tool.invocation(&mcp, reg, &arguments).unwrap();
            let parsed =
                args::parse(&invocation.argv, &reg.value_flags(), &reg.switches()).unwrap();
            let ops = fa_cli::cli::bound_command_ops("close", &parsed).unwrap();
            assert_eq!(
                ops.iter().map(ToString::to_string).collect::<Vec<_>>(),
                ["read", "post", "close"]
            );
            assert!(
                fa_cli::cli::bound_command_admissible(reg, "close", &parsed, &authority).is_err()
            );
        }

        for arguments in [
            json!({"review_only": true, "grant": ["close"]}),
            json!({"review_only": true, "yes": false}),
            json!({"review_only": true, "as": "controller"}),
            json!({"review_only": true, "dry_run": true}),
            json!({"review_only": true, "plan_out": "/host/plan"}),
            json!({"review_only": true, "review_out": "/host/review"}),
            json!({"review_only": true, "certificate_out": "/host/certificate"}),
        ] {
            assert!(
                tool.invocation(&mcp, reg, &arguments).is_err(),
                "{arguments}"
            );
        }
    }

    #[test]
    fn integer_flags_reject_floating_point_numbers_directly() {
        let (mcp, reg) = embedded();
        let tool = mcp.tool_by_wire("fa_notary_production").unwrap();
        let arguments =
            |start: JsonValue| json!({"action": "open", "target": "Matter", "start": start});
        let integer = tool.invocation(&mcp, reg, &arguments(json!(1))).unwrap();
        assert_eq!(
            integer.argv,
            ["production", "open", "Matter", "--start", "1", "--json"]
        );
        let err = tool
            .invocation(&mcp, reg, &arguments(json!(1.5)))
            .expect_err("float on integer flag must fail argv conversion");
        assert!(err.message.contains("`start`"), "{}", err.message);
    }
}
