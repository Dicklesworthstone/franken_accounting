#![forbid(unsafe_code)]
//! The verb registry (`registries/verbs.toml`, plan §15.2–§15.3): the one
//! source of the `fa` CLI's verbs, subcommands, aliases, flags, help text,
//! exit codes, and robot-mode event schemas.
//!
//! The binary's dispatch, flag parser, `--help`, `fa capabilities`, and
//! `fa robot-docs schema` all read this registry; nothing about a verb is
//! hand-maintained in a second place. [`Registry::parse`] refuses an
//! inconsistent registry (an alias to a missing verb, an event naming an
//! undeclared shape, a dead event or shape, a flag that is a value flag in
//! one row and a switch in another), and [`Registry::check_line`] checks one
//! robot-mode output line against its event's schema — the parity tests run
//! it over every `--json` line the binary tests produce.

pub mod json;

use std::collections::{BTreeMap, BTreeSet};
use std::sync::OnceLock;

use fa_registry::toml::{self, Table, Value};

use crate::json::Json;

/// The registry as compiled into this build.
pub const SOURCE: &str = include_str!("../../../registries/verbs.toml");

/// The type vocabulary, as `fa robot-docs schema` prints it.
pub const TYPES: &[&str] = &[
    "string", "text", "int", "seq", "bool", "amount", "date", "hex", "object", "any", "<shape>",
    "[T]", "T?",
];

const SCALARS: &[(&str, Scalar)] = &[
    ("string", Scalar::String),
    ("text", Scalar::Text),
    ("int", Scalar::Int),
    ("seq", Scalar::Seq),
    ("bool", Scalar::Bool),
    ("amount", Scalar::Amount),
    ("date", Scalar::Date),
    ("hex", Scalar::Hex),
];

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Scalar {
    String,
    Text,
    Int,
    /// A CommitSeq: an integer in `0..=u64::MAX`.
    Seq,
    Bool,
    /// `"<exact decimal> <unit code>"`, never a JSON number.
    Amount,
    /// A civil date, `YYYY-MM-DD`.
    Date,
    /// Lowercase hexadecimal.
    Hex,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Type {
    Scalar(Scalar),
    /// An object whose keys are data (e.g. counts by state).
    Object,
    Any,
    /// An object with exactly the named shape's fields.
    Shape(String),
    Array(Box<Type>),
    Nullable(Box<Type>),
}

const MAX_TYPE_DEPTH: usize = 16;

impl Type {
    pub fn parse(text: &str) -> Result<Self, String> {
        Self::parse_depth(text, 0)
    }

    fn parse_depth(text: &str, depth: usize) -> Result<Self, String> {
        if depth > MAX_TYPE_DEPTH {
            return Err(format!("type `{text}` exceeds maximum nesting depth"));
        }
        if let Some(inner) = text.strip_suffix('?') {
            let t = Self::parse_depth(inner, depth + 1)?;
            if matches!(t, Self::Nullable(_)) {
                return Err(format!("type `{text}` is doubly nullable"));
            }
            return Ok(Self::Nullable(Box::new(t)));
        }
        if let Some(inner) = text.strip_prefix('[').and_then(|t| t.strip_suffix(']')) {
            return Ok(Self::Array(Box::new(Self::parse_depth(inner, depth + 1)?)));
        }
        if let Some((_, s)) = SCALARS.iter().find(|(n, _)| *n == text) {
            return Ok(Self::Scalar(*s));
        }
        match text {
            "object" => Ok(Self::Object),
            "any" => Ok(Self::Any),
            name if is_name(name) => Ok(Self::Shape(name.to_string())),
            other => Err(format!("unknown type `{other}`")),
        }
    }

    fn shapes<'a>(&'a self, out: &mut Vec<&'a str>) {
        match self {
            Self::Shape(name) => out.push(name),
            Self::Array(t) | Self::Nullable(t) => t.shapes(out),
            Self::Scalar(_) | Self::Object | Self::Any => {}
        }
    }
}

/// A registry name: lowercase ASCII letters, digits and `_`, starting with
/// a letter (`gate_g1`).
fn is_name(s: &str) -> bool {
    s.bytes().next().is_some_and(|b| b.is_ascii_lowercase())
        && s.bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_')
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Field {
    pub name: String,
    /// The type exactly as the registry spells it.
    pub type_text: String,
    pub ty: Type,
}

/// An event's or a shape's schema.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Schema {
    pub name: String,
    pub doc: String,
    /// An event that is always about one book: its envelope `coordinate` is
    /// never null. False for every shape.
    pub book: bool,
    pub fields: Vec<Field>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Verb {
    pub name: String,
    pub summary: String,
    pub writes: bool,
    pub subcommands: Vec<String>,
    /// Fixed two-word tails used by registered aliases, e.g. `import qbo`.
    pub nested_subcommands: Vec<String>,
    pub flags: Vec<String>,
    pub switches: Vec<String>,
    pub events: Vec<String>,
    pub exits: Vec<u8>,
    pub usage: Vec<String>,
    pub example: String,
    /// The subcommand a bare `fa <verb>` runs (plan §15.3: `fa gl` is `fa gl
    /// detail`); `None` when the verb needs one named.
    pub default_subcommand: Option<String>,
}

impl Verb {
    /// Whether `flag` (a value flag or a switch) belongs to this verb.
    #[must_use]
    pub fn accepts(&self, flag: &str) -> bool {
        self.flags.iter().chain(&self.switches).any(|f| f == flag)
    }

    /// Whether the command `fa <verb> <sub>` takes `flag`: a subcommand takes
    /// the flags its own synopsis names, a verb without subcommands all of its
    /// flags. Without `sub` the verb's default subcommand is meant.
    #[must_use]
    pub fn takes(&self, sub: Option<&str>, flag: &str) -> bool {
        self.accepts(flag)
            && match sub.or(self.default_subcommand.as_deref()) {
                Some(sub) if self.subcommands.iter().any(|s| s == sub) => self
                    .usage_of(sub)
                    .any(|line| synopsis_words(line).any(|word| word == flag)),
                _ => true,
            }
    }

    /// The usage lines of one subcommand. One line may name several
    /// (`open|close`).
    pub fn usage_of<'a>(&'a self, sub: &'a str) -> impl Iterator<Item = &'a str> + 'a {
        self.usage.iter().map(String::as_str).filter(move |line| {
            let mut words = line.split_whitespace();
            words.next() == Some(self.name.as_str())
                && words
                    .next()
                    .is_some_and(|word| word.split('|').any(|name| name == sub))
        })
    }

    /// The flags and switches the synopsis of one subcommand names.
    #[must_use]
    pub fn flags_of(&self, sub: &str) -> Vec<&str> {
        let named: BTreeSet<&str> = self.usage_of(sub).flat_map(synopsis_words).collect();
        self.flags
            .iter()
            .chain(&self.switches)
            .map(String::as_str)
            .filter(|flag| named.contains(flag))
            .collect()
    }

    /// Whether the verb registers this literal action under its subcommand.
    #[must_use]
    pub fn has_nested_subcommand(&self, parent: &str, child: &str) -> bool {
        self.nested_subcommands
            .iter()
            .any(|path| path.split_once(' ') == Some((parent, child)))
    }

    /// Whether every usage line that names `words` asks for something more.
    /// `words` are the verb's own name and the literal words after it:
    /// `post` needs an `--intent`, `chart list` needs nothing. A command that
    /// gives a value, or a slot for one (`<code>`), is not judged.
    fn needs_more_than(&self, words: &[String]) -> bool {
        let mut named = false;
        for line in &self.usage {
            let required = required_words(line);
            let names_them = required.len() >= words.len()
                && required.iter().zip(words).all(|(asked, word)| {
                    !word.starts_with('<') && asked.split('|').any(|name| name == word)
                });
            if names_them {
                if required.len() == words.len() {
                    return false;
                }
                named = true;
            }
        }
        named
    }
}

/// A usage line without the remark in parentheses behind it, which is prose
/// and may name the flags of any command.
fn synopsis(line: &str) -> &str {
    line.split("   (").next().unwrap_or(line)
}

/// The words and flags a usage line's synopsis names.
fn synopsis_words(line: &str) -> impl Iterator<Item = &str> {
    synopsis(line).split(|c: char| !(c.is_ascii_alphanumeric() || c == '-'))
}

/// The words a usage line's synopsis does not mark as optional: those
/// outside `[…]`.
fn required_words(line: &str) -> Vec<String> {
    let mut required = String::new();
    let mut depth = 0_usize;
    let mut chars = synopsis(line).chars().peekable();
    while let Some(c) = chars.next() {
        match c {
            '[' => depth += 1,
            ']' => depth = depth.saturating_sub(1),
            _ if depth > 0 => {}
            '(' if chars.peek().is_some_and(|next| next.is_alphabetic()) => break,
            _ => required.push(c),
        }
    }
    required
        .replace("...", " ")
        .split_whitespace()
        .map(str::to_string)
        .collect()
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Alias {
    pub name: String,
    pub expands: Vec<String>,
}

/// Words people and agents type first for something this program calls by
/// another name (plan §15.3). Unlike an [`Alias`] they never run anything:
/// the usage error names `command`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FirstGuess {
    pub words: Vec<String>,
    pub command: String,
}

/// The top-level fields every robot-mode line carries beside its `event`
/// and its `data` (plan Appendix D), in the order the binary writes them.
pub const ENVELOPE_FIELDS: &[&str] = &[
    "v",
    "book",
    "coordinate",
    "certificate",
    "authority",
    "warnings",
    "next_actions",
];

/// The envelope version this binary writes (every line's `v`); the
/// registry's `[envelope] version` must agree.
pub const ENVELOPE_VERSION: i128 = 1;

/// The key that holds a line's event fields (the registry's `payload`).
pub const PAYLOAD: &str = "data";

/// The envelope fields an event about a book never leaves null.
pub const BOOK_FIELDS: &[&str] = &["book", "coordinate"];

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Envelope {
    pub discriminator: String,
    /// Every line's `v`.
    pub version: i128,
    /// The key holding the event's own fields ([`PAYLOAD`]).
    pub payload: String,
    /// [`ENVELOPE_FIELDS`], with their types.
    pub fields: Vec<Field>,
    /// Events that are wire frames (the daemon's protocol), not robot-mode
    /// lines: flat, with no envelope.
    pub frames: Vec<String>,
    pub description: String,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Global {
    pub flags: Vec<String>,
    pub switches: Vec<String>,
    /// Events emitted outside any one verb (errors, `--version`, triage, help).
    pub events: Vec<String>,
    /// The largest edit distance a "did you mean" correction spans.
    pub correction_distance: usize,
    pub usage: String,
    /// `(alias, flag)`: the spellings agents try first for a registered
    /// flag or switch (plan §15.3), rewritten before parsing. A registered
    /// synonym, never a guessed correction.
    pub flag_aliases: Vec<(String, String)>,
}

/// When a dangerous operation needs confirmation (closed vocabulary).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Condition {
    /// Every invocation.
    Always,
    /// The command self-issues this op with `--grant`.
    Grant(String),
    /// The intent's disposition voids a hold.
    Voids,
    /// The period already has materialized register cells.
    ExistingCells,
}

impl Condition {
    fn parse(text: &str) -> Option<Self> {
        match text {
            "always" => Some(Self::Always),
            "disposition:voids" => Some(Self::Voids),
            "existing-cells" => Some(Self::ExistingCells),
            other => other
                .strip_prefix("grant:")
                .filter(|op| is_name(op))
                .map(|op| Self::Grant(op.to_string())),
        }
    }

    /// The registry spelling.
    #[must_use]
    pub fn text(&self) -> String {
        match self {
            Self::Always => "always".into(),
            Self::Grant(op) => format!("grant:{op}"),
            Self::Voids => "disposition:voids".into(),
            Self::ExistingCells => "existing-cells".into(),
        }
    }

    /// Whether dispatch decides it from the command line alone, before the
    /// handler opens the book; the others are decided by their handler.
    #[must_use]
    pub fn from_argv(&self) -> bool {
        matches!(self, Self::Always | Self::Grant(_))
    }
}

/// An operation that cannot be undone in practice (plan §15.3, Appendix D
/// FA-REF-007): refused with exit 7 unless confirmed.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Dangerous {
    pub verb: String,
    /// `None` for a verb without subcommands.
    pub subcommand: Option<String>,
    pub condition: Condition,
    /// The reversible or read-only alternative the refusal names.
    pub safe: String,
}

/// A command an agent usually runs after `after` (Appendix D `next_actions`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NextAction {
    pub after: String,
    pub command: String,
    pub why: String,
}

/// The `fad` daemon's contract (plan §15.3, Appendix D): where its socket
/// and writer lease live in a book directory, the frame protocol's version
/// and limits, the daemon binary's own verbs and flags, and the events its
/// frames and its own output carry.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Daemon {
    pub binary: String,
    pub protocol: i128,
    /// File names inside the book directory.
    pub socket: String,
    pub lease: String,
    /// The largest frame payload either side sends or accepts.
    pub max_frame_bytes: usize,
    /// How long a connection may sit between frames before the daemon closes it.
    pub idle_timeout_ms: u64,
    /// One absolute client deadline for connecting, sending and receiving.
    /// Separate from the server's incomplete-frame idle timeout, so a valid
    /// long-running report gets its registered execution allowance.
    pub request_timeout_ms: u64,
    /// Interval between daemon clock observations, in nanoseconds.
    pub tick_ns: u64,
    /// Maximum accounting entries per expiry or reversal batch in one cycle.
    pub sweep_batch: usize,
    /// Maximum UTC/monotonic elapsed-time disagreement admitted by the clock judge.
    pub clock_drift_ns: u64,
    pub verbs: Vec<String>,
    pub flags: Vec<String>,
    pub switches: Vec<String>,
    pub events: Vec<String>,
    pub usage: Vec<String>,
}

/// One launch-bound authority rule (`[[bound]]`, fa-mg2j): the capability
/// operations a launch-bound session (MCP, `fa --token`, fad tokens) must
/// hold to run a command. Rules are ordered: the first whose conditions all
/// hold decides, and a command no rule decides is not admitted on the bound
/// route.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BoundRule {
    pub verbs: Vec<String>,
    /// The first positional after the verb: one of its registered
    /// subcommands, or for a verb with none, the word it reads there
    /// (`statement diff`). Empty: any, or none.
    pub subcommands: Vec<String>,
    /// The second positional; empty: any.
    pub args: Vec<String>,
    /// Flags or switches that must all be present.
    pub when_all: Vec<String>,
    /// Flags or switches of which at least one must be present; empty: no
    /// condition.
    pub when_any: Vec<String>,
    /// Flags or switches none of which may be present.
    pub unless_any: Vec<String>,
    /// A value flag whose value must be one of `values`.
    pub flag: Option<String>,
    pub values: Vec<String>,
    /// Capability op names (`registries/capability_caveats.toml`); empty:
    /// the command reads nothing from a book.
    pub ops: Vec<String>,
    /// `reach = "judged"`: the command judges the session's scope caveats
    /// against what it reaches (its handler through `Book::read_scope`, or
    /// the kernel at its write). Without it the command reaches the whole
    /// book at the head, so a token carrying any scope caveat is refused
    /// before the book is opened (doctrine 8, fa-0x0).
    pub judged: bool,
}

impl BoundRule {
    /// Whether this rule decides `verb` with `sub` and `arg` (the first two
    /// positionals after the verb), `present` telling whether a flag or
    /// switch was given and `value` a value flag's value.
    pub fn matches(
        &self,
        verb: &str,
        sub: Option<&str>,
        arg: Option<&str>,
        present: &dyn Fn(&str) -> bool,
        value: &dyn Fn(&str) -> Option<String>,
    ) -> bool {
        let listed = |set: &[String], item: Option<&str>| {
            set.is_empty() || item.is_some_and(|item| set.iter().any(|s| s == item))
        };
        self.verbs.iter().any(|v| v == verb)
            && listed(&self.subcommands, sub)
            && listed(&self.args, arg)
            && self.when_all.iter().all(|f| present(f))
            && (self.when_any.is_empty() || self.when_any.iter().any(|f| present(f)))
            && !self.unless_any.iter().any(|f| present(f))
            && self
                .flag
                .as_ref()
                .is_none_or(|f| value(f).is_some_and(|v| self.values.contains(&v)))
    }
}

/// Navigation only. Registration is neither launch enablement nor authority.
/// The MCP posture owns input validation and the complete tool schema.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ToolRoute {
    pub wire: String,
    pub cluster: String,
    pub on_demand: bool,
    pub verb: String,
    pub subcommands: Vec<String>,
    pub selector: Option<String>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Registry {
    pub envelope: Envelope,
    pub global: Global,
    pub daemon: Daemon,
    pub verbs: Vec<Verb>,
    pub aliases: Vec<Alias>,
    pub first_guesses: Vec<FirstGuess>,
    pub dangerous: Vec<Dangerous>,
    pub next_actions: Vec<NextAction>,
    pub tool_routes: Vec<ToolRoute>,
    pub events: Vec<Schema>,
    pub shapes: Vec<Schema>,
    /// The launch-bound authority rules, in order.
    pub bound: Vec<BoundRule>,
}

/// The embedded registry, parsed and validated once.
pub fn registry() -> Result<&'static Registry, &'static str> {
    static REGISTRY: OnceLock<Result<Registry, String>> = OnceLock::new();
    REGISTRY
        .get_or_init(|| Registry::parse(SOURCE))
        .as_ref()
        .map_err(String::as_str)
}

fn get_str<'a>(t: &'a Table, key: &str, what: &str) -> Result<&'a str, String> {
    t.get(key)
        .and_then(Value::as_str)
        .ok_or_else(|| format!("verbs.toml: {what}: missing string `{key}`"))
}

fn get_strs(t: &Table, key: &str, what: &str) -> Result<Vec<String>, String> {
    let items = t
        .get(key)
        .and_then(Value::as_array)
        .ok_or_else(|| format!("verbs.toml: {what}: missing array `{key}`"))?;
    items
        .iter()
        .map(|v| {
            v.as_str()
                .map(str::to_string)
                .ok_or_else(|| format!("verbs.toml: {what}: `{key}` must hold strings"))
        })
        .collect()
}

fn table<'a>(doc: &'a toml::Document, name: &str) -> Result<&'a Table, String> {
    doc.tables
        .get(name)
        .ok_or_else(|| format!("verbs.toml: missing [{name}]"))
}

/// A `fields = ["name:type", …]` list.
fn parse_fields(t: &Table, what: &str) -> Result<Vec<Field>, String> {
    let mut fields: Vec<Field> = Vec::new();
    for spec in get_strs(t, "fields", what)? {
        let (field, type_text) = spec
            .split_once(':')
            .ok_or_else(|| format!("verbs.toml: {what}: field `{spec}` is not name:type"))?;
        if !is_name(field) || fields.iter().any(|f| f.name == field) {
            return Err(format!(
                "verbs.toml: {what}: invalid or duplicate field `{field}`"
            ));
        }
        fields.push(Field {
            name: field.to_string(),
            type_text: type_text.to_string(),
            ty: Type::parse(type_text).map_err(|e| format!("verbs.toml: {what}: {e}"))?,
        });
    }
    Ok(fields)
}

fn schemas(doc: &toml::Document, kind: &str) -> Result<Vec<Schema>, String> {
    let mut out: Vec<Schema> = Vec::new();
    for t in doc.arrays.get(kind).map(Vec::as_slice).unwrap_or_default() {
        let name = get_str(t, "name", kind)?.to_string();
        let what = format!("{kind} {name}");
        if !is_name(&name) || out.iter().any(|s| s.name == name) {
            return Err(format!("verbs.toml: {what}: invalid or duplicate name"));
        }
        let book = match t.get("book") {
            None => false,
            Some(v) if kind == "event" => v
                .as_bool()
                .ok_or_else(|| format!("verbs.toml: {what}: `book` must be a bool"))?,
            Some(_) => return Err(format!("verbs.toml: {what}: only an event names `book`")),
        };
        out.push(Schema {
            doc: get_str(t, "doc", &what)?.to_string(),
            book,
            fields: parse_fields(t, &what)?,
            name,
        });
    }
    Ok(out)
}

impl Registry {
    /// Parse and validate a registry document.
    pub fn parse(text: &str) -> Result<Self, String> {
        let doc = toml::parse(text).map_err(|e| format!("verbs.toml: {e}"))?;
        if doc.root.get("schema_version").and_then(Value::as_int) != Some(1) {
            return Err("verbs.toml: schema_version must be 1".into());
        }
        let env = table(&doc, "envelope")?;
        let envelope = Envelope {
            discriminator: get_str(env, "discriminator", "envelope")?.to_string(),
            version: env
                .get("version")
                .and_then(Value::as_int)
                .ok_or("verbs.toml: envelope: missing integer `version`")?,
            payload: get_str(env, "payload", "envelope")?.to_string(),
            fields: parse_fields(env, "envelope")?,
            frames: get_strs(env, "frames", "envelope")?,
            description: get_str(env, "description", "envelope")?.to_string(),
        };
        let g = table(&doc, "global")?;
        let global = Global {
            flags: get_strs(g, "flags", "global")?,
            switches: get_strs(g, "switches", "global")?,
            events: get_strs(g, "events", "global")?,
            correction_distance: g
                .get("correction_distance")
                .and_then(Value::as_int)
                .and_then(|d| usize::try_from(d).ok())
                .ok_or("verbs.toml: global: missing integer `correction_distance`")?,
            usage: get_str(g, "usage", "global")?.to_string(),
            flag_aliases: match g.get("flag_aliases") {
                None => Vec::new(),
                Some(_) => get_strs(g, "flag_aliases", "global")?
                    .iter()
                    .map(|pair| {
                        pair.split_once('=')
                            .map(|(a, f)| (a.to_string(), f.to_string()))
                            .ok_or_else(|| {
                                format!("verbs.toml: global: flag alias `{pair}` is not `--alias=--flag`")
                            })
                    })
                    .collect::<Result<Vec<_>, String>>()?,
            },
        };
        let mut verbs: Vec<Verb> = Vec::new();
        for t in doc
            .arrays
            .get("verb")
            .map(Vec::as_slice)
            .unwrap_or_default()
        {
            let name = get_str(t, "name", "verb")?.to_string();
            let what = format!("verb {name}");
            let exits = t
                .get("exits")
                .and_then(Value::as_array)
                .ok_or_else(|| format!("verbs.toml: {what}: missing array `exits`"))?
                .iter()
                .map(|v| v.as_int().and_then(|i| u8::try_from(i).ok()))
                .collect::<Option<Vec<u8>>>()
                .ok_or_else(|| format!("verbs.toml: {what}: exits must be small integers"))?;
            verbs.push(Verb {
                summary: get_str(t, "summary", &what)?.to_string(),
                writes: t
                    .get("writes")
                    .and_then(Value::as_bool)
                    .ok_or_else(|| format!("verbs.toml: {what}: missing bool `writes`"))?,
                subcommands: get_strs(t, "subcommands", &what)?,
                nested_subcommands: if t.contains_key("nested_subcommands") {
                    get_strs(t, "nested_subcommands", &what)?
                } else {
                    Vec::new()
                },
                flags: get_strs(t, "flags", &what)?,
                switches: get_strs(t, "switches", &what)?,
                events: get_strs(t, "events", &what)?,
                exits,
                usage: get_strs(t, "usage", &what)?,
                example: get_str(t, "example", &what)?.to_string(),
                default_subcommand: match t.get("default_subcommand") {
                    None => None,
                    Some(v) => Some(
                        v.as_str()
                            .ok_or_else(|| {
                                format!("verbs.toml: {what}: `default_subcommand` must be a string")
                            })?
                            .to_string(),
                    ),
                },
                name,
            });
        }
        let mut aliases = Vec::new();
        for t in doc
            .arrays
            .get("alias")
            .map(Vec::as_slice)
            .unwrap_or_default()
        {
            let name = get_str(t, "name", "alias")?.to_string();
            let expands = get_strs(t, "expands", &format!("alias {name}"))?;
            aliases.push(Alias { name, expands });
        }
        let mut first_guesses = Vec::new();
        for t in doc
            .arrays
            .get("first_guess")
            .map(Vec::as_slice)
            .unwrap_or_default()
        {
            let command = get_str(t, "command", "first_guess")?.to_string();
            let words = get_strs(t, "words", &format!("first_guess {command}"))?;
            first_guesses.push(FirstGuess { words, command });
        }
        let mut dangerous = Vec::new();
        for t in doc
            .arrays
            .get("dangerous")
            .map(Vec::as_slice)
            .unwrap_or_default()
        {
            let verb = get_str(t, "verb", "dangerous")?.to_string();
            let what = format!("dangerous {verb}");
            let condition = get_str(t, "condition", &what)?;
            dangerous.push(Dangerous {
                subcommand: match t.get("subcommand") {
                    None => None,
                    Some(v) => Some(
                        v.as_str()
                            .ok_or_else(|| {
                                format!("verbs.toml: {what}: `subcommand` must be a string")
                            })?
                            .to_string(),
                    ),
                },
                condition: Condition::parse(condition).ok_or_else(|| {
                    format!("verbs.toml: {what}: unknown condition `{condition}`")
                })?,
                safe: get_str(t, "safe", &what)?.to_string(),
                verb,
            });
        }
        let mut next_actions = Vec::new();
        for t in doc
            .arrays
            .get("next_action")
            .map(Vec::as_slice)
            .unwrap_or_default()
        {
            let after = get_str(t, "after", "next_action")?.to_string();
            let what = format!("next_action after {after}");
            next_actions.push(NextAction {
                command: get_str(t, "command", &what)?.to_string(),
                why: get_str(t, "why", &what)?.to_string(),
                after,
            });
        }
        let d = table(&doc, "daemon")?;
        let int = |key: &str| {
            d.get(key)
                .and_then(Value::as_int)
                .ok_or_else(|| format!("verbs.toml: daemon: missing integer `{key}`"))
        };
        let daemon = Daemon {
            binary: get_str(d, "binary", "daemon")?.to_string(),
            protocol: int("protocol")?,
            socket: get_str(d, "socket", "daemon")?.to_string(),
            lease: get_str(d, "lease", "daemon")?.to_string(),
            max_frame_bytes: usize::try_from(int("max_frame_bytes")?)
                .map_err(|_| "verbs.toml: daemon: max_frame_bytes out of range".to_string())?,
            idle_timeout_ms: u64::try_from(int("idle_timeout_ms")?)
                .map_err(|_| "verbs.toml: daemon: idle_timeout_ms out of range".to_string())?,
            request_timeout_ms: u64::try_from(int("request_timeout_ms")?)
                .map_err(|_| "verbs.toml: daemon: request_timeout_ms out of range".to_string())?,
            tick_ns: u64::try_from(int("tick_ns")?)
                .map_err(|_| "verbs.toml: daemon: tick_ns out of range".to_string())?,
            sweep_batch: usize::try_from(int("sweep_batch")?)
                .map_err(|_| "verbs.toml: daemon: sweep_batch out of range".to_string())?,
            clock_drift_ns: u64::try_from(int("clock_drift_ns")?)
                .map_err(|_| "verbs.toml: daemon: clock_drift_ns out of range".to_string())?,
            verbs: get_strs(d, "verbs", "daemon")?,
            flags: get_strs(d, "flags", "daemon")?,
            switches: get_strs(d, "switches", "daemon")?,
            events: get_strs(d, "events", "daemon")?,
            usage: get_strs(d, "usage", "daemon")?,
        };
        let mut bound = Vec::new();
        for (i, t) in doc
            .arrays
            .get("bound")
            .map(Vec::as_slice)
            .unwrap_or_default()
            .iter()
            .enumerate()
        {
            let what = format!("bound rule {i}");
            const KEYS: [&str; 10] = [
                "verbs",
                "subcommands",
                "args",
                "when_all",
                "when_any",
                "unless_any",
                "flag",
                "values",
                "ops",
                "reach",
            ];
            if let Some(key) = t.keys().find(|k| !KEYS.contains(&k.as_str())) {
                return Err(format!("verbs.toml: {what}: unknown key `{key}`"));
            }
            let optional = |key: &str| -> Result<Vec<String>, String> {
                if t.contains_key(key) {
                    get_strs(t, key, &what)
                } else {
                    Ok(Vec::new())
                }
            };
            bound.push(BoundRule {
                verbs: get_strs(t, "verbs", &what)?,
                subcommands: optional("subcommands")?,
                args: optional("args")?,
                when_all: optional("when_all")?,
                when_any: optional("when_any")?,
                unless_any: optional("unless_any")?,
                flag: match t.get("flag") {
                    None => None,
                    Some(v) => Some(
                        v.as_str()
                            .ok_or_else(|| format!("verbs.toml: {what}: `flag` must be a string"))?
                            .to_string(),
                    ),
                },
                values: optional("values")?,
                ops: get_strs(t, "ops", &what)?,
                judged: match t.get("reach") {
                    None => false,
                    Some(v) if v.as_str() == Some("judged") => true,
                    Some(_) => {
                        return Err(format!(
                            "verbs.toml: {what}: `reach` must be \"judged\" (omit it for a command that reaches the whole book)"
                        ));
                    }
                },
            });
        }
        let mut clusters = BTreeMap::new();
        for t in doc.arrays.get("mcp.cluster").into_iter().flatten() {
            let on_demand = match t.get("on_demand") {
                None => false,
                Some(value) => value
                    .as_bool()
                    .ok_or("verbs.toml: expected boolean on_demand")?,
            };
            clusters.insert(get_str(t, "name", "mcp.cluster")?, on_demand);
        }
        let mut tool_routes = Vec::new();
        for t in doc.arrays.get("mcp.tool").into_iter().flatten() {
            let cluster = get_str(t, "cluster", "mcp.tool")?;
            let name = get_str(t, "name", "mcp.tool")?;
            tool_routes.push(ToolRoute {
                wire: format!("{}_{}", cluster.replace('.', "_"), name),
                cluster: cluster.into(),
                on_demand: *clusters
                    .get(cluster)
                    .ok_or_else(|| format!("verbs.toml: unknown MCP cluster {cluster}"))?,
                verb: get_str(t, "verb", "mcp.tool")?.into(),
                subcommands: get_strs(t, "subcommands", "mcp.tool")?,
                selector: t
                    .get("selector")
                    .map(|_| get_str(t, "selector", "mcp.tool").map(str::to_owned))
                    .transpose()?,
            });
        }
        let registry = Self {
            envelope,
            global,
            daemon,
            verbs,
            aliases,
            first_guesses,
            dangerous,
            next_actions,
            tool_routes,
            events: schemas(&doc, "event")?,
            shapes: schemas(&doc, "shape")?,
            bound,
        };
        registry.validate()?;
        Ok(registry)
    }

    /// The first `[[bound]]` rule deciding this command line, with its
    /// index; `None` when no rule does (the command is not admitted on the
    /// launch-bound route).
    pub fn bound_rule(
        &self,
        verb: &str,
        sub: Option<&str>,
        arg: Option<&str>,
        present: &dyn Fn(&str) -> bool,
        value: &dyn Fn(&str) -> Option<String>,
    ) -> Option<(usize, &BoundRule)> {
        self.bound
            .iter()
            .enumerate()
            .find(|(_, rule)| rule.matches(verb, sub, arg, present, value))
    }

    /// Every rule names registered verbs, their subcommands, flags each of
    /// its verbs (or the global table) accepts, and registered op names.
    fn validate_bound(&self) -> Result<(), String> {
        let caveats = fa_registry::capability_caveats::CapabilityCaveats::embedded()
            .map_err(|e| format!("verbs.toml: bound rules: {e}"))?;
        let op_names: BTreeSet<&str> = caveats.ops.iter().map(|o| o.name.as_str()).collect();
        for (i, rule) in self.bound.iter().enumerate() {
            let what = format!("verbs.toml: bound rule {i}");
            if rule.verbs.is_empty() {
                return Err(format!("{what}: names no verb"));
            }
            let mut verbs = Vec::with_capacity(rule.verbs.len());
            for name in &rule.verbs {
                verbs.push(
                    self.verb(name)
                        .ok_or_else(|| format!("{what}: unknown verb `{name}`"))?,
                );
            }
            for sub in &rule.subcommands {
                // A verb without registered subcommands takes the word as
                // its first positional (`statement diff`, `allocate approve`).
                if let Some(v) = verbs
                    .iter()
                    .find(|v| !v.subcommands.is_empty() && !v.subcommands.contains(sub))
                {
                    return Err(format!("{what}: `{sub}` is not a subcommand of {}", v.name));
                }
            }
            for flag in rule
                .when_all
                .iter()
                .chain(&rule.when_any)
                .chain(&rule.unless_any)
                .chain(rule.flag.iter())
            {
                let global =
                    self.global.flags.contains(flag) || self.global.switches.contains(flag);
                let taken = |v: &Verb| {
                    if rule.subcommands.is_empty() {
                        v.accepts(flag)
                    } else {
                        rule.subcommands.iter().any(|sub| v.takes(Some(sub), flag))
                    }
                };
                if let Some(v) = verbs.iter().find(|v| !global && !taken(v)) {
                    return Err(format!("{what}: {} does not accept {flag}", v.name));
                }
            }
            if rule.flag.is_some() == rule.values.is_empty() {
                return Err(format!("{what}: `flag` and `values` go together"));
            }
            let unique: BTreeSet<&str> = rule.ops.iter().map(String::as_str).collect();
            if unique.len() != rule.ops.len() {
                return Err(format!("{what}: an op is listed twice"));
            }
            if let Some(op) = rule.ops.iter().find(|op| !op_names.contains(op.as_str())) {
                return Err(format!("{what}: `{op}` is not a registered capability op"));
            }
            if rule.judged && rule.ops.is_empty() {
                return Err(format!(
                    "{what}: a rule without ops reads nothing from a book, so it has no reach to judge"
                ));
            }
            // A launch-bound session is refused with exit 7 for a missing
            // op or an uncovered scope, so a verb it can run documents 7.
            if !rule.ops.is_empty()
                && let Some(v) = verbs.iter().find(|v| !v.exits.contains(&7))
            {
                return Err(format!(
                    "{what}: {} can be refused on the bound route (exit 7) but its exits omit 7",
                    v.name
                ));
            }
        }
        Ok(())
    }

    fn validate(&self) -> Result<(), String> {
        self.validate_bound()?;
        let ok_word =
            |w: &str| !w.is_empty() && w.bytes().all(|b| b.is_ascii_lowercase() || b == b'-');
        // Subcommand slots, including the second word of an alias, may carry
        // digits after the first letter (part370 and bai2).
        let ok_subcommand = |w: &str| {
            w.as_bytes().first().is_some_and(u8::is_ascii_lowercase)
                && w.bytes()
                    .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
        };
        let mut names = BTreeSet::new();
        for v in &self.verbs {
            if !ok_word(v.name.as_str()) || !names.insert(v.name.as_str()) {
                return Err(format!(
                    "verbs.toml: invalid or duplicate verb `{}`",
                    v.name
                ));
            }
            let subs: BTreeSet<_> = v.subcommands.iter().collect();
            if subs.len() != v.subcommands.len()
                || !v.subcommands.iter().all(|s| ok_subcommand(s.as_str()))
            {
                return Err(format!("verbs.toml: verb {}: bad subcommands", v.name));
            }
            if v.usage.is_empty() || v.exits.first() != Some(&0) || v.exits.contains(&1) {
                return Err(format!(
                    "verbs.toml: verb {}: needs usage and exits starting at 0 (1 is never emitted)",
                    v.name
                ));
            }
            let mut nested = BTreeSet::new();
            for path in &v.nested_subcommands {
                if !path.split_once(' ').is_some_and(|(parent, child)| {
                    v.subcommands.iter().any(|sub| sub == parent) && ok_subcommand(child)
                }) || !nested.insert(path)
                {
                    return Err(format!(
                        "verbs.toml: verb {}: invalid nested subcommand `{path}`",
                        v.name
                    ));
                }
            }
            for e in &v.events {
                if self.event(e).is_none() {
                    return Err(format!(
                        "verbs.toml: verb {} emits undeclared event `{e}`",
                        v.name
                    ));
                }
            }
            for f in v.flags.iter().chain(&v.switches) {
                if self.global.flags.contains(f) || self.global.switches.contains(f) {
                    return Err(format!(
                        "verbs.toml: verb {} repeats the global flag {f}",
                        v.name
                    ));
                }
            }
        }
        // A flag name means one thing everywhere: it takes a value or it does not.
        let value_flags: BTreeSet<&str> = self.value_flags().into_iter().collect();
        for f in self.switches() {
            if value_flags.contains(f) {
                return Err(format!(
                    "verbs.toml: {f} is a value flag in one row and a switch in another"
                ));
            }
        }
        for f in value_flags.iter().chain(&self.switches()) {
            let body = f.strip_prefix("--").unwrap_or("");
            if body.is_empty() || !body.bytes().all(|b| b.is_ascii_lowercase() || b == b'-') {
                return Err(format!("verbs.toml: bad flag `{f}`"));
            }
        }
        // An alias is one word in the verb position, or two words whose
        // second stands in a subcommand slot the first word's verb leaves
        // free (plan §15.3 spells `fa book verify` for `fa verify book`):
        // never a verb, a subcommand, or a verb's positional argument.
        let mut alias_names = BTreeSet::new();
        for a in &self.aliases {
            let words: Vec<&str> = a.name.split(' ').collect();
            let shadows = match words.as_slice() {
                [word] => names.contains(word),
                [word, sub] => self.verb(word).is_some_and(|v| {
                    v.subcommands.is_empty() || v.subcommands.iter().any(|s| s == sub)
                }),
                _ => true,
            };
            if shadows
                || !ok_word(words[0])
                || words.get(1).is_some_and(|w| !ok_subcommand(w))
                || !alias_names.insert(a.name.as_str())
            {
                return Err(format!(
                    "verbs.toml: alias `{}` shadows a verb or subcommand, repeats, or is not one or two words",
                    a.name
                ));
            }
            let target = a
                .expands
                .first()
                .and_then(|v| self.verb(v))
                .ok_or_else(|| {
                    format!("verbs.toml: alias `{}` does not expand to a verb", a.name)
                })?;
            match a.expands.get(1..).unwrap_or_default() {
                [] => {}
                [sub] if target.subcommands.contains(sub) => {}
                [sub, child] if target.has_nested_subcommand(sub, child) => {}
                _ => {
                    return Err(format!(
                        "verbs.toml: alias `{}` expands past the verb's subcommands",
                        a.name
                    ));
                }
            }
        }
        // A first guess is one or two words that no verb or alias answers
        // first (it would never be reached), and names a command that exists.
        // A verb may start one when the second word is no subcommand of it.
        let answered = |words: &[&str]| {
            self.verb(words[0]).is_some_and(|verb| match words {
                [_, sub] => {
                    verb.subcommands.is_empty() || verb.subcommands.iter().any(|s| s == sub)
                }
                _ => true,
            })
        };
        let mut guesses = BTreeSet::new();
        for g in &self.first_guesses {
            for phrase in &g.words {
                let words: Vec<&str> = phrase.split(' ').collect();
                if words.len() > 2
                    || !words.iter().all(|w| ok_word(w))
                    || answered(&words)
                    || alias_names.contains(words[0])
                    || alias_names.contains(phrase.as_str())
                    || !guesses.insert(phrase.as_str())
                {
                    return Err(format!(
                        "verbs.toml: first guess `{phrase}` is a verb or alias, repeats, or is not one or two lowercase words"
                    ));
                }
            }
            if g.words.is_empty() {
                return Err(format!(
                    "verbs.toml: first guess `{}` has no words",
                    g.command
                ));
            }
            self.check_command(&g.command)
                .map_err(|why| format!("verbs.toml: first guess `{}`: {why}", g.command))?;
            if !g.command.contains('<') && !self.only_reads(&g.command) {
                return Err(format!(
                    "verbs.toml: first guess `{}` could write if it ran as printed; keep a <placeholder> in it",
                    g.command
                ));
            }
        }
        for e in &self.global.events {
            if self.event(e).is_none() {
                return Err(format!("verbs.toml: global event `{e}` is undeclared"));
            }
        }
        for e in &self.daemon.events {
            if self.event(e).is_none() {
                return Err(format!("verbs.toml: daemon event `{e}` is undeclared"));
            }
        }
        let d = &self.daemon;
        let plain_filename = |name: &str| {
            !name.is_empty() && name != "." && name != ".." && !name.contains(['/', '\\', '\0'])
        };
        if d.protocol < 1
            || d.max_frame_bytes == 0
            || u32::try_from(d.max_frame_bytes).is_err()
            || d.idle_timeout_ms == 0
            || d.idle_timeout_ms.checked_mul(1_000_000).is_none()
            || d.request_timeout_ms == 0
            || d.request_timeout_ms.checked_mul(1_000_000).is_none()
            || d.tick_ns == 0
            || d.sweep_batch == 0
            || d.sweep_batch > fa_model::limits::MAX_BATCH_ENTRIES
            || !plain_filename(&d.socket)
            || !plain_filename(&d.lease)
            || d.socket == d.lease
        {
            return Err(
                "verbs.toml: daemon: protocol ≥ 1, a frame limit that fits the 4-byte prefix, non-zero idle, request and tick intervals (idle/request milliseconds must fit nanoseconds), sweep_batch within the model batch limit, and two distinct plain file names".into(),
            );
        }
        for e in &self.events {
            if !self.global.events.contains(&e.name)
                && !self.daemon.events.contains(&e.name)
                && self.emitters(&e.name).is_empty()
            {
                return Err(format!(
                    "verbs.toml: event `{}` is emitted by no verb (dead schema)",
                    e.name
                ));
            }
            if e.fields
                .iter()
                .any(|f| f.name == self.envelope.discriminator)
            {
                return Err(format!(
                    "verbs.toml: event `{}` declares the discriminator as a field",
                    e.name
                ));
            }
        }
        for s in &self.shapes {
            if self.events.iter().any(|e| e.name == s.name) {
                return Err(format!(
                    "verbs.toml: `{}` is both an event and a shape",
                    s.name
                ));
            }
        }
        // The envelope (plan Appendix D): this binary's version, exactly the
        // fields it writes, the event's fields under `data`, `book` and
        // `coordinate` nullable (a book event tightens both), and frames that
        // are bookless events.
        let env = &self.envelope;
        let env_names: Vec<&str> = env.fields.iter().map(|f| f.name.as_str()).collect();
        if env.version != ENVELOPE_VERSION || env_names != ENVELOPE_FIELDS || env.payload != PAYLOAD
        {
            return Err(format!(
                "verbs.toml: envelope: version {ENVELOPE_VERSION} (this binary's), payload `{PAYLOAD}`, and exactly the fields {ENVELOPE_FIELDS:?}"
            ));
        }
        for name in BOOK_FIELDS {
            if !env
                .fields
                .iter()
                .any(|f| f.name == *name && matches!(f.ty, Type::Nullable(_)))
            {
                return Err(format!("verbs.toml: envelope: `{name}` must be nullable"));
            }
        }
        for frame in &env.frames {
            if !self.event(frame).is_some_and(|e| !e.book) {
                return Err(format!(
                    "verbs.toml: envelope frame `{frame}` is not a bookless event"
                ));
            }
        }
        if self.global.correction_distance > 2 {
            return Err("verbs.toml: global: correction_distance is at most 2".into());
        }
        // A flag alias is a new spelling of a registered flag or switch: it
        // names no flag itself, starts with `--`, and appears once.
        let registered: BTreeSet<&str> = self
            .value_flags()
            .into_iter()
            .chain(self.switches())
            .collect();
        let mut seen_aliases = BTreeSet::new();
        for (alias, flag) in &self.global.flag_aliases {
            let alias_body = alias.strip_prefix("--").unwrap_or("");
            if alias_body.is_empty()
                || !alias_body
                    .bytes()
                    .all(|b| b.is_ascii_lowercase() || b == b'-')
                || registered.contains(alias.as_str())
            {
                return Err(format!(
                    "verbs.toml: global: flag alias `{alias}` must be a new `--` spelling, not a registered flag"
                ));
            }
            if !registered.contains(flag.as_str()) {
                return Err(format!(
                    "verbs.toml: global: flag alias `{alias}` names unregistered flag `{flag}`"
                ));
            }
            if !seen_aliases.insert(alias.as_str()) {
                return Err(format!("verbs.toml: global: flag alias `{alias}` repeats"));
            }
        }
        for v in &self.verbs {
            if let Some(default) = &v.default_subcommand
                && !v.subcommands.contains(default)
            {
                return Err(format!(
                    "verbs.toml: verb {}: default_subcommand `{default}` is not one of its subcommands",
                    v.name
                ));
            }
        }
        // A dangerous operation is a real verb (and one of its subcommands
        // exactly when it has them) that can exit 7, with a safe
        // alternative; one row per (verb, subcommand, condition).
        let mut dangerous_rows = BTreeSet::new();
        for d in &self.dangerous {
            let verb = self
                .verb(&d.verb)
                .ok_or_else(|| format!("verbs.toml: dangerous names unknown verb `{}`", d.verb))?;
            let subcommand_ok = match &d.subcommand {
                None => verb.subcommands.is_empty(),
                Some(s) => verb.subcommands.contains(s),
            };
            if !subcommand_ok
                || !verb.exits.contains(&7)
                || d.safe.is_empty()
                || !dangerous_rows.insert((
                    d.verb.as_str(),
                    d.subcommand.as_deref(),
                    d.condition.text(),
                ))
            {
                return Err(format!(
                    "verbs.toml: dangerous {} {:?}: a subcommand exactly when the verb has them, exit 7 among its exits, a safe alternative, no repeat",
                    d.verb, d.subcommand
                ));
            }
        }
        for n in &self.next_actions {
            if self.event(&n.after).is_none()
                || env.frames.contains(&n.after)
                || !n.command.starts_with("fa ")
                || n.command.contains("--book")
                || n.why.is_empty()
            {
                return Err(format!(
                    "verbs.toml: next_action after `{}`: a robot-mode event, an `fa …` command without --book, and why",
                    n.after
                ));
            }
        }
        let envelope_schema = self.envelope_schema();
        for schema in self
            .events
            .iter()
            .chain(&self.shapes)
            .chain([&envelope_schema])
        {
            let mut refs = Vec::new();
            for f in &schema.fields {
                f.ty.shapes(&mut refs);
            }
            if let Some(missing) = refs.iter().find(|r| self.shape(r).is_none()) {
                return Err(format!(
                    "verbs.toml: `{}` names undeclared shape `{missing}`",
                    schema.name
                ));
            }
        }
        let mut roots: Vec<&Schema> = self.events.iter().collect();
        roots.push(&envelope_schema);
        let reachable: BTreeSet<&str> = self
            .closure(&roots)
            .iter()
            .map(|s| s.name.as_str())
            .collect();
        if let Some(dead) = self
            .shapes
            .iter()
            .find(|s| !reachable.contains(s.name.as_str()))
        {
            return Err(format!(
                "verbs.toml: shape `{}` is referenced by no event (dead schema)",
                dead.name
            ));
        }
        Ok(())
    }

    /// The envelope's fields as a schema (shape reachability, docs).
    fn envelope_schema(&self) -> Schema {
        Schema {
            name: "envelope".into(),
            doc: self.envelope.description.clone(),
            book: false,
            fields: self.envelope.fields.clone(),
        }
    }

    /// Whether `event` is a wire frame (no envelope).
    #[must_use]
    pub fn is_frame(&self, event: &str) -> bool {
        self.envelope.frames.iter().any(|f| f == event)
    }

    /// The top-level envelope fields one robot-mode line of `event` carries
    /// beside `event` and `data`, with `book` and `coordinate` never null on
    /// an event about a book. A wire frame carries none.
    #[must_use]
    pub fn envelope_fields(&self, event: &Schema) -> Vec<Field> {
        if self.is_frame(&event.name) {
            return Vec::new();
        }
        self.envelope
            .fields
            .iter()
            .map(|f| match &f.ty {
                Type::Nullable(inner) if event.book && BOOK_FIELDS.contains(&f.name.as_str()) => {
                    Field {
                        name: f.name.clone(),
                        type_text: f.type_text.trim_end_matches('?').to_string(),
                        ty: (**inner).clone(),
                    }
                }
                _ => f.clone(),
            })
            .collect()
    }

    /// The dangerous-operation rows for one verb and subcommand (`None` for
    /// a verb without subcommands), in registry order.
    pub fn dangerous_for<'a>(
        &'a self,
        verb: &'a str,
        subcommand: Option<&'a str>,
    ) -> impl Iterator<Item = &'a Dangerous> + 'a {
        self.dangerous
            .iter()
            .filter(move |d| d.verb == verb && d.subcommand.as_deref() == subcommand)
    }

    /// The commands an agent usually runs after `event`, in registry order.
    pub fn next_actions_for<'a>(
        &'a self,
        event: &'a str,
    ) -> impl Iterator<Item = &'a NextAction> + 'a {
        self.next_actions.iter().filter(move |n| n.after == event)
    }

    /// The operations in `required` (verb, subcommand, condition) that have
    /// no dangerous row: the dangerous-operation table test fails on any.
    #[must_use]
    pub fn ungated<'a>(
        &self,
        required: &[(&'a str, Option<&'a str>, &'a str)],
    ) -> Vec<(&'a str, Option<&'a str>, &'a str)> {
        required
            .iter()
            .copied()
            .filter(|(verb, sub, condition)| {
                !self
                    .dangerous_for(verb, *sub)
                    .any(|d| d.condition.text() == *condition)
            })
            .collect()
    }

    #[must_use]
    pub fn verb(&self, name: &str) -> Option<&Verb> {
        self.verbs.iter().find(|v| v.name == name)
    }

    /// Whether a command names a verb and gives nothing of what the verb
    /// cannot run without: `fa post`, `fa document add --json`. `words` are
    /// its positionals with aliases expanded and `flags` its flags and
    /// switches; any flag beyond the global ones counts as given, and so does
    /// `--grant`, which `fa checkpoint create` cannot run without. `--help`
    /// runs on every verb as it stands.
    pub fn lacks_input<'a>(
        &self,
        words: &[String],
        mut flags: impl Iterator<Item = &'a String>,
    ) -> bool {
        let global = |f: &String| {
            !matches!(f.as_str(), "--help" | "--grant")
                && (self.global.flags.contains(f) || self.global.switches.contains(f))
        };
        flags.all(global)
            && words
                .first()
                .and_then(|name| self.verb(name))
                .is_some_and(|verb| verb.needs_more_than(words))
    }

    #[must_use]
    pub fn alias(&self, name: &str) -> Option<&Alias> {
        self.aliases.iter().find(|a| a.name == name)
    }

    /// The command words with a registered alias expanded in the verb
    /// position (plan §15.3: the spellings agents try first). A two-word
    /// alias (`book verify`) is matched before a one-word one; words without
    /// an alias come back unchanged. It is a registered synonym, never a
    /// guessed correction.
    #[must_use]
    pub fn expand_alias<S: AsRef<str>>(&self, words: &[S]) -> Vec<String> {
        match self.leading_alias(words) {
            Some((a, used)) => a
                .expands
                .iter()
                .cloned()
                .chain(words.iter().skip(used).map(|w| w.as_ref().to_string()))
                .collect(),
            None => words.iter().map(|w| w.as_ref().to_string()).collect(),
        }
    }

    /// The alias in the verb position and the number of words that spell it.
    pub fn leading_alias<S: AsRef<str>>(&self, words: &[S]) -> Option<(&Alias, usize)> {
        let two = match words {
            [first, second, ..] => self.alias(&format!("{} {}", first.as_ref(), second.as_ref())),
            _ => None,
        };
        two.map(|alias| (alias, 2)).or_else(|| {
            let alias = self.alias(words.first()?.as_ref())?;
            Some((alias, 1))
        })
    }

    /// The command in the words the caller typed: an alias by its own name,
    /// else the verb, followed by the subcommand where one was typed.
    #[must_use]
    pub fn typed_command<S: AsRef<str>>(&self, words: &[S]) -> String {
        let name = match self.leading_alias(words) {
            Some((alias, _)) if alias.expands.len() > 1 => return alias.name.clone(),
            Some((alias, _)) => alias.name.as_str(),
            None => words.first().map_or("", AsRef::as_ref),
        };
        match self.expand_alias(words).as_slice() {
            [verb, sub, ..]
                if self
                    .verb(verb)
                    .is_some_and(|verb| verb.subcommands.contains(sub)) =>
            {
                format!("{name} {sub}")
            }
            _ => name.to_string(),
        }
    }

    /// The command to name for words that are no verb and no alias but have a
    /// usual meaning here (`init`, `list accounts`, `balance_sheet`). Two
    /// words are looked up before one. The caller prints it, never runs it.
    #[must_use]
    pub fn first_guess<S: AsRef<str>>(&self, words: &[S]) -> Option<&str> {
        let spell = |w: &S| w.as_ref().to_ascii_lowercase().replace('_', "-");
        let lookup = |phrase: &str| {
            self.first_guesses
                .iter()
                .find(|g| g.words.iter().any(|w| w == phrase))
                .map(|g| g.command.as_str())
        };
        let (first, rest) = words.split_first()?;
        let first = spell(first);
        rest.first()
            .and_then(|second| lookup(&format!("{first} {}", spell(second))))
            .or_else(|| lookup(&first))
    }

    /// Whether `line` is an `fa` command this registry has: its verb, its
    /// subcommand and each flag. Placeholders (`<code>`) are not checked.
    fn check_command(&self, line: &str) -> Result<(), String> {
        let mut words = line.split_whitespace();
        if words.next() != Some("fa") {
            return Err("an `fa …` command".into());
        }
        let words: Vec<&str> = words.collect();
        let first = *words.first().ok_or("names no command")?;
        let verb = if first.starts_with("--") {
            None
        } else {
            let verb = self
                .verb(first)
                .ok_or_else(|| format!("`{first}` is not a verb"))?;
            let sub = words.get(1).copied().unwrap_or_default();
            if !verb.subcommands.is_empty() && !verb.subcommands.iter().any(|s| s == sub) {
                return Err(format!("`{first}` has no subcommand `{sub}`"));
            }
            Some(verb)
        };
        for flag in words.iter().filter(|w| w.starts_with("--")) {
            let global = &self.global;
            if !global
                .flags
                .iter()
                .chain(&global.switches)
                .any(|f| f == flag)
                && !verb.is_some_and(|v| v.takes(words.get(1).copied(), flag))
            {
                return Err(format!("`{flag}` is not a flag of `{line}`"));
            }
        }
        Ok(())
    }

    /// Whether `line` needs nothing but read or verify on the bound route. A
    /// command that names no verb (`fa --version`) reads nothing.
    fn only_reads(&self, line: &str) -> bool {
        let words: Vec<&str> = line.split_whitespace().skip(1).collect();
        let positional = |i: usize| words.get(i).copied().filter(|w| !w.starts_with("--"));
        let Some(verb) = positional(0) else {
            return true;
        };
        let value = |flag: &str| {
            let at = words.iter().position(|w| *w == flag)?;
            words.get(at + 1).map(ToString::to_string)
        };
        self.bound_rule(
            verb,
            positional(1),
            positional(2),
            &|flag| words.contains(&flag),
            &value,
        )
        .is_some_and(|(_, rule)| rule.ops.iter().all(|op| op == "read" || op == "verify"))
    }

    /// The registered flag a flag alias stands for.
    #[must_use]
    pub fn flag_alias(&self, name: &str) -> Option<&str> {
        self.global
            .flag_aliases
            .iter()
            .find(|(alias, _)| alias == name)
            .map(|(_, flag)| flag.as_str())
    }

    #[must_use]
    pub fn event(&self, name: &str) -> Option<&Schema> {
        self.events.iter().find(|e| e.name == name)
    }

    #[must_use]
    pub fn shape(&self, name: &str) -> Option<&Schema> {
        self.shapes.iter().find(|s| s.name == name)
    }

    /// The verbs that emit `event`, in registry order.
    #[must_use]
    pub fn emitters(&self, event: &str) -> Vec<&str> {
        self.verbs
            .iter()
            .filter(|v| v.events.iter().any(|e| e == event))
            .map(|v| v.name.as_str())
            .collect()
    }

    /// Every flag that takes a value, global or any verb's, sorted.
    #[must_use]
    pub fn value_flags(&self) -> Vec<&str> {
        let set: BTreeSet<&str> = self
            .global
            .flags
            .iter()
            .chain(self.verbs.iter().flat_map(|v| &v.flags))
            .map(String::as_str)
            .collect();
        set.into_iter().collect()
    }

    /// Every switch, global or any verb's, sorted.
    #[must_use]
    pub fn switches(&self) -> Vec<&str> {
        let set: BTreeSet<&str> = self
            .global
            .switches
            .iter()
            .chain(self.verbs.iter().flat_map(|v| &v.switches))
            .map(String::as_str)
            .collect();
        set.into_iter().collect()
    }

    /// The shapes `roots` reference, transitively, in registry order.
    #[must_use]
    pub fn closure(&self, roots: &[&Schema]) -> Vec<&Schema> {
        let mut seen: BTreeSet<&str> = BTreeSet::new();
        let mut queue: Vec<&Schema> = roots.to_vec();
        while let Some(schema) = queue.pop() {
            let mut refs = Vec::new();
            for f in &schema.fields {
                f.ty.shapes(&mut refs);
            }
            for r in refs {
                if seen.insert(r)
                    && let Some(s) = self.shape(r)
                {
                    queue.push(s);
                }
            }
        }
        self.shapes
            .iter()
            .filter(|s| seen.contains(s.name.as_str()))
            .collect()
    }

    /// Check one robot-mode stdout line (plan Appendix D): a JSON object
    /// whose discriminator names a declared event, carrying exactly the
    /// envelope's fields (`v` the envelope version; `book` and `coordinate`
    /// set on an event about a book) and, under `data`, exactly that event's
    /// fields, each of its declared type. A wire frame is flat: its own
    /// fields beside the discriminator. Returns the event name.
    pub fn check_line<'a>(&'a self, line: &str) -> Result<&'a str, String> {
        let value = json::parse(line).map_err(|e| format!("not JSON ({e}): {line}"))?;
        let Json::Obj(fields) = &value else {
            return Err(format!("not a JSON object: {line}"));
        };
        let disc_count = fields
            .iter()
            .filter(|(k, _)| *k == self.envelope.discriminator)
            .count();
        if disc_count != 1 {
            return Err(format!(
                "expected exactly one `{}` field (found {disc_count}): {line}",
                self.envelope.discriminator
            ));
        }
        let name = value
            .get(&self.envelope.discriminator)
            .and_then(Json::as_str)
            .ok_or_else(|| format!("no `{}` string: {line}", self.envelope.discriminator))?;
        let event = self
            .event(name)
            .ok_or_else(|| format!("undeclared event `{name}`: {line}"))?;
        let rest: Vec<(String, Json)> = fields
            .iter()
            .filter(|(k, _)| *k != self.envelope.discriminator)
            .cloned()
            .collect();
        if self.is_frame(name) {
            let mut frame_fields = event.fields.clone();
            if name == "fad_request" && rest.iter().any(|(k, _)| k == "work_witness") {
                frame_fields.push(Field {
                    name: "work_witness".into(),
                    type_text: "bool".into(),
                    ty: Type::Scalar(Scalar::Bool),
                });
            }
            // A token session's named --files root (fa-smz9), like
            // `work_witness` sent only when there is one.
            if name == "fad_request" && rest.iter().any(|(k, _)| k == "files") {
                frame_fields.push(Field {
                    name: "files".into(),
                    type_text: "string".into(),
                    ty: Type::Scalar(Scalar::String),
                });
            }
            self.check_fields(&frame_fields, &rest, name)
                .map_err(|e| format!("{e}\n  in: {line}"))?;
            return Ok(&event.name);
        }
        let mut top = self.envelope_fields(event);
        top.push(Field {
            name: self.envelope.payload.clone(),
            type_text: "object".into(),
            ty: Type::Object,
        });
        let has_work = rest.iter().any(|(k, _)| k == "work");
        if has_work {
            top.push(Field {
                name: "work".into(),
                type_text: "object".into(),
                ty: Type::Object,
            });
        }
        self.check_fields(&top, &rest, name)
            .map_err(|e| format!("{e}\n  in: {line}"))?;
        if has_work {
            let Some(Json::Obj(work_fields)) = value.get("work") else {
                return Err(format!("{name}.work is not an object\n  in: {line}"));
            };
            let work_schema = [
                Field {
                    name: "posture".into(),
                    type_text: "string".into(),
                    ty: Type::Scalar(Scalar::String),
                },
                Field {
                    name: "rows_read".into(),
                    type_text: "int".into(),
                    ty: Type::Scalar(Scalar::Int),
                },
                Field {
                    name: "rows_hashed".into(),
                    type_text: "int".into(),
                    ty: Type::Scalar(Scalar::Int),
                },
                Field {
                    name: "staged_bytes".into(),
                    type_text: "int".into(),
                    ty: Type::Scalar(Scalar::Int),
                },
                Field {
                    name: "point_reads".into(),
                    type_text: "int".into(),
                    ty: Type::Scalar(Scalar::Int),
                },
                Field {
                    name: "witnesses".into(),
                    type_text: "int".into(),
                    ty: Type::Scalar(Scalar::Int),
                },
                Field {
                    name: "vertex_scans".into(),
                    type_text: "int".into(),
                    ty: Type::Scalar(Scalar::Int),
                },
                Field {
                    name: "scanned_rows".into(),
                    type_text: "int".into(),
                    ty: Type::Scalar(Scalar::Int),
                },
                Field {
                    name: "edge_scans".into(),
                    type_text: "int".into(),
                    ty: Type::Scalar(Scalar::Int),
                },
                Field {
                    name: "scanned_edges".into(),
                    type_text: "int".into(),
                    ty: Type::Scalar(Scalar::Int),
                },
                Field {
                    name: "register_cell_touches".into(),
                    type_text: "int".into(),
                    ty: Type::Scalar(Scalar::Int),
                },
                Field {
                    name: "verify_cells_checked".into(),
                    type_text: "int".into(),
                    ty: Type::Scalar(Scalar::Int),
                },
                Field {
                    name: "verify_legs_folded".into(),
                    type_text: "int".into(),
                    ty: Type::Scalar(Scalar::Int),
                },
                Field {
                    name: "snapshot_frontier_scans".into(),
                    type_text: "int".into(),
                    ty: Type::Scalar(Scalar::Int),
                },
            ];
            self.check_fields(&work_schema, work_fields, &format!("{name}.work"))
                .map_err(|e| format!("{e}\n  in: {line}"))?;
        }
        let Some(Json::Obj(data)) = value.get(&self.envelope.payload) else {
            return Err(format!(
                "{name}.{} is not an object\n  in: {line}",
                self.envelope.payload
            ));
        };
        self.check_fields(
            &event.fields,
            data,
            &format!("{name}.{}", self.envelope.payload),
        )
        .map_err(|e| format!("{e}\n  in: {line}"))?;
        if value.get("v") != Some(&Json::Int(self.envelope.version)) {
            return Err(format!(
                "{name}.v is not the envelope version {}\n  in: {line}",
                self.envelope.version
            ));
        }
        Ok(&event.name)
    }

    fn check_fields(
        &self,
        declared: &[Field],
        actual: &[(String, Json)],
        at: &str,
    ) -> Result<(), String> {
        let want: BTreeSet<&str> = declared.iter().map(|f| f.name.as_str()).collect();
        let have: BTreeSet<&str> = actual.iter().map(|(k, _)| k.as_str()).collect();
        if want != have || have.len() != actual.len() {
            return Err(format!(
                "{at}: fields {have:?} (with {} entries) differ from the schema's {want:?}",
                actual.len()
            ));
        }
        for f in declared {
            let v = actual
                .iter()
                .find(|(k, _)| *k == f.name)
                .map(|(_, v)| v)
                .ok_or_else(|| format!("{at}.{}: missing", f.name))?;
            self.check_value(&f.ty, v, &format!("{at}.{}", f.name))?;
        }
        Ok(())
    }

    fn check_value(&self, ty: &Type, v: &Json, at: &str) -> Result<(), String> {
        let ok = match (ty, v) {
            (Type::Any, _) => true,
            (Type::Nullable(_), Json::Null) => true,
            (Type::Nullable(t), v) => return self.check_value(t, v, at),
            (Type::Object, Json::Obj(_)) => true,
            (Type::Array(t), Json::Arr(items)) => {
                for (i, item) in items.iter().enumerate() {
                    self.check_value(t, item, &format!("{at}[{i}]"))?;
                }
                true
            }
            (Type::Shape(name), Json::Obj(fields)) => {
                let shape = self
                    .shape(name)
                    .ok_or_else(|| format!("{at}: undeclared shape `{name}`"))?;
                return self.check_fields(&shape.fields, fields, at);
            }
            (Type::Scalar(s), v) => scalar_admits(*s, v),
            _ => false,
        };
        if ok {
            Ok(())
        } else {
            Err(format!("{at}: {} is not a {ty:?}", v.render()))
        }
    }
}

fn scalar_admits(s: Scalar, v: &Json) -> bool {
    match (s, v) {
        (Scalar::String | Scalar::Text, Json::Str(_)) | (Scalar::Int, Json::Int(_)) => true,
        (Scalar::Bool, Json::Bool(_)) => true,
        (Scalar::Seq, Json::Int(n)) => u64::try_from(*n).is_ok(),
        (Scalar::Hex, Json::Str(t)) => {
            !t.is_empty()
                && t.bytes()
                    .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
        }
        (Scalar::Date, Json::Str(t)) => {
            let b = t.as_bytes();
            if b.len() != 10
                || !b.iter().enumerate().all(|(i, c)| {
                    if i == 4 || i == 7 {
                        *c == b'-'
                    } else {
                        c.is_ascii_digit()
                    }
                })
            {
                return false;
            }
            let Ok(year) = t[0..4].parse::<u16>() else {
                return false;
            };
            let Ok(month) = t[5..7].parse::<u8>() else {
                return false;
            };
            let Ok(day) = t[8..10].parse::<u8>() else {
                return false;
            };
            let max_day = match month {
                1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
                4 | 6 | 9 | 11 => 30,
                2 => {
                    let leap = (year % 4 == 0 && year % 100 != 0) || year % 400 == 0;
                    if leap { 29 } else { 28 }
                }
                _ => 0,
            };
            year >= 1 && day >= 1 && day <= max_day
        }
        (Scalar::Amount, Json::Str(t)) => {
            let Some((number, unit)) = t.split_once(' ') else {
                return false;
            };
            let digits = number.strip_prefix('-').unwrap_or(number);
            let (whole, frac) = digits.split_once('.').unwrap_or((digits, "0"));
            let (code, version_ok) = match unit.split_once("@v") {
                Some((code, ver)) => (
                    code,
                    !ver.is_empty()
                        && ver.bytes().all(|b| b.is_ascii_digit())
                        && ver.parse::<u16>().is_ok(),
                ),
                None => (unit, true),
            };
            !whole.is_empty()
                && !frac.is_empty()
                && whole.bytes().all(|b| b.is_ascii_digit())
                && frac.bytes().all(|b| b.is_ascii_digit())
                && version_ok
                && !code.is_empty()
                && code.len() <= 64
                && !code.contains("@v")
                && !code.chars().any(|c| c.is_whitespace() || c.is_control())
        }
        _ => false,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_embedded_registry_is_valid_and_consistent_with_the_exit_codes() {
        let r = registry().expect("verbs.toml");
        let exits = fa_registry::ExitCodes::embedded().expect("exit_codes.toml");
        for v in &r.verbs {
            for code in &v.exits {
                assert!(
                    exits.rows.iter().any(|row| row.code == *code),
                    "verb {} names exit {code}, which exit_codes.toml lacks",
                    v.name
                );
            }
        }
        // One error event for every non-zero exit (Appendix D), and every
        // exit class the binary can name is a row of exit_codes.toml.
        let error = r.event("error").expect("the error event");
        for field in ["class", "exit", "refusal_id"] {
            assert!(error.fields.iter().any(|f| f.name == field), "{field}");
        }
        for gone in ["usage_error", "refusal", "verification_failed"] {
            assert!(r.event(gone).is_none(), "{gone} is folded into error");
        }
        assert!(exits.rows.iter().any(|row| row.name == "usage"));
        assert!(r.value_flags().contains(&"--book"));
        assert!(r.switches().contains(&"--json"));
    }

    fn with(edit: impl Fn(&str) -> String) -> Result<Registry, String> {
        let edited = edit(SOURCE);
        assert_ne!(
            edited, SOURCE,
            "a planted mutation must change the registry text"
        );
        Registry::parse(&edited)
    }

    #[test]
    fn an_alias_expands_in_the_verb_position_two_words_first() {
        let r = registry().expect("verbs.toml");
        let words = |line: &str| r.expand_alias(&line.split(' ').collect::<Vec<_>>());
        assert_eq!(words("book verify --json"), ["verify", "book", "--json"]);
        assert_eq!(words("cap list"), ["capability", "list"]);
        assert_eq!(
            words("import qbo statement.qbo"),
            ["bank", "import", "qbo", "statement.qbo"]
        );
        assert_eq!(
            words("import receipt id"),
            ["document", "import", "receipt", "id"]
        );
        assert_eq!(
            words("revalue --period P"),
            ["fx", "revalue", "--period", "P"]
        );
        // Not an alias: unchanged, including a registered verb whose second
        // word is a real subcommand, and an alias name past the verb slot.
        assert_eq!(words("book info"), ["book", "info"]);
        assert_eq!(words("tb cap"), ["tb", "cap"]);
        assert_eq!(r.expand_alias::<&str>(&[]), Vec::<String>::new());
    }

    #[test]
    fn a_first_guess_names_a_registered_command_two_words_first() {
        let r = registry().expect("verbs.toml");
        let guess = |line: &str| r.first_guess(&line.split(' ').collect::<Vec<_>>());
        assert_eq!(guess("status"), Some("fa triage"));
        assert_eq!(guess("accounts"), Some("fa chart list"));
        // Two words before one, and the spelling an agent carries over from
        // a field name or another program.
        assert_eq!(guess("list accounts"), Some("fa chart list"));
        assert_eq!(guess("list"), None);
        assert_eq!(guess("balance_sheet"), guess("Balance-Sheet"));
        assert!(guess("balance_sheet").is_some_and(|c| c.contains("statement balance-sheet")));
        // The first word may be a verb, when the second is no subcommand of it.
        assert!(guess("close month").is_some_and(|c| c.contains("bookkeeping month")));
        assert_eq!(guess("close"), None);
        // Only the verb position counts, and nothing is guessed from a near
        // spelling.
        assert_eq!(guess("frobnicate status"), None);
        assert_eq!(guess("statsu"), None);
        assert_eq!(r.first_guess::<&str>(&[]), None);
    }

    #[test]
    fn registry_names_are_lowercase_words_with_digits_after_the_first_letter() {
        for good in ["gate_g1", "fad_request", "v", "next_actions"] {
            assert!(is_name(good), "{good}");
        }
        for bad in ["", "1gate", "_x", "Gate", "gate-g1", "gate g1"] {
            assert!(!is_name(bad), "{bad:?}");
        }
    }

    #[test]
    fn inconsistent_registries_are_refused() {
        let cases: Vec<(&str, Result<Registry, String>)> = vec![
            (
                "zero client request timeout",
                with(|s| s.replace("request_timeout_ms = 300000", "request_timeout_ms = 0")),
            ),
            (
                "client request timeout exceeds the monotonic clock",
                with(|s| {
                    s.replace(
                        "request_timeout_ms = 300000",
                        "request_timeout_ms = 18446744073709551615",
                    )
                }),
            ),
            (
                "alias to a missing verb",
                with(|s| s.replace("expands = [\"tb\"]", "expands = [\"tbx\"]")),
            ),
            (
                "alias to an unknown nested action",
                with(|s| {
                    s.replace(
                        "expands = [\"bank\", \"import\", \"qbo\"]",
                        "expands = [\"bank\", \"import\", \"typo\"]",
                    )
                }),
            ),
            (
                "nested action with an unknown parent",
                with(|s| s.replace("\"import qbo\",", "\"typo qbo\",")),
            ),
            (
                "subcommand alias beginning with a digit",
                with(|s| s.replace("name = \"import bai2\"", "name = \"import 2bai\"")),
            ),
            (
                "a two-word alias that shadows a subcommand",
                with(|s| s.replace("name = \"book verify\"", "name = \"book info\"")),
            ),
            (
                "a two-word alias over a verb's positional argument",
                with(|s| s.replace("name = \"book verify\"", "name = \"tb verify\"")),
            ),
            (
                "an alias of three words",
                with(|s| s.replace("name = \"book verify\"", "name = \"book verify all\"")),
            ),
            (
                "an alias with an empty word",
                with(|s| s.replace("name = \"book verify\"", "name = \"book  verify\"")),
            ),
            (
                "undeclared shape",
                with(|s| s.replace("\"rows:[tb_row]\"", "\"rows:[tb_rows]\"")),
            ),
            (
                "dead event",
                with(|s| {
                    s.replace("events = [\"approved\"]", "events = []")
                        .replace("\"approved\", ", "")
                        .replace(", \"approved\"", "")
                }),
            ),
            (
                "flag that is both a value flag and a switch",
                with(|s| {
                    // tb's own switches row (whose flags change) becomes
                    // ["--period"], a flag tb already takes as a value.
                    let verb = s.find("name = \"tb\"").expect("the tb verb");
                    let row = verb + s[verb..].find("\nswitches = [").expect("tb switches");
                    let end = row + 1 + s[row + 1..].find('\n').expect("row end");
                    format!("{}\nswitches = [\"--period\"]{}", &s[..row], &s[end..])
                }),
            ),
            (
                "duplicate verb",
                with(|s| s.replace("name = \"reserve\"", "name = \"post\"")),
            ),
            (
                "unknown type",
                with(|s| s.replace("\"balanced:bool\"", "\"balanced:boolean?\"")),
            ),
            (
                "exit 1",
                // Plant exit 1 in the first verb's exit set; anchored on the
                // row shape, not on one verb's exact exits, which change.
                with(|s| s.replacen("\nexits = [0, ", "\nexits = [0, 1, ", 1)),
            ),
            (
                "an envelope without warnings",
                with(|s| s.replace("\"warnings:[string]\", ", "")),
            ),
            (
                "a payload key other than data",
                with(|s| s.replace("payload = \"data\"", "payload = \"body\"")),
            ),
            (
                "a non-nullable envelope coordinate",
                with(|s| s.replace("\"coordinate:coordinate?\"", "\"coordinate:coordinate\"")),
            ),
            (
                "a non-nullable envelope book",
                with(|s| s.replace("\"book:hex?\", \"coordinate", "\"book:hex\", \"coordinate")),
            ),
            (
                "an envelope version this binary does not write",
                with(|s| s.replace("version = 1\npayload", "version = 2\npayload")),
            ),
            (
                "a dangerous row naming an unknown verb",
                with(|s| s.replace("verb = \"resolve\"", "verb = \"resolv\"")),
            ),
            (
                "a flag alias naming an unregistered flag",
                with(|s| s.replace("\"--robot=--json\"", "\"--robot=--jsonn\"")),
            ),
            (
                "a flag alias that is itself a registered flag",
                with(|s| s.replace("\"--robot=--json\"", "\"--period=--json\"")),
            ),
            (
                "a flag alias that is not `--alias=--flag`",
                with(|s| s.replace("\"--robot=--json\"", "\"--robot\"")),
            ),
            (
                "a default subcommand the verb does not have",
                with(|s| {
                    s.replace(
                        "default_subcommand = \"detail\"",
                        "default_subcommand = \"summary\"",
                    )
                }),
            ),
            (
                "a dangerous verb that cannot exit 7",
                with(|s| {
                    // `recover` shares this exit set, so find the registers
                    // verb's own row rather than the first match.
                    let exits = "exits = [0, 2, 4, 5, 7, 8]";
                    let verb = s.find("name = \"registers\"").expect("the registers verb");
                    let at = verb + s[verb..].find(exits).expect("the registers exit row");
                    format!(
                        "{}exits = [0, 2, 4, 5, 8]{}",
                        &s[..at],
                        &s[at + exits.len()..]
                    )
                }),
            ),
            (
                "a dangerous row with an unknown condition",
                with(|s| {
                    s.replace(
                        "condition = \"existing-cells\"",
                        "condition = \"sometimes\"",
                    )
                }),
            ),
            (
                "a next action that names a book path",
                with(|s| {
                    s.replace(
                        "command = \"fa tb --period <code> --json\"",
                        "command = \"fa tb --period <code> --book ./b --json\"",
                    )
                }),
            ),
            (
                "a correction distance past 2",
                with(|s| s.replace("correction_distance = 1", "correction_distance = 3")),
            ),
            (
                "a daemon socket path traversal",
                with(|s| s.replace("socket = \"fad.sock\"", "socket = \"..\"")),
            ),
            (
                "an empty daemon lease filename",
                with(|s| s.replace("lease = \"fad.lease\"", "lease = \"\"")),
            ),
            (
                "a daemon idle timeout overflowing nanoseconds",
                with(|s| {
                    s.replace(
                        "idle_timeout_ms = 30000",
                        "idle_timeout_ms = 18446744073709551615",
                    )
                }),
            ),
            (
                "a malformed flag alias spelling",
                with(|s| s.replace("\"--robot=--json\"", "\"--=--json\"")),
            ),
            (
                "a first guess that is a verb, so it is never reached",
                with(|s| s.replace("words = [\"status\"", "words = [\"triage\"")),
            ),
            (
                "a first guess that is an alias, so it is never reached",
                with(|s| s.replace("words = [\"status\"", "words = [\"journal\"")),
            ),
            (
                "a first guess that is a subcommand, so it is never reached",
                with(|s| s.replace("\"close month\"", "\"close status\"")),
            ),
            (
                "a first guess with two meanings",
                with(|s| s.replace("words = [\"status\"", "words = [\"accounts\"")),
            ),
            (
                "a first guess naming a missing verb",
                with(|s| s.replace("command = \"fa triage\"", "command = \"fa traige\"")),
            ),
            (
                "a first guess naming a missing subcommand",
                with(|s| s.replace("command = \"fa chart list\"", "command = \"fa chart lst\"")),
            ),
            (
                "a first guess naming a flag the command does not take",
                with(|s| {
                    s.replace(
                        "command = \"fa tb --period <code>\"",
                        "command = \"fa tb --periods <code>\"",
                    )
                }),
            ),
            (
                "a first guess that would write if it ran as printed",
                with(|s| {
                    s.replace(
                        "command = \"fa triage\"",
                        "command = \"fa registers advance\"",
                    )
                }),
            ),
        ];
        for (what, result) in cases {
            assert!(result.is_err(), "{what} was accepted");
        }
        // This is a well-formed event with no consumer. Appending it keeps
        // the control independent of how many real verbs emit approved.
        let orphan = r#"
[[event]]
name = "unreferenced_event"
book = true
doc = "Orphaned event for the dead-schema control."
fields = ["digest:hex"]
"#;
        let error = Registry::parse(&format!("{SOURCE}{orphan}"))
            .expect_err("a declared event with no producer");
        assert!(
            error.contains("event `unreferenced_event` is emitted by no verb"),
            "{error}"
        );
        // The unchanged source is the valid positive control.
        assert!(Registry::parse(SOURCE).is_ok());
    }

    const BOOK: &str = r#""0a1b""#;
    const COORDINATE: &str =
        r#"{"branch":"trunk","effective":"all","known_at":7,"time_evidence":null}"#;
    const RECORDED: &str =
        r#"{"entry_digest":"ab01","moved":null,"recorded_at":7,"requested":null,"vid":"00ff"}"#;

    /// One robot line (plan Appendix D): `data` (a JSON object) under
    /// `event`, with `book` and `coordinate` as given (JSON text).
    fn line(event: &str, data: &str, book: &str, coordinate: &str) -> String {
        format!(
            r#"{{"authority":{{"ops":null,"posture":"embedded-owner","principal":null,"profile":"Human"}},"book":{book},"certificate":null,"coordinate":{coordinate},"data":{data},"event":"{event}","next_actions":[],"v":1,"warnings":[]}}"#
        )
    }

    /// A line about the book `BOOK` at `COORDINATE`.
    fn booked(event: &str, data: &str) -> String {
        line(event, data, BOOK, COORDINATE)
    }

    /// The envelope (plan Appendix D) is part of every line's schema: an
    /// event about a book without its book or coordinate, payload fields
    /// outside `data`, a line without the envelope, a stale `v`, or a
    /// malformed next action fails `check_line`; a bookless event says null;
    /// the daemon's wire frames are flat.
    #[test]
    fn the_envelope_is_checked_on_every_line() {
        let r = registry().expect("verbs.toml");
        assert_eq!(r.check_line(&booked("recorded", RECORDED)), Ok("recorded"));
        // Planted negative: a handler that emits a book event without its
        // coordinate (null, or no key at all), or without its book, fails
        // the schema test.
        let null_coordinate = line("recorded", RECORDED, BOOK, "null");
        assert!(r.check_line(&null_coordinate).is_err(), "{null_coordinate}");
        let no_coordinate =
            booked("recorded", RECORDED).replace(&format!(r#""coordinate":{COORDINATE},"#), "");
        assert!(!no_coordinate.contains("coordinate"));
        assert!(r.check_line(&no_coordinate).is_err(), "{no_coordinate}");
        let null_book = line("recorded", RECORDED, "null", COORDINATE);
        assert!(r.check_line(&null_book).is_err(), "{null_book}");
        // The payload lives under `data`, nowhere else.
        let flat = r#"{"entry_digest":"ab01","event":"recorded","moved":null,"recorded_at":7,"requested":null,"vid":"00ff"}"#;
        assert!(r.check_line(flat).is_err(), "a line without the envelope");
        let no_data = booked("recorded", RECORDED).replace(&format!(r#""data":{RECORDED},"#), "");
        assert!(!no_data.contains("data"));
        assert!(r.check_line(&no_data).is_err(), "{no_data}");
        let beside = booked("recorded", RECORDED).replace(r#""v":1"#, r#""v":1,"vid":"00ff""#);
        assert!(r.check_line(&beside).is_err(), "{beside}");
        let dup_event = booked("recorded", RECORDED).replace(
            r#""event":"recorded""#,
            r#""event":"recorded","event":"error""#,
        );
        assert!(r.check_line(&dup_event).is_err(), "{dup_event}");
        let stale = booked("recorded", RECORDED).replace(r#""v":1"#, r#""v":2"#);
        assert!(r.check_line(&stale).is_err(), "{stale}");
        let half_action = booked("recorded", RECORDED).replace(
            r#""next_actions":[]"#,
            r#""next_actions":[{"command":"fa tb --json"}]"#,
        );
        assert!(r.check_line(&half_action).is_err(), "{half_action}");
        let with_action = booked("recorded", RECORDED).replace(
            r#""next_actions":[]"#,
            r#""next_actions":[{"command":"fa tb --json","why":"the trial balance"}]"#,
        );
        assert_eq!(r.check_line(&with_action), Ok("recorded"));
        // A bookless event: null is the honest book and coordinate; the one
        // error event carries the exit's class and the refusal id.
        let usage = r#"{"class":"usage","cite":null,"detail":null,"exit":2,"fix":"fa --help","message":"unknown command","refusal":null,"refusal_id":null}"#;
        assert_eq!(
            r.check_line(&line("error", usage, "null", "null")),
            Ok("error")
        );
        let refusal = r#"{"class":"safety","cite":"Appendix D FA-REF-007","detail":null,"exit":7,"fix":"fa period soft-close FY2026-P03","message":"not confirmed","refusal":{"alternatives":[],"code":"FA-REF-007","docs":"fa explain refusal FA-REF-007","exit":7,"fix":{"argv":["period","soft-close","FY2026-P03"],"command":"fa period soft-close FY2026-P03","or_field_change":null,"rerun_with":["--yes"],"text":"fa period soft-close FY2026-P03"},"id":"FA-REF-007:00112233445566ff","what_failed":"not confirmed","where":{},"why":{"cite":"Appendix D FA-REF-007"}},"refusal_id":"FA-REF-007"}"#;
        assert_eq!(r.check_line(&booked("error", refusal)), Ok("error"));
        // The Appendix D object is checked against its shape: a refusal
        // object without its structured fix is not an error event.
        let fixless = refusal.replace(r#""fix":{"argv":["period","soft-close","FY2026-P03"],"command":"fa period soft-close FY2026-P03","or_field_change":null,"rerun_with":["--yes"],"text":"fa period soft-close FY2026-P03"},"id""#, r#""id""#);
        assert!(
            r.check_line(&booked("error", &fixless)).is_err(),
            "{fixless}"
        );
        let classless = r#"{"cite":null,"detail":null,"exit":2,"fix":"fa --help","message":"unknown command","refusal":null,"refusal_id":null}"#;
        assert!(
            r.check_line(&line("error", classless, "null", "null"))
                .is_err()
        );
        // Wire frames are the daemon's protocol: flat, no envelope.
        let frame = r#"{"event":"fad_response","exit":0,"op":"run","stderr":"","stdout":"","v":1}"#;
        assert_eq!(r.check_line(frame), Ok("fad_response"));
        let wrapped = line(
            "fad_response",
            r#"{"exit":0,"op":"run","stderr":"","stdout":"","v":1}"#,
            "null",
            "null",
        );
        assert!(r.check_line(&wrapped).is_err(), "{wrapped}");
        // Every book event's envelope says so; no bookless one does.
        for e in &r.events {
            let types: Vec<(String, String)> = r
                .envelope_fields(e)
                .into_iter()
                .filter(|f| BOOK_FIELDS.contains(&f.name.as_str()))
                .map(|f| (f.name, f.type_text))
                .collect();
            let want: Vec<(String, String)> = match (r.is_frame(&e.name), e.book) {
                (true, _) => Vec::new(),
                (false, true) => vec![
                    ("book".into(), "hex".into()),
                    ("coordinate".into(), "coordinate".into()),
                ],
                (false, false) => vec![
                    ("book".into(), "hex?".into()),
                    ("coordinate".into(), "coordinate?".into()),
                ],
            };
            assert_eq!(types, want, "{}", e.name);
        }
    }

    #[test]
    fn check_line_admits_exactly_the_schema() {
        let r = registry().expect("verbs.toml");
        assert_eq!(r.check_line(&booked("recorded", RECORDED)), Ok("recorded"));
        let balanced = r#"{"entry_digest":"ab01","moved":"20.00 USD","recorded_at":7,"requested":"50.00 USD","vid":"00ff"}"#;
        assert_eq!(r.check_line(&booked("recorded", balanced)), Ok("recorded"));
        for (event, data) in [
            // a missing field, an extra field, a wrong type, a negative
            // sequence, an uppercase hex, a non-amount, an unknown event
            (
                "recorded",
                r#"{"entry_digest":"ab01","moved":null,"requested":null,"vid":"00ff"}"#,
            ),
            (
                "recorded",
                r#"{"entry_digest":"ab01","extra":1,"moved":null,"recorded_at":7,"requested":null,"vid":"00ff"}"#,
            ),
            (
                "recorded",
                r#"{"entry_digest":"ab01","moved":null,"recorded_at":"7","requested":null,"vid":"00ff"}"#,
            ),
            (
                "recorded",
                r#"{"entry_digest":"ab01","moved":null,"recorded_at":-1,"requested":null,"vid":"00ff"}"#,
            ),
            (
                "recorded",
                r#"{"entry_digest":"AB01","moved":null,"recorded_at":7,"requested":null,"vid":"00ff"}"#,
            ),
            (
                "recorded",
                r#"{"entry_digest":"ab01","moved":20,"recorded_at":7,"requested":null,"vid":"00ff"}"#,
            ),
            ("recorded_twice", "{}"),
        ] {
            let bad = booked(event, data);
            assert!(r.check_line(&bad).is_err(), "admitted {bad}");
        }
        assert!(r.check_line(r#"["recorded"]"#).is_err());
        let nested = r#"{"accounts":[{"code":"1000","leaf":true,"limit_scope":"lifetime","lower_bound":"0.00 USD","name":"Cash","type":"Asset","unit":"USD","upper_bound":null}]}"#;
        assert_eq!(r.check_line(&booked("accounts", nested)), Ok("accounts"));
        let nested_bad = r#"{"accounts":[{"code":"1000","leaf":"yes","limit_scope":null,"lower_bound":null,"name":"Cash","type":"Asset","unit":"USD","upper_bound":null}]}"#;
        assert!(r.check_line(&booked("accounts", nested_bad)).is_err());
        for (amount, ok) in [
            ("1500.00 USD", true),
            ("-2100.00 USD", true),
            ("1500 JPY", true),
            ("1.23 X-UNIT@v1", true),
            ("1.23 USD@v0", true),
            ("10.00 SHARE_A", true),
            ("0.000000 LCFS_CREDIT", true),
            ("1.00 LCFS CREDIT", false),
            ("1500.00", false),
            ("1500.00 ", false),
            ("1500.00 X UNIT", false),
            ("1500.00 USD\u{a0}", false),
            ("1500.00 USD@v", false),
            ("1500.00 USD@v+1", false),
            ("1500.00 USD@v99999", false),
            ("1500.00 USD@v1@v2", false),
            ("1500.00 @v1", false),
            ("1.5e3 USD", false),
            (" USD", false),
        ] {
            assert_eq!(
                scalar_admits(Scalar::Amount, &Json::Str(amount.into())),
                ok,
                "{amount}"
            );
        }
        for unit in fa_registry::units_embedded().unwrap() {
            let value = format!("0 {}", unit.code);
            assert!(
                scalar_admits(Scalar::Amount, &Json::Str(value)),
                "{}",
                unit.code
            );
        }
        assert!(scalar_admits(Scalar::Date, &Json::Str("2026-03-15".into())));
        assert!(scalar_admits(Scalar::Date, &Json::Str("2024-02-29".into())));
        assert!(scalar_admits(Scalar::Date, &Json::Str("2000-02-29".into())));
        for bad_date in [
            "2026-03-15T00:00",
            "0000-01-01",
            "2026-00-10",
            "2026-13-01",
            "2026-02-29",
            "1900-02-29",
            "2026-04-31",
            "2026-01-00",
        ] {
            assert!(
                !scalar_admits(Scalar::Date, &Json::Str(bad_date.into())),
                "accepted invalid date {bad_date}"
            );
        }
        let deep = format!(
            "{}string{}",
            "[".repeat(MAX_TYPE_DEPTH + 2),
            "]".repeat(MAX_TYPE_DEPTH + 2)
        );
        assert!(Type::parse(&deep).is_err());
    }
}

#[cfg(test)]
mod bound_tests {
    use super::*;

    /// The ops the embedded `[[bound]]` rules give a command line.
    fn ops(
        verb: &str,
        sub: Option<&str>,
        arg: Option<&str>,
        present: &[&str],
        values: &[(&str, &str)],
    ) -> Option<Vec<String>> {
        let reg = Registry::parse(SOURCE).expect("the embedded registry");
        let present = |flag: &str| present.contains(&flag);
        let value = |flag: &str| {
            values
                .iter()
                .find(|(f, _)| *f == flag)
                .map(|(_, v)| (*v).to_string())
        };
        reg.bound_rule(verb, sub, arg, &present, &value)
            .map(|(_, rule)| rule.ops.clone())
    }

    fn names(ops: &[&str]) -> Option<Vec<String>> {
        Some(ops.iter().map(|o| (*o).to_string()).collect())
    }

    #[test]
    fn the_first_matching_rule_decides_and_an_undecided_command_is_not_admitted() {
        assert_eq!(ops("post", None, None, &[], &[]), names(&["post"]));
        assert_eq!(ops("help", None, None, &[], &[]), names(&[]));
        assert_eq!(ops("unit", Some("list"), None, &[], &[]), names(&["read"]));
        assert_eq!(
            ops("unit", Some("add"), Some("XAU"), &[], &[]),
            names(&["read", "schema_change"])
        );
        assert_eq!(
            ops("unit", Some("version"), Some("USD"), &[], &[]),
            names(&["read", "schema_change"])
        );
        assert_eq!(
            ops("draft", Some("promote"), None, &[], &[]),
            names(&["approve"])
        );
        assert_eq!(
            ops("draft", Some("promote"), None, &["--expect-source"], &[]),
            names(&["approve", "read"])
        );
        // Planning matches the read rule before the transition's operation.
        // A commit names close or reopen for an issued operator token. An
        // issued Human operator runs period transitions (ead3caec5); a dry
        // run that consumes a plan needs `close`, and reopen is its own
        // operation. MCP privilege ceilings and independent confirmation are
        // checked by the CLI, not by this registry lookup. Commit inputs
        // cannot select read authority merely by adding a planning flag.
        for (subcommand, required) in [
            ("open", "close"),
            ("soft-close", "close"),
            ("close", "close"),
            ("lock", "close"),
            ("reopen", "reopen"),
        ] {
            for planning in [&["--dry-run"][..], &["--plan-out"][..]] {
                assert_eq!(
                    ops(
                        "period",
                        Some(subcommand),
                        Some("FY2026-P03"),
                        planning,
                        &[]
                    ),
                    names(&["read"]),
                    "{subcommand} {planning:?}"
                );
            }
            for commit in [
                &[][..],
                &["--dry-run", "--plan"][..],
                &["--plan-out", "--approval"][..],
            ] {
                assert_eq!(
                    ops("period", Some(subcommand), Some("FY2026-P03"), commit, &[]),
                    names(&[required]),
                    "{subcommand} {commit:?}"
                );
            }
        }
        assert_eq!(
            ops(
                "period",
                Some("unknown-transition"),
                Some("FY2026-P03"),
                &[],
                &[]
            ),
            None
        );
        assert_eq!(ops("unknown-verb", None, None, &[], &[]), None);
        // Certification needs produce beside read.
        assert_eq!(ops("gl", Some("detail"), None, &[], &[]), names(&["read"]));
        assert_eq!(
            ops("gl", Some("detail"), None, &["--certify"], &[]),
            names(&["read", "produce"])
        );
        for (verb, subcommand) in [
            ("tb", None),
            ("statement", Some("balance-sheet")),
            ("statement", Some("income-statement")),
            ("open-items", None),
            ("explain", Some("balance")),
        ] {
            assert_eq!(ops(verb, subcommand, None, &[], &[]), names(&["read"]));
            for flag in ["--certify", "--certificate-out"] {
                assert_eq!(
                    ops(verb, subcommand, None, &[flag], &[]),
                    names(&["read", "produce"]),
                    "{verb} {subcommand:?} {flag}"
                );
            }
        }
        assert_eq!(
            ops("tb", None, None, &["--summary", "--certify"], &[]),
            names(&["read", "produce"])
        );
        // The second positional and flags narrow a subcommand.
        assert_eq!(
            ops("document", Some("hold"), Some("list"), &[], &[]),
            names(&["read"])
        );
        assert_eq!(
            ops("document", Some("hold"), Some("place"), &[], &[]),
            names(&["hold"])
        );
        assert_eq!(
            ops(
                "document",
                Some("attest"),
                Some("register-equals"),
                &["--account"],
                &[]
            ),
            names(&["reconcile"])
        );
        assert_eq!(
            ops(
                "document",
                Some("attest"),
                Some("register-equals"),
                &[],
                &[]
            ),
            names(&["read"])
        );
        assert_eq!(ops("document", Some("add"), None, &["--grade"], &[]), None);
        assert_eq!(
            ops("allocate", Some("approve"), None, &[], &[]),
            names(&["read", "approve"])
        );
        assert_eq!(
            ops(
                "migrate",
                Some("import"),
                None,
                &["--action"],
                &[("--action", "stage")]
            ),
            names(&["read", "post", "migrate"])
        );
        assert_eq!(
            ops(
                "migrate",
                Some("import"),
                None,
                &["--action"],
                &[("--action", "commit")]
            ),
            None
        );
        // Host-only commands have no rule.
        for (verb, sub) in [
            ("party", "identifiers"),
            ("book", "create"),
            ("chart", "import"),
            ("capability", "issue"),
        ] {
            assert_eq!(ops(verb, Some(sub), None, &[], &[]), None, "{verb} {sub}");
        }
    }

    /// Commands that judge their own reach use their typed reader or
    /// owned-draft admission. Other modes use whole-book admission (fa-0x0).
    #[test]
    fn only_the_scope_judging_readers_are_judged() {
        let reg = Registry::parse(SOURCE).expect("the embedded registry");
        let judged = |verb: &str, sub: Option<&str>, present: &[&str]| {
            let present = |flag: &str| present.contains(&flag);
            reg.bound_rule(verb, sub, None, &present, &|_: &str| None::<String>)
                .map(|(_, rule)| rule.judged)
        };
        assert_eq!(judged("reverse", None, &["--draft"]), Some(true));
        for other_mode in [
            "--replace-with",
            "--review",
            "--review-only",
            "--review-out",
            "--digest",
            "--approval",
            "--reversal-approval",
            "--dry-run",
            "--plan-out",
        ] {
            assert_eq!(
                judged("reverse", None, &["--draft", other_mode]),
                Some(false),
                "{other_mode}"
            );
        }
        for (verb, sub) in [
            ("tb", None),
            ("open-items", None),
            ("explain", Some("balance")),
            ("explain", Some("lineage")),
            ("entry", Some("show")),
            ("statement", Some("balance-sheet")),
            ("statement", Some("income-statement")),
            ("export", Some("csv-gl")),
            ("event", Some("show")),
            ("event", Some("list")),
            // Plain detail and roll-forward judge a complete recorded prefix.
            ("gl", Some("detail")),
            ("gl", Some("roll-forward")),
            ("gl", Some("aging")),
            ("statement", Some("equity-roll-forward")),
            ("sample", Some("mus")),
            ("sample", Some("evaluate")),
            // A branch-bound reader can inspect its own draft container.
            // The CLI checks whole-book reach for unbranched readers.
            ("draft", Some("list")),
            ("draft", Some("show")),
            ("draft", Some("promote")),
            // An account-subtree reader can replay scoped period-activity
            // certificates matching its authorized reach. The CLI checks
            // whole-book reach for non-account-scoped tokens.
            ("replay", None),
        ] {
            assert_eq!(judged(verb, sub, &[]), Some(true), "{verb} {sub:?}");
        }
        for (verb, sub, present) in [
            ("draft", Some("promote"), &["--expect-source"][..]),
            ("tb", None, &["--summary", "--certify"][..]),
            ("statement", Some("diff"), &[][..]),
            ("statement", Some("trace"), &["--certify"][..]),
            (
                "statement",
                Some("balance-sheet"),
                &["--before-certificate"][..],
            ),
            // Certification keeps the earlier whole-head rule.
            ("gl", Some("detail"), &["--certify"][..]),
            ("gl", Some("aging"), &["--reconcile"][..]),
            ("gl", Some("aging"), &["--certify"][..]),
            ("event", Some("record"), &[][..]),
            ("document", Some("read"), &[][..]),
            ("verify", Some("periods"), &[][..]),
            ("post", None, &[][..]),
            ("reverse", None, &[][..]),
            ("scenario", Some("list"), &[][..]),
            ("statement", Some("issue"), &["--dry-run"][..]),
            ("statement", Some("issuances"), &[][..]),
        ] {
            assert_eq!(judged(verb, sub, present), Some(false), "{verb} {sub:?}");
        }
    }

    fn planted(from: &str, to: &str) -> Result<Registry, String> {
        assert_eq!(SOURCE.matches(from).count(), 1, "anchor {from:?}");
        Registry::parse(&SOURCE.replacen(from, to, 1))
    }

    /// A subcommand starts with a lowercase letter; digits may follow
    /// (`fa export part370`, plan §15.6.3). A leading digit, an uppercase
    /// letter or another character is still refused.
    #[test]
    fn a_subcommand_may_carry_digits_after_its_first_letter() {
        let reg = Registry::parse(SOURCE).expect("the embedded registry");
        assert!(
            reg.verb("export")
                .is_some_and(|v| v.subcommands.iter().any(|s| s == "part370"))
        );
        let anchor = "subcommands = [\"ads\", \"saft\", \"csv-gl\", \"beancount\", \"hledger\", \"ndjson\", \"xbrl\", \"warehouse\", \"part370\"]";
        for bad in ["370part", "Part370", "part_370", ""] {
            // Added beside part370, so every rule naming part370 still
            // holds and only the new name can be refused.
            let error = planted(
                anchor,
                &anchor.replace("\"part370\"]", &format!("\"part370\", \"{bad}\"]")),
            )
            .expect_err(bad);
            assert!(
                error.contains("verb export: bad subcommands"),
                "{bad}: {error}"
            );
        }
    }

    #[test]
    fn a_rule_naming_anything_unregistered_is_refused() {
        let witness = "verbs = [\"checkpoint\"]\nsubcommands = [\"create\"]\nops = [\"witness\"]";
        let entry = SOURCE
            .split("[[verb]]\n")
            .find(|row| row.starts_with("name = \"entry\"\n"))
            .expect("entry verb");
        let exits = &registry().unwrap().verb("entry").unwrap().exits;
        let retained: Vec<u8> = exits.iter().copied().filter(|exit| *exit != 7).collect();
        let missing_refusal = entry.replace(
            &format!("exits = {exits:?}"),
            &format!("exits = {retained:?}"),
        );
        assert_ne!(missing_refusal, entry, "the planted entry must lose exit 7");
        for (what, result, expected) in [
            (
                "unknown verb",
                planted(
                    witness,
                    "verbs = [\"checkpoints\"]\nsubcommands = [\"create\"]\nops = [\"witness\"]",
                ),
                "unknown verb `checkpoints`",
            ),
            (
                "unknown op",
                planted(
                    witness,
                    "verbs = [\"checkpoint\"]\nsubcommands = [\"create\"]\nops = [\"witnes\"]",
                ),
                "`witnes` is not a registered capability op",
            ),
            (
                "unknown key",
                planted(
                    witness,
                    "verbs = [\"checkpoint\"]\nsubcommands = [\"create\"]\nwhen = [\"--to\"]\nops = [\"witness\"]",
                ),
                "unknown key `when`",
            ),
            (
                "unregistered subcommand",
                planted(
                    "subcommands = [\"promote\"]\nops = [\"approve\"]",
                    "subcommands = [\"promot\"]\nops = [\"approve\"]",
                ),
                "`promot` is not a subcommand of draft",
            ),
            (
                "unregistered subcommand on reviewed promotion",
                planted(
                    "subcommands = [\"promote\"]\nwhen_all = [\"--expect-source\"]",
                    "subcommands = [\"promot\"]\nwhen_all = [\"--expect-source\"]",
                ),
                "`promot` is not a subcommand of draft",
            ),
            (
                "flag the verb does not accept",
                planted("when_any = [\"--to\"]", "when_any = [\"--too\"]"),
                "document does not accept --too",
            ),
            (
                "flag without values",
                planted("values = [\"show\"]\n", ""),
                "`flag` and `values` go together",
            ),
            (
                "an op listed twice",
                planted("ops = [\"read\", \"verify\"]", "ops = [\"read\", \"read\"]"),
                "an op is listed twice",
            ),
            (
                "a reach other than judged",
                planted(
                    witness,
                    "verbs = [\"checkpoint\"]\nops = [\"witness\"]\nreach = \"whole\"",
                ),
                "`reach` must be \"judged\"",
            ),
            (
                "a bound verb whose exits omit 7",
                planted(entry, &missing_refusal),
                "entry can be refused on the bound route (exit 7) but its exits omit 7",
            ),
            (
                "a judged rule without ops",
                planted(
                    "verbs = [\"capabilities\", \"robot-docs\", \"help\", \"law\"]\nops = []",
                    "verbs = [\"capabilities\", \"robot-docs\", \"help\", \"law\"]\nops = []\nreach = \"judged\"",
                ),
                "has no reach to judge",
            ),
        ] {
            let error = result.expect_err(what);
            assert!(error.contains(expected), "{what}: {error}");
        }
    }
}
