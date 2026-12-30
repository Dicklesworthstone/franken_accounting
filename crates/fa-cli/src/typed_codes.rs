//! Quotes back the code a caller typed where a failure names its id.
//!
//! The kernel and the registers receive ids, not codes, so they can only say
//! "leg 1 names an account, which this book does not have" or "unknown
//! account 62bd7ea9…". The command still holds what was typed. Here, on the
//! failure path only, the code that hashes to that id is found among the
//! command's arguments, its intent document and the book's rules, and takes
//! the id's place. The failure's code, exit class and order of checks stay
//! as they were.
//!
//! An unknown code comes with the nearest codes the book has, from the same
//! whole-book listing `fa chart list` and its siblings read, under the
//! caller's own authority. A caller who may not list them gets none, and so
//! can't tell a hidden code from a missing one. A code that was recorded
//! after the sequence the caller read at comes with its own sequence. A month
//! or a day typed for a period comes with the periods that hold it.

use core::cmp::Reverse;

use fa::{Book, BookError};
use fa_journal::refusal::{Locus, code};
use fa_journal::{Capability, Refusal, exit};
use fa_model::{Id128, LEGAL_ENTITY_DIMENSION_CODE};
use fa_time::{DateDay, PeriodKind};
use fgdb_types::{CommitSeq, VId};

use crate::args::{Args, UsageError, edit_distance};
use crate::cli::{Ctx, Fail};
use crate::json::Json;

/// At most this many of the book's codes are offered.
const NEAREST: usize = 3;

/// A code the book has, with its name and, where its listing gives one, a
/// sequence at which the book has it: its row as it stands. A later change to
/// the row (a period opening, a new limit) dates that version, not the code's
/// creation, so it says the book has the code there, not that it began there.
struct Named {
    code: String,
    name: Option<String>,
    since: Option<CommitSeq>,
}

/// A string the caller typed, and the field it was typed in.
struct Typed {
    code: String,
    field: Option<String>,
}

/// `fail` in the caller's own words.
pub(crate) fn name(ctx: &mut Ctx<'_>, args: &Args, fail: Fail) -> Fail {
    let fail = match fail {
        Fail::Book(error) => in_words(error),
        other => other,
    };
    let named_already = match &fail {
        Fail::Usage(e) => ids_in(&e.message).is_empty(),
        Fail::Refusal(r) => !concerns_a_code(r),
        Fail::RefusalDetail(boxed) => !concerns_a_code(&boxed.0),
        _ => true,
    };
    if named_already {
        return fail;
    }
    let Ok(capability) = ctx.capability(args, &["read"]) else {
        return fail;
    };
    let document = ctx.typed.take();
    let Ok(book) = ctx.books.open_for_refusal(args, &capability) else {
        return fail;
    };
    let mut typed = in_args(args);
    if let Some(document) = &document {
        // Only a document the caller wrote has fields the caller can change.
        let theirs = args.flag("--intent").is_some();
        in_document(document, theirs, &mut String::new(), &mut typed);
    }
    let known = Known {
        book: &book,
        capability: &capability,
        typed,
        as_known_at: args.flag("--as-known-at").is_some(),
    };
    match fail {
        Fail::Usage(e) => Fail::Usage(known.usage(e)),
        Fail::Refusal(r) => Fail::Refusal(known.refusal(r)),
        Fail::RefusalDetail(boxed) => {
            let (r, detail) = *boxed;
            Fail::RefusalDetail(Box::new((known.refusal(r), detail)))
        }
        other => other,
    }
}

/// A library failure that reads as a refusal or a usage error, as that.
fn in_words(error: BookError) -> Fail {
    if let Some(refusal) = error.refusal() {
        return if concerns_a_code(&refusal) {
            Fail::Refusal(refusal)
        } else {
            Fail::Book(error)
        };
    }
    let message = error.to_string();
    match error.fix_hint() {
        Some(fix) if error.exit() == exit::USAGE && !ids_in(&message).is_empty() => {
            Fail::Usage(UsageError { message, fix })
        }
        _ => Fail::Book(error),
    }
}

/// Whether `refusal` names an object the book lacks, or prints an id.
fn concerns_a_code(refusal: &Refusal) -> bool {
    refusal.missing().is_some()
        || missing_period(refusal).is_some()
        || !ids_in(&refusal.message).is_empty()
}

/// The period `refusal` says the book lacks: periods are refused by code.
/// None when the kernel found it from an effective date: the caller wrote a
/// day, so no other period's code is what they meant.
fn missing_period(refusal: &Refusal) -> Option<&str> {
    let location = refusal.location();
    if refusal.code != code::PERIOD_UNKNOWN
        || location.iter().any(|(key, _)| *key == "effective_date")
    {
        return None;
    }
    location.iter().find_map(|(key, value)| match value {
        Locus::Text(period) if *key == "period" => Some(period.as_str()),
        _ => None,
    })
}

struct Known<'a> {
    book: &'a Book,
    capability: &'a Capability,
    typed: Vec<Typed>,
    /// The caller chose the sequence, and so can choose a later one.
    as_known_at: bool,
}

impl Known<'_> {
    fn usage(&self, mut e: UsageError) -> UsageError {
        let (message, replaced) = self.quoted(&e.message);
        e.message = message;
        if let Some((kind, typed)) = replaced {
            e.fix = format!("{}{}", self.instead(kind, &typed.code).0, e.fix);
        }
        e
    }

    fn refusal(&self, mut refusal: Refusal) -> Refusal {
        if let Some(period) = missing_period(&refusal).map(str::to_string) {
            let field = self
                .typed
                .iter()
                .find(|typed| typed.code == period)
                .and_then(|typed| typed.field.clone());
            return self.advise(refusal, "period", &period, field.as_ref());
        }
        let Some((kind, id)) = refusal.missing() else {
            refusal.message = self.quoted(&refusal.message).0;
            return refusal;
        };
        let book_id = self.book.context().book_id;
        let is_it = |typed: &&Typed| vid_of(book_id, kind, &typed.code) == id;
        let from_rules;
        let typed = match self.typed.iter().find(is_it) {
            Some(typed) => typed,
            None => {
                from_rules = in_rules(self.book, self.capability, kind);
                match from_rules.iter().find(is_it) {
                    Some(typed) => typed,
                    None => return refusal,
                }
            }
        };
        let refusal = refusal.name_missing(&typed.code);
        self.advise(refusal, kind, &typed.code, typed.field.as_ref())
    }

    /// Put what to use in place of `typed` before the refusal's own fix.
    fn advise(
        &self,
        mut refusal: Refusal,
        kind: &str,
        typed: &str,
        field: Option<&String>,
    ) -> Refusal {
        let (advice, codes) = self.instead(kind, typed);
        refusal.fix = format!("{advice}{}", refusal.fix);
        match field {
            Some(field) if !codes.is_empty() && refusal.field_change().is_none() => {
                refusal.or_field_change(field.clone(), codes)
            }
            _ => refusal,
        }
    }

    /// Advice about `typed`, which the read did not find, and the codes to
    /// use in its place. Both are empty when the book has nothing like it.
    fn instead(&self, kind: &str, typed: &str) -> (String, Vec<String>) {
        let existing = existing(self.book, self.capability, kind, typed);
        if let Some(later) = existing.iter().find(|named| named.code == typed) {
            let advice = later.since.map(|at| {
                let at = at.0;
                if self.as_known_at {
                    format!(
                        "`{typed}` is in the book at sequence {at}, so read at --as-known-at {at} or later. "
                    )
                } else {
                    format!(
                        "`{typed}` is in the book at sequence {at}, later than the state this command read. "
                    )
                }
            });
            return (advice.unwrap_or_default(), Vec::new());
        }
        let near = match days_typed(typed) {
            Some(days) if kind == "period" => holding(self.book, self.capability, days),
            _ => nearest(typed, existing),
        };
        (
            did_you_mean(&near),
            near.into_iter().map(|named| named.code).collect(),
        )
    }

    /// `text` with each id a typed code hashes to replaced by that code, and
    /// the last code replaced.
    fn quoted(&self, text: &str) -> (String, Option<(&'static str, &Typed)>) {
        let mut text = text.to_string();
        let mut last = None;
        for id in ids_in(&text) {
            if let Some((kind, typed)) = self.typed_for(id) {
                text = text.replace(&format!("{id:032x}"), &format!("`{}`", typed.code));
                last = Some((kind, typed));
            }
        }
        (text, last)
    }

    /// The typed code whose id is `id`, and what kind of object it names.
    fn typed_for(&self, id: u128) -> Option<(&'static str, &Typed)> {
        let book_id = self.book.context().book_id;
        let kinds = ["account", "party", "entity", "event"]
            .into_iter()
            .chain(fa_model::DIMENSION_KINDS.into_iter().map(|kind| kind.code));
        self.typed.iter().find_map(|typed| {
            kinds
                .clone()
                .find(|kind| vid_of(book_id, kind, &typed.code).0 == id)
                .map(|kind| (kind, typed))
        })
    }
}

/// The 32-digit hex ids `text` prints; a longer run is a digest, not an id.
fn ids_in(text: &str) -> Vec<u128> {
    text.split(|c: char| !c.is_ascii_alphanumeric())
        .filter(|word| word.len() == 32)
        .filter_map(|word| u128::from_str_radix(word, 16).ok())
        .collect()
}

/// The id the journal stores for `code` as a `kind` of `book`.
fn vid_of(book: Id128, kind: &str, code: &str) -> VId {
    match kind {
        "account" => fa_model::account_vid(book, code),
        "party" => fa_model::party_value_vid(book, code),
        "entity" => fa_model::entity_value_vid(book, code),
        "event" => fa_model::event_vid(book, code),
        dimension => fa_model::dimension_value_vid(book, dimension, code),
    }
}

/// Every flag value and positional, whole and in its `a:b`, `a=b` and `a,b`
/// parts (`--dimension cost_center=NYC`). A flag's field is its name with
/// underscores, as other field changes name it.
fn in_args(args: &Args) -> Vec<Typed> {
    let flags = args.flags.iter().flat_map(|(flag, values)| {
        let field = flag.trim_start_matches('-').replace('-', "_");
        values.iter().map(move |value| (value, Some(field.clone())))
    });
    let words = args.positional.iter().map(|value| (value, None));
    let mut typed = Vec::new();
    for (value, field) in flags.chain(words) {
        typed.push(Typed {
            code: value.clone(),
            field,
        });
        if value.contains([':', '=', ',']) {
            typed.extend(value.split([':', '=', ',']).map(|part| Typed {
                code: part.trim().to_string(),
                field: None,
            }));
        }
    }
    typed
}

/// Every string in `value`, with its path (`legs[1].account`) when `paths`.
fn in_document(value: &Json, paths: bool, at: &mut String, typed: &mut Vec<Typed>) {
    let here = at.len();
    match value {
        Json::Str(code) => typed.push(Typed {
            code: code.clone(),
            field: paths.then(|| at.clone()),
        }),
        Json::Arr(items) => {
            for (i, item) in items.iter().enumerate() {
                at.push_str(&format!("[{i}]"));
                in_document(item, paths, at, typed);
                at.truncate(here);
            }
        }
        Json::Obj(fields) => {
            for (field, item) in fields {
                if here > 0 {
                    at.push('.');
                }
                at.push_str(field);
                in_document(item, paths, at, typed);
                at.truncate(here);
            }
        }
        Json::Null | Json::Bool(_) | Json::Int(_) => {}
    }
}

/// The codes the book's rules write: a derived entry's legs are the rule's.
fn in_rules(book: &Book, capability: &Capability, kind: &str) -> Vec<Typed> {
    let Ok(Ok((_, versions))) = book.rule_versions(None, capability) else {
        return Vec::new();
    };
    let dimension = match kind {
        "entity" => LEGAL_ENTITY_DIMENSION_CODE,
        other => other,
    };
    let mut codes = Vec::new();
    for version in &versions {
        let uses = version.rule.dependencies();
        if kind == "account" {
            codes.extend(uses.accounts.iter().cloned());
        } else {
            codes.extend(
                uses.dimensions
                    .iter()
                    .filter(|(of, _)| of == dimension)
                    .map(|(_, code)| code.clone()),
            );
        }
    }
    codes
        .into_iter()
        .map(|code| Typed { code, field: None })
        .collect()
}

/// The book's codes of `kind`; none when the caller may not list them. A
/// summary account can't be posted to, so it is listed only as `typed`.
fn existing(book: &Book, capability: &Capability, kind: &str, typed: &str) -> Vec<Named> {
    match kind {
        "account" => match book.accounts(capability) {
            Ok(Ok(rows)) => rows
                .into_iter()
                .filter(|row| row.is_leaf || row.code == typed)
                .map(|row| Named {
                    code: row.code,
                    name: Some(row.name),
                    since: Some(row.created_at),
                })
                .collect(),
            _ => Vec::new(),
        },
        "period" => match book.periods(capability) {
            Ok(Ok(rows)) => rows
                .into_iter()
                .map(|row| Named {
                    code: row.code,
                    name: None,
                    since: Some(row.created_at),
                })
                .collect(),
            _ => Vec::new(),
        },
        "party" => match book.rea_snapshot(capability, None) {
            Ok(Ok(rea)) => rea
                .parties
                .into_values()
                .map(|party| Named {
                    code: party.code,
                    name: None,
                    since: None,
                })
                .collect(),
            _ => Vec::new(),
        },
        // An entity refusal already lists the book's entities, and an event
        // code names one occurrence, which no other event stands in for.
        "entity" | "event" => Vec::new(),
        dimension => match book.dimension_values(None, capability) {
            Ok(Ok((_, values, _))) => values
                .into_iter()
                .filter(|value| value.spec.dimension == dimension)
                .map(|value| Named {
                    code: value.spec.code,
                    name: Some(value.spec.name),
                    since: Some(value.created_at),
                })
                .collect(),
            _ => Vec::new(),
        },
    }
}

/// The first and the last day of a month (`2026-03`, `2026-3`) or of a day
/// (`2026-03-15`) typed where a period's code belongs.
fn days_typed(typed: &str) -> Option<(DateDay, DateDay)> {
    if let Ok(day) = DateDay::parse(typed) {
        return Some((day, day));
    }
    let (year, month) = typed.split_once('-')?;
    if !(1..=2).contains(&month.len()) {
        return None;
    }
    let first = DateDay::parse(&format!("{year}-{month:0>2}-01")).ok()?;
    Some((first, first.try_month_end().ok()?))
}

/// The periods entries are posted to that hold any of the days from `first`
/// to `last`, in order. In a calendar of weeks one month can touch several.
fn holding(book: &Book, capability: &Capability, (first, last): (DateDay, DateDay)) -> Vec<Named> {
    let Ok(Ok(mut rows)) = book.periods(capability) else {
        return Vec::new();
    };
    rows.retain(|row| {
        matches!(row.kind, PeriodKind::Normal | PeriodKind::Historical)
            && row.start <= last
            && first < row.end
    });
    rows.sort_by_key(|row| row.start);
    rows.into_iter()
        .take(NEAREST)
        .map(|row| Named {
            code: row.code,
            name: None,
            since: Some(row.created_at),
        })
        .collect()
}

/// The codes nearest `typed`: the same code in another case, else those
/// whose name holds the typed word, else those the fewest edits away. Equally
/// near ones come with the longest shared beginning first.
fn nearest(typed: &str, existing: Vec<Named>) -> Vec<Named> {
    let word = typed.to_lowercase();
    let length = word.chars().count();
    let within = (length / 3).clamp(1, 2);
    let mut found: Vec<_> = existing
        .into_iter()
        .filter_map(|named| {
            let lower = named.code.to_lowercase();
            let edits = edit_distance(&word, &lower);
            let in_name = length >= 3
                && named
                    .name
                    .as_ref()
                    .is_some_and(|name| name.to_lowercase().contains(&word));
            let rank = match edits {
                0 => 0,
                _ if in_name => 1,
                edits if edits <= within => 1 + edits,
                _ => return None,
            };
            let shared = word
                .chars()
                .zip(lower.chars())
                .take_while(|(a, b)| a == b)
                .count();
            Some((rank, Reverse(shared), named))
        })
        .collect();
    found.sort_by(|a, b| (a.0, a.1, &a.2.code).cmp(&(b.0, b.1, &b.2.code)));
    let best = found.first().map(|(rank, ..)| *rank);
    found
        .into_iter()
        .take_while(|(rank, ..)| Some(*rank) == best)
        .take(NEAREST)
        .map(|(_, _, named)| named)
        .collect()
}

/// "did you mean 6000 Travel? ", or nothing when no code is near.
fn did_you_mean(near: &[Named]) -> String {
    if near.is_empty() {
        return String::new();
    }
    let shown: Vec<String> = near
        .iter()
        .map(|named| match &named.name {
            Some(name) => format!("{} {name}", named.code),
            None => named.code.clone(),
        })
        .collect();
    format!("did you mean {}? ", shown.join(" or "))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn near(typed: &str) -> Vec<String> {
        let book = [
            ("1000", "Cash"),
            ("6000", "Travel"),
            ("6010", "Travel meals"),
            ("6100", "Rent"),
            ("AR-US", "Receivables"),
            ("FY2026-P01", ""),
            ("FY2026-P09", ""),
        ];
        nearest(
            typed,
            book.iter()
                .map(|(code, name)| Named {
                    code: (*code).to_string(),
                    name: Some((*name).to_string()),
                    since: None,
                })
                .collect(),
        )
        .into_iter()
        .map(|named| named.code)
        .collect()
    }

    #[test]
    fn the_nearest_codes_come_first_and_a_distant_word_finds_none() {
        assert_eq!(near("6001"), ["6000", "6010"]);
        assert_eq!(near("travel"), ["6000", "6010"]);
        assert_eq!(near("ar-us"), ["AR-US"]);
        // P01 is two edits away, so the one-edit match is offered alone.
        assert_eq!(near("FY2026-P99"), ["FY2026-P09"]);
        assert!(near("9999").is_empty());
        assert!(near("").is_empty());
    }

    /// fa-2m14: a month or a day is read as the days it names, and nothing
    /// else is.
    #[test]
    fn a_month_or_a_day_is_read_as_its_days() {
        for (typed, first, last) in [
            ("2026-03", "2026-03-01", "2026-03-31"),
            ("2026-2", "2026-02-01", "2026-02-28"),
            ("2024-02", "2024-02-01", "2024-02-29"),
            ("2026-03-15", "2026-03-15", "2026-03-15"),
        ] {
            let (from, through) = days_typed(typed).expect(typed);
            assert_eq!(from.render(), first, "{typed}");
            assert_eq!(through.render(), last, "{typed}");
        }
        for typed in [
            "",
            "-",
            "2026",
            "2026-",
            "2026-0",
            "2026-13",
            "2026-003",
            "26-03",
            "2026-Q1",
            "2026-P3",
            "FY2026-03",
            "FY2026-P03",
            "March",
            "2026-02-30",
            "2026-01..2026-03",
        ] {
            assert!(days_typed(typed).is_none(), "{typed}");
        }
    }

    #[test]
    fn a_document_string_carries_the_path_that_reaches_it() {
        let doc =
            crate::json::parse(r#"{"intents":[{"legs":[{"account":"1000"},{"account":"6001"}]}]}"#)
                .unwrap();
        let mut typed = Vec::new();
        in_document(&doc, true, &mut String::new(), &mut typed);
        let found = typed.iter().find(|t| t.code == "6001").unwrap();
        assert_eq!(found.field.as_deref(), Some("intents[0].legs[1].account"));

        typed.clear();
        in_document(&doc, false, &mut String::new(), &mut typed);
        assert!(typed.iter().all(|t| t.field.is_none()));
    }

    #[test]
    fn an_id_is_32_hex_digits_and_a_digest_is_not() {
        let id = "62bd7ea9020a3376867ff7d9c3878e7c";
        assert_eq!(
            ids_in(&format!("unknown account {id} at sequence 4")),
            [0x62bd_7ea9_020a_3376_867f_f7d9_c387_8e7c]
        );
        assert!(ids_in(&format!("document {id}{id} is not in this book")).is_empty());
        assert!(ids_in("unknown account `9999`").is_empty());
    }
}
