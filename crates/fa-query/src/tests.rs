use super::*;

fn native(text: &str) -> (Profiled, Native) {
    let profiled = rewrite(text).map_err(|r| format!("{r:?}")).expect(text);
    let native = match &profiled.selection {
        Selection::Native(native) => Some(native.clone()),
        Selection::TrialBalance
        | Selection::ExplainBalance { .. }
        | Selection::OpenItems { .. }
        | Selection::Statement { .. }
        | Selection::AccessLog { .. }
        | Selection::Procedure { .. } => None,
    }
    .expect("a native read");
    (profiled, native)
}

fn refused(text: &str) -> Refusal {
    rewrite(text).expect_err(text)
}

#[test]
fn known_at_compiles_to_the_one_system_time_clause() {
    let (p, n) = native(
        "MATCH (l:Leg)-[:POSTS_TO]->(a:Account) RETURN a.code, COUNT(*) AS legs AS KNOWN AT 7",
    );
    assert_eq!(p.known_at, KnownAt::Seq(7));
    assert_eq!(
        n.statement(7),
        "MATCH (l:Leg)-[:POSTS_TO]->(a:Account) FOR SYSTEM_TIME AS OF SEQ 7 RETURN a.code, COUNT(*) AS legs"
    );
    assert!(n.aggregation().is_none());
    // Omitted, HEAD and AS CURRENTLY STATED all mean the frontier at run time.
    for text in [
        "MATCH (a:Account) RETURN a.code",
        "MATCH (a:Account) RETURN a.code AS KNOWN AT HEAD",
        "MATCH (a:Account) AS CURRENTLY STATED RETURN a.code",
    ] {
        let (p, n) = native(text);
        assert_eq!(p.known_at, KnownAt::Head, "{text}");
        assert_eq!(
            n.statement(3),
            "MATCH (a:Account) FOR SYSTEM_TIME AS OF SEQ 3 RETURN a.code"
        );
    }
    let (p, _) = native("MATCH (a:Account) RETURN a.code AS KNOWN AT '2026-02-01T00:00:00Z'");
    assert_eq!(p.known_at, KnownAt::Instant("2026-02-01T00:00:00Z".into()));
    // A selector written first, or inside a WHERE, leaves no gap behind.
    for text in [
        "AS KNOWN AT 3 MATCH (a:Account) WHERE a.code = '1000' RETURN a.code",
        "MATCH (a:Account) WHERE a.code = '1000'   AS KNOWN AT 3\n RETURN a.code",
    ] {
        let (_, n) = native(text);
        assert_eq!(
            n.statement(3),
            "MATCH (a:Account) FOR SYSTEM_TIME AS OF SEQ 3 WHERE a.code = '1000' RETURN a.code",
            "{text}"
        );
    }
    // The clause lands before the first WHERE, even after a second pattern.
    let (_, n) = native("MATCH (a:Account) MATCH (l:Leg) WHERE a.code = '1000' RETURN l");
    assert_eq!(
        n.statement(2),
        "MATCH (a:Account) MATCH (l:Leg) FOR SYSTEM_TIME AS OF SEQ 2 WHERE a.code = '1000' RETURN l"
    );
}

#[test]
fn one_coordinate_and_the_profile_owns_it() {
    let r = refused("MATCH (a:Account) AS CURRENTLY STATED RETURN a.code AS KNOWN AT 3");
    assert_eq!(r.law, Law::Profile);
    assert!(r.message.contains("one known-at"), "{r:?}");
    let r = refused("MATCH (a:Account) FOR SYSTEM_TIME AS OF SEQ 3 RETURN a.code");
    assert!(r.fix.contains("AS KNOWN AT"), "{r:?}");
    for bad in [
        "AS KNOWN AT soon",
        "AS KNOWN AT -1",
        "AS KNOWN AT 99999999999999999999999",
    ] {
        let r = refused(&format!("MATCH (a:Account) RETURN a.code {bad}"));
        assert_eq!(r.law, Law::Profile, "{bad}");
    }
}

#[test]
fn for_period_joins_the_entrys_resolved_period() {
    let (p, n) = native(
        "MATCH (l:Leg)-[:POSTS_TO]->(a:Account) FOR PERIOD 'FY2026-P03' RETURN a.code, COUNT(*) AS legs",
    );
    assert_eq!(p.period.as_deref(), Some("FY2026-P03"));
    assert_eq!(
        n.statement(9),
        "MATCH (l:Leg)-[:POSTS_TO]->(a:Account), (__fa_entry:Entry)-[:HAS_LEG]->(l), (__fa_entry)-[:IN_PERIOD]->(__fa_period:Period) FOR SYSTEM_TIME AS OF SEQ 9 WHERE __fa_period.code = 'FY2026-P03' RETURN a.code, COUNT(*) AS legs"
    );
    // An unquoted code, and a WHERE the filter is conjoined with.
    let (_, n) = native(
        "MATCH (l:Leg)-[:POSTS_TO]->(a:Account) WHERE a.code = '1000' OR a.code = '2000' RETURN l FOR PERIOD FY2026-P03",
    );
    assert!(
        n.statement(1).ends_with(
            "FOR SYSTEM_TIME AS OF SEQ 1 WHERE __fa_period.code = 'FY2026-P03' AND (a.code = '1000' OR a.code = '2000') RETURN l"
        ),
        "{}",
        n.statement(1)
    );
    // With no leg, one entry.
    let (_, n) = native("MATCH (e:Entry) FOR PERIOD 'FY2026-P01' RETURN COUNT(*) AS entries");
    assert_eq!(
        n.statement(4),
        "MATCH (e:Entry), (e)-[:IN_PERIOD]->(__fa_period:Period) FOR SYSTEM_TIME AS OF SEQ 4 WHERE __fa_period.code = 'FY2026-P01' RETURN COUNT(*) AS entries"
    );
    for (text, says) in [
        (
            "MATCH (a:Leg), (b:Leg) FOR PERIOD 'P' RETURN a, b",
            "exactly one leg",
        ),
        (
            "MATCH (a:Account) FOR PERIOD 'P' RETURN a",
            "exactly one leg",
        ),
        (
            "MATCH (:Leg)-[:POSTS_TO]->(a:Account) FOR PERIOD 'P' RETURN a",
            "exactly one leg",
        ),
        // A range compiles (fa-5c1); a range of one period is that period.
        ("MATCH (l:Leg) RETURN l FOR PERIOD 'A'..'A'", "range"),
        (
            "MATCH (l:Leg) RETURN l FOR PERIOD 'P' FOR PERIOD 'Q'",
            "one FOR PERIOD",
        ),
        (
            "MATCH (l:Leg) RETURN l FOR PERIOD 'P?'",
            "not a period code",
        ),
        (
            "MATCH (l:Leg) RETURN l UNION MATCH (m:Leg) RETURN m FOR PERIOD 'P'",
            "UNION",
        ),
    ] {
        let r = refused(text);
        assert!(r.message.contains(says), "{text}: {r:?}");
    }
}

#[test]
fn effective_at_selects_every_leg_effective_on_or_before_its_day() {
    let day = DateDay::parse("2026-03-31").unwrap();
    let (p, n) = native(
        "MATCH (l:Leg)-[:POSTS_TO]->(a:Account) RETURN a.code, COUNT(*) AS legs EFFECTIVE AT '2026-03-31'",
    );
    assert_eq!(p.effective, Some(fa_time::EffectiveSelector::AsOf(day)));
    assert_eq!(
        n.statement(4),
        format!(
            "MATCH (l:Leg)-[:POSTS_TO]->(a:Account) FOR SYSTEM_TIME AS OF SEQ 4 WHERE l._fa_effective_day <= {} RETURN a.code, COUNT(*) AS legs",
            day.0
        )
    );
    // BETWEEN is the half-open range through the day after its last day; its
    // native text is what it always compiled to (certificates bind it).
    let (p, _) = native(
        "MATCH (l:Leg) RETURN COUNT(*) AS legs EFFECTIVE BETWEEN '2026-01-01' AND '2026-03-31'",
    );
    assert_eq!(
        p.effective,
        Some(fa_time::EffectiveSelector::Range {
            start: DateDay::parse("2026-01-01").unwrap(),
            end: DateDay::parse("2026-04-01").unwrap(),
        })
    );
    let (p, _) = native("MATCH (a:Account) RETURN a.code");
    assert_eq!(p.effective, None);
    for (text, says) in [
        (
            "MATCH (l:Leg) RETURN l EFFECTIVE AT '2026-02-30'",
            "one civil date",
        ),
        (
            "MATCH (l:Leg) RETURN l EFFECTIVE AT '2026-03-31' EFFECTIVE BETWEEN '2026-01-01' AND '2026-01-31'",
            "one EFFECTIVE selector",
        ),
        (
            "MATCH (l:Leg) RETURN l EFFECTIVE SOON",
            "EFFECTIVE AT <date> or EFFECTIVE BETWEEN",
        ),
        (
            "MATCH (e:Entry) RETURN e EFFECTIVE AT '2026-03-31'",
            "exactly one leg",
        ),
        (
            "CALL fa.trial_balance EFFECTIVE AT '2026-03-31'",
            "not by an EFFECTIVE selector",
        ),
    ] {
        let r = refused(text);
        assert!(r.message.contains(says), "{text}: {r:?}");
    }
}

#[test]
fn effective_between_bounds_the_legs_effective_day() {
    let (_, n) = native(
        "MATCH (l:Leg) EFFECTIVE BETWEEN '2026-01-01' AND 2026-01-31 RETURN COUNT(*) AS legs",
    );
    let from = DateDay::parse("2026-01-01").unwrap().0;
    let through = DateDay::parse("2026-01-31").unwrap().0;
    assert_eq!(
        n.statement(5),
        format!(
            "MATCH (l:Leg) FOR SYSTEM_TIME AS OF SEQ 5 WHERE l._fa_effective_day >= {from} AND l._fa_effective_day <= {through} RETURN COUNT(*) AS legs"
        )
    );
    for (text, says) in [
        // EFFECTIVE AT a date compiles (below); a relationship's valid time
        // does not.
        (
            "MATCH (l:Leg) EFFECTIVE AT l.effective_day RETURN l",
            "valid time",
        ),
        (
            "MATCH (l:Leg) EFFECTIVE BETWEEN '2026-02-01' AND '2026-01-01' RETURN l",
            "ends before",
        ),
        (
            "MATCH (l:Leg) EFFECTIVE BETWEEN 'soon' AND '2026-01-01' RETURN l",
            "two civil dates",
        ),
        (
            "MATCH (e:Entry) EFFECTIVE BETWEEN '2026-01-01' AND '2026-01-31' RETURN e",
            "exactly one leg",
        ),
    ] {
        let r = refused(text);
        assert!(r.message.contains(says), "{text}: {r:?}");
    }
}

#[test]
fn names_that_spell_a_selector_word_stay_names() {
    // Aliases and properties are not selectors.
    let (p, n) = native("MATCH (l:Leg) RETURN l.side AS effective, COUNT(*) AS known");
    assert_eq!(p.known_at, KnownAt::Head);
    assert_eq!(
        n.statement(1),
        "MATCH (l:Leg) FOR SYSTEM_TIME AS OF SEQ 1 RETURN l.side AS effective, COUNT(*) AS known"
    );
    native("MATCH (n:Entry) RETURN n.delete");
    // Quotes and comments follow the substrate's lexical rules.
    let (_, n) = native(
        "MATCH (a:Account) // AS KNOWN AT 1\nWHERE a.name = 'it''s RETURN /* not */ here' RETURN a.code /* trailing */",
    );
    assert!(
        n.statement(2).contains("'it''s RETURN /* not */ here'"),
        "{}",
        n.statement(2)
    );
    assert!(
        refused("MATCH (a:Account) WHERE a.name = 'open RETURN a")
            .message
            .contains("never closed")
    );
    assert!(
        refused("MATCH (a:Account) /* RETURN a")
            .message
            .contains("never closed")
    );
}

#[test]
fn branches_procedures_and_certificates() {
    native("MATCH (a:Account) AT BRANCH trunk RETURN a.code");
    // EXPLAIN (CERTIFICATE) leads the statement and certifies its result;
    // the native read is the same statement's.
    let (explained, n) = native(
        "EXPLAIN (CERTIFICATE) MATCH (l:Leg)-[:POSTS_TO]->(a:Account) RETURN a.code, COUNT(*) AS legs AS KNOWN AT 7",
    );
    assert!(explained.certify);
    assert_eq!(explained.known_at, KnownAt::Seq(7));
    assert_eq!(
        n.statement(7),
        "MATCH (l:Leg)-[:POSTS_TO]->(a:Account) FOR SYSTEM_TIME AS OF SEQ 7 RETURN a.code, COUNT(*) AS legs"
    );
    assert!(!native("MATCH (a:Account) RETURN a.code").0.certify);
    assert!(
        rewrite("EXPLAIN (CERTIFICATE) CALL fa.trial_balance FOR PERIOD 'FY2026-P03'")
            .expect("a certified trial balance")
            .certify
    );
    assert!(
        refused("EXPLAIN (CERTIFICATE)")
            .message
            .contains("only selectors")
    );
    assert!(
        refused("MATCH (a:Account) AT BRANCH 'what-if' RETURN a.code")
            .fix
            .contains("AT BRANCH 'scenario:<name>'")
    );
    // A scenario's replay, read at its head: the native read is the same
    // statement, and the caller reads it on the scenario's materialization.
    let (on_scenario, n) = native("MATCH (a:Account) AT BRANCH 'scenario:but-for' RETURN a.code");
    assert_eq!(on_scenario.branch.as_deref(), Some("scenario:but-for"));
    let (on_draft, _) = native("MATCH (a:Account) AT BRANCH 'draft:march' RETURN a.code");
    assert_eq!(on_draft.branch.as_deref(), Some("draft:march"));
    assert_eq!(on_scenario.known_at, KnownAt::Head);
    assert_eq!(
        n.statement(3),
        "MATCH (a:Account) FOR SYSTEM_TIME AS OF SEQ 3 RETURN a.code"
    );
    assert!(
        native("MATCH (a:Account) AT BRANCH trunk RETURN a.code")
            .0
            .branch
            .is_none()
    );
    native("MATCH (a:Account) RETURN a.code AT BRANCH 'scenario:x' AS KNOWN AT HEAD");
    for (text, says) in [
        (
            "MATCH (a:Account) AT BRANCH 'scenario:' RETURN a.code",
            "trunk, one scenario or one draft",
        ),
        (
            "MATCH (a:Account) AT BRANCH 'draft:' RETURN a.code",
            "trunk, one scenario or one draft",
        ),
        (
            "MATCH (a:Account) AT BRANCH scenario RETURN a.code",
            "trunk, one scenario or one draft",
        ),
        (
            "MATCH (a:Account) AT BRANCH 'draft:march' RETURN a.code AS KNOWN AT 7",
            "replay's head",
        ),
        (
            "MATCH (a:Account) AT BRANCH trunk AT BRANCH 'scenario:x' RETURN a.code",
            "one AT BRANCH",
        ),
        (
            "MATCH (a:Account) AT BRANCH 'scenario:x' RETURN a.code AS KNOWN AT 7",
            "replay's head",
        ),
        (
            "EXPLAIN (CERTIFICATE) MATCH (a:Account) AT BRANCH 'scenario:x' RETURN a.code",
            "not certified",
        ),
    ] {
        let r = refused(text);
        assert!(r.message.contains(says), "{text}: {r:?}");
    }
    let p = rewrite("CALL fa.trial_balance FOR PERIOD 'FY2026-P03' AS KNOWN AT 12").unwrap();
    assert_eq!(p.selection, Selection::TrialBalance);
    assert_eq!(p.period.as_deref(), Some("FY2026-P03"));
    assert_eq!(p.known_at, KnownAt::Seq(12));
    assert_eq!(
        rewrite("CALL fa.trial_balance()").unwrap().selection,
        Selection::TrialBalance
    );
    // The other registered reads, each with its own selection law.
    let explained =
        rewrite("CALL fa.explain_balance('6000') FOR PERIOD 'FY2026-P03' AS KNOWN AT 12").unwrap();
    assert_eq!(
        explained.selection,
        Selection::ExplainBalance {
            account: "6000".into()
        }
    );
    assert_eq!(explained.known_at, KnownAt::Seq(12));
    assert_eq!(
        rewrite("CALL fa.explain_balance('6000') FOR PERIOD 'FY2026-P03' AS ORIGINALLY REPORTED")
            .unwrap()
            .known_at,
        KnownAt::Reported(Reported::Originally)
    );
    // CALL fa.statement is `fa statement <definition> --for`, with the
    // statement's known-at or view.
    let stated =
        rewrite("CALL fa.statement('income-statement') FOR PERIOD 'FY2026-P03' AS KNOWN AT 9")
            .unwrap();
    assert_eq!(
        stated.selection,
        Selection::Statement {
            definition: "income-statement".into()
        }
    );
    assert_eq!(stated.period.as_deref(), Some("FY2026-P03"));
    assert_eq!(stated.known_at, KnownAt::Seq(9));
    for (text, account) in [
        ("CALL fa.open_items", None),
        ("CALL fa.open_items() AS KNOWN AT 4", None),
        ("CALL fa.open_items('1200')", Some("1200".to_string())),
        // The list form the docs and the CALL fix hint name.
        ("CALL fa.open_items(['1200'])", Some("1200".to_string())),
    ] {
        assert_eq!(
            rewrite(text).unwrap().selection,
            Selection::OpenItems { account },
            "{text}"
        );
    }
    for (text, says) in [
        ("CALL fa.trial_balance('1000')", "takes no argument"),
        (
            "CALL fa.explain_balance FOR PERIOD 'FY2026-P03'",
            "takes the account code",
        ),
        ("CALL fa.explain_balance('6000')", "names no FOR PERIOD"),
        (
            "CALL fa.explain_balance('6000', '6100') FOR PERIOD 'FY2026-P03'",
            "stands alone",
        ),
        (
            "CALL fa.open_items('1200') FOR PERIOD 'FY2026-P03'",
            "not for a period",
        ),
        ("CALL fa.open_items(['1200', '1300'])", "stands alone"),
        (
            "CALL fa.open_items EFFECTIVE BETWEEN '2026-01-01' AND '2026-01-31'",
            "by period and known-at",
        ),
        (
            "CALL fa.statement FOR PERIOD 'FY2026-P03'",
            "takes the statement it reads",
        ),
        ("CALL fa.statement('balance-sheet')", "names no FOR PERIOD"),
        (
            "CALL fa.statement('diff') FOR PERIOD 'FY2026-P03'",
            "is the `fa statement diff` workflow",
        ),
        (
            "CALL fa.statement('balance-sheet') FOR PERIOD 'FY2026-P03'..'FY2026-P04'",
            "not a period range",
        ),
    ] {
        let r = refused(text);
        assert_eq!(r.law, Law::Profile, "{text}");
        assert!(r.message.contains(says), "{text}: {r:?}");
    }
    for (text, says) in [
        ("CALL fa.open_amount(l)", "not a profile procedure"),
        ("CALL db.labels()", "not a profile procedure"),
        ("CALL fa.trial_balance YIELD rows", "stands alone"),
        (
            "CALL fa.trial_balance EFFECTIVE BETWEEN '2026-01-01' AND '2026-01-31'",
            "by period",
        ),
        (
            "MATCH (l:Leg) CALL fa.open_amount(l) RETURN l",
            "a pipeline CALL",
        ),
        ("EXPLAIN MATCH (a:Account) RETURN a", "EXPLAIN takes"),
        (
            "MATCH (a:Account) EXPLAIN (CERTIFICATE) RETURN a",
            "leads the statement",
        ),
        (
            "MATCH (a:Account) RETURN a AS ORIGINALLY REPORTED",
            "names no FOR PERIOD",
        ),
        (
            "MATCH (a:Account) RETURN a AS REPORTED IN 'C:00'",
            "names no FOR PERIOD",
        ),
    ] {
        let r = refused(text);
        assert!(r.message.contains(says), "{text}: {r:?}");
    }
}

#[test]
fn per_row_open_amount_keeps_the_source_and_native_continuation_at_one_prefix() {
    let (profile, native) = native(
        "MATCH (l:Leg)-[:POSTS_TO]->(a:Account {code:'1200'}) \
         CALL fa.open_amount(l) YIELD open, age_days \
         WHERE age_days > 90 RETURN a.code AS account, open, age_days \
         ORDER BY age_days DESC LIMIT 20 \
         FOR PERIOD 'FY2026-P03' EFFECTIVE AT '2026-03-31' AS KNOWN AT 42",
    );
    assert_eq!(profile.known_at, KnownAt::Seq(42));
    let call = native.open_amount().unwrap();
    assert_eq!(
        call.effective_through(),
        DateDay::parse("2026-03-31").unwrap()
    );
    assert_eq!(call.input_columns(), 2);
    assert_eq!(call.columns(), ["account", "open", "age_days"]);
    assert_eq!(call.parameter(), "__fa_rows");
    assert!(
        native
            .statement(42)
            .contains("FOR SYSTEM_TIME AS OF SEQ 42")
    );
    assert!(
        native
            .statement(42)
            .contains("__fa_period.code = 'FY2026-P03'")
    );
    assert!(native.statement(42).contains("l._fa_effective_day <="));
    assert!(
        native
            .statement(42)
            .ends_with("RETURN l AS __fa_c0, a.code AS __fa_c1")
    );
    assert!(!native.statement(42).contains("age_days >"));
    assert_eq!(
        call.statement(42),
        "UNWIND $__fa_rows AS __fa_row FOR SYSTEM_TIME AS OF SEQ 42 WITH __fa_row.c0 AS __fa_c0, __fa_row.c1 AS __fa_c1, __fa_row.open AS open, __fa_row.age_days AS age_days WHERE age_days > 90 RETURN __fa_c1 AS account, open, age_days ORDER BY age_days DESC LIMIT 20"
    );
    let (_, ranged) = native_for_open_amount_range();
    let bound = ranged.bind_period_range(100, 200);
    assert_eq!(ranged.open_amount(), bound.open_amount());
    assert!(!bound.period_range());
}

fn native_for_open_amount_range() -> (Profiled, Native) {
    native(
        "MATCH (l:Leg) CALL fa.open_amount(l) YIELD open, age_days RETURN open FOR PERIOD 'A'..'B' EFFECTIVE AT '2026-03-31'",
    )
}

#[test]
fn yielded_open_amount_keeps_its_unit_and_exact_aggregation_contract() {
    let (_, query) = native(
        "MATCH (l:Leg)-[:IN_UNIT]->(u:Unit) \
         CALL fa.open_amount(l) YIELD open, age_days WHERE age_days > 30 \
         RETURN u.code AS unit, SUM(open) AS exposure, AVG(open) AS average \
         ORDER BY unit EFFECTIVE AT '2026-03-31'",
    );
    let aggregation = query.aggregation().unwrap();
    assert_eq!(
        aggregation
            .columns
            .iter()
            .map(|c| c.name.as_str())
            .collect::<Vec<_>>(),
        ["unit", "exposure", "average"]
    );
    assert!(matches!(
        aggregation.columns[1].value,
        Value::Aggregate {
            function: Function::Sum,
            amount: true,
            ..
        }
    ));
    assert!(matches!(
        aggregation.columns[2].value,
        Value::Aggregate {
            function: Function::Avg,
            amount: true,
            ..
        }
    ));
    assert!(!query.open_amount().unwrap().statement(3).contains("SUM("));
    for suffix in [
        "RETURN SUM(open)",
        "WHERE open > 0 RETURN open",
        "RETURN open ORDER BY open",
        "RETURN u.code, SUM(open) AS total ORDER BY total",
    ] {
        let text = format!(
            "MATCH (l:Leg)-[:IN_UNIT]->(u:Unit) CALL fa.open_amount(l) YIELD open, age_days {suffix} EFFECTIVE AT '2026-03-31'"
        );
        assert_eq!(refused(&text).law, Law::Amount, "{text}");
    }
    let (_, pinned) = native(
        "MATCH (l:Leg)-[:IN_UNIT]->(u:Unit {code:'USD'}) CALL fa.open_amount(l) YIELD open, age_days RETURN SUM(open) AS exposure ORDER BY exposure EFFECTIVE AT '2026-03-31'",
    );
    assert!(pinned.aggregation().is_some());
    let (_, nullable) = native(
        "MATCH (l:Leg)-[:IN_UNIT]->(u:Unit) CALL fa.open_amount(l) YIELD open, age_days WHERE open IS NOT NULL RETURN u.code, SUM(open) EFFECTIVE AT '2026-03-31'",
    );
    assert!(nullable.aggregation().is_some());
}

#[test]
fn a_pipeline_refuses_unbound_calls_ambiguous_names_and_unsupported_shapes() {
    let good = "MATCH (l:Leg) CALL fa.open_amount(l) YIELD open, age_days RETURN open EFFECTIVE AT '2026-03-31'";
    for text in [
        good.replace("EFFECTIVE AT '2026-03-31'", ""),
        good.replace(
            "EFFECTIVE AT '2026-03-31'",
            "EFFECTIVE BETWEEN '2026-03-01' AND '2026-03-31'",
        ),
        good.replace("fa.open_amount(l)", "fa.open_amount(m)"),
        good.replace("(l:Leg)", "(l:Account)"),
        good.replace("fa.open_amount(l)", "fa.lineage_net(l)"),
        good.replace("YIELD open, age_days", "YIELD open AS amount, age_days"),
        good.replace("RETURN open", "WITH open RETURN open"),
        good.replace("RETURN open", "MATCH (x:Account) RETURN open"),
        good.replace(
            "RETURN open",
            "CALL fa.open_amount(l) YIELD open, age_days RETURN open",
        ),
        good.replace("RETURN open", "RETURN *"),
        good.replace("RETURN open", "RETURN open AS l ORDER BY l"),
        good.replace("RETURN open", "RETURN l.amount AS open"),
        good.replace("RETURN open", "RETURN l.amount AS `open`"),
        good.replace("MATCH (l:Leg)", "MATCH (l:Leg), (open:Account)"),
        format!("EXPLAIN (CERTIFICATE) {good} AT BRANCH 'scenario:forecast'"),
    ] {
        assert_eq!(refused(&text).law, Law::Profile, "{text}");
    }
    let (profile, certified) = native(&format!("EXPLAIN (CERTIFICATE) {good}"));
    let (_, plain) = native(good);
    assert!(profile.certify);
    assert_eq!(
        certified, plain,
        "certification retains the same two stages"
    );
}

#[test]
fn lineage_net_is_a_pure_entry_stage_after_the_native_source() {
    // The plan's example derives metadata from the immutable payloads, so
    // old native edges need no kind/reason_code property backfill.
    let text = "MATCH (e:Entry)-[s:SUPERSEDES {kind:'Restates'}]->(t:Entry) \
                CALL fa.lineage_net(t) YIELD net_legs \
                RETURN t, e, s.reason_code, net_legs \
                FOR PERIOD 'FY2024-Q4' AS KNOWN AT 42;";
    let (profile, query) = native(text);
    assert_eq!(profile.known_at, KnownAt::Seq(42));
    assert!(query.open_amount().is_none());
    assert!(query.aggregation().is_none());
    assert_eq!(
        query.statement(42),
        "MATCH (e:Entry)-[s:SUPERSEDES]->(t:Entry), (t)-[:IN_PERIOD]->(__fa_period:Period) FOR SYSTEM_TIME AS OF SEQ 42 WHERE __fa_period.code = 'FY2024-Q4' RETURN t AS __fa_c0, e AS __fa_c1, s AS __fa_c2"
    );
    let stage = query.lineage_net().unwrap();
    assert_eq!(stage.input_columns(), 3);
    assert_eq!(stage.parameter(), "__fa_rows");
    assert_eq!(stage.columns(), ["t", "e", "s.reason_code", "net_legs"]);
    let metadata = &stage.supersessions()[0];
    assert_eq!(metadata.correction_column(), 1);
    assert_eq!(metadata.target_column(), 0);
    assert_eq!(metadata.edge_column(), 2);
    assert_eq!(metadata.kind_parameter(), "s0_kind");
    assert_eq!(metadata.reason_code_parameter(), "s0_reason_code");
    assert_eq!(
        stage.statement(42),
        "UNWIND $__fa_rows AS __fa_row FOR SYSTEM_TIME AS OF SEQ 42 WITH __fa_row.c0 AS __fa_c0, __fa_row.c1 AS __fa_c1, __fa_row.c2 AS __fa_c2, __fa_row.net_legs AS net_legs, __fa_row.s0_kind AS __fa_s0_kind, __fa_row.s0_reason_code AS __fa_s0_reason_code WHERE __fa_s0_kind = 'Restates' RETURN __fa_c0, __fa_c1, __fa_s0_reason_code, net_legs;"
    );
    let (certified, same) = native(&format!("EXPLAIN (CERTIFICATE) {text}"));
    assert!(certified.certify);
    assert_eq!(query, same);
    let (_, aliased) = native(
        "MATCH (e:Entry) CALL fa.lineage_net(e) YIELD net_legs RETURN net_legs AS positions;",
    );
    assert_eq!(aliased.lineage_net().unwrap().columns(), ["positions"]);
    assert!(aliased.lineage_net().unwrap().supersessions().is_empty());
}

#[test]
fn lineage_source_selectors_and_carried_properties_survive_historical_range_binding() {
    let (_, query) = native(
        "MATCH (e:Entry)-[s:SUPERSEDES]->(t:Entry) WHERE e.class = 3 \
         CALL fa.lineage_net(t) YIELD net_legs WHERE s.reason_code = 2 \
         RETURN t AS target, s.reason_code AS reason, net_legs AS positions \
         ORDER BY reason DESC SKIP 1 LIMIT 5 FOR PERIOD 'A'..'B' \
         EFFECTIVE BETWEEN '2026-01-01' AND '2026-03-31' AS KNOWN AT 17",
    );
    assert!(query.period_range());
    let bound = query.bind_period_range(100, 200);
    assert!(!bound.period_range());
    assert_eq!(query.lineage_net(), bound.lineage_net());
    let source = bound.statement(17);
    assert!(source.contains("(t)-[:IN_PERIOD]->(__fa_period:Period)"));
    assert!(source.contains("__fa_period.period_start >= 100 AND __fa_period.period_end <= 200"));
    assert!(source.contains(&format!(
        "t._fa_effective_day >= {} AND t._fa_effective_day <= {}",
        DateDay::parse("2026-01-01").unwrap().0,
        DateDay::parse("2026-03-31").unwrap().0,
    )));
    assert!(source.contains("AND (e.class = 3)"));
    assert!(source.ends_with("RETURN t AS __fa_c0, e AS __fa_c1, s AS __fa_c2"));
    assert!(!source.contains("s.reason_code = 2"));
    assert_eq!(query.bound_period_range(&source, 17), Some((100, 200)));
    let stage = bound.lineage_net().unwrap();
    assert_eq!(stage.input_columns(), 3);
    assert_eq!(stage.columns(), ["target", "reason", "positions"]);
    assert_eq!(
        stage.statement(17),
        "UNWIND $__fa_rows AS __fa_row FOR SYSTEM_TIME AS OF SEQ 17 WITH __fa_row.c0 AS __fa_c0, __fa_row.c1 AS __fa_c1, __fa_row.c2 AS __fa_c2, __fa_row.net_legs AS net_legs, __fa_row.s0_kind AS __fa_s0_kind, __fa_row.s0_reason_code AS __fa_s0_reason_code WHERE __fa_s0_reason_code = 2 RETURN __fa_c0 AS target, __fa_s0_reason_code AS reason, net_legs AS positions ORDER BY reason DESC SKIP 1 LIMIT 5"
    );
    let (_, with_legs) = native(
        "MATCH (e:Entry)-[:HAS_LEG]->(l:Leg), (other:Entry)-[:HAS_LEG]->(m:Leg) \
         CALL fa.lineage_net(e) YIELD net_legs RETURN l.side, m.side, net_legs \
         FOR PERIOD 'FY2026-P03' EFFECTIVE AT '2026-03-31'",
    );
    let source = with_legs.statement(7);
    assert!(source.contains("(e)-[:IN_PERIOD]->(__fa_period:Period)"));
    assert!(source.contains("e._fa_effective_day <="));
    assert!(!source.contains("l._fa_effective_day"));
    assert!(!source.contains("m._fa_effective_day"));
    assert!(!source.contains("other._fa_effective_day"));
}

#[test]
fn lineage_metadata_filters_remain_native_conjunctions_with_carried_values() {
    let (_, query) = native(
        "MATCH (e:Entry)-[s:SUPERSEDES {kind:'Reverses', reason_code:4}]->(t:Entry)-[:IN_PERIOD]->(p:Period) \
         WHERE e.class = 3 CALL fa.lineage_net(t) YIELD net_legs \
         WHERE s.reason_code = 2 OR p.code = 'A' \
         RETURN p.code, s.kind AS correction_kind, s.reason_code, 's.kind:s.reason_code' AS literal, net_legs \
         ORDER BY s.reason_code DESC, correction_kind SKIP 1 LIMIT 2",
    );
    assert_eq!(
        query.statement(12),
        "MATCH (e:Entry)-[s:SUPERSEDES]->(t:Entry)-[:IN_PERIOD]->(p:Period) FOR SYSTEM_TIME AS OF SEQ 12 WHERE e.class = 3 RETURN t AS __fa_c0, e AS __fa_c1, s AS __fa_c2, p.code AS __fa_c3",
    );
    let stage = query.lineage_net().unwrap();
    assert_eq!(stage.supersessions().len(), 1);
    assert_eq!(stage.input_columns(), 4);
    assert_eq!(
        stage.columns(),
        [
            "p.code",
            "correction_kind",
            "s.reason_code",
            "literal",
            "net_legs"
        ],
    );
    let statement = stage.statement(12);
    assert!(statement.contains(
        "WHERE (__fa_s0_kind = 'Reverses' AND __fa_s0_reason_code = 4) AND (__fa_s0_reason_code = 2 OR __fa_c3 = 'A')",
    ));
    assert!(statement.ends_with(
        "RETURN __fa_c3, __fa_s0_kind AS correction_kind, __fa_s0_reason_code, 's.kind:s.reason_code' AS literal, net_legs ORDER BY __fa_s0_reason_code DESC, correction_kind SKIP 1 LIMIT 2",
    ));
}

#[test]
fn pipeline_orders_direct_projections_by_their_output_names() {
    let lineage = "MATCH (e:Entry)-[s:SUPERSEDES]->(t:Entry)-[:IN_PERIOD]->(p:Period) \
        CALL fa.lineage_net(t) YIELD net_legs";
    let (_, query) = native(&format!(
        "{lineage} WHERE s.reason_code >= 2 \
         RETURN s.reason_code AS reason, p.code AS period, s.kind AS kind, \
         'ORDER BY s.reason_code' AS literal, net_legs \
         ORDER BY s.reason_code DESC, p.code ASC, kind SKIP 1 LIMIT 2"
    ));
    let stage = query.lineage_net().unwrap();
    assert_eq!(
        stage.columns(),
        ["reason", "period", "kind", "literal", "net_legs"]
    );
    assert!(stage.statement(9).ends_with(
        "WHERE __fa_s0_reason_code >= 2 RETURN __fa_s0_reason_code AS reason, \
         __fa_c3 AS period, __fa_s0_kind AS kind, 'ORDER BY s.reason_code' AS literal, net_legs \
         ORDER BY reason DESC, period ASC, kind SKIP 1 LIMIT 2"
    ));

    // An existing bare output remains a valid key. A different expression
    // containing that field is never a substitute for the field itself.
    for projection in [
        "s.reason_code AS reason, s.reason_code",
        "s.reason_code + 1 AS next_reason",
    ] {
        let (_, query) = native(&format!(
            "{lineage} RETURN {projection}, net_legs ORDER BY s.reason_code DESC"
        ));
        assert!(
            query
                .lineage_net()
                .unwrap()
                .statement(9)
                .ends_with("ORDER BY __fa_s0_reason_code DESC")
        );
    }

    let (_, query) = native(
        "MATCH (l:Leg)-[:POSTS_TO]->(a:Account) CALL fa.open_amount(l) YIELD open, age_days \
         WHERE age_days > 1 RETURN a.code AS account, age_days AS days, open \
         ORDER BY age_days DESC, a.code LIMIT 3 EFFECTIVE AT '2026-03-31'",
    );
    assert!(query.open_amount().unwrap().statement(9).ends_with(
        "WHERE age_days > 1 RETURN __fa_c1 AS account, age_days AS days, open \
         ORDER BY days DESC, account LIMIT 3"
    ));
}

#[test]
fn lineage_metadata_binds_each_directed_edge_and_reuses_shared_entry_columns() {
    let (_, query) = native(
        "MATCH (e:Entry)-[sa:SUPERSEDES {kind:'Reverses'}]->(t:Entry), \
         (t:Entry)<-[sb:SUPERSEDES {reason_code:2}]-(other:Entry) \
         CALL fa.lineage_net(t) YIELD net_legs \
         RETURN sa.kind, sb.kind, sa.reason_code, sb.reason_code, net_legs",
    );
    assert_eq!(
        query.statement(8),
        "MATCH (e:Entry)-[sa:SUPERSEDES]->(t:Entry), (t:Entry)<-[sb:SUPERSEDES]-(other:Entry) FOR SYSTEM_TIME AS OF SEQ 8 RETURN t AS __fa_c0, e AS __fa_c1, sa AS __fa_c2, other AS __fa_c3, sb AS __fa_c4",
    );
    let stage = query.lineage_net().unwrap();
    assert_eq!(stage.input_columns(), 5);
    assert_eq!(stage.supersessions().len(), 2);
    let first = &stage.supersessions()[0];
    let second = &stage.supersessions()[1];
    assert_eq!(first.correction_column(), 1);
    assert_eq!(first.target_column(), 0);
    assert_eq!(first.edge_column(), 2);
    assert_eq!(second.correction_column(), 3);
    assert_eq!(second.target_column(), 0);
    assert_eq!(second.edge_column(), 4);
    assert_eq!(second.kind_parameter(), "s1_kind");
    assert_eq!(second.reason_code_parameter(), "s1_reason_code");
    assert!(stage.statement(8).ends_with(
        "WHERE __fa_s0_kind = 'Reverses' AND __fa_s1_reason_code = 2 RETURN __fa_s0_kind, __fa_s1_kind, __fa_s0_reason_code, __fa_s1_reason_code, net_legs",
    ));
}

#[test]
fn lineage_metadata_removes_only_map_bytes_at_original_comment_and_selector_offsets() {
    let text = "  /* prefix */ EXPLAIN (CERTIFICATE) \
                MATCH (e:Entry {class:3})-[s:SUPERSEDES /* map */ {kind:'Re''states', reason_code:2}]->(t:Entry) \
                FOR PERIOD 'FY2026-P03' CALL fa.lineage_net(t) YIELD net_legs \
                RETURN s.reason_code AS reason, net_legs;";
    let (profile, query) = native(text);
    assert!(profile.certify);
    assert!(query.statement(9).starts_with(
        "MATCH (e:Entry {class:3})-[s:SUPERSEDES]->(t:Entry), (t)-[:IN_PERIOD]->(__fa_period:Period)",
    ));
    assert!(
        query
            .statement(9)
            .contains("__fa_period.code = 'FY2026-P03'")
    );
    assert!(query.lineage_net().unwrap().statement(9).ends_with(
        "WHERE __fa_s0_kind = 'Re''states' AND __fa_s0_reason_code = 2 RETURN __fa_s0_reason_code AS reason, net_legs;",
    ));
}

#[test]
fn lineage_metadata_refuses_ambiguous_or_nonmonetary_relationship_witnesses() {
    let good = "MATCH (e:Entry)-[s:SUPERSEDES]->(t:Entry) CALL fa.lineage_net(t) YIELD net_legs RETURN s.kind, s.reason_code, net_legs";
    for text in [
        good.replace("(e:Entry)", "(e:BankUnmatch)"),
        good.replace("(e:Entry)", "(e)"),
        good.replace("(e:Entry)", "(e:Entry|BankUnmatch)"),
        good.replace("-[s:SUPERSEDES]->", "-[s:SUPERSEDES]-"),
        good.replace("-[s:SUPERSEDES]->", "<-[s:SUPERSEDES]->"),
        good.replace("[s:SUPERSEDES]", "[s:SUPERSEDES|IN_BOOK]"),
        good.replace("[s:SUPERSEDES]", "[s:IN_BOOK|SUPERSEDES]"),
        good.replace("[s:SUPERSEDES]", "[s:SUPERSEDES*1..2]"),
        good.replace("->(t:Entry)", "->{1,2}(t:Entry)"),
        good.replace(" CALL", ", (e:Entry)-[s:SUPERSEDES]->(other:Entry) CALL"),
        good.replace(" CALL", ", (a:Account)-[s:IN_BOOK]->(b:Book) CALL"),
        good.replace(" CALL", ", (s:Entry) CALL"),
        good.replace("RETURN s.kind", "RETURN s.kind.extra"),
        good.replace("RETURN s.kind", "RETURN s.kind[0]"),
        good.replace("RETURN s.kind", "RETURN e.s.kind"),
    ] {
        assert_eq!(refused(&text).law, Law::Profile, "{text}");
    }
    let anonymous = "MATCH (e:Entry)-[:SUPERSEDES {kind:'Reverses'}]->(t:Entry) CALL fa.lineage_net(t) YIELD net_legs RETURN net_legs";
    assert!(refused(anonymous).message.contains("named directed"));
}

#[test]
fn lineage_metadata_inline_maps_require_complete_unique_scalar_literals() {
    let good = "MATCH (e:Entry)-[s:SUPERSEDES {kind:'Reverses',reason_code:2}]->(t:Entry) CALL fa.lineage_net(t) YIELD net_legs RETURN s.kind, net_legs";
    for replacement in [
        "kind:Reverses",
        "kind:'Reverses' + 'suffix'",
        "kind:2",
        "kind:'Reverses',kind:'Restates'",
        "reason_code:2,reason_code:4",
        "reason_code:'2'",
        "reason_code:2 + 2",
        "reason_code:-1",
        "reason_code:65536",
        "kind:'Reverses',disposition:1",
        "kind:'Reverses',",
    ] {
        let text = good.replace("kind:'Reverses',reason_code:2", replacement);
        assert_eq!(refused(&text).law, Law::Profile, "{text}");
    }
    for replacement in [
        "reason_code:0",
        "reason_code:65535",
        "kind:'UnregisteredKind'",
    ] {
        let (_, query) = native(&good.replace("kind:'Reverses',reason_code:2", replacement));
        assert_eq!(query.lineage_net().unwrap().supersessions().len(), 1);
    }
}

#[test]
fn lineage_metadata_source_where_moves_whole_boolean_predicates_to_native_rows() {
    for (predicate, rewritten, ordinary) in [
        ("s.kind = 'Reverses'", "__fa_s0_kind = 'Reverses'", false),
        (
            "s.kind IN ['Reverses', 'Reclassifies']",
            "__fa_s0_kind IN ['Reverses', 'Reclassifies']",
            false,
        ),
        (
            "e.class = 3 AND s.reason_code = 2",
            "__fa_c3 = 3 AND __fa_s0_reason_code = 2",
            true,
        ),
        (
            "s.kind = 'Reverses' OR e.class = 3",
            "__fa_s0_kind = 'Reverses' OR __fa_c3 = 3",
            true,
        ),
    ] {
        let text = format!(
            "MATCH (e:Entry)-[s:SUPERSEDES]->(t:Entry) WHERE {predicate} \
             CALL fa.lineage_net(t) YIELD net_legs RETURN net_legs",
        );
        let (_, query) = native(&text);
        assert!(!query.statement(21).contains("WHERE"));
        let mut source = "MATCH (e:Entry)-[s:SUPERSEDES]->(t:Entry) FOR SYSTEM_TIME AS OF SEQ 21 RETURN t AS __fa_c0, e AS __fa_c1, s AS __fa_c2".to_string();
        if ordinary {
            source.push_str(", e.class AS __fa_c3");
        }
        assert_eq!(query.statement(21), source);
        assert!(
            query
                .lineage_net()
                .unwrap()
                .statement(21)
                .ends_with(&format!("WHERE ({rewritten}) RETURN net_legs",))
        );
    }
}

#[test]
fn lineage_metadata_source_filters_compose_with_inline_later_and_native_filters() {
    let text = "  /* offset */ EXPLAIN (CERTIFICATE) \
        MATCH (e:Entry)-[s:SUPERSEDES {kind:'Reverses'}]->(t:Entry) \
        WHERE s.reason_code = 4 OR e.class = 3 /* keep the whole OR */ \
        MATCH (t)-[:IN_PERIOD]->(p:Period) WHERE p.code = 'A' \
        MATCH (other:Entry)-[other_s:SUPERSEDES {reason_code:2}]->(other_t:Entry) \
        WHERE other_s.kind = 'Reclassifies' OR p.code = 'B' \
        CALL fa.lineage_net(t) YIELD net_legs \
        WHERE s.kind = 'Reverses' OR p.code = 'EXISTS { MATCH s.kind }' \
        RETURN e.class, p.code, other_s.reason_code, net_legs ORDER BY p.code";
    let (profile, query) = native(text);
    assert!(profile.certify);
    assert_eq!(
        query.statement(22),
        "MATCH (e:Entry)-[s:SUPERSEDES]->(t:Entry) MATCH (t)-[:IN_PERIOD]->(p:Period) FOR SYSTEM_TIME AS OF SEQ 22 WHERE p.code = 'A' MATCH (other:Entry)-[other_s:SUPERSEDES]->(other_t:Entry) RETURN t AS __fa_c0, e AS __fa_c1, s AS __fa_c2, other AS __fa_c3, other_t AS __fa_c4, other_s AS __fa_c5, e.class AS __fa_c6, p.code AS __fa_c7",
    );
    let stage = query.lineage_net().unwrap();
    assert_eq!(stage.supersessions().len(), 2);
    assert!(stage.statement(22).ends_with(
        "WHERE (__fa_s0_kind = 'Reverses' AND __fa_s1_reason_code = 2 AND (__fa_s0_reason_code = 4 OR __fa_c6 = 3) AND (__fa_s1_kind = 'Reclassifies' OR __fa_c7 = 'B')) AND (__fa_s0_kind = 'Reverses' OR __fa_c7 = 'EXISTS { MATCH s.kind }') RETURN __fa_c6, __fa_c7, __fa_s1_reason_code, net_legs ORDER BY __fa_c7",
    ));
    // Metadata-free WHERE predicates retain their native source position,
    // including quoted words that resemble metadata accesses or clauses.
    let (_, unchanged) = native(
        "MATCH (e:Entry)-[s:SUPERSEDES]->(t:Entry) WHERE e.class = 3 OR 's.kind' = 'MATCH' \
         CALL fa.lineage_net(t) YIELD net_legs RETURN s.reason_code, net_legs",
    );
    assert!(
        unchanged
            .statement(22)
            .contains("WHERE e.class = 3 OR 's.kind' = 'MATCH' RETURN")
    );
    assert!(
        !unchanged
            .lineage_net()
            .unwrap()
            .statement(22)
            .contains(" WHERE ")
    );
}

#[test]
fn lineage_metadata_deferred_where_refuses_graph_reads_and_later_bindings() {
    let head = "MATCH (e:Entry)-[s:SUPERSEDES]->(t:Entry) WHERE ";
    let tail = " CALL fa.lineage_net(t) YIELD net_legs RETURN net_legs";
    for predicate in [
        "s.kind = 'Reverses' AND EXISTS { MATCH (x:Entry) RETURN x }",
        "s.kind = 'Reverses' AND COUNT { MATCH (x:Entry) RETURN x } > 0",
        "s.kind = 'Reverses' AND {result: EXISTS { MATCH (x:Entry) RETURN x }}.result",
        "s.kind = 'Reverses' AND (e)-[:SUPERSEDES]->(t)",
        "s.kind = 'Reverses' AND (e)-->(t)",
        "s.kind = 'Reverses' AND (t)<--(e)",
        "s.kind = 'Reverses' AND ()-->(t)",
        "s.kind = 'Reverses' AND ()--(t)",
        "s.kind = 'Reverses' AND ()<--(t)",
    ] {
        let text = format!("{head}{predicate}{tail}");
        let refusal = refused(&text);
        assert_eq!(refusal.law, Law::Profile, "{text}");
        assert!(
            refusal.message.contains("graph") && refusal.fix.contains("preceding MATCH"),
            "{refusal:?}",
        );
    }
    for expression in [
        "ALL(s IN [{kind:'X'}] WHERE s.kind = 'X')",
        "ANY(s IN [{kind:'X'}] WHERE s.kind = 'X')",
        "ALL(e IN [t] WHERE e.class = 3)",
        "[s IN [{kind:'X'}] | s.kind]",
        "REDUCE(s = 0, x IN [1] | s + x)",
    ] {
        let source = format!("{head}s.kind = 'Reverses' AND {expression}{tail}");
        assert!(refused(&source).message.contains("local iterator bindings"));
        let continuation = format!(
            "MATCH (e:Entry)-[s:SUPERSEDES]->(t:Entry) CALL fa.lineage_net(t) YIELD net_legs RETURN {expression}, s.kind, net_legs",
        );
        assert!(
            refused(&continuation)
                .message
                .contains("local iterator bindings")
        );
    }
    let (_, fresh) = native(
        "MATCH (e:Entry)-[s:SUPERSEDES]->(t:Entry) CALL fa.lineage_net(t) YIELD net_legs \
         RETURN ALL(x IN [{kind:'Reverses'}] WHERE x.kind = s.kind), \
         REDUCE(total = 0, item IN [1,2] | total + item), net_legs",
    );
    assert!(fresh.lineage_net().unwrap().statement(22).ends_with(
        "RETURN ALL(x IN [{kind:'Reverses'}] WHERE x.kind = __fa_s0_kind), REDUCE(total = 0, item IN [1,2] | total + item), net_legs",
    ));
    let forward = format!(
        "{head}s.kind = 'Reverses' OR p.code = 'P' MATCH (t)-[:IN_PERIOD]->(p:Period){tail}",
    );
    assert!(refused(&forward).message.contains("later MATCH"));
    let yield_read = format!("{head}s.kind = 'Reverses' AND net_legs IS NOT NULL{tail}");
    assert!(
        refused(&yield_read)
            .message
            .contains("before CALL yields it")
    );
    let pattern = "MATCH (e:Entry)-[s:SUPERSEDES]->(t:Entry {class:s.reason_code}) CALL fa.lineage_net(t) YIELD net_legs RETURN net_legs";
    assert!(
        refused(pattern)
            .message
            .contains("not other pattern expressions")
    );
}

#[test]
fn lineage_without_metadata_retains_original_source_and_continuation_bytes() {
    let (_, query) = native(
        "MATCH (e:Entry)-[s:SUPERSEDES]->(t:Entry) WHERE e.class = 3 \
         CALL fa.lineage_net(t) YIELD net_legs RETURN t, e, s, net_legs",
    );
    assert_eq!(
        query.statement(11),
        "MATCH (e:Entry)-[s:SUPERSEDES]->(t:Entry) FOR SYSTEM_TIME AS OF SEQ 11 WHERE e.class = 3 RETURN t AS __fa_c0, e AS __fa_c1, s AS __fa_c2",
    );
    let stage = query.lineage_net().unwrap();
    assert!(stage.supersessions().is_empty());
    assert_eq!(
        stage.statement(11),
        "UNWIND $__fa_rows AS __fa_row FOR SYSTEM_TIME AS OF SEQ 11 WITH __fa_row.c0 AS __fa_c0, __fa_row.c1 AS __fa_c1, __fa_row.c2 AS __fa_c2, __fa_row.net_legs AS net_legs RETURN __fa_c0, __fa_c1, __fa_c2, net_legs",
    );
    let (_, ordinary) = native(
        "MATCH (e:Entry) CALL fa.lineage_net(e) YIELD net_legs RETURN e.kind, e.reason_code, net_legs",
    );
    assert!(ordinary.lineage_net().unwrap().supersessions().is_empty());
    assert!(
        ordinary
            .statement(11)
            .ends_with("RETURN e AS __fa_c0, e.kind AS __fa_c1, e.reason_code AS __fa_c2",)
    );
}

#[test]
fn lineage_net_requires_an_entry_binding_and_one_unambiguous_yield() {
    let good = "MATCH (e:Entry) CALL fa.lineage_net(e) YIELD net_legs RETURN net_legs";
    for text in [
        good.replace("fa.lineage_net(e)", "fa.lineage_net(m)"),
        good.replace("fa.lineage_net(e)", "fa.lineage_net('e')"),
        good.replace("(e:Entry)", "(e:Leg)"),
        good.replace("(e:Entry)", "(e:Account)"),
        good.replace("YIELD net_legs", "YIELD open, age_days"),
        good.replace("YIELD net_legs", "YIELD net_legs AS positions"),
        good.replace("YIELD net_legs", "YIELD net_legs, root"),
        good.replace("(e:Entry)", "(e:Entry), (net_legs:Account)"),
        good.replace("(e:Entry)", "(e:Entry)-[net_legs:SUPERSEDES]->(t:Entry)"),
        good.replace("RETURN net_legs", "RETURN net_legs AS e"),
        good.replace("RETURN net_legs", "RETURN e.class AS net_legs"),
        good.replace("RETURN net_legs", "RETURN *"),
        good.replace("RETURN net_legs", "WITH net_legs RETURN net_legs"),
        good.replace("RETURN net_legs", "MATCH (x:Entry) RETURN net_legs"),
        good.replace(
            "RETURN net_legs",
            "CALL fa.lineage_net(e) YIELD net_legs RETURN net_legs",
        ),
        good.replace(
            "RETURN net_legs",
            "CALL fa.open_amount(e) YIELD open, age_days RETURN net_legs",
        ),
        format!("EXPLAIN (CERTIFICATE) {good} AT BRANCH 'scenario:forecast'"),
    ] {
        assert_eq!(refused(&text).law, Law::Profile, "{text}");
    }
    let (scenario, _) = native(&format!("{good} AT BRANCH 'scenario:forecast'"));
    assert!(!scenario.certify);
    let (_, names) = native(
        "MATCH (e:Entry), (open:Account) CALL fa.lineage_net(e) YIELD net_legs \
         RETURN open.code, e.net_legs AS source_name, net_legs AS positions ORDER BY source_name",
    );
    assert_eq!(
        names.lineage_net().unwrap().columns(),
        ["open.code", "source_name", "positions"]
    );
    let (_, map) = native(
        "MATCH (e:Entry) CALL fa.lineage_net(e) YIELD net_legs \
         RETURN {net_legs: e.class} AS source, net_legs AS positions",
    );
    assert!(
        map.statement(9)
            .ends_with("RETURN e AS __fa_c0, e.class AS __fa_c1")
    );
    assert!(
        map.lineage_net()
            .unwrap()
            .statement(9)
            .contains("RETURN {net_legs: __fa_c1} AS source, net_legs AS positions")
    );
}

#[test]
fn lineage_net_and_its_aliases_remain_opaque_to_native_amount_operations() {
    let prefix = "MATCH (e:Entry) CALL fa.lineage_net(e) YIELD net_legs";
    for suffix in [
        "WHERE net_legs IS NOT NULL RETURN net_legs",
        "RETURN net_legs ORDER BY net_legs",
        "RETURN net_legs AS positions ORDER BY positions",
        "RETURN net_legs AS positions, positions",
        "RETURN net_legs AS positions LIMIT positions",
        "RETURN net_legs AS positions, {result: positions}",
        "RETURN net_legs[0]",
        "RETURN net_legs[0].net_debit",
        "RETURN net_legs.net_debit",
        "RETURN net_legs + 1",
        "RETURN net_legs = []",
        "RETURN SIZE(net_legs)",
        "RETURN COUNT(net_legs)",
        "RETURN SUM(net_legs)",
        "RETURN [net_legs]",
        "RETURN {positions: net_legs}",
        "RETURN {outer: {positions: net_legs}}",
        "RETURN CASE WHEN e.class = 3 THEN net_legs ELSE [] END",
    ] {
        let text = format!("{prefix} {suffix}");
        let refusal = refused(&text);
        assert_eq!(refusal.law, Law::Amount, "{text}");
        assert!(refusal.message.contains("opaque"), "{text}: {refusal:?}");
    }
    let prefix = "MATCH (e:Entry)-[:HAS_LEG]->(l:Leg) CALL fa.lineage_net(e) YIELD net_legs";
    for suffix in [
        "RETURN SUM(l.amount), net_legs",
        "WHERE l.amount > 0 RETURN net_legs",
        "RETURN l.amount AS amount, net_legs ORDER BY amount",
    ] {
        let text = format!("{prefix} {suffix}");
        assert_eq!(refused(&text).law, Law::Amount, "{text}");
    }
    let (_, projected) = native(&format!(
        "{prefix} RETURN l.amount AS amount, l.unit_id AS unit, net_legs"
    ));
    assert!(projected.statement(4).contains("l.amount AS __fa_c1"));
    assert_eq!(
        projected.lineage_net().unwrap().columns(),
        ["amount", "unit", "net_legs"]
    );
}

/// Plan §7.4: a restatement view is a known-at selector of one period's
/// report. It compiles to the one system-time clause, the sequence the
/// caller resolves, and refuses without a period, beside another known-at
/// or on a branch.
#[test]
fn restatement_views_select_the_period_as_it_was_reported() {
    for (text, view) in [
        (
            "MATCH (e:Entry) FOR PERIOD 'FY2026-P03' RETURN COUNT(*) AS entries AS ORIGINALLY REPORTED",
            Reported::Originally,
        ),
        (
            "MATCH (e:Entry) FOR PERIOD 'FY2026-P03' AS ISSUED TO 'board' RETURN COUNT(*) AS entries",
            Reported::IssuedTo("board".into()),
        ),
        (
            "AS REPORTED IN 'C:ab' MATCH (e:Entry) FOR PERIOD 'FY2026-P03' RETURN COUNT(*) AS entries",
            Reported::In("C:ab".into()),
        ),
    ] {
        let (p, n) = native(text);
        assert_eq!(p.known_at, KnownAt::Reported(view), "{text}");
        assert_eq!(p.period.as_deref(), Some("FY2026-P03"), "{text}");
        assert_eq!(
            n.statement(9),
            "MATCH (e:Entry), (e)-[:IN_PERIOD]->(__fa_period:Period) FOR SYSTEM_TIME AS OF SEQ 9 WHERE __fa_period.code = 'FY2026-P03' RETURN COUNT(*) AS entries",
            "{text}"
        );
    }
    let tb = rewrite("CALL fa.trial_balance FOR PERIOD 'FY2026-P03' AS ORIGINALLY REPORTED")
        .expect("the trial balance as originally reported");
    assert_eq!(tb.selection, Selection::TrialBalance);
    assert_eq!(tb.known_at, KnownAt::Reported(Reported::Originally));
    // An alias that spells a view word stays a name.
    let (p, _) = native("MATCH (e:Entry) FOR PERIOD 'FY2026-P03' RETURN e AS originally");
    assert_eq!(p.known_at, KnownAt::Head);
    for (text, says) in [
        (
            "CALL fa.trial_balance AS ORIGINALLY REPORTED",
            "names no FOR PERIOD",
        ),
        (
            "MATCH (e:Entry) FOR PERIOD 'FY2026-P03' RETURN e AS ORIGINALLY REPORTED AS KNOWN AT 3",
            "one known-at",
        ),
        (
            "MATCH (e:Entry) FOR PERIOD 'FY2026-P03' RETURN e AS ISSUED TO board",
            "quoted audience",
        ),
        (
            "MATCH (e:Entry) FOR PERIOD 'FY2026-P03' RETURN e AS REPORTED IN C",
            "quoted statement certificate",
        ),
        (
            "MATCH (e:Entry) FOR PERIOD 'FY2026-P03' AT BRANCH 'scenario:x' RETURN e AS ORIGINALLY REPORTED",
            "replay's head",
        ),
    ] {
        let r = refused(text);
        assert_eq!(r.law, Law::Profile, "{text}");
        assert!(r.message.contains(says), "{text}: {r:?}");
    }
}

#[test]
fn a_query_only_reads() {
    for (text, says) in [
        ("MATCH (a:Account) SET a.name = 'x' RETURN a", "read-only"),
        ("MATCH (a:Account) DETACH DELETE a", "read-only"),
        ("CREATE (a:Account)", "read-only"),
        (
            "MATCH (a:Account) WHERE a.code = $code RETURN a",
            "no parameters",
        ),
        ("MATCH (r:Register) RETURN r", "register cache"),
        ("MATCH (r:Leg|RegisterState) RETURN r", "register cache"),
        ("MATCH (r:RegisterCheckpoint) RETURN r", "register cache"),
        (
            "MATCH (r:Leg|RegisterCheckpoint) RETURN r",
            "register cache",
        ),
        (
            "MATCH (r:Entry&RegisterCheckpoint) RETURN r",
            "register cache",
        ),
        ("MATCH (__fa_entry:Entry) RETURN __fa_entry", "__fa_"),
        ("OPTIONAL MATCH (a:Account) RETURN a", "begins with MATCH"),
        ("MATCH (a:Account)", "returns nothing"),
        ("AS KNOWN AT 3", "only selectors"),
        ("", "bytes of text"),
    ] {
        let r = refused(text);
        assert_eq!(r.law, Law::Profile, "{text}");
        assert!(r.message.contains(says), "{text}: {r:?}");
    }
}

#[test]
fn an_aggregate_over_amounts_is_confined_to_one_unit() {
    for text in [
        "MATCH (l:Leg)-[:IN_UNIT]->(u:Unit) RETURN u.code, SUM(l.amount) AS total",
        "MATCH (l:Leg)-[:IN_UNIT]->(u:Unit) RETURN u, l.side, SUM(l.amount) AS total",
        "MATCH (u:Unit)<-[:IN_UNIT]-(l:Leg) RETURN u.unit_id, AVG(l.amount) AS mean",
        "MATCH (l:Leg) RETURN l.unit_id, SUM(l.amount) AS total",
        "MATCH (l:Leg)-[:IN_UNIT]->(u:Unit {code: 'USD'}) RETURN SUM(l.amount) AS total",
        "MATCH (l:Leg) WHERE l.unit_id = 1 RETURN MAX(l.amount) AS largest",
        "MATCH (l:Leg)-[:IN_UNIT]->(u:Unit) WHERE u.code = 'USD' AND l.side = 0 RETURN SUM(l.amount) AS debits",
    ] {
        let (_, n) = native(text);
        assert!(n.aggregation().is_some(), "{text}");
    }
    for text in [
        "MATCH (l:Leg) RETURN SUM(l.amount) AS total",
        "MATCH (l:Leg)-[:POSTS_TO]->(a:Account) RETURN a.code, SUM(l.amount) AS total",
        // An account code is not a unit.
        "MATCH (l:Leg)-[:POSTS_TO]->(a:Account) WHERE a.code = '1000' RETURN SUM(l.amount) AS total",
        // A pin under OR pins nothing.
        "MATCH (l:Leg)-[:IN_UNIT]->(u:Unit) WHERE u.code = 'USD' OR u.code = 'EUR' RETURN SUM(l.amount) AS total",
        // A negated pin pins nothing.
        "MATCH (l:Leg)-[:IN_UNIT]->(u:Unit) WHERE NOT u.code = 'USD' RETURN SUM(l.amount) AS total",
        "MATCH (l:Leg) RETURN COLLECT(l.amount) AS amounts",
        // The unit key must be its own item, outside the aggregate.
        "MATCH (l:Leg) RETURN SUM(l.amount + l.unit_id) AS total",
    ] {
        let r = refused(text);
        assert_eq!(r.law, Law::Amount, "{text}: {r:?}");
        assert!(
            r.fix.contains("per unit") || r.fix.contains("pin one unit"),
            "{text}: {r:?}"
        );
    }
}

#[test]
fn an_amount_compares_only_within_one_unit_and_never_with_a_literal() {
    for text in [
        "MATCH (l:Leg)-[:IN_UNIT]->(u:Unit {code: 'USD'}) RETURN l ORDER BY l.amount DESC",
        "MATCH (a:Leg)-[:IN_UNIT]->(u:Unit {code: 'USD'}), (b:Leg)-[:IN_UNIT]->(v:Unit {code: 'USD'}) WHERE a.amount = b.amount RETURN a, b",
        "MATCH (l:Leg) RETURN l.amount, l.unit_id",
        "MATCH (l:Leg) WHERE l.amount IS NULL RETURN COUNT(*) AS unmirrored",
        "MATCH (l:Leg) RETURN COUNT(l.amount) AS mirrored",
        "MATCH (l:Leg) RETURN CASE 100 WHEN COUNT(l.amount) THEN true ELSE false END",
    ] {
        native(text);
    }
    for (text, says) in [
        ("MATCH (l:Leg) RETURN l ORDER BY l.amount", "across units"),
        (
            "MATCH (l:Leg) WHERE l.unit_id = 1 AND l.amount > 100 RETURN l",
            "literal",
        ),
        ("MATCH (l:Leg) WHERE 100 <= l.amount RETURN l", "literal"),
        ("MATCH (l:Leg {amount: 5}) RETURN l", "literal"),
        ("MATCH (l:Leg) WHERE l.amount > 0.5 RETURN l", "float"),
        (
            "MATCH (a:Leg), (b:Leg) RETURN a.amount + b.amount AS both",
            "not pinned to one unit",
        ),
        (
            "MATCH (a:Leg)-[:IN_UNIT]->(u:Unit {code: 'USD'}), (b:Leg)-[:IN_UNIT]->(v:Unit {code: 'EUR'}) WHERE a.amount > b.amount RETURN a",
            "different units",
        ),
        // An aggregate's alias carries its unit: grouped is not pinned.
        (
            "MATCH (l:Leg) WITH l.unit_id AS unit, SUM(l.amount) AS total RETURN unit, total ORDER BY total",
            "across units",
        ),
    ] {
        let r = refused(text);
        assert_eq!(r.law, Law::Amount, "{text}: {r:?}");
        assert!(r.message.contains(says), "{text}: {r:?}");
    }
}

/// Projecting a predicate must enforce the same amount law as filtering it.
/// Neither grouping parentheses nor CASE's implicit equality creates an exact
/// decimal literal or supplies a missing unit witness.
#[test]
fn amount_predicate_literals_are_refused_in_every_expression_position() {
    let matched = "MATCH (a:Leg {unit_id: 1}), (b:Leg {unit_id: 1})";
    for expression in [
        "a.amount > 100",
        "100 <= a.amount",
        "(a.amount) > 100",
        "100 <= (a.amount)",
        "a.amount > (100)",
        "(100) <= a.amount",
        "((a.amount)) >= ((-100))",
        "((+100)) <> ((a.amount))",
        "a.amount = '100.00'",
        "CASE WHEN a.amount > 100 THEN true ELSE false END",
        "CASE WHEN ((100)) < ((a.amount)) THEN 1 ELSE 0 END",
        "CASE a.amount WHEN 100 THEN true ELSE false END",
        "CASE 100 WHEN a.amount THEN true ELSE false END",
        "CASE ((-100)) WHEN ((a.amount)) THEN true ELSE false END",
        "CASE 100 WHEN 99 THEN CASE b.amount WHEN a.amount THEN 1 ELSE 2 END WHEN a.amount THEN 3 ELSE 0 END",
        "CASE ((a.amount)) WHEN ((100)) THEN true ELSE false END",
        "CASE a.amount WHEN b.amount THEN 1 WHEN ((100)) THEN 2 ELSE 0 END",
        "CASE a.amount WHEN b.amount THEN CASE b.amount WHEN a.amount THEN 1 ELSE 2 END WHEN 100 THEN 3 ELSE 0 END",
    ] {
        for suffix in [
            format!("RETURN {expression} AS result"),
            format!("WITH {expression} AS result RETURN result"),
            format!("WHERE {expression} RETURN a"),
        ] {
            let query = format!("{matched} {suffix}");
            let refusal = refused(&query);
            assert_eq!(refusal.law, Law::Amount, "{query}: {refusal:?}");
            assert!(refusal.message.contains("literal"), "{query}: {refusal:?}");
        }
    }
    for predicate in ["value > 100", "((100)) < ((value))"] {
        let query = format!("{matched} WITH a.amount AS value RETURN {predicate} AS result");
        let refusal = refused(&query);
        assert_eq!(refusal.law, Law::Amount, "{query}: {refusal:?}");
        assert!(refusal.message.contains("literal"), "{query}: {refusal:?}");
    }
    let query = "MATCH (l:Leg)-[:IN_UNIT]->(u:Unit {code: 'USD'}) CALL fa.open_amount(l) YIELD open, age_days RETURN ((open)) > ((100)) AS result EFFECTIVE AT '2026-03-31'";
    assert_eq!(refused(query).law, Law::Amount);
}

#[test]
fn projected_amount_predicates_require_unit_provenance() {
    for query in [
        "MATCH (l:Leg) RETURN l.amount = l.amount AS equal",
        "MATCH (l:Leg) RETURN ((l.amount)) = ((l.amount)) AS equal",
        "MATCH (l:Leg) WITH l.amount = l.amount AS equal RETURN equal",
        "MATCH (l:Leg) RETURN CASE l.amount WHEN l.amount THEN true ELSE false END",
        "MATCH (a:Leg {unit_id: 1}), (b:Leg {unit_id: 2}) RETURN a.amount = b.amount AS equal",
        "MATCH (a:Leg {unit_id: 1}), (b:Leg {unit_id: 2}) RETURN CASE a.amount WHEN b.amount THEN true ELSE false END",
    ] {
        let refusal = refused(query);
        assert_eq!(refusal.law, Law::Amount, "{query}: {refusal:?}");
    }
}

#[test]
fn amount_predicates_keep_exact_comparisons_null_checks_and_scalar_aliases() {
    let matched = "MATCH (a:Leg {unit_id: 1}), (b:Leg {unit_id: 1})";
    for expression in [
        "a.amount = b.amount",
        "((a.amount)) <> ((b.amount))",
        "a.amount <= b.amount",
        "NOT ((a.amount) > (b.amount))",
        "(a.amount = b.amount) OR (a.amount < b.amount)",
        "CASE WHEN a.amount = b.amount THEN true ELSE false END",
        "CASE a.amount WHEN b.amount THEN true ELSE false END",
        "CASE ((a.amount)) WHEN ((b.amount)) THEN true ELSE false END",
        "CASE a.amount WHEN b.amount THEN CASE 1 WHEN 1 THEN true ELSE false END ELSE false END",
    ] {
        for suffix in [
            format!("RETURN {expression} AS result"),
            format!("WITH {expression} AS result RETURN result"),
            format!("WHERE {expression} RETURN a"),
        ] {
            native(&format!("{matched} {suffix}"));
        }
    }
    for query in [
        "MATCH (l:Leg) RETURN l.amount, l.unit_id",
        "MATCH (l:Leg) RETURN (l.amount) IS NULL AS missing",
        "MATCH (l:Leg) WHERE ((l.amount)) IS NOT NULL RETURN l.amount",
        "MATCH (l:Leg) WITH (l.amount) IS NULL AS missing WHERE missing = true RETURN missing",
        "MATCH (l:Leg) WITH COUNT(l.amount) AS count WHERE count > 0 RETURN count",
        "MATCH (l:Leg) WITH (COUNT(l.amount)) AS count RETURN count > 0 AS nonempty",
        "MATCH (a:Leg {unit_id: 1}), (b:Leg {unit_id: 1}) WITH a.amount = b.amount AS equal WHERE equal = true RETURN equal",
        "MATCH (l:Leg {unit_id: 1}) WITH l.amount AS value RETURN ((value)) = ((value)) AS equal",
        "MATCH (l:Leg {unit_id: 1}) WITH l.amount AS value WHERE (value) IS NOT NULL RETURN value",
        "MATCH (l:Leg) RETURN COUNT(l.amount) AS mirrored",
        "MATCH (l:Leg) RETURN l.unit_id AS unit, SUM(l.amount) AS total",
    ] {
        native(query);
    }
}

#[test]
fn an_amount_aggregate_returns_its_keys_and_arguments_for_exact_aggregation() {
    let (_, n) = native(
        "MATCH (l:Leg)-[:IN_UNIT]->(u:Unit {code: 'USD'}) WHERE l.side = 0 RETURN u.code AS unit, COUNT(*) AS legs, SUM(l.amount) AS total, MAX(l.amount) ORDER BY total DESC, unit LIMIT 5 FOR PERIOD 'FY2026-P03'",
    );
    assert_eq!(
        n.statement(4),
        "MATCH (l:Leg)-[:IN_UNIT]->(u:Unit {code: 'USD'}), (__fa_entry:Entry)-[:HAS_LEG]->(l), (__fa_entry)-[:IN_PERIOD]->(__fa_period:Period) FOR SYSTEM_TIME AS OF SEQ 4 WHERE __fa_period.code = 'FY2026-P03' AND (l.side = 0) RETURN u.code AS __fa_c0, l.amount AS __fa_c1, l.amount AS __fa_c2"
    );
    let plan = n.aggregation().expect("an aggregation");
    let names: Vec<&str> = plan.columns.iter().map(|c| c.name.as_str()).collect();
    assert_eq!(names, ["unit", "legs", "total", "MAX(l.amount)"]);
    assert_eq!(plan.columns[0].value, Value::Key(0));
    assert_eq!(
        plan.columns[1].value,
        Value::Aggregate {
            function: Function::Count,
            native: None,
            amount: false
        }
    );
    assert_eq!(
        plan.columns[2].value,
        Value::Aggregate {
            function: Function::Sum,
            native: Some(1),
            amount: true
        }
    );
    assert_eq!(plan.order, [(2, true), (0, false)]);
    assert_eq!((plan.skip, plan.limit), (0, Some(5)));
    for (text, says) in [
        (
            "MATCH (l:Leg) WHERE l.unit_id = 2 WITH SUM(l.amount) AS total RETURN total",
            "before the final RETURN",
        ),
        (
            "MATCH (l:Leg) RETURN DISTINCT l.unit_id, SUM(l.amount) AS total",
            "DISTINCT",
        ),
        (
            "MATCH (l:Leg) RETURN l.unit_id, SUM(l.amount) + 1 AS total",
            "inside an expression",
        ),
        (
            "MATCH (l:Leg) RETURN l.unit_id, SUM(l.amount * 2) AS total",
            "one binding or property",
        ),
        (
            "MATCH (l:Leg) RETURN l.unit_id, SUM(l.amount) AS total ORDER BY l.side",
            "names no RETURN column",
        ),
        (
            "MATCH (l:Leg)-[:IN_UNIT]->(u:Unit {code: 'USD'}) RETURN l.side, AVG(l.amount) AS mean ORDER BY mean",
            "average",
        ),
        (
            "MATCH (l:Leg) RETURN l.unit_id AS u, SUM(l.amount) AS total UNION MATCH (m:Leg) RETURN m.unit_id AS u, SUM(m.amount) AS total",
            "UNION",
        ),
    ] {
        let r = refused(text);
        assert_eq!(r.law, Law::Profile, "{text}: {r:?}");
        assert!(r.message.contains(says), "{text}: {r:?}");
    }
    // Grouping by unit keeps each total within its unit, but ordering the
    // groups by their totals compares one unit's total with another's.
    let r =
        refused("MATCH (l:Leg) RETURN l.unit_id AS unit, SUM(l.amount) AS total ORDER BY total");
    assert_eq!(r.law, Law::Amount, "{r:?}");
    assert!(r.message.contains("across units"), "{r:?}");
}

#[test]
fn distinct_amount_counts_retain_exact_storage_and_unit_provenance() {
    let (_, n) = native(
        "MATCH (l:Leg) RETURN l.unit_id AS unit, COUNT(DISTINCT ((l.amount))) AS amounts, COUNT(DISTINCT l.side) AS sides, COUNT(l.amount) AS mirrored ORDER BY amounts DESC, unit LIMIT 4",
    );
    assert!(
        n.statement(4).ends_with(
            "RETURN l.unit_id AS __fa_c0, l.amount AS __fa_c1, l.amount_bytes AS __fa_c2, l.unit_id AS __fa_c3, l.side AS __fa_c4, l.amount AS __fa_c5"
        ),
        "{}",
        n.statement(4)
    );
    let plan = n.aggregation().expect("exact distinct aggregation");
    assert_eq!(
        plan.columns[1].value,
        Value::DistinctAmountCount {
            amount: 1,
            bytes: 2,
            unit: 3,
        }
    );
    assert_eq!(
        plan.columns[2].value,
        Value::Aggregate {
            function: Function::CountDistinct,
            native: Some(4),
            amount: false,
        }
    );
    assert_eq!(
        plan.columns[3].value,
        Value::Aggregate {
            function: Function::Count,
            native: Some(5),
            amount: true,
        }
    );
    assert_eq!(plan.order, [(1, true), (0, false)]);
    assert_eq!(plan.limit, Some(4));
    for query in [
        "MATCH (l:Leg {unit_id: 1}) RETURN COUNT(DISTINCT l.amount)",
        "MATCH (l:Leg)-[:IN_UNIT]->(u:Unit {code: 'USD'}) RETURN COUNT(DISTINCT l.amount)",
        "MATCH (l:Leg)-[:IN_UNIT]->(u:Unit) RETURN u.code, COUNT(DISTINCT l.amount)",
        "MATCH (l:Leg {unit_id: 1}) WITH l AS same RETURN COUNT(DISTINCT same.amount)",
    ] {
        let (_, n) = native(query);
        assert!(n.aggregation().is_some(), "{query}");
    }
    // A count's output has no currency: ordering unit groups by their
    // distinct cardinality is valid, while their inputs still need a unit.
    for query in [
        "MATCH (l:Leg) RETURN COUNT(DISTINCT l.amount)",
        "MATCH (l:Leg) RETURN l.unit_id * 0 AS unit, COUNT(DISTINCT l.amount)",
        "MATCH (l:Leg) OPTIONAL MATCH (l)-[:IN_UNIT]->(u:Unit {code: 'USD'}) RETURN COUNT(DISTINCT l.amount)",
        "MATCH (l:Leg {unit_id: 1}) WITH l.amount AS value RETURN COUNT(DISTINCT value)",
        "MATCH (l:Leg {unit_id: 1}) RETURN COUNT(DISTINCT l.amount_bytes)",
        "MATCH (l:Leg {unit_id: 1}) RETURN COUNT(DISTINCT l.applied)",
    ] {
        assert_eq!(refused(query).law, Law::Amount, "{query}");
    }
    for query in [
        "MATCH (l:Leg {unit_id: 1}) WITH COUNT(DISTINCT l.amount) AS n RETURN n",
        "MATCH (l:Leg {unit_id: 1}) RETURN COUNT(DISTINCT l.amount) + 1",
        "MATCH (l:Leg {unit_id: 1}) RETURN COUNT(DISTINCT l.amount + l.amount)",
        "MATCH (l:Leg {unit_id: 1}) RETURN COUNT(DISTINCT *), SUM(l.amount)",
    ] {
        assert_eq!(refused(query).law, Law::Profile, "{query}");
    }
    let (_, ordinary) = native("MATCH (l:Leg) RETURN COUNT(l.amount)");
    assert!(ordinary.aggregation().is_none());
    let (_, nonmonetary) = native("MATCH (l:Leg) RETURN COUNT(DISTINCT l.side)");
    assert!(nonmonetary.aggregation().is_none());
    let (_, pipeline) = native(
        "MATCH (l:Leg)-[:IN_UNIT]->(u:Unit) CALL fa.open_amount(l) YIELD open, age_days WHERE age_days > 30 RETURN u.code, COUNT(DISTINCT l.amount) AS amounts EFFECTIVE AT '2026-03-31'",
    );
    // The fallback and unit are carried from the certified source prefix,
    // just like the decimal, before a procedure continuation resumes.
    assert!(pipeline.statement(4).contains("l.amount_bytes"));
    assert!(pipeline.statement(4).contains("l.unit_id"));
    assert!(matches!(
        pipeline.aggregation().unwrap().columns[1].value,
        Value::DistinctAmountCount { .. }
    ));
}

/// fa-2zf5: an amount aggregate is admitted only when its unit is proved in
/// scope. An item that only mentions a unit key groups nothing; a pin from
/// an `OPTIONAL MATCH` null-extends instead of dropping rows; a `WITH` passes
/// on only the bindings it projects; and a `UNION` arm proves nothing about
/// the other. Each refused form summed or ordered amounts of several units.
#[test]
fn cross_unit_aggregates_are_refused_whatever_the_grouping_or_pin_scope() {
    for (text, says) in [
        (
            "MATCH (l:Leg) RETURN l.unit_id * 0 AS k, SUM(l.amount) AS total",
            "adds amounts of every unit",
        ),
        (
            "MATCH (l:Leg)-[:IN_UNIT]->(u:Unit) RETURN size(u.code) AS n, SUM(l.amount) AS total",
            "adds amounts of every unit",
        ),
        (
            "MATCH (l:Leg) OPTIONAL MATCH (l)-[:IN_UNIT]->(u:Unit) WHERE u.code = 'USD' RETURN SUM(l.amount) AS total",
            "adds amounts of every unit",
        ),
        (
            "MATCH (l:Leg) OPTIONAL MATCH (l)-[:IN_UNIT]->(u:Unit {code: 'USD'}) RETURN SUM(l.amount) AS total",
            "adds amounts of every unit",
        ),
        (
            "MATCH (l:Leg) OPTIONAL MATCH (l)-[:IN_UNIT]->(u:Unit) RETURN u.code AS unit, SUM(l.amount) AS total",
            "adds amounts of every unit",
        ),
        (
            "MATCH (l:Leg)-[:IN_UNIT]->(u:Unit {code: 'USD'}) WITH COUNT(*) AS n MATCH (l:Leg) RETURN n, SUM(l.amount) AS total",
            "adds amounts of every unit",
        ),
        (
            "MATCH (l:Leg)-[:IN_UNIT]->(u:Unit) WITH l MATCH (u:Unit) RETURN u.code AS unit, SUM(l.amount) AS total",
            "adds amounts of every unit",
        ),
        (
            "MATCH (l:Leg) WHERE l.unit_id = 1 RETURN l UNION MATCH (l:Leg) RETURN l ORDER BY l.amount",
            "across units",
        ),
    ] {
        let r = refused(text);
        assert_eq!(r.law, Law::Amount, "{text}: {r:?}");
        assert!(r.message.contains(says), "{text}: {r:?}");
    }
    // A unit key itself, or a binding a WITH projects unchanged, still proves
    // the unit.
    for text in [
        "MATCH (l:Leg)-[:IN_UNIT]->(u:Unit) RETURN u.code AS unit, SUM(l.amount) AS total",
        "MATCH (l:Leg)-[:IN_UNIT]->(u:Unit) RETURN u, SUM(l.amount) AS total",
        "MATCH (l:Leg) RETURN l.unit_id AS unit, SUM(l.amount) AS total",
        "MATCH (l:Leg)-[:IN_UNIT]->(u:Unit {code: 'USD'}) WITH l MATCH (l)-[:POSTS_TO]->(a:Account) RETURN a.code AS account, SUM(l.amount) AS total",
        "MATCH (l:Leg) WHERE l.unit_id = 1 WITH l AS m RETURN SUM(m.amount) AS total",
        "MATCH (l:Leg)-[:IN_UNIT]->(u:Unit) WITH l, u RETURN u.code AS unit, SUM(l.amount) AS total",
        "MATCH (l:Leg)-[:IN_UNIT]->(u:Unit) WITH * RETURN u.code AS unit, SUM(l.amount) AS total",
        "MATCH (l:Leg)-[:IN_UNIT]->(u:Unit) WITH l, u WHERE u.code = 'USD' RETURN SUM(l.amount) AS total",
    ] {
        let (_, n) = native(text);
        assert!(n.aggregation().is_some(), "{text}");
    }
}

/// fa-2zf5: an aggregate over a `WITH` alias of an amount is an amount
/// aggregate. It ran natively, where `MAX` skips a null mirror; the profile
/// now computes it exactly, as it does `MAX(l.amount)`, refusing a null.
#[test]
fn an_aggregate_over_an_amount_alias_is_computed_exactly() {
    let (_, n) = native(
        "MATCH (l:Leg)-[:IN_UNIT]->(u:Unit {code: 'USD'}) WITH l.amount AS x RETURN MAX(x) AS top",
    );
    let plan = n.aggregation().expect("an exact aggregation");
    assert_eq!(
        plan.columns[0].value,
        Value::Aggregate {
            function: Function::Max,
            native: Some(0),
            amount: true
        }
    );
    // Unpinned, the alias adds every unit, as its source would.
    let r = refused("MATCH (l:Leg) WITH l.amount AS x RETURN MAX(x) AS top");
    assert_eq!(r.law, Law::Amount, "{r:?}");
    assert!(r.message.contains("adds amounts of every unit"), "{r:?}");
}

/// Containers must not erase the amount type between WITH and an aggregate.
/// Until the profile proves a field's provenance, it must refuse the carrier,
/// rather than run native MAX/MIN and silently skip an unmirrored amount.
#[test]
fn amount_containers_cannot_bypass_the_exact_aggregation_boundary() {
    for source in ["MATCH (l:Leg)", "MATCH (l:Leg {unit_id: 1})"] {
        for suffix in [
            "WITH {value: l.amount} AS row RETURN MAX(row.value)",
            "WITH l{value: l.amount} AS row RETURN MAX(row.value)",
            "WITH l{.amount} AS row RETURN MAX(row.amount)",
            "WITH {body: {value: l.amount}} AS row RETURN MIN(row.body.value)",
            "WITH [l.amount] AS values UNWIND values AS value RETURN MAX(value)",
            "WITH [{value: l.amount}] AS rows UNWIND rows AS row RETURN MAX(row.value)",
            "WITH [l.amount][0] AS value RETURN MAX(value)",
            "WITH l{.*} AS row RETURN MAX(row.value)",
            "RETURN MAX(l{.*})",
            "RETURN MAX(l{.*}.amount)",
            "RETURN l{.*} AS row ORDER BY row.value",
            "WITH {value: l.amount} AS row WITH row.value AS value RETURN MAX(value)",
            "RETURN {value: l.amount} AS row ORDER BY row.value",
            "WITH {value: l.amount} AS IN RETURN MAX(IN.value)",
            "WITH {value: l.amount} = {value: 1} AS result RETURN result",
            "RETURN {value: l.amount} = {value: 1} AS result",
            "RETURN [l.amount] = [1] AS result",
            "RETURN {result: {value: l.amount} = {value: 1}}",
        ] {
            let query = format!("{source} {suffix}");
            let r = refused(&query);
            assert_eq!(r.law, Law::Amount, "{query}: {r:?}");
        }
    }
    // A nested property name is still an amount, not an untyped native value.
    let query = "MATCH (l:Leg) WITH {leg: l} AS row RETURN MAX(row.leg.amount)";
    assert_eq!(refused(query).law, Law::Amount);
    let query = "MATCH (l:Leg) WITH {leg: l, unit_id: 1} AS row WHERE row.unit_id = 1 RETURN MAX(row.leg.amount)";
    assert_eq!(refused(query).law, Law::Amount);
    // Properties named like predicate keywords do not turn an amount into a
    // Boolean or erase the type of its alias.
    for property in ["IN", "BETWEEN"] {
        let query =
            format!("MATCH (l:Leg) WITH l.amount + l.{property} AS value RETURN MAX(value)");
        assert_eq!(refused(&query).law, Law::Amount);
    }
    // Rendering raw values, count-only containers and the supported scalar
    // alias preserve their existing useful behavior.
    for query in [
        "MATCH (l:Leg) RETURN {value: l.amount, unit: l.unit_id} AS row",
        "MATCH (l:Leg) RETURN l{.amount, .unit_id} AS row",
        "MATCH (n) RETURN n{.*}",
        "MATCH (l:Leg) RETURN l{.*} AS row",
        "MATCH (l:Leg) WITH {count: COUNT(l.amount)} AS row RETURN row.count",
        "MATCH (l:Leg {unit_id: 1}) WITH l.amount AS value WITH COUNT(value) AS value WHERE value > 0 RETURN value",
        "MATCH (l:Leg {unit_id: 1}) WITH l.amount AS value RETURN MAX(value)",
    ] {
        native(query);
    }
}

#[test]
fn amount_membership_and_range_predicates_keep_the_comparison_law() {
    let matched = "MATCH (a:Leg {unit_id: 1}), (b:Leg {unit_id: 1})";
    for expression in [
        "a.amount IN [1, 2]",
        "(a.amount) NOT IN [(1), b.amount]",
        "1 IN [a.amount]",
        "'1.00' IN [(a.amount)]",
        "a.amount BETWEEN 1 AND b.amount",
        "a.amount NOT BETWEEN b.amount AND (-1)",
        "1 BETWEEN a.amount AND b.amount",
        "b.amount BETWEEN a.amount AND 1",
    ] {
        for suffix in [
            format!("RETURN {expression} AS result"),
            format!("WITH {expression} AS result RETURN result"),
            format!("WHERE {expression} RETURN a"),
        ] {
            let query = format!("{matched} {suffix}");
            let r = refused(&query);
            assert_eq!(r.law, Law::Amount, "{query}: {r:?}");
            assert!(r.message.contains("literal"), "{query}: {r:?}");
        }
    }
    for query in [
        "MATCH (l:Leg) RETURN l.amount IN [l.amount] AS found",
        "MATCH (l:Leg) RETURN l.amount BETWEEN l.amount AND l.amount AS found",
        "MATCH (a:Leg {unit_id: 1}), (b:Leg {unit_id: 2}) RETURN a.amount IN [b.amount] AS found",
    ] {
        assert_eq!(refused(query).law, Law::Amount, "{query}");
    }
    for expression in [
        "a.amount IN [b.amount, NULL]",
        "(a.amount) NOT IN [(b.amount)]",
        "a.amount BETWEEN b.amount AND b.amount",
        "(a.amount) NOT BETWEEN (b.amount) AND (b.amount)",
    ] {
        // A Boolean alias is a scalar, so comparing it with true is valid.
        native(&format!(
            "{matched} WITH {expression} AS result WHERE result = true RETURN result"
        ));
    }
    native("MATCH (l:Leg) RETURN COUNT(l.amount) IN [1, 2] AS counted");
    // DISTINCT compares values, unlike ordinary COUNT. The exact adapter
    // needs a unit witness and the original leg's retained byte fallback.
    for query in [
        "MATCH (l:Leg) RETURN COUNT(DISTINCT ((l.amount)))",
        "MATCH (l:Leg) WITH l.amount AS value RETURN COUNT(DISTINCT value)",
        "MATCH (l:Leg {unit_id: 1}) WITH l.amount AS value RETURN COUNT(DISTINCT value)",
    ] {
        assert_eq!(refused(query).law, Law::Amount, "{query}");
    }
    let query = "MATCH (l:Leg {unit_id: 1}) WITH l.amount AS value RETURN value IN [1]";
    assert_eq!(refused(query).law, Law::Amount);
    native(&format!(
        "{matched} WHERE a.amount IN [b.amount] AND a.amount = b.amount RETURN a.amount"
    ));
    for query in [
        "MATCH (l:Leg {unit_id: 1}) RETURN COUNT(l.amount > 100)",
        "MATCH (l:Leg {unit_id: 1}) RETURN COUNT(CASE l.amount WHEN 100 THEN true ELSE false END)",
        "MATCH (a:Leg), (b:Leg) RETURN COUNT(a.amount + b.amount)",
        "MATCH (l:Leg {unit_id: 1}) RETURN COUNT(l.amount IN [1])",
    ] {
        assert_eq!(refused(query).law, Law::Amount, "{query}");
    }
}

/// A path mentioning IN_UNIT need not end at the amount's unit. In particular,
/// a zero-hop walk returns the original Leg, whose absent code groups every
/// currency together. Unit provenance requires one directed IN_UNIT hop.
#[test]
fn amount_unit_provenance_requires_one_exact_relationship() {
    for relationship in [
        "-[:IN_UNIT*0]->",
        "-[:IN_UNIT*0..1]->",
        "-[:IN_UNIT*1..2]->",
        "-[:IN_UNIT*2]->",
        "-[:IN_UNIT]->{0,1}",
        "-[:IN_UNIT]->{,1}",
        "-[:IN_UNIT]->{2}",
        "-[:IN_UNIT|POSTS_TO]->",
        "-[:POSTS_TO|IN_UNIT]->",
        "-[:IN_UNIT]-",
        "<-[:IN_UNIT]->",
    ] {
        for projection in [
            "RETURN u.code AS unit, SUM(l.amount) AS total",
            "WHERE u.unit_id = 1 RETURN SUM(l.amount) AS total",
        ] {
            let text = format!("MATCH (l:Leg){relationship}(u) {projection}");
            let r = refused(&text);
            assert_eq!(r.law, Law::Amount, "{text}: {r:?}");
        }
    }
    // The unambiguous native spellings of exactly one hop keep working.
    for relationship in [
        "-[:IN_UNIT]->",
        "-[edge:IN_UNIT]->",
        "-[:IN_UNIT*1]->",
        "-[:IN_UNIT*1..1]->",
        "-[:IN_UNIT*..1]->",
        "-[:IN_UNIT]->{1}",
        "-[:IN_UNIT]->{1,1}",
        "- /* relation */ [:IN_UNIT] ->",
    ] {
        let text = format!(
            "MATCH (l:Leg){relationship}(u:Unit) RETURN u.code AS unit, SUM(l.amount) AS total"
        );
        let (_, query) = native(&text);
        assert!(query.aggregation().is_some(), "{text}");
    }
    for relationship in [
        "<-[:IN_UNIT]-",
        "<-[edge:IN_UNIT]-",
        "<-[:IN_UNIT*1..1]-",
        "<-[:IN_UNIT]-{1}",
    ] {
        let text = format!(
            "MATCH (u:Unit){relationship}(l:Leg) RETURN u.code AS unit, SUM(l.amount) AS total"
        );
        let (_, query) = native(&text);
        assert!(query.aggregation().is_some(), "{text}");
    }
    // A separate direct pin still proves the amount's unit, regardless of
    // an unrelated graph walk used for an ordinary grouping column.
    let (_, query) = native(
        "MATCH (l:Leg)-[:IN_UNIT*0..1]->(u) WHERE l.unit_id = 1 RETURN u.code, SUM(l.amount) AS total",
    );
    assert!(query.aggregation().is_some());
}

#[test]
fn a_pattern_unit_pin_is_the_complete_scalar_value() {
    for map in [
        "unit_id: 1 + l.unit_id",
        "unit_id: 1, unit_id: l.unit_id",
        "unit_id: 1 OR l.unit_id = 2",
    ] {
        let text = format!("MATCH (l:Leg {{{map}}}) RETURN SUM(l.amount) AS total");
        assert_eq!(refused(&text).law, Law::Amount, "{text}");
    }
    for text in [
        "MATCH (l:Leg {unit_id: 1, side: 0}) RETURN SUM(l.amount) AS total",
        "MATCH (l:Leg)-[:IN_UNIT]->(u:Unit {code: 'USD'}) RETURN SUM(l.amount) AS total",
    ] {
        assert!(native(text).1.aggregation().is_some(), "{text}");
    }
}

/// fa-5c1, the runtime graph: `CALL fa.access_log` is the AccessEvent read
/// itself, at trunk's head, optionally one reader's; every coordinate it
/// cannot honour is refused with the admissible form, never ignored.
#[test]
fn a_lantern_procedure_call_runs_the_registered_procedure() {
    let call = rewrite(
        "CALL fa.trace('libr', {account: '1000', source: 'E:ab12', round_power: 2}) EFFECTIVE AT '2026-03-31' AS KNOWN AT 7",
    )
    .unwrap();
    assert_eq!(
        call.selection,
        Selection::Procedure {
            id: "trace.libr".into(),
            arguments: vec![
                ("account".into(), ProcedureArgument::Text("1000".into())),
                ("source".into(), ProcedureArgument::Text("E:ab12".into())),
                ("round_power".into(), ProcedureArgument::Integer("2".into())),
            ],
        }
    );
    assert_eq!(call.known_at, KnownAt::Seq(7));
    assert_eq!(
        call.effective,
        Some(fa_time::EffectiveSelector::AsOf(
            DateDay::parse("2026-03-31").unwrap()
        ))
    );
    assert_eq!(
        rewrite("CALL fa.jet('round_amounts')").unwrap().selection,
        Selection::Procedure {
            id: "jet.round_amounts".into(),
            arguments: Vec::new(),
        }
    );
    for (text, says) in [
        (
            "CALL fa.jet('round_amounts') FOR PERIOD 'FY2026-P03'",
            "not for a period",
        ),
        (
            "CALL fa.jet('round_amounts') EFFECTIVE BETWEEN '2026-01-01' AND '2026-01-31'",
            "not BETWEEN",
        ),
        (
            "EXPLAIN (CERTIFICATE) CALL fa.jet('round_amounts') AT BRANCH 'scenario:forecast'",
            "not certified",
        ),
        ("CALL fa.jet('Round-Amounts')", "lowercase letters"),
        (
            "CALL fa.trace('libr', {round_power: high})",
            "quoted text or an integer",
        ),
        (
            "CALL fa.trace('libr', {round_power: 1, round_power: 2})",
            "named twice",
        ),
        ("CALL fa.trace('libr', 'x')", "one map"),
        (
            "CALL fa.jet('round_amounts') YIELD findings",
            "stands alone",
        ),
        (
            "CALL fa.jet('round_amounts') AS KNOWN AT '2026-03-15T00:00:00Z'",
            "recorded sequence",
        ),
    ] {
        let r = refused(text);
        assert_eq!(r.law, Law::Profile, "{text}");
        assert!(r.message.contains(says), "{text}: {r:?}");
    }
}

#[test]
fn constant_procedure_certification_preserves_versions_arguments_and_coordinates() {
    for (selector, version, cutoff) in [
        ("round_amounts", None, true),
        ("round_amounts@1", Some(1), false),
        ("round_amounts@2", Some(2), true),
    ] {
        let text = format!(
            "CALL fa.jet('{selector}', {{round_power: 2, budget: 1000}}) AS KNOWN AT 7{}",
            if cutoff {
                " EFFECTIVE AT '2026-03-31'"
            } else {
                ""
            }
        );
        let plain = rewrite(&text).unwrap();
        let certified = rewrite(&format!("EXPLAIN (CERTIFICATE) {text}")).unwrap();
        assert!(!plain.certify);
        assert!(certified.certify);
        assert_eq!(plain.selection, certified.selection);
        assert_eq!(certified.known_at, KnownAt::Seq(7));
        assert_eq!(
            certified.effective,
            cutoff.then(|| EffectiveSelector::AsOf(DateDay::parse("2026-03-31").unwrap()))
        );
        assert_eq!(
            certified.selection,
            Selection::Procedure {
                id: version.map_or_else(
                    || "jet.round_amounts".into(),
                    |version| format!("jet.round_amounts@{version}"),
                ),
                arguments: vec![
                    ("round_power".into(), ProcedureArgument::Integer("2".into())),
                    ("budget".into(), ProcedureArgument::Integer("1000".into())),
                ],
            }
        );
    }
    for version in ["", "0", "01", "-1", "+1", "65536", "1@2", "one"] {
        let text = format!("EXPLAIN (CERTIFICATE) CALL fa.jet('round_amounts@{version}')");
        let refusal = refused(&text);
        assert_eq!(refusal.law, Law::Profile, "{text}");
        assert!(
            refusal.message.contains("canonical positive u16"),
            "{refusal:?}"
        );
    }
    // Registry availability is the direct procedure runner's decision. The
    // pure rewriter preserves a syntactically valid requested version exactly.
    assert!(matches!(
        rewrite("CALL fa.jet('round_amounts@65535')").unwrap().selection,
        Selection::Procedure { id, .. } if id == "jet.round_amounts@65535"
    ));
}

#[test]
fn the_access_log_procedure_reads_the_runtime_graph_at_the_head() {
    assert!(PROCEDURES.contains(&"fa.access_log"));
    let all = rewrite("CALL fa.access_log").expect("the whole log");
    assert_eq!(all.selection, Selection::AccessLog { reader: None });
    assert_eq!(all.known_at, KnownAt::Head);
    let one = rewrite("CALL fa.access_log('auditor-7') AS KNOWN AT HEAD").expect("one reader");
    assert_eq!(
        one.selection,
        Selection::AccessLog {
            reader: Some("auditor-7".into())
        }
    );
    let historical = rewrite("EXPLAIN (CERTIFICATE) CALL fa.access_log('auditor-7') AS KNOWN AT 7")
        .expect("certified historical access log");
    assert_eq!(historical.known_at, KnownAt::Seq(7));
    assert!(historical.certify);
    assert_eq!(historical.selection, one.selection);
    for text in [
        "CALL fa.access_log FOR PERIOD 'FY2026-P03'",
        "CALL fa.access_log AS KNOWN AT '2026-03-15T00:00:00Z'",
        "CALL fa.access_log AT BRANCH 'scenario:x'",
    ] {
        let r = refused(text);
        assert!(r.message.contains("fa.access_log"), "{text}: {r:?}");
        assert!(r.fix.contains("fa access log --since"), "{text}: {r:?}");
    }
    assert!(
        refused("CALL fa.access_log('a') YIELD x")
            .message
            .contains("stands alone")
    );
}

/// fa-5c1, plan §7.4: `FOR PERIOD '<from>'..'<through>'` selects every
/// period lying between its ends. The native filter waits for the days the
/// caller resolves at the statement's sequence; a single period stays a code
/// filter with nothing to bind. A CALL and a restatement view read one
/// period, so a range is refused there, with the admissible form.
#[test]
fn a_period_range_selects_every_period_between_its_ends() {
    let (profiled, n) = native(
        "MATCH (l:Leg)-[:POSTS_TO]->(a:Account) RETURN a.code, COUNT(*) AS legs FOR PERIOD 'FY2026-P01'..'FY2026-P03'",
    );
    assert_eq!(profiled.period.as_deref(), Some("FY2026-P01..FY2026-P03"));
    assert!(n.period_range());
    let bound = n.bind_period_range(20454, 20544);
    assert!(!bound.period_range());
    let text = bound.statement(9);
    assert!(
        text.contains("__fa_period.period_start >= 20454 AND __fa_period.period_end <= 20544"),
        "{text}"
    );
    assert!(text.contains("FOR SYSTEM_TIME AS OF SEQ 9"), "{text}");
    // A certificate's native read names its bounds; only the exact bound
    // statement at its sequence gives them back.
    assert_eq!(n.bound_period_range(&text, 9), Some((20454, 20544)));
    assert_eq!(n.bound_period_range(&text, 8), None);
    assert_eq!(n.bound_period_range(&n.statement(9), 9), None);
    assert_eq!(
        n.bound_period_range(&text.replace(">= 20454", ">= 020454"), 9),
        None
    );
    assert_eq!(
        n.bound_period_range(&text.replace("COUNT(*)", "COUNT(l)"), 9),
        None
    );
    // A quoted text spelling a placeholder is the statement's own.
    let (_, quoted) = native(
        "MATCH (l:Leg)-[:POSTS_TO]->(a:Account) WHERE a.name = '__fa_period_range_start__' RETURN a.code FOR PERIOD 'FY2026-P01'..'FY2026-P03'",
    );
    let text = quoted.bind_period_range(-3, 7).statement(4);
    assert!(
        text.contains(
            ">= -3 AND __fa_period.period_end <= 7 AND (a.name = '__fa_period_range_start__')"
        ),
        "{text}"
    );
    assert_eq!(quoted.bound_period_range(&text, 4), Some((-3, 7)));
    let (_, single) = native("MATCH (l:Leg) RETURN COUNT(*) AS legs FOR PERIOD 'FY2026-P03'");
    assert!(!single.period_range());
    assert!(
        single
            .statement(1)
            .contains("__fa_period.code = 'FY2026-P03'")
    );
    assert_eq!(single.bound_period_range(&single.statement(1), 1), None);
    assert_eq!(single.bind_period_range(1, 2), single);
    for (text, says) in [
        (
            "MATCH (l:Leg) RETURN COUNT(*) AS legs FOR PERIOD 'FY2026-P01'..",
            "names its last period",
        ),
        (
            "MATCH (l:Leg) RETURN COUNT(*) AS legs FOR PERIOD 'FY2026-P01'..'FY2026-P01'",
            "range of one period",
        ),
        (
            "MATCH (l:Leg) RETURN COUNT(*) AS legs FOR PERIOD 'FY2026-P01'..'not a code'",
            "is not a period code",
        ),
        (
            "CALL fa.trial_balance FOR PERIOD 'FY2026-P01'..'FY2026-P03'",
            "not a period range",
        ),
        (
            "CALL fa.explain_balance('1000') FOR PERIOD 'FY2026-P01'..'FY2026-P03'",
            "not a period range",
        ),
        (
            "MATCH (l:Leg) RETURN COUNT(*) AS legs FOR PERIOD 'FY2026-P01'..'FY2026-P03' AS ORIGINALLY REPORTED",
            "not a period range",
        ),
    ] {
        let r = refused(text);
        assert!(r.message.contains(says), "{text}: {r:?}");
    }
}

/// A `//` comment ending the text before an inserted clause used to comment
/// out `FOR SYSTEM_TIME AS OF SEQ` and the line after it: the read ran at the
/// frontier over every account while reporting known-at 4. Comments are
/// blanked before the native statement is cut, so nothing they precede is lost.
#[test]
fn a_line_comment_never_swallows_an_inserted_clause() {
    let (p, n) = native(
        "MATCH (l:Leg)-[:POSTS_TO]->(a:Account) // cash only\nWHERE a.code = '1000'\nRETURN COUNT(*) AS legs AS KNOWN AT 4",
    );
    assert_eq!(p.known_at, KnownAt::Seq(4));
    let statement = n.statement(4);
    assert!(!statement.contains("//"), "{statement}");
    assert!(
        statement.starts_with(
            "MATCH (l:Leg)-[:POSTS_TO]->(a:Account) FOR SYSTEM_TIME AS OF SEQ 4 WHERE a.code = '1000'"
        ),
        "{statement}"
    );
    assert!(
        statement.ends_with("RETURN COUNT(*) AS legs"),
        "{statement}"
    );
    // A block comment is blanked too; a statement without comments is unchanged.
    let (_, n) = native(
        "MATCH (l:Leg)-[:POSTS_TO]->(a:Account) /* cash */ WHERE a.code = '1000' RETURN COUNT(*) AS legs",
    );
    assert!(!n.statement(4).contains("cash"), "{}", n.statement(4));
}

/// The substrate reads a backtick-quoted name as the plain word, but the
/// profile's checks read names as words: `` l.`amount` `` ordered or took the
/// max across units, and `` (r:`RegisterState`) `` read the derived cache, past
/// the checks that refuse the same queries spelled plainly. A backtick name is
/// refused instead.
#[test]
fn a_backtick_quoted_name_is_refused_rather_than_read_unchecked() {
    for text in [
        "MATCH (l:Leg) RETURN l ORDER BY l.`amount` DESC LIMIT 10",
        "MATCH (l:Leg) RETURN MAX(l.`amount`) AS top",
        "MATCH (r:`RegisterState`) RETURN r",
    ] {
        let refusal = refused(text);
        assert!(
            format!("{refusal:?}").contains("backtick-quoted name"),
            "{text}: {refusal:?}"
        );
    }
    // A backtick inside a quoted string is just a character.
    native("MATCH (a:Account) WHERE a.code = 'a`b' RETURN a.code");
}

#[test]
fn empty_selectors_nested_writes_nested_system_time_and_duplicate_zero_skip_are_refused() {
    for (text, needle) in [
        ("MATCH (l:Leg) RETURN l FOR PERIOD ''", "not a period code"),
        (
            "MATCH (l:Leg) RETURN l FOR PERIOD 'FY2026-P01'..''",
            "not a period code",
        ),
        (
            "MATCH (l:Leg) RETURN l FOR PERIOD ''..'FY2026-P03'",
            "not a period code",
        ),
        ("MATCH (a:Account) RETURN a AS KNOWN AT ''", "nonempty"),
        (
            "MATCH (e:Entry) FOR PERIOD 'FY2026-P03' RETURN e AS ISSUED TO ''",
            "nonempty",
        ),
        (
            "MATCH (e:Entry) FOR PERIOD 'FY2026-P03' RETURN e AS REPORTED IN '   '",
            "nonempty",
        ),
        (
            "MATCH (a:Account) WHERE EXISTS { CREATE (x:Account) } RETURN a.code",
            "read-only",
        ),
        (
            "MATCH (a:Account) WHERE EXISTS { MATCH (l:Leg) FOR SYSTEM_TIME AS OF SEQ 1 RETURN l } RETURN a.code",
            "recorded coordinate",
        ),
        (
            "MATCH (l:Leg)-[:IN_UNIT]->(u:Unit {code: 'USD'}) RETURN u.code, SUM(l.amount) AS total SKIP 0 SKIP 5",
            "SKIP",
        ),
    ] {
        let refusal = refused(text);
        assert!(
            refusal.message.contains(needle),
            "{text}: expected `{needle}`, got {refusal:?}"
        );
    }

    // Property accesses, map keys, and aliases named after write keywords remain valid.
    native("MATCH (a:Account {set: 'ok'}) RETURN a.set AS delete");
}

#[test]
fn amount_aliases_are_scoped_across_with_union_and_same_clause_rebind() {
    // Rebinding an unpinned amount alias to a scalar earlier in the SAME RETURN
    // must not hide the incoming amount alias from a later item in that RETURN.
    let r = refused("MATCH (l:Leg) WITH l.amount AS x RETURN COUNT(x) AS x, MAX(x) AS top");
    assert_eq!(r.law, Law::Amount, "{r:?}");
    assert!(r.message.contains("adds amounts of every unit"), "{r:?}");

    // When pinned, rebinding `x` to a count in RETURN must still mark `MAX(x)`
    // as an exact amount aggregate (`amount: true`).
    let (_, n) =
        native("MATCH (l:Leg {unit_id: 1}) WITH l.amount AS x RETURN COUNT(x) AS x, MAX(x) AS top");
    let plan = n.aggregation().expect("exact aggregation plan");
    assert_eq!(
        plan.columns[1].value,
        Value::Aggregate {
            function: Function::Max,
            native: Some(1),
            amount: true,
        }
    );

    // A WITH that drops an amount alias and a UNION arm boundary must both
    // clear prior amount aliases so later scopes can reuse the variable name.
    native("MATCH (l:Leg {unit_id: 1}) RETURN l.amount AS x UNION MATCH (x:Account) RETURN x.code");
    native("MATCH (l:Leg) RETURN l.amount AS x UNION MATCH (x:Leg) RETURN x.unit_id");
    native(
        "MATCH (l:Leg {unit_id: 1}) WITH l.amount AS x WITH COUNT(*) AS n MATCH (x:Account) RETURN x.code",
    );

    // Projecting an amount alias forward through WITH preserves its provenance.
    let (_, n) =
        native("MATCH (l:Leg {unit_id: 1}) WITH l.amount AS x WITH x RETURN MAX(x) AS top");
    assert!(n.aggregation().is_some());
    let r = refused("MATCH (l:Leg) WITH l.amount AS x WITH x RETURN MAX(x) AS top");
    assert_eq!(r.law, Law::Amount, "{r:?}");

    // Aggregating an amount alias in WITH is still refused by the compiler.
    let r =
        refused("MATCH (l:Leg {unit_id: 1}) WITH l.amount AS x WITH SUM(x) AS total RETURN total");
    assert_eq!(r.law, Law::Profile, "{r:?}");
}

#[test]
fn clause_words_in_names_and_case_where_cannot_bypass_amount_law() {
    // Regression: a property named like a clause keyword (order, limit, match)
    // must NOT split WHERE before a trailing OR, and an AND inside CASE..END or
    // BETWEEN..AND must NOT synthesize a top-level unit pin.
    for bypass in [
        "MATCH (l:Leg)-[:IN_UNIT]->(u:Unit) WHERE u.code = 'USD' AND l.order = 1 OR u.code = 'EUR' RETURN SUM(l.amount)",
        "MATCH (l:Leg)-[:IN_UNIT]->(u:Unit) WHERE u.code = 'USD' AND u.limit IS NULL OR u.code = 'EUR' RETURN SUM(l.amount)",
        "MATCH (l:Leg)-[:IN_UNIT]->(u:Unit) WHERE CASE WHEN l.side = 'Debit' AND u.code = 'USD' AND l.side = 'Credit' THEN true ELSE true END RETURN SUM(l.amount)",
        "MATCH (l:Leg)-[:IN_UNIT]->(u:Unit) WHERE l.day BETWEEN 1 AND u.code = 'USD' RETURN SUM(l.amount)",
    ] {
        let r = refused(bypass);
        assert_eq!(r.law, Law::Amount, "{bypass}: {r:?}");
    }

    // Positive controls: genuine top-level unit pins alongside CASE, BETWEEN,
    // and clause-named properties/aliases remain valid and keep exact syntax.
    let (_, n) = native(
        "MATCH (l:Leg)-[:IN_UNIT]->(u:Unit) WHERE u.code = 'USD' AND l.order = 1 RETURN u.code AS unit, SUM(l.amount) AS limit",
    );
    let plan = n.aggregation().expect("exact aggregation plan");
    assert_eq!(plan.columns[1].name, "limit");

    let (_, n) = native(
        "MATCH (l:Leg)-[:IN_UNIT]->(u:Unit) WHERE u.code = 'USD' AND CASE WHEN l.side = 'Debit' THEN true ELSE false END RETURN SUM(l.amount) AS total",
    );
    assert!(n.aggregation().is_some());

    let (_, n) = native(
        "MATCH (l:Leg)-[:IN_UNIT]->(u:Unit) WHERE l.day BETWEEN 1 AND 31 AND u.code = 'USD' RETURN SUM(l.amount) AS total",
    );
    assert!(n.aggregation().is_some());

    let (_, n) = native(
        "MATCH (l:Leg) WHERE l.order = 1 RETURN l.union, l.call AS return FOR PERIOD 'FY2026-P03'",
    );
    assert!(
        n.statement(5)
            .ends_with("WHERE __fa_period.code = 'FY2026-P03' AND (l.order = 1) RETURN l.union, l.call AS return"),
        "{}",
        n.statement(5)
    );

    // Pipeline carry preserves ORDER BY direction keywords even when a MATCH
    // variable is named `desc`, and allows property accesses named `exists`.
    let (_, n) = native(
        "MATCH (l:Leg)-[:POSTS_TO]->(desc:Account) CALL fa.open_amount(l) YIELD open, age_days RETURN desc.code, desc.exists, age_days ORDER BY age_days desc EFFECTIVE AT '2026-03-31'",
    );
    let cont = n.open_amount().expect("open_amount").statement(5);
    assert!(
        cont.contains("ORDER BY age_days desc"),
        "expected sort direction preserved, got: {cont}"
    );
}

#[test]
fn arithmetic_function_comparisons_and_later_match_pins_cannot_bypass_amount_law() {
    let pinned = "MATCH (a:Leg {unit_id: 1}), (b:Leg {unit_id: 1})";
    for expr in [
        "a.amount + 0 > 100",
        "(a.amount + 0) > 100",
        "100 < -a.amount",
        "abs(a.amount) > 100",
        "a.amount > abs(100)",
        "coalesce(a.amount, 0) > 100",
        "coalesce(0, a.amount) > 100",
        "coalesce(a.amount, b.amount) > 100",
        "coalesce(a.amount, 0) = b.amount",
        "a.amount = a.amount + 100",
        "a.amount + 0 = b.amount",
        "CASE a.amount + 0 WHEN 100 THEN true ELSE false END",
        "CASE a.amount WHEN 100 + 0 THEN true ELSE false END",
    ] {
        for suffix in [
            format!("WHERE {expr} RETURN a"),
            format!("RETURN {expr} AS result"),
        ] {
            let query = format!("{pinned} {suffix}");
            let r = refused(&query);
            assert_eq!(r.law, Law::Amount, "{query}: {r:?}");
            assert!(r.message.contains("literal"), "{query}: {r:?}");
        }
    }

    // Positive control: pinned multi-argument function comparison without literals is admitted.
    native(
        "MATCH (a:Leg {unit_id: 1}), (b:Leg {unit_id: 1}), (c:Leg {unit_id: 1}) WHERE coalesce(a.amount, b.amount) = c.amount RETURN a",
    );

    // Unpinned arithmetic/unary comparisons in RETURN must still be refused as cross-unit.
    for query in [
        "MATCH (l:Leg) RETURN -l.amount = l.amount AS eq",
        "MATCH (l:Leg) RETURN abs(l.amount) = l.amount AS eq",
    ] {
        let r = refused(query);
        assert_eq!(r.law, Law::Amount, "{query}: {r:?}");
        assert!(r.message.contains("across units"), "{query}: {r:?}");
    }

    // A later MATCH or WHERE must never retroactively pin an earlier WHERE predicate.
    for query in [
        "MATCH (a:Leg), (b:Leg) WHERE a.amount > b.amount MATCH (a)-[:IN_UNIT]->(u:Unit {code: 'USD'}) MATCH (b)-[:IN_UNIT]->(v:Unit {code: 'USD'}) RETURN a, b",
        "MATCH (l:Leg) WHERE l.amount = l.amount MATCH (l)-[:IN_UNIT]->(u:Unit) WHERE u.code = 'USD' RETURN l",
    ] {
        let r = refused(query);
        assert_eq!(r.law, Law::Amount, "{query}: {r:?}");
    }

    // Quote-normalized and leading-zero-normalized unit pins match across bindings.
    native(
        "MATCH (a:Leg)-[:IN_UNIT]->(u:Unit {code: 'USD'}), (b:Leg)-[:IN_UNIT]->(v:Unit) WHERE v.code = \"USD\" AND a.amount = b.amount RETURN a, b",
    );
    native(
        "MATCH (a:Leg {unit_id: 1}), (b:Leg) WHERE b.unit_id = 01 AND a.amount = b.amount RETURN a, b",
    );
}

#[test]
fn an_amount_reached_past_its_binding_is_refused_with_its_unit_unknown() {
    for query in [
        // A subscript names a property the analysis cannot see.
        "MATCH (l:Leg) RETURN SUM(l['amount'])",
        "MATCH (l:Leg) RETURN SUM(l[\"amo\" + \"unt\"])",
        "MATCH (l:Leg) WITH l, 'amount' AS k RETURN SUM(l[k])",
        "MATCH (l:Leg) RETURN [k IN keys(l) | l[k]]",
        "MATCH (l:Leg) WITH COLLECT(l) AS legs RETURN legs[0]['amount']",
        "MATCH (l:Leg) RETURN SUM(CASE WHEN true THEN l END['amount'])",
        // A computed row carries no pin either.
        "MATCH (l:Leg)-[r:IN_UNIT]->(u:Unit) RETURN SUM(startNode(r).amount)",
        "MATCH (l:Leg) RETURN HEAD(COLLECT(l)).amount",
        "MATCH (l:Leg) WITH COLLECT(l) AS legs RETURN legs[0].amount",
        "MATCH (l:Leg) RETURN CASE WHEN true THEN l END.amount",
        "MATCH (l:Leg) RETURN (l).amount",
        // A list's own variable reads each element's amount, whatever unit it
        // is in, even where the same name is pinned outside the list.
        "MATCH p = (l:Leg)-[*1..4]-(m:Leg) RETURN REDUCE(total = 0, x IN nodes(p) | total + x.amount)",
        "MATCH p = (l:Leg)-[*1..4]-(m:Leg) RETURN [x IN nodes(p) | x.amount]",
        "MATCH (l:Leg {unit_id: 1}), (x:Leg {unit_id: 1}) WHERE ALL(x IN COLLECT(l) WHERE x.amount = l.amount) RETURN l",
    ] {
        let r = refused(query);
        assert_eq!(r.law, Law::Amount, "{query}: {r:?}");
    }
    for query in [
        // Property maps, aggregates this law does not compute, and any other
        // function it has not read.
        "MATCH (l:Leg) RETURN SUM(properties(l).amount)",
        "MATCH (l:Leg) WITH properties(l) AS row RETURN MAX(row.value)",
        "MATCH (l:Leg {unit_id: 1}) RETURN percentileCont(l.amount, 0)",
        "MATCH (l:Leg {unit_id: 1}) RETURN stDev(l.amount)",
        "MATCH (l:Leg) RETURN duration.between(l.amount, l.amount)",
        "MATCH (l:Leg) RETURN duration({seconds: l.amount})",
        // A clause the analysis does not divide on.
        "MATCH (l:Leg) FILTER l.memo = 'x' RETURN l",
        "MATCH (l:Leg {unit_id: 1}) WITH l.amount AS value FILTER value = value RETURN value",
        "MATCH (l:Leg) WITH * filter l.memo = 'x' RETURN l",
    ] {
        let r = refused(query);
        assert_eq!(r.law, Law::Profile, "{query}: {r:?}");
    }
    let r = refused("MATCH (l:Leg) RETURN SUM(l['amount'])");
    assert!(r.message.contains("could name a property"), "{r:?}");
    let r = refused("MATCH (l:Leg) RETURN SUM(properties(l).amount)");
    assert!(r.message.contains("does not know this function"), "{r:?}");
    let r = refused("MATCH (l:Leg)-[r:IN_UNIT]->(u:Unit) RETURN SUM(startNode(r).amount)");
    assert!(r.message.contains("computed value"), "{r:?}");
    let r = refused("MATCH (l:Leg) FILTER l.memo = 'x' RETURN l");
    assert!(r.message.contains("not a clause"), "{r:?}");

    // Positions, list literals, comprehensions, patterns and names that
    // merely spell a clause keep working.
    for query in [
        "MATCH (l:Leg) WITH COLLECT(l.memo) AS memos RETURN memos[0], memos[-1], memos[0..2], memos[size(memos) - 1]",
        "MATCH (l:Leg) WITH COLLECT(l.memo) AS memos UNWIND [0, 1] AS i RETURN memos[toInteger(i)]",
        "MATCH (l:Leg) RETURN labels(l)[0]",
        "MATCH (l:Leg) WHERE l.code IN ['x', 'y'] RETURN [x IN ['x', 'y'] WHERE x = l.code | x]",
        "MATCH (l:Leg) RETURN CASE WHEN l.code = 'x' THEN ['x'] ELSE ['y'] END",
        "MATCH (l:Leg) RETURN REDUCE(total = 0, x IN [1, 2] | total + x)",
        "MATCH (l:Leg)-[r:IN_UNIT]->(u:Unit) RETURN u.code, SUM(l.amount), startNode(r)",
        "MATCH p = SHORTEST 1 PATHS (a:Account)-[*1..3]->(b:Account) RETURN p",
        "MATCH (filter:Leg) WITH filter WHERE (filter.code = 'x') RETURN filter.code AS filter",
        "MATCH (l:Leg) WHERE NOT (l.code = 'x') AND (l.code = 'y') RETURN (l.code)",
        "MATCH (l:Leg) WHERE EXISTS { MATCH (l)-[:POSTS_TO]->(a:Account) } RETURN l",
    ] {
        native(query);
    }
}
