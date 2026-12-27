//! The MCP parity gate (plan §15.4, AGENTS.md "one verb registry drives
//! CLI, daemon and MCP; a parity gate fails CI when they diverge"; bead
//! fa-xex): every `[[verb]]` and every subcommand the CLI serves is a tool in
//! exactly one cluster, or a registered exclusion with a reason — never
//! neither, never both; no cluster has more than seven tools; every tool
//! names a verb the CLI dispatches; authority and dangerous confirmation
//! stay outside call schemas and normalization. Dangerous operations retain
//! their annotations and planning guidance. Planted defects show the gate fails.
//!
//! The mapping table is printed so a reviewer can read it from the log.

use std::collections::{BTreeMap, BTreeSet};

use fa_cli::verbs::{Registry, registry};
use fa_mcp::registry::{ExclusionTier, FORBIDDEN_ARGUMENTS, MACROS, McpRegistry, SOURCE, ToolSpec};
use fastmcp_rust::{JsonValue, json};

fn embedded() -> (McpRegistry, &'static Registry) {
    let reg = registry().expect("verbs.toml");
    (McpRegistry::embedded().expect("verbs.toml [mcp]"), reg)
}

#[test]
fn every_verb_and_subcommand_is_one_tool_or_a_registered_exclusion() {
    let (mcp, reg) = embedded();
    let handled: BTreeSet<&str> = fa_cli::cli::handled_verbs().into_iter().collect();
    let excluded: BTreeSet<(String, Option<String>)> = mcp
        .excluded
        .iter()
        .map(|e| (e.verb.clone(), e.subcommand.clone()))
        .collect();
    let mut table: Vec<String> = Vec::new();
    for v in &reg.verbs {
        assert!(
            handled.contains(v.name.as_str()),
            "the CLI does not dispatch `{}`",
            v.name
        );
        let units: Vec<Option<&str>> = if v.subcommands.is_empty() {
            vec![None]
        } else {
            v.subcommands.iter().map(|s| Some(s.as_str())).collect()
        };
        for sub in units {
            let spelled = sub.map_or_else(|| v.name.clone(), |s| format!("{} {s}", v.name));
            let tools: Vec<&ToolSpec> = mcp
                .tools
                .iter()
                .filter(|t| {
                    t.verb == v.name
                        && match sub {
                            None => t.subcommands.is_empty(),
                            Some(s) => t.subcommands.iter().any(|x| x == s),
                        }
                })
                .collect();
            let is_excluded = excluded.contains(&(v.name.clone(), sub.map(str::to_string)));
            assert!(
                tools.len() == 1 || (tools.is_empty() && is_excluded),
                "`{spelled}`: {} tools, excluded = {is_excluded} (exactly one tool, or one registered exclusion)",
                tools.len()
            );
            assert!(
                !(is_excluded && !tools.is_empty()),
                "`{spelled}` is both a tool and an exclusion"
            );
            table.push(match tools.first() {
                Some(t) => format!("{spelled:<28} -> {}", t.wire_name()),
                None => format!("{spelled:<28} -> (excluded)"),
            });
        }
    }
    // Exclusions are the plan §15.4 host-only families: `fad serve|status|stop`,
    // `fa demo init` (which writes outside a book), and `fa capability revoke`
    // (which requires `--grant issue_capability` and `--yes` on the host).
    // Every exclusion names the reason.
    for e in &mcp.excluded {
        let is_allowed_host_only = e.verb == reg.daemon.binary
            || (e.verb == "demo" && e.subcommand.as_deref() == Some("init"))
            || (e.verb == "capability"
                && matches!(
                    e.subcommand.as_deref(),
                    Some("revoke" | "issue" | "list" | "show")
                ))
            // fa-s7x: promotion needs a principal holding approve who is not
            // the draft's owner, and --yes; no bound session holds either.
            || (e.verb == "draft" && e.subcommand.as_deref() == Some("promote"))
            // fa-lzrn: replacing a party's bank identifiers is the plan
            // §14.4 business-email-compromise vector; a Human operator does
            // it on the host, never a launch-bound session.
            || (e.verb == "party" && e.subcommand.as_deref() == Some("identifiers"))
            // Closing-map changes need schema_change on the host. The year-end
            // tool exposes reviewed preparation and draft retention; native
            // publication still requires Close outside launch-profile ceilings.
            || (e.verb == "close" && e.subcommand.as_deref() == Some("map"))
            // Releasing a bank claim requires explicit Human host confirmation.
            // fa-r8zg.34: whether one person may confirm their own selection
            // is the book's setting, decided on the host. Proposing one is
            // open to sessions, in their own draft.
            || (e.verb == "bank"
                && matches!(
                    e.subcommand.as_deref(),
                    Some("unmatch" | "self-confirmation")
                ))
            // fa-lzrn: a fetch runs the host's `fwc` connector subprocess with
            // the host's connector credentials; MCP imports a saved payload
            // inline through fa_bank_import (bank_format plaid-sync).
            || (e.verb == "bank" && e.subcommand.as_deref() == Some("fetch"))
            // Attesting a statement close needs an independently authorized
            // Human, full-source authority and --yes (8e7ee49); sessions read
            // verified closes through fa_bank_reconciliation.
            || (e.verb == "bank" && e.subcommand.as_deref() == Some("reconcile"))
            // Leg-projection and outcome-namespace recovery (fa-nl7) need
            // schema_change on trunk, outside both launch templates and
            // issued-token ceilings, and --yes.
            || (e.verb == "recover"
                && matches!(e.subcommand.as_deref(), Some("projections" | "outcomes")))
            // fa-qtfd: a witness cosigns with its own key file on the host
            // (and witness-key writes a new secret key file there); activating
            // or rotating the WitnessPolicy needs dual Human rule_change on
            // trunk; sessions read policies via fa_notary_witness_policy.
            || (e.verb == "checkpoint"
                && matches!(
                    e.subcommand.as_deref(),
                    Some("witness" | "witness-key" | "policy-set")
                ))
            // fa-oimc: activating/restoring ExternalEvidencePolicy needs dual
            // Human rule_change on trunk, and add-by-reference records external
            // commitments without local bytes on the host; sessions inspect
            // posture via fa_evidence_external_policy.
            || (e.verb == "document"
                && matches!(
                    e.subcommand.as_deref(),
                    Some("external-policy-set" | "add-by-reference")
                ))
            // fa-kae / fa-651f: a principal's signing key is made, read and held by
            // the client on the host, never by fad or an MCP session (plan
            // §14.5), and registering/rotating Principal metadata vertices needs
            // Human issue_capability authority; sessions read principal metadata
            // through fa_book_principal.
            || (e.verb == "principal" && matches!(e.subcommand.as_deref(), Some("key" | "register")))
            // fa-6l9: a production writes its volume (load files and
            // natives) into a new host directory, like `fa demo init`; MCP
            // output is inline only. Its profiles stay MCP tools.
            || (e.verb == "produce" && e.subcommand.is_none())
            // fa-75j4: a restatement case's writes need restate, outside
            // both launch templates and issued-token ceilings; sessions
            // read cases through fa_case_read.
            || (e.verb == "case"
                && matches!(
                    e.subcommand.as_deref(),
                    Some("open" | "determine" | "rehearse" | "approve" | "post" | "disclose" | "close")
                ))
            // fa-k07b: the receiver's fork needs receivership, Human
            // authority outside both launch templates and issued-token
            // ceilings (plan §14.4); sessions read the branch as a scenario.
            || (e.verb == "book" && e.subcommand.as_deref() == Some("fork"))
            // fa-lzrn: verifying an export reads a file or ADS directory on
            // the host; MCP exports are inline, never host files.
            || (e.verb == "verify" && e.subcommand.as_deref() == Some("export"))
            // fa-lzrn: a warehouse export runs the host's `fwc` connector
            // subprocess with the host's warehouse credentials; MCP exports
            // are returned inline through fa_io_export.
            || (e.verb == "export" && e.subcommand.as_deref() == Some("warehouse"))
            // fa-i7e: a void releases a hold for good and needs --yes, which
            // no MCP session carries; fa_post_resolve is the safe path.
            || (e.verb == "void-reserve" && e.subcommand.is_none())
            // fa-c34: a rule's golden corpus is a host directory of case
            // files (like an export verify, fa-lzrn); MCP evaluates a rule
            // over a recorded event inline through fa_rules_rule.
            || (e.verb == "rule" && e.subcommand.as_deref() == Some("test"))
            // fa-gpd4: sweeping due holds and scheduled reversals exercises
            // the book's intrinsic System principal on the host.
            || (e.verb == "schedule" && e.subcommand.as_deref() == Some("sweep"))
            // fa-r8zg.56: a person at the host confirms that its clock is
            // right after a long gap; no agent session may.
            || (e.verb == "schedule" && e.subcommand.as_deref() == Some("confirm-clock"))
            // fa-4o0: starting a close run and executing its tasks, one at a
            // time or resumably, need Close authority and independent
            // approvals outside both launch templates; sessions inspect a
            // run through fa_close_status.
            || (e.verb == "close"
                && matches!(e.subcommand.as_deref(), Some("start" | "step" | "run")))
            // Classification activation needs rule_change outside the launch
            // ceiling and independent Human approval/confirmation. Sessions
            // inspect and apply approved policies through the proof cluster.
            || (e.verb == "cash-policy"
                && matches!(e.subcommand.as_deref(), Some("define" | "activate")));
        assert!(
            is_allowed_host_only,
            "only plan §15.4 registered host-only verbs are excluded: {e:?}"
        );
        assert!(e.reason.contains("host-only"), "{e:?}");
        if e.tier == ExclusionTier::PendingConfirmPlan {
            assert!(
                e.owner_bead
                    .as_deref()
                    .is_some_and(|b| !b.trim().is_empty()),
                "pending_confirm_plan exclusion missing owner_bead: {e:?}"
            );
        } else {
            assert!(
                e.owner_bead.is_none(),
                "permanent_host_only exclusion must not carry owner_bead: {e:?}"
            );
        }
        table.push(format!(
            "{} {:<24} -> (excluded [{}]: {})",
            e.verb,
            e.subcommand.clone().unwrap_or_default(),
            e.tier.as_str(),
            e.reason
        ));
    }
    for d in &reg.daemon.verbs {
        assert!(
            excluded.contains(&(reg.daemon.binary.clone(), Some(d.clone()))),
            "fad {d} is neither a tool nor excluded"
        );
    }
    let permanent_count = mcp
        .excluded
        .iter()
        .filter(|e| e.tier == ExclusionTier::PermanentHostOnly)
        .count();
    let pending_count = mcp
        .excluded
        .iter()
        .filter(|e| e.tier == ExclusionTier::PendingConfirmPlan)
        .count();
    println!(
        "fa-mcp parity: {} verbs, {} tools in {} clusters, {} exclusions ({} permanent_host_only, {} pending_confirm_plan)",
        reg.verbs.len(),
        mcp.tools.len(),
        mcp.clusters.len(),
        mcp.excluded.len(),
        permanent_count,
        pending_count
    );
    for row in &table {
        println!("  {row}");
    }
}

#[test]
fn verbs_partition_exposed_and_tiered_exclusions() {
    let (mcp, reg) = embedded();
    let mut exposed_units: BTreeSet<(String, Option<String>)> = BTreeSet::new();
    for tool in &mcp.tools {
        if tool.subcommands.is_empty() {
            assert!(
                exposed_units.insert((tool.verb.clone(), None)),
                "duplicate exposed MCP mapping for `{}`",
                tool.verb
            );
        } else {
            for sub in &tool.subcommands {
                assert!(
                    exposed_units.insert((tool.verb.clone(), Some(sub.clone()))),
                    "duplicate exposed MCP mapping for `{} {sub}`",
                    tool.verb
                );
            }
        }
    }

    let mut permanent_units: BTreeSet<(String, Option<String>)> = BTreeSet::new();
    let mut pending_units: BTreeSet<(String, Option<String>)> = BTreeSet::new();
    for ex in &mcp.excluded {
        let key = (ex.verb.clone(), ex.subcommand.clone());
        assert!(
            !exposed_units.contains(&key),
            "verb `{}` {:?} appears in both MCP tools and [[mcp.excluded]]",
            ex.verb,
            ex.subcommand
        );
        match ex.tier {
            ExclusionTier::PermanentHostOnly => {
                assert!(ex.owner_bead.is_none(), "{ex:?}");
                assert!(permanent_units.insert(key), "duplicate exclusion {ex:?}");
            }
            ExclusionTier::PendingConfirmPlan => {
                assert!(
                    ex.owner_bead
                        .as_deref()
                        .is_some_and(|b| b.starts_with("fa-")),
                    "pending_confirm_plan exclusion must cite an owner_bead: {ex:?}"
                );
                assert!(pending_units.insert(key), "duplicate exclusion {ex:?}");
            }
        }
    }
    assert!(
        permanent_units.is_disjoint(&pending_units),
        "permanent_host_only and pending_confirm_plan sets must be disjoint"
    );

    let mut all_cli_units: BTreeSet<(String, Option<String>)> = BTreeSet::new();
    for verb in &reg.verbs {
        if verb.subcommands.is_empty() {
            all_cli_units.insert((verb.name.clone(), None));
        } else {
            for sub in &verb.subcommands {
                all_cli_units.insert((verb.name.clone(), Some(sub.clone())));
            }
        }
    }
    for d in &reg.daemon.verbs {
        all_cli_units.insert((reg.daemon.binary.clone(), Some(d.clone())));
    }

    let partitioned: BTreeSet<(String, Option<String>)> = exposed_units
        .iter()
        .chain(permanent_units.iter())
        .chain(pending_units.iter())
        .cloned()
        .collect();
    assert_eq!(
        partitioned, all_cli_units,
        "exposed_mcp ⊔ permanent_host_only ⊔ pending_confirm_plan must equal all CLI + daemon verbs"
    );
    assert!(
        !permanent_units.is_empty() && !pending_units.is_empty(),
        "expected both permanent_host_only and pending_confirm_plan tiers to be populated"
    );
}

#[test]
fn no_cluster_has_more_than_seven_tools_and_the_limit_is_seven() {
    let (mcp, _) = embedded();
    assert_eq!(
        mcp.max_tools_per_cluster, 7,
        "plan §15.4: clusters of at most seven tools"
    );
    let mut counts: BTreeMap<&str, usize> = BTreeMap::new();
    for t in &mcp.tools {
        *counts.entry(t.cluster.as_str()).or_default() += 1;
    }
    for (c, n) in &counts {
        assert!(*n <= 7, "cluster {c} has {n} tools");
        assert!(mcp.cluster(c).is_some(), "tool cluster {c} is not declared");
    }
    for c in &mcp.clusters {
        assert!(
            counts.contains_key(c.name.as_str()),
            "cluster {} has no tools",
            c.name
        );
    }
    // Plan §15.4: at most 40 tools are exposed by default; an on-demand
    // cluster (`fa-mcp --cluster <name>`) is outside the default surface.
    let total: usize = counts
        .iter()
        .filter(|(c, _)| mcp.cluster(c).is_some_and(|c| !c.on_demand))
        .map(|(_, n)| *n)
        .sum();
    assert_eq!(total, mcp.exposed(&[]).count());
    assert!(
        total + MACROS.len() <= 40,
        "plan §15.4: at most 40 tools by default, including {} macros, got {}",
        MACROS.len(),
        total + MACROS.len(),
    );
    for cluster in ["fa.evidence", "fa.forensics", "fa.proof"] {
        assert!(mcp.cluster(cluster).unwrap().on_demand);
        assert!(mcp.exposed(&[]).all(|tool| tool.cluster != cluster));
        assert_eq!(
            mcp.exposed(&[cluster.into()]).count(),
            total + mcp.tools_of(cluster).count(),
            "the entire {cluster} surface remains available on demand",
        );
    }
    println!("fa-mcp parity: clusters {counts:?}");
}

#[test]
fn tool_names_and_schemas_are_host_safe_and_registry_derived() {
    let (mcp, reg) = embedded();
    let mut names = BTreeSet::new();
    for t in &mcp.tools {
        let name = t.wire_name();
        assert!(
            !name.is_empty()
                && name.len() <= 64
                && name
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-'),
            "{name}"
        );
        assert!(names.insert(name.clone()), "duplicate {name}");
        assert!(name.starts_with(&format!("{}_", t.cluster.replace('.', "_"))));
        let schema = t.input_schema(&mcp, reg);
        assert_eq!(schema["type"], JsonValue::String("object".into()));
        // Was `additionalProperties == false` (fa-23r): `ToolSpec::invocation`,
        // not a closed schema, refuses undeclared keys (proved over stdio).
        assert!(
            schema.get("additionalProperties").is_none(),
            "{name}: a closed schema pre-empts the server's structured refusal"
        );
        let props = schema["properties"].as_object().expect("properties");
        for hidden in &mcp.hidden_flags {
            let prop = fa_mcp::registry::property(hidden);
            assert!(
                !props.contains_key(&prop),
                "{name} exposes the host-only flag {hidden}"
            );
        }
        for property in FORBIDDEN_ARGUMENTS {
            assert!(
                !props.contains_key(*property),
                "{name} exposes `{property}`"
            );
            for value in [JsonValue::Null, json!(false), json!("operator")] {
                let mut arguments = json!({});
                arguments[*property] = value;
                let error = t
                    .invocation(&mcp, reg, &arguments)
                    .expect_err("forbidden authority must precede ordinary argument validation");
                assert!(
                    error.message.contains("forbidden argument"),
                    "{name}: {error:?}"
                );
            }
        }
        let verb = reg.verb(&t.verb).expect("verb");
        for f in &t.flags {
            assert!(
                verb.flags.contains(f),
                "{name}: {f} is not a flag of {}",
                t.verb
            );
            // The flag that is the stdin route's `via` is carried by the stdin
            // property; its `<flag>_file` host-path property is deliberately
            // absent from the schema. A host-path flag (`--plan-out`,
            // `--certificate-out`) has no property at all, by design, and is
            // refused before any observation. Every other flag has its own
            // property.
            let carried_by = match &t.stdin {
                Some(stdin) if &stdin.via == f => stdin.property.clone(),
                _ => t.flag_property(f),
            };
            if t.is_host_path_property(&carried_by) {
                assert!(
                    !props.contains_key(&carried_by),
                    "{name}: exposes the host path {carried_by}"
                );
                continue;
            }
            assert!(
                props.contains_key(&carried_by),
                "{name}: {f} has no property"
            );
        }
        for f in &t.switches {
            assert!(verb.switches.contains(f));
            assert_eq!(
                props[&fa_mcp::registry::property(f)]["type"],
                JsonValue::String("boolean".into())
            );
        }
        for r in schema["required"].as_array().expect("required") {
            let r = r.as_str().expect("a name");
            assert!(
                props.contains_key(r),
                "{name}: required `{r}` is not a property"
            );
        }
        let doc = t.description(&mcp, reg);
        for section in [
            "Do:",
            "Don't:",
            "Discovery:",
            "Examples:",
            "Common mistakes:",
            "Exits:",
            "Returns:",
        ] {
            assert!(doc.contains(section), "{name}: {section} missing");
        }
        assert!(
            doc.contains(&verb.summary) || doc.contains(&format!("`fa {}", t.verb)),
            "{name}: the verb's summary"
        );
    }
    assert_eq!(names.len(), mcp.tools.len());
}

#[test]
fn dangerous_tools_keep_annotations_and_safe_guidance_without_caller_confirmation() {
    let (mcp, reg) = embedded();
    for d in &reg.dangerous {
        if mcp
            .excluded
            .iter()
            .any(|e| e.verb == d.verb && e.subcommand == d.subcommand)
        {
            assert!(mcp.tool_for(&d.verb, d.subcommand.as_deref()).is_none());
            continue;
        }
        let tool = mcp
            .tool_for(&d.verb, d.subcommand.as_deref())
            .unwrap_or_else(|| panic!("no tool covers dangerous {} {:?}", d.verb, d.subcommand));
        assert!(tool.is_dangerous(reg), "{}", tool.wire_name());
        let schema = tool.input_schema(&mcp, reg);
        assert!(
            schema["properties"].get("yes").is_none(),
            "{} exposes confirmation",
            tool.wire_name()
        );
        let doc = tool.description(&mcp, reg);
        assert!(
            doc.contains(&d.safe),
            "{}: Don't names the safe alternative",
            tool.wire_name()
        );
        assert!(
            doc.contains("dangerous confirmation is unavailable"),
            "{doc}"
        );
        assert!(doc.contains("A plan is not confirmation"), "{doc}");
    }
    // Confirmation is absent universally, including ordinary write tools.
    for t in &mcp.tools {
        assert!(
            t.input_schema(&mcp, reg)["properties"].get("yes").is_none(),
            "{}",
            t.wire_name()
        );
    }
}

/// The gate is shown able to fail: planted registries, each with exactly
/// the defect named, are refused with a message naming it.
#[test]
fn the_gate_fails_on_planted_defects() {
    fn plant(edit: impl Fn(&str) -> String) -> Result<McpRegistry, String> {
        let text = edit(SOURCE);
        assert_ne!(text, SOURCE, "the planted edit changed nothing");
        let reg = Registry::parse(&text)?;
        McpRegistry::parse(&text, &reg)
    }
    let read_cluster_row = "[[mcp.cluster]]\nname = \"fa.read\"\ndoc = \"Certified reads over the journal: trial balance, financial statements, an explained balance, open items, one entry.\"\n";
    assert!(
        SOURCE.contains(read_cluster_row),
        "the fa.read cluster row as this test spells it"
    );
    let open_items_header =
        "[[mcp.tool]]\ncluster = \"fa.read\"\nname = \"open_items\"\nverb = \"open-items\"\n";
    let open_items_start = SOURCE
        .find(open_items_header)
        .expect("open-items tool header");
    let open_items_end = open_items_start
        + SOURCE[open_items_start..]
            .find("\n\n")
            .expect("end of open-items tool row")
        + 2;
    let open_items_row = &SOURCE[open_items_start..open_items_end];
    assert_eq!(SOURCE.matches(open_items_row).count(), 1);
    let hidden_line = SOURCE
        .lines()
        .find(|line| line.starts_with("hidden_flags = "))
        .expect("hidden flags");
    let exposed_identity = hidden_line.replace(", \"--as\"", "");
    assert_ne!(hidden_line, exposed_identity);
    // The post tool's own flags line, read from the registry (it grows as
    // posting gains flags), and the same line with a caller grant exposed.
    let post_tool_head = "name = \"post\"\nverb = \"post\"\nsubcommands = []\npositionals = []\n";
    let post_flags = {
        let start = SOURCE.find(post_tool_head).expect("post tool row") + post_tool_head.len();
        let end = start + SOURCE[start..].find('\n').expect("end of post flags line");
        &SOURCE[start..end]
    };
    assert!(post_flags.starts_with("flags = [") && post_flags.ends_with(']'));
    let post_row = format!("{post_tool_head}{post_flags}");
    let granted_row = format!(
        "{post_tool_head}{}, \"--grant\"]",
        &post_flags[..post_flags.len() - 1]
    );
    let cases: Vec<(&str, &str, Result<McpRegistry, String>)> = vec![
        (
            "a verb that is neither a tool nor an exclusion",
            "neither a tool nor",
            plant(|s| s.replacen(open_items_row, "", 1)),
        ),
        (
            "a verb that is both a tool and an exclusion",
            "both a tool and an exclusion",
            plant(|s| {
                s.replace(
                    "[[mcp.excluded]]\nverb = \"fad\"\nsubcommand = \"stop\"",
                    "[[mcp.excluded]]\nverb = \"tb\"",
                )
            }),
        ),
        (
            "a cluster with more than seven tools",
            "at most 7",
            plant(|s| {
                s.replace(read_cluster_row, "")
                    .replace("cluster = \"fa.read\"", "cluster = \"fa.book\"")
            }),
        ),
        (
            "a tool naming a verb the registry lacks",
            "unknown verb",
            plant(|s| s.replace("verb = \"open-items\"", "verb = \"open-item\"")),
        ),
        (
            "a verb covered by two tools",
            "covered by 2 tools",
            plant(|s| {
                s.replace("name = \"period_status\"\nverb = \"period\"\nsubcommands = [\"list\"]", "name = \"period_status\"\nverb = \"period\"\nsubcommands = [\"list\", \"create\"]\nselector = \"which\"")
            }),
        ),
        (
            "authority removed from the hidden flag set",
            "authority flag --as must be hidden",
            plant(|s| s.replacen(hidden_line, &exposed_identity, 1)),
        ),
        (
            "a tool explicitly exposing caller grants",
            "hidden flag --grant cannot be exposed",
            plant(|s| s.replacen(&post_row, &granted_row, 1)),
        ),
    ];
    for (what, expect, result) in cases {
        match result {
            Ok(_) => panic!("{what} was accepted"),
            Err(e) => {
                println!("fa-mcp parity negative: {what}: {e}");
                assert!(e.contains(expect), "{what}: `{e}` does not name `{expect}`");
            }
        }
    }
}

#[test]
fn closing_reads_lower_to_exact_history_and_mutations_remain_host_only() {
    let (mcp, reg) = embedded();
    assert!(mcp.cluster("fa.close").unwrap().on_demand);
    // Historical reads, draft rehearsal, consolidation and exact reviewed
    // year-end preparation share this on-demand cluster. The latter does
    // not grant native Close or independent Approve authority. A close run's
    // status is a read; starting and stepping one stay host-only (fa-4o0).
    assert_eq!(mcp.tools_of("fa.close").count(), 7);
    assert_eq!(
        mcp.tool_for("close", Some("stage-assets"))
            .unwrap()
            .wire_name(),
        "fa_close_stage_assets"
    );
    assert_eq!(
        mcp.tool_for("close", Some("stage-fx")).unwrap().wire_name(),
        "fa_draft_stage_fx"
    );
    assert_eq!(
        mcp.tool_for("close", Some("status")).unwrap().wire_name(),
        "fa_close_status"
    );
    let rehearse = mcp.tool_for("close", Some("dry-run")).unwrap();
    assert_eq!(rehearse.wire_name(), "fa_close_dry_run");
    let rehearsal_args = json!({
        "period": ["FY2026-P03"],
        "as_known_at": "17",
        "include_recurring": true,
        "staged_draft": ["z-fees", "a-bills"],
    });
    let invocation = rehearse.invocation(&mcp, reg, &rehearsal_args).unwrap();
    assert_eq!(
        invocation.argv,
        vec![
            "close",
            "dry-run",
            "--period",
            "FY2026-P03",
            "--as-known-at",
            "17",
            "--staged-draft",
            "z-fees",
            "--staged-draft",
            "a-bills",
            "--include-recurring",
            "--json",
        ]
    );
    assert!(invocation.stdin.is_none());
    let translated = mcp
        .command_to_call(
            reg,
            "fa close dry-run --include-recurring --period FY2026-P03 --as-known-at 17 \
             --staged-draft z-fees --staged-draft a-bills --json",
        )
        .unwrap();
    assert_eq!(translated.tool, "fa_close_dry_run");
    assert_eq!(translated.arguments, rehearsal_args);
    let schema = rehearse.input_schema(&mcp, reg);
    assert_eq!(schema["properties"]["draft"]["type"], json!("string"));
    assert_eq!(
        schema["properties"]["staged_draft"]["type"],
        json!(["string", "array"])
    );
    let routes = mcp.tool_for("close", Some("routes")).unwrap();
    assert_eq!(routes.wire_name(), "fa_close_routes");
    let route_args = json!({"as_of": "2026-12-31", "as_known_at": "17"});
    let route_call = routes.invocation(&mcp, reg, &route_args).unwrap();
    assert_eq!(
        route_call.argv,
        vec![
            "close",
            "routes",
            "--as-of",
            "2026-12-31",
            "--as-known-at",
            "17",
            "--json"
        ]
    );
    assert!(route_call.stdin.is_none());
    assert!(routes.invocation(&mcp, reg, &json!({})).is_err());
    let translated = mcp
        .command_to_call(
            reg,
            "fa close routes --as-of 2026-12-31 --as-known-at 17 --json",
        )
        .unwrap();
    assert_eq!(translated.tool, "fa_close_routes");
    assert_eq!(translated.arguments, route_args);

    let verify = mcp.tool_for("verify", Some("close")).unwrap();
    assert_eq!(verify.wire_name(), "fa_close_verify");
    let verify_args = json!({"fiscal_year": "FY2026", "as_known_at": "17"});
    let verification = verify.invocation(&mcp, reg, &verify_args).unwrap();
    assert_eq!(
        verification.argv,
        vec!["verify", "close", "FY2026", "--as-known-at", "17", "--json"]
    );
    assert!(verification.stdin.is_none());
    let schema = verify.input_schema(&mcp, reg);
    assert_eq!(schema["properties"]["fiscal_year"]["type"], json!("string"));
    assert!(schema["properties"].get("period").is_none());
    assert!(verify.invocation(&mcp, reg, &json!({})).is_err());
    let translated = mcp
        .command_to_call(reg, "fa verify close FY2026 --as-known-at 17 --json")
        .unwrap();
    assert_eq!(translated.tool, "fa_close_verify");
    assert_eq!(translated.arguments, verify_args);

    let consolidate = mcp.tool_for("consolidate", None).unwrap();
    assert_eq!(consolidate.wire_name(), "fa_close_consolidate");
    let consolidate_args = json!({"period": "FY2026-P03", "as_known_at": "17"});
    let consolidation = consolidate
        .invocation(&mcp, reg, &consolidate_args)
        .unwrap();
    assert_eq!(
        consolidation.argv,
        vec![
            "consolidate",
            "--period",
            "FY2026-P03",
            "--as-known-at",
            "17",
            "--json"
        ]
    );
    assert!(consolidation.stdin.is_none());
    assert!(consolidate.invocation(&mcp, reg, &json!({})).is_err());
    // fa-zynl: a fiscal year in place of the month, beside the year before.
    let year = consolidate
        .invocation(
            &mcp,
            reg,
            &json!({"for": "FY2026", "compare": "FY2025", "certify": true}),
        )
        .unwrap();
    assert_eq!(year.argv[0], "consolidate");
    assert!(year.argv.windows(2).any(|pair| pair == ["--for", "FY2026"]));
    assert!(
        year.argv
            .windows(2)
            .any(|pair| pair == ["--compare", "FY2025"])
    );
    assert!(year.argv.iter().any(|arg| arg == "--certify"));
    assert!(!year.argv.iter().any(|arg| arg == "--period"));
    let refused = consolidate
        .invocation(&mcp, reg, &json!({"compare": "FY2025"}))
        .unwrap_err();
    assert!(
        refused.message.contains("`period` (one month) or `for`"),
        "{refused:?}"
    );
    let schema = consolidate.input_schema(&mcp, reg);
    assert_eq!(
        schema["oneOf"],
        json!([{"required": ["period"]}, {"required": ["for"]}])
    );
    assert_eq!(schema["properties"]["manifest"]["type"], json!("object"));
    assert!(schema["properties"].get("input_file").is_none());
    let inline = consolidate
        .invocation(
            &mcp,
            reg,
            &json!({
                "period":"FY2026-P03", "manifest":{"members":[]}
            }),
        )
        .unwrap();
    assert_eq!(
        inline.argv,
        [
            "consolidate",
            "--period",
            "FY2026-P03",
            "--input",
            "-",
            "--json"
        ]
    );
    assert_eq!(inline.stdin, Some(br#"{"members":[]}"#.to_vec()));
    for bad in [
        json!({"period":"FY2026-P03","manifest":"members.json"}),
        json!({"period":"FY2026-P03","input_file":"members.json"}),
    ] {
        assert!(consolidate.invocation(&mcp, reg, &bad).is_err());
    }
    let branch_args = json!({
        "period": "FY2026-P03",
        "branch": "scenario:group-sale",
        "functional": true
    });
    let branch_consolidation = consolidate.invocation(&mcp, reg, &branch_args).unwrap();
    assert_eq!(
        branch_consolidation.argv,
        vec![
            "consolidate",
            "--period",
            "FY2026-P03",
            "--branch",
            "scenario:group-sale",
            "--functional",
            "--json"
        ]
    );
    let translated = mcp
        .command_to_call(
            reg,
            "fa consolidate --period FY2026-P03 --branch scenario:group-sale --functional --json",
        )
        .unwrap();
    assert_eq!(translated.tool, "fa_close_consolidate");
    assert_eq!(
        translated.arguments,
        json!({
            "period": ["FY2026-P03"],
            "branch": "scenario:group-sale",
            "functional": true
        })
    );
    // Repeat-flag array form returned by command_to_call also lowers identically.
    assert_eq!(
        consolidate
            .invocation(&mcp, reg, &translated.arguments)
            .unwrap()
            .argv,
        branch_consolidation.argv
    );

    for (call, operations) in [
        (&route_call, &["read"][..]),
        (&verification, &["read", "verify"][..]),
        (&consolidation, &["read"][..]),
        (&branch_consolidation, &["read"][..]),
    ] {
        let parsed = fa_cli::args::parse(&call.argv, &reg.value_flags(), &reg.switches()).unwrap();
        let admitted = fa_cli::cli::bound_command_ops(&call.argv[0], &parsed).unwrap();
        assert_eq!(
            admitted.iter().map(|op| op.name()).collect::<Vec<_>>(),
            operations
        );
    }
    let year_end = mcp.tool_for("close", Some("year-end")).unwrap();
    assert_eq!(year_end.wire_name(), "fa_close_year_end");
    let review_args = json!({
        "fiscal_year": "2026", "period": "FY2026-CLOSE", "key": "annual",
        "review_only": true
    });
    let draft_args = json!({
        "review": "abcd", "digest": "01".repeat(32), "draft": "reviewed-close"
    });
    for arguments in [&review_args, &draft_args] {
        let call = year_end.invocation(&mcp, reg, arguments).unwrap();
        let parsed = fa_cli::args::parse(&call.argv, &reg.value_flags(), &reg.switches()).unwrap();
        assert_eq!(parsed.positional, vec!["close", "year-end"]);
        let ops = fa_cli::cli::bound_command_ops("close", &parsed).unwrap();
        assert_eq!(
            ops.iter().map(|op| op.name()).collect::<Vec<_>>(),
            ["read", "post"]
        );
    }
    // Omitting the explicit preparation/draft mode does not acquire Close:
    // the same command is routed to the native authority row and refused
    // by both launch profiles whose ceilings are checked below.
    let native = year_end
        .invocation(
            &mcp,
            reg,
            &json!({"fiscal_year": "2026", "period": "FY2026-CLOSE", "key": "native"}),
        )
        .unwrap();
    let parsed = fa_cli::args::parse(&native.argv, &reg.value_flags(), &reg.switches()).unwrap();
    assert_eq!(
        fa_cli::cli::bound_command_ops("close", &parsed)
            .unwrap()
            .iter()
            .map(|op| op.name())
            .collect::<Vec<_>>(),
        ["read", "post", "close"]
    );
    for forbidden in [
        json!({"review_only": true, "grant": ["close"]}),
        json!({"review_only": true, "yes": true}),
        json!({"dry_run": true, "plan_out": "/host/plan"}),
        json!({"review_out": "/host/review"}),
    ] {
        assert!(year_end.invocation(&mcp, reg, &forbidden).is_err());
    }
    assert!(mcp.tool_for("close", Some("map")).is_none());
    assert!(mcp.excluded.iter().any(|excluded| {
        excluded.verb == "close"
            && excluded.subcommand.as_deref() == Some("map")
            && excluded.reason.contains("host-only")
    }));
    for profile in [
        fa_cli::authority::LaunchProfile::Agent,
        fa_cli::authority::LaunchProfile::Preparer,
    ] {
        for operation in ["schema_change", "close", "approve"] {
            assert!(!profile.ceiling().iter().any(|op| op.name() == operation));
        }
    }
}

#[test]
fn combined_close_previews_transport_functional_company_questions_without_execution_authority() {
    let (mcp, reg) = embedded();
    let tool = mcp.tool_for("close", Some("dry-run")).unwrap();
    let schema = tool.input_schema(&mcp, reg);
    assert_eq!(schema["properties"]["functional"]["type"], json!("boolean"));
    let arguments = json!({
        "run": "january-close",
        "statement": ["balance-sheet", "definition:company-income"],
        "comparative": ["FY2025-P12"],
        "functional": true,
        "certify": true
    });
    let invocation = tool.invocation(&mcp, reg, &arguments).unwrap();
    assert!(invocation.stdin.is_none());
    let parsed =
        fa_cli::args::parse(&invocation.argv, &reg.value_flags(), &reg.switches()).unwrap();
    assert_eq!(parsed.positional, ["close", "dry-run"]);
    assert!(parsed.switch("--functional"));
    assert_eq!(
        parsed.flag_all("--statement"),
        ["balance-sheet", "definition:company-income"]
    );
    assert_eq!(parsed.flag_all("--comparative"), ["FY2025-P12"]);
    assert_eq!(
        fa_cli::cli::bound_command_ops("close", &parsed)
            .unwrap()
            .iter()
            .map(|op| op.name())
            .collect::<Vec<_>>(),
        ["read", "produce"],
    );
    let translated = mcp.command_to_call(reg,
        "fa close dry-run --run january-close --statement balance-sheet --statement definition:company-income --comparative FY2025-P12 --functional --certify --json",
    ).unwrap();
    assert_eq!(translated.tool, "fa_close_dry_run");
    assert_eq!(translated.arguments, arguments);
    let mut plain = arguments.clone();
    plain["certify"] = json!(false);
    let invocation = tool.invocation(&mcp, reg, &plain).unwrap();
    let parsed =
        fa_cli::args::parse(&invocation.argv, &reg.value_flags(), &reg.switches()).unwrap();
    assert_eq!(
        fa_cli::cli::bound_command_ops("close", &parsed)
            .unwrap()
            .iter()
            .map(|op| op.name())
            .collect::<Vec<_>>(),
        ["read"],
    );
    for argument in ["as", "grant", "yes", "book", "certificate_out"] {
        let mut rejected = arguments.clone();
        rejected[argument] = json!("forbidden");
        assert!(tool.invocation(&mcp, reg, &rejected).is_err(), "{argument}");
    }
}

#[test]
fn fx_routes_lower_repeated_typed_destinations_and_preserve_operation_authority() {
    let (mcp, reg) = embedded();
    assert!(mcp.cluster("fa.fx").unwrap().on_demand);
    let names: BTreeSet<_> = mcp.tools_of("fa.fx").map(ToolSpec::wire_name).collect();
    assert_eq!(
        names,
        BTreeSet::from([
            "fa_fx_rate".to_string(),
            "fa_fx_routes".to_string(),
            "fa_fx_revalue".to_string(),
            "fa_fx_translate".to_string(),
            "fa_fx_remeasure".to_string(),
            "fa_fx_customs_basis".to_string(),
            "fa_fx_purchase".to_string(),
        ])
    );
    assert!(mcp.exposed(&[]).all(|tool| tool.cluster != "fa.fx"));
    assert_eq!(
        mcp.exposed(&["fa.fx".into()]).count(),
        mcp.exposed(&[]).count() + 7,
    );

    // Verify fa_fx_customs_basis, fa_fx_purchase (direct + confined --draft), and
    // fa_rules_landed_cost (direct + --dry-run + confined --draft) lower inline JSON
    // and enforce exact bound ops.
    let customs = mcp.tool_for("fx", Some("customs-basis")).unwrap();
    let c_inv = customs
        .invocation(
            &mcp,
            reg,
            &json!({
                "request": {
                    "foreign_invoice": "10000.00 EUR",
                    "rate": "D:00000000000000000000000000000001",
                }
            }),
        )
        .unwrap();
    assert!(c_inv.stdin.is_some());
    let c_parsed = fa_cli::args::parse(&c_inv.argv, &reg.value_flags(), &reg.switches()).unwrap();
    assert_eq!(c_parsed.positional, vec!["fx", "customs-basis"]);
    assert_eq!(c_parsed.flag("--from-json"), Some("-"));
    assert_eq!(
        fa_cli::cli::bound_command_ops("fx", &c_parsed)
            .unwrap()
            .iter()
            .map(|op| op.name())
            .collect::<Vec<_>>(),
        vec!["read"]
    );

    let fx_purchase = mcp.tool_for("fx", Some("purchase")).unwrap();
    let p_direct = fx_purchase
        .invocation(
            &mcp,
            reg,
            &json!({
                "request": {"kind": "prepayment"},
                "dry_run": true,
            }),
        )
        .unwrap();
    let p_direct_parsed =
        fa_cli::args::parse(&p_direct.argv, &reg.value_flags(), &reg.switches()).unwrap();
    assert_eq!(p_direct_parsed.positional, vec!["fx", "purchase"]);
    assert!(p_direct_parsed.switch("--dry-run"));
    assert_eq!(
        fa_cli::cli::bound_command_ops("fx", &p_direct_parsed)
            .unwrap()
            .iter()
            .map(|op| op.name())
            .collect::<Vec<_>>(),
        vec!["read", "post"]
    );

    let p_draft = fx_purchase
        .invocation(
            &mcp,
            reg,
            &json!({
                "request": {"kind": "prepayment"},
                "draft": "agent-fx",
            }),
        )
        .unwrap();
    let p_draft_parsed =
        fa_cli::args::parse(&p_draft.argv, &reg.value_flags(), &reg.switches()).unwrap();
    assert_eq!(p_draft_parsed.flag("--draft"), Some("agent-fx"));
    assert_eq!(
        fa_cli::cli::bound_command_ops("fx", &p_draft_parsed)
            .unwrap()
            .iter()
            .map(|op| op.name())
            .collect::<Vec<_>>(),
        vec!["post"]
    );

    let landed = mcp.tool_for("rule", Some("landed-cost")).unwrap();
    assert_eq!(landed.wire_name(), "fa_rules_landed_cost");
    let lc_eval = landed
        .invocation(&mcp, reg, &json!({"request": {"mode": "evaluate"}}))
        .unwrap();
    let lc_eval_parsed =
        fa_cli::args::parse(&lc_eval.argv, &reg.value_flags(), &reg.switches()).unwrap();
    assert_eq!(lc_eval_parsed.positional, vec!["rule", "landed-cost"]);
    assert_eq!(
        fa_cli::cli::bound_command_ops("rule", &lc_eval_parsed)
            .unwrap()
            .iter()
            .map(|op| op.name())
            .collect::<Vec<_>>(),
        vec!["read"]
    );
    let lc_dry = landed
        .invocation(
            &mcp,
            reg,
            &json!({"request": {"mode": "evaluate"}, "dry_run": true}),
        )
        .unwrap();
    let lc_dry_parsed =
        fa_cli::args::parse(&lc_dry.argv, &reg.value_flags(), &reg.switches()).unwrap();
    assert_eq!(
        fa_cli::cli::bound_command_ops("rule", &lc_dry_parsed)
            .unwrap()
            .iter()
            .map(|op| op.name())
            .collect::<Vec<_>>(),
        vec!["read", "post"]
    );
    let lc_draft = landed
        .invocation(
            &mcp,
            reg,
            &json!({"request": {"mode": "evaluate"}, "draft": "agent-lc"}),
        )
        .unwrap();
    let lc_draft_parsed =
        fa_cli::args::parse(&lc_draft.argv, &reg.value_flags(), &reg.switches()).unwrap();
    assert_eq!(
        fa_cli::cli::bound_command_ops("rule", &lc_draft_parsed)
            .unwrap()
            .iter()
            .map(|op| op.name())
            .collect::<Vec<_>>(),
        vec!["post"]
    );

    // Verify fa_fx_translate and fa_fx_remeasure lower repeated flags and require read authority.
    let translate = mcp.tool_for("fx", Some("translate")).unwrap();
    let t_args = json!({
        "period": "2026-Q1",
        "reporting_unit": "USD",
        "closing_rate": "D:00000000000000000000000000000001",
        "average_rate": "D:00000000000000000000000000000002",
        "historical_rate": ["3000=D:00000000000000000000000000000003"],
        "recycle_cta": true,
        "cta_account": "3900",
        "disposal_account": "4950",
    });
    let t_inv = translate.invocation(&mcp, reg, &t_args).unwrap();
    let t_parsed = fa_cli::args::parse(&t_inv.argv, &reg.value_flags(), &reg.switches()).unwrap();
    assert_eq!(t_parsed.positional, vec!["fx", "translate"]);
    assert_eq!(t_parsed.flag("--period"), Some("2026-Q1"));
    assert_eq!(t_parsed.flag("--reporting-unit"), Some("USD"));
    assert!(t_parsed.switch("--recycle-cta"));
    assert_eq!(
        fa_cli::cli::bound_command_ops("fx", &t_parsed)
            .unwrap()
            .iter()
            .map(|op| op.name())
            .collect::<Vec<_>>(),
        vec!["read"]
    );
    let remeasure = mcp.tool_for("fx", Some("remeasure")).unwrap();
    let r_args = json!({
        "period": "2026-Q1",
        "record_unit": "EUR",
        "closing_rate": "D:00000000000000000000000000000001",
        "average_rate": "D:00000000000000000000000000000002",
        "non_monetary": ["1500=D:00000000000000000000000000000003"],
        "plan_entry": true,
        "adjustment_account": "1950",
        "gain_loss_account": "4960",
    });
    let r_inv = remeasure.invocation(&mcp, reg, &r_args).unwrap();
    let r_parsed = fa_cli::args::parse(&r_inv.argv, &reg.value_flags(), &reg.switches()).unwrap();
    assert_eq!(r_parsed.positional, vec!["fx", "remeasure"]);
    assert_eq!(r_parsed.flag("--record-unit"), Some("EUR"));
    assert!(r_parsed.switch("--plan-entry"));
    assert_eq!(
        fa_cli::cli::bound_command_ops("fx", &r_parsed)
            .unwrap()
            .iter()
            .map(|op| op.name())
            .collect::<Vec<_>>(),
        vec!["read"]
    );

    let routes = mcp.tool_for("fx", Some("routes")).unwrap();
    let arguments = json!({
        "action": "set", "route": ["1200:1290:4900", "2200:2290:6900"],
        "effective_from": "2026-01-01", "key": "fx-routing-v1",
    });
    let invocation = routes.invocation(&mcp, reg, &arguments).unwrap();
    assert!(invocation.stdin.is_none());
    let parsed =
        fa_cli::args::parse(&invocation.argv, &reg.value_flags(), &reg.switches()).unwrap();
    assert_eq!(parsed.positional, vec!["fx", "routes", "set"]);
    assert_eq!(
        parsed.flag_all("--route"),
        vec!["1200:1290:4900", "2200:2290:6900"]
    );
    assert_eq!(parsed.flag("--effective-from"), Some("2026-01-01"));
    assert_eq!(parsed.flag("--key"), Some("fx-routing-v1"));
    assert_eq!(
        fa_cli::cli::bound_command_ops("fx", &parsed)
            .unwrap()
            .iter()
            .map(|op| op.name())
            .collect::<Vec<_>>(),
        vec!["read", "schema_change"]
    );
    let authority = fa_cli::authority::LaunchAuthority::new(
        std::path::PathBuf::from("/unused-fx-book"),
        None,
        "fx-agent",
        fa_cli::authority::LaunchProfile::Agent,
        &[],
    )
    .unwrap();
    let denied = fa_cli::cli::bound_command_admissible(reg, "fx", &parsed, &authority)
        .expect_err("a route array must not confer schema_change authority");
    assert!(denied.contains("schema_change"), "{denied}");
    let translated = mcp
        .command_to_call(
            reg,
            "fa fx routes set --route 1200:1290:4900 --route 2200:2290:6900 --effective-from 2026-01-01 --key fx-routing-v1 --json",
        )
        .unwrap();
    assert_eq!(translated.tool, "fa_fx_routes");
    assert_eq!(translated.arguments, arguments);

    let schema = routes.input_schema(&mcp, reg);
    assert_eq!(
        schema["properties"]["route"]["type"],
        json!(["string", "array"])
    );
    assert_eq!(
        schema["properties"]["route"]["items"]["type"],
        json!("string")
    );
    for route in [json!(["1200:1290:4900", 2]), json!(12), json!([null])] {
        assert!(
            routes
                .invocation(&mcp, reg, &json!({"action": "set", "route": route}))
                .is_err()
        );
    }
    let show_args = json!({"action": "show", "as_of": "2026-03-31", "as_known_at": "17"});
    let show = routes.invocation(&mcp, reg, &show_args).unwrap();
    let parsed = fa_cli::args::parse(&show.argv, &reg.value_flags(), &reg.switches()).unwrap();
    assert_eq!(parsed.positional, vec!["fx", "routes", "show"]);
    assert_eq!(parsed.flag("--as-known-at"), Some("17"));
    assert_eq!(
        fa_cli::cli::bound_command_admissible(reg, "fx", &parsed, &authority)
            .unwrap()
            .iter()
            .map(|op| op.name())
            .collect::<Vec<_>>(),
        vec!["read"]
    );
}

#[test]
fn fx_revaluation_previews_are_typed_and_do_not_supply_host_paths_or_commit_confirmation() {
    let (mcp, reg) = embedded();
    let revalue = mcp.tool_for("fx", Some("revalue")).unwrap();
    assert_eq!(revalue.wire_name(), "fa_fx_revalue");
    let schema = revalue.input_schema(&mcp, reg);
    for property in ["review_only", "dry_run"] {
        assert_eq!(schema["properties"][property]["type"], json!("boolean"));
    }
    assert_eq!(schema["properties"]["review"]["type"], json!("string"));
    assert_eq!(schema["properties"]["draft"]["type"], json!("string"));
    let authority = fa_cli::authority::LaunchAuthority::new(
        std::path::PathBuf::from("/unused-fx-book"),
        None,
        "fx-agent",
        fa_cli::authority::LaunchProfile::Agent,
        &[],
    )
    .unwrap();
    let selectors = json!({
        "period": "FY2026-P03", "account": "1200",
        "rate": format!("D:{}", "ab".repeat(32)), "key": "review-fx",
    });
    let draft = json!({
        "review": "ab".repeat(80), "digest": "cd".repeat(32), "draft": "reviewed-fx"
    });
    let retained = revalue.invocation(&mcp, reg, &draft).unwrap();
    let parsed = fa_cli::args::parse(&retained.argv, &reg.value_flags(), &reg.switches()).unwrap();
    assert_eq!(parsed.flag("--draft"), Some("reviewed-fx"));
    assert!(!parsed.switch("--yes"));
    assert_eq!(
        fa_cli::cli::bound_command_admissible(reg, "fx", &parsed, &authority)
            .unwrap()
            .iter()
            .map(|op| op.name())
            .collect::<Vec<_>>(),
        ["read", "post"],
    );
    let translated = mcp
        .command_to_call(
            reg,
            &format!(
                "fa fx revalue --review {} --digest {} --draft reviewed-fx --json",
                "ab".repeat(80),
                "cd".repeat(32),
            ),
        )
        .unwrap();
    assert_eq!(translated.tool, "fa_fx_revalue");
    assert_eq!(translated.arguments, draft);
    assert!(mcp.is_call_admissible(reg, &translated, &authority));
    for omitted in ["review", "digest", "draft"] {
        let mut incomplete = draft.clone();
        incomplete.as_object_mut().unwrap().remove(omitted);
        let invocation = revalue.invocation(&mcp, reg, &incomplete).unwrap();
        let parsed =
            fa_cli::args::parse(&invocation.argv, &reg.value_flags(), &reg.switches()).unwrap();
        let refusal = fa_cli::cli::bound_command_admissible(reg, "fx", &parsed, &authority)
            .expect_err("an incomplete draft request cannot authorize native publication");
        assert!(refusal.contains("FA-REF-007"), "{refusal}");
    }
    let mut bad_draft = draft.clone();
    bad_draft["draft"] = json!(true);
    assert!(revalue.invocation(&mcp, reg, &bad_draft).is_err());
    for grants in [&["read"][..], &["post"][..]] {
        let missing = fa_cli::authority::LaunchAuthority::new(
            std::path::PathBuf::from("/unused-fx-book"),
            None,
            "fx-agent",
            fa_cli::authority::LaunchProfile::Agent,
            grants,
        )
        .unwrap();
        assert!(!mcp.is_call_admissible(reg, &translated, &missing));
    }
    for preview in ["review_only", "dry_run"] {
        let mut arguments = selectors.clone();
        arguments[preview] = json!(true);
        let invocation = revalue.invocation(&mcp, reg, &arguments).unwrap();
        assert!(invocation.stdin.is_none());
        let parsed =
            fa_cli::args::parse(&invocation.argv, &reg.value_flags(), &reg.switches()).unwrap();
        assert_eq!(parsed.positional, vec!["fx", "revalue"]);
        assert_eq!(parsed.flag("--period"), Some("FY2026-P03"));
        assert!(parsed.switch(&format!("--{}", preview.replace('_', "-"))));
        assert!(!parsed.switch("--yes"));
        assert_eq!(
            fa_cli::cli::bound_command_admissible(reg, "fx", &parsed, &authority)
                .unwrap()
                .iter()
                .map(|op| op.name())
                .collect::<Vec<_>>(),
            vec!["read", "post"]
        );
        arguments[preview] = json!("true");
        assert!(revalue.invocation(&mcp, reg, &arguments).is_err());
    }

    let invocation = revalue.invocation(&mcp, reg, &selectors).unwrap();
    let parsed =
        fa_cli::args::parse(&invocation.argv, &reg.value_flags(), &reg.switches()).unwrap();
    let denied = fa_cli::cli::bound_command_admissible(reg, "fx", &parsed, &authority)
        .expect_err("selecting a rate does not independently confirm a commit");
    assert!(denied.contains("FA-REF-007"), "{denied}");
    for property in ["review_out", "plan_out"] {
        assert!(schema["properties"].get(property).is_none());
        for value in [json!("/outside-launch-root/fx-review"), JsonValue::Null] {
            let mut arguments = selectors.clone();
            arguments["review_only"] = json!(true);
            arguments[property] = value;
            let refused = revalue.invocation(&mcp, reg, &arguments).unwrap_err();
            assert!(
                refused.message.contains("host filesystem argument"),
                "{refused:?}"
            );
            assert!(refused.message.contains(property), "{refused:?}");
        }
    }
    for forbidden in ["yes", "post", "grant", "principal"] {
        assert!(schema["properties"].get(forbidden).is_none());
        let mut supplied = draft.clone();
        supplied[forbidden] = JsonValue::Null;
        assert!(revalue.invocation(&mcp, reg, &supplied).is_err());
    }
    assert!(
        mcp.command_to_call(
            reg,
            "fa fx revalue --review-out /private/review --review-only"
        )
        .is_none()
    );
    assert!(
        mcp.command_to_call(reg, "fa fx revalue --dry-run --plan-out /private/plan")
            .is_none()
    );
}

#[test]
fn asset_charge_tools_retain_inline_reviews_in_drafts_under_read_post_authority() {
    let (mcp, reg) = embedded();
    let authority = fa_cli::authority::LaunchAuthority::new(
        std::path::PathBuf::from("/unused-asset-book"),
        None,
        "asset-agent",
        fa_cli::authority::LaunchProfile::Agent,
        &["read", "post"],
    )
    .unwrap();
    for verb in ["depreciate", "amortize"] {
        let tool = mcp.tool_for(verb, None).expect("existing asset tool");
        assert_eq!(tool.wire_name(), format!("fa_schedule_{verb}"));
        let schema = tool.input_schema(&mcp, reg);
        for property in ["review", "digest", "draft"] {
            assert_eq!(schema["properties"][property]["type"], json!("string"));
        }
        let arguments = json!({
            "review": "ab".repeat(80),
            "digest": "cd".repeat(32),
            "draft": "period-end-assets",
        });
        let invocation = tool.invocation(&mcp, reg, &arguments).unwrap();
        assert!(invocation.stdin.is_none());
        let parsed =
            fa_cli::args::parse(&invocation.argv, &reg.value_flags(), &reg.switches()).unwrap();
        assert_eq!(parsed.positional, vec![verb]);
        assert_eq!(parsed.flag("--draft"), Some("period-end-assets"));
        assert!(!parsed.switch("--yes"));
        assert_eq!(
            fa_cli::cli::bound_command_admissible(reg, verb, &parsed, &authority)
                .unwrap()
                .iter()
                .map(|op| op.name())
                .collect::<Vec<_>>(),
            ["read", "post"],
        );
        let translated = mcp
            .command_to_call(
                reg,
                &format!(
                    "fa {verb} --review {} --digest {} --draft period-end-assets --json",
                    "ab".repeat(80),
                    "cd".repeat(32),
                ),
            )
            .expect("the exact retained review route is discoverable");
        assert_eq!(translated.tool, tool.wire_name());
        assert_eq!(translated.arguments, arguments);
        for forbidden in ["yes", "grant", "principal", "review_out", "plan_out"] {
            assert!(schema["properties"].get(forbidden).is_none());
            let mut supplied = arguments.clone();
            supplied[forbidden] = JsonValue::Null;
            assert!(tool.invocation(&mcp, reg, &supplied).is_err());
        }
        let mut wrong_type = arguments.clone();
        wrong_type["draft"] = json!(true);
        assert!(tool.invocation(&mcp, reg, &wrong_type).is_err());
        for grants in [&["read"][..], &["post"][..]] {
            let missing = fa_cli::authority::LaunchAuthority::new(
                std::path::PathBuf::from("/unused-asset-book"),
                None,
                "asset-agent",
                fa_cli::authority::LaunchProfile::Agent,
                grants,
            )
            .unwrap();
            assert!(fa_cli::cli::bound_command_admissible(reg, verb, &parsed, &missing).is_err());
        }
    }
}

#[test]
fn fiscal_population_selectors_preserve_the_explicit_pin_and_replay_guard() {
    let (mcp, reg) = embedded();
    let digest = "4c".repeat(32);
    for (command, tool, flag) in [
        ("jet", "fa_forensics_jet", "--known-at"),
        (
            "benford --scope expenses",
            "fa_forensics_benford",
            "--known-at",
        ),
        (
            "sample mus --seed 20260115 --population ar-open --interval \"50000.00 USD\"",
            "fa_audit_sample",
            "--as-known-at",
        ),
    ] {
        let call = mcp.command_to_call(reg, &format!(
            "fa {command} --period FY2025 {flag} 19 --engagement firm-1 --expect-chain {digest} --expect-population {digest} --json"
        )).unwrap();
        assert_eq!(call.tool, tool);
        // MCP accepts a scalar too, but the registry encodes repeatable
        // CLI flags as arrays even when there is exactly one occurrence.
        assert_eq!(call.arguments["period"], json!(["FY2025"]));
        assert_eq!(call.arguments["engagement"], "firm-1");
        assert_eq!(call.arguments["expect_population"], digest);
        let verb = command.split_whitespace().next().unwrap();
        let selected = mcp
            .tool_for(verb, (verb == "sample").then_some("mus"))
            .unwrap();
        let invocation = selected.invocation(&mcp, reg, &call.arguments).unwrap();
        let parsed =
            fa_cli::args::parse(&invocation.argv, &reg.value_flags(), &reg.switches()).unwrap();
        assert_eq!(parsed.flag(flag), Some("19"));
        assert_eq!(parsed.flag("--expect-chain"), Some(digest.as_str()));
        assert_eq!(parsed.flag("--expect-population"), Some(digest.as_str()));
        assert_eq!(parsed.flag("--period"), Some("FY2025"));
        assert_eq!(parsed.flag_all("--period"), ["FY2025"]);
    }
}

#[test]
fn bank_match_draft_round_trips_without_changing_the_launch_grants() {
    let (mcp, reg) = embedded();
    let tool = mcp.tool_for("bank", Some("match")).unwrap();
    let manifest = "ab".repeat(32);
    let args =
        json!({"import": manifest, "draft":"march", "instrument":"BANK", "as_known_at":"17"});
    let invocation = tool.invocation(&mcp, reg, &args).unwrap();
    assert!(invocation.stdin.is_none());
    let parsed =
        fa_cli::args::parse(&invocation.argv, &reg.value_flags(), &reg.switches()).unwrap();
    assert_eq!(parsed.positional, vec!["bank", "match"]);
    assert_eq!(parsed.flag("--draft"), Some("march"));
    assert_eq!(parsed.flag("--instrument"), Some("BANK"));
    assert_eq!(parsed.flag("--import"), Some(manifest.as_str()));
    assert_eq!(parsed.flag("--as-known-at"), Some("17"));
    assert_eq!(
        fa_cli::cli::bound_command_ops("bank", &parsed)
            .map(|ops| ops.iter().map(|op| op.name()).collect::<Vec<_>>()),
        Some(vec!["read", "reconcile"]),
    );
    let translated = mcp
        .command_to_call(
            reg,
            &format!("fa bank match --import {manifest} --draft march --instrument BANK --as-known-at 17 --json"),
        )
        .unwrap();
    assert_eq!(translated.tool, "fa_bank_match");
    assert_eq!(translated.arguments, args);
    for bad in [
        json!({"import": manifest, "draft": true}),
        json!({"import": manifest, "draft":"march", "grant":"privileged"}),
    ] {
        assert!(tool.invocation(&mcp, reg, &bad).is_err());
    }
}

#[test]
fn a_session_proposes_a_bank_match_only_in_a_draft() {
    let (mcp, reg) = embedded();
    let tool = mcp.tool_for("bank", Some("propose")).unwrap();
    assert_eq!(tool.wire_name(), "fa_draft_propose_bank_match");
    assert!(!tool.is_dangerous(reg));
    let manifest = "ab".repeat(32);
    let legs = [
        format!("{}:0", "1".repeat(32)),
        format!("{}:1=2.50 USD", "2".repeat(32)),
    ];
    let args = json!({
        "draft": "march", "import": manifest, "line": ["3"], "entry": legs,
        "reason": "the processor paid the day's card sales less its fee",
    });
    let invocation = tool.invocation(&mcp, reg, &args).unwrap();
    assert!(invocation.stdin.is_none());
    let parsed =
        fa_cli::args::parse(&invocation.argv, &reg.value_flags(), &reg.switches()).unwrap();
    assert_eq!(parsed.positional, vec!["bank", "propose"]);
    assert_eq!(parsed.flag("--draft"), Some("march"));
    assert_eq!(parsed.flag_all("--line"), ["3"]);
    assert_eq!(parsed.flag_all("--entry"), legs);
    assert_eq!(
        fa_cli::cli::bound_command_ops("bank", &parsed)
            .map(|ops| ops.iter().map(|op| op.name()).collect::<Vec<_>>()),
        Some(vec!["read", "post", "reconcile"]),
    );
    // The command that a draft review prints is this call.
    let printed = format!(
        "fa bank propose --import {manifest} --line 3 --entry {} --entry \"{}\" --reason \"the \
         processor paid the day's card sales less its fee\" --draft march --json",
        legs[0], legs[1],
    );
    let translated = mcp.command_to_call(reg, &printed).unwrap();
    assert_eq!(translated.tool, "fa_draft_propose_bank_match");
    assert_eq!(translated.arguments, args);
    // Without a draft it would be a write to trunk, which a session cannot
    // do; nor can it add the authority that write needs.
    let mut on_trunk = args.clone();
    on_trunk.as_object_mut().unwrap().remove("draft");
    let mut granted = args;
    granted["grant"] = json!("privileged");
    for bad in [on_trunk, granted] {
        assert!(tool.invocation(&mcp, reg, &bad).is_err());
    }
}

#[test]
fn bank_history_preserves_existing_tools_and_keeps_unmatch_host_only() {
    let (mcp, reg) = embedded();
    assert!(mcp.cluster("fa.bank").unwrap().on_demand);
    let history = mcp.tool_for("bank", Some("history")).unwrap();
    assert_eq!(history.wire_name(), "fa_bank_history");
    assert!(!history.is_dangerous(reg));
    let manifest = "ab".repeat(32);
    let arguments = json!({
        "account": "1000", "import": manifest, "as_known_at": "17",
    });
    let invocation = history.invocation(&mcp, reg, &arguments).unwrap();
    assert!(invocation.stdin.is_none());
    let parsed =
        fa_cli::args::parse(&invocation.argv, &reg.value_flags(), &reg.switches()).unwrap();
    assert_eq!(parsed.positional, vec!["bank", "history"]);
    assert_eq!(parsed.flag("--account"), Some("1000"));
    assert_eq!(parsed.flag("--import"), Some(manifest.as_str()));
    assert_eq!(parsed.flag("--as-known-at"), Some("17"));
    assert_eq!(
        fa_cli::cli::bound_command_ops("bank", &parsed)
            .map(|ops| ops.iter().map(|op| op.name()).collect::<Vec<_>>()),
        Some(vec!["read", "reconcile"]),
    );
    let translated = mcp
        .command_to_call(
            reg,
            &format!("fa bank history --account 1000 --import {manifest} --as-known-at 17 --json"),
        )
        .unwrap();
    assert_eq!(translated.tool, "fa_bank_history");
    assert_eq!(translated.arguments, arguments);

    let schema = history.input_schema(&mcp, reg);
    for property in ["account", "import", "as_known_at"] {
        assert_eq!(schema["properties"][property]["type"], json!("string"));
    }
    for property in ["file", "text", "yes", "grant", "principal", "profile"] {
        assert!(schema["properties"].get(property).is_none(), "{property}");
    }
    for forbidden in [
        json!({"grant": ["privileged"]}),
        json!({"yes": true}),
        json!({"text": "governed source bytes"}),
        json!({"file": "/outside-launch-root/bank.csv"}),
    ] {
        assert!(history.invocation(&mcp, reg, &forbidden).is_err());
    }

    for (subcommand, wire) in [("confirm", "fa_bank_confirm"), ("status", "fa_bank_status")] {
        let tool = mcp.tool_for("bank", Some(subcommand)).unwrap();
        assert_eq!(tool.wire_name(), wire);
        assert!(!tool.is_dangerous(reg));
        assert!(!mcp.excluded.iter().any(|excluded| {
            excluded.verb == "bank" && excluded.subcommand.as_deref() == Some(subcommand)
        }));
    }
    assert!(mcp.tool_for("bank", Some("unmatch")).is_none());
    assert!(mcp.excluded.iter().any(|excluded| {
        excluded.verb == "bank"
            && excluded.subcommand.as_deref() == Some("unmatch")
            && excluded.reason.contains("host-only")
    }));
    assert!(reg.dangerous.iter().any(|dangerous| {
        dangerous.verb == "bank" && dangerous.subcommand.as_deref() == Some("unmatch")
    }));
}

/// Advertised setup tools that no `[[bound]]` rule names yet. They are
/// refused on every launch, Human included; whether each gets a rule or a
/// registered exclusion is fa-mg2j's open acceptance ("each advertised tool
/// is usable under at least one launch profile or is a registered
/// exclusion"). This list only shrinks.
const UNNAMED_BY_A_BOUND_RULE: &[(&str, &str)] = &[
    ("book", "create"),
    ("chart", "import"),
    ("period", "create"),
];

/// A tool no `[[bound]]` rule names is refused on every launch-bound session
/// ("not admitted by the launch-bound MCP command surface"): it is dead.
/// `sample` (fa-kaf7) shipped that way, after the seven dead tools of the
/// 2026-10-14 audit. Every advertised tool's verb and subcommand is named by
/// at least one rule; the rule's flag conditions may still narrow it.
#[test]
fn every_advertised_tool_is_named_by_a_bound_rule() {
    let (mcp, reg) = embedded();
    let mut unnamed = Vec::new();
    for tool in &mcp.tools {
        let subcommands: Vec<Option<&str>> = if tool.subcommands.is_empty() {
            vec![None]
        } else {
            tool.subcommands.iter().map(|s| Some(s.as_str())).collect()
        };
        for sub in subcommands {
            let named = reg.bound.iter().any(|rule| {
                rule.verbs.contains(&tool.verb)
                    && (rule.subcommands.is_empty()
                        || sub.is_some_and(|s| rule.subcommands.iter().any(|r| r == s)))
            });
            if !named {
                unnamed.push((tool.verb.clone(), sub.unwrap_or_default().to_string()));
            }
        }
    }
    let known: Vec<(String, String)> = UNNAMED_BY_A_BOUND_RULE
        .iter()
        .map(|(verb, sub)| ((*verb).to_string(), (*sub).to_string()))
        .collect();
    assert_eq!(
        unnamed, known,
        "advertised tools no [[bound]] rule names: give each a rule, or register an [[mcp.excluded]] row"
    );
}

#[test]
fn close_fx_rate_bindings_lower_typed_scopes_under_read_and_post() {
    let (mcp, reg) = embedded();
    let tool = mcp.tool_for("close", Some("fx-rates")).unwrap();
    let left = format!("{:032x}/{:032x}=D:{}", 1, 2, "ab".repeat(32));
    let right = format!("{:032x}/{:032x}=D:{}", 1, 3, "cd".repeat(32));
    let invocation = tool
        .invocation(
            &mcp,
            reg,
            &json!({
                "period": "FY2026-P03",
                "as_known_at": "17",
                "rate_binding": [&left, &right],
            }),
        )
        .unwrap();
    assert_eq!(tool.wire_name(), "fa_draft_close_fx_rates");
    assert!(invocation.stdin.is_none());
    let parsed =
        fa_cli::args::parse(&invocation.argv, &reg.value_flags(), &reg.switches()).unwrap();
    assert_eq!(parsed.positional, ["close", "fx-rates"]);
    assert_eq!(parsed.flag("--as-known-at"), Some("17"));
    assert_eq!(
        parsed.flag_all("--rate-binding"),
        [left.as_str(), right.as_str()]
    );
    assert_eq!(
        fa_cli::cli::bound_command_ops("close", &parsed)
            .unwrap()
            .iter()
            .map(|op| op.name())
            .collect::<Vec<_>>(),
        ["read", "post"]
    );

    let stage = mcp.tool_for("close", Some("stage-fx")).unwrap();
    assert_eq!(stage.wire_name(), "fa_draft_stage_fx");
    let invocation = stage
        .invocation(
            &mcp,
            reg,
            &json!({
                "period": "FY2026-P03",
                "as_known_at": "17",
                "draft": "march-fx",
                "key": "march-stage",
                "rate_binding": [&left, &right],
                "allocate_open_items": true,
            }),
        )
        .unwrap();
    let args = fa_cli::args::parse(&invocation.argv, &reg.value_flags(), &reg.switches()).unwrap();
    assert_eq!(args.positional, ["close", "stage-fx"]);
    assert_eq!(args.flag("--draft"), Some("march-fx"));
    assert_eq!(args.flag("--key"), Some("march-stage"));
    assert_eq!(args.flag("--as-known-at"), Some("17"));
    assert_eq!(
        args.flag_all("--rate-binding"),
        [left.as_str(), right.as_str()]
    );
    assert!(args.switch("--allocate-open-items"));
    assert!(!args.switch("--yes"));
    assert!(invocation.stdin.is_none());
    assert_eq!(
        fa_cli::cli::bound_command_ops("close", &args)
            .unwrap()
            .iter()
            .map(|op| op.name())
            .collect::<Vec<_>>(),
        ["read", "post"]
    );
}

#[test]
fn recurring_list_lowers_the_recorded_selector_with_read_authority() {
    let (mcp, reg) = embedded();
    let tool = mcp.tool_for("schedule", Some("recurring")).unwrap();
    let arguments = json!({"action": "list", "as_known_at": "17"});
    let invocation = tool.invocation(&mcp, reg, &arguments).unwrap();
    assert_eq!(
        invocation.argv,
        [
            "schedule",
            "recurring",
            "list",
            "--as-known-at",
            "17",
            "--json"
        ]
    );
    assert!(invocation.stdin.is_none());
    let parsed =
        fa_cli::args::parse(&invocation.argv, &reg.value_flags(), &reg.switches()).unwrap();
    assert_eq!(
        fa_cli::cli::bound_command_ops("schedule", &parsed)
            .unwrap()
            .iter()
            .map(|op| op.name())
            .collect::<Vec<_>>(),
        ["read"]
    );
}

#[test]
fn functional_statement_mcp_preserves_basis_comparatives_and_certificate_authority() {
    let (mcp, reg) = embedded();
    let tool = mcp.tool_for("statement", None).unwrap();
    assert_eq!(tool.wire_name(), "fa_read_statement");
    let schema = tool.input_schema(&mcp, reg);
    assert_eq!(schema["properties"]["functional"]["type"], json!("boolean"));
    assert!(schema["properties"].get("certificate_out").is_none());
    let args = json!({
        "name": "balance-sheet", "functional": true, "for": "FY2026-P02",
        "compare": "FY2026-P01", "as_known_at": "17", "certify": true,
    });
    let invocation = tool.invocation(&mcp, reg, &args).unwrap();
    let parsed =
        fa_cli::args::parse(&invocation.argv, &reg.value_flags(), &reg.switches()).unwrap();
    assert!(parsed.switch("--functional"));
    assert!(parsed.switch("--certify"));
    assert_eq!(parsed.flag("--compare"), Some("FY2026-P01"));
    assert_eq!(parsed.flag("--as-known-at"), Some("17"));
    let required = fa_cli::cli::bound_command_ops("statement", &parsed).unwrap();
    assert_eq!(
        required.iter().map(|op| op.name()).collect::<Vec<_>>(),
        ["read", "produce"]
    );
    let translated = mcp.command_to_call(reg,
        "fa statement balance-sheet --functional --for FY2026-P02 --compare FY2026-P01 --as-known-at 17 --certify --json").unwrap();
    assert_eq!(translated.tool, tool.wire_name());
    assert_eq!(translated.arguments, args);
    let plain = tool
        .invocation(
            &mcp,
            reg,
            &json!({"name": "income-statement", "for": "FY2026-P02", "functional": true}),
        )
        .unwrap();
    let parsed = fa_cli::args::parse(&plain.argv, &reg.value_flags(), &reg.switches()).unwrap();
    assert_eq!(
        fa_cli::cli::bound_command_ops("statement", &parsed)
            .unwrap()
            .iter()
            .map(|op| op.name())
            .collect::<Vec<_>>(),
        ["read"]
    );
}

#[test]
fn company_statement_mcp_transports_inline_reviews_and_preserves_operation_authority() {
    let (mcp, reg) = embedded();
    let tool = mcp.tool_for("statement", None).unwrap();
    assert_eq!(tool.wire_name(), "fa_read_statement");
    let schema = tool.input_schema(&mcp, reg);
    assert_eq!(schema["properties"]["source"]["type"], json!("string"));
    for (args, operation) in [
        (
            json!({"name":"define", "source":"definition source", "from":"2026-01-01", "key":"layout-v1"}),
            "rule_change",
        ),
        (
            json!({"name":"activate", "source":"0123", "approval":["a","b"]}),
            "rule_change",
        ),
        (
            json!({"name":"lint", "source":"definition source", "as_known_at":"17"}),
            "read",
        ),
    ] {
        let invocation = tool.invocation(&mcp, reg, &args).unwrap();
        assert_eq!(
            invocation.stdin.as_deref(),
            Some(args["source"].as_str().unwrap().as_bytes())
        );
        let parsed =
            fa_cli::args::parse(&invocation.argv, &reg.value_flags(), &reg.switches()).unwrap();
        assert_eq!(parsed.flag("--file"), Some("-"));
        assert_eq!(
            fa_cli::cli::bound_command_ops("statement", &parsed)
                .unwrap()
                .iter()
                .map(|op| op.name())
                .collect::<Vec<_>>(),
            vec![operation]
        );
    }
    let args = json!({"name":"custom", "definition":"company-income", "for":"FY2026-P03",
        "compare":"FY2026-P02", "as_known_at":"17", "certify":true,
        "scale_digits":"3", "rounding":"HalfEven", "residual_line":"rounding", "residual_label":"Presentation rounding"});
    let invocation = tool.invocation(&mcp, reg, &args).unwrap();
    assert!(invocation.stdin.is_none());
    let parsed =
        fa_cli::args::parse(&invocation.argv, &reg.value_flags(), &reg.switches()).unwrap();
    assert_eq!(parsed.flag("--definition"), Some("company-income"));
    assert_eq!(parsed.flag("--scale-digits"), Some("3"));
    assert!(!parsed.switch("--functional"));
    assert_eq!(
        fa_cli::cli::bound_command_ops("statement", &parsed)
            .unwrap()
            .iter()
            .map(|op| op.name())
            .collect::<Vec<_>>(),
        ["read", "produce"]
    );
    let mut functional = args.clone();
    functional["functional"] = json!(true);
    let invocation = tool.invocation(&mcp, reg, &functional).unwrap();
    let parsed =
        fa_cli::args::parse(&invocation.argv, &reg.value_flags(), &reg.switches()).unwrap();
    assert!(parsed.switch("--functional"));
    assert_eq!(parsed.flag("--compare"), Some("FY2026-P02"));
    assert_eq!(parsed.flag("--scale-digits"), Some("3"));
    assert_eq!(
        fa_cli::cli::bound_command_ops("statement", &parsed)
            .unwrap()
            .iter()
            .map(|op| op.name())
            .collect::<Vec<_>>(),
        ["read", "produce"]
    );
    functional["certify"] = json!(false);
    let plain = tool.invocation(&mcp, reg, &functional).unwrap();
    let parsed = fa_cli::args::parse(&plain.argv, &reg.value_flags(), &reg.switches()).unwrap();
    assert_eq!(
        fa_cli::cli::bound_command_ops("statement", &parsed)
            .unwrap()
            .iter()
            .map(|op| op.name())
            .collect::<Vec<_>>(),
        ["read"]
    );
    // The same tool names saved custom reporting views and source-based
    // comparisons without accepting paths or requiring a new tool family.
    for (arguments, value, switch) in [
        (
            json!({"name":"custom", "definition":"company-income", "for":"FY2026-P03", "as_reported_in":"C:saved"}),
            Some(("--as-reported-in", "C:saved")),
            None,
        ),
        (
            json!({"name":"custom", "definition":"company-income", "for":"FY2026-P03", "as_originally_reported":true}),
            None,
            Some("--as-originally-reported"),
        ),
        (
            json!({"name":"diff", "before_certificate":"C:before", "after_certificate":"C:after", "functional":true}),
            Some(("--before-certificate", "C:before")),
            Some("--functional"),
        ),
    ] {
        let invocation = tool.invocation(&mcp, reg, &arguments).unwrap();
        let parsed =
            fa_cli::args::parse(&invocation.argv, &reg.value_flags(), &reg.switches()).unwrap();
        if let Some((flag, expected)) = value {
            assert_eq!(parsed.flag(flag), Some(expected));
        }
        if let Some(switch) = switch {
            assert!(parsed.switch(switch));
        }
    }
    for argument in ["as", "grant", "yes", "book", "plan_out", "certificate_out"] {
        let mut rejected = args.clone();
        rejected[argument] = json!("forbidden");
        assert!(tool.invocation(&mcp, reg, &rejected).is_err(), "{argument}");
    }
}

#[test]
fn company_statement_traces_preserve_saved_questions_and_direct_historical_bounds() {
    let (mcp, reg) = embedded();
    let tool = mcp.tool_for("statement", None).unwrap();
    assert_eq!(
        tool.input_schema(&mcp, reg)["properties"]["definition"]["type"],
        json!(["string", "array"])
    );
    for (arguments, command) in [
        (
            json!({"name":"trace", "from_diff":"C:comparison", "certify":true, "max_publications":"32"}),
            "fa statement trace --from-diff C:comparison --certify --max-publications 32 --json",
        ),
        (
            json!({"name":"trace", "definition":"company-income", "for":"FY2026-P03", "compare":"FY2026-P02", "before":"17", "after":"24", "functional":true, "certify":true, "scale_digits":"3", "rounding":"HalfEven", "residual_line":"rounding", "residual_label":"Residual"}),
            "fa statement trace --definition company-income --for FY2026-P03 --compare FY2026-P02 --before 17 --after 24 --functional --certify --scale-digits 3 --rounding HalfEven --residual-line rounding --residual-label Residual --json",
        ),
    ] {
        let invocation = tool.invocation(&mcp, reg, &arguments).unwrap();
        assert!(invocation.stdin.is_none());
        let parsed =
            fa_cli::args::parse(&invocation.argv, &reg.value_flags(), &reg.switches()).unwrap();
        assert_eq!(parsed.positional, ["statement", "trace"]);
        assert_eq!(
            fa_cli::cli::bound_command_ops("statement", &parsed)
                .unwrap()
                .iter()
                .map(|op| op.name())
                .collect::<Vec<_>>(),
            ["read", "produce"]
        );
        let translated = mcp.command_to_call(reg, command).unwrap();
        assert_eq!(translated.tool, "fa_read_statement");
        // Repeatable flags accept scalar input but command translation
        // retains their canonical array representation, even for one value.
        let mut canonical = arguments.clone();
        if arguments.get("definition").is_some() {
            canonical["definition"] = json!(["company-income"]);
        }
        assert_eq!(translated.arguments, canonical);
        assert_eq!(
            tool.invocation(&mcp, reg, &translated.arguments)
                .unwrap()
                .argv,
            invocation.argv,
            "scalar and canonical array forms must run the identical CLI command"
        );
        if arguments.get("from_diff").is_some() {
            for flag in ["--before", "--after", "--for", "--compare", "--definition"] {
                assert!(parsed.flag(flag).is_none(), "saved selection stays omitted");
            }
        } else {
            assert_eq!(parsed.flag("--before"), Some("17"));
            assert_eq!(parsed.flag("--after"), Some("24"));
            assert_eq!(parsed.flag("--scale-digits"), Some("3"));
            assert!(parsed.switch("--functional"));
        }
        for path in ["certificate_out", "plan_out", "out"] {
            let mut rejected = arguments.clone();
            rejected[path] = json!("host-file");
            assert!(tool.invocation(&mcp, reg, &rejected).is_err(), "{path}");
        }
    }
    let read = tool
        .invocation(
            &mcp,
            reg,
            &json!({"name":"trace", "definition":"company-income", "for":"FY2026-P03", "before":"17", "after":"24"}),
        )
        .unwrap();
    let parsed = fa_cli::args::parse(&read.argv, &reg.value_flags(), &reg.switches()).unwrap();
    assert_eq!(
        fa_cli::cli::bound_command_ops("statement", &parsed)
            .unwrap()
            .iter()
            .map(|op| op.name())
            .collect::<Vec<_>>(),
        ["read"]
    );
}

#[test]
fn equity_comparisons_keep_the_independent_request_and_authority_on_mcp() {
    let (mcp, reg) = embedded();
    let tool = mcp.tool_for("statement", None).unwrap();
    let schema = tool.input_schema(&mcp, reg);
    assert_eq!(schema["properties"]["expect"]["type"], json!("string"));
    for field in ["request_out", "certificate_out", "expect_file", "out"] {
        assert!(schema["properties"].get(field).is_none(), "{field}");
    }
    let expected = r#"{"kind":"equity-roll-forward-diff","units":["USD"],"label":"Annual equity","from":"2026-01-01","through":"2026-12-31","known_at":17,"after_known_at":24,"issuance_accounts":["3100"],"distribution_accounts":["3200"]}"#;
    for certify in [false, true] {
        let mut arguments = json!({
            "name":"diff",
            "before_certificate":"C:original",
            "after_certificate":"C:revised",
            "expect":expected,
        });
        if certify {
            arguments["certify"] = json!(true);
        }
        let invocation = tool.invocation(&mcp, reg, &arguments).unwrap();
        assert!(invocation.stdin.is_none());
        let parsed =
            fa_cli::args::parse(&invocation.argv, &reg.value_flags(), &reg.switches()).unwrap();
        assert_eq!(parsed.positional, ["statement", "diff"]);
        assert_eq!(parsed.flag("--expect"), Some(expected));
        assert_eq!(parsed.flag("--before-certificate"), Some("C:original"));
        assert_eq!(parsed.flag("--after-certificate"), Some("C:revised"));
        let ops = fa_cli::cli::bound_command_ops("statement", &parsed)
            .unwrap()
            .iter()
            .map(|op| op.name())
            .collect::<Vec<_>>();
        assert_eq!(
            ops,
            if certify {
                vec!["read", "produce"]
            } else {
                vec!["read"]
            }
        );
        let command = format!(
            "fa statement diff --before-certificate C:original --after-certificate C:revised --expect '{expected}'{} --json",
            if certify { " --certify" } else { "" },
        );
        let translated = mcp.command_to_call(reg, &command).unwrap();
        assert_eq!(translated.tool, "fa_read_statement");
        assert_eq!(translated.arguments, arguments);
        for forbidden in ["request_out", "certificate_out", "grant", "book"] {
            let mut rejected = arguments.clone();
            rejected[forbidden] = json!("host-selected");
            assert!(
                tool.invocation(&mcp, reg, &rejected).is_err(),
                "{forbidden}"
            );
        }
    }
    let bundle = mcp.tool_by_wire("fa_notary_bundle").unwrap();
    let invocation = bundle
        .invocation(
            &mcp,
            reg,
            &json!({"certificate":"C:comparison", "expect":expected}),
        )
        .unwrap();
    assert_eq!(invocation.stdin, Some(b"C:comparison".to_vec()));
    let parsed =
        fa_cli::args::parse(&invocation.argv, &reg.value_flags(), &reg.switches()).unwrap();
    assert_eq!(parsed.flag("--certificate"), Some("-"));
    assert_eq!(parsed.flag("--expect"), Some(expected));
}

#[test]
fn functional_trial_balance_mcp_preserves_scope_time_and_certificate_authority() {
    let (mcp, reg) = embedded();
    let tool = mcp.tool_for("tb", None).unwrap();
    assert_eq!(tool.wire_name(), "fa_read_trial_balance");
    let schema = tool.input_schema(&mcp, reg);
    for property in ["functional", "activity", "certify"] {
        assert_eq!(schema["properties"][property]["type"], json!("boolean"));
    }
    assert!(schema["properties"].get("certificate_out").is_none());
    for (arguments, command) in [
        (
            json!({"functional": true, "period": ["FY2026-P02"], "as_known_at": "17", "certify": true}),
            "fa tb --functional --period FY2026-P02 --as-known-at 17 --certify --json",
        ),
        (
            json!({"functional": true, "activity": true, "period": ["FY2026-P02"], "certify": true}),
            "fa tb --functional --activity --period FY2026-P02 --certify --json",
        ),
        (
            json!({"functional": true, "as_of": "2026-02-28", "as_known_at": "2026-03-15T12:00:05Z", "certify": true}),
            "fa tb --functional --as-of 2026-02-28 --as-known-at 2026-03-15T12:00:05Z --certify --json",
        ),
    ] {
        let invocation = tool.invocation(&mcp, reg, &arguments).unwrap();
        let parsed =
            fa_cli::args::parse(&invocation.argv, &reg.value_flags(), &reg.switches()).unwrap();
        assert!(parsed.switch("--functional"));
        assert!(parsed.switch("--certify"));
        assert_eq!(
            fa_cli::cli::bound_command_ops("tb", &parsed)
                .unwrap()
                .iter()
                .map(|op| op.name())
                .collect::<Vec<_>>(),
            ["read", "produce"]
        );
        let translated = mcp.command_to_call(reg, command).unwrap();
        assert_eq!(translated.tool, tool.wire_name());
        assert_eq!(translated.arguments, arguments);
        let mut forbidden = arguments;
        forbidden["certificate_out"] = json!("/outside-launch-root/tb.cert");
        assert!(tool.invocation(&mcp, reg, &forbidden).is_err());
    }
    let plain = tool
        .invocation(
            &mcp,
            reg,
            &json!({"functional": true, "period": "FY2026-P02"}),
        )
        .unwrap();
    let parsed = fa_cli::args::parse(&plain.argv, &reg.value_flags(), &reg.switches()).unwrap();
    assert_eq!(
        fa_cli::cli::bound_command_ops("tb", &parsed)
            .unwrap()
            .iter()
            .map(|op| op.name())
            .collect::<Vec<_>>(),
        ["read"]
    );
}

#[test]
fn reconciliation_bundle_keeps_the_request_separate_from_certificate_stdin() {
    let (mcp, reg) = embedded();
    let tool = mcp.tool_by_wire("fa_notary_bundle").unwrap();
    let schema = tool.input_schema(&mcp, reg);
    assert_eq!(schema["properties"]["expect"]["type"], json!("string"));
    for property in [
        "expect_file",
        "out",
        "receipt_out",
        "grant",
        "profile",
        "principal",
    ] {
        assert!(schema["properties"].get(property).is_none(), "{property}");
    }
    let expected = r#"{"kind":"aging-reconciliation","account":"1000","through":"2026-03-31","known_at":42,"buckets":[0,30]}"#;
    let certificate = format!("C:{}", "ab".repeat(32));
    let invocation = tool
        .invocation(
            &mcp,
            reg,
            &json!({"certificate": certificate, "expect": expected}),
        )
        .unwrap();
    assert_eq!(invocation.stdin, Some(certificate.into_bytes()));
    let parsed =
        fa_cli::args::parse(&invocation.argv, &reg.value_flags(), &reg.switches()).unwrap();
    assert_eq!(parsed.positional, vec!["bundle", "produce"]);
    assert_eq!(parsed.flag("--certificate"), Some("-"));
    assert_eq!(parsed.flag("--expect"), Some(expected));
    assert_eq!(
        fa_cli::cli::bound_command_ops("bundle", &parsed)
            .unwrap()
            .iter()
            .map(|op| op.name())
            .collect::<Vec<_>>(),
        ["read", "produce"]
    );
    for arguments in [
        json!({"certificate": "abcd", "expect": {"known_at": 42}}),
        json!({"certificate": "abcd", "expect": ["{}"]}),
        json!({"certificate": "abcd", "expect_file": "/outside-launch-root/request.json"}),
        json!({"certificate": "abcd", "expect": expected, "out": "/outside-launch-root/report.fab"}),
        json!({"certificate": "abcd", "expect": expected, "grant": ["produce"]}),
    ] {
        assert!(
            tool.invocation(&mcp, reg, &arguments).is_err(),
            "{arguments:?}"
        );
    }
}

#[test]
fn commodity_entry_lookup_recognize_and_audit_manifest_wire_cleanly() {
    let (mcp, reg) = embedded();

    // 1. fa.lots.commodity covers `fx commodity rate add` (post + inline JSON) and `fx commodity remeasure` (read).
    let commodity = mcp.tool_for("fx", Some("commodity")).unwrap();
    assert_eq!(commodity.wire_name(), "fa_lots_commodity");
    let quote = json!({
        "account": "1400",
        "acquisition": "01".repeat(16),
        "quantity_ordinal": 0,
        "quantity_unit": "BBL",
        "currency": "USD",
        "rate_num": "7250",
        "rate_den": "100",
        "as_of": "2026-03-31",
        "retrieved_at_ns": 1,
        "source": "exchange-settlement"
    });
    let add_call = commodity
        .invocation(
            &mcp,
            reg,
            &json!({"action": "rate", "subaction": "add", "quote": quote}),
        )
        .unwrap();
    assert!(add_call.stdin.is_some());
    let add_parsed =
        fa_cli::args::parse(&add_call.argv, &reg.value_flags(), &reg.switches()).unwrap();
    assert_eq!(add_parsed.positional, ["fx", "commodity", "rate", "add"]);
    assert_eq!(add_parsed.flag("--from-json"), Some("-"));
    assert_eq!(
        fa_cli::cli::bound_command_ops("fx", &add_parsed)
            .unwrap()
            .iter()
            .map(|op| op.name())
            .collect::<Vec<_>>(),
        ["post"]
    );
    let mark_call = commodity
        .invocation(
            &mcp,
            reg,
            &json!({"action": "remeasure", "rate": format!("D:{}", "ab".repeat(32))}),
        )
        .unwrap();
    assert!(mark_call.stdin.is_none());
    let mark_parsed =
        fa_cli::args::parse(&mark_call.argv, &reg.value_flags(), &reg.switches()).unwrap();
    assert_eq!(mark_parsed.positional, ["fx", "commodity", "remeasure"]);
    assert_eq!(
        fa_cli::cli::bound_command_ops("fx", &mark_parsed)
            .unwrap()
            .iter()
            .map(|op| op.name())
            .collect::<Vec<_>>(),
        ["read"]
    );
    assert!(
        commodity
            .invocation(
                &mcp,
                reg,
                &json!({"action": "rate", "subaction": "add", "from_json_file": "/etc/passwd"}),
            )
            .is_err(),
        "host path argument must be refused on fa_lots_commodity"
    );

    // 2. fa.search.lookup_entry covers `entry lookup` (read, avoiding reserved `principal`).
    let lookup = mcp.tool_for("entry", Some("lookup")).unwrap();
    assert_eq!(lookup.wire_name(), "fa_search_lookup_entry");
    let lookup_call = lookup
        .invocation(
            &mcp,
            reg,
            &json!({"posting_principal": "poster-a", "idempotency_key": "k-1"}),
        )
        .unwrap();
    let lookup_parsed =
        fa_cli::args::parse(&lookup_call.argv, &reg.value_flags(), &reg.switches()).unwrap();
    assert_eq!(
        lookup_parsed.positional,
        ["entry", "lookup", "poster-a", "k-1"]
    );
    assert_eq!(
        fa_cli::cli::bound_command_ops("entry", &lookup_parsed)
            .unwrap()
            .iter()
            .map(|op| op.name())
            .collect::<Vec<_>>(),
        ["read"]
    );
    assert!(
        lookup
            .invocation(
                &mcp,
                reg,
                &json!({"principal": "poster-a", "idempotency_key": "k-1"}),
            )
            .is_err(),
        "reserved launch-authority property `principal` must be refused"
    );

    // 3. fa.schedule.recognize covers `schedule recognize` (read-only forecast).
    let recognize = mcp.tool_for("schedule", Some("recognize")).unwrap();
    assert_eq!(recognize.wire_name(), "fa_schedule_recognize");
    let rec_call = recognize
        .invocation(
            &mcp,
            reg,
            &json!({
                "account": "2400",
                "source": "01".repeat(16),
                "leg": "1",
                "start": "2026-01-01",
                "end": "2026-03-31",
            }),
        )
        .unwrap();
    let rec_parsed =
        fa_cli::args::parse(&rec_call.argv, &reg.value_flags(), &reg.switches()).unwrap();
    assert_eq!(rec_parsed.positional, ["schedule", "recognize"]);
    assert_eq!(
        fa_cli::cli::bound_command_ops("schedule", &rec_parsed)
            .unwrap()
            .iter()
            .map(|op| op.name())
            .collect::<Vec<_>>(),
        ["read"]
    );

    // 4. External-feed manifest tools live in fa.audit (keeping both fa.subledger and fa.audit <= 7 tools).
    assert!(mcp.tools_of("fa.subledger").count() <= 7);
    assert!(mcp.tools_of("fa.audit").count() <= 7);
    assert_eq!(
        mcp.tool_for("subledger", Some("manifest"))
            .unwrap()
            .wire_name(),
        "fa_audit_external_feed_manifest"
    );
    assert_eq!(
        mcp.tool_for("subledger", Some("verify-manifest"))
            .unwrap()
            .wire_name(),
        "fa_audit_verify_external_feed_manifest"
    );
}

#[derive(Debug, PartialEq, Eq)]
struct IndependentPropSchema {
    ty: JsonValue,
    items_ty: Option<JsonValue>,
    enum_values: Option<Vec<String>>,
}

#[derive(Debug, PartialEq, Eq)]
struct IndependentToolSchema {
    properties: BTreeMap<String, IndependentPropSchema>,
    required: BTreeSet<String>,
}

/// Independently parse raw `registries/verbs.toml` (without calling
/// `McpRegistry` or `ToolSpec::input_schema`) and derive the expected JSON
/// Schema contract for every `[[mcp.tool]]` (fa-z5u criterion 7).
fn independent_schemas_from_raw_verbs_toml(
    raw_toml: &str,
) -> Result<BTreeMap<String, IndependentToolSchema>, String> {
    use fa_registry::toml::{self, Table, Value};

    fn req_str<'a>(t: &'a Table, k: &str) -> Result<&'a str, String> {
        t.get(k)
            .and_then(Value::as_str)
            .ok_or_else(|| format!("missing string `{k}`"))
    }
    fn req_strs(t: &Table, k: &str) -> Result<Vec<String>, String> {
        t.get(k)
            .and_then(Value::as_array)
            .ok_or_else(|| format!("missing array `{k}`"))?
            .iter()
            .map(|v| {
                v.as_str()
                    .map(str::to_string)
                    .ok_or_else(|| format!("`{k}` entry is not a string"))
            })
            .collect()
    }
    fn opt_strs(t: &Table, k: &str) -> Result<Option<Vec<String>>, String> {
        if t.contains_key(k) {
            req_strs(t, k).map(Some)
        } else {
            Ok(None)
        }
    }
    fn flag_to_prop(flag: &str) -> String {
        flag.trim_start_matches("--").replace('-', "_")
    }
    fn is_host_path(prop: &str, via_prop: Option<&str>) -> bool {
        matches!(
            prop,
            "file"
                | "intent_file"
                | "plan_file"
                | "plan_out"
                | "review_out"
                | "certificate_out"
                | "output"
        ) || via_prop.is_some_and(|vp| vp == prop)
    }

    let doc = toml::parse(raw_toml).map_err(|e| format!("parse verbs.toml: {e}"))?;
    let mcp_table = doc.tables.get("mcp").ok_or("missing [mcp]")?;
    let hidden: BTreeSet<String> = req_strs(mcp_table, "hidden_flags")?.into_iter().collect();
    let repeats: BTreeSet<String> = req_strs(mcp_table, "repeat_flags")?.into_iter().collect();
    let integers: BTreeSet<String> = req_strs(mcp_table, "integer_flags")?.into_iter().collect();

    let mut verb_flags: BTreeMap<String, Vec<String>> = BTreeMap::new();
    let mut verb_switches: BTreeMap<String, Vec<String>> = BTreeMap::new();
    // The synopsis lines of `<verb> <subcommand>`, without their remarks.
    let mut synopses: BTreeMap<(String, String), String> = BTreeMap::new();
    for v in doc
        .arrays
        .get("verb")
        .map(Vec::as_slice)
        .unwrap_or_default()
    {
        let name = req_str(v, "name")?.to_string();
        for line in opt_strs(v, "usage")?.unwrap_or_default() {
            let synopsis = line
                .split_once("   (")
                .map_or(line.as_str(), |(head, _)| head);
            let mut words = synopsis.split(' ');
            if words.next() != Some(name.as_str()) {
                continue;
            }
            for sub in words.next().unwrap_or_default().split('|') {
                let known = synopses.entry((name.clone(), sub.to_string())).or_default();
                known.push(' ');
                known.push_str(synopsis);
            }
        }
        verb_flags.insert(name.clone(), opt_strs(v, "flags")?.unwrap_or_default());
        verb_switches.insert(name, opt_strs(v, "switches")?.unwrap_or_default());
    }
    // A tool without a flag list offers what its commands' synopses name.
    let offered = |verb: &str, subcommands: &[String], registered: Option<&Vec<String>>| {
        registered
            .into_iter()
            .flatten()
            .filter(|flag| {
                !hidden.contains(*flag)
                    && (subcommands.is_empty()
                        || subcommands.iter().any(|sub| {
                            synopses
                                .get(&(verb.to_string(), sub.clone()))
                                .is_some_and(|text| {
                                    text.split(|c: char| !c.is_ascii_alphanumeric() && c != '-')
                                        .any(|word| word == flag.as_str())
                                })
                        }))
            })
            .cloned()
            .collect::<Vec<String>>()
    };

    let mut out = BTreeMap::new();
    for t in doc
        .arrays
        .get("mcp.tool")
        .map(Vec::as_slice)
        .unwrap_or_default()
    {
        let cluster = req_str(t, "cluster")?;
        let name = req_str(t, "name")?;
        let verb = req_str(t, "verb")?;
        let wire = format!("{}_{}", cluster.replace('.', "_"), name);
        let subcommands = req_strs(t, "subcommands")?;
        let selector = t
            .get("selector")
            .and_then(Value::as_str)
            .map(str::to_string);
        let positionals = req_strs(t, "positionals")?;
        let stdin = match t.get("stdin_property") {
            None => None,
            Some(_) => Some((
                req_str(t, "stdin_property")?.to_string(),
                req_str(t, "stdin_kind")?.to_string(),
                req_str(t, "stdin_via")?.to_string(),
            )),
        };
        let via_prop = stdin.as_ref().map(|(_, _, via)| {
            if via.starts_with("--") {
                format!("{}_file", flag_to_prop(via))
            } else {
                via.clone()
            }
        });
        let flags = opt_strs(t, "flags")?
            .unwrap_or_else(|| offered(verb, &subcommands, verb_flags.get(verb)));
        let switches = opt_strs(t, "switches")?
            .unwrap_or_else(|| offered(verb, &subcommands, verb_switches.get(verb)));
        let raw_required = req_strs(t, "required")?;

        let mut properties = BTreeMap::new();
        let mut required = BTreeSet::new();

        if let Some(sel) = &selector {
            properties.insert(
                sel.clone(),
                IndependentPropSchema {
                    ty: json!("string"),
                    items_ty: None,
                    enum_values: Some(subcommands.clone()),
                },
            );
            if name != "advance_registers" {
                required.insert(sel.clone());
            }
        }
        for raw_pos in &positionals {
            let (pos_name, is_req) = match raw_pos.strip_suffix('?') {
                Some(n) => (n, false),
                None => (raw_pos.as_str(), true),
            };
            if is_host_path(pos_name, via_prop.as_deref()) {
                continue;
            }
            properties.insert(
                pos_name.to_string(),
                IndependentPropSchema {
                    ty: json!("string"),
                    items_ty: None,
                    enum_values: None,
                },
            );
            if is_req {
                required.insert(pos_name.to_string());
            }
        }
        if let Some((stdin_prop, stdin_kind, _)) = &stdin {
            let ty = match stdin_kind.as_str() {
                "object" => json!("object"),
                "string" => json!("string"),
                other => return Err(format!("{wire}: unexpected stdin_kind `{other}`")),
            };
            properties.insert(
                stdin_prop.clone(),
                IndependentPropSchema {
                    ty,
                    items_ty: None,
                    enum_values: None,
                },
            );
        }
        for flag in &flags {
            let prop =
                if verb == "migrate" && selector.as_deref() == Some("action") && flag == "--action"
                {
                    "import_action".to_string()
                } else if stdin.as_ref().is_some_and(|(_, _, via)| via == flag) {
                    format!("{}_file", flag_to_prop(flag))
                } else {
                    flag_to_prop(flag)
                };
            if is_host_path(&prop, via_prop.as_deref()) {
                continue;
            }
            let is_rep = repeats.contains(flag);
            let is_int = integers.contains(flag);
            let (ty, items_ty) = match (is_rep, is_int) {
                (true, true) => (
                    json!(["string", "integer", "array"]),
                    Some(json!(["string", "integer"])),
                ),
                (true, false) => (json!(["string", "array"]), Some(json!("string"))),
                (false, true) => (json!(["string", "integer"]), None),
                (false, false) => (json!("string"), None),
            };
            properties.insert(
                prop,
                IndependentPropSchema {
                    ty,
                    items_ty,
                    enum_values: None,
                },
            );
        }
        for sw in &switches {
            properties.insert(
                flag_to_prop(sw),
                IndependentPropSchema {
                    ty: json!("boolean"),
                    items_ty: None,
                    enum_values: None,
                },
            );
        }
        for req in &raw_required {
            if let Some((stdin_prop, _, via)) = &stdin
                && via == req
            {
                required.insert(stdin_prop.clone());
                continue;
            }
            let prop = if req.starts_with("--") {
                flag_to_prop(req)
            } else {
                req.clone()
            };
            required.insert(prop);
        }

        if out
            .insert(
                wire.clone(),
                IndependentToolSchema {
                    properties,
                    required,
                },
            )
            .is_some()
        {
            return Err(format!("duplicate tool `{wire}` in raw verbs.toml"));
        }
    }
    Ok(out)
}

fn verify_fastmcp_schemas_against_raw_toml(
    actual_tools: &BTreeMap<String, fastmcp_rust::Tool>,
    raw_toml: &str,
) -> Result<(), String> {
    let expected_tools = independent_schemas_from_raw_verbs_toml(raw_toml)?;
    let actual_names: BTreeSet<&String> = actual_tools.keys().collect();
    let expected_names: BTreeSet<&String> = expected_tools.keys().collect();
    if actual_names != expected_names {
        return Err(format!(
            "tool set mismatch: actual {} vs expected {}",
            actual_names.len(),
            expected_names.len()
        ));
    }

    for (wire, expected) in &expected_tools {
        let tool = actual_tools
            .get(wire)
            .ok_or_else(|| format!("missing fastmcp Tool `{wire}`"))?;
        let schema = &tool.input_schema;
        if schema.get("type") != Some(&json!("object")) {
            return Err(format!(
                "{wire}: input_schema.type must be \"object\", got {:?}",
                schema.get("type")
            ));
        }
        if schema.get("additionalProperties").is_some() {
            return Err(format!(
                "{wire}: input_schema must not set additionalProperties"
            ));
        }
        let props = schema
            .get("properties")
            .and_then(JsonValue::as_object)
            .ok_or_else(|| format!("{wire}: input_schema missing properties object"))?;
        let actual_keys: BTreeSet<String> = props.keys().cloned().collect();
        let expected_keys: BTreeSet<String> = expected.properties.keys().cloned().collect();
        if actual_keys != expected_keys {
            let missing: Vec<&String> = expected_keys.difference(&actual_keys).collect();
            let extra: Vec<&String> = actual_keys.difference(&expected_keys).collect();
            return Err(format!(
                "{wire}: property set drift (missing={missing:?}, extra={extra:?})"
            ));
        }
        for (prop_name, exp_prop) in &expected.properties {
            let actual_prop = &props[prop_name];
            if actual_prop.get("type") != Some(&exp_prop.ty) {
                return Err(format!(
                    "{wire}.{prop_name}: type mismatch (fastmcp={:?}, raw_verbs_toml={:?})",
                    actual_prop.get("type"),
                    exp_prop.ty
                ));
            }
            let actual_items_ty = actual_prop
                .get("items")
                .and_then(|i| i.get("type"))
                .cloned();
            if actual_items_ty != exp_prop.items_ty {
                return Err(format!(
                    "{wire}.{prop_name}: items.type mismatch (fastmcp={actual_items_ty:?}, raw_verbs_toml={:?})",
                    exp_prop.items_ty
                ));
            }
            let actual_enum = actual_prop
                .get("enum")
                .and_then(JsonValue::as_array)
                .map(|arr| {
                    arr.iter()
                        .filter_map(JsonValue::as_str)
                        .map(str::to_string)
                        .collect::<Vec<_>>()
                });
            if actual_enum != exp_prop.enum_values {
                return Err(format!(
                    "{wire}.{prop_name}: enum mismatch (fastmcp={actual_enum:?}, raw_verbs_toml={:?})",
                    exp_prop.enum_values
                ));
            }
        }
        let actual_required: BTreeSet<String> = schema
            .get("required")
            .and_then(JsonValue::as_array)
            .ok_or_else(|| format!("{wire}: input_schema missing required array"))?
            .iter()
            .map(|v| {
                v.as_str()
                    .map(str::to_string)
                    .ok_or_else(|| format!("{wire}: non-string required entry {v}"))
            })
            .collect::<Result<_, _>>()?;
        if actual_required != expected.required {
            return Err(format!(
                "{wire}: required set drift (fastmcp={actual_required:?}, raw_verbs_toml={:?})",
                expected.required
            ));
        }
    }
    Ok(())
}

fn live_fastmcp_verb_tools() -> BTreeMap<String, fastmcp_rust::Tool> {
    use fa_mcp::server::{Adapter, ServerConfig, VerbTool};
    use fastmcp_rust::server::ToolHandler;
    use std::path::PathBuf;
    use std::sync::Arc;

    let adapter = Arc::new(
        Adapter::new(ServerConfig {
            book: Some(PathBuf::from("/nonexistent/book")),
            ..ServerConfig::default()
        })
        .expect("adapter"),
    );
    let mut map = BTreeMap::new();
    for spec in &adapter.mcp.tools {
        let def = VerbTool::new(Arc::clone(&adapter), spec.clone()).definition();
        assert!(
            map.insert(def.name.clone(), def).is_none(),
            "duplicate fastmcp Tool wire name"
        );
    }
    map
}

/// fa-z5u criterion (7): generate JSON Schema independently from raw
/// `registries/verbs.toml` and verify exact parity (types, items, enums,
/// required, property sets) against every live `fastmcp_rust::Tool.input_schema`
/// produced by `VerbTool` and `MacroTool`, plus full `build_server` registration.
#[test]
fn fastmcp_tool_input_schemas_match_independent_verbs_toml_generation() {
    use fa_mcp::registry::MacroProperty;
    use fa_mcp::server::{Adapter, MacroTool, ServerConfig, build_server};
    use fastmcp_rust::server::ToolHandler;
    use std::path::PathBuf;
    use std::sync::Arc;

    let actual_tools = live_fastmcp_verb_tools();
    verify_fastmcp_schemas_against_raw_toml(&actual_tools, SOURCE)
        .expect("every live fastmcp Tool.input_schema must match raw verbs.toml");

    // Verify repeat+integer intersection (`--chunk`) on both schema and invocation.
    let (mcp, reg) = embedded();
    let chunk_tool = actual_tools
        .get("fa_notary_export")
        .expect("fa_notary_export tool");
    assert_eq!(
        chunk_tool.input_schema["properties"]["chunk"]["type"],
        json!(["string", "integer", "array"])
    );
    assert_eq!(
        chunk_tool.input_schema["properties"]["chunk"]["items"]["type"],
        json!(["string", "integer"])
    );
    let proof_spec = mcp.tool_for("proof", Some("evidence-disclosure")).unwrap();
    for valid_chunk in [json!(0), json!("0"), json!([0, 1]), json!(["0", "1"])] {
        let call = proof_spec
            .invocation(
                &mcp,
                reg,
                &json!({
                    "kind": "evidence-disclosure",
                    "entry": "11".repeat(16),
                    "document": "22".repeat(32),
                    "chunk": valid_chunk,
                }),
            )
            .expect("repeat+integer --chunk accepts strings, integers, and arrays of either");
        assert!(call.argv.contains(&"--chunk".to_string()));
    }
    for bad_chunk in [json!(0.5), json!([0.5])] {
        assert!(
            proof_spec
                .invocation(
                    &mcp,
                    reg,
                    &json!({
                        "kind": "evidence-disclosure",
                        "entry": "11".repeat(16),
                        "document": "22".repeat(32),
                        "chunk": bad_chunk,
                    }),
                )
                .is_err(),
            "non-integer float must never be accepted for --chunk"
        );
    }

    // Verify every MacroTool's live fastmcp Tool.input_schema matches MacroSpec.
    let adapter = Arc::new(
        Adapter::new(ServerConfig {
            book: Some(PathBuf::from("/nonexistent/book")),
            ..ServerConfig::default()
        })
        .expect("adapter"),
    );
    for spec in MACROS {
        let def = MacroTool::new(Arc::clone(&adapter), spec).definition();
        assert_eq!(def.name, spec.wire_name());
        assert_eq!(def.input_schema["type"], json!("object"));
        assert!(def.input_schema.get("additionalProperties").is_none());
        let props = def.input_schema["properties"]
            .as_object()
            .expect("macro properties");
        assert_eq!(props.len(), spec.properties.len(), "{}", def.name);
        for (prop_name, kind, _) in spec.properties {
            let prop = props.get(*prop_name).expect("macro property");
            match kind {
                MacroProperty::Text => assert_eq!(prop["type"], json!("string")),
                MacroProperty::Boolean => assert_eq!(prop["type"], json!("boolean")),
                MacroProperty::TextList => {
                    assert_eq!(prop["type"], json!("array"));
                    assert_eq!(prop["items"]["type"], json!("string"));
                }
            }
        }
        let req: BTreeSet<&str> = def.input_schema["required"]
            .as_array()
            .expect("macro required")
            .iter()
            .map(|v| v.as_str().expect("string"))
            .collect();
        let exp_req: BTreeSet<&str> = spec.required.iter().copied().collect();
        assert_eq!(req, exp_req, "{}", def.name);
        for forbidden in FORBIDDEN_ARGUMENTS {
            assert!(!props.contains_key(*forbidden), "{}: {forbidden}", def.name);
        }
    }

    // Full server build with all on-demand clusters validates discovery & tool registration.
    let all_on_demand: Vec<String> = mcp
        .clusters
        .iter()
        .filter(|c| c.on_demand)
        .map(|c| c.name.clone())
        .collect();
    let server = build_server(ServerConfig {
        book: Some(PathBuf::from("/nonexistent/book")),
        clusters: all_on_demand,
        ..ServerConfig::default()
    })
    .expect("build_server with full cluster surface");
    assert!(server.server_discovery().is_ok());
}

/// fa-z5u planted negatives: mutating argument types, repeats, enums, switches,
/// or required fields in `verbs.toml` without regenerating `fastmcp::Tool.input_schema`
/// must fail schema parity naming the exact drifted tool and field.
#[test]
fn planted_verbs_toml_schema_drift_fails_fastmcp_input_schema_parity() {
    let actual_tools = live_fastmcp_verb_tools();

    let int_line = SOURCE
        .lines()
        .find(|l| l.starts_with("integer_flags = "))
        .expect("integer_flags line");
    let rep_line = SOURCE
        .lines()
        .find(|l| l.starts_with("repeat_flags = "))
        .expect("repeat_flags line");

    // 1. Type drift: remove `--fiscal-year` from integer_flags.
    let drifted_int = SOURCE.replacen(int_line, &int_line.replace(", \"--fiscal-year\"", ""), 1);
    assert_ne!(drifted_int, SOURCE);
    let err = verify_fastmcp_schemas_against_raw_toml(&actual_tools, &drifted_int)
        .expect_err("integer flag type drift must fail parity");
    assert!(
        err.contains("fiscal_year") && err.contains("type mismatch"),
        "expected fiscal_year type mismatch, got: {err}"
    );

    // 2. Repeat-array drift: remove `--evidence` from repeat_flags.
    let drifted_rep = SOURCE.replacen(rep_line, &rep_line.replace("\"--evidence\", ", ""), 1);
    assert_ne!(drifted_rep, SOURCE);
    let err = verify_fastmcp_schemas_against_raw_toml(&actual_tools, &drifted_rep)
        .expect_err("repeat flag type drift must fail parity");
    assert!(
        err.contains("evidence") && err.contains("type mismatch"),
        "expected evidence type mismatch, got: {err}"
    );

    // 3. Repeat+integer intersection drift: add `--period` into integer_flags.
    let drifted_both = SOURCE.replacen(
        int_line,
        &format!("{}, \"--period\"]", &int_line[..int_line.len() - 1]),
        1,
    );
    assert_ne!(drifted_both, SOURCE);
    let err = verify_fastmcp_schemas_against_raw_toml(&actual_tools, &drifted_both)
        .expect_err("repeat+integer union drift must fail parity");
    assert!(
        err.contains("period") && err.contains("type mismatch"),
        "expected period type mismatch, got: {err}"
    );

    // 4. Enum drift: change a tool's subcommands list without regenerating Tool.input_schema.
    let period_subs = "subcommands = [\"open\", \"soft-close\", \"close\", \"lock\", \"reopen\"]";
    assert!(SOURCE.contains(period_subs));
    let drifted_enum = SOURCE.replacen(
        period_subs,
        "subcommands = [\"open\", \"soft-close\", \"close\", \"lock\", \"reopen\", \"freeze\"]",
        1,
    );
    let err = verify_fastmcp_schemas_against_raw_toml(&actual_tools, &drifted_enum)
        .expect_err("selector enum drift must fail parity");
    assert!(
        err.contains("enum mismatch"),
        "expected selector enum mismatch, got: {err}"
    );

    // 5. Required drift: make `--evidence` required on `fa_post_post`.
    let post_req = "name = \"post\"\nverb = \"post\"\nsubcommands = []\npositionals = []";
    let start = SOURCE.find(post_req).expect("post tool block");
    let req_idx = start + SOURCE[start..].find("required = [").expect("post required");
    let req_end = req_idx + SOURCE[req_idx..].find('\n').expect("end of required line");
    let old_req_line = &SOURCE[req_idx..req_end];
    assert_eq!(old_req_line, "required = []");
    let new_req_line = "required = [\"--evidence\"]";
    let mut drifted_req = String::with_capacity(SOURCE.len() + 32);
    drifted_req.push_str(&SOURCE[..req_idx]);
    drifted_req.push_str(new_req_line);
    drifted_req.push_str(&SOURCE[req_end..]);
    let err = verify_fastmcp_schemas_against_raw_toml(&actual_tools, &drifted_req)
        .expect_err("required field drift must fail parity");
    assert!(
        err.contains("fa_post_post") && err.contains("required set drift"),
        "expected fa_post_post required drift, got: {err}"
    );
}

/// fa-z5u planted negative: broadcast/wildcard scopes on write tools are caught
/// before dispatch, while legitimate read calls and prose descriptions pass.
#[test]
fn broadcast_scope_writes_are_refused_before_dispatch() {
    let (mcp, reg) = embedded();
    let post = mcp.tool_for("post", None).expect("fa_post_post");
    let period_transition = mcp
        .tool_for("period", Some("close"))
        .expect("fa_time_period_transition");

    for bad_account in ["*", "all", "everything", "6*", "all accounts"] {
        let args = json!({
            "intent": {
                "idempotency_key": "k-1",
                "effective_date": "2026-03-15",
                "legs": [
                    {"account": bad_account, "side": "Debit", "amount": "10.00 USD"},
                    {"account": "1000", "side": "Credit", "amount": "10.00 USD"}
                ]
            }
        });
        let err = fa_mcp::detect::broadcast_scope(post, &mcp, reg, &args)
            .unwrap_or_else(|| panic!("expected broadcast_scope refusal for `{bad_account}`"));
        assert_eq!(err.detector.as_deref(), Some("broadcast_scope"));
        assert_eq!(err.exit, 2);
        assert!(err.recoverable);
    }

    let bad_period = json!({ "transition": "close", "period": "*" });
    let err = fa_mcp::detect::broadcast_scope(period_transition, &mcp, reg, &bad_period)
        .expect("wildcard period close must be refused");
    assert_eq!(err.detector.as_deref(), Some("broadcast_scope"));
    assert_eq!(err.exit, 2);

    // Control: prose description containing "all" on a valid write is not falsely refused.
    let valid_write = json!({
        "intent": {
            "idempotency_key": "k-2",
            "effective_date": "2026-03-15",
            "description": "all",
            "legs": [
                {"account": "5000", "side": "Debit", "amount": "10.00 USD"},
                {"account": "1000", "side": "Credit", "amount": "10.00 USD"}
            ]
        }
    });
    assert!(
        fa_mcp::detect::broadcast_scope(post, &mcp, reg, &valid_write).is_none(),
        "prose description should not trigger broadcast_scope"
    );

    // Control: read tool naming "all" is not a write call.
    let open_items = mcp
        .tool_for("open-items", None)
        .expect("fa_read_open_items");
    assert!(
        fa_mcp::detect::broadcast_scope(open_items, &mcp, reg, &json!({"account": "all"}))
            .is_none(),
        "read-only open-items should not trigger broadcast_scope"
    );
}
