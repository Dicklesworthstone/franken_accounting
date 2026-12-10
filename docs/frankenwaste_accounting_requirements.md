# FrankenWaste accounting requirements

FrankenWaste sends reviewed inputs to a pinned `fa --json` Worker. It owns site measurements, engineering estimates, policy choices and physical models. FA owns the journal, accounting validation and close. The 18 rows below retain the priorities and upstream references from [FA issue 19](https://github.com/Dicklesworthstone/franken_accounting/issues/19) and [FrankenWaste plan §49](https://github.com/Dicklesworthstone/franken_waste_management/blob/main/COMPREHENSIVE_PLAN_FOR_FRANKEN_WASTE_MANAGEMENT.md#49-the-franken_accounting-bridge-and-upstream-asks).

Each `WM-nn` abbreviates `UA-FA-WM-nn`. `FD-FA` identifies mining plan §F.2, `UA-FA` the aggregates plan §39.8, and `UA-AGG` aggregates research memo R4. Numbered issues belong to this repository. Shared references identify work to reuse and may cover only part of a request.

## Quantities, estimates and scheduled release

| Ask | Priority | Shared work | Accounting contract and boundary |
|---|---|---|---|
| WM-01 | P1, P0 for scrap | FD-FA-01, UA-FA-1, UA-AGG-1, #10 | Exact short TON, TONNE, YD3 and M3 conversions within each physical dimension. MMBTU and the single-sided RIN and LCFS_CREDIT postings extend the shared vocabulary. Site-specific density requires an observed site-density claim for any mass-to-volume conversion. See [units](../registries/units.toml) and [conversion laws](../registries/conversion_laws.toml). |
| WM-02 | P1 | FD-FA-09, UA-FA-5, UA-AGG-7 | `asset consumption` forecasts releases from journaled cost, salvage and recognized charges. A revised remaining capacity affects future periods. A retained survey and approved estimate revision linked to the schedule, with native posting of the resulting charge, remain acceptance work. |
| WM-03 | P2 | Waste-specific addition | Validate ARO and provision layers against the pack's reviewed inputs. The pack estimates closure and post-closure costs and supplies the layer ledger. A register of permitted layers and their accounting transitions is the requested FA contract. |
| WM-08 | P1 | UA-FA-5, UA-AGG-10 | `schedule recognize` forecasts each period’s share of an unapplied liability credit by actual service days. The selected journal prefix identifies the funding entry, available amount and fiscal calendar. A retained obligation schedule and native posting for each earned period remain open. |
| WM-12 | P1 | FD-FA-06 | Retain a dated commodity quote and use `fx commodity remeasure` to compare a long open lot's rounded market value with its remaining acquisition cost. The current law produces a read-only valuation workpaper. See [commodity laws](../registries/commodity_laws.toml). |

## Registered dimensions, evidence and events

| Ask | Priority | Shared work | Accounting contract and boundary |
|---|---|---|---|
| WM-04 | P1 | FD-FA-03, UA-FA-7, UA-AGG-9 | Site, cell, route, contract and vintage are five registered kinds (IDs 13–17). Their values use the native dimension lifecycle, postings, feeds, reports and independent replay. Creating new kinds per book remains a separate extension. |
| WM-07 | P1 | FD-FA-10, UA-FA-5, UA-AGG-6 | Extend the [reason-code registry](../registries/reason_codes.toml) with applicable scopes for `Sec468ClosingCosts`, `LandfillDepletionBasis`, `AROTiming`, `Credit45Z` and `IFRSProvisionRate`. |
| WM-10 | P1 | FD-FA-08, UA-FA-7, UA-AGG-8 | The [evidence registry](../registries/evidence_policy.toml) includes ScaleTicketRegister, AirspaceSurvey, EngineeringCostEstimate, Permit, FinancialAssurance, FranchiseAgreement, HostCommunityAgreement, ActuarialReport, EmtsRinStatement, LcfsCreditStatement and CommodityIndex. ScaleTicketRegister and Permit are shared with other packs. |
| WM-11 | P2 | Adjacent to FD-FA-09 | Register SuretyBond, LetterOfCredit, TrustFund and Permit as instrument kinds with their roles. A Permit document supplies evidence. An instrument represents the arrangement and its relationships. |
| WM-13 | P2 | FD-FA-04, FD-FA-05 | Extend REA event kinds and allow exact quantity × rate inputs to their accounting rules. FrankenWaste supplies the operational event, quantity and rate evidence. |

## External-feed posting and recovery

| Ask | Priority | Shared work | Accounting contract and boundary |
|---|---|---|---|
| WM-05 | P0 | UA-FA-2, UA-AGG-2 | Registered dimension values flow from external-detail rows into independently reviewed postings. Preserve gross debit and credit by account, unit and complete dimension set, including offsetting amounts. |
| WM-16 | P0 | UA-FA-6, UA-AGG-11 | `entry lookup` uses the original posting principal and application key with current read authority. It recovers visible postings and supported target-derived corrections or hold resolutions. A missing historical outcome claim or an inaccessible entry can still yield an unknown outcome. |
| WM-17 | P1 | FD-FA-15, UA-AGG-15, UA-FA-7, adjacent to #12 | `subledger feed --input` submits ordered, independently reviewed detail documents in one native PostBatch, with a batch retry key and per-member keys. A repeated source or a failed member refuses the batch. Mixed ordinary and external-feed members use `post --intent`. Native batch bounds and each detail document's 128-row, 32-summary-leg and 8,192-byte limits still apply. See [external-feed workflow](external_feed_manifest.md). |

## Consolidation, close and delegated review

| Ask | Priority | Shared work | Accounting contract and boundary |
|---|---|---|---|
| WM-06 | P0 | FD-FA-02, UA-FA-3, UA-AGG-3, #8, #9 | Pinned member books, reciprocal intercompany legs, retained USD/CAD rates and historical cumulative translation adjustment (CTA) feed the consolidation report. Reviewed group adjustments use their own posting path. Journaled eliminations of the matched pairs remain open. #9 covers the non-FX portion. |
| WM-09 | P1 | UA-AGG-12, FD-FA-12, UA-FA-7 | One ordered CloseRun accepts up to 128 tasks, subject to the independent 12 KiB encoded graph limit. The 16-question rehearsal limit is a separate bound. See the [CloseRun schema](../registries/object_schemas/close_run.toml). |
| WM-14 | P0 for Reality | FD-FA-14, UA-FA-4, UA-AGG-4 | A delegated reviewer signs a limited authorization over a reviewable entry and its independently checked digest. The daemon-backed CLI and book APIs recheck the key, capability, role and limit in the final transaction. The deploying organization provisions reviewers and establishes their independence. |

## Worker performance and distribution

| Ask | Priority | Shared work | Accounting contract and boundary |
|---|---|---|---|
| WM-15 | P0 at full scale | FD-FA-16, UA-FA-4, UA-AGG-5 | Show posting cost stays flat as book history grows. Publish the workload, book sizes and empirical service-level objectives (not measured yet; see registries/slo.toml). FrankenWaste's interim cap of 300 publications per book-month is a workload restriction. |
| WM-18 | P0 | #5, aggregates OPEN-PROG-3 | Publish one reachable release commit with binary digests that the Worker can verify before opening a book. An explicit source pin is the interim integration contract. |
