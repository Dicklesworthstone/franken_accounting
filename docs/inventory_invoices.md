# Sales invoices with inventory relief

`fa invoice` can recognize the sale and its cost of goods sold in one native
`PostBatch`. The ordinary invoice debits the customer's receivable and credits
revenue. Each independent inventory source contributes a native lot disposal
that credits its quantity and carrying cost, debits the declared quantity offset,
and debits the declared COGS account. All entries publish together or none do.

## Declare the accounting routes

The inventory account must already have its native lot policy and retained
acquisitions. The party, accounts and units must exist. A stock line explicitly
names every route; `item` and `product` remain descriptive memo words.

```sh
fa invoice --book ./books/myco \
  --party CUSTOMER --number INV-10442 --date 2026-03-15 \
  --receivable 1200 --revenue 4000 \
  --line 'qty=3 unit_price="25.00 USD" inventory=1400 quantity_unit=SHARE quantity_offset=1499 cost_offset=5100 lot_law=FIFO item=WIDGET' \
  --line 'amount="15.00 USD" description=delivery' \
  --evidence D:<retained-document-oid> --dry-run --plan-out invoice.plan --json
```

`qty` is a positive whole number. The same quantity extends the sales price and
relieves stock at the quantity unit's registered scale. `quantity_unit` must be a
balanced noncurrency unit. Stock lines require `qty` and `unit_price`; a separate
`amount` is refused. Service lines retain the ordinary invoice grammar.

`lot_law` must equal the source account's retained native policy. The supported
laws are `FIFO`, `LIFO`, `SpecificId` and `WeightedAverage`. For `SpecificId`, add
an ordered selection of acquisition entry identities and quantity-leg ordinals:

```text
lots=0123456789abcdef0123456789abcdef:0,fedcba9876543210fedcba9876543210:2
```

Other laws refuse `lots`. Acquisition costs determine relief; the sales price
never supplies COGS. Every arithmetic operation uses the native exact units and
cost-flow laws. An optional `--entity` carries through to each disposal's complete
dimensions, and the source history must match those dimensions.

## Enter purchases and sales in any order

A sale takes the goods that were on hand on its own date. A purchase dated later
does not supply it, even when that purchase was entered first, and a shortage is
reported for the date of the sale.

One order needs a decision. Suppose a sale of 25 March is in the book, and the
invoice of a sale of 18 March arrives. Posting it would change which goods the
later sale took, and so a cost that is already recorded. The command is refused,
and the refusal names the later entry and its date. Reverse every later relief of
those lots, enter the earlier sale, then enter the others again by date. A later
sale that took only goods bought after the 18th is not in the way. The same holds
for a purchase that was reversed at a later date: until that date the goods were
on hand.

## Review and publish one transaction

The dry run emits `batch_plan`, including every exact reviewed member. Commit
the saved plan with the same acting principal and capability:

```sh
fa commit --book ./books/myco --plan invoice.plan --grant read --json
```

Direct source derivation requires current `read` and `post` authority. Without
`--dry-run`, an authorized interactive invoice posts the same atomic batch and
emits `batch_posted`. Bound Agent execution retains the ordinary rehearsal-only
behavior. Planning reserves no stock. An intervening publication invalidates a
saved plan, so prepare a fresh one before a first commit at a changed snapshot.

Repeated lines for one inventory account are grouped into one disposal when
their quantity unit, complete dimensions, offset accounts, law and ordered lot
selection all agree. Their quantities are added with overflow checks. Conflicting
contracts refuse the whole invoice. Different inventory accounts create distinct
disposal members; their offsets cannot touch another participating source. The
invoice's receivable and revenue legs also cannot touch those sources.

These restrictions come from the existing native batch independence law. They
prevent one member from changing another member's reviewed cost basis. Any
insufficient stock, invalid source, route conflict, authority refusal or stale
plan leaves both revenue and inventory unpublished.

## Drafts and exact retries

Use `--draft <name>` to append the invoice and every disposal under one retained
draft planning record. A Post-only Agent confined to its own draft can prepare
these source-bound entries without receiving general book-read authority. An
independent authorized principal reviews and promotes the draft; promotion
checks the retained source history and publishes the unchanged entries together.
Stock movement that changes a reviewed source makes promotion refuse atomically.
Inventory invoices also accept `--scenario <name>`. Their complete revenue and
lot-relief group is retained by one ordered scenario Plan record after every
member has rehearsed successfully. See the counterfactual workflow below.

The invoice retains its normal `invoice:[<entity>:]<number>` key, or the explicit
`--key`. Separate domain-separated, bounded keys identify the batch and each
source disposal, including when the invoice key already uses the native maximum
length. Retry with the complete original request and the same acting principal.
An exact retry returns the original publication even after stock exhaustion or
later acquisitions; it does not reprice COGS from today's inventory. A retained
draft retry reuses its original reviewed disposal basis, including after draft
promotion or discard. Changing the invoice or relief contract under the same key
refuses rather than posting another sale. Saved batch plans are also retryable
after their successful publication.

The number belongs to the revenue entry, and the book takes it once, whoever
enters it. To enter a reversed invoice again, name its reversal with
`--after-reversal <entry>`. The disposals are entries of their own and stay in
the books until each is reversed, so the command is refused while one from an
earlier entry of the invoice still stands, and the refusal names the
`fa reverse` command for each. Otherwise the same goods would leave stock twice.

The executable regression scenarios are in
`crates/fa-cli/tests/cli/lot_disposal/invoice.rs`.

## Counterfactual inventory invoices

Use the same invoice fields with `--scenario <name>` to model a complete sale:

```sh
fa scenario fork stocking-policy --book ./books/myco --json
fa invoice --book ./books/myco --scenario stocking-policy \
  --party CUSTOMER --number FORECAST-1 --date 2026-03-15 \
  --receivable 1200 --revenue 4000 \
  --line 'qty=3 unit_price="25.00 USD" inventory=1400 quantity_unit=SHARE quantity_offset=1499 cost_offset=5100 lot_law=FIFO' \
  --evidence D:<retained-document-oid> --json
fa scenario diff stocking-policy --book ./books/myco \
  --period FY2026-P03 --certify --json
```

The invoice is rehearsed first, then each source account's lot relief is derived
and rehearsed in the same isolated accounting history. That history contains
the original trunk fork and earlier scenario intents, including counterfactual
acquisitions. The source policy and SpecificId selectors resolve there. Later
trunk purchases, disposals or policy changes cannot reprice hypothetical COGS.

A single `scenario_batch_run` event returns the common control record and
recorded sequence, the first intent position, and every member's entry identity
and position. The retained control contains the complete ordered group; a failed
member leaves the scenario unchanged. The recorded members are hypothetical
intents, and no revenue, receivable or inventory entry is posted to trunk.

Current whole-book Read and Post authority and ownership of the scenario are
required. This mode does not combine with `--draft`, `--dry-run` or
`--plan-out`. Use scenario diff and its retained certificate for review.
A scenario invoice's key is scoped to that scenario, so the same document number
may appear in a real sale or another scenario without selecting its outcome.
Stock and service-only invoices share that identity: changing a retained
invoice's line type refuses instead of recording another sale. Existing
ordinary scenario invoices with legacy raw keys continue to select their
original records on retry.
An unchanged retry returns the original complete group after later scenario
activity or discard, with `already_recorded: true`; it does not relieve stock
again. Changed invoice or cost inputs under the same key refuse.

Foreign-currency sale prices accept `--fx-rate D:<oid>` and optional
`--fx-law SpotClose|PeriodAverage` (default `SpotClose`). The invoice's functional
amounts are derived from retained Rate evidence; inventory relief still uses
the source's native carrying cost. In a scenario, that Rate must exist at the
fork. The invoice is valued at its original scenario position before any later
applications, and its exact retained identity is restored on an unchanged
retry before preparing the disposal members. The revenue and relief remain one
atomic group. See [foreign-currency scenarios](foreign_currency_scenarios.md)
for invoice and settlement examples.

## Standalone counterfactual lot disposal

`fa dispose --scenario <name>` derives relief from the scenario's isolated
history: the trunk prefix at the fork, followed by its earlier counterfactual
acquisitions and disposals. It uses the lot policy retained at that fork. Later
trunk acquisitions, disposals and policy changes cannot alter the scenario.

```sh
fa scenario fork stocking-policy --book ./books/myco --json
fa dispose --book ./books/myco --scenario stocking-policy \
  --account 1400 --quantity "15.000000 SHARE" \
  --quantity-offset 1499 --cost-offset 5100 \
  --date 2026-03-15 --key scenario-sale \
  --evidence D:<retained-document-oid> --review-out scenario-sale.review --json
fa dispose --book ./books/myco --scenario stocking-policy \
  --review scenario-sale.review --digest <review-digest> --json
fa scenario diff stocking-policy --book ./books/myco \
  --period FY2026-P03 --certify --json
```

`--review-only` or `--review-out` derives and reviews without appending an intent.
Scenario relief uses these options instead of a native `--dry-run`/`--plan-out`.
The review binds the scenario identity, immutable body, fork and intent position;
trunk, drafts and other scenarios refuse it. `SpecificId --target` selectors are
resolved in the isolated history and may name scenario-only acquisitions.

Each scenario owns a separate disposal idempotency namespace. An unchanged retry
reuses its original intent position even after later scenario activity; changed
quantity, sources or evidence under that key refuses. The ordinary lot laws
reject over-relief and absent fork-time accounts or policies. Source preparation
requires current whole-book `read` and `post` authority and the scenario's owner;
a draft-confined capability does not grant access to scenario sources.

The existing in-book `fa scenario diff --certify` and `fa replay` reproduce these
counterfactual inventory and COGS effects. This does not extend the standalone
verifier's additive-scenario profile to source-bound lot admission. The process
regressions are in `crates/fa-cli/tests/cli/lot_disposal/scenario.rs`.
