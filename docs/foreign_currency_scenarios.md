# Foreign-currency invoices and settlements in scenarios

Typed invoices and bills accept a retained Rate document through `--fx-rate`.
The rate says what the money was worth; the invoice or bill itself is still
cited with `--evidence`.
The default law is `SpotClose`; `--fx-law PeriodAverage` selects the existing
period-average valuation law. The ordinary posting pipeline calculates all
functional amounts and verifies the rate's currency, purpose, date and rounding
law. `--fx-law` requires `--fx-rate`; settlement carrying laws belong to receipts
and payments.

Use `--scenario <name>` to value the document and its later cash applications
in the scenario's isolated history. This history contains the book as it stood
at the fork, followed by the scenario's preceding intents. Rates and evidence
added to trunk after that fork are unavailable to the scenario. A later actual
invoice, payment or rate cannot replace the hypothetical source.

## Prepare rates before the fork

This example assumes a USD functional book, an open `FY2026-P03`, a recorded
`CUSTOMER`, and these accounts:

| Account | Purpose | Native unit |
| --- | --- | --- |
| `1000` | Cash | USD |
| `1200` | Customer receivable | EUR |
| `2990` | Currency conversion | any-currency |
| `4000` | Revenue | EUR |
| `4900` | Realized FX | USD |

Retain the document evidence and both rate assertions before forking. A sales
quote at 1.2 USD per EUR has this Rate document:

```json
{
  "base_unit": "USD",
  "quote_unit": "EUR",
  "rate_num": "12",
  "rate_den": "10",
  "rounding": "HalfEven",
  "as_of": "2026-03-10",
  "retrieved_at_ns": 1,
  "purpose": "spot_close",
  "source": "declared sales-rate assumption"
}
```

The cash quote uses `rate_num: "15"`, `as_of: "2026-03-20"` and
`purpose: "settlement"`, representing 1.5 USD per EUR. These are declared
assumptions; replace their source and retrieval metadata with the actual
evidence being retained. Add both files through the normal Rate intake:

```sh
fa fx rate add --book ./books/myco --from-json sales-rate.json --json
fa fx rate add --book ./books/myco --from-json cash-rate.json --json
fa scenario fork foreign-cash --book ./books/myco --json
```

In the commands below, `SPOT_RATE` and `CASH_RATE` are the returned Rate OIDs,
and `EVIDENCE` is the already-retained source document OID.

## Value the sale, then collect it in parts

```sh
fa invoice --book ./books/myco --scenario foreign-cash \
  --party CUSTOMER --number FORECAST-1 --date 2026-03-10 \
  --receivable 1200 --revenue 4000 \
  --line 'amount="100.00 EUR" description=Services' \
  --fx-rate "D:$SPOT_RATE" --evidence "D:$EVIDENCE" --json
```

The invoice has a EUR 100 receivable and USD 120 functional carrying value.
Set `SALE_ENTRY` to the `entry` identity returned by `scenario_run`. Its
receivable is leg 0. Collect EUR 40 for USD 60:

```sh
fa receipt --book ./books/myco --scenario foreign-cash \
  --party CUSTOMER --number COLLECTION-1 --date 2026-03-20 \
  --cash 1000 --receivable 1200 --amount '60.00 USD' \
  --applies "$SALE_ENTRY:0=40.00 EUR" \
  --fx-rate "D:$CASH_RATE" --conversion 2990 --realized-fx 4900 \
  --evidence "D:$EVIDENCE" --json
```

The default `SettlementCarryingBasis` law releases USD 48 of carrying value
and recognizes USD 12 of realized gain. A final receipt using
`--number COLLECTION-2`, `--amount '90.00 USD'` and
`--applies "$SALE_ENTRY:0=60.00 EUR"` releases the remaining USD 72 and
recognizes USD 18 of gain. Each application reads the carrying state left by
the preceding hypothetical applications, including exact rounding remainders.

For a supplier workflow, use `bill --payable <account> --expense <account>`
with the same valuation flags, then `payment --payable <account>` with the
same cash, application and FX routes. At the example rates, the payments
recognize USD 12 and USD 18 of realized losses.

Inspect the resulting hypothetical balances with:

```sh
fa tb --book ./books/myco --branch scenario:foreign-cash \
  --functional --period FY2026-P03 --json
fa scenario diff foreign-cash --book ./books/myco \
  --period FY2026-P03 --json
```

## Atomic operations and stable retries

Generic `batch --intent <file> --scenario <name>` and
`scenario run <name> --intent <batch-file>` also accept FX members in the
ordinary `{idempotency_key, intents: [...]}` envelope. Use the existing `fx`
JSON contract in each member. An invoice may precede its receipts in the same
batch. The builder posts each preceding candidate into the protected scratch
history before deriving the next member's source basis. Every member must
pass before one complete scenario Plan is retained; a late overapplication
retains none of the batch.

An unchanged retry derives at the original operation position, before its own
effects and later scenario activity. This reproduces the original rate basis,
carrying relief and dependent entry references even after the open item has
been fully applied or the scenario discarded. It returns the retained record
with `already_recorded: true`. Changed amounts, evidence, member order or
membership under an existing key refuse. Current whole-book `read` and `post`
authority and ownership remain required on retries, including after discard.

Scenario inventory invoices can combine foreign-currency revenue valuation
with native-cost inventory relief in the same atomic group. The selected rate
and inventory source are both resolved in the isolated scenario history; sale
price never supplies inventory cost.

Generic batches still refuse external-subledger derivation and inline native
lot-disposal reviews; use the dedicated inventory invoice route for a complete
stock sale. This work does not extend the standalone verifier's restricted
additive-scenario profile to FX source admission. Use native scenario replay
for the complete source-derived posting semantics.
