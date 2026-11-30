/**
 * Chapter 09's capitalization rule and the coded invoices it runs on. The chapter prints the
 * approved rule into the page; the figure compiles whichever version is in the editor with fa-canon.
 */

/** The cost lines every coded invoice for the grinding area carries, in this order. */
export const LINES = ["equipment", "installation", "freight", "commissioning", "training", "spares", "tax"] as const;
export type CostLine = (typeof LINES)[number];

export const LINE_COLOURS: Record<CostLine, string> = {
  equipment: "#a3e635",
  installation: "#65a30d",
  freight: "#d9f99d",
  commissioning: "#bef264",
  training: "#f472b6",
  spares: "#60a5fa",
  tax: "#a78bfa",
};

export const ACCOUNTS: Record<string, [name: string, colour: string]> = {
  "1710-300": ["CIP: grinding", "#a3e635"],
  "6150": ["Training expense", "#f472b6"],
  "1300": ["Stores and spares", "#60a5fa"],
  "1450": ["Input tax recoverable", "#a78bfa"],
  "2020": ["Retention payable", "#f5c04a"],
  "2010": ["Accounts payable", "#fb923c"],
};

export interface Invoice {
  code: string;
  date: string;
  what: string;
  lines: Partial<Record<CostLine, string>>;
  /** Cost lines the coder left off the invoice altogether. */
  missing?: CostLine[];
}

const I = (code: string, date: string, what: string, lines: Invoice["lines"], missing?: CostLine[]): Invoice => ({ code, date, what, lines, missing });

/** Eight coded invoices for WBS 300, grinding. Synthetic. */
export const INVOICES: Invoice[] = [
  I("INV-30117", "2025-05-23", "P301 SAG mill, milestone 2 of 5 (25%)", { equipment: "19613150.00" }),
  I("INV-30388", "2025-12-19", "P301 SAG mill, milestone 3 of 5 (35%), with ocean freight", { equipment: "27458410.00", freight: "3912000.00" }),
  I("INV-30455", "2026-02-20", "P303 grinding building, progress claim 8", { installation: "3417562.85", tax: "198214.65" }),
  I("INV-30512", "2026-03-20", "P305 cyclone clusters, milestone 2 of 3 (60%)", { equipment: "14210940.00", freight: "618300.00" }, ["tax"]),
  I("INV-30603", "2026-05-22", "P304 mechanical installation, claim 5, with commissioning spares", { installation: "2846120.35", spares: "1284650.00", tax: "412677.45" }),
  I("INV-30611", "2026-05-29", "P302 ball mills, milestone 4 of 5 (20%), with freight", { equipment: "12996243.00", freight: "1475820.00" }),
  I("INV-30958", "2027-01-22", "Vendor commissioning engineers and operator training", { commissioning: "1862400.00", training: "486250.00", tax: "135100.75" }),
  I("INV-31004", "2027-02-26", "First set of mill liners and critical spares", { spares: "3420000.00", tax: "248000.00" }),
];

/** The request `projects.policy` takes for an invoice: every line it carries, zeros included. */
export const resources = (inv: Invoice) =>
  LINES.filter((l) => !inv.missing?.includes(l)).map((label) => ({ label, amount: `${inv.lines[label] ?? "0.00"} USD` }));

export const APPROVED = `rule grinding_invoice v1 for event Purchase {
  authority {
    debit "1710-300" upto "30000000.00 USD" dims { project = "BRN-300" }
    debit "6150" upto "1500000.00 USD" dims { project = "BRN-300" }
    debit "1300" upto "4000000.00 USD"
    debit "1450" upto "6000000.00 USD"
    credit "2010" upto "36000000.00 USD"
    credit "2020" upto "3500000.00 USD"
  }
  let equipment = event.resource("equipment", "USD")
  let installation = event.resource("installation", "USD")
  let freight = event.resource("freight", "USD")
  let commissioning = event.resource("commissioning", "USD")
  let training = event.resource("training", "USD")
  let spares = event.resource("spares", "USD")
  let tax = event.resource("tax", "USD")
  let capital = equipment + installation + freight + commissioning
  let retention = installation / 10 round HalfEven
  debit "1710-300" capital dims { project = "BRN-300" }
  debit "6150" training dims { project = "BRN-300" }
  debit "1300" spares
  debit "1450" tax
  credit "2020" retention
  credit "2010" capital + training + spares + tax - retention
  effective event.occurred_on
}`;

const edit = (from: string, to: string) => {
  if (!APPROVED.includes(from)) throw Error(`preset edit not found: ${from}`);
  return APPROVED.replace(from, to);
};

/** Each preset: its button, the rule text, and one line on what to look for. */
export const PRESETS: [key: string, label: string, source: string, say: string][] = [
  ["approved", "As approved", APPROVED, "Six invoices post. INV-30388 is refused because its capital lines exceed the rule’s 30,000,000.00 grant on 1710-300, so it goes to a person. INV-30512 is refused because it has no tax line: a missing line is never read as zero."],
  [
    "training",
    "Capitalize training",
    edit("let capital = equipment + installation + freight + commissioning\n", "let capital = equipment + installation + freight + commissioning + training\n").replace('  debit "6150" training dims { project = "BRN-300" }\n', ""),
    "IAS 16.19 lists staff training among costs that are not part of an asset’s cost. The rule still compiles and balances: Canon checks arithmetic and authority, and the policy is the controller’s call. Its digest changes, so a reviewer can see that it did.",
  ],
  ["halfup", "Retention HalfUp", edit("round HalfEven", "round HalfUp"), "Both installation lines end in a half cent of retention. HalfEven rounds 341,756.285 down and 284,612.035 up, to the even cent; HalfUp rounds both up, so INV-30455 moves a cent from accounts payable to retention payable."],
  [
    "unbalanced",
    "Drop tax from the credit",
    edit("capital + training + spares + tax - retention", "capital + training + spares - retention"),
    "The compiler refuses the rule before it sees an invoice. It proves debits equal credits for every possible event, and here they differ by exactly the tax line.",
  ],
  ["typo", "Misspell a name", edit('debit "6150" training dims', 'debit "6150" trainig dims'), "A name the rule never defined. The compiler gives the line and column."],
];
