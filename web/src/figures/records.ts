/**
 * The real-records wall. One number on it is recomputed in the page: the BLMIS exhibit's printed
 * footer totals for account 1ZA192, posted as four summary entries into a declared analysis book and
 * folded by the oracle, reproduce the printed closing principal of −$9,947,031.
 */
import { call, money } from "../client/engine";
import { $, esc, sleep } from "./lib";

/** The exhibit's printed footer, in cents (docs/blmis_glantz_workload.md). */
const footer: [key: string, label: string, cents: string, into: "D" | "C", other: string][] = [
  ["dep", "Deposits", "1043998300", "C", "BLMIS-CASH"],
  ["wd", "Withdrawals", "1692438000", "D", "BLMIS-CASH"],
  ["tin", "Principal transferred in", "53736600", "C", "BLMIS-TRANSFER"],
  ["tout", "Principal transferred out", "400000000", "D", "BLMIS-TRANSFER"],
];
const PRINTED = -994703100n;

export default async function (root: HTMLElement) {
  const box = $(root, "[data-waterfall]");
  const rowsEl = $(box, ".wf-rows");
  const steps: unknown[] = [{ t: "period", period: "FY2008-P12", to: "open" }];
  for (const [key, , cents, into, other] of footer) {
    const principal = { side: into, account: "BLMIS-1ZA192", m: cents };
    const counter = { side: into === "C" ? "D" : "C", account: other, m: cents };
    steps.push({ t: "post", date: "2008-12-11", key, legs: into === "C" ? [counter, principal] : [principal, counter] });
  }
  const reply = await call("ledger", {
    fy: 2008,
    accounts: ["BLMIS-1ZA192", "BLMIS-CASH", "BLMIS-TRANSFER"].map((code) => ({ code, unit: 0 })),
    steps,
  });
  if (!reply.ok) throw Error(reply.error);
  const row = (reply.tb as { account: string; debits: string; credits: string }[]).find((r) => r.account === "BLMIS-1ZA192")!;
  // Incoming principal is a credit, so the printed principal is credits less debits.
  const principal = BigInt(row.credits) - BigInt(row.debits);
  const dollars = (c: bigint | string) => money(BigInt(c) / 100n * 100n, 2).replace(/\.00$/, "");
  const top = footer.reduce((m, [, , c]) => (BigInt(c) > m ? BigInt(c) : m), 0n);
  let running = 0n;
  const bars = footer.map(([, label, cents, into]) => {
    const delta = into === "C" ? BigInt(cents) : -BigInt(cents);
    const from = running;
    running += delta;
    return { label, delta, from, to: running };
  });
  const lo = bars.reduce((m, b) => (b.to < m ? b.to : m), 0n);
  const hi = bars.reduce((m, b) => (b.to > m ? b.to : m), top);
  const span = Number(hi - lo);
  const x = (v: bigint) => ((Number(v - lo) / span) * 100).toFixed(2);
  rowsEl.innerHTML =
    bars
      .map((b) => {
        const left = b.delta >= 0n ? b.from : b.to;
        const right = b.delta >= 0n ? b.to : b.from;
        return `<div class="wf ${b.delta >= 0n ? "up" : "down"}"><span class="wl">${esc(b.label)}</span><span class="wt"><i style="left:${x(left)}%;width:${(Number(x(right)) - Number(x(left))).toFixed(2)}%"></i><em style="left:${x(0n)}%"></em></span><span class="wv num">${b.delta >= 0n ? "+" : "−"}$${dollars(b.delta < 0n ? -b.delta : b.delta)}</span></div>`;
      })
      .join("") +
    `<div class="wf total"><span class="wl">Closing principal</span><span class="wt"><i style="left:${x(principal)}%;width:${(Number(x(0n)) - Number(x(principal))).toFixed(2)}%"></i><em style="left:${x(0n)}%"></em></span><span class="wv num">${principal < 0n ? "−" : ""}$${dollars(principal < 0n ? -principal : principal)}</span></div>
<p class="wf-check ${principal === PRINTED ? "ok-text" : "no-text"}">${principal === PRINTED ? "✓ equals" : "✗ differs from"} the exhibit’s printed closing principal · fa-reference, ${reply.ms.toFixed(1)} ms</p>`;
  // Draw the bars in, one after another.
  for (const el of rowsEl.querySelectorAll<HTMLElement>(".wf")) {
    el.classList.add("in");
    await sleep(160);
  }
}
