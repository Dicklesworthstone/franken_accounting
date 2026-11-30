/**
 * Four progress claims certified below 100%. Each is resolved by fa-money's balanced proportional
 * post inside the book's run: one rounded target, split over each side by largest remainder.
 * The bars are each leg of the hold; the solid part posted and the hatched part was released.
 */
import { $, esc, seg } from "./lib";
import { book, monthLabel, usd, type Cert } from "./_projects-book";

const NAMES: Record<string, string> = {
  "1710-200": "CIP: crushing and conveyor",
  "1710-300": "CIP: grinding",
  "1710-400": "CIP: flotation",
  "1710-500": "CIP: tailings",
  "2010": "Accounts payable",
  "2020": "Retention payable",
};

export default async function (root: HTMLElement) {
  const out = $(root, "[data-cert]");
  const b = await book();
  const pick = seg(root, "cert", (v) => draw(v));

  function draw(id: string) {
    const c: Cert | undefined = b.certs.find((x) => x.pkg === id);
    if (!c) {
      out.innerHTML = `<p class="no-text">No certified claim for ${esc(id)} in this run.</p>`;
      return;
    }
    const common = BigInt(c.common);
    const target = BigInt(c.target);
    const max = Math.max(...c.legs.map((l) => Number(l.held)));
    const posted = (side: string) => c.legs.filter((l) => l.side === side).reduce((n, l) => n + BigInt(l.posted), 0n);
    const released = (side: string) => c.legs.filter((l) => l.side === side).reduce((n, l) => n + BigInt(l.released), 0n);
    const rows = c.legs
      .map((l) => {
        const w = (100 * Number(l.held)) / max;
        const p = (100 * Number(l.posted)) / Number(l.held);
        // For display only: the remainder as a fraction of one cent.
        const frac = Number(BigInt(l.remainder) * 1000n / common) / 1000;
        const plus = l.increment ? `<span class="pj-plus" title="This leg had the largest remainder on its side and takes the leftover cent">+1 cent</span>` : "";
        return `<li class="pj-cert-leg ${l.side === "D" ? "dr" : "cr"}">
<div class="pj-cert-name"><b class="${l.side === "D" ? "dr-text" : "cr-text"}">${l.side === "D" ? "Dr" : "Cr"}</b> <code>${esc(l.account)}</code> <span>${esc(NAMES[l.account] ?? "")}</span></div>
<div class="pj-cert-bar" style="width:${w.toFixed(2)}%"><i class="p" style="width:${p.toFixed(3)}%"></i><i class="r"></i></div>
<div class="pj-cert-nums"><span>held <b>${esc(usd(l.held))}</b></span><span>exact share <b>${esc(usd(l.floor))}</b> + ${frac.toFixed(3)} of a cent</span>${plus}<span>posts <b>${esc(usd(l.posted))}</b></span><span>released <b>${esc(usd(l.released))}</b></span></div>
</li>`;
      })
      .join("");
    const balanced = posted("D") === posted("C") && released("D") === released("C");
    out.innerHTML = `<p class="pj-cert-head"><b>${esc(c.pkg)}</b> ${esc(c.name)} · claim ${c.event} · invoiced 25 ${esc(monthLabel(c.month))} · held ${esc(usd(common))} on each side · certified at <b>${esc(c.rate)}</b></p>
<p class="pj-cert-target">One target for both sides: ${esc(usd(common))} × ${esc(c.rate)} = <b>${esc(usd(target))}</b>, rounded once.</p>
<ol class="pj-cert-legs">${rows}</ol>
<p class="pj-cert-check">${balanced ? '<span class="ok-text">Balanced</span>' : '<span class="no-text">Unbalanced</span>'} Debits post ${esc(usd(posted("D")))} and credits post ${esc(usd(posted("C")))}. ${esc(usd(released("D")))} is released on each side, and the debit release goes back to the budget line as room.</p>`;
  }

  draw(pick.value);
}
