/**
 * Nine Lantern procedures over every accounts-payable record of one House office for one quarter,
 * through fa-reference’s independent implementation in this tab: three digit tests, round amounts, weekend dates, two
 * duplicate tests, relative size and a split-purchase chain test. Payees are numbered labels.
 */
import { call, type Reply } from "../client/engine";
import { $, $$, embedded, esc, onWidth, seg } from "./lib";

const WORDS = ["no", "one", "two", "three", "four", "five", "six", "seven", "eight", "nine"];
const spell = (n: number) => WORDS[n] ?? String(n);

interface Extract {
  source: Record<string, string>;
  controls: Record<string, number | string>;
  payees: { card: boolean; billing: boolean; records: number }[];
  objects: [code: string, desc: string][];
  programs: string[];
  rows: [record: number, date: string, cents: string, payee: number, object: number, program: number, document: string][];
}
interface Digits {
  counts: number[];
  expected_1e9: string[];
  population: number;
  mad_1e9: string;
  chi_square_1e6: string;
}
interface Audit extends Reply {
  records: number;
  first_digit: Digits;
  second_digit: Digits;
  first_two: Digits;
  round_thousands: number[];
  round_hundreds: number[];
  weekend: number[];
  same_same_same: number[][];
  same_same_different: [number, number][];
  relative_size_factor: { account: string; rsf_bps: string; largest: string; second: string; payments: number }[];
}
interface Split extends Reply {
  groups: { from: string; to: string; total: string; rows: number[] }[];
}
interface Fig {
  bands: { first: number[]; second: number[]; two: number[] };
  min: number;
  url: string;
}
type DigitKey = "first" | "second" | "two";

/** The split-test lines and the object codes whose published names state them. */
const LINES: Record<string, { codes: string[]; says: string }> = {
  "100000": { codes: ["2623"], says: "2623, software less than $1,000" },
  "1000000": { codes: ["3115"], says: "3115, computer software purchases less than $10,000" },
  "2500000": {
    codes: ["3104", "3105", "3106", "3112"],
    says: "3104 office equipment leases, 3105 office equipment, 3106 furniture and fixtures and 3112 computer hardware, each named less than $25,000",
  },
};

const MONTHS = ["Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"];
const short = (iso: string) => `${+iso.slice(8, 10)} ${MONTHS[+iso.slice(5, 7) - 1]}`;
const usd = (cents: string | bigint) => {
  const c = BigInt(cents);
  const a = c < 0n ? -c : c;
  return `${c < 0n ? "−" : ""}$${(a / 100n).toString().replace(/\B(?=(\d{3})+(?!\d))/g, ",")}.${String(a % 100n).padStart(2, "0")}`;
};
const abs = (c: string) => (BigInt(c) < 0n ? -BigInt(c) : BigInt(c)).toString();
const mad = (v: string, places: number) => (Number(v) / 1e9).toFixed(places);

export default async function (root: HTMLElement) {
  const fig = embedded<Fig>(root, "disburse");
  const status = $(root, "[data-status]");
  const digitsEl = $(root, "[data-digits]");
  const verdictEl = $(root, "[data-verdict]");
  const procsEl = $(root, "[data-procs]");
  const splitEl = $(root, "[data-split]");
  const detail = $(root, "[data-detail]");
  status.textContent = "Fetching the extract…";
  const x = (await (await fetch(fig.url)).json()) as Extract;
  const rows = x.rows;
  const payee = (p: number) =>
    `Payee ${String(p + 1).padStart(3, "0")}${x.payees[p]!.billing ? " (card billing account)" : x.payees[p]!.card ? " (card)" : ""}`;
  const object = (o: number) => x.objects[o]!;
  // The publisher's descriptions, lowercased; its file writes $25,000 as "$25 000", so the comma goes back.
  const named = (o: number, qty = true) => {
    const d = object(o)[1].toLowerCase().replace(/\$(\d+) (\d{3})\b/g, "$$$1,$2");
    return qty ? d : d.replace(/ qty - \d+$/, "");
  };
  const request = rows.map((r) => [r[0], r[1], r[2], r[3]]);

  status.textContent = `Running nine procedures over ${rows.length.toLocaleString("en-US")} records in this tab…`;
  const a = (await call("forensics.audit", { rows: request, window: 30 })) as Audit;
  if (!a.ok) {
    status.textContent = `The engine refused: ${a.error}`;
    return;
  }
  status.innerHTML = `fa-reference’s oracle ran the digit, round-amount, weekend, duplicate and relative-size procedures over all <b>${a.records.toLocaleString("en-US")}</b> records in <b>${Math.round(a.ms).toLocaleString("en-US")} ms</b>, in this tab.`;

  /* ---------- context the record itself supplies ---------- */
  const docs = (ix: number[]) => new Set(ix.map((i) => rows[i]![6]).filter(Boolean)).size;
  const oneDoc = (ix: number[]) => docs(ix) === 1 && ix.every((i) => rows[i]![6]);
  const byObject = (ix: number[]) => {
    const m = new Map<number, number>();
    for (const i of ix) m.set(rows[i]![4], (m.get(rows[i]![4]) ?? 0) + 1);
    return [...m].sort((p, q) => q[1] - p[1]);
  };
  const objList = (ix: number[]) =>
    byObject(ix)
      .slice(0, 3)
      .map(([o, c]) => `${c} under ${object(o)[0]} ${esc(named(o))}`)
      .join(", ");

  /* ---------- records, listed ---------- */
  const table = (ix: number[], groups?: number[][]) => {
    const head = `<tr><th>Record</th><th>Date</th><th>Payee</th><th class="fx-num">Amount</th><th>Object code</th><th>Document</th></tr>`;
    const line = (i: number) => {
      const r = rows[i]!;
      const code = object(r[4])[0];
      return `<tr><td><code>${r[0]}</code></td><td>${short(r[1])}</td><td>${payee(r[3])}</td><td class="fx-num">${usd(r[2])}</td><td><code>${code}</code> ${esc(named(r[4]))}</td><td><code>${esc(r[6] || "none")}</code></td></tr>`;
    };
    const body = groups
      ? groups
          .map(
            (g, k) =>
              `<tr class="grp"><td colspan="6">Group ${k + 1}: ${g.length} records, ${usd(g.reduce((s, i) => s + BigInt(rows[i]![2]), 0n))}${oneDoc(g) ? ", all on one document" : `, ${docs(g)} documents`}</td></tr>${g.map(line).join("")}`,
          )
          .join("")
      : ix.map(line).join("");
    return `<div class="fx-hs-scroll"><table class="fx-hs-table"><thead>${head}</thead><tbody>${body}</tbody></table></div>`;
  };
  const show = (title: string, lead: string, ix: number[], groups?: number[][]) => {
    const cap = groups ? groups.slice(0, 40) : undefined;
    const list = cap ? cap.flat() : ix.slice(0, 200);
    detail.innerHTML = `<div class="fx-hs-dhead"><p class="micro">${title}</p><p class="fx-hs-lead">${lead}</p></div>${table(list, cap)}${
      (groups ? groups.length > 40 : ix.length > 200) ? `<p class="fx-hs-more">Showing the first ${groups ? "40 groups" : "200 records"}; the extract has them all.</p>` : ""
    }<p class="fx-hs-obs">Observations for an auditor to explain, not findings of wrongdoing. Record numbers count the House file’s data rows from 1.</p>`;
  };

  /* ---------- digit tests ---------- */
  let digit: DigitKey = "two";
  let width = 600;
  const prefix = (cents: string, key: DigitKey) => {
    const s = (BigInt(cents) < 0n ? -BigInt(cents) : BigInt(cents)).toString();
    return key === "first" ? (s.length >= 3 ? +s[0]! : null) : s.length >= 4 ? (key === "second" ? +s[1]! : +s.slice(0, 2)) : null;
  };
  const drawDigits = () => {
    const d = digit === "first" ? a.first_digit : digit === "second" ? a.second_digit : a.first_two;
    const labels = digit === "first" ? [1, 2, 3, 4, 5, 6, 7, 8, 9] : digit === "second" ? [0, 1, 2, 3, 4, 5, 6, 7, 8, 9] : Array.from({ length: 90 }, (_, i) => i + 10);
    const N = d.population;
    const obs = d.counts.map((c) => c / N);
    const exp = d.expected_1e9.map((e) => Number(e) / 1e9);
    const W = width;
    const H = width < 500 ? 230 : 260;
    const L = 40;
    const B = H - 30;
    const top = 14;
    const max = Math.max(...obs, ...exp) * 1.1;
    const bw = (W - L - 8) / labels.length;
    const Y = (v: number) => B - (v / max) * (B - top);
    // Excess over the expected count, as a z-score: the page ranks the spikes with it.
    const z = d.counts.map((c, i) => (c - N * exp[i]!) / Math.sqrt(N * exp[i]! * (1 - exp[i]!)));
    const spikes = z
      .map((v, i) => [v, i] as const)
      .filter(([v]) => v > 3)
      .sort((p, q) => q[0] - p[0])
      .slice(0, digit === "two" ? 6 : 3)
      .map(([, i]) => i);
    let s = `<svg viewBox="0 0 ${W} ${H}" class="fx-hs-dsvg" role="img" aria-label="Observed against expected ${digit} digit proportions">`;
    const tick = [0.005, 0.01, 0.02, 0.05, 0.1].find((t) => max / t <= 5)!;
    for (let v = 0; v <= max; v += tick) {
      s += `<line class="g" x1="${L}" x2="${W - 8}" y1="${Y(v)}" y2="${Y(v)}"/><text class="ax" x="${L - 6}" y="${Y(v) + 4}" text-anchor="end">${+(v * 100).toFixed(1)}%</text>`;
    }
    labels.forEach((lab, i) => {
      const x0 = L + i * bw;
      const spike = spikes.includes(i);
      s += `<rect class="o${spike ? " spike" : ""}" data-k="${i}" x="${x0 + bw * 0.12}" y="${Y(obs[i]!)}" width="${Math.max(1, bw * 0.76)}" height="${B - Y(obs[i]!)}"><title>${lab}: ${d.counts[i]} of ${N} (${(obs[i]! * 100).toFixed(2)}%), Benford expects ${(exp[i]! * 100).toFixed(2)}%</title></rect>`;
      if (digit !== "two" || lab % 10 === 0) s += `<text class="ax" x="${x0 + bw / 2}" y="${B + 16}" text-anchor="middle">${lab}</text>`;
    });
    let path = "";
    labels.forEach((_, i) => (path += `${i ? "L" : "M"}${L + i * bw + bw / 2},${Y(exp[i]!)}`));
    s += `<path class="e" d="${path}"/>`;
    // Label the spikes, tallest excess first, skipping any that would collide with one already labelled.
    const labelled: number[] = [];
    for (const i of spikes) if (labelled.every((j) => Math.abs(i - j) * bw >= 18)) labelled.push(i);
    for (const i of labelled) s += `<text class="sl" x="${L + i * bw + bw / 2}" y="${Y(obs[i]!) - 6}" text-anchor="middle">${labels[i]}</text>`;
    s += `</svg>`;
    digitsEl.innerHTML = s;
    const band = fig.bands[digit];
    const m = Number(d.mad_1e9);
    const verdict = m <= band[0]! ? "close conformity" : m <= band[1]! ? "acceptable conformity" : m <= band[2]! ? "marginal conformity" : "nonconformity";
    const places = digit === "two" ? 4 : 3;
    const id = digit === "first" ? "benford.first_digit" : digit === "second" ? "benford.second_digit" : "benford.first_two_digits";
    const read = (i: number) => {
      const lab = labels[i]!;
      const ix = rows.map((_, k) => k).filter((k) => prefix(rows[k]![2], digit) === lab);
      const amounts = new Map<string, number>();
      for (const k of ix) amounts.set(abs(rows[k]![2]), (amounts.get(abs(rows[k]![2])) ?? 0) + 1);
      const common = [...amounts].sort((p, q) => q[1] - p[1])[0]!;
      const top = byObject(ix)[0]!;
      return { lab, ix, common, top };
    };
    verdictEl.innerHTML = `<p class="fx-hs-mad"><b>MAD ${mad(d.mad_1e9, places + 1)}</b><span class="${verdict === "nonconformity" ? "fx-hs-bad" : "fx-hs-good"}">${verdict}</span></p><p class="fx-hs-vsub"><code>${id}</code> over ${N.toLocaleString("en-US")} amounts (credits by their size), above the ${fig.min}-leg minimum. The registry’s bands: ${band.map((b) => (b / 1e9).toFixed(places)).join(" / ")}.</p>${
      spikes.length
        ? `<p class="fx-hs-vsub">Tallest spikes: ${spikes
            .map((i) => `<button type="button" class="fx-hs-chip" data-spike="${i}">${labels[i]}</button>`)
            .join("")} Tap one to list the records ${
            digit === "first" ? "whose amounts start with that digit" : digit === "second" ? "whose amounts have that second digit" : "whose amounts start with those two digits"
          }.</p>`
        : ""
    }${
      spikes.length
        ? `<ul class="fx-hs-reads">${spikes
            .slice(0, 3)
            .map((i) => {
              const r = read(i);
              return `<li><b>${r.lab}</b><span>${r.ix.length} records where Benford expects about ${Math.round(N * exp[i]!)}. ${r.common[1]} of them are exactly ${usd(r.common[0])}; ${r.top[1]} sit under object code ${object(r.top[0])[0]}, ${esc(named(r.top[0]))}.</span></li>`;
            })
            .join("")}</ul><p class="fx-hs-vsub">Benford’s law describes amounts that range freely across magnitudes. Amounts set by schedule, such as per diem rates, do not, so a spike is something to explain, not a sign of fraud.</p>`
        : ""
    }`;
    const open = (i: number) => {
      const { lab, ix, common } = read(i);
      show(
        `${ix.length} records whose amounts ${digit === "two" ? "have first two digits" : digit === "first" ? "have first digit" : "have second digit"} ${lab}`,
        `Benford expects about ${Math.round(N * exp[i]!)}. The commonest amount among them is ${usd(common[0])}, ${common[1]} times. By object code: ${objList(ix)}.`,
        ix.sort((p, q) => Number(BigInt(rows[q]![2]) - BigInt(rows[p]![2])) || p - q),
      );
    };
    for (const b of $$(verdictEl, "[data-spike]")) b.addEventListener("click", () => open(+b.dataset.spike!));
    for (const r of $$(digitsEl, "rect.o")) r.addEventListener("click", () => open(+r.dataset.k!));
  };

  /* ---------- the procedure list ---------- */
  const dupGroups = a.same_same_same;
  const dupOneDoc = dupGroups.filter(oneDoc).length;
  const ssdRows = [...new Set(a.same_same_different.flat())];
  const ssdOneDoc = a.same_same_different.filter((p) => oneDoc(p)).length;
  const rsfRows = a.relative_size_factor.map((r) => {
    const p = +r.account.slice(1);
    const mine = rows.map((_, i) => i).filter((i) => rows[i]![3] === p && BigInt(rows[i]![2]) > 0n);
    const top = mine.sort((u, v) => Number(BigInt(rows[v]![2]) - BigInt(rows[u]![2])))[0]!;
    return { ...r, payee: p, top };
  });
  let splitGroups: number[][] = [];
  let splitLine = "2500000";
  let scope: "named" | "every" = "named";
  const billing = x.payees.map((p, i) => [p, i] as const).filter(([p]) => p.billing);
  const billingRecords = billing.reduce((n, [p]) => n + p.records, 0);
  /** The rows a split run covers: the codes that name the line, or every code but the card billing accounts. */
  const scoped = () =>
    rows
      .map((_, i) => i)
      .filter((i) => (scope === "named" ? LINES[splitLine]!.codes.includes(object(rows[i]![4])[0]) : !x.payees[rows[i]![3]]!.billing));
  const strip = (ix: number[]) => {
    const W = 240;
    const x = (iso: string) => 4 + ((Date.UTC(+iso.slice(0, 4), +iso.slice(5, 7) - 1, +iso.slice(8, 10)) - Date.UTC(2026, 3, 1)) / (Date.UTC(2026, 5, 30) - Date.UTC(2026, 3, 1))) * (W - 8);
    return `<svg viewBox="0 0 ${W} 22" class="fx-hs-strip" aria-hidden="true"><line x1="4" x2="${W - 4}" y1="11" y2="11"/>${ix
      .map((i) => `<circle cx="${x(rows[i]![1]).toFixed(1)}" cy="${(11 + ((i * 7) % 9) - 4).toFixed(1)}" r="${(1.4 + Math.min(3, Math.log10(Math.abs(Number(rows[i]![2])) / 100 + 1) * 0.7)).toFixed(1)}"/>`)
      .join("")}</svg>`;
  };
  const PROCS: { key: string; id: string; name: string; count: () => string; rows: () => number[]; open: () => void }[] = [
    {
      key: "r1000",
      id: "jet.round_amounts",
      name: "Whole thousands",
      count: () => `${a.round_thousands.length} records`,
      rows: () => a.round_thousands,
      open: () => show("jet.round_amounts, round_power 3", `${a.round_thousands.length} records are whole multiples of $1,000. By object code: ${objList(a.round_thousands)}.`, a.round_thousands),
    },
    {
      key: "r100",
      id: "jet.round_amounts",
      name: "Whole hundreds",
      count: () => `${a.round_hundreds.length} records`,
      rows: () => a.round_hundreds,
      open: () => show("jet.round_amounts, round_power 2", `${a.round_hundreds.length} records are whole multiples of $100. By object code: ${objList(a.round_hundreds)}.`, a.round_hundreds),
    },
    {
      key: "weekend",
      id: "jet.weekend",
      name: "Dated on a weekend",
      count: () => `${a.weekend.length} records`,
      rows: () => a.weekend,
      open: () => show("jet.weekend", `${a.weekend.length} records carry a Saturday or Sunday transaction date. By object code: ${objList(a.weekend)}.`, a.weekend),
    },
    {
      key: "sss",
      id: "duplicates.same_same_same",
      name: "Same payee, amount and day",
      count: () => `${dupGroups.length} groups`,
      rows: () => dupGroups.flat(),
      open: () =>
        show(
          "duplicates.same_same_same",
          `${dupGroups.length} groups, ${dupGroups.flat().length} records. In ${dupOneDoc} of the groups every line sits on one document, which reads like one voucher split across lines rather than a second payment.`,
          [],
          dupGroups,
        ),
    },
    {
      key: "ssd",
      id: "duplicates.same_same_different",
      name: "Same payee and amount within 30 days",
      count: () => `${a.same_same_different.length} pairs`,
      rows: () => ssdRows,
      open: () =>
        show(
          "duplicates.same_same_different, window_days 30",
          `${a.same_same_different.length} pairs of records: same payee and amount, a later date within 30 days. ${ssdOneDoc} pairs share a document. Fixed rates repeat by design: ${objList(ssdRows)}.`,
          [],
          a.same_same_different.map((p) => [...p]),
        ),
    },
    {
      key: "rsf",
      id: "numbers.relative_size_factor",
      name: "Largest payment ≥ 5× the next",
      count: () => `${rsfRows.length} payees`,
      rows: () => rsfRows.map((r) => r.top),
      open: () =>
        show(
          "numbers.relative_size_factor, min_rsf 5.0, at least 3 payments",
          `${rsfRows.length} payees whose largest payment is at least five times their next largest. Largest ratio: ${(Math.max(...rsfRows.map((r) => Number(r.rsf_bps))) / 10000).toFixed(1)}×. Listed: each payee’s largest payment.`,
          rsfRows.sort((p, q) => Number(q.rsf_bps) - Number(p.rsf_bps)).map((r) => r.top),
        ),
    },
    {
      key: "split",
      id: "graph.structuring",
      name: "Split purchases (below)",
      count: () => `${splitGroups.length} chain${splitGroups.length === 1 ? "" : "s"}`,
      rows: () => splitGroups.flat(),
      open: () => openSplit(),
    },
  ];
  const drawProcs = () => {
    procsEl.innerHTML = PROCS.map(
      (p) =>
        `<button type="button" class="fx-hs-prow" data-p="${p.key}"><span class="fx-hs-pname">${p.name}<code>${p.id}</code></span><span class="fx-hs-pcount">${p.count()}</span>${strip(p.rows())}</button>`,
    ).join("");
    for (const b of $$(procsEl, "[data-p]"))
      b.addEventListener("click", () => {
        for (const o of $$(procsEl, "[data-p]")) o.classList.toggle("on", o === b);
        PROCS.find((p) => p.key === b.dataset.p)!.open();
      });
  };

  /* ---------- split purchases ---------- */
  let windowDays = 7;
  const whole = (c: bigint) => usd(c).replace(".00", "");
  const scopeText = () =>
    scope === "named"
      ? `over the ${scoped().length} records under object code ${LINES[splitLine]!.says}`
      : `as a screen over every object code: ${scoped().length.toLocaleString("en-US")} records, leaving out the ${spell(billing.length)} card billing accounts (${billingRecords} records), which settle many cardholders’ charges rather than buy from one vendor`;
  const openSplit = () => {
    const line = BigInt(splitLine);
    const one = splitGroups.filter(oneDoc).length;
    show(
      `graph.structuring at ${whole(line)}, window ${windowDays} days`,
      `Run ${scopeText()}. ${splitGroups.length} chain${splitGroups.length === 1 ? "" : "s"}: payments to one payee, each from ${whole(line / 10n)} up to the line, at most ${windowDays} days apart, together at least ${whole(line)}. ${one} of them sit on a single document.`,
      [],
      splitGroups,
    );
  };
  const drawSplit = async () => {
    splitEl.classList.add("busy");
    const pick = scoped();
    const s = (await call("forensics.split", {
      rows: pick.map((i) => request[i]),
      threshold: splitLine,
      floor: String(BigInt(splitLine) / 10n),
      window: windowDays,
      min_count: 2,
    })) as Split;
    splitEl.classList.remove("busy");
    if (!s.ok) {
      splitEl.innerHTML = `<p class="fx-wait">The engine refused: ${esc(s.error ?? "")}</p>`;
      return;
    }
    const line = Number(splitLine) / 100;
    // The engine numbers rows within the request; map them back to the extract's rows.
    const groups = s.groups
      .filter((g) => g.from === "offset")
      .map((g) => ({ ...g, rows: g.rows.map((k) => pick[k]!) }))
      .sort((p, q) => Number(BigInt(q.total) - BigInt(p.total)));
    splitGroups = groups.map((g) => g.rows);
    const max = Math.max(line * 2, ...groups.map((g) => Number(g.total) / 100));
    const shown = groups.slice(0, 10);
    splitEl.innerHTML = groups.length
      ? `<p class="fx-hs-sline">Run ${scopeText()}. ${groups.length} chain${groups.length === 1 ? "" : "s"}, ${groups.filter((g) => oneDoc(g.rows)).length} on a single document. ${s.ms !== undefined ? (s.ms < 1 ? "Under 1 ms." : `${Math.round(s.ms)} ms.`) : ""}</p><ol class="fx-hs-chains">${shown
          .map((g) => {
            const ix = g.rows;
            const p = rows[ix[0]!]![3];
            const segs = ix
              .map((i) => {
                const v = Number(rows[i]![2]) / 100;
                return `<i style="width:${((v / max) * 100).toFixed(2)}%" title="${short(rows[i]![1])}: ${usd(rows[i]![2])}"></i>`;
              })
              .join("");
            const dates = [...new Set(ix.map((i) => rows[i]![1]))].sort();
            const codes = [...new Map(ix.map((i) => [object(rows[i]![4])[0], named(rows[i]![4], false)] as const))];
            return `<li><p class="fx-hs-cname">${payee(p)}<span>${ix.length} payments, ${short(dates[0]!)}${dates.length > 1 ? ` to ${short(dates.at(-1)!)}` : ""}</span></p><div class="fx-hs-cbar"><div class="fx-hs-segs">${segs}</div><b class="fx-hs-line" style="left:${((line / max) * 100).toFixed(2)}%"></b></div><p class="fx-hs-cmeta"><b>${usd(g.total)}</b> · ${oneDoc(ix) ? "one document" : `${docs(ix)} documents`} · ${codes.map(([c, d]) => `${c} ${esc(d)}`).join(", ")}</p></li>`;
          })
          .join("")}</ol>${groups.length > shown.length ? `<button type="button" class="btn sm" data-all>List all ${groups.length} chains below</button>` : ""}`
      : `<p class="fx-hs-sline">Run ${scopeText()}. No chains: none of these payments add up past the line within ${windowDays} days.</p>`;
    $$(splitEl, "[data-all]").forEach((b) => b.addEventListener("click", openSplit));
    drawProcs();
  };

  seg(root, "digit", (v) => {
    digit = v as DigitKey;
    drawDigits();
  });
  seg(root, "threshold", (v) => {
    splitLine = v;
    void drawSplit();
  });
  seg(root, "scope", (v) => {
    scope = v as "named" | "every";
    void drawSplit();
  });
  seg(root, "window", (v) => {
    windowDays = +v;
    void drawSplit();
  });
  onWidth(digitsEl, (w) => {
    width = Math.min(760, w);
    drawDigits();
  });
  drawProcs();
  await drawSplit();
  PROCS.find((p) => p.key === "sss")!.open();
  $$(procsEl, "[data-p]").find((b) => b.dataset.p === "sss")?.classList.add("on");
}
