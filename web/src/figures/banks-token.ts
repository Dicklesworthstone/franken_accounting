/**
 * The examiner's capability. The matrix is fa-policy's registry of profile templates: each row's
 * ceiling, its default grant and its required caveats. The token issued under the Regulator row is
 * shown with its caveats, and every act the examiner tries is decided by fa-policy's admission
 * functions. Op: `banks.token`.
 */
import { $, esc, onWidth } from "./lib";
import { ask, failed } from "./_banks-lib";

interface Template {
  name: string;
  external: boolean;
  ceiling: string[];
  default: string[];
  caveats: string[];
}
interface Act {
  op: string;
  what: string;
  admitted: boolean;
  kind?: string;
  code?: string;
  exit?: number;
  message?: string;
  fix?: string;
}

export default async function (root: HTMLElement) {
  const matrix = $(root, "[data-matrix]");
  const card = $(root, "[data-token]");
  const actsEl = $(root, "[data-acts]");
  const issueEl = $(root, "[data-issue]");
  let r;
  try {
    r = await ask("banks.token");
  } catch (e) {
    failed(matrix, e);
    return;
  }
  const ops = r.ops as string[];
  const templates = r.templates as Template[];
  const token = r.token;
  const held = new Set(token.held as string[]);
  let hot = "";

  const draw = (w: number) => {
    const phone = w < 560;
    const labelW = phone ? 78 : 104;
    const cell = Math.max(phone ? 14 : 11, Math.min(26, (w - labelW - 8) / ops.length));
    const headH = phone ? 92 : 108;
    const H = headH + templates.length * cell + 10;
    const W = labelW + ops.length * cell + 8;
    let svg = `<svg viewBox="0 0 ${W} ${H}" width="${W}" height="${H}" class="bk-matrix-svg" role="img" aria-label="${esc(`${templates.length} profile templates by ${ops.length} ops: ceilings and default grants`)}">`;
    ops.forEach((op, j) => {
      const cx = labelW + j * cell + cell / 2;
      const on = held.has(op);
      svg += `<text transform="translate(${cx + 3} ${headH - 6}) rotate(-58)" class="bk-op${on ? " held" : ""}${hot === op ? " hot" : ""}">${esc(op)}</text>`;
    });
    templates.forEach((t, i) => {
      const y = headH + i * cell;
      const reg = t.name === "Regulator";
      if (reg) svg += `<rect x="2" y="${y}" width="${W - 4}" height="${cell}" rx="5" class="bk-reg-row"/>`;
      svg += `<text x="${labelW - 8}" y="${y + cell / 2 + 4}" text-anchor="end" class="bk-tmpl${reg ? " reg" : ""}${t.external ? " ext" : ""}">${esc(t.name)}</text>`;
      ops.forEach((op, j) => {
        const cx = labelW + j * cell + cell / 2;
        const cy = y + cell / 2;
        const ceil = t.ceiling.includes(op);
        const def = t.default.includes(op);
        if (def) svg += `<circle cx="${cx}" cy="${cy}" r="${(cell * 0.24).toFixed(1)}" class="bk-dot def${reg ? " reg" : ""}"/>`;
        else if (ceil) svg += `<circle cx="${cx}" cy="${cy}" r="${(cell * 0.24).toFixed(1)}" class="bk-dot ceil${reg ? " reg" : ""}"/>`;
        else svg += `<circle cx="${cx}" cy="${cy}" r="1.2" class="bk-dot none"/>`;
        if (reg && held.has(op)) svg += `<circle cx="${cx}" cy="${cy}" r="${(cell * 0.4).toFixed(1)}" class="bk-ring"/>`;
      });
    });
    matrix.innerHTML = svg + "</svg>";
  };
  let width = 0;
  onWidth(matrix, (w) => {
    width = w;
    draw(w);
  });

  const short = (hex: string) => `${hex.slice(0, 8)}…${hex.slice(-4)}`;
  card.innerHTML = `<p class="micro">The token</p><dl class="bk-tok">
<div><dt>Template</dt><dd>Regulator, an external profile</dd></div>
<div><dt>Holds</dt><dd>${[...held].map((o) => `<code class="k">${esc(o)}</code>`).join(" ")}</dd></div>
<div><dt>books</dt><dd>this bank’s book only, <code>${esc(short(token.book))}</code></dd></div>
<div><dt>known_at</dt><dd>at most commit <b class="num">${Number(token.known_at_most).toLocaleString("en-US")}</b>, June 8</dd></div>
<div><dt>expires_at</dt><dd>commit <b class="num">${Number(token.expires_at).toLocaleString("en-US")}</b></dd></div>
<div><dt>redaction</dt><dd>contract ${token.redaction}, <code>statement-account-block</code>: a bank statement’s first page only through its redacted view</dd></div>
<div><dt>Holder</dt><dd><code>${esc(short(token.holder))}</code>, issued by <code>${esc(short(token.issuer))}</code></dd></div>
<div><dt>Encoded</dt><dd>${token.bytes} bytes, commitment <code>${esc(short(token.commitment))}</code></dd></div></dl>`;

  const acts = r.acts as Act[];
  actsEl.innerHTML = `<p class="micro">${acts.filter((a) => a.admitted).length} of ${acts.length} acts admitted</p><ol class="bk-acts">${acts
    .map(
      (a) => `<li class="${a.admitted ? "ok" : "no"}" data-op="${esc(a.op)}"><span class="bk-act-mark" aria-hidden="true">${a.admitted ? "✓" : "✕"}</span><div><p>${esc(a.what)} <code>${esc(a.op)}</code></p>${a.admitted ? "" : `<p class="bk-act-why"><b>${esc(a.code ?? "")} ${esc(a.kind ?? "")}</b> ${esc(a.message ?? "")}</p>`}</div></li>`,
    )
    .join("")}</ol>`;

  const issuance = r.issuance as { what: string; issued: boolean; error?: string }[];
  issueEl.innerHTML = `<p class="micro">Tokens fa-policy refuses to issue under this template</p><ul class="bk-issue">${issuance
    .map(
      (i) =>
        `<li class="${i.issued ? "ok" : "no"}"><b>${esc(i.what)}</b><span>${esc(i.error ?? "issued")}</span>${
          i.what === "Held by an agent"
            ? "<small>Every template except Agent and Preparer needs a human operator; fa-policy reports this with its general operator-kind message.</small>"
            : ""
        }</li>`,
    )
    .join("")}</ul>`;

  // Hovering an act lights its op's column.
  actsEl.addEventListener("pointerover", (event) => {
    const li = (event.target as Element).closest<HTMLElement>("[data-op]");
    const op = li?.dataset.op ?? "";
    if (op === hot || !ops.includes(op)) return;
    hot = op;
    draw(width);
  });
}
