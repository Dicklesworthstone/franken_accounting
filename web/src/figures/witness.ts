/**
 * Recipient-owned witness quorums, checked by the unchanged fa-verify over its own frozen test vectors:
 * a checkpoint signed by a publisher, three witnesses and one outsider. Dropping a signer removes its
 * row with the engine's `proof.cosign` op (the rows sit outside the signed body); the continuity panel
 * runs `fa-verify witness --previous ... --consistency ...` against six candidates, every one of them
 * carrying five valid signatures.
 */
import { call, verify } from "../client/engine";
import { $, $$, embedded, esc, onWidth, seen, seg, toggle } from "./lib";
import { bytesOf, fetchBytes, hexOf } from "./_proof-util";

interface Candidate {
  label: string;
  says: string;
  seq: number;
  leaves: number;
  cp: string;
  proof: string;
}
interface Data {
  book: string;
  branch: string;
  policy: string;
  keys: Record<string, string>;
  pin: string;
  candidates: Record<string, Candidate>;
}
interface Row {
  name: string;
  id: string;
  at: number;
  len: number;
  kept: boolean;
}
interface Out {
  verified?: boolean;
  message?: string;
  checkpoint?: { through_seq: string; leaf_count: string; root: string; body_digest: string };
  anchor?: { required_witnesses: number; configured_witnesses: number };
  checks?: { name: string; status: string }[];
  witnesses?: string[];
  not_judged_signers?: string[];
  continuity?: string;
  not_checked?: string[];
  pin_written?: boolean;
}

const CHECK_TEXT: Record<string, string> = {
  expected_book_and_branch: "The checkpoint is for the book and branch you expected",
  expected_policy_id: "It binds the witness policy ID you expected",
  publisher_signature: "The publisher’s key signed it",
  all_configured_signatures: "Every signature by a configured key verifies",
  distinct_witness_quorum: "Enough distinct configured witnesses signed",
  same_recipient_policy: "Both checkpoints satisfy the same policy",
  append_only_consistency: "The new tree extends the pinned one",
  same_sequence_body_identity: "No second body at a sequence already pinned",
};

export default async function (root: HTMLElement) {
  const data = embedded<Data>(root, "witness");
  const verdictEl = $(root, "[data-verdict]");
  const checksEl = $(root, "[data-checks]");
  const lineEl = $(root, "[data-line]");
  const cmdEl = $(root, "[data-cmd]");
  const pinBody = $(root, "[data-pinbody]");
  const files = new Map<string, Uint8Array>();
  const keep = new Set(Object.keys(data.keys));
  let quorum = 2;
  let forge = false;
  let rows: Row[] = [];
  let token = 0;
  let pinDigest = "";
  const results = new Map<string, Out & { code: number }>();
  let focusCand = "extended";

  const get = async (url: string) => {
    if (!files.has(url)) files.set(url, await fetchBytes(url));
    return files.get(url)!;
  };
  const policyArgs = () => [
    "--expect-book",
    data.book,
    "--expect-branch",
    data.branch,
    "--expect-policy",
    data.policy,
    "--publisher-key",
    data.keys.publisher!,
    "--witness-key",
    data.keys.witness_a!,
    "--witness-key",
    data.keys.witness_b!,
    "--witness-key",
    data.keys.witness_c!,
    "--quorum",
    String(quorum),
  ];
  const showCmd = (head: string[]) => {
    const all = [...head, ...policyArgs(), "--json"];
    cmdEl.innerHTML = `<span class="c">$</span> fa-verify ${all.map((a) => (a.length > 40 ? `<span class="h" title="${a}">${a.slice(0, 8)}…</span>` : esc(a))).join(" ")}`;
  };

  /** The pinned checkpoint, with only the chosen signers' rows, and witness B's corrupted if asked. */
  const checkpoint = async () => {
    const pin = await get(data.pin);
    const reply = await call("proof.cosign", { checkpoint: hexOf(pin), keys: Object.entries(data.keys), keep: [...keep] });
    if (!reply.ok) throw Error(reply.error);
    rows = reply.rows as Row[];
    const bytes = bytesOf(reply.bytes as string);
    if (forge && keep.has("witness_b")) {
      // Walk the kept rows in order to find witness B's, then flip a bit inside its signature.
      let at = (reply.body_bytes as number) + 4;
      for (const r of rows.filter((x) => x.kept)) {
        if (r.name === "witness_b") bytes[at + r.len - 20]! ^= 1;
        at += r.len;
      }
    }
    return bytes;
  };

  const drawSigners = () => {
    for (const b of $$<HTMLButtonElement>(root, "[data-signer]")) {
      const id = b.dataset.signer!;
      const row = rows.find((r) => r.name === id);
      b.setAttribute("aria-pressed", String(keep.has(id)));
      b.classList.toggle("forged", forge && id === "witness_b" && keep.has(id));
      $(b, "[data-mark]").textContent = row ? `key id ${row.id.slice(0, 8)}…` : "";
    }
  };

  const main = async () => {
    const mine = ++token;
    drawSigners();
    verdictEl.innerHTML = `<p class="micro">fa-verify witness</p><p class="wtn-big">Checking…</p>`;
    try {
      const bytes = await checkpoint();
      drawSigners();
      const r = await verify(["witness", "--checkpoint", "/data/candidate.cp", ...policyArgs(), "--json"], new Map([["candidate.cp", bytes]]));
      if (mine !== token) return;
      const out = (r.json ?? {}) as Out;
      const good = r.code === 0 && out.verified === true;
      const counted = out.witnesses?.length ?? 0;
      if (good && !pinDigest) {
        pinDigest = out.checkpoint!.body_digest;
        pinBody.textContent = `${pinDigest.slice(0, 8)}…`;
        pinBody.title = pinDigest;
      }
      verdictEl.className = `wtn-verdict ${good ? "good" : "bad"}`;
      verdictEl.innerHTML = `<p class="micro">fa-verify witness · ${keep.size} of 5 signatures present · quorum ${quorum} of 3</p><p class="wtn-big ${good ? "ok-text" : "no-text"}">${good ? "verified" : "refused"}</p><p class="wtn-say">${
        good
          ? `Publisher and ${counted} configured witness${counted === 1 ? "" : "es"} verified${out.not_judged_signers?.length ? `; ${out.not_judged_signers.length} signer outside the policy reported, not counted` : ""}. Exit ${r.code}, ${r.ms.toFixed(0)} ms.`
          : `In the verifier’s words: “${esc(out.message ?? String(r.stderr).slice(0, 200))}”. Exit ${r.code}.`
      }</p>`;
      checksEl.innerHTML = good
        ? (out.checks ?? []).map((c) => `<li class="${c.status === "pass" ? "ok" : "bad"}"><b>${c.status === "pass" ? "✓" : "✗"}</b>${esc(CHECK_TEXT[c.name] ?? c.name)}<code>${esc(c.name)}</code></li>`).join("") +
          `<li class="nc"><b>·</b>Not established, by its own report: ${esc((out.not_checked ?? []).map((x) => x.replaceAll("_", " ")).join(", "))}</li>`
        : `<li class="nc"><b>·</b>On a refusal fa-verify prints only its reason and exits 8, so there is no list of checks.</li>`;
      showCmd(["witness", "--checkpoint", "pinned.cp"]);
    } catch (error) {
      verdictEl.innerHTML = `<p class="no-text">${esc(String(error))}</p>`;
    }
  };

  /** One candidate against the retained pin: the same policy, the pin's body digest and a consistency proof. */
  const continuity = async (id: string) => {
    const c = data.candidates[id]!;
    const [pin, cp, proof] = await Promise.all([get(data.pin), get(c.cp), get(c.proof)]);
    const fs = new Map([
      ["pinned.cp", pin],
      ["candidate.cp", cp],
      ["consistency.proof", proof],
    ]);
    const r = await verify(
      ["witness", "--checkpoint", "/data/candidate.cp", ...policyArgs(), "--previous", "/data/pinned.cp", "--expect-previous-body", pinDigest, "--consistency", "/data/consistency.proof", "--json"],
      fs,
    );
    results.set(id, { ...((r.json ?? {}) as Out), code: r.code });
  };

  /**
   * One lane per candidate: where its sequence sits against the pin at 7, and what the verifier said.
   * On a phone the label and the result move above each lane, so the axis keeps the full width.
   */
  let narrow = false;
  const drawLine = () => {
    const W = narrow ? 400 : 1000;
    const L = narrow ? 16 : 250;
    const ROW = narrow ? 46 : 30;
    const TOPY = 34;
    const x = (seq: number) => (narrow ? L + ((seq - 6.5) / 4) * (W - L - 24) : L + ((seq - 6.6) / 3.4) * (W - L - 190));
    const list = Object.entries(data.candidates);
    const H = TOPY + list.length * ROW + 26;
    const ticks = [7, 8, 9, 10]
      .map((q) => `<line class="tk" x1="${x(q)}" y1="${TOPY - 8}" x2="${x(q)}" y2="${H - 22}"/><text class="tl" x="${x(q)}" y="${H - 6}">${q}</text>`)
      .join("");
    const lanes = list
      .map(([id, c], row) => {
        const r = results.get(id);
        const cls = r ? (r.verified ? "ok" : "bad") : "";
        const y = TOPY + row * ROW + (narrow ? ROW - 12 : ROW / 2);
        const word = !r ? "" : r.verified ? "advanced" : "refused";
        const result = `${c.leaves} ${c.leaves === 1 ? "leaf" : "leaves"}${word ? ` · ${word}` : ""}`;
        const arrow = c.seq > 7 ? `<line class="ar" x1="${x(7) + 8}" y1="${y}" x2="${x(c.seq) - 10}" y2="${y}"/>` : "";
        const text = narrow
          ? `<text class="lb" x="${L}" y="${y - 16}" text-anchor="start">${esc(c.label)}</text><text class="rs" x="${W - 8}" y="${y - 16}" text-anchor="end">${result}</text>`
          : `<text class="lb" x="${L - 18}" y="${y + 4}">${esc(c.label)}</text><text class="rs" x="${x(c.seq) + 14}" y="${y + 4}">${result}</text>`;
        return `<g class="wc ${cls}${id === focusCand ? " sel" : ""}" data-cand="${id}"><rect class="hit" x="0" y="${TOPY + row * ROW}" width="${W}" height="${ROW}"/>${text}${arrow}<circle cx="${x(c.seq)}" cy="${y}" r="7"/></g>`;
      })
      .join("");
    lineEl.innerHTML = `<svg class="${narrow ? "narrow" : ""}" viewBox="0 0 ${W} ${H}" role="img" aria-label="Six candidate checkpoints by sequence number, against the pin at sequence 7">${ticks}<g class="pin"><line x1="${x(7)}" y1="${TOPY - 8}" x2="${x(7)}" y2="${H - 22}"/><rect x="${x(7) - 50}" y="2" width="100" height="22" rx="7"/><text x="${x(7)}" y="17">pin · 1 leaf</text></g>${lanes}${narrow ? "" : `<text class="tl ax" x="${L - 18}" y="${H - 6}">sequence</text>`}</svg>`;
  };
  onWidth(lineEl, (w) => {
    narrow = w < 560;
    drawLine();
  });
  const drawCands = () => {
    for (const b of $$<HTMLButtonElement>(root, "[data-cand]")) {
      if (b.tagName !== "BUTTON") continue;
      const id = b.dataset.cand!;
      const r = results.get(id);
      b.classList.toggle("ok", !!r?.verified);
      b.classList.toggle("bad", !!r && !r.verified);
      b.classList.toggle("sel", id === focusCand);
      $(b, "[data-res]").textContent = !r ? "Not checked" : r.verified ? `✓ ${r.continuity ?? "advanced"} · next pin ${r.checkpoint?.body_digest.slice(0, 8)}…` : `✗ ${r.message ?? `exit ${r.code}`}`;
    }
    drawLine();
  };
  const checkAll = async () => {
    if (!pinDigest) return;
    const mine = token;
    await Promise.all(Object.keys(data.candidates).map(continuity));
    if (mine === token) drawCands();
  };
  root.addEventListener("click", (e) => {
    const t = (e.target as Element).closest<HTMLElement>("[data-cand]");
    if (!t) return;
    focusCand = t.dataset.cand!;
    showCmd(["witness", "--checkpoint", `${focusCand}.cp`, "--previous", "pinned.cp", "--expect-previous-body", pinDigest || "<body>", "--consistency", `${focusCand}.proof`]);
    drawCands();
  });

  root.addEventListener("click", (e) => {
    const b = (e.target as Element).closest<HTMLButtonElement>("[data-signer]");
    if (!b) return;
    const id = b.dataset.signer!;
    if (keep.has(id)) keep.delete(id);
    else keep.add(id);
    void main();
  });
  seg(root, "quorum", (v) => {
    quorum = Number(v);
    void main().then(checkAll);
  });
  toggle(root, "forge", (on) => {
    forge = on;
    void main();
  });

  seen(root, () => void main().then(checkAll));
}
