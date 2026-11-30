//! Ops for chapter 05 Proof, each named `proof.<op>`. Only this chapter's
//! figures call them. Every check here is `fa-verify`'s own library code
//! (`verify_checkpoint`, `verify_prefix`, `verify_inclusion`, the tree and
//! `signer_key_id`); this module only finds bytes and frames them.
//!
//! - `proof.view`: the producer's side of a partial view. From a real report
//!   bundle's complete signed prefix it cuts one canonical
//!   `fa:acc-inclusion-proof:v1` file per requested leaf, the format
//!   `fa-verify inclusion` reads, and checks each with the library.
//! - `proof.cosign`: the signature rows of a signed checkpoint, named by the
//!   keys the caller knows, and the same checkpoint keeping only some rows
//!   (the rows sit outside the signed body, so the rest stay valid).
//! - `proof.layout`: where each section of a v1.0 evidence bundle sits, so a
//!   page can flip a bit inside one named part.
//! - `proof.digests`: `fa-gen` scenario books and their BLAKE3 corpus digests,
//!   many at once and without the books themselves, for the determinism grid.
//! - `proof.history`: today's accumulator over a list of leaf texts, checked
//!   against roots published earlier: `consistent` decides whether each
//!   published root is a prefix of today's log, and an inclusion path is
//!   rebuilt against the root of the checkpoint that covers the leaf.

use crate::json::{Json, Out};
use crate::{R, hex};
use fa_verify::checkpoint::signer_key_id;
use fa_verify::codec::Writer;
use fa_verify::tree::{leaf_hash, root_of};
use fa_verify::{verify_checkpoint, verify_inclusion, verify_prefix};

const PREFIX_TAG: &[u8] = b"fa:acc-prefix-proof:v1";
const INCLUSION_TAG: &[u8] = b"fa:acc-inclusion-proof:v1";
/// The signed checkpoint body before its two optional digests (plan §13.2).
const CHECKPOINT_FIXED: usize = 2 + 2 + 80 + 3 * 32;

/// Runs `op` if it belongs to this chapter.
pub fn handle(op: &str, req: &Json, out: &mut Out) -> Option<R> {
    match op {
        "proof.view" => Some(view(req, out)),
        "proof.cosign" => Some(cosign(req, out)),
        "proof.layout" => Some(layout(req, out)),
        "proof.digests" => Some(digests(req, out)),
        "proof.history" => Some(history(req, out)),
        _ => None,
    }
}

fn unhex(req: &Json, key: &str) -> Result<Vec<u8>, String> {
    let text = req.str(key).ok_or_else(|| format!("`{key}` is required"))?;
    if text.len() % 2 != 0 {
        return Err(format!("`{key}` has an odd number of hex digits"));
    }
    (0..text.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&text[i..i + 2], 16).map_err(|_| format!("`{key}` is not hex")))
        .collect()
}

fn key32(text: &str) -> Result<[u8; 32], String> {
    let bytes: Vec<u8> = (0..text.len())
        .step_by(2)
        .filter_map(|i| text.get(i..i + 2).and_then(|h| u8::from_str_radix(h, 16).ok()))
        .collect();
    <[u8; 32]>::try_from(bytes.as_slice()).map_err(|_| "a key is 64 hex digits".to_string())
}

/// A little-endian cursor over canonical bytes.
struct Cur<'a> {
    b: &'a [u8],
    p: usize,
}

impl<'a> Cur<'a> {
    fn take(&mut self, n: usize) -> Result<&'a [u8], String> {
        let end = self.p.checked_add(n).filter(|&e| e <= self.b.len()).ok_or("truncated")?;
        let s = &self.b[self.p..end];
        self.p = end;
        Ok(s)
    }
    fn u8(&mut self) -> Result<u8, String> {
        Ok(self.take(1)?[0])
    }
    fn u32(&mut self) -> Result<usize, String> {
        let s = self.take(4)?;
        Ok(u32::from_le_bytes([s[0], s[1], s[2], s[3]]) as usize)
    }
    fn u64(&mut self) -> Result<u64, String> {
        let s = self.take(8)?;
        let mut a = [0u8; 8];
        a.copy_from_slice(s);
        Ok(u64::from_le_bytes(a))
    }
    fn bytes(&mut self) -> Result<&'a [u8], String> {
        let n = self.u32()?;
        self.take(n)
    }
}

fn checkpoint_facts(out: &mut Out, signed: &fa_verify::SignedCheckpoint, bytes: usize) {
    let c = &signed.checkpoint;
    out.obj_at("checkpoint")
        .s("book", &hex(&c.book_id))
        .s("branch", &hex(&c.branch_id))
        .n("through_seq", c.through_seq as i64)
        .n("leaf_count", c.leaf_count as i64)
        .s("root", &hex(&c.root))
        .s("oid", &hex(&signed.oid))
        .s("body_digest", &hex(&signed.body_digest))
        .n("bytes", bytes as i64)
        .arr_at("signed_by");
    for k in &signed.signed_by {
        out.item_s(&hex(k));
    }
    out.end_arr().end_obj();
}

/// The producer's side of a partial view over a real report bundle.
///
/// Request: `{fab, checkpoint, key, pick: [leaf index], flip?: {leaf, byte}}`, all bytes as hex.
/// The checkpoint's signature is checked under `key`, the bundle's complete prefix is checked
/// against the signed root (`verify_prefix`: every leaf, in order), and for each picked leaf a
/// canonical inclusion proof is cut: the checkpoint, the leaf index, the leaf's envelope and its
/// audit path, and no other leaf. Each is checked with `verify_inclusion` against the signed
/// checkpoint. `flip` changes one bit of one picked envelope after its path was cut, the way a
/// recipient would receive a corrupted or altered record.
fn view(req: &Json, out: &mut Out) -> R {
    let fab = unhex(req, "fab")?;
    let cp_bytes = unhex(req, "checkpoint")?;
    let key = key32(req.str("key").ok_or("`key` is required")?)?;
    let signed = verify_checkpoint(&cp_bytes, &[key]).map_err(|e| format!("checkpoint: {e}"))?;
    let cp = signed.checkpoint;

    // The bundle carries its complete prefix as bytes(PrefixProof); find it by its format tag.
    let mut needle = (PREFIX_TAG.len() as u32).to_le_bytes().to_vec();
    needle.extend_from_slice(PREFIX_TAG);
    let at = fab
        .windows(needle.len())
        .position(|w| w == needle.as_slice())
        .ok_or("this bundle carries no prefix proof")?;
    let len = at
        .checked_sub(4)
        .map(|s| u32::from_le_bytes([fab[s], fab[s + 1], fab[s + 2], fab[s + 3]]) as usize)
        .ok_or("no length before the prefix proof")?;
    let proof = fab.get(at..at + len).ok_or("the prefix proof is truncated")?;
    let prefix = verify_prefix(proof, &cp).map_err(|e| format!("prefix: {e}"))?;

    let mut c = Cur { b: proof, p: needle.len() + 80 };
    let n = c.u32()?;
    let mut raw = Vec::with_capacity(n);
    for _ in 0..n {
        raw.push(c.bytes()?);
    }
    let leaves: Vec<[u8; 32]> = raw.iter().map(|e| leaf_hash(e)).collect();
    if root_of(&leaves) != cp.root {
        return Err("the prefix does not hash to the signed root".into());
    }

    checkpoint_facts(out, &signed, cp_bytes.len());
    out.n("fab_bytes", fab.len() as i64).n("prefix_bytes", proof.len() as i64);
    out.arr_at("leaves");
    for (e, bytes) in prefix.envelopes.iter().zip(&raw) {
        out.obj()
            .n("k", i64::from(e.kind))
            .n("c", i64::from(e.class))
            .n("s", e.commit_seq as i64)
            .n("o", i64::from(e.within_commit_ordinal))
            .opt_n("d", e.effective_day.map(i64::from))
            .n("n", bytes.len() as i64)
            .s("h", &hex(&leaf_hash(bytes)))
            .arr_at("a");
        for a in &e.account_vids {
            out.item_s(&format!("{a:032x}"));
        }
        out.end_arr().arr_at("u");
        for u in &e.unit_ids {
            out.item_n(i64::from(*u));
        }
        out.end_arr().end_obj();
    }
    out.end_arr();

    let mut picks: Vec<usize> = req
        .arr("pick")
        .iter()
        .filter_map(Json::as_i128)
        .filter_map(|i| usize::try_from(i).ok())
        .filter(|&i| i < raw.len())
        .collect();
    picks.sort_unstable();
    picks.dedup();
    if picks.len() > 64 {
        return Err("at most 64 leaves in one view".into());
    }
    let flip = req.get("flip").and_then(|f| {
        Some((
            usize::try_from(f.int("leaf")?).ok()?,
            usize::try_from(f.int("byte")?).ok()?,
        ))
    });
    out.arr_at("proofs");
    for &i in &picks {
        let path = crate::path(i, &leaves);
        let mut envelope = raw[i].to_vec();
        if let Some((leaf, byte)) = flip
            && leaf == i
        {
            let b = byte % envelope.len();
            envelope[b] ^= 1;
        }
        let mut w = Writer::default();
        w.bytes(INCLUSION_TAG)
            .fixed(&cp.encode())
            .u64(i as u64)
            .bytes(&envelope)
            .u8(0)
            .count(path.len());
        for h in &path {
            w.fixed(h);
        }
        let checked = verify_inclusion(&w.buf, &cp);
        out.obj()
            .n("i", i as i64)
            .n("bytes", w.buf.len() as i64)
            .s("proof", &hex(&w.buf))
            .arr_at("path");
        for h in &path {
            out.item_s(&hex(h));
        }
        out.end_arr().b("ok", checked.is_ok());
        match checked {
            Ok(_) => out.null("error"),
            Err(e) => out.s("error", &e.to_string()),
        };
        out.end_obj();
    }
    out.end_arr();
    Ok(())
}

/// The signature rows of a v1 signed checkpoint, named, and the checkpoint keeping some of them.
///
/// Request: `{checkpoint, keys: [[name, public key hex], ...], keep: [name, ...]}`. A row whose
/// signer is not among `keys` is named `unknown`. The rows are outside the signed body
/// (plan §13.2), so dropping one leaves every other signature valid; nothing is re-signed.
fn cosign(req: &Json, out: &mut Out) -> R {
    let bytes = unhex(req, "checkpoint")?;
    let mut names: Vec<(String, [u8; 32])> = Vec::new();
    for pair in req.arr("keys") {
        if let Json::Arr(items) = pair
            && let [Json::Str(name), Json::Str(k)] = items.as_slice()
        {
            names.push((name.clone(), signer_key_id(&key32(k)?)));
        }
    }
    let keep: Vec<&str> = req.arr("keep").iter().filter_map(Json::as_str).collect();
    let mut c = Cur { b: &bytes, p: 0 };
    c.take(CHECKPOINT_FIXED)?;
    for _ in 0..2 {
        match c.u8()? {
            0 => {}
            1 => {
                c.take(32)?;
            }
            t => return Err(format!("bad option tag {t}")),
        }
    }
    let body = c.p;
    let n = c.u32()?;
    let mut kept = bytes[..body].to_vec();
    let mut rows: Vec<Vec<u8>> = Vec::new();
    out.n("body_bytes", body as i64).arr_at("rows");
    for _ in 0..n {
        let start = c.p;
        let id = c.take(32)?;
        c.take(2)?;
        c.bytes()?;
        let name = names
            .iter()
            .find(|(_, k)| k.as_slice() == id)
            .map_or("unknown", |(n, _)| n.as_str());
        out.obj()
            .s("name", name)
            .s("id", &hex(id))
            .n("at", start as i64)
            .n("len", (c.p - start) as i64)
            .b("kept", keep.contains(&name))
            .end_obj();
        if keep.contains(&name) {
            rows.push(bytes[start..c.p].to_vec());
        }
    }
    out.end_arr();
    if c.p != bytes.len() {
        return Err("trailing bytes after the signature list".into());
    }
    kept.extend_from_slice(&(rows.len() as u32).to_le_bytes());
    for r in rows {
        kept.extend_from_slice(&r);
    }
    out.s("bytes", &hex(&kept));
    Ok(())
}

/// Named byte ranges of a v1.0 evidence bundle (`fa:bundle:v1`), following the format the
/// verifier documents in `fa_verify::bundle`, so a page can tamper with one named part.
fn layout(req: &Json, out: &mut Out) -> R {
    let bytes = unhex(req, "fab")?;
    let mut c = Cur { b: &bytes, p: 0 };
    let mut parts: Vec<(String, usize, usize)> = Vec::new();
    fn mark(parts: &mut Vec<(String, usize, usize)>, name: String, s: usize, e: usize) {
        if e > s {
            parts.push((name, s, e));
        }
    }
    let s = c.p;
    c.bytes()?;
    c.take(4)?;
    mark(&mut parts, "format".into(), s, c.p);
    let s = c.p;
    c.take(16 + 16 + 8 + 8 + 32)?;
    let scope = c.u8()?;
    let mut members: Vec<u64> = Vec::new();
    match scope {
        1 => {}
        2 => {
            c.take(16 + 4 + 4)?;
        }
        3 => {
            let n = c.u32()?;
            for _ in 0..n {
                members.push(c.u64()?);
            }
        }
        t => return Err(format!("unknown scope {t}")),
    }
    if c.u8()? == 1 {
        c.take(16)?;
    }
    mark(&mut parts, "manifest".into(), s, c.p);
    // The signed checkpoint: its body, then its signature rows.
    let cp = c.bytes()?;
    let cp_end = c.p;
    let cp_start = cp_end - cp.len();
    let mut k = Cur { b: cp, p: CHECKPOINT_FIXED };
    for _ in 0..2 {
        if k.u8()? == 1 {
            k.take(32)?;
        }
    }
    mark(&mut parts, "checkpoint body".into(), cp_start, cp_start + k.p);
    mark(&mut parts, "checkpoint signature".into(), cp_start + k.p + 4, cp_end);
    match scope {
        1 => {
            let s = c.p;
            c.bytes()?;
            mark(&mut parts, "prefix proof".into(), s + 4, c.p);
        }
        2 => {
            let s = c.p;
            c.bytes()?;
            mark(&mut parts, "scope proof".into(), s + 4, c.p);
        }
        _ => {
            let n = c.u32()?;
            for j in 0..n {
                let leaf = members.get(j).copied().unwrap_or(j as u64);
                let s = c.p;
                c.bytes()?;
                mark(&mut parts, format!("leaf {leaf} envelope"), s + 4, c.p);
                let m = c.u32()?;
                let s = c.p;
                c.take(32 * m)?;
                mark(&mut parts, format!("leaf {leaf} path"), s, c.p);
            }
        }
    }
    let n = c.u32()?;
    for _ in 0..n {
        let leaf = c.u64()?;
        c.take(4)?;
        let s = c.p;
        c.bytes()?;
        mark(&mut parts, format!("leaf {leaf} record"), s + 4, c.p);
        let stubs = c.u32()?;
        for d in 0..stubs {
            let s = c.p;
            c.take(32 + 1 + 8 + 32)?;
            mark(&mut parts, format!("leaf {leaf} document {} stub", d + 1), s, c.p);
            if c.u8()? == 1 {
                let s = c.p;
                c.bytes()?;
                mark(&mut parts, format!("leaf {leaf} document {} bytes", d + 1), s + 4, c.p);
            }
        }
    }
    let n = c.u32()?;
    for b in 0..n {
        c.bytes()?;
        c.take(2)?;
        let s = c.p;
        c.bytes()?;
        mark(&mut parts, format!("balance {b} proof"), s + 4, c.p);
    }
    let s = c.p;
    c.bytes()?;
    mark(&mut parts, "manifest_md".into(), s + 4, c.p);
    if c.p != bytes.len() {
        return Err("this layout reads format 1.0 bundles only".into());
    }
    out.n("bytes", bytes.len() as i64).arr_at("parts");
    for (name, s, e) in &parts {
        out.obj().s("name", name).n("start", *s as i64).n("end", *e as i64).end_obj();
    }
    out.end_arr();
    Ok(())
}

/// Corpus digests of `fa-gen` scenario books: `{runs: [[scenario, seed, scale], ...]}`.
/// Each book is generated in full (chart, parties, entries, legs, planted facts) and only its
/// digest and size leave the engine.
fn digests(req: &Json, out: &mut Out) -> R {
    use fa_gen::{GenConfig, ScenarioKind, generate};
    let runs = req.arr("runs");
    if runs.len() > 64 {
        return Err("at most 64 books in one call".into());
    }
    out.arr_at("books");
    for run in runs {
        let Json::Arr(items) = run else {
            return Err("each run is [scenario, seed, scale]".into());
        };
        let name = items.first().and_then(Json::as_str).ok_or("a run names its scenario")?;
        let kind = ScenarioKind::from_name(name).ok_or_else(|| format!("unknown scenario `{name}`"))?;
        let seed = items.get(1).and_then(Json::as_i128).unwrap_or(7);
        let scale = items.get(2).and_then(Json::as_i128).unwrap_or(1).clamp(1, 4);
        let corpus = generate(GenConfig::new(kind, seed as u64).with_scale(scale as usize));
        out.obj()
            .s("scenario", kind.slug())
            .n("seed", seed as i64)
            .n("scale", scale as i64)
            .n("entries", corpus.entries.len() as i64)
            .n("legs", corpus.entries.iter().map(|e| e.legs.len()).sum::<usize>() as i64)
            .s("digest", &hex(&corpus.corpus_digest().0))
            .end_obj();
    }
    out.end_arr();
    Ok(())
}

/// Today's tree over `leaves` (texts), against `checkpoints` the book published
/// earlier, each `{size, root}`. For every checkpoint the RFC 9162 consistency
/// proof is cut from today's leaves and `fa_verify::tree::consistent` is asked
/// whether the *published* root extends to today's: a rewritten entry inside a
/// published prefix makes it refuse. The inclusion path for `index` is rebuilt
/// with `root_from_inclusion` and compared with the published root of the
/// first checkpoint that covers it, or with today's root when none does.
fn history(req: &Json, out: &mut Out) -> R {
    use fa_verify::tree::{consistent, root_from_inclusion};
    let texts: Vec<&str> = req.arr("leaves").iter().filter_map(Json::as_str).collect();
    if texts.is_empty() || texts.len() > 64 {
        return Err("between 1 and 64 leaves".into());
    }
    let leaves: Vec<[u8; 32]> = texts.iter().map(|t| leaf_hash(t.as_bytes())).collect();
    let n = leaves.len();
    let root = root_of(&leaves);
    let mut published = Vec::new();
    for cp in req.arr("checkpoints") {
        let size = cp.int("size").filter(|s| *s >= 1 && (*s as usize) <= n).ok_or("a checkpoint's size is between 1 and today's leaf count")? as usize;
        let at = key32(cp.str("root").ok_or("a checkpoint names its published root")?)?;
        published.push((size, at));
    }
    out.s("root", &hex(&root));
    out.arr_at("leaves");
    for l in &leaves {
        out.item_s(&hex(l));
    }
    out.end_arr();
    out.arr_at("nodes");
    crate::node(out, &leaves, 0);
    out.end_arr();
    out.arr_at("checkpoints");
    for (size, at) in &published {
        let proof = crate::subproof(*size, &leaves, true);
        out.obj()
            .n("size", *size as i64)
            .s("published", &hex(at))
            .s("prefix_today", &hex(&root_of(&leaves[..*size])))
            .arr_at("path");
        for h in &proof {
            out.item_s(&hex(h));
        }
        out.end_arr()
            .b("consistent", consistent(*size as u64, n as u64, at, &root, &proof))
            .end_obj();
    }
    out.end_arr();
    let index = req.int("index").unwrap_or(0).max(0) as usize;
    if index < n {
        let cover = published.iter().position(|(size, _)| *size > index);
        let (size, against) = cover.map_or((n, root), |i| published[i]);
        let path = crate::path(index, &leaves[..size]);
        let rebuilt = root_from_inclusion(index as u64, size as u64, &leaves[index], &path);
        out.obj_at("proof").n("index", index as i64).opt_n("checkpoint", cover.map(|i| i as i64)).n("size", size as i64);
        out.arr_at("path");
        for h in &path {
            out.item_s(&hex(h));
        }
        out.end_arr()
            .opt_s("rebuilt", rebuilt.map(|r| hex(&r)).as_deref())
            .s("against", &hex(&against))
            .b("verified", rebuilt == Some(against))
            .end_obj();
    }
    Ok(())
}
