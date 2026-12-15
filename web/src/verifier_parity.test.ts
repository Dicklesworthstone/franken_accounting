import { describe, expect, test } from "bun:test";
import { createHash } from "node:crypto";
import { existsSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";
import { gunzipSync } from "node:zlib";
import { run } from "./client/wasi";

const WEB_ROOT = resolve(import.meta.dir, "..");
const REPO_ROOT = resolve(WEB_ROOT, "..");
const FIXTURE_DIR = join(REPO_ROOT, "examples", "public_ledger", "university_source_bound");
const VERIFY_WASM_PATH = join(WEB_ROOT, "engine", "dist", "fa-verify.wasm");
const WEB_WASM_PATH = join(WEB_ROOT, "engine", "dist", "fa-web.wasm");

interface ManifestFile {
  name: string;
  bytes: number;
  sha256: string;
  gzip_name: string;
  gzip_bytes: number;
  gzip_sha256: string;
}

interface PublicManifest {
  trusted_fixture_public_key: string;
  expected_certificate: string;
  files: ManifestFile[];
  verification: {
    fresh_decompression_recheck: {
      checks_passed: number;
      verdict: string;
    };
  };
}

function sha256Hex(data: Uint8Array): string {
  return createHash("sha256").update(data).digest("hex");
}

function toHex(data: Uint8Array): string {
  return Buffer.from(data).toString("hex");
}

function loadVerifiedFixture(): {
  manifest: PublicManifest;
  files: Map<string, Uint8Array>;
} {
  const manifest = JSON.parse(
    readFileSync(join(FIXTURE_DIR, "manifest.json"), "utf8"),
  ) as PublicManifest;
  const files = new Map<string, Uint8Array>();
  for (const item of manifest.files) {
    const packed = new Uint8Array(readFileSync(join(FIXTURE_DIR, item.gzip_name)));
    expect(packed.byteLength).toBe(item.gzip_bytes);
    expect(sha256Hex(packed)).toBe(item.gzip_sha256);
    const raw = new Uint8Array(gunzipSync(packed));
    expect(raw.byteLength).toBe(item.bytes);
    expect(sha256Hex(raw)).toBe(item.sha256);
    files.set(item.name, raw);
  }
  return { manifest, files };
}

function findNativeFaVerify(): string | null {
  const envPath = process.env.FA_VERIFY_BIN;
  if (envPath && existsSync(envPath)) return envPath;
  for (const rel of [
    "target/debug/fa-verify",
    "target/release/fa-verify",
  ]) {
    const candidate = join(REPO_ROOT, rel);
    if (existsSync(candidate)) return candidate;
  }
  return null;
}

function runNativeFaVerify(
  bin: string,
  files: Map<string, Uint8Array>,
  key: string,
  expectCert: string,
): { code: number; stdout: string; stderr: string } {
  const workDir = mkdtempSync(join(tmpdir(), "fa-web-parity-"));
  try {
    for (const [name, data] of files.entries()) {
      writeFileSync(join(workDir, name), data);
    }
    const proc = Bun.spawnSync([
      bin,
      "report",
      join(workDir, "report.fab"),
      "--key",
      key,
      "--checkpoint",
      join(workDir, "checkpoint.bin"),
      "--receipt",
      join(workDir, "report.receipt"),
      "--expect",
      expectCert,
      "--json",
    ]);
    return {
      code: proc.exitCode,
      stdout: new TextDecoder().decode(proc.stdout),
      stderr: new TextDecoder().decode(proc.stderr),
    };
  } finally {
    rmSync(workDir, { recursive: true, force: true });
  }
}

describe("fa-web & fa-verify WASM parity against native fa-verify (fa-r8zg.11)", () => {
  test("web/engine enforces #![forbid(unsafe_code)] with zero unsafe tokens", () => {
    const mainRs = readFileSync(join(WEB_ROOT, "engine", "src", "main.rs"), "utf8");
    expect(mainRs).toContain("#![forbid(unsafe_code)]");
    const withoutForbid = mainRs.replaceAll("#![forbid(unsafe_code)]", "");
    expect(/\bunsafe\b/.test(withoutForbid)).toBe(false);
    const cargoToml = readFileSync(join(WEB_ROOT, "engine", "Cargo.toml"), "utf8");
    expect(cargoToml).toContain('unsafe_code = "forbid"');
  });

  test("golden public ledger report matches manifest & native fa-verify bit-for-bit, and rejects 3 planted tampers", async () => {
    expect(existsSync(VERIFY_WASM_PATH)).toBe(true);
    const { manifest, files } = loadVerifiedFixture();
    const verifyModule = await WebAssembly.compile(readFileSync(VERIFY_WASM_PATH));

    const args = [
      "report",
      "/data/report.fab",
      "--key",
      manifest.trusted_fixture_public_key,
      "--checkpoint",
      "/data/checkpoint.bin",
      "--receipt",
      "/data/report.receipt",
      "--expect",
      manifest.expected_certificate,
      "--json",
    ];

    const wasmGolden = await run(verifyModule, { args, files });
    const wasmStdout = new TextDecoder().decode(wasmGolden.stdout);
    expect(wasmGolden.code).toBe(0);
    expect(wasmGolden.stderr).toBe("");
    const parsedWasm = JSON.parse(wasmStdout) as {
      verdict?: string;
      checks?: Array<{ check: string; result: string }>;
      error?: unknown;
    };
    expect(parsedWasm.verdict).toBe(manifest.verification.fresh_decompression_recheck.verdict);
    expect(parsedWasm.error).toBeNull();
    expect(parsedWasm.checks?.length).toBe(
      manifest.verification.fresh_decompression_recheck.checks_passed,
    );
    expect(parsedWasm.checks?.every((c) => c.result === "pass")).toBe(true);

    const nativeBin = findNativeFaVerify();
    if (nativeBin) {
      const nativeGolden = runNativeFaVerify(
        nativeBin,
        files,
        manifest.trusted_fixture_public_key,
        manifest.expected_certificate,
      );
      expect(nativeGolden.code).toBe(wasmGolden.code);
      expect(nativeGolden.stdout).toBe(wasmStdout);
    }

    // Planted tamper control 1: flip 1 bit inside report.fab.
    const flippedBytes = new Uint8Array(files.get("report.fab")!);
    flippedBytes[Math.floor(flippedBytes.length / 2)]! ^= 0x01;
    const flippedFiles = new Map(files);
    flippedFiles.set("report.fab", flippedBytes);
    const wasmFlip = await run(verifyModule, { args, files: flippedFiles });
    expect(wasmFlip.code).toBe(8);
    if (nativeBin) {
      const nativeFlip = runNativeFaVerify(
        nativeBin,
        flippedFiles,
        manifest.trusted_fixture_public_key,
        manifest.expected_certificate,
      );
      expect(nativeFlip.code).toBe(wasmFlip.code);
      expect(nativeFlip.stdout).toBe(new TextDecoder().decode(wasmFlip.stdout));
    }

    // Planted tamper control 2: wrong expected certificate digest.
    const wrongExpect = "00".repeat(32);
    const wrongExpectArgs = [...args];
    wrongExpectArgs[wrongExpectArgs.indexOf("--expect") + 1] = wrongExpect;
    const wasmWrongExpect = await run(verifyModule, { args: wrongExpectArgs, files });
    expect(wasmWrongExpect.code).toBe(8);
    if (nativeBin) {
      const nativeWrongExpect = runNativeFaVerify(
        nativeBin,
        files,
        manifest.trusted_fixture_public_key,
        wrongExpect,
      );
      expect(nativeWrongExpect.code).toBe(wasmWrongExpect.code);
      expect(nativeWrongExpect.stdout).toBe(new TextDecoder().decode(wasmWrongExpect.stdout));
    }

    // Planted tamper control 3: untrusted public signer key.
    const wrongKey = "11".repeat(32);
    const wrongKeyArgs = [...args];
    wrongKeyArgs[wrongKeyArgs.indexOf("--key") + 1] = wrongKey;
    const wasmWrongKey = await run(verifyModule, { args: wrongKeyArgs, files });
    expect(wasmWrongKey.code).toBe(8);
    if (nativeBin) {
      const nativeWrongKey = runNativeFaVerify(
        nativeBin,
        files,
        wrongKey,
        manifest.expected_certificate,
      );
      expect(nativeWrongKey.code).toBe(wasmWrongKey.code);
      expect(nativeWrongKey.stdout).toBe(new TextDecoder().decode(wasmWrongKey.stdout));
    }
  });

  test("fa-web.wasm proof.view verifies real inclusion proofs and rejects a flipped leaf byte", async () => {
    expect(existsSync(WEB_WASM_PATH)).toBe(true);
    const { manifest, files } = loadVerifiedFixture();
    const webModule = await WebAssembly.compile(readFileSync(WEB_WASM_PATH));

    const fabHex = toHex(files.get("report.fab")!);
    const cpHex = toHex(files.get("checkpoint.bin")!);

    const okReq = JSON.stringify({
      op: "proof.view",
      fab: fabHex,
      checkpoint: cpHex,
      key: manifest.trusted_fixture_public_key,
      pick: [0, 1],
    });
    const okRes = await run(webModule, { stdin: okReq });
    expect(okRes.code).toBe(0);
    const okJson = JSON.parse(new TextDecoder().decode(okRes.stdout)) as {
      ok: boolean;
      proofs?: Array<{ i: number; ok: boolean; error: string | null }>;
      error?: string;
    };
    expect(okJson.ok).toBe(true);
    expect(okJson.proofs?.length).toBe(2);
    expect(okJson.proofs?.every((p) => p.ok === true && p.error === null)).toBe(true);

    const flipReq = JSON.stringify({
      op: "proof.view",
      fab: fabHex,
      checkpoint: cpHex,
      key: manifest.trusted_fixture_public_key,
      pick: [0],
      flip: { leaf: 0, byte: 8 },
    });
    const flipRes = await run(webModule, { stdin: flipReq });
    expect(flipRes.code).toBe(0);
    const flipJson = JSON.parse(new TextDecoder().decode(flipRes.stdout)) as {
      ok: boolean;
      proofs?: Array<{ i: number; ok: boolean; error: string | null }>;
    };
    expect(flipJson.ok).toBe(true);
    expect(flipJson.proofs?.length).toBe(1);
    expect(flipJson.proofs?.[0]?.ok).toBe(false);
    expect(typeof flipJson.proofs?.[0]?.error).toBe("string");
    expect((flipJson.proofs?.[0]?.error ?? "").length).toBeGreaterThan(0);
  });

  test("fa-verify.wasm witness and --policy-file enforce policy contracts identically in browser WASI (fa-qtfd, fa-r8zg.11)", async () => {
    expect(existsSync(VERIFY_WASM_PATH)).toBe(true);
    const verifyModule = await WebAssembly.compile(readFileSync(VERIFY_WASM_PATH));

    const fixtureText = readFileSync(
      join(REPO_ROOT, "crates", "fa-verify", "tests", "fixtures", "checkpoint_witness_v1.txt"),
      "utf8",
    );
    const readVec = (name: string): Uint8Array => {
      const line = fixtureText
        .split("\n")
        .find((l) => l.startsWith(`${name} `));
      expect(line).toBeDefined();
      return new Uint8Array(Buffer.from(line!.slice(name.length + 1).trim(), "hex"));
    };

    const initialCp = readVec("initial");
    const publisherHex = toHex(readVec("publisher"));
    const witnessA = readVec("witness_a");
    const witnessAHex = toHex(witnessA);
    const witnessBHex = toHex(readVec("witness_b"));
    const witnessCHex = toHex(readVec("witness_c"));

    // 1. Real golden witnessed checkpoint passes 2-of-3 quorum verification in WASM.
    const files = new Map<string, Uint8Array>([["candidate.cp", initialCp]]);
    const manualArgs = [
      "witness",
      "--checkpoint",
      "/data/candidate.cp",
      "--expect-book",
      "11".repeat(16),
      "--expect-branch",
      "00".repeat(16),
      "--expect-policy",
      "55".repeat(32),
      "--publisher-key",
      publisherHex,
      "--witness-key",
      witnessAHex,
      "--witness-key",
      witnessBHex,
      "--witness-key",
      witnessCHex,
      "--quorum",
      "2",
      "--json",
    ];
    const manualRes = await run(verifyModule, { args: manualArgs, files });
    expect(manualRes.code).toBe(0);
    expect(manualRes.stderr).toBe("");

    // 2. Canonical fa:witness-policy:v1 binary file (1 anchor, quorum=1).
    const u16le = (n: number): number[] => [n & 0xff, (n >>> 8) & 0xff];
    const u32le = (n: number): number[] => [
      n & 0xff,
      (n >>> 8) & 0xff,
      (n >>> 16) & 0xff,
      (n >>> 24) & 0xff,
    ];
    const label = new TextEncoder().encode("witness-a");
    const justification = new TextEncoder().encode("browser wasm witness policy test");
    const policyBytes = new Uint8Array([
      ...u16le(1), // version
      ...new Array<number>(16).fill(0x11), // book_id
      ...new Array<number>(16).fill(0x00), // branch_id
      ...u32le(0), // generation
      0, // previous_policy_oid = None
      ...u16le(1), // quorum
      ...u32le(1), // anchor_count
      ...witnessA,
      ...u32le(label.length),
      ...label,
      0, // overlap_through_seq = None
      ...u32le(justification.length),
      ...justification,
    ]);
    const policyFiles = new Map<string, Uint8Array>([
      ["candidate.cp", initialCp],
      ["active.policy", policyBytes],
    ]);

    // 2a. Mixing --policy-file with --quorum is refused exit 2.
    const mixedRes = await run(verifyModule, {
      args: [
        "witness",
        "--checkpoint",
        "/data/candidate.cp",
        "--expect-book",
        "11".repeat(16),
        "--expect-branch",
        "00".repeat(16),
        "--publisher-key",
        publisherHex,
        "--policy-file",
        "/data/active.policy",
        "--quorum",
        "1",
        "--json",
      ],
      files: policyFiles,
    });
    expect(mixedRes.code).toBe(2);

    // 2b. Wrong --expect-policy pin refuses exit 2 before checkpoint verification.
    const badPinRes = await run(verifyModule, {
      args: [
        "witness",
        "--checkpoint",
        "/data/candidate.cp",
        "--expect-book",
        "11".repeat(16),
        "--expect-branch",
        "00".repeat(16),
        "--publisher-key",
        publisherHex,
        "--policy-file",
        "/data/active.policy",
        "--expect-policy",
        "55".repeat(32),
        "--json",
      ],
      files: policyFiles,
    });
    expect(badPinRes.code).toBe(2);

    // 2c. Valid --policy-file decodes cleanly and rejects the fixture's mismatched
    //     witness_policy_oid (55..55 != decoded policy_oid) with exit 8.
    const mismatchRes = await run(verifyModule, {
      args: [
        "witness",
        "--checkpoint",
        "/data/candidate.cp",
        "--expect-book",
        "11".repeat(16),
        "--expect-branch",
        "00".repeat(16),
        "--publisher-key",
        publisherHex,
        "--policy-file",
        "/data/active.policy",
        "--json",
      ],
      files: policyFiles,
    });
    const mismatchStdout = new TextDecoder().decode(mismatchRes.stdout);
    expect(mismatchRes.code).toBe(8);
    expect(mismatchStdout).toContain("witness policy ID");

    // 2d. Bit-for-bit parity against native fa-verify when built locally.
    const nativeBin = findNativeFaVerify();
    if (nativeBin) {
      const workDir = mkdtempSync(join(tmpdir(), "fa-web-witness-parity-"));
      try {
        writeFileSync(join(workDir, "candidate.cp"), initialCp);
        writeFileSync(join(workDir, "active.policy"), policyBytes);
        const proc = Bun.spawnSync([
          nativeBin,
          "witness",
          "--checkpoint",
          join(workDir, "candidate.cp"),
          "--expect-book",
          "11".repeat(16),
          "--expect-branch",
          "00".repeat(16),
          "--publisher-key",
          publisherHex,
          "--policy-file",
          join(workDir, "active.policy"),
          "--json",
        ]);
        expect(proc.exitCode).toBe(mismatchRes.code);
        expect(new TextDecoder().decode(proc.stdout)).toBe(mismatchStdout);
      } finally {
        rmSync(workDir, { recursive: true, force: true });
      }
    }
  });
});
