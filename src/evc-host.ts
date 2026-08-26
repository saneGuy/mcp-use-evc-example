import { spawn } from "node:child_process";

export interface EvcRequest {
  version: 1;
  bundle: string;
  request: {
    agent_name: string;
    project_key: string;
    program: string;
    model: string;
    granted_capabilities: string[];
  };
  now_unix: number;
}

type EvcVerdict =
  | { verdict: "allow"; kind?: "classical" | "zk" | "external"; consume_nonces?: Array<{ issuer_key: string; nonce: string; retain_until: number }> }
  | { verdict: "deny"; kind?: "classical" | "zk" | "external"; code: string; message: string; detail?: Record<string, unknown> };

export class EvcHostError extends Error {}

// EVC v1 §9 denial-code registry. Closed within wire version 1: a deny whose
// code is not in this set fails the §3.4 verdict schema and the host fails
// closed rather than relaying it (contract rev 2026-08-26; conformance vector
// host-deny-unknown-denial-code, vector set 0.6.0).
const DENIAL_CODES = new Set([
  "malformed_input",
  "unsupported_version",
  "invalid_bundle",
  "invalid_proof",
  "untrusted_root",
  "delegation_invalid",
  "invalid_signature",
  "request_mismatch",
  "model_mismatch",
  "unknown_capability",
  "scope_exceeded",
  "expired",
  "nonce_missing",
  "nonce_replayed",
  "internal_error",
]);

export type EvcNonce = {
  issuer_key: string;
  nonce: string;
  retain_until: number;
};

export async function askExternalVerifier(options: {
  command: string;
  args: string[];
  request: EvcRequest;
  timeoutMs?: number;
  maxStdoutBytes?: number;
  consumeNonces?: (nonces: EvcNonce[]) => boolean | Promise<boolean>;
}): Promise<EvcVerdict> {
  const timeoutMs = options.timeoutMs ?? 1_000;
  const maxStdoutBytes = options.maxStdoutBytes ?? 64 * 1024;

  return new Promise((resolve, reject) => {
    const child = spawn(options.command, options.args, {
      stdio: ["pipe", "pipe", "inherit"],
    });
    const chunks: Buffer[] = [];
    let bytes = 0;
    let settled = false;

    const finishError = (message: string) => {
      if (settled) return;
      settled = true;
      child.kill("SIGKILL");
      reject(new EvcHostError(message));
    };

    const timer = setTimeout(() => finishError("EVC verifier timeout"), timeoutMs);
    child.once("error", () => finishError("EVC verifier spawn error"));
    child.stdout.on("data", (chunk: Buffer) => {
      bytes += chunk.length;
      if (bytes > maxStdoutBytes) return finishError("EVC verifier output exceeded limit");
      chunks.push(chunk);
    });
    child.once("close", async (code, signal) => {
      clearTimeout(timer);
      if (settled) return;
      settled = true;
      if (signal !== null) return reject(new EvcHostError("EVC verifier killed by signal"));
      if (code !== 0) return reject(new EvcHostError("EVC verifier exited unsuccessfully"));

      let parsed: unknown;
      try {
        parsed = JSON.parse(Buffer.concat(chunks).toString("utf8"));
      } catch {
        return reject(new EvcHostError("EVC verifier returned malformed JSON"));
      }
      if (!isClosedVerdict(parsed)) return reject(new EvcHostError("EVC verifier returned an invalid verdict"));
      if (parsed.verdict === "allow" && parsed.consume_nonces !== undefined) {
        if (options.consumeNonces === undefined) {
          return reject(new EvcHostError("EVC nonce reservation is not configured"));
        }
        try {
          if (!(await options.consumeNonces(parsed.consume_nonces))) {
            return reject(new EvcHostError("EVC replay detected"));
          }
        } catch {
          return reject(new EvcHostError("EVC nonce reservation failed"));
        }
      }
      resolve(parsed);
    });

    child.stdin.end(JSON.stringify(options.request));
  });
}

function isClosedVerdict(value: unknown): value is EvcVerdict {
  if (typeof value !== "object" || value === null || Array.isArray(value)) return false;
  const record = value as Record<string, unknown>;
  const kindOk = record.kind === undefined || ["classical", "zk", "external"].includes(String(record.kind));
  if (!kindOk) return false;

  if (record.verdict === "allow") {
    if (!Object.keys(record).every((key) => ["verdict", "kind", "consume_nonces"].includes(key))) return false;
    if (record.consume_nonces === undefined) return true;
    return Array.isArray(record.consume_nonces) && record.consume_nonces.length > 0 && record.consume_nonces.every(isNonce);
  }
  if (record.verdict === "deny") {
    return (
      Object.keys(record).every((key) => ["verdict", "kind", "code", "message", "detail"].includes(key)) &&
      typeof record.code === "string" &&
      DENIAL_CODES.has(record.code) &&
      typeof record.message === "string" &&
      (record.detail === undefined || (typeof record.detail === "object" && record.detail !== null && !Array.isArray(record.detail)))
    );
  }
  return false;
}

function isNonce(value: unknown): boolean {
  if (typeof value !== "object" || value === null || Array.isArray(value)) return false;
  const record = value as Record<string, unknown>;
  return (
    Object.keys(record).length === 3 &&
    typeof record.issuer_key === "string" &&
    typeof record.nonce === "string" &&
    Number.isInteger(record.retain_until)
  );
}
