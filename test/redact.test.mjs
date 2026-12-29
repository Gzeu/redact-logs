import test from "node:test";
import assert from "node:assert/strict";
import { createRequire } from "node:module";

const require = createRequire(import.meta.url);
const { redactSecrets, redactScan, redactDetectorCatalog } = require("../redact.js");

const GH_FINE = "github_pat_" + "11ABCDEFGHIJKLMNOPQRSTUVWXYZ123456";
const AWS_KEY = "AKIA" + "IOSFODNN7EXAMPLE";
const OPENAI_KEY = "sk-proj-" + "abcdefghijklmnopqrstuvwxyz123456";
const ANTHROPIC_KEY = "sk-ant-api03-" + "abcdefghijklmnopqrstuvwxyz1234567890";
const STRIPE_KEY = "sk_live_" + "abcdefghijklmnopqrstuvwxyz123456";
const JWT = "eyJhbGciOiJIUzI1NiJ9." + "eyJzdWIiOiIxMjM0NTY3ODkwIn0." + "abc123def456";

test("redacts GitHub fine-grained and classic tokens with accurate classification", () => {
  const r = redactSecrets("token=" + GH_FINE + "\nghp_" + "A".repeat(36));
  assert.equal(r.count, 2);
  assert.equal(r.kinds.GH_FINE_PAT, 1);
  assert.equal(r.kinds.GH_TOKEN, 1);
  assert.ok(r.text.includes("token=[REDACTED:GH_FINE_PAT]"));
  assert.ok(!r.text.includes(GH_FINE) && !r.text.includes("ghp_"));
});

test("redacts provider API keys without misclassifying Anthropic as OpenAI", () => {
  const input = [
    ANTHROPIC_KEY,
    OPENAI_KEY,
    STRIPE_KEY,
    "AIza" + "A".repeat(35),
    AWS_KEY,
  ].join("\n");
  const r = redactSecrets(input);
  assert.equal(r.count, 5);
  for (const kind of ["ANTHROPIC_KEY", "OPENAI_KEY", "STRIPE_KEY", "GOOGLE_API_KEY", "AWS_ACCESS_KEY"]) {
    assert.equal(r.kinds[kind], 1, `missing ${kind}`);
  }
});

test("redacts headers, JWTs and PEM blocks in a single pass", () => {
  const input = "Authorization: Bearer " + JWT + "\n" +
    "-----BEGIN PRIVATE KEY-----\nMIIEvgIBADANBg\n-----END PRIVATE KEY-----";
  const r = redactSecrets(input);
  assert.equal(r.count, 2);
  assert.ok(!r.text.includes("eyJhbGci"));
  assert.ok(!r.text.includes("MIIEvgIBADANBg"));
  assert.ok(r.text.startsWith("Authorization: [REDACTED:AUTH]"));
});

test("preserves hostnames while redacting URL and DB credentials", () => {
  const r = redactSecrets("postgres://admin:s3cr3t@db.internal:5432/app\nhttps://user:pass@example.com/path");
  assert.equal(r.count, 2);
  assert.ok(r.text.includes("admin:[REDACTED:DB_PASSWORD]@db.internal:5432/app"));
  assert.ok(r.text.includes("user:[REDACTED:URL_PASSWORD]@example.com/path"));
  assert.ok(!r.text.includes("s3cr3t") && !r.text.includes(":pass@"));
});

test("never double-counts or leaves partial token fragments", () => {
  const r = redactSecrets('API_KEY="' + GH_FINE + '"');
  assert.equal(r.count, 1);
  assert.ok(r.text.includes('API_KEY="[REDACTED:GH_FINE_PAT]"'));
  assert.ok(!r.text.includes("ABCDEFGHIJKLMNOP"));
});

test("preserves ordinary log lines without false positives", () => {
  const plain = "2026-12-29 INFO Connected to localhost:3000\nGET /health 200 OK (12ms)";
  const r = redactSecrets(plain);
  assert.equal(r.count, 0);
  assert.equal(r.text, plain);
});

test("supports custom rules and short masked output", () => {
  const custom = redactSecrets("INTERNAL_ID=xyz987", { customRules: [{ label: "Internal ID", pattern: "INTERNAL_ID=[A-Z0-9]+" }] });
  assert.equal(custom.count, 1);
  assert.equal(custom.kinds["CUSTOM:INTERNAL_ID"], 1);
  assert.equal(custom.text, "[REDACTED:INTERNAL_ID]");

  const masked = redactSecrets("ghp_" + "A".repeat(40), { mask: true });
  assert.ok(masked.text.includes("…]"));
});

test("reports match offsets, previews and detector catalog", () => {
  const r = redactSecrets("prefix ghp_" + "B".repeat(36) + " suffix");
  assert.equal(r.matches.length, 1);
  assert.equal(r.matches[0].start, 7);
  assert.equal(r.matches[0].kind, "GH_TOKEN");
  assert.ok(r.matches[0].preview.includes("••"));
  assert.ok(!r.matches[0].preview.includes("B".repeat(36)));
  assert.equal(redactScan("plain text").length, 0);
  assert.ok(redactDetectorCatalog.length >= 19);
});
