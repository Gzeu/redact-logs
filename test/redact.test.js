import test from "node:test";
import assert from "node:assert/strict";
import { createRequire } from "node:module";

const require = createRequire(import.meta.url);
const { redactSecrets } = require("../redact.js");

test("redactează tokeni GitHub, chei API și AWS", () => {
  const input = [
    "token=github_pat_11ABCDEFGHIJKLMNOPQRSTUVWXYZ123456",
    "sk-proj-abcdefghijklmnopqrstuvwxyz123456",
    "AKIAIOSFODNN7EXAMPLE",
  ].join("\n");
  const r = redactSecrets(input);
  assert.equal(r.count, 3);
  assert.ok(!r.text.includes("github_pat_"));
  assert.ok(!r.text.includes("sk-proj-"));
  assert.ok(!r.text.includes("AKIAIOSFODNN7EXAMPLE"));
  assert.equal(r.kinds.GH_FINE_PAT, 1);
});

test("redactează Bearer, Authorization, JWT și bloc PEM", () => {
  const input = "Authorization: Bearer eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.abc123def456\n" +
    "-----BEGIN PRIVATE KEY-----\nMIIEvgIBADANBg\n-----END PRIVATE KEY-----";
  const r = redactSecrets(input);
  assert.ok(!r.text.includes("eyJhbGci"));
  assert.ok(!r.text.includes("MIIEvgIBADANBg"));
  assert.ok(r.count >= 2);
});

test("păstrează textul fără secrete și opțiunea mask", () => {
  const plain = "Eroare: conexiune refuzată la localhost:3000";
  assert.equal(redactSecrets(plain).text, plain);
  assert.equal(redactSecrets(plain).count, 0);
  const masked = redactSecrets("ghp_" + "A".repeat(40), { mask: true });
  assert.ok(masked.text.includes("…]"));
});
