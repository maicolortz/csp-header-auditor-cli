import test from "node:test";
import assert from "node:assert/strict";
import { DEMO_HEADERS_TEXT, auditSecurityHeaders, buildHardenedCsp } from "../src/index.mjs";

test("flags unsafe-inline, unsafe-eval, wildcard, and data: in script-src", () => {
  const res = auditSecurityHeaders(DEMO_HEADERS_TEXT);
  const rules = new Set(res.findings.map((f) => f.rule));
  assert.ok(rules.has("CSP_SCRIPT_UNSAFE_INLINE"));
  assert.ok(rules.has("CSP_SCRIPT_UNSAFE_EVAL"));
  assert.ok(rules.has("CSP_SCRIPT_WILDCARD"));
  assert.ok(rules.has("CSP_SCRIPT_DATA_SCHEME"));
  assert.equal(res.grade, "F");
});

test("flags missing HSTS, frame-ancestors, and object-src none", () => {
  const res = auditSecurityHeaders(DEMO_HEADERS_TEXT);
  const rules = new Set(res.findings.map((f) => f.rule));
  assert.ok(rules.has("MISSING_HSTS"));
  assert.ok(rules.has("CSP_MISSING_FRAME_ANCESTORS"));
  assert.ok(rules.has("CSP_MISSING_OBJECT_NONE"));
});

test("scores a hardened nonce-based header set as Grade A", () => {
  const res = auditSecurityHeaders({
    "Content-Security-Policy": buildHardenedCsp("abc123"),
    "Strict-Transport-Security": "max-age=63072000; includeSubDomains; preload",
    "X-Content-Type-Options": "nosniff",
    "Referrer-Policy": "strict-origin-when-cross-origin",
    "Permissions-Policy": "camera=(), microphone=(), geolocation=()",
    "Cross-Origin-Opener-Policy": "same-origin",
  });
  assert.equal(res.score, 100);
  assert.equal(res.grade, "A");
  assert.equal(res.findingsCount, 0);
});

test("reports MISSING_CSP when policy header is absent", () => {
  const res = auditSecurityHeaders({ "X-Content-Type-Options": "nosniff" });
  assert.ok(res.findings.some((f) => f.rule === "MISSING_CSP"));
});

test("builds hardened baseline CSP containing nonce, object-src none, and frame-ancestors none", () => {
  const policy = buildHardenedCsp("demoNonce");
  assert.match(policy, /nonce-demoNonce/);
  assert.match(policy, /object-src 'none'/);
  assert.match(policy, /frame-ancestors 'none'/);
});
