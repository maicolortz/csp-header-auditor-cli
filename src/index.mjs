export const DEMO_HEADERS_TEXT = [
  "Content-Security-Policy: default-src 'self'; script-src 'self' 'unsafe-inline' 'unsafe-eval' data: *; style-src 'self' 'unsafe-inline'; img-src 'self' data:",
  "X-Content-Type-Options: nosniff",
  "Referrer-Policy: no-referrer-when-downgrade",
].join("\n");

export function parseRawHeaders(rawText) {
  const map = {};
  for (const line of String(rawText || "").split(/\r?\n/)) {
    const trimmed = line.trim();
    if (!trimmed || trimmed.startsWith("#")) continue;
    const colon = trimmed.indexOf(":");
    if (colon === -1) continue;
    const key = trimmed.slice(0, colon).trim().toLowerCase();
    const val = trimmed.slice(colon + 1).trim();
    map[key] = val;
  }
  return map;
}

export function parseCsp(cspValue) {
  const directives = {};
  if (!cspValue) return directives;
  for (const part of cspValue.split(";")) {
    const tokens = part.trim().split(/\s+/).filter(Boolean);
    if (tokens.length === 0) continue;
    directives[tokens[0].toLowerCase()] = tokens.slice(1);
  }
  return directives;
}

export function buildHardenedCsp(noncePlaceholder = "NONCE_VALUE") {
  return [
    "default-src 'self'",
    `script-src 'self' 'nonce-${noncePlaceholder}' 'strict-dynamic'`,
    "style-src 'self'",
    "img-src 'self' data:",
    "object-src 'none'",
    "base-uri 'self'",
    "frame-ancestors 'none'",
    "form-action 'self'",
    "upgrade-insecure-requests",
  ].join("; ");
}

export function auditSecurityHeaders(rawOrObject) {
  const headers = typeof rawOrObject === "string"
    ? parseRawHeaders(rawOrObject)
    : Object.fromEntries(Object.entries(rawOrObject || {}).map(([k, v]) => [k.toLowerCase(), String(v)]));

  const findings = [];
  let score = 100;

  const deduct = (severity, rule, penalty, detail) => {
    findings.push({ severity, rule, penalty, detail });
    score -= penalty;
  };

  const cspRaw = headers["content-security-policy"] || "";
  const csp = parseCsp(cspRaw);

  if (!cspRaw) {
    deduct("critical", "MISSING_CSP", 45, "No Content-Security-Policy header present");
  } else {
    const scriptSrc = csp["script-src"] || csp["default-src"] || [];
    if (scriptSrc.includes("'unsafe-inline'") && !scriptSrc.some((t) => t.startsWith("'nonce-") || t.startsWith("'sha"))) {
      deduct("high", "CSP_SCRIPT_UNSAFE_INLINE", 22, "script-src allows 'unsafe-inline' without nonce or hash");
    }
    if (scriptSrc.includes("'unsafe-eval'")) {
      deduct("high", "CSP_SCRIPT_UNSAFE_EVAL", 18, "script-src allows 'unsafe-eval'");
    }
    if (scriptSrc.includes("*")) {
      deduct("high", "CSP_SCRIPT_WILDCARD", 20, "script-src allows wildcard origin *");
    }
    if (scriptSrc.includes("data:") || scriptSrc.includes("blob:")) {
      deduct("medium", "CSP_SCRIPT_DATA_SCHEME", 10, "script-src allows data: or blob: scheme");
    }
    if (!csp["object-src"] || !csp["object-src"].includes("'none'")) {
      deduct("medium", "CSP_MISSING_OBJECT_NONE", 8, "Missing object-src 'none'");
    }
    if (!csp["base-uri"]) {
      deduct("low", "CSP_MISSING_BASE_URI", 5, "Missing base-uri directive");
    }
    if (!csp["frame-ancestors"]) {
      deduct("medium", "CSP_MISSING_FRAME_ANCESTORS", 10, "Missing frame-ancestors clickjacking protection");
    }
  }

  const hsts = headers["strict-transport-security"] || "";
  if (!hsts || !/max-age=\d+/i.test(hsts)) {
    deduct("high", "MISSING_HSTS", 12, "Missing Strict-Transport-Security max-age header");
  }

  if ((headers["x-content-type-options"] || "").toLowerCase() !== "nosniff") {
    deduct("medium", "MISSING_NOSNIFF", 8, "Missing X-Content-Type-Options: nosniff");
  }

  const refPol = (headers["referrer-policy"] || "").toLowerCase();
  if (!refPol || refPol === "unsafe-url" || refPol === "no-referrer-when-downgrade") {
    deduct("low", "WEAK_REFERRER_POLICY", 5, "Missing or weak Referrer-Policy (prefer strict-origin-when-cross-origin)");
  }

  if (!headers["permissions-policy"]) {
    deduct("low", "MISSING_PERMISSIONS_POLICY", 4, "Missing Permissions-Policy header");
  }

  if (!headers["cross-origin-opener-policy"]) {
    deduct("low", "MISSING_COOP", 4, "Missing Cross-Origin-Opener-Policy header");
  }

  const finalScore = Math.max(0, Math.min(100, score));
  const grade =
    finalScore >= 90 ? "A" :
    finalScore >= 75 ? "B" :
    finalScore >= 60 ? "C" :
    finalScore >= 40 ? "D" : "F";

  return {
    score: finalScore,
    grade,
    headersSeen: Object.keys(headers),
    cspDirectiveCount: Object.keys(csp).length,
    findingsCount: findings.length,
    findings,
    recommendedCsp: buildHardenedCsp(),
  };
}

export function formatHeaderReport(res) {
  return [
    "CSP & HTTP Security Header Audit",
    "================================",
    `Score / Grade     : ${res.score}/100 (Grade ${res.grade})`,
    `Headers inspected : ${res.headersSeen.length}`,
    `CSP directives    : ${res.cspDirectiveCount}`,
    `Findings          : ${res.findingsCount}`,
    "",
    ...res.findings.map((f) => `  [${f.severity.toUpperCase()}] ${f.rule} (-${f.penalty}): ${f.detail}`),
    "",
    `Recommended CSP   : ${res.recommendedCsp}`,
  ].join("\n");
}
