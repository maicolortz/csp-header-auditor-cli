#!/usr/bin/env node
import fs from "node:fs";
import path from "node:path";
import { DEMO_HEADERS_TEXT, auditSecurityHeaders, formatHeaderReport } from "../src/index.mjs";

const args = process.argv.slice(2);

function printHelp() {
  console.log(`csp-header-auditor-cli — Offline CSP & HTTP security response header auditor

Usage:
  node bin/cli.mjs --demo
  node bin/cli.mjs --demo --json
  node bin/cli.mjs --in examples/headers-audit.txt

Options:
  --demo                 Audit the bundled weak header sample
  --in <file>            Path to raw HTTP headers text file or JSON map
  --json                 Emit structured JSON output
  --help                 Show this help text
`);
}

function readVal(flag) {
  const idx = args.indexOf(flag);
  if (idx === -1 || idx + 1 >= args.length) return undefined;
  return args[idx + 1];
}

if (args.includes("--help") || args.includes("-h")) {
  printHelp();
  process.exit(0);
}

let rawInput;
if (args.includes("--demo")) {
  rawInput = DEMO_HEADERS_TEXT;
} else {
  const inFile = readVal("--in");
  if (!inFile) {
    printHelp();
    process.exit(1);
  }
  const content = fs.readFileSync(path.resolve(process.cwd(), inFile), "utf8");
  rawInput = inFile.endsWith(".json") ? JSON.parse(content) : content;
}

const result = auditSecurityHeaders(rawInput);
if (args.includes("--json")) {
  console.log(JSON.stringify(result, null, 2));
} else {
  console.log(formatHeaderReport(result));
}
