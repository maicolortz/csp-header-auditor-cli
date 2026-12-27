# csp-header-auditor-cli

![License: MIT](https://img.shields.io/badge/license-MIT-blue.svg)
![Node.js >=18](https://img.shields.io/badge/node-%3E%3D18-brightgreen.svg)
![Dependencies: 0](https://img.shields.io/badge/dependencies-0-informational.svg)
![Network: Offline](https://img.shields.io/badge/network-offline%20local-black.svg)

Zero-dependency Node.js (ESM) CLI for offline auditing of HTTP `Content-Security-Policy` (CSP) directives and browser security headers (`HSTS`, `X-Content-Type-Options`, `Referrer-Policy`, `Permissions-Policy`, `COOP`). Generates a deterministic score, letter grade, findings list, and hardened nonce-based baseline CSP.

- **Interactive Browser Tool (`$0.00 USD`):** [CSP Builder & Header Security Auditor](https://tools.universomaoai.com/tools/csp-header-auditor/)

## Quickstart

```bash
git clone https://github.com/maicolortz/csp-header-auditor-cli.git
cd csp-header-auditor-cli
node --test

# Audit bundled weak HTTP header sample
node bin/cli.mjs --demo

# JSON output for CI checks
node bin/cli.mjs --demo --json

# Audit a raw header file
node bin/cli.mjs --in examples/headers-audit.txt
```

## Worked Output (`node bin/cli.mjs --demo`)

| Check | Result | Details |
| :--- | ---: | :--- |
| Score / Grade | `0/100 (Grade F)` | Multiple high-severity CSP flaws |
| Headers inspected | `3` | `CSP`, `X-Content-Type-Options`, `Referrer-Policy` |
| CSP directives parsed | `4` | `default-src`, `script-src`, `style-src`, `img-src` |
| Findings raised | `11` | Flags `unsafe-inline`, `unsafe-eval`, `*`, `data:`, missing `HSTS` & `frame-ancestors` |

## Browser Tool & Offline Pack (Explicit USD)

| Edition | Pricing (One-Time USD) | Included Capabilities |
| :--- | :--- | :--- |
| **MIT Open-Source CLI (`this repo`)** | `$0.00 USD` | CSP directive parser, header security grader, hardened baseline builder |
| **Local Browser Tool** | `$0.00 USD` | Interactive CSP policy builder and header grader in browser |
| **CSP Header Auditor Offline Pack** | `$24.00 USD` | Standalone HTML builder, Nginx/Cloudflare/Vercel header snippets, and QA checklist |

- Open the browser tool or review the Offline Pack: [https://tools.universomaoai.com/tools/csp-header-auditor/](https://tools.universomaoai.com/tools/csp-header-auditor/)

## License

MIT License. See [LICENSE](./LICENSE).
