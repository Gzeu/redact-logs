# Redact Logs

[![CI](https://github.com/Gzeu/redact-logs/actions/workflows/ci.yml/badge.svg)](https://github.com/Gzeu/redact-logs/actions)
[![Pages](https://img.shields.io/badge/GitHub%20Pages-live-0d9488)](https://gzeu.github.io/redact-logs/)
[![Runtime: Browser + Node](https://img.shields.io/badge/Runtime-Browser%20%2B%20Node-4f46e5)](#as-a-library)
[![Dependencies: zero](https://img.shields.io/badge/Dependencies-zero-059669)](#quick-start)
[![License: MIT](https://img.shields.io/badge/License-MIT-4f46e5)](LICENSE)

**Strip secrets from logs before you share them.** A static, offline workbench and a zero-dependency JavaScript engine that redacts API keys, tokens, credentials and private keys in one deterministic pass.

![Desktop workbench](assets/screenshot-desktop.png)

## Features

- **19 built-in detectors** generated directly from the engine catalog: GitHub fine-grained & classic PATs, OpenAI, Anthropic, Google, Stripe, SendGrid, Slack, Telegram, Twilio, AWS keys, JWTs, PEM private keys, database URLs, URL credentials, Bearer/Basic/Authorization headers and `token=` / `password=` / `api_key=` assignments.
- **Single-pass engine**: every rule compiles into one combined `RegExp` with named groups, so overlapping patterns never double-count or leave token fragments behind.
- **Accurate classification**: a `token=github_pat_…` assignment is reported as `GH_FINE_PAT`, not as a generic `KEY_VALUE`.
- **Interactive workbench**: live redaction, file upload, clipboard paste, masked findings table with line numbers, custom regex rules, copy and download.
- **Browser & Node**: the same `redact.js` works as `<script src="./redact.js">` and as a CommonJS module.
- **Private by design**: static files only, no network requests, no analytics, no uploads. Works from `file://`.

## Quick start

Open [the live page](https://gzeu.github.io/redact-logs/) or open `index.html` locally. Paste a log (or click **Load sample**) and copy the sanitized output.

### As a library

```js
const { redactSecrets } = require("./redact.js");

const result = redactSecrets(logText, {
  customRules: [{ label: "Internal ID", pattern: "CUSTOM_ID=[A-Z0-9]+" }],
});

console.log(result.text);    // sanitized text
console.log(result.count);   // number of replacements
console.log(result.kinds);   // { GH_FINE_PAT: 1, AWS_ACCESS_KEY: 2 }
console.log(result.matches); // [{ kind, label, start, end, original, replacement, preview }]
```

`redactScan(text, options)` returns only the `matches` array; `redactDetectorCatalog` exposes the detector list used by both the UI and the README.

## Screenshots

| Desktop | Mobile |
| --- | --- |
| ![Desktop workbench](assets/screenshot-desktop.png) | ![Mobile workbench](assets/screenshot-mobile.png) |

## Detectors

| Kind | Label |
| --- | --- |
| `PEM_PRIVATE_KEY` | Private key (PEM) |
| `GH_FINE_PAT` | GitHub fine-grained PAT |
| `GH_TOKEN` | GitHub classic token |
| `ANTHROPIC_KEY` | Anthropic API key |
| `STRIPE_KEY` | Stripe key |
| `SENDGRID_KEY` | SendGrid API key |
| `OPENAI_KEY` | OpenAI-style key |
| `GOOGLE_API_KEY` | Google API key |
| `AWS_ACCESS_KEY` | AWS access key |
| `SLACK_TOKEN` | Slack token |
| `TELEGRAM_BOT` | Telegram bot token |
| `TWILIO_KEY` | Twilio API key |
| `JWT` | JSON Web Token |
| `DB_CONNECTION` | Database URL credentials |
| `URL_CREDENTIALS` | URL credentials |
| `BEARER` | Bearer token |
| `BASIC_AUTH` | Basic auth |
| `AUTH_HEADER` | Authorization header |
| `KEY_VALUE` | Secret assignment |

## Testing

```bash
npm test
```

CI runs the test suite on every push and pull request.

## Privacy

The entire tool is a static HTML/CSS/JS bundle. No log text is sent anywhere; the only browser storage used is a single `localStorage` key for the light/dark theme preference. Do not treat redaction as a substitute for rotating a secret that has already been exposed.

## License

MIT — see [LICENSE](LICENSE).
