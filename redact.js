/* redact-logs — curăță tokeni, chei și secrete din loguri, complet local.
   Funcționează atât în browser (<script src="./redact.js">) cât și în Node. */
(function (root) {
  "use strict";

  const RULES = [
    { kind: "PRIVATE_KEY", re: /-----BEGIN [A-Z ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z ]*PRIVATE KEY-----/g, replacement: "[REDACTED:PRIVATE_KEY]" },
    { kind: "GH_FINE_PAT", re: /\bgithub_pat_[A-Za-z0-9_]{20,}\b/g, replacement: "[REDACTED:GITHUB_TOKEN]" },
    { kind: "GH_TOKEN", re: /\bgh[pousr]_[A-Za-z0-9]{20,}\b/g, replacement: "[REDACTED:GITHUB_TOKEN]" },
    { kind: "OPENAI_KEY", re: /\bsk-(?:proj-)?[A-Za-z0-9_-]{16,}\b/g, replacement: "[REDACTED:API_KEY]" },
    { kind: "ANTHROPIC_KEY", re: /\bsk-ant-[A-Za-z0-9_-]{16,}\b/g, replacement: "[REDACTED:ANTHROPIC_KEY]" },
    { kind: "AWS_KEY", re: /\bAKIA[0-9A-Z]{16}\b/g, replacement: "[REDACTED:AWS_KEY]" },
    { kind: "SLACK_TOKEN", re: /\bxox[baprs]-[A-Za-z0-9-]{10,}\b/g, replacement: "[REDACTED:SLACK_TOKEN]" },
    { kind: "JWT", re: /\beyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\b/g, replacement: "[REDACTED:JWT]" },
    { kind: "BEARER", re: /\b(Bearer\s+)[A-Za-z0-9._~+/=-]{8,}/gi, replacement: "$1[REDACTED:BEARER]" },
    { kind: "AUTH_HEADER", re: /(Authorization:\s*)(?!\[REDACTED)[^\r\n]{4,}/gi, replacement: "$1[REDACTED:AUTH]" },
    { kind: "KEY_VALUE", re: /(\b(?:token|password|passwd|api[_-]?key|secret|client_secret|access_key)\s*[:=]\s*["']?)(?!\[REDACTED)([^"'\s&,;}\r\n]{3,})/gi, replacement: "$1[REDACTED:VALUE]" },
  ];

  function redactSecrets(input, options) {
    const opts = options || {};
    let text = String(input == null ? "" : input);
    const kinds = Object.create(null);
    let count = 0;

    for (const rule of RULES) {
      text = text.replace(rule.re, function () {
        count++;
        kinds[rule.kind] = (kinds[rule.kind] || 0) + 1;
        return typeof rule.replacement === "function"
          ? rule.replacement.apply(null, arguments)
          : rule.replacement;
      });
    }
    if (opts.mask === true && count) {
      text = text.replace(/\[REDACTED:[A-Z_]+\]/g, (m) => m.slice(0, 10) + "…]");
    }
    return { text, count, kinds };
  }

  root.redactSecrets = redactSecrets;
  if (typeof module !== "undefined" && module.exports) {
    module.exports = { redactSecrets, RULES };
  }
})(typeof globalThis !== "undefined" ? globalThis : this);
