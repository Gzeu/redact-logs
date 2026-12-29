/* redact-logs — deterministic, single-pass secret redaction engine.
   Works in the browser (<script src="./redact.js">) and in Node (CommonJS).
   No network calls, no dependencies. */
(function (root) {
  "use strict";

  const SPECIFIC = [
    { kind: "PEM_PRIVATE_KEY", label: "Private key (PEM)", source: "-----BEGIN [A-Z ]*PRIVATE KEY-----[\\s\\S]*?-----END [A-Z ]*PRIVATE KEY-----" },
    { kind: "GH_FINE_PAT", label: "GitHub fine-grained PAT", source: "\\bgithub_pat_[A-Za-z0-9_]{20,}\\b" },
    { kind: "GH_TOKEN", label: "GitHub classic token", source: "\\bgh[pousr]_[A-Za-z0-9]{20,}\\b" },
    { kind: "ANTHROPIC_KEY", label: "Anthropic API key", source: "\\bsk-ant-[A-Za-z0-9_-]{16,}\\b" },
    { kind: "STRIPE_KEY", label: "Stripe key", source: "\\b(?:sk|rk)_(?:live|test)_[A-Za-z0-9]{16,}\\b" },
    { kind: "SENDGRID_KEY", label: "SendGrid API key", source: "\\bSG\\.[A-Za-z0-9_-]{22}\\.[A-Za-z0-9_-]{43}\\b" },
    { kind: "OPENAI_KEY", label: "OpenAI-style key", source: "\\bsk-(?:proj-)?[A-Za-z0-9_-]{16,}\\b" },
    { kind: "GOOGLE_API_KEY", label: "Google API key", source: "\\bAIza[0-9A-Za-z_-]{35}\\b" },
    { kind: "AWS_ACCESS_KEY", label: "AWS access key", source: "\\b(?:AKIA|ASIA)[0-9A-Z]{16}\\b" },
    { kind: "SLACK_TOKEN", label: "Slack token", source: "\\bxox[baprs]-[A-Za-z0-9-]{10,}\\b" },
    { kind: "TELEGRAM_BOT", label: "Telegram bot token", source: "\\b[0-9]{8,10}:AA[A-Za-z0-9_-]{30,}\\b" },
    { kind: "TWILIO_KEY", label: "Twilio API key", source: "\\bSK[0-9a-fA-F]{32}\\b" },
    { kind: "JWT", label: "JSON Web Token", source: "\\beyJ[A-Za-z0-9_-]{8,}\\.eyJ[A-Za-z0-9_-]{8,}\\.[A-Za-z0-9_-]{8,}\\b" },
  ];

  function redactUrlCredentials(full) {
    return full.replace(/^(https?:\/\/)([^\s:/@]+):([^\s@/]+)(@)$/, "$1$2:[REDACTED:URL_PASSWORD]$4");
  }
  function redactAuthPrefix(full, kind) {
    const m = full.match(/^(Authorization:\s*|[A-Za-z]+\s+)/i);
    return (m ? m[1] : "") + "[REDACTED:" + kind + "]";
  }
  function redactKeyValue(full) {
    const m = full.match(/^(\b(?:token|access_token|refresh_token|password|passwd|pwd|api[_-]?key|apikey|secret|client_secret|private_key|session|auth)\s*[:=]\s*["']?)(.+)$/is);
    if (!m) return "[REDACTED:VALUE]";
    const detected = classify(m[2]);
    return m[1] + "[REDACTED:" + (detected || "VALUE") + "]";
  }

  const DEFAULT_RULES = SPECIFIC.concat([
    { kind: "DB_CONNECTION", label: "Database URL credentials", source: "\\b(?:postgres(?:ql)?|mysql|mongodb(?:\\+srv)?|redis|amqp):\\/\\/[^\\s\"'<]+", replace: redactDbUrl },
    { kind: "URL_CREDENTIALS", label: "URL credentials", source: "(https?:\\/\\/)([^\\s:/@]+):([^\\s@/]+)(@)", replace: redactUrlCredentials },
    { kind: "BEARER", label: "Bearer token", source: "\\b(Bearer\\s+)[A-Za-z0-9._~+/=-]{8,}", replace: function (full) { return redactAuthPrefix(full, "BEARER"); } },
    { kind: "BASIC_AUTH", label: "Basic auth", source: "\\b(Basic\\s+)[A-Za-z0-9+/=]{8,}", replace: function (full) { return redactAuthPrefix(full, "BASIC"); } },
    { kind: "AUTH_HEADER", label: "Authorization header", source: "(Authorization:\\s*)(?!\\[REDACTED)[^\\r\\n]{4,}", replace: function (full) { return redactAuthPrefix(full, "AUTH"); } },
    { kind: "KEY_VALUE", label: "Secret assignment", source: "(\\b(?:token|access_token|refresh_token|password|passwd|pwd|api[_-]?key|apikey|secret|client_secret|private_key|session|auth)\\s*[:=]\\s*[\"']?)(?!\\[REDACTED)([^\"'\\s&,;}\\r\\n]{3,})", replace: redactKeyValue },
  ]);

  const CLASSIFIERS = SPECIFIC.filter(function (r) { return r.kind !== "PEM_PRIVATE_KEY"; })
    .map(function (r) { return { kind: r.kind, re: new RegExp("^(?:" + r.source + ")$", "i") }; });

  function classify(value) {
    const v = String(value || "");
    for (const c of CLASSIFIERS) if (c.re.test(v)) return c.kind;
    return null;
  }

  function maskValue(value) {
    const v = String(value || "");
    if (v.length <= 6) return "••••";
    return v.slice(0, 2) + "•".repeat(Math.min(6, v.length - 4)) + v.slice(-2);
  }

  function expand(template, match, args) {
    return String(template).replace(/\$(\d+)/g, function (_, n) { return args[Number(n)] || ""; });
  }

  function redactDbUrl(match) {
    const at = match.indexOf("://");
    const scheme = match.slice(0, at + 3);
    const rest = match.slice(at + 3);
    const slash = rest.search(/[\/?#]/);
    const authority = slash === -1 ? rest : rest.slice(0, slash);
    const tail = slash === -1 ? "" : rest.slice(slash);
    const atIdx = authority.lastIndexOf("@");
    if (atIdx === -1) return "[REDACTED:DB_URL]";
    const userPart = authority.slice(0, atIdx);
    const host = authority.slice(atIdx + 1);
    const colon = userPart.indexOf(":");
    const user = colon === -1 ? userPart : userPart.slice(0, colon);
    return scheme + user + ":[REDACTED:DB_PASSWORD]@" + host + tail;
  }

  function compile(rules) {
    const parts = rules.map(function (r, i) { return "(?<g" + i + ">" + r.source + ")"; });
    return new RegExp(parts.join("|"), "gi");
  }

  function redactSecrets(input, options) {
    const opts = options || {};
    const text0 = String(input == null ? "" : input);
    const custom = Array.isArray(opts.customRules) ? opts.customRules.filter(function (r) {
      return r && typeof r.pattern === "string" && r.pattern.trim();
    }).map(function (r, i) {
      let re;
      try { re = new RegExp(r.pattern, "gi"); } catch (e) { return null; }
      const label = String(r.label || ("CUSTOM_" + (i + 1))).toUpperCase().replace(/[^A-Z0-9_]+/g, "_");
      return { kind: "CUSTOM:" + label, label: r.label || "Custom rule", source: re.source,
        replace: function (m) { return "[REDACTED:" + label + "]"; } };
    }).filter(Boolean) : [];

    const rules = DEFAULT_RULES.concat(custom);
    const re = compile(rules);
    const matches = [];
    const kinds = Object.create(null);

    const text = text0.replace(re, function () {
      const args = Array.prototype.slice.call(arguments);
      const full = args[0];
      const groups = args[args.length - 1];
      let idx = -1;
      for (let i = 0; i < rules.length; i++) {
        if (groups && groups["g" + i] !== undefined) { idx = i; break; }
      }
      if (idx === -1) return full;
      const rule = rules[idx];
      const replacement = typeof rule.replace === "function"
        ? rule.replace.apply(null, args)
        : expand(rule.replace || "[REDACTED:" + rule.kind + "]", full, args);
      const declared = String(replacement).match(/\[REDACTED:([A-Z0-9_:]+)\]/);
      const rawKind = declared ? declared[1] : rule.kind;
      const kind = rule.kind.indexOf("CUSTOM:") === 0 && rawKind.indexOf("CUSTOM:") !== 0
        ? "CUSTOM:" + rawKind : rawKind;
      let start = -1;
      for (let i = args.length - 1; i >= 0; i--) {
        if (typeof args[i] === "number") { start = args[i]; break; }
      }
      matches.push({
        kind: kind,
        label: rule.label,
        start: start,
        end: start + full.length,
        original: full,
        replacement: replacement,
        preview: maskValue(full.length > 80 ? full.slice(0, 40) : full),
      });
      kinds[kind] = (kinds[kind] || 0) + 1;
      return replacement;
    });

    if (opts.mask === true && matches.length) {
      const short = {};
      for (const m of matches) short["[REDACTED:" + m.kind + "]"] = "[RED…]";
      let out = text;
      for (const k of Object.keys(short)) out = out.split(k).join(short[k]);
      return { text: out, count: matches.length, kinds: kinds, matches: matches };
    }
    return { text: text, count: matches.length, kinds: kinds, matches: matches };
  }

  root.redactSecrets = redactSecrets;
  root.redactScan = function (input, options) { return redactSecrets(input, options).matches; };
  root.redactDetectorCatalog = DEFAULT_RULES.map(function (r) { return { kind: r.kind, label: r.label }; });
  if (typeof module !== "undefined" && module.exports) {
    module.exports = { redactSecrets: redactSecrets, redactScan: root.redactScan, redactDetectorCatalog: root.redactDetectorCatalog, classify: classify };
  }
})(typeof globalThis !== "undefined" ? globalThis : this);
