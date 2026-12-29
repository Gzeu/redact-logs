# redact-logs

Tool static (HTML + JS, zero dependențe) care înlocuiește tokenii și secretele din loguri înainte de a le pune într-un issue, chat sau PR. Rulează complet offline, direct din browser.

## Folosire

Deschide `index.html` în browser, lipește logul și apasă **Redactează** (sau tastarea live). Poți copia rezultatul sau descărca `log-redactat.txt`.

Recunoaște:
- tokeni GitHub (`ghp_`, `github_pat_`, `gho_`, `ghs_`, ...)
- chei OpenAI (`sk-`, `sk-proj-`), Anthropic (`sk-ant-`), AWS (`AKIA...`), Slack (`xox...`)
- JWT-uri, `Bearer ...`, `Authorization: ...`
- atribuiri `token=`, `password=`, `api_key=`, `secret=`
- blocuri `-----BEGIN ... PRIVATE KEY-----`

## API / teste

```js
const { redactSecrets } = require("./redact.js");
const { text, count, kinds } = redactSecrets("token=github_pat_xxxxx...");
```

```bash
npm test
```

## Confidențialitate

Nu există rețea, backend sau analytics: tot textul rămâne în browser și nu părăsește dispozitivul.

## Licență

MIT — vezi `LICENSE`.
