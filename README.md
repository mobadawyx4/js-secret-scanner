# js-secret-scanner

js-secret-scanner is a **zero-dependency Python 3 standard-library** tool that scans a website's JavaScript for exposed secrets and endpoints. It is scope-gated: it collects in-scope pages, scripts, chunks, manifests, source maps and JSON; classifies secrets, public identifiers and review items; extracts endpoints; writes redacted reports and raw evidence snapshots; and includes a local-only web UI and JSON-input workflow.

No pip packages, external scanners, cloud services, API keys, CDNs, remote fonts or external web assets are used.

> **Authorized use only.** Only scan domains and assets you own or have explicit written permission to test. js-secret-scanner defaults to exact-host scope and never requests out-of-scope hosts; verify your target and scope before every run.
>
> **Raw snapshot warning.** Collected snapshot blobs (`snapshot/blobs/*`) are saved verbatim and may contain secrets, tokens, or personal data. Treat output directories and snapshot ZIP exports as sensitive evidence. Reports are redacted by default; snapshots are not.

---

## Quick start

```bash
git clone https://github.com/mobadawyx4/js-secret-scanner.git
cd js-secret-scanner
python3 js-secret-scanner.py https://app.example.com
python3 js-secret-scanner.py --ui
```

`js-secret-scanner.py` is the main entry point. `bundlescope.py` remains a compatibility shim for existing users and scripts; the internal package name and `~/.bundlescope` state directory are kept for compatibility.

### 1. One-command offline demo

Run the bundled fixture site through the full collect → analyze → report pipeline:

```bash
python3 js-secret-scanner.py --local-dir fixtures/site --out /tmp/js-secret-scanner-demo
```

Open `/tmp/js-secret-scanner-demo/report.html`, or inspect `findings.json`, `endpoints.csv` and `summary.md`.

### 2. Start the local UI

```bash
python3 js-secret-scanner.py --ui
```

- Binds **only** to `127.0.0.1`; default port `8765`.
- Prints a per-session URL containing an access token and opens the default browser.
- Use `--port 8770` to change the port, or `--no-open` to skip browser launch.
- The token is required for every UI/API request. Keep the printed URL private.

### 3. Scan a real in-scope target

```bash
python3 js-secret-scanner.py https://app.example.com --scope scope.txt --out js-secret-scanner-out-app
```

`scope.txt` contains one host per line (`app.example.com`, optionally `*.example.com` or host:port). Exact-host scope is the default. Add `--include-subdomains` only when explicitly authorized.

---

## Features

- Scope-gated, bounded collection of HTML pages, JavaScript/chunks/workers, manifests, JSON and source maps; out-of-scope links, redirects and assets are recorded but never requested.
- Secret, public-identifier and review-item detection with key-path/context classification and custom data-only regex rules.
- Endpoint inventory covering HTTP methods, paths, query/body parameters, auth hints, GraphQL operations and WebSocket hints.
- Redacted-by-default HTML/JSON/Markdown/CSV reports, optional raw evidence snapshots, diffs, persistent per-domain suppressions and analyst notes.
- Repeatable JSON inputs for scope, seed URLs, HAR, scan config, custom rules, suppressions and previous findings, with auto-detection and validation.
- Local `127.0.0.1` web UI with token/CSRF protections, auto-scope preview, presets, advanced options, live progress and cancel, six dashboard tabs, EN/AR RTL, dark/light themes, redacted/snapshot ZIP exports and local-only watch mode.
- Python 3 standard library only; no runtime dependencies or external assets.

---

## Safety and scope model

- **Default exact-host scope**: a bare domain or URL authorizes only that exact host. `--include-subdomains` (or the UI checkbox, default OFF) is opt-in.
- **Out-of-scope is never requested**: redirects out of scope, cross-host assets, external HTML links, external images/media and external chunks are recorded as references only. A dedicated trap server test confirms zero requests.
- **Bounded collection**: preset limits cap depth, pages, files, bytes per file, total bytes and request rate. `--depth` limits HTML page-link hops; JS dependency discovery follows references within the file/total caps.
- **No active exploitation**: no key validation or use, brute force, directory fuzzing, form submission, credential attacks or vulnerability exploitation. It only performs scope-gated GET collection and static analysis.
- **Auth headers are opt-in**: `--header-file` values are sent only to seed/URL/HAR origins and dropped on cross-origin requests. Forbidden override headers (`Host`, `Content-Length`, `Transfer-Encoding`, `Connection`, `Upgrade`, `Accept-Encoding`, `TE`, `Trailer`, `Proxy-Connection`) are rejected. Other headers you supply (for example `Authorization`, `X-Api-Key` or an in-scope session `Cookie`) are sent only to seed/URL/HAR origins and dropped cross-origin. Header values are never logged or written to reports, manifests or snapshots.
- **No wildcard or public binding**: the UI rejects non-loopback `Host` headers and has no CORS headers.

---

## CLI reference

```
python3 js-secret-scanner.py [target] [options]
```

| Area | Options |
|---|---|
| Scope | `--scope FILE`, `--include-subdomains`, `--extra-host HOST` (repeatable) |
| Inputs | `--urls FILE` (repeatable), `--har FILE`, `--json-file FILE` (repeatable), `--local-dir DIR`, `--local-file FILE`, `--header-file FILE` |
| Collection | `--preset quick|standard|deep`, `--depth`, `--max-pages`, `--max-files`, `--rate`, `--timeout`, `--retries`, `--max-file-mb`, `--max-total-mb`, `--no-snapshot` |
| Output | `--out DIR`, `--show-secrets`, `--diff-from DIR`, `--suppressions FILE`, `--export-zip [FILE]`, `--zip-include-snapshot`, `--state-dir DIR`, `--quiet` |
| Watch | `--watch SECONDS` |
| Local UI | `--ui`, `--port PORT`, `--no-open` |

Presets:

| Preset | Depth | Max pages | Max files | Rate |
|---|---:|---:|---:|---:|
| `quick` | 0 | 1 | 60 | 2 req/s |
| `standard` (default) | 2 | 25 | 300 | 1 req/s |
| `deep` | 4 | 100 | 1000 | 0.5 req/s |

Remote scans require a target or a scope source. Local-only scans (`--local-dir` / `--local-file`) make no network calls and can run without a scope.

Exit codes: `0` success, `2` invalid arguments / scope / pipeline validation error, `1` unexpected scan or export failure, `130` keyboard interrupt.

---

## JSON inputs

Provide JSON inputs with repeatable `--json-file FILE` on the CLI, or upload/paste them in the UI. The kind is auto-detected from content; invalid entries produce validation messages and are not executed.

| Kind | Example / schema |
|---|---|
| Scope | `{"hosts": ["example.com", "*.example.org"], "include_subdomains": false}` |
| Seed URL list | `["https://example.com/app"]` or `{"urls": ["https://example.com/app"]}` |
| HAR | Standard HAR with `log.entries`; in-scope script/JSON response bodies are analyzed locally without refetching. |
| Scan config | `{"target": "https://app.example.com", "preset": "deep", "depth": 2, "max_files": 100}` — allowed keys include `preset`, `depth`, `max_files`, `max_pages`, `rate`, `timeout`, `retries`, `max_file_mb`, `max_total_mb`, `include_subdomains`, `extra_hosts`, `extra_scope_hosts`, `show_secrets`, `snapshot`, `urls`, `seeds`, `options`. Unknown keys are rejected. |
| Custom rules | `{"rules": [{"type": "ticket_id", "pattern": "TICKET-[0-9]{4}", "classification": "review", "severity": "low", "confidence": 0.5, "rationale": "Internal ticket reference."}]}` |
| Suppressions | `{"suppressions": [{"fingerprint": "<64-hex>"}, {"rule": "webhook_signing_secret", "path": "https://app.example.com/config.json"}]}` |
| Previous findings | `{"schema_version": 1, "findings": [{"fingerprint": "<hex>"}], "endpoints": [{"method": "GET", "endpoint": "/api/old"}]}` — used to produce a diff. |

JSON limits and validation:

- Maximum input size: **5 MB**; maximum nesting depth: **64**.
- Custom rules are validated data regexes (max 200 rules, pattern ≤ 500 chars, valid classification/severity/confidence). They are **never executed as code**.
- Suppression entries need either a valid fingerprint or both `rule` and `path`.
- Missing or invalid JSON files are reported as import warnings, not crashes.

---

## Analysis model

- **Context/key-path triage**: candidates are classified as `likely_secret`, `review` or `intended_public` using value patterns, key paths and surrounding code/JSON context:
  - `likely_secret` — high-confidence secret shapes that should be reviewed and rotated if real (for example private keys, live Stripe secret keys, database URIs with credentials, bearer tokens and webhook signing secrets).
  - `review` — context-dependent signals that deserve human judgment rather than automatic treatment as a secret (for example internal/staging hostnames, feature flags, role/permission names, debug endpoints and ambiguous high-entropy strings).
  - `intended_public` — identifiers that are public by design in client code (for example Stripe publishable keys, Sentry DSNs, analytics IDs, OAuth client IDs and Firebase API keys in Firebase config). They are still listed so exposure can be judged in context.
- Public-by-design identifiers (Firebase API keys in Firebase config, Stripe publishable keys, Sentry DSNs, analytics IDs, OAuth client IDs) are separated from real-secret shapes.
- **Secret families include**: Stripe live secrets, AWS key IDs, PEM private keys, service-account JSON, database URIs with credentials, basic-auth URLs, webhook signing secrets, Bearer tokens, JWTs, signing secrets, generic hardcoded credentials and high-entropy values near sensitive names.
- **Review signals include**: internal/staging hostnames, feature flags, role/permission names, debug/internal endpoints, test-mode Stripe secrets and context-dependent high-entropy strings.
- **JSON assets**: `.json`, manifests and embedded JSON are analyzed with key-path context. In-scope referenced JSON is fetched; out-of-scope references are listed only.
- **Source maps**: parsed source-map `sources` / `sourcesContent` are included in analysis and reported under `source_map_sources`.
- **Endpoints**: extracts HTTP methods, paths, query/body parameters, auth hints, GraphQL operation names/types/variables, WebSocket hints and source locations.

---

## Outputs, redaction and snapshots

Each run writes to `<out>` (or the UI state run directory):

| File | Contents |
|---|---|
| `report.html` | Self-contained human-readable HTML report |
| `findings.json` | Machine-readable findings/endpoints/metadata (raw values only when explicitly enabled) |
| `ui_data.json` | Always-redacted UI payload |
| `endpoints.csv` | Endpoint inventory CSV |
| `summary.md` | Markdown summary |
| `snapshot/manifest.json` | Asset manifest, scope, stats and run metadata (never contains raw extracted secrets or header values) |
| `snapshot/blobs/<sha256>` | Raw downloaded/inline bytes, saved verbatim |

**Redaction rules**

- Raw extracted secret values are masked by default (for example `sk_l…EfGh`).
- `--show-secrets` (or UI `show_secrets` at scan start) is the only way to include raw extracted values in `findings.json` / `report.html`. The UI still receives redacted data and reveals one value only on an explicit POST request.
- Extracted raw values never appear in logs, manifests, diffs or `ui_data.json`.
- **Snapshot blobs are raw evidence** and inherently contain the original JavaScript/JSON/source-map bytes, including any secrets they contain. Protect the out directory and snapshot accordingly.
- HTML report cells, notes, contexts and other fields are HTML-escaped; serialized JSON is emitted with safe content types.

**ZIP export**

- Default export: redacted `report.html`, `findings.json`, `endpoints.csv`, `summary.md`, optional `diff.json`, plus `README.txt`; **no snapshot blobs**. Even a `--show-secrets` run exports redacted reports because the ZIP is regenerated from redacted UI data.
- Explicit snapshot export (`--zip-include-snapshot`, UI button with confirmation, or `?include_snapshot=1`): adds `SENSITIVE-EVIDENCE-WARNING.txt`, `snapshot/manifest.json` and `snapshot/blobs/*`; reports inside remain redacted.

---

## Suppressions, notes and diffs

- Suppressions and analyst notes are stored per domain under the state directory (default `~/.bundlescope`, kept for compatibility; override with `--state-dir`).
- Suppression modes:
  - fingerprint (optionally tagged with the rule name),
  - rule + path (applies across scans for a matching source path or URL path; `*` wildcards are supported).
- Suppressions persist across rescans and are shown in the UI’s **Suppressed** filter; the UI can un-suppress a finding and remove matching entries.
- Diffs compare against `--diff-from`, a previous run directory, a previous UI/watch run, or imported previous findings. Change categories: JS files, endpoints, findings, feature flags and referenced hosts.

---

## Local web UI

Start with `python3 js-secret-scanner.py --ui` (or `python3 js-secret-scanner.py --ui --port 8770 --no-open`).

**Security model**

- Loopback binding only (`127.0.0.1`), default port `8765`.
- Per-process random access token via `?token=` or `X-BundleScope-Token` (header name kept for compatibility).
- Per-process CSRF token from `/api/state`, required on all state-changing requests via `X-CSRF-Token`.
- Strict Host allowlist (`127.0.0.1:<port>`, `localhost:<port>`), Origin/Referer/Sec-Fetch-Site checks, no CORS, `OPTIONS` rejected.
- Security headers include CSP with `default-src 'self'`, `X-Frame-Options: DENY`, `X-Content-Type-Options: nosniff`, `Referrer-Policy: no-referrer`, `Cache-Control: no-store`.
- All UI assets (HTML/CSS/JS/i18n) are embedded in `bundlescope/ui_assets.py`; no external requests.
- State directory is created with restrictive permissions (`0700`).

**Home screen**

- Target domain/URL input with live auto-scope preview showing the effective hosts and whether subdomains are included.
- Include-subdomains checkbox, **OFF by default**.
- Preset buttons: Quick / Standard / Deep.
- Advanced options: depth, max files, max pages, rate, timeout, retries, extra scope hosts, snapshot, show-secrets-at-start.
- Optional JSON inputs: paste or upload one/multiple files, validated with auto-detected kind, inline errors, remove buttons.
- Live progress panel (phase, pages, JS, maps, JSON, MB, queue, out-of-scope blocked, elapsed, current item) with Cancel.
- Runs history and local-only Watch panel.

**Run dashboard tabs**

- **Overview** — summary counts, classification/severity counts, effective scope, settings, referenced hosts, source-map originals, out-of-scope references (never requested), warnings and diff summary.
- **Findings** — search/filter by classification or Suppressed; per-finding masked value, fingerprint, location, key path, origin, confidence, rationale, redacted context; actions: copy masked evidence, copy Markdown, suppress fingerprint, suppress rule+path, un-suppress, save note, reveal raw (only for runs started with show_secrets; displayed on screen and not persisted in UI state).
- **Endpoints** — table plus CSV and JSON export downloads.
- **Files** — collected assets with kind/status/URL/size/HTTP/SHA/discovery source/detail, and out-of-scope reference table.
- **Diff** — additions/removals/changes for JS files, endpoints, findings, flags and hosts.
- **Runs** — run history with open/delete controls and watch panel.

**Other UI features**

- Language toggle English / العربية with `dir="rtl"` for Arabic and LTR-friendly monospace cells.
- Dark/light theme toggle, persisted in `localStorage`.
- ZIP download buttons: redacted ZIP (default) and ZIP + raw snapshot (confirmation warning).
- Run reopen and delete; deleted runs remove their state directory but per-domain suppressions persist.

### Screenshot-free scan-flow walkthrough

1. Open the printed `http://127.0.0.1:<port>/?token=...` URL. The UI loads embedded assets and calls `/api/state` with the token to fetch the CSRF token, presets, runs and watch status.
2. Type `https://app.example.com` (or a local fixture target). The page calls `POST /api/preview-scope` and shows `Effective scope: app.example.com · Include subdomains: No`. Checking “Include subdomains” re-runs the preview and shows `app.example.com (+subdomains)`; it remains unchecked unless you enable it.
3. Optionally open **Advanced options**, pick Quick/Standard/Deep, adjust limits, or add JSON inputs: paste JSON and click **Validate & add**, or choose files. Each input is validated through `POST /api/import-json`; valid entries are listed with their detected kind and invalid entries show errors.
4. Click **Scan**. The UI calls `POST /api/scan` (CSRF-protected) and receives `job_id` and `run_id`. It polls `GET /api/jobs/<job_id>` while showing live progress and a Cancel button. Cancel calls `POST /api/jobs/<job_id>/cancel`; the worker stops at the next bounded checkpoint, keeps partial files, analyzes what was collected and writes a consistent partial run marked `canceled`.
5. When the job completes, the UI opens the run view via `GET /api/runs/<run_id>`. Overview shows collection and finding counts, effective scope, referenced hosts, source-map originals and out-of-scope references. The scan made no requests to out-of-scope hosts.
6. Switch to **Findings**. Filter by classification or Suppressed, search, copy masked evidence, suppress a finding (fingerprint or rule+path), add a note, or un-suppress it. These actions POST to `/api/runs/<id>/findings/<fid>/...` and persist suppressions/notes per domain in the state store. If the run was started with show-secrets, **Reveal raw value** calls `/api/runs/<id>/reveal` after a confirmation and displays the value in a temporary box; the UI data file remains redacted.
7. Open **Endpoints**, then export CSV or JSON (API downloads with token headers). Open **Files** to inspect collected assets and the out-of-scope reference list. Open **Diff** after a second scan/watch/imported previous findings to see added/removed/changed JS, endpoints, findings, flags and hosts.
8. Use **Export ZIP (redacted)** for the safe bundle, or **Export ZIP + raw snapshot** after confirming the warning. Reopen saved runs from **Runs**; delete a run to remove its directory.
9. Optionally start **Watch mode** from the Home panel (or a run panel): set an interval in seconds (1–604800), click **Start watch**. The UI calls `POST /api/watch`; the server runs scans inside this UI process, diffs each tick against the previous run and lists events. **Stop watch** calls `DELETE /api/watch`. The config is saved to `<state>/watch.json` for display after restart, but watching never resumes automatically after the UI process exits.
10. Toggle the theme and language buttons at any time. Arabic switches the document to RTL; technical values remain LTR.

---

## Watch mode

- **CLI**: `python3 js-secret-scanner.py https://app.example.com --scope scope.txt --watch 300 --out js-secret-scanner-watch` rescans in-process with `diff_from` pointing at the previous run, printing change summaries. Stop with Ctrl+C.
- **UI**: `POST /api/watch` with `{"interval_seconds": 300, "config": <scan payload>}`; `GET /api/watch` returns status/events; `DELETE /api/watch` stops it. Interval must be an integer 1–604800 seconds. Runs only while the UI process is alive; no cron/systemd/webhook/external notification is installed.

---

## Tests and benchmark

Run the full test suite (54 tests, stdlib `unittest`):

```bash
python3 -m unittest discover -s tests -v
```

Run the deterministic corpus + local fixture benchmark:

```bash
python3 tools/benchmark.py
```

The benchmark exits non-zero if corpus false positives/false negatives/decoy hits are non-zero or if the fixture site is incomplete, has out-of-scope requests, or triggers the trap server.

Test modules cover:

- `test_scope_inputs.py` — domain normalization, exact/subdomain scope, auto-scope preview, JSON kind detection/validation/limits, custom rules.
- `test_analyzer.py` — key-path classification, headers/derived candidates, custom rules, corpus precision/recall/F1, determinism.
- `test_collection.py` — fixture completeness, source-map originals, out-of-scope/trap zero requests, HAR preloaded analysis, scope gate, forbidden headers, header-file secrecy.
- `test_store_suppressions.py` — fingerprints, rule+path matching, persistence, rescan suppression/import/un-suppress/note.
- `test_reports_diff.py` — redaction, `--show-secrets`, XSS escaping, ZIP redaction vs snapshot warning, diffs across runs/imports.
- `test_ui_security.py` — loopback bind, token/Host/Origin/Referer/Sec-Fetch-Site/CSRF checks, no CORS, security headers/CSP, embedded UI assets and required controls.
- `test_ui_flows.py` — preview scope, JSON import validation, fixture scan, dashboard/run APIs, finding actions, reveal gating, exports, ZIP behavior, delete, validation errors, cancel partial consistency.
- `test_ui_watch.py` — watch validation, start/immediate tick/first diff/stop, saved-config restore.
- `test_cli.py` — parser defaults, repeatable JSON inputs, local scan + ZIP, show-secrets/snapshot ZIP flags, safety/error exit codes.

---

## Project layout

```
js-secret-scanner.py           main entry point
bundlescope.py                 compatibility shim for existing invocations
bundlescope/                   internal package (name kept for compatibility)
  cli.py                       CLI, watch loop, export handling
  pipeline.py                  shared scan pipeline, scope resolution, cancellation
  models.py, redact.py         data models, masking/redaction
  reports.py                   HTML/JSON/CSV/Markdown reports, ZIP export
  store.py                     per-domain state: suppressions, notes, runs
  diff.py                      run/import diffs
  ui_server.py                 loopback HTTP server, jobs, watch manager
  ui_assets.py                 embedded HTML/CSS/JS/i18n UI
  collect/                     scope, HTTP client, collector, snapshot, JSON inputs, HTML extraction
  analyze/                     classification rules, candidate extraction, source maps, engine
fixtures/site/                 deterministic local fixture site with expected assets/finding types
corpus/                        labeled synthetic JS corpus for precision/recall
tools/benchmark.py             corpus + fixture benchmark
tools/evaluate_corpus.py       corpus evaluator
tests/                         unittest suite and fixture servers
```

---

## Known limitations / not implemented

- **Synthetic corpus**: the benchmark’s 1.0000 precision/recall/F1 comes from a small handcrafted corpus (28 expected findings and 7 expected endpoints), not from production bundles. Real minified code, novel secret formats and noisy pages can produce false positives and false negatives.
- **Brotli**: Python stdlib has no Brotli decoder. The client advertises only `Accept-Encoding: gzip, deflate`; a forced `Content-Encoding: br` response is recorded as skipped/unsupported.
- **Raw snapshot sensitivity**: snapshots intentionally store original response bytes verbatim and can contain secrets/PII. Encryption, DRM or automatic blob scrubbing is not implemented.
- **No active validation/exploitation**: no secret liveness checks, API calls with discovered keys, credential brute force, fuzzing, authentication bypass or vulnerability exploitation.
- **No out-of-scope traffic**: redirects/assets/links outside scope are never fetched; there is no proxy or browser rendering engine.
- **Watch persistence**: watch runs only inside a live process (CLI loop or UI server). There is no OS service, cron, webhook, email or push notification. A saved UI watch config is restored for visibility only and does not auto-start.
- **Single-user local UI only**: loopback HTTP only, no TLS, no multi-user login/RBAC, no remote binding, no CORS. Do not expose the port through a proxy or tunnel.
- **No external data sources**: no breach-corpus lookups, WHOIS/DNS enumeration, search-engine discovery, cloud APIs or third-party scanner integrations.
- **No arbitrary code execution from rules**: custom rules are regex data only; no JS execution or plugin system.
- **Static extraction only**: endpoints/GraphQL/WebSocket hints are derived from collected text and source maps, not from runtime traffic interception or live WebSocket handshakes.
