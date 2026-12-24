"""Self-contained HTML/CSS/JS for the js-secret-scanner local UI (no external assets)."""

UI_HTML = r'''<!doctype html>
<html lang="en" data-theme="dark">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>js-secret-scanner</title>
<style>
:root{color-scheme:dark;--bg:#0e1116;--panel:#161b22;--panel2:#11161c;--fg:#e6edf3;--muted:#9aa7b4;--line:#2a3340;--accent:#4f8cff;--accent2:#2f6fe0;--danger:#e5534b;--warn:#d29922;--ok:#3fb950;--crit:#ff6b61;--high:#ff9f43;--med:#e3b341;--low:#8fa3b8;--info:#58a6ff;--chip:#1f2937;--shadow:0 8px 26px rgba(0,0,0,.35)}
html[data-theme="light"]{color-scheme:light;--bg:#f4f6f9;--panel:#ffffff;--panel2:#f8fafc;--fg:#1b2430;--muted:#5b6775;--line:#d7dee7;--accent:#1a56db;--accent2:#1648b8;--danger:#c0392b;--warn:#9a6700;--ok:#1a7f37;--crit:#b42318;--high:#c4320a;--med:#a15c07;--low:#475467;--info:#175cd3;--chip:#eef2f7;--shadow:0 6px 20px rgba(20,30,50,.08)}
*{box-sizing:border-box}
html,body{margin:0;padding:0}
body{background:var(--bg);color:var(--fg);font:14px/1.5 system-ui,-apple-system,"Segoe UI",Roboto,"Noto Sans","Noto Sans Arabic",Tahoma,Arial,sans-serif;min-height:100vh}
button,input,select,textarea{font:inherit;color:inherit}
button{background:var(--panel2);border:1px solid var(--line);border-radius:7px;padding:7px 12px;cursor:pointer;transition:border-color .15s,background .15s}
button:hover{border-color:var(--accent)}
button:disabled{opacity:.55;cursor:not-allowed}
button.primary{background:var(--accent);border-color:var(--accent);color:#fff;font-weight:600}
button.primary:hover{background:var(--accent2)}
button.danger{background:transparent;border-color:var(--danger);color:var(--danger)}
button.danger-outline{background:transparent;border-color:var(--warn);color:var(--warn)}
button.small{padding:4px 9px;font-size:12px}
input[type=text],input[type=url],input[type=number],textarea,select{background:var(--panel2);border:1px solid var(--line);border-radius:7px;padding:8px 10px;width:100%}
input:focus,textarea:focus,select:focus{outline:2px solid var(--accent);outline-offset:1px}
textarea{min-height:80px;resize:vertical}
label{font-size:13px;color:var(--fg);font-weight:500}
.muted{color:var(--muted)}
.hidden{display:none !important}
.mono,code,pre{font-family:ui-monospace,SFMono-Regular,Menlo,Consolas,"Liberation Mono",monospace;font-size:12.5px}
code{background:var(--chip);padding:1px 5px;border-radius:4px;word-break:break-word}
pre{background:var(--panel2);border:1px solid var(--line);border-radius:7px;padding:10px;overflow:auto;white-space:pre-wrap;word-break:break-word}
.topbar{display:flex;align-items:center;justify-content:space-between;gap:12px;padding:12px 22px;background:var(--panel);border-bottom:1px solid var(--line);position:sticky;top:0;z-index:20;flex-wrap:wrap}
.brand{font-size:18px;font-weight:700;letter-spacing:.2px;display:flex;align-items:center;gap:8px}
.tag{font-size:11px;font-weight:500;color:var(--muted);border:1px solid var(--line);border-radius:999px;padding:1px 8px}
.top-actions{display:flex;gap:8px;align-items:center;flex-wrap:wrap}
main{max-width:1280px;margin:0 auto;padding:20px 18px 60px}
.card{background:var(--panel);border:1px solid var(--line);border-radius:12px;padding:16px 18px;margin-bottom:16px;box-shadow:var(--shadow)}
h1{font-size:24px;margin:0 0 6px}h2{font-size:19px;margin:0 0 8px}h3{font-size:15px;margin:16px 0 8px}
.hero h1{font-size:26px}
.row{display:flex;gap:8px;align-items:center;flex-wrap:wrap}
.row.between{justify-content:space-between}
.grow{flex:1;min-width:180px}
.grid{display:grid;grid-template-columns:repeat(auto-fit,minmax(150px,1fr));gap:10px}
.grid.two{grid-template-columns:repeat(auto-fit,minmax(260px,1fr))}
.field{display:flex;flex-direction:column;gap:4px;margin:8px 0}
.check{display:flex;align-items:flex-start;gap:8px;font-weight:400;margin:8px 0;cursor:pointer}
.check input{margin-top:3px;width:auto}
.hint{font-size:12px;color:var(--muted);margin:2px 0 0}
.scope-preview{background:var(--panel2);border:1px dashed var(--line);border-radius:8px;padding:9px 12px;margin:10px 0;font-size:13px}
.scope-preview b{color:var(--accent)}
.error-text{color:var(--danger)}
.ok-text{color:var(--ok)}
.warn-box{background:color-mix(in srgb,var(--warn) 14%,transparent);border:1px solid color-mix(in srgb,var(--warn) 55%,transparent);border-radius:8px;padding:9px 12px;margin:8px 0;font-size:13px}
.warn-box.danger{background:color-mix(in srgb,var(--danger) 12%,transparent);border-color:color-mix(in srgb,var(--danger) 55%,transparent)}
details.advanced{border:1px solid var(--line);border-radius:9px;padding:8px 12px;margin:12px 0;background:var(--panel2)}
details.advanced summary{cursor:pointer;font-weight:600;padding:3px 0}
details.advanced[open] summary{margin-bottom:8px}
.preset-row{display:flex;gap:6px;flex-wrap:wrap;margin:6px 0 10px}
.preset-row button.active{background:var(--accent);border-color:var(--accent);color:#fff}
.progress-wrap{height:9px;background:var(--panel2);border:1px solid var(--line);border-radius:999px;overflow:hidden;margin:10px 0}
.progress-bar{height:100%;width:10%;background:linear-gradient(90deg,var(--accent),var(--ok));transition:width .3s}
.stat{background:var(--panel2);border:1px solid var(--line);border-radius:9px;padding:9px 12px}
.stat b{display:block;font-size:19px;line-height:1.25}
.stat span{font-size:12px;color:var(--muted)}
.badge{display:inline-block;font-size:11px;line-height:1.5;border:1px solid var(--line);border-radius:999px;padding:1px 8px;background:var(--chip);white-space:nowrap}
.badge.likely_secret{color:var(--crit);border-color:color-mix(in srgb,var(--crit) 50%,var(--line))}
.badge.review{color:var(--med);border-color:color-mix(in srgb,var(--med) 50%,var(--line))}
.badge.intended_public{color:var(--info);border-color:color-mix(in srgb,var(--info) 50%,var(--line))}
.badge.critical,.badge.high{color:var(--crit)}
.badge.medium{color:var(--high)}
.badge.low{color:var(--low)}
.badge.ok{color:var(--ok)}
.badge.pending{color:var(--warn)}
.badge.danger{color:var(--danger)}
table{width:100%;border-collapse:collapse;font-size:12.8px}
th,td{border-bottom:1px solid var(--line);padding:7px 8px;text-align:start;vertical-align:top;word-break:break-word}
th{font-weight:600;color:var(--muted);white-space:nowrap;background:var(--panel2)}
.table-wrap{overflow-x:auto;border:1px solid var(--line);border-radius:9px}
.run-head{display:flex;gap:14px;align-items:flex-start;flex-wrap:wrap;justify-content:space-between}
.run-head h2{margin:0}
.tabs{display:flex;gap:6px;flex-wrap:wrap;margin:6px 0 14px}
.tabs button{border-radius:8px;padding:7px 13px}
.tabs button.active{background:var(--accent);border-color:var(--accent);color:#fff;font-weight:600}
.tabs .count{opacity:.8;font-size:11px;margin-inline-start:4px}
.finding{border:1px solid var(--line);border-radius:10px;padding:12px 14px;margin-bottom:10px;background:var(--panel)}
.finding.suppressed{opacity:.72;border-style:dashed}
.finding-head{display:flex;gap:8px;align-items:center;flex-wrap:wrap;margin-bottom:6px}
.finding-title{font-weight:700;word-break:break-word}
.finding-meta{display:grid;grid-template-columns:150px 1fr;gap:4px 10px;font-size:12.5px;margin:8px 0}
.finding-meta dt{color:var(--muted)}
.finding-meta dd{margin:0;word-break:break-word}
.ctx{display:block;white-space:pre-wrap;max-height:120px;overflow:auto}
.actions{display:flex;gap:6px;flex-wrap:wrap;margin-top:8px}
.note-box{margin-top:8px}
.note-box textarea{min-height:52px}
.raw-box{margin-top:8px;border:1px solid var(--danger);border-radius:8px;padding:8px 10px;background:color-mix(in srgb,var(--danger) 8%,transparent)}
.filter-bar{display:flex;gap:6px;flex-wrap:wrap;align-items:center;margin-bottom:12px}
.filter-bar input[type=text]{max-width:280px}
.filter-bar button.active{background:var(--accent);border-color:var(--accent);color:#fff}
.empty{padding:18px;text-align:center;color:var(--muted);border:1px dashed var(--line);border-radius:9px}
.watch-grid{display:grid;grid-template-columns:repeat(auto-fit,minmax(180px,1fr));gap:8px;align-items:end}
.toast{position:fixed;inset-inline-end:18px;bottom:18px;max-width:380px;background:var(--panel);border:1px solid var(--accent);color:var(--fg);padding:10px 14px;border-radius:9px;box-shadow:var(--shadow);z-index:60;font-size:13px}
.toast.error{border-color:var(--danger)}
.toast.warn{border-color:var(--warn)}
details.section{border:1px solid var(--line);border-radius:9px;padding:8px 12px;margin:8px 0;background:var(--panel2)}
details.section summary{cursor:pointer;font-weight:600}
ul.plain{margin:6px 0;padding-inline-start:20px}
.kv{display:grid;grid-template-columns:170px 1fr;gap:4px 12px;font-size:13px}
.kv dt{color:var(--muted)}.kv dd{margin:0;word-break:break-word}
html[dir="rtl"] .mono,html[dir="rtl"] code,html[dir="rtl"] pre,html[dir="rtl"] .endpoint-cell{direction:ltr;text-align:left;unicode-bidi:plaintext}
@media(max-width:700px){main{padding:14px 10px 50px}.card{padding:12px}.finding-meta{grid-template-columns:1fr}.kv{grid-template-columns:1fr}.topbar{padding:10px 12px}}
</style>
</head>
<body>
<header class="topbar">
  <div class="brand">js-secret-scanner <span class="tag" data-i18n="localTag"></span></div>
  <div class="top-actions">
    <span id="session-note" class="tag" data-i18n="sessionTag"></span>
    <button id="theme-btn" type="button" title="Theme"></button>
    <button id="lang-btn" type="button"></button>
  </div>
</header>
<main>
  <section id="home-view">
    <div class="card hero">
      <h1 data-i18n="homeTitle"></h1>
      <p class="muted" data-i18n="homeSub"></p>
      <form id="scan-form" autocomplete="off">
        <div class="field">
          <label for="target" data-i18n="targetLabel"></label>
          <div class="row">
            <input id="target" class="grow mono" type="text" inputmode="url" spellcheck="false" placeholder="https://app.example.com">
            <button type="submit" id="scan-btn" class="primary" data-i18n="scan"></button>
          </div>
        </div>
        <label class="check"><input type="checkbox" id="include-subdomains"> <span><span data-i18n="includeSubdomains"></span><br><span class="hint" data-i18n="includeSubdomainsHint"></span></span></label>
        <div id="scope-preview" class="scope-preview"></div>
        <details class="advanced" id="advanced-box">
          <summary data-i18n="advanced"></summary>
          <div class="field">
            <label data-i18n="preset"></label>
            <div class="preset-row" id="preset-row">
              <button type="button" data-preset="quick" data-i18n="quick"></button>
              <button type="button" data-preset="standard" data-i18n="standard"></button>
              <button type="button" data-preset="deep" data-i18n="deep"></button>
            </div>
          </div>
          <div class="grid">
            <div class="field"><label for="opt-depth" data-i18n="depth"></label><input id="opt-depth" type="number" min="0" max="10" step="1" value="2"></div>
            <div class="field"><label for="opt-max-files" data-i18n="maxFiles"></label><input id="opt-max-files" type="number" min="1" max="20000" step="1" value="300"></div>
            <div class="field"><label for="opt-max-pages" data-i18n="maxPages"></label><input id="opt-max-pages" type="number" min="1" max="5000" step="1" value="25"></div>
            <div class="field"><label for="opt-rate" data-i18n="rate"></label><input id="opt-rate" type="number" min="0.05" max="1000" step="0.1" value="1"></div>
            <div class="field"><label for="opt-timeout" data-i18n="timeout"></label><input id="opt-timeout" type="number" min="1" max="300" step="1" value="20"></div>
            <div class="field"><label for="opt-retries" data-i18n="retries"></label><input id="opt-retries" type="number" min="0" max="10" step="1" value="2"></div>
          </div>
          <div class="field">
            <label for="extra-hosts" data-i18n="extraHosts"></label>
            <input id="extra-hosts" type="text" placeholder="api.example.com, cdn.example.com">
            <div class="hint" data-i18n="extraHostsHint"></div>
          </div>
          <label class="check"><input type="checkbox" id="opt-snapshot" checked> <span><span data-i18n="snapshot"></span><br><span class="hint" data-i18n="snapshotHint"></span></span></label>
          <label class="check"><input type="checkbox" id="opt-show-secrets"> <span><span data-i18n="showSecrets"></span><br><span class="hint error-text" data-i18n="showSecretsHint"></span></span></label>
          <div class="warn-box">
            <b data-i18n="jsonInputs"></b>
            <div class="hint" data-i18n="jsonInputsHint"></div>
            <div class="row" style="margin-top:8px">
              <input id="json-file" type="file" accept=".json,application/json" multiple style="max-width:280px">
              <button type="button" id="json-paste-toggle" data-i18n="pasteJson"></button>
            </div>
            <div id="json-paste-wrap" class="hidden" style="margin-top:8px">
              <textarea id="json-paste" placeholder='{"hosts":["app.example.com"]}'></textarea>
              <div class="row" style="margin-top:6px"><button type="button" id="json-paste-add" data-i18n="validateAdd"></button></div>
            </div>
            <div id="json-import-list" style="margin-top:8px"></div>
          </div>
        </details>
        <div class="row" style="margin-top:6px">
          <button type="submit" id="scan-btn-2" class="primary" data-i18n="scan"></button>
          <span class="hint" data-i18n="homeHint"></span>
        </div>
      </form>
    </div>

    <div id="scan-progress" class="card hidden">
      <div class="row between">
        <h2 data-i18n="liveProgress"></h2>
        <div class="row">
          <span id="progress-phase" class="badge pending"></span>
          <button type="button" id="cancel-btn" class="danger" data-i18n="cancel"></button>
        </div>
      </div>
      <div class="progress-wrap"><div id="progress-bar" class="progress-bar"></div></div>
      <div class="grid" id="progress-stats"></div>
      <div class="hint mono" id="progress-current" style="margin-top:8px;word-break:break-all"></div>
      <div id="progress-error" class="error-text" style="margin-top:8px"></div>
    </div>

    <div id="home-runs" class="card"></div>
    <div id="home-watch" class="card"></div>
  </section>

  <section id="run-view" class="hidden">
    <div class="card run-head">
      <div class="row" style="align-items:flex-start">
        <button type="button" id="back-home-btn" data-i18n="backHome"></button>
        <div>
          <h2 id="run-title"></h2>
          <div id="run-sub" class="muted"></div>
        </div>
      </div>
      <div class="row">
        <button type="button" id="zip-redacted-btn" data-i18n="exportRedactedZip"></button>
        <button type="button" id="zip-snapshot-btn" class="danger-outline" data-i18n="exportSnapshotZip"></button>
      </div>
    </div>
    <nav class="tabs" id="tab-nav"></nav>
    <div id="tab-overview" class="tab-panel"></div>
    <div id="tab-findings" class="tab-panel hidden"></div>
    <div id="tab-endpoints" class="tab-panel hidden"></div>
    <div id="tab-files" class="tab-panel hidden"></div>
    <div id="tab-diff" class="tab-panel hidden"></div>
    <div id="tab-runs" class="tab-panel hidden"></div>
  </section>
</main>
<div id="toast" class="toast hidden" role="status" aria-live="polite"></div>
<script>
"use strict";
const TOKEN = new URLSearchParams(location.search).get("token") || "";
let CSRF = "";
let LANG = "en";
let THEME = "dark";
let STATE = {presets:{}, runs:[], jobs:[], watch:{}};
let PRESETS = {quick:{depth:0,max_pages:1,max_files:60,rate:2}, standard:{depth:2,max_pages:25,max_files:300,rate:1}, deep:{depth:4,max_pages:100,max_files:1000,rate:0.5}};
let SELECTED_PRESET = "standard";
let IMPORTED_JSON = [];
let CURRENT_JOB = null;
let JOB_POLL = null;
let WATCH_POLL = null;
let CURRENT_RUN = null;
let CURRENT_RUN_ID = "";
let ACTIVE_TAB = "overview";
let FINDINGS_FILTER = "all";
let FINDINGS_SEARCH = "";
let LAST_SCAN_CONFIG = null;
let LAST_WATCH_EVENTS_SIG = "";
let SCOPE_TIMER = null;

const I18N = {
en: {
 localTag:"local · stdlib only", sessionTag:"per-session token", themeDark:"Light theme", themeLight:"Dark theme", langButton:"العربية",
 homeTitle:"JavaScript bundle & secret triage", homeSub:"Enter one domain or URL. js-secret-scanner collects in-scope HTML, JavaScript, chunks, manifests, source maps and JSON, triages secrets/review items, and maps endpoints. Out-of-scope hosts are never requested.",
 targetLabel:"Domain or URL", scan:"Scan", scanBusy:"Scanning…", includeSubdomains:"Include subdomains", includeSubdomainsHint:"Default OFF. Only the exact host (and any extra scope hosts) is in scope unless enabled.",
 advanced:"Advanced options", preset:"Preset", quick:"Quick", standard:"Standard", deep:"Deep", depth:"Page-link depth", maxFiles:"Max files", maxPages:"Max pages", rate:"Requests / second", timeout:"Timeout (s)", retries:"Retries", extraHosts:"Extra scope hosts", extraHostsHint:"Comma-separated in-scope hosts (exact hosts unless subdomains are enabled). Example: api.example.com, cdn.example.com", snapshot:"Save raw snapshot", snapshotHint:"Stores downloaded bytes under snapshot/ for resumable scans and diffs. Snapshot blobs are raw evidence; reports stay redacted.", showSecrets:"Start run with raw reveal available (show secrets)", showSecretsHint:"Advanced: marks this run as allowed to reveal raw values on explicit click. Reports default to masked values; raw values are stored only for this run.", jsonInputs:"Optional JSON inputs", jsonInputsHint:"Upload or paste JSON; type is auto-detected: scope, seed URLs, HAR, scan config, custom rules, suppressions, previous findings. Limits: 5 MB / depth 64. Custom rules are validated regex data, never executed.", pasteJson:"Paste JSON", validateAdd:"Validate & add", jsonInputsList:"Imported JSON inputs", noJsonInputs:"No JSON inputs added.", remove:"Remove", homeHint:"Scope is enforced before every request; redirects and referenced assets outside scope are only listed.", effectiveScope:"Effective scope", scopeEmpty:"Enter a domain or URL to preview the effective scope.", scopeLocal:"Local only", scopePreviewErrors:"Scope/input messages",
 liveProgress:"Live scan progress", cancel:"Cancel", canceling:"Canceling…", phase:"Phase", queued:"Queued", running:"Running", collect:"Collecting", analyze:"Analyzing", complete:"Complete", done:"Done", canceled:"Canceled", failed:"Failed",
 pages:"Pages", jsFiles:"JS files", maps:"Source maps", jsonFiles:"JSON / manifests", mb:"Stored MB", queue:"Queue", skippedOutOfScope:"Out-of-scope blocked", elapsed:"Elapsed (s)", current:"Current",
 homeRuns:"Runs history", open:"Open", delete:"Delete", deleteConfirm:"Delete this run and its snapshot/reports from the local state directory?", noRuns:"No runs yet.", runId:"Run", date:"Started", status:"Status", target:"Target", findingsCount:"Findings", suppressedCount:"Suppressed", scopeLabel:"Scope", presetLabel:"Preset",
 backHome:"← Home", exportRedactedZip:"Export ZIP (redacted)", exportSnapshotZip:"Export ZIP + raw snapshot", exportSnapshotWarn:"This ZIP will include raw snapshot blobs (downloaded JavaScript/JSON/source maps) which may contain live secrets. Default exports are redacted. Continue?", downloadDone:"Download ready.", downloadFailed:"Download failed.",
 overview:"Overview", findings:"Findings", endpoints:"Endpoints", files:"Files", diff:"Diff", runs:"Runs",
 runSummary:"Summary", runSettings:"Settings", referencedHosts:"Referenced hosts", sourceMapSources:"Source-map original files", outOfScope:"Out-of-scope references (never requested)", warnings:"Input / import messages", ruleErrors:"Rule validation messages", none:"None", yes:"Yes", no:"No", suppressed:"Suppressed", custom:"custom", revealAvailable:"Raw reveal available", watchBadge:"watch run",
 settingsShowSecrets:"show_secrets", settingsSnapshot:"snapshot", settingsDepth:"depth", settingsMaxPages:"max_pages", settingsMaxFiles:"max_files", settingsRate:"rate", settingsTimeout:"timeout", settingsRetries:"retries", settingsMaxFile:"max_file_mb", settingsMaxTotal:"max_total_mb", settingsIncludeSubs:"include_subdomains", settingsPreset:"preset",
 filterAll:"All", filterSuppressed:"Suppressed", searchFindings:"Search type, value, URL, key path, rationale…", noFindings:"No findings in this view.", noEndpoints:"No endpoints extracted.", noFiles:"No files collected.", noDiff:"No previous run or imported findings were available for this run. Use watch mode or --diff-from to compare runs.",
 maskedValue:"Masked value", fingerprint:"Fingerprint", location:"Location", keyPath:"Key path", origin:"Origin", rationale:"Rationale", redactedContext:"Redacted context", note:"Note", notePlaceholder:"Add an analyst note (persisted per domain for this finding)…", saveNote:"Save note", noteSaved:"Note saved.", copyEvidence:"Copy masked evidence", copyMarkdown:"Copy Markdown", copied:"Copied to clipboard.", copyFailed:"Clipboard unavailable.", falsePositive:"Mark false positive / suppress", suppressRulePath:"Suppress rule + path", unsuppress:"Un-suppress", suppressedToast:"Finding suppressed for this domain (persisted).", unsuppressedToast:"Finding un-suppressed for this domain.", reveal:"Reveal raw value", revealWarning:"Reveal the raw unmasked value? Raw values are only available because this run was started with show_secrets enabled. It will be displayed on screen, not persisted in the UI or notes.", revealOnceNote:"Shown on explicit request. Not saved in UI state or notes.", hide:"Hide", rawValue:"Raw value",
 exportCsv:"Export CSV", exportJson:"Export JSON", method:"Method", endpoint:"Endpoint", queryParams:"Query params", bodyParams:"Body params", authHints:"Auth hints", graphql:"GraphQL", source:"Source", kind:"Kind", size:"Size", httpStatus:"HTTP", discoveredFrom:"Discovered from", detail:"Detail", sha:"SHA-256", websocket:"WS",
 changes:"Changes vs previous", added:"Added", removed:"Removed", changed:"Changed", jsFilesDiff:"JS files", endpointsDiff:"Endpoints", findingsDiff:"Findings", flagsDiff:"Flags", hostsDiff:"Hosts",
 watchTitle:"Watch mode (local only)", watchHint:"Rescans the saved domain inside this UI process only. No OS service, cron, webhook or external notification is installed. Each rescan diffs against the previous run and surfaces changes here.", watchInterval:"Interval (seconds)", watchStart:"Start watch", watchStop:"Stop watch", watchEnabled:"Watch active", watchDisabled:"Watch stopped", watchEvents:"Watch events", watchNoEvents:"No watch cycles yet.", watchTarget:"Watched target", nextScan:"Next scan", lastDiff:"Last change", lastCheck:"Last check", watchStarted:"Watch started.", watchStopped:"Watch stopped.", watchNeedsConfig:"Run a scan in this session or open a saved watch config first.", watchProcessOnly:"Runs only while this UI server process is alive.", watchCycle:"Cycle", watchChangeCol:"Change summary", watchProcessNote:"Persisted schedule (inactive after restart): config saved; start again to resume.",
 selectRun:"Select a run from Runs history or start a new scan.", loading:"Loading…", error:"Error", allFiles:"All collected files", filesSummary:"Files", invalidJson:"Invalid JSON", validJson:"Valid JSON input", importedOk:"JSON input added.", removedJson:"JSON input removed.", targetRequired:"Enter a domain or URL to scan.", scanFailed:"Scan failed.", scanStarted:"Scan started.", runLoaded:"Run loaded.", tokenMissing:"Session token missing. Reopen the URL printed by the local UI.", apiUnauthorized:"Access token or CSRF check failed. Reload the UI from the printed URL.", sessionExpired:"Session rejected.",
 likely_secret:"Likely secret", review:"Review", intended_public:"Intended public", severity:"Severity", confidence:"Confidence", scopeLine:"Effective scope", analysisStats:"Collection & analysis", fileBreakdown:"Files", outOfScopeHint:"Only listed, never requested.", sourceMapsHint:"Original files embedded in or referenced by source maps.", waitingForRun:"Waiting for first result…", watchEventEmpty:"No changes recorded yet.", importedFrom:"input", unknownKind:"unknown", suppressModeFP:"fingerprint", rerunHint:"Start another scan from Home; previous runs remain available in history."
},
ar: {
 localTag:"محلي · مكتبة بايثون القياسية فقط", sessionTag:"رمز جلسة مؤقت", themeDark:"الوضع الفاتح", themeLight:"الوضع الداكن", langButton:"English",
 homeTitle:"فحص حزم جافاسكربت والأسرار المضمنة", homeSub:"أدخل نطاقاً واحداً أو رابطاً. يجمع js-secret-scanner صفحات HTML وملفات جافاسكربت والخرائط والمخططات و JSON داخل النطاق فقط، ويصنّف الأسرار وعناصر المراجعة ويستخرج نقاط النهاية. لا تُطلب أي مضيفات خارج النطاق إطلاقاً.",
 targetLabel:"النطاق أو الرابط", scan:"ابدأ الفحص", scanBusy:"جارٍ الفحص…", includeSubdomains:"تضمين النطاقات الفرعية", includeSubdomainsHint:"معطّل افتراضياً. النطاق المحدد فقط (والمضيفات الإضافية) داخل النطاق ما لم يُفعّل.", advanced:"خيارات متقدمة", preset:"الإعداد المسبق", quick:"سريع", standard:"قياسي", deep:"عميق", depth:"عمق روابط الصفحات", maxFiles:"أقصى عدد ملفات", maxPages:"أقصى عدد صفحات", rate:"طلبات / ثانية", timeout:"المهلة (ثانية)", retries:"إعادة المحاولة", extraHosts:"مضيفات نطاق إضافية", extraHostsHint:"مضيفات داخل النطاق مفصولة بفواصل. مثال: api.example.com, cdn.example.com", snapshot:"حفظ اللقطة الخام", snapshotHint:"يحفظ الملفات المنزّلة تحت snapshot/ للاستئناف والمقارنة. اللقطة دليل خام أما التقارير فتبقى مموّهة.", showSecrets:"بدء الفحص مع إمكانية كشف القيم الخام", showSecretsHint:"متقدم: يسمح بكشف القيم الخام بنقرة صريحة فقط. التقارير تبقى مموّهة افتراضياً والقيم الخام تُحفظ لهذه الجولة فقط.", jsonInputs:"مدخلات JSON اختيارية", jsonInputsHint:"ارفع أو الصق JSON وسيُكتشف النوع تلقائياً: نطاق، روابط بذور، HAR، إعدادات فحص، قواعد مخصصة، استثناءات، نتائج سابقة. الحد 5 ميغابايت والعمق 64. القواعد المخصصة بيانات regex يتم التحقق منها ولا تُنفّذ أبداً.", pasteJson:"لصق JSON", validateAdd:"تحقق وأضف", jsonInputsList:"مدخلات JSON المضافة", noJsonInputs:"لا توجد مدخلات JSON.", remove:"إزالة", homeHint:"يُفرض النطاق قبل كل طلب؛ التحويلات والموارد الخارجية تُسجّل فقط ولا تُطلب.", effectiveScope:"النطاق الفعلي", scopeEmpty:"أدخل نطاقاً أو رابطاً لمعاينة النطاق الفعلي.", scopeLocal:"محلي فقط", scopePreviewErrors:"رسائل النطاق/المدخلات",
 liveProgress:"تقدم الفحص المباشر", cancel:"إلغاء", canceling:"جارٍ الإلغاء…", phase:"المرحلة", queued:"في الانتظار", running:"قيد التشغيل", collect:"الجمع", analyze:"التحليل", complete:"اكتمل", done:"تم", canceled:"ملغى", failed:"فشل",
 pages:"الصفحات", jsFiles:"ملفات JS", maps:"خرائط المصدر", jsonFiles:"JSON / المخططات", mb:"الميغابايت المخزنة", queue:"قائمة الانتظار", skippedOutOfScope:"خارج النطاق (محجوب)", elapsed:"الزمن (ث)", current:"الحالي",
 homeRuns:"سجل الجولات", open:"فتح", delete:"حذف", deleteConfirm:"حذف هذه الجولة ولقطتها وتقاريرها من مجلد الحالة المحلي؟", noRuns:"لا توجد جولات بعد.", runId:"الجولة", date:"البدء", status:"الحالة", target:"الهدف", findingsCount:"النتائج", suppressedCount:"المستثناة", scopeLabel:"النطاق", presetLabel:"الإعداد",
 backHome:"→ الرئيسية", exportRedactedZip:"تصدير ZIP (مموّه)", exportSnapshotZip:"تصدير ZIP + اللقطة الخام", exportSnapshotWarn:"سيحتوي هذا الملف على لقطات خام (جافاسكربت/JSON/خرائط) قد تحوي أسراراً حية. التصدير الافتراضي مموّه. هل تريد المتابعة؟", downloadDone:"التنزيل جاهز.", downloadFailed:"فشل التنزيل.",
 overview:"نظرة عامة", findings:"النتائج", endpoints:"نقاط النهاية", files:"الملفات", diff:"المقارنة", runs:"الجولات",
 runSummary:"الملخص", runSettings:"الإعدادات", referencedHosts:"المضيفات المشار إليها", sourceMapSources:"ملفات المصدر الأصلية", outOfScope:"مراجع خارج النطاق (لم تُطلب)", warnings:"رسائل المدخلات", ruleErrors:"أخطاء القواعد", none:"لا شيء", yes:"نعم", no:"لا", suppressed:"مستثنى", custom:"مخصص", revealAvailable:"الكشف الخام متاح", watchBadge:"جولة مراقبة",
 settingsShowSecrets:"show_secrets", settingsSnapshot:"snapshot", settingsDepth:"depth", settingsMaxPages:"max_pages", settingsMaxFiles:"max_files", settingsRate:"rate", settingsTimeout:"timeout", settingsRetries:"retries", settingsMaxFile:"max_file_mb", settingsMaxTotal:"max_total_mb", settingsIncludeSubs:"include_subdomains", settingsPreset:"preset",
 filterAll:"الكل", filterSuppressed:"المستثناة", searchFindings:"ابحث في النوع أو القيمة أو الرابط أو المسار…", noFindings:"لا توجد نتائج في هذا العرض.", noEndpoints:"لم تُستخرج نقاط نهاية.", noFiles:"لم تُجمع ملفات.", noDiff:"لا توجد جولة سابقة أو نتائج مستوردة للمقارنة.",
 maskedValue:"القيمة المموّهة", fingerprint:"البصمة", location:"الموقع", keyPath:"مسار المفتاح", origin:"المصدر", rationale:"السبب", redactedContext:"السياق المموّه", note:"ملاحظة", notePlaceholder:"أضف ملاحظة محلل (تُحفظ للنطاق لهذه النتيجة)…", saveNote:"حفظ الملاحظة", noteSaved:"تم حفظ الملاحظة.", copyEvidence:"نسخ الدليل المموّه", copyMarkdown:"نسخ Markdown", copied:"تم النسخ.", copyFailed:"الحافظة غير متاحة.", falsePositive:"اعتبارها إيجابية خاطئة / استثناء", suppressRulePath:"استثناء القاعدة + المسار", unsuppress:"إلغاء الاستثناء", suppressedToast:"تم استثناء النتيجة لهذا النطاق (محفوظ).", unsuppressedToast:"تم إلغاء الاستثناء لهذا النطاق.", reveal:"كشف القيمة الخام", revealWarning:"كشف القيمة الخام غير المموّهة؟ تتوفر القيم الخام فقط لأن الجولة بدأت بخيار show_secrets. ستُعرض على الشاشة ولا تُحفظ في حالة الواجهة أو الملاحظات.", revealOnceNote:"معروضة بطلب صريح. غير محفوظة في حالة الواجهة.", hide:"إخفاء", rawValue:"القيمة الخام",
 exportCsv:"تصدير CSV", exportJson:"تصدير JSON", method:"الطريقة", endpoint:"نقطة النهاية", queryParams:"معاملات الاستعلام", bodyParams:"معاملات الجسم", authHints:"تلميحات المصادقة", graphql:"GraphQL", source:"المصدر", kind:"النوع", size:"الحجم", httpStatus:"HTTP", discoveredFrom:"اكتُشف من", detail:"التفصيل", sha:"SHA-256", websocket:"WS",
 changes:"التغييرات مقارنة بالسابق", added:"أضيف", removed:"حُذف", changed:"تغيّر", jsFilesDiff:"ملفات JS", endpointsDiff:"نقاط النهاية", findingsDiff:"النتائج", flagsDiff:"الأعلام", hostsDiff:"المضيفات",
 watchTitle:"وضع المراقبة (محلي فقط)", watchHint:"يعيد فحص النطاق المحفوظ داخل عملية الواجهة فقط. لا تُثبّت أي خدمة نظام أو cron أو إشعار خارجي. كل إعادة فحص تُقارن بالجولة السابقة وتعرض التغييرات هنا.", watchInterval:"الفاصل (ثانية)", watchStart:"بدء المراقبة", watchStop:"إيقاف المراقبة", watchEnabled:"المراقبة نشطة", watchDisabled:"المراقبة متوقفة", watchEvents:"أحداث المراقبة", watchNoEvents:"لا توجد دورات بعد.", watchTarget:"الهدف المراقب", nextScan:"الفحص القادم", lastDiff:"آخر تغيير", lastCheck:"آخر فحص", watchStarted:"بدأت المراقبة.", watchStopped:"أوقفت المراقبة.", watchNeedsConfig:"شغّل فحصاً في هذه الجلسة أو افتح إعداد مراقبة محفوظاً أولاً.", watchProcessOnly:"تعمل فقط ما دامت عملية الواجهة حية.", watchCycle:"الدورة", watchChangeCol:"ملخص التغيير", watchProcessNote:"الإعداد المحفوظ (غير نشط بعد إعادة التشغيل): يمكن بدء المراقبة مجدداً.",
 selectRun:"اختر جولة من السجل أو ابدأ فحصاً جديداً.", loading:"جارٍ التحميل…", error:"خطأ", allFiles:"كل الملفات المجمّعة", filesSummary:"الملفات", invalidJson:"JSON غير صالح", validJson:"مدخل JSON صالح", importedOk:"أُضيف مدخل JSON.", removedJson:"أُزيل مدخل JSON.", targetRequired:"أدخل نطاقاً أو رابطاً للفحص.", scanFailed:"فشل الفحص.", scanStarted:"بدأ الفحص.", runLoaded:"تم تحميل الجولة.", tokenMissing:"رمز الجلسة مفقود. أعد فتح الرابط الذي تطبعه الواجهة.", apiUnauthorized:"فشل التحقق من الرمز أو CSRF. أعد تحميل الواجهة من الرابط المطبوع.", sessionExpired:"رُفضت الجلسة.",
 likely_secret:"سر محتمل", review:"مراجعة", intended_public:"عام مقصود", severity:"الخطورة", confidence:"الثقة", scopeLine:"النطاق الفعلي", analysisStats:"الجمع والتحليل", fileBreakdown:"الملفات", outOfScopeHint:"تُسجّل فقط ولا تُطلب.", sourceMapsHint:"الملفات الأصلية المضمنة أو المشار إليها في الخرائط.", waitingForRun:"بانتظار أول نتيجة…", watchEventEmpty:"لا تغييرات مسجلة بعد.", importedFrom:"مدخل", unknownKind:"غير معروف", suppressModeFP:"بصمة", rerunHint:"ابدأ فحصاً آخر من الرئيسية؛ تبقى الجولات السابقة في السجل."
}
};

function t(key, vars){
  const dict = I18N[LANG] || I18N.en;
  let s = Object.prototype.hasOwnProperty.call(dict, key) ? dict[key] : (I18N.en[key] || key);
  if (vars) { for (const k of Object.keys(vars)) s = s.replace(new RegExp("\\{"+k+"\\}","g"), String(vars[k])); }
  return s;
}
function esc(v){
  return String(v === null || v === undefined ? "" : v)
    .replace(/&/g,"&amp;").replace(/</g,"&lt;").replace(/>/g,"&gt;")
    .replace(/"/g,"&quot;").replace(/'/g,"&#39;");
}
function $(id){ return document.getElementById(id); }
function toast(msg, kind){
  const el = $("toast");
  el.textContent = msg;
  el.className = "toast" + (kind ? " " + kind : "");
  clearTimeout(el._timer);
  el._timer = setTimeout(function(){ el.className = "toast hidden"; }, 3600);
}
function themeLabel(){ return document.documentElement.getAttribute("data-theme") === "light" ? t("themeLight") : t("themeDark"); }
function applyStaticText(){
  document.documentElement.lang = LANG;
  document.documentElement.dir = LANG === "ar" ? "rtl" : "ltr";
  document.querySelectorAll("[data-i18n]").forEach(function(el){ el.textContent = t(el.getAttribute("data-i18n")); });
  $("lang-btn").textContent = t("langButton");
  $("theme-btn").textContent = themeLabel();
  $("scan-btn").textContent = (CURRENT_JOB && (CURRENT_JOB.status === "running" || CURRENT_JOB.status === "queued")) ? t("scanBusy") : t("scan");
  $("scan-btn-2").textContent = $("scan-btn").textContent;
  updateScopePreview();
}
function setLang(l){
  LANG = l;
  try { localStorage.setItem("bs_lang", l); } catch(e){}
  applyStaticText();
  renderRunsInto("home-runs");
  renderWatchInto("home-watch");
  if (CURRENT_RUN) renderRun();
}
function setTheme(th){
  THEME = th;
  document.documentElement.setAttribute("data-theme", th);
  try { localStorage.setItem("bs_theme", th); } catch(e){}
  applyStaticText();
}
function headers(extra){
  const h = {"X-BundleScope-Token": TOKEN, "X-CSRF-Token": CSRF};
  if (extra) for (const k of Object.keys(extra)) h[k] = extra[k];
  return h;
}
async function api(path, opts){
  opts = opts || {};
  const method = (opts.method || "GET").toUpperCase();
  const init = {method: method, headers: headers(opts.headers || {})};
  if (method !== "GET" && method !== "HEAD") {
    init.headers["Content-Type"] = "application/json";
    init.body = JSON.stringify(opts.body === undefined ? {} : opts.body);
  }
  if (opts.raw) {
    const resp = await fetch(path, init);
    if (!resp.ok) { let msg = resp.status + ""; try { msg = (await resp.json()).error || msg; } catch(e){} throw new Error(msg); }
    return await resp.blob();
  }
  const resp = await fetch(path, init);
  let data = null;
  const text = await resp.text();
  try { data = text ? JSON.parse(text) : null; } catch(e) { data = {error: text}; }
  if (!resp.ok) {
    const err = new Error((data && data.error) || ("HTTP " + resp.status));
    err.status = resp.status;
    throw err;
  }
  return data;
}
function fmtNum(v){ return (v === null || v === undefined || v === "") ? "0" : String(v); }
function fmtDate(s){ if (!s) return ""; return String(s).replace("T"," ").replace("Z"," UTC"); }
function fmtBytes(n){ n = Number(n||0); if (n < 1024) return n + " B"; if (n < 1048576) return (n/1024).toFixed(1) + " KB"; return (n/1048576).toFixed(2) + " MB"; }
function copyText(txt){
  if (navigator.clipboard && navigator.clipboard.writeText) {
    navigator.clipboard.writeText(txt).then(function(){ toast(t("copied")); }).catch(function(){ fallbackCopy(txt); });
  } else { fallbackCopy(txt); }
}
function fallbackCopy(txt){
  try {
    const ta = document.createElement("textarea");
    ta.value = txt; ta.style.position = "fixed"; ta.style.opacity = "0";
    document.body.appendChild(ta); ta.select(); document.execCommand("copy"); document.body.removeChild(ta);
    toast(t("copied"));
  } catch(e){ toast(t("copyFailed"), "error"); }
}

// ---------- Scope preview ----------
function parseExtraHosts(){
  return $("extra-hosts").value.split(/[,\s]+/).map(function(x){ return x.trim(); }).filter(Boolean);
}
function updateScopePreview(){
  const box = $("scope-preview");
  const payload = {
    target: $("target").value.trim(),
    include_subdomains: $("include-subdomains").checked,
    extra_scope_hosts: parseExtraHosts(),
    json_inputs: IMPORTED_JSON.map(function(x){ return x.obj; })
  };
  if (!payload.target && IMPORTED_JSON.length === 0) {
    box.innerHTML = "<span class='muted'>" + esc(t("scopeEmpty")) + "</span>";
    return;
  }
  clearTimeout(SCOPE_TIMER);
  SCOPE_TIMER = setTimeout(async function(){
    try {
      const res = await api("/api/preview-scope", {method:"POST", body: payload});
      if (res.scope) {
        const hosts = (res.scope.effective_hosts || res.scope.hosts || []).map(esc).join(", ");
        let html = "<b>" + esc(t("effectiveScope")) + ":</b> <span class='mono'>" + (hosts || esc(t("scopeLocal"))) + "</span>";
        html += " <span class='muted'>· " + esc(t("includeSubdomains")) + ": " + esc(res.scope.include_subdomains ? t("yes") : t("no")) + "</span>";
        if (res.errors && res.errors.length) html += "<div class='error-text'>" + res.errors.map(esc).join("<br>") + "</div>";
        box.innerHTML = html;
      } else {
        box.innerHTML = "<span class='muted'>" + esc(t("scopeEmpty")) + "</span>" + ((res.errors && res.errors.length) ? "<div class='error-text'>" + res.errors.map(esc).join("<br>") + "</div>" : "");
      }
    } catch(e) {
      box.innerHTML = "<span class='error-text'>" + esc(e.message) + "</span>";
    }
  }, 180);
}

// ---------- JSON inputs ----------
function renderImportedJson(){
  const el = $("json-import-list");
  if (!IMPORTED_JSON.length) { el.innerHTML = "<span class='hint'>" + esc(t("noJsonInputs")) + "</span>"; return; }
  el.innerHTML = "<div class='hint' style='margin-bottom:4px'>" + esc(t("jsonInputsList")) + ":</div>" + IMPORTED_JSON.map(function(item, idx){
    return "<div class='row' style='margin:4px 0'><span class='badge'>" + esc(item.kind) + "</span><span class='grow'>" + esc(item.name) + " — " + esc(item.summary) + "</span>" +
      "<button type='button' class='small' data-remove-json='" + idx + "'>" + esc(t("remove")) + "</button></div>" +
      ((item.errors && item.errors.length) ? "<div class='error-text'>" + item.errors.map(esc).join("<br>") + "</div>" : "");
  }).join("");
  el.querySelectorAll("[data-remove-json]").forEach(function(btn){
    btn.addEventListener("click", function(){
      const i = Number(btn.getAttribute("data-remove-json"));
      IMPORTED_JSON.splice(i, 1);
      renderImportedJson(); updateScopePreview();
    });
  });
}
async function addJsonText(text, name){
  let parsed;
  try { parsed = JSON.parse(text); } catch(e){ toast(t("invalidJson") + ": " + e.message, "error"); return; }
  try {
    const res = await api("/api/import-json", {method:"POST", body:{text: text}});
    if (res.valid) {
      IMPORTED_JSON.push({obj: parsed, kind: res.kind, summary: res.summary, name: name || "pasted.json", errors: []});
      toast(t("importedOk"));
    } else {
      IMPORTED_JSON.push({obj: parsed, kind: res.kind, summary: res.summary, name: name || "pasted.json", errors: res.errors || []});
      toast(t("invalidJson") + ": " + (res.errors || []).join("; "), "warn");
    }
    renderImportedJson(); updateScopePreview();
  } catch(e){ toast(e.message, "error"); }
}

// ---------- Presets / scan ----------
function selectPreset(name){
  SELECTED_PRESET = name;
  const p = PRESETS[name] || {depth:2, max_pages:25, max_files:300, rate:1};
  $("opt-depth").value = p.depth; $("opt-max-pages").value = p.max_pages;
  $("opt-max-files").value = p.max_files; $("opt-rate").value = p.rate;
  document.querySelectorAll("#preset-row button").forEach(function(b){ b.classList.toggle("active", b.getAttribute("data-preset") === name); });
}
function buildScanPayload(){
  return {
    target: $("target").value.trim(),
    include_subdomains: $("include-subdomains").checked,
    preset: SELECTED_PRESET,
    depth: Number($("opt-depth").value),
    max_files: Number($("opt-max-files").value),
    max_pages: Number($("opt-max-pages").value),
    rate: Number($("opt-rate").value),
    timeout: Number($("opt-timeout").value),
    retries: Number($("opt-retries").value),
    snapshot: $("opt-snapshot").checked,
    show_secrets: $("opt-show-secrets").checked,
    extra_scope_hosts: parseExtraHosts(),
    json_inputs: IMPORTED_JSON.map(function(x){ return x.obj; }),
    label: ""
  };
}
function setScanBusy(busy){
  $("scan-btn").disabled = busy; $("scan-btn-2").disabled = busy;
  $("scan-btn").textContent = busy ? t("scanBusy") : t("scan");
  $("scan-btn-2").textContent = $("scan-btn").textContent;
}
async function startScan(ev){
  if (ev) ev.preventDefault();
  if (CURRENT_JOB && (CURRENT_JOB.status === "running" || CURRENT_JOB.status === "queued")) return;
  const payload = buildScanPayload();
  if (!payload.target) { toast(t("targetRequired"), "error"); $("target").focus(); return; }
  setScanBusy(true);
  $("progress-error").textContent = "";
  try {
    const res = await api("/api/scan", {method:"POST", body: payload});
    LAST_SCAN_CONFIG = payload;
    CURRENT_JOB = {id: res.job_id, run_id: res.run_id, status:"queued", progress:{phase:"queued"}};
    $("scan-progress").classList.remove("hidden");
    renderProgress(CURRENT_JOB);
    $("scan-progress").scrollIntoView({behavior:"smooth", block:"nearest"});
    toast(t("scanStarted"));
    startJobPolling(res.job_id);
  } catch(e) {
    setScanBusy(false);
    toast(e.message, "error");
  }
}
function progressItems(job){
  const p = job.progress || {};
  return [
    ["phase", t(p.phase || job.status || "") || p.phase || job.status || ""],
    ["pages", fmtNum(p.pages)], ["jsFiles", fmtNum(p.js_files)], ["maps", fmtNum(p.maps)],
    ["jsonFiles", fmtNum(p.json_files)], ["mb", Number(p.mb || 0).toFixed(2)],
    ["queue", fmtNum(p.queue)], ["skippedOutOfScope", fmtNum(p.skipped_out_of_scope)],
    ["elapsed", Number(p.elapsed || 0).toFixed(1)]
  ];
}
function renderProgress(job){
  const phase = (job.progress && job.progress.phase) || job.status || "queued";
  $("progress-phase").textContent = t(phase) !== phase ? t(phase) : phase;
  $("progress-phase").className = "badge " + (job.status === "failed" ? "danger" : job.status === "done" ? "ok" : "pending");
  $("progress-stats").innerHTML = progressItems(job).map(function(it){
    return "<div class='stat'><b>" + esc(it[1]) + "</b><span>" + esc(it[0]) + "</span></div>";
  }).join("");
  const total = Math.max(1, Number(job.progress && job.progress.total || 0));
  let pct = (job.status === "done" || job.status === "canceled") ? 100 : Math.min(95, Math.max(6, (Number(job.progress && job.progress.pages || 0) + Number(job.progress && job.progress.js_files || 0) + Number(job.progress && job.progress.maps || 0) + Number(job.progress && job.progress.json_files || 0)) * 4));
  if (phase === "analyze") pct = Math.max(pct, 80);
  $("progress-bar").style.width = pct + "%";
  $("progress-current").textContent = (job.progress && job.progress.current) ? String(job.progress.current) : "";
  const busy = job.status === "running" || job.status === "queued";
  $("cancel-btn").disabled = !busy;
  $("cancel-btn").textContent = job.status === "canceled" ? t("canceled") : t("cancel");
  if (job.status === "failed") $("progress-error").textContent = job.error || t("scanFailed");
  else if (job.status === "canceled") $("progress-error").textContent = t("canceled") + " — partial results kept.";
  else $("progress-error").textContent = "";
}
function startJobPolling(jobId){
  clearTimeout(JOB_POLL);
  const tick = async function(){
    try {
      const job = await api("/api/jobs/" + encodeURIComponent(jobId));
      CURRENT_JOB = job;
      renderProgress(job);
      if (job.effective_scope && job.effective_scope.effective_hosts) {
        const box = $("scope-preview");
        box.innerHTML = "<b>" + esc(t("effectiveScope")) + ":</b> <span class='mono'>" + esc(job.effective_scope.effective_hosts.join(", ")) + "</span> <span class='badge ok'>" + esc(t(job.status === "canceled" ? "canceled" : job.status === "failed" ? "failed" : job.status === "done" ? "done" : "running")) + "</span>";
      }
      if (job.status === "done" || job.status === "canceled") {
        setScanBusy(false);
        await refreshState();
        if (job.run_id) {
          await openRun(job.run_id);
          if (job.diff_summary) toast(job.diff_summary);
          else toast(job.status === "canceled" ? t("canceled") : t("done"));
        }
        return;
      }
      if (job.status === "failed") {
        setScanBusy(false);
        await refreshState();
        return;
      }
      JOB_POLL = setTimeout(tick, 500);
    } catch(e) {
      JOB_POLL = setTimeout(tick, 1500);
    }
  };
  tick();
}
async function cancelCurrentJob(){
  if (!CURRENT_JOB) return;
  $("cancel-btn").disabled = true;
  $("cancel-btn").textContent = t("canceling");
  try { CURRENT_JOB = await api("/api/jobs/" + encodeURIComponent(CURRENT_JOB.id) + "/cancel", {method:"POST", body:{}}); }
  catch(e){ toast(e.message, "error"); }
}

// ---------- Runs / history ----------
function runsTableHtml(runs){
  if (!runs || !runs.length) return "<div class='empty'>" + esc(t("noRuns")) + "</div>";
  let html = "<div class='table-wrap'><table><thead><tr><th>" + esc(t("date")) + "</th><th>" + esc(t("target")) + "</th><th>" + esc(t("status")) + "</th><th>" + esc(t("findingsCount")) + "</th><th>" + esc(t("suppressedCount")) + "</th><th>" + esc(t("presetLabel")) + "</th><th>" + esc(t("diff")) + "</th><th></th></tr></thead><tbody>";
  for (const r of runs) {
    const s = r.summary || {};
    let badges = "<span class='badge " + (r.status === "done" ? "ok" : r.status === "canceled" ? "pending" : "danger") + "'>" + esc(t(r.status) || r.status) + "</span>";
    if (r.show_secrets) badges += " <span class='badge danger'>" + esc(t("revealAvailable")) + "</span>";
    if (r.watch) badges += " <span class='badge'>" + esc(t("watchBadge")) + "</span>";
    html += "<tr><td class='mono'>" + esc(fmtDate(r.started_at)) + "</td><td class='mono'>" + esc(r.target || r.domain || "") +
      "<div class='hint mono'>" + esc(r.id || "") + "</div></td><td>" + badges + "</td><td>" + esc(fmtNum(r.findings_count)) +
      "</td><td>" + esc(fmtNum(r.suppressed_count)) + "</td><td>" + esc(r.preset || "") + "</td><td>" + esc(r.diff_summary || "—") +
      "</td><td><div class='row'><button type='button' class='small' data-open-run='" + esc(r.id) + "'>" + esc(t("open")) +
      "</button><button type='button' class='small danger' data-delete-run='" + esc(r.id) + "'>" + esc(t("delete")) + "</button></div></td></tr>";
  }
  html += "</tbody></table></div>";
  return html;
}
function renderRunsInto(elId){
  const el = $(elId);
  if (!el) return;
  el.innerHTML = "<div class='row between'><h2>" + esc(t("homeRuns")) + "</h2><span class='hint'>" + esc(t("rerunHint")) + "</span></div>" + runsTableHtml(STATE.runs || []);
  el.querySelectorAll("[data-open-run]").forEach(function(b){ b.addEventListener("click", function(){ openRun(b.getAttribute("data-open-run")); }); });
  el.querySelectorAll("[data-delete-run]").forEach(function(b){ b.addEventListener("click", function(){ deleteRun(b.getAttribute("data-delete-run")); }); });
}
async function deleteRun(id){
  if (!confirm(t("deleteConfirm"))) return;
  try {
    await api("/api/runs/" + encodeURIComponent(id), {method:"DELETE"});
    if (CURRENT_RUN_ID === id) { CURRENT_RUN = null; CURRENT_RUN_ID = ""; showHome(); }
    toast(t("delete") + ": " + id);
    await refreshState();
  } catch(e){ toast(e.message, "error"); }
}
function showHome(){
  $("run-view").classList.add("hidden");
  $("home-view").classList.remove("hidden");
  renderRunsInto("home-runs");
  renderWatchInto("home-watch");
}
function showRunView(){
  $("home-view").classList.add("hidden");
  $("run-view").classList.remove("hidden");
}

// ---------- Run dashboard ----------
async function openRun(id, keepTab){
  try {
    const data = await api("/api/runs/" + encodeURIComponent(id));
    CURRENT_RUN = data; CURRENT_RUN_ID = id;
    if (!keepTab) ACTIVE_TAB = "overview";
    showRunView();
    renderRun();
    window.scrollTo({top:0, behavior:"smooth"});
  } catch(e){ toast(e.message, "error"); }
}
async function refreshCurrentRun(){
  if (!CURRENT_RUN_ID) return;
  try { CURRENT_RUN = await api("/api/runs/" + encodeURIComponent(CURRENT_RUN_ID)); renderRun(); }
  catch(e){ toast(e.message, "error"); }
}
function renderRun(){
  if (!CURRENT_RUN) return;
  const d = CURRENT_RUN, run = d.run || {}, scope = d.scope || {}, summary = d.summary || {};
  $("run-title").textContent = (run.domain || scope.primary || "local") + " — " + (run.id || CURRENT_RUN_ID);
  const badges = [];
  badges.push("<span class='badge " + (run.status === "done" ? "ok" : run.status === "canceled" ? "pending" : "danger") + "'>" + esc(t(run.status) || run.status || "") + "</span>");
  if (d.reveal_available) badges.push("<span class='badge danger'>" + esc(t("revealAvailable")) + "</span>");
  if (run.watch) badges.push("<span class='badge'>" + esc(t("watchBadge")) + "</span>");
  $("run-sub").innerHTML = badges.join(" ") + " <span class='muted'>" + esc(fmtDate(run.started_at)) + (run.finished_at ? " → " + esc(fmtDate(run.finished_at)) : "") + "</span> · " + esc(t("scopeLine")) + ": <span class='mono'>" + esc((scope.effective_hosts || scope.hosts || []).join(", ") || "—") + "</span>";
  const counts = {findings:(d.findings||[]).length, endpoints:(d.endpoints||[]).length, files:(d.assets||[]).length};
  const tabs = [["overview","overview",null],["findings","findings",counts.findings],["endpoints","endpoints",counts.endpoints],["files","files",counts.files],["diff","diff",null],["runs","runs",null]];
  $("tab-nav").innerHTML = tabs.map(function(tb){
    return "<button type='button' data-tab='" + tb[0] + "' class='" + (ACTIVE_TAB === tb[0] ? "active" : "") + "'>" + esc(t(tb[1])) +
      (tb[2] !== null ? "<span class='count'>" + esc(tb[2]) + "</span>" : "") + "</button>";
  }).join("");
  $("tab-nav").querySelectorAll("[data-tab]").forEach(function(b){ b.addEventListener("click", function(){ ACTIVE_TAB = b.getAttribute("data-tab"); renderRun(); }); });
  ["overview","findings","endpoints","files","diff","runs"].forEach(function(name){
    $("tab-" + name).classList.toggle("hidden", ACTIVE_TAB !== name);
  });
  if (ACTIVE_TAB === "overview") renderOverview();
  if (ACTIVE_TAB === "findings") renderFindings();
  if (ACTIVE_TAB === "endpoints") renderEndpoints();
  if (ACTIVE_TAB === "files") renderFiles();
  if (ACTIVE_TAB === "diff") renderDiff();
  if (ACTIVE_TAB === "runs") { renderRunsInto("tab-runs"); const tmp = document.createElement("div"); $("tab-runs").appendChild(tmp); tmp.id = "run-watch-panel"; renderWatchInto("run-watch-panel"); }
}
function renderOverview(){
  const d = CURRENT_RUN, s = d.summary || {}, scope = d.scope || {}, settings = d.settings || {}, run = d.run || {};
  const cls = s.classification_counts || {}, sev = s.severity_counts || {};
  const findings = d.findings || [];
  const suppressedN = findings.filter(function(f){ return f.suppressed; }).length;
  const cards = [
    [t("likely_secret"), cls.likely_secret || 0], [t("review"), cls.review || 0], [t("intended_public"), cls.intended_public || 0],
    [t("suppressed"), suppressedN], [t("endpoints"), s.endpoint_count || (d.endpoints||[]).length],
    [t("referencedHosts"), s.referenced_host_count || (d.referenced_hosts||[]).length],
    [t("pages"), s.pages || 0], [t("jsFiles"), s.js_files || 0], [t("maps"), s.maps || 0],
    [t("jsonFiles"), s.json_files || 0], [t("mb"), Number(s.mb || 0).toFixed(2)], [t("skippedOutOfScope"), s.skipped_out_of_scope || 0]
  ];
  let html = "<div class='card'><h2>" + esc(t("runSummary")) + "</h2><div class='grid'>" + cards.map(function(c){
    return "<div class='stat'><b>" + esc(c[1]) + "</b><span>" + esc(c[0]) + "</span></div>";
  }).join("") + "</div>";
  if (s.severity_counts) {
    html += "<div class='row' style='margin-top:10px'>" + Object.keys(sev).sort().map(function(k){ return "<span class='badge " + esc(k) + "'>" + esc(k) + ": " + esc(sev[k]) + "</span>"; }).join(" ") + "</div>";
  }
  if (d.diff && d.diff.summary) html += "<div class='warn-box' style='margin-top:12px'><b>" + esc(t("changes")) + ":</b> " + esc(d.diff.summary) + "</div>";
  html += "</div>";

  html += "<div class='card'><h2>" + esc(t("scopeLine")) + "</h2><dl class='kv'>" +
    "<dt>" + esc(t("scopeLabel")) + "</dt><dd class='mono'>" + esc((scope.effective_hosts || scope.hosts || []).join(", ") || "—") + "</dd>" +
    "<dt>" + esc(t("includeSubdomains")) + "</dt><dd>" + esc(scope.include_subdomains ? t("yes") : t("no")) + "</dd>" +
    "<dt>" + esc(t("target")) + "</dt><dd class='mono'>" + esc(run.target || "") + "</dd>" +
    "<dt>" + esc(t("date")) + "</dt><dd>" + esc(fmtDate(run.started_at)) + " · " + esc(String(run.elapsed !== undefined ? run.elapsed + "s" : "")) + "</dd>" +
    "</dl>";
  const scopeObj = d;
  html += "</div>";

  html += "<div class='card'><h2>" + esc(t("runSettings")) + "</h2><dl class='kv'>";
  Object.keys(settings).forEach(function(k){ html += "<dt>" + esc(k) + "</dt><dd>" + esc(settings[k]) + "</dd>"; });
  html += "</dl></div>";

  const hosts = d.referenced_hosts || [];
  html += "<div class='card'><h2>" + esc(t("referencedHosts")) + " (" + hosts.length + ")</h2>" +
    (hosts.length ? "<div class='row'>" + hosts.map(function(h){ return "<span class='badge mono'>" + esc(h) + "</span>"; }).join(" ") + "</div>" : "<div class='empty'>" + esc(t("none")) + "</div>") + "</div>";

  const sm = d.source_map_sources || [];
  html += "<div class='card'><h2>" + esc(t("sourceMapSources")) + " (" + sm.length + ")</h2><p class='hint'>" + esc(t("sourceMapsHint")) + "</p>" +
    (sm.length ? "<ul class='plain mono'>" + sm.map(function(x){ return "<li>" + esc(x) + "</li>"; }).join("") + "</ul>" : "<div class='empty'>" + esc(t("none")) + "</div>") + "</div>";

  const oos = d.out_of_scope || [];
  html += "<div class='card'><h2>" + esc(t("outOfScope")) + " (" + oos.length + ")</h2><p class='hint'>" + esc(t("outOfScopeHint")) + "</p>" +
    (oos.length ? "<div class='table-wrap'><table><thead><tr><th>URL</th><th>" + esc(t("discoveredFrom")) + "</th><th>" + esc(t("kind")) + "</th></tr></thead><tbody>" +
      oos.map(function(o){ return "<tr><td class='mono'>" + esc(o.url) + "</td><td class='mono'>" + esc(o.referenced_from) + "</td><td>" + esc(o.kind) + "</td></tr>"; }).join("") + "</tbody></table></div>"
      : "<div class='empty'>" + esc(t("none")) + "</div>") + "</div>";

  const warns = (d.import_warnings || []).concat(d.rule_errors || []);
  if (warns.length) {
    html += "<div class='card'><h2>" + esc(t("warnings")) + "</h2><ul class='plain'>" + warns.map(function(w){ return "<li class='error-text'>" + esc(w) + "</li>"; }).join("") + "</ul></div>";
  }
  $("tab-overview").innerHTML = html;
}
function filteredFindings(){
  const all = (CURRENT_RUN.findings || []);
  const q = (FINDINGS_SEARCH || "").trim().toLowerCase();
  return all.filter(function(f){
    if (FINDINGS_FILTER === "suppressed") { if (!f.suppressed) return false; }
    else if (FINDINGS_FILTER !== "all") { if (f.classification !== FINDINGS_FILTER || f.suppressed) return false; }
    if (!q) return true;
    const hay = [f.type, f.masked_value, f.fingerprint, f.source, f.key_path, f.rationale, f.context, f.note, f.origin].join(" ").toLowerCase();
    return hay.indexOf(q) !== -1;
  });
}
function renderFindings(){
  const all = CURRENT_RUN.findings || [];
  const counts = {all: all.filter(function(f){ return !f.suppressed; }).length, likely_secret:0, review:0, intended_public:0, suppressed: all.filter(function(f){ return f.suppressed; }).length};
  all.forEach(function(f){ if (!f.suppressed && counts[f.classification] !== undefined) counts[f.classification]++; });
  const filters = [["all", t("filterAll"), counts.all], ["likely_secret", t("likely_secret"), counts.likely_secret], ["review", t("review"), counts.review], ["intended_public", t("intended_public"), counts.intended_public], ["suppressed", t("filterSuppressed"), counts.suppressed]];
  let html = "<div class='card'><div class='filter-bar'>" +
    filters.map(function(fl){ return "<button type='button' data-ffilter='" + fl[0] + "' class='" + (FINDINGS_FILTER === fl[0] ? "active" : "") + "'>" + esc(fl[1]) + " <span class='count'>" + esc(fl[2]) + "</span></button>"; }).join("") +
    "<input type='text' id='finding-search' placeholder='" + esc(t("searchFindings")) + "' value='" + esc(FINDINGS_SEARCH) + "' aria-label='" + esc(t("searchFindings")) + "'>" +
    "</div><div id='findings-list'></div></div>";
  $("tab-findings").innerHTML = html;
  $("tab-findings").querySelectorAll("[data-ffilter]").forEach(function(b){ b.addEventListener("click", function(){ FINDINGS_FILTER = b.getAttribute("data-ffilter"); renderFindings(); }); });
  const search = $("finding-search");
  search.addEventListener("input", function(){ FINDINGS_SEARCH = search.value; renderFindingCards(); });
  renderFindingCards();
}
function renderFindingCards(){
  const list = filteredFindings();
  const box = $("findings-list");
  if (!box) return;
  if (!list.length) { box.innerHTML = "<div class='empty'>" + esc(t("noFindings")) + "</div>"; return; }
  box.innerHTML = list.map(function(f){
    const loc = (f.source || "") + ":" + (f.line || "") + ":" + (f.column || "");
    const badges = "<span class='badge " + esc(f.classification) + "'>" + esc(t(f.classification) || f.classification) + "</span> " +
      "<span class='badge " + esc(f.severity) + "'>" + esc(f.severity) + "</span> " +
      (f.suppressed ? "<span class='badge pending'>" + esc(t("suppressed")) + "</span> " : "") +
      (f.custom ? "<span class='badge'>" + esc(t("custom")) + "</span>" : "") +
      "<span class='badge'>" + esc(f.origin || "literal") + "</span>";
    let actions = "<button type='button' class='small' data-action='copy-evidence' data-fid='" + esc(f.id) + "'>" + esc(t("copyEvidence")) + "</button>" +
      "<button type='button' class='small' data-action='copy-markdown' data-fid='" + esc(f.id) + "'>" + esc(t("copyMarkdown")) + "</button>";
    if (f.suppressed) {
      actions += "<button type='button' class='small' data-action='unsuppress' data-fid='" + esc(f.id) + "'>" + esc(t("unsuppress")) + "</button>";
    } else {
      actions += "<button type='button' class='small' data-action='suppress' data-mode='fingerprint' data-fid='" + esc(f.id) + "'>" + esc(t("falsePositive")) + "</button>" +
        "<button type='button' class='small' data-action='suppress' data-mode='rule_path' data-fid='" + esc(f.id) + "'>" + esc(t("suppressRulePath")) + "</button>";
    }
    if (CURRENT_RUN.reveal_available) actions += "<button type='button' class='small danger' data-action='reveal' data-fid='" + esc(f.id) + "'>" + esc(t("reveal")) + "</button>";
    return "<div class='finding" + (f.suppressed ? " suppressed" : "") + "' id='finding-" + esc(f.id) + "' data-fid='" + esc(f.id) + "'>" +
      "<div class='finding-head'><span class='finding-title'>" + esc(f.type) + "</span> " + badges + "</div>" +
      "<dl class='finding-meta'>" +
      "<dt>" + esc(t("maskedValue")) + "</dt><dd><code>" + esc(f.masked_value) + "</code></dd>" +
      "<dt>" + esc(t("fingerprint")) + "</dt><dd><code>" + esc(f.fingerprint) + "</code></dd>" +
      "<dt>" + esc(t("location")) + "</dt><dd class='mono'>" + esc(loc) + "</dd>" +
      (f.key_path ? "<dt>" + esc(t("keyPath")) + "</dt><dd class='mono'>" + esc(f.key_path) + "</dd>" : "") +
      "<dt>" + esc(t("confidence")) + "</dt><dd>" + esc(Number(f.confidence || 0).toFixed(2)) + "</dd>" +
      "<dt>" + esc(t("rationale")) + "</dt><dd>" + esc(f.rationale) + "</dd>" +
      "<dt>" + esc(t("redactedContext")) + "</dt><dd><code class='ctx'>" + esc(f.context) + "</code></dd>" +
      "</dl>" +
      "<div class='actions'>" + actions + "</div>" +
      "<div class='raw-box hidden' id='raw-" + esc(f.id) + "'></div>" +
      "<div class='note-box'><label for='note-" + esc(f.id) + "'>" + esc(t("note")) + "</label>" +
      "<textarea id='note-" + esc(f.id) + "' placeholder='" + esc(t("notePlaceholder")) + "'>" + esc(f.note || "") + "</textarea>" +
      "<div class='row' style='margin-top:4px'><button type='button' class='small' data-action='save-note' data-fid='" + esc(f.id) + "'>" + esc(t("saveNote")) + "</button></div></div>" +
      "</div>";
  }).join("");
  box.onclick = async function(ev){
    const btn = ev.target.closest("[data-action]");
    if (!btn) return;
    const fid = btn.getAttribute("data-fid");
    const f = (CURRENT_RUN.findings || []).find(function(x){ return x.id === fid; });
    if (!f) return;
    const action = btn.getAttribute("data-action");
    if (action === "copy-evidence") { copyText(findingEvidenceText(f)); return; }
    if (action === "copy-markdown") { copyText(findingMarkdown(f)); return; }
    if (action === "save-note") {
      const ta = $("note-" + fid);
      try { await api("/api/runs/" + encodeURIComponent(CURRENT_RUN_ID) + "/findings/" + fid + "/note", {method:"POST", body:{note: ta ? ta.value : ""}}); toast(t("noteSaved")); await refreshCurrentRun(); }
      catch(e){ toast(e.message, "error"); }
      return;
    }
    if (action === "suppress") {
      const mode = btn.getAttribute("data-mode") || "fingerprint";
      try { await api("/api/runs/" + encodeURIComponent(CURRENT_RUN_ID) + "/findings/" + fid + "/suppress", {method:"POST", body:{mode: mode}}); toast(t("suppressedToast")); await refreshCurrentRun(); }
      catch(e){ toast(e.message, "error"); }
      return;
    }
    if (action === "unsuppress") {
      try { await api("/api/runs/" + encodeURIComponent(CURRENT_RUN_ID) + "/findings/" + fid + "/unsuppress", {method:"POST", body:{}}); toast(t("unsuppressedToast")); await refreshCurrentRun(); }
      catch(e){ toast(e.message, "error"); }
      return;
    }
    if (action === "reveal") {
      if (!confirm(t("revealWarning"))) return;
      try {
        const res = await api("/api/runs/" + encodeURIComponent(CURRENT_RUN_ID) + "/reveal", {method:"POST", body:{finding_id: fid}});
        const box = $("raw-" + fid);
        box.classList.remove("hidden");
        box.innerHTML = "<div class='row between'><b class='error-text'>" + esc(t("rawValue")) + "</b><button type='button' class='small' data-action='hide-raw' data-fid='" + esc(fid) + "'>" + esc(t("hide")) + "</button></div>" +
          "<div class='hint'>" + esc(t("revealOnceNote")) + "</div><code id='rawval-" + esc(fid) + "' class='ctx' style='margin-top:6px'></code>";
        $("rawval-" + fid).textContent = res.raw_value === null || res.raw_value === undefined ? "" : String(res.raw_value);
      } catch(e){ toast(e.message, "error"); }
      return;
    }
    if (action === "hide-raw") {
      const box = $("raw-" + fid);
      if (box) { box.classList.add("hidden"); box.innerHTML = ""; }
      return;
    }
  };
}
function findingEvidenceText(f){
  return [
    "type: " + f.type,
    "classification: " + f.classification,
    "severity: " + f.severity,
    "confidence: " + Number(f.confidence || 0).toFixed(2),
    "masked_value: " + f.masked_value,
    "fingerprint: " + f.fingerprint,
    "location: " + (f.source || "") + ":" + (f.line || "") + ":" + (f.column || ""),
    "key_path: " + (f.key_path || ""),
    "origin: " + (f.origin || ""),
    "rationale: " + f.rationale,
    "context: " + (f.context || ""),
    "suppressed: " + (f.suppressed ? "yes" : "no")
  ].join("\n");
}
function findingMarkdown(f){
  return "### " + f.type + " (" + f.classification + ", " + f.severity + ")\n\n" +
    "- **Masked value:** `" + String(f.masked_value || "").replace(/`/g, "'") + "`\n" +
    "- **Fingerprint:** `" + f.fingerprint + "`\n" +
    "- **Location:** `" + (f.source || "") + ":" + (f.line || "") + ":" + (f.column || "") + "`" + (f.key_path ? "\n- **Key path:** `" + f.key_path + "`" : "") + "\n" +
    "- **Confidence:** " + Number(f.confidence || 0).toFixed(2) + "\n" +
    "- **Rationale:** " + String(f.rationale || "").replace(/\n/g, " ") + "\n" +
    "- **Redacted context:** `" + String(f.context || "").replace(/`/g, "'").replace(/\n/g, " ") + "`\n" +
    (f.note ? "- **Note:** " + String(f.note).replace(/\n/g, " ") + "\n" : "") + "\n";
}
function renderEndpoints(){
  const eps = CURRENT_RUN.endpoints || [];
  let html = "<div class='card'><div class='row between'><h2>" + esc(t("endpoints")) + " (" + eps.length + ")</h2><div class='row'>" +
    "<button type='button' id='ep-csv'>" + esc(t("exportCsv")) + "</button><button type='button' id='ep-json'>" + esc(t("exportJson")) + "</button></div></div>";
  if (!eps.length) html += "<div class='empty'>" + esc(t("noEndpoints")) + "</div>";
  else {
    html += "<div class='table-wrap'><table><thead><tr><th>" + esc(t("method")) + "</th><th>" + esc(t("endpoint")) + "</th><th>" + esc(t("queryParams")) + "</th><th>" + esc(t("bodyParams")) + "</th><th>" + esc(t("authHints")) + "</th><th>" + esc(t("graphql")) + "</th><th>" + esc(t("source")) + "</th><th>" + esc(t("confidence")) + "</th></tr></thead><tbody>";
    for (const e of eps) {
      const gql = e.graphql_operation ? esc(e.graphql_type || "") + " " + esc(e.graphql_operation) + (e.graphql_variables && e.graphql_variables.length ? " (" + esc(e.graphql_variables.join(", ")) + ")" : "") : "";
      html += "<tr><td>" + esc(e.method || "") + (e.websocket ? " <span class='badge'>" + esc(t("websocket")) + "</span>" : "") + "</td><td class='mono endpoint-cell'>" + esc(e.endpoint) + "</td><td class='mono'>" + esc((e.query_params || []).join(", ")) + "</td><td class='mono'>" + esc((e.body_params || []).join(", ")) + "</td><td>" + esc((e.auth_hints || []).join(", ")) + "</td><td>" + gql + "</td><td class='mono'>" + esc(e.source || "") + ":" + esc(e.line || "") + ":" + esc(e.column || "") + "</td><td>" + esc(Number(e.confidence || 0).toFixed(2)) + "</td></tr>";
    }
    html += "</tbody></table></div>";
  }
  html += "</div>";
  $("tab-endpoints").innerHTML = html;
  $("ep-csv").addEventListener("click", function(){ downloadFromApi("/api/runs/" + encodeURIComponent(CURRENT_RUN_ID) + "/endpoints.csv", "endpoints-" + CURRENT_RUN_ID + ".csv"); });
  $("ep-json").addEventListener("click", function(){ downloadFromApi("/api/runs/" + encodeURIComponent(CURRENT_RUN_ID) + "/endpoints.json", "endpoints-" + CURRENT_RUN_ID + ".json"); });
}
async function downloadFromApi(path, filename){
  try {
    const blob = await api(path, {raw: true});
    const url = URL.createObjectURL(blob);
    const a = document.createElement("a"); a.href = url; a.download = filename; document.body.appendChild(a); a.click();
    setTimeout(function(){ URL.revokeObjectURL(url); a.remove(); }, 1200);
    toast(t("downloadDone"));
  } catch(e){ toast(t("downloadFailed") + ": " + e.message, "error"); }
}
function renderFiles(){
  const assets = CURRENT_RUN.assets || [];
  const oos = CURRENT_RUN.out_of_scope || [];
  let html = "<div class='card'><h2>" + esc(t("allFiles")) + " (" + assets.length + ")</h2>";
  if (!assets.length) html += "<div class='empty'>" + esc(t("noFiles")) + "</div>";
  else {
    html += "<div class='table-wrap'><table><thead><tr><th>" + esc(t("kind")) + "</th><th>" + esc(t("status")) + "</th><th>URL</th><th>" + esc(t("size")) + "</th><th>" + esc(t("httpStatus")) + "</th><th>" + esc(t("sha")) + "</th><th>" + esc(t("discoveredFrom")) + "</th><th>" + esc(t("detail")) + "</th></tr></thead><tbody>";
    for (const a of assets) {
      const statusCls = a.status === "fetched" || a.status === "inline" ? "ok" : a.status === "failed" ? "danger" : "pending";
      html += "<tr><td>" + esc(a.kind) + (a.inline ? " <span class='badge'>inline</span>" : "") + "</td><td><span class='badge " + statusCls + "'>" + esc(a.status) + "</span></td><td class='mono'>" + esc(a.url) +
        (a.final_url && a.final_url !== a.url ? "<div class='hint mono'>→ " + esc(a.final_url) + "</div>" : "") + "</td><td>" + esc(fmtBytes(a.size)) + "</td><td>" + esc(a.http_status === null || a.http_status === undefined ? "" : a.http_status) +
        "</td><td class='mono'>" + esc(String(a.sha256 || "").slice(0, 16)) + (a.sha256 ? "…" : "") + "</td><td class='mono'>" + esc(a.discovered_from || "") + "</td><td>" + esc(a.reason || a.content_type || "") + "</td></tr>";
    }
    html += "</tbody></table></div>";
  }
  html += "</div>";
  if (oos.length) {
    html += "<div class='card'><h2>" + esc(t("outOfScope")) + " (" + oos.length + ")</h2><div class='table-wrap'><table><thead><tr><th>URL</th><th>" + esc(t("discoveredFrom")) + "</th><th>" + esc(t("kind")) + "</th></tr></thead><tbody>" +
      oos.map(function(o){ return "<tr><td class='mono'>" + esc(o.url) + "</td><td class='mono'>" + esc(o.referenced_from) + "</td><td>" + esc(o.kind) + "</td></tr>"; }).join("") + "</tbody></table></div></div>";
  }
  $("tab-files").innerHTML = html;
}
function renderDiff(){
  const diff = CURRENT_RUN.diff;
  let html = "<div class='card'><h2>" + esc(t("changes")) + "</h2>";
  if (!diff) { html += "<div class='empty'>" + esc(t("noDiff")) + "</div></div>"; $("tab-diff").innerHTML = html; return; }
  html += "<p><b>" + esc(diff.summary || "") + "</b> <span class='muted'>" + esc(t("diff")) + ": " + esc(diff.previous_label || "") + "</span></p><div class='grid'>";
  const sections = [["js_files","jsFilesDiff"],["endpoints","endpointsDiff"],["findings","findingsDiff"],["flags","flagsDiff"],["hosts","hostsDiff"]];
  for (const s of sections) {
    const sec = diff[s[0]] || {};
    html += "<div class='stat'><b>" + esc(t(s[1])) + "</b><span>+" + esc((sec.added||[]).length) + " / -" + esc((sec.removed||[]).length) + (s[0] === "js_files" ? " / ~" + esc((sec.changed||[]).length) : "") + "</span></div>";
  }
  html += "</div>";
  for (const s of sections) {
    const sec = diff[s[0]] || {};
    const added = sec.added || [], removed = sec.removed || [], changed = sec.changed || [];
    if (!added.length && !removed.length && !changed.length) continue;
    html += "<details class='section' open><summary>" + esc(t(s[1])) + " — +" + added.length + " / -" + removed.length + (changed.length ? " / ~" + changed.length : "") + "</summary>";
    if (added.length) html += "<h3 class='ok-text'>" + esc(t("added")) + "</h3><ul class='plain mono'>" + added.map(function(x){ return "<li>+ " + esc(typeof x === "string" ? x : JSON.stringify(x)) + "</li>"; }).join("") + "</ul>";
    if (removed.length) html += "<h3 class='error-text'>" + esc(t("removed")) + "</h3><ul class='plain mono'>" + removed.map(function(x){ return "<li>- " + esc(typeof x === "string" ? x : JSON.stringify(x)) + "</li>"; }).join("") + "</ul>";
    if (changed.length) html += "<h3>" + esc(t("changed")) + "</h3><ul class='plain mono'>" + changed.map(function(x){ return "<li>~ " + esc(typeof x === "string" ? x : JSON.stringify(x)) + "</li>"; }).join("") + "</ul>";
    html += "</details>";
  }
  html += "</div>";
  $("tab-diff").innerHTML = html;
}

// ---------- Watch ----------
function renderWatchInto(elId){
  const el = $(elId);
  if (!el) return;
  const w = STATE.watch || {};
  const cfgAvailable = LAST_SCAN_CONFIG || (w.saved_config && Object.keys(w.saved_config || {}).length);
  let html = "<div class='row between'><h2>" + esc(t("watchTitle")) + "</h2>" +
    "<span class='badge " + (w.enabled ? "ok" : "pending") + "'>" + esc(w.enabled ? t("watchEnabled") : t("watchDisabled")) + "</span></div>" +
    "<p class='hint'>" + esc(t("watchHint")) + "</p>";
  html += "<div class='watch-grid'>" +
    "<div><label>" + esc(t("watchTarget")) + "</label><div class='mono' style='padding:8px 0;word-break:break-all'>" + esc(w.target || (LAST_SCAN_CONFIG && LAST_SCAN_CONFIG.target) || "—") + "</div></div>" +
    "<div><label for='watch-interval-" + esc(elId) + "'>" + esc(t("watchInterval")) + "</label><input id='watch-interval-" + esc(elId) + "' type='number' min='1' max='604800' step='1' value='" + esc(w.interval_seconds || 300) + "'></div>" +
    "<div class='row' style='padding-bottom:2px'><button type='button' id='watch-start-" + esc(elId) + "' class='primary'" + (w.enabled ? " disabled" : "") + ">" + esc(t("watchStart")) + "</button>" +
    "<button type='button' id='watch-stop-" + esc(elId) + "' class='danger'" + (w.enabled ? "" : " disabled") + ">" + esc(t("watchStop")) + "</button></div></div>";
  html += "<div class='hint'>" + esc(t("watchProcessOnly")) + (w.enabled && w.next_run_at ? " · " + esc(t("nextScan")) + ": " + esc(fmtDate(w.next_run_at)) : "") +
    (w.last_check ? " · " + esc(t("lastCheck")) + ": " + esc(fmtDate(w.last_check)) : "") + "</div>";
  if (w.last_diff_summary) html += "<div class='warn-box'><b>" + esc(t("lastDiff")) + ":</b> " + esc(w.last_diff_summary) + "</div>";
  if (!cfgAvailable && !w.enabled) html += "<div class='hint error-text'>" + esc(t("watchNeedsConfig")) + "</div>";
  const events = w.events || [];
  html += "<h3>" + esc(t("watchEvents")) + "</h3>";
  if (!events.length) html += "<div class='empty'>" + esc(t("watchNoEvents")) + "</div>";
  else {
    html += "<div class='table-wrap'><table><thead><tr><th>" + esc(t("watchCycle")) + "</th><th>" + esc(t("status")) + "</th><th>" + esc(t("watchChangeCol")) + "</th><th>" + esc(t("runId")) + "</th></tr></thead><tbody>";
    for (let i = events.length - 1; i >= 0; i--) {
      const ev = events[i];
      html += "<tr><td class='mono'>" + esc(fmtDate(ev.at)) + "</td><td><span class='badge " + (ev.status === "done" ? "ok" : ev.status === "canceled" ? "pending" : "danger") + "'>" + esc(t(ev.status) || ev.status || "") + "</span></td><td>" + esc(ev.error || ev.diff_summary || "—") + "</td><td class='mono'>" +
        (ev.run_id ? "<button type='button' class='small' data-open-run='" + esc(ev.run_id) + "'>" + esc(ev.run_id) + "</button>" : "") + "</td></tr>";
    }
    html += "</tbody></table></div>";
  }
  el.innerHTML = html;
  const startBtn = $("watch-start-" + elId), stopBtn = $("watch-stop-" + elId), intervalEl = $("watch-interval-" + elId);
  if (startBtn) startBtn.addEventListener("click", async function(){
    let cfg = LAST_SCAN_CONFIG;
    if (!cfg && CURRENT_RUN && CURRENT_RUN.run) {
      const r = CURRENT_RUN.run, o = r.options || {};
      cfg = {target: r.target || r.domain, include_subdomains: !!(r.scope && r.scope.include_subdomains), preset: r.preset || "standard",
             depth: o.depth, max_pages: o.max_pages, max_files: o.max_files, rate: o.rate, timeout: o.timeout, retries: o.retries,
             snapshot: o.snapshot, show_secrets: !!r.show_secrets, extra_scope_hosts: [], json_inputs: []};
    }
    if (!cfg) cfg = (w.saved_config && Object.keys(w.saved_config || {}).length) ? w.saved_config : null;
    if (!cfg) { toast(t("watchNeedsConfig"), "error"); return; }
    const interval = Number(intervalEl.value || 300);
    try {
      STATE.watch = await api("/api/watch", {method:"POST", body:{interval_seconds: interval, config: cfg}});
      toast(t("watchStarted"));
      rerenderWatchPanels();
    } catch(e){ toast(e.message, "error"); }
  });
  if (stopBtn) stopBtn.addEventListener("click", async function(){
    try { STATE.watch = await api("/api/watch", {method:"DELETE"}); toast(t("watchStopped")); rerenderWatchPanels(); }
    catch(e){ toast(e.message, "error"); }
  });
  el.querySelectorAll("[data-open-run]").forEach(function(b){ b.addEventListener("click", function(){ openRun(b.getAttribute("data-open-run")); }); });
}
function rerenderWatchPanels(){
  if (!$("home-view").classList.contains("hidden")) renderWatchInto("home-watch");
  if (CURRENT_RUN && ACTIVE_TAB === "runs") { renderRunsInto("tab-runs"); const tmp = document.createElement("div"); tmp.id = "run-watch-panel"; $("tab-runs").appendChild(tmp); renderWatchInto("run-watch-panel"); }
}
function watchEventsSignature(w){
  const ev = (w && w.events) || [];
  return String(!!(w && w.enabled)) + "|" + (ev.length ? ev[ev.length - 1].at + ":" + ev[ev.length - 1].status + ":" + ev[ev.length - 1].run_id : "") + "|" + ((w && w.last_diff_summary) || "");
}
function startWatchPolling(){
  clearInterval(WATCH_POLL);
  WATCH_POLL = setInterval(async function(){
    try {
      const w = await api("/api/watch");
      const changed = watchEventsSignature(w) !== LAST_WATCH_EVENTS_SIG;
      STATE.watch = w;
      if (changed) {
        LAST_WATCH_EVENTS_SIG = watchEventsSignature(w);
        rerenderWatchPanels();
        await refreshState();
        if (CURRENT_RUN_ID && w.enabled) {
          // Refresh the open run only if it was replaced by watch's newest run? Keep current data.
        }
      } else if (w.enabled) {
        rerenderWatchPanels();
      }
    } catch(e){}
  }, 2500);
}

// ---------- Init ----------
async function refreshState(){
  const st = await api("/api/state");
  CSRF = st.csrf_token || CSRF;
  STATE = st;
  PRESETS = st.presets || PRESETS;
  LAST_WATCH_EVENTS_SIG = watchEventsSignature(st.watch || {});
  renderRunsInto("home-runs");
  if (!$("home-view").classList.contains("hidden")) renderWatchInto("home-watch");
}
async function exportZip(includeSnapshot){
  if (!CURRENT_RUN_ID) return;
  if (includeSnapshot && !confirm(t("exportSnapshotWarn"))) return;
  await downloadFromApi("/api/runs/" + encodeURIComponent(CURRENT_RUN_ID) + "/export.zip" + (includeSnapshot ? "?include_snapshot=1" : ""), "js-secret-scanner-" + CURRENT_RUN_ID + (includeSnapshot ? "-with-snapshot" : "") + ".zip");
}
function bindStatic(){
  $("scan-form").addEventListener("submit", startScan);
  $("cancel-btn").addEventListener("click", cancelCurrentJob);
  $("back-home-btn").addEventListener("click", showHome);
  $("zip-redacted-btn").addEventListener("click", function(){ exportZip(false); });
  $("zip-snapshot-btn").addEventListener("click", function(){ exportZip(true); });
  $("theme-btn").addEventListener("click", function(){ setTheme(document.documentElement.getAttribute("data-theme") === "light" ? "dark" : "light"); });
  $("lang-btn").addEventListener("click", function(){ setLang(LANG === "en" ? "ar" : "en"); });
  $("target").addEventListener("input", updateScopePreview);
  $("include-subdomains").addEventListener("change", updateScopePreview);
  $("extra-hosts").addEventListener("input", updateScopePreview);
  $("preset-row").querySelectorAll("[data-preset]").forEach(function(b){ b.addEventListener("click", function(){ selectPreset(b.getAttribute("data-preset")); }); });
  $("json-paste-toggle").addEventListener("click", function(){ $("json-paste-wrap").classList.toggle("hidden"); });
  $("json-paste-add").addEventListener("click", function(){ const txt = $("json-paste").value.trim(); if (!txt) return; addJsonText(txt, "pasted.json"); });
  $("json-file").addEventListener("change", function(ev){
    const files = Array.from(ev.target.files || []);
    files.forEach(function(file){
      const reader = new FileReader();
      reader.onload = function(){ addJsonText(String(reader.result || ""), file.name); };
      reader.readAsText(file);
    });
    ev.target.value = "";
  });
  $("target").addEventListener("keydown", function(ev){ if (ev.key === "Enter") { ev.preventDefault(); startScan(); } });
}
async function init(){
  try {
    const savedLang = localStorage.getItem("bs_lang");
    if (savedLang === "ar" || savedLang === "en") LANG = savedLang;
    const savedTheme = localStorage.getItem("bs_theme");
    if (savedTheme === "light" || savedTheme === "dark") THEME = savedTheme;
  } catch(e){}
  document.documentElement.setAttribute("data-theme", THEME);
  bindStatic();
  applyStaticText();
  renderImportedJson();
  renderRunsInto("home-runs");
  if (!TOKEN) { toast(t("tokenMissing"), "error"); return; }
  try {
    await refreshState();
    PRESETS = STATE.presets || PRESETS;
    selectPreset("standard");
    renderRunsInto("home-runs");
    renderWatchInto("home-watch");
    // Helpful default: if there is a prior run, keep the home form ready but do not auto-open.
    updateScopePreview();
    startWatchPolling();
  } catch(e) {
    toast(e.status === 401 || e.status === 403 ? t("apiUnauthorized") : e.message, "error");
  }
}
if (document.readyState === "loading") document.addEventListener("DOMContentLoaded", init); else init();
</script>
</body>
</html>
'''
