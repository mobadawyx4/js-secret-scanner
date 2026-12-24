"""Report writers: self-contained HTML, findings.json, endpoints.csv, summary.md, ZIP export."""
from __future__ import annotations

import copy
import csv
import html
import io
import json
import zipfile
from collections import Counter, defaultdict
from pathlib import Path
from typing import Any, Dict, List, Optional

from .models import AnalysisResult, Asset, utc_now


def safe_settings(options: Dict[str, Any]) -> Dict[str, Any]:
    keys = ("depth", "max_pages", "max_files", "rate", "timeout", "retries",
            "max_file_mb", "max_total_mb", "snapshot", "show_secrets")
    out = {}
    for k in keys:
        if k in options:
            out[k] = options[k]
    return out


def build_report_data(result: AnalysisResult, manifest: Dict[str, Any],
                      options: Dict[str, Any], run_meta: Dict[str, Any],
                      diff: Optional[Dict[str, Any]] = None,
                      include_raw: bool = False) -> Dict[str, Any]:
    assets = [Asset.from_dict(a).to_dict() for a in manifest.get("assets", []) if isinstance(a, dict)]
    data: Dict[str, Any] = {
        "schema_version": 1,
        "generated_at": utc_now(),
        "run": dict(run_meta),
        "scope": dict(manifest.get("scope", {})),
        "settings": safe_settings(options),
        "summary": dict(result.stats),
        "findings": [f.to_dict(show_secrets=include_raw) for f in result.findings],
        "endpoints": [e.to_dict() for e in result.endpoints],
        "assets": assets,
        "referenced_hosts": list(result.referenced_hosts),
        "source_map_sources": list(result.source_map_sources),
        "out_of_scope": list(manifest.get("out_of_scope", [])),
        "rule_errors": list(result.rule_errors),
        "diff": diff,
    }
    return data


def redacted_copy(data: Dict[str, Any]) -> Dict[str, Any]:
    out = copy.deepcopy(data)
    for f in out.get("findings", []):
        if isinstance(f, dict):
            f.pop("raw_value", None)
    return out


def _atomic_write(path: Path, text: str) -> None:
    tmp = path.with_name("." + path.name + ".tmp")
    tmp.write_text(text, encoding="utf-8")
    tmp.replace(path)


def endpoints_csv(data: Dict[str, Any]) -> str:
    buf = io.StringIO()
    writer = csv.writer(buf, lineterminator="\n")
    writer.writerow(["method", "endpoint", "query_params", "body_params", "auth_hints",
                     "graphql_operation", "graphql_type", "graphql_variables", "websocket",
                     "source", "line", "column", "confidence"])
    for e in data.get("endpoints", []):
        writer.writerow([
            e.get("method", ""), e.get("endpoint", ""),
            "&".join(e.get("query_params", [])), "&".join(e.get("body_params", [])),
            "&".join(e.get("auth_hints", [])), e.get("graphql_operation", ""),
            e.get("graphql_type", ""), "&".join(e.get("graphql_variables", [])),
            "true" if e.get("websocket") else "false", e.get("source", ""),
            e.get("line", ""), e.get("column", ""), e.get("confidence", ""),
        ])
    return buf.getvalue()


def _md_code(value: Any) -> str:
    s = str(value if value is not None else "")
    s = s.replace("\n", " ").replace("`", "'")
    return "`" + s + "`"


def summary_markdown(data: Dict[str, Any]) -> str:
    d = redacted_copy(data)
    summary = d.get("summary", {})
    run = d.get("run", {})
    scope = d.get("scope", {})
    lines: List[str] = []
    lines.append("# js-secret-scanner summary")
    lines.append("")
    lines.append("- Target: %s" % _md_code(run.get("domain") or scope.get("primary", "unknown")))
    if run.get("started_at"):
        lines.append("- Run: %s (%s)" % (_md_code(run.get("id", "")), _md_code(run.get("status", ""))))
        lines.append("- Started: %s" % _md_code(run.get("started_at")))
    lines.append("- Scope: %s" % _md_code(", ".join(scope.get("effective_hosts", scope.get("hosts", [])))))
    lines.append("- Effective exclusion: anything not matching this scope is never requested.")
    lines.append("")
    lines.append("## Collection")
    lines.append("")
    lines.append("- Pages: %d; JS files: %d; source maps: %d; JSON/manifests: %d; total stored: %.2f MB" % (
        summary.get("pages", 0), summary.get("js_files", 0), summary.get("maps", 0),
        summary.get("json_files", 0), float(summary.get("mb", 0) or 0)))
    lines.append("- Out-of-scope references blocked: %d; failed: %d; skipped: %d" % (
        summary.get("skipped_out_of_scope", 0), summary.get("failed", 0), summary.get("skipped", 0)))
    cls = summary.get("classification_counts", {})
    lines.append("- Findings: %d total (likely_secret=%d, review=%d, intended_public=%d)" % (
        summary.get("finding_count", 0), cls.get("likely_secret", 0), cls.get("review", 0),
        cls.get("intended_public", 0)))
    lines.append("- Endpoints: %d; referenced hosts: %d" % (
        summary.get("endpoint_count", 0), summary.get("referenced_host_count", 0)))
    lines.append("")
    lines.append("## Likely secrets (masked)")
    lines.append("")
    secrets = [f for f in d.get("findings", []) if f.get("classification") == "likely_secret" and not f.get("suppressed")]
    if not secrets:
        lines.append("None above review threshold.")
    for f in secrets[:30]:
        lines.append("- **%s** (%s, confidence %.2f): %s — fingerprint %s — %s:%s:%s" % (
            f.get("type", ""), f.get("severity", ""), float(f.get("confidence", 0) or 0),
            _md_code(f.get("masked_value", "")), _md_code(f.get("fingerprint", "")),
            f.get("source", ""), f.get("line", ""), f.get("column", "")))
    if len(secrets) > 30:
        lines.append("- … %d more in findings.json/report.html." % (len(secrets) - 30))
    lines.append("")
    lines.append("## Review queue")
    lines.append("")
    reviews = [f for f in d.get("findings", []) if f.get("classification") == "review" and not f.get("suppressed")]
    if not reviews:
        lines.append("None.")
    else:
        counts = Counter(f.get("type", "") for f in reviews)
        lines.append(", ".join("%s=%d" % (k, v) for k, v in sorted(counts.items())))
    suppressed = [f for f in d.get("findings", []) if f.get("suppressed")]
    if suppressed:
        lines.append("")
        lines.append("- Suppressed: %d" % len(suppressed))
    lines.append("")
    lines.append("## Referenced hosts")
    lines.append("")
    hosts = d.get("referenced_hosts", [])
    lines.append(", ".join(_md_code(h) for h in hosts[:80]) if hosts else "None")
    if len(hosts) > 80:
        lines.append("")
        lines.append("(+%d more)" % (len(hosts) - 80))
    if d.get("out_of_scope"):
        lines.append("")
        lines.append("## Out-of-scope references (not requested)")
        lines.append("")
        for item in d["out_of_scope"][:20]:
            lines.append("- %s from %s (%s)" % (_md_code(item.get("url", "")), item.get("referenced_from", "") or "seed", item.get("kind", "")))
        if len(d["out_of_scope"]) > 20:
            lines.append("- … %d more" % (len(d["out_of_scope"]) - 20))
    diff = d.get("diff")
    if isinstance(diff, dict):
        lines.append("")
        lines.append("## Changes vs previous")
        lines.append("")
        lines.append(diff.get("summary", ""))
    if d.get("rule_errors"):
        lines.append("")
        lines.append("## Rule/input validation messages")
        lines.append("")
        for err in d["rule_errors"]:
            lines.append("- %s" % str(err).replace("\n", " "))
    lines.append("")
    lines.append("_Generated by js-secret-scanner. Default reports are redacted; no key validation was performed._")
    lines.append("")
    return "\n".join(lines)


def report_html(data: Dict[str, Any], show_secrets: bool = False) -> str:
    d = data if show_secrets else redacted_copy(data)
    e = lambda v: html.escape(str(v if v is not None else ""), quote=True)
    run = d.get("run", {})
    scope = d.get("scope", {})
    summary = d.get("summary", {})
    settings = d.get("settings", {})
    parts: List[str] = []
    parts.append("<!doctype html><html lang=\"en\"><head><meta charset=\"utf-8\">")
    parts.append("<meta name=\"viewport\" content=\"width=device-width, initial-scale=1\">")
    parts.append("<title>js-secret-scanner Report — %s</title>" % e(run.get("domain", "report")))
    parts.append("""<style>
:root{color-scheme:light dark;--bg:#f6f7f9;--card:#fff;--fg:#1b1f24;--muted:#5b6470;--line:#d8dee6;--accent:#1a56db;--crit:#b42318;--high:#c4320a;--med:#a15c07;--low:#475467;--info:#175cd3}
@media(prefers-color-scheme:dark){:root{--bg:#0f1216;--card:#171b21;--fg:#e7ebf0;--muted:#9aa5b1;--line:#2b323c;--accent:#7aa7ff}}
*{box-sizing:border-box}body{margin:0;background:var(--bg);color:var(--fg);font:14px/1.45 system-ui,-apple-system,Segoe UI,Roboto,sans-serif}
main{max-width:1280px;margin:0 auto;padding:24px}h1{font-size:24px;margin:0 0 4px}h2{font-size:18px;margin:28px 0 10px;border-bottom:1px solid var(--line);padding-bottom:6px}h3{font-size:15px;margin:18px 0 8px}
.muted{color:var(--muted)}.cards{display:flex;flex-wrap:wrap;gap:10px;margin:14px 0}.card{background:var(--card);border:1px solid var(--line);border-radius:8px;padding:10px 14px;min-width:120px}.card b{display:block;font-size:20px}
table{width:100%;border-collapse:collapse;background:var(--card);border:1px solid var(--line);font-size:12.5px}th,td{border-bottom:1px solid var(--line);padding:6px 8px;text-align:left;vertical-align:top;word-break:break-word}th{position:sticky;top:0;background:var(--card);font-weight:600}
code,.mono{font-family:ui-monospace,SFMono-Regular,Menlo,Consolas,monospace;font-size:12px}.ctx{white-space:pre-wrap;max-width:460px;display:block}
input[type=search]{width:100%;max-width:460px;padding:8px 10px;margin:8px 0 14px;border:1px solid var(--line);border-radius:6px;background:var(--card);color:var(--fg)}
.badge{display:inline-block;border:1px solid var(--line);border-radius:999px;padding:1px 7px;font-size:11px}.likely_secret{color:var(--crit)}.review{color:var(--med)}.intended_public{color:var(--info)}
details{margin:8px 0}summary{cursor:pointer;font-weight:600}.warn{background:#fff4e5;color:#7a4b00;border:1px solid #f0c36d;padding:8px 12px;border-radius:6px;margin:10px 0}
ul{margin:6px 0 0 18px;padding:0}td.num{text-align:right}
</style></head><body><main>""")
    parts.append("<h1>js-secret-scanner Report</h1>")
    parts.append("<div class=\"muted\">Target <b>%s</b> · run <code>%s</code> · %s · generated %s</div>" % (
        e(run.get("domain") or scope.get("primary", "unknown")), e(run.get("id", "")),
        e(run.get("status", "")), e(d.get("generated_at", ""))))
    if show_secrets:
        parts.append("<div class=\"warn\"><b>Unredacted report:</b> raw extracted values are shown because --show-secrets was enabled. Handle as sensitive evidence.</div>")
    parts.append("<div class=\"cards\">")
    for label, val in (
        ("Likely secrets", summary.get("classification_counts", {}).get("likely_secret", 0)),
        ("Review", summary.get("classification_counts", {}).get("review", 0)),
        ("Intended public", summary.get("classification_counts", {}).get("intended_public", 0)),
        ("Endpoints", summary.get("endpoint_count", 0)),
        ("Referenced hosts", summary.get("referenced_host_count", 0)),
        ("JS files", summary.get("js_files", 0)),
        ("Source maps", summary.get("maps", 0)),
        ("Blocked out-of-scope", summary.get("skipped_out_of_scope", 0)),
    ):
        parts.append("<div class=\"card\"><b>%s</b><span class=\"muted\">%s</span></div>" % (e(val), e(label)))
    parts.append("</div>")
    parts.append("<h2>Scope and settings</h2><table><tbody>")
    parts.append("<tr><th>Target host</th><td>%s</td></tr>" % e(scope.get("primary", "")))
    parts.append("<tr><th>Effective scope</th><td>%s</td></tr>" % e(", ".join(scope.get("effective_hosts", scope.get("hosts", [])))))
    parts.append("<tr><th>Include subdomains</th><td>%s</td></tr>" % e("yes" if scope.get("include_subdomains") else "no"))
    for k, v in settings.items():
        if k == "show_secrets":
            continue
        parts.append("<tr><th>%s</th><td>%s</td></tr>" % (e(k), e(v)))
    parts.append("</tbody></table>")
    if isinstance(d.get("diff"), dict):
        diff = d["diff"]
        parts.append("<h2>Changes vs previous</h2><p>%s</p>" % e(diff.get("summary", "")))
        for key in ("js_files", "endpoints", "findings", "flags", "hosts"):
            section = diff.get(key, {})
            parts.append("<details><summary>%s: +%d / -%d</summary><ul>" % (
                e(key), len(section.get("added", [])), len(section.get("removed", []))))
            for item in section.get("added", []):
                parts.append("<li>+ <code>%s</code></li>" % e(item if isinstance(item, str) else json.dumps(item, ensure_ascii=False)))
            for item in section.get("removed", []):
                parts.append("<li>- <code>%s</code></li>" % e(item if isinstance(item, str) else json.dumps(item, ensure_ascii=False)))
            parts.append("</ul></details>")
    parts.append("<h2>Findings</h2>")
    parts.append("<input id=\"q\" type=\"search\" placeholder=\"Search findings, URLs, types, rationale…\" aria-label=\"Search report\">")
    groups = [("likely_secret", "Likely secrets"), ("review", "Review"), ("intended_public", "Intended public")]
    for bucket, title in groups:
        rows = [f for f in d.get("findings", []) if f.get("classification") == bucket]
        parts.append("<h3>%s (%d)</h3>" % (e(title), len(rows)))
        if not rows:
            parts.append("<p class=\"muted\">None.</p>")
            continue
        parts.append("<table class=\"findings\"><thead><tr><th>Type</th><th>Severity</th><th>Conf.</th><th>Masked value</th><th>Fingerprint</th><th>Location</th><th>Redacted context</th><th>Rationale</th></tr></thead><tbody>")
        for f in rows:
            raw_cell = ""
            if show_secrets and f.get("raw_value") is not None:
                raw_cell = "<div><span class=\"badge\">raw</span> <code>%s</code></div>" % e(f.get("raw_value"))
            location = "%s:%s:%s" % (f.get("source", ""), f.get("line", ""), f.get("column", ""))
            if f.get("key_path"):
                location += " · " + str(f.get("key_path"))
            parts.append("<tr><td><b>%s</b>%s%s</td><td>%s</td><td>%.2f</td><td><code>%s</code>%s</td><td><code>%s</code></td><td class=\"mono\">%s</td><td><code class=\"ctx\">%s</code></td><td>%s%s</td></tr>" % (
                e(f.get("type", "")), " <span class=\"badge\">suppressed</span>" if f.get("suppressed") else "",
                " <span class=\"badge\">custom</span>" if f.get("custom") else "",
                e(f.get("severity", "")), float(f.get("confidence", 0) or 0), e(f.get("masked_value", "")), raw_cell,
                e(f.get("fingerprint", "")), e(location), e(f.get("context", "")), e(f.get("rationale", "")),
                ("<div class=\"muted\">Note: %s</div>" % e(f.get("note", ""))) if f.get("note") else ""))
        parts.append("</tbody></table>")
    parts.append("<h2>Endpoints (%d)</h2>" % len(d.get("endpoints", [])))
    parts.append("<table><thead><tr><th>Method</th><th>Endpoint</th><th>Query params</th><th>Body params</th><th>Auth hints</th><th>GraphQL</th><th>Source</th></tr></thead><tbody>")
    for ep in d.get("endpoints", []):
        gql = ""
        if ep.get("graphql_operation"):
            gql = "%s %s (%s)" % (ep.get("graphql_type", ""), ep.get("graphql_operation", ""), ", ".join(ep.get("graphql_variables", [])))
        parts.append("<tr><td>%s%s</td><td class=\"mono\">%s</td><td>%s</td><td>%s</td><td>%s</td><td>%s</td><td class=\"mono\">%s:%s:%s</td></tr>" % (
            e(ep.get("method", "")), " WS" if ep.get("websocket") else "", e(ep.get("endpoint", "")),
            e(", ".join(ep.get("query_params", []))), e(", ".join(ep.get("body_params", []))),
            e(", ".join(ep.get("auth_hints", []))), e(gql), e(ep.get("source", "")), e(ep.get("line", "")), e(ep.get("column", ""))))
    parts.append("</tbody></table>")
    parts.append("<h2>Files / assets (%d)</h2>" % len(d.get("assets", [])))
    parts.append("<table><thead><tr><th>Kind</th><th>Status</th><th>URL</th><th>Size</th><th>SHA-256</th><th>Discovered from</th><th>Detail</th></tr></thead><tbody>")
    for a in d.get("assets", []):
        detail = a.get("reason", "") or ("HTTP %s" % a.get("http_status", "") if a.get("http_status") else "")
        parts.append("<tr><td>%s%s</td><td>%s</td><td class=\"mono\">%s</td><td class=\"num\">%s</td><td class=\"mono\">%s</td><td class=\"mono\">%s</td><td>%s</td></tr>" % (
            e(a.get("kind", "")), " inline" if a.get("inline") else "", e(a.get("status", "")), e(a.get("url", "")),
            e(a.get("size", "")), e((a.get("sha256", "") or "")[:16] + ("…" if a.get("sha256") else "")),
            e(a.get("discovered_from", "") or ""), e(detail)))
    parts.append("</tbody></table>")
    parts.append("<h2>Referenced hosts (%d)</h2>" % len(d.get("referenced_hosts", [])))
    parts.append("<p class=\"mono\">%s</p>" % (", ".join(e(h) for h in d.get("referenced_hosts", [])) or "<span class=\"muted\">None</span>"))
    sm_sources = d.get("source_map_sources", [])
    parts.append("<h2>Source-map original files (%d)</h2>" % len(sm_sources))
    if sm_sources:
        parts.append("<ul>" + "".join("<li class=\"mono\">%s</li>" % e(s) for s in sm_sources) + "</ul>")
    else:
        parts.append("<p class=\"muted\">No source maps found.</p>")
    oos = d.get("out_of_scope", [])
    parts.append("<h2>Out-of-scope references — never requested (%d)</h2>" % len(oos))
    if oos:
        parts.append("<table><thead><tr><th>URL</th><th>Referenced from</th><th>Kind</th></tr></thead><tbody>")
        for item in oos:
            parts.append("<tr><td class=\"mono\">%s</td><td class=\"mono\">%s</td><td>%s</td></tr>" % (
                e(item.get("url", "")), e(item.get("referenced_from", "")), e(item.get("kind", ""))))
        parts.append("</tbody></table>")
    else:
        parts.append("<p class=\"muted\">None recorded.</p>")
    if d.get("rule_errors"):
        parts.append("<h2>Validation messages</h2><ul>" + "".join("<li>%s</li>" % e(x) for x in d["rule_errors"]) + "</ul>")
    parts.append("</main><script>(function(){var q=document.getElementById('q');q.addEventListener('input',function(){var v=q.value.toLowerCase();document.querySelectorAll('table.findings tbody tr').forEach(function(tr){tr.style.display=tr.textContent.toLowerCase().indexOf(v)===-1?'none':'';});});})();</script></body></html>")
    return "".join(parts)


def write_reports(out_dir: Path, data: Dict[str, Any], show_secrets: bool = False) -> None:
    out_dir = Path(out_dir)
    out_dir.mkdir(parents=True, exist_ok=True)
    redacted = redacted_copy(data)
    _atomic_write(out_dir / "findings.json", json.dumps(data, indent=2, ensure_ascii=False))
    _atomic_write(out_dir / "ui_data.json", json.dumps(redacted, indent=2, ensure_ascii=False))
    _atomic_write(out_dir / "endpoints.csv", endpoints_csv(redacted))
    _atomic_write(out_dir / "summary.md", summary_markdown(redacted))
    _atomic_write(out_dir / "report.html", report_html(data, show_secrets=show_secrets))


def build_export_zip(out_dir: Path, include_snapshot: bool = False) -> bytes:
    """ZIP redacted reports; snapshot blobs only when explicitly requested.

    Reports are regenerated from ui_data.json (always redacted), so even runs
    started with --show-secrets cannot leak raw values into the default ZIP.
    """
    out_dir = Path(out_dir)
    data_path = out_dir / "ui_data.json"
    if not data_path.is_file():
        data_path = out_dir / "findings.json"
    data = redacted_copy(json.loads(data_path.read_text(encoding="utf-8")))
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        def add(name: str, content: str) -> None:
            zi = zipfile.ZipInfo(name, date_time=(2020, 1, 1, 0, 0, 0))
            zi.compress_type = zipfile.ZIP_DEFLATED
            zf.writestr(zi, content)
        add("report.html", report_html(data, show_secrets=False))
        add("findings.json", json.dumps(data, indent=2, ensure_ascii=False))
        add("endpoints.csv", endpoints_csv(data))
        add("summary.md", summary_markdown(data))
        if isinstance(data.get("diff"), dict):
            add("diff.json", json.dumps(data["diff"], indent=2, ensure_ascii=False))
        if include_snapshot:
            add("SENSITIVE-EVIDENCE-WARNING.txt",
                "This export explicitly includes the raw snapshot (downloaded JavaScript, maps, JSON).\n"
                "Raw assets may contain secrets or personal data. Handle as sensitive evidence.\n")
            snap = out_dir / "snapshot"
            man = snap / "manifest.json"
            if man.is_file():
                add("snapshot/manifest.json", man.read_text(encoding="utf-8"))
                blobs = snap / "blobs"
                if blobs.is_dir():
                    for p in sorted(blobs.iterdir()):
                        if p.is_file():
                            zf.write(p, "snapshot/blobs/" + p.name)
        else:
            add("README.txt", "Redacted js-secret-scanner export. No raw snapshot blobs are included.\n")
    return buf.getvalue()
