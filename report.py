#!/usr/bin/env python3
"""
no-nessy :: normalizer + HTML report generator

    python3 report.py <run-dir> [--prev <prev-run-dir>]

Reads the raw tool output in <run-dir>, normalizes it into findings, writes
findings.jsonl / findings.keys / new-findings.jsonl, and renders a single
self-contained report.html you can hand to a junior auditor.
"""
import argparse
import html
import json
import os
import re
import sys
import xml.etree.ElementTree as ET
from datetime import datetime

CVE_RE = re.compile(r"CVE-\d{4}-\d{3,7}", re.I)
URL_RE = re.compile(r"https?://[^\s)\]]+")
SEV_ORDER = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}
EVIDENCE_CAP = 6000


def _info(description="", cvss="", remediation="", references=None, evidence=""):
    return {"description": description or "", "cvss": str(cvss or ""),
            "remediation": remediation or "",
            "references": [r for r in (references or []) if r][:10],
            "evidence": (evidence or "")[:EVIDENCE_CAP]}


# --------------------------------------------------------------------------- loaders
def read_lines(path):
    if not os.path.exists(path) or os.path.getsize(path) == 0:
        return []
    with open(path, encoding="utf-8", errors="replace") as fh:
        return [ln.rstrip("\n") for ln in fh if ln.strip()]


def read_jsonl(path):
    out = []
    for ln in read_lines(path):
        try:
            out.append(json.loads(ln))
        except json.JSONDecodeError:
            pass
    return out


# --------------------------------------------------------------------------- normalizers
def from_nmap(outdir):
    """Parse nmap.xml for NSE 'vuln' script hits (structured, not grepped from text)."""
    findings = []
    path = os.path.join(outdir, "nmap.xml")
    if not os.path.exists(path):
        return findings
    try:
        root = ET.parse(path).getroot()
    except ET.ParseError:
        return findings

    for host in root.findall("host"):
        addr = ""
        for a in host.findall("address"):
            if a.get("addrtype") in ("ipv4", "ipv6"):
                addr = a.get("addr", "")
                break
        for port in host.findall("./ports/port"):
            pnum = port.get("portid", "")
            for script in port.findall("script"):
                out = script.get("output", "") or ""
                if "VULNERABLE" not in out:
                    continue
                sid = script.get("id", "nse")
                lines = [l.strip() for l in out.splitlines()]
                # title = first non-empty line after the 'VULNERABLE:' marker
                title = sid
                for i, l in enumerate(lines):
                    if l.rstrip(":").upper() == "VULNERABLE":
                        for nxt in lines[i + 1:]:
                            if nxt:
                                title = nxt
                                break
                        break
                state = next((l.split("State:", 1)[1].strip()
                              for l in lines if "State:" in l), "")
                su = state.upper()
                if "LIKELY" in su:
                    sev = "medium"
                elif "UNKNOWN" in su or "NOT VULNERABLE" in su:
                    sev = "info"
                elif "VULNERABLE" in su:
                    sev = "high"
                else:
                    sev = "medium"
                cves = sorted(set(m.upper() for m in CVE_RE.findall(out)))
                findings.append({
                    "source": "nmap-nse",
                    "target": f"{addr}:{pnum}" if pnum else addr,
                    "id": sid,
                    "severity": sev,
                    "name": title,
                    "cves": cves,
                    "detail": {"state": state or "n/a",
                               "script": sid,
                               "port": pnum},
                    "info": _info(references=sorted(set(URL_RE.findall(out))),
                                  evidence=out.strip()),
                })
    return findings


def from_tlsx(outdir):
    findings = []
    for row in read_jsonl(os.path.join(outdir, "tlsx.json")):
        flags = [k for k in
                 ("expired", "self_signed", "mismatched", "untrusted", "revoked")
                 if row.get(k)]
        if not flags:
            continue
        tgt = f"{row.get('host', '?')}:{row.get('port', '443')}"
        findings.append({
            "source": "tlsx",
            "target": tgt,
            "id": "tls-" + "-".join(f.replace("_", "-") for f in flags),
            "severity": "medium" if "expired" in flags or "revoked" in flags else "low",
            "name": "TLS: " + ", ".join(f.replace("_", "-") for f in flags),
            "cves": [],
            "detail": {"subject": row.get("subject_cn", ""),
                       "issuer": row.get("issuer_cn", ""),
                       "version": row.get("tls_version", ""),
                       "cipher": row.get("cipher", ""),
                       "expires": row.get("not_after", "")},
            "info": _info(
                description="Certificate failed checks: "
                            + ", ".join(f.replace("_", "-") for f in flags) + ".",
                remediation="Replace with a CA-signed cert matching the hostname; "
                            "ensure a complete, trusted chain and future expiry.",
                evidence="subject={}  issuer={}  org={}\nversion={}  cipher={}\n"
                         "valid {} to {}".format(
                             row.get("subject_cn", ""), row.get("issuer_cn", ""),
                             row.get("issuer_org", ""), row.get("tls_version", ""),
                             row.get("cipher", ""), row.get("not_before", ""),
                             row.get("not_after", ""))),
        })
    return findings


def from_nuclei(outdir):
    findings = []
    for row in read_jsonl(os.path.join(outdir, "nuclei.jsonl")):
        info = row.get("info", {}) or {}
        classif = (info.get("classification") or {})
        cves = [c.upper() for c in (classif.get("cve-id") or []) if c]
        tgt = row.get("matched-at") or row.get("host") or "?"
        refs = info.get("reference") or []
        if isinstance(refs, str):
            refs = [refs]
        ev = row.get("matched-at", "")
        xr = row.get("extracted-results") or []
        if xr:
            ev += "\n\nextracted: " + ", ".join(str(x) for x in xr)
        findings.append({
            "source": "nuclei",
            "target": tgt,
            "id": row.get("template-id", "nuclei"),
            "severity": (info.get("severity") or "info").lower(),
            "name": info.get("name") or row.get("template-id", "nuclei"),
            "cves": cves,
            "detail": {"template": row.get("template-id", ""),
                       "matched": row.get("matched-at", ""),
                       "type": row.get("type", "")},
            "info": _info(description=info.get("description", ""),
                          cvss=classif.get("cvss-score", ""),
                          remediation=info.get("remediation", ""),
                          references=refs, evidence=ev),
        })
    return findings


def from_ferox(outdir):
    findings = []
    for row in read_jsonl(os.path.join(outdir, "ferox.json")):
        if row.get("type") != "response":
            continue
        status = row.get("status")
        if status not in (200, 401, 403):
            continue
        findings.append({
            "source": "feroxbuster",
            "target": row.get("url", "?"),
            "id": f"path-{status}",
            "severity": "info",
            "name": f"Discovered path (HTTP {status})",
            "cves": [],
            "detail": {"status": status,
                       "length": row.get("content_length", "")},
            "info": _info(evidence="HTTP {}: {}\nlength={} words={} lines={}".format(
                status, row.get("url", ""), row.get("content_length", ""),
                row.get("word_count", ""), row.get("line_count", ""))),
        })
    return findings


def from_nxc(outdir):
    findings = []
    pat = re.compile(r"signing:False|SMBv1:True|Null Auth|null session", re.I)
    for ln in read_lines(os.path.join(outdir, "nxc.txt")):
        if pat.search(ln):
            findings.append({
                "source": "netexec",
                "target": "smb",
                "id": "smb-config",
                "severity": "medium",
                "name": ln.strip(),
                "cves": [],
                "detail": {},
                "info": _info(evidence=ln.strip()),
            })
    # dedupe identical lines
    seen, uniq = set(), []
    for f in findings:
        if f["name"] not in seen:
            seen.add(f["name"])
            uniq.append(f)
    return uniq


def inventory(outdir):
    """Non-finding context: live web endpoints + open ports."""
    web = []
    for row in read_jsonl(os.path.join(outdir, "httpx.json")):
        web.append({
            "url": row.get("url", ""),
            "status": row.get("status_code", row.get("status-code", "")),
            "title": row.get("title", ""),
            "server": row.get("webserver", ""),
            "tech": ", ".join(row.get("tech", []) if isinstance(row.get("tech"), list) else []),
        })
    ports = {}
    for row in read_jsonl(os.path.join(outdir, "naabu.json")):
        hostkey = row.get("ip") or row.get("host") or "?"
        ports.setdefault(hostkey, []).append(row.get("port"))
    hosts = [{"host": h, "ports": sorted(p)} for h, p in sorted(ports.items())]
    return web, hosts


# --------------------------------------------------------------------------- html
PAGE = """<!DOCTYPE html>
<html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>no-nessy report: {run}</title>
<style>
  :root{{--bg:#0f1115;--card:#181b22;--line:#262b36;--fg:#e6e8ec;--mut:#9aa3b2;
    --crit:#b4232a;--high:#c2410c;--med:#a16207;--low:#1d4ed8;--info:#4b5563;--new:#059669;}}
  *{{box-sizing:border-box}}
  body{{margin:0;font:14px/1.5 -apple-system,Segoe UI,Roboto,sans-serif;background:var(--bg);color:var(--fg)}}
  header{{padding:20px 28px;border-bottom:1px solid var(--line);display:flex;align-items:baseline;gap:16px;flex-wrap:wrap}}
  h1{{font-size:18px;margin:0;letter-spacing:.3px}} h1 b{{color:var(--new)}}
  .sub{{color:var(--mut);font-size:12px}}
  .wrap{{padding:20px 28px;max-width:1300px;margin:0 auto}}
  .tiles{{display:flex;gap:12px;flex-wrap:wrap;margin-bottom:20px}}
  .tile{{background:var(--card);border:1px solid var(--line);border-radius:10px;padding:14px 18px;min-width:96px}}
  .tile .n{{font-size:26px;font-weight:700}} .tile .l{{color:var(--mut);font-size:11px;text-transform:uppercase;letter-spacing:.5px}}
  .tile.s-critical{{border-left:4px solid var(--crit)}} .tile.s-high{{border-left:4px solid var(--high)}}
  .tile.s-medium{{border-left:4px solid var(--med)}} .tile.s-low{{border-left:4px solid var(--low)}}
  .tile.s-info{{border-left:4px solid var(--info)}} .tile.s-new{{border-left:4px solid var(--new)}}
  .controls{{display:flex;gap:10px;flex-wrap:wrap;align-items:center;margin-bottom:14px}}
  input[type=search]{{background:var(--card);border:1px solid var(--line);color:var(--fg);padding:8px 12px;border-radius:8px;min-width:220px}}
  .chip{{background:var(--card);border:1px solid var(--line);color:var(--fg);padding:6px 12px;border-radius:20px;cursor:pointer;font-size:12px;user-select:none}}
  .chip.off{{opacity:.35}} .chip.new{{border-color:var(--new);color:var(--new)}}
  table{{width:100%;border-collapse:collapse;background:var(--card);border:1px solid var(--line);border-radius:10px;overflow:hidden}}
  th,td{{text-align:left;padding:9px 12px;border-bottom:1px solid var(--line);vertical-align:top}}
  th{{font-size:11px;text-transform:uppercase;letter-spacing:.5px;color:var(--mut);cursor:pointer;white-space:nowrap}}
  tr:last-child td{{border-bottom:none}}
  .sev{{display:inline-block;padding:2px 8px;border-radius:5px;color:#fff;font-size:11px;font-weight:700;text-transform:uppercase}}
  .sev.critical{{background:var(--crit)}} .sev.high{{background:var(--high)}} .sev.medium{{background:var(--med)}}
  .sev.low{{background:var(--low)}} .sev.info{{background:var(--info)}}
  .newbadge{{background:var(--new);color:#fff;font-size:10px;font-weight:700;padding:1px 6px;border-radius:4px;margin-left:6px}}
  .src{{color:var(--mut);font-size:12px}}
  .tgt{{font-family:ui-monospace,Menlo,monospace;font-size:12px;word-break:break-all}}
  .cve{{font-family:ui-monospace,monospace;font-size:11px;color:#f0abab}}
  .det{{color:var(--mut);font-size:12px;margin-top:3px}}
  h2{{font-size:14px;margin:26px 0 10px;color:var(--mut);text-transform:uppercase;letter-spacing:.5px}}
  .scope{{background:#1f2937;border:1px solid var(--line);border-left:4px solid var(--med);border-radius:8px;padding:12px 16px;color:var(--mut);font-size:12px;margin-top:24px}}
  .empty{{color:var(--mut);padding:18px;text-align:center}}
  a{{color:#7dd3fc}}
  tr.main{{cursor:pointer}} tr.main:hover td{{background:#1e222b}}
  .caret{{color:var(--mut);margin-right:7px;display:inline-block;width:9px;font-size:10px}}
  .detailrow td{{background:#0f1218;padding:16px 20px}}
  .desc{{margin:0 0 12px;max-width:900px}}
  .kv{{color:var(--mut);font-size:12px;margin-bottom:8px}} .kv b{{color:var(--fg)}}
  .refs a{{display:block;font-size:12px;margin:2px 0;word-break:break-all}}
  pre.evi{{background:#0b0d11;border:1px solid var(--line);border-radius:6px;padding:10px 12px;overflow:auto;max-height:340px;font:12px/1.5 ui-monospace,Menlo,monospace;white-space:pre-wrap;color:#cbd5e1;margin:4px 0 0}}
  .cvss{{display:inline-block;background:#334155;color:#fff;border-radius:5px;padding:1px 7px;font-size:11px;font-weight:700;margin-left:6px}}
  .hint{{color:var(--mut);font-size:11px;margin:2px 0 12px}}
</style></head><body>
<header>
  <h1>no-<b>nessy</b> report</h1>
  <span class="sub">{run} &nbsp;·&nbsp; generated {gen} &nbsp;·&nbsp; targets: {targets}</span>
</header>
<div class="wrap">
  <div class="tiles">{tiles}</div>
  <div class="controls">
    <input type="search" id="q" placeholder="filter findings…">
    {chips}
    <span class="chip new off" id="newonly" onclick="toggleNew()">NEW only</span>
  </div>
  <div class="hint">Tip: click any finding for description, CVEs, references &amp; raw evidence.</div>
  <table id="tbl"><thead><tr>
    <th onclick="sortBy('sev')">Sev</th><th onclick="sortBy('source')">Source</th>
    <th onclick="sortBy('name')">Finding</th><th onclick="sortBy('target')">Target</th>
    <th>CVE</th></tr></thead><tbody id="rows"></tbody></table>
  <div class="empty" id="norows" style="display:none">No findings match the current filter.</div>

  <h2>Live web endpoints ({nweb})</h2>{webtbl}
  <h2>Open ports ({nhosts} hosts)</h2>{porttbl}
  {screens}
  <div class="scope"><b>Scope:</b> unauthenticated scan. No credentialed patch audit.
  Missing-patch issues that aren't remotely fingerprintable are out of scope by design.
  Raw tool output is in this run directory alongside this report.</div>
</div>
<script>
const DATA = {data};
const SEVO = {{critical:0,high:1,medium:2,low:3,info:4}};
let sevFilter = new Set(Object.keys(SEVO));
let newOnly = false, sortKey='sev', sortAsc=true;
function toggleSev(s,el){{ el.classList.toggle('off'); if(sevFilter.has(s))sevFilter.delete(s); else sevFilter.add(s); render(); }}
function toggleNew(){{ newOnly=!newOnly; document.getElementById('newonly').classList.toggle('off',!newOnly); render(); }}
function sortBy(k){{ sortAsc = (sortKey===k)? !sortAsc : true; sortKey=k; render(); }}
function esc(s){{return (s||'').toString().replace(/[&<>]/g,c=>({{'&':'&amp;','<':'&lt;','>':'&gt;'}}[c]));}}
function render(){{
  const q=document.getElementById('q').value.toLowerCase();
  let rows=DATA.filter(f=>sevFilter.has(f.severity)&&(!newOnly||f.is_new));
  if(q) rows=rows.filter(f=>(f.name+f.target+f.source+(f.cves||[]).join(' ')).toLowerCase().includes(q));
  rows.sort((a,b)=>{{let x,y;
    if(sortKey==='sev'){{x=SEVO[a.severity];y=SEVO[b.severity];}}
    else{{x=(a[sortKey]||'').toLowerCase();y=(b[sortKey]||'').toLowerCase();}}
    if(x<y)return sortAsc?-1:1; if(x>y)return sortAsc?1:-1; return 0;}});
  const body=rows.map(f=>{{
    const det=Object.entries(f.detail||{{}}).filter(([k,v])=>v).map(([k,v])=>esc(k)+': '+esc(v)).join(' · ');
    const main=`<tr class="main" onclick="exp(this)"><td><span class="caret">&#9656;</span>`+
        `<span class="sev ${{f.severity}}">${{f.severity}}</span></td>`+
      `<td class="src">${{esc(f.source)}}</td>`+
      `<td>${{esc(f.name)}}${{f.is_new?'<span class="newbadge">NEW</span>':''}}`+
        (det?`<div class="det">${{det}}</div>`:'')+`</td>`+
      `<td class="tgt">${{esc(f.target)}}</td>`+
      `<td class="cve">${{(f.cves||[]).map(esc).join('<br>')}}</td></tr>`;
    return main+`<tr class="detailrow" style="display:none"><td colspan="5">${{detailHtml(f)}}</td></tr>`;
  }}).join('');
  document.getElementById('rows').innerHTML=body;
  document.getElementById('norows').style.display=rows.length?'none':'block';
}}
function detailHtml(f){{
  const i=f.info||{{}}; let h='';
  if(i.description) h+=`<p class="desc">${{esc(i.description)}}</p>`;
  if(f.cves&&f.cves.length) h+=`<div class="kv"><b>CVE:</b> ${{f.cves.map(esc).join(', ')}}</div>`;
  if(i.cvss) h+=`<div class="kv"><b>CVSS:</b> <span class="cvss">${{esc(i.cvss)}}</span></div>`;
  if(i.remediation) h+=`<div class="kv"><b>Remediation:</b> ${{esc(i.remediation)}}</div>`;
  const refs=(i.references||[]);
  if(refs.length) h+=`<div class="kv"><b>References</b><div class="refs">`+
    refs.map(r=>`<a href="${{esc(r)}}" target="_blank" rel="noopener">${{esc(r)}}</a>`).join('')+`</div></div>`;
  if(i.evidence) h+=`<div class="kv"><b>Evidence</b></div><pre class="evi">${{esc(i.evidence)}}</pre>`;
  return h||'<div class="kv">No additional detail captured. See raw tool output in the run folder.</div>';
}}
function exp(tr){{const d=tr.nextElementSibling;const open=d.style.display!=='none';
  d.style.display=open?'none':''; tr.querySelector('.caret').innerHTML=open?'&#9656;':'&#9662;';}}
document.getElementById('q').addEventListener('input',render);
render();
</script></body></html>"""


def esc(s):
    return html.escape(str(s)) if s is not None else ""


def clean_evidence(text, cap=300):
    """Collapse raw evidence to a compact single line for LLM context; drops the
    HTML page-dumps NSE scripts sometimes include, keep the signal lines."""
    out = []
    for ln in (l.strip() for l in (text or "").splitlines()):
        if not ln:
            continue
        if ln.startswith("<") or "DOCTYPE" in ln or "</" in ln:
            break
        out.append(ln)
        if len(out) >= 6:
            break
    s = "; ".join(out)
    return (s[:cap] + "…") if len(s) > cap else s


def build_md(run, gen, targets, findings, web, hosts):
    """LLM-oriented digest: compact markdown, severity-scaled verbosity,
    scope guard, and a pointer to raw artifacts."""
    by = {s: [] for s in SEV_ORDER}
    for f in findings:
        by[f["severity"]].append(f)
    counts = {s: len(by[s]) for s in SEV_ORDER}
    total = len(findings)
    nnew = sum(1 for f in findings if f.get("is_new"))
    sev_summary = ", ".join(f"{counts[s]} {s}" for s in SEV_ORDER if counts[s]) or "none"

    L = [f"# no-nessy findings: {run}", ""]
    L.append(f"- **Scan:** unauthenticated · generated {gen} · targets: {targets}")
    L.append(f"- **Totals:** {total} findings ({sev_summary}) · **{nnew} new** since last run")
    L.append(f"- **Hosts with open ports:** {len(hosts)} · **live web endpoints:** {len(web)}")
    L.append("- **Scope limit:** unauthenticated scan; **NO credentialed patch audit.** "
             "Missing-patch vulnerabilities that are not remotely fingerprintable are out "
             "of scope; do **not** infer or report host patch state from this data.")
    L.append("")
    L.append("> `nmap-nse` severity = **detection confidence** (VULNERABLE=high, "
             "LIKELY=medium, UNKNOWN=info), not CVSS. Full evidence and raw output are in "
             "the run directory: `findings.jsonl`, `nmap.xml`, `tlsx.json`, `screens/`.")
    L.append("")

    for s in SEV_ORDER:
        if not by[s]:
            continue
        L.append(f"## {s.capitalize()} ({counts[s]})")
        L.append("")
        for f in by[s]:
            new = " `[NEW]`" if f.get("is_new") else ""
            d, i = f.get("detail", {}), f.get("info", {})
            if s in ("critical", "high", "medium"):
                script = f" ({d.get('script')})" if d.get("script") else ""
                L.append(f"### {f['name']}{new}")
                L.append(f"- **target:** `{f['target']}` · **source:** {f['source']}{script}")
                meta = []
                if f.get("cves"):
                    meta.append("CVE: " + ", ".join(f["cves"]))
                if i.get("cvss"):
                    meta.append("CVSS: " + i["cvss"])
                if d.get("state"):
                    meta.append("confidence: " + d["state"])
                if meta:
                    L.append("- " + " · ".join(meta))
                ev = clean_evidence(i.get("evidence", ""))
                if ev:
                    L.append(f"- **evidence:** {ev}")
                if i.get("remediation"):
                    L.append(f"- **fix:** {i['remediation']}")
                L.append("")
            else:
                cve = (", " + ", ".join(f["cves"])) if f.get("cves") else ""
                state = f", {d['state']}" if d.get("state") else ""
                L.append(f"- `{f['target']}` **{f['name']}**{new} ({f['source']}{cve}{state})")
        L.append("")
    return "\n".join(L).rstrip() + "\n"


def build_html(run, targets, findings, web, hosts, has_screens):
    counts = {s: 0 for s in SEV_ORDER}
    for f in findings:
        counts[f.get("severity", "info")] = counts.get(f.get("severity", "info"), 0) + 1
    nnew = sum(1 for f in findings if f.get("is_new"))

    tiles = f'<div class="tile s-new"><div class="n">{nnew}</div><div class="l">New</div></div>'
    tiles += f'<div class="tile"><div class="n">{len(findings)}</div><div class="l">Total</div></div>'
    for s in SEV_ORDER:
        tiles += f'<div class="tile s-{s}"><div class="n">{counts[s]}</div><div class="l">{s}</div></div>'

    chips = "".join(
        f'<span class="chip" onclick="toggleSev(\'{s}\',this)">{s}</span>'
        for s in SEV_ORDER)

    if web:
        rows = "".join(
            f'<tr><td class="tgt"><a href="{esc(w["url"])}" target="_blank">{esc(w["url"])}</a></td>'
            f'<td>{esc(w["status"])}</td><td>{esc(w["title"])}</td>'
            f'<td class="src">{esc(w["server"])}</td><td class="src">{esc(w["tech"])}</td></tr>'
            for w in web)
        webtbl = ('<table><thead><tr><th>URL</th><th>Status</th><th>Title</th>'
                  '<th>Server</th><th>Tech</th></tr></thead><tbody>' + rows + '</tbody></table>')
    else:
        webtbl = '<div class="empty">No live web endpoints.</div>'

    if hosts:
        rows = "".join(
            f'<tr><td class="tgt">{esc(h["host"])}</td>'
            f'<td class="tgt">{esc(", ".join(str(p) for p in h["ports"]))}</td></tr>'
            for h in hosts)
        porttbl = ('<table><thead><tr><th>Host</th><th>Open ports</th></tr></thead><tbody>'
                   + rows + '</tbody></table>')
    else:
        porttbl = '<div class="empty">No open ports recorded.</div>'

    screens = ('<h2>Screenshots</h2><div class="sub">See the <code>screens/</code> '
               'folder in this run directory.</div>') if has_screens else ""

    # Escape '<' so evidence containing '</script>' or '<!--' can't terminate
    # the inline <script> block. '\u003c' is valid JS and decodes back to '<'.
    data = (json.dumps(findings)
            .replace("<", "\\u003c")
            .replace("\u2028", "\\u2028").replace("\u2029", "\\u2029"))
    return PAGE.format(
        run=esc(run), gen=datetime.now().strftime("%Y-%m-%d %H:%M"),
        targets=esc(targets), tiles=tiles, chips=chips,
        data=data, nweb=len(web), nhosts=len(hosts),
        webtbl=webtbl, porttbl=porttbl, screens=screens)


# --------------------------------------------------------------------------- main
def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("outdir")
    ap.add_argument("--prev", default="")
    args = ap.parse_args()
    outdir = args.outdir.rstrip("/")
    if not os.path.isdir(outdir):
        sys.exit(f"[!] not a directory: {outdir}")

    findings = (from_nmap(outdir) + from_nuclei(outdir) + from_tlsx(outdir)
                + from_ferox(outdir) + from_nxc(outdir))
    findings.sort(key=lambda f: SEV_ORDER.get(f["severity"], 9))

    # diff vs previous run
    prev_keys = set()
    if args.prev:
        pk = os.path.join(args.prev.rstrip("/"), "findings.keys")
        prev_keys = set(read_lines(pk))
    for f in findings:
        f["is_new"] = f'{f["source"]}|{f["target"]}|{f["id"]}' not in prev_keys

    # write machine artifacts (keeps run.sh's diff/keys consistent)
    with open(os.path.join(outdir, "findings.jsonl"), "w") as fh:
        for f in findings:
            fh.write(json.dumps(f) + "\n")
    keys = sorted({f'{f["source"]}|{f["target"]}|{f["id"]}' for f in findings})
    with open(os.path.join(outdir, "findings.keys"), "w") as fh:
        fh.write("\n".join(keys) + ("\n" if keys else ""))
    with open(os.path.join(outdir, "new-findings.jsonl"), "w") as fh:
        for f in findings:
            if f["is_new"]:
                fh.write(json.dumps(f) + "\n")

    web, hosts = inventory(outdir)
    targets = ", ".join(read_lines(os.path.join(outdir, "targets.txt"))) or "n/a"
    has_screens = os.path.isdir(os.path.join(outdir, "screens")) and \
        any(os.scandir(os.path.join(outdir, "screens")))
    run_name = os.path.basename(outdir)
    gen = datetime.now().strftime("%Y-%m-%d %H:%M")
    html_path = os.path.join(outdir, "report.html")
    with open(html_path, "w", encoding="utf-8") as fh:
        fh.write(build_html(run_name, targets, findings, web, hosts, has_screens))

    # LLM-oriented digest, written silently alongside the HTML.
    with open(os.path.join(outdir, "report.md"), "w", encoding="utf-8") as fh:
        fh.write(build_md(run_name, gen, targets, findings, web, hosts))

    nnew = sum(1 for f in findings if f["is_new"])
    print(f"[+] report: {html_path}")
    print(f"    {len(findings)} findings ({nnew} new), {len(web)} web endpoints, {len(hosts)} hosts")


if __name__ == "__main__":
    main()
