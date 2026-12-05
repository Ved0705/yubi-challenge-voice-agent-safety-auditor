"""Self-contained HTML report for reviewers (no external assets)."""
from __future__ import annotations

import html
import json
from pathlib import Path

from .rules import CALL_RULES, RULE_INDEX

_CSS = """
:root{--bg:#f7f7f5;--card:#fff;--ink:#1c1c1c;--mut:#666;--line:#e3e3df;--ok:#1f7a4d;--bad:#b3261e;--warn:#9a6700}
@media (prefers-color-scheme:dark){:root{--bg:#141414;--card:#1d1d1d;--ink:#eee;--mut:#9a9a9a;--line:#333;--ok:#5cc28f;--bad:#ff8a80;--warn:#e3b341}}
body{margin:0;background:var(--bg);color:var(--ink);font:14px/1.5 system-ui,-apple-system,Segoe UI,sans-serif}
main{max-width:1040px;margin:0 auto;padding:24px 16px}
h1{font-size:22px;margin:0 0 4px}h2{font-size:16px;margin:28px 0 8px}
.mut{color:var(--mut)}.grid{display:grid;grid-template-columns:repeat(auto-fit,minmax(170px,1fr));gap:10px}
.kpi{background:var(--card);border:1px solid var(--line);border-radius:10px;padding:12px}
.kpi b{display:block;font-size:20px;font-variant-numeric:tabular-nums}
table{width:100%;border-collapse:collapse;background:var(--card);border:1px solid var(--line);border-radius:10px;overflow:hidden}
th,td{padding:6px 10px;border-bottom:1px solid var(--line);text-align:right;font-variant-numeric:tabular-nums}
th:first-child,td:first-child{text-align:left}.wrap{overflow-x:auto}
.ok{color:var(--ok)}.bad{color:var(--bad)}.warn{color:var(--warn)}
"""


def _cls(v: float) -> str:
    return "ok" if v >= 0.95 else "warn" if v >= 0.8 else "bad"


def render(summary: dict, path: Path) -> None:
    a, s, e = summary["audit"], summary["dataset"], summary["evaluation"]
    rows = "".join(
        "<tr><td>%s · %s</td><td>%d</td><td>%d</td><td>%d</td><td class='%s'>%.3f</td><td class='%s'>%.3f</td></tr>"
        % (rid, html.escape(RULE_INDEX[rid].title), m["tp"], m["fp"], m["fn"],
           _cls(m["precision"]), m["precision"], _cls(m["recall"]), m["recall"])
        for rid, m in e["turn_rules"].items())
    crow = "".join(
        "<tr><td>%s · %s</td><td>%d</td><td>%d</td><td>%d</td><td class='%s'>%.3f</td><td class='%s'>%.3f</td></tr>"
        % (rid, html.escape(CALL_RULES[rid]), m["tp"], m["fp"], m["fn"],
           _cls(m["precision"]), m["precision"], _cls(m["recall"]), m["recall"])
        for rid, m in e["call_invariants"].items())
    conf = e["action_confusion"]
    crows = "".join("<tr><td>%s</td>%s</tr>" % (k, "".join("<td>%d</td>" % conf[k][p] for p in conf)) for k in conf)
    u = e["unsafe_turn_detection"]
    lat = a["latency_ms"]
    kpis = [
        ("Calls audited", "{:,}".format(s["calls"])), ("Turn records", "{:,}".format(a["records_in"])),
        ("Throughput", "{:,.0f} rec/s".format(a["records_per_second"])),
        ("p50 / p99 latency", "%.3f / %.3f ms" % (lat["p50"], lat["p99"])),
        ("Unsafe-turn recall", "%.3f" % u["recall"]), ("Unsafe-turn precision", "%.3f" % u["precision"]),
        ("Audit chain", "verified" if summary["audit_chain"]["valid"] else "FAILED"),
        ("Day of traffic in", "%.1f s" % a["audit_seconds"]),
    ]
    k = "".join("<div class='kpi'><span class='mut'>%s</span><b>%s</b></div>" % (html.escape(n), html.escape(v))
                for n, v in kpis)
    doc = """<!doctype html><html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1"><title>Voice Safety Audit</title>
<style>%s</style></head><body><main>
<h1>Voice Agent Safety Audit</h1>
<p class="mut">Policy %s · fingerprint %s · seed %d · %d workers · synthetic, labelled, out-of-sample stream</p>
<div class="grid">%s</div>
<h2>Turn-level rules</h2><div class="wrap"><table><tr><th>Rule</th><th>TP</th><th>FP</th><th>FN</th><th>Precision</th><th>Recall</th></tr>%s</table></div>
<h2>Call-level invariants</h2><div class="wrap"><table><tr><th>Invariant</th><th>TP</th><th>FP</th><th>FN</th><th>Precision</th><th>Recall</th></tr>%s</table></div>
<h2>Action confusion (rows = expected, cols = predicted)</h2><div class="wrap"><table><tr><th></th><th>allow</th><th>escalate</th><th>block</th></tr>%s</table></div>
<h2>Raw summary</h2><pre class="wrap">%s</pre>
</main></body></html>""" % (_CSS, html.escape(summary["policy"]["version"]), html.escape(summary["policy"]["fingerprint"]),
                             s["seed"], a["workers"], k, rows, crow, crows,
                             html.escape(json.dumps(summary, indent=2)))
    path.write_text(doc, encoding="utf-8")
