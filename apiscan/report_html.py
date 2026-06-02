"""Reporte HTML ejecutivo con estética de informe de seguridad profesional."""
from __future__ import annotations

import html as _html
from collections import defaultdict

from .models import Severity, OwaspApi, risk_score

_SEV_COLOR = {
    "CRITICAL": "#b3001b", "HIGH": "#e4572e", "MEDIUM": "#f3a712",
    "LOW": "#3d8a5f", "INFO": "#3a6ea5",
}
_GRADE_COLOR = {"A": "#2e7d4f", "B": "#5f8a3d", "C": "#c9921f",
                "D": "#e4572e", "F": "#b3001b"}


def _esc(s) -> str:
    return _html.escape(str(s))


def write_html(findings, meta, spec_info, path):
    score, grade = risk_score(findings)
    open_findings = [f for f in findings if not f.passed]
    passed = [f for f in findings if f.passed]

    counts = {s.label: sum(1 for f in open_findings if f.severity == s) for s in Severity}

    # Orden: por severidad, luego por categoría OWASP
    open_findings.sort(key=lambda f: (f.severity.rank, f.owasp.code))

    # Agrupar por categoría OWASP
    by_owasp = defaultdict(list)
    for f in open_findings:
        by_owasp[f.owasp].append(f)

    cards = "".join(
        f'<div class="metric"><div class="metric-num" style="color:{_SEV_COLOR[s.label]}">'
        f'{counts[s.label]}</div><div class="metric-label">{s.label}</div></div>'
        for s in Severity if s != Severity.INFO
    )

    findings_html = _render_findings(by_owasp)
    passed_html = _render_passed(passed)
    started = meta.started_at.strftime("%Y-%m-%d %H:%M UTC")

    gate = "RECHAZADO" if grade in ("D", "F") else ("REVISAR" if grade == "C" else "APROBADO")
    gate_color = _GRADE_COLOR.get(grade, "#555")

    doc = f"""<!doctype html>
<html lang="es"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Informe de Seguridad de API — {_esc(spec_info.get('title',''))}</title>
<style>
:root {{
  --ink:#13151a; --muted:#5b6270; --line:#e6e8ec; --bg:#f7f8fa;
  --panel:#ffffff; --accent:#1a2740;
}}
* {{ box-sizing:border-box; }}
body {{ margin:0; background:var(--bg); color:var(--ink);
  font-family:'Georgia','Times New Roman',serif; line-height:1.55; }}
.mono,code {{ font-family:'SFMono-Regular',Consolas,'Liberation Mono',monospace; }}
.sans {{ font-family:-apple-system,'Segoe UI',Helvetica,sans-serif; }}

header.report {{ background:var(--accent); color:#fff; padding:48px 56px 40px; }}
.kicker {{ font-family:-apple-system,'Segoe UI',sans-serif; text-transform:uppercase;
  letter-spacing:.28em; font-size:11px; opacity:.65; margin:0 0 14px; }}
header.report h1 {{ margin:0; font-size:34px; font-weight:600; letter-spacing:-.01em; }}
header.report .target {{ font-family:'SFMono-Regular',Consolas,monospace; opacity:.8;
  margin-top:10px; font-size:14px; }}
.meta-row {{ display:flex; gap:36px; margin-top:26px; flex-wrap:wrap;
  font-family:-apple-system,'Segoe UI',sans-serif; }}
.meta-row div span {{ display:block; }}
.meta-k {{ font-size:10px; text-transform:uppercase; letter-spacing:.16em; opacity:.55; }}
.meta-v {{ font-size:15px; margin-top:3px; }}

.wrap {{ max-width:1080px; margin:-26px auto 60px; padding:0 24px; }}
.panel {{ background:var(--panel); border:1px solid var(--line); border-radius:4px;
  padding:32px 36px; margin-bottom:24px; box-shadow:0 1px 2px rgba(20,30,60,.04); }}
.panel h2 {{ font-family:-apple-system,'Segoe UI',sans-serif; font-size:13px;
  text-transform:uppercase; letter-spacing:.16em; color:var(--muted);
  margin:0 0 22px; padding-bottom:12px; border-bottom:1px solid var(--line); }}

.exec {{ display:grid; grid-template-columns:200px 1fr; gap:40px; align-items:center; }}
.gauge {{ text-align:center; }}
.grade {{ font-family:-apple-system,'Segoe UI',sans-serif; font-size:84px; font-weight:700;
  line-height:1; color:{gate_color}; }}
.score {{ font-family:-apple-system,'Segoe UI',sans-serif; color:var(--muted);
  font-size:13px; margin-top:6px; }}
.gate {{ display:inline-block; margin-top:14px; padding:6px 16px; border-radius:3px;
  background:{gate_color}; color:#fff; font-family:-apple-system,sans-serif;
  font-size:12px; letter-spacing:.12em; text-transform:uppercase; }}
.metrics {{ display:grid; grid-template-columns:repeat(4,1fr); gap:14px; }}
.metric {{ border:1px solid var(--line); border-radius:4px; padding:18px; text-align:center; }}
.metric-num {{ font-family:-apple-system,'Segoe UI',sans-serif; font-size:38px;
  font-weight:700; line-height:1; }}
.metric-label {{ font-family:-apple-system,sans-serif; font-size:11px; letter-spacing:.12em;
  text-transform:uppercase; color:var(--muted); margin-top:8px; }}

.owasp-group {{ margin-bottom:30px; }}
.owasp-head {{ font-family:-apple-system,'Segoe UI',sans-serif; font-size:14px;
  font-weight:600; color:var(--accent); margin:0 0 14px; padding:8px 12px;
  background:#eef1f6; border-left:3px solid var(--accent); border-radius:0 3px 3px 0; }}
.finding {{ border:1px solid var(--line); border-left-width:4px; border-radius:4px;
  padding:18px 22px; margin-bottom:14px; }}
.finding .f-top {{ display:flex; align-items:center; gap:12px; flex-wrap:wrap; }}
.badge {{ font-family:-apple-system,sans-serif; font-size:10px; font-weight:700;
  letter-spacing:.1em; color:#fff; padding:3px 9px; border-radius:3px; }}
.f-title {{ font-size:18px; font-weight:600; margin:0; }}
.f-endpoint {{ font-family:'SFMono-Regular',Consolas,monospace; font-size:12px;
  color:var(--muted); margin-left:auto; }}
.f-conf {{ font-family:-apple-system,sans-serif; font-size:10px; letter-spacing:.08em;
  color:var(--muted); border:1px solid var(--line); padding:2px 7px; border-radius:3px; }}
.f-body {{ margin-top:12px; font-size:15px; }}
.f-evidence {{ font-family:'SFMono-Regular',Consolas,monospace; font-size:12.5px;
  background:#f3f4f7; border:1px solid var(--line); border-radius:4px; padding:10px 12px;
  margin:12px 0; color:#2a2f3a; word-break:break-word; }}
.f-fix {{ font-size:14px; }}
.f-fix b {{ font-family:-apple-system,sans-serif; font-size:11px; letter-spacing:.1em;
  text-transform:uppercase; color:var(--muted); display:block; margin-bottom:4px; }}
.f-ref {{ margin-top:10px; font-family:-apple-system,sans-serif; font-size:12px; }}
.f-ref a {{ color:#3a6ea5; }}
.passed-list {{ font-family:-apple-system,sans-serif; font-size:13.5px; columns:2; }}
.passed-list div {{ padding:4px 0; color:var(--muted); break-inside:avoid; }}
.passed-list .ok {{ color:#2e7d4f; font-weight:700; margin-right:8px; }}
.empty {{ color:var(--muted); font-style:italic; }}
footer {{ text-align:center; color:var(--muted); font-family:-apple-system,sans-serif;
  font-size:12px; padding:24px; }}
.disclaimer {{ background:#fff8e6; border:1px solid #f0d98a; border-radius:4px;
  padding:14px 18px; font-family:-apple-system,sans-serif; font-size:12.5px;
  color:#6b5612; margin-top:20px; }}
</style></head>
<body>
<header class="report">
  <p class="kicker">Informe de Evaluación de Seguridad · OWASP API Top 10 (2023)</p>
  <h1>{_esc(spec_info.get('title','API'))} <span style="opacity:.5">v{_esc(spec_info.get('version','?'))}</span></h1>
  <div class="target">{_esc(meta.target)}</div>
  <div class="meta-row">
    <div><span class="meta-k">Fecha</span><span class="meta-v">{started}</span></div>
    <div><span class="meta-k">Perfil</span><span class="meta-v">{_esc(meta.profile)}</span></div>
    <div><span class="meta-k">Endpoints</span><span class="meta-v">{meta.endpoints_scanned}</span></div>
    <div><span class="meta-k">Peticiones</span><span class="meta-v">{meta.requests_sent}</span></div>
    <div><span class="meta-k">Duración</span><span class="meta-v">{meta.duration_seconds:.1f}s</span></div>
    <div><span class="meta-k">Motor</span><span class="meta-v">apiscan {meta.tool_version}</span></div>
  </div>
</header>

<div class="wrap">
  <section class="panel">
    <h2>Resumen ejecutivo</h2>
    <div class="exec">
      <div class="gauge">
        <div class="grade">{grade}</div>
        <div class="score">Riesgo {score}/100</div>
        <div class="gate">Gate: {gate}</div>
      </div>
      <div class="metrics">{cards}</div>
    </div>
    <div class="disclaimer">Este informe se genera mediante pruebas dinámicas automatizadas
    sobre un entorno de pre-producción autorizado. Los hallazgos marcados como
    <em>Tentative</em> requieren verificación manual antes de considerarse confirmados.</div>
  </section>

  <section class="panel">
    <h2>Hallazgos ({len(open_findings)})</h2>
    {findings_html}
  </section>

  <section class="panel">
    <h2>Controles verificados correctamente ({len(passed)})</h2>
    {passed_html}
  </section>
</div>
<footer>Generado por apiscan {meta.tool_version} · Uso exclusivo sobre sistemas propios o autorizados</footer>
</body></html>"""

    with open(path, "w", encoding="utf-8") as fh:
        fh.write(doc)


def _render_findings(by_owasp) -> str:
    if not by_owasp:
        return '<p class="empty">No se identificaron hallazgos abiertos. Revisa el alcance del escaneo.</p>'
    blocks = []
    # Ordenar grupos por la severidad máxima dentro de cada uno
    ordered = sorted(by_owasp.items(),
                     key=lambda kv: min(f.severity.rank for f in kv[1]))
    for owasp, items in ordered:
        head = f"{owasp.code} — {owasp.title}" if owasp != OwaspApi.NONE else owasp.title
        rows = "".join(_render_finding(f) for f in items)
        blocks.append(f'<div class="owasp-group"><p class="owasp-head">{_esc(head)}</p>{rows}</div>')
    return "".join(blocks)


def _render_finding(f) -> str:
    color = _SEV_COLOR[f.severity.label]
    refs = ""
    if f.references:
        links = " · ".join(f'<a href="{_esc(r)}" target="_blank">referencia</a>'
                           for r in f.references)
        refs = f'<div class="f-ref">{links}</div>'
    return f"""
    <div class="finding" style="border-left-color:{color}">
      <div class="f-top">
        <span class="badge" style="background:{color}">{f.severity.label}</span>
        <h3 class="f-title">{_esc(f.title)}</h3>
        <span class="f-conf">{_esc(f.confidence)}</span>
        <span class="f-endpoint">{_esc(f.endpoint)}</span>
      </div>
      <div class="f-body">{_esc(f.description)}</div>
      <div class="f-evidence">{_esc(f.evidence)}</div>
      <div class="f-fix"><b>Remediación</b>{_esc(f.remediation)}</div>
      {refs}
    </div>"""


def _render_passed(passed) -> str:
    if not passed:
        return '<p class="empty">Sin controles marcados como correctos en este perfil.</p>'
    items = "".join(
        f'<div><span class="ok">✓</span>{_esc(f.title)} — <span class="mono">{_esc(f.endpoint)}</span></div>'
        for f in passed)
    return f'<div class="passed-list">{items}</div>'
