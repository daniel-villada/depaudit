import { STATUS, SEVERITY_ORDER, fmtHours } from '../policy.js';
import { unique } from '../util.js';

const esc = (s) =>
  String(s ?? '').replace(/[&<>"']/g, (ch) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' })[ch]);

const SEV_SET = new Set(SEVERITY_ORDER);
const safeSeverity = (s) => (SEV_SET.has(s) ? s : 'UNKNOWN');
const TITLE = {
  CRITICAL_FIX_NOW: 'Corregir ya',
  UPGRADE_RECOMMENDED: 'Actualizar',
  NO_FIX_AVAILABLE: 'Sin parche',
  HOLD_COOLDOWN: 'En cooldown',
  UNVERIFIED: 'No verificado',
  OK: 'OK',
};
const STATUS_SET = new Set(Object.values(STATUS));
const safeStatus = (s) => (STATUS_SET.has(s) ? s : STATUS.UNVERIFIED);

const vulnSeverity = (v) => safeSeverity(v.malicious ? 'MALICIOUS' : v.severity);
const sevRank = (v) => SEVERITY_ORDER.indexOf(vulnSeverity(v));

function cooldownText(f) {
  if (!f.publishedAt) return 'Sin fecha de publicación';
  if (f.cooldown.inCooldown) return `En cooldown · quedan ${fmtHours(f.cooldown.remainingHours)}`;
  return `Publicada hace ${fmtHours(f.cooldown.ageHours)}`;
}

function renderVulns(f) {
  const total = f.vulns.length;
  if (!total) return '<span class="muted">—</span>';

  const counts = {};
  for (const v of f.vulns) {
    const s = vulnSeverity(v);
    counts[s] = (counts[s] ?? 0) + 1;
  }
  const chips = SEVERITY_ORDER.filter((s) => counts[s])
    .map((s) => `<span class="chip sev-${s}">${counts[s]} ${s.toLowerCase()}</span>`)
    .join('');

  const items = [...f.vulns]
    .sort((a, b) => sevRank(a) - sevRank(b))
    .map((v) => {
      const label = v.cves[0] ?? v.ghsas[0] ?? v.id;
      const summary = v.summary.length > 160 ? `${v.summary.slice(0, 157)}…` : v.summary;
      const sev = vulnSeverity(v);
      return `<li><a href="${esc(v.url)}" target="_blank" rel="noopener noreferrer">${esc(label)}</a> <span class="sev sev-${sev}">${sev}</span> <span class="muted">${esc(summary)}</span></li>`;
    })
    .join('');

  return `<div class="chips">${chips}</div>
<details class="cves"><summary>Ver ${total} ${total === 1 ? 'vulnerabilidad' : 'vulnerabilidades'}</summary><ul>${items}</ul></details>`;
}

function renderRow(f) {
  const status = safeStatus(f.status);
  const sev = safeSeverity(f.severity);
  const group = status === STATUS.OK ? 'ok' : 'issues';
  const type = f.direct ? 'directa' : 'transitiva';
  const fix = f.fix
    ? `<div class="fix">Fix mínimo: <code>${esc(f.fix.version)}</code>${f.fix.complete ? '' : ' (parcial)'}</div>`
    : '';
  const search = [f.name, f.version, f.purl, ...f.vulns.flatMap((v) => [v.id, ...v.cves, ...v.ghsas])]
    .join(' ')
    .toLowerCase();

  return `<tr data-group="${group}" data-status="${status}" data-sev="${sev}" data-eco="${esc(f.ecosystem)}" data-type="${type}" data-search="${esc(search)}">
  <td><strong>${esc(f.name)}</strong><br><code>${esc(f.purl)}</code></td>
  <td>${esc(f.ecosystem)}</td>
  <td>${esc(f.version)}</td>
  <td>${type}${f.dev ? ' <span class="muted">(dev)</span>' : ''}</td>
  <td>${renderVulns(f)}</td>
  <td><span class="sev sev-${sev}">${sev}</span></td>
  <td class="muted">${esc(cooldownText(f))}</td>
  <td><span class="badge st-${status}">${esc(TITLE[status])}</span></td>
  <td>${esc(f.action)}${fix}</td>
</tr>`;
}

const CSS = `
:root{--bg:#0f1115;--panel:#181b22;--line:#2a2f3a;--text:#e6e8ee;--muted:#8b93a7;--red:#f15b5b;--yellow:#f0b429;--magenta:#d670d6;--cyan:#4fc3d9;--green:#3ddc97;--gray:#7b8494}
@media (prefers-color-scheme: light){:root{--bg:#f6f7f9;--panel:#fff;--line:#e2e5ec;--text:#1d2330;--muted:#5d6678;--red:#c62828;--yellow:#b7791f;--magenta:#9c27b0;--cyan:#00758f;--green:#1b7f4b;--gray:#6b7280}}
*{box-sizing:border-box}
body{margin:0;font:14px/1.45 system-ui,-apple-system,"Segoe UI",Roboto,sans-serif;background:var(--bg);color:var(--text)}
header,main,footer{max-width:1320px;margin:0 auto;padding:20px}
h1{font-size:20px;margin:0 0 4px}
.meta,.muted,footer{color:var(--muted);font-size:12px}
.cards{display:grid;grid-template-columns:repeat(auto-fit,minmax(150px,1fr));gap:12px;margin:18px 0}
.card{background:var(--panel);border:1px solid var(--line);border-left:4px solid var(--c,var(--gray));border-radius:10px;padding:12px 14px}
.card .n{display:block;font-size:24px;font-weight:700}
.card .l{color:var(--muted);font-size:12px}
.s-CRITICAL_FIX_NOW{--c:var(--red)} .s-UPGRADE_RECOMMENDED{--c:var(--yellow)} .s-NO_FIX_AVAILABLE{--c:var(--magenta)}
.s-HOLD_COOLDOWN{--c:var(--cyan)} .s-UNVERIFIED{--c:var(--gray)} .s-OK{--c:var(--green)}
.tabs{display:flex;gap:4px;border-bottom:1px solid var(--line);margin-top:8px}
.tab{background:none;border:1px solid transparent;border-bottom:none;color:var(--muted);padding:9px 16px;border-radius:10px 10px 0 0;cursor:pointer;font:inherit;font-weight:600}
.tab.active{background:var(--panel);border-color:var(--line);color:var(--text);position:relative;top:1px}
.tab .c{font-weight:400;margin-left:6px;opacity:.8}
.filters{display:flex;flex-wrap:wrap;gap:8px;margin:14px 0;align-items:center}
select,input{background:var(--panel);color:var(--text);border:1px solid var(--line);border-radius:8px;padding:7px 10px;font:inherit}
input{min-width:240px}
.table-wrap{overflow:auto;border:1px solid var(--line);border-radius:10px;background:var(--panel)}
table{border-collapse:collapse;width:100%;min-width:1100px}
th,td{padding:9px 10px;border-bottom:1px solid var(--line);text-align:left;vertical-align:top}
th{position:sticky;top:0;background:var(--panel);font-size:11px;color:var(--muted);text-transform:uppercase;letter-spacing:.05em}
tr[hidden]{display:none}
code{font:12px ui-monospace,SFMono-Regular,Menlo,monospace;color:var(--muted);word-break:break-all}
.badge{display:inline-block;padding:2px 8px;border-radius:999px;font-size:11px;font-weight:600;border:1px solid currentColor;white-space:nowrap}
.st-CRITICAL_FIX_NOW{color:var(--red)} .st-UPGRADE_RECOMMENDED{color:var(--yellow)} .st-NO_FIX_AVAILABLE{color:var(--magenta)}
.st-HOLD_COOLDOWN{color:var(--cyan)} .st-UNVERIFIED{color:var(--gray)} .st-OK{color:var(--green)}
.sev{font-size:11px;font-weight:600}
.sev-MALICIOUS,.sev-CRITICAL,.sev-HIGH{color:var(--red)} .sev-MEDIUM{color:var(--yellow)} .sev-LOW,.sev-UNKNOWN,.sev-NONE{color:var(--gray)}
.chips{display:flex;flex-wrap:wrap;gap:4px;margin-bottom:6px}
.chip{font-size:11px;font-weight:600;padding:2px 7px;border-radius:6px;border:1px solid currentColor;white-space:nowrap}
.chip.sev-MALICIOUS,.chip.sev-CRITICAL,.chip.sev-HIGH{color:var(--red)} .chip.sev-MEDIUM{color:var(--yellow)} .chip.sev-LOW,.chip.sev-UNKNOWN,.chip.sev-NONE{color:var(--gray)}
details.cves summary{cursor:pointer;color:var(--cyan);font-size:12px;font-weight:600;user-select:none}
details.cves ul{margin:8px 0 0;padding-left:18px;max-height:360px;overflow:auto;border-left:2px solid var(--line);padding-top:4px}
details.cves li{margin:4px 0;font-size:12.5px}
a{color:var(--cyan)}
.fix{margin-top:4px;color:var(--muted);font-size:12px}
.warn{margin-top:16px;color:var(--yellow);font-size:13px}
.warn li{margin:2px 0}
`;

const JS = `
(function(){
  var ids=['fStatus','fSev','fEco','fType','fText'];
  var ctl=ids.map(function(i){return document.getElementById(i)});
  var rows=Array.prototype.slice.call(document.querySelectorAll('tbody tr'));
  var count=document.getElementById('count');
  var tabs=Array.prototype.slice.call(document.querySelectorAll('.tab'));
  var tab='issues';
  function apply(){
    var st=ctl[0].value, sv=ctl[1].value, eco=ctl[2].value, ty=ctl[3].value, q=ctl[4].value.trim().toLowerCase(), shown=0;
    var total=0;
    rows.forEach(function(r){
      if(r.dataset.group!==tab){ r.hidden=true; return; }
      total++;
      var ok=(!st||r.dataset.status===st)&&(!sv||r.dataset.sev===sv)&&(!eco||r.dataset.eco===eco)&&(!ty||r.dataset.type===ty)&&(!q||r.dataset.search.indexOf(q)!==-1);
      r.hidden=!ok; if(ok) shown++;
    });
    count.textContent=shown+' de '+total+' paquetes en esta pestaña';
  }
  tabs.forEach(function(b){
    b.addEventListener('click',function(){
      tab=b.dataset.tab;
      tabs.forEach(function(x){x.classList.toggle('active',x===b)});
      apply();
    });
  });
  ctl.forEach(function(el){el.addEventListener('input',apply)});
  apply();
})();
`;

export function renderHtml(report) {
  const { totals } = report;
  const cards = [
    `<div class="card"><span class="n">${totals.packages}</span><span class="l">Paquetes totales</span></div>`,
    ...Object.values(STATUS).map(
      (s) => `<div class="card s-${s}"><span class="n">${totals.byStatus[s]}</span><span class="l">${esc(TITLE[s])}</span></div>`,
    ),
  ].join('');

  const okCount = totals.byStatus[STATUS.OK];
  const issueCount = totals.packages - okCount;

  const ecosystems = unique(report.findings.map((f) => f.ecosystem)).sort();
  const sevOptions = SEVERITY_ORDER.map((s) => `<option value="${s}">${s}</option>`).join('');
  const statusOptions = Object.values(STATUS)
    .filter((s) => s !== STATUS.OK)
    .map((s) => `<option value="${s}">${esc(TITLE[s])}</option>`)
    .join('');
  const ecoOptions = ecosystems.map((e) => `<option value="${esc(e)}">${esc(e)}</option>`).join('');
  const rows = report.findings.map(renderRow).join('\n');
  const warnings = report.warnings.length
    ? `<ul class="warn">${report.warnings.map((w) => `<li>${esc(w)}</li>`).join('')}</ul>`
    : '';

  return `<!DOCTYPE html>
<html lang="es">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline'; script-src 'unsafe-inline'; img-src data:">
<title>depaudit · reporte de dependencias</title>
<style>${CSS}</style>
</head>
<body>
<header>
  <h1>Reporte de dependencias</h1>
  <div class="meta">Generado ${esc(report.generatedAt)} · Cooldown ${esc(report.cooldownHours)} h · Lockfiles: ${esc(report.lockfiles.join(', '))} · Directos ${totals.direct} · Transitivos ${totals.transitive}</div>
  <div class="meta">Ruta analizada: ${esc(report.target)}</div>
  <section class="cards">${cards}</section>
  <nav class="tabs" role="tablist">
    <button class="tab active" data-tab="issues" role="tab">Requieren atención<span class="c">(${issueCount})</span></button>
    <button class="tab" data-tab="ok" role="tab">OK<span class="c">(${okCount})</span></button>
  </nav>
</header>
<main>
  <div class="filters">
    <select id="fStatus"><option value="">Todos los estados</option>${statusOptions}</select>
    <select id="fSev"><option value="">Toda severidad</option>${sevOptions}</select>
    <select id="fEco"><option value="">Todo ecosistema</option>${ecoOptions}</select>
    <select id="fType"><option value="">Directas y transitivas</option><option value="directa">Solo directas</option><option value="transitiva">Solo transitivas</option></select>
    <input id="fText" type="search" placeholder="Buscar paquete, CVE, GHSA, PURL…">
    <span id="count" class="muted"></span>
  </div>
  <div class="table-wrap">
    <table>
      <thead>
        <tr><th>Paquete</th><th>Ecosistema</th><th>Versión</th><th>Tipo</th><th>Vulnerabilidades</th><th>Severidad máx.</th><th>Cooldown</th><th>Estado</th><th>Acción recomendada</th></tr>
      </thead>
      <tbody>
${rows}
      </tbody>
    </table>
  </div>
  ${warnings}
</main>
<footer>Generado por depaudit. Datos: OSV (osv.dev) y registros npm / Packagist.</footer>
<script>${JS}</script>
</body>
</html>
`;
}
