import { STATUS, fmtHours } from '../policy.js';

const ICON = {
  CRITICAL_FIX_NOW: '✖',
  UPGRADE_RECOMMENDED: '▲',
  NO_FIX_AVAILABLE: '⚠',
  HOLD_COOLDOWN: '⏳',
  UNVERIFIED: '?',
  OK: '✔',
};
const TITLE = {
  CRITICAL_FIX_NOW: 'Crítico: corregir ya',
  UPGRADE_RECOMMENDED: 'Actualización recomendada',
  NO_FIX_AVAILABLE: 'Vulnerable sin parche',
  HOLD_COOLDOWN: 'En cooldown (versión reciente)',
  UNVERIFIED: 'No verificado',
  OK: 'OK',
};
const COLOR = {
  CRITICAL_FIX_NOW: 'red',
  UPGRADE_RECOMMENDED: 'yellow',
  NO_FIX_AVAILABLE: 'magenta',
  HOLD_COOLDOWN: 'cyan',
  UNVERIFIED: 'gray',
  OK: 'green',
};
const SEV_COLOR = {
  MALICIOUS: 'red',
  CRITICAL: 'red',
  HIGH: 'red',
  MEDIUM: 'yellow',
  LOW: 'gray',
  UNKNOWN: 'gray',
  NONE: 'gray',
};

// Strips control characters (ANSI escapes included) from text that comes from
// lockfiles or advisories, so it cannot alter the terminal.
export const clean = (value) => String(value ?? '').replace(/[\u0000-\u001f\u007f-\u009f]/g, '?');

function makePaint(enabled) {
  const codes = {
    bold: [1, 22],
    gray: [90, 39],
    red: [31, 39],
    yellow: [33, 39],
    green: [32, 39],
    cyan: [36, 39],
    magenta: [35, 39],
  };
  const wrap = (name) => (s) => (enabled ? `\x1b[${codes[name][0]}m${s}\x1b[${codes[name][1]}m` : s);
  return Object.fromEntries(Object.keys(codes).map((k) => [k, wrap(k)]));
}

function renderFinding(f, c) {
  const type = f.direct ? 'directa' : 'transitiva';
  const sev = f.severity === 'NONE' ? '' : c[SEV_COLOR[f.severity]](`[${f.severity}]`);
  const ids = f.vulns.map((v) => clean(v.cves[0] ?? v.ghsas[0] ?? v.id));
  const idText = ids.slice(0, 3).join(' · ') + (ids.length > 3 ? ` +${ids.length - 3}` : '');
  return [
    `  ${c[COLOR[f.status]](ICON[f.status])} ${c.bold(clean(f.name))}@${clean(f.version)}  ${c.gray(type + (f.dev ? ', dev' : ''))}  ${sev}  ${c.gray(idText)}`,
    c.gray(`      ${clean(f.purl)}`),
    `      → ${clean(f.action)}`,
  ];
}

export function renderTerminal(report, { color = false, limit = 15 } = {}) {
  const c = makePaint(color);
  const lines = [];
  const { totals } = report;

  lines.push(c.bold('depaudit') + c.gray(`  ${report.generatedAt}  ·  cooldown ${report.cooldownHours} h`));
  lines.push(c.gray(`Lockfiles: ${report.lockfiles.map(clean).join(', ')}`));
  lines.push(c.gray(`Paquetes: ${totals.packages} (directos ${totals.direct}, transitivos ${totals.transitive})`));

  lines.push('', c.bold('Resumen'));
  for (const status of Object.values(STATUS)) {
    const n = String(totals.byStatus[status]).padStart(5);
    lines.push(`  ${c[COLOR[status]](ICON[status])} ${status.padEnd(20)} ${n}`);
  }

  for (const status of Object.values(STATUS)) {
    if (status === STATUS.OK) continue;
    const items = report.findings.filter((f) => f.status === status);
    if (!items.length) continue;
    const head = `── ${ICON[status]} ${TITLE[status]} (${items.length}) `;
    lines.push('', c[COLOR[status]](head + '─'.repeat(Math.max(4, 64 - head.length))));
    for (const f of items.slice(0, limit)) lines.push(...renderFinding(f, c));
    if (items.length > limit) {
      lines.push(c.gray(`   … y ${items.length - limit} más (usa --format json o --html para verlos todos)`));
    }
  }

  if (totals.byStatus.OK) {
    lines.push('', c.green(`✔ ${totals.byStatus.OK} ${totals.byStatus.OK === 1 ? "paquete" : "paquetes"} sin acción requerida.`));
  }

  if (report.warnings.length) {
    lines.push('', c.yellow('Avisos:'));
    for (const w of report.warnings.slice(0, 10)) lines.push(c.yellow(`  • ${clean(w)}`));
    if (report.warnings.length > 10) lines.push(c.yellow(`  … y ${report.warnings.length - 10} avisos más`));
  }

  lines.push('', c.gray(`Ventana de cooldown: ${fmtHours(report.cooldownHours)}. Detalle: --format json | --format html`));
  return lines.join('\n');
}
