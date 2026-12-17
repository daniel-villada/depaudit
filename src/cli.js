import path from 'node:path';
import os from 'node:os';
import fs from 'node:fs/promises';
import { runAudit } from './engine.js';
import { STATUS } from './policy.js';
import { renderTerminal } from './report/terminal.js';
import { renderHtml } from './report/html.js';

const FORMATS = ['terminal', 'json', 'html'];
const FAIL_ON = ['critical', 'high', 'cooldown', 'none'];

export const HELP = `depaudit: auditoría de dependencias npm y Composer con OSV y cooldown

Uso:
  depaudit [--path <ruta>] [opciones]

Opciones:
  --path <ruta>              Carpeta con package-lock.json / composer.lock, o ruta a un lockfile (por defecto ".")
  --cooldown-hours <n>       Ventana de cooldown en horas (por defecto 48)
  --format <f>               terminal | json | html   (por defecto terminal)
  --html <archivo.html>      Exporta también un reporte HTML autocontenido
                             (con --format html es la ruta de salida; por defecto depaudit-report.html)
  --fail-on <nivel>          critical | high | cooldown | none   (por defecto none)
                               critical  sale con 1 si hay CRITICAL_FIX_NOW
                               high      sale con 1 si hay severidad CRITICAL, HIGH o MALICIOUS
                               cooldown  sale con 1 si hay cualquier hallazgo distinto de OK
  --limit <n>                Máximo de filas por sección en terminal (por defecto 15)
  --cache-dir <ruta>         Caché en disco (por defecto ~/.cache/depaudit)
  --no-color                 Desactiva colores ANSI
  -v, --version              Muestra la versión
  -h, --help                 Muestra esta ayuda

Códigos de salida:
  0  análisis correcto y sin incumplir --fail-on
  1  se incumple --fail-on
  2  error de uso, de lectura de lockfiles o de ejecución
`;

export function parseArgs(argv) {
  const opts = {
    path: '.',
    cooldownHours: 48,
    format: 'terminal',
    html: null,
    failOn: 'none',
    cacheDir: path.join(os.homedir(), '.cache', 'depaudit'),
    limit: 15,
    color: undefined,
    help: false,
    version: false,
  };

  for (let i = 0; i < argv.length; i++) {
    let flag = argv[i];
    let inline;
    if (flag.startsWith('--') && flag.includes('=')) {
      const idx = flag.indexOf('=');
      inline = flag.slice(idx + 1);
      flag = flag.slice(0, idx);
    }
    const value = () => {
      if (inline !== undefined) return inline;
      const next = argv[i + 1];
      if (next === undefined || next.startsWith('--')) throw new Error(`Falta valor para ${flag}`);
      i++;
      return next;
    };

    switch (flag) {
      case '-h':
      case '--help': opts.help = true; break;
      case '-v':
      case '--version': opts.version = true; break;
      case '--path': opts.path = value(); break;
      case '--cooldown-hours': opts.cooldownHours = Number(value()); break;
      case '--format': opts.format = value(); break;
      case '--html': opts.html = value(); break;
      case '--fail-on': opts.failOn = value(); break;
      case '--cache-dir': opts.cacheDir = value(); break;
      case '--limit': opts.limit = Number(value()); break;
      case '--no-color': opts.color = false; break;
      default: throw new Error(`Opción desconocida: ${flag}`);
    }
  }

  if (!FORMATS.includes(opts.format)) throw new Error(`--format debe ser ${FORMATS.join(' | ')}`);
  if (!FAIL_ON.includes(opts.failOn)) throw new Error(`--fail-on debe ser ${FAIL_ON.join(' | ')}`);
  if (!Number.isFinite(opts.cooldownHours) || opts.cooldownHours < 0) {
    throw new Error('--cooldown-hours debe ser un número mayor o igual que 0');
  }
  if (!Number.isInteger(opts.limit) || opts.limit < 1) throw new Error('--limit debe ser un entero mayor o igual que 1');
  return opts;
}

export function exitCodeFor(report, failOn) {
  if (failOn === 'none') return 0;
  const f = report.findings;
  const failed = {
    critical: f.some((x) => x.status === STATUS.CRITICAL_FIX_NOW),
    high: f.some((x) => ['MALICIOUS', 'CRITICAL', 'HIGH'].includes(x.severity)),
    cooldown: f.some((x) => x.status !== STATUS.OK && x.status !== STATUS.UNVERIFIED),
  }[failOn];
  return failed ? 1 : 0;
}

export async function main(argv) {
  let opts;
  try {
    opts = parseArgs(argv);
  } catch (err) {
    console.error(`Error: ${err.message}\nUsa --help para ver las opciones.`);
    return 2;
  }
  if (opts.help) {
    console.log(HELP);
    return 0;
  }
  if (opts.version) {
    const pkg = JSON.parse(await fs.readFile(new URL('../package.json', import.meta.url), 'utf8'));
    console.log(pkg.version);
    return 0;
  }

  let report;
  try {
    report = await runAudit({
      target: opts.path,
      cooldownHours: opts.cooldownHours,
      cacheDir: opts.cacheDir,
    });
  } catch (err) {
    console.error(`Error: ${err.message}`);
    return 2;
  }

  const useColor = opts.color ?? Boolean(process.stdout.isTTY && !process.env.NO_COLOR);

  if (opts.format === 'json') {
    console.log(JSON.stringify(report, null, 2));
  } else if (opts.format === 'terminal') {
    console.log(renderTerminal(report, { color: useColor, limit: opts.limit }));
  }

  const htmlPath = opts.format === 'html' ? (opts.html ?? 'depaudit-report.html') : opts.html;
  if (htmlPath) {
    const file = path.resolve(htmlPath);
    await fs.writeFile(file, renderHtml(report), 'utf8');
    const msg = `Reporte HTML escrito en ${file}`;
    if (opts.format === 'html') console.log(msg);
    else console.error(msg);
  }

  return exitCodeFor(report, opts.failOn);
}
