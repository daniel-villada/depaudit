import { compareVersions } from './semver.js';

export const STATUS = Object.freeze({
  CRITICAL_FIX_NOW: 'CRITICAL_FIX_NOW',
  UPGRADE_RECOMMENDED: 'UPGRADE_RECOMMENDED',
  NO_FIX_AVAILABLE: 'NO_FIX_AVAILABLE',
  HOLD_COOLDOWN: 'HOLD_COOLDOWN',
  UNVERIFIED: 'UNVERIFIED',
  OK: 'OK',
});

// Ordered from worst to best.
export const SEVERITY_ORDER = ['MALICIOUS', 'CRITICAL', 'HIGH', 'MEDIUM', 'LOW', 'UNKNOWN', 'NONE'];

export function worstSeverity(vulns) {
  let best = 'NONE';
  for (const v of vulns) {
    const s = v.malicious ? 'MALICIOUS' : v.severity;
    if (SEVERITY_ORDER.indexOf(s) < SEVERITY_ORDER.indexOf(best)) best = s;
  }
  return best;
}

export function fmtHours(h) {
  if (h === null || h === undefined) return 'n/d';
  if (h < 1) return `${Math.max(1, Math.round(h * 60))} min`;
  return `${h.toFixed(1)} h`;
}

const hoursSince = (date, now) => (date ? (now - date.getTime()) / 3600e3 : null);

function smallestFixAbove(current, fixed) {
  return fixed.filter((f) => compareVersions(f, current) > 0).sort(compareVersions)[0] ?? null;
}

// The highest of the individual minimal fixes covers every relevant advisory.
export function bestFix(current, vulns) {
  const candidates = [];
  let complete = true;
  for (const v of vulns) {
    const c = smallestFixAbove(current, v.fixedVersions);
    if (c) candidates.push(c);
    else complete = false;
  }
  if (!candidates.length) return null;
  const version = candidates.sort(compareVersions).at(-1);
  return { version, complete };
}

export function evaluate(pkg, { cooldownHours, now }) {
  const relevant = pkg.vulns.filter((v) => v.malicious || ['CRITICAL', 'HIGH', 'MEDIUM'].includes(v.severity));
  const critical = relevant.filter((v) => v.malicious || v.severity === 'CRITICAL');
  const highOrMedium = relevant.filter((v) => !v.malicious && v.severity !== 'CRITICAL');
  const fix = bestFix(pkg.version, relevant);
  const fixPublished = fix ? pkg.publishTimes?.get(pkg.adapter.versionKey(fix.version)) ?? null : null;

  const age = hoursSince(pkg.publishedAt, now);
  const remaining = age === null ? null : Math.max(0, cooldownHours - age);
  const inCooldown = remaining !== null && remaining > 0;

  const fixAge = hoursSince(fixPublished, now);
  const fixRemaining = fixAge === null ? null : Math.max(0, cooldownHours - fixAge);

  let status;
  if (critical.length) status = STATUS.CRITICAL_FIX_NOW;
  else if (highOrMedium.length) status = fix ? STATUS.UPGRADE_RECOMMENDED : STATUS.NO_FIX_AVAILABLE;
  else if (inCooldown) status = STATUS.HOLD_COOLDOWN;
  else if (pkg.queryFailed) status = STATUS.UNVERIFIED;
  else status = STATUS.OK;

  const partial = fix && !fix.complete ? ' (parche parcial)' : '';
  let action;
  switch (status) {
    case STATUS.CRITICAL_FIX_NOW: {
      const malicious = critical.some((v) => v.malicious);
      const head = malicious
        ? 'Paquete marcado como malicioso: eliminar o reemplazar ya.'
        : 'Corregir ya (ignora cooldown).';
      action = fix
        ? `${head} Actualizar a ${fix.version}${partial}.`
        : `${head} Sin parche publicado: aislar o reemplazar.`;
      break;
    }
    case STATUS.UPGRADE_RECOMMENDED:
      action = `Actualizar a ${fix.version}${partial} (mínima versión parcheada).`;
      if (fixRemaining > 0) action += ` Ojo: esa versión aún está en cooldown (quedan ${fmtHours(fixRemaining)}).`;
      break;
    case STATUS.NO_FIX_AVAILABLE:
      action = 'Sin parche publicado: evaluar mitigación, aislar o reemplazar.';
      break;
    case STATUS.HOLD_COOLDOWN:
      action = `Esperar ${fmtHours(remaining)} (publicada hace ${fmtHours(age)}) o mantener la versión anterior.`;
      break;
    case STATUS.UNVERIFIED:
      action = 'No se pudo consultar OSV: vuelve a ejecutar el análisis más tarde.';
      break;
    default:
      action = 'Sin acción requerida.';
  }

  return {
    ecosystem: pkg.ecosystem,
    name: pkg.name,
    version: pkg.version,
    purl: pkg.purl,
    direct: pkg.direct,
    dev: pkg.dev,
    sources: pkg.sources,
    status,
    severity: worstSeverity(pkg.vulns),
    action,
    publishedAt: pkg.publishedAt ? pkg.publishedAt.toISOString() : null,
    cooldown: { hours: cooldownHours, ageHours: age, remainingHours: remaining, inCooldown },
    fix: fix
      ? {
          version: fix.version,
          complete: fix.complete,
          publishedAt: fixPublished ? fixPublished.toISOString() : null,
          inCooldown: fixRemaining !== null && fixRemaining > 0,
        }
      : null,
    vulns: pkg.vulns,
    warnings: pkg.warnings ?? [],
  };
}
