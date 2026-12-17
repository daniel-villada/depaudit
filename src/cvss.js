// CVSS v3.1 base score, specification section 7.1.
const AV = { N: 0.85, A: 0.62, L: 0.55, P: 0.2 };
const AC = { L: 0.77, H: 0.44 };
const UI = { N: 0.85, R: 0.62 };
const CIA = { H: 0.56, L: 0.22, N: 0 };

const roundUp = (x) => Math.ceil(Math.round(x * 100000) / 10000) / 10;

export function cvss3BaseScore(vector) {
  if (typeof vector !== 'string' || !vector.startsWith('CVSS:3.')) return null;
  const m = Object.fromEntries(vector.split('/').slice(1).map((p) => p.split(':')));
  const scope = m.S;
  if (scope !== 'U' && scope !== 'C') return null;

  const pr = scope === 'C'
    ? { N: 0.85, L: 0.68, H: 0.5 }[m.PR]
    : { N: 0.85, L: 0.62, H: 0.27 }[m.PR];
  const values = [AV[m.AV], AC[m.AC], pr, UI[m.UI], CIA[m.C], CIA[m.I], CIA[m.A]];
  if (values.some((v) => v === undefined)) return null;
  const [av, ac, prv, ui, c, i, a] = values;

  const iss = 1 - (1 - c) * (1 - i) * (1 - a);
  const impact = scope === 'U'
    ? 6.42 * iss
    : 7.52 * (iss - 0.029) - 3.25 * (iss - 0.02) ** 15;
  const exploitability = 8.22 * av * ac * prv * ui;
  if (impact <= 0) return 0;

  const base = scope === 'U' ? impact + exploitability : 1.08 * (impact + exploitability);
  return roundUp(Math.min(base, 10));
}

export function scoreToSeverity(score) {
  if (score >= 9) return 'CRITICAL';
  if (score >= 7) return 'HIGH';
  if (score >= 4) return 'MEDIUM';
  if (score > 0) return 'LOW';
  return 'NONE';
}
