import { test } from 'node:test';
import assert from 'node:assert/strict';
import { renderTerminal } from '../src/report/terminal.js';
import { renderHtml } from '../src/report/html.js';

const report = (name) => ({
  generatedAt: '2026-12-16T00:00:00.000Z',
  target: '/tmp/app',
  cooldownHours: 48,
  lockfiles: ['package-lock.json'],
  totals: {
    packages: 1,
    direct: 1,
    transitive: 0,
    byStatus: { CRITICAL_FIX_NOW: 0, UPGRADE_RECOMMENDED: 0, NO_FIX_AVAILABLE: 0, HOLD_COOLDOWN: 0, UNVERIFIED: 0, OK: 1 },
  },
  findings: [
    {
      ecosystem: 'npm',
      name,
      version: '1.0.0',
      purl: `pkg:npm/${encodeURIComponent(name)}@1.0.0`,
      direct: true,
      dev: false,
      status: 'OK',
      severity: 'NONE',
      action: 'Sin acción requerida.',
      vulns: [],
      fix: null,
      cooldown: { inCooldown: false, ageHours: 500, remainingHours: 0 },
      publishedAt: null,
      warnings: [],
    },
  ],
  warnings: ['aviso\u001b[2J'],
});

test('la terminal elimina secuencias de control de nombres y avisos', () => {
  const out = renderTerminal(report('evil\u001b[31m\u001b[2Jpkg'), { color: false });
  assert.equal(out.includes('\u001b'), false);
});

test('el HTML escapa nombres de paquete y no deja etiquetas activas', () => {
  const html = renderHtml(report('<img src=x onerror=alert(1)>'));
  assert.equal(html.includes('<img src=x'), false);
  assert.ok(html.includes('&lt;img src=x'));
});
