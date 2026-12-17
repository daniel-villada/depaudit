import { test } from 'node:test';
import assert from 'node:assert/strict';
import { cvss3BaseScore, scoreToSeverity } from '../src/cvss.js';
import { compareVersions } from '../src/semver.js';
import { evaluate, STATUS } from '../src/policy.js';
import * as npm from '../src/adapters/npm.js';
import * as composer from '../src/adapters/composer.js';

const NOW = Date.parse('2026-12-16T12:00:00Z');
const hoursAgo = (h) => new Date(NOW - h * 3600e3);

const base = (over = {}) => ({
  ecosystem: 'npm',
  name: 'demo',
  version: '1.0.0',
  purl: 'pkg:npm/demo@1.0.0',
  direct: true,
  dev: false,
  sources: ['package-lock.json'],
  adapter: npm,
  vulns: [],
  publishedAt: hoursAgo(100),
  publishTimes: new Map(),
  queryFailed: false,
  ...over,
});

const vuln = (over = {}) => ({
  id: 'GHSA-test',
  cves: ['CVE-2026-0001'],
  ghsas: ['GHSA-test'],
  summary: '',
  severity: 'HIGH',
  malicious: false,
  fixedVersions: ['1.0.3'],
  url: '',
  ...over,
});

test('CVSS 3.1 base score y mapeo a severidad', () => {
  assert.equal(cvss3BaseScore('CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H'), 9.8);
  assert.equal(scoreToSeverity(9.8), 'CRITICAL');
  assert.equal(scoreToSeverity(7.5), 'HIGH');
  assert.equal(cvss3BaseScore('CVSS:4.0/AV:N'), null);
});

test('comparación de versiones', () => {
  assert.equal(compareVersions('1.10.0', '1.9.9'), 1);
  assert.equal(compareVersions('2.0.0-rc.1', '2.0.0'), -1);
  assert.equal(compareVersions('1.2.3.4', '1.2.3'), 1);
});

test('PURL de npm (scoped) y Composer', () => {
  assert.equal(npm.purl('@angular/core', '16.0.0'), 'pkg:npm/%40angular/core@16.0.0');
  assert.equal(composer.purl('Monolog/Monolog', 'v3.5.0'), 'pkg:composer/monolog/monolog@3.5.0');
});

test('HOLD_COOLDOWN para versión de menos de 48 h sin vulnerabilidades', () => {
  const f = evaluate(base({ publishedAt: hoursAgo(10) }), { cooldownHours: 48, now: NOW });
  assert.equal(f.status, STATUS.HOLD_COOLDOWN);
  assert.equal(Math.round(f.cooldown.remainingHours), 38);
});

test('CRITICAL_FIX_NOW ignora el cooldown', () => {
  const f = evaluate(
    base({ publishedAt: hoursAgo(1), vulns: [vuln({ severity: 'CRITICAL' })] }),
    { cooldownHours: 48, now: NOW },
  );
  assert.equal(f.status, STATUS.CRITICAL_FIX_NOW);
  assert.equal(f.fix.version, '1.0.3');
});

test('paquete malicioso es CRITICAL_FIX_NOW aunque no tenga severidad', () => {
  const f = evaluate(
    base({ vulns: [vuln({ id: 'MAL-2026-1', severity: 'UNKNOWN', malicious: true, fixedVersions: [] })] }),
    { cooldownHours: 48, now: NOW },
  );
  assert.equal(f.status, STATUS.CRITICAL_FIX_NOW);
  assert.equal(f.fix, null);
});

test('UPGRADE_RECOMMENDED para alta con parche y NO_FIX sin parche', () => {
  const up = evaluate(base({ vulns: [vuln()] }), { cooldownHours: 48, now: NOW });
  assert.equal(up.status, STATUS.UPGRADE_RECOMMENDED);
  const nofix = evaluate(base({ vulns: [vuln({ fixedVersions: [] })] }), { cooldownHours: 48, now: NOW });
  assert.equal(nofix.status, STATUS.NO_FIX_AVAILABLE);
});

test('OK cuando no hay vulnerabilidades y la versión es antigua', () => {
  const f = evaluate(base(), { cooldownHours: 48, now: NOW });
  assert.equal(f.status, STATUS.OK);
});
