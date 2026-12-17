import { test } from 'node:test';
import assert from 'node:assert/strict';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import * as npm from '../src/adapters/npm.js';
import * as composer from '../src/adapters/composer.js';

const here = path.dirname(fileURLToPath(import.meta.url));
const fixture = (...parts) => path.join(here, 'fixtures', ...parts);

test('npm: lista transitivas y marca directas, dev y enlaces', async () => {
  const pkgs = await npm.parseLockfile(fixture('npm', 'package-lock.json'));
  const byName = Object.fromEntries(pkgs.map((p) => [`${p.name}@${p.version}`, p]));
  assert.equal(byName['lodash@4.17.15'].direct, true);
  assert.equal(byName['@angular/core@16.0.0'].dev, true);
  assert.equal(byName['tslib@2.6.0'].direct, false);
  assert.equal(byName['workspace-link@1.0.0'], undefined);
  assert.equal(byName['git-dep@git+https://example.com/x.git'], undefined);
});

test('composer: quita la "v" inicial, normaliza nombres y marca dev', async () => {
  const pkgs = await composer.parseLockfile(fixture('composer', 'composer.lock'));
  const monolog = pkgs.find((p) => p.name === 'monolog/monolog');
  assert.equal(monolog.version, '3.5.0');
  assert.equal(monolog.direct, true);
  assert.equal(pkgs.find((p) => p.name === 'phpunit/phpunit').dev, true);
});

test('PURL con nombres y versiones raros quedan codificados', () => {
  assert.equal(npm.purl('pkg', '1.0.0+build/1'), 'pkg:npm/pkg@1.0.0%2Bbuild%2F1');
});

test('nombres con caracteres de ruta o query se rechazan', () => {
  for (const bad of ['../etc', 'a?b=1', 'a/b/c', 'x y', '@scope/']) {
    assert.equal(npm.isValidName(bad), false, bad);
  }
  for (const bad of ['../evil/pkg', 'vendor/pkg?x=1', 'vendor', 'a/b/c']) {
    assert.equal(composer.isValidName(bad), false, bad);
  }
  assert.equal(npm.isValidName('@angular/core'), true);
  assert.equal(composer.isValidName('monolog/monolog'), true);
});
