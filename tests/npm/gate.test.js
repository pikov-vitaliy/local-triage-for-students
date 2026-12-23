'use strict';
// Точка входа пакета (ADR-0160): отказ на старом Node.js и от root – раньше любого модуля и служебной папки.

const assert = require('node:assert/strict');
const { spawnSync } = require('node:child_process');
const fs = require('node:fs');
const path = require('node:path');
const test = require('node:test');
const { tmp } = require('./tmp');

const ROOT = path.join(__dirname, '..', '..');
const PACKAGE = JSON.parse(fs.readFileSync(path.join(ROOT, 'package.json'), 'utf8'));
const ENTRY = path.join(ROOT, PACKAGE.bin['local-triage']); // ровно тот файл, который запускает npx

function launch(args, env = {}) {
  const dir = tmp('lt-gate-');
  const trace = path.join(dir, 'trace');
  const home = path.join(dir, 'home');
  const clean = { ...process.env, LT_TRACE: trace, LOCAL_TRIAGE_HOME: home, ...env };
  if (!('TRIAGE_LANG' in env)) delete clean.TRIAGE_LANG;
  if (!('LT_FAKE_UID' in env)) clean.LT_FAKE_UID = '1000';
  const r = spawnSync(process.execPath, ['-r', path.join(__dirname, 'preload.js'), ENTRY, ...args], { env: clean, encoding: 'utf8', timeout: 60000 });
  const events = fs.existsSync(trace) ? fs.readFileSync(trace, 'utf8').trim().split('\n').map((l) => JSON.parse(l)) : [];
  const of = (kind) => events.filter((e) => e[0] === kind).map((e) => e[1]);
  // загрузку начинает сам Node.js: первой строкой – файл входа
  const loads = of('load');
  const at = loads.findIndex((name) => path.resolve(name) === path.resolve(ENTRY));
  assert.ok(at >= 0, `файл входа не загружен: ${loads.join(', ')}`);
  return { code: r.status, out: r.stdout, err: r.stderr, loads: loads.slice(at + 1), writes: of('write'), home };
}

function parseEs5(file) {
  const script = `const acorn = require('internal/deps/acorn/acorn/dist/acorn');
    acorn.parse(require('fs').readFileSync(process.argv[1], 'utf8'), { ecmaVersion: 5, allowHashBang: true });`;
  return spawnSync(process.execPath, ['--expose-internals', '-e', script, file], { encoding: 'utf8', timeout: 60000 });
}

test('файл входа разбирается как ES5, а окно стенда – нет (проверка разбора работает)', () => {
  const entry = parseEs5(ENTRY);
  assert.equal(entry.status, 0, entry.stderr);
  const newer = parseEs5(path.join(ROOT, 'npm', 'lib', 'window.js'));
  assert.notEqual(newer.status, 0);
  assert.match(newer.stderr, /SyntaxError/);
});

for (const [version, args] of [['18.19.0', ['--doctor']], ['19.20.20', ['--help']], ['10.24.0', []], ['19.9.9', ['--where']]]) {
  test(`Node.js ${version}: отказ с кодом 1, до него загружен только package.json, служебной папки нет`, () => {
    const r = launch(args, { LT_FAKE_NODE: version });
    assert.equal(r.code, 1);
    assert.match(r.err, new RegExp(`^The stand needs Node\\.js 20 or newer, but ${version.replace(/\./g, '\\.')} is running\\. Install Node\\.js 22 or 24`));
    assert.equal(r.out, '');
    assert.deepEqual(r.loads, ['../package.json']);
    assert.deepEqual(r.writes, []);
    assert.ok(!fs.existsSync(r.home));
  });
}

test('запуск от root: отказ с кодом 1 до модулей и служебной папки', () => {
  const r = launch([], { LT_FAKE_UID: '0', TRIAGE_LANG: 'ru' });
  assert.equal(r.code, 1);
  assert.equal(r.err.trim(), 'Стенд не запускается от root: PostgreSQL от root не работает. Запустите ту же команду от обычного пользователя, без sudo.');
  assert.deepEqual(r.loads, ['../package.json']);
  assert.ok(!fs.existsSync(r.home));
});

test('язык отказа – язык окна: ключ --lang главнее TRIAGE_LANG, неизвестное значение не меняет язык', () => {
  const ru = /^Стенду нужен Node\.js 20 или новее, а запущен 18\.0\.0\. Поставьте Node\.js 22 или 24/;
  const old = { LT_FAKE_NODE: '18.0.0' };
  assert.match(launch(['--lang', 'ru'], old).err, ru);
  assert.match(launch(['--doctor', '--lang=RU'], old).err, ru);
  assert.match(launch([], { ...old, TRIAGE_LANG: ' ru ' }).err, ru);
  assert.match(launch(['--lang', 'en'], { ...old, TRIAGE_LANG: 'ru' }).err, /^The stand needs/);
  assert.match(launch(['--lang', 'xx'], { ...old, TRIAGE_LANG: 'ru' }).err, ru);
});

for (const version of ['20.0.0', '22.12.0', '100.1.0']) {
  test(`Node.js ${version} от обычного пользователя: окно стенда загружается`, () => {
    const r = launch(['--version'], { LT_FAKE_NODE: version });
    assert.equal(r.code, 0, r.err);
    assert.equal(r.out.trim(), PACKAGE.version);
    assert.ok(r.loads.includes('./lib/window'));
  });
}

test('требование engines – вида «>=N»: именно его читает проверка', () => {
  assert.match(PACKAGE.engines.node, /^>=\d+(?:\.\d+){0,2}$/);
});
