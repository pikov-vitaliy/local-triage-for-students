'use strict';
// Установка Python стенда (пункт 168): неполный Python не берётся, индекс пакетов – явный, в installed.json – кто собрал.

const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const test = require('node:test');
const { tmp } = require('./tmp');

const lib = (name) => require(path.join(__dirname, '..', '..', 'npm', 'lib', name));
const python = lib('python');
const envs = lib('env');
const { StandError } = lib('paths');
const { run: realRun } = lib('proc');
lib('lang').setLang('en'); // тексты в этих тестах – английские, каким бы ни было окружение

const WIN = process.platform === 'win32';
const ok = (stdout = '') => ({ code: 0, stdout, stderr: '' });
const no = (code = 1, stderr = '') => ({ code, stdout: '', stderr });

/**
 * Компьютер без настоящих программ. pathUv – uv в PATH; system – каких модулей нет у системного Python 3.12 (null –
 * его нет); picked и managed – чего нет у Python, который uv выбрал сам и скачал; pip – код установки зависимостей;
 * broken – чего нет в окружении, которое создал сам системный Python; unread – что системный Python не загрузил и почему.
 */
function machine({ pathUv = false, system = null, picked = [], managed = [], pip = 0, env = {}, venvCode = 0,
  broken = null, unread = {} } = {}) {
  const home = tmp('lt-python-');
  const requirements = path.join(home, 'requirements.txt');
  fs.writeFileSync(requirements, 'fastapi==1 --hash=sha256:00\n');
  const uvPath = WIN ? 'C:\\tools\\uv.exe' : '/opt/tools/uv';
  const ownUv = path.join(home, 'uv', WIN ? 'uv.exe' : 'uv');
  const calls = [];
  const said = [];
  let venv = null; // чего нет у Python нынешнего окружения
  const answer = (file, base, missing, why = {}) => ok(JSON.stringify({ version: '3.12', executable: file, base, missing, unread: why }));
  const run = async (file, args) => {
    calls.push([file, ...args]);
    const line = args.join(' ');
    if (file === uvPath || file === ownUv) {
      if (line === '--version') return (file === uvPath ? pathUv : fs.existsSync(ownUv)) ? ok('uv 0.11.19 (7b2cff1c3 2026-06-03)\n') : no(-1);
      if (args[0] === 'venv') {
        const own = args.includes('--managed-python');
        venv = { base: own ? '/managed/python3.12' : '/usr/bin/python3.12', missing: own ? managed : picked };
        const made = python.places(home, 'v1').python;
        fs.mkdirSync(path.dirname(made), { recursive: true });
        fs.writeFileSync(made, '');
        return ok();
      }
      return pip ? no(pip, 'no matching hash') : ok();
    }
    if (/install\.(?:sh|ps1)/.test(line)) {
      fs.mkdirSync(path.dirname(ownUv), { recursive: true });
      fs.writeFileSync(ownUv, '');
      return ok();
    }
    if (file === python.places(home, 'v1').python) {
      if (line.includes('missing.append')) return answer(file, venv.base, args.slice(args.indexOf('ssl')).filter((m) => venv.missing.includes(m)));
      if (args.includes('pip')) return pip ? no(pip, 'no matching hash') : ok();
      return venv.missing.length ? no(1, 'ModuleNotFoundError') : ok(); // проверка импорта
    }
    // как настоящая проба: ответ только о тех модулях, о которых спросили
    if (line.includes('missing.append')) return system === null ? no(-1) : answer('/usr/bin/python3.12', '/usr/bin/python3.12', args.slice(args.indexOf(python.PROBE) + 1).filter((m) => system.includes(m)), unread);
    if (args.includes('venv')) { // системный: python -m venv
      if (venvCode) return no(venvCode);
      venv = { base: '/usr/bin/python3.12', missing: broken || system };
      return ok();
    }
    throw new Error(`неожиданный запуск: ${file} ${line}`);
  };
  const deps = { run, which: (name) => (name === 'uv' && pathUv ? uvPath : '') };
  const start = (extra = {}) => python.ensurePython({ home, version: 'v1', requirements, env, say: (s) => said.push(s), deps, ...extra });
  const marker = () => { try { return JSON.parse(fs.readFileSync(python.places(home, 'v1').marker, 'utf8')); } catch { return null; } };
  const venvs = () => calls.filter((c) => c[1] === 'venv').map((c) => c.slice(4).join(' '));
  const pipCode = (code) => { pip = code; };
  return { deps, pipCode, home, calls, said, start, marker, venvs, uvPath, ownUv, requirements };
}

for (const module of ['ssl', 'sqlite3', 'zlib']) {
  test(`uv в PATH выбрал системный Python без ${module} – окружение создаётся заново на управляемом`, async () => {
    const m = machine({ pathUv: true, picked: [module] });
    await m.start();
    assert.deepEqual(m.venvs(), ['3.12 --no-config', '3.12 --no-config --managed-python']);
    assert.ok(m.said.some((s) => s.includes(`module ${module} is missing`)), m.said.join('\n'));
    const got = m.marker();
    assert.equal(got.base_python, '/managed/python3.12');
    assert.deepEqual(got.uv, { path: m.uvPath, version: '0.11.19' });
    assert.equal(got.via, 'uv');
  });
}

for (const module of ['ssl', 'sqlite3', 'zlib', 'venv', 'ensurepip']) {
  test(`системный Python без ${module} отброшен до создания окружения – ставится uv`, async () => {
    const m = machine({ system: [module] });
    await m.start();
    assert.ok(m.said.includes(`The system Python /usr/bin/python3.12 is not suitable: module ${module} is missing.`), m.said.join('\n'));
    assert.equal(m.calls.some((c) => c.join(' ').includes('-m venv')), false);
    assert.equal(m.marker().via, 'uv');
  });
}

test('uv поставлен установщиком, а системный Python неполный – тоже управляемый', async () => {
  const m = machine({ system: ['sqlite3'], picked: ['sqlite3'] });
  await m.start();
  assert.deepEqual(m.venvs(), ['3.12 --no-config', '3.12 --no-config --managed-python']);
  assert.ok(m.said.some((s) => s.includes('The system Python /usr/bin/python3.12 is not suitable: module sqlite3 is missing.')), m.said.join('\n'));
  assert.deepEqual(m.marker().uv, { path: m.ownUv, version: '0.11.19' });
});

test('полный Python проверен до установки зависимостей, второго окружения нет', async () => {
  const m = machine({ pathUv: true });
  await m.start();
  assert.deepEqual(m.venvs(), ['3.12 --no-config']);
  const probe = m.calls.findIndex((c) => c.some((a) => a.includes('missing.append')));
  const install = m.calls.findIndex((c) => c[1] === 'pip');
  assert.ok(probe > 0 && probe < install);
  assert.deepEqual(m.calls[probe].slice(-3), ['ssl', 'sqlite3', 'zlib']);
  assert.equal(m.marker().base_python, '/usr/bin/python3.12');
});

test('неполный и управляемый – отказ с именами модулей: зависимости не ставятся, installed.json нет', async () => {
  const m = machine({ pathUv: true, picked: ['ssl'], managed: ['ssl', 'zlib'] });
  await assert.rejects(m.start(), (e) => e instanceof StandError && /modules ssl, zlib are missing/.test(e.message) && /--doctor/.test(e.message));
  assert.equal(m.marker(), null);
  assert.equal(m.calls.some((c) => c[1] === 'pip'), false);
  assert.ok(!fs.existsSync(python.places(m.home, 'v1').venv));
});

test('отказ по неполному управляемому Python – и на русском: чего нет и что сделать', async () => {
  const m = machine({ pathUv: true, picked: ['ssl'], managed: ['ssl'] });
  lib('lang').setLang('ru');
  try {
    await assert.rejects(m.start(), /ssl\. Стенду такой Python не подходит, другого uv не поставил\. Запустите npx local-triage --doctor и покажите вывод преподавателю\.$/);
  } finally { lib('lang').setLang('en'); }
});

test('системный Python: поиск кончается на первом полном, а с all спрошены все и первый полный остаётся выбранным', async () => {
  const lacks = { 'python3.12': [], python3: ['ssl'] };
  const why = {};
  const search = async (options) => {
    const asked = [];
    const run = async (file) => { asked.push(file); return ok(JSON.stringify({ version: '3.12', executable: `/x/${file}`, base: '/x', missing: lacks[file], unread: why[file] || {} })); };
    return { ...(await python.findSystemPython({}, { run, platform: 'linux' }, options)), asked };
  };
  assert.deepEqual(await search(), { file: '/x/python3.12', rejected: [], asked: ['python3.12'] });
  assert.deepEqual(await search({ all: true }), { file: '/x/python3.12', rejected: [{ file: '/x/python3', missing: ['ssl'], unread: {} }], asked: ['python3.12', 'python3'] });
  why.python3 = { ssl: 'EACCES' };
  assert.deepEqual((await search({ all: true })).rejected, [{ file: '/x/python3', missing: ['ssl'], unread: { ssl: 'EACCES' } }]);
  lacks.python3 = [];
  assert.equal((await search({ all: true })).file, '/x/python3.12');
});

test('системный Python не загрузил модуль – при установке названа причина, а не «модуля нет», на двух языках', async () => {
  for (const [language, says] of [['en', 'The system Python /usr/bin/python3.12 is not suitable: module zlib is missing; module ssl could not be loaded (EACCES).'],
    ['ru', 'Системный Python /usr/bin/python3.12 не подходит: нет модуля zlib; модуль ssl не загрузился (EACCES).']]) {
    const m = machine({ system: ['ssl', 'zlib'], unread: { ssl: 'EACCES' } });
    lib('lang').setLang(language);
    try { await m.start(); } finally { lib('lang').setLang('en'); }
    assert.ok(m.said.includes(says), m.said.join('\n'));
    assert.equal(m.marker().via, 'uv');
  }
});

test('полный системный Python: venv и pip, в отметке – он сам и без uv', async () => {
  const m = machine({ system: [] });
  await m.start();
  const got = m.marker();
  assert.deepEqual([got.via, got.uv, got.base_python, got.python], ['pip', null, '/usr/bin/python3.12', '3.12']);
  assert.equal(m.calls.some((c) => /install\.(?:sh|ps1)/.test(c.join(' '))), false);
});

test('системный Python не создал окружение – переход к uv', async () => {
  const m = machine({ system: [], venvCode: 1 });
  await m.start();
  assert.equal(m.marker().via, 'uv');
});

test('окружение системного Python оказалось неполным – переход к uv, а не к pip', async () => {
  const m = machine({ system: [], broken: ['ssl'] });
  await m.start();
  assert.equal(m.marker().via, 'uv');
  assert.equal(m.calls.some((c) => c.includes('-m') && c.includes('pip')), false);
});

test('зависимости не встали – отказ, installed.json нет; прежняя отметка снята', async () => {
  const m = machine({ pathUv: true });
  await m.start();
  assert.ok(m.marker());
  const calls = m.calls.length;
  await m.start();
  assert.equal(m.calls.length, calls + 1, 'готовое окружение только проверяется');
  // отказ – у той же машины: у новой папки прежней отметки нет, и её снятие осталось бы без проверки
  const file = python.places(m.home, 'v1').marker;
  assert.ok(fs.existsSync(file));
  m.pipCode(1);
  await assert.rejects(m.start({ reinstall: true }), /The dependencies were not installed: code 1/);
  assert.equal(fs.existsSync(file), false);
  m.pipCode(0);
  await m.start();
  assert.ok(fs.existsSync(file));
  // перечень изменился, и окружение пересобирается само, без --reinstall: отказ снимает отметку так же
  fs.writeFileSync(m.requirements, 'fastapi==2 --hash=sha256:11\n');
  m.pipCode(1);
  await assert.rejects(m.start(), /The dependencies were not installed: code 1/);
  assert.equal(fs.existsSync(file), false);
  const first = machine({ pathUv: true, pip: 1 });
  await assert.rejects(first.start(), /The dependencies were not installed: code 1/);
  assert.equal(first.marker(), null);
});

test('другой перечень зависимостей или --reinstall – окружение собирается заново', async () => {
  const m = machine({ pathUv: true });
  await m.start();
  fs.writeFileSync(m.requirements, 'fastapi==2 --hash=sha256:11\n');
  await m.start();
  assert.equal(m.venvs().length, 2);
  await m.start({ reinstall: true });
  assert.equal(m.venvs().length, 3);
});

test('проверка импорта называет модули самого Python раньше зависимостей', () => {
  assert.match(python.IMPORT_CHECK, /^import ssl, sqlite3, zlib, fastapi, uvicorn, psycopg, /);
});

const UV = 'https://uv.example/simple';
const PIP = 'https://pip.example/simple';
const PYPI = 'https://pypi.org/simple';
for (const [name, env, uv, pip] of [
  ['обе переменные', { UV_INDEX_URL: UV, PIP_INDEX_URL: PIP }, UV, PIP],
  ['только PIP_INDEX_URL', { PIP_INDEX_URL: PIP }, PIP, PIP],
  ['только UV_INDEX_URL', { UV_INDEX_URL: UV }, UV, PYPI],
  ['ни одной', {}, PYPI, PYPI],
  ['пустые', { UV_INDEX_URL: '', PIP_INDEX_URL: '' }, PYPI, PYPI],
]) {
  test(`индекс пакетов: ${name} – установщик получает адрес ключом, хеши обязательны`, async () => {
    assert.deepEqual([envs.indexUrl('uv', env), envs.indexUrl('pip', env)], [uv, pip]);
    for (const [m, want] of [[machine({ pathUv: true, env }), uv], [machine({ system: [], env }), pip]]) {
      await m.start();
      const install = m.calls.find((c) => c.includes('--require-hashes'));
      assert.equal(install[install.indexOf('--index-url') + 1], want);
    }
  });
}

test('свой uv ищется под именем своей платформы и главнее uv из PATH', async () => {
  const home = path.join('h');
  const seen = [];
  const run = async (file) => { seen.push(file); return ok('uv 0.11.19'); };
  assert.deepEqual(await python.findUv(home, {}, { run, which: () => 'x', platform: 'win32' }), { file: path.join(home, 'uv', 'uv.exe'), version: '0.11.19' });
  assert.deepEqual(await python.findUv(home, {}, { run, which: () => 'x', platform: 'linux' }), { file: path.join(home, 'uv', 'uv'), version: '0.11.19' });
  assert.equal(seen.length, 2);
});

test('which: PATH своей платформы, на Windows – .exe и .com и любой регистр имени PATH', () => {
  const { which } = lib('proc');
  const dir = tmp('lt-which-');
  const back = process.cwd();
  process.chdir(dir); // папки PATH – относительные: двоеточие диска делит PATH в Linux
  try {
    for (const name of ['empty', 'a', 'b']) fs.mkdirSync(name);
    for (const file of ['a/uv', 'a/uv.exe', 'b/uv', 'b/uv.com', 'b/uv.exe']) fs.writeFileSync(file, '', { mode: 0o755 });
    fs.mkdirSync('empty/uv');
    fs.mkdirSync('empty/uv.exe');
    const at = (...names) => path.join(...names);
    assert.equal(which('uv', { PATH: ':empty:a:b' }, 'linux'), at('a', 'uv'));
    assert.equal(which('uv', { PATH: 'b', Path: 'a' }, 'linux'), at('b', 'uv'));
    assert.equal(which('uv', { Path: 'a' }, 'linux'), '');
    assert.equal(which('uv', { Path: ';empty;"a";b' }, 'win32'), at('a', 'uv.exe'));
    assert.equal(which('uv', { Path: 'b;a' }, 'win32'), at('b', 'uv.com'));
    assert.equal(which('uv.EXE', { PATH: 'none' }, 'win32'), '');
    assert.equal(which('uv.exe', { PATH: 'b' }, 'win32'), at('b', 'uv.exe'));
    for (const platform of ['linux', 'win32']) assert.equal(which('uv', {}, platform), '');
  } finally { process.chdir(back); }
});

test('установщик uv не сработал – подсказка по платформе', async () => {
  const home = tmp('lt-python-');
  const requirements = path.join(home, 'r.txt');
  fs.writeFileSync(requirements, 'x');
  const run = async (file) => (file === 'sh' || file === 'powershell.exe' ? no(127, 'sh: curl: not found') : no(-1));
  const start = (platform) => python.ensurePython({ home, version: 'v1', requirements, env: {}, say: () => {}, deps: { run, which: () => '', platform } });
  await assert.rejects(start('linux'), (e) => /curl: not found/.test(e.message) && /curl, sh and access to astral\.sh and github\.com/.test(e.message) &&
    /uv yourself/.test(e.message) && !/python\.org/.test(e.message));
  await assert.rejects(start('darwin'), /curl, sh and access/);
  await assert.rejects(start('win32'), /Install Python 3\.12 from python\.org or uv manually/);
  assert.deepEqual(python.installerMissing({}, { which: (n) => (n === 'sh' ? '/bin/sh' : ''), platform: 'linux' }), ['curl']);
  assert.deepEqual(python.installerMissing({}, { which: () => '', platform: 'win32' }), ['powershell.exe']);
});

test('отметка installed.json не прочитана – отказ, готовое окружение не удаляется', async () => {
  const m = machine({ pathUv: true });
  await m.start();
  const { marker, venv } = python.places(m.home, 'v1');
  const real = fs.readFileSync;
  fs.readFileSync = (target, ...rest) => { if (target === marker) throw Object.assign(new Error('x'), { code: 'EIO' }); return real(target, ...rest); };
  try { await assert.rejects(m.start(), (error) => error instanceof StandError && error.code === 'EIO' && error.file === marker); } finally { fs.readFileSync = real; }
  assert.ok(fs.existsSync(marker) && fs.existsSync(venv));
});

const CRASHED = { state: 'unfit', why: '' };
const unknown = (why) => ({ state: 'unknown', why });

test('проба Python: негоден – только если упал сам или назвал отсутствующий модуль, остальное – «проверить не удалось»', async () => {
  const says = async (r) => python.judge(await python.askPython('/x/python', [], ['ssl', 'zlib'], {}, { run: async () => ({ stdout: '', signal: null, ...r }) }));
  const answers = (more) => says({ code: 0, stdout: JSON.stringify({ version: '3.12', executable: '/x', base: '/x', missing: [], unread: {}, ...more }) });
  assert.deepEqual(await answers({}), { state: 'fit', why: '' });
  for (const signal of ['SIGSEGV', 'SIGABRT', 'SIGILL', 'SIGFPE']) assert.deepEqual(await says({ code: -1, signal }), CRASHED, signal);
  for (const code of [3221225477, 3221225501, 3221225620, 3221225725, 3221226505]) assert.deepEqual(await says({ code }), CRASHED, String(code));
  for (const signal of ['SIGKILL', 'SIGTERM', 'SIGINT', 'SIGBUS']) assert.deepEqual(await says({ code: -1, signal }), unknown(signal));
  for (const code of [1, 127, 3221225786]) assert.deepEqual(await says({ code, stderr: 'Fatal Python error' }), unknown(`code ${code}`)); // последний – Ctrl+C
  assert.deepEqual(await says({ code: -1, timedOut: true, signal: 'SIGKILL' }), unknown('ETIMEDOUT'));
  for (const code of ['EACCES', 'ENOTDIR', 'EMFILE', 'ENOEXEC', 'EFTYPE']) assert.deepEqual(await says({ code: -1, error: Object.assign(new Error('x'), { code }) }), unknown(code));
  assert.deepEqual(await says({ code: 0, stdout: 'x' }), unknown('the answer was not understood'));
  assert.deepEqual(await answers({ version: '3.13', missing: ['ssl'] }), unknown('answered as Python 3.13'));
  assert.deepEqual(await answers({ missing: ['ssl', 'zlib'] }), { state: 'unfit', why: 'modules ssl, zlib are missing' });
  assert.deepEqual(await answers({ missing: ['ssl'], unread: { ssl: 'EIO' } }), unknown('module ssl could not be loaded (EIO)'));
  assert.deepEqual(await answers({ missing: ['ssl', 'zlib'], unread: { ssl: 'EACCES' } }), { state: 'unfit', why: 'module zlib is missing; module ssl could not be loaded (EACCES)' });
  lib('lang').setLang('ru');
  try {
    assert.deepEqual(await answers({ missing: ['ssl', 'zlib'], unread: { ssl: 'EACCES' } }), { state: 'unfit', why: 'нет модуля zlib; модуль ssl не загрузился (EACCES)' });
    assert.deepEqual(await says({ code: 1 }), unknown('код 1'));
  } finally { lib('lang').setLang('en'); }
});

test('окружение от uv проверить не удалось – так и сказано, «неполный» и «не запускается» – только по пробе', async () => {
  const at = async (reply) => {
    const m = machine({ pathUv: true });
    const said = [];
    const inner = m.deps.run;
    const run = async (file, args, how) => (file === python.places(m.home, 'v1').python && args.join(' ').includes('missing.append') ? { stdout: '', stderr: '', ...reply } : inner(file, args, how));
    await assert.rejects(m.start({ deps: { ...m.deps, run }, say: (line) => said.push(line) }), StandError);
    return said.find((line) => /Using the Python that uv installs itself/.test(line));
  };
  assert.match(await at({ code: -1, signal: 'SIGKILL' }), /^The Python of the new environment could not be checked \(SIGKILL\)\. /);
  assert.match(await at({ code: -1, signal: 'SIGSEGV' }), /^The Python of the new environment does not start\. /);
  const answer = (unread) => ({ code: 0, stdout: JSON.stringify({ version: '3.12', executable: '/p', base: '/p', missing: ['ssl'], unread }) });
  assert.match(await at(answer({ ssl: 'EACCES' })), /^Python \/p could not be checked: module ssl could not be loaded \(EACCES\)\. /);
  assert.match(await at(answer({})), /^Python \/p is incomplete: module ssl is missing\. /);
});

test('--reinstall: папку на месте installed.json файлом не заменить – отказ, окружение цело', async () => {
  const m = machine({ pathUv: true });
  await m.start();
  const { marker, venv } = python.places(m.home, 'v1');
  fs.rmSync(marker);
  fs.mkdirSync(marker);
  await assert.rejects(m.start({ reinstall: true }), /EISDIR|directory/i);
  assert.ok(fs.existsSync(venv));
});

test('проба Python: настоящий запуск – программы нет, файл не программа, рабочая папка – файл', async () => {
  const dir = tmp('lt-python-');
  const file = path.join(dir, WIN ? 'python.exe' : 'python');
  const ask = async (program, cwd) => python.judge(await python.askPython(program, [], ['ssl'], process.env, { run: realRun, cwd }));
  assert.deepEqual(await ask(file, dir), unknown('ENOENT'));
  // причина: требование изменилось – негодным Python назван только по его собственному ответу или падению
  for (const text of ['', 'не программа\n']) {
    fs.writeFileSync(file, text, { mode: 0o755 });
    assert.equal((await ask(file, dir)).state, 'unknown', JSON.stringify(text));
  }
  assert.deepEqual(await ask(process.execPath, dir), unknown('code 9'), 'запустился и отказался от ключей пробы');
  assert.match((await ask(process.execPath, file)).why, /^(ENOENT|ENOTDIR)$/);
});
