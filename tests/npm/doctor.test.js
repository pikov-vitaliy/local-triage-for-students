'use strict';
// --doctor (пункт 153): полный перечень строк и метка каждого случая таблицы «Проверки --doctor» ADR-0160, продолжение
// после FAIL, «не прочитано» отдельно от «нет», ни одной записи на диск, итог и код выхода.

const assert = require('node:assert/strict');
const { spawnSync } = require('node:child_process');
const crypto = require('node:crypto');
const fs = require('node:fs');
const http = require('node:http');
const os = require('node:os');
const path = require('node:path');
const test = require('node:test');
const { tmp } = require('./tmp');

const lib = (name) => require(path.join(__dirname, '..', '..', 'npm', 'lib', name));
const doctor = lib('doctor');
const paths = lib('paths');
const ports = lib('ports');
const pg = lib('pg');
const python = lib('python');
const { watch } = require('./fswatch');
const { hide } = require('./pipguard');
lib('lang').setLang('en'); // каким бы ни было окружение

const shared = []; // обращения к настоящим общим файлам настроек pip
hide(fs, (file) => shared.push(file));
test.after(() => assert.deepEqual(shared, [], 'тест читал общий файл pip этого компьютера'));

const WIN = process.platform === 'win32';
const EXE = WIN ? '.exe' : '';
const PKG = '0.10.0-dev.42';
const APP = '0.10.0.dev42';
const HBA = ['# TYPE DATABASE USER ADDRESS METHOD', 'local all all scram-sha-256', 'host all all 127.0.0.1/32 scram-sha-256',
  'host all all ::1/128 trust', 'host replication all 127.0.0.1/32 scram-sha-256', ''].join('\n');

function put(file, text = '') {
  fs.mkdirSync(path.dirname(file), { recursive: true });
  fs.writeFileSync(file, text);
}

/** Пакет стенда с PostgreSQL и служебная папка; home() – первая установка, installed() – стенд уже работал. */
function bench(folder = 'home') {
  const root = tmp('lt-doctor-');
  const packageDir = path.join(root, 'package');
  const pkgPg = path.join(packageDir, 'node_modules', ...pg.platformPackage().split('/'));
  put(path.join(packageDir, 'npm', 'requirements.txt'), 'fastapi==1\n');
  put(path.join(packageDir, 'npm', 'files.manifest'), '# состав\napp/x.py\nexamples/y.json\nnpm/cli.js\n');
  for (const name of ['app/x.py', 'examples/y.json']) put(path.join(packageDir, name));
  put(path.join(pkgPg, 'package.json'), JSON.stringify({ version: pg.PACKAGE_VERSION }));
  const native = path.join(pkgPg, 'native');
  for (const name of ['postgres', 'pg_ctl', 'initdb']) put(path.join(native, 'bin', name + EXE), name);
  const home = path.join(root, folder);
  const at = (...names) => path.join(home, ...names);
  const b = { root, packageDir, native, home, at, data: at('pg', 'data'), bin: at('pg', 'bin-17.12') };
  b.stand = (data) => put(at('stand.json'), JSON.stringify({ phase: 'ready', pg_port: 50001, app_port: 50002, last_good_version: '0.10.0.dev41', ...data }));
  b.cluster = () => {
    put(path.join(b.data, 'PG_VERSION'), '17\n');
    put(path.join(b.data, 'global', 'pg_control'), 'x'.repeat(8192));
    put(path.join(b.data, 'postgresql.conf'));
    put(path.join(b.data, 'pg_hba.conf'), HBA);
    fs.chmodSync(b.data, 0o700); // как после initdb: каталог, открытый другим, PostgreSQL не принимает
    put(at('secrets', 'pg.pw'), 'x'.repeat(20));
  };
  b.environment = (extra = {}) => {
    const p = python.places(home, APP);
    put(p.python);
    put(path.join(p.venv, 'pyvenv.cfg'), 'home = /base/python/bin\nuv = 0.11.19\n');
    const sha = crypto.createHash('sha256').update('fastapi==1\n').digest('hex');
    put(p.marker, JSON.stringify({ requirements_sha256: sha, via: 'uv', uv: { path: '/tools/uv', version: '0.11.19' }, base_python: '/base/python3.12', ...extra }));
  };
  /** Python, который поставил uv: папка с интерпретатором; без file – пустая. */
  b.managed = (name = 'cpython-3.12.13-x', file = WIN ? ['python.exe'] : ['bin', 'python3.12']) => {
    const dir = path.join(root, 'uv', 'python', name);
    fs.mkdirSync(dir, { recursive: true });
    if (file) put(path.join(dir, ...file));
    return dir;
  };
  b.installed = () => {
    b.stand();
    b.cluster();
    b.environment();
    pg.installBinaries(native, b.bin);
    for (const name of ['logs', 'tmp', 'data']) fs.mkdirSync(at(name));
    put(at('logs', 'supervisor-2026-12-20.log'), '2026-12-20T09:00:00.000Z фаза: failed – старое\n');
    put(at('logs', 'supervisor-2026-12-21.log'), ['2026-12-21T09:00:00.000Z фаза: starting', '2026-12-21T09:01:00.000Z фаза: ready', '2026-12-21T10:00:00.000Z Стенд остановлен.', ''].join('\n'));
    return b;
  };
  return b;
}

const answer = (stdout = '', code = 0, stderr = '') => ({ code, stdout, stderr });

/** Программы компьютера: uv, system (чего нет у системного Python 3.12), pythons – разные Python 3.12 по именам команд
 * ({имя: [файл, чего нет, что не загрузилось и почему]}), managed – версия Python, который поставил uv, lacking – чего у него нет, unread – что не загрузилось и почему, crash – сигнал, которым он завершился, unstarted – код отказа его запуска, pgStatus, broken – программа PostgreSQL. */
function programs({ uv = true, system = null, pythons = null, managed = '3.12', lacking = [], unread = {}, crash = '', unstarted = '', pgStatus = 3, broken = '', imports = 0 } = {}, calls = []) {
  return {
    which: (name) => ({ uv: uv ? `/tools/uv${EXE}` : '', curl: '/usr/bin/curl', sh: '/bin/sh', 'powershell.exe': 'C:\\ps\\powershell.exe' }[name] || ''),
    run: async (file, args) => {
      calls.push([path.basename(file).replace(/\.exe$/, ''), ...args]);
      if (/uv(\.exe)?$/.test(file)) return file.startsWith('/tools') && uv ? answer('uv 0.11.19 (x)\n') : answer('', -1);
      if (file.includes('cpython-3.12')) {
        if (unstarted) return { ...answer('', -1), error: Object.assign(new Error('x'), { code: unstarted }) };
        if (crash) return { ...answer('', -1), signal: crash };
        return answer(JSON.stringify({ version: managed, executable: file, base: file, missing: args.slice(args.indexOf(python.PROBE) + 1).filter((m) => lacking.includes(m) || m in unread), unread }));
      }
      if (args[0] === 'status') return answer('', pgStatus);
      if (args[0] === '--version') return broken && file.includes(broken) ? answer('', 127, 'error while loading shared libraries: libicu.so.60') : answer('17.12');
      if (args.join(' ').includes('missing.append')) {
        const [own, lacks, failed = {}] = (pythons ? pythons[file] : system && ['/usr/bin/python3.12', system]) || [];
        return own ? answer(JSON.stringify({ version: '3.12', executable: own, base: own, missing: args.slice(args.findIndex((a) => a.includes('missing.append')) + 1).filter((m) => lacks.includes(m) || m in failed), unread: failed })) : answer('', -1);
      }
      return answer('', imports); // проверка импорта в готовом окружении
    },
  };
}

/** Проверка целиком. Ни в одном состоянии компьютера, в том числе при отказе в доступе, она ничего не пишет и не удаляет. */
async function run(b, { opts = {}, deps = {}, machine = {}, calls = [], emit } = {}) {
  const busy = deps.busy || [];
  const changed = [];
  const restore = watch(fs, (...what) => changed.push(what));
  try {
    return await diagnose();
  } finally {
    restore();
    assert.deepEqual(changed, [], 'запись при проверке');
  }

  function diagnose() {
    return doctor.diagnose({ packageDir: b.packageDir, pkgVersion: PKG, emit, opts: { home: b.home, codeDir: path.join(b.root, 'code'), port: 0, ...opts },
    deps: { env: { npm_config_user_agent: 'npm/11.5.1 node/v24.1.0', APPDATA: b.root, XDG_DATA_HOME: b.root }, homedir: b.root, pipFiles: [], statfs: () => ({ bavail: 100, bsize: 2 ** 30 }), status: async () => ({ state: 'free' }),
      portAnswers: async (port) => busy.includes(port), takeError: async () => '', ollama: async () => ({}), verified: [], probe: async () => { throw new Error('сеть без --network'); },
      ...programs(machine, calls), ...deps } });
  }
}

const marks = (rows) => rows.map((r) => [r.id, r.level]);
const row = (rows, id) => {
  const found = rows.filter((r) => r.id === id);
  assert.equal(found.length, 1, `строка ${id}: ${JSON.stringify(marks(rows))}`);
  return found[0];
};
/** Одна строка отчёта: метка и текст; под WARN и FAIL – что сделать. */
function expectRow(rows, id, level, text) {
  const got = row(rows, id);
  assert.equal(got.level, level, `${id}: ${got.text}`);
  if (text) assert.match(got.text, text);
  if (level === 'WARN' || level === 'FAIL') assert.ok(got.fix.length && got.fix.every((f) => f && f === f.trim()), `${id}: нет «что сделать»`);
  return got;
}

/** Чтение файла file – отказ (по умолчанию в доступе), остальное читается как обычно. */
async function denied(file, fn, names = ['readFileSync'], code = 'EACCES') {
  const real = Object.fromEntries(names.map((n) => [n, fs[n]]));
  for (const n of names) {
    fs[n] = (target, ...rest) => {
      if (path.resolve(String(target)) === path.resolve(file)) throw Object.assign(new Error(`${code}: ${file}`), { code });
      return real[n].call(fs, target, ...rest);
    };
  }
  try { return await fn(); } finally { Object.assign(fs, real); }
}

// ---------------------------------------------------------------- перечень

test('первая установка: полный перечень строк с метками, служебная папка не создана', async () => {
  const b = bench();
  const rows = await run(b);
  assert.deepEqual(marks(rows), [['versions', 'INFO'], ['system', 'INFO'], ['platform', 'WARN'], ['home', 'INFO'], ['disk', 'OK'],
    ['code', 'INFO'], ['python', 'INFO'], ['pg-package', 'OK'], ['pg-run', 'INFO'], ['pg-data', 'INFO'], ['service-port', 'OK'],
    ['port-next', 'INFO'], ['ollama', 'INFO'], ['network', 'INFO']]);
  assert.ok(!fs.existsSync(b.home));
  assert.match(row(rows, 'versions').text, /0\.10\.0-dev\.42, Node\.js v\d+\.\d+\.\d+, npm 11\.5\.1$/);
  assert.match(row(rows, 'system').text, /Time: \d{4}-\d\d-\d\d \d\d:\d\d \(UTC[+-]\d\d:\d\d\), UTC \d{4}-\d\d-\d\d \d\d:\d\d$/);
  assert.match(row(rows, 'home').text, /does not exist yet, the first start will create it/);
  assert.equal(row(rows, 'pg-run').text, 'The stand start will copy the PostgreSQL programs, check again after that');
});

test('стенд уже работал и исправен: полный перечень строк с метками', async () => {
  const b = bench().installed();
  const rows = await run(b);
  assert.deepEqual(marks(rows), [['versions', 'INFO'], ['system', 'INFO'], ['platform', 'WARN'], ['home', 'OK'], ['stand', 'INFO'], ['disk', 'OK'],
    ['code', 'INFO'], ['python', 'INFO'], ['python-installed', 'INFO'], ['pg-package', 'OK'], ['pg-run', 'OK'], ['pg-data', 'OK'], ['pg-hba', 'OK'],
    ['service-port', 'OK'], ['port-db', 'INFO'], ['port-app', 'INFO'], ['port-next', 'INFO'], ['log', 'INFO'], ['ollama', 'INFO'], ['network', 'INFO']]);
  assert.match(row(rows, 'python').text, /already installed/);
  assert.match(row(rows, 'python-installed').text, /uv 0\.11\.19 \(\/tools\/uv\), on Python \/base\/python3\.12; base Python folder – \/base\/python\/bin/);
  assert.match(row(rows, 'log').text, /supervisor-2026-12-21\.log, last phase – ready$/);
  assert.match(row(rows, 'stand').text, /phase ready, last working version – 0\.10\.0\.dev41/);
});

test('после FAIL проверка идёт дальше: всё сломано – каждая строка на месте', async () => {
  const b = bench().installed();
  fs.rmSync(path.join(b.packageDir, 'node_modules'), { recursive: true });
  put(b.at('stand.json'), '{');
  put(python.places(b.home, APP).marker, '{');
  fs.rmSync(path.join(b.data, 'PG_VERSION'));
  put(path.join(b.data, 'pg_hba.conf'), 'host all all 127.0.0.1/32 trust\n');
  put(path.join(b.data, 'postmaster.pid'), '77\n');
  const rows = await run(b, { machine: { uv: false }, deps: { which: () => '', status: async () => ({ state: 'foreign' }), statfs: () => ({ bavail: 1, bsize: 2 ** 30 }) } });
  assert.deepEqual(marks(rows).filter(([, level]) => level === 'FAIL').map(([id]) => id), ['python', 'pg-package', 'pg-data', 'service-port']);
  assert.deepEqual(marks(rows).filter(([, level]) => level === 'WARN').map(([id]) => id), ['platform', 'stand', 'disk', 'python-installed', 'pg-hba']);
  assert.deepEqual(rows.slice(-4).map((r) => r.id), ['port-next', 'log', 'ollama', 'network']);
  for (const r of rows) if (r.level === 'WARN' || r.level === 'FAIL') assert.ok(r.fix.length, r.id);
});

test('сбой самой проверки – строка FAIL, следующие выполняются', async () => {
  for (const error of [new Error('boom'), new paths.StandError('boom')]) {
    const rows = await run(bench(), { deps: { ollama: async () => { throw error; } } });
    const got = expectRow(rows, 'ollama', 'FAIL', /^The check failed: boom$/);
    assert.deepEqual(got.fix, ['Show this output to your teacher.']);
    assert.equal(rows.at(-1).id, 'network');
  }
});

// ---------------------------------------------------------------- система

test('платформа: проверенная – OK, непроверенная – WARN; версия дистрибутива учитывается', async () => {
  const b = bench();
  const here = { platform: process.platform, arch: process.arch };
  expectRow(await run(b, { deps: { verified: [here] } }), 'platform', 'OK');
  expectRow(await run(b, { deps: { verified: [{ ...here, arch: 'mips' }] } }), 'platform', 'WARN', /has not been tested on this OS/);
  expectRow(await run(b, { deps: { verified: [{ ...here, id: 'astra', version: '1.8' }] } }), 'platform', 'WARN');
});

test('неподдерживаемая платформа – FAIL, а не обрыв проверки', async () => {
  const rows = await run(bench(), { deps: { arch: 'mips' } });
  expectRow(rows, 'platform', 'FAIL', /is not supported/);
  assert.equal(rows.at(-1).id, 'network');
});

test('Linux: название из os-release, glibc и ядро; os-release не прочитан – сказано', { skip: WIN && 'нужен Linux' }, async () => {
  const b = bench();
  const file = path.join(b.root, 'os-release');
  put(file, 'PRETTY_NAME="Astra Linux 1.8"\nID=astra\nVERSION_ID=1.8_x86-64\n');
  const astra = { platform: 'linux', arch: process.arch, id: 'astra', version: '1.8_x86-64' };
  const rows = await run(b, { deps: { osRelease: file, glibc: () => '2.36', verified: [astra] } });
  expectRow(rows, 'system', 'INFO', /OS: Astra Linux 1\.8, kernel .*, glibc 2\.36\./);
  expectRow(rows, 'platform', 'OK');
  expectRow(await run(b, { deps: { osRelease: path.join(b.root, 'none'), glibc: () => '' } }), 'system', 'INFO', /none not read \(ENOENT\).*glibc not found/);
});

// ---------------------------------------------------------------- служебная папка

test('служебная папка: вместо неё файл – FAIL и совет про --home', async () => {
  const b = bench();
  put(b.home, 'x');
  const got = expectRow(await run(b), 'home', 'FAIL', /is not a folder/);
  assert.deepEqual(got.fix, ['Without administrator rights, use a separate stand in a new folder: npx local-triage --home <new folder>']);
});

test('служебная папка недоступна на запись – FAIL, папка выше закрыта – тоже', { skip: WIN && 'на Windows – следующий тест' }, async () => {
  const b = bench();
  fs.mkdirSync(b.at('logs'), { recursive: true });
  fs.chmodSync(b.at('logs'), 0o500);
  const own = expectRow(await run(b), 'home', 'FAIL', /access to .*logs denied \(EACCES\)/);
  assert.equal(own.fix[0], `chmod -R u+rwX ${b.home}`);
  fs.chmodSync(b.at('logs'), 0o700);
  const uid = process.getuid();
  const other = expectRow(await run(b, { deps: { uid: uid + 1 } }), 'home', 'FAIL', new RegExp(`belongs to another user \\(${uid ? `uid ${uid}` : 'root'}\\)`));
  assert.equal(other.fix[0], `sudo chown -R "$(id -u):$(id -g)" ${b.home}`);
  assert.match(other.fix[1], /--home <new folder>/);
  const shut = path.join(b.root, 'shut');
  fs.mkdirSync(shut, { mode: 0o500 });
  const above = expectRow(await run(b, { opts: { home: path.join(shut, 'home') } }), 'home', 'FAIL', /cannot be used: access to .*shut denied/);
  assert.equal(above.fix.length, 1, 'владельца чужой папки выше менять не советуем');
});

test('служебная папка закрыта списком доступа Windows – FAIL', { skip: !WIN && 'нужна Windows' }, async () => {
  const b = bench();
  fs.mkdirSync(b.at('pg'), { recursive: true });
  const acl = (...args) => assert.equal(spawnSync('icacls', [b.at('pg'), ...args], { windowsHide: true }).status, 0);
  acl('/deny', `${os.userInfo().username}:(WD,AD)`);
  try {
    const got = expectRow(await run(b), 'home', 'FAIL', /access to .*pg denied \(EPERM\)/);
    assert.doesNotMatch(got.fix.join(' '), /chown|chmod/);
  } finally {
    acl('/remove:d', os.userInfo().username);
  }
  expectRow(await run(b), 'home', 'OK');
});

test('обычный запуск в недоступную папку: отказ называет папку и ту же команду', { skip: WIN && 'команда – для Linux и macOS' }, () => {
  const dir = path.join(bench().root, 'shut home');
  fs.mkdirSync(dir, { mode: 0o500 });
  assert.throws(() => paths.resolveHome({ override: dir }), (e) => e instanceof paths.StandError && e.message.includes(`chmod -R u+rwX '${dir}'`) && /--home <new folder>/.test(e.message));
});

test('право на запись и советы: владелец, права, папка выше – без sudo', () => {
  const dir = bench().root;
  assert.deepEqual([paths.writeAccess(dir).exists, paths.writeAccess(dir).code, paths.writeAccess(dir).at], [true, '', dir]);
  const missing = paths.writeAccess(path.join(dir, 'a', 'b'));
  assert.deepEqual([missing.exists, missing.code, missing.at], [false, '', dir]);
  const other = 'Without administrator rights, use a separate stand in a new folder: npx local-triage --home <new folder>';
  const advise = (access, me) => paths.accessAdvice({ at: '/srv/my home', exists: true, code: 'EACCES', uid: 1000, ...access }, me);
  assert.deepEqual(advise({}, 1000), ["chmod -R u+rwX '/srv/my home'", other]);
  assert.deepEqual(advise({ uid: 0 }, 1000), ['sudo chown -R "$(id -u):$(id -g)" \'/srv/my home\'', other]);
  assert.deepEqual(advise({}, 0), ['sudo chown -R "$(id -u):$(id -g)" \'/srv/my home\'', other]);
  for (const [access, me] of [[{ exists: false, uid: 0 }, 1000], [{ code: 'ENOTDIR' }, 1000], [{}, -1], [{ code: 'EROFS' }, 1000], [{ uid: -1 }, 1000]]) {
    assert.deepEqual(advise(access, me), [other]);
  }
  const reason = (uid, me) => paths.accessReason({ at: '/x', code: 'EACCES', uid }, me);
  assert.deepEqual([reason(0, 5), reason(7, 5), reason(5, 5), reason(-1, 5), reason(0, -1), reason(5, 0)],
    ['folder /x belongs to another user (root)', 'folder /x belongs to another user (uid 7)', 'access to /x denied (EACCES)', 'access to /x denied (EACCES)',
      'access to /x denied (EACCES)', 'folder /x belongs to another user (uid 5)']);
});

test('путь с буквами не из латиницы: до первого запуска – что он выберет, потом – какая папка вместо неё', { skip: !WIN && 'нужна Windows' }, async () => {
  const b = bench();
  const home = path.join(b.root, 'Папка');
  expectRow(await run(b, { opts: { home } }), 'home', 'INFO', /does not exist yet\. The path contains non-Latin letters: the first start will use its short name or, if there is none, the folder .:\\local-triage-/);
  // какую из двух папок возьмёт запуск, неизвестно: пробуют порты обеих, FAIL – только если заняты оба
  const own = paths.lockPortOf(home, 'win32');
  const { fallback } = paths.resolveHome({ override: home, readOnly: true, env: { APPDATA: b.root } });
  const spare = paths.lockPortOf(fallback, 'win32');
  const at = { own: `${own} (if the start uses the folder ${home}): `, spare: `${spare} (if the start uses the folder ${fallback}): ` };
  /** Строки о служебном порте: метка и чья папка; у WARN и FAIL есть, что сделать. */
  const level = async (codes, states = {}) => (await run(b, { opts: { home }, deps: { ...shut(codes), status: async (port) => ({ state: states[port] || 'free', status: { home: 'C:\\other' } }) } }))
    .filter((r) => r.id === 'service-port').map((r) => {
      assert.equal(['WARN', 'FAIL'].includes(r.level), r.fix.length > 0 && r.fix.every(Boolean), r.text);
      return [r.level, Object.keys(at).find((k) => r.text.startsWith(`Service port ${at[k]}`)) || r.text];
    });
  assert.deepEqual(await level({}), [['OK', `Service port ${own} is free`]]);
  assert.deepEqual(await level({ [own]: 'EACCES' }), [['WARN', 'own']]);
  assert.deepEqual(await level({ [spare]: 'EACCES' }), [['WARN', 'spare']]);
  assert.deepEqual(await level({ [own]: 'EACCES', [spare]: 'EACCES' }), [['FAIL', 'own'], ['FAIL', 'spare']]);
  // порт отвечает: у каждой папки – свой ответ
  assert.deepEqual(await level({}, { [own]: 'foreign' }), [['WARN', 'own']]);
  assert.deepEqual(await level({}, { [spare]: 'foreign' }), [['WARN', 'spare']]);
  assert.deepEqual(await level({}, { [spare]: 'ours' }), [['WARN', 'spare']]);
  assert.deepEqual(await level({}, { [own]: 'busy' }), [['INFO', 'own']]);
  assert.deepEqual(await level({}, { [own]: 'foreign', [spare]: 'busy' }), [['WARN', 'own'], ['INFO', 'spare']]);
  assert.deepEqual(await level({ [spare]: 'EACCES' }, { [own]: 'foreign' }), [['FAIL', 'own'], ['FAIL', 'spare']]);
  // --port, равный служебному порту одной из папок
  for (const [port, which] of [[own, 'own'], [spare, 'spare']]) {
    const { text } = expectRow(await run(b, { opts: { home, port } }), 'port-next', 'WARN');
    assert.equal(text, `App port ${at[which]}this is the service port of the stand itself, and with --port the stand will not start`);
  }
  assert.ok(!fs.existsSync(home));
  fs.mkdirSync(home);
  expectRow(await run(b, { opts: { home } }), 'home', 'OK', /\(instead of .*Папка: that path contains non-Latin letters\)/);
  const kept = paths.resolveHome({ override: home, env: { SystemDrive: b.root }, short: () => '' });
  assert.equal(kept.how, 'fallback');
  assert.ok(fs.existsSync(home), 'прежняя пустая папка не удаляется');
});

test('stand.json: нет, повреждён, закрыт – три разных ответа', async () => {
  const b = bench();
  fs.mkdirSync(b.home);
  assert.equal((await run(b)).some((r) => r.id === 'stand'), false);
  for (const text of ['{', '[]', '{"phase":"odd"}', 'null']) {
    put(b.at('stand.json'), text);
    expectRow(await run(b), 'stand', 'WARN', /is damaged/);
  }
  b.stand();
  // причина: требование изменилось – с нечитаемым stand.json запуск теперь останавливается, поэтому FAIL, а не WARN
  const shut = await denied(b.at('stand.json'), () => run(b));
  expectRow(shut, 'stand', 'FAIL', /exists but cannot be read \(EACCES\): .* the start will stop$/);
  assert.equal(shut.filter((r) => r.text.includes('stand.json')).length, 1, 'об одном файле – одна строка');
  // привязка папки кода не прочитана – запуск тоже остановится
  const mark = b.at('pg', 'data', 'local-triage.code-dir');
  put(mark, 'x');
  expectRow(await denied(mark, () => run(b), ['readFileSync'], 'EIO'), 'code', 'FAIL', /local-triage\.code-dir cannot be read \(EIO\)/);
});

test('место: меньше 2 ГБ – WARN с размером копий базы, ровно 2 – OK, не узнать – WARN', async () => {
  const b = bench();
  const free = (bytes) => ({ statfs: () => ({ bavail: bytes, bsize: 1 }) });
  expectRow(await run(b, { deps: free(2147483648) }), 'disk', 'OK', /2\.0 GB, about 2 GB needed$/);
  expectRow(await run(b, { deps: free(2147483647) }), 'disk', 'WARN', /1\.9 GB/);
  fs.mkdirSync(b.at('pg', 'backups'), { recursive: true });
  const base = b.at('pg', 'backups', 'copy', 'base');
  put(base, '');
  const { lstatSync } = fs; // 1,5 ГБ – подменой размера, а не файлом
  fs.lstatSync = (file, ...rest) => (file === base ? { size: 1610612736 } : lstatSync(file, ...rest));
  let rows;
  try { rows = await run(b, { deps: free(5) }); } finally { fs.lstatSync = lstatSync; }
  const got = expectRow(rows, 'disk', 'WARN', /database copies in pg\/backups – 1\.5 GB/);
  assert.match(got.fix.join('\n'), /do not advise deleting the database copies.*Restore the database from before the update/);
  expectRow(await run(b, { deps: { statfs: () => { throw Object.assign(new Error('x'), { code: 'EIO' }); } } }), 'disk', 'WARN', /Could not determine .*EIO/);
});

test('папка uv на другом диске – своя строка: меньше 2 ГБ – WARN, достаточно – OK; на одном диске строки нет', async () => {
  const b = bench();
  fs.mkdirSync(b.home);
  const uv = path.join(b.root, 'uv');
  fs.mkdirSync(uv);
  const GB = 2 ** 30;
  const go = async (uvBytes, otherDisk = true) => {
    const { statSync } = fs;
    fs.statSync = (file, ...rest) => {
      const stat = statSync(file, ...rest);
      return otherDisk && file === uv ? Object.assign(Object.create(Object.getPrototypeOf(stat)), stat, { dev: stat.dev + 1 }) : stat;
    };
    try { return await run(b, { deps: { statfs: (place) => ({ bavail: place === uv ? uvBytes : 7 * GB, bsize: 1 }) } }); } finally { fs.statSync = statSync; }
  };
  const low = await go(2 * GB - 1);
  expectRow(low, 'disk-uv', 'WARN', /^Free space on the disk of the uv folder: 1\.9 GB, about 2 GB needed$/);
  expectRow(low, 'disk', 'OK', /the home folder: 7\.0 GB/);
  expectRow(await go(2 * GB), 'disk-uv', 'OK', /the uv folder: 2\.0 GB/);
  assert.equal((await go(1, false)).some((r) => r.id === 'disk-uv'), false);
});

test('служебная папка и папка uv закрыты для входа на своих дисках – место всё равно их, а не диска папки выше', async () => {
  const b = bench();
  const asked = new Set();
  await run(b, { deps: { statfs: (place) => { asked.add(place); return { bavail: 9, bsize: 2 ** 30 }; } } });
  assert.deepEqual([...asked], [b.root], 'папки ещё нет – место узнаётся по ближайшей существующей');
  fs.mkdirSync(b.home);
  const uv = path.join(b.root, 'uv');
  fs.mkdirSync(uv);
  const free = { [b.root]: 9, [b.home]: 5, [uv]: 1 };
  const { statSync, accessSync } = fs;
  fs.statSync = (file, ...rest) => {
    const stat = statSync(file, ...rest);
    return [b.home, uv].includes(file) ? Object.assign(Object.create(Object.getPrototypeOf(stat)), stat, { dev: stat.dev + free[file] }) : stat;
  };
  fs.accessSync = (file, ...rest) => { if ([b.home, uv].includes(file)) throw Object.assign(new Error('x'), { code: 'EACCES' }); return accessSync(file, ...rest); };
  let rows;
  try { rows = await run(b, { deps: { statfs: (place) => ({ bavail: free[place], bsize: 2 ** 30 }) } }); } finally { Object.assign(fs, { statSync, accessSync }); }
  expectRow(rows, 'disk', 'OK', /the home folder: 5\.0 GB/);
  expectRow(rows, 'disk-uv', 'WARN', /the uv folder: 1\.0 GB/);
});

test('папка кода: на Windows запас меньше нуля – WARN, иначе INFO', async () => {
  const b = bench();
  expectRow(await run(b, { opts: { codeDir: path.join(b.root, 'c'.repeat(200)) } }), 'code', WIN ? 'WARN' : 'INFO');
});

// ---------------------------------------------------------------- Python

test('Python: каждый путь установки – своя строка; нечем запустить установщик – FAIL', async () => {
  const b = bench();
  const of = async (machine, deps) => row(await run(b, { machine, deps }), 'python');
  assert.match((await of({})).text, /installed by uv 0\.11\.19 \(\/tools\/uv(\.exe)?\), which will download Python 3\.12\.$/);
  b.managed();
  assert.match((await of({})).text, /installed by uv 0\.11\.19 \(\/tools\/uv(\.exe)?\)\.$/);
  assert.match((await of({ uv: false, system: [] })).text, /system Python 3\.12: \/usr\/bin\/python3\.12$/);
  const partial = await of({ uv: false, system: ['sqlite3', 'ensurepip'] });
  assert.equal(partial.level, 'INFO');
  assert.match(partial.text, /python3\.12 is not suitable: modules sqlite3, ensurepip are missing\. The start will download uv/);
  fs.rmSync(path.join(b.root, 'uv'), { recursive: true }); // дальше – без Python, который скачал uv
  assert.match((await of({ system: ['venv', 'ensurepip'] })).text, /installed by uv 0\.11\.19 \(\/tools\/uv(\.exe)?\)\.$/);
  assert.match((await of({ system: ['ssl', 'ensurepip'] })).text, /, which will download Python 3\.12\. The system Python \/usr\/bin\/python3\.12 is not suitable: module ssl is missing\.$/);
  assert.match((await of({ uv: false, system: ['ensurepip'] })).text, /The start will download uv with its installer$/);
  assert.match((await of({ uv: false, system: ['zlib'] })).text, /The start will download uv with its installer, and uv will download Python$/);
  const none = await run(b, { machine: { uv: false }, deps: { which: () => '' } });
  const fail = expectRow(none, 'python', 'FAIL', WIN ? /powershell\.exe not found/ : /curl, sh not found/);
  assert.match(fail.fix[0], WIN ? /python\.org/ : /curl, sh and access to astral\.sh/);
});

test('системный Python: нет любого из нужных модулей – не подходит, модуль назван', async () => {
  const b = bench();
  for (const name of ['ssl', 'sqlite3', 'zlib', 'venv', 'ensurepip']) {
    expectRow(await run(b, { machine: { uv: false, system: [name] } }), 'python', 'INFO', new RegExp(`is not suitable: module ${name} is missing\\. The start will download uv`));
  }
});

test('uv и разные Python 3.12: какой он возьмёт, не установлено – GitHub не объявляется ни нужным, ни лишним', async () => {
  const b = bench();
  const second = WIN ? 'python' : 'python3';
  const [NO_SSL, NO_PIP, FULL] = [['/a/python', ['ssl']], ['/b/python', ['ensurepip']], ['/b/python', []]];
  const of = async (one, two, machine = {}) => {
    const rows = await run(b, { opts: { network: true }, machine: { pythons: { 'python3.12': one, [second]: two }, ...machine }, deps: { probe: async () => ({ code: 'ENOTFOUND', message: 'x' }) } });
    const github = rows.find((r) => r.id.includes('github.com/astral-sh'));
    return { rows, python: row(rows, 'python').text, github: [github.level, github.fix[0]] };
  };
  const UNKNOWN = ['WARN', 'Whether this address is needed is not known: uv may pick the incomplete Python /a/python (module ssl is missing) and then download its own.'];
  const USELESS = ['WARN', 'This address is not needed to install Python on this computer.'];
  for (const [one, two] of [[NO_SSL, NO_PIP], [NO_PIP, NO_SSL], [NO_SSL, FULL], [FULL, NO_SSL]]) {
    const got = await of(one, two);
    assert.deepEqual(got.github, UNKNOWN, JSON.stringify([one, two]));
    assert.match(got.python, /\/tools\/uv(\.exe)?\)\. The system Python \/a\/python is not suitable: module ssl is missing\. A suitable one was also found\. Which one uv will pick is not known: after the incomplete one it will download its own Python 3\.12\.$/);
    assert.equal(got.rows.some((r) => r.id === 'python-managed'), false);
  }
  assert.deepEqual((await of(NO_PIP, ['/c/python', ['venv']])).github, USELESS);
  assert.equal((await of(NO_SSL, ['/c/python', ['zlib']])).github[0], 'FAIL');
  const pip = await of(NO_SSL, FULL, { uv: false }); // окружение соберёт полный системный Python, uv не участвует
  assert.deepEqual([pip.github, pip.python], [USELESS, 'The environment will be built with the system Python 3.12: /b/python']);
  const none = await of(NO_SSL, NO_PIP, { uv: false });
  assert.equal(none.github[0], 'FAIL', 'сам uv скачивается оттуда же');
  assert.match(none.python, /The start will download uv with its installer; whether uv will also download Python is not known$/);
  const dir = path.join(b.root, 'uv', 'python');
  b.managed();
  const shut = await denied(dir, () => of(NO_SSL, FULL), ['readdirSync']);
  assert.match(shut.github[1], /not known: folder .*python cannot be read \(EACCES\)/);
  assert.equal(row(shut.rows, 'python-managed').level, 'WARN');
  assert.doesNotMatch(shut.python, /A suitable one/);
  const own = await of(NO_SSL, FULL); // uv берёт свой, уже скачанный
  assert.deepEqual(own.github, USELESS);
  assert.doesNotMatch(own.python, /not known/);
});

test('папка Python от uv: нет – uv скачает, закрыта – WARN «не установлено», а GitHub не назначается нужным', async () => {
  const b = bench();
  const dir = path.join(b.root, 'uv', 'python');
  const down = { opts: { network: true }, deps: { probe: async () => ({ code: 'ENOTFOUND', message: 'x' }) } };
  const github = (rows) => rows.find((r) => r.id.includes('github.com/astral-sh'));
  const absent = await run(b, down);
  assert.equal(absent.some((r) => r.id === 'python-managed'), false);
  assert.equal(github(absent).level, 'FAIL');
  b.managed();
  const shut = await denied(dir, () => run(b, down), ['readdirSync']);
  const got = expectRow(shut, 'python-managed', 'WARN', /python, where uv installs Python, cannot be read \(EACCES\): whether it will download Python 3\.12 is not known$/);
  assert.doesNotMatch(got.fix.join(' '), /--home/, 'новая служебная папка закрытую папку uv не откроет');
  assert.doesNotMatch(row(shut, 'python').text, /will download Python/);
  assert.equal(github(shut).level, 'WARN');
  assert.match(github(shut).fix[0], /not known: folder .*python cannot be read \(EACCES\)/);
  const { uid } = fs.statSync(dir);
  const mine = await denied(dir, () => run(b, { deps: { uid } }), ['readdirSync']);
  assert.match(row(mine, 'python-managed').fix[0], /^chmod -R u\+rwX .*python'?$/);
  const alien = await denied(dir, () => run(b, { deps: { uid: uid + 1 } }), ['readdirSync']);
  assert.match(row(alien, 'python-managed').fix[0], /^sudo chown -R .*python'?$/);
  const noUv = await denied(dir, () => run(b, { machine: { uv: false } }), ['readdirSync']);
  assert.match(row(noUv, 'python').text, /The start will download uv with its installer$/);
  for (const extra of [{ machine: { uv: false, system: [] } }, {}]) { // Python есть – папка uv не нужна
    if (!extra.machine) b.environment();
    assert.equal((await denied(dir, () => run(b, extra), ['readdirSync'])).some((r) => r.id === 'python-managed'), false);
  }
});

test('Python от uv: пустая папка с подходящим именем – не Python, неисправный назван, рабочий найден', async () => {
  const b = bench();
  const down = { opts: { network: true }, deps: { probe: async () => ({ code: 'ENOTFOUND', message: 'x' }) } };
  const github = (rows) => rows.find((r) => r.id.includes('github.com/astral-sh'));
  const missing = async (what) => {
    const rows = await run(b, down);
    assert.match(row(rows, 'python').text, /which will download Python 3\.12\.$/, what);
    assert.deepEqual([github(rows).level, rows.some((r) => r.id === 'python-managed')], ['FAIL', false], what);
  };
  const empty = b.managed('cpython-3.12.13-x', null);
  await missing('папка пуста');
  put(path.join(empty, 'other'));
  await missing('интерпретатора нет');
  b.managed('cpython-3.13.3-x');
  await missing('другая версия');
  put(path.join(b.root, 'uv', 'python', 'cpython-3.12.1-file'));
  await missing('файл вместо папки');
  const calls = [];
  const dir = b.managed('cpython-3.12.5-x');
  const file = path.join(dir, ...(WIN ? ['python.exe'] : ['bin', 'python3.12']));
  const good = await run(b, { ...down, calls });
  assert.match(row(good, 'python').text, /installed by uv 0\.11\.19 \(\/tools\/uv(\.exe)?\)\.$/);
  assert.equal(github(good).level, 'WARN');
  assert.ok(calls.some((c) => /^python/.test(c[0]) && c.includes('-B')), 'проба файлов не создаёт');
  // упал сам: uv 0.11.19 на таком останавливается (сверено запуском)
  for (const machine of [{ crash: 'SIGSEGV' }, { crash: 'SIGSEGV', system: [] }]) {
    const rows = await run(b, { ...down, machine });
    const got = expectRow(rows, 'python-managed', 'WARN');
    assert.equal(got.text, `Python 3.12 installed by uv does not start: ${file}. uv may stop at it`);
    assert.deepEqual(got.fix, [`Delete the folder ${dir}: uv will install this Python again.`]);
    assert.doesNotMatch(row(rows, 'python').text, /will download Python/);
    assert.deepEqual([github(rows).level, github(rows).fix[0]], ['WARN', `Whether this address is needed is not known: Python ${file} does not start.`]);
  }
  // окружение соберёт системный Python – папка uv не участвует
  assert.equal((await run(b, { machine: { uv: false, system: [], crash: 'SIGSEGV' } })).some((r) => r.id === 'python-managed'), false);
  // интерпретатор закрыт – не «нет»; рабочий рядом с закрытым – найден
  expectRow(await denied(file, () => run(b), ['statSync']), 'python-managed', 'WARN', /cannot be read \(EACCES\)/);
  b.managed('cpython-3.12.9-x');
  assert.equal((await denied(file, () => run(b), ['statSync'])).some((r) => r.id === 'python-managed'), false);
});

test('Python от uv неполный: модуль назван, готовым он не считается', async () => {
  const b = bench();
  const dir = b.managed();
  const file = path.join(dir, ...(WIN ? ['python.exe'] : ['bin', 'python3.12']));
  const down = { opts: { network: true }, deps: { probe: async () => ({ code: 'ENOTFOUND', message: 'x' }) } };
  for (const name of ['ssl', 'sqlite3', 'zlib']) {
    const rows = await run(b, { ...down, machine: { lacking: [name] } });
    const got = expectRow(rows, 'python-managed', 'WARN');
    assert.equal(got.text, `Python 3.12 installed by uv is incomplete: ${file} (module ${name} is missing). The installation may stop at it`);
    assert.deepEqual(got.fix, [`Delete the folder ${dir}: uv will install this Python again.`]);
    const github = rows.find((r) => r.id.includes('github.com/astral-sh'));
    assert.deepEqual([github.level, github.fix[0]], ['WARN', `Whether this address is needed is not known: Python ${file} (module ${name} is missing) is incomplete.`]);
  }
  assert.equal((await run(b, { machine: { lacking: ['venv', 'ensurepip'] } })).some((r) => r.id === 'python-managed'), false, 'uv они не нужны');
  b.managed('cpython-3.12.1-full');
  assert.equal((await run(b)).some((r) => r.id === 'python-managed'), false);
  lib('lang').setLang('ru');
  try { assert.match(row(await run(b, { machine: { lacking: ['zlib'] } }), 'python-managed').text, /^Python 3\.12, который поставил uv, неполный: .*zlib/); } finally { lib('lang').setLang('en'); }
});

test('системный Python не загрузил модуль – названа причина, а не «модуля нет», на двух языках', async () => {
  const b = bench();
  const says = async (machine) => row(await run(b, { machine: { pythons: { [WIN ? 'py' : 'python3.12']: ['/x/python3.12', ['zlib'], { ssl: 'EACCES' }] }, ...machine } }), 'python').text;
  for (const uv of [true, false]) {
    assert.ok((await says({ uv })).includes(' The system Python /x/python3.12 is not suitable: module zlib is missing; module ssl could not be loaded (EACCES).'), await says({ uv }));
  }
  lib('lang').setLang('ru');
  try {
    assert.ok((await says({})).includes(' Системный Python /x/python3.12 не подходит: нет модуля zlib; модуль ssl не загрузился (EACCES).'), await says({}));
  } finally { lib('lang').setLang('en'); }
});

test('Python от uv проверить не удалось – причина названа, удалять его не советуем', async () => {
  const b = bench();
  const dir = b.managed();
  const file = path.join(dir, ...(WIN ? ['python.exe'] : ['bin', 'python3.12']));
  const down = { opts: { network: true }, deps: { probe: async () => ({ code: 'ENOTFOUND', message: 'x' }) } };
  // причина: требование изменилось – о другой версии и об остановленной пробе «не запускается» больше не говорится
  for (const [machine, why] of [[{ unstarted: 'EACCES' }, 'EACCES'], [{ crash: 'SIGKILL' }, 'SIGKILL'], [{ crash: 'SIGTERM' }, 'SIGTERM'], [{ managed: '3.13' }, 'answered as Python 3.13'],
    [{ unread: { ssl: 'EACCES' } }, 'module ssl could not be loaded (EACCES)'], [{ unread: { sqlite3: 'EIO' } }, 'module sqlite3 could not be loaded (EIO)']]) {
    const rows = await run(b, { ...down, machine });
    const got = expectRow(rows, 'python-managed', 'WARN');
    assert.equal(got.text, `Python 3.12 installed by uv could not be checked: ${file} (${why}). Whether it works is not known`);
    assert.deepEqual(got.fix, ['Run the check again: npx local-triage --doctor. If it happens again, show this output to your teacher.']);
    assert.equal(rows.find((r) => r.id.includes('github.com/astral-sh')).fix[0], `Whether this address is needed is not known: Python ${file} could not be checked (${why}).`);
    assert.doesNotMatch(row(rows, 'python').text, /will download Python/);
    lib('lang').setLang('ru');
    try { assert.doesNotMatch(JSON.stringify(row(await run(b, { machine }), 'python-managed')), /[Уу]далите/); } finally { lib('lang').setLang('en'); }
  }
});

test('программы запускаются из существующей открытой папки: файл или закрытая папка на месте --home исправный Python не портит', async () => {
  const b = bench();
  b.managed();
  const seen = new Set();
  const start = programs().run;
  const strict = async (file, args, how) => {
    if (how && how.cwd) {
      seen.add(how.cwd);
      if (!fs.statSync(how.cwd).isDirectory()) return { ...answer('', -1), error: Object.assign(new Error('x'), { code: 'ENOTDIR' }) };
    }
    return start(file, args);
  };
  const go = () => run(b, { deps: { run: strict } });
  put(b.home, 'x');
  const rows = await go();
  expectRow(rows, 'home', 'FAIL');
  assert.equal(rows.some((r) => r.id === 'python-managed'), false);
  assert.match(row(rows, 'python').text, /installed by uv 0\.11\.19 \(\/tools\/uv(\.exe)?\)\.$/);
  assert.deepEqual([...seen], [b.root]);
  fs.rmSync(b.home);
  fs.mkdirSync(b.home);
  seen.clear();
  await go();
  assert.deepEqual([...seen], [b.home]);
  seen.clear();
  await denied(b.home, go, ['accessSync']);
  assert.deepEqual([...seen], [b.root]);
});

test('на месте папки Python от uv файл – он назван, «uv скачает Python» не обещано', async () => {
  const b = bench();
  const dir = path.join(b.root, 'uv', 'python');
  put(dir, 'x');
  const rows = await run(b);
  const got = expectRow(rows, 'python-managed', 'WARN');
  assert.equal(got.text, `${dir} is a file, but a folder must be here: whether uv will download Python 3.12 is not known`);
  assert.deepEqual(got.fix, ['Rename this file or move it elsewhere and start the stand again.']);
  assert.doesNotMatch(row(rows, 'python').text, /will download Python/);
});

test('папка Python от uv: сбой диска – совет перезагрузить, а не вернуть права', async () => {
  const b = bench();
  b.managed();
  const dir = path.join(b.root, 'uv', 'python');
  const { uid } = fs.statSync(dir);
  for (const me of [uid, uid + 1, -1]) {
    const got = expectRow(await denied(dir, () => run(b, { deps: { uid: me } }), ['readdirSync'], 'EIO'), 'python-managed', 'WARN', /cannot be read \(EIO\)/);
    assert.deepEqual(got.fix, ['This is a disk read failure, not a permissions problem: restart the computer and start the stand again. If it happens again, show this message to your teacher.']);
  }
  assert.deepEqual(row(await denied(dir, () => run(b, { deps: { uid: -1 } }), ['readdirSync']), 'python-managed').fix, ['Restore your permission to read this folder.']);
});

test('готовое окружение берётся без установщика; не импортируется или задан --reinstall – нет', async () => {
  const b = bench();
  b.environment();
  expectRow(await run(b, { machine: { uv: false }, deps: { which: () => '' } }), 'python', 'INFO', /already installed/);
  expectRow(await run(b, { machine: { uv: false, imports: 1 }, deps: { which: () => '' } }), 'python', 'FAIL');
  expectRow(await run(b, { machine: { uv: false }, opts: { reinstall: true }, deps: { which: () => '' } }), 'python', 'FAIL');
});

test('отметка installed.json: прежняя без новых полей, повреждённая и закрытая', async () => {
  const b = bench();
  b.environment({ uv: undefined, base_python: undefined, via: 'pip' });
  expectRow(await run(b), 'python-installed', 'INFO', /built with pip; base Python folder – \/base\/python\/bin/);
  const { marker, venv } = python.places(b.home, APP);
  fs.rmSync(path.join(venv, 'pyvenv.cfg'));
  expectRow(await run(b), 'python-installed', 'INFO', /pyvenv\.cfg not read \(ENOENT\)/);
  // причина: требование изменилось – с нечитаемой отметкой запуск теперь останавливается, поэтому FAIL; с --reinstall она не читается
  const shut = await denied(marker, () => run(b));
  expectRow(shut, 'python-installed', 'FAIL', /cannot be read \(EACCES\)/);
  expectRow(shut, 'python', 'INFO');
  expectRow(await denied(marker, () => run(b, { opts: { reinstall: true } })), 'python-installed', 'WARN');
  put(marker, '{');
  expectRow(await run(b), 'python-installed', 'WARN', /is damaged/);
  // папка на месте отметки: переустановка её не удалит, поэтому FAIL и с --reinstall
  fs.rmSync(marker);
  fs.mkdirSync(marker);
  for (const reinstall of [false, true]) {
    const got = expectRow(await run(b, { opts: { reinstall } }), 'python-installed', 'FAIL', /installed\.json cannot be read \(EISDIR\)$/);
    assert.deepEqual(got.fix, ['This is a folder, but a regular file is needed: rename the folder or put the file back in its place.']);
  }
});

test('отметка о копии приложения: папка на её месте – FAIL всегда, закрытая – только если запуск её прочитает', async () => {
  const b = bench();
  const mark = b.at(APP, 'app-root.json');
  const copy = b.at(APP, 'app-root');
  const has = async (reinstall = false) => (await run(b, { opts: { reinstall } })).filter((r) => r.id === 'app-root').map((r) => r.level);
  assert.deepEqual(await has(), []);
  put(mark, '{}');
  assert.deepEqual(await has(), []);
  // причина: требование уточнено – без самой копии запуск отметку не читает, а заменяет
  assert.deepEqual([await denied(mark, () => has()), await denied(mark, () => has(true))], [[], []]);
  fs.mkdirSync(copy);
  expectRow(await denied(mark, () => run(b)), 'app-root', 'FAIL', /app-root\.json cannot be read \(EACCES\)$/);
  assert.deepEqual(await denied(mark, () => has(true)), []);
  fs.rmSync(mark);
  fs.mkdirSync(mark);
  assert.deepEqual([await has(), await has(true)], [['FAIL'], ['FAIL']]);
  fs.rmSync(copy, { recursive: true });
  assert.deepEqual([await has(), await has(true)], [['FAIL'], ['FAIL']]);
  fs.rmSync(mark, { recursive: true });
  // есть ли сама копия, не установить – запуск остановится и с --reinstall
  for (const reinstall of [false, true]) {
    const got = expectRow(await denied(copy, () => run(b, { opts: { reinstall } }), ['statSync'], 'EIO'), 'app-root', 'FAIL', /The app copy .*app-root cannot be read \(EIO\)$/);
    assert.match(got.fix[0], /^This is a disk read failure/);
  }
});

/** Чтение file срывается один раз, дальше проходит. */
async function once(file, fn, code = 'EIO') {
  const real = fs.readFileSync;
  let left = 1;
  fs.readFileSync = (target, ...rest) => {
    if (left && path.resolve(String(target)) === path.resolve(file)) { left -= 1; throw Object.assign(new Error(code), { code }); }
    return real(target, ...rest);
  };
  try { return await fn(); } finally { fs.readFileSync = real; assert.equal(left, 0, `${file} не читался`); }
}

test('отметка installed.json: разовый сбой чтения не теряется, а установка заново не обещана', async () => {
  const b = bench().installed();
  const { marker } = python.places(b.home, APP);
  const down = { opts: { network: true }, deps: { probe: async () => ({ code: 'ENOTFOUND', message: 'x' }) } };
  // адреса записаны здесь: семь строк и у готового окружения, и при нечитаемой отметке
  const NET = ['https://registry.npmjs.org', `https://astral.sh/uv/0.11.19/install.${WIN ? 'ps1' : 'sh'}`, 'https://github.com/astral-sh/python-build-standalone/releases',
    'https://pypi.org/simple/fastapi', 'https://files.pythonhosted.org', 'https://codeload.github.com', 'https://api.deepseek.com'].map((url) => [`net:${url}`, 'WARN']);
  const net = (all) => all.filter((r) => r.id.startsWith('net:')).map((r) => [r.id, r.level]);
  const WHY = 'Whether this address is needed is not known: the Python installation mark could not be read (EIO).';
  assert.deepEqual(net(await run(b, down)), NET);
  const rows = await once(marker, () => run(b, down));
  assert.deepEqual(net(rows), NET);
  expectRow(rows, 'python-installed', 'FAIL', /cannot be read \(EIO\)/);
  const got = expectRow(rows, 'python', 'INFO');
  assert.equal(got.text, 'Python: whether the environment of this stand version is already installed is not known: the Python installation mark could not be read (EIO)');
  assert.equal(rows.find((r) => r.id.includes('github.com/astral-sh')).fix[0], WHY);
  // у запасного адреса uv причина та же, а не «понадобится, только если…»
  const spare = await once(marker, () => run(b, { ...down, machine: { uv: false, system: [] }, deps: { ...down.deps, env: { UV_INDEX_URL: 'https://uv.example/simple', APPDATA: b.root, XDG_DATA_HOME: b.root } } }));
  assert.equal(spare.find((r) => r.id.includes('uv.example')).fix[0], WHY);
  // с --reinstall отметка запуску не нужна: установка идёт заново
  const again = await once(marker, () => run(b, { ...down, opts: { network: true, reinstall: true } }));
  assert.match(row(again, 'python').text, /will be installed by uv|installed by uv/);
  assert.equal(again.find((r) => r.id.includes('pypi.org')).level, 'FAIL');
});

test('папка кода прошлого запуска – из stand.json: без ключа показана она, и файл читается один раз', async () => {
  const b = bench();
  const code = path.join(b.root, 'earlier', 'c'.repeat(150)); // длина видна и по запасу пути
  b.stand({ code_dir: code });
  const file = b.at('stand.json');
  const real = fs.readFileSync;
  let reads = 0;
  fs.readFileSync = (target, ...rest) => { if (target === file) reads += 1; return real(target, ...rest); };
  let rows;
  try { rows = await run(b, { opts: { codeDir: '' } }); } finally { fs.readFileSync = real; }
  const got = expectRow(rows, 'code', WIN ? 'WARN' : 'INFO');
  assert.ok(got.text.startsWith(`Code folder: ${code}`), got.text);
  assert.equal(reads, 1);
  // ключ главнее сохранённой папки. причина: требование изменилось – прежнюю базу с другой папкой кода запуск не откроет, и ключ
  // решает только вместе с --new-database
  assert.ok(row(await run(b, { opts: { newDatabase: true } }), 'code').text.startsWith(`Code folder: ${path.join(b.root, 'code')}`));
  expectRow(await run(b), 'code', 'FAIL', /^The code folder of this database is /);
});

test('файл стенда и настроек pip читается за проверку один раз: ответы строк не расходятся', async () => {
  const b = bench().installed();
  const pip = path.join(b.root, 'pip.conf');
  put(pip, '[global]\nproxy = http://px.example:1\n');
  const real = fs.readFileSync;
  const seen = {};
  fs.readFileSync = (target, ...rest) => { seen[String(target)] = (seen[String(target)] || 0) + 1; return real(target, ...rest); };
  try { await run(b, { opts: { network: true }, deps: { pipFiles: [pip], probe: async () => ({ status: 200 }) } }); } finally { fs.readFileSync = real; }
  const { marker } = python.places(b.home, APP);
  assert.deepEqual([b.at('stand.json'), marker, pip].map((file) => seen[file]), [1, 1, 1]);
  // прокси из общего файла pip виден обеим строкам: пути и адресу
  const only = { machine: { uv: false, system: [] }, opts: { network: true, reinstall: true }, deps: { pipFiles: [pip], probe: async () => ({ status: 200 }) } };
  const rows = await run(b, only);
  assert.match(row(rows, 'network').text, /Python packages – route not known: its settings file .*pip\.conf sets its own proxy/);
  assert.match(rows.find((r) => r.id.includes('pypi.org')).text, /^Not checked: .*By what route pip will go is not known/);
  // сбой stand.json назван один раз; строка о папке кода молчит, а не говорит «привязки нет»
  const broken = await once(b.at('stand.json'), () => run(b));
  expectRow(broken, 'stand', 'FAIL', /\(EIO\)/);
  assert.equal(broken.some((r) => r.id === 'code'), false);
});

// ---------------------------------------------------------------- PostgreSQL

test('пакет PostgreSQL: нет пакета или файла – FAIL; файл из pg-symlinks.json с источником – есть', async () => {
  const b = bench();
  const tool = path.join(b.native, 'bin', `pg_ctl${EXE}`);
  fs.rmSync(tool);
  expectRow(await run(b), 'pg-package', 'FAIL', new RegExp(`lacks files: bin.pg_ctl${EXE.replace('.', '\\.')}$`));
  const links = path.join(b.native, 'pg-symlinks.json');
  put(links, JSON.stringify([{ source: `native/lib/real${EXE}`, target: `native/bin/pg_ctl${EXE}` }]));
  expectRow(await run(b), 'pg-package', 'FAIL');
  put(path.join(b.native, 'lib', `real${EXE}`), 'x');
  expectRow(await run(b), 'pg-package', 'OK');
  const initdb = path.join(b.native, 'bin', `initdb${EXE}`);
  expectRow(await denied(initdb, () => run(b), ['statSync']), 'pg-package', 'FAIL', new RegExp(`package \\S+ has files that cannot be read: bin.initdb${EXE.replace('.', '\\.')} \\(EACCES\\)$`));
  fs.rmSync(path.join(b.packageDir, 'node_modules'), { recursive: true });
  const none = expectRow(await run(b), 'pg-package', 'FAIL', /^Package @embedded-postgres\/\S+ not found: the npm installation is incomplete \(the platform package was not downloaded\)$/);
  assert.match(none.fix[0], /^When running via npx: .*npm cache npx rm --force/);
});

test('пакет PostgreSQL: сведения о файле доступны, а сам он не читается – FAIL с именем файла', async () => {
  const b = bench();
  const [tool, real] = [path.join(b.native, 'bin', `pg_ctl${EXE}`), path.join(b.native, 'lib', `real${EXE}`)];
  const shut = (rel) => { // копирование такого файла остановит установку
    const got = expectRow(rows, 'pg-package', 'FAIL');
    assert.ok(got.text.endsWith(` has files that cannot be read: ${rel} (EACCES)`), got.text);
    assert.doesNotMatch(got.fix.join(' '), /npm cache/, 'пакет скачан, закрыт только файл');
  };
  let rows;
  for (const name of ['postgres', 'pg_ctl', 'initdb']) {
    rows = await denied(path.join(b.native, 'bin', name + EXE), () => run(b), ['openSync']);
    shut(path.join('bin', name + EXE));
  }
  fs.rmSync(tool);
  put(path.join(b.native, 'pg-symlinks.json'), JSON.stringify([{ source: `native/lib/real${EXE}`, target: `native/bin/pg_ctl${EXE}` }]));
  put(real, 'x');
  expectRow(await run(b), 'pg-package', 'OK');
  rows = await denied(real, () => run(b), ['openSync']);
  shut(path.join('lib', `real${EXE}`));
});

test('пакет PostgreSQL: закрытый файл при полной копии программ – WARN: запуск его не читает, --reinstall – читает', async () => {
  const b = bench().installed();
  const tool = path.join(b.native, 'bin', `pg_ctl${EXE}`);
  const links = path.join(b.native, 'pg-symlinks.json');
  const at = (opts = {}, calls = ['openSync'], file = tool) => denied(file, () => run(b, { opts }), calls);
  expectRow(await at(), 'pg-package', 'WARN', /cannot be read: bin.pg_ctl(\.exe)? \(EACCES\)\. The programs are already copied to the home folder: this does not prevent the stand from starting, but the copy cannot be rebuilt \(--reinstall\)$/);
  // причина: прежде запуск проверялся уже после снятия отказа; отказ действует и на полное чтение, и на копирование
  await denied(tool, () => assert.equal(pg.installBinaries(b.native, b.bin), false, 'запуск копию не пересобирает и закрытый файл не читает'), ['openSync', 'readFileSync', 'cpSync', 'copyFileSync']);
  expectRow(await at({ reinstall: true }), 'pg-package', 'FAIL', /\(EACCES\)$/);
  expectRow(await at({}, ['statSync']), 'pg-package', 'FAIL', /\(EACCES\)$/); // полна ли копия, без сведений о файле не сверить
  fs.rmSync(path.join(b.bin, 'bin', `initdb${EXE}`));
  expectRow(await at(), 'pg-package', 'FAIL', /\(EACCES\)$/);
  // описание ссылок копируется вместе с программами: закрытое остановит копирование, хотя все программы на месте
  put(links, '[]');
  expectRow(await run(b), 'pg-package', 'OK');
  expectRow(await at({}, ['readFileSync'], links), 'pg-package', 'FAIL', /has files that cannot be read: pg-symlinks\.json \(EACCES\)$/);
});

test('пакет PostgreSQL: программа закрыта на чтение настоящими правами – FAIL, как и отказ копирования', { skip: !WIN && process.getuid() === 0 && 'от root закрытых файлов нет' }, async () => {
  const b = bench();
  const tool = path.join(b.native, 'bin', `pg_ctl${EXE}`);
  const acl = (...args) => assert.equal(spawnSync('icacls', [tool, ...args], { windowsHide: true }).status, 0);
  if (WIN) acl('/deny', `${os.userInfo().username}:(RD)`); else fs.chmodSync(tool, 0o000);
  try {
    assert.ok(fs.statSync(tool).isFile());
    assert.throws(() => pg.installBinaries(b.native, path.join(b.root, 'copy')));
    expectRow(await run(b), 'pg-package', 'FAIL', new RegExp(`has files that cannot be read: bin.pg_ctl${EXE.replace('.', '\\.')} \\((EACCES|EPERM)\\)$`));
  } finally { if (WIN) acl('/remove:d', os.userInfo().username); else fs.chmodSync(tool, 0o644); }
  expectRow(await run(b), 'pg-package', 'OK');
});

test('пакеты PostgreSQL для каждой платформы – те и той версии, что скачивает npm по package.json', () => {
  const { optionalDependencies } = JSON.parse(fs.readFileSync(path.join(__dirname, '..', '..', 'package.json'), 'utf8'));
  const names = { 'win32 x64': '@embedded-postgres/windows-x64', 'linux x64': '@embedded-postgres/linux-x64', 'linux arm64': '@embedded-postgres/linux-arm64',
    'darwin arm64': '@embedded-postgres/darwin-arm64', 'darwin x64': '@embedded-postgres/darwin-x64' };
  assert.deepEqual(Object.keys(optionalDependencies).sort(), Object.values(names).sort());
  for (const [where, name] of Object.entries(names)) {
    assert.equal(pg.platformPackage(...where.split(' ')), name);
    assert.equal(pg.PACKAGE_VERSION, optionalDependencies[name], name);
  }
  assert.equal(pg.PACKAGE_VERSION.split('.').slice(0, 2).join('.'), pg.PG_RELEASE);
});

/** Обычный запуск от пользователя uid; -1 – Windows, где номера нет. */
function asUser(uid, fn) {
  const real = Object.getOwnPropertyDescriptor(process, 'getuid');
  Object.defineProperty(process, 'getuid', { configurable: true, writable: true, value: uid < 0 ? undefined : () => uid });
  try { return fn(); } finally { if (real) Object.defineProperty(process, 'getuid', real); else delete process.getuid; }
}

test('закрытый файл: обычный запуск обещает команду из --doctor, только если --doctor её покажет', async () => {
  const b = bench();
  b.cluster();
  const { uid } = fs.statSync(b.native);
  const [pkg, version] = [path.join(path.dirname(b.native), 'package.json'), path.join(b.data, 'PG_VERSION')];
  const TEXT = {
    ru: { command: 'npx local-triage --doctor покажет команду.', pkg: 'Верните себе право на чтение файлов этого пакета.', data: 'Верните себе права на служебную папку.' },
    en: { command: 'npx local-triage --doctor shows the command.', pkg: 'Restore your permission to read the files of this package.', data: 'Restore your permissions on the home folder.' },
  };
  for (const language of ['ru', 'en']) {
    lib('lang').setLang(language);
    try {
      for (const [me, command] of [[uid, true], [uid + 1, true], [-1, false]]) {
        for (const [id, file, call, start, plain] of [['pg-package', pkg, 'readFileSync', () => pg.nativeDir(b.packageDir), TEXT[language].pkg],
          ['pg-data', version, 'openSync', () => pg.checkCluster(b.data), TEXT[language].data]]) {
          const { fix } = row(await denied(file, () => run(b, { deps: { uid: me } }), [call]), id);
          assert.equal(/^(sudo chown|chmod) /.test(fix[0]), command, `${id} ${me}: ${fix}`);
          await denied(file, () => asUser(me, () => assert.throws(start, (e) => e.message.endsWith(command ? TEXT[language].command : plain) && e.message.includes('(EACCES)'))), [call]);
        }
      }
    } finally { lib('lang').setLang('en'); }
  }
});

test('пакет PostgreSQL: на месте программы или источника ссылки папка – FAIL, хотя копии программ ещё нет', async () => {
  const b = bench();
  const name = `pg_ctl${EXE}`;
  const tool = path.join(b.native, 'bin', name);
  const real = path.join(b.native, 'lib', `real${EXE}`);
  const links = path.join(b.native, 'pg-symlinks.json');
  const fails = async (file) => {
    const got = expectRow(await run(b), 'pg-package', 'FAIL');
    assert.ok(got.text.endsWith(` lacks files: ${file} (not a file)`), got.text);
    assert.match(got.fix[0], /npm cache npx rm --force/);
  };
  fs.rmSync(tool);
  fs.mkdirSync(tool);
  await fails(path.join('bin', name));
  put(links, JSON.stringify([{ source: `native/lib/real${EXE}`, target: `native/bin/${name}` }]));
  put(real, 'x');
  await fails(path.join('bin', name)); // папку ссылкой не заменить: копирование на ней остановится
  fs.rmdirSync(tool);
  expectRow(await run(b), 'pg-package', 'OK');
  fs.rmSync(real);
  fs.mkdirSync(real);
  await fails(path.join('lib', `real${EXE}`));
});

test('пакет PostgreSQL: package.json закрыт или повреждён – названы файл и причина, а не «пакет не скачался»', async () => {
  const b = bench();
  const dir = path.dirname(b.native);
  const file = path.join(dir, 'package.json');
  const { uid } = fs.statSync(dir);
  const refused = (code) => (error) => error instanceof paths.StandError && error.code === code;
  for (const [closed, calls] of [[file, ['readFileSync']], [path.join(b.native, 'bin'), ['statSync']], [path.join(b.native, 'bin'), ['readdirSync']]]) {
    const mine = expectRow(await denied(closed, () => run(b, { deps: { uid } }), calls), 'pg-package', 'FAIL');
    assert.equal(mine.text, `Package ${pg.platformPackage()} cannot be read: ${closed} (EACCES)`);
    assert.equal(mine.fix.length, 1);
    assert.match(mine.fix[0], /^chmod -R u\+rwX /);
    assert.ok(mine.fix[0].includes(dir));
    assert.match(row(await denied(closed, () => run(b, { deps: { uid: uid + 1 } }), calls), 'pg-package').fix[0], /^sudo chown -R /);
    assert.deepEqual(row(await denied(closed, () => run(b, { deps: { uid: -1 } }), calls), 'pg-package').fix, ['Restore your permission to read the files of this package.']);
    await denied(closed, () => assert.throws(() => pg.nativeDir(b.packageDir), refused('EACCES')), calls);
  }
  for (const [language, text] of [['ru', /^Пакет \S+ не читается: .*package\.json \(EACCES\)\. Верните себе права на папку пакета: npx local-triage --doctor покажет команду\.$/],
    ['en', /^Package \S+ cannot be read: .*package\.json \(EACCES\)\. Restore your permissions on the package folder: npx local-triage --doctor shows the command\.$/]]) {
    lib('lang').setLang(language);
    try { await denied(file, () => asUser(uid, () => assert.throws(() => pg.nativeDir(b.packageDir), { message: text }))); } finally { lib('lang').setLang('en'); }
  }
  // сбой диска: права тут ни при чём; ENOTDIR – на месте node_modules файл, пакета там нет
  for (const [code, text] of [['EIO', /cannot be read: .*package\.json \(EIO\)$/], ['ENOTDIR', /\(the platform package was not downloaded\)$/]]) {
    const real = fs.readFileSync;
    fs.readFileSync = (target, ...rest) => { if (String(target) === file) throw Object.assign(new Error(code), { code }); return real(target, ...rest); };
    try {
      const got = expectRow(await run(b, { deps: { uid } }), 'pg-package', 'FAIL', text);
      assert.match(got.fix[0], /^When running via npx: .*npm cache npx rm --force/);
    } finally { fs.readFileSync = real; }
  }
  // подходящий пакет выше по дереву – закрытый рядом не мешает
  const above = path.join(b.root, 'node_modules', ...pg.platformPackage().split('/'));
  fs.cpSync(dir, above, { recursive: true });
  assert.equal(await denied(file, () => pg.nativeDir(b.packageDir)), path.join(above, 'native'));
  put(path.join(above, 'package.json'), '{');
  await denied(file, () => assert.throws(() => pg.nativeDir(b.packageDir), (error) => error.message.includes(`${file} (EACCES)`)), ['readFileSync']); // назван ближайший
  fs.rmSync(path.join(b.root, 'node_modules'), { recursive: true });
  for (const text of ['{', 'null']) {
    put(file, text);
    const got = expectRow(await run(b), 'pg-package', 'FAIL');
    assert.equal(got.text, `Package ${pg.platformPackage()} not found: the npm installation is incomplete (damaged file ${file})`);
    assert.match(got.fix[0], /^When running via npx: .*npm cache npx rm --force/);
  }
  lib('lang').setLang('ru');
  try {
    const got = expectRow(await run(b), 'pg-package', 'FAIL');
    assert.equal(got.text, `Не найден пакет ${pg.platformPackage()}: установка npm неполная (файл ${file} повреждён)`);
    assert.deepEqual(got.fix, ['Запуск через npx: очистите кэш npx командой npm cache npx rm --force (npm 11) и запустите стенд снова. Из клона или проекта: npm install без --omit=optional.']);
  } finally { lib('lang').setLang('en'); }
  put(file, JSON.stringify({ version: '1.0.0' }));
  expectRow(await run(b), 'pg-package', 'FAIL', /\(the platform package was not downloaded\)$/);
});

test('пакет PostgreSQL: описание ссылок или источник ссылки закрыты – назван закрытый файл, а не «нет программы»', async () => {
  const b = bench();
  const tool = `bin.pg_ctl${EXE.replace('.', '\\.')}`;
  fs.rmSync(path.join(b.native, 'bin', `pg_ctl${EXE}`));
  const links = path.join(b.native, 'pg-symlinks.json');
  const real = path.join(b.native, 'lib', `real${EXE}`);
  put(links, JSON.stringify([{ source: `native/lib/real${EXE}`, target: `native/bin/pg_ctl${EXE}` }]));
  put(real, 'x');
  const { uid } = fs.statSync(b.native);
  for (const [file, name, calls] of [[links, 'pg-symlinks\\.json', ['readFileSync']], [links, 'pg-symlinks\\.json', ['statSync']], [real, `lib.real${EXE.replace('.', '\\.')}`, ['statSync']]]) {
    const got = expectRow(await denied(file, () => run(b, { deps: { uid } }), calls), 'pg-package', 'FAIL', new RegExp(`has files that cannot be read: ${name} \\(EACCES\\)$`));
    assert.doesNotMatch(got.text, /lacks files/);
    assert.equal(got.fix.length, 1);
    assert.match(got.fix[0], /^chmod -R u\+rwX .*native'?$/);
    const alien = await denied(file, () => run(b, { deps: { uid: uid + 1 } }), calls);
    assert.match(row(alien, 'pg-package').fix[0], /^sudo chown -R .*native'?$/);
    const windows = await denied(file, () => run(b, { deps: { uid: -1 } }), calls);
    assert.deepEqual(row(windows, 'pg-package').fix, ['Restore your permission to read the files of this package.']);
  }
  for (const text of ['{', '{}', 'null']) { // повреждённое описание – не «ссылок нет»
    put(links, text);
    const got = expectRow(await run(b), 'pg-package', 'FAIL', new RegExp(`lacks files: ${tool} and has a damaged pg-symlinks\\.json$`));
    assert.match(got.fix[0], /npm cache npx rm --force/);
  }
  fs.rmSync(links);
  const both = expectRow(await denied(path.join(b.native, 'bin', `initdb${EXE}`), () => run(b, { deps: { uid } }), ['statSync']), 'pg-package', 'FAIL', new RegExp(`lacks files: ${tool} and has files that cannot be read: bin.initdb`));
  assert.match(both.fix[0], /^chmod/);
  assert.match(both.fix[1], /npm cache npx rm --force/);
  put(path.join(b.native, 'bin', `pg_ctl${EXE}`));
  put(links, '{'); // причина: требование изменилось – повреждённое описание ссылок не значит «ссылок нет», установка с ним отказывает
  const broken = expectRow(await run(b), 'pg-package', 'FAIL', /has a damaged pg-symlinks\.json$/);
  assert.match(broken.fix[0], /npm cache npx rm --force/);
  assert.throws(() => pg.installBinaries(b.native, path.join(b.root, 'copy')), (error) => error instanceof paths.StandError && error.message === `PostgreSQL package file ${links} is damaged: the programs were not copied. Download the stand package again: npm cache npx rm --force`);
  await denied(links, () => assert.throws(() => pg.installBinaries(b.native, path.join(b.root, 'copy')), { code: 'EIO', message: `${links} in the PostgreSQL package cannot be read (EIO): the programs were not copied. This is a disk read failure, not a permissions problem: restart the computer and start the stand again. If it happens again, show this message to your teacher.` }), ['readFileSync'], 'EIO');
  assert.equal(fs.existsSync(path.join(b.root, 'copy')), false, 'отказ – до копирования');
});

test('пакет PostgreSQL: запись ссылки проверяется и при обычном файле на месте – установка заменит его ссылкой', async () => {
  const b = bench();
  const links = path.join(b.native, 'pg-symlinks.json');
  const name = `pg_ctl${EXE}`;
  const lacks = async (...files) => {
    const got = expectRow(await run(b), 'pg-package', 'FAIL');
    assert.ok(got.text.endsWith(` lacks files: ${files.join(', ')}`), got.text);
    assert.match(got.fix[0], /npm cache npx rm --force/);
  };
  const entry = (source, target) => ({ source: `native/${source}`, target: `native/${target}` });
  put(links, JSON.stringify([entry('lib/real', `bin/${name}`)]));
  await lacks(path.join('bin', name)); // обычный bin/pg_ctl есть, источника нет
  put(path.join(b.native, 'lib', 'real'), 'x');
  expectRow(await run(b), 'pg-package', 'OK');
  // действует последняя запись с этой целью; источник сам бывает ссылкой; ссылки библиотек проверяются так же
  put(links, JSON.stringify([entry('lib/none', `bin/${name}`), entry('lib/real', `bin/${name}`)]));
  expectRow(await run(b), 'pg-package', 'OK');
  put(links, JSON.stringify([entry('lib/real', `bin/${name}`), entry('lib/none', `bin/${name}`)]));
  await lacks(path.join('bin', name));
  put(links, JSON.stringify([entry('lib/a.so.1', `lib/a.so`), entry('lib/real', 'lib/a.so.1')]));
  expectRow(await run(b), 'pg-package', 'OK');
  put(links, JSON.stringify([entry('lib/a.so.1', 'lib/a.so'), entry('lib/a.so', 'lib/a.so.1')]));
  await lacks(path.join('lib', 'a.so'), path.join('lib', 'a.so.1')); // по кругу
  put(links, JSON.stringify([entry('lib/none', 'lib/a.so')]));
  await lacks(path.join('lib', 'a.so'));
  put(links, JSON.stringify([entry('lib/real', 'other/a.so')]));
  await lacks(path.join('other', 'a.so')); // папки для ссылки нет
  put(links, JSON.stringify([entry('lib', `bin/${name}`)]));
  await lacks('lib (not a file)');
});

test('пакет PostgreSQL: --doctor и установка согласны во всех случаях ссылок', { skip: WIN && 'ссылки на Windows требуют прав' }, async () => {
  const entry = (source, target) => ({ source: `native/${source}`, target: `native/${target}` });
  const CASES = [[[], true], [[entry('lib/real', 'bin/pg_ctl')], true], [[entry('lib/none', 'bin/pg_ctl')], false], [[entry('lib/real', 'lib/a.so')], true],
    [[entry('lib/a.so.1', 'lib/a.so'), entry('lib/real', 'lib/a.so.1')], true], [[entry('lib/none', 'lib/a.so')], false], [[entry('lib/none', 'bin/pg_ctl'), entry('lib/real', 'bin/pg_ctl')], true],
    [[entry('lib/real', 'other/a.so')], false]];
  for (const [list, good] of CASES) {
    const b = bench();
    put(path.join(b.native, 'lib', 'real'), 'другой размер, чем у pg_ctl');
    put(path.join(b.native, 'pg-symlinks.json'), JSON.stringify(list));
    expectRow(await run(b), 'pg-package', good ? 'OK' : 'FAIL');
    let complete = false;
    try { pg.installBinaries(b.native, b.bin); complete = pg.binariesComplete(b.native, b.bin); } catch (error) { assert.equal(error.code, 'ENOENT'); }
    assert.equal(complete, good, JSON.stringify(list));
    if (good) assert.equal(pg.installBinaries(b.native, b.bin), false, 'готовая копия второй раз не собирается');
  }
});

test('пакет PostgreSQL: папку или любой файл внутри native не прочитать – FAIL: установка копирует их все', async () => {
  const b = bench();
  put(path.join(b.native, 'share', 'timezone', 'UTC'), 'x');
  const { uid } = fs.statSync(b.native);
  const root = expectRow(await denied(b.native, () => run(b, { deps: { uid } }), ['readdirSync']), 'pg-package', 'FAIL');
  assert.equal(root.text, `Package ${pg.platformPackage()} cannot be read: ${b.native} (EACCES)`);
  assert.match(root.fix[0], /^chmod -R u\+rwX /);
  for (const [rel, call] of [['share', 'readdirSync'], [path.join('share', 'timezone'), 'readdirSync'], [path.join('share', 'timezone', 'UTC'), 'openSync']]) {
    for (const [code, fix] of [['EACCES', /^chmod -R u\+rwX /], ['EIO', /^This is a disk read failure, not a permissions problem/]]) {
      const got = expectRow(await denied(path.join(b.native, rel), () => run(b, { deps: { uid } }), [call], code), 'pg-package', 'FAIL');
      assert.ok(got.text.endsWith(` has files that cannot be read: ${rel} (${code})`), got.text);
      assert.deepEqual([got.fix.length, fix.test(got.fix[0])], [1, true], got.fix.join());
      if (call !== 'readdirSync') continue;
      const started = (error) => error instanceof paths.StandError && error.message.startsWith(`${path.join(b.native, rel)} in the PostgreSQL package cannot be read (${code}): the programs were not copied. `);
      await denied(path.join(b.native, rel), () => assert.throws(() => pg.installBinaries(b.native, path.join(b.root, 'copy')), started), [call], code);
      assert.equal(fs.existsSync(path.join(b.root, 'copy')), false);
    }
  }
  const real = fs.openSync;
  const many = [1, 2, 3, 4, 5, 6, 7].map((n) => path.join(b.native, 'lib', `f${n}`));
  for (const file of many) put(file, 'x');
  fs.openSync = (file, ...rest) => { if (many.includes(file)) throw Object.assign(new Error('EACCES'), { code: 'EACCES' }); return real(file, ...rest); };
  try { assert.ok(row(await run(b), 'pg-package').text.endsWith(`${path.join('lib', 'f5')} (EACCES) and 2 more`)); } finally { fs.openSync = real; }
  expectRow(await run(b), 'pg-package', 'OK');
});

test('пакет PostgreSQL: папка native закрыта для перечисления настоящими правами – FAIL, как и отказ копирования', { skip: WIN ? 'права папок – случай Linux' : process.getuid() === 0 && 'от root закрытых папок нет' }, async () => {
  const b = bench();
  fs.chmodSync(b.native, 0o311); // пройти внутрь можно, прочитать список – нет
  try {
    assert.equal(fs.readdirSync(path.join(b.native, 'bin')).length, 3);
    assert.throws(() => pg.nativeDir(b.packageDir), (error) => error instanceof paths.StandError && error.code === 'EACCES');
    assert.throws(() => pg.installBinaries(b.native, path.join(b.root, 'copy')), { code: 'EACCES' });
    expectRow(await run(b), 'pg-package', 'FAIL', /cannot be read: .*native \(EACCES\)$/);
  } finally { fs.chmodSync(b.native, 0o755); }
  expectRow(await run(b), 'pg-package', 'OK');
  const inner = path.join(b.native, 'share');
  fs.mkdirSync(inner);
  fs.chmodSync(inner, 0o000);
  try {
    assert.throws(() => pg.installBinaries(b.native, path.join(b.root, 'copy')), { code: 'EACCES', message: `${inner} in the PostgreSQL package cannot be read (EACCES): the programs were not copied. Restore your permission to read the files of this package.` });
    expectRow(await run(b), 'pg-package', 'FAIL', /has files that cannot be read: share \(EACCES\)$/);
  } finally { fs.chmodSync(inner, 0o755); }
});

test('программы PostgreSQL: запускаются из полной копии, отказ загрузчика – FAIL, неполная копия – INFO', async () => {
  const b = bench().installed();
  const calls = [];
  expectRow(await run(b, { calls }), 'pg-run', 'OK');
  assert.deepEqual(calls.filter((c) => ['postgres', 'pg_ctl', 'initdb'].includes(c[0])), [['postgres', '--version'], ['pg_ctl', '--version'], ['initdb', '--version']]);
  for (const name of ['postgres', 'pg_ctl', 'initdb']) {
    expectRow(await run(b, { machine: { broken: `${name}` } }), 'pg-run', 'FAIL', new RegExp(`${name}: code 127, error while loading shared libraries: libicu`));
  }
  fs.rmSync(path.join(b.bin, 'bin', `initdb${EXE}`));
  for (const reinstall of [false, true]) expectRow(await run(b, { opts: { reinstall } }), 'pg-run', 'INFO', /incomplete: the start will rebuild it/);
});

test('--reinstall и целая копия: отказ загрузчика новая копия не вылечит – FAIL', async () => {
  const b = bench().installed();
  const reinstall = { opts: { reinstall: true } };
  const calls = [];
  expectRow(await run(b, { ...reinstall, calls }), 'pg-run', 'OK');
  assert.deepEqual(calls.filter((c) => ['postgres', 'pg_ctl', 'initdb'].includes(c[0])), [['postgres', '--version'], ['pg_ctl', '--version'], ['initdb', '--version']]);
  for (const name of ['postgres', 'pg_ctl', 'initdb']) {
    const got = expectRow(await run(b, { ...reinstall, machine: { broken: name } }), 'pg-run', 'FAIL', new RegExp(`${name}: code 127, error while loading shared libraries: libicu`));
    assert.deepEqual(got.fix, ['The copy matches the package, --reinstall will not fix this. Show this output to your teacher.']);
  }
  assert.match(row(await says('ru', () => run(b, { ...reinstall, machine: { broken: 'postgres' } })), 'pg-run').fix[0], /^Копия совпадает с пакетом, --reinstall этого не исправит\./);
  assert.match(expectRow(await run(b, { machine: { broken: 'postgres' } }), 'pg-run', 'FAIL').fix[0], /^Rebuild the copy: npx local-triage --reinstall/);
});

test('--reinstall и повреждённая копия: программа не запускается, но её заменят – INFO', async () => {
  const b = bench().installed();
  const file = path.join(b.bin, 'bin', `initdb${EXE}`);
  const fails = { machine: { broken: 'initdb' } };
  const reinstall = async () => expectRow(await run(b, { ...fails, opts: { reinstall: true } }), 'pg-run', 'INFO').text;
  const later = 'The stand start will copy the PostgreSQL programs, check again after that';
  const { size, atime, mtime } = fs.statSync(file);
  const whole = fs.readFileSync(file);
  assert.ok(size > 0);
  fs.writeFileSync(file, Buffer.alloc(size, 1)); // размер и время прежние: обычная сверка повреждения не видит
  fs.utimesSync(file, atime, mtime);
  assert.equal(await reinstall(), later);
  expectRow(await run(b, fails), 'pg-run', 'FAIL');
  fs.writeFileSync(file, whole);
  fs.utimesSync(file, atime, mtime);
  expectRow(await run(b, { ...fails, opts: { reinstall: true } }), 'pg-run', 'FAIL');
  if (WIN) return;
  fs.chmodSync(file, 0o655); // исполнять могут все, кроме владельца
  assert.equal(await reinstall(), later);
  expectRow(await run(b, fails), 'pg-run', 'FAIL');
});

test('папка программ PostgreSQL закрыта – FAIL, процесс из postmaster.pid не проверяется', async () => {
  const b = bench().installed();
  put(path.join(b.data, 'postmaster.pid'), '4242\n');
  const calls = [];
  const rows = await denied(b.bin, () => run(b, { calls }), ['statSync', 'readdirSync']);
  expectRow(rows, 'pg-run', 'FAIL', /cannot be read \(EACCES\)/);
  expectRow(await denied(b.bin, () => run(b, { opts: { reinstall: true } }), ['statSync', 'readdirSync']), 'pg-run', 'FAIL', /cannot be read \(EACCES\)/); // не заменить и с --reinstall
  expectRow(rows, 'pg-pid', 'INFO', /no PostgreSQL programs to check it yet/);
  assert.equal(calls.some((c) => c[1] === 'status'), false);
});

test('закрытый файл базы – не «повреждён»: на двух языках, без совета про новую базу', async () => {
  const b = bench();
  b.cluster();
  const file = path.join(b.data, 'PG_VERSION');
  for (const [language, text] of [['ru', /не читается \(EACCES\): база цела или нет, не установлено\. Верните себе права на служебную папку: npx local-triage --doctor покажет команду\.$/],
    ['en', /cannot be read \(EACCES\): whether the database is intact is not known\. Restore your permissions on the home folder: npx local-triage --doctor shows the command\.$/]]) {
    lib('lang').setLang(language);
    try {
      await denied(file, () => asUser(fs.statSync(file).uid, () => assert.throws(() => pg.checkCluster(b.data), (e) => e instanceof paths.StandError && text.test(e.message) && e.file === file && e.code === 'EACCES')), ['openSync']);
    } finally { lib('lang').setLang('en'); }
  }
});

test('сбой чтения файла базы – не повреждение: код назван, ни новой базы, ни новой папки не предложено', async () => {
  const b = bench();
  b.cluster();
  const TEXT = {
    ru: ['база цела или нет, не установлено. Это сбой чтения с диска, права тут ни при чём: перезагрузите компьютер и запустите стенд снова. Если повторится, покажите это сообщение преподавателю.', (file, code) => `Файл базы ${file} не читается (${code}): `],
    en: ['whether the database is intact is not known. This is a disk read failure, not a permissions problem: restart the computer and start the stand again. If it happens again, show this message to your teacher.', (file, code) => `Database file ${file} cannot be read (${code}): `],
  };
  put(path.join(b.data, 'postgresql.conf'), 'port = 1\n'); // причина: у пустого файла читать нечего, и отказ не наступит
  const readsFd = async (file, code, fn) => { // файл открывается, а сами данные не читаются
    const inode = (stat, target) => stat(target, { bigint: true }).ino; // на NTFS номер больше 2^53: числом соседние файлы совпадают
    const real = fs.readFileSync;
    let failed = 0;
    fs.readFileSync = (target, ...rest) => { if (typeof target === 'number' && inode(fs.fstatSync, target) === inode(fs.statSync, file)) { failed += 1; throw Object.assign(new Error(code), { code }); } return real(target, ...rest); };
    try { return await fn(); } finally { fs.readFileSync = real; assert.ok(failed, `чтение ${file} не проверено`); }
  };
  for (const language of ['ru', 'en']) {
    const [tail, head] = TEXT[language];
    lib('lang').setLang(language);
    try {
      for (const file of ['PG_VERSION', path.join('global', 'pg_control'), 'postgresql.conf'].map((name) => path.join(b.data, name))) {
        for (const code of ['EIO', 'EBUSY']) {
          const refused = (error) => error instanceof paths.StandError && error.code === code && error.message === head(file, code) + tail;
          for (const call of ['statSync', 'openSync']) {
            await denied(file, () => assert.throws(() => pg.checkCluster(b.data), refused), [call], code);
            const got = expectRow(await denied(file, () => run(b), [call], code), 'pg-data', 'FAIL');
            assert.equal(got.text, head(file, code) + tail);
            assert.doesNotMatch(got.fix.join(' '), /--new-database|--home|chmod|chown/);
          }
          await readsFd(file, code, () => assert.throws(() => pg.checkCluster(b.data), refused));
          const got = expectRow(await readsFd(file, code, () => run(b)), 'pg-data', 'FAIL');
          assert.equal(got.text, head(file, code) + tail);
          assert.doesNotMatch(got.fix.join(' '), /--new-database|--home|chmod|chown/);
        }
      }
    } finally { lib('lang').setLang('en'); }
  }
  // подтверждённое повреждение – прежний текст: файл пропал, усечён, на его месте папка или другой файл
  const damaged = (name) => assert.throws(() => pg.checkCluster(b.data), (error) => error.message.includes(`is incomplete or damaged (${name})`) && error.message.includes('--new-database'));
  const control = path.join(b.data, 'global', 'pg_control');
  put(control, 'x'.repeat(295));
  damaged(path.join('global', 'pg_control'));
  put(control, 'x'.repeat(296));
  pg.checkCluster(b.data);
  fs.rmSync(path.join(b.data, 'postgresql.conf'));
  fs.mkdirSync(path.join(b.data, 'postgresql.conf'));
  damaged('postgresql.conf');
  fs.rmdirSync(path.join(b.data, 'postgresql.conf'));
  put(path.join(b.data, 'postgresql.conf'));
  fs.rmSync(path.join(b.data, 'global'), { recursive: true });
  put(path.join(b.data, 'global'), 'x');
  damaged(path.join('global', 'pg_control'));
});

test('каталог базы или файл пароля не прочитан – не «нет» и не «повреждён»', async () => {
  const b = bench();
  b.cluster();
  const pw = b.at('secrets', 'pg.pw');
  assert.equal(pg.present(b.data), true);
  assert.equal(pg.present(b.at('pg', 'none')), false);
  for (const code of ['EIO', 'EACCES']) {
    await denied(b.data, () => assert.throws(() => pg.present(b.data), (error) => error instanceof paths.StandError && error.code === code && error.message.includes(`${b.data} cannot be read (${code})`)), ['statSync'], code);
  }
  fs.rmSync(pw);
  assert.equal(pg.passwordReadable(b.at('secrets')), false, 'файла нет');
  put(pw, 'коротко');
  assert.equal(pg.passwordReadable(b.at('secrets')), false, 'содержимое повреждено');
  put(pw, `${'x'.repeat(20)}\n`);
  assert.equal(pg.passwordReadable(b.at('secrets')), true);
  const HEAD = `Database password file ${pw} cannot be read`;
  const { uid } = fs.statSync(pw);
  for (const [code, me, text] of [['EIO', uid, `${HEAD} (EIO): whether it is intact is not known. This is a disk read failure, not a permissions problem: restart the computer and start the stand again. If it happens again, show this message to your teacher.`],
    ['EACCES', -1, `${HEAD} (EACCES): whether it is intact is not known. Restore your permission to read it.`]]) {
    for (const call of [() => pg.passwordReadable(b.at('secrets')), () => pg.ensurePassword(b.at('secrets'), true), () => pg.ensurePassword(b.at('secrets'), false)]) {
      await denied(pw, () => asUser(me, () => assert.throws(call, { message: text })), ['readFileSync'], code);
    }
  }
  await denied(pw, () => asUser(uid, () => assert.throws(() => pg.passwordReadable(b.at('secrets')), /Restore your permissions on it: chmod -R u\+rwX \S/)));
  assert.equal(fs.readFileSync(pw, 'utf8'), `${'x'.repeat(20)}\n`, 'файл не переписан');
});

test('сбой диска на файлах стенда: --doctor не советует ни права, ни новую папку', async () => {
  const b = bench().installed();
  for (const [file, id, call] of [[b.at('stand.json'), 'stand', 'readFileSync'], [path.join(b.data, 'pg_hba.conf'), 'pg-hba', 'readFileSync'], [b.at('logs'), 'log', 'readdirSync'], [b.bin, 'pg-run', 'statSync']]) {
    const got = row(await denied(file, () => run(b), [call], 'EIO'), id);
    assert.match(got.text, /\(EIO\)/);
    assert.deepEqual(got.fix, ['This is a disk read failure, not a permissions problem: restart the computer and start the stand again. If it happens again, show this message to your teacher.'], id);
  }
});

test('каталог базы: нет на прежней установке – FAIL, на первой – INFO; закрыт или неполный – FAIL', async () => {
  const b = bench();
  // причина: требование изменилось – возвращать нечего, и запуск откажет, поэтому FAIL, а не WARN
  for (const [phase, level] of [['none', 'INFO'], ['db-creating', 'INFO'], ['db-created', 'FAIL'], ['ready', 'FAIL']]) {
    b.stand({ phase });
    expectRow(await run(b), 'pg-data', level);
  }
  const lost = row(await run(b), 'pg-data');
  assert.equal(lost.text, `Database directory ${b.data} is missing. This is an existing stand installation, and the stand does not replace it with an empty database by itself.`);
  assert.deepEqual(lost.fix, [`Previous databases are in ${b.at('pg', 'backups')}. To start with a new database, run the stand with --new-database.`]);
  expectRow(await run(b, { opts: { newDatabase: true } }), 'pg-data', 'WARN', /has already run here/);
  fs.rmSync(b.at('stand.json'));
  fs.mkdirSync(b.at('pg', 'backups'), { recursive: true });
  expectRow(await run(b), 'pg-data', 'INFO');
  put(b.at('pg', 'backups', 'x.json'));
  expectRow(await run(b), 'pg-data', 'FAIL', /This is an existing stand installation/);
  expectRow(await denied(b.at('pg', 'backups'), () => run(b), ['readdirSync']), 'pg-data', 'FAIL', /cannot be read \(EACCES\)/);
  // файл на месте папки копий: запуск откажет с теми же словами, и база на месте этого не меняет
  fs.rmSync(b.at('pg', 'backups'), { recursive: true });
  put(b.at('pg', 'backups'), 'x');
  const blocked = async () => {
    const got = expectRow(await run(b), 'pg-data', 'FAIL');
    assert.equal(got.text, `${b.at('pg', 'backups')} is a file, but a folder must be here`);
    assert.deepEqual(got.fix, ['Rename this file or move it elsewhere and start the stand again.']);
  };
  await blocked();
  b.cluster();
  await blocked();
  fs.rmSync(b.data, { recursive: true });
  fs.rmSync(b.at('pg', 'backups'), { recursive: true });
  // причина: требование изменилось – одна копия без базы, метки и оригинала: запуск её не продолжает и с --new-database
  put(b.at('pg', 'next', 'local-triage.version'), 'x');
  for (const newDatabase of [false, true]) {
    const stuck = expectRow(await run(b, { opts: { newDatabase } }), 'pg-data', 'FAIL', /^The database schema update was interrupted in a state from which the stand does not continue by itself\. Nothing was deleted\. copy after the update: /);
    assert.deepEqual(stuck.fix, ['How to restore the database from before the update: see the package README, section "Restore the database from before the update".']);
  }
  b.cluster();
  expectRow(await run(b), 'pg-data', 'OK');
  const control = path.join(b.data, 'global', 'pg_control');
  expectRow(await denied(control, () => run(b), ['openSync']), 'pg-data', 'FAIL', /pg_control cannot be read \(EACCES\)/);
  fs.rmSync(control);
  expectRow(await run(b), 'pg-data', 'FAIL', /incomplete or damaged/);
});

test('--new-database переносит базу в pg/backups: файл на месте папки или закрытая папка – FAIL и при исправном stand.json', async () => {
  const b = bench().installed();
  const fresh = { opts: { newDatabase: true } };
  const backups = b.at('pg', 'backups');
  expectRow(await run(b, fresh), 'pg-data', 'OK');
  fs.mkdirSync(backups);
  expectRow(await run(b, fresh), 'pg-data', 'OK');
  expectRow(await denied(backups, () => run(b, fresh), ['readdirSync']), 'pg-data', 'FAIL', /cannot be read \(EACCES\): the start will not be able to move the database there$/);
  fs.rmSync(b.data, { recursive: true });
  expectRow(await run(b, fresh), 'pg-data', 'WARN', /has already run here/); // пустая папка копий фазу ready не отменяет
  b.cluster();
  fs.rmSync(backups, { recursive: true });
  put(backups, 'x');
  const got = expectRow(await run(b, fresh), 'pg-data', 'FAIL');
  assert.equal(got.text, `${backups} is a file, but a folder must be here`);
  expectRow(await run(b), 'pg-data', 'OK'); // обычный запуск её не читает
});

/** Прерванный перенос: метаданные «moving» и папка копии; files – что в ней уже есть, meta – другие метаданные. */
function moving(b, files = {}, name = '20261222-0900-replaced-v7', meta = {}) {
  const dir = b.at('pg', 'backups', name);
  fs.mkdirSync(dir, { recursive: true });
  put(`${dir}.json`, JSON.stringify({ kind: 'replaced', state: 'moving', ...meta }));
  for (const [file, text] of Object.entries(files)) put(path.join(dir, file), text);
  return dir;
}

test('--new-database: в pg/backups нельзя писать – FAIL с папкой, если есть что переносить', async () => {
  const b = bench().installed();
  const fresh = { opts: { newDatabase: true } };
  const backups = b.at('pg', 'backups');
  fs.mkdirSync(backups);
  const shut = (dir, options = fresh) => denied(dir, () => run(b, options), [WIN ? 'openSync' : 'accessSync']);
  const got = expectRow(await shut(backups), 'pg-data', 'FAIL');
  assert.equal(got.text, `The start will not be able to move the previous database to pg/backups: access to ${backups} denied (EACCES)`);
  expectRow(await shut(backups, {}), 'pg-data', 'OK'); // обычный запуск туда ничего не переносит
  const saved = fs.readFileSync(b.at('stand.json'));
  fs.rmSync(b.at('stand.json')); // без stand.json папку копий читает и обычный запуск, но не пишет в неё
  expectRow(await shut(backups, {}), 'pg-data', 'OK');
  put(b.at('stand.json'), saved);
  // законченная копия и копия обновления схемы не продолжаются: их папка может быть закрыта
  for (const meta of [{ state: 'done' }, { kind: 'schema-update' }]) expectRow(await shut(moving(b, { 'pg.pw': `${'x'.repeat(19)}y` }, 'a-other', meta)), 'pg-data', 'OK');
  // начатый перенос продолжается в свою папку, пустая копия – нет: у новой будет своё имя
  const dir = moving(b);
  expectRow(await shut(dir), 'pg-data', 'OK');
  put(path.join(dir, 'pg.pw'), `${'x'.repeat(19)}y`); // чужой пароль – копия не своя
  expectRow(await shut(dir), 'pg-data', 'OK');
  put(path.join(dir, 'pg.pw'), 'x'.repeat(20));
  assert.match(expectRow(await shut(dir), 'pg-data', 'FAIL').text, /v7 denied \(EACCES\)$/);
  expectRow(await run(b, fresh), 'pg-data', 'OK');
  lib('lang').setLang('ru');
  try { assert.equal(row(await shut(backups), 'pg-data').text, `Перенести прежнюю базу в pg/backups запуск не сможет: нет доступа к ${backups} (EACCES)`); } finally { lib('lang').setLang('en'); }
  // база уже в копии: в её папку запуск пишет, только если там нет пароля
  fs.renameSync(b.data, path.join(dir, 'data'));
  expectRow(await shut(dir), 'pg-data', 'WARN', /has already run here/);
  fs.rmSync(path.join(dir, 'pg.pw'));
  expectRow(await shut(dir), 'pg-data', 'FAIL', /v7 denied \(EACCES\)$/);
  expectRow(await shut(backups), 'pg-data', 'FAIL', /backups denied \(EACCES\)$/);
  // остался один пароль – он тоже уходит в новую копию; переносить нечего – запуск в папку копий не пишет
  fs.rmSync(backups, { recursive: true });
  fs.mkdirSync(backups);
  expectRow(await shut(backups), 'pg-data', 'FAIL', /backups denied \(EACCES\)$/);
  fs.rmSync(b.at('secrets', 'pg.pw'));
  expectRow(await shut(backups), 'pg-data', 'WARN', /has already run here/);
});

test('--new-database: в pg/backups нельзя писать настоящими правами – FAIL', { skip: (WIN || process.getuid() === 0) && 'права папки – на Linux и не от root' }, async () => {
  const b = bench().installed();
  const backups = b.at('pg', 'backups');
  fs.mkdirSync(backups, { mode: 0o500 });
  const got = expectRow(await run(b, { opts: { newDatabase: true } }), 'pg-data', 'FAIL', /backups denied \(EACCES\)$/);
  assert.equal(got.fix[0], `chmod -R u+rwX ${b.home}`);
});

test('--new-database: не читается то, что прочитает перенос, – FAIL с именем файла, ничего не удалено', async () => {
  const b = bench().installed();
  const fresh = { opts: { newDatabase: true } };
  const old = b.at('pg', 'backups', 'old.json');
  put(old, '{}');
  fs.mkdirSync(b.at('pg', 'backups', 'old'));
  put(b.at('pg', 'backups', 'old.files.json'), '{}');
  put(path.join(b.data, 'local-triage.version'), 'v7\n');
  const empty = moving(b, {}, 'a-empty');
  const dir = moving(b, { 'pg.pw': `${'x'.repeat(19)}y` });
  put(b.at('pg', 'backups', 'gone.json'), '{}');
  const mark = path.join(b.data, 'local-triage.version');
  for (const [file, calls] of [[old, ['readFileSync']], [`${dir}.json`, ['readFileSync']], [path.join(dir, 'data'), ['statSync']], [path.join(dir, 'pg.pw'), ['readFileSync']], [mark, ['readFileSync']]]) {
    for (const code of ['EACCES', 'EIO']) {
      const got = expectRow(await denied(file, () => run(b, fresh), calls, code), 'pg-data', 'FAIL');
      assert.equal(got.text, `${file} cannot be read (${code}): the start will not be able to move the previous database to pg/backups`);
      if (code === 'EIO') assert.match(got.fix[0], /^This is a disk read failure/);
    }
    expectRow(await denied(file, () => run(b), calls), 'pg-data', 'OK'); // обычному запуску это не нужно
  }
  const schema = moving(b, {}, 'a-schema', { kind: 'schema-update', state: undefined }); // внутрь копии обновления схемы перенос не смотрит
  for (const name of ['data', 'pg.pw']) expectRow(await denied(path.join(schema, name), () => run(b, fresh), ['statSync']), 'pg-data', 'OK');
  for (const name of ['old.files.json', 'gone.json']) expectRow(await denied(b.at('pg', 'backups', name), () => run(b, fresh)), 'pg-data', 'OK'); // перечень файлов копии и метаданные без копии перенос не читает
  expectRow(await run(b, fresh), 'pg-data', 'OK');
  assert.ok(fs.existsSync(empty) && fs.existsSync(`${empty}.json`), 'пустую копию убирает запуск, а не проверка');
  put(old, '{');
  expectRow(await run(b, fresh), 'pg-data', 'OK'); // повреждённые метаданные чужой копии переносу не мешают
  lib('lang').setLang('ru');
  try {
    assert.equal(row(await denied(old, () => run(b, fresh)), 'pg-data').text, `Не читается ${old} (EACCES): перенести прежнюю базу в pg/backups запуск не сможет`);
  } finally { lib('lang').setLang('en'); }
});

// путь в команде оболочки – записан здесь, а не взят из кода: в Windows кавычки нужны из-за обратной черты
const shell = (p) => (WIN ? `'${p}'` : p);

test('команда исправления прав: пробел и апостроф в пути', async () => {
  const b = bench("it's my home").installed();
  const whole = `'${b.root}${path.sep}it'\\''s my home`;
  const { uid } = fs.statSync(b.data);
  const own = expectRow(await run(b, { deps: { uid: uid + 1 } }), 'home', 'FAIL');
  assert.equal(own.fix[0], `sudo chown -R "$(id -u):$(id -g)" ${whole}'`);
  const shut = await denied(b.at('secrets', 'pg.pw'), () => run(b, { deps: { uid } }));
  // текст составлен самим запуском, а он спрашивает владельца у системы: в Windows команды нет
  if (!WIN) assert.equal(expectRow(shut, 'pg-password', 'FAIL').fix[0], `Restore your permissions on it: chmod -R u+rwX ${whole}/secrets/pg.pw'`);
  const closed = expectRow(await denied(b.data, () => run(b, { deps: { uid } }), [WIN ? 'openSync' : 'accessSync']), 'pg-data', 'FAIL');
  assert.equal(closed.fix[0], `chmod -R u+rwX ${whole}'`);
  if (WIN) return;
  fs.chmodSync(b.data, 0o755);
  assert.deepEqual(expectRow(await run(b), 'pg-data', 'FAIL').fix, [`chmod 700 ${whole}/pg/data'`]);
});

const says = async (language, fn) => {
  lib('lang').setLang(language);
  try { return await fn(); } finally { lib('lang').setLang('en'); }
};

test('файл пароля базы: не читается – FAIL при любом запуске, с базой и без неё', async () => {
  // причина: требование изменилось – у файла пароля своя строка, а текст тот же, что при запуске
  const b = bench().installed();
  const file = b.at('secrets', 'pg.pw');
  const quiet = async (opts) => (await run(b, { opts })).some((r) => r.id === 'pg-password');
  const shut = async (opts, code = 'EIO') => {
    const rows = await denied(file, () => run(b, { opts }), ['readFileSync'], code);
    const got = expectRow(rows, 'pg-password', 'FAIL');
    assert.equal(got.text, `Database password file ${file} cannot be read (${code}): whether it is intact is not known.`);
    await denied(file, () => assert.throws(() => pg.ensurePassword(b.at('secrets'), true), { message: `${got.text} ${got.fix[0]}` }), ['readFileSync'], code);
    return rows;
  };
  for (const opts of [{}, { newDatabase: true }]) {
    for (const code of ['EIO', 'EACCES']) expectRow(await shut(opts, code), 'pg-data', 'OK');
    expectRow(await once(file, () => run(b, { opts })), 'pg-password', 'FAIL', /cannot be read \(EIO\)/); // разовый сбой не теряется
    assert.equal(await quiet(opts), false);
  }
  fs.rmSync(b.data, { recursive: true });
  b.stand({ phase: 'none' });
  expectRow(await shut({}), 'pg-data', 'INFO');
  assert.equal(await quiet({}), false);
  assert.equal(row(await says('ru', () => denied(file, () => run(b), ['readFileSync'], 'EIO')), 'pg-password').text, `Файл пароля базы ${file} не читается (EIO): цел он или нет, не установлено.`);
});

test('файл пароля базы: нет или повреждён при имеющейся базе – FAIL словами запуска, на двух языках', async () => {
  const b = bench().installed();
  const file = b.at('secrets', 'pg.pw');
  const TEXT = {
    en: { gone: `The database cluster is in place, but the password file ${file} is missing: without it the database cannot be reached.`,
      damaged: `The database password file ${file} is damaged, but the cluster is in place: cannot connect to the database.`,
      fix: 'Restore the file from a copy of the stand home folder or start with a new database using --new-database (the previous database stays in pg/backups).' },
    ru: { gone: `Кластер базы на месте, а файла пароля ${file} нет: без него к базе не подключиться.`,
      damaged: `Файл пароля базы ${file} повреждён, а кластер на месте: к базе не подключиться.`,
      fix: 'Верните файл из копии служебной папки или начните с новой базы ключом --new-database (прежняя база останется в pg/backups).' },
  };
  for (const [content, kind] of [[null, 'gone'], ['', 'damaged'], ['short\n', 'damaged'], [`\n${'x'.repeat(20)}`, 'damaged'], [`${'x'.repeat(15)}!`, 'damaged']]) {
    fs.rmSync(file, { force: true });
    if (content !== null) put(file, content);
    for (const language of ['en', 'ru']) {
      await says(language, async () => {
        const rows = await run(b);
        const got = expectRow(rows, 'pg-password', 'FAIL');
        assert.deepEqual([got.text, got.fix], [TEXT[language][kind], [TEXT[language].fix]]);
        expectRow(rows, 'pg-data', 'OK');
        // запуск отказывает этими же словами
        assert.throws(() => pg.ensurePassword(b.at('secrets'), true), { message: `${got.text} ${got.fix[0]}` });
      });
    }
    assert.equal((await run(b, { opts: { newDatabase: true } })).some((r) => r.level === 'FAIL'), false, 'с --new-database база уходит в копию, пароль создаётся новый');
  }
  // базы нет – файла и не должно быть, а повреждённый запуск создаст заново
  fs.rmSync(b.data, { recursive: true });
  b.stand({ phase: 'none' });
  for (const content of [null, '']) {
    fs.rmSync(file, { force: true });
    if (content !== null) put(file, content);
    assert.equal((await run(b)).some((r) => r.id === 'pg-password' || r.level === 'FAIL'), false, String(content));
  }
});

test('файл пароля базы чужой и открыт другим – FAIL: сузить его права запуск не сможет', async () => {
  const b = bench().installed();
  const file = b.at('secrets', 'pg.pw');
  fs.chmodSync(file, 0o644);
  const { uid, mode } = fs.statSync(file);
  const has = (rows) => rows.some((r) => r.id === 'pg-password');
  const got = expectRow(await run(b, { deps: { uid: uid + 1 } }), 'pg-password', 'FAIL');
  assert.ok(got.text.startsWith(`Cannot restrict ${file} to its owner (currently ${(mode & 0o777).toString(8)})`), got.text);
  assert.equal(got.fix[0], `sudo chown -R "$(id -u):$(id -g)" ${shell(b.home)}`);
  const ru = row(await says('ru', () => run(b, { deps: { uid: uid + 1 } })), 'pg-password').text;
  assert.equal(ru, `Права ${file} не ограничить владельцем (сейчас ${(mode & 0o777).toString(8)}): файл принадлежит другому пользователю? Исправьте владельца или права и запустите стенд снова.`);
  assert.equal(has(await run(b, { deps: { uid } })), false, 'свой файл запуск закроет сам');
  assert.equal(has(await run(b)), false);
  if (WIN) return;
  assert.equal(has(await run(b, { deps: { uid: 0 } })), true);
  fs.chmodSync(file, 0o600);
  assert.equal(has(await run(b, { deps: { uid: uid + 1 } })), false);
});

test('прерванное обновление базы: что запуск доведёт – WARN, пароль к вернувшейся базе проверен', async () => {
  const b = bench().installed();
  const name = '20261222-0900-schema8-v7';
  fs.mkdirSync(b.at('pg', 'backups'));
  fs.renameSync(b.data, b.at('pg', 'backups', name)); // оригинал ушёл в копии, на его место встаёт pg/next
  fs.cpSync(b.at('pg', 'backups', name), b.at('pg', 'next'), { recursive: true });
  fs.chmodSync(b.at('pg', 'next'), 0o700); // права папки обновление переносит вместе с файлами
  put(b.at('pg', 'switch.json'), JSON.stringify({ backup: name }));
  const rows = await run(b);
  const got = expectRow(rows, 'pg-data', 'WARN', /has already run here, but the database directory .* is missing$/);
  assert.deepEqual(got.fix, ['Start the stand: it finishes the interrupted update and puts the database back.']);
  assert.equal(rows.some((r) => r.id === 'pg-password'), false);
  expectRow(await run(b, { opts: { newDatabase: true } }), 'pg-data', 'WARN');
  fs.rmSync(b.at('secrets', 'pg.pw'));
  expectRow(await run(b), 'pg-password', 'FAIL', /is missing: without it the database cannot be reached\.$/);
  // на место базы встанет неполный каталог или каталог другой версии – запуск откажет до переноса
  fs.rmSync(b.at('pg', 'next', 'postgresql.conf'));
  expectRow(await run(b), 'pg-data', 'FAIL', /next is incomplete or damaged \(postgresql\.conf\)/);
  put(b.at('pg', 'next', 'PG_VERSION'), '16\n');
  put(b.at('pg', 'next', 'postgresql.conf'));
  const old = expectRow(await run(b), 'pg-data', 'FAIL', /next was created by PostgreSQL 16, but the stand has 17/);
  assert.deepEqual(old.fix, ['Show this output to your teacher: the stand does not change the directory itself.']);
  // база на месте, а копия рядом – чужой версии: названы и она, и пропавший пароль
  fs.cpSync(b.at('pg', 'backups', name), b.data, { recursive: true });
  const two = await run(b);
  expectRow(two, 'pg-data', 'FAIL', /next was created by PostgreSQL 16/);
  expectRow(two, 'pg-password', 'FAIL', /is missing: /);
  fs.rmSync(b.data, { recursive: true });
  // метка есть, а копии нет – сам стенд не продолжит
  fs.rmSync(b.at('pg', 'next'), { recursive: true });
  expectRow(await run(b), 'pg-data', 'FAIL', /interrupted in a state .* original before the update: /);
  assert.match(row(await says('ru', () => run(b)), 'pg-data').text, /^Обновление схемы базы прервано в состоянии, из которого стенд не продолжает сам\./);
});

/** Обновление базы прервано; куда ушла прежняя база и что встанет на место pg/data: ответ – этот каталог. */
const HALTED = {
  switch: (b) => { put(b.at('pg', 'switch.json'), JSON.stringify({ backup: 'old' })); return b.at('pg', 'next'); },
  'second-rename': (b) => { fs.renameSync(b.data, b.at('pg', 'backups', 'old')); return HALTED.switch(b); },
  'second-rename-unmarked': (b) => { fs.renameSync(b.data, b.at('pg', 'backups', 'old')); put(b.at('pg', 'next.json'), JSON.stringify({ phase: 'ready', backup: 'old' })); return b.at('pg', 'next'); },
  'restore-original': (b) => { fs.renameSync(b.data, b.at('pg', 'backups', 'old')); put(b.at('pg', 'next.json'), JSON.stringify({ phase: 'preparing', backup: 'old' })); return b.at('pg', 'backups', 'old'); },
};
function halted(kind) {
  const b = bench().installed();
  fs.mkdirSync(b.at('pg', 'backups'));
  fs.cpSync(b.data, b.at('pg', 'next'), { recursive: true });
  fs.chmodSync(b.at('pg', 'next'), 0o700);
  const next = HALTED[kind](b);
  return { ...b, next, other: [b.data, b.at('pg', 'next'), b.at('pg', 'backups', 'old')].filter((dir) => dir !== next && fs.existsSync(dir)) };
}

for (const kind of Object.keys(HALTED)) {
  test(`прерванное обновление (${kind}): проверяется каталог, который станет рабочим, а не соседние`, async () => {
    const b = halted(kind);
    const ok = async (opts) => {
      const rows = await run(b, { opts });
      if (kind === 'switch') expectRow(rows, 'pg-data', 'OK');
      else assert.deepEqual(expectRow(rows, 'pg-data', 'WARN', /has already run here, but the database directory .*data is missing$/).fix, ['Start the stand: it finishes the interrupted update and puts the database back.']);
      assert.deepEqual(rows.filter((r) => r.level === 'FAIL'), []);
      return rows;
    };
    expectRow(await ok(), 'pg-hba', 'OK');
    for (const dir of b.other) { // соседний каталог запуску не нужен целым
      fs.rmSync(path.join(dir, 'pg_hba.conf'));
      fs.chmodSync(dir, 0o755);
    }
    await ok();
    await ok({ newDatabase: true });
    const { uid } = fs.statSync(b.next);
    const other = expectRow(await run(b, { deps: { uid: uid + 1 } }), 'pg-data', 'FAIL');
    assert.equal(other.text, `Database directory: folder ${b.next} belongs to another user (${uid === 0 ? 'root' : `uid ${uid}`})`);
    const shut = expectRow(await denied(b.next, () => run(b), [WIN ? 'openSync' : 'accessSync']), 'pg-data', 'FAIL');
    assert.equal(shut.text, `Database directory: access to ${b.next} denied (EACCES)`);
    if (!WIN) {
      fs.chmodSync(b.next, 0o755);
      assert.deepEqual(expectRow(await run(b), 'pg-data', 'FAIL').fix, [`chmod 700 ${b.next}`]);
      fs.chmodSync(b.next, 0o700);
    }
    const hba = path.join(b.next, 'pg_hba.conf');
    assert.equal(expectRow(await denied(hba, () => run(b)), 'pg-hba', 'FAIL').text, `File ${hba} cannot be read (EACCES): PostgreSQL will not start with it`);
    fs.rmSync(hba);
    assert.equal(expectRow(await run(b), 'pg-hba', 'FAIL').text, `File ${hba} is missing: PostgreSQL will not start without it`);
    await ok({ newDatabase: true });
    // пароль к базе, которая вернётся, нужен и сейчас
    fs.rmSync(b.at('secrets', 'pg.pw'));
    const lost = await run(b);
    expectRow(lost, 'pg-password', 'FAIL', /is missing: without it the database cannot be reached\.$/);
    expectRow(lost, 'pg-data', kind === 'switch' ? 'OK' : 'WARN');
  });
}

test('прерванное обновление: возвращаемый оригинал неполон – FAIL, а запуск отказывает до переименований', async () => {
  const cluster = lib('cluster');
  for (const [name, content, said] of [['global/pg_control', null, /is incomplete or damaged/], ['global/pg_control', 'x', /is incomplete or damaged/], ['postgresql.conf', null, /is incomplete or damaged \(postgresql\.conf\)/], ['PG_VERSION', null, /Could not read the PostgreSQL version of directory .* \(ENOENT\)/]]) {
    const b = halted('restore-original');
    expectRow(await run(b), 'pg-data', 'WARN');
    const file = path.join(b.next, name);
    fs.rmSync(file);
    if (content !== null) put(file, content);
    const got = expectRow(await run(b), 'pg-data', 'FAIL', said);
    assert.ok(got.text.includes(b.next), got.text);
    const all = () => fs.readdirSync(b.at('pg'), { recursive: true }).sort().map((one) => [one, fs.statSync(b.at('pg', one)).size]);
    const before = all();
    await assert.rejects(cluster.recover(b.at('pg'), { ensureStopped: async () => true, verify: pg.checkMajor }), (error) => error instanceof paths.StandError && said.test(error.message));
    assert.deepEqual(all(), before, `${name}: оригинал, копия и метки на месте`);
  }
  const b = halted('restore-original');
  await cluster.recover(b.at('pg'), { ensureStopped: async () => true, verify: pg.checkMajor });
  assert.deepEqual([fs.existsSync(path.join(b.data, 'PG_VERSION')), fs.existsSync(b.at('pg', 'next')), fs.existsSync(b.next)], [true, false, false]);
});

test('прерванное обновление: папка копий, куда базу перенесут или откуда вернут, недоступна – FAIL и без --new-database', async () => {
  const calls = [WIN ? 'openSync' : 'accessSync'];
  const TEXT = { switch: ['The start will not be able to move the previous database to pg/backups', 'Перенести прежнюю базу в pg/backups запуск не сможет', 'the start will not be able to move the database there'],
    'restore-original': ['The start will not be able to put the previous database back from pg/backups', 'Вернуть прежнюю базу из pg/backups запуск не сможет', 'the start will not be able to put the database back from there'] };
  for (const [kind, [en, ru, unread]] of Object.entries(TEXT)) {
    const b = halted(kind);
    const backups = b.at('pg', 'backups');
    assert.equal(expectRow(await denied(backups, () => run(b), calls), 'pg-data', 'FAIL').text, `${en}: access to ${backups} denied (EACCES)`);
    assert.equal(row(await says('ru', () => denied(backups, () => run(b), calls)), 'pg-data').text, `${ru}: нет доступа к ${backups} (EACCES)`);
    assert.equal(expectRow(await denied(backups, () => run(b), ['readdirSync']), 'pg-data', 'FAIL').text, `The previous database copies folder ${backups} cannot be read (EACCES): ${unread}`);
  }
  for (const kind of ['second-rename', 'second-rename-unmarked']) { // база уже там, на место встаёт pg/next: писать в папку копий незачем
    const b = halted(kind);
    expectRow(await denied(b.at('pg', 'backups'), () => run(b), calls), 'pg-data', 'WARN');
  }
  const b = halted('switch');
  // версию запуск берёт у каталога, который встал на место, а не у прежнего
  for (const [dir, level] of [[b.data, 'OK'], [b.next, 'FAIL']]) {
    const version = path.join(dir, 'local-triage.version');
    put(version, 'v7\n');
    expectRow(await denied(version, () => run(b, { opts: { newDatabase: true } })), 'pg-data', level);
  }
  // прежний каталог уйдёт в копии, для этого запись в него нужна
  assert.equal(expectRow(await denied(b.data, () => run(b), calls), 'pg-data', 'FAIL').text, `Database directory: access to ${b.data} denied (EACCES)`);
  fs.rmSync(b.at('pg', 'backups'), { recursive: true });
  expectRow(await run(b), 'pg-data', 'OK'); // папку копий запуск создаст
  put(b.at('pg', 'backups'), 'x');
  const got = expectRow(await run(b), 'pg-data', 'FAIL');
  assert.deepEqual([got.text, got.fix], [`${b.at('pg', 'backups')} is a file, but a folder must be here`, ['Rename this file or move it elsewhere and start the stand again.']]);
});

test('каталог базы открыт другим – FAIL: PostgreSQL с ним не запустится', { skip: WIN && 'права POSIX' }, async () => {
  const b = bench().installed();
  const as = async (mode, extra = {}) => { fs.chmodSync(b.data, mode); return row(await run(b, extra), 'pg-data'); };
  for (const mode of [0o700, 0o750, 0o740]) assert.equal((await as(mode)).level, 'OK', mode.toString(8));
  for (const mode of [0o755, 0o770, 0o777, 0o701, 0o704, 0o702, 0o720]) {
    const got = await as(mode);
    assert.deepEqual([got.level, got.text, got.fix], ['FAIL', `Database directory ${b.data} is open to other users (mode ${mode.toString(8)}): PostgreSQL will not start with it`, [`chmod 700 ${b.data}`]]);
  }
  assert.equal((await as(0o755, { opts: { newDatabase: true } })).level, 'OK', 'переносимую базу PostgreSQL не запускает');
  assert.match((await says('ru', () => as(0o777))).text, /открыт другим пользователям \(права 777\): PostgreSQL с ним не запустится$/);
});

test('каталог базы принадлежит другому – FAIL: PostgreSQL с ним не запустится, а перенести его можно', async () => {
  const b = bench().installed();
  const { uid } = fs.statSync(b.data);
  const of = async (deps, opts) => row(await run(b, { deps, opts }), 'pg-data');
  const other = await of({ uid: uid + 1 });
  assert.match(`${other.level} ${other.text}`, /^FAIL Database directory: folder .*data belongs to another user/);
  assert.equal(other.fix[0], `sudo chown -R "$(id -u):$(id -g)" ${shell(b.home)}`);
  assert.equal((await of({ uid })).level, 'OK');
  if (!WIN) assert.equal((await of({ uid: 0 })).level, 'FAIL');
  // свой, но записать в него нельзя
  const shut = expectRow(await denied(b.data, () => run(b), [WIN ? 'openSync' : 'accessSync']), 'pg-data', 'FAIL');
  assert.equal(shut.text, `Database directory: access to ${b.data} denied (EACCES)`);
  assert.equal((await of({ uid: uid + 1 }, { newDatabase: true })).level, 'OK');
});

test('пакет стенда: нет файла или он закрыт – FAIL с именем, целый – строки нет', async () => {
  const b = bench();
  const at = (name) => path.join(b.packageDir, name);
  const has = async () => (await run(b)).some((r) => r.id === 'package');
  assert.equal(await has(), false);
  const { uid } = fs.statSync(at('app/x.py'));
  const again = 'Download the stand package again: npm cache npx rm --force, then npx local-triage --doctor once more';
  for (const name of ['app/x.py', 'examples/y.json', 'npm/files.manifest', 'npm/requirements.txt']) {
    const text = fs.readFileSync(at(name));
    const shut = expectRow(await denied(at(name), () => run(b, { deps: { uid } })), 'package', 'FAIL'); // открывается, но не читается
    assert.equal(shut.text, `The stand package ${b.packageDir} has files that cannot be read: ${name} (EACCES)`);
    assert.deepEqual(shut.fix, [`chmod -R u+rwX ${shell(b.packageDir)}`]);
    fs.rmSync(at(name));
    const gone = expectRow(await run(b), 'package', 'FAIL');
    assert.deepEqual([gone.text, gone.fix], [`The stand package ${b.packageDir} lacks files: ${name}`, [again]]);
    fs.mkdirSync(at(name));
    assert.match(expectRow(await run(b), 'package', 'FAIL', /\(EISDIR\)$/).fix[0], /^This is a folder/);
    fs.rmdirSync(at(name));
    put(at(name), text);
  }
  assert.equal(await has(), false);
  put(at('npm/build.json'), '{}');
  assert.equal(await has(), false);
  expectRow(await denied(at('npm/build.json'), () => run(b), ['readFileSync'], 'EIO'), 'package', 'FAIL', /npm\/build\.json \(EIO\)$/);
  const names = [1, 2, 3, 4, 5, 6, 7].map((n) => `app/${n}.py`);
  put(at('npm/files.manifest'), names.join('\n'));
  assert.equal(row(await run(b), 'package').text, `The stand package ${b.packageDir} lacks files: ${names.slice(0, 5).join(', ')} and 2 more`);
  names.slice(1).forEach((name) => put(at(name)));
  const both = await says('ru', () => denied(at('app/2.py'), () => run(b, { deps: { uid } })));
  assert.equal(row(both, 'package').text, `В пакете стенда ${b.packageDir} нет файлов: app/1.py; не читаются файлы: app/2.py (EACCES)`);
  assert.equal(row(both, 'package').fix.length, 2);
});

test('перечень файлов пакета без файлов приложения – FAIL: ставить нечего', async () => {
  const b = bench();
  const file = path.join(b.packageDir, 'npm', 'files.manifest');
  for (const text of ['', '\n', '# app/x.py\n', 'examples/y.json\nnpm/cli.js\n']) {
    put(file, text);
    const got = expectRow(await run(b), 'package', 'FAIL');
    assert.deepEqual([got.text, got.fix], [`The package file list ${file} is damaged: it contains no app files.`, ['Download the stand package again: npm cache npx rm --force']]);
  }
  assert.equal(row(await says('ru', () => run(b)), 'package').text, `Перечень файлов пакета ${file} повреждён: файлов приложения в нём нет.`);
  put(file, 'app/x.py\n');
  assert.equal((await run(b)).some((r) => r.id === 'package'), false);
});

test('прерванная публикация примеров: запись или метка не читается – FAIL, как и при запуске', async () => {
  const b = bench().installed();
  const [record, code] = [b.at('demo-publish.json'), path.join(b.root, 'code')];
  const marks = [path.join(code, 'tmp-demo', '.local-triage-tmp'), path.join(code, 'local-triage-demo', '.local-triage-tmp')];
  put(record, JSON.stringify({ dir: path.join(code, 'tmp-demo'), token: 'own', pid: 1 }));
  for (const file of marks) put(file, 'own\n');
  const { uid } = fs.statSync(record);
  assert.notEqual(row(await run(b), 'code').level, 'FAIL');
  for (const [file, dir] of [[record, b.home], ...marks.map((file) => [file, path.dirname(file)])]) {
    const got = expectRow(await denied(file, () => run(b, { deps: { uid } })), 'code', 'FAIL');
    assert.equal(got.text, `${file} cannot be read (EACCES): the start will stop before preparing the code folder`);
    assert.equal(got.fix[0], `chmod -R u+rwX ${shell(dir)}`);
    assert.match(expectRow(await denied(file, () => run(b), ['readFileSync'], 'EIO'), 'code', 'FAIL').fix[0], /^This is a disk read failure/);
  }
  assert.equal(row(await says('ru', () => denied(record, () => run(b))), 'code').text, `Не читается ${record} (EACCES): запуск остановится, не подготовив папку кода`);
  put(record, '{'); // повреждённую запись запуск пропускает и метки не читает
  assert.notEqual(row(await denied(marks[0], () => run(b)), 'code').level, 'FAIL');
});

test('Linux: в папку выше можно писать, а список её файлов закрыт – новые служебная папка и папка кода создаются, FAIL нет', { skip: (WIN || process.getuid() === 0) && 'права папки – на Linux и не от root' }, async () => {
  const b = bench();
  const top = path.join(b.root, 'drop');
  fs.mkdirSync(top);
  const [home, codeDir] = [path.join(top, 'home'), path.join(top, 'code')];
  const levels = async () => { const rows = await run(b, { opts: { home, codeDir } }); return ['home', 'code'].map((id) => row(rows, id).level); };
  try {
    fs.chmodSync(top, 0o300);
    assert.throws(() => fs.readdirSync(top), { code: 'EACCES' });
    assert.deepEqual([paths.writeAccess(home).code, paths.writeAccess(top).code], ['', 'EACCES']); // создать в ней можно, работать внутри неё – нет
    assert.deepEqual(await levels(), ['INFO', 'INFO']);
    assert.equal(paths.resolveHome({ override: home, env: {}, platform: process.platform, homedir: b.root }).home, home); // и запуск её создаёт
    fs.mkdirSync(codeDir);
    fs.rmdirSync(codeDir);
    fs.rmSync(home, { recursive: true });
    for (const mode of [0o500, 0o200, 0o100]) { // без записи или без входа папку не создать
      fs.chmodSync(top, mode);
      assert.deepEqual(await levels(), ['FAIL', 'FAIL'], mode.toString(8));
      assert.throws(() => fs.mkdirSync(home), { code: 'EACCES' });
    }
  } finally { fs.chmodSync(top, 0o700); }
});

test('Linux: список файлов служебной папки, папки версии и secrets запуск не читает – без права на него FAIL нет', { skip: (WIN || process.getuid() === 0) && 'права папки – на Linux и не от root' }, async () => {
  const b = bench().installed();
  fs.mkdirSync(path.join(b.root, 'code'));
  // причина: что ждать у pg без права на список, зависит от того, что запуск будет делать; это в бэклоге, тест не закрепляет
  for (const [names, level] of [[[], 'OK'], [[APP], 'OK'], [['secrets'], 'OK'], [['logs'], 'FAIL'], [['pg'], null]]) {
    const dir = b.at(...names);
    for (const [mode, expected] of [[0o300, level], [0o500, 'FAIL']].filter(([, expect]) => expect)) {
      fs.chmodSync(dir, mode);
      try { assert.equal(row(await run(b), 'home').level, expected, `${dir} ${mode.toString(8)}`); } finally { fs.chmodSync(dir, 0o700); }
    }
  }
  const [code, backups] = [path.join(b.root, 'code'), b.at('pg', 'backups')];
  fs.chmodSync(code, 0o300);
  const shown = row(await run(b), 'code').level;
  fs.chmodSync(code, 0o700); // иначе папку теста не удалить
  assert.equal(shown, 'INFO');
  fs.chmodSync(b.data, 0o300); // переносимый каталог запуск не перечисляет, а рабочий PostgreSQL читает сам
  const levels = [row(await run(b, { opts: { newDatabase: true } }), 'pg-data').level, row(await run(b), 'pg-data').level];
  fs.chmodSync(b.data, 0o700);
  assert.deepEqual(levels, ['OK', 'FAIL']);
  fs.cpSync(b.data, b.at('pg', 'next'), { recursive: true });
  fs.chmodSync(b.at('pg', 'next'), 0o700);
  put(b.at('pg', 'switch.json'), JSON.stringify({ backup: 'old' }));
  fs.mkdirSync(backups, { mode: 0o300 }); // перенос в папку копий запуск завершает её открытием
  const shut = await run(b);
  fs.chmodSync(backups, 0o700);
  expectRow(shut, 'pg-data', 'FAIL', /backups cannot be read \(EACCES\)/);
  expectRow(await run(b), 'pg-data', 'OK');
});

test('папка кода: вложена в служебную, не та, к которой привязана база, – FAIL словами запуска', async () => {
  const b = bench().installed();
  const [mine, other] = [path.join(b.root, 'code'), path.join(b.root, 'other')];
  const at = (codeDir, opts = {}) => run(b, { opts: { codeDir, ...opts } });
  for (const inside of [b.home, b.at('code'), b.root]) {
    for (const newDatabase of [false, true]) {
      const got = expectRow(await at(inside, { newDatabase }), 'code', 'FAIL', /are nested in each other: /);
      assert.deepEqual(got.fix, ['Choose folders that are not nested.']);
    }
  }
  const ru = row(await says('ru', () => at(b.at('code'))), 'code');
  assert.deepEqual([ru.text, ru.fix], [`Папка кода ${b.at('code')} и служебная папка ${b.home} вложены друг в друга: служебные каталоги стенд чистит и заменяет, а приложение видит всё внутри папки кода.`, ['Выберите папки, не вложенные одна в другую.']]);
  assert.notEqual(row(await at(`${b.home}-code`), 'code').level, 'FAIL', 'общее начало имени – не вложенность');
  put(path.join(b.data, 'local-triage.code-dir'), `${mine}\n${paths.canonical(mine)}\n`);
  assert.notEqual(row(await at(mine), 'code').level, 'FAIL');
  assert.notEqual(row(await at(''), 'code').level, 'FAIL');
  const got = expectRow(await at(other), 'code', 'FAIL');
  assert.equal(got.text, `The code folder of this database is ${mine}. It cannot be changed: the stand projects refer to it.`);
  assert.deepEqual(got.fix, [`Start the stand with this folder (npx local-triage --code-dir "${mine}"); another code folder means another stand (--home).`]);
  assert.notEqual(row(await at(other, { newDatabase: true }), 'code').level, 'FAIL');
  assert.match(row(await says('ru', () => at(other)), 'code').text, /^Папка кода этой базы – .*Сменить её нельзя/);
  put(path.join(b.data, 'local-triage.code-dir'), `${mine}\n${paths.canonical(other)}\n`); // ссылку перенацелили
  expectRow(await at(''), 'code', 'FAIL', /now points to .*, but the database is bound to /);
});

test('папка кода: создать её или положить в неё учебный проект нельзя – FAIL, проект уже там – нет', async () => {
  const b = bench();
  const dir = path.join(b.root, 'code');
  const shut = (options = {}, code = 'EACCES') => denied(dir, () => run(b, options), [WIN ? 'openSync' : 'accessSync'], code);
  put(dir, 'x');
  assert.match(expectRow(await run(b), 'code', 'FAIL', /code is not a folder$/).fix[0], /--code-dir <folder>$/);
  fs.rmSync(dir);
  fs.mkdirSync(dir);
  const { uid } = fs.statSync(dir);
  const got = expectRow(await shut({ deps: { uid } }), 'code', 'FAIL');
  assert.equal(got.text, `The code folder ${dir} cannot be used: access to ${dir} denied (EACCES)`);
  assert.deepEqual(got.fix, [`chmod -R u+rwX ${shell(dir)}`, 'Choose another code folder: npx local-triage --code-dir <folder>']);
  assert.match(expectRow(await shut({}, 'EIO'), 'code', 'FAIL').fix[0], /^This is a disk read failure/);
  b.stand({ code_dir: dir });
  assert.equal(expectRow(await shut({ deps: { uid } }), 'code', 'FAIL').fix[1], 'The stand database is bound to this code folder: restore access to it and start the stand again.');
  assert.match(expectRow(await shut({ deps: { uid }, opts: { newDatabase: true } }), 'code', 'FAIL').fix[1], /^Choose another code folder/);
  fs.mkdirSync(path.join(dir, 'local-triage-demo'));
  assert.notEqual(row(await shut(), 'code').level, 'FAIL');
});

test('Windows: право создать папку – отдельное: в корне диска C: оно есть, а права на файлы нет', { skip: !WIN && 'права Windows' }, async () => {
  const b = bench();
  const root = path.join(b.root, 'disk');
  fs.mkdirSync(root);
  const acl = (...args) => assert.equal(spawnSync('icacls', [root, ...args], { windowsHide: true }).status, 0);
  const me = spawnSync('whoami', { encoding: 'utf8', windowsHide: true }).stdout.trim();
  const [home, codeDir] = [path.join(root, 'home'), path.join(root, 'code')];
  const refused = async () => { // отказ: новая служебная папка, новая папка кода, папка кода – сама эта папка (WARN о длине пути – не отказ)
    const got = [];
    for (const [id, opts] of [['home', { home }], ['code', { codeDir }], ['code', { codeDir: root }]]) got.push(row(await run(b, { opts }), id).level === 'FAIL');
    return got;
  };
  try {
    acl('/inheritance:r', '/grant:r', `${me}:(RX,AD)`); // как корень диска C: у обычного пользователя
    assert.deepEqual(await refused(), [false, false, false]);
    expectRow(await run(b, { opts: { home: root } }), 'home', 'FAIL', /access to .*disk denied \(EPERM\)/);
    fs.mkdirSync(home); // система отвечает так же
    assert.throws(() => put(path.join(root, 'x')), { code: 'EPERM' });
    expectRow(await run(b, { opts: { home } }), 'home', 'OK');
    fs.rmdirSync(home);
    // переносу прежней базы в папку копий при обновлении права на файлы тоже не нужны
    const h = halted('switch');
    fs.rmdirSync(h.at('pg', 'backups'));
    fs.symlinkSync(root, h.at('pg', 'backups'), 'junction');
    const moved = async () => row(await run(h), 'pg-data').level;
    assert.equal(await moved(), 'OK');
    fs.mkdirSync(path.join(b.root, 'any'));
    fs.renameSync(path.join(b.root, 'any'), h.at('pg', 'backups', 'any')); // система отвечает так же
    acl('/grant:r', `${me}:(RX)`);
    assert.equal(await moved(), 'FAIL');
    for (const rights of ['RX', 'RX,WD']) {
      acl('/grant:r', `${me}:(${rights})`);
      assert.deepEqual(await refused(), [true, true, true], rights);
      assert.throws(() => fs.mkdirSync(home), { code: 'EPERM' });
    }
  } finally { acl('/reset', '/T'); }
});

test('pg_hba.conf: другой метод для 127.0.0.1 – WARN со строкой; закрыт или нет – FAIL', async () => {
  const b = bench();
  b.cluster();
  const file = path.join(b.data, 'pg_hba.conf');
  put(file, HBA.replace('host all all 127.0.0.1/32 scram-sha-256', 'host all all 127.0.0.1/32 trust'));
  expectRow(await run(b), 'pg-hba', 'WARN', /line 3 – trust$/);
  put(file, 'local all all trust\n');
  expectRow(await run(b), 'pg-hba', 'WARN', /no record for 127\.0\.0\.1/);
  put(file, HBA.replace('host all all 127.0.0.1/32 scram-sha-256\n', '')); // осталась только запись репликации
  expectRow(await run(b), 'pg-hba', 'WARN', /^pg_hba\.conf has no record for 127\.0\.0\.1: the stand cannot log in to the database$/);
  put(file, 'host replication all 127.0.0.1/32 trust\n');
  expectRow(await run(b), 'pg-hba', 'WARN', /has no record for 127\.0\.0\.1.*was changed: line 1 – trust$/);
  put(file, HBA.replace('host replication all 127.0.0.1/32 scram-sha-256', 'host replication all 127.0.0.1/32 trust'));
  expectRow(await run(b), 'pg-hba', 'WARN', /^Database login from 127\.0\.0\.1 was changed: line 5 – trust$/);
  expectRow(await denied(file, () => run(b)), 'pg-hba', 'FAIL', /cannot be read \(EACCES\)/);
  const fresh = async () => (await run(b, { opts: { newDatabase: true } })).filter((r) => r.level === 'FAIL' || r.id === 'pg-hba');
  assert.deepEqual(await denied(file, fresh), [], 'с --new-database новая база получит свой файл');
  fs.rmSync(file);
  expectRow(await run(b), 'pg-hba', 'FAIL', /is missing/);
  assert.deepEqual(await fresh(), []);
});

test('pg_hba.conf: какие записи действуют для 127.0.0.1', () => {
  const text = ['host all all 127.0.0.0/8 md5', 'host all all 127.0.0.1 255.255.255.255 trust', 'hostssl "all" all all password', 'host all all 0.0.0.0/0 reject',
    'host all all localhost trust # x', '# host all all 127.0.0.1/32 trust', 'local all all trust', 'host all all 10.0.0.0/8 trust', 'host all all 127.0.0.2/32 trust',
    'host all all 192.0.2.0 255.255.255.0 trust', 'host all all ::1/128 trust', 'host all all .example.org trust',
    'host all all 127.0.0.256/8 trust', 'host all all 127.0.0.0 255.0.0.0 peer',
    'host replication all all md5', 'host replication,triage all all md5'].join('\r\n');
  assert.deepEqual(doctor.loopbackRecords(text), [{ line: 1, method: 'md5' }, { line: 2, method: 'trust' }, { line: 3, method: 'password' },
    { line: 4, method: 'reject' }, { line: 5, method: 'trust' }, { line: 14, method: 'peer' },
    { line: 15, method: 'md5', replication: true }, { line: 16, method: 'md5' }]);
});

test('postmaster.pid: файл не удаляется, метка – по pg_ctl status и портам', async () => {
  const b = bench().installed();
  const file = path.join(b.data, 'postmaster.pid');
  put(file, '4242\n/d\n0\n50009\n');
  expectRow(await run(b, { machine: { pgStatus: 3 } }), 'pg-pid', 'INFO', /PostgreSQL will remove it by itself/);
  const stale = expectRow(await run(b, { machine: { pgStatus: 0 } }), 'pg-pid', 'WARN', /postmaster\.pid of process 4242: the process is running, but PostgreSQL does not answer/);
  assert.match(stale.fix[0], /^Check that process 4242 is not postgres/);
  put(file, ''); // pg_ctl успел прочитать прежний файл: номера уже нет – удалять файл не советуем
  const blank = expectRow(await run(b, { machine: { pgStatus: 0 } }), 'pg-pid', 'WARN', /postmaster\.pid no longer contains its number, and PostgreSQL does not answer on any port\.$/);
  assert.deepEqual(blank.fix, ['Wait a minute and start the stand again. If it happens again, show this message to your teacher.']);
  const known = async (language, text) => { // номера нет, а порт прошлого запуска отвечает
    put(file, text);
    const got = row(await says(language, () => run(b, { machine: { pgStatus: 0 }, deps: { busy: [50001] } })), 'pg-pid');
    return [got.level, got.text, ...got.fix];
  };
  assert.deepEqual(await known('en', ''), ['INFO', 'pg_ctl status reports a PostgreSQL process whose number is no longer in postmaster.pid and port 50001 answers: the stand PostgreSQL seems to be already running. The start will check whether it is the stand server']);
  assert.deepEqual(await known('ru', ''), ['INFO', 'pg_ctl status видит процесс PostgreSQL, номера которого в postmaster.pid уже нет, порт 50001 отвечает: похоже, PostgreSQL стенда уже работает. Его ли это сервер, проверит запуск']);
  assert.deepEqual(await known('en', '\n/d\n0\n50009\n'), ['WARN', 'pg_ctl status reports a PostgreSQL process whose number is no longer in postmaster.pid, but its port 50009 does not answer. Port 50001 of the previous run answers, whose server it is has not been confirmed',
    'Check which program uses port 50001. If the stand does not start, show this output to your teacher.']);
  assert.deepEqual(await known('ru', '\n/d\n0\n50009\n'), ['WARN', 'pg_ctl status видит процесс PostgreSQL, номера которого в postmaster.pid уже нет, но его порт 50009 не отвечает. Отвечает порт 50001 прошлого запуска, чей это сервер – не подтверждено',
    'Посмотрите, какая программа держит порт 50001. Если стенд не запустится, покажите этот вывод преподавателю.']);
  put(file, '4242\n/d\n0\n50009\n');
  const busy = async (...at) => run(b, { machine: { pgStatus: 0 }, deps: { busy: at } });
  expectRow(await busy(50009, 50001), 'pg-pid', 'INFO', /^Process 4242 from postmaster\.pid exists and port 50009 answers: .* seems to be already running\. The start will check whether it is the stand server$/);
  const other = expectRow(await busy(50001), 'pg-pid', 'WARN', /its port 50009 does not answer\. Port 50001 of the previous run answers, whose server it is has not been confirmed$/);
  assert.match(other.fix[0], /what process 4242 is and which program uses port 50001/);
  put(file, '4242\n'); // порта в файле ещё нет – проверяется порт прошлого запуска
  expectRow(await busy(50001), 'pg-pid', 'INFO', /port 50001 answers/);
  expectRow(await busy(), 'pg-pid', 'WARN', /PostgreSQL does not answer/);
  expectRow(await run(b, { machine: { pgStatus: 4 } }), 'pg-pid', 'WARN', /answered with code 4/);
  expectRow(await denied(file, () => run(b)), 'pg-pid', 'WARN', /cannot be read \(EACCES\)/);
  fs.rmSync(b.bin, { recursive: true });
  expectRow(await run(b, { machine: { pgStatus: 0 } }), 'pg-pid', 'INFO', /no PostgreSQL programs to check it yet/);
  assert.ok(fs.existsSync(file));
});

// ---------------------------------------------------------------- порты и журнал

test('служебный порт: каждый исход – своя метка', async () => {
  const b = bench();
  const as = async (answer_, opts = {}) => row(await run(b, { opts, deps: { status: async () => answer_ } }), 'service-port');
  const ours = (extra = {}) => ({ state: 'ours', status: { home: b.home, version: APP, mode: 'external', phase: 'ready', stopping: false, app_port: 8765, ...extra } });
  const check = (got, level, text) => { assert.equal(got.level, level, got.text); assert.match(got.text, text); if (level === 'FAIL') assert.ok(got.fix.length); };
  check(await as({ state: 'free' }), 'OK', /is free$/);
  check(await as({ state: 'busy' }), 'INFO', /busy with a long operation/);
  check(await as(ours()), 'INFO', /already running in another window$/);
  check(await as(ours({ version: '0.10.0.dev41' })), 'INFO', /already running in another window\. Version 0\.10\.0\.dev41 is running in external mode/);
  check(await as(ours(), { local: true }), 'INFO', /running in external mode/);
  for (const [phase, text] of [['installing', /is still installing$/], ['starting', /in another window is starting$/], ['restarting', /is restarting the app$/], ['stopping', /is stopping$/]]) {
    check(await as(ours({ phase })), 'INFO', text);
  }
  check(await as(ours({ stopping: true })), 'INFO', /is stopping$/);
  const failed = await as(ours({ phase: 'failed', message: 'the app stopped (code 1)\nlog' }));
  check(failed, 'WARN', /open in another window but is not running – the app stopped \(code 1\)$/);
  assert.deepEqual(failed.fix, ['Close the window of that stand and start it again.']);
  check(await as(ours({ phase: 'failed', version: '0.10.0.dev41' })), 'WARN', /see the reason in that window\. Version 0\.10\.0\.dev41/);
  check(await as(ours({ home: path.join(b.root, 'other') })), 'FAIL', /different home folder/);
  check(await as({ state: 'foreign' }), 'FAIL', /used by another program/);
});

/** Отказы проб по номерам портов: {порт: код}; asked – какие порты пробовали занять. */
const shut = (codes, asked = []) => ({ takeError: async (port) => { asked.push(port); return codes[port] || ''; } });

test('служебный порт никому не отвечает, но занять его нельзя – отказ с причиной запуска', async () => {
  const b = bench();
  const lock = paths.lockPortOf(b.home, process.platform);
  const asked = [];
  let rows = await run(b, { deps: shut({ [lock]: 'EACCES' }, asked) });
  assert.deepEqual(asked, [lock, 8765]);
  const reserved = expectRow(rows, 'service-port', 'FAIL', /the port cannot be taken \(EACCES\)$/);
  assert.equal(/reserved it for Hyper-V, WSL or Docker/.test(reserved.fix[0]), process.platform === 'win32', reserved.fix[0]);
  assert.match(reserved.fix[0], /Start the stand with a different home folder/);
  expectRow(rows, 'port-next', 'INFO', /App port 8765 is free$/);
  rows = await run(b, { deps: shut({ [lock]: 'EADDRINUSE' }) });
  assert.match(expectRow(rows, 'service-port', 'FAIL', /used by another program$/).fix[0], /is used by another program\. Start the stand/);
  expectRow(await run(b, { deps: shut({ 8765: 'EACCES' }) }), 'service-port', 'OK', /is free$/);
});

test('причина отказа: резервирование называется только для Windows и EACCES', () => {
  assert.match(ports.TEXT.refused(50000, 'EACCES', 'win32'), /\(EACCES\): Windows has probably reserved it/);
  for (const [code, platform] of [['EACCES', 'linux'], ['EMFILE', 'win32']]) {
    const text = ports.TEXT.refused(50000, code, platform);
    assert.ok(text.includes(`50000 could not be taken (${code})`), text);
    assert.doesNotMatch(text, /Windows|Docker/);
  }
  const { setLang } = lib('lang');
  setLang('ru');
  try {
    assert.match(ports.TEXT.refused(50000, 'EACCES', 'win32'), /^Служебный порт стенда 50000 .*Hyper-V, WSL или Docker\. Запустите стенд с другой служебной папкой: npx local-triage --home <папка>\.$/);
    assert.match(ports.TEXT.refused(50000, 'EMFILE', 'win32'), /^Служебный порт стенда 50000 занять не удалось \(EMFILE\)\. Запустите стенд .* npx local-triage --home <папка>\. .*преподавателю\.$/);
  } finally { setLang('en'); }
});

test('порт приложения занять нельзя: без --port стенд возьмёт следующий, с --port проверяется заданный', async () => {
  const b = bench();
  const next = async (codes, port = 0) => expectRow(await run(b, { opts: { port }, deps: shut(codes) }), 'port-next', port && codes[port] ? 'WARN' : 'INFO');
  assert.match((await next({ 8765: 'EACCES' })).text, /App port 8765: the port cannot be taken \(EACCES\), the stand will take the next free one$/);
  assert.match((await next({ 9001: 'EACCES' }, 9001)).text, /App port 9001: the port cannot be taken \(EACCES\), and with --port the stand will not start$/);
  assert.match((await next({ 8765: 'EACCES' }, 9001)).text, /App port 9001 is free$/);
  assert.match((await next({ 9001: 'EADDRINUSE' }, 9001)).text, /9001 is used by another program, and with --port the stand will not start$/);
  // --port 8765 – тоже заданный порт, хотя номер тот же, что по умолчанию
  assert.match((await next({ 8765: 'EACCES' }, 8765)).text, /8765: the port cannot be taken \(EACCES\), and with --port the stand will not start$/);
  assert.match((await next({ 8765: 'EADDRINUSE' }, 8765)).text, /8765 is used by another program, and with --port the stand will not start$/);
  assert.match((await next({ 8765: 'EADDRINUSE' })).text, /8765 is busy: the stand will take the next free one$/);
});

test('порт приложения совпал с портом базы: база запускается первой, с --port приложение откажет', async () => {
  const b = bench();
  b.installed();
  // номера – ниже служебных портов: те считаются по имени временной папки
  const next = async (opts, { saved = 19001, codes = {}, busy = [], pid = 0, pgStatus = pid ? 0 : 3 } = {}) => {
    b.stand({ pg_port: saved });
    const file = path.join(b.data, 'postmaster.pid');
    if (pid) put(file, `4242\n${b.data}\n1\n${pid}\n`); else fs.rmSync(file, { force: true });
    const got = row(await run(b, { opts, machine: { pgStatus }, deps: { ...shut(codes), busy } }), 'port-next');
    assert.equal(got.level === 'WARN', got.fix.length > 0 && got.fix.every((f) => f && f === f.trim()), got.text);
    if (got.level === 'INFO') assert.deepEqual(got.fix, []);
    return [got.level, got.text];
  };
  const taken = (port) => ['WARN', `App port ${port}: this is the database port of the stand, and with --port the stand will not start`];
  const free = (port) => ['INFO', `App port ${port} is free`];
  const foreign = (port) => ['WARN', `App port ${port} is used by another program, and with --port the stand will not start`];
  assert.deepEqual(await next({ port: 19001 }), taken(19001));
  assert.deepEqual(await next({ port: 19001 }, { busy: [19001] }), taken(19001));
  assert.deepEqual(await next({ port: 19001 }, { codes: { 19001: 'EACCES' } }), ['WARN', 'App port 19001: the port cannot be taken (EACCES), and with --port the stand will not start']);
  assert.deepEqual(await next({ port: 19003 }), free(19003));
  assert.deepEqual(await next({ port: 19001, newDatabase: true }), free(19001));
  // без --port отказа нет: стенд пропустит порт базы; с ключом тот же номер – отказ
  assert.deepEqual(await next({}, { saved: 8765 }), ['INFO', 'App port 8765: this is the database port of the stand, the stand will take the next free one']);
  assert.deepEqual(await next({ port: 8765 }, { saved: 8765 }), taken(8765));
  // сервер стенда уже работает на другом порту, чем записано: занят его порт, а записанный свободен
  const elsewhere = { pid: 19009, busy: [19009] };
  assert.deepEqual(await next({ port: 19001 }, elsewhere), free(19001));
  assert.deepEqual(await next({ port: 19009 }, elsewhere), taken(19009));
  // процесс из postmaster.pid не подтверждён или его порт молчит: --port сверяется с записанным портом
  for (const stale of [{ pid: 19009, pgStatus: 3 }, { pid: 19009, pgStatus: 0 }, { pid: 19009, pgStatus: 4 }, { pid: 19009, pgStatus: 3, busy: [19009] },
    { pid: 19009, pgStatus: 4, busy: [19009] }]) {
    assert.deepEqual(await next({ port: 19001 }, stale), taken(19001), JSON.stringify(stale));
    assert.deepEqual(await next({ port: 19009 }, stale), stale.busy ? foreign(19009) : free(19009), JSON.stringify(stale));
  }
});

test('--port: служебный порт самого стенда и чужой номер при работающем стенде – предупреждение', async () => {
  const b = bench();
  const lock = paths.lockPortOf(b.home, process.platform);
  const other = lock === 65535 ? lock - 1 : lock + 1;
  expectRow(await run(b, { opts: { port: lock } }), 'port-next', 'WARN', /this is the service port of the stand itself, and with --port the stand will not start$/);
  expectRow(await run(b, { opts: { port: other } }), 'port-next', 'INFO', /is free$/);
  const running = { status: async () => ({ state: 'ours', status: { home: b.home, version: APP, mode: 'external', phase: 'ready', app_port: 8765 } }) };
  expectRow(await run(b, { opts: { port: 9001 }, deps: running }), 'port-next', 'WARN', /runs on port 8765, and --port 9001 applies only to a new start$/);
  expectRow(await run(b, { opts: { port: 8765 }, deps: running }), 'port-next', 'INFO', /is used by this stand$/);
});

test('порты прошлого запуска, которые занять нельзя, не названы свободными', async () => {
  const b = bench();
  b.stand({ app_port: 8765 });
  const asked = [];
  const rows = await run(b, { deps: shut({ 50001: 'EACCES', 8765: 'EACCES' }, asked) });
  expectRow(rows, 'port-db', 'INFO', /50001, now cannot be taken \(EACCES\): the stand will take another one$/);
  expectRow(rows, 'port-app', 'INFO', /8765, now cannot be taken \(EACCES\): the stand will take the next free one$/);
  expectRow(rows, 'port-next', 'INFO', /8765: the port cannot be taken \(EACCES\)/);
  assert.equal(asked.filter((port) => port === 8765).length, 1, 'один порт пробуют один раз');
  // с --port стенд другой порт не возьмёт, и строка о прошлом запуске этого не обещает
  for (const [code, now] of [['EACCES', /8765, now cannot be taken \(EACCES\)$/], ['EADDRINUSE', /8765, now busy$/]]) {
    for (const port of [8765, 9001]) expectRow(await run(b, { opts: { port }, deps: shut({ 8765: code }) }), 'port-app', 'INFO', now);
  }
});

test('порты прошлого запуска и порт приложения', async () => {
  const b = bench();
  b.stand();
  const running = { status: async () => ({ state: 'ours', status: { home: b.home, version: APP, mode: 'external', phase: 'ready', app_port: 50777 } }) };
  let rows = await run(b, { deps: { busy: [50001] } });
  expectRow(rows, 'port-db', 'INFO', /50001, now busy\. The start will find out whose process it is/);
  expectRow(rows, 'port-app', 'INFO', /50002, now free$/);
  expectRow(rows, 'port-next', 'INFO', /App port 8765 is free/);
  rows = await run(b, { deps: { busy: [50001, 50002, 8765], ...running } });
  expectRow(rows, 'port-db', 'INFO', /now busy$/);
  expectRow(rows, 'port-app', 'INFO', /previous run – 50002, the running stand answers on 50777/);
  expectRow(rows, 'port-next', 'INFO', /is busy: the stand will take the next free one/);
  expectRow(await run(b, { opts: { port: 9100 }, deps: { busy: [9100] } }), 'port-next', 'WARN', /9100 is used by another program, and with --port the stand will not start/);
  expectRow(await run(b, { opts: { port: 50777 }, deps: { busy: [50777], ...running } }), 'port-next', 'INFO', /is used by this stand/);
  b.stand({ app_port: 50777 });
  expectRow(await run(b, { deps: { busy: [50777], ...running } }), 'port-app', 'INFO', /50777, now used by the running stand$/);
  expectRow(await run(b, { deps: { busy: [50777] } }), 'port-app', 'INFO', /50777, now busy: the stand will take the next free one$/);
  // приложение не работает, а держатель отвечает с прежним app_port: порт – таков, каков он сейчас
  for (const now of [{ phase: 'failed' }, { phase: 'restarting' }, { phase: 'starting' }, { phase: 'ready', stopping: true }]) {
    const at = (busy, port = 50777) => run(b, { opts: { port }, deps: { busy, status: async () => ({ state: 'ours', status: { home: b.home, version: APP, mode: 'external', app_port: 50777, ...now } }) } });
    rows = await at([]);
    expectRow(rows, 'port-app', 'INFO', /50777, now free$/);
    expectRow(rows, 'port-next', 'INFO', /50777 is free$/);
    rows = await at([50777]);
    const unknown = /50777(, now|:) busy, while the app of the stand in another window is not ready: whose process it is is not known$/;
    expectRow(rows, 'port-app', 'INFO', unknown);
    // порт задан ключом: займёт его другая программа – стенд откажет (ADR-0160), поэтому WARN при любом владельце
    assert.deepEqual(expectRow(rows, 'port-next', 'WARN', unknown).fix, ['Wait until the stand in the other window starts, or close its window. If the port is still busy after that, free it, choose another one or start the stand without --port.']);
    rows = await at([8765], 0);
    expectRow(rows, 'port-next', 'INFO', /8765: busy, while the app of the stand in another window is not ready/);
  }
});

test('журнал: последняя запись о фазе с текстом отказа; закрытый журнал и папка – WARN', async () => {
  const b = bench();
  const file = b.at('logs', 'supervisor-2026-12-21.log');
  put(b.at('logs', 'supervisor-2026-11-30.log'), 'x');
  put(file, ['2026-12-21T09:00:00.000Z фаза: ready', '2026-12-21T09:05:00.000Z фаза: failed – порт занят – 5', '2026-12-21T09:05:01.000Z фаза в тексте', ''].join('\r\n'));
  expectRow(await run(b), 'log', 'INFO', /supervisor-2026-12-21\.log, last phase – failed: порт занят – 5$/);
  expectRow(await denied(file, () => run(b)), 'log', 'WARN', /cannot be read \(EACCES\)/);
  expectRow(await denied(b.at('logs'), () => run(b), ['readdirSync']), 'log', 'WARN', /logs folder .* cannot be read \(EACCES\)/);
  put(file, 'пусто\n');
  expectRow(await run(b), 'log', 'INFO', /it has no phase record/);
});

test('Ollama: версия – только из успешного ответа с версией', async () => {
  let reply = [200, '{"version":"0.40"}'];
  const s = http.createServer((req, res) => { res.writeHead(reply[0]); res.end(reply[1]); });
  await new Promise((r) => s.listen(0, '127.0.0.1', r));
  const { port } = s.address();
  assert.deepEqual(await doctor.askOllama(port), { version: '0.40' });
  for (const bad of [[404, '{"version":"0.40"}'], [200, '{}'], [200, 'html']]) {
    reply = bad;
    assert.deepEqual(await doctor.askOllama(port), { status: bad[0] });
  }
  s.closeAllConnections();
  await new Promise((r) => s.close(r));
  assert.deepEqual(await doctor.askOllama(port), {});
});

test('Ollama: отвечает, отвечает другая программа, не отвечает – всегда INFO', async () => {
  const b = bench();
  for (const [got, text] of [[{ version: '0.40' }, /responds \(version 0\.40\)/], [{ status: 404 }, /Something other than Ollama/], [{}, /does not respond/]]) {
    expectRow(await run(b, { deps: { ollama: async () => got } }), 'ollama', 'INFO', text);
  }
});

// ---------------------------------------------------------------- без записи

function tree(dir) {
  if (!fs.existsSync(dir)) return null;
  return fs.readdirSync(dir, { recursive: true, withFileTypes: true }).map((e) => {
    const file = path.join(e.parentPath || e.path, e.name);
    const s = fs.lstatSync(file);
    return [file, s.size, s.mtimeMs];
  }).sort((x, y) => (x[0] < y[0] ? -1 : 1));
}

test('выход в интернет: у пакетов Python – путь к своему индексу, у скачивания uv и Python – свой', async () => {
  const b = bench();
  // причина: на Windows установщик uv – PowerShell, а он HTTPS_PROXY не читает; эти строки – про curl
  const of = async (env, machine = { uv: false, system: [] }, platform = 'linux') => row(await run(b, { machine, deps: { platform, env: { APPDATA: b.root, XDG_DATA_HOME: b.root, ...env } } }), 'network').text;
  const P = { HTTPS_PROXY: 'http://bob:pw@px.example:1' };
  const mirror = { ...P, NO_PROXY: 'mirror.example', PIP_INDEX_URL: 'https://mirror.example/simple' };
  assert.match(await of({}), /^Internet access: uv and Python downloads – directly; Python packages – directly; examples and the model provider – always directly\. The addresses were not checked/);
  assert.match(await of(P), /downloads – via proxy http:\/\/px\.example:1; Python packages – via proxy http:\/\/px\.example:1; examples/);
  assert.match(await of(mirror), /downloads – via proxy http:\/\/px\.example:1; Python packages – directly;/);
  assert.match(await of({ ...mirror, UV_INDEX_URL: 'https://uv.example/simple' }, {}), /Python packages – via proxy/, 'выбран uv – его индекс');
  assert.match(await of({ ...P, PIP_INDEX_URL: 'file:///opt/wheels/simple' }), /Python packages – a folder on this computer;/);
  // путь не известен – так и сказано, а не «через прокси»
  assert.match(await of({ ...P, NO_PROXY: 'pypi.org:443' }), /Python packages – route not known: NO_PROXY has a record with a port;/);
  assert.match(await of(P, undefined, 'win32'), /^Internet access: the uv installer and releases – with the proxy from the Windows settings; Python builds – via proxy http:\/\/px\.example:1; Python packages – via proxy/);
  assert.match(await of({}, undefined, 'win32'), /^Internet access: uv and Python downloads – directly;/);
  assert.match(await of({ ...P, NO_PROXY: 'x.test,*' }), /^Internet access: the uv installer and releases – via proxy http:\/\/px\.example:1; Python builds – directly;/, 'curl такую запись не распознаёт');
  assert.match(await of({ ...P, NO_PROXY: 'github.com.' }), /^Internet access: the uv installer – via proxy http:\/\/px\.example:1; uv releases – directly; Python builds – via proxy http:\/\/px\.example:1;/);
  // установщик uv и сборки на GitHub – разные узлы: исключение для одного из них видно
  assert.match(await of({ ...P, NO_PROXY: 'github.com' }), /^Internet access: the uv installer – via proxy http:\/\/px\.example:1; uv releases and Python builds – directly; Python packages – via proxy/);
  assert.match(await of({ ...P, NO_PROXY: 'astral.sh' }), /^Internet access: the uv installer – directly; uv releases and Python builds – via proxy http:\/\/px\.example:1; Python packages – via proxy/);
  lib('lang').setLang('ru');
  try {
    assert.match(await of({ ...P, NO_PROXY: 'github.com' }), /^Выход в интернет: установщик uv – через прокси http:\/\/px\.example:1; выпуски uv и сборки Python – напрямую; пакеты Python – через прокси/);
  } finally { lib('lang').setLang('en'); }
});

test('перехват записи ловит пробный файл, созданный и тут же удалённый', () => {
  const dir = bench().root;
  const seen = [];
  const restore = watch(fs, (name) => seen.push(name));
  try {
    const probe = path.join(dir, 'probe');
    fs.writeFileSync(probe, 'x', { flag: 'wx' });
    fs.unlinkSync(probe);
    fs.closeSync(fs.openSync(probe, 'w'));
    fs.readFileSync(probe);
  } finally { restore(); }
  assert.ok(seen.includes('writeFileSync') && seen.includes('unlinkSync') && seen.includes('openSync'));
  assert.ok(!seen.includes('readFileSync'));
  // право создать папку спрашивается открытием на дозапись: у папки это не запись, у файла – запись
  const ask = fs.constants.O_RDONLY | fs.constants.O_APPEND;
  const opened = [];
  const again = watch(fs, (name, target) => opened.push([name, target]));
  try { for (const target of [dir, path.join(dir, 'probe')]) fs.closeSync(fs.openSync(target, ask)); } finally { again(); }
  assert.deepEqual(opened, [['openSync', path.join(dir, 'probe')]]);
});

for (const [name, prepare] of [['папки нет', () => bench()], ['папка есть', () => bench().installed()],
  ['на месте папки – файл', () => { const b = bench(); put(b.home, 'x'); return b; }]]) {
  test(`--doctor ничего не пишет, не создаёт и не удаляет: ${name}`, async () => {
    const b = prepare();
    if (fs.existsSync(b.data)) put(path.join(b.data, 'postmaster.pid'), '4242\n');
    const before = tree(b.root);
    const seen = [];
    const calls = [];
    const restore = watch(fs, (...what) => seen.push(what));
    let rows;
    try {
      rows = await run(b, { calls, deps: { probe: async () => ({ status: 200 }) }, opts: { network: true } });
    } finally { restore(); }
    assert.ok(rows.length > 10);
    assert.deepEqual(seen, []);
    assert.deepEqual(tree(b.root), before);
    for (const c of calls) { // внешние программы – только на чтение
      const line = c.slice(1).join(' ');
      assert.ok(line === '--version' || line === `status -D ${b.data}` || (c.includes('-c') && c.includes('-B')), `${c[0]} ${line}`);
    }
  });
}

// ---------------------------------------------------------------- вывод, итог, код выхода

test('вывод: метка, «что сделать» под строкой, цвет – только по просьбе', () => {
  const one = { level: 'FAIL', text: 'Нет файла\nподробно', fix: ['сделать раз', 'сделать два'] };
  assert.equal(doctor.render(one), '[FAIL] Нет файла\n       подробно\n       What to do: сделать раз\n         сделать два');
  assert.equal(doctor.render({ level: 'OK', text: 'да', fix: [] }), '[OK]   да');
  assert.equal(doctor.render({ level: 'OK', text: 'да', fix: [] }, true), '\u001b[32m[OK]\u001b[0m   да');
});

test('итог: число каждого вида совпадает с числом строк', () => {
  const rows = ['OK', 'OK', 'WARN', 'INFO', 'INFO', 'INFO'].map((level) => ({ level }));
  assert.equal(doctor.summary(rows), 'Total: OK – 2, WARN – 1, FAIL – 0, INFO – 3. No FAIL lines: the stand can be started, but look at the WARN lines first.');
  assert.equal(doctor.summary([{ level: 'OK' }]), 'Total: OK – 1, WARN – 0, FAIL – 0, INFO – 0. No FAIL lines: the stand can be started.');
  assert.equal(doctor.summary([...rows, { level: 'FAIL' }]), 'Total: OK – 2, WARN – 1, FAIL – 1, INFO – 3. The stand will not start while there are FAIL lines.');
});

test('код выхода: 1 только при FAIL, WARN его не меняет', async (t) => {
  const b = bench();
  const lines = [];
  t.mock.method(console, 'log', (line) => lines.push(line));
  const go = (deps) => doctor.runDoctor({ packageDir: b.packageDir, pkgVersion: PKG, opts: { home: b.home, port: 0 },
    deps: { ...programs({}), pipFiles: [], statfs: () => ({ bavail: 1, bsize: 1 }), verified: [], status: async () => ({ state: 'free' }), portAnswers: async () => false, takeError: async () => '', ollama: async () => ({}), ...deps } });
  const warned = await go({});
  const failed = await go({ status: async () => ({ state: 'foreign' }) });
  t.mock.restoreAll();
  assert.ok(lines.some((l) => l.startsWith('[WARN]')));
  assert.deepEqual([warned, failed], [0, 1]);
});

test('npx local-triage --doctor целиком: каждая строка с меткой, итог сходится, соединения – только 127.0.0.1, записи нет', () => {
  const b = bench();
  const trace = path.join(b.root, 'trace');
  const env = { ...process.env, LT_TRACE: trace, LOCAL_TRIAGE_HOME: b.home, LT_FAKE_UID: '1000' };
  delete env.TRIAGE_LANG;
  const r = spawnSync(process.execPath, ['-r', path.join(__dirname, 'preload.js'), path.join(__dirname, '..', '..', 'npm', 'cli.js'), '--doctor', '--lang', 'ru'],
    { env, encoding: 'utf8', timeout: 120000 });
  const lines = r.stdout.trimEnd().split('\n');
  const total = lines.pop();
  assert.equal(lines.pop(), '');
  const labels = { OK: 0, WARN: 0, FAIL: 0, INFO: 0 };
  for (const line of lines) {
    const m = /^\[(OK|WARN|FAIL|INFO)\] +\S/.exec(line);
    if (m) labels[m[1]] += 1; else assert.match(line, /^ {7}\s*\S/);
  }
  assert.ok(total.startsWith(`Итог: OK – ${labels.OK}, WARN – ${labels.WARN}, FAIL – ${labels.FAIL}, INFO – ${labels.INFO}.`), total);
  assert.ok(labels.OK + labels.WARN + labels.FAIL + labels.INFO >= 14, r.stdout);
  assert.equal(r.status, labels.FAIL ? 1 : 0, r.stderr);
  const events = fs.readFileSync(trace, 'utf8').trim().split('\n').map((l) => JSON.parse(l));
  const hosts = new Set(events.filter((e) => e[0] === 'connect').map((e) => e[1]));
  assert.deepEqual([...hosts], ['127.0.0.1']);
  assert.deepEqual(events.filter((e) => e[0] === 'lookup' && e[1] !== '127.0.0.1'), []);
  assert.deepEqual(events.filter((e) => e[0] === 'write'), []);
  assert.ok(!fs.existsSync(b.home));
});

test('npx local-triage --doctor --network целиком: семь адресов проверены, метки и код выхода – по ответам, записи нет', () => {
  const b = bench();
  const go = (status, args = []) => {
    const trace = path.join(b.root, `trace-${status}${args.length}`);
    const env = Object.fromEntries(Object.entries(process.env).filter(([k]) => !/^(https?_proxy|all_proxy|no_proxy|npm_config_.*|uv_index_url|pip_index_url|ssl_cert_file|triage_lang)$/i.test(k)));
    const r = spawnSync(process.execPath, ['-r', path.join(__dirname, 'preload.js'), path.join(__dirname, '..', '..', 'npm', 'cli.js'), '--doctor', '--network', '--lang', 'en', ...args],
      { env: { ...env, npm_config_userconfig: path.join(b.root, 'none'), LT_TRACE: trace, LOCAL_TRIAGE_HOME: b.home, LT_FAKE_UID: '1000', LT_FAKE_HTTPS: String(status) }, encoding: 'utf8', timeout: 120000 });
    const events = fs.readFileSync(trace, 'utf8').trim().split('\n').map((l) => JSON.parse(l));
    const of = (kind) => events.filter((e) => e[0] === kind).map((e) => e[1]);
    assert.deepEqual(of('write'), []);
    assert.deepEqual([...new Set(of('connect'))], ['127.0.0.1']);
    return { code: r.status, asked: of('https').sort(), pip: of('pip'), lines: r.stdout.split('\n').filter((l) => /(Reachable|Unreachable): https:/.test(l)).map((l) => l.replace(/^\[(\w+)\] +(\w+): https:\/\/([^/ ]+).*$/, '$1 $2 $3')), out: r.stdout };
  };
  const all = ['https://api.deepseek.com/', `https://astral.sh/uv/0.11.19/install.${WIN ? 'ps1' : 'sh'}`, 'https://codeload.github.com/', 'https://files.pythonhosted.org/',
    'https://github.com/astral-sh/python-build-standalone/releases', 'https://pypi.org/simple/fastapi/', 'https://registry.npmjs.org/'];
  const up = go(200);
  assert.deepEqual(up.asked, all);
  assert.ok(up.pip.length > 0, 'общие файлы pip этого компьютера от проверки скрыты');
  assert.deepEqual(up.lines.sort(), ['OK Reachable api.deepseek.com', 'OK Reachable astral.sh', 'OK Reachable codeload.github.com', 'OK Reachable files.pythonhosted.org', 'OK Reachable github.com',
    'OK Reachable pypi.org', 'OK Reachable registry.npmjs.org']);
  assert.doesNotMatch(up.out, /The addresses were not checked/);
  const down = go(503, ['--local-only']);
  assert.deepEqual(down.asked, all.slice(1));
  assert.equal(down.lines.length, 6);
  for (const line of ['FAIL Unreachable pypi.org', 'FAIL Unreachable files.pythonhosted.org', 'WARN Unreachable registry.npmjs.org', 'WARN Unreachable codeload.github.com']) assert.ok(down.lines.includes(line), down.out);
  assert.equal(down.code, 1);
  assert.match(down.out, /The stand will not start while there are FAIL lines\.\n$/);
  assert.ok(!fs.existsSync(b.home));
});

test('--network без --doctor – отказ', () => {
  const r = spawnSync(process.execPath, ['-r', path.join(__dirname, 'preload.js'), path.join(__dirname, '..', '..', 'npm', 'cli.js'), '--network', '--lang', 'en'],
    { env: { ...process.env, LT_FAKE_UID: '1000' }, encoding: 'utf8', timeout: 60000 });
  assert.equal(r.status, 1);
  assert.match(r.stderr, /--network works only together with --doctor/);
});
