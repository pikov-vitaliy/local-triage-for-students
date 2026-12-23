'use strict';
// Остановка держателя, пока PostgreSQL восстанавливается (пункт 168): окно называет причину, по которой сервер оставлен.
// Держатель настоящий, отдельным процессом; ответы Python и pg_ctl – из holder_stub.js.

const assert = require('node:assert/strict');
const { spawn, spawnSync } = require('node:child_process');
const crypto = require('node:crypto');
const fs = require('node:fs');
const net = require('node:net');
const path = require('node:path');
const test = require('node:test');
const { tmp } = require('./tmp');

const lib = (name) => require(path.join(__dirname, '..', '..', 'npm', 'lib', name));
const pg = lib('pg');
const LEFT = 'A PostgreSQL process is running on the database directory, but it is not confirmed via SQL: no stop signal was sent.';
const UNKNOWN = 'Whether the stand PostgreSQL is running could not be determined: no stop signal was sent.';
const CRASH = "ModuleNotFoundError: No module named '_sqlite3'";

const listen = (port = 0) => new Promise((resolve) => {
  const server = net.createServer((socket) => socket.destroy());
  server.listen(port, '127.0.0.1', () => resolve(server));
});

/** Свободный порт ниже тех, что система раздаёт сама: до запуска держателя его не займёт соседний тест. */
async function lockPort() {
  for (;;) {
    const port = crypto.randomInt(20000, 32000);
    const free = await new Promise((resolve) => {
      const server = net.createServer().once('error', () => resolve(false));
      server.listen(port, '127.0.0.1', () => server.close(() => resolve(true)));
    });
    if (free) return port;
  }
}

/** Запуск держателя на прежней базе; silent – порт базы молчит, prepare(at, put) – что изменить до запуска, again – ответ
 * прошлого запуска: та же служебная папка. Окно закрывается, когда он ждёт восстановления. */
async function hold(plan, { silent = false, opts: extra = {}, prepare = () => {}, again = null } = {}) {
  const root = again ? again.root : tmp('lt-holder-');
  const at = (...names) => path.join(root, 'home', ...names);
  const put = (file, text) => { fs.mkdirSync(path.dirname(file), { recursive: true }); fs.writeFileSync(file, text); };
  const base = await listen(again ? again.port : 0);
  const ports = [base.address().port, await lockPort()];
  if (silent) await new Promise((r) => base.close(r));
  if (!again) fixture();
  function fixture() {
    put(path.join(root, 'package', 'npm', 'files.manifest'), 'app/x.py\n');
    put(path.join(root, 'package', 'app', 'x.py'), '');
    put(at('stand.json'), JSON.stringify({ phase: 'ready', pg_port: ports[0] }));
    put(at('secrets', 'pg.pw'), 'x'.repeat(20));
    put(at('pg', 'data', 'PG_VERSION'), '17\n');
    put(at('pg', 'data', 'global', 'pg_control'), 'x'.repeat(8192));
    put(at('pg', 'data', 'postgresql.conf'), '');
    put(at('pg', 'data', 'pg_hba.conf'), '');
    put(at('pg', 'data', 'postmaster.pid'), '77\n');
    fs.chmodSync(at('pg', 'data'), 0o700); // как после initdb
    put(pg.exe(at('pg', `bin-${pg.PG_RELEASE}`), 'pg_ctl'), '');
    prepare(at, put);
  }
  const calls = path.join(root, 'calls');
  put(calls, '');
  const opts = { home: at(), codeDir: path.join(root, 'code'), packageDir: path.join(root, 'package'), appVersion: '0.10.0.dev42', lockPort: ports[1], lang: 'en', ...extra };
  if (plan.denied) plan = { ...plan, denied: ports[plan.denied === 'lock' ? 1 : 0] };
  if (plan.fault) plan = { ...plan, fault: { ...plan.fault, from: at() } };
  const child = spawn(process.execPath, ['-r', path.join(__dirname, 'holder_stub.js'), path.join(__dirname, '..', '..', 'npm', 'lib', 'supervisor.js'), JSON.stringify(opts)],
    { env: { ...process.env, LT_HOLDER: JSON.stringify(plan), LT_CALLS: calls }, windowsHide: true });
  let out = '';
  child.stdout.on('data', (d) => {
    out += d;
    if (out.includes('PostgreSQL is recovering after an interrupted session')) child.stdin.end();
  });
  child.stderr.on('data', (d) => { out += d; });
  const timer = setTimeout(() => child.kill('SIGKILL'), 60000);
  const code = await new Promise((r) => child.on('close', r));
  clearTimeout(timer);
  if (!silent) await new Promise((r) => base.close(r));
  const times = (text) => out.split(text).length - 1;
  return { code, out, times, root, port: ports[0], lock: ports[1], at, data: at('pg', 'data'), calls: fs.readFileSync(calls, 'utf8').trim().split('\n') };
}

for (const [when, after] of [['в последнем опросе запуска', ['crash']], ['в проверке при остановке', ['starting', 'crash']]]) {
  test(`окно закрыто во время восстановления, сбой Python ${when} – причина и команды названы один раз, сигнала нет`, async () => {
    const got = await hold({ before: ['starting'], after });
    assert.equal(got.code, 1, got.out);
    assert.ok(got.out.includes(`${LEFT} PostgreSQL answers on port `), got.out);
    for (const part of [CRASH, 'the Python service command failed', 'npx local-triage --reinstall', `stop -D "${got.data}" -m fast`]) assert.equal(got.times(part), 1, `${part}\n${got.out}`);
    assert.deepEqual([...new Set(got.calls)], ['status']);
  });
}

test('порт базы: свободный прежний сохраняется, занятый или зарезервированный меняется на новый', async () => {
  const prepare = (at) => fs.rmSync(at('pg', 'data', 'postmaster.pid'));
  for (const [silent, denied] of [[true, ''], [false, ''], [true, 'database']]) {
    const got = await hold({ off: true, denied, before: ['crash'], after: ['crash'] }, { silent, prepare });
    assert.ok(got.calls.includes('start'), got.out);
    const saved = JSON.parse(fs.readFileSync(got.at('stand.json'), 'utf8')).pg_port;
    assert.equal(saved === got.port, silent && !denied, `порт ${got.port}, записан ${saved}`);
    assert.ok(saved > 0, got.out);
  }
});

test('служебный порт занять нельзя – причина и код 4; занят другим окном – код 3; до базы дело не доходит', async () => {
  const plan = { off: true, before: ['crash'], after: ['crash'] };
  for (const [lang, says] of [['en', /service port (\d+) (is unavailable|could not be taken) \(EACCES\).*--home/], ['ru', /Служебный порт стенда (\d+) (недоступен|занять не удалось) \(EACCES\).*--home/]]) {
    const got = await hold({ ...plan, denied: 'lock' }, { silent: true, opts: { lang } });
    assert.equal(got.code, 4, got.out);
    assert.equal(got.out.match(says)?.[1], String(got.lock), got.out);
    assert.deepEqual([got.calls, fs.existsSync(got.at('logs'))], [[''], false]);
  }
  const taken = await listen();
  const got = await hold(plan, { silent: true, opts: { lockPort: taken.address().port } });
  await new Promise((r) => taken.close(r));
  assert.deepEqual([got.code, got.calls], [3, ['']], got.out);
});

test('pg_ctl не ответил при остановке – его отказ назван, а не потерян', async () => {
  const got = await hold({ before: ['starting'], after: ['starting', 'crash'], status: 1 });
  assert.equal(got.code, 1, got.out);
  assert.ok(got.out.includes(`${UNKNOWN} pg_ctl status for ${got.data} did not answer normally (code 1)`), got.out);
});

test('процесс из postmaster.pid перестал отвечать – сказано, что с ним сделать', async () => {
  const got = await hold({ before: ['starting'], after: ['starting', 'crash'] }, { silent: true });
  assert.equal(got.code, 1, got.out);
  assert.ok(got.out.includes(`${UNKNOWN} ${got.data} contains postmaster.pid of process 77`), got.out);
});

test('postmaster.pid прочитан один раз, дальше диск отказывает: процесс назван прежним номером, «процесс 0» удалять не советуют', async () => {
  for (const [at, says] of [[1, /postmaster\.pid cannot be read \(EIO\): /], [2, /contains postmaster\.pid of process 77: .*Check that process 77 is not postgres/], [3, /contains postmaster\.pid of process 77: /]]) {
    const got = await hold({ before: ['crash'], after: ['crash'], fault: { at, only: 'postmaster\\.pid$' } }, { silent: true });
    assert.equal(got.code, 1, got.out);
    assert.match(got.out, says, `чтение ${at}`);
    assert.doesNotMatch(got.out, /process 0/, `чтение ${at}`);
    if (at === 1) assert.doesNotMatch(got.out, /delete postmaster\.pid/);
  }
});

test('сервер на порту из postmaster.pid: порт взят из разбора, второе чтение файла не нужно', async () => {
  const other = await listen();
  const port = other.address().port;
  try {
    const got = await hold({ before: ['crash', 'running'], after: ['running'], stops: true, fault: { at: 2, only: 'postmaster\\.pid$' } },
      { silent: true, prepare: (at, put) => put(at('pg', 'data', 'postmaster.pid'), `77\n/d\n0\n${port}\n`) });
    assert.ok(got.out.includes('PostgreSQL of this stand is already running'), got.out);
    assert.equal(JSON.parse(fs.readFileSync(got.at('stand.json'), 'utf8')).pg_port, port);
  } finally { await new Promise((r) => other.close(r)); }
});

test('запуск отказал сам: причина уже в окне, при остановке второй раз не печатается', async () => {
  const got = await hold({ before: ['crash'], after: ['crash'] });
  assert.equal(got.code, 1, got.out);
  assert.equal(got.times(CRASH), 1, got.out);
  assert.ok(got.out.trimEnd().includes(`${LEFT}\nThe stand did not stop completely`), got.out);
});

test('после восстановления сервер подтверждён, а перед остановкой Python сломался – причина и команды один раз, сигнала нет', async () => {
  const got = await hold({ before: ['starting'], after: ['starting', 'running', 'crash'] });
  assert.equal(got.code, 1, got.out);
  for (const part of [CRASH, 'the Python service command failed', 'npx local-triage --reinstall', `stop -D "${got.data}" -m fast`, 'no stop signal', 'Could not stop PostgreSQL: see the details above.']) assert.equal(got.times(part), 1, `${part}\n${got.out}`);
  assert.deepEqual([...new Set(got.calls)], ['status']);
});

test('после восстановления сервер не остановился по сигналу – не сказано, что сигнала не было', async () => {
  const got = await hold({ before: ['starting'], after: ['starting', 'running'] });
  assert.equal(got.code, 1, got.out);
  assert.ok(got.calls.includes('stop'));
  assert.equal(got.times('Could not stop PostgreSQL: see the details above.'), 1, got.out);
  assert.equal(got.times('no stop signal was sent'), 0, got.out);
  assert.ok(got.out.includes('The stand did not stop completely'), got.out);
});

test('после восстановления сервер остановлен – сказано один раз, сигнал один, код 0', async () => {
  const got = await hold({ before: ['starting'], after: ['starting', 'running'], stops: true });
  assert.equal(got.code, 0, got.out);
  assert.equal(got.times('PostgreSQL stopped after recovery.'), 1, got.out);
  assert.equal(got.times('The stand has stopped.'), 1, got.out);
  for (const part of ['did not stop completely', 'Could not stop PostgreSQL', 'no stop signal']) assert.equal(got.times(part), 0, `${part}\n${got.out}`);
  assert.equal(got.calls.filter((c) => c === 'stop').length, 1);
});

test('сервер работал, запуск отказал: при остановке PostgreSQL остановлен – сказано один раз, о неполной остановке ни слова', async () => {
  const got = await hold({ before: ['running'], after: ['running'], stops: true });
  assert.equal(got.code, 1, got.out);
  assert.equal(got.times('PostgreSQL stopped.'), 1, got.out);
  assert.equal(got.times('The stand has stopped.'), 1, got.out);
  assert.equal(got.times('did not stop completely'), 0, got.out);
  assert.equal(got.calls.filter((c) => c === 'stop').length, 1);
});

for (const [what, unread, opts, file] of [['каталог базы', ['statSync', 'pg/data'], {}, ['pg', 'data']], ['каталог базы при --new-database', ['statSync', 'pg/data'], { newDatabase: true }, ['pg', 'data']],
  ['файл пароля', ['readFileSync', 'secrets/pg.pw'], {}, ['secrets', 'pg.pw']], ['файл пароля при --new-database', ['readFileSync', 'secrets/pg.pw'], { newDatabase: true }, ['secrets', 'pg.pw']]]) {
  test(`${what} не прочитан (EIO) – запуск отказывает с причиной, новую базу не предлагает и не создаёт`, async () => {
    const got = await hold({ before: ['running'], after: ['running'], unread }, { opts });
    const home = path.dirname(path.dirname(got.data));
    assert.equal(got.code, 1, got.out);
    assert.ok(got.out.includes(`${path.join(home, ...file)} cannot be read (EIO): `), got.out);
    assert.ok(got.out.includes('This is a disk read failure, not a permissions problem'), got.out);
    assert.doesNotMatch(got.out, /--new-database|is damaged|is missing/);
    assert.equal(fs.readFileSync(path.join(got.data, 'PG_VERSION'), 'utf8'), '17\n');
    assert.equal(fs.readFileSync(path.join(home, 'secrets', 'pg.pw'), 'utf8'), 'x'.repeat(20));
    assert.equal(fs.existsSync(path.join(home, 'pg', 'backups')), false);
  });
}

/** Содержимое базы, пароля и stand.json служебной папки: {путь: байты}, без программ PostgreSQL. */
function contents(at) {
  const out = {};
  for (const top of ['pg', 'secrets', 'stand.json']) {
    if (!fs.existsSync(at(top))) continue;
    const names = fs.statSync(at(top)).isDirectory() ? fs.readdirSync(at(top), { recursive: true }).map((name) => path.join(top, name)) : [top];
    for (const name of names.sort()) {
      const rel = name.split(path.sep).join('/');
      if (!/^pg\/bin-/.test(rel)) out[rel] = fs.statSync(at(name)).isDirectory() ? 'dir' : fs.readFileSync(at(name), 'latin1');
    }
  }
  return out;
}

const PASSWORD = 'x'.repeat(20);
const [OWN, OWN2] = ['y', 'z'].map((last) => PASSWORD.slice(1) + last); // пароли других баз отличаются только последним знаком
const within = (all, dir) => Object.fromEntries(Object.entries(all).filter(([name]) => name.startsWith(`${dir}/`)).map(([name, data]) => [name.slice(dir.length + 1), data]));

/** Копии --new-database с метаданными: [{name, state, password, data}]. */
function copies(all) {
  return Object.keys(all).filter((name) => /^pg\/backups\/[^/]+-replaced-[^/]+\.json$/.test(name)).map((name) => {
    const dir = name.slice(0, -'.json'.length);
    let meta = {};
    try { meta = JSON.parse(all[name]); } catch { /* причина: копия с повреждёнными метаданными – один из проверяемых случаев */ }
    return { name: dir, state: meta.state, password: all[`${dir}/pg.pw`], data: within(all, `${dir}/data`) };
  });
}

/** Прервать чтение по очереди в каждом месте; ответ – сколько мест: запуск без сбоя обязан пройти до остановки, а не выйти на занятом порте. Три держателя сразу: компьютер общий. */
async function eachFault(start, check) {
  let last = 0;
  let next = 1;
  const worker = async () => {
    while (!last) {
      const at = next;
      next += 1;
      const got = await start(at);
      const fault = got.calls.find((c) => c.startsWith('fault '));
      if (!fault) { assert.ok(got.code === 1 && got.out.includes('Stopping the stand…'), `${at}: код ${got.code}\n${got.out}`); last = Math.max(last, at); return; }
      await check(got, fault, at);
    }
  };
  await Promise.all([worker(), worker(), worker()]);
  return last - 1;
}

const SERVER = { before: ['running'], after: ['running'], stops: true };
const FRESH = { opts: { newDatabase: true } };
const MOVED = 'The previous database was moved to ';

/** Перенос доведён: одна копия с отметкой done, в ней прежняя база целиком и её пароль. */
function finished(got, original, where) {
  const [copy, ...more] = copies(contents(got.at));
  assert.ok(got.out.includes(MOVED), `${where}\n${got.out}`);
  assert.deepEqual([more.length, copy.state, copy.password, copy.data], [0, 'done', PASSWORD, original], where);
}

for (const [what, prepare, only, seen] of [
  ['с начала', () => {}, '', [/^fault before statSync pg\/data$/, /^fault before readFileSync secrets\/pg\.pw$/, /^fault before readdirSync pg\/backups$/, /^fault after statSync pg\/data$/, /^fault after statSync pg\/backups\/[^/]+\/data$/, /^fault after readFileSync pg\/backups\/[^/]+\/pg\.pw$/]],
  ['прерванный после базы', (at, put) => {
    const copy = '20261222-0900-replaced-vunknown';
    put(at('pg', 'backups', `${copy}.json`), JSON.stringify({ kind: 'replaced', app_version: 'unknown', npm_version: 'unknown', state: 'moving', password_file: '', created: '2026-12-22T09:00:00.000Z' }));
    fs.mkdirSync(at('pg', 'backups', copy));
    fs.renameSync(at('pg', 'data'), at('pg', 'backups', copy, 'data'));
  }, '^pg/(backups|data$)', [/^fault before readFileSync pg\/backups\/[^/]+\.json$/, /^fault before statSync pg\/backups\/[^/]+\/data$/, /^fault before statSync pg\/backups\/[^/]+\/pg\.pw$/]]]) {
  test(`--new-database, перенос ${what}: сбой любого чтения не теряет ни базу, ни пароль, а повторный запуск доводит перенос`, async () => {
    const whole = await hold(SERVER, { ...FRESH, prepare });
    let original;
    const faults = [];
    const count = await eachFault((at) => hold({ ...SERVER, fault: { at, only } }, { ...FRESH, prepare: (...args) => {
      prepare(...args);
      const all = contents(args[0]);
      original = Object.keys(within(all, 'pg/data')).length ? within(all, 'pg/data') : copies(all)[0].data;
      args[1](args[0]('..', 'before'), JSON.stringify(all));
    } }), async (got, fault, at) => {
      const where = `${at}: ${fault}`;
      faults.push(fault);
      const before = JSON.parse(fs.readFileSync(path.join(got.root, 'before'), 'utf8'));
      const now = contents(got.at);
      assert.equal(got.code, 1, `${where}\n${got.out}`);
      if (got.out.includes(MOVED)) { finished(got, original, where); return; } // чтение, от которого перенос не зависит, или уже после него
      assert.deepEqual([now['stand.json'], now['secrets/pg.pw']], [before['stand.json'], PASSWORD], where);
      assert.equal(copies(now).some((c) => c.state === 'done'), false, where);
      const early = fault.startsWith('fault before');
      if (early) assert.deepEqual(now, before, `${where}: до первой записи`);
      // причина: требование изменилось – пароль уходит в копию раньше базы, поэтому сбой после первой записи застаёт базу и на месте
      else assert.deepEqual([within(now, 'pg/data'), ...copies(now).map((c) => c.data)].filter((data) => Object.keys(data).length), [original], where);
      if (!/postmaster\.pid|\.tmp-|lstatSync/.test(fault)) assert.ok(got.out.includes('EIO') && got.out.includes(path.normalize(fault.split(' ').slice(3).join(' '))), `${where}\n${got.out}`);
      if (!early) finished(await hold(SERVER, { ...FRESH, again: got }), original, `${where}, повторный запуск`);
    });
    finished(whole, original, 'без сбоя');
    assert.ok(count > 10, `проверено мест: ${count}`);
    for (const one of seen) assert.ok(faults.some((f) => one.test(f)), `${one}: ${faults.join('; ')}`);
  });
}

const COPY = '20261222-0900-replaced-v7';
const OLD = { kind: 'replaced', app_version: 'a7', npm_version: 'n7', state: 'moving', password_file: '', created: '2026-12-22T09:00:00.000Z' };

const dev40 = (at, put) => put(at('stand.json'), JSON.stringify({ ...JSON.parse(fs.readFileSync(at('stand.json'), 'utf8')), last_good_version: '0.10.0.dev40' }));

for (const [what, prepare, expected] of [
  ['версия – из метки базы; законченная копия, копия другого вида и метаданные без папки не продолжаются', (at, put) => {
    put(at('pg', 'data', 'local-triage.version'), '0.10.0.dev41\n');
    dev40(at, put);
    for (const [name, meta] of [['done', { ...OLD, state: 'done' }], ['schema', { ...OLD, kind: 'schema' }], ['gone', OLD]]) put(at('pg', 'backups', `${name}.json`), JSON.stringify(meta));
    for (const name of ['done', 'schema']) put(at('pg', 'backups', name, 'data', 'PG_VERSION'), '17');
  }, { app_version: '0.10.0.dev41', npm_version: '0.10.0-dev.41', password: PASSWORD }],
  ['метки базы нет – версия из stand.json', dev40,
    { app_version: '0.10.0.dev40', npm_version: '0.10.0-dev.40', password: PASSWORD }],
  ['пароля нет нигде – перенос всё равно выполняется, в метаданных пусто', (at) => fs.rmSync(at('secrets', 'pg.pw')), { app_version: 'unknown', npm_version: 'unknown', password: undefined }],
  ['файл пароля повреждён – перенос выполняется, файл уходит в копию как есть', (at, put) => put(at('secrets', 'pg.pw'), 'short'), { app_version: 'unknown', npm_version: 'unknown', password: 'short' }],
  ['в прерванной копии уже есть пароль, база ещё на месте – та же копия и её метаданные', (at, put) => {
    put(at('pg', 'backups', `${COPY}.json`), JSON.stringify(OLD));
    put(at('pg', 'backups', COPY, 'pg.pw'), PASSWORD);
  }, { name: COPY, app_version: 'a7', npm_version: 'n7', created: OLD.created, password: PASSWORD }],
  ['база и пароль уже в прерванной копии – остаётся отметить', (at, put) => {
    put(at('pg', 'backups', `${COPY}.json`), JSON.stringify(OLD));
    put(at('pg', 'backups', COPY, 'pg.pw'), PASSWORD);
    fs.renameSync(at('pg', 'data'), at('pg', 'backups', COPY, 'data'));
    fs.rmSync(at('secrets', 'pg.pw'));
  }, { name: COPY, app_version: 'a7', npm_version: 'n7', created: OLD.created, password: PASSWORD }],
  ['в прерванных копиях уже лежат другие базы – они не тронуты, у этой своя копия', (at, put) => {
    for (const [name, password] of [['done-own', OWN], ['done-same', PASSWORD], ['done-open', '']]) {
      put(at('pg', 'backups', `${name}.json`), JSON.stringify(OLD));
      for (const [file, text] of [['data/PG_VERSION', 'other'], ...(password ? [['pg.pw', password]] : [])]) put(at('pg', 'backups', name, file), text);
    }
  }, { app_version: 'unknown', npm_version: 'unknown', password: PASSWORD }],
  ['прерванная копия пуста – убирается, перенос начинается заново', (at, put) => {
    put(at('pg', 'backups', `${COPY}.json`), JSON.stringify(OLD));
    fs.mkdirSync(at('pg', 'backups', COPY));
  }, { app_version: 'unknown', npm_version: 'unknown', password: PASSWORD }],
]) {
  test(`--new-database: ${what}`, async () => {
    let before;
    const got = await hold(SERVER, { ...FRESH, prepare: (at, put) => { prepare(at, put); before = contents(at); } });
    const now = contents(got.at);
    const old = Object.keys(before).filter((name) => /^pg\/backups\/(done|schema|gone)/.test(name));
    assert.deepEqual(old.map((name) => now[name]), old.map((name) => before[name]));
    const metas = Object.keys(now).filter((name) => /^pg\/backups\/[^/]+\.json$/.test(name) && !old.includes(name));
    assert.equal(metas.length, 1, `${metas}\n${got.out}`);
    const name = metas[0].slice('pg/backups/'.length, -'.json'.length);
    const meta = JSON.parse(now[metas[0]]);
    const { password, ...rest } = expected;
    assert.deepEqual({ name, ...meta }, { name, created: meta.created, ...rest, kind: 'replaced', state: 'done', password_file: password ? `${name}/pg.pw` : '' });
    assert.ok(Math.abs(Date.parse(meta.created) - Date.now()) < 600000 || rest.created, meta.created);
    assert.deepEqual([now[`pg/backups/${name}/pg.pw`], now[`pg/backups/${name}/data/PG_VERSION`], now['pg/data/PG_VERSION']], [password, '17\n', undefined]);
    assert.notEqual(now['secrets/pg.pw'], PASSWORD, 'у новой базы свой пароль');
  });
}

const copyOf = (at, put, name, { meta = JSON.stringify(OLD), ...files } = {}) => { // прерванный перенос: метаданные (null – их нет) и что уже лежит в папке копии
  if (meta !== null) put(at('pg', 'backups', `${name}.json`), meta);
  fs.mkdirSync(at('pg', 'backups', name), { recursive: true });
  for (const [file, text] of Object.entries(files)) put(at('pg', 'backups', name, file), text);
};
const EMPTY = '20261222-0800-replaced-v7';

/** Обрыв на at-й записи, как при выключении компьютера: она не выполняется (содержимое файла – записано наполовину) и после неё
 * на диске уже ничего не меняется. Ответ – что это была за запись, '' – до неё не дошло. */
function cutShort(at, fn) {
  class Halt extends Error {}
  const names = ['mkdirSync', 'renameSync', 'rmSync', 'rmdirSync', 'unlinkSync', 'writeFileSync', 'openSync', 'writeSync'];
  const real = Object.fromEntries(names.map((name) => [name, fs[name]]));
  let count = 0;
  let where = '';
  for (const name of names) {
    fs[name] = (target, ...rest) => {
      if (name !== 'openSync' || ![undefined, 'r'].includes(rest[0])) {
        count += 1;
        if (count >= at) {
          if (count === at) {
            where = `${name} ${target}`;
            if (name === 'writeSync') real.writeSync(target, rest[0], rest[1], Math.floor(rest[2] / 2));
          }
          throw new Halt(where);
        }
      }
      return real[name](target, ...rest);
    };
  }
  try { fn(); } catch (error) { if (!(error instanceof Halt)) throw error; } finally { Object.assign(fs, real); }
  return where;
}

/** Перенос обрывается на каждой записи, а из каждого нового состояния – ещё раз на каждой. seed – копии рядом: {имя: файлы, meta – другие
 * метаданные}, moved – имя копии, где уже лежит база (след прежней версии). Файл whose в каталоге базы – пароль, который к ней подходит. */
function interrupted(seed, moved = '') {
  const root = tmp('lt-aside-');
  const at = (...names) => path.join(root, ...names);
  const put = (file, text) => { fs.mkdirSync(path.dirname(file), { recursive: true }); fs.writeFileSync(file, text); };
  put(at('stand.json'), '{"phase":"ready"}');
  put(at('secrets', 'pg.pw'), PASSWORD);
  put(at('pg', 'data', 'whose'), PASSWORD);
  put(at('pg', 'data', 'global', 'pg_control'), 'x');
  for (const [name, files] of Object.entries(seed)) copyOf(at, put, name, files);
  if (moved) fs.renameSync(at('pg', 'data'), at('pg', 'backups', moved, 'data'));
  const restore = (all) => { // папка в том виде, в каком её оставил обрыв
    for (const name of ['pg', 'secrets', 'stand.json']) fs.rmSync(at(name), { recursive: true, force: true });
    for (const [name, data] of Object.entries(all)) if (data === 'dir') fs.mkdirSync(at(name), { recursive: true }); else put(at(name), data);
  };
  const move = () => lib('cluster').setAside(at('pg'), at('secrets', 'pg.pw'), { version: fs.existsSync(at('pg', 'data')) ? 'a1' : 'unknown', restrict: () => {}, rebind: () => lib('stand').save(lib('stand').load(at()), { code_dir: 'new' }) });
  const main = { whose: PASSWORD, global: 'dir', 'global/pg_control': 'x' };
  /** Базы целы, и у каждой в копиях лежит её пароль либо исходный файл пароля на месте; соседние копии не тронуты. Ответ – где прежняя база. */
  const paired = (all, where) => {
    const found = [];
    for (const name of Object.keys(all).filter((n) => /^pg\/(data|backups\/[^/]+\/data)\/whose$/.test(n))) {
      const dir = path.posix.dirname(name);
      const near = dir === 'pg/data' ? undefined : all[`${path.posix.dirname(dir)}/pg.pw`];
      assert.ok(near === all[name] || (all[name] === PASSWORD && all['secrets/pg.pw'] === PASSWORD), `${where}: база ${dir} без своего пароля`);
      if (all[name] === PASSWORD) found.push(dir);
    }
    assert.equal(found.length, 1, `${where}: ${found}`);
    assert.deepEqual(within(all, found[0]), main, where);
    for (const [name, files] of Object.entries(seed)) for (const [file, text] of Object.entries(files)) if (file !== 'meta') assert.equal(all[`pg/backups/${name}/${file}`], text, `${where}: ${name}/${file}`);
    return found[0];
  };
  const alike = (text) => text.replace(/\d{8}-\d{4}-(?=replaced-va1)/g, 'new-').replace(/\d{4}-\d\d-\d\dT[\d:.]+Z/g, 'T').replace(/\.tmp-\d+/g, '.tmp');
  const steps = new Set();
  const seen = new Set();
  let states = [contents(at)];
  for (const round of [1, 2, 3]) { // после двух обрывов подряд – запуск без обрыва
    const after = [];
    for (const state of states) {
      for (let n = round === 3 ? Infinity : 1; ; n += 1) {
        restore(state);
        const halted = cutShort(n, move);
        const all = contents(at);
        const left = state['pg/data'] || state['secrets/pg.pw']; // нет ни того, ни другого – перенесено всё, а какую копию отметить, уже не важно
        const where = `обрыв ${round}, запись ${n}: ${halted}`;
        const base = paired(all, where);
        if (!halted) {
          const copy = copies(all).find((c) => `${c.name}/data` === base);
          assert.equal(JSON.parse(all[`${copy.name}.json`]).app_version, moved ? 'a7' : 'a1', where); // версия записана, пока база ещё на месте
          assert.deepEqual([left ? copy.state : 'done', copy.password, all['pg/data'], all['secrets/pg.pw']], ['done', PASSWORD, undefined, undefined], where);
          break;
        }
        steps.add(alike(halted.replace(root, '').split(path.sep).join('/')));
        const key = alike(JSON.stringify(all));
        if (!seen.has(key)) after.push(all);
        seen.add(key);
      }
    }
    states = after;
  }
  return { steps: [...steps], states: seen.size };
}

const EARLY = '20200101-0000-replaced-v7';
const LATE = '20991231-2359-replaced-v7';
const DONE = JSON.stringify({ ...OLD, state: 'done' });
const other = (password, meta) => ({ 'data/PG_VERSION': '17\n', 'data/whose': password, 'pg.pw': password, ...(meta === undefined ? {} : { meta }) });

for (const [what, seed, moved, least] of [
  ['копий рядом нет', {}, '', 8],
  ['рядом другие базы со своими паролями, раньше и позже по имени, у одной метаданные повреждены', { [EARLY]: other(OWN), [LATE]: other(OWN2, '{') }, '', 8],
  // причина: требование изменилось – незаконченная копия с другим паролем рядом теперь повод для отказа, поэтому соседние закончены
  ['прежняя версия перенесла базу и не успела с паролем', { [EARLY]: other(OWN, DONE), [COPY]: {}, [LATE]: other(OWN2, DONE) }, COPY, 4],
]) {
  test(`--new-database оборван на любой записи, дважды подряд, ${what}: у каждой базы её пароль, повтор доводит перенос`, () => {
    const { steps, states } = interrupted(seed, moved);
    const wanted = [/^openSync \/pg\/backups\/[^/]+\/pg\.pw\.tmp$/, /^writeSync /, /^renameSync \/pg\/backups\/[^/]+\/pg\.pw\.tmp$/, /^rmSync \/secrets\/pg\.pw$/, /^renameSync \/stand\.json\.tmp$/, /^renameSync \/pg\/backups\/[^/]+\.json\.tmp$/]
      .concat(moved ? [] : [/^mkdirSync \/pg\/backups\/new-replaced-va1$/, /^renameSync \/pg\/data$/]);
    for (const one of wanted) assert.ok(steps.some((step) => one.test(step)), `${one}: ${steps.join('; ')}`);
    assert.ok(states >= least, `состояний после обрыва: ${states}`);
  });
}

const base = (name, password) => ({ 'data/PG_VERSION': name, ...(password ? { 'pg.pw': password } : {}) });
for (const [what, files, target] of [
  // причина: требование изменилось – с незаконченной соседней копией, где пароль другой, теперь отказ (ниже)
  ['первая закончена со своим паролем – он второй', [{ ...base('a', OWN), meta: DONE }, base('b')], 1],
  ['вторая закончена со своим паролем – он первой', [base('a'), { ...base('b', OWN), meta: DONE }], 0],
  ['баз три, не закончена средняя – он ей', [{ ...base('a', OWN), meta: DONE }, base('b'), { ...base('c', OWN2), meta: DONE }], 1],
  ['база в одной, пароль в другой – он той, где база', [{ 'pg.pw': OWN }, base('b')], 1],
  ['база в одной, другая не пуста и начата раньше – он той, где база', [{ 'note.txt': 'x' }, base('b')], 1],
  ['такой же пароль уже у первой – перенос закончен, вторая не тронута', [base('a', PASSWORD), base('b')], 0],
  ['у первой другой пароль, у второй такой же – перенос закончен, первая не тронута', [base('a', OWN), base('b', PASSWORD)], 1],
  ['у первой такой же пароль, у второй другой – перенос закончен, вторая не тронута', [base('a', PASSWORD), base('b', OWN)], 0],
  ['такой же пароль уже у второй – перенос закончен, первая не тронута', [base('a'), base('b', PASSWORD)], 1],
  ['такой же пароль рядом с базой, метаданные повреждены – перенос закончен', [{ ...base('a', PASSWORD), meta: '{' }], 0],
  ['метаданные повреждены у базы со своим паролем – он другой', [{ ...base('a', OWN), meta: '{' }, base('b')], 1],
  ['законченная копия без пароля – он другой', [{ ...base('a'), meta: DONE }, base('b')], 1],
  ['базы нет ни в одной – он в новой копии', [{ 'note.txt': 'x' }, { 'pg.pw': OWN }], 'new'],
  ['обе закончены со своими паролями – он в новой копии', [{ ...base('a', OWN), meta: DONE }, { ...base('b', OWN2), meta: DONE }], 'new'],
  ['не закончена, а пароль рядом другой – отказ', [base('a', OWN)], [0]],
  ['не закончены обе, пароли рядом другие – отказ', [base('a', OWN), base('b', OWN2)], [0, 1]],
  ['у одной пароль другой, у другой его нет – отказ', [base('a', OWN), base('b')], [0, 1]],
  ['у одной пароля нет, у другой он другой – отказ', [base('a'), base('b', OWN)], [0, 1]],
  ...[['не указан', undefined], ['пуст', ''], ['неверен', 'copy']].map(([word, kind]) => [`вид базы без пароля в метаданных ${word} – отказ`, [{ ...base('a'), meta: JSON.stringify({ ...OLD, kind }) }], [0]]),
  ['пароля нет у обеих – отказ', [base('a'), base('b')], [0, 1]],
  ['метаданные базы без пароля повреждены – отказ', [{ ...base('a'), meta: '{' }], [0]],
  ['метаданных базы без пароля нет – отказ', [{ ...base('a'), meta: null }], [0]],
  ['в метаданных базы без пароля нет отметки moving – отказ', [{ ...base('a'), meta: JSON.stringify({ ...OLD, state: undefined }) }], [0]],
  ['пароля нет у обеих, метаданные одной повреждены – отказ', [{ ...base('a', OWN), meta: DONE }, base('b'), { ...base('c'), meta: '{' }], [1, 2]],
]) {
  test(`--new-database: база уже в прежних копиях, ${what}`, async () => {
    const names = ['20261222-0800-replaced-v7', '20261222-0900-replaced-v7', '20261222-1000-replaced-v7'].slice(0, files.length);
    let before;
    const got = await hold(SERVER, { ...FRESH, prepare: (at, put) => {
      fs.rmSync(at('pg', 'data'), { recursive: true });
      names.forEach((name, i) => copyOf(at, put, name, files[i]));
      before = contents(at);
    } });
    const now = contents(got.at);
    if (Array.isArray(target)) {
      assert.equal(got.code, 1);
      assert.deepEqual(now, before);
      const [failed] = (await inspect(got, FRESH.opts)).filter((r) => r.id === 'pg-data' && r.level === 'FAIL');
      assert.equal(failed.text, `The previous copies contain a database without a password file or with a different password (${target.map((i) => got.at('pg', 'backups', names[i])).join(', ')}), and whose password is in the secrets folder is not known. Nothing was changed.`);
      assert.ok(got.out.includes(`${failed.text} Show this message to your teacher.`), got.out);
      return;
    }
    assert.ok(got.out.includes(MOVED), got.out);
    const kept = names.filter((name, i) => i !== target);
    const part = (all, name) => [all[`pg/backups/${name}.json`], within(all, `pg/backups/${name}`)];
    for (const name of kept) assert.deepEqual(part(now, name), part(before, name), name);
    const [written, ...more] = copies(now).filter((copy) => copy.state === 'done' && !(`${copy.name}.json` in before && before[`${copy.name}.json`] === now[`${copy.name}.json`]));
    assert.deepEqual([more.length, written.password], [0, PASSWORD]);
    if (target === 'new') assert.deepEqual([names.includes(path.posix.basename(written.name)), written.data], [false, {}]);
    else assert.deepEqual([written.name, written.data], [`pg/backups/${names[target]}`, { PG_VERSION: files[target]['data/PG_VERSION'] }]);
    assert.notEqual(now['secrets/pg.pw'], PASSWORD, 'у новой базы свой пароль');
  });
}

test('--new-database: базы в двух прерванных копиях, пароля нет – отказа нет, новая база создаётся', async () => {
  const got = await hold(SERVER, { ...FRESH, prepare: (at, put) => {
    fs.rmSync(at('pg', 'data'), { recursive: true });
    fs.rmSync(at('secrets', 'pg.pw'));
    for (const name of [EMPTY, COPY]) copyOf(at, put, name, { 'data/PG_VERSION': name });
  } });
  assert.ok(got.out.includes(MOVED) && got.out.includes('Creating the PostgreSQL database'), got.out);
});

test('--new-database: переносить нечего – копии нет', async () => {
  const got = await hold(SERVER, { ...FRESH, prepare: (at) => { for (const name of ['pg/data', 'secrets']) fs.rmSync(at(name), { recursive: true }); } });
  assert.equal(fs.existsSync(got.at('pg', 'backups')), false, got.out);
  assert.equal(got.times(MOVED), 0);
});

test('--new-database: копия пароля не совпала – исходный пароль остаётся, перенос не отмечен', async () => {
  const got = await hold({ ...SERVER, unread: ['readFileSync', '-replaced-vunknown/pg.pw', 'other'] }, FRESH);
  assert.equal(got.code, 1);
  assert.ok(got.out.includes('the original file was kept'), got.out);
  const now = contents(got.at);
  // причина: требование изменилось – до сверки пароля ни база, ни метаданные копии не трогаются
  assert.deepEqual([now['secrets/pg.pw'], now['pg/data/PG_VERSION'], copies(now)], [PASSWORD, '17\n', []]);
});

test('копия программ: целая и своя остаётся, остальное собирается заново', async () => {
  const start = (extra) => hold({ before: ['crash'], after: ['crash'] }, extra);
  let got = await start();
  const copy = (...names) => got.at('0.10.0.dev42', 'app-root', ...names);
  const source = (...names) => path.join(got.root, 'package', ...names);
  const kept = async (change, opts = {}) => { // чужой файл в копии остаётся, только если копию не пересобрали
    fs.writeFileSync(copy('foreign'), '');
    change();
    got = await start({ again: got, opts });
    assert.equal(fs.readFileSync(copy('app', 'x.py'), 'utf8'), fs.readFileSync(source('app', 'x.py'), 'utf8'), got.out);
    return fs.existsSync(copy('foreign'));
  };
  assert.equal(await kept(() => {}), true, 'ничего не менялось');
  assert.equal(await kept(() => fs.writeFileSync(source('app', 'x.py'), 'new')), false, 'пакет другой');
  assert.equal(await kept(() => fs.writeFileSync(copy('app', 'x.py'), '')), false, 'файл копии усечён');
  assert.equal(await kept(() => fs.writeFileSync(got.at('0.10.0.dev42', 'app-root.json'), '{"sha')), false, 'отметка повреждена');
  assert.equal(await kept(() => {}, { reinstall: true }), false, '--reinstall');
  assert.equal(await kept(() => fs.rmSync(copy(), { recursive: true })), false, 'копии нет');
  // закрытая отметка без копии запуску не мешает: копия собирается заново, отметка заменяется; папку на её месте не заменить
  const marker = got.at('0.10.0.dev42', 'app-root.json');
  const shut = (change) => { change(); return hold({ before: ['crash'], after: ['crash'], unread: ['readFileSync', 'app-root.json'] }, { again: got }); };
  fs.writeFileSync(marker, '{}');
  const rebuilt = await shut(() => fs.rmSync(copy(), { recursive: true }));
  assert.equal(rebuilt.times('app-root.json cannot be read'), 0, rebuilt.out);
  assert.deepEqual([fs.existsSync(copy('app', 'x.py')), JSON.parse(fs.readFileSync(marker, 'utf8')).files], [true, 1]);
  assert.equal((await shut(() => {})).times('app-root.json cannot be read (EIO)'), 1, 'копия есть – отметка читается');
  assert.equal(await kept(() => fs.writeFileSync(source('npm', 'build.json'), '{}')), false, 'появился build.json');
  assert.equal(await kept(() => {}), true, 'с build.json ничего не менялось');
  assert.equal(await kept(() => fs.rmSync(copy('build.json'))), false, 'в копии нет build.json');
});

test('stand.json или метка базы не прочитаны при запуске – отказ с причиной, ни один файл не записан', async () => {
  const unmarked = (at, put) => { fs.rmSync(at('stand.json')); put(at('pg', 'data', 'local-triage.version'), '0.10.0.dev41\n'); };
  for (const [only, prepare, least] of [['^stand\\.json$', () => {}, 3], ['local-triage\\.version$', unmarked, 1], ['(switch|next)\\.json$', (at, put) => put(at('pg', 'switch.json'), '{"backup":"b"}'), 4]]) {
    let before;
    const count = await eachFault((at) => hold({ ...SERVER, fault: { at, only } }, { prepare: (at_, put) => { prepare(at_, put); before = contents(at_); before['stand.json'] = ''; } }), async (got, fault, at) => {
      if (fault.includes('lstatSync')) return; // это внутри удаления самой Node.js: файл уже разобран
      const now = contents(got.at);
      if (only.startsWith('local')) assert.equal('stand.json' in now, false, `${at}: ${fault}`);
      else assert.equal(JSON.parse(now['stand.json']).phase, 'ready');
      assert.deepEqual({ ...now, 'stand.json': '' }, before, `${at}: ${fault}`);
      assert.ok(got.out.includes(`${got.at(...fault.split(' ').slice(3).join(' ').split('/'))} cannot be read (EIO): `), got.out);
      assert.doesNotMatch(got.out, /--new-database|Creating the PostgreSQL database/);
    });
    assert.ok(count >= least, `${only}: ${count}`);
  }
});

test('stand.json нет, а папка копий не прочитана – отказ с причиной, установка не считается первой', async () => {
  let before;
  const got = await hold({ ...SERVER, unread: ['readdirSync', 'pg/backups'] }, { prepare: (at, put) => {
    for (const name of ['stand.json', 'pg/data', 'secrets']) fs.rmSync(at(name), { recursive: true });
    put(at('pg', 'backups', COPY, 'pg.pw'), PASSWORD);
    before = contents(at);
  } });
  assert.equal(got.code, 1);
  assert.ok(got.out.includes(`${got.at('pg', 'backups')} cannot be read (EIO): `) && got.out.includes('This is a disk read failure'), got.out);
  assert.deepEqual(contents(got.at), before);
  for (const [name, old] of [['x', true], ['', false]]) { // прочитанная папка: есть копия – установка прежняя, пустая – первая
    const read = await hold(SERVER, { prepare: (at) => {
      for (const gone of ['stand.json', 'pg/data', 'secrets']) fs.rmSync(at(gone), { recursive: true });
      fs.mkdirSync(at('pg', 'backups', name), { recursive: true });
    } });
    assert.equal(read.out.includes('This is an existing stand installation'), old, read.out);
  }
});

test('stand.json нет, а на месте папки копий файл – отказ с названием препятствия, база не создаётся', async () => {
  let before;
  const got = await hold(SERVER, { prepare: (at, put) => {
    for (const name of ['stand.json', 'pg/data', 'secrets']) fs.rmSync(at(name), { recursive: true });
    put(at('pg', 'backups'), 'x');
    before = contents(at);
  } });
  assert.equal(got.code, 1);
  assert.ok(got.out.includes(`${got.at('pg', 'backups')} is a file, but a folder must be here. Rename this file or move it elsewhere and start the stand again.`), got.out);
  assert.deepEqual(contents(got.at), before);
});

test('stand.json повреждён, а база на месте – прежнее поведение: установка считается прежней, база не тронута', async () => {
  let before;
  const got = await hold({ before: ['crash'], after: ['crash'] }, { prepare: (at, put) => {
    put(at('stand.json'), '{"phase":');
    put(at('pg', 'data', 'local-triage.version'), '0.10.0.dev41\n');
    before = within(contents(at), 'pg/data');
  } });
  const now = contents(got.at);
  assert.equal(JSON.parse(now['stand.json']).phase, 'ready');
  assert.deepEqual([within(now, 'pg/data'), now['secrets/pg.pw']], [before, PASSWORD]);
});

/** Что --doctor говорит о служебной папке, на которой только что отказал запуск; внешних программ и сети нет. */
async function inspect(got, opts = {}) {
  lib('lang').setLang('en');
  return lib('doctor').diagnose({ packageDir: path.join(got.root, 'package'), pkgVersion: '0.10.0-dev.42', opts: { home: got.at(), codeDir: path.join(got.root, 'code'), port: 0, ...opts },
    deps: { env: {}, homedir: got.root, pipFiles: [], statfs: () => ({ bavail: 100, bsize: 2 ** 30 }), status: async () => ({ state: 'free' }), portAnswers: async () => false, takeError: async () => '',
      ollama: async () => ({}), verified: [], which: () => '', run: async () => ({ code: -1, stdout: '', stderr: '' }) } });
}

const REFUSED = ['code', 'pg-data', 'pg-password'];

test('--doctor на исправной папке не называет ни одной причины отказа, связанной с базой', async () => {
  const got = await hold(SERVER);
  const rows = (await inspect(got)).filter((r) => REFUSED.includes(r.id));
  assert.deepEqual(rows.map((r) => [r.id, r.level]), [['code', 'INFO'], ['pg-data', 'OK']]);
});

test('базы ещё нет, а файл пароля повреждён: запуск создаёт базу, --doctor отказа не называет', async () => {
  const got = await hold(SERVER, { prepare: (at, put) => {
    fs.rmSync(at('pg', 'data'), { recursive: true });
    put(at('stand.json'), '{"phase":"none"}');
    put(at('secrets', 'pg.pw'), 'short\n');
  } });
  assert.ok(got.out.includes('Creating the PostgreSQL database'), got.out);
  assert.doesNotMatch(got.out, /is damaged|is missing/);
  assert.notEqual(fs.readFileSync(got.at('secrets', 'pg.pw'), 'utf8'), 'short\n');
  fs.writeFileSync(got.at('secrets', 'pg.pw'), 'short\n');
  const rows = (await inspect(got)).filter((r) => REFUSED.includes(r.id));
  assert.deepEqual(rows.map((r) => [r.id, r.level]), [['code', 'INFO'], ['pg-data', 'INFO']]);
});

const BOUND = path.join(path.parse(__dirname).root, 'another', 'code');
for (const [what, id, prepare, opts = {}] of [
  ['файла пароля нет', 'pg-password', (at) => fs.rmSync(at('secrets', 'pg.pw'))],
  ['файл пароля пуст', 'pg-password', (at, put) => put(at('secrets', 'pg.pw'), '')],
  ['файл пароля повреждён', 'pg-password', (at, put) => put(at('secrets', 'pg.pw'), 'short\n')],
  ['файл пароля повреждён, рядом остаток прерванного обновления', 'pg-password', (at, put) => {
    put(at('secrets', 'pg.pw'), 'short\n');
    put(at('pg', 'next.tmp', 'PG_VERSION'), '17\n');
  }],
  ['каталога базы нет', 'pg-data', (at) => fs.rmSync(at('pg', 'data'), { recursive: true })],
  ['обновление прервано в неясном состоянии', 'pg-data', (at) => fs.renameSync(at('pg', 'data'), at('pg', 'next'))],
  ['то же с --new-database', 'pg-data', (at) => fs.renameSync(at('pg', 'data'), at('pg', 'next')), { newDatabase: true }],
  ['база привязана к другой папке кода', 'code', (at, put) => put(at('pg', 'data', 'local-triage.code-dir'), `${BOUND}\n${BOUND}\n`)],
  ['папка кода внутри служебной', 'code', () => {}, { codeDir: 'home/code' }],
]) {
  test(`${what}: запуск отказал, ничего в базе не изменив, а --doctor говорит об этом теми же словами`, async () => {
    const kept = (at) => ['pg', 'secrets'].map((dir) => within(contents(at), dir));
    let before;
    const got = await hold(SERVER, { opts, prepare: (at, put) => {
      if (opts.codeDir) opts.codeDir = at('code'); // путь известен только с папкой теста
      prepare(at, put);
      before = kept(at);
    } });
    assert.equal(got.code, 1, got.out);
    assert.deepEqual(kept(got.at), before);
    const failed = (await inspect(got, opts)).filter((r) => REFUSED.includes(r.id) && r.level === 'FAIL');
    assert.deepEqual(failed.map((r) => r.id), [id], JSON.stringify(failed));
    assert.ok(got.out.includes(`${failed[0].text} ${failed[0].fix[0]}`), `${failed[0].text} ${failed[0].fix[0]}\n${got.out}`);
  });
}

test('перечень файлов пакета без файлов приложения – отказ словами --doctor, служебная папка базы не меняется', async () => {
  for (const text of ['', '# only a comment\n', 'examples/y.json\n']) {
    let before;
    const got = await hold(SERVER, { prepare: (at, put) => {
      put(at('..', 'package', 'npm', 'files.manifest'), text);
      put(at('..', 'package', 'examples', 'y.json'), '');
      before = contents(at);
    } });
    const [failed] = (await inspect(got)).filter((r) => r.id === 'package');
    assert.deepEqual([got.code, failed.level, failed.text], [1, 'FAIL', `The package file list ${path.join(got.root, 'package', 'npm', 'files.manifest')} is damaged: it contains no app files.`]);
    assert.ok(got.out.includes(`${failed.text} Download the stand package again: npm cache npx rm --force`), got.out);
    assert.deepEqual(contents(got.at), before);
  }
});

test('запись о публикации примеров не прочитана – отказ, папка кода не меняется', async () => {
  const got = await hold({ ...SERVER, unread: ['readFileSync', 'home/demo-publish.json'] }, { prepare: (at, put) => put(at('demo-publish.json'), '{}') });
  assert.equal(got.code, 1);
  assert.ok(got.out.includes(`${got.at('demo-publish.json')} cannot be read (EIO): `), got.out);
  assert.equal(fs.readFileSync(got.at('demo-publish.json'), 'utf8'), '{}');
});

test('уборка прерванной публикации примеров: удаляется только своё, а при сбое чтения метки – ничего', async () => {
  const gone = spawnSync(process.execPath, ['-e', '']).pid; // этот процесс уже завершился
  const left = (got) => ['tmp-demo', 'local-triage-demo/.local-triage-tmp'].map((name) => fs.existsSync(path.join(got.root, 'code', name))).concat(fs.existsSync(got.at('demo-publish.json')));
  const start = (marks, unread, token = 'own') => hold({ before: ['crash'], after: ['crash'], unread }, { prepare: (at, put) => {
    const code = at('..', 'code');
    put(at('demo-publish.json'), JSON.stringify({ dir: path.join(code, 'tmp-demo'), token, pid: gone }));
    put(path.join(code, 'tmp-demo', 'x'), '');
    put(path.join(code, 'local-triage-demo', 'x'), '');
    for (const [dir, token] of Object.entries(marks)) put(path.join(code, dir, '.local-triage-tmp'), `${token}\n`);
  } });
  assert.deepEqual(left(await start({ 'tmp-demo': 'own', 'local-triage-demo': 'own' })), [false, false, false]);
  assert.deepEqual(left(await start({ 'tmp-demo': 'other', 'local-triage-demo': 'other' })), [true, true, false]);
  assert.deepEqual(left(await start({})), [true, false, false], 'меток нет – чужое не трогается');
  assert.deepEqual(left(await start({}, undefined, '')), [true, false, true], 'запись без токена не разрешает удалять папку без метки');
  const shut = await start({ 'tmp-demo': 'own', 'local-triage-demo': 'own' }, ['readFileSync', 'local-triage-demo/.local-triage-tmp']);
  assert.deepEqual(left(shut), [true, true, true]);
  assert.ok(shut.out.includes('.local-triage-tmp cannot be read (EIO): '), shut.out);
});
