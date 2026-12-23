'use strict';
// Чей сервер PostgreSQL отвечает (пункт 168): сбой служебной команды Python не выдаётся за «чужой» сервер.

const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const test = require('node:test');
const { tmp } = require('./tmp');

const lib = (name) => require(path.join(__dirname, '..', '..', 'npm', 'lib', name));
const server = lib('server');
const { setLang } = lib('lang');
setLang('en'); // каким бы ни было окружение

const TRACE = ['Traceback (most recent call last):', '  File "local_state.py", line 11, in <module>', '    import sqlite3',
  "ModuleNotFoundError: No module named '_sqlite3'"].join('\n');
const crash = { code: 1, answer: null, result: { stdout: '', stderr: TRACE } };
const json = (code, answer) => ({ code, answer, result: { stdout: JSON.stringify(answer), stderr: '' } });

/** Сервер на порту 5000 работает (pg_ctl status – 0), whoami отвечает как задано. */
function state(whoami, { status = 0, answers = [5000], pid = '' } = {}) {
  const dir = tmp('lt-server-');
  if (pid) fs.writeFileSync(path.join(dir, 'postmaster.pid'), pid);
  const calls = [];
  const s = server.serverState({
    tools: async (args, port) => { calls.push([args[0], port]); return typeof whoami === 'function' ? whoami(port) : whoami; },
    pgStatus: async () => { calls.push(['pg_ctl status']); return { code: status }; },
    portAnswers: async (port) => answers.includes(port),
  });
  return { dir, calls, last: s.last, classify: (port = 5000) => s.classify(dir, port) };
}

test('код 1 с ответом match: false – другой сервер, дальше ничего не спрашивается', async () => {
  const s = state(json(1, { data_directory: '/other', match: false }));
  assert.equal(await s.classify(), 'foreign');
  assert.deepEqual(s.calls, [['whoami', 5000]]);
});

test('код 1 без ответа при работающем сервере – «не подтверждён», в отказе – хвост stderr и слова о Python', async () => {
  const s = state(crash);
  assert.equal(await s.classify(), 'unconfirmed');
  setLang('ru');
  const ru = server.unconfirmedText(s.last, { dir: s.dir, port: 5000, pgCtl: 'pg_ctl' });
  setLang('en');
  const en = server.unconfirmedText(s.last, { dir: s.dir, port: 5000, pgCtl: 'pg_ctl' });
  assert.match(ru, /служебная команда Python завершилась сбоем/);
  assert.match(ru, /npx local-triage --reinstall/);
  assert.match(en, /the Python service command failed/);
  for (const text of [ru, en]) {
    assert.ok(text.includes("ModuleNotFoundError: No module named '_sqlite3'"));
    assert.ok(text.includes(`"pg_ctl" stop -D "${s.dir}" -m fast`), 'как остановить оставленный сервер');
    assert.doesNotMatch(text, /другой сервер|Another PostgreSQL/);
  }
});

test('код 1 без ответа, сервер остановлен – «не работает», а не «чужой»', async () => {
  assert.equal(await state(crash, { status: 3, answers: [] }).classify(), 'down');
});

test('код 1 с ответом без match – тоже не «чужой»', async () => {
  assert.equal(await state(json(1, { error: 'boom' })).classify(), 'unconfirmed');
  assert.equal(await state(json(1, { match: null })).classify(), 'unconfirmed');
});

test('код 2 с ответом error – как раньше: ожидание восстановления и подсказка о пароле', async () => {
  const starting = state(json(2, { error: 'OperationalError: FATAL: the database system is starting up' }));
  assert.equal(await starting.classify(), 'starting');
  const auth = state(json(2, { error: 'OperationalError: FATAL: password authentication failed for user "triage"' }));
  assert.equal(await auth.classify(), 'unconfirmed');
  setLang('ru');
  assert.match(server.unconfirmedText(auth.last, { dir: 'D', port: 5000, pgCtl: 'pg_ctl' }),
    /не подходит пароль в secrets\/pg\.pw\. Ничего не изменено.*Верните прежний файл пароля или остановите сервер/s);
  const other = state(json(2, { error: 'OperationalError: timeout' }));
  assert.equal(await other.classify(), 'unconfirmed');
  assert.match(server.unconfirmedText(other.last, { dir: 'D', port: 5000, pgCtl: 'pg_ctl' }), /ответ: OperationalError: timeout/);
  setLang('en');
});

test('команда не ответила и ничего не вывела – причина не пустая', async () => {
  const s = state({ code: -1, answer: null, result: { stdout: '', stderr: '', error: null } });
  assert.equal(await s.classify(), 'unconfirmed');
  assert.equal(s.last.text, 'code -1, no output');
});

test('прежние исходы: свой, другой порт из postmaster.pid, чужой процесс, не кластер, сбой pg_ctl', async () => {
  const pid = '77\n/d\n0\n6000\n';
  assert.equal(await state(json(0, { match: true })).classify(), 'running');
  assert.equal(await state((port) => (port === 6000 ? json(0, { match: true }) : crash), { pid }).classify(), 'elsewhere');
  assert.equal(await state(crash, { pid, answers: [6000] }).classify(), 'elsewhere');
  assert.equal(await state(crash, { pid, answers: [] }).classify(), 'stale');
  assert.equal(await state(crash, { status: 4 }).classify(), 'notcluster');
  await assert.rejects(state(crash, { status: 1 }).classify(), /pg_ctl status .* \(code 1\)/);
});

test('ответ ensure-database: «базы нет» – только со слов команды, сбой Python назван сбоем', () => {
  assert.equal(server.databaseAnswer(json(0, { match: true, exists: true })), null);
  assert.deepEqual(server.databaseAnswer(json(1, { match: false, data_directory: '/x', exists: false })), { kind: 'foreign', directory: '/x' });
  assert.deepEqual(server.databaseAnswer(json(1, { match: true, exists: false })), { kind: 'missing' });
  assert.deepEqual(server.databaseAnswer(json(2, { error: 'ToolError: x' })), { kind: 'failed', text: 'ToolError: x' });
  const broken = server.databaseAnswer(crash);
  assert.equal(broken.kind, 'failed');
  assert.match(broken.text, /No module named '_sqlite3'/);
});

test('отказ запуска по базе: пропавшую предлагают вернуть, чужой сервер и сбой команды – нет', () => {
  assert.equal(server.baseProblem(null, 5), null);
  assert.deepEqual(server.baseProblem({ kind: 'missing' }, 5), { lost: true, text: 'The cluster has no triage database.' });
  assert.deepEqual(server.baseProblem({ kind: 'foreign', directory: '/x' }, 5),
    { lost: false, text: "The server on port 5 is not this stand's cluster (/x): nothing was written." });
  assert.deepEqual(server.baseProblem({ kind: 'failed', text: 'boom' }, 5), { lost: false, text: 'The database is not prepared: boom' });
});

test('оставшийся postmaster.pid: номер процесса – из разбора, что сделать – на двух языках', () => {
  // причина: требование изменилось – номер передаёт разбор, а о «процессе 0» и удалении файла без номера больше не говорится
  assert.match(server.staleText('D', 77).join(' '), /^D contains postmaster\.pid of process 77: the process is running, but PostgreSQL does not answer on any port\. .*Check that process 77 is not postgres .*, delete postmaster\.pid and start the stand again\.$/);
  assert.deepEqual(server.staleText('D', 0), ['pg_ctl status found a PostgreSQL process on D, but postmaster.pid no longer contains its number, and PostgreSQL does not answer on any port.',
    'Wait a minute and start the stand again. If it happens again, show this message to your teacher.']);
  setLang('ru');
  try {
    assert.match(server.staleText('D', 77).join(' '), /^В D лежит postmaster\.pid процесса 77: процесс работает, но PostgreSQL ни на каком порту не отвечает\. .*Проверьте, что процесс 77 – не postgres .*, удалите файл postmaster\.pid и запустите стенд снова\.$/);
    assert.deepEqual(server.staleText('D', 0), ['pg_ctl status нашёл процесс PostgreSQL на D, но номера процесса в postmaster.pid уже нет, и ни на каком порту PostgreSQL не отвечает.',
      'Подождите минуту и запустите стенд снова. Если повторится, покажите это сообщение преподавателю.']);
  } finally { setLang('en'); }
});

test('процесс и порт из postmaster.pid берутся из разбора: второе чтение отказало или файла уже нет – остановка идёт по тому же порту', async () => {
  const pid = '77\n/d\n0\n6000\n';
  const mine = (port) => (port === 6000 ? json(0, { match: true }) : crash);
  const seen = state(crash, { pid, answers: [] });
  assert.deepEqual(seen.last, { text: '', python: false, pid: 0, serverPort: 0 });
  assert.deepEqual([await seen.classify(), seen.last.pid, seen.last.serverPort], ['stale', 77, 6000]);
  fs.rmSync(path.join(seen.dir, 'postmaster.pid'));
  assert.deepEqual([await seen.classify(), seen.last.pid, seen.last.serverPort], ['stale', 0, 0]);
  const real = fs.readFileSync;
  for (const later of [() => { throw Object.assign(new Error('EIO'), { code: 'EIO' }); }, () => { throw Object.assign(new Error('ENOENT'), { code: 'ENOENT' }); }]) {
    const s = stopping(mine, { answers: [6000], pid });
    let reads = 0;
    fs.readFileSync = (file, ...rest) => (String(file).endsWith('postmaster.pid') && reads++ ? later() : real(file, ...rest));
    try { assert.deepEqual([await s.stop(), s.sent, s.said, reads], [true, ['fast'], [], 1]); } finally { fs.readFileSync = real; }
  }
});

test('состояние схемы: ответ команды – с кодом 0 или 1, всё остальное – «не прочитано» с причиной', () => {
  assert.equal(server.schemaAnswer(json(0, { state: 'ok' })).state, 'ok');
  assert.equal(server.schemaAnswer(json(1, { state: 'migrate' })).state, 'migrate');
  assert.deepEqual(server.schemaAnswer(json(2, { state: 'ok' })), { error: '{"state":"ok"}' });
  assert.deepEqual(server.schemaAnswer(json(0, { error: 'boom' })), { error: 'boom' });
  assert.match(server.schemaAnswer(crash).error, /No module named '_sqlite3'/);
  assert.deepEqual(server.schemaAnswer({ code: -1, answer: null, result: { stdout: '', stderr: '' } }), { error: 'code -1, no output' });
});

test('после обновления схемы: отказ на каждую причину, готовая база – без отказа', () => {
  const ok = { state: 'ok' };
  assert.equal(server.updateProblem(null, ok), '');
  assert.match(server.updateProblem(null, { state: 'migrate' }), /in the "migrate" state/);
  assert.match(server.updateProblem({ kind: 'missing' }, null), /triage database was not found/);
  assert.match(server.updateProblem({ kind: 'foreign' }, null), /triage database was not found/);
  assert.match(server.updateProblem({ kind: 'failed', text: 'boom' }, null), /was not checked after the schema update: boom/);
});

test('postmaster.pid не прочитан, порт молчит – отказ с причиной, а не совет удалить файл', async () => {
  const one = state(crash, { answers: [] });
  const file = path.join(one.dir, 'postmaster.pid');
  const real = fs.readFileSync;
  fs.readFileSync = (target, ...rest) => { if (target === file) throw Object.assign(new Error('x'), { code: 'EIO' }); return real(target, ...rest); };
  try {
    await assert.rejects(one.classify(), (error) => error.code === 'EIO' && error.file === file && !/удалите|delete/i.test(error.message));
  } finally { fs.readFileSync = real; }
});

test('postmaster.pid: нет файла и «не прочитан» – разные ответы', () => {
  const dir = tmp('lt-pid-');
  assert.equal(server.pidFile(dir), null);
  fs.mkdirSync(path.join(dir, 'postmaster.pid')); // читать папку как файл нельзя
  const got = server.pidFile(dir);
  assert.equal(got.unreadable, true);
  assert.ok(got.code);
});

/** stopServer держателя на настоящем разборе classify: whoami и коды pg_ctl – как заданы, сказанное и сигналы записаны. */
function stopping(whoami, { stop = 0, down = true, ...more } = {}) {
  const s = state(whoami, more);
  const said = [];
  const sent = [];
  const stopServer = server.serverStop({ serverOn: (dir, port) => s.classify(port), awaitStartup: async () => 'starting', confirmDown: async () => down, last: s.last,
    say: (text) => said.push(text), pgStop: async (dir, mode) => { sent.push(mode); return { code: stop }; },
    refusal: (who, dir, port) => (who === 'unconfirmed' ? server.unconfirmedText(s.last, { dir, port, pgCtl: 'pg_ctl' }) : `отказ: ${who} ${port}`) });
  return { stop: (port = 5000) => stopServer(s.dir, port), said, sent, dir: s.dir };
}

test('остановка: сбой Python назван с причиной и командами на языке окна, сигнала нет', async () => {
  for (const [language, first, words] of [['en', /^The server on .* is running, but its directory is not confirmed: no stop signal is sent\./, /the Python service command failed\./],
    ['ru', /^Сервер на .* работает, но его каталог не подтверждён: сигнал остановки не посылается\./, /служебная команда Python завершилась сбоем\./]]) {
    setLang(language);
    try {
      const s = stopping(crash);
      assert.equal(await s.stop(), false);
      assert.deepEqual([s.sent, s.said.length], [[], 1]);
      assert.match(s.said[0], first);
      assert.match(s.said[0], words);
      for (const part of ["ModuleNotFoundError: No module named '_sqlite3'", 'npx local-triage --reinstall', `"pg_ctl" stop -D "${s.dir}" -m fast`]) assert.ok(s.said[0].includes(part), part);
    } finally { setLang('en'); }
  }
  const auth = stopping(json(2, { error: 'FATAL: password authentication failed' }));
  assert.equal(await auth.stop(), false);
  assert.match(auth.said[0], /password in secrets\/pg\.pw does not match/);
});

test('остановка: сигнал – только подтверждённому, немедленная – после повторной сверки', async () => {
  const mine = json(0, { match: true });
  const plain = stopping(mine);
  assert.deepEqual([await plain.stop(), plain.sent, plain.said], [true, ['fast'], []]);
  assert.equal(await stopping(mine, { down: false }).stop(), false);
  const slow = stopping(mine, { stop: 1 });
  assert.deepEqual([await slow.stop(), slow.sent, slow.said], [true, ['fast', 'immediate'], ['PostgreSQL did not stop normally within 30 s – stopping it immediately.']]);
  let asked = 0;
  const lost = stopping(() => (asked++ ? crash : mine), { stop: 1 });
  assert.deepEqual([await lost.stop(), lost.sent], [false, ['fast']]);
  assert.match(lost.said[0], /is not confirmed after the normal stop: no immediate stop is sent\.\nThe Python service command failed:\n[^]*_sqlite3/);
  let silent = 0;
  const auth = stopping(() => (silent++ ? json(2, { error: 'boom' }) : mine), { stop: 1 });
  assert.equal(await auth.stop(), false);
  assert.match(auth.said[0], /no immediate stop is sent\.\nboom$/);
  let left = 0;
  const gone = server.serverStop({ serverOn: async () => (left++ ? 'down' : 'running'), confirmDown: async () => true, pgStop: async () => ({ code: 1 }), last: {}, say: assert.fail });
  assert.equal(await gone('D', 5), true);
});

test('остановка: чужой, восстанавливающийся, не кластер, другой порт', async () => {
  const foreign = stopping(json(1, { match: false }));
  assert.deepEqual([await foreign.stop(), foreign.sent], [false, []]);
  assert.match(foreign.said[0], /different data directory answers on port 5000: no stop signal/);
  const long = stopping(json(2, { error: 'the database system is starting up' }));
  assert.deepEqual([await long.stop(), long.sent, long.said], [false, [], ['отказ: starting 5000']]);
  const stale = stopping(crash, { answers: [] });
  assert.deepEqual([await stale.stop(), stale.sent, stale.said], [false, [], ['отказ: stale 5000']]);
  for (const [status, down] of [[4, false], [4, true], [3, true], [3, false]]) {
    const s = stopping(crash, { status, down });
    assert.deepEqual([await s.stop(), s.sent, s.said], [down, [], []]);
  }
  const moved = stopping((port) => (port === 6000 ? json(0, { match: true }) : crash), { answers: [6000], pid: '77\n/d\n0\n6000\n' });
  assert.deepEqual([await moved.stop(), moved.sent], [true, ['fast']]);
});

test('при выходе о сервере без сигнала: на каждое состояние – свой текст, причина – вместе с «не подтверждён»', () => {
  assert.match(server.leftText('running'), /was left running/);
  for (const who of ['unconfirmed', 'starting', 'elsewhere', 'process']) assert.match(server.leftText(who), /not confirmed via SQL: no stop signal was sent\.$/);
  for (const who of ['unconfirmed', 'stale', 'error']) assert.match(server.leftText(who, 'why'), /no stop signal was sent\. why$/);
  for (const who of ['stale', 'foreign', 'error', 'notcluster']) assert.match(server.leftText(who), /could not be determined: no stop signal was sent\.$/);
  for (const who of ['', 'down']) assert.equal(server.leftText(who), '');
});

test('держатель решает по этому же разбору, своего у него нет', () => {
  const text = fs.readFileSync(path.join(__dirname, '..', '..', 'npm', 'lib', 'supervisor.js'), 'utf8');
  assert.match(text, /await server\.classify\(dir, port\)/);
  assert.match(text, /const stopServer = serverStop\(\{[^}]*last: server\.last/);
  assert.match(text, /leftText\(dataState, why\)/);
  assert.equal(text.match(/'whoami'/), null);
  assert.equal(text.match(/databaseAnswer\(await tools\(\['ensure-database'/g).length, 2);
});
