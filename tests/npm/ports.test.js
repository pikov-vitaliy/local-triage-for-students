'use strict';
// Служебный порт стенда: кто на нём отвечает и что делает второе окно (npm/lib/ports.js, npm/lib/window.js).

const assert = require('node:assert/strict');
const { spawn } = require('node:child_process');
const fs = require('node:fs');
const http = require('node:http');
const net = require('node:net');
const os = require('node:os');
const path = require('node:path');
const test = require('node:test');
const { tmp } = require('./tmp');

const lib = (name) => require(path.join(__dirname, '..', '..', 'npm', 'lib', name));
const ports = lib('ports');
const paths = lib('paths');
const { setLang } = lib('lang');
const { appVersionOf } = lib('version');
const PACKAGE = require('../../package.json');
const CLI = path.join(__dirname, '..', '..', 'npm', 'cli.js');

const listen = (server, port = 0) => new Promise((resolve, reject) => {
  server.once('error', reject);
  server.listen(port, '127.0.0.1', () => resolve(server.address().port));
});
const close = (server) => { if (server.closeAllConnections) server.closeAllConnections(); server.close(); };

test('ответ порта: свой, чужой JSON, не JSON, занят, свободен', async () => {
  let body = '{"stand":"local-triage","phase":"ready"}';
  const s = http.createServer((req, res) => res.end(body));
  const port = await listen(s);
  assert.deepEqual(await ports.getStatus(port), { state: 'ours', status: { stand: 'local-triage', phase: 'ready' } });
  for (const other of ['{"stand":"other"}', 'null', '<html>']) {
    body = other;
    assert.deepEqual(await ports.getStatus(port), { state: 'foreign' });
  }
  assert.equal(await ports.portAnswers(port), true);
  close(s);
  const silent = net.createServer((socket) => socket.on('error', () => {}).resume()); // читает и молчит
  const quiet = await listen(silent);
  assert.deepEqual(await ports.getStatus(quiet), { state: 'busy' });
  silent.close();
  assert.equal(await ports.portAnswers(port), false);
  assert.deepEqual(await ports.getStatus(port), { state: 'free' });
});

test('проба порта: свободный занимается и отпускается, занятый – с кодом отказа', async () => {
  const s = net.createServer();
  const port = await listen(s);
  assert.equal(await ports.takeError(port), 'EADDRINUSE');
  await new Promise((resolve) => s.close(resolve));
  assert.equal(await ports.takeError(port), '');
  assert.equal(await ports.takeError(port), '', 'порт не отпущен после пробы');
  const real = net.Server.prototype.listen; // порт зарезервирован системой
  net.Server.prototype.listen = function listen() { process.nextTick(() => this.emit('error', Object.assign(new Error('x'), { code: 'EACCES' }))); return this; };
  try { assert.equal(await ports.takeError(port), 'EACCES'); } finally { net.Server.prototype.listen = real; }
});

test('занятый держатель: ответа ждут, пока срок не вышел; свободный порт – сразу', async () => {
  let hold = true;
  const s = http.createServer((req, res) => { if (!hold) res.end('{"stand":"local-triage"}'); });
  const port = await listen(s);
  assert.deepEqual(await ports.settledStatus(port, 0), { state: 'busy' });
  setTimeout(() => { hold = false; }, 2500);
  assert.equal((await ports.settledStatus(port, 20000)).state, 'ours');
  close(s);
  const unused = http.createServer();
  const free = await listen(unused); // к этому порту ещё не соединялись: в пуле соединений его нет
  await new Promise((r) => unused.close(r));
  const started = Date.now();
  assert.deepEqual(await ports.settledStatus(free, 20000), { state: 'free' });
  assert.ok(Date.now() - started < 1000);
});

test('тексты отказов – на двух языках, с портом, папкой и версией', () => {
  for (const [language, foreign] of [['ru', 'занят другой программой'], ['en', 'is used by another program']]) {
    setLang(language);
    assert.ok(ports.TEXT.foreign(5).includes(foreign) && ports.TEXT.foreign(5).includes('--home <'));
    assert.match(ports.TEXT.busy(5), language === 'ru' ? /порт стенда 5 не отвечает.*Подождите и запустите/ : /port 5 does not respond.*Wait and start/);
    assert.match(ports.TEXT.otherHome(5, '/h'), language === 'ru' ? /порт 5 занят .*\(\/h\)\. Запустите этот стенд с другой/ : /port 5 is used .*\(\/h\)\. Start this stand with a different/);
    assert.match(ports.TEXT.otherVersion({ version: 'v', mode: 'm' }), language === 'ru' ? /версия v в режиме m/ : /Version v is running in m mode/);
  }
});

/** Второе окно при работающем держателе: replies – ответы /status по очереди (последний повторяется). */
async function join(replies, args, token = 'T') {
  let home = '';
  const app = http.createServer((req, res) => res.end(JSON.stringify({ status: 'ok', stand: { token } })));
  const appPort = await listen(app);
  let asked = 0;
  const holder = http.createServer((req, res) => {
    const reply = replies[Math.min(asked, replies.length - 1)];
    asked += 1;
    res.end(JSON.stringify({ stand: 'local-triage', home, version: appVersionOf(PACKAGE.version), mode: 'external', id: 'i', code_dir: path.join(home, 'code'),
      phase: 'ready', url: `http://127.0.0.1:${appPort}/`, app_port: appPort, app_token: 'T', stopping: false, ...reply }));
  });
  try {
    // порт замка следует из пути папки и бывает занят системой: берётся первая папка со свободным
    for (let left = 20; !holder.listening; left -= 1) {
      home = path.join(tmp('lt-join-'), 'home');
      fs.mkdirSync(home);
      try { await listen(holder, paths.lockPortOf(home)); } catch (error) {
        if (!left || !['EADDRINUSE', 'EACCES'].includes(error.code)) throw error;
      }
    }
    const child = spawn(process.execPath, ['-r', path.join(__dirname, 'preload.js'), CLI, '--home', home, '--no-open', '--lang', 'en', ...args(appPort)],
      { env: { ...process.env, LT_FAKE_UID: '1000' }, windowsHide: true });
    let out = '';
    child.stdout.on('data', (d) => { out += d; });
    child.stderr.on('data', (d) => { out += d; });
    const timer = setTimeout(() => child.kill(), 15000);
    const code = await new Promise((r) => child.on('exit', r));
    clearTimeout(timer);
    return { code, out, url: `http://127.0.0.1:${appPort}/`, asked };
  } finally { close(app); close(holder); }
}

test('второе окно присоединяется к готовому стенду – и с тем же --port', async () => {
  for (const args of [() => [], (port) => ['--port', String(port)]]) {
    const r = await join([{}], args);
    assert.equal(r.code, 0, r.out);
    assert.ok(r.out.includes(r.url), r.out);
    assert.doesNotMatch(r.out, /waiting/);
  }
});

test('второе окно: другой --port, папка, версия, сбой запуска – отказ', async () => {
  const wrong = await join([{}], (port) => ['--port', String(port === 65535 ? 65534 : port + 1)]);
  assert.equal(wrong.code, 1);
  assert.match(wrong.out, /runs on port \d+, and --port \d+ applies only to a new start/);
  for (const [reply, text] of [[{ home: '/other' }, /different home folder \(\/other\)/], [{ version: '0.0.1' }, /Version 0\.0\.1 is running/],
    [{ phase: 'failed', message: 'boom' }, /did not start: boom/]]) {
    const r = await join([reply], () => []);
    assert.equal(r.code, 1, r.out);
    assert.match(r.out, text);
  }
});

test('второе окно с другой --code-dir – отказ на двух языках', async () => {
  for (const [language, text] of [['ru', /Папка кода этого стенда – .*сменить её нельзя\. Запустите стенд без --code-dir; другая папка кода – это другой стенд \(ключ --home\)\./],
    ['en', /The code folder of this stand is .*cannot be changed\. Start the stand without --code-dir; another code folder means another stand \(--home\)\./]]) {
    const r = await join([{}], () => ['--code-dir', path.join(os.tmpdir(), 'other-code'), '--lang', language]);
    assert.equal(r.code, 1, r.out);
    assert.match(r.out, text);
  }
});

test('второе окно ждёт: установка, запуск; остановка идущего стенда – «ready» с stopping не готовность', async () => {
  const r = await join([{ phase: 'installing' }, { phase: 'installing' }, { phase: 'starting' }, { stopping: true }, { id: 'other' }], () => []);
  assert.equal(r.code, 1, r.out);
  assert.match(r.out, /still installing – waiting…[\s\S]*is starting – waiting…[\s\S]*is stopping – waiting for it to close[\s\S]*stopped or changed/);
});

test('ключ --port: границы 1024 и 65535, без значения – отказ', async () => {
  for (const [port, good] of [[1023, false], [1024, true], [65535, true], [65536, false], ['', false]]) {
    const child = spawn(process.execPath, ['-r', path.join(__dirname, 'preload.js'), CLI, '--version', '--lang', 'en', '--port', ...(port ? [String(port)] : [])],
      { env: { ...process.env, LT_FAKE_UID: '1000' }, windowsHide: true });
    let err = '';
    child.stderr.on('data', (d) => { err += d; });
    assert.equal(await new Promise((r) => child.on('close', r)), good ? 0 : 1, String(port));
    if (!good) assert.match(err, port ? /expected a port number from 1024 to 65535/ : /Option --port needs a value/);
  }
});
