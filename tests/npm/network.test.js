'use strict';
// --doctor --network (пункт 153): каждый адрес – своим путём, FAIL – только нужному этой установке. Сеть подменена.

const assert = require('node:assert/strict');
const dns = require('node:dns');
const { EventEmitter } = require('node:events');
const fs = require('node:fs');
const http = require('node:http');
const https = require('node:https');
const net = require('node:net');
const os = require('node:os');
const path = require('node:path');
const test = require('node:test');
const tls = require('node:tls');
const { pathToFileURL } = require('node:url');
const { hide } = require('./pipguard');
const { tmp } = require('./tmp');

const lib = (name) => require(path.join(__dirname, '..', '..', 'npm', 'lib', name));
const network = lib('network');
const doctor = lib('doctor');
lib('lang').setLang('en'); // каким бы ни было окружение

const shared = []; // обращения к настоящим общим файлам настроек pip
hide(fs, (file) => shared.push(file));
test.after(() => assert.deepEqual(shared, [], 'тест читал общий файл pip этого компьютера'));

const PLAN = {
  ready: { ready: true, installer: 'uv', download: false, managed: false },
  uv: { ready: false, installer: 'uv', download: false, managed: false },
  uvManaged: { ready: false, installer: 'uv', download: false, managed: true },
  download: { ready: false, installer: 'uv', download: true, managed: true },
  pip: { ready: false, installer: 'pip', download: false, managed: false },
};
const UV = 'https://uv.example/simple/fastapi/';
const PIP = 'https://pip.example/simple/fastapi/';
const BOTH = { UV_INDEX_URL: 'https://uv.example/simple/', PIP_INDEX_URL: 'https://pip.example/simple' };
const homedir = tmp('lt-net-');

const envProxy = (...args) => network.envWay(...args).proxy;

/** down – адреса, до которых не достучаться; ответ – {адрес: {level, proxy, text, fix}}. */
async function check(plan, { env = {}, npmEnv = {}, down = [], error = { code: 'ENOTFOUND', message: 'getaddrinfo ENOTFOUND' }, local = false, status = 200 } = {}) {
  const asked = {};
  const rows = await network.check({ plan, env, npmEnv, homedir, platform: 'linux', local }, async (url, how) => {
    asked[url] = how;
    return down.includes(url) || down === 'all' ? error : { status };
  });
  assert.equal(rows.length, Object.keys(asked).length);
  return Object.fromEntries(Object.keys(asked).map((url, i) => [url, { ...rows[i], ...asked[url] }]));
}

const levels = (got) => Object.fromEntries(Object.entries(got).map(([url, r]) => [url, r.level]));
const ALL = ['https://registry.npmjs.org/', 'https://astral.sh/uv/0.11.19/install.sh', 'https://github.com/astral-sh/python-build-standalone/releases',
  'https://pypi.org/simple/fastapi/', 'https://files.pythonhosted.org/', 'https://codeload.github.com/', 'https://api.deepseek.com/'];
const all = (...marks) => Object.fromEntries(ALL.map((url, i) => [url, marks[i]]));

test('всё доступно – OK каждому адресу; --local-only не спрашивает внешнего провайдера', async () => {
  assert.deepEqual(levels(await check(PLAN.download)), all('OK', 'OK', 'OK', 'OK', 'OK', 'OK', 'OK'));
  const local = await check(PLAN.download, { local: true });
  assert.deepEqual(Object.keys(local), ALL.slice(0, -1));
});

test('всё недоступно: FAIL – только то, без чего не поставить Python', async () => {
  const of = async (plan) => levels(await check(plan, { down: 'all' }));
  assert.deepEqual(await of(PLAN.download), all('WARN', 'FAIL', 'FAIL', 'FAIL', 'FAIL', 'WARN', 'WARN'));
  assert.deepEqual(await of(PLAN.uvManaged), all('WARN', 'WARN', 'FAIL', 'FAIL', 'FAIL', 'WARN', 'WARN'));
  assert.deepEqual(await of(PLAN.uv), all('WARN', 'WARN', 'WARN', 'FAIL', 'FAIL', 'WARN', 'WARN'));
  assert.deepEqual(await of(PLAN.pip), all('WARN', 'WARN', 'WARN', 'FAIL', 'FAIL', 'WARN', 'WARN'));
  assert.deepEqual(await of(PLAN.ready), all('WARN', 'WARN', 'WARN', 'WARN', 'WARN', 'WARN', 'WARN'));
});

test('под WARN и FAIL – что сделать, с причиной и путём', async () => {
  const got = await check(PLAN.uv, { down: 'all' });
  for (const [url, r] of Object.entries(got)) assert.ok(r.fix.length && /ENOTFOUND/.test(r.text) && /directly/.test(r.text), url);
  assert.match(got['https://pypi.org/simple/fastapi/'].fix[0], /cannot be installed without this address.*UV_INDEX_URL or PIP_INDEX_URL/);
  assert.match(got['https://api.deepseek.com/'].fix[0], /without a proxy: direct access is needed/);
  assert.match((await check(PLAN.ready, { down: 'all' }))[ALL[3]].fix[0], /already installed/);
});

test('найден uv – проверяется только его индекс', async () => {
  const got = await check(PLAN.uv, { env: BOTH, down: 'all' });
  assert.equal(got[UV].level, 'FAIL');
  assert.ok(!(PIP in got) && !(ALL[3] in got) && !(ALL[4] in got));
  const onlyPip = await check(PLAN.uv, { env: { PIP_INDEX_URL: BOTH.PIP_INDEX_URL } });
  assert.ok(PIP in onlyPip, 'uv без своей переменной берёт PIP_INDEX_URL');
});

for (const [pipUp, uvUp, pipLevel, uvLevel] of [[true, true, 'OK', 'OK'], [true, false, 'OK', 'WARN'], [false, true, 'FAIL', 'OK'], [false, false, 'FAIL', 'WARN']]) {
  test(`системный Python полный: индекс pip ${pipUp ? 'есть' : 'нет'}, индекс uv ${uvUp ? 'есть' : 'нет'} – ${pipLevel} и ${uvLevel}`, async () => {
    const got = await check(PLAN.pip, { env: BOTH, down: [...(pipUp ? [] : [PIP]), ...(uvUp ? [] : [UV])] });
    assert.deepEqual([got[PIP].level, got[UV].level], [pipLevel, uvLevel]);
    if (!uvUp) assert.match(got[UV].fix[0], /only if the system Python cannot create the environment/);
  });
}

test('прокси из окружения – установке Python; примеры и DeepSeek – напрямую; NO_PROXY действует', async () => {
  const env = { https_proxy: 'proxy.example:3128', NO_PROXY: 'localhost, .example, github.com' };
  const got = await check(PLAN.pip, { env: { ...env, ...BOTH }, npmEnv: env });
  assert.equal(got[ALL[1]].proxy, 'http://proxy.example:3128');
  assert.match(got[ALL[1]].text, /via proxy http:\/\/proxy\.example:3128/);
  assert.equal(got[ALL[0]].proxy, 'http://proxy.example:3128');
  for (const url of [ALL[2], PIP, UV, ALL[5], ALL[6]]) assert.equal(got[url].proxy, '', url);
  assert.match(got[ALL[6]].text, /directly/);
  assert.equal(envProxy('https://notgithub.com/', { ...env, NO_PROXY: 'github.com' }), 'http://proxy.example:3128');
  // причина: требование изменилось – с записью «узел:порт» путь не известен, и запрос не отправляется
  assert.equal(network.envWay('https://github.com/', { ...env, NO_PROXY: 'github.com:80' }).held, 'port');
  assert.equal(envProxy('https://github.com/', { ...env, NO_PROXY: '*' }), '');
  assert.equal(envProxy('http://a.test/', env), '', 'https_proxy – не для http');
  assert.equal(envProxy('http://a.test/', { ALL_PROXY: 'http://all.test:1' }), 'http://all.test:1');
});

const FOLDER = 'This is a folder, not a file: specify a regular settings file or remove the folder.';

test('реестр npm – с настройками npm: свой адрес и прокси из .npmrc и переменных; нечитаемый .npmrc назван', async () => {
  const file = path.join(homedir, 'npmrc');
  fs.writeFileSync(file, 'registry = "https://npm.example/repo/"\nhttps-proxy=http://${LT_USER}@px.example:8080\n//npm.example/:_authToken=secret\n');
  const got = await check(PLAN.uv, { npmEnv: { npm_config_userconfig: file, LT_USER: 'bob', HTTPS_PROXY: 'http://other:1' } });
  assert.equal(got['https://npm.example/repo/'].proxy, 'http://bob@px.example:8080');
  assert.doesNotMatch(JSON.stringify(got['https://npm.example/repo/'].text), /bob|secret/);
  assert.equal(network.npmConfig({ npm_config_registry: 'https://env.example/', npm_config_userconfig: file }, homedir).registry, 'https://env.example/');
  // причина: требование изменилось – без настроек npm не известно, где реестр и какой к нему путь, поэтому запроса нет вовсе
  for (const npmEnv of [{}, { npm_config_registry: 'https://env.example/' }]) {
    const shut = await rowsOf(PLAN.uv, {}, { npmEnv: { ...npmEnv, npm_config_userconfig: homedir } }); // папку как файл не прочитать
    assert.deepEqual(shut.sent, ALL.slice(1));
    const [row, ...more] = shut.rows.filter((r) => /npm/.test(r.text));
    assert.deepEqual([row.id, row.level, more.length], ['net:npm', 'WARN', 0]);
    assert.equal(row.text, `Not checked: the npm registry. Its address and proxy may be in the npm settings, but file ${homedir} could not be read (EISDIR): where npm will connect and by what route is not known.`);
    // причина: требование изменилось – папка на месте файла не сбой диска, перезагрузка её не уберёт
    assert.deepEqual(row.fix, [FOLDER, 'This stand version no longer needs it: it is needed to download another version.']);
  }
  const real = fs.readFileSync;
  fs.readFileSync = (target, ...rest) => { if (target === file) throw Object.assign(new Error('x'), { code: 'EACCES' }); return real(target, ...rest); };
  try { assert.equal((await rowsOf(PLAN.uv, {}, { npmEnv: { npm_config_userconfig: file } })).rows[0].fix[0], 'Check that you can read this file.'); } finally { fs.readFileSync = real; }
});

test('исключения из прокси для реестра npm: из настроек npm, иначе из переменной', () => {
  const url = 'https://registry.npmjs.org/';
  const at = (config, env) => network.npmWay(url, { proxy: 'http://px:1', noProxy: '', ...config }, env).proxy;
  assert.equal(at({}, {}), 'http://px:1');
  assert.equal(at({ noProxy: 'npmjs.org' }, {}), '');
  assert.equal(at({}, { NO_PROXY: 'npmjs.org' }), '');
  assert.equal(at({ noProxy: 'other.test' }, { NO_PROXY: 'npmjs.org' }), 'http://px:1');
});

test('ошибка сертификата: уровень – по нужности адреса, «просрочен» и «ещё не действует» – проверить дату', async () => {
  for (const code of ['CERT_HAS_EXPIRED', 'CERT_NOT_YET_VALID']) {
    const got = await check(PLAN.uv, { down: 'all', error: { code, message: 'certificate' } });
    assert.deepEqual([got[ALL[3]].level, got[ALL[1]].level], ['FAIL', 'WARN']);
    for (const url of [ALL[3], ALL[1]]) assert.match(got[url].fix[0], /check the date and time of this computer/);
  }
  const other = await check(PLAN.uv, { down: 'all', error: { code: 'SELF_SIGNED_CERT_IN_CHAIN', message: 'x' } });
  assert.equal(other[ALL[3]].level, 'FAIL');
  assert.doesNotMatch(other[ALL[3]].fix.join(' '), /date and time/);
});

test('файл сертификатов: из SSL_CERT_FILE, иначе системы; не прочитан – сказано, а не принято за «нет»', async () => {
  const file = path.join(homedir, 'ca.pem');
  fs.writeFileSync(file, 'PEM');
  assert.deepEqual(network.systemCa({ SSL_CERT_FILE: file }), { ca: [Buffer.from('PEM')], problem: '' });
  assert.match(network.systemCa({ SSL_CERT_FILE: path.join(homedir, 'none') }).problem, /^SSL_CERT_FILE, .*none: ENOENT$/);
  const real = tls.getCACertificates;
  tls.getCACertificates = undefined; // Node.js 20: хранилища системы нет, есть файлы дистрибутива
  try {
    assert.deepEqual(network.systemCa({}, 'linux', [path.join(homedir, 'none'), file]), { ca: [Buffer.from('PEM')], problem: '' });
    assert.deepEqual(network.systemCa({}, 'linux', [homedir, path.join(homedir, 'none')]), { ca: undefined, problem: `${homedir}: EISDIR` });
    assert.deepEqual(network.systemCa({}, 'win32', [file]), { ca: undefined, problem: '' });
  } finally { tls.getCACertificates = real; }
  const rows = await check(PLAN.uv, { env: { SSL_CERT_FILE: path.join(homedir, 'none') } });
  assert.equal(rows[ALL[3]].level, 'WARN');
  assert.match(rows[ALL[3]].text, /Reachable: .* The certificate file could not be read: SSL_CERT_FILE, .*ENOENT/);
  assert.match(rows[ALL[3]].fix[0], /Check that the file exists/);
  assert.equal(rows[ALL[0]].level, 'OK', 'npm этой переменной не пользуется');
});

test('ответ сервера: установке нужен успешный, остальным хватает любого, кроме 407 и 5xx', async () => {
  const at = async (status) => { const g = await check(PLAN.download, { status }); return [g[ALL[1]].level, g[ALL[3]].level, g[ALL[4]].level, g[ALL[5]].level]; };
  assert.deepEqual(await at(302), ['OK', 'OK', 'OK', 'OK']);
  assert.deepEqual(await at(399), ['OK', 'OK', 'OK', 'OK']);
  for (const status of [400, 404, 499]) assert.deepEqual(await at(status), ['FAIL', 'FAIL', 'OK', 'OK']);
  assert.deepEqual(await at(407), ['FAIL', 'FAIL', 'FAIL', 'WARN']);
  for (const status of [500, 503]) assert.deepEqual(await at(status), ['FAIL', 'FAIL', 'FAIL', 'WARN']);
});

test('порт прокси не задан – 80 у http, 443 у https; порт адреса – так же', async () => {
  const real = [http.get, https.get, http.request, https.request];
  const seen = [];
  const catcher = (kind) => (o) => { seen.push([kind, o.host, o.port]); throw new Error('стоп'); };
  [http.get, https.get, http.request, https.request] = ['http', 'https', 'http', 'https'].map(catcher);
  try {
    for (const [url, proxy] of [['http://a.test/', 'http://p.test'], ['http://a.test/', 'https://p.test'], ['https://a.test/', 'http://p.test'], ['https://a.test/', 'https://p.test:8443'],
      ['http://a.test/', ''], ['https://a.test/', ''], ['http://a.test:81/', '']]) await assert.rejects(network.probe(url, { proxy, timeoutMs: 1 }), /стоп/);
  } finally { [http.get, https.get, http.request, https.request] = real; }
  assert.deepEqual(seen.map((x) => [x[0], x[1], Number(x[2])]), [['http', 'p.test', 80], ['https', 'p.test', 443], ['http', 'p.test', 80], ['https', 'p.test', 8443],
    ['http', 'a.test', 80], ['https', 'a.test', 443], ['http', 'a.test', 81]]);
});

test('прокси SOCKS: доступность не установлена – WARN, а не FAIL и не OK', async () => {
  const got = await network.probe('https://pypi.org/', { proxy: 'socks5://p.example:1080' });
  assert.equal(got.code, 'PROXY_KIND');
  const row = (await check(PLAN.uv, { env: { ALL_PROXY: 'socks5://p.example:1080' }, down: 'all', error: got }))[ALL[3]];
  assert.equal(row.level, 'WARN');
  assert.match(row.fix[0], /whether the address is reachable is not known/);
});

/** Строки отчёта и адреса, ушедшие в сеть; ответ запроса – 200, если answer не задан. */
async function rowsOf(plan, env, { npmEnv = {}, platform = 'linux', files = [], answer = async () => ({ status: 200 }) } = {}) {
  const sent = [];
  const rows = await network.check({ plan, env, npmEnv, homedir, platform, pip: network.pipSettings(files), local: false }, (url, how) => { sent.push([url, how.proxy]); return answer(url, how); });
  return { rows, sent: sent.map(([url]) => url), via: Object.fromEntries(sent), of: (part) => rows.filter((r) => r.id.includes(part)) };
}

test('один индекс с разной записью адреса – один запрос и одна строка, разные – два', async () => {
  const twice = async (pip, uv) => (await rowsOf(PLAN.pip, { PIP_INDEX_URL: pip, UV_INDEX_URL: uv })).sent.filter((u) => /mirror/i.test(u));
  const one = ['https://mirror.example/simple/fastapi/'];
  assert.deepEqual(await twice('https://mirror.example/simple', 'https://mirror.example/simple/'), one);
  assert.deepEqual(await twice('https://Mirror.example:443/simple/', 'https://mirror.example/simple'), one);
  assert.deepEqual(await twice('https://mirror.example/simple', 'https://mirror.example/simple#main'), one);
  // причина: uv и pip снимают одну косую черту, а не все (сверено запуском) – это другой адрес
  assert.deepEqual(await twice('https://mirror.example/simple//', 'https://mirror.example/simple'), ['https://mirror.example/simple//fastapi/', ...one]);
  assert.deepEqual(await twice('https://mirror.example/simple', 'https://mirror.example/Simple'), [...one, 'https://mirror.example/Simple/fastapi/']);
  const usual = await rowsOf(PLAN.pip, { PIP_INDEX_URL: 'https://PyPI.org/simple/' });
  assert.deepEqual(usual.sent, ALL, 'индекс по умолчанию в другой записи – вместе с адресом файлов');
});

test('неверный адрес одной настройки – строка с этим адресом, остальные проверяются', async () => {
  const real = async (url, how) => (/^https:/.test(url) && !how.proxy ? { status: 200 } : network.probe(url, how));
  const spare = await rowsOf(PLAN.pip, { PIP_INDEX_URL: 'https://m.example/simple', UV_INDEX_URL: 'bob:pw@broken.example/simple' }, { answer: real });
  assert.equal(spare.rows.length, 7);
  const bad = spare.of('broken')[0];
  assert.equal(bad.level, 'WARN');
  assert.match(bad.text, /^Unreachable: broken\.example\/simple \(directly\) – the fallback package index, for uv\. BAD_ADDRESS: expected an address like http:\/\/ or https:\/\/\.$/);
  assert.deepEqual([bad.fix[0], /switches to uv/.test(bad.fix[1])], ['Check the address in UV_INDEX_URL: it starts with https://, http:// or file:///.', true]);
  assert.doesNotMatch(JSON.stringify(spare.rows), /bob|pw@/);
  assert.deepEqual(spare.rows.filter((r) => r !== bad).map((r) => r.level), ['OK', 'OK', 'OK', 'OK', 'OK', 'OK']);

  for (const address of ['broken.example/simple', 'broken.example:8080/simple', 'ftp://broken.example/simple']) {
    const main = await rowsOf(PLAN.uv, { PIP_INDEX_URL: address, HTTP_PROXY: 'http://px.example:1' }, { answer: real });
    const need = main.of('broken')[0];
    assert.equal(need.level, 'FAIL', address);
    assert.deepEqual(need.fix, ['Check the address in PIP_INDEX_URL: it starts with https://, http:// or file:///.']);
    assert.match(need.text, /\(directly\).*BAD_ADDRESS/);
    assert.equal(main.rows.filter((r) => r.level === 'OK').length, 5);
  }

  const npm = await rowsOf(PLAN.uv, {}, { npmEnv: { npm_config_registry: 'npm.example/repo' }, answer: real });
  assert.equal(npm.of('npm.example')[0].level, 'WARN');
  assert.match(npm.of('npm.example')[0].fix[0], /^Check the registry address in the npm settings/);
  assert.equal(npm.rows.filter((r) => r.level === 'OK').length, 6);
});

test('адрес индекса без узла или с чужой схемой: к нему ничего не дописано, запроса нет, назван он сам', async () => {
  const real = [http.get, https.get, http.request, https.request];
  let sent = 0;
  const catcher = () => { sent += 1; throw new Error('запрос'); };
  [http.get, https.get, http.request, https.request] = [catcher, catcher, catcher, catcher];
  try {
    for (const address of ['https://', 'http://', 'https:///', 'http:', 'mirror', 'ftp://mirror.example/simple', 'https:///simple', 'http:///simple', 'https:/simple', 'https:simple', 'https:////mirror.example/simple',
      'HTTPS:///simple', 'https:\\\\mirror.example\\simple', 'https://\t/simple', 'https://\\simple']) {
      for (const [plan, name, level] of [[PLAN.pip, 'PIP_INDEX_URL', 'FAIL'], [PLAN.uv, 'UV_INDEX_URL', 'FAIL'], [PLAN.pip, 'UV_INDEX_URL', 'WARN']]) {
        const got = await rowsOf(plan, { PIP_INDEX_URL: 'https://good.example/simple', [name]: address }, { answer: (url, how) => (/^https:\/\/\w+\.\w/.test(url) ? { status: 200 } : network.probe(url, how)) });
        const bad = got.rows.filter((r) => r.text.includes('BAD_ADDRESS'));
        assert.deepEqual(bad.map((r) => [r.level, r.fix[0]]), [[level, `Check the address in ${name}: it starts with https://, http:// or file:///.`]], address);
        assert.ok(bad[0].text.startsWith(`Unreachable: ${address} (directly) – `), bad[0].text);
        assert.doesNotMatch(JSON.stringify(got.sent), /https?:\/+fastapi/);
        assert.ok(!got.sent.some((u) => /simple/.test(u) && !u.startsWith('https://good.example/simple/') && u !== address), JSON.stringify(got.sent));
        assert.equal(got.rows.filter((r) => r.level === 'OK').length, got.rows.length - 1);
      }
    }
  } finally { [http.get, https.get, http.request, https.request] = real; }
  assert.equal(sent, 0);
});

test('адрес реестра npm и прокси без узла: запроса к узлу, которого в настройке нет, не бывает', async () => {
  const real = [http.get, https.get, http.request, https.request];
  const sent = [];
  const catcher = (o) => { sent.push(o.host); throw new Error('запрос'); };
  [http.get, https.get, http.request, https.request] = [catcher, catcher, catcher, catcher];
  try {
    for (const address of ['https:///registry', 'https:/registry']) {
      const npm = (await rowsOf(PLAN.uv, {}, { npmEnv: { npm_config_registry: address }, answer: (url, how) => (/^https:\/\/\w+\.\w/.test(url) ? { status: 200 } : network.probe(url, how)) })).rows[0];
      assert.deepEqual([npm.level, npm.fix[0]], ['WARN', 'Check the registry address in the npm settings: it starts with https:// or http://.'], address);
      assert.ok(npm.text.startsWith(`Unreachable: ${address} (directly) – `), npm.text);
    }
    for (const proxy of ['http:///px.example:3128', 'http:/px.example:3128', 'https:////px.example']) {
      const row = (await rowsOf(PLAN.uv, { HTTPS_PROXY: proxy }, { answer: (url, how) => (how.proxy ? network.probe(url, how) : { status: 200 }) })).of('pypi.org/simple')[0];
      assert.deepEqual([row.level, row.fix[0]], ['FAIL', 'Check the proxy address: it is written as http://host:port.'], proxy);
      assert.match(row.text, /BAD_PROXY/);
    }
    for (const [url, host] of [['https://a.example/x', 'a.example'], ['HTTP://a.example/x', 'a.example'], ['https://[::1]:5/x', '::1'], [' https://a.example/x', 'a.example']]) {
      await assert.rejects(network.probe(url, { timeoutMs: 1 }), /запрос/);
      assert.equal(sent.pop(), host);
    }
  } finally { [http.get, https.get, http.request, https.request] = real; }
  assert.deepEqual(sent, []);
});

// запись в настройке; к какому узлу идёт запрос, если это адрес индекса или реестра; то же, если это прокси. NONE – адрес
// не распознан, запроса нет; SOCKS – распознан, но не проверяется; '-' – столбец не проверяется
const [NONE, SOCKS] = [null, 'socks'];
const RECORDS = [
  ['http:', NONE, NONE], ['https:', NONE, NONE], ['HTTP:', NONE, NONE], ['http:/x.example', NONE, NONE], ['https:/x.example', NONE, NONE],
  ['https:///x.example', NONE, NONE], ['https:////x.example', NONE, NONE], ['http:x.example', NONE, NONE],
  ['http:\\\\x.example:3128', NONE, NONE], ['http:\\x.example', NONE, NONE], ['https://\\x.example', NONE, NONE], ['https://x.example\\simple', NONE, NONE],
  [':8080', NONE, NONE], ['http://:8080', NONE, NONE], ['x.example:', NONE, NONE], ['http://x.example:', NONE, NONE],
  ['x.example:0', NONE, NONE], ['http://x.example:0', NONE, NONE], ['x.example:99999', NONE, NONE], ['http://x.example:65536', NONE, NONE], ['x.example:port', NONE, NONE],
  ['//x.example', NONE, NONE], ['user@', NONE, NONE], ['http://user@', NONE, NONE], ['http://bob:pw@', NONE, NONE], ['http://bob:pw@:3128', NONE, NONE],
  ['bob:pw@x.example:3128', NONE, NONE], ['http://bob:p/w@x.example:3128', NONE, NONE], ['http://bob:12/w@x.example:3128', '-', NONE],
  ['ftp://x.example', NONE, NONE], ['x example', NONE, NONE], ['http://x example', NONE, NONE], ['http://?x.example', NONE, NONE], ['http://#x.example', NONE, NONE],
  ['.x.example', NONE, NONE], ['http://.x.example', NONE, NONE], ['http://x..example', NONE, NONE], ['http://%78.example', NONE, NONE],
  // из этих записей URL сделал бы другой адрес: 0.0.12.56, 8.0.0.1, 10.0.0.1
  ['3128', NONE, NONE], ['http://3128', NONE, NONE], ['http://010.0.0.1', NONE, NONE], ['http://10.1', NONE, NONE], ['http://256.1.1.1', NONE, NONE], ['0x7f.0.0.1', NONE, NONE],
  ['::1', NONE, NONE], ['http://::1', NONE, NONE], ['http://[::1', NONE, NONE], ['http://[]', NONE, NONE], ['http://[::1]x', NONE, NONE], ['http://[1.2.3.4]:80', NONE, NONE],
  ['socks5:///p.example', NONE, NONE], ['socks5:p.example', NONE, NONE], ['socks9://p.example', NONE, NONE],
  ['http://x.example', 'x.example:80', 'x.example:80'], ['https://x.example', 'x.example:443', 'x.example:443'], ['HTTPS://X.Example/', 'x.example:443', 'x.example:443'],
  [' http://x.example:3128 ', 'x.example:3128', 'x.example:3128'], ['http://x.example:1', 'x.example:1', 'x.example:1'], ['http://x.example:65535', 'x.example:65535', 'x.example:65535'],
  ['http://192.0.2.1:3128', '192.0.2.1:3128', '192.0.2.1:3128'], ['http://[2001:db8::1]:3128', '2001:db8::1:3128', '2001:db8::1:3128'], ['https://[::1]', '::1:443', '::1:443'],
  ['http://bob:p%40w@x.example:3128', 'x.example:3128', 'x.example:3128'], ['http://bob:p@w@x.example:3128', 'x.example:3128', 'x.example:3128'], ['http://bob@x.example', 'x.example:80', 'x.example:80'],
  ['http://хост.example', 'xn--n1agdj.example:80', 'xn--n1agdj.example:80'], ['http://x.example:3128/a@b/c d', 'x.example:3128', NONE], ['http://x.example?a=1', 'x.example:80', NONE],
  ['x.example', NONE, 'x.example:80'], ['x.example:3128', NONE, 'x.example:3128'], ['proxy', NONE, 'proxy:80'], ['localhost:3128', NONE, 'localhost:3128'],
  ['my-px_1.x.example.:3128', NONE, 'my-px_1.x.example.:3128'], ['192.0.2.1:3128', NONE, '192.0.2.1:3128'], ['[2001:db8::1]:3128', NONE, '2001:db8::1:3128'],
  ['socks5://p.example:1080', NONE, SOCKS], ['socks5h://bob:pw@p.example', NONE, SOCKS],
];

test('запись адреса: запрос идёт только к узлу из неё, нераспознанная – ни одного запроса, соседние адреса проверяются', async () => {
  const real = [http.get, https.get, http.request, https.request];
  let sent = new Set();
  const stub = (o) => {
    sent.add(`${o.host}:${o.port}`);
    const req = Object.assign(new EventEmitter(), { destroy() {}, end() {} });
    setImmediate(() => req.emit('error', Object.assign(new Error('нет сети'), { code: 'STUB' })));
    return req;
  };
  const npmrc = path.join(homedir, 'npmrc-records');
  const file = (line) => { fs.writeFileSync(npmrc, `${line}\n`); return { npmEnv: { npm_config_userconfig: npmrc } }; };
  const [REGISTRY, PYTHON, APP] = [['registry.npmjs.org:443'], ['astral.sh:443', 'github.com:443'], ['codeload.github.com:443', 'api.deepseek.com:443']];
  const PYPI = ['pypi.org:443', 'files.pythonhosted.org:443'];
  // настройка: столбец таблицы, как задать, узлы соседних адресов, сколько строк зависит от этой настройки
  const settings = [
    [1, (text) => ({ env: { UV_INDEX_URL: text } }), [...REGISTRY, ...PYTHON, ...APP], 1, /^Check the address in UV_INDEX_URL: /],
    [1, (text) => ({ npmEnv: { npm_config_registry: text } }), [...PYTHON, ...PYPI, ...APP], 1, /^Check the registry address in the npm settings: /],
    [1, (text) => file(`registry=${text}`), [...PYTHON, ...PYPI, ...APP], 1, /^Check the registry address in the npm settings: /],
    [2, (text) => ({ env: { HTTPS_PROXY: text } }), [...REGISTRY, ...APP], 4, /^Check the proxy address: /],
    [2, (text) => ({ npmEnv: { npm_config_https_proxy: text } }), [...PYTHON, ...PYPI, ...APP], 1, /^Check the proxy address: /],
    [2, (text) => file(`https-proxy = ${text}`), [...PYTHON, ...PYPI, ...APP], 1, /^Check the proxy address: /],
  ];
  let checked = 0;
  [http.get, https.get, http.request, https.request] = [stub, stub, stub, stub];
  try {
    for (const record of RECORDS) {
      for (const [column, set, others, count, fix] of settings) {
        const expected = record[column];
        if (expected === '-') continue;
        sent = new Set();
        const { env = {}, npmEnv = {} } = set(record[0]);
        const { rows } = await rowsOf(PLAN.uv, env, { npmEnv, answer: network.probe });
        const name = `${JSON.stringify(record[0])}: ${set}`;
        assert.deepEqual([...sent].sort(), [...others, ...(expected && expected !== SOCKS ? [expected] : [])].sort(), name);
        const odd = rows.filter((r) => /BAD_ADDRESS|BAD_PROXY|PROXY_KIND/.test(r.text));
        assert.equal(odd.length, expected && expected !== SOCKS ? 0 : count, name);
        for (const r of odd) assert.match(r.fix[0], expected === SOCKS ? /does not support this kind of proxy/ : fix, name);
        assert.doesNotMatch(JSON.stringify(rows), /bob|pw|p%40w|p\/w/, name);
        checked += 1;
      }
    }
  } finally { [http.get, https.get, http.request, https.request] = real; }
  assert.equal(checked, RECORDS.length * 6 - 3);
  for (const text of ['', '   ', '\t']) {
    for (const kind of ['site', 'index', 'proxy']) assert.equal(network.address(text, kind), null, JSON.stringify([text, kind]));
  }
});

test('пустая настройка прокси – её нет, действует следующая', () => {
  const at = (env) => envProxy('https://a.test/', env);
  assert.equal(at({ HTTPS_PROXY: '  ' }), '');
  assert.equal(at({ HTTPS_PROXY: '  ', ALL_PROXY: 'http://all.test:1' }), 'http://all.test:1');
});

test('индекс в корне диска (file:///) – папка, а не нераспознанный адрес', async () => {
  const { rows, sent } = await rowsOf(PLAN.uv, { UV_INDEX_URL: 'file:///' });
  const [index] = rows.filter((r) => r.text.includes('the Python package index'));
  assert.match(index.text, /\(a folder on this computer\)/);
  assert.doesNotMatch(index.text, /BAD_ADDRESS/);
  assert.equal(sent.length, 5, 'в сеть – остальные адреса, без индекса');
});

test('индекс file: – только с «//», иначе адрес не распознан и папка не угадывается', async () => {
  for (const address of ['file:simple', 'file:/opt/simple', 'file:']) {
    const [bad] = (await rowsOf(PLAN.uv, { UV_INDEX_URL: address }, { answer: (url, how) => (/^https:/.test(url) ? { status: 200 } : network.probe(url, how)) })).of(address);
    assert.match(bad.text, /^Unreachable: file:\S* \(directly\) – .*BAD_ADDRESS/);
    assert.deepEqual(bad.fix, ['Check the address in UV_INDEX_URL: it starts with https://, http:// or file:///.']);
  }
});

test('неверный адрес прокси назван адресом прокси, без имени и пароля', async () => {
  const got = await rowsOf(PLAN.uv, { HTTPS_PROXY: 'http://bob:pw@px.example:port' }, { answer: async (url, how) => (how.proxy ? network.probe(url, how) : { status: 200 }) });
  const row = got.of('pypi.org/simple')[0];
  assert.equal(row.level, 'FAIL');
  assert.match(row.text, /via proxy px\.example:port\).*BAD_PROXY/);
  assert.deepEqual(row.fix, ['Check the proxy address: it is written as http://host:port.']);
  assert.doesNotMatch(JSON.stringify(got.rows), /bob|pw@/);
});

test('сбой одного запроса не обрывает остальные', async () => {
  const got = await rowsOf(PLAN.uv, {}, { answer: async (url) => { if (/pypi/.test(url)) throw Object.assign(new Error('boom'), { code: 'EX' }); return { status: 200 }; } });
  assert.match(got.of('pypi.org/simple')[0].text, /EX: boom/);
  assert.equal(got.of('pypi.org/simple')[0].level, 'FAIL');
  assert.equal(got.rows.filter((r) => r.level === 'OK').length, 6);
});

test('индекс в папке (file:) – без запроса в сеть: папка пакета есть – OK, нет – FAIL или WARN', async () => {
  const dir = tmp('lt-net-wheels-');
  const url = pathToFileURL(path.join(dir, 'simple')).href;
  const env = { PIP_INDEX_URL: url, ALL_PROXY: 'http://px.example:1' };
  const absent = await rowsOf(PLAN.pip, env);
  assert.deepEqual(absent.sent.filter((u) => /^file:/.test(u)), []);
  assert.equal(absent.of('file:')[0].level, 'FAIL');
  assert.ok(absent.of('file:')[0].text.includes('(a folder on this computer)'));
  assert.ok(absent.of('file:')[0].text.includes(` ENOENT: ${path.join(dir, 'simple', 'fastapi')}`), absent.of('file:')[0].text);
  const odd = (await rowsOf(PLAN.pip, { PIP_INDEX_URL: 'file:///a%2Fb/simple' })).of('file:')[0]; // путь из такого адреса не получить
  assert.match(odd.text, /ERR_INVALID_FILE_URL_PATH: \S.*\.$/);
  assert.deepEqual(absent.of('file:')[0].fix, ['Check the address in PIP_INDEX_URL: it starts with https://, http:// or file:///.']);
  assert.equal((await rowsOf(PLAN.ready, env)).of('file:')[0].level, 'WARN');
  fs.mkdirSync(path.join(dir, 'simple'));
  fs.writeFileSync(path.join(dir, 'simple', 'fastapi'), 'x');
  assert.match((await rowsOf(PLAN.pip, env)).of('file:')[0].text, /ENOTDIR/);
  fs.rmSync(path.join(dir, 'simple', 'fastapi'));
  fs.mkdirSync(path.join(dir, 'simple', 'fastapi'));
  const found = (await rowsOf(PLAN.pip, env)).of('file:');
  assert.deepEqual([found.length, found[0].level], [1, 'OK']);
  assert.match(found[0].text, /^Reachable: file:\/\/.*\/simple\/fastapi \(a folder on this computer\)/);
});

test('запрос file: и по другой схеме в сеть не уходит', async () => {
  const real = [http.get, https.get];
  let sent = 0;
  http.get = https.get = () => { sent += 1; throw new Error('запрос'); };
  try {
    for (const url of ['file:///opt/wheels/simple/fastapi/', 'ftp://a.example/', 'a.example:80/x']) {
      assert.equal((await network.probe(url)).code, 'BAD_ADDRESS', url);
      assert.equal((await network.probe(url, { proxy: 'http://127.0.0.1:1' })).code, 'BAD_ADDRESS', url);
    }
  } finally { [http.get, https.get] = real; }
  assert.equal(sent, 0);
});

test('папка Python от uv не прочитана – нужен ли GitHub, не установлено', async () => {
  const plan = { ...PLAN.uv, unseen: 'folder /u cannot be read (EACCES)' };
  const got = (await check(plan, { down: 'all' }))[ALL[2]];
  assert.equal(got.level, 'WARN');
  assert.deepEqual(got.fix, ['Whether this address is needed is not known: folder /u cannot be read (EACCES).']);
  assert.match((await check({ ...plan, ready: true }, { down: 'all' }))[ALL[2]].fix[0], /already installed/);
});

// ---------------------------------------------------------------- сам запрос – на серверах 127.0.0.1

// всё открытое закрывается и после упавшего теста: иначе процесс с тестами не завершится
const opened = [];
const closing = (server) => { opened.push(server); return () => { server.closeAllConnections(); server.close(); }; };
test.after(() => { for (const item of opened) { if (item.destroy) item.destroy(); else { item.closeAllConnections(); item.close(); } } });

async function serve(handler, onConnect, host = '127.0.0.1') {
  const server = http.createServer(handler);
  if (onConnect) server.on('connect', onConnect);
  await new Promise((resolve, reject) => { server.on('error', reject); server.listen(0, host, resolve); });
  return { url: (auth = '') => `http://${auth}${host.includes(':') ? `[${host}]` : host}:${server.address().port}`, close: closing(server) };
}

// Адрес, NO_PROXY и путь, которым к нему идут uv, pip и npm: D – напрямую, P – через прокси, H – через прокси, хотя по смыслу записи
// адрес исключён (запрос не отправляется). Ожидания – из запуска uv 0.11.19, pip 24.0 и npm 12.2.3 с прокси, который
// записывает запросы, по каждой строке. N – запись с портом подходит по узлу: путь не известен, запроса нет ни у кого.
// причина: требование изменилось – правила программ для записей с портом приложение больше не воспроизводит
const [A, SIX, FOUR] = ['http://a.example.com:81/', 'http://[::1]:8080/simple', 'http://127.0.0.1:8080/simple'];
const EXCLUDED = [
  [A, '', 'P', 'P', 'P'], [A, 'example.com', 'D', 'D', 'D'], [A, '.example.com', 'D', 'D', 'D'], [A, '*.example.com', 'H', 'H', 'H'], [A, 'a.example.com', 'D', 'D', 'D'],
  [A, 'ample.com', 'P', 'D', 'P'], [A, 'EXAMPLE.com', 'D', 'D', 'H'], [A, 'a.example.com:81', 'N', 'N', 'N'], [A, 'a.example.com:82', 'N', 'N', 'N'], [A, 'example.com:81', 'N', 'N', 'N'],
  [A, 'ample.com:81', 'P', 'N', 'P'], [A, '*:81', 'N', 'N', 'N'], [A, ':81', 'N', 'N', 'N'], [A, '81', 'N', 'N', 'N'], [A, '*.example.com:81', 'N', 'N', 'N'], [A, 'other.com:81', 'P', 'P', 'P'],
  [A, 'x.test,a.example.com:9', 'N', 'N', 'N'], [A, 'a.example.com:81,example.com', 'D', 'D', 'D'], [A, 'a.example.com:81 x.test', 'N', 'N', 'N'],
  [A, '*', 'D', 'D', 'H'], [A, 'x.test,*', 'D', 'H', 'H'], [A, 'x.test example.com', 'H', 'H', 'H'], [A, ' x.test , example.com ', 'D', 'D', 'D'], [A, 'a.example.com.', 'H', 'H', 'D'],
  [A, 'http://a.example.com', 'H', 'H', 'H'], [A, 'x.test,,', 'P', 'P', 'P'], [A, 'com', 'D', 'D', 'D'], [A, 'b.a.example.com', 'P', 'P', 'P'], [A, 'b.a.example.com:81', 'P', 'P', 'P'],
  ['http://A.Example.com:81/', 'example.com', 'D', 'D', 'D'], ['http://a.example.com.:81/', 'example.com', 'H', 'H', 'H'],
  ['http://notexample.com:81/', 'example.com', 'P', 'D', 'P'], ['http://notexample.com:81/', '.example.com', 'P', 'P', 'P'],
  ['https://a.example.com/', 'a.example.com:443', 'N', 'N', 'N'], ['https://a.example.com:443/', 'a.example.com:443', 'N', 'N', 'N'], ['http://a.example.com/', 'a.example.com:80', 'N', 'N', 'N'], ['https://a.example.com/', 'a.example.com:80', 'N', 'N', 'N'],
  ['https://a.example.com/', 'example.com', 'D', 'D', 'D'], ['http://хост.example/', 'хост.example', 'H', 'H', 'H'],
  [SIX, '', 'P', 'P', 'P'], [SIX, '::1', 'D', 'D', 'H'], [SIX, '[::1]', 'H', 'H', 'D'], [SIX, '[::1]:8080', 'N', 'N', 'N'], [SIX, '[::1]:9', 'N', 'N', 'N'], [SIX, '::1:8080', 'N', 'N', 'N'],
  [SIX, '::/64', 'D', 'H', 'H'], [SIX, '0:0:0:0:0:0:0:1', 'D', 'H', 'H'], [SIX, '[0:0:0:0:0:0:0:1]', 'H', 'H', 'H'], [SIX, '::2', 'P', 'P', 'P'], [SIX, '*', 'H', 'D', 'H'],
  [SIX, '::1/128', 'D', 'H', 'H'], [SIX, '::1/129', 'P', 'P', 'P'], [SIX, 'fe80::1%eth0', 'P', 'P', 'P'], ['http://[fe80::1]/', 'fe80::1%eth0', 'P', 'P', 'P'], [SIX, '127.0.0.1', 'P', 'P', 'P'], ['http://[2001:DB8::1]/', '[2001:db8::1]:80', 'N', 'N', 'N'],
  [FOUR, '', 'P', 'P', 'P'], [FOUR, '127.0.0.1', 'D', 'D', 'D'], [FOUR, '127.0.0.1:8080', 'N', 'N', 'N'], [FOUR, '127.0.0.1:9', 'N', 'N', 'N'], [FOUR, '127.0.0.0/8', 'D', 'D', 'H'],
  [FOUR, '10.0.0.0/8', 'P', 'P', 'P'], [FOUR, '0.0.0.0/0', 'D', 'H', 'H'], [FOUR, '127.0.0.1/32', 'D', 'D', 'H'], [FOUR, '127.0.0.1/33', 'P', 'P', 'P'], [FOUR, '127.0.0.1/8/8', 'P', 'P', 'P'], [FOUR, '127.', 'P', 'P', 'P'],
  [FOUR, '0.0.1', 'P', 'D', 'D'], [FOUR, '27.0.0.1', 'P', 'P', 'P'], [FOUR, 'localhost', 'P', 'P', 'P'], [FOUR, '*', 'H', 'D', 'H'],
];

// то же для curl, которым uv ставит его установщик: запуск curl 8.23.0
const CURL = [['', 'P'], ['a.example.com', 'D'], ['example.com', 'D'], ['.example.com', 'D'], ['*.example.com', 'H'], ['*', 'D'], ['x.test,*', 'H'], ['x.test a.example.com', 'H'], [' x.test , a.example.com ', 'D'],
  ['A.EXAMPLE.COM', 'D'], ['a.example.com.', 'D'], ['ample.com', 'P'], ['http://a.example.com', 'H'], ['a.example.com:81', 'N'], ['..example.com', 'P']];

test('NO_PROXY: каким путём к адресу пойдёт uv, pip и npm – и исключённый по смыслу адрес не уходит через прокси', async () => {
  const PROXY = 'http://px.example:3128';
  const name = ({ proxy, held }) => (proxy === PROXY ? { '': 'P', record: 'H', port: 'N' }[held] : proxy === '' && held === '' ? 'D' : JSON.stringify([proxy, held]));
  for (const [url, list, uv, pip, npm] of EXCLUDED) {
    const env = { HTTP_PROXY: PROXY, HTTPS_PROXY: PROXY, NO_PROXY: list };
    const got = [network.envWay(url, env, 'uv'), network.envWay(url, env, 'pip'), network.npmWay(url, { proxy: '', noProxy: '' }, env), network.npmWay(url, { proxy: PROXY, noProxy: list }, {})].map(name);
    assert.deepEqual(got, [uv, pip, npm, npm], JSON.stringify([url, list]));
  }
  for (const [list, expected] of CURL) assert.equal(name(network.envWay(A, { HTTP_PROXY: PROXY, NO_PROXY: list }, 'curl')), expected, list);
  // «H» – ни одного запроса по этому адресу, а строка отчёта называет и запись, и что добавить
  for (const [text, plan, record] of [['[::1]', PLAN.uv, '::1'], ['*', PLAN.uv, '::1'], ['::/64', PLAN.pip, '::1']]) {
    const env = { HTTP_PROXY: PROXY, NO_PROXY: text, UV_INDEX_URL: plan === PLAN.uv ? SIX : UV, PIP_INDEX_URL: SIX };
    const got = await rowsOf(plan, env);
    assert.equal(got.sent.some((url) => url.includes('::1')), false, text);
    const [row] = got.of('::1');
    assert.equal(row.level, 'WARN');
    assert.equal(row.text, `Not checked: http://[::1]:8080/simple/fastapi (via proxy ${PROXY}) – the Python package index for ${plan.installer}. It is excluded in NO_PROXY, but ${plan.installer} does not recognise that record and will use the proxy.`);
    assert.deepEqual(row.fix, [`To make ${plan.installer} access it directly, add a separate record to NO_PROXY: ${record}`]);
  }
  const npmEnv = { npm_config_registry: 'http://[::1]:8080/', npm_config_proxy: 'http://bob:pw@px.example:3128' };
  for (const [extra, where] of [[{ NO_PROXY: '::1' }, 'NO_PROXY'], [{ npm_config_noproxy: '::1', NO_PROXY: '[::1]' }, 'noproxy (an npm setting)']]) {
    const got = await rowsOf(PLAN.uv, {}, { npmEnv: { ...npmEnv, ...extra } });
    const [row] = got.of('::1');
    assert.equal(got.sent.length, got.rows.length - 1);
    assert.match(row.text, /but npm does not recognise that record/);
    assert.deepEqual([row.level, row.fix[0], row.fix.length], ['WARN', `To make npm access it directly, add a separate record to ${where}: [::1]`, 2]);
    assert.doesNotMatch(JSON.stringify(row), /bob|pw@/);
  }
  lib('lang').setLang('ru');
  try {
    const [row] = (await rowsOf(PLAN.uv, { HTTP_PROXY: PROXY, NO_PROXY: '[::1]', UV_INDEX_URL: SIX })).of('::1');
    assert.equal(row.text, `Не проверялся: http://[::1]:8080/simple/fastapi (через прокси ${PROXY}) – индекс пакетов Python для uv. Он исключён в NO_PROXY, но uv эту запись не распознаёт и пойдёт через прокси.`);
    assert.deepEqual(row.fix, ['Чтобы uv обращался к нему напрямую, добавьте в NO_PROXY отдельную запись: ::1']);
  } finally { lib('lang').setLang('en'); }
});

test('запись NO_PROXY с портом: запроса нет, путь назван неизвестным, сказано, что сделать', async () => {
  const PROXY = 'http://px.example:3128';
  const env = { HTTPS_PROXY: PROXY, PIP_INDEX_URL: 'https://mirror.example:443/simple' };
  for (const [list, plan] of [['mirror.example:443', PLAN.pip], ['mirror.example:8443', PLAN.uv], ['x.test,*.example:443', PLAN.pip]]) {
    const got = await rowsOf(plan, { ...env, NO_PROXY: list });
    assert.equal(got.sent.some((url) => url.includes('mirror')), false, list);
    const [row, ...more] = got.of('mirror');
    assert.deepEqual([row.level, more.length], ['WARN', 0]);
    assert.equal(row.text, `Not checked: https://mirror.example/simple/fastapi – the Python package index for ${plan.installer}. It is excluded in NO_PROXY by a record with a port, and programs understand such records differently: by what route ${plan.installer} will go is not known.`);
    assert.deepEqual(row.fix, [`Remove the record with a port from NO_PROXY, and if ${plan.installer} must access it directly, add a record without a port: mirror.example`]);
  }
  const plain = await rowsOf(PLAN.pip, { ...env, NO_PROXY: 'mirror.example:443,mirror.example' });
  assert.deepEqual([plain.via['https://mirror.example/simple/fastapi/'], plain.of('mirror').map((r) => r.level)], ['', ['OK']], 'запись без порта путь определяет');
  assert.equal((await rowsOf(PLAN.pip, { PIP_INDEX_URL: env.PIP_INDEX_URL, NO_PROXY: 'mirror.example:443' })).of('mirror')[0].level, 'OK', 'прокси нет – и путь один');
});

test('один адрес, а пути у pip и uv разные – две строки; всё одинаково – одна', async () => {
  const url = 'https://notexample.com/simple/fastapi/';
  const PROXY = 'http://px.example:1';
  const at = async (NO_PROXY, extra = {}) => (await rowsOf(PLAN.pip, { PIP_INDEX_URL: 'https://notexample.com/simple', HTTPS_PROXY: PROXY, NO_PROXY, ...extra })).of('notexample.com');
  const sent = [];
  const rows = await network.check({ plan: PLAN.pip, env: { PIP_INDEX_URL: 'https://notexample.com/simple', HTTPS_PROXY: PROXY, NO_PROXY: 'example.com' }, npmEnv: {}, homedir, platform: 'linux', local: false },
    async (to, how) => { if (to === url) sent.push(how.proxy); return how.proxy ? { code: 'PROXY_REFUSED', message: 'HTTP 403' } : { status: 200 }; });
  assert.deepEqual(sent, ['', PROXY]);
  const [pip, uv, ...more] = rows.filter((r) => r.id.includes('notexample.com'));
  assert.deepEqual([pip.level, uv.level, more.length, pip.id === uv.id], ['OK', 'WARN', 0, false]);
  assert.match(pip.text, /\(directly\) – the Python package index for pip/);
  assert.match(uv.text, /\(via proxy http:\/\/px\.example:1\) – the fallback package index, for uv\. PROXY_REFUSED/);
  assert.equal((await at('')).length, 1);
  assert.equal((await at('notexample.com')).length, 1);
  assert.equal((await at('notexample.com:443')).length, 1, 'обоим путь не известен');
  assert.equal((await at('ample.com:443')).length, 2, 'pip не известен, uv – через прокси');
  // pip по этой записи пакетов не поставит, а uv – поставит: одна строка скрыла бы запасной путь
  const tail = await at('', { PIP_INDEX_URL: 'https://notexample.com/simple?' });
  assert.deepEqual(tail.map((r) => [r.level, /^Not suitable/.test(r.text)]), [['FAIL', true], ['OK', false]]);
  // адрес файлов пакетов – по тому же правилу
  const files = (await rowsOf(PLAN.pip, { HTTPS_PROXY: PROXY, NO_PROXY: 'thonhosted.org' })).of('files.pythonhosted.org');
  assert.deepEqual(files.map((r) => /directly/.test(r.text)), [true, false]);
  assert.equal(new Set(rows.map((r) => r.id)).size, rows.length);
});

test('общий файл настроек pip: не прочитан или задаёт прокси – путь pip не известен, запроса нет; uv его не читает', async () => {
  const file = path.join(homedir, 'pip.conf');
  const env = { PIP_INDEX_URL: 'https://mirror.example/simple' };
  const at = (plan, files) => rowsOf(plan, env, { files });
  for (const [text, held] of [['[global]\nproxy = http://bob:pw@px.example:1\n', true], ['[install]\n  PROXY: px.example:1\n', true], ['[global]\n# proxy = x\ntimeout = 5\n', false], ['', false]]) {
    fs.writeFileSync(file, text);
    const got = await at(PLAN.pip, [path.join(homedir, 'none'), file]);
    const [pip] = got.of('mirror');
    assert.equal(pip.level, held ? 'WARN' : 'OK', text);
    if (!held) { assert.equal(got.of('mirror').length, 1); continue; }
    assert.equal(pip.text, `Not checked: https://mirror.example/simple/fastapi – the Python package index for pip. By what route pip will go is not known: its settings file ${file} sets its own proxy.`);
    assert.deepEqual(pip.fix, ['Check yourself that the address opens through the proxy from this file.']);
    assert.deepEqual(got.sent.filter((url) => url.includes('mirror')), ['https://mirror.example/simple/fastapi/'], 'спрошен только запасной путь uv');
    assert.doesNotMatch(JSON.stringify(got.rows), /bob|pw@/);
    assert.equal((await at(PLAN.uv, [file])).of('mirror')[0].level, 'OK');
  }
  const [shut] = (await at(PLAN.pip, [homedir])).of('mirror');
  assert.match(shut.text, /By what route pip will go is not known: its settings file .* could not be read \(EISDIR\)\.$/);
  assert.deepEqual(shut.fix, [FOLDER]);
  assert.match(network.installRoutes('pip', env, 'linux', network.pipSettings([homedir])).index, /^route not known: its settings file .*EISDIR/);
  assert.equal(network.installRoutes('uv', env, 'linux', network.pipSettings([homedir])).index, 'directly');
  const bad = (await rowsOf(PLAN.pip, { PIP_INDEX_URL: 'ftp://m.example' }, { files: [homedir], answer: (url, how) => (/^https:/.test(url) ? { status: 200 } : network.probe(url, how)) })).of('m.example')[0];
  assert.match(bad.text, /BAD_ADDRESS/, 'неверный адрес назван неверным');
  assert.deepEqual(network.pipFiles({}, 'linux'), ['/etc/xdg/pip/pip.conf', '/etc/pip.conf']);
  assert.deepEqual(network.pipFiles({ XDG_CONFIG_DIRS: '/a:/b' }, 'linux'), ['/a/pip/pip.conf', '/b/pip/pip.conf', '/etc/pip.conf']);
  assert.deepEqual(network.pipFiles({ ProgramData: 'D:\\PD' }, 'win32'), ['D:\\PD\\pip\\pip.ini']);
  assert.deepEqual(network.pipFiles({ PROGRAMDATA: 'D:\\PD' }, 'win32'), ['D:\\PD\\pip\\pip.ini']);
  assert.deepEqual(network.pipFiles({}, 'win32'), ['C:\\ProgramData\\pip\\pip.ini']);
  assert.deepEqual(network.pipFiles({}, 'darwin'), ['/Library/Application Support/pip/pip.conf']);
});

test('нечитаемые настройки: папка вместо файла – свой совет, сбой диска и отказ в доступе – прежние; на двух языках', async () => {
  const file = path.join(homedir, 'settings');
  fs.writeFileSync(file, '');
  const real = fs.readFileSync;
  const fixes = async (code) => {
    fs.readFileSync = (target, ...rest) => { if (target === file) throw Object.assign(new Error('x'), { code }); return real(target, ...rest); };
    try {
      const got = await rowsOf(PLAN.pip, { PIP_INDEX_URL: 'https://mirror.example/simple' }, { files: [file], npmEnv: { npm_config_userconfig: file } });
      return [got.of('mirror')[0].fix[0], got.rows.find((r) => r.id === 'net:npm').fix[0]];
    } finally { fs.readFileSync = real; }
  };
  assert.deepEqual(await fixes('EISDIR'), [FOLDER, FOLDER]);
  for (const text of await fixes('EIO')) assert.match(text, /^This is a disk read failure/);
  assert.deepEqual(await fixes('EACCES'), ['Check that you can read this file.', 'Check that you can read this file.']);
  lib('lang').setLang('ru');
  try {
    const own = 'Это папка, а не файл: укажите обычный файл настроек или уберите папку.';
    assert.deepEqual(await fixes('EISDIR'), [own, own]);
  } finally { lib('lang').setLang('en'); }
});

test('установщик uv на Windows – PowerShell, HTTPS_PROXY он не читает: запроса через этот прокси нет', async () => {
  const HTTPS_PROXY = 'http://bob:pw@px.example:1';
  const got = await rowsOf(PLAN.download, { HTTPS_PROXY }, { platform: 'win32' });
  assert.equal(got.sent.some((url) => url.includes('astral.sh')), false);
  const [setup] = got.of('astral.sh/uv');
  assert.equal(setup.level, 'WARN');
  assert.equal(setup.text, 'Not checked: https://astral.sh/uv/0.11.19/install.ps1 – the uv installer. Windows PowerShell downloads it and does not read HTTPS_PROXY: the proxy comes from the Windows settings.');
  assert.deepEqual(setup.fix, ['Set the same proxy in the Windows settings, or install uv yourself: HTTPS_PROXY is enough for it.']);
  assert.deepEqual(got.of('astral-sh/python-build').map((r) => [r.level, / – uv releases\./.test(r.text), / – Python 3\.12 builds\./.test(r.text)]), [['WARN', true, false], ['OK', false, true]]);
  assert.doesNotMatch(JSON.stringify(got.rows), /bob|pw@/);
  const ready = (await rowsOf(PLAN.uvManaged, { HTTPS_PROXY }, { platform: 'win32' })).of('astral-sh/python-build');
  assert.deepEqual(ready.map((r) => [r.level, / – uv releases and Python 3\.12 builds\./.test(r.text)]), [['OK', true]], 'uv уже есть – скачивает только он');
  // curl такую запись понимает, а uv нет: выпуск uv нужен установке, и недоступный – FAIL
  const linux = await rowsOf(PLAN.download, { HTTPS_PROXY, NO_PROXY: 'github.com.' }, { answer: async () => ({ code: 'ENOTFOUND', message: 'x' }) });
  assert.deepEqual(linux.of('astral-sh/python-build').map((r) => [r.level, / – uv releases\. ENOTFOUND/.test(r.text)]), [['FAIL', true], ['WARN', false]]);
  for (const env of [{}, { HTTPS_PROXY, NO_PROXY: 'astral.sh,github.com' }]) {
    const direct = await rowsOf(PLAN.download, env, { platform: 'win32' });
    assert.equal(direct.via['https://astral.sh/uv/0.11.19/install.ps1'], '');
    assert.deepEqual(direct.of('astral').map((r) => r.level), ['OK', 'OK']);
  }
});

test('реестр npm по http:// – npm берёт HTTPS_PROXY раньше HTTP_PROXY; по https:// – только HTTPS_PROXY', () => {
  const at = (url, env) => network.npmWay(url, { proxy: '', noProxy: '' }, env).proxy;
  const both = { HTTP_PROXY: 'http://plain.test:1', HTTPS_PROXY: 'http://secure.test:1' };
  assert.equal(at('http://npm.test/', both), 'http://secure.test:1');
  assert.equal(at('http://npm.test/', { HTTP_PROXY: both.HTTP_PROXY }), 'http://plain.test:1');
  assert.equal(at('https://npm.test/', both), 'http://secure.test:1');
  assert.equal(at('https://npm.test/', { HTTP_PROXY: both.HTTP_PROXY }), '');
});

// запись индекса после узла и путь, который запрашивает uv (сверено запуском uv 0.11.19)
const INDEX_PATHS = [
  ['', '/fastapi/'], ['/', '/fastapi/'], ['/simple', '/simple/fastapi/'], ['/simple/', '/simple/fastapi/'], ['/simple//', '/simple//fastapi/'],
  ['/simple/?channel=stable', '/simple/fastapi/?channel=stable'], ['/simple?channel=stable', '/simple/fastapi/?channel=stable'], ['?a=1', '/fastapi/?a=1'],
  ['/simple/#main', '/simple/fastapi/'], ['/simple#main', '/simple/fastapi/'], ['/simple/?a=1#f', '/simple/fastapi/?a=1'],
  ['/a b/simple', '/a%20b/simple/fastapi/'], ['/a%2Fb/simple', '/a%2Fb/simple/fastapi/'], ['/x/../simple', '/simple/fastapi/'],
];

test('индекс с параметрами, «#» и косой чертой: сервер и прокси получают путь пакета, а не корень индекса', async () => {
  const seen = [];
  const answer = (who) => (req, res) => { seen.push([who, req.url, req.headers.authorization]); res.writeHead(200); res.end(); };
  const [server, proxy] = [await serve(answer('server')), await serve(answer('proxy'))];
  const real = (url, how) => (url.startsWith('http://') ? network.probe(url, how) : { status: 200 });
  const login = `Basic ${Buffer.from('bob:pw').toString('base64')}`;
  try {
    for (const [tail, expected] of INDEX_PATHS) {
      seen.length = 0;
      const UV_INDEX_URL = `${server.url('bob:pw@')}${tail}`;
      const direct = await rowsOf(PLAN.uv, { UV_INDEX_URL }, { answer: real });
      const via = await rowsOf(PLAN.uv, { UV_INDEX_URL, HTTP_PROXY: proxy.url() }, { answer: real });
      assert.deepEqual(seen, [['server', expected, login], ['proxy', `${server.url()}${expected}`, login]], tail);
      for (const { rows } of [direct, via]) {
        assert.deepEqual(rows.map((r) => r.level), Array(rows.length).fill('OK'), tail);
        assert.doesNotMatch(JSON.stringify(rows), /bob|pw@/);
      }
    }
    seen.length = 0;
    await network.probe(`${server.url('bob:pw@')}/x?a=1#main`, { proxy: proxy.url() });
    assert.deepEqual(seen, [['proxy', `${server.url()}/x?a=1`, login]], 'в строке запроса нет ни «#…», ни имени с паролем');
  } finally { server.close(); proxy.close(); }
});

test('перенаправление – ответ сервера: по адресу из Location запрос не уходит', async () => {
  const seen = [];
  const other = await serve((req, res) => { seen.push(req.url); res.end(); });
  const first = await serve((req, res) => { res.writeHead(302, { Location: `${other.url()}/there` }); res.end(); });
  assert.deepEqual(await network.probe(`${first.url()}/simple/`), { status: 302 });
  first.close();
  other.close();
  assert.deepEqual(seen, []);
});

test('индекс, с которого pip пакетов не поставит: с «?», с «#», по http:// с другого компьютера – сказано, что сделать; uv он подходит', async () => {
  const TAIL = [/^Not suitable: .* pip adds the package name to the very end of the record, after "\?" and "#", and does not reach the package\.$/, 'Remove everything from "?" or "#" onwards from the address in PIP_INDEX_URL, or install uv: it accepts such an address.'];
  const PLAIN = [/^Not suitable: .* pip does not take packages from another computer over http:\/\/\.$/, 'Set an https:// address in PIP_INDEX_URL, or install uv: it accepts http:// too.'];
  for (const [url, [text, fix]] of [['https://m.example/simple/?channel=stable', TAIL], ['https://m.example/simple?', TAIL], ['https://m.example/simple/#main', TAIL], ['http://m.example/simple', PLAIN], ['http://10.1.2.3:81/simple', PLAIN],
    ['http://[2001:db8::1]/simple', PLAIN], ['http://localhost.example/simple', PLAIN]]) {
    for (const [plan, level, fixes] of [[PLAN.pip, 'FAIL', 1], [{ ...PLAN.pip, ready: true }, 'WARN', 2]]) {
      const got = await rowsOf(plan, { PIP_INDEX_URL: url, UV_INDEX_URL: 'https://uv.example/simple' });
      const [row] = got.rows.filter((r) => r.text.includes('the Python package index for pip'));
      assert.deepEqual([row.level, row.fix[0], row.fix.length], [level, fix, fixes], url);
      assert.match(row.text, text);
      assert.equal(got.sent.length, got.rows.length - 1, 'запроса по этому адресу нет');
    }
    const uv = await rowsOf(PLAN.uv, { PIP_INDEX_URL: url });
    assert.deepEqual(uv.rows.map((r) => r.level), Array(uv.rows.length).fill('OK'), url);
  }
  for (const url of ['http://localhost:81/simple', 'http://127.9.9.9/simple', 'http://[::1]/simple', 'https://m.example/simple']) {
    const got = await rowsOf(PLAN.pip, { PIP_INDEX_URL: url, UV_INDEX_URL: 'https://uv.example/simple' });
    assert.deepEqual(got.rows.map((r) => r.level), Array(got.rows.length).fill('OK'), url);
  }
});

const IPV6 = Object.values(os.networkInterfaces()).flat().some((a) => a.address === '::1');

test('адрес IPv6: запрос напрямую и через прокси доходит, скобки – только в записи', { skip: !IPV6 && 'на компьютере нет адреса ::1' }, async () => {
  const seen = [];
  const s = await serve((req, res) => { seen.push([req.url, req.headers.host]); res.writeHead(204); res.end(); },
    (req, socket) => { seen.push([req.url, req.headers.host]); socket.end('HTTP/1.1 403 Forbidden\r\n\r\n'); }, '::1');
  const { host } = new URL(s.url());
  assert.deepEqual(await network.probe(`${s.url()}/simple/`), { status: 204 });
  assert.deepEqual(await network.probe('https://[2001:db8::1]/', { proxy: s.url() }), { code: 'PROXY_REFUSED', message: 'HTTP 403' });
  s.close();
  assert.deepEqual(seen, [['/simple/', host], ['[2001:db8::1]:443', '[2001:db8::1]:443']]);
});

test('запрос напрямую: свой путь, имя и пароль из адреса, ключей нет, тело не отправляется', async () => {
  let seen;
  const s = await serve((req, res) => { seen = req; res.writeHead(204); res.end(); });
  assert.deepEqual(await network.probe(`${s.url('me:p%40ss@')}/simple/fastapi/`), { status: 204 });
  s.close();
  assert.deepEqual([seen.method, seen.url, seen.headers.authorization], ['GET', '/simple/fastapi/', `Basic ${Buffer.from('me:p@ss').toString('base64')}`]);
  assert.equal(seen.headers['content-length'], undefined);
});

test('адрес http через прокси – полный адрес в строке запроса и вход на прокси', async () => {
  let seen;
  const s = await serve((req, res) => { seen = req; res.writeHead(200); res.end(); });
  assert.deepEqual(await network.probe('http://index.test/simple/', { proxy: s.url('u:p@') }), { status: 200 });
  s.close();
  assert.deepEqual([seen.url, seen.headers.host, seen.headers['proxy-authorization']], ['http://index.test/simple/', 'index.test', `Basic ${Buffer.from('u:p').toString('base64')}`]);
});

test('адрес https через прокси – CONNECT; отказ прокси – не «доступен»', async () => {
  const asked = [];
  const refuse = await serve(() => {}, (req, socket) => { asked.push(req.url); socket.end('HTTP/1.1 403 Forbidden\r\n\r\n'); });
  assert.deepEqual(await network.probe('https://pypi.test/simple/', { proxy: refuse.url() }), { code: 'PROXY_REFUSED', message: 'HTTP 403' });
  refuse.close();
  const junk = await serve(() => {}, (req, socket) => { asked.push(req.url); socket.write('HTTP/1.1 200 OK\r\n\r\n'); socket.once('data', () => socket.end('not tls')); });
  const got = await network.probe('https://pypi.test:8443/simple/', { proxy: junk.url() });
  junk.close();
  assert.equal(got.status, undefined, 'без TLS с самим сервером ответа нет');
  assert.deepEqual(asked, ['pypi.test:443', 'pypi.test:8443']);
});

/** Сервер HTTPS с учебным сертификатом external-test.example (tests/certs, ключ – без заголовков PEM). */
async function secure(handler) {
  const certs = path.join(__dirname, '..', 'certs');
  const read = (name) => fs.readFileSync(path.join(certs, name), 'utf8');
  const label = (what) => `-----${what} ${['PRIVATE', 'KEY'].join(' ')}-----\n`;
  const server = https.createServer({ cert: read('server-cert.pem'), key: `${label('BEGIN')}${read('server-key.b64').trim()}\n${label('END')}` }, handler);
  server.on('tlsClientError', () => {});
  await new Promise((r) => server.listen(0, '127.0.0.1', r));
  return { server, ca: [read('ca.pem')], port: server.address().port, close: closing(server) };
}

/** CONNECT: соединить с портом port, какой бы адрес ни попросили; asked – что просили. */
const tunnel = (port, asked) => (req, socket, head) => {
  asked.push(req.url);
  const up = net.connect(port, '127.0.0.1', () => { socket.write('HTTP/1.1 200 OK\r\n\r\n'); up.write(head); up.pipe(socket); socket.pipe(up); });
  opened.push(up, socket);
  for (const s of [up, socket]) s.on('error', () => { up.destroy(); socket.destroy(); });
};

test('адрес https через прокси: запрос приходит внутри туннеля, напрямую соединений нет', async () => {
  const seen = [];
  const target = await secure((req, res) => { seen.push([req.method, req.url, req.headers.host, req.headers['proxy-authorization']]); res.writeHead(204); res.end(); });
  const asked = [];
  const proxy = await serve(() => {}, tunnel(target.port, asked));
  const url = 'https://external-test.example/simple/fastapi/'; // такого узла нет: напрямую до него не дойти
  const lookup = dns.lookup;
  const names = [];
  dns.lookup = (name, ...rest) => { names.push(name); return lookup(name, ...rest); };
  try {
    assert.deepEqual(await network.probe(url, { proxy: proxy.url('u:p@'), ca: target.ca }), { status: 204 });
    assert.deepEqual([seen, asked], [[['GET', '/simple/fastapi/', 'external-test.example', undefined]], ['external-test.example:443']]);
    assert.equal(names.includes('external-test.example'), false);
    assert.match((await network.probe(url, { proxy: proxy.url() })).code, /CERT|SIGNATURE|ISSUER/, 'без сертификата центра – отказ');
    assert.equal((await network.probe('https://other.example/', { proxy: proxy.url(), ca: target.ca })).code, 'ERR_TLS_CERT_ALTNAME_INVALID');
    assert.equal((await network.probe('https://192.0.2.1/', { proxy: proxy.url(), ca: target.ca })).code, 'ERR_TLS_CERT_ALTNAME_INVALID', 'адрес из цифр сверяется тоже');
    assert.equal(seen.length, 1);
  } finally {
    dns.lookup = lookup;
    proxy.close();
    target.close();
  }
});

test('прокси по https: его сертификат сверяется с именем прокси, а не нужного адреса', async () => {
  const target = await secure((req, res) => { res.writeHead(200); res.end(); });
  const proxy = await secure((req, res) => { res.writeHead(202); res.end(); });
  proxy.server.on('connect', tunnel(target.port, []));
  const lookup = dns.lookup;
  dns.lookup = (name, options, done) => lookup(name === 'external-test.example' ? '127.0.0.1' : name, options, done);
  try {
    const at = { proxy: `https://external-test.example:${proxy.port}`, ca: proxy.ca };
    assert.deepEqual(await network.probe('http://index.test/', at), { status: 202 });
    assert.deepEqual(await network.probe('https://external-test.example/', at), { status: 200 });
    // сам прокси принят, отказ – от сервера за ним
    assert.equal((await network.probe('https://index.test/', at)).code, 'ERR_TLS_CERT_ALTNAME_INVALID');
    assert.equal((await network.probe('https://external-test.example/', { ...at, proxy: `https://127.0.0.1:${proxy.port}` })).code, 'ERR_TLS_CERT_ALTNAME_INVALID');
    assert.deepEqual(await network.probe(`https://external-test.example:${target.port}/`, { ca: target.ca }), { status: 200 });
  } finally {
    dns.lookup = lookup;
    proxy.close();
    target.close();
  }
});

test('знак «%» в пароле адреса – не сбой проверки', async () => {
  let seen;
  const s = await serve((req, res) => { seen = req; res.writeHead(200); res.end(); });
  assert.deepEqual(await network.probe(`${s.url('me:50%@')}/`), { status: 200 });
  s.close();
  assert.equal(seen.headers.authorization, `Basic ${Buffer.from('me:50%').toString('base64')}`);
});

test('молчащий сервер – отказ по сроку, закрытый порт – отказ, неразобранный адрес – отказ', async () => {
  const silent = net.createServer(() => {});
  opened.push({ destroy: () => silent.close() });
  await new Promise((r) => silent.listen(0, '127.0.0.1', r));
  const { port } = silent.address();
  assert.equal((await network.probe(`http://127.0.0.1:${port}/`, { timeoutMs: 200 })).code, 'ETIMEDOUT');
  silent.close();
  assert.equal((await network.probe(`http://127.0.0.1:${port}/`)).code, 'ECONNREFUSED');
  assert.equal((await network.probe('не адрес')).code, 'BAD_ADDRESS');
});

test('--doctor: путь установки Python задаёт нужность адресов, без ключа --network их нет', async () => {
  const root = tmp('lt-net-doctor-');
  fs.mkdirSync(path.join(root, 'npm'));
  fs.writeFileSync(path.join(root, 'npm', 'requirements.txt'), 'x');
  const go = async ({ uv = false, missing = null, on = true }) => {
    const asked = [];
    const rows = await doctor.diagnose({ packageDir: root, pkgVersion: '0.10.0-dev.42', opts: { home: path.join(root, 'home'), port: 0, network: on },
      deps: { env: { ...BOTH, APPDATA: root, XDG_DATA_HOME: root }, homedir: root, pipFiles: [], status: async () => ({ state: 'free' }), portAnswers: async () => false, takeError: async () => '', ollama: async () => ({}),
        which: (name) => (name === 'uv' && !uv ? '' : `/x/${name}`), probe: async (url) => { asked.push(url); return { code: 'ENOTFOUND', message: 'x' }; },
        run: async (file, args) => {
          if (file === '/x/uv') return { code: 0, stdout: 'uv 0.11.19' };
          if (missing && args.includes('-c')) return { code: 0, stdout: JSON.stringify({ version: '3.12', executable: '/p', base: '/p', missing }) };
          return { code: -1, stdout: '', stderr: '' };
        } } });
    return { asked, fails: rows.filter((r) => r.id.startsWith('net:') && r.level === 'FAIL').map((r) => r.id.slice(4)) };
  };
  const [astral, github] = [new RegExp('astral\\.sh/uv/'), /github\.com\/astral-sh/];
  const uv = await go({ uv: true });
  assert.ok(uv.fails.includes('https://uv.example/simple/fastapi') && uv.fails.some((u) => github.test(u)) && !uv.fails.some((u) => astral.test(u)));
  assert.ok(!uv.asked.includes(PIP));
  // uv окружению на системном Python не нужны ни venv, ни ensurepip: своего Python он не скачает
  for (const name of ['venv', 'ensurepip']) {
    const enough = await go({ uv: true, missing: [name] });
    assert.deepEqual(enough.fails, ['https://uv.example/simple/fastapi'], name);
    assert.ok(enough.asked.some((u) => github.test(u)));
  }
  for (const name of ['ssl', 'sqlite3', 'zlib']) assert.ok((await go({ uv: true, missing: [name, 'ensurepip'] })).fails.some((u) => github.test(u)), name);
  const partial = await go({ missing: ['ssl'] });
  assert.ok(partial.fails.includes('https://uv.example/simple/fastapi') && partial.fails.some((u) => astral.test(u)));
  assert.ok(!partial.asked.includes(PIP), 'системный Python неполный: проверяется адрес uv');
  const full = await go({ missing: [] });
  assert.deepEqual(full.fails, ['https://pip.example/simple/fastapi']);
  assert.ok(full.asked.includes(UV), 'запасной индекс uv тоже проверен');
  assert.deepEqual((await go({ missing: [], on: false })).asked, []);
});
