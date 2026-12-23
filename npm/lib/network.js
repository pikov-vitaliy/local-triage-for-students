'use strict';
// Проверка адресов в интернете – только по ключу --doctor --network (ADR-0160). Каждый адрес проверяется тем путём, каким
// им потом пользуется стенд: реестр npm – с настройками npm; установка Python и индекс пакетов – с прокси и своим индексом
// из окружения и с сертификатами системы; адреса приложения (примеры, DeepSeek) – напрямую. Ключи не передаются:
// отправляются только имя и пароль, записанные в самом адресе прокси или индекса, – в вывод они не попадают.
// Не известно точно, куда и каким путём пойдёт настоящая программа, – запрос не отправляется, строка «Не проверялся» говорит, почему.

const fs = require('node:fs');
const http = require('node:http');
const https = require('node:https');
const net = require('node:net');
const path = require('node:path');
const tls = require('node:tls');
const { fileURLToPath } = require('node:url');

const { indexUrl, DEFAULT_INDEX } = require('./env');
const { readFile } = require('./fsx');
const { t } = require('./lang');
const { readFailure } = require('./paths');
const { installerUrl } = require('./python');

const TIMEOUT_MS = 15000;
const DOWNLOADS = 'https://github.com/astral-sh/python-build-standalone/releases'; // выпуски uv и сборки Python
const CLOCK = new Set(['CERT_NOT_YET_VALID', 'CERT_HAS_EXPIRED']);
const LINUX_CA = ['/etc/ssl/certs/ca-certificates.crt', '/etc/pki/tls/certs/ca-bundle.crt', '/etc/ssl/cert.pem'];

function pick(env, names) {
  for (const name of names) {
    const value = String(env[name] || env[name.toUpperCase()] || '').trim();
    if (value) return value;
  }
  return '';
}

const LABEL = String.raw`[\p{L}\p{N}_][\p{L}\p{M}\p{N}_-]*`;
// схема://имя:пароль@узел:порт и остальное; узел – имя, IPv4 или [IPv6]
const RECORD = new RegExp(String.raw`^(?:([a-z][a-z\d]*):\/\/)?([^\s/\\?#]*@)?(\[[\da-f:.]+\]|${LABEL}(?:\.${LABEL})*\.?)(?::(\d{1,5}))?([/?#][^]*)?$`, 'iu');
const SCHEMES = { site: /^https?$/i, index: /^https?$/i, proxy: /^(?:https?|socks(?:4a?|5h?)?)$/i };

/**
 * Единственный разбор адресов из настроек: URL или null – не распознан, запроса по нему нет. kind: site – адрес запроса и
 * реестра npm, index – ещё и папка file://, proxy – ещё SOCKS и запись без схемы: «узел» или «узел:порт».
 * Перечислено допустимое, а не ошибки: сам URL из «http:», «https:/x», «3128» и «010.0.0.1» делает узел, которого в записи нет.
 */
function address(text, kind = 'site') {
  const written = String(text).trim();
  const url = (record) => { try { return new URL(record); } catch { return null; } }; // причина: null и есть «не распознан», об этом говорит строка адреса
  if (kind === 'index' && /^file:\/\//i.test(written)) return url(written);
  const [, scheme, login, host, port, rest] = RECORD.exec(written) || [];
  if (!host || (scheme ? !SCHEMES[kind].test(scheme) : kind !== 'proxy' || login)) return null;
  if (port && (Number(port) < 1 || Number(port) > 65535)) return null;
  if (kind === 'proxy' && rest && rest !== '/') return null;
  const found = url(scheme ? written : `http://${written}`);
  return found && net.isIPv4(found.hostname) && found.hostname !== host ? null : found;
}

/** Куда уходит запрос по адресу: узел, порт и путь для соединения, строки запроса и TLS берутся только отсюда. line – адрес в
 * запросе к HTTP-прокси: без имени, пароля и «#…». servername пуст у адреса из цифр: сертификат сверяется с самим адресом. */
function place(url) {
  const secure = url.protocol === 'https:';
  const host = url.hostname.replace(/^\[|\]$/g, ''); // скобки у IPv6 – часть записи, а не адреса
  const where = `${url.pathname}${url.search}`;
  return { secure, host, port: Number(url.port) || (secure ? 443 : 80), path: where, line: `${url.origin}${where}`, servername: net.isIP(host) ? '' : host };
}

const inside = (host, name) => Boolean(name) && (host === name || host.endsWith(`.${name}`));

/** Адрес из цифр входит в запись «адрес» или «сеть/длина». */
function covers(record, host) {
  const [, ip, bits] = /^([^/%]+)(?:\/(\d{1,3}))?$/.exec(record) || [];
  const kind = net.isIP(host);
  if (!kind || net.isIP(ip) !== kind) return false;
  const most = kind === 4 ? 32 : 128;
  const length = bits === undefined ? most : Number(bits);
  if (length > most) return false;
  const block = new net.BlockList();
  block.addSubnet(ip, length, `ipv${kind}`);
  return block.check(host, `ipv${kind}`);
}

// Какие адреса NO_PROXY исключает на самом деле: у uv, pip, npm и curl разные правила. Сверено запуском uv 0.11.19, pip 24.0,
// npm 12.2.3 и curl 8.23.0 с прокси, который записывает запросы, 22.12.2026. Скобки у IPv6 различает только npm. Записи с портом
// каждая программа понимает по-своему – о них ported.
const EXCLUDES = {
  uv: (url, { host }, list) => list.split(',').map((e) => e.trim()).filter(Boolean)
    .some((e) => (net.isIP(host) ? covers(e, host) : e === '*' || inside(host, e.toLowerCase().replace(/^\./, '')))),
  pip: (url, { host }, list) => list.trim() === '*' || list.replace(/ /g, '').split(',').filter(Boolean) // и посреди имени: example.com исключает и notexample.com
    .some((e) => (net.isIPv4(host) ? covers(e, host) && !e.endsWith('/0') : host.endsWith(e)) || inside(host, e.toLowerCase().replace(/^\.+/, ''))),
  npm: (url, at, list) => list.split(',').some((e) => inside(url.hostname, e.trim().split('.').filter(Boolean).join('.'))),
  curl: (url, { host }, list) => list.trim() === '*' || list.split(',').some((e) => inside(host, e.trim().toLowerCase().replace(/^\.|\.$/g, ''))),
};

/** Запись по смыслу исключает узел, даже если программа её не распознаёт: *.example.com, [::1], адрес со схемой. */
function fits(record, host) {
  const bare = host.replace(/\.$/, '');
  const name = record.replace(/^\[(.*)\]$/, '$1');
  if (name === '*' || covers(name, bare)) return true;
  const own = net.isIP(bare) ? null : address(name.replace(/^\*?\./, ''), 'proxy');
  return Boolean(own) && inside(bare, own.hostname.replace(/\.$/, ''));
}

/** В списке есть запись с портом, которая подходит по узлу: «узел:порт», «:порт». Какой бы порт ни стоял, путь программы не известен. */
function ported(url, list, client) {
  return list.split(/[\s,]+/).some((entry) => {
    const [found, name] = /^(?:(.*):)?\d+$/.exec(entry) || [];
    return Boolean(found) && (!name || fits(name, place(url).host) || EXCLUDES[client](url, place(url), name));
  });
}

/** Прокси без схемы – http://; нераспознанный – как записан: о нём скажет строка адреса. */
function withScheme(proxy) {
  return address(proxy, 'proxy') && !proxy.includes('://') ? `http://${proxy.trim()}` : proxy;
}

/** Единственное решение «напрямую или через прокси»: {proxy, held}. proxy – каким путём к адресу пойдёт client (uv, pip, npm
 * или curl), '' – напрямую. held – запрос не отправляется: 'record' – адрес исключён в NO_PROXY, но client этой записи не
 * распознаёт и пойдёт через прокси; 'port' – он исключён записью с портом, и каким путём пойдёт client, не известно. */
function way(target, proxy, noProxy, client) {
  const url = address(target);
  const via = url ? withScheme(proxy) : '';
  if (!via || EXCLUDES[client](url, place(url), noProxy)) return { proxy: '', held: '' };
  if (ported(url, noProxy, client)) return { proxy: via, held: 'port' };
  return { proxy: via, held: noProxy.split(/[\s,]+/).some((entry) => fits(entry, place(url).host)) ? 'record' : '' };
}

/** Путь к адресу по переменным окружения – для uv, pip и curl. */
function envWay(target, env, client = 'uv') {
  const names = (address(target) || {}).protocol === 'https:' ? ['https_proxy', 'all_proxy'] : ['http_proxy', 'all_proxy'];
  return way(target, pick(env, names), pick(env, ['no_proxy']), client);
}

/** Общие файлы настроек pip: их он читает и с --isolated, а прокси оттуда важнее переменных (исходник pip 26.2.1). */
function pipFiles(env, platform) {
  if (platform === 'win32') return [path.win32.join(pick(env, ['ProgramData']) || 'C:\\ProgramData', 'pip', 'pip.ini')];
  if (platform === 'darwin') return ['/Library/Application Support/pip/pip.conf'];
  return [...(pick(env, ['XDG_CONFIG_DIRS']) || '/etc/xdg').split(':').filter(Boolean).map((dir) => path.posix.join(dir, 'pip', 'pip.conf')), '/etc/pip.conf'];
}

const reopen = (code) => (code === 'EISDIR' ? t('Это папка, а не файл: укажите обычный файл настроек или уберите папку.', 'This is a folder, not a file: specify a regular settings file or remove the folder.')
  : readFailure(code) || t('Проверьте, что этот файл открыт вам на чтение.', 'Check that you can read this file.'));

/** Почему путь pip по переменным не узнать: {problem, fix} или null. Читает файлы один раз: ответ – pip у installRoutes и check. */
function pipSettings(files) {
  for (const file of files) {
    const got = readFile(file);
    if (got.state === 'denied') return { problem: t(`файл его настроек ${file} не прочитан (${got.code})`, `its settings file ${file} could not be read (${got.code})`), fix: reopen(got.code) };
    if (got.state === 'ok' && /^\s*proxy\s*[=:]/im.test(got.data)) {
      return { problem: t(`в файле его настроек ${file} задан свой прокси`, `its settings file ${file} sets its own proxy`),
        fix: t('Проверьте сами, что адрес открывается через прокси из этого файла.', 'Check yourself that the address opens through the proxy from this file.') };
    }
  }
  return null;
}

/** Путь установки Python к адресу – envWay с тем, чего в переменных нет: held 'settings' – мешают настройки pip, 'windows' –
 * установщик uv запускает Windows PowerShell 5.1, а он HTTPS_PROXY не читает (сверено запуском 22.12.2026). */
function installWay(target, { env, platform, pip }, client) {
  if (pip && client === 'pip' && address(target)) return { proxy: '', held: 'settings', ...pip };
  if (client !== 'powershell') return envWay(target, env, client);
  return envWay(target, env, 'uv').proxy ? { proxy: '', held: 'windows' } : { proxy: '', held: '' };
}

/** Чем установщик uv скачивает: python.installUv. */
const setupClient = (platform) => (platform === 'win32' ? 'powershell' : 'curl');

/** Настройки npm, от которых зависит путь к реестру: переменные npm_config_*, затем .npmrc пользователя.
 * problem и fix – файл не прочитан: ни адрес реестра, ни путь к нему не известны. */
function npmConfig(env, homedir) {
  const file = env.npm_config_userconfig || path.join(homedir, '.npmrc');
  const got = readFile(file);
  if (got.state === 'denied') return { problem: t(`файл ${file} не прочитан (${got.code})`, `file ${file} could not be read (${got.code})`), fix: reopen(got.code) };
  const saved = {};
  for (const line of (got.data || '').split(/\r?\n/)) {
    const m = /^\s*([\w-]+)\s*=\s*(.*?)\s*$/.exec(line);
    if (m) saved[m[1]] = m[2].replace(/^"|"$/g, '').replace(/\$\{(\w+)\}/g, (all, name) => (env[name] === undefined ? all : env[name]));
  }
  const of = (name) => {
    const value = env[`npm_config_${name.replace(/-/g, '_')}`] || saved[name] || '';
    return value === 'null' || value === 'false' ? '' : value;
  };
  return { registry: of('registry') || 'https://registry.npmjs.org/', proxy: of('https-proxy') || of('proxy'), noProxy: of('noproxy'), problem: '' };
}

/** Путь npm к реестру: свои настройки, иначе переменные; к http:// npm тоже идёт через HTTPS_PROXY, если она задана. */
function npmWay(target, config, env) {
  const names = (address(target) || {}).protocol === 'https:' ? ['https_proxy'] : ['https_proxy', 'http_proxy', 'proxy'];
  return way(target, config.proxy || pick(env, names), config.noProxy || pick(env, ['no_proxy']), 'npm');
}

/** Сертификаты, которым верят uv, pip и приложение: {ca, problem}. ca – SSL_CERT_FILE или хранилище системы, undefined –
 * список Node.js; problem – какой файл не прочитан: заданный в SSL_CERT_FILE или закрытый системный. */
function systemCa(env, platform = process.platform, bundles = LINUX_CA) {
  let problem = '';
  if (env.SSL_CERT_FILE) {
    try { return { ca: [fs.readFileSync(env.SSL_CERT_FILE)], problem }; } catch (error) { problem = `SSL_CERT_FILE, ${env.SSL_CERT_FILE}: ${error.code}`; }
  }
  if (typeof tls.getCACertificates === 'function') return { ca: tls.getCACertificates('system'), problem };
  for (const file of platform === 'win32' ? [] : bundles) {
    try { return { ca: [fs.readFileSync(file)], problem }; } catch (error) {
      if (error.code !== 'ENOENT') problem = problem || `${file}: ${error.code}`;
    }
  }
  return { ca: undefined, problem };
}

/** Адрес для вывода: без имени и пароля, в том числе когда он записан без схемы и как адрес не читается. */
function shown(text, kind = 'index') {
  const url = address(text, kind);
  if (!url) return String(text).replace(/^[^]*@/, '');
  url.username = '';
  url.password = '';
  return url.href.replace(/\/$/, '');
}

function basic(url) {
  if (!url.username && !url.password) return '';
  const plain = (text) => { try { return decodeURIComponent(text); } catch { return text; } }; // причина: одиночный «%» в пароле – просто знак
  return `Basic ${Buffer.from(`${plain(url.username)}:${plain(url.password)}`).toString('base64')}`;
}

/** Один запрос GET без тела: {status} – ответ получен (тело не читается) или {code, message}. */
function probe(target, { proxy = '', ca, timeoutMs = TIMEOUT_MS } = {}) {
  return new Promise((resolve) => {
    const url = address(target);
    const via = proxy ? address(proxy, 'proxy') : null;
    const kind = t('нужен адрес вида http:// или https://', 'expected an address like http:// or https://');
    if (!url) { resolve({ code: 'BAD_ADDRESS', message: kind }); return; }
    if (proxy && !via) { resolve({ code: 'BAD_PROXY', message: kind }); return; }
    if (via && !/^https?:$/.test(via.protocol)) { resolve({ code: 'PROXY_KIND', message: via.protocol }); return; }
    const open = new Set();
    const done = (value) => {
      clearTimeout(timer);
      for (const item of open) item.destroy();
      resolve(value);
    };
    const fail = (error) => done({ code: error.code || 'ERROR', message: error.message });
    const timer = setTimeout(() => done({ code: 'ETIMEDOUT', message: 'timeout' }), timeoutMs);
    const to = place(url);
    const headers = { Host: url.host, 'User-Agent': 'local-triage-doctor', Accept: '*/*' };
    if (basic(url)) headers.Authorization = basic(url);
    const proxyAuth = via && basic(via) ? { 'Proxy-Authorization': basic(via) } : {};
    // ответ с перенаправлением – тоже ответ: по адресу из Location запрос не отправляется
    const send = (options, client) => {
      const req = client.get({ headers, agent: false, ...options }, (res) => done({ status: res.statusCode }));
      open.add(req);
      req.on('error', fail);
    };
    const direct = { host: to.host, port: to.port, path: to.path };
    if (!via) { send({ ...direct, ca, servername: to.servername }, to.secure ? https : http); return; }
    const gate = place(via);
    const proxyAt = { host: gate.host, port: gate.port, ca, servername: gate.servername };
    const proxyClient = gate.secure ? https : http;
    if (!to.secure) { send({ ...proxyAt, path: to.line, headers: { ...headers, ...proxyAuth } }, proxyClient); return; }
    const end = `${url.hostname}:${to.port}`;
    const connect = proxyClient.request({ ...proxyAt, agent: false, method: 'CONNECT', path: end, headers: { Host: end, ...proxyAuth } });
    open.add(connect);
    connect.on('error', fail);
    connect.on('response', (res) => done({ code: 'PROXY_REFUSED', message: `HTTP ${res.statusCode}` }));
    connect.on('connect', (res, socket) => {
      open.add(socket);
      if (res.statusCode !== 200) { done({ code: 'PROXY_REFUSED', message: `HTTP ${res.statusCode}` }); return; }
      const channel = tls.connect({ socket, host: to.host, servername: to.servername, ca });
      open.add(channel);
      channel.on('error', fail);
      // agent: undefined – с agent: false Node.js заводит свой агент, а тот createConnection не спрашивает и соединяется напрямую
      channel.once('secureConnect', () => send({ ...direct, agent: undefined, createConnection: () => channel }, http));
    });
    connect.end();
  });
}

/** Индекс пакетов установщика: own – как записан в настройке, target – адрес пакета в нём, такой же, какой запросит uv: имя
 * дописано к пути, параметры остаются, «#…» нет. Запись не распознана – target пуст, и ничего к ней не дописывается. */
function indexOf(installer, env) {
  const own = indexUrl(installer, env);
  const url = address(own, 'index');
  if (!url) return { own, target: '' };
  url.pathname = `${url.pathname.replace(/\/$/, '')}/fastapi/`;
  url.hash = '';
  return { own, target: url.href };
}

/** Почему pip не поставит пакеты с этого индекса, хотя адрес отвечает: {why, fix} или null. Сверено запуском pip 24.0. */
function pipRefuses(own, name) {
  const url = address(own, 'index');
  if (url && /[?#]/.test(own)) {
    return { why: t('pip дописывает имя пакета в конец записи, после «?» и «#», и до пакета не доходит', 'pip adds the package name to the very end of the record, after "?" and "#", and does not reach the package'),
      fix: t(`Уберите из адреса в ${name} всё начиная с «?» или «#» или поставьте uv: ему такой адрес подходит.`, `Remove everything from "?" or "#" onwards from the address in ${name}, or install uv: it accepts such an address.`) };
  }
  if (!url || url.protocol !== 'http:') return null;
  const { host } = place(url);
  if (host === 'localhost' || host === '::1' || covers('127.0.0.0/8', host)) return null;
  return { why: t('pip не берёт пакеты с другого компьютера по http://', 'pip does not take packages from another computer over http://'),
    fix: t(`Запишите в ${name} адрес с https:// или поставьте uv: ему подходит и http://.`, `Set an https:// address in ${name}, or install uv: it accepts http:// too.`) };
}

const inFolder = (text) => (address(text, 'index') || {}).protocol === 'file:';

/** Каким путём стенд идёт к адресу: папка на диске, прокси, напрямую или «не известно». */
function routeText(target, { proxy, held, problem }) {
  if (inFolder(target)) return t('папка на этом компьютере', 'a folder on this computer');
  if (held === 'port') return t('каким путём, не известно: в NO_PROXY запись с портом', 'route not known: NO_PROXY has a record with a port');
  if (held === 'settings') return t(`каким путём, не известно: ${problem}`, `route not known: ${problem}`);
  if (held === 'windows') return t('с прокси из параметров Windows', 'with the proxy from the Windows settings');
  return proxy ? t(`через прокси ${shown(proxy, 'proxy')}`, `via proxy ${shown(proxy, 'proxy')}`) : t('напрямую', 'directly');
}

/** Пути установки для строки «Выход в интернет»: установщик uv, выпуски uv и сборки Python на GitHub, индекс пакетов. */
function installRoutes(installer, env, platform, pip) {
  const setup = setupClient(platform);
  const of = (url, client) => routeText(url, installWay(url, { env, platform, pip }, client));
  return { setup: of(installerUrl(platform), setup), releases: of(DOWNLOADS, setup), builds: of(DOWNLOADS, 'uv'), index: of(indexUrl(installer, env), installer) };
}

/** Индекс в папке этого компьютера (file:): сеть не нужна, нужна папка пакета. */
function localIndex(folder) {
  let dir = '';
  try {
    dir = fileURLToPath(folder);
    return fs.statSync(dir).isDirectory() ? { found: true } : { code: 'ENOTDIR', message: dir };
  } catch (error) { return { code: error.code || 'ERROR', message: dir || error.message }; }
}

/**
 * Адреса и насколько они нужны этой установке. plan – путь, которым стенд поставит Python (doctor.js):
 *   ready – окружение уже стоит; installer – uv или pip; download – uv ещё нужно скачать; managed – uv скачает и Python;
 *   unseen – скачает ли, не установлено: почему; unread – стоит ли окружение, не установлено: почему.
 * pip – ответ pipSettings.
 * need: недоступный адрес – FAIL, иначе WARN с пояснением idle. exact – годится только успешный ответ: по этому адресу
 * стенд скачивает.
 */
function targets({ plan, env, npmEnv, homedir, platform, local, pip }) {
  const npm = npmConfig(npmEnv, homedir);
  const list = [{ ...(npm.problem ? { url: '', held: 'npmrc', problem: npm.problem, fix: npm.fix } : { url: npm.registry, ...npmWay(npm.registry, npm, npmEnv) }),
    client: 'npm', list: npm.noProxy ? t('noproxy (настройка npm)', 'noproxy (an npm setting)') : 'NO_PROXY', npm: true, need: false,
    why: t('реестр npm', 'the npm registry'),
    repair: t('Проверьте адрес registry в настройках npm: он начинается с https:// или http://.', 'Check the registry address in the npm settings: it starts with https:// or http://.'),
    idle: t('Этой версии стенда он уже не нужен: понадобится, чтобы скачать другую.',
      'This stand version no longer needs it: it is needed to download another version.') }];
  const idle = plan.ready ? t('Окружение Python этой версии уже стоит: запуску стенда это не мешает.',
    'The Python environment of this version is already installed: this does not prevent the stand from starting.')
    : plan.unread ? t(`Нужен ли этот адрес, не установлено: ${plan.unread}.`, `Whether this address is needed is not known: ${plan.unread}.`)
    : t('Для установки Python на этом компьютере этот адрес не нужен.', 'This address is not needed to install Python on this computer.');
  // одна строка на два адреса – только когда у них всё одно: адрес, путь, держится ли запрос и подходит ли запись программе
  const same = (a, b) => ['url', 'proxy', 'held', 'problem'].every((key) => a[key] === b[key]) && !a.refused === !b.refused;
  const install = (url, need, why, { client = 'uv', ...extra } = {}) => {
    const item = { url, ...installWay(url, { env, platform, pip }, client), client, list: 'NO_PROXY', need: need && !plan.ready && !plan.unread, exact: true, why, idle, ...extra };
    if (!list.some((other) => !other.npm && same(other, item))) list.push(item);
  };
  const setup = setupClient(platform);
  install(installerUrl(platform), plan.download, t('установщик uv', 'the uv installer'), { client: setup });
  // выпуск uv скачивает его установщик, сборку Python – сам uv: пути у них бывают разные
  const apart = plan.download && !same(installWay(DOWNLOADS, { env, platform, pip }, setup), installWay(DOWNLOADS, { env, platform, pip }, 'uv'));
  if (apart) install(DOWNLOADS, true, t('выпуски uv', 'uv releases'), { client: setup });
  install(DOWNLOADS, (plan.download && !apart) || plan.managed,
    apart ? t('сборки Python 3.12', 'Python 3.12 builds') : t('выпуски uv и сборки Python 3.12', 'uv releases and Python 3.12 builds'), plan.unseen && !plan.ready && !plan.unread ? {
      idle: t(`Нужен ли этот адрес, не установлено: ${plan.unseen}.`, `Whether this address is needed is not known: ${plan.unseen}.`) } : {});
  const index = (installer, need, why, extra = {}) => {
    const { own, target } = indexOf(installer, env);
    const name = installer === 'uv' && env.UV_INDEX_URL ? 'UV_INDEX_URL' : 'PIP_INDEX_URL';
    install(target || own, need, why, { client: installer, index: true, local: inFolder(target), refused: installer === 'pip' ? pipRefuses(own, name) : null,
      repair: t(`Проверьте адрес в ${name}: он начинается с https://, http:// или file:///.`, `Check the address in ${name}: it starts with https://, http:// or file:///.`), ...extra });
    if (target === `${DEFAULT_INDEX}/fastapi/`) install('https://files.pythonhosted.org/', need, t('файлы пакетов Python', 'Python package files'), { client: installer, exact: false, ...extra });
  };
  index(plan.installer, true, t(`индекс пакетов Python для ${plan.installer}`, `the Python package index for ${plan.installer}`));
  if (plan.installer === 'pip') {
    index('uv', false, t('запасной индекс пакетов, для uv', 'the fallback package index, for uv'), plan.ready || plan.unread ? {} : {
      idle: t('Понадобится, только если системный Python не создаст окружение и стенд перейдёт на uv.',
        'It is needed only if the system Python cannot create the environment and the stand switches to uv.') });
  }
  const app = (url, why) => list.push({ url, proxy: '', held: '', need: false, why,
    idle: t('Стенд обращается к этому адресу без прокси: нужен прямой доступ. Запуску стенда это не мешает.',
      'The stand accesses this address without a proxy: direct access is needed. This does not prevent the stand from starting.') });
  app('https://codeload.github.com/', t('архивы учебных примеров', 'archives of the training examples'));
  if (!local) app('https://api.deepseek.com/', t('провайдер модели DeepSeek', 'the DeepSeek model provider'));
  return list;
}

function reached(target, answer) {
  if (answer.found) return true;
  if (!answer.status || answer.status === 407) return false;
  return target.exact ? answer.status < 400 : answer.status < 500;
}

/** Строки отчёта: каждому адресу – OK, WARN или FAIL, путь («через прокси» или «напрямую») и что сделать. */
async function check(ctx, ask = probe) {
  const { ca, problem } = systemCa(ctx.env, ctx.platform);
  const list = targets(ctx).map((item) => (item.npm ? item : { ...item, note: problem }));
  const answers = await Promise.all(list.map(async (item) => {
    if (item.refused || item.held) return {}; // причина – в самой строке, запрос не нужен
    if (item.local) return localIndex(item.url);
    // сбой одного запроса – строка этого адреса, остальные проверяются
    try { return await ask(item.url, { proxy: item.proxy, ca: item.npm ? undefined : ca }); } catch (error) { return { code: error.code || 'ERROR', message: error.message }; }
  }));
  const seen = new Set();
  return list.map((item, i) => row(item, answers[i])).map((one, i) => { // адрес у двух программ с разными путями – две строки
    const id = seen.has(one.id) ? `${one.id} (${list[i].client})` : one.id;
    seen.add(id);
    return { ...one, id };
  });
}

function row(item, answer) {
  const spare = item.need ? [] : [item.idle];
  if (item.held === 'npmrc') {
    return { id: 'net:npm', level: 'WARN', text: t(`Не проверялся: ${item.why}. Его адрес и прокси могут быть в настройках npm, а ${item.problem}: куда и каким путём пойдёт npm, не известно.`,
      `Not checked: ${item.why}. Its address and proxy may be in the npm settings, but ${item.problem}: where npm will connect and by what route is not known.`), fix: [item.fix, ...spare] };
  }
  const route = routeText(item.url, item);
  const id = `net:${shown(item.url)}`;
  const what = `${shown(item.url)} (${route}) – ${item.why}`;
  if (item.refused) {
    return { id, level: item.need ? 'FAIL' : 'WARN', text: `${t('Не подходит', 'Not suitable')}: ${what}. ${item.refused.why}.`, fix: [item.refused.fix, ...spare] };
  }
  if (item.held) {
    const { host } = place(address(item.url));
    const record = item.npm && net.isIPv6(host) ? `[${host}]` : host;
    const plain = `${t('Не проверялся', 'Not checked')}: ${shown(item.url)} – ${item.why}.`;
    const [text, fix] = {
      record: () => [t(`Не проверялся: ${what}. Он исключён в ${item.list}, но ${item.client} эту запись не распознаёт и пойдёт через прокси.`,
        `Not checked: ${what}. It is excluded in ${item.list}, but ${item.client} does not recognise that record and will use the proxy.`),
      t(`Чтобы ${item.client} обращался к нему напрямую, добавьте в ${item.list} отдельную запись: ${record}`, `To make ${item.client} access it directly, add a separate record to ${item.list}: ${record}`)],
      port: () => [`${plain} ${t(`Он исключён в ${item.list} записью с портом, а такие записи программы понимают по-разному: каким путём пойдёт ${item.client}, не известно.`,
        `It is excluded in ${item.list} by a record with a port, and programs understand such records differently: by what route ${item.client} will go is not known.`)}`,
      t(`Уберите из ${item.list} запись с портом, а если ${item.client} должен обращаться к нему напрямую, добавьте запись без порта: ${record}`,
        `Remove the record with a port from ${item.list}, and if ${item.client} must access it directly, add a record without a port: ${record}`)],
      settings: () => [`${plain} ${t(`Каким путём пойдёт pip, не известно: ${item.problem}.`, `By what route pip will go is not known: ${item.problem}.`)}`, item.fix],
      windows: () => [`${plain} ${t('Его скачивает Windows PowerShell, а он HTTPS_PROXY не читает: прокси берётся из параметров Windows.', 'Windows PowerShell downloads it and does not read HTTPS_PROXY: the proxy comes from the Windows settings.')}`,
        t('Задайте тот же прокси в параметрах Windows или поставьте uv сами: ему хватает HTTPS_PROXY.', 'Set the same proxy in the Windows settings, or install uv yourself: HTTPS_PROXY is enough for it.')],
    }[item.held]();
    return { id, level: 'WARN', text, fix: [fix, ...spare] };
  }
  const note = item.note ? t(` Файл сертификатов не прочитан: ${item.note}.`, ` The certificate file could not be read: ${item.note}.`) : '';
  if (reached(item, answer)) {
    return { id, level: note ? 'WARN' : 'OK', text: `${t('Доступен', 'Reachable')}: ${what}.${note}`,
      fix: note ? [t('Проверьте, что файл есть и открыт вам на чтение.', 'Check that the file exists and that you can read it.')] : [] };
  }
  const kind = answer.code === 'PROXY_KIND';
  const reason = answer.status ? `HTTP ${answer.status}` : `${answer.code}${answer.message && answer.message !== answer.code ? `: ${answer.message}` : ''}`;
  const fix = [];
  if (CLOCK.has(answer.code)) {
    fix.push(t('Сертификат сервера «просрочен» или «ещё не действует»: проверьте дату и время компьютера.',
      'The server certificate has "expired" or is "not yet valid": check the date and time of this computer.'));
  }
  if (kind) {
    fix.push(t('Прокси этого вида --doctor не проверяет: доступность адреса не установлена.',
      'The --doctor check does not support this kind of proxy: whether the address is reachable is not known.'));
  } else if (answer.code === 'BAD_PROXY') {
    fix.push(t('Проверьте адрес прокси: он записывается как http://узел:порт.', 'Check the proxy address: it is written as http://host:port.'));
  } else if (answer.code === 'BAD_ADDRESS' || item.local) {
    fix.push(item.repair);
    if (!item.need) fix.push(item.idle);
  } else if (item.need) {
    const own = item.index ? t(', а свой индекс пакетов – в UV_INDEX_URL или PIP_INDEX_URL', ', or your own package index in UV_INDEX_URL or PIP_INDEX_URL') : '';
    fix.push(t(`Без этого адреса Python стенда не поставить. Откройте доступ к нему или задайте прокси в HTTPS_PROXY${own}.`,
      `The stand Python cannot be installed without this address. Allow access to it or set a proxy in HTTPS_PROXY${own}.`));
  } else {
    fix.push(item.idle);
  }
  return { id, level: item.need && !kind ? 'FAIL' : 'WARN', text: `${t('Недоступен', 'Unreachable')}: ${what}. ${reason}.${note}`, fix };
}

module.exports = { address, envWay, installWay, installRoutes, pipFiles, pipSettings, npmConfig, npmWay, systemCa, shown, probe, targets, check };
