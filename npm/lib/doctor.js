'use strict';
// npx local-triage --doctor: встанет ли стенд на этом компьютере (ADR-0160, таблица «Проверки --doctor»).
//
// Одна строка на проверку: [OK], [WARN], [FAIL], [INFO], под WARN и FAIL – что сделать, в конце – число каждого вида.
// Код 1 только при FAIL. Проверка ничего не создаёт и не меняет: ни служебной папки, ни пробных файлов; внешние программы
// запускаются лишь с --version, pg_ctl – с status, Python – с -B. «Не прочитано» и «нет» – разные строки. Сеть –
// 127.0.0.1; адреса в интернете проверяются только с --network (npm/lib/network.js).

const fs = require('node:fs');
const http = require('node:http');
const os = require('node:os');
const path = require('node:path');

const binding = require('./binding');
const cluster = require('./cluster');
const envs = require('./env');
const { contentOf, look, namesIn, notFolder, readFile, readJsonFile } = require('./fsx');
const network = require('./network');
const paths = require('./paths');
const pg = require('./pg');
const ports = require('./ports');
const python = require('./python');
const { PHASES, demoRecord } = require('./stand');
const { pidFile, staleText } = require('./server');
const { run, tail, which } = require('./proc');
const { appVersionOf } = require('./version');
const { t, lang } = require('./lang');

const LEVELS = ['OK', 'WARN', 'FAIL', 'INFO'];
const COLOR = { OK: 32, WARN: 33, FAIL: 31, INFO: 36 };
const GB = 2 ** 30;
const NEED_BYTES = 2 * GB;
const APP_PORT_FIRST = 8765;
const PG_TOOLS = ['postgres', 'pg_ctl', 'initdb'];
const GUIDE = 'https://www.npmjs.com/package/local-triage';
// где стенд проверен живьём; для дистрибутива Linux добавляются id и version из /etc/os-release
const VERIFIED = [{ platform: 'win32', arch: 'x64' }];

// ---------------------------------------------------------------- чтение: «нет» отдельно от «не прочитано»

/** look, а у обычного файла – ещё и открывается ли он на чтение: сведения о файле доступны и у закрытого. */
function lookInside(file) {
  const seen = look(file);
  if (seen.state !== 'ok' || !seen.stat.isFile()) return seen;
  try {
    fs.closeSync(fs.openSync(file, 'r'));
    return seen;
  } catch (error) {
    return { ...seen, state: 'denied', code: error.code || String(error) };
  }
}

function sizeOf(dir) {
  const total = { bytes: 0, unread: '' };
  const walk = (at) => {
    let entries;
    try { entries = fs.readdirSync(at, { withFileTypes: true }); } catch (error) {
      if (error.code !== 'ENOENT') total.unread = error.code;
      return;
    }
    for (const entry of entries) {
      const file = path.join(at, entry.name);
      if (entry.isDirectory()) walk(file);
      else {
        try { total.bytes += fs.lstatSync(file).size; } catch (error) { total.unread = error.code; }
      }
    }
  };
  walk(dir);
  return total;
}

function gigabytes(bytes) {
  const text = (Math.floor((bytes / GB) * 10) / 10).toFixed(1);
  return lang() === 'ru' ? `${text.replace('.', ',')} ГБ` : `${text} GB`;
}

/** Что уже есть на диске – сама dir или ближайшая папка выше: по нему узнаются диск и свободное место. */
function existing(dir) {
  for (let at = path.resolve(dir); ; at = path.dirname(at)) {
    if (look(at).state === 'ok' || path.dirname(at) === at) return at;
  }
}

/** Рабочая папка проб: сама dir или ближайшая выше, где можно запустить программу, – папка, открытая для входа. */
function workDir(dir) {
  for (let at = path.resolve(dir); ; at = path.dirname(at)) {
    if (path.dirname(at) === at) return at;
    const seen = look(at);
    if (seen.state === 'ok' && seen.stat.isDirectory() && canEnter(at)) return at;
  }
}

function canEnter(dir) {
  try { fs.accessSync(dir, fs.constants.X_OK); return true; } catch { return false; } // причина: закрыта – берётся папка выше
}

// ---------------------------------------------------------------- pg_hba.conf

function ipv4(text) {
  const parts = String(text).split('.');
  if (parts.length !== 4 || !parts.every((p) => /^\d{1,3}$/.test(p) && Number(p) < 256)) return null;
  return parts.reduce((sum, p) => sum * 256 + Number(p), 0);
}

function coversLoopback(address, mask) {
  if (['all', 'samehost', 'samenet', 'localhost'].includes(address)) return true;
  const [net, bits] = address.split('/');
  const base = ipv4(net);
  if (base === null) return false;
  const size = bits !== undefined ? 2 ** (32 - Number(bits)) : 2 ** 32 - (ipv4(mask) === null ? 2 ** 32 - 1 : ipv4(mask));
  return Math.floor(base / size) === Math.floor(ipv4('127.0.0.1') / size);
}

/** Записи pg_hba.conf для 127.0.0.1: [{line, method}]; replication: true – только для репликации, в базу по ней не войти. */
function loopbackRecords(text) {
  const out = [];
  text.split(/\r?\n/).forEach((line, i) => {
    const words = (line.replace(/#.*$/, '').match(/"[^"]*"|\S+/g) || []).map((w) => w.replace(/^"|"$/g, ''));
    if (words.length < 5 || !/^host/.test(words[0])) return;
    const masked = ipv4(words[4]) !== null;
    if (!coversLoopback(words[3], masked ? words[4] : '')) return;
    out.push({ line: i + 1, method: masked ? words[5] || '' : words[4], ...(words[1].split(',').every((db) => db === 'replication') ? { replication: true } : {}) });
  });
  return out;
}

// ---------------------------------------------------------------- система

function systemFacts({ platform, osRelease, report }) {
  if (platform === 'win32') return { name: `${os.version()} (${os.release()})`, id: '', version: '', glibc: '' };
  if (platform !== 'linux') return { name: `${os.type()} ${os.release()}`, id: '', version: '', glibc: '' };
  const file = readFile(osRelease);
  const field = (name) => ((new RegExp(`^${name}=(.*)$`, 'm').exec(file.data || '') || [])[1] || '').trim().replace(/^["']|["']$/g, '');
  const name = file.state === 'ok' ? field('PRETTY_NAME') || field('NAME') || 'Linux'
    : t(`Linux, ${osRelease} не прочитан (${file.code})`, `Linux, ${osRelease} not read (${file.code})`);
  return { name: `${name}, ${t('ядро', 'kernel')} ${os.release()}`, id: field('ID'), version: field('VERSION_ID'), glibc: report() };
}

function glibcVersion() {
  process.report.excludeNetwork = true; // без обратных запросов имён
  return process.report.getReport().header.glibcVersionRuntime || '';
}

function moment(now) {
  const pad = (n) => String(Math.abs(n)).padStart(2, '0');
  const shift = -now.getTimezoneOffset();
  const local = `${now.getFullYear()}-${pad(now.getMonth() + 1)}-${pad(now.getDate())} ${pad(now.getHours())}:${pad(now.getMinutes())}`;
  return `${local} (UTC${shift < 0 ? '-' : '+'}${pad(Math.trunc(shift / 60))}:${pad(shift % 60)}), UTC ${now.toISOString().slice(0, 16).replace('T', ' ')}`;
}

/** Ollama на 127.0.0.1:11434: {version}, {status} – отвечает не Ollama, {} – не отвечает. */
function askOllama(port = 11434) {
  return new Promise((resolve) => {
    const req = http.get({ host: '127.0.0.1', port, path: '/api/version', timeout: 2000 }, (res) => {
      let body = '';
      res.on('data', (d) => { body += d; });
      res.on('error', () => resolve({}));
      res.on('end', () => {
        let version = '';
        try { version = res.statusCode === 200 ? String(JSON.parse(body).version || '') : ''; } catch { version = ''; }
        // ответ любого HTTP-сервиса – не Ollama: нужен успешный /api/version с версией (ревью круга 7)
        resolve(version ? { version } : { status: res.statusCode });
      });
    });
    req.on('timeout', () => req.destroy(new Error('timeout')));
    req.on('error', () => resolve({}));
  });
}

function uvDataDir(env, platform, homedir) {
  if (platform === 'win32') return path.join(env.APPDATA || path.join(homedir, 'AppData', 'Roaming'), 'uv');
  return path.join(env.XDG_DATA_HOME && path.isAbsolute(env.XDG_DATA_HOME) ? env.XDG_DATA_HOME : path.join(homedir, '.local', 'share'), 'uv');
}

// ---------------------------------------------------------------- проверки

/**
 * Все проверки по порядку; emit получает каждую строку сразу: {id, level, text, fix}. Внешнее – в deps, чтобы тест
 * подставил платформу, программы и ответы. Ответ – массив строк.
 */
async function diagnose({ packageDir, pkgVersion, opts, emit = () => {}, deps = {} }) {
  const d = { platform: process.platform, arch: process.arch, env: process.env, homedir: os.homedir(), node: process.version,
    uid: typeof process.getuid === 'function' ? process.getuid() : -1, run, which, statfs: fs.statfsSync, now: () => new Date(),
    osRelease: '/etc/os-release', glibc: glibcVersion, status: ports.settledStatus, portAnswers: ports.portAnswers, takeError: ports.takeError, ollama: () => askOllama(),
    probe: network.probe, verified: VERIFIED, pipFiles: null, ...deps };
  const version = appVersionOf(pkgVersion);
  const rows = [];
  const add = (id, level, text, ...fix) => {
    const row = { id, level, text, fix: fix.flat() };
    rows.push(row);
    emit(row);
  };
  let home = '';
  let fallback = ''; // запасная служебная папка, если запуск ещё не решил, какую из двух взять
  /** Сбой самой проверки – строка FAIL; следующие проверки идут дальше. */
  const step = async (id, fn) => {
    try { await fn(); } catch (error) {
      if (error instanceof paths.StandError && error.fix) { add(id, 'FAIL', error.what, error.fix); return; }
      if (error instanceof paths.StandError && error.file) { add(id, 'FAIL', error.message, own(error, error.file, home)); return; }
      add(id, 'FAIL', t(`Проверка не выполнена: ${error.message}`, `The check failed: ${error.message}`),
        t('Покажите этот вывод преподавателю.', 'Show this output to your teacher.'));
    }
  };
  const own = (seen, file, top) => paths.accessAdvice({ at: file, exists: true, code: seen.code, uid: seen.uid }, d.uid, top);

  // --- система
  await step('versions', () => {
    const npm = (/\bnpm\/(\S+)/.exec(d.env.npm_config_user_agent || '') || [])[1];
    add('versions', 'INFO', `${t('Стенд', 'Stand')} ${pkgVersion}, Node.js ${d.node}, ${npm ? `npm ${npm}`
      : t('npm – не определён (запуск не через npx)', 'npm not determined (not started with npx)')}`);
  });
  await step('system', () => {
    const facts = systemFacts({ platform: d.platform, osRelease: d.osRelease, report: d.glibc });
    const libc = d.platform === 'linux' ? `, ${facts.glibc ? `glibc ${facts.glibc}` : t('glibc не найдена', 'glibc not found')}` : '';
    add('system', 'INFO', `${t('ОС', 'OS')}: ${facts.name}, ${d.arch}${libc}. ${t('Время', 'Time')}: ${moment(d.now())}`);
    let unsupported = '';
    try { pg.platformPackage(d.platform, d.arch); } catch (error) { unsupported = error.message; }
    if (unsupported) {
      add('platform', 'FAIL', unsupported, t('Поставьте стенд на компьютер с Windows или Linux на процессоре x64.',
        'Install the stand on a computer with Windows or Linux on an x64 processor.'));
    } else if (d.verified.some((v) => v.platform === d.platform && v.arch === d.arch && (!v.id || (v.id === facts.id && v.version === facts.version)))) {
      add('platform', 'OK', t('На этой ОС стенд проверялся', 'The stand has been tested on this OS'));
    } else {
      add('platform', 'WARN', t('На этой ОС стенд не проверялся', 'The stand has not been tested on this OS'),
        t(`Ставить можно; если стенд не запустится, покажите преподавателю этот вывод. Про Linux – раздел «Linux и Astra Linux» на ${GUIDE}`,
          `You can install it; if the stand does not start, show this output to your teacher. For Linux, see "Linux and Astra Linux" at ${GUIDE}`));
    }
  });

  await step('package', () => { // строка есть, только когда запуск не прочтёт свой пакет: он читает эти файлы каждый раз
    const absent = [];
    const shut = [];
    const check = (name) => {
      const got = readFile(path.join(packageDir, name), null); // целиком, как и запуск: на сбойном диске файл открывается, а не читается
      if (got.state === 'missing') absent.push(name);
      else if (got.state === 'denied') shut.push([name, got.code]);
      return got.state === 'ok';
    };
    if (check('npm/files.manifest')) paths.packagedFiles(packageDir).forEach(check);
    check('npm/requirements.txt');
    if (look(path.join(packageDir, 'npm', 'build.json')).state !== 'missing') check('npm/build.json');
    if (!absent.length && !shut.length) return;
    const what = [absent.length ? t(`нет файлов: ${some(absent)}`, `lacks files: ${some(absent)}`) : '', shut.length ? unreadFiles(shut) : ''].filter(Boolean);
    const closed = shut.some(([, code]) => !paths.readFailure(code));
    add('package', 'FAIL', `${t('В пакете стенда', 'The stand package')} ${packageDir} ${what.join(t('; ', ' and '))}`,
      [...(closed ? packageRights(packageDir) : shut.length ? [paths.readFailure(shut[0][1])] : []), ...(absent.length ? [again()] : [])]);
  });

  // --- служебная папка
  await step('home', () => {
    let place;
    try {
      place = paths.resolveHome({ override: opts.home, env: d.env, platform: d.platform, homedir: d.homedir, readOnly: true });
    } catch (error) {
      if (!(error instanceof paths.StandError)) throw error;
      add('home', 'FAIL', error.message.split('\n')[0], error.advice || 'npx local-triage --home C:\\local-triage');
    }
    const lib = d.platform === 'win32' ? path.win32 : path.posix;
    home = place ? place.home : lib.resolve(opts.home || d.env.LOCAL_TRIAGE_HOME || paths.defaultHome(d.env, d.platform, d.homedir));
    if (!place) return;
    const alias = place.how === 'short' || place.how === 'fallback'
      ? t(` (вместо ${place.requested}: в этом пути буквы не из латиницы)`, ` (instead of ${place.requested}: that path contains non-Latin letters)`) : '';
    if (place.how === 'later') {
      fallback = place.fallback;
      add('home', 'INFO', t(`Служебная папка: ${home} – её ещё нет. В пути буквы не из латиницы: первый запуск возьмёт её короткое имя, а ` +
        `если его нет – папку ${place.fallback}`, `Home folder: ${home} – does not exist yet. The path contains non-Latin letters: the first start will use its short name or, ` +
        `if there is none, the folder ${place.fallback}`));
      return;
    }
    if (look(home).state === 'missing') {
      add('home', 'INFO', t(`Служебная папка: ${home}${alias} – её ещё нет, её создаст первый запуск`, `Home folder: ${home}${alias} – does not exist yet, the first start will create it`));
      return;
    }
    const bad = [];
    for (const name of ['', version, 'logs', 'tmp', 'data', 'secrets', 'pg']) {
      const dir = path.join(home, name);
      if (look(dir).state === 'missing') continue;
      // список файлов самой служебной папки, папки версии и secrets запуск не читает: без права на чтение он пройдёт
      const access = paths.writeAccess(dir, d.platform, { list: !['', version, 'secrets'].includes(name) });
      if (access.code || (d.uid >= 0 && access.uid >= 0 && access.uid !== d.uid)) bad.push(access);
    }
    if (bad.length) {
      add('home', 'FAIL', `${t('Служебная папка', 'Home folder')}: ${bad.map((a) => paths.accessReason(a, d.uid)).join('; ')}`,
        paths.accessAdvice(bad.find((a) => a.uid !== d.uid) || bad[0], d.uid, home));
    } else {
      add('home', 'OK', `${t('Служебная папка', 'Home folder')}: ${home}${alias}`);
    }
  });

  const at = (...names) => path.join(home, ...names);
  const saved = readJsonFile(at('stand.json'));
  if (saved.state === 'ok' && !PHASES.includes(saved.data.phase)) saved.state = 'damaged';
  const last = saved.state === 'ok' ? saved.data : {};
  await step('stand', () => {
    if (saved.state === 'denied') {
      add('stand', 'FAIL', t(`Файл ${at('stand.json')} есть, но не читается (${saved.code}): фаза и порты прошлого запуска неизвестны, запуск остановится`,
        `File ${at('stand.json')} exists but cannot be read (${saved.code}): the phase and ports of the previous run are unknown, the start will stop`), own(saved, at('stand.json'), home));
    } else if (saved.state === 'damaged') {
      add('stand', 'WARN', t(`Файл ${at('stand.json')} повреждён: фаза и порты прошлого запуска неизвестны`,
        `File ${at('stand.json')} is damaged: the phase and ports of the previous run are unknown`),
      t('Запустите стенд: он запишет файл заново, базу это не меняет.', 'Start the stand: it will write the file again, the database does not change.'));
    } else if (saved.state === 'ok') {
      add('stand', 'INFO', t(`Прошлый запуск: фаза ${last.phase}, последняя работавшая версия – ${last.last_good_version || 'нет'}`,
        `Previous run: phase ${last.phase}, last working version – ${last.last_good_version || 'none'}`));
    }
  });
  await step('disk', () => {
    const disk = (id, dir, what, extra = '') => {
      const place = existing(dir);
      let free;
      try {
        const s = d.statfs(place);
        free = s.bavail * s.bsize;
      } catch (error) {
        add(id, 'WARN', t(`Свободное место на диске ${what} узнать не удалось (${error.code || error.message})`, `Could not determine the free space on the disk of ${what} (${error.code || error.message})`),
          t('Проверьте сами, что свободно не меньше 2 ГБ.', 'Check yourself that at least 2 GB are free.'));
        return;
      }
      const text = t(`Свободно на диске ${what}: ${gigabytes(free)}, нужно около 2 ГБ${extra}`, `Free space on the disk of ${what}: ${gigabytes(free)}, about 2 GB needed${extra}`);
      if (free >= NEED_BYTES) { add(id, 'OK', text); return; }
      const fix = [t('Освободите место на этом диске.', 'Free up space on this disk.')];
      if (extra) {
        fix.push(t(`Копии базы удалять не советуем: по ним возвращают базу – раздел «Вернуть базу до обновления» на ${GUIDE}`,
          `We do not advise deleting the database copies: they are used to restore the database – see "Restore the database from before the update" at ${GUIDE}`));
      }
      add(id, 'WARN', text, fix);
    };
    const copies = sizeOf(at('pg', 'backups'));
    const extra = copies.bytes || copies.unread
      ? t(`; копии базы в pg/backups – ${gigabytes(copies.bytes)}${copies.unread ? ` (часть не прочитана: ${copies.unread})` : ''}`,
        `; database copies in pg/backups – ${gigabytes(copies.bytes)}${copies.unread ? ` (partly not read: ${copies.unread})` : ''}`) : '';
    disk('disk', home, t('служебной папки', 'the home folder'), extra);
    const uvData = uvDataDir(d.env, d.platform, d.homedir);
    const [one, two] = [look(existing(home)), look(existing(uvData))];
    if (one.state === 'ok' && two.state === 'ok' && one.stat.dev !== two.stat.dev) disk('disk-uv', uvData, t('папки uv', 'the uv folder'));
  });
  await step('code', () => {
    const bound = binding.current(home, saved.data || null);
    if (!bound && saved.state === 'denied') return; // об этом файле уже сказала строка stand
    const codeDir = paths.resolveCodeDir({ override: opts.codeDir || (bound ? bound.path : ''), env: d.env, platform: d.platform, homedir: d.homedir });
    const pinned = !opts.newDatabase && bound; // база привязана к папке кода: другую ей не дать
    const refused = paths.nestedFolders(codeDir, home, d.platform) || (pinned && binding.mismatch(bound, codeDir));
    if (refused) throw refused;
    // папку создаёт, а учебный проект в неё кладёт запуск; проект уже там – писать в неё он не будет
    const access = paths.writeAccess(codeDir, d.platform, { foldersOnly: true });
    if (access.code && look(path.join(codeDir, 'local-triage-demo')).state !== 'ok') {
      const rights = paths.readFailure(access.code) || (access.exists && paths.rightsCommand(access.at, access.code, access.uid, d.uid));
      add('code', 'FAIL', t(`Папкой кода ${codeDir} не воспользоваться: ${paths.accessReason(access, d.uid)}`, `The code folder ${codeDir} cannot be used: ${paths.accessReason(access, d.uid)}`),
        [rights, pinned ? t('База стенда привязана к этой папке кода: верните доступ к ней и запустите стенд снова.', 'The stand database is bound to this code folder: restore access to it and start the stand again.')
          : t('Выберите другую папку кода: npx local-triage --code-dir <папка>', 'Choose another code folder: npx local-triage --code-dir <folder>')].filter(Boolean));
      return;
    }
    try { demoRecord(home, codeDir); } catch (error) { // запуск читает их же, убирая прерванную публикацию примеров
      if (!error.file) throw error;
      const mine = path.dirname(error.file) === home;
      add('code', 'FAIL', t(`Не читается ${error.file} (${error.code}): запуск остановится, не подготовив папку кода`, `${error.file} cannot be read (${error.code}): the start will stop before preparing the code folder`),
        own(error, error.file, mine ? home : path.dirname(error.file)));
      return;
    }
    const margin = paths.pathMargin(codeDir, d.platform);
    if (d.platform !== 'win32') { add('code', 'INFO', `${t('Папка кода', 'Code folder')}: ${margin.path}`); return; }
    const text = t(`Папка кода: ${margin.path}, запас длины пути, знаков: ${margin.margin}`, `Code folder: ${margin.path}, path length margin in characters: ${margin.margin}`);
    if (margin.margin >= 0) add('code', 'INFO', text);
    else {
      add('code', 'WARN', text, t('Путь длинный: часть файлов примеров не откроется без политики LongPathsEnabled. При первом запуске задайте короткую папку ключом --code-dir.',
        'The path is long: some example files will not open without the LongPathsEnabled policy. On the first run set a short folder with --code-dir.'));
    }
  });

  // --- Python
  const installEnv = envs.pythonInstallEnv(os.tmpdir(), d.env); // папки tmp стенда может ещё не быть
  const tools = { run: d.run, which: d.which, platform: d.platform, cwd: workDir(home) };
  const { marker, venv } = python.places(home, version, d.platform);
  const done = readJsonFile(marker); // читается один раз: строки python и python-installed и нужность адресов – по одному ответу
  const plan = { ready: false, installer: 'uv', download: true, managed: true };
  await step('python', async () => {
    if (done.state === 'denied' && !opts.reinstall) plan.unread = t(`отметка об установке Python не прочитана (${done.code})`, `the Python installation mark could not be read (${done.code})`);
    plan.ready = !opts.reinstall && await python.environmentReady({ home, version, requirements: path.join(packageDir, 'npm', 'requirements.txt'), env: installEnv, deps: tools, mark: done.data || null });
    const uv = await python.findUv(home, installEnv, tools);
    const system = await python.findSystemPython(installEnv, tools, { all: Boolean(uv) });
    plan.installer = !uv && system.file ? 'pip' : 'uv';
    plan.download = !uv && !system.file;
    const bundle = await managedPython(path.join(uvDataDir(d.env, d.platform, d.homedir), 'python'));
    // uv возьмёт и системный Python без venv и ensurepip: свой он скачает, только если не хватает модулей самого Python
    const incomplete = system.rejected.filter((r) => python.lacksForUv(r).length);
    const usable = Boolean(system.file) || system.rejected.length > incomplete.length;
    // нашлись и годный, и неполный: uv ищет в своём порядке, а после неполного скачивает свой – какой возьмёт, не известно
    const unsure = plan.installer === 'uv' && usable && incomplete.length > 0 && !bundle.found;
    const folder = plan.installer === 'uv' && Boolean(bundle.bad) || (!usable || unsure) && Boolean(bundle.code);
    const mixed = unsure && !folder;
    plan.managed = !usable && !bundle.found && !bundle.code && !bundle.bad;
    if (folder) plan.unseen = bundle.bad ? bundle.bad.short : t(`папка ${bundle.dir} не читается (${bundle.code})`, `folder ${bundle.dir} cannot be read (${bundle.code})`);
    else if (mixed) {
      const which = `${incomplete[0].file} (${python.lacks({ ...incomplete[0], missing: python.lacksForUv(incomplete[0]) })})`;
      plan.unseen = t(`uv может взять неполный Python ${which} и тогда скачает свой`, `uv may pick the incomplete Python ${which} and then download its own`);
    }
    const refused = system.rejected.map((r) => ({ ...r, missing: uv ? python.lacksForUv(r) : r.missing })).filter((r) => r.missing.length)
      .map((r) => ` ${t(`Системный Python ${r.file} не подходит: ${python.lacks(r)}.`, `The system Python ${r.file} is not suitable: ${python.lacks(r)}.`)}`).join('');
    if (plan.ready) {
      add('python', 'INFO', t('Python: окружение этой версии стенда уже стоит', 'Python: the environment of this stand version is already installed'));
    } else if (plan.unread) {
      add('python', 'INFO', t(`Python: стоит ли уже окружение этой версии стенда, не установлено: ${plan.unread}`, `Python: whether the environment of this stand version is already installed is not known: ${plan.unread}`));
    } else if (uv) {
      const choice = mixed ? t(' Найден и подходящий. Какой возьмёт uv, не установлено: после неполного он скачает свой Python 3.12.',
        ' A suitable one was also found. Which one uv will pick is not known: after the incomplete one it will download its own Python 3.12.') : '';
      add('python', 'INFO', t(`Python поставит uv ${uv.version} (${uv.file})${plan.managed ? ', сам Python 3.12 он скачает' : ''}.${refused}${choice}`,
        `Python will be installed by uv ${uv.version} (${uv.file})${plan.managed ? ', which will download Python 3.12' : ''}.${refused}${choice}`));
    } else if (system.file) {
      add('python', 'INFO', t(`Окружение соберёт системный Python 3.12: ${system.file}`, `The environment will be built with the system Python 3.12: ${system.file}`));
    } else {
      const absent = python.installerMissing(installEnv, tools);
      const choice = mixed ? t('; скачает ли uv и Python, не установлено', '; whether uv will also download Python is not known') : '';
      const text = t(`Подходящего Python 3.12 и uv нет.${refused} Запуск скачает uv установщиком${plan.managed ? ', а uv – Python' : ''}${choice}`, `No suitable Python 3.12 and no uv found.${refused} The start will download uv with its installer${plan.managed ? ', and uv will download Python' : ''}${choice}`);
      if (absent.length) add('python', 'FAIL', `${text}. ${t(`Запустить установщик нечем: нет ${absent.join(', ')}`, `The installer cannot run: ${absent.join(', ')} not found`)}`, python.installerHint(d.platform));
      else add('python', 'INFO', text);
    }
    if (!folder || plan.ready || plan.unread) return;
    if (bundle.bad) add('python-managed', 'WARN', bundle.bad.text, bundle.bad.fix);
    else if (bundle.code === 'ENOTDIR') {
      const { what, fix } = notFolder(bundle.dir);
      add('python-managed', 'WARN', t(`${what}: скачает ли uv Python ${python.PYTHON}, не установлено`, `${what}: whether uv will download Python ${python.PYTHON} is not known`), fix);
    } else {
      const rights = paths.readFailure(bundle.code) || paths.rightsCommand(bundle.dir, bundle.code, look(bundle.dir).uid, d.uid); // без совета про --home: папка не стенда
      add('python-managed', 'WARN', t(`Папка ${bundle.dir}, куда uv ставит Python, не читается (${bundle.code}): скачает ли он Python ${python.PYTHON}, не установлено`,
        `Folder ${bundle.dir}, where uv installs Python, cannot be read (${bundle.code}): whether it will download Python ${python.PYTHON} is not known`),
      rights || t('Верните себе право на чтение этой папки.', 'Restore your permission to read this folder.'));
    }
  });
  // закрытую отметку, которую запуск не читает (replaced), он заменит; папку на её месте файлом не заменить
  const stops = (seen, replaced = opts.reinstall) => seen.state === 'denied' && (seen.code === 'EISDIR' || !replaced);
  await step('app-root', () => { // как syncAppRoot: отметка читается, только когда сама копия есть и её не собирают заново
    const { base } = python.places(home, version, d.platform);
    const [copy, mark] = [path.join(base, 'app-root'), path.join(base, 'app-root.json')];
    const there = look(copy);
    if (there.state === 'denied') {
      add('app-root', 'FAIL', t(`Копия приложения ${copy} не читается (${there.code})`, `The app copy ${copy} cannot be read (${there.code})`), own(there, copy, home));
      return;
    }
    const seen = readFile(mark);
    if (!stops(seen, opts.reinstall || there.state === 'missing')) return;
    add('app-root', 'FAIL', t(`Отметка о копии приложения ${mark} не читается (${seen.code})`, `The app copy mark ${mark} cannot be read (${seen.code})`), own(seen, mark, home));
  });
  await step('python-installed', () => {
    if (done.state === 'missing') return;
    if (done.state !== 'ok') {
      add('python-installed', stops(done) ? 'FAIL' : 'WARN', t(`Отметка об установке Python ${marker} ${done.state === 'denied' ? `не читается (${done.code})` : 'повреждена'}`,
        `The Python installation mark ${marker} ${done.state === 'denied' ? `cannot be read (${done.code})` : 'is damaged'}`),
      done.state === 'denied' ? own(done, marker, home) : t('Запустите стенд: он соберёт окружение заново.', 'Start the stand: it will rebuild the environment.'));
      return;
    }
    const cfg = readFile(path.join(venv, 'pyvenv.cfg'));
    const base = cfg.state === 'ok' ? (/^home\s*=\s*(.*)$/m.exec(cfg.data) || ['', ''])[1].trim() : `${t('pyvenv.cfg не прочитан', 'pyvenv.cfg not read')} (${cfg.code})`;
    const { via, uv, base_python: basePython } = done.data;
    add('python-installed', 'INFO', `${t('Окружение Python собрано через', 'The Python environment was built with')} ${uv && uv.path ? `uv ${uv.version} (${uv.path})` : via || '?'}` +
      `${basePython ? `, ${t('на Python', 'on Python')} ${basePython}` : ''}; ${t('папка базового Python', 'base Python folder')} – ${base}`);
  });

  // --- PostgreSQL
  let native = '';
  const binDir = at('pg', `bin-${pg.PG_RELEASE}`);
  let copied = false;
  let whole = null;
  const complete = () => { // сверка копии с пакетом – одна на обе строки
    if (whole === null) whole = pg.binariesComplete(native, binDir);
    return whole;
  };
  await step('pg-package', () => {
    try {
      native = pg.nativeDir(packageDir, d.platform, d.arch);
    } catch (error) {
      if (!(error instanceof paths.StandError)) throw error;
      add('pg-package', 'FAIL', error.what || error.message, error.at ? packageRights(error.at) : error.fix ||
        t('Поставьте стенд на компьютер с Windows или Linux на процессоре x64.', 'Install the stand on a computer with Windows or Linux on an x64 processor.'));
      return;
    }
    const { absent, shut, damaged } = missingBinaries(native, d.platform);
    const closed = shut.filter(([, code]) => !paths.readFailure(code));
    if (absent.length || shut.length || damaged) {
      const what = [];
      const fix = [];
      if (absent.length) what.push(t(`нет файлов: ${absent.join(', ')}`, `lacks files: ${absent.join(', ')}`));
      if (damaged) what.push(t('повреждён pg-symlinks.json', 'has a damaged pg-symlinks.json'));
      if (shut.length) {
        what.push(unreadFiles(shut));
        if (closed.length) fix.push(...packageRights(native));
        else fix.push(paths.readFailure(shut[0][1]));
      }
      if (absent.length || damaged) fix.push(again());
      // полную копию запуск не пересобирает и закрытый файл пакета не читает
      const spare = !absent.length && !damaged && !opts.reinstall && complete();
      add('pg-package', spare ? 'WARN' : 'FAIL', `${t('В пакете PostgreSQL', 'The PostgreSQL package')} ${native} ${what.join(t('; ', ' and '))}${spare
        ? t('. Программы уже скопированы в служебную папку: запуску это не мешает, но собрать копию заново (--reinstall) не получится',
          '. The programs are already copied to the home folder: this does not prevent the stand from starting, but the copy cannot be rebuilt (--reinstall)') : ''}`, fix);
    } else {
      add('pg-package', 'OK', t(`Пакет PostgreSQL ${pg.PG_RELEASE} на месте: ${native}`, `The PostgreSQL ${pg.PG_RELEASE} package is in place: ${native}`));
    }
  });
  const pgEnv = envs.pgToolEnv(os.tmpdir(), d.env, d.platform);
  await step('pg-run', async () => {
    const seen = look(binDir);
    if (seen.state === 'denied') {
      add('pg-run', 'FAIL', t(`Папка программ PostgreSQL ${binDir} не читается (${seen.code})`, `The PostgreSQL programs folder ${binDir} cannot be read (${seen.code})`), own(seen, binDir, home));
      return;
    }
    copied = seen.state === 'ok' && Boolean(native) && complete();
    const later = t('Программы PostgreSQL скопирует запуск стенда, проверка – после него', 'The stand start will copy the PostgreSQL programs, check again after that');
    if (!copied) {
      add('pg-run', 'INFO', seen.state === 'ok' && native
        ? t('Копия программ PostgreSQL в служебной папке неполная: запуск соберёт её заново, проверка – после него', 'The copy of the PostgreSQL programs in the home folder is incomplete: the start will rebuild it, check again after that')
        : later);
      return;
    }
    const broken = [];
    for (const name of PG_TOOLS) {
      const r = await d.run(pg.exe(binDir, name, d.platform), ['--version'], { env: pgEnv, cwd: binDir, timeoutMs: 30000 });
      if (r.code !== 0) broken.push(`${name}: ${t('код', 'code')} ${r.code}, ${tail(r.stderr || r.stdout, 4) || (r.error && r.error.message) || t('вывода нет', 'no output')}`);
    }
    if (broken.length && opts.reinstall && !pg.binariesComplete(native, binDir, { exact: d.platform })) {
      add('pg-run', 'INFO', later); // повреждена сама копия: --reinstall её заменит
    } else if (broken.length) {
      add('pg-run', 'FAIL', t(`Программы PostgreSQL не запускаются. ${broken.join('; ')}`, `The PostgreSQL programs do not start. ${broken.join('; ')}`),
        opts.reinstall ? t('Копия совпадает с пакетом, --reinstall этого не исправит. Покажите этот вывод преподавателю.', 'The copy matches the package, --reinstall will not fix this. Show this output to your teacher.')
          : t('Соберите копию заново: npx local-triage --reinstall. Не помогло – покажите этот вывод преподавателю.', 'Rebuild the copy: npx local-triage --reinstall. If it does not help, show this output to your teacher.'));
    } else {
      add('pg-run', 'OK', t('Программы PostgreSQL запускаются', 'The PostgreSQL programs start'));
    }
  });
  const dataDir = at('pg', 'data');
  const data = look(dataDir);
  let base = data.state === 'missing' ? '' : dataDir; // каталог, с которым PostgreSQL запустится: прерванное обновление запуск сперва доведёт
  const secret = readFile(at('secrets', 'pg.pw'), null); // читается один раз: строки pg-data и pg-password – по одному ответу
  /** Первая из имеющихся папок, куда запуск не запишет, или undefined. */
  const barred = (folders, options) => folders.filter((dir) => look(dir).state !== 'missing').map((dir) => paths.writeAccess(dir, d.platform, options)).find((access) => access.code);
  /** Что остановит перенос базы при --new-database: папка, куда запуск не запишет, или undefined. Читает то же, что и перенос
   * (cluster.setAside): не прочитано – отказ с именем файла. Переносить нечего – и писать никуда не нужно. */
  const setAsideStop = (backups) => {
    const held = secret.state !== 'missing';
    const { name, pw } = cluster.replacedCopies(backups, Boolean(base), secret.data || null);
    contentOf(path.join(base || dataDir, 'local-triage.version'));
    const into = name && (base || (held && !pw));
    const folders = (base || held || name ? [backups] : []).concat(into ? [path.join(backups, name)] : []);
    return barred(folders);
  };
  await step('pg-data', () => {
    // отказы запуска, где текст не говорит, что делать: каталог базы стенд сам не меняет
    const intact = (check) => {
      try { return check(); } catch (error) {
        if (!(error instanceof paths.StandError) || error.file || error.fix) throw error;
        throw paths.refusal(error.message, t('Покажите этот вывод преподавателю: сам каталог стенд не меняет.', 'Show this output to your teacher: the stand does not change the directory itself.'));
      }
    };
    const plan = intact(() => cluster.recovery(at('pg'), pg.checkMajor));
    if (plan.stuck) throw plan.stuck;
    base = plan.base;
    const back = plan.steps.includes('restore-original'); // база вернётся из pg/backups
    const moves = back || plan.steps.includes('switch'); // папку копий запуск изменит и без --new-database
    let prior = ['ready', 'db-created'].includes(last.phase);
    if (saved.state !== 'ok' || opts.newDatabase || moves) { // запуск читает папку копий и тогда, когда база на месте
      const backups = at('pg', 'backups');
      try {
        const copies = namesIn(backups).length > 0;
        if (saved.state !== 'ok') prior = copies;
        // переносу папки базы хватает права на папки; список файлов папки копий прочитан строкой выше
        const shut = opts.newDatabase ? setAsideStop(backups) : moves && barred([backups], { foldersOnly: true });
        if (shut) {
          add('pg-data', 'FAIL', `${back ? t('Вернуть прежнюю базу из pg/backups запуск не сможет', 'The start will not be able to put the previous database back from pg/backups') : t('Перенести прежнюю базу в pg/backups запуск не сможет', 'The start will not be able to move the previous database to pg/backups')}: ${paths.accessReason(shut, d.uid)}`, paths.accessAdvice(shut, d.uid, home));
          return;
        }
      } catch (error) {
        if (!(error instanceof paths.StandError) || error.fix) throw error;
        if (error.file && error.file !== backups) {
          add('pg-data', 'FAIL', t(`Не читается ${error.file} (${error.code}): перенести прежнюю базу в pg/backups запуск не сможет`,
            `${error.file} cannot be read (${error.code}): the start will not be able to move the previous database to pg/backups`), own(error, error.file, home));
        } else {
          add('pg-data', 'FAIL', t(`Папка прежних копий базы ${backups} не читается (${error.code}): ${saved.state === 'ok' ? (back ? 'вернуть из неё базу запуск не сможет' : 'перенести в неё базу запуск не сможет') : 'запуск не определит, первая это установка или прежняя'}`,
            `The previous database copies folder ${backups} cannot be read (${error.code}): ${saved.state === 'ok' ? (back ? 'the start will not be able to put the database back from there' : 'the start will not be able to move the database there') : 'the start cannot tell a first installation from an existing one'}`), own(error, backups, home));
        }
        return;
      }
    }
    // переносимый каталог PostgreSQL не запускает: владелец и права для других ему не важны
    const used = !opts.newDatabase;
    const places = [...new Set([...(plan.steps.includes('switch') ? [dataDir] : []), ...(base ? [base] : [])])];
    for (const dir of places) {
      const access = paths.writeAccess(dir, d.platform, { foldersOnly: !used || dir !== base }); // уйдёт в копии – читать его не нужно
      if (access.code || (used && dir === base && d.uid >= 0 && access.uid !== d.uid)) {
        add('pg-data', 'FAIL', `${t('Каталог базы', 'Database directory')}: ${paths.accessReason(access, d.uid)}`, paths.accessAdvice(access, d.uid, home));
        return;
      }
    }
    const open = base ? look(base).stat.mode & 0o777 : 0;
    if (used && d.platform !== 'win32' && open & 0o027) { // проверено запуском: 0700 и 0750 PostgreSQL принимает, остальное – нет
      add('pg-data', 'FAIL', t(`Каталог базы ${base} открыт другим пользователям (права ${open.toString(8)}): PostgreSQL с ним не запустится`,
        `Database directory ${base} is open to other users (mode ${open.toString(8)}): PostgreSQL will not start with it`), `chmod 700 ${paths.quoted(base)}`);
      return;
    }
    if (data.state === 'missing') {
      const gone = t(`Стенд здесь уже работал, а каталога базы ${dataDir} нет`, `The stand has already run here, but the database directory ${dataDir} is missing`);
      if (base) {
        add('pg-data', 'WARN', gone, t('Запустите стенд: прерванное обновление он доведёт и вернёт базу на место.', 'Start the stand: it finishes the interrupted update and puts the database back.'));
      } else if (!prior) {
        add('pg-data', 'INFO', t('Базы ещё нет: её создаст первый запуск', 'There is no database yet: the first start will create it'));
      } else if (opts.newDatabase) {
        add('pg-data', 'WARN', gone, t('Запустите стенд с --new-database: он создаст новую базу, прежние копии останутся в pg/backups.', 'Start the stand with --new-database: it creates a new database, the previous copies stay in pg/backups.'));
      } else throw cluster.lost(at('pg'), t(`Каталога базы ${dataDir} нет.`, `Database directory ${dataDir} is missing.`));
      return;
    }
    intact(() => pg.checkCluster(base));
    add('pg-data', 'OK', `${t('Каталог базы на месте', 'The database directory is in place')}: ${dataDir}`);
  });
  await step('pg-password', () => { // строка есть, только когда запуск из-за файла пароля откажет
    const problem = pg.passwordProblem(at('secrets'), { needed: Boolean(base) && !opts.newDatabase, uid: d.uid, got: secret });
    if (problem) throw problem;
  });
  await step('pg-hba', () => {
    if (opts.newDatabase || look(base).state !== 'ok') return; // новая база получит свой файл
    const file = path.join(base, 'pg_hba.conf');
    const got = readFile(file);
    if (got.state === 'denied') {
      add('pg-hba', 'FAIL', t(`Файл ${file} не читается (${got.code}): PostgreSQL с ним не запустится`, `File ${file} cannot be read (${got.code}): PostgreSQL will not start with it`), own(got, file, home));
      return;
    }
    if (got.state === 'missing') {
      add('pg-hba', 'FAIL', t(`Файла ${file} нет: PostgreSQL без него не запустится`, `File ${file} is missing: PostgreSQL will not start without it`),
        t('Верните файл из копии служебной папки или покажите этот вывод преподавателю.', 'Restore the file from a copy of the home folder or show this output to your teacher.'));
      return;
    }
    const records = loopbackRecords(got.data);
    const odd = records.filter((r) => r.method !== 'scram-sha-256');
    const none = records.every((r) => r.replication) ? t('В pg_hba.conf нет записи для 127.0.0.1: стенд не войдёт в базу', 'pg_hba.conf has no record for 127.0.0.1: the stand cannot log in to the database') : '';
    const repair = t(`Верните в ${file} для 127.0.0.1 метод scram-sha-256 и перезапустите стенд.`, `Set the method for 127.0.0.1 in ${file} back to scram-sha-256 and restart the stand.`);
    if (odd.length) {
      add('pg-hba', 'WARN', `${none ? `${none}. ` : ''}${t(`Вход в базу с 127.0.0.1 изменён: ${odd.map((r) => `строка ${r.line} – ${r.method}`).join(', ')}`, `Database login from 127.0.0.1 was changed: ${odd.map((r) => `line ${r.line} – ${r.method}`).join(', ')}`)}`, repair);
    } else if (none) {
      add('pg-hba', 'WARN', none, repair);
    } else {
      add('pg-hba', 'OK', t('Вход в базу с 127.0.0.1 – по паролю (scram-sha-256)', 'Database login from 127.0.0.1 uses the password (scram-sha-256)'));
    }
  });
  let basePort = last.pg_port; // на каком порту запуск поднимет базу или найдёт её работающей
  await step('pg-pid', async () => {
    const pf = data.state === 'ok' ? pidFile(dataDir) : null;
    if (!pf) return;
    const file = path.join(dataDir, 'postmaster.pid');
    if (pf.unreadable) {
      add('pg-pid', 'WARN', t(`Файл ${file} не читается (${pf.code}): работает ли PostgreSQL, не установлено`, `File ${file} cannot be read (${pf.code}): whether PostgreSQL is running is not known`),
        own({ code: pf.code, uid: look(file).uid }, file, home));
      return;
    }
    if (!copied) {
      add('pg-pid', 'INFO', t('postmaster.pid на месте, а программ PostgreSQL для проверки ещё нет: процесс проверит запуск', 'postmaster.pid is in place, but there are no PostgreSQL programs to check it yet: the start will check the process'));
      return;
    }
    const st = await d.run(pg.exe(binDir, 'pg_ctl', d.platform), pg.statusArgs(dataDir), { env: pgEnv, cwd: binDir, timeoutMs: 60000 });
    if (st.code === 3) {
      add('pg-pid', 'INFO', t('postmaster.pid остался от прошлого запуска: PostgreSQL снимет его сам', 'postmaster.pid remained from the previous run: PostgreSQL will remove it by itself'));
      return;
    }
    if (st.code !== 0) {
      add('pg-pid', 'WARN', t(`pg_ctl status ответил кодом ${st.code}: состояние PostgreSQL неизвестно. ${tail(st.stderr || st.stdout, 3)}`, `pg_ctl status answered with code ${st.code}: the PostgreSQL state is unknown. ${tail(st.stderr || st.stdout, 3)}`),
        t('Если стенд не запустится, покажите этот вывод преподавателю.', 'If the stand does not start, show this output to your teacher.'));
      return;
    }
    // ответ порта не говорит, чей это сервер: каталог по SQL сверяет только запуск (npm/lib/server.js)
    const port = pf.port || last.pg_port;
    const about = pf.pid ? t(`Процесс ${pf.pid} из postmaster.pid есть`, `Process ${pf.pid} from postmaster.pid exists`)
      : t('pg_ctl status видит процесс PostgreSQL, номера которого в postmaster.pid уже нет', 'pg_ctl status reports a PostgreSQL process whose number is no longer in postmaster.pid');
    if (port && await d.portAnswers(port)) {
      basePort = port;
      add('pg-pid', 'INFO', t(`${about}, порт ${port} отвечает: похоже, PostgreSQL стенда уже работает. Его ли это сервер, проверит запуск`,
        `${about} and port ${port} answers: the stand PostgreSQL seems to be already running. The start will check whether it is the stand server`));
    } else if (last.pg_port && last.pg_port !== port && await d.portAnswers(last.pg_port)) {
      add('pg-pid', 'WARN', t(`${about}, но его порт ${port} не отвечает. Отвечает порт ${last.pg_port} прошлого запуска, чей это сервер – не подтверждено`,
        `${about}, but its port ${port} does not answer. Port ${last.pg_port} of the previous run answers, whose server it is has not been confirmed`),
      t(`Посмотрите, ${pf.pid ? `что за процесс ${pf.pid} и ` : ''}какая программа держит порт ${last.pg_port}. Если стенд не запустится, покажите этот вывод преподавателю.`,
        `Check ${pf.pid ? `what process ${pf.pid} is and ` : ''}which program uses port ${last.pg_port}. If the stand does not start, show this output to your teacher.`));
    } else {
      add('pg-pid', 'WARN', ...staleText(dataDir, pf.pid));
    }
  });

  // --- порты
  // служебный порт зависит от папки; какую из двух возьмёт первый запуск, до него бывает неизвестно
  const locks = (fallback ? [home, fallback] : [home]).map((dir) => ({ dir, port: paths.lockPortOf(dir, d.platform) }));
  const ifDir = (dir) => (fallback ? t(` (если запуск возьмёт папку ${dir})`, ` (if the start uses the folder ${dir})`) : '');
  let running = null; // ответ стенда с этой служебной папкой в другом окне
  let serving = 0; // порт, на котором его приложение работает сейчас: после сбоя прежний app_port в ответе остаётся
  await step('service-port', async () => {
    const lockWhat = (port) => `${t('Служебный порт', 'Service port')} ${port}`;
    /** Почему запуск с этой папкой откажет: [причина, что сделать]; undefined – порт свободен или его держит стенд этой папки. */
    const refusal = async (port, dir, other) => {
      const taken = [t('порт занят другой программой', 'the port is used by another program'), ports.TEXT.foreign(port)];
      if (other.state === 'foreign') return taken;
      if (other.state === 'free') { // никто не отвечает – ещё не свободен: занять порт пробуют так же, как запуск
        const code = await d.takeError(port);
        if (code === 'EADDRINUSE') return taken;
        return code ? [t(`занять порт нельзя (${code})`, `the port cannot be taken (${code})`), ports.TEXT.refused(port, code, d.platform)] : undefined;
      }
      if (other.state === 'busy' || paths.canonical(other.status.home || '', d.platform) === paths.canonical(dir, d.platform)) return undefined;
      return [t(`порт занят стендом с другой служебной папкой (${other.status.home})`, `the port is used by a stand with a different home folder (${other.status.home})`), ports.TEXT.otherHome(port, other.status.home)];
    };
    const seen = [];
    for (const { dir, port } of locks) {
      const other = await d.status(port);
      seen.push({ dir, port, other, no: await refusal(port, dir, other) });
    }
    const shut = seen.filter((s) => s.no);
    for (const { dir, port, no } of shut) add('service-port', shut.length === seen.length ? 'FAIL' : 'WARN', `${lockWhat(port)}${ifDir(dir)}: ${no[0]}`, no[1]);
    const busy = seen.filter((s) => s.other.state === 'busy');
    for (const { dir, port } of busy) add('service-port', 'INFO', `${fallback ? `${lockWhat(port)}${ifDir(dir)}: ` : ''}${ports.TEXT.busy(port)}`);
    if (shut.length || busy.length) return;
    const [{ port: lockPort, other }] = seen;
    const what = lockWhat(lockPort);
    if (other.state === 'free') add('service-port', 'OK', `${what} ${t('свободен', 'is free')}`);
    else {
      running = other.status;
      const phase = running.stopping ? 'stopping' : running.phase;
      if (phase === 'ready') serving = running.app_port;
      const same = running.version === version && running.mode === (opts.local ? 'local-only' : 'external');
      const differs = same ? '' : `. ${ports.TEXT.otherVersion(running)}`;
      if (phase === 'failed') {
        const why = String(running.message || '').split('\n')[0] || t('причина – в том окне', 'see the reason in that window');
        add('service-port', 'WARN', `${what}: ${t('стенд открыт в другом окне, но не работает', 'the stand is open in another window but is not running')} – ${why}${differs}`,
          t('Закройте окно того стенда и запустите его снова.', 'Close the window of that stand and start it again.'));
        return;
      }
      const now = { ready: t('стенд уже работает в другом окне', 'the stand is already running in another window'),
        stopping: t('стенд в другом окне останавливается', 'the stand in another window is stopping'),
        restarting: t('стенд в другом окне перезапускает приложение', 'the stand in another window is restarting the app'),
        installing: t('стенд в другом окне ещё устанавливается', 'the stand in another window is still installing') }[phase]
        || t('стенд в другом окне запускается', 'the stand in another window is starting');
      add('service-port', 'INFO', `${what}: ${now}${differs}`);
    }
  });
  await step('ports', async () => {
    /** Порт сейчас: '' – свободен, 'EADDRINUSE' – занят, иначе код отказа. Один номер проверяется один раз. */
    const seen = new Map();
    const now = async (port) => {
      if (!seen.has(port)) seen.set(port, (await d.portAnswers(port)) ? 'EADDRINUSE' : await d.takeError(port));
      return seen.get(port);
    };
    const shut = (code) => t(`занять его нельзя (${code})`, `cannot be taken (${code})`);
    if (last.pg_port) {
      const code = await now(last.pg_port);
      const busy = code === 'EADDRINUSE';
      add('port-db', 'INFO', `${t(`Порт базы в прошлом запуске – ${last.pg_port}, сейчас`, `Database port of the previous run – ${last.pg_port}, now`)} ${busy ? t('занят', 'busy')
        : code ? `${shut(code)}${t(': стенд возьмёт другой', ': the stand will take another one')}` : t('свободен', 'free')}` +
        `${busy && !running ? t('. Чей это процесс, разберёт запуск: к своему серверу стенд подключится, рядом с чужой программой возьмёт другой порт, а при другом PostgreSQL откажет',
          '. The start will find out whose process it is: the stand connects to its own server, takes another port next to another program, and refuses if it is a different PostgreSQL') : ''}`);
    }
    // стенд в другом окне открыт, но не готов: занятый порт может держать и его приложение, и другая программа
    const unknown = t('занят, а приложение стенда в другом окне сейчас не готово: чей это процесс, не установлено', 'busy, while the app of the stand in another window is not ready: whose process it is is not known');
    if (last.app_port) {
      const next = opts.port ? '' : t(': стенд возьмёт следующий свободный', ': the stand will take the next free one'); // с --port порт не меняется
      const code = serving ? '' : await now(last.app_port);
      const text = serving && serving !== last.app_port
        ? t(`Порт приложения в прошлом запуске – ${last.app_port}, работающий стенд отвечает на ${serving}`, `App port of the previous run – ${last.app_port}, the running stand answers on ${serving}`)
        : `${t(`Порт приложения в прошлом запуске – ${last.app_port}, сейчас`, `App port of the previous run – ${last.app_port}, now`)} ${serving ? t('на нём работает стенд', 'used by the running stand')
          : !code ? t('свободен', 'free') : code !== 'EADDRINUSE' ? `${shut(code)}${next}`
            : running ? unknown : `${t('занят', 'busy')}${next}`}`;
      add('port-app', 'INFO', text);
    }
    const port = opts.port || APP_PORT_FIRST;
    const what = `${t('Порт приложения', 'App port')} ${port}`;
    const lock = locks.find((l) => l.port === port); // только с --port: ряд с 8765 до служебных портов не доходит
    if (serving === port) add('port-next', 'INFO', `${what} ${t('занят этим же стендом', 'is used by this stand')}`);
    else if (serving && opts.port) {
      add('port-next', 'WARN', t(`Стенд в другом окне работает на порту ${serving}, а --port ${port} действует только при новом запуске`,
        `The stand in the other window runs on port ${serving}, and --port ${port} applies only to a new start`),
      t('Закройте окно стенда и запустите команду снова или уберите --port.', 'Close the stand window and run the command again, or remove --port.'));
    } else if (lock) {
      add('port-next', 'WARN', `${what}${ifDir(lock.dir)}: ${t('это служебный порт самого стенда, и с ключом --port стенд не запустится', 'this is the service port of the stand itself, and with --port the stand will not start')}`,
        t('Выберите другой порт или запустите стенд без --port.', 'Choose another port or start the stand without --port.'));
    } else if (port === basePort && !opts.newDatabase && !running && ['', 'EADDRINUSE'].includes(await now(port))) { // база запускается первой и займёт его
      const own = t('это порт базы стенда', 'this is the database port of the stand');
      if (opts.port) {
        add('port-next', 'WARN', `${what}: ${own}${t(', и с ключом --port стенд не запустится', ', and with --port the stand will not start')}`,
          t('Выберите другой порт или запустите стенд без --port.', 'Choose another port or start the stand without --port.'));
      } else add('port-next', 'INFO', `${what}: ${own}${t(', стенд возьмёт следующий свободный', ', the stand will take the next free one')}`);
    } else if (!(await now(port))) add('port-next', 'INFO', `${what} ${t('свободен', 'is free')}`);
    else if (await now(port) !== 'EADDRINUSE') {
      const code = await now(port);
      if (opts.port) {
        add('port-next', 'WARN', `${what}: ${t(`занять порт нельзя (${code}), и с ключом --port стенд не запустится`, `the port cannot be taken (${code}), and with --port the stand will not start`)}`,
          t('Выберите другой порт или запустите стенд без --port.', 'Choose another port or start the stand without --port.'));
      } else add('port-next', 'INFO', `${what}: ${t(`занять порт нельзя (${code}), стенд возьмёт следующий свободный`, `the port cannot be taken (${code}), the stand will take the next free one`)}`);
    } else if (running && !serving) {
      add('port-next', opts.port ? 'WARN' : 'INFO', `${what}: ${unknown}`, opts.port ? t('Дождитесь, пока стенд в другом окне запустится, или закройте его окно. Если порт и после этого занят, освободите его, выберите другой или запустите стенд без --port.',
        'Wait until the stand in the other window starts, or close its window. If the port is still busy after that, free it, choose another one or start the stand without --port.') : []);
    } else if (opts.port) {
      add('port-next', 'WARN', `${what} ${t('занят другой программой, и с ключом --port стенд не запустится', 'is used by another program, and with --port the stand will not start')}`,
        t('Освободите порт, выберите другой или запустите стенд без --port.', 'Free the port, choose another one or start the stand without --port.'));
    } else add('port-next', 'INFO', `${what} ${t('занят: стенд возьмёт следующий свободный', 'is busy: the stand will take the next free one')}`);
  });

  // --- журнал
  await step('log', () => {
    const dir = at('logs');
    let names;
    try { names = fs.readdirSync(dir); } catch (error) {
      if (error.code === 'ENOENT') return;
      add('log', 'WARN', t(`Папка журналов ${dir} не читается (${error.code})`, `The logs folder ${dir} cannot be read (${error.code})`), own({ code: error.code, uid: look(dir).uid }, dir, home));
      return;
    }
    const name = names.filter((n) => /^supervisor-[\d-]+\.log$/.test(n)).sort().pop();
    if (!name) { add('log', 'INFO', t(`Журналов запуска в ${dir} нет`, `There are no start logs in ${dir}`)); return; }
    const file = path.join(dir, name);
    const got = readFile(file);
    if (got.state !== 'ok') {
      add('log', 'WARN', t(`Журнал ${file} не читается (${got.code})`, `Log ${file} cannot be read (${got.code})`), own(got, file, home));
      return;
    }
    const found = [...got.data.matchAll(/^\S+ фаза: (\S+)(?: – (.*))?$/gm)].pop();
    add('log', 'INFO', `${t('Последний журнал', 'Latest log')}: ${file}, ${found
      ? `${t('последняя фаза', 'last phase')} – ${found[1]}${found[2] ? `: ${found[2]}` : ''}` : t('записи о фазе в нём нет', 'it has no phase record')}`);
  });

  // --- модель и сеть
  await step('ollama', async () => {
    const got = await d.ollama();
    if (got.version) {
      add('ollama', 'INFO', t(`Ollama на этом компьютере отвечает (версия ${got.version}).${opts.local ? ' Внешние провайдеры выключены (--local-only).' : ''}`,
        `Ollama on this computer responds (version ${got.version}).${opts.local ? ' External providers are disabled (--local-only).' : ''}`));
    } else if (got.status) {
      add('ollama', 'INFO', t(`На порту 11434 отвечает не Ollama (HTTP ${got.status}).`, `Something other than Ollama responds on port 11434 (HTTP ${got.status}).`));
    } else {
      add('ollama', 'INFO', t('Ollama на этом компьютере (127.0.0.1:11434) не отвечает. ' + (opts.local
        ? 'Внешние провайдеры выключены (--local-only); остаются серверы моделей в локальной сети с подтверждённым адресом.'
        : 'Серверы моделей в локальной сети и внешние провайдеры – по настройкам профиля.'),
      'Ollama on this computer (127.0.0.1:11434) does not respond. ' + (opts.local
        ? 'External providers are disabled (--local-only); model servers on the local network with a confirmed address remain.'
        : 'Model servers on the local network and external providers – according to the profile settings.')));
    }
  });
  await step('network', async () => {
    const pip = network.pipSettings(d.pipFiles || network.pipFiles(installEnv, d.platform));
    const route = network.installRoutes(plan.installer, installEnv, d.platform, pip);
    const download = route.setup === route.releases && route.setup === route.builds ? t(`скачивание uv и Python – ${route.setup}`, `uv and Python downloads – ${route.setup}`)
      : route.setup === route.releases ? t(`установщик и выпуски uv – ${route.setup}; сборки Python – ${route.builds}`, `the uv installer and releases – ${route.setup}; Python builds – ${route.builds}`)
      : route.releases !== route.builds ? t(`установщик uv – ${route.setup}; выпуски uv – ${route.releases}; сборки Python – ${route.builds}`, `the uv installer – ${route.setup}; uv releases – ${route.releases}; Python builds – ${route.builds}`)
      : t(`установщик uv – ${route.setup}; выпуски uv и сборки Python – ${route.builds}`, `the uv installer – ${route.setup}; uv releases and Python builds – ${route.builds}`);
    add('network', 'INFO', `${t(`Выход в интернет: ${download}; пакеты Python – ${route.index}; примеры и провайдер модели – всегда напрямую`,
      `Internet access: ${download}; Python packages – ${route.index}; examples and the model provider – always directly`)}` +
      `${opts.network ? '' : t('. Адреса не проверялись: npx local-triage --doctor --network', '. The addresses were not checked: npx local-triage --doctor --network')}`);
    if (!opts.network) return;
    const found = await network.check({ plan, env: installEnv, npmEnv: d.env, homedir: d.homedir, platform: d.platform, local: Boolean(opts.local), pip }, d.probe);
    for (const r of found) add(r.id, r.level, r.text, r.fix);
  });
  return rows;

  /** Закрытые файлы пакета стенда или PostgreSQL: вернуть владельца или права. Совета про --home нет: папка не стенда. */
  function packageRights(at) {
    return [paths.rightsCommand(at, 'EACCES', look(at).uid, d.uid) || pg.openPackage()];
  }

  /** Python, который уже поставил сам uv: found – интерпретатор на месте, запускается и полный; code – папка dir есть, но не
   * прочитана; bad – интерпретатор есть, но не годится или проверить его не вышло: {short, text, fix}. Пустая папка с
   * подходящим именем – не Python. Годен ли он, решает python.judge. */
  async function managedPython(top) {
    const none = { dir: top, code: '', bad: null, found: false };
    let names = [];
    try { names = fs.readdirSync(top); } catch (error) {
      return error.code === 'ENOENT' ? none : { ...none, code: error.code || String(error) };
    }
    let result = none;
    for (const name of names.filter((n) => n.startsWith(`cpython-${python.PYTHON}`)).sort()) {
      const dir = path.join(top, name);
      const file = d.platform === 'win32' ? path.join(dir, 'python.exe') : path.join(dir, 'bin', `python${python.PYTHON}`);
      const seen = look(file);
      if (seen.state === 'missing') continue;
      if (seen.state === 'denied') { result = { ...none, dir, code: seen.code }; continue; }
      const { state, why } = python.judge(await python.askPython(file, [], python.STDLIB, installEnv, tools));
      if (state === 'fit') return { ...none, dir, found: true };
      result = { ...none, dir, bad: unsuited(file, dir, state, why) };
    }
    return result;
  }

  function unsuited(file, dir, state, why) {
    if (state === 'unknown') {
      return { short: t(`Python ${file} проверить не удалось (${why})`, `Python ${file} could not be checked (${why})`),
        text: t(`Python ${python.PYTHON}, который поставил uv, проверить не удалось: ${file} (${why}). Исправен ли он, не установлено`,
          `Python ${python.PYTHON} installed by uv could not be checked: ${file} (${why}). Whether it works is not known`),
        fix: t('Запустите проверку ещё раз: npx local-triage --doctor. Если повторится, покажите этот вывод преподавателю.', 'Run the check again: npx local-triage --doctor. If it happens again, show this output to your teacher.') };
    }
    const fix = t(`Удалите папку ${dir}: uv поставит этот Python заново.`, `Delete the folder ${dir}: uv will install this Python again.`);
    if (why) {
      const what = `${file} (${why})`;
      return { short: t(`Python ${what} неполный`, `Python ${what} is incomplete`), text: t(`Python ${python.PYTHON}, который поставил uv, неполный: ${what}. На нём установка может остановиться`,
        `Python ${python.PYTHON} installed by uv is incomplete: ${what}. The installation may stop at it`), fix };
    }
    return { short: t(`Python ${file} не запускается`, `Python ${file} does not start`), text: t(`Python ${python.PYTHON}, который поставил uv, не запускается: ${file}. На нём uv может остановиться`,
      `Python ${python.PYTHON} installed by uv does not start: ${file}. uv may stop at it`), fix };
  }
}

/** Скопируются ли программы PostgreSQL – по тем же шагам, что и pg.installBinaries: читается вся папка native, затем каждая
 * запись pg-symlinks.json заменяет файл ссылкой, даже если обычный файл на месте. absent – чего не будет в копии: нет ни файла,
 * ни ссылки с существующим источником или на их месте не файл; shut – что не прочитано: [имя, код отказа]; damaged – описание
 * ссылок не разобрать. */
function missingBinaries(native, platform) {
  const absent = new Set();
  const tree = pg.packageFiles(native);
  const shut = new Map(tree.shut);
  for (const rel of tree.files) {
    const seen = lookInside(path.join(native, rel));
    if (seen.state === 'denied') shut.set(rel, seen.code);
  }
  const links = pg.packageLinks(native);
  if (links.code) shut.set('pg-symlinks.json', links.code);
  const sources = new Map((links.list || []).map((link) => [link.target, link.source]));
  const notFile = (rel) => absent.add(`${rel} (${t('это не файл', 'not a file')})`);
  const tools = PG_TOOLS.map((name) => path.relative(native, pg.exe(native, name, platform)));
  for (const rel of new Set([...tools, ...sources.keys()])) {
    const own = look(path.join(native, rel));
    if (sources.has(rel) && look(path.join(native, path.dirname(rel))).state === 'missing') { absent.add(rel); continue; } // ссылку негде создать
    if (own.state === 'ok' && !own.stat.isFile()) { notFile(rel); continue; } // и ссылка не поможет: копирование папку не заменит
    let last = rel; // источник ссылки сам бывает ссылкой
    const passed = new Set();
    while (sources.has(last) && !passed.has(last)) { passed.add(last); last = sources.get(last); }
    const real = look(path.join(native, last));
    if (sources.has(last)) absent.add(rel); // ссылки по кругу
    else if (real.state === 'denied') shut.set(last, real.code);
    else if (real.state === 'missing') { if (!links.code) absent.add(rel); } // описание ссылок закрыто – есть ли у программы источник, не установлено
    else if (!real.stat.isFile()) notFile(last);
  }
  return { absent: [...absent], shut: [...shut], damaged: !links.list && !links.code };
}

/** Имена файлов через запятую: первые пять и сколько ещё. */
function some(names) {
  const rest = names.length - 5;
  return `${names.slice(0, 5).join(', ')}${rest > 0 ? t(` и ещё ${rest}`, ` and ${rest} more`) : ''}`;
}

function unreadFiles(shut) {
  const names = some(shut.map(([name, code]) => `${name} (${code})`));
  return t(`не читаются файлы: ${names}`, `has files that cannot be read: ${names}`);
}

function again() {
  return t('Скачайте пакет стенда заново: npm cache npx rm --force, затем снова npx local-triage --doctor',
    'Download the stand package again: npm cache npx rm --force, then npx local-triage --doctor once more');
}

// ---------------------------------------------------------------- вывод

function render(row, color = false) {
  const label = `[${row.level}]`;
  const head = `${color ? `\u001b[${COLOR[row.level]}m${label}\u001b[0m` : label}${' '.repeat(7 - label.length)}`;
  const indent = ' '.repeat(7);
  const lines = String(row.text).split('\n');
  row.fix.flatMap((f) => f.split('\n')).forEach((line, i) => lines.push(`${i ? '  ' : `${t('Что сделать', 'What to do')}: `}${line}`));
  return lines.map((line, i) => (i ? indent : head) + line).join('\n');
}

function summary(rows) {
  const count = Object.fromEntries(LEVELS.map((level) => [level, rows.filter((r) => r.level === level).length]));
  const line = `${t('Итог', 'Total')}: ${LEVELS.map((level) => `${level} – ${count[level]}`).join(', ')}.`;
  if (count.FAIL) return `${line} ${t('Стенд не запустится, пока есть строки FAIL.', 'The stand will not start while there are FAIL lines.')}`;
  return `${line} ${t('Строк FAIL нет: стенд можно запускать', 'No FAIL lines: the stand can be started')}` +
    `${count.WARN ? t(', но сначала посмотрите строки WARN', ', but look at the WARN lines first') : ''}.`;
}

/** Ключ --doctor: строки по мере проверки, итог, код 0 или 1. */
async function runDoctor({ packageDir, pkgVersion, opts, deps }) {
  const color = Boolean(process.stdout.isTTY) && !process.env.NO_COLOR;
  const rows = await diagnose({ packageDir, pkgVersion, opts, deps, emit: (row) => console.log(render(row, color)) });
  console.log(`\n${summary(rows)}`);
  await new Promise((resolve) => process.stdout.write('', resolve)); // вывод в канал на Windows асинхронный
  return rows.some((r) => r.level === 'FAIL') ? 1 : 0;
}

module.exports = { diagnose, runDoctor, render, summary, loopbackRecords, missingBinaries, askOllama, LEVELS };
