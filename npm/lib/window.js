'use strict';
// Окно учебного стенда «Локальный триаж» (ADR-0155). Загружает его npm/cli.js – после проверки Node.js и root.
//
// Это окно – только интерфейс (раздел 3.5 плана): запускает держатель npm/lib/supervisor.js без консоли, печатает его
// ход, открывает браузер и ждёт Ctrl+C. Ctrl+C, закрытие окна или его гибель закрывают stdin держателя, и он сам
// останавливает приложение и PostgreSQL. Второй запуск находит работающий стенд по служебному порту.

const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const readline = require('node:readline');
const { spawn } = require('node:child_process');

const binding = require('./binding');
const { runDoctor } = require('./doctor');
const { getJson } = require('./http');
const paths = require('./paths');
const pg = require('./pg');
const ports = require('./ports');
const { appVersionOf } = require('./version');
const { t, setLang, lang, normalize: normalizeLang } = require('./lang');

const PACKAGE_DIR = path.resolve(__dirname, '..', '..');
const PKG = JSON.parse(fs.readFileSync(path.join(PACKAGE_DIR, 'package.json'), 'utf8'));
const WAIT_INSTALL_MS = 15 * 60000;
const WAIT_START_MS = 2 * 60000;

const HELP_RU = `Учебный стенд «Локальный триаж» ${PKG.version}

  npx local-triage [ключи]

Ключи:
  --port N          порт приложения (по умолчанию первый свободный с 8765)
  --no-open         не открывать браузер
  --home ПАПКА      служебная папка стенда (база, Python, журналы) – отдельная новая папка; другая папка – другой стенд
  --code-dir ПАПКА  папка кода с примерами для IDE (задаётся при первом запуске, потом не меняется)
  --local-only      внешние провайдеры моделей выключены; Ollama и подтверждённые серверы локальной сети остаются
  --new-database    начать с новой базы (прежняя остаётся в pg/backups служебной папки)
  --reinstall       заново поставить окружение Python этой версии
  --lang en|ru      язык окна стенда и интерфейса (по умолчанию английский; или TRIAGE_LANG=ru)
  --where           показать папки стенда и выйти
  --doctor          проверить, встанет ли стенд на этом компьютере, и выйти; на диске ничего не меняется
  --network         вместе с --doctor: проверить и адреса в интернете, которые нужны стенду
  --version         версия стенда
  --help            эта справка`;

const HELP_EN = `Local Triage training stand ${PKG.version}

  npx local-triage [options]

Options:
  --port N          app port (default: the first free port from 8765)
  --no-open         do not open the browser
  --home FOLDER     stand home folder (database, Python, logs) – a separate new folder; another folder is another stand
  --code-dir FOLDER code folder with the examples for your IDE (set on the first run, cannot be changed later)
  --local-only      external model providers are disabled; Ollama and confirmed local network servers remain
  --new-database    start with a new database (the previous one stays in pg/backups of the home folder)
  --reinstall       reinstall the Python environment of this version
  --lang en|ru      language of the stand window and the interface (default: English; also TRIAGE_LANG=ru)
  --where           show the stand folders and exit
  --doctor          check whether the stand can run on this computer and exit; nothing on disk is changed
  --network         together with --doctor: also check the internet addresses the stand needs
  --version         stand version
  --help            this help`;

/** Язык до разбора ключей: и сообщение об ошибке в ключах выходит на выбранном языке. */
function presetLang(argv) {
  for (let i = 0; i < argv.length; i += 1) {
    if (argv[i] === '--lang' && i + 1 < argv.length) setLang(argv[i + 1]);
    else if (argv[i].startsWith('--lang=')) setLang(argv[i].slice('--lang='.length));
  }
}

function parseArgs(argv) {
  const opts = { port: 0, portGiven: false, open: true, home: '', codeDir: '', local: false, newDatabase: false, reinstall: false,
    where: false, doctor: false, network: false, version: false, help: false, lang: '' };
  for (let i = 0; i < argv.length; i += 1) {
    let arg = argv[i];
    let inline = null;
    if (arg.startsWith('--') && arg.includes('=')) [arg, inline] = [arg.slice(0, arg.indexOf('=')), arg.slice(arg.indexOf('=') + 1)];
    const value = () => {
      if (inline !== null) return inline;
      i += 1;
      if (i >= argv.length) throw new paths.StandError(t(`Ключу ${arg} нужно значение.`, `Option ${arg} needs a value.`));
      return argv[i];
    };
    const flag = () => {
      if (inline !== null) throw new paths.StandError(t(`Ключ ${arg} пишется без значения (без «=${inline}»).`,
        `Option ${arg} takes no value (without "=${inline}").`));
      return true;
    };
    const path_ = () => {
      const v = String(value()).trim();
      if (!v) throw new paths.StandError(t(`Ключу ${arg} нужна папка – пустое значение не принимается.`,
        `Option ${arg} needs a folder – an empty value is not accepted.`));
      return v;
    };
    if (arg === '--port') {
      const raw = String(value()).trim();
      opts.portGiven = true;
      opts.port = /^\d+$/.test(raw) ? Number(raw) : NaN;
    }
    else if (arg === '--home') opts.home = path_();
    else if (arg === '--code-dir') opts.codeDir = path_();
    else if (arg === '--lang') {
      const raw = String(value()).trim();
      opts.lang = normalizeLang(raw);
      if (!opts.lang) throw new paths.StandError(t(`--lang: нужен язык en или ru, а не «${raw}».`, `--lang: expected en or ru, not "${raw}".`));
    }
    else if (arg === '--no-open') opts.open = !flag();
    else if (arg === '--local-only') opts.local = flag();
    else if (arg === '--new-database') opts.newDatabase = flag();
    else if (arg === '--reinstall') opts.reinstall = flag();
    else if (arg === '--where') opts.where = flag();
    else if (arg === '--doctor') opts.doctor = flag();
    else if (arg === '--network') opts.network = flag();
    else if (arg === '--version' || arg === '-v') opts.version = flag();
    else if (arg === '--help' || arg === '-h') opts.help = flag();
    else throw new paths.StandError(t(`Неизвестный ключ ${argv[i]}. Список ключей: npx local-triage --help`,
      `Unknown option ${argv[i]}. List of options: npx local-triage --help`));
  }
  if (opts.portGiven && (!Number.isInteger(opts.port) || opts.port < 1024 || opts.port > 65535)) {
    throw new paths.StandError(t('--port: нужен номер порта от 1024 до 65535.', '--port: expected a port number from 1024 to 65535.'));
  }
  if (opts.network && !opts.doctor) {
    throw new paths.StandError(t('Ключ --network работает только вместе с --doctor: npx local-triage --doctor --network.',
      'Option --network works only together with --doctor: npx local-triage --doctor --network.'));
  }
  return opts;
}

const AGAIN = Symbol('again'); // стенд в другом окне закрылся – запуск начинается заново

function openBrowser(url) {
  const [cmd, args] = process.platform === 'win32' ? ['rundll32.exe', ['url.dll,FileProtocolHandler', url]]
    : process.platform === 'darwin' ? ['open', [url]] : ['xdg-open', [url]];
  try {
    const child = spawn(cmd, args, { detached: true, stdio: 'ignore', windowsHide: true });
    child.on('error', () => {});
    child.unref();
  } catch { /* причина: браузер не открылся, адрес печатается отдельно */ }
}

function shouldOpen(opts) {
  return opts.open && !process.env.CI;
}

/** Стенд уже запущен в другом окне: ждать готовности – установку до 15 минут, запуск до 2 минут. Каждый ответ
 * сверяется с тем стендом, которого ждём (служебная папка и идентификатор): владелец порта мог смениться. */
async function waitOther(port, expect) {
  let deadline = Date.now() + WAIT_INSTALL_MS;
  let last = '';
  let closing = Boolean(expect.stopping); // первый ответ уже был «останавливается»
  while (Date.now() < deadline) {
    const now = await ports.settledStatus(port);
    if (now.state === 'busy') continue;
    if (closing && now.state === 'free') return AGAIN; // дождались закрытия – запускаемся сами
    if (now.state !== 'ours' || !sameStand(now.status, expect)) {
      throw new paths.StandError(t('Стенд в другом окне остановился или сменился. Запустите стенд снова.',
        'The stand in the other window stopped or changed. Start the stand again.'));
    }
    const { phase, url, message } = now.status;
    if (phase === 'failed') {
      throw new paths.StandError(t(`Стенд в другом окне не запустился: ${message || 'подробности – в том окне'}.`,
        `The stand in the other window did not start: ${message || 'see the details in that window'}.`));
    }
    // готовность держателя – и ответ самого приложения: база могла пропасть после первой готовности (ревью круга 6)
    const appOk = phase === 'ready' && url && !now.status.stopping &&
      (await getJson(now.status.app_port, '/healthz', 3000).then((r) => r.state === 'ok' && r.data &&
        ['ok', 'hub_write_paused'].includes(r.data.status) &&
        // на порту – приложение именно этого стенда: токен запуска совпадает (ревью круга 10)
        Boolean(now.status.app_token) && r.data.stand && r.data.stand.token === now.status.app_token));
    if (appOk) {
      if (expect.port && now.status.app_port !== expect.port) {
        throw new paths.StandError(t(`Стенд в другом окне работает на порту ${now.status.app_port}, а --port ${expect.port} ` +
          'действует только при новом запуске. Закройте окно стенда и запустите команду снова.',
          `The stand in the other window runs on port ${now.status.app_port}, and --port ${expect.port} ` +
          'applies only to a new start. Close the stand window and run the command again.'));
      }
      return url;
    }
    const shown = now.status.stopping || phase === 'stopping' ? 'stopping' : phase;
    if (shown !== last) {
      const text = { installing: t('Стенд в другом окне ещё устанавливается – жду…', 'The stand in the other window is still installing – waiting…'),
        stopping: t('Стенд в другом окне останавливается – жду, пока он закроется, и запущу его снова…',
          'The stand in the other window is stopping – waiting for it to close, then I will start it again…'),
        restarting: t('Стенд в другом окне перезапускает приложение – жду…', 'The stand in the other window is restarting the app – waiting…') }[shown]
        || t('Стенд в другом окне запускается – жду…', 'The stand in the other window is starting – waiting…');
      console.log(text);
      if (shown !== 'installing') deadline = Math.min(deadline, Date.now() + WAIT_START_MS);
      closing = shown === 'stopping';
      last = shown;
    }
    await new Promise((r) => setTimeout(r, 1000));
  }
  throw new paths.StandError(t('Стенд в другом окне не стал готов вовремя: посмотрите сообщения в том окне.',
    'The stand in the other window did not become ready in time: check the messages in that window.'));
}

async function main() {
  presetLang(process.argv.slice(2));
  const opts = parseArgs(process.argv.slice(2));
  if (opts.lang) setLang(opts.lang);
  if (opts.help) { console.log(t(HELP_RU, HELP_EN)); return 0; }
  if (opts.version) { console.log(PKG.version); return 0; }
  if (opts.doctor) return runDoctor({ packageDir: PACKAGE_DIR, pkgVersion: PKG.version, opts });
  pg.platformPackage(); // Windows на ARM64 и прочие платформы – отказ до установки
  const resolved = paths.resolveHome({ override: opts.home });
  const home = resolved.home;
  // без --code-dir – папка, записанная стендом при первом запуске (раздел 3.2: потом она не меняется)
  // привязку знает кластер, где бы он ни был (pg/data, pg/next, копия переключения), затем stand.json – как у держателя
  const bound = binding.current(home);
  const saved = bound ? bound.path : '';
  const codeDir = paths.resolveCodeDir({ override: opts.codeDir || saved });
  const lockPort = paths.lockPortOf(home);
  if (resolved.how !== 'as-is') {
    console.log(t(`Путь ${resolved.requested} содержит буквы не из латиницы: служебная папка стенда – ${home}.`,
      `Path ${resolved.requested} contains non-Latin letters: the stand home folder is ${home}.`));
  }
  if (opts.where) {
    console.log(t(`Служебная папка: ${home}\nПапка кода: ${codeDir}\nЖурналы: ${path.join(home, 'logs')}`,
      `Home folder: ${home}\nCode folder: ${codeDir}\nLogs: ${path.join(home, 'logs')}`));
    return 0;
  }
  const appVersion = appVersionOf(PKG.version);
  // явной считается только папка из ключа: без него окно присоединяется к папке работающего стенда (круг 7)
  const ctx = { lockPort, home, codeDir, appVersion, opts, explicitCodeDir: Boolean(opts.codeDir) };
  for (let attempt = 0; attempt < 3; attempt += 1) {
    const other = await ports.settledStatus(lockPort);
    const code = other.state === 'free' ? await runHolder(ctx) : await joinOther(other, ctx);
    if (code !== AGAIN) return code;
  }
  console.log(t('Стенд в другом окне несколько раз закрывался и открывался заново. Запустите стенд ещё раз.',
    'The stand in the other window closed and reopened several times. Start the stand once more.'));
  return 1;
}

const SIGNALS = ['SIGINT', 'SIGTERM', 'SIGHUP', 'SIGBREAK'];

async function runHolder(ctx) {
  const { lockPort, home, codeDir, appVersion, opts } = ctx;
  let build = {};
  try { build = JSON.parse(fs.readFileSync(path.join(PACKAGE_DIR, 'npm', 'build.json'), 'utf8')); } catch { build = {}; }
  // язык окна – держателю для его сообщений; приложению – только явно заданный (--lang или TRIAGE_LANG), иначе
  // приложение берёт сохранённую настройку или английский (ADR-0158)
  const appLang = opts.lang || normalizeLang(process.env.TRIAGE_LANG);
  const supervisorOpts = { home, codeDir, packageDir: PACKAGE_DIR, appVersion, lockPort, port: opts.port, local: opts.local,
    newDatabase: opts.newDatabase, reinstall: opts.reinstall, build, lang: lang(), appLang };
  const child = spawn(process.execPath, [path.join(__dirname, 'supervisor.js'), JSON.stringify(supervisorOpts)],
    { cwd: home, detached: true, windowsHide: true, stdio: ['pipe', 'pipe', 'pipe'] });
  child.stdin.on('error', () => {});
  let stopping = false;
  const stop = () => {
    if (stopping) return;
    stopping = true;
    console.log(t('\nОстанавливаю стенд…', '\nStopping the stand…'));
    try { child.stdin.end(); } catch { /* причина: держатель уже вышел – останавливать нечего */ }
  };
  for (const sig of SIGNALS) {
    try { process.on(sig, stop); } catch { /* причина: такого сигнала на этой платформе нет */ }
  }
  readline.createInterface({ input: child.stdout }).on('line', (line) => {
    if (line.startsWith('@@ready ')) {
      const url = line.slice(8).trim();
      if (shouldOpen(opts)) openBrowser(url);
      console.log(t(`\nСтенд открыт: ${url}\nОстановить – Ctrl+C в этом окне или закрыть окно.${os.EOL}`,
        `\nThe stand is open: ${url}\nTo stop it, press Ctrl+C in this window or close the window.${os.EOL}`));
    } else if (!line.startsWith('@@')) {
      console.log(line);
    }
  });
  readline.createInterface({ input: child.stderr }).on('line', (line) => console.error(line));
  const code = await new Promise((resolve) => child.on('exit', (exit) => resolve(exit === null ? 1 : exit)));
  if (code === 3 && !stopping) {
    // два запуска одновременно: служебный порт успел занять другой держатель – ждать его, как при втором запуске;
    // Ctrl+C теперь обычный выход окна: своего стенда здесь нет
    for (const sig of SIGNALS) process.removeListener(sig, stop);
    return joinOther(await ports.settledStatus(lockPort), ctx);
  }
  return code;
}

/** Ответ служебного порта – тот же стенд: папки, версия, режим и идентификатор (на каждом опросе, ревью круга 3). */
function sameCodeDir(s, codeDir) {
  // работающий держатель сообщает физический путь, проверенный при его запуске: перенацеленная ссылка – другая папка
  return s.code_dir_real ? s.code_dir_real === paths.canonical(codeDir) : paths.canonical(s.code_dir || '') === paths.canonical(codeDir);
}

function sameStand(s, expect) {
  return paths.canonical(s.home || '') === paths.canonical(expect.home) && (!expect.id || s.id === expect.id) &&
    s.version === expect.version && s.mode === expect.mode && sameCodeDir(s, expect.codeDir);
}

/** Порт замка уже занят: тот же стенд – дождаться и открыть браузер; другой стенд или программа – сообщение. */
async function joinOther(other, { lockPort, home, codeDir, appVersion, opts, explicitCodeDir }) {
  if (other.state === 'free') return AGAIN; // держатель другого окна только что вышел
  if (other.state === 'busy') {
    console.log(ports.TEXT.busy(lockPort));
    return 1;
  }
  if (other.state === 'ours') {
    const s = other.status;
    const mode = opts.local ? 'local-only' : 'external';
    if (paths.canonical(s.home || '') !== paths.canonical(home)) {
      console.log(ports.TEXT.otherHome(lockPort, s.home));
      return 1;
    }
    if (s.version !== appVersion || s.mode !== mode) {
      console.log(ports.TEXT.otherVersion(s));
      return 1;
    }
    // папку кода выбирает первый запуск: без --code-dir окно присоединяется к той, что у работающего стенда
    const wanted = explicitCodeDir ? codeDir : s.code_dir || codeDir;
    if (!sameCodeDir(s, wanted)) {
      console.log(t(`Папка кода этого стенда – ${s.code_dir}, сменить её нельзя. Запустите стенд без --code-dir; другая папка ` +
        'кода – это другой стенд (ключ --home).',
        `The code folder of this stand is ${s.code_dir}, it cannot be changed. Start the stand without --code-dir; another code ` +
        'folder means another stand (--home).'));
      return 1;
    }
    // --port: пока приложение не поднято (app_port 0), порт сверяется в готовности
    // --port сверяется только в готовности (waitOther): при запуске и перезапуске порт приложения ещё не окончателен
    const unused = [opts.newDatabase && '--new-database', opts.reinstall && '--reinstall'].filter(Boolean);
    if (unused.length) {
      console.log(t(`Стенд уже работает в другом окне, а ${unused.join(', ')} ${unused.length === 1 ? 'действует' : 'действуют'} только при новом запуске. Закройте окно ` +
        'стенда и запустите команду снова.',
        `The stand is already running in another window, and ${unused.join(', ')} ${unused.length === 1 ? 'applies' : 'apply'} only to a new start. Close the stand ` +
        'window and run the command again.'));
      return 1;
    }
    const url = await waitOther(lockPort, { home, id: s.id, version: appVersion, mode, codeDir: wanted,
      stopping: Boolean(s.stopping || s.phase === 'stopping'), port: opts.portGiven ? opts.port : 0 });
    if (url === AGAIN) return AGAIN;
    console.log(t(`Стенд уже работает в другом окне: ${url}`, `The stand is already running in another window: ${url}`));
    if (shouldOpen(opts)) openBrowser(url);
    return 0;
  }
  console.log(ports.TEXT.foreign(lockPort));
  return 1;
}

main().then((code) => process.exit(code), (error) => {
  console.error(error instanceof paths.StandError ? error.message
    : t(`Сбой стенда: ${error && error.stack ? error.stack : error}`, `Stand failure: ${error && error.stack ? error.stack : error}`));
  process.exit(1);
});
