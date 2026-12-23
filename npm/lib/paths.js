'use strict';
// Папки учебного стенда (раздел 3.2 плана): служебная папка с базой, Python и журналами и видимая папка кода.
//
// На Windows путь служебной папки – только ASCII: кириллица в пути ломает initdb при кодовой странице 1252 (проба
// 20.11). Не ASCII – короткое имя 8.3; если и оно не ASCII – запасной корень %SystemDrive%\local-triage-<хеш пути>
// (Д20: у двух разных папок – разные корни); не вышло – отказ с подсказкой --home. Папка кода может быть с
// кириллицей: её читает Python, PostgreSQL к ней не обращается.

const crypto = require('node:crypto');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { spawnSync } = require('node:child_process');
const { t } = require('./lang');

const ASCII = /^[\x20-\x7e]*$/;
const LOCK_PORT_MIN = 49152;
const LOCK_PORT_MAX = 65535;
const MAX_PATH = 259; // без LongPathsEnabled Python на Windows не открывает файл с путём длиннее
const LONGEST_EXAMPLE_PATH = 162; // самый длинный относительный путь среди файлов примеров каталога (Juice Shop)
const EXAMPLE_DIR = 'examples\\juice-shop-0000000\\'; // вид папки примера в папке кода: <id>-<commit7>

class StandError extends Error {}

function isAscii(text) {
  return ASCII.test(text);
}

function defaultHome(env, platform, homedir) {
  if (platform === 'win32') {
    return path.win32.join(env.LOCALAPPDATA || path.win32.join(homedir, 'AppData', 'Local'), 'local-triage');
  }
  const xdg = env.XDG_DATA_HOME;
  return path.posix.join(xdg && path.posix.isAbsolute(xdg) ? xdg : path.posix.join(homedir, '.local', 'share'),
    'local-triage');
}

function defaultCodeDir(env, platform, homedir) {
  return platform === 'win32' ? path.win32.join(env.USERPROFILE || homedir, 'local-triage')
    : path.posix.join(homedir, 'local-triage');
}

function hash8(text) {
  return crypto.createHash('sha256').update(text, 'utf8').digest('hex').slice(0, 8);
}

function fallbackRoot(env, requested) {
  const drive = String(env.SystemDrive || env.SYSTEMDRIVE || 'C:').replace(/[\\/]+$/, '');
  return `${drive}\\local-triage-${hash8(requested.toLowerCase())}`;
}

function shortName(dir) {
  // короткое имя 8.3 существующей папки: cmd раскрывает %~sI; при выключенных 8.3 вернётся длинное имя
  const run = spawnSync(process.env.ComSpec || 'cmd.exe', ['/d', '/c', `for %I in ("${dir}") do @echo %~sI`],
    { windowsVerbatimArguments: true, windowsHide: true, encoding: 'latin1', timeout: 15000 });
  const out = String(run.stdout || '').trim().split(/\r?\n/).pop() || '';
  return run.status === 0 && out ? out : '';
}

function writable(dir) {
  try {
    fs.mkdirSync(dir, { recursive: true });
    const probe = path.join(dir, `.probe-${process.pid}-${crypto.randomBytes(4).toString('hex')}`);
    fs.writeFileSync(probe, 'ok', { flag: 'wx' }); // чужой файл с тем же именем не заменяется
    fs.unlinkSync(probe);
    return true;
  } catch {
    return false;
  }
}

/**
 * Можно ли писать в папку – без единой записи (для --doctor и для текста отказа). Папки ещё нет – проверяется ближайшая
 * существующая выше. Ответ: {at – проверенная папка, exists – она и есть искомая, code – '' или код отказа, uid}.
 * На Windows access() смотрит только атрибут «только чтение», поэтому право спрашивается открытием самой папки на
 * запись: система сверяет список доступа, а в папке ничего не появляется и не меняется. Право создать вложенную папку там
 * отдельное: в корне диска C: оно у обычного пользователя есть, а права на файлы нет. Его достаточно, когда папки ещё нет или
 * в ней появятся только папки (foldersOnly); спрашивает его открытие на чтение с дозаписью (сверено запуском). На Linux и
 * macOS создать в папке файл или папку хватает записи и входа; list – нужен ли запуску и список файлов папки, если она уже есть.
 */
function writeAccess(dir, platform = process.platform, { foldersOnly = false, list = !foldersOnly } = {}) {
  const lib = platform === 'win32' ? path.win32 : path.posix;
  for (let at = lib.resolve(dir), exists = true; ; at = lib.dirname(at), exists = false) {
    let uid = -1;
    try {
      const st = fs.statSync(at);
      uid = st.uid;
      if (!st.isDirectory()) return { at, exists, code: 'ENOTDIR', uid };
      if (platform === 'win32') fs.closeSync(fs.openSync(at, exists && !foldersOnly ? 'r+' : fs.constants.O_RDONLY | fs.constants.O_APPEND));
      else fs.accessSync(at, (exists && list ? fs.constants.R_OK : 0) | fs.constants.W_OK | fs.constants.X_OK);
      return { at, exists, code: '', uid };
    } catch (error) {
      if (error.code !== 'ENOENT' || lib.dirname(at) === at) return { at, exists, code: error.code || String(error), uid };
    }
  }
}

function quoted(p) {
  return /^[\w./:@%+=,-]+$/.test(p) ? p : `'${p.replace(/'/g, "'\\''")}'`;
}

const REFUSED = ['', 'EACCES', 'EPERM', 'EROFS', 'ENOTDIR', 'ENOENT'];

/** Чтение не удалось не из-за прав (EIO, EBUSY…): что с файлом, не установлено – ни новую базу, ни новую папку не советуем.
 * EISDIR – на месте файла папка: диск исправен. */
function readFailure(code) {
  if (code === 'EISDIR') return t('Это папка, а нужен обычный файл: переименуйте её или верните на это место файл.', 'This is a folder, but a regular file is needed: rename the folder or put the file back in its place.');
  return REFUSED.includes(code || '') ? '' : t('Это сбой чтения с диска, права тут ни при чём: перезагрузите компьютер и запустите стенд снова. Если повторится, покажите это сообщение преподавателю.',
    'This is a disk read failure, not a permissions problem: restart the computer and start the stand again. If it happens again, show this message to your teacher.');
}

/** Что сделать с недоступной папкой: вернуть владельца или права, а без прав администратора – взять другую папку. */
function accessAdvice(access, me = typeof process.getuid === 'function' ? process.getuid() : -1, dir = access.at) {
  const other = t('Без прав администратора – отдельный стенд в новой папке: npx local-triage --home <новая папка>',
    'Without administrator rights, use a separate stand in a new folder: npx local-triage --home <new folder>');
  if (readFailure(access.code)) return [readFailure(access.code)];
  // папка выше по пути (например /opt) – чужая по праву: менять ей владельца не советуем
  if (!access.exists || access.code === 'ENOTDIR' || me < 0) return [other];
  if (access.uid >= 0 && access.uid !== me) return [`sudo chown -R "$(id -u):$(id -g)" ${quoted(dir)}`, other];
  if (access.code === 'EACCES' && access.uid === me) return [`chmod -R u+rwX ${quoted(dir)}`, other];
  return [other];
}

/** Команда, которая вернёт доступ к закрытому файлу или папке; '' – её нет: Windows или владелец неизвестен. */
function rightsCommand(file, code, uid, me) {
  if (readFailure(code)) return '';
  return accessAdvice({ at: file, exists: true, code, uid }, me).slice(0, -1).join('');
}

function accessReason(access, me = typeof process.getuid === 'function' ? process.getuid() : -1) {
  if (access.code === 'ENOTDIR') return t(`${access.at} – не папка`, `${access.at} is not a folder`);
  if (me >= 0 && access.uid >= 0 && access.uid !== me) {
    const owner = access.uid === 0 ? 'root' : `uid ${access.uid}`;
    return t(`папка ${access.at} принадлежит другому пользователю (${owner})`, `folder ${access.at} belongs to another user (${owner})`);
  }
  return t(`нет доступа к ${access.at} (${access.code})`, `access to ${access.at} denied (${access.code})`);
}

function homeDenied(requested, platform) {
  const access = writeAccess(requested, platform);
  const reason = access.code ? accessReason(access) : t('пробная запись не удалась', 'the test write failed');
  const error = new StandError(t(`Служебной папкой ${requested} не воспользоваться: ${reason}.`, `The stand home folder ${requested} cannot be used: ${reason}.`));
  error.advice = accessAdvice(access);
  error.message += `\n${error.advice.join('\n')}`;
  return error;
}

/**
 * Служебная папка: --home, LOCAL_TRIAGE_HOME или место по умолчанию. Возвращает {requested, home, how}: how – as-is,
 * short (короткое имя 8.3) или fallback (запасной корень). Папка создаётся. С readOnly (--doctor) ни папок, ни пробных
 * файлов нет: доступ проверяет writeAccess, а место ещё не созданной папки с нелатинскими буквами остаётся
 * предположением – how: later (короткое имя узнаётся только у существующей папки), fallback – запасной корень.
 */
function resolveHome({ override = '', env = process.env, platform = process.platform, homedir = os.homedir(),
  short = shortName, readOnly = false } = {}) {
  const join = platform === 'win32' ? path.win32 : path.posix;
  const requested = join.resolve(override || env.LOCAL_TRIAGE_HOME || defaultHome(env, platform, homedir));
  const can = readOnly ? (dir) => !writeAccess(dir, platform, { list: false }).code : writable;
  if (platform !== 'win32' || isAscii(requested)) {
    if (!can(requested)) throw homeDenied(requested, platform);
    return { requested, home: requested, how: 'as-is' };
  }
  const existed = fs.existsSync(requested);
  const root = fallbackRoot(env, requested);
  if (readOnly && !existed && !fs.existsSync(root) && can(requested)) return { requested, home: requested, how: 'later', fallback: root };
  if (can(requested)) {
    const alias = short(requested);
    if (alias && isAscii(alias) && alias.toLowerCase() !== requested.toLowerCase()) {
      return { requested, home: alias, how: 'short' };
    }
    if (!existed && !readOnly) {
      try { fs.rmdirSync(requested); } catch { /* причина: не пустая или занята – так и должна остаться */ }
    }
  }
  if (can(root)) return { requested, home: root, how: 'fallback' };
  throw new StandError(t(`В пути служебной папки ${requested} есть буквы не из латиницы, короткого имени нет, а запасную ` +
    `папку ${root} создать не удалось. Укажите папку из латинских букв ключом --home, например --home C:\\local-triage.`, `The stand home folder path ${requested} contains non-Latin letters, it has no short name, and the fallback ` +
    `folder ${root} could not be created. Choose a folder with Latin letters using --home, for example --home C:\\local-triage.`));
}

function resolveCodeDir({ override = '', env = process.env, platform = process.platform, homedir = os.homedir() } = {}) {
  const join = platform === 'win32' ? path.win32 : path.posix;
  return join.resolve(override || defaultCodeDir(env, platform, homedir));
}

/** Канонический путь: ссылки и короткие имена раскрыты, на Windows без учёта регистра и вида разделителей. */
function canonical(p, platform = process.platform) {
  const lib = platform === 'win32' ? path.win32 : path.posix;
  let real;
  try {
    real = fs.realpathSync.native(p);
  } catch {
    // папки ещё нет: раскрывается ближайший существующий предок (ссылка выше по пути учитывается, ревью круга 7)
    let head = lib.resolve(p);
    const tail = [];
    for (;;) {
      try {
        real = lib.join(fs.realpathSync.native(head), ...tail);
        break;
      } catch {
        const up = lib.dirname(head);
        if (up === head) { real = lib.resolve(p); break; }
        tail.unshift(lib.basename(head));
        head = up;
      }
    }
  }
  return platform === 'win32' ? real.replace(/\//g, '\\').toLowerCase() : real;
}

/** Служебный порт держателя стенда – замок, который держит ОС (раздел 3.5): хеш канонического пути служебной папки. */
function lockPortOf(home, platform = process.platform) {
  const digest = crypto.createHash('sha256').update(canonical(home, platform), 'utf8').digest();
  return LOCK_PORT_MIN + (digest.readUInt32BE(0) % (LOCK_PORT_MAX - LOCK_PORT_MIN + 1));
}

/** Отказ запуска из двух частей: what – что не так, fix – что сделать. Окно печатает их подряд, --doctor – отдельно. */
function refusal(what, fix) {
  return Object.assign(new StandError(`${what} ${fix}`), { what, fix });
}

/** Папка кода и служебная вложены одна в другую (физические пути) – отказ, иначе null: служебные каталоги стенд чистит и заменяет. */
function nestedFolders(codeDir, home, platform = process.platform) {
  const sep = platform === 'win32' ? '\\' : '/';
  const inside = (a, b) => a === b || a.startsWith(b.endsWith(sep) ? b : b + sep);
  const [c, h] = [canonical(codeDir, platform), canonical(home, platform)];
  if (!inside(c, h) && !inside(h, c)) return null;
  return refusal(t(`Папка кода ${codeDir} и служебная папка ${home} вложены друг в друга: служебные каталоги стенд ` +
    'чистит и заменяет, а приложение видит всё внутри папки кода.', `The code folder ${codeDir} and the home folder ${home} are nested in each other: the stand cleans and replaces its ` +
    'service directories, and the app sees everything inside the code folder.'),
  t('Выберите папки, не вложенные одна в другую.', 'Choose folders that are not nested.'));
}

/** Файлы app/ и examples/ пакета по его перечню: каждый из них запуск читает, даже когда копия приложения уже есть. Файлов
 * приложения в перечне нет – пакет повреждён, ставить нечего. */
function packagedFiles(packageDir) {
  const file = path.join(packageDir, 'npm', 'files.manifest');
  const names = fs.readFileSync(file, 'utf8').split(/\r?\n/).map((l) => l.trim()).filter((l) => l.startsWith('app/') || l.startsWith('examples/'));
  if (names.some((l) => l.startsWith('app/'))) return names;
  throw refusal(t(`Перечень файлов пакета ${file} повреждён: файлов приложения в нём нет.`, `The package file list ${file} is damaged: it contains no app files.`),
    t('Скачайте пакет стенда заново: npm cache npx rm --force', 'Download the stand package again: npm cache npx rm --force'));
}

/** Запас длины пути до предела Windows для самого длинного файла примеров в папке кода (по каноническому пути). */
function pathMargin(codeDir, platform = process.platform) {
  let full;
  try {
    full = fs.realpathSync.native(codeDir);
  } catch {
    full = (platform === 'win32' ? path.win32 : path.posix).resolve(codeDir);
  }
  const used = full.length + 1 + EXAMPLE_DIR.length + LONGEST_EXAMPLE_PATH;
  return { path: full, used, limit: MAX_PATH, margin: MAX_PATH - used };
}

module.exports = {
  StandError, isAscii, defaultHome, defaultCodeDir, fallbackRoot, resolveHome, resolveCodeDir, writeAccess, accessAdvice, readFailure, rightsCommand, accessReason, canonical, lockPortOf,
  pathMargin, refusal, nestedFolders, packagedFiles, quoted, hash8, LOCK_PORT_MIN, LOCK_PORT_MAX, MAX_PATH, LONGEST_EXAMPLE_PATH,
};
