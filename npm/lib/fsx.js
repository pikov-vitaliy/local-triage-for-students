'use strict';

/**
 * Чтение с различением «нет», «повреждено» и «не прочитано»: от ответа зависят запись, перенос и удаление, поэтому при
 * отказе чтения стенд останавливается, а не считает файл пропавшим.
 *
 * Переименование и удаление с повтором. На Windows антивирус и индексатор открывают только что записанные файлы, и
 * rename или rm каталога на несколько секунд даёт EPERM, EACCES или EBUSY. Повтор – только на «занято», с нарастающей
 * паузой до 30 с; прочие ошибки – сразу. На исчерпании – понятное сообщение вместо стека (проверка агентами перед
 * кругом 4 ревью сборки А).
 */

const fs = require('node:fs');
const path = require('node:path');
const { StandError, readFailure, rightsCommand } = require('./paths');
const { t } = require('./lang');

const BUSY = new Set(['EPERM', 'EACCES', 'EBUSY']);
const RETRY_MS = 30000;

/** Файл или папка: {state: 'missing' | 'ok' | 'denied', code, uid, stat}. «Нет» – только ENOENT и ENOTDIR. */
function look(file) {
  try {
    const stat = fs.statSync(file);
    return { state: 'ok', stat, uid: stat.uid, code: '' };
  } catch (error) {
    return refused(error, -1);
  }
}

function refused(error, uid) {
  const missing = error.code === 'ENOENT' || error.code === 'ENOTDIR';
  return { state: missing ? 'missing' : 'denied', code: error.code || String(error), uid };
}

/** look и содержимое: data – текст, а с encoding: null – байты. */
function readFile(file, encoding = 'utf8') {
  const seen = look(file);
  if (seen.state !== 'ok') return seen;
  try { return { ...seen, data: fs.readFileSync(file, encoding) }; } catch (error) { return refused(error, seen.uid); }
}

/** readFile и разбор JSON: data – объект; содержимое не разобрать – state: 'damaged'. */
function readJsonFile(file) {
  const got = readFile(file);
  if (got.state !== 'ok') return got;
  let data = null;
  try { data = JSON.parse(got.data); } catch { /* причина: разбор не удался – это и есть «повреждён» */ }
  return data && typeof data === 'object' ? { ...got, data } : { ...got, state: 'damaged', data: null };
}

function ownerOf(file) {
  return look(file).uid; // -1 – закрыта и папка, владелец неизвестен: об отказе говорит само сообщение
}

/** Отказ: файл или папка не прочитаны. what – начало текста, дальше – что сделать. */
function unread(file, code, what = t(`Не читается ${file} (${code}): что там записано, не установлено, поэтому стенд остановлен. `, `${file} cannot be read (${code}): what is there is not known, so the stand has stopped. `)) {
  const uid = ownerOf(file);
  const command = Boolean(rightsCommand(file, code, uid));
  return Object.assign(new StandError(what + (readFailure(code) || t(`Верните себе права на служебную папку${command ? ': npx local-triage --doctor покажет команду' : ''}.`,
    `Restore your permissions on the home folder${command ? ': npx local-triage --doctor shows the command' : ''}.`))), { file, code, uid });
}

/** Файл или папка есть; не установить – отказ. */
function present(file) {
  const seen = look(file);
  if (seen.state === 'denied') throw unread(file, seen.code);
  return seen.state === 'ok';
}

/** Содержимое файла или null – файла нет; не прочитан – отказ. */
function contentOf(file, encoding = 'utf8') {
  const got = readFile(file, encoding);
  if (got.state === 'denied') throw unread(file, got.code);
  return got.state === 'ok' ? got.data : null;
}

/** Имена в папке; папки нет (только ENOENT) – пустой список; не прочитана или на её месте файл – отказ. */
function namesIn(dir) {
  try { return fs.readdirSync(dir); } catch (error) {
    if (error.code === 'ENOENT') return [];
    if (error.code === 'ENOTDIR') throw notFolder(dir);
    throw unread(dir, error.code || String(error));
  }
}

/** Отказ: на месте папки dir или папки выше неё – файл. what – он назван, fix – что с ним сделать. */
function notFolder(dir) {
  let at = dir;
  while (look(at).state === 'missing' && path.dirname(at) !== at) at = path.dirname(at);
  const what = t(`${at} – файл, а здесь должна быть папка${at === dir ? '' : ` для ${dir}`}`, `${at} is a file, but a folder${at === dir ? '' : ` for ${dir}`} must be here`);
  const fix = t('Переименуйте этот файл или перенесите его в другое место и запустите стенд снова.', 'Rename this file or move it elsewhere and start the stand again.');
  return Object.assign(new StandError(`${what}. ${fix}`), { what, fix, file: dir, code: 'ENOTDIR', uid: -1 });
}

function pause(ms) {
  Atomics.wait(new Int32Array(new SharedArrayBuffer(4)), 0, 0, ms);
}

function retrying(what, fn, ms = RETRY_MS) {
  const deadline = Date.now() + ms;
  let wait = 100;
  for (;;) {
    try {
      return fn();
    } catch (error) {
      if (!error || !BUSY.has(error.code)) throw error;
      if (Date.now() >= deadline) {
        throw new StandError(t(`${what}: файл занят другой программой (${error.code}), чаще всего антивирусом или ` +
          'индексатором. Ничего не потеряно: подождите минуту и запустите стенд снова. Помогает исключить служебную ' +
          'папку стенда из проверки антивируса.', `${what}: the file is in use by another program (${error.code}), most often an antivirus or ` +
          'indexer. Nothing is lost: wait a minute and start the stand again. Excluding the stand home folder ' +
          'from antivirus scanning helps.'));
      }
      pause(wait);
      wait = Math.min(wait * 2, 2000);
    }
  }
}

function renameSync(from, to, ms) {
  return retrying(t(`Не удалось переименовать ${from} в ${to}`, `Could not rename ${from} to ${to}`), () => fs.renameSync(from, to), ms);
}

function rmSync(target, options, ms) {
  return retrying(t(`Не удалось удалить ${target}`, `Could not delete ${target}`), () => fs.rmSync(target, options), ms);
}

const MARK = '.local-triage-tmp';

function alive(pid) {
  try {
    process.kill(pid, 0);
    return true;
  } catch (error) {
    return error.code === 'EPERM';
  }
}

/**
 * Удаление остатков прерванных запусков с любым номером процесса: ровно <имя>.tmp-<число>, <имя>.old-<число>. В папке,
 * где лежат и файлы пользователя (папка кода), – только каталоги с меткой стенда MARK внутри (ревью круга 4).
 * Ошибки не роняют запуск.
 */
function removeLeftovers(dir, base, kinds = ['tmp', 'old'], { marked = false } = {}) {
  let names = [];
  try { names = fs.readdirSync(dir); } catch { return; }
  const escaped = base.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
  const own = new RegExp(`^${escaped}\\.(?:${kinds.join('|')})-\\d+$`);
  for (const name of names) {
    if (!own.test(name)) continue;
    if (marked) {
      let owner = NaN;
      try { owner = Number(fs.readFileSync(path.join(dir, name, MARK), 'utf8').trim()); } catch { continue; } // не наш
      if (owner && owner !== process.pid && alive(owner)) continue; // другой стенд ещё копирует
    }
    try { rmSync(path.join(dir, name), { recursive: true, force: true }, 5000); } catch { /* в следующий раз */ }
  }
}

/** Запись всех байтов: fs.writeSync может записать меньше, короткая запись не выдаётся за полную (ревью круга 6). */
function writeAll(fd, data) {
  const buf = Buffer.isBuffer(data) ? data : Buffer.from(String(data), 'utf8');
  let offset = 0;
  while (offset < buf.length) {
    const n = fs.writeSync(fd, buf, offset, buf.length - offset);
    if (!(n > 0)) throw new Error(t('запись на диск не продвигается', 'writing to disk makes no progress'));
    offset += n;
  }
}

/**
 * Файл с секретом (пароль): пустой временный файл 0600, права (restrict) – до записи содержимого, затем запись, fsync и
 * переименование на место. Сбой на любом шаге не оставляет копии секрета с наследованными правами (ревью круга 5).
 * exclusive – цель не заменяется. Остатки <файл>.tmp-<число> прежних попыток удаляются.
 */
function writeSecret(file, data, restrict = () => {}, { exclusive = false } = {}) {
  removeLeftovers(path.dirname(file), path.basename(file), ['tmp']);
  if (exclusive && present(file)) {
    const error = new Error(t(`${file} уже есть`, `${file} already exists`));
    error.code = 'EEXIST';
    throw error;
  }
  const tmp = `${file}.tmp-${process.pid}`;
  fs.rmSync(tmp, { force: true });
  const fd = fs.openSync(tmp, 'wx', 0o600);
  try {
    fs.closeSync(fs.openSync(tmp, 'r')); // файл создан пустым
    restrict(tmp);
    writeAll(fd, data);
    fs.fsyncSync(fd);
  } catch (error) {
    fs.closeSync(fd);
    fs.rmSync(tmp, { force: true });
    throw error;
  }
  fs.closeSync(fd);
  const want = Buffer.isBuffer(data) ? data : Buffer.from(String(data), 'utf8');
  if (!fs.readFileSync(tmp).equals(want)) { // сверка до публикации: на место – только целый секрет
    fs.rmSync(tmp, { force: true });
    throw new Error(t(`${file}: записанный файл не совпал с исходным`, `${file}: the written file does not match the source`));
  }
  renameSync(tmp, file);
}

module.exports = { BUSY, MARK, look, readFile, readJsonFile, ownerOf, unread, present, contentOf, namesIn, notFolder, retrying, renameSync, rmSync, removeLeftovers, writeSecret, writeAll };
