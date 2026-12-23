'use strict';

/**
 * Привязка папки кода к базе (Д10): одна процедура для CLI и держателя (ревью круга 5). Кластер главнее stand.json: его
 * привязка лежит в local-triage.code-dir рядом с ним – в pg/data, в pg/next или в копии из pg/backups, названной меткой
 * переключения (кластер мог быть между двумя переименованиями). Файл – две строки: путь, как его задал оператор, и
 * раскрытый путь на момент привязки: перенацеленная ссылка (junction, symlink) не выдаёт чужую папку за прежнюю.
 */

const path = require('node:path');
const { contentOf } = require('./fsx');
const { canonical, refusal } = require('./paths');
const { readJson } = require('./stand');
const { t } = require('./lang');

const FILE = 'local-triage.code-dir';

/** Привязка из каталога кластера; файла нет или он пуст – null; не прочитан – отказ. */
function readBinding(dir) {
  const [given, real] = (contentOf(path.join(dir, FILE)) || '').split(/\r?\n/).map((line) => line.trim());
  return given ? { path: given, real: real || '' } : null;
}

/** Где может лежать кластер этой служебной папки, по порядку таблицы раздела 3.4. */
function clusterPlaces(home) {
  const pgDir = path.join(home, 'pg');
  const places = [path.join(pgDir, 'data'), path.join(pgDir, 'next')];
  for (const mark of ['switch.json', 'next.json']) {
    const info = readJson(path.join(pgDir, mark));
    if (info && info.backup) places.push(path.join(pgDir, 'backups', String(info.backup)));
  }
  return places;
}

function fromCluster(home) {
  for (const dir of clusterPlaces(home)) {
    const found = readBinding(dir);
    if (found) return found;
  }
  return null;
}

function fromStand(s) {
  return s && s.code_dir ? { path: String(s.code_dir), real: String(s.code_dir_real || '') } : null;
}

/** saved – содержимое stand.json (null – его нет), если оно уже прочитано: второй раз файл не читается. */
function current(home, saved) {
  return fromCluster(home) || fromStand(saved === undefined ? readJson(path.join(home, 'stand.json')) : saved);
}

/** Та же папка: по раскрытому пути привязки, если он записан, иначе по раскрытию записанного пути сейчас. */
function matches(binding, codeDir) {
  const now = canonical(codeDir);
  return binding.real ? binding.real === now : canonical(binding.path) === now;
}

/** Отказ: база привязана (bound) к другой папке кода, чем codeDir; привязки нет или папка та же – null. */
function mismatch(bound, codeDir) {
  if (!bound || matches(bound, codeDir)) return null;
  if (canonical(bound.path) === canonical(codeDir) && bound.real && bound.real !== canonical(codeDir)) {
    return refusal(t(`Папка кода ${codeDir} теперь указывает на ${canonical(codeDir)}, а база привязана к ${bound.real}.`,
      `The code folder ${codeDir} now points to ${canonical(codeDir)}, but the database is bound to ${bound.real}.`),
    t('Верните ссылку на прежнюю папку или запустите стенд с --code-dir прежней папки.', 'Point the link back to the previous folder or start the stand with --code-dir set to the previous folder.'));
  }
  return refusal(t(`Папка кода этой базы – ${bound.path}. Сменить её нельзя: проекты стенда ссылаются на неё.`,
    `The code folder of this database is ${bound.path}. It cannot be changed: the stand projects refer to it.`),
  t(`Запустите стенд с этой папкой (npx local-triage --code-dir "${bound.path}"); другая папка кода – это другой стенд (ключ --home).`,
    `Start the stand with this folder (npx local-triage --code-dir "${bound.path}"); another code folder means another stand (--home).`));
}

/** Текст привязки: путь, как его задал оператор, и физический путь – тот, что получил Python (real, если передан). */
function fileText(codeDir, real = '') {
  return `${codeDir}\n${real ? canonical(real) : canonical(codeDir)}\n`;
}

module.exports = { FILE, readBinding, clusterPlaces, fromCluster, fromStand, current, matches, mismatch, fileText };
