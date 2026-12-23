'use strict';
// stand.json – состояние стенда в служебной папке (раздел 3.2 плана): идентификатор, фаза установки базы, порты,
// папка кода, последняя успешная версия. Пароля и строк подключения в нём нет. Запись – временный файл, fsync,
// переименование.

const crypto = require('node:crypto');
const fs = require('node:fs');
const path = require('node:path');
const fsx = require('./fsx');

const PHASES = ['none', 'db-creating', 'db-created', 'ready'];

function writeJsonAtomic(file, data) {
  fs.mkdirSync(path.dirname(file), { recursive: true });
  const tmp = `${file}.tmp-${process.pid}`;
  const fd = fs.openSync(tmp, 'w');
  try {
    fsx.writeAll(fd, `${JSON.stringify(data, null, 1)}\n`);
    fs.fsyncSync(fd);
  } finally {
    fs.closeSync(fd);
  }
  fsx.renameSync(tmp, file);
}

/** Объект из файла; файла нет или его содержимое повреждено – null; не прочитан – отказ: дальше была бы запись поверх. */
function readJson(file) {
  const got = fsx.readJsonFile(file);
  if (got.state === 'denied') throw fsx.unread(file, got.code);
  return got.state === 'ok' ? got.data : null;
}

function load(home) {
  const file = path.join(home, 'stand.json');
  const data = readJson(file);
  if (data && PHASES.includes(data.phase)) return { file, data, existed: true };
  return { file, data: { schema: 1, id: crypto.randomBytes(8).toString('hex'), phase: 'none' }, existed: false };
}

function save(state, changes = {}) {
  Object.assign(state.data, changes, { updated_at: new Date().toISOString() });
  writeJsonAtomic(state.file, state.data);
}

/** Запись о начатой публикации примеров – в служебной папке: только по ней стенд узнаёт свой временный каталог и свою метку. */
function demoRecordFile(home) {
  return path.join(home, 'demo-publish.json');
}

/** Прерванная публикация примеров: запись и токены меток в её временном каталоге (mark) и в опубликованном проекте (shown, файл
 * published); null – записи нет. Только чтение, не прочитано – отказ: одно и то же для запуска и для --doctor. */
function demoRecord(home, codeDir) {
  const record = readJson(demoRecordFile(home));
  if (!record || !record.dir || !record.token) return null;
  const published = path.join(codeDir, 'local-triage-demo', fsx.MARK);
  const [mark, shown] = [path.join(String(record.dir), fsx.MARK), published].map((file) => (fsx.contentOf(file) || '').trim());
  return { record, published, mark, shown };
}

module.exports = { PHASES, load, save, readJson, writeJsonAtomic, demoRecordFile, demoRecord };
