'use strict';
// Временная папка теста; все созданные удаляются при выходе процесса с тестами.

const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');

const made = [];
process.on('exit', () => {
  for (const dir of made) fs.rmSync(dir, { recursive: true, force: true, maxRetries: 3 });
});

/** Новая папка по физическому пути: короткое имя и ссылка в TEMP раскрыты. */
function tmp(prefix) {
  const dir = fs.realpathSync.native(fs.mkdtempSync(path.join(os.tmpdir(), prefix)));
  made.push(dir);
  return dir;
}

module.exports = { tmp };
