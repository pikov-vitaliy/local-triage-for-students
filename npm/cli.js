#!/usr/bin/env node
'use strict';
// Точка входа пакета (npx local-triage): проверка до всего остального (ADR-0160, решение 12).
//
// Файл разбирает и выполняет любой Node.js, поэтому здесь только ES5 и ни одного модуля: ни node:…, ни модулей стенда.
// Node.js ниже требования package.json (engines) и запуск от root получают отказ с кодом 1 раньше, чем появится
// служебная папка. Само окно стенда – npm/lib/window.js, оно загружается только после проверки.

function windowLang(argv, env) {
  var lang = '';
  function take(value) {
    var text = String(value || '').replace(/^\s+|\s+$/g, '').toLowerCase();
    if (text === 'ru' || text === 'en') lang = text;
  }
  take(env.TRIAGE_LANG);
  for (var i = 0; i < argv.length; i += 1) {
    if (argv[i] === '--lang') take(argv[i + 1]);
    else if (argv[i].indexOf('--lang=') === 0) take(argv[i].slice('--lang='.length));
  }
  return lang || 'en';
}

/** Версия a не ниже b: сравнение трёх чисел; хвост вида -nightly не учитывается. */
function atLeast(a, b) {
  var left = String(a).replace(/^[^\d]*/, '').split(/[.-]/);
  var right = String(b).replace(/^[^\d]*/, '').split(/[.-]/);
  for (var i = 0; i < 3; i += 1) {
    var x = Number(left[i] || 0);
    var y = Number(right[i] || 0);
    if (x !== y) return x > y;
  }
  return true;
}

function refusal() {
  var ru = windowLang(process.argv.slice(2), process.env) === 'ru';
  var need = require('../package.json').engines.node; // вида «>=20»
  var shown = need.replace(/^[^\d]*/, '');
  if (!atLeast(process.versions.node, need)) {
    return ru
      ? 'Стенду нужен Node.js ' + shown + ' или новее, а запущен ' + process.versions.node + '. Поставьте Node.js 22 или 24 ' +
        'и запустите стенд снова. На Linux это можно сделать без прав администратора – раздел «Linux и Astra Linux» на ' +
        'https://www.npmjs.com/package/local-triage'
      : 'The stand needs Node.js ' + shown + ' or newer, but ' + process.versions.node + ' is running. Install Node.js 22 or 24 ' +
        'and start the stand again. On Linux this does not need administrator rights: see "Linux and Astra Linux" at ' +
        'https://www.npmjs.com/package/local-triage';
  }
  if (typeof process.getuid === 'function' && process.getuid() === 0) {
    return ru
      ? 'Стенд не запускается от root: PostgreSQL от root не работает. Запустите ту же команду от обычного пользователя, без sudo.'
      : 'The stand does not run as root: PostgreSQL does not work as root. Run the same command as a regular user, without sudo.';
  }
  return '';
}

var problem = refusal();
if (problem) {
  console.error(problem);
  process.exitCode = 1;
} else {
  require('./lib/window');
}
