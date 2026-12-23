'use strict';
// Подгружается ключом node -r перед npm/lib/supervisor.js: вместо Python и PostgreSQL – заданные ответы, сам держатель –
// настоящий. LT_HOLDER – JSON: before и after – ответы whoami до и после начала остановки, по порядку, последний
// повторяется («starting» – сервер восстанавливается, «crash» – сбой Python, «running» – сервер подтверждён); status – код pg_ctl status после начала
// остановки; stops – pg_ctl stop действительно останавливает сервер: status после него отвечает кодом 3; unread – [вызов fs, конец пути, instead]:
// этот вызов отвечает EIO, а с instead – этим текстом; fault – {at, from, only}: из чтений базы,
// пароля и stand.json (папка from; only – выражение для пути в ней) один раз отказывает at-е по порядку, а что это было и записано ли
// уже что-нибудь (before, after), дописывается в LT_CALLS. Какие команды pg_ctl выполнены, пишется в LT_CALLS.

const fs = require('node:fs');
const net = require('node:net');
const path = require('node:path');

const lib = (name) => require(path.join(__dirname, '..', '..', 'npm', 'lib', name));
const plan = JSON.parse(process.env.LT_HOLDER);
const ANSWERS = {
  running: { code: 0, stdout: JSON.stringify({ match: true }), stderr: '' },
  starting: { code: 2, stdout: JSON.stringify({ error: 'FATAL: the database system is starting up' }), stderr: '' },
  crash: { code: 1, stdout: '', stderr: "ModuleNotFoundError: No module named '_sqlite3'" },
};

if (plan.denied) { // этот порт зарезервирован системой: никто не отвечает, а занять его нельзя
  const { listen } = net.Server.prototype;
  net.Server.prototype.listen = function denied(where, ...rest) {
    if (!where || where.port !== plan.denied) return listen.call(this, where, ...rest);
    process.nextTick(() => this.emit('error', Object.assign(new Error('listen EACCES'), { code: 'EACCES' })));
    return this;
  };
}

if (plan.unread) {
  const [call, end, instead] = plan.unread;
  const real = fs[call];
  fs[call] = (target, ...rest) => {
    if (instead && String(target).endsWith(path.normalize(end))) return Buffer.from(instead);
    if (String(target).endsWith(path.normalize(end))) throw Object.assign(new Error(`EIO: ${target}`), { code: 'EIO' });
    return real(target, ...rest);
  };
}

if (plan.fault) {
  const { at, from, only = '' } = plan.fault;
  let count = 0;
  let writes = 0;
  const within = (target) => {
    const rel = typeof target === 'string' ? path.relative(from, target).split(path.sep).join('/') : '..';
    return /^(pg($|\/(?!bin-))|secrets|stand\.json$)/.test(rel) ? rel : '';
  };
  const { existsSync, mkdirSync } = fs;
  fs.mkdirSync = (target, ...rest) => {
    if (within(target) && !existsSync(target)) writes += 1;
    return mkdirSync(target, ...rest);
  };
  for (const call of ['statSync', 'lstatSync', 'readFileSync', 'readdirSync', 'openSync', 'existsSync']) {
    const real = fs[call];
    fs[call] = (target, ...rest) => {
      const rel = within(target);
      if (rel && call === 'openSync' && ![undefined, 'r'].includes(rest[0])) writes += 1;
      else if (rel && !stopping && new RegExp(only).test(rel)) {
        count += 1;
        if (count === at) {
          fs.appendFileSync(process.env.LT_CALLS, `fault ${writes ? 'after' : 'before'} ${call} ${rel}\n`);
          if (call === 'existsSync') return false; // так она отвечает и на сбой чтения
          throw Object.assign(new Error(`EIO: ${target}`), { code: 'EIO' });
        }
      }
      return real(target, ...rest);
    };
  }
  const rename = fs.renameSync;
  fs.renameSync = (source, ...rest) => {
    if (within(source)) writes += 1;
    return rename(source, ...rest);
  };
}

let stopping = false;
let down = Boolean(plan.off); // off – сервер не работает с самого начала: status отвечает кодом 3
const write = process.stdout.write.bind(process.stdout);
process.stdout.write = (text, ...rest) => {
  if (String(text).startsWith('@@phase stopping')) stopping = true;
  return write(text, ...rest);
};

const next = (list) => (list.length > 1 ? list.shift() : list[0]);
lib('proc').run = async (file, args) => {
  if (args.includes('whoami')) return ANSWERS[next(stopping ? plan.after : plan.before)];
  if (path.basename(file).replace('.exe', '') === 'pg_ctl') {
    fs.appendFileSync(process.env.LT_CALLS, `${args[0]}\n`);
    if (args[0] === 'stop') {
      down = Boolean(plan.stops);
      return { code: 0, stdout: '', stderr: '' };
    }
    return { code: down ? 3 : (stopping && plan.status) || 0, stdout: '', stderr: '' };
  }
  throw new Error(`неожиданный запуск: ${file} ${args.join(' ')}`);
};
lib('python').ensurePython = async () => 'python';
Object.assign(lib('pg'), { nativeDir: () => '', installBinaries: () => false });
