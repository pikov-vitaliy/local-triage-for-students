'use strict';
// Подгружается ключом node -r перед npm/cli.js в тестах: подменяет версию Node.js и пользователя (LT_FAKE_NODE,
// LT_FAKE_UID), ответ на запросы https (LT_FAKE_HTTPS – код, в сеть ничего не уходит) и пишет в LT_TRACE, что запуск загрузил, куда соединялся и что менял на диске, – по строке JSON.

const childProcess = require('child_process');
const fs = require('fs');
const Module = require('module');
const net = require('net');
const https = require('https');
const { EventEmitter } = require('events');
const dns = require('dns');

const trace = process.env.LT_TRACE;
const append = fs.appendFileSync.bind(fs);
let busy = false; // сама запись трассы идёт через те же подменённые вызовы
const note = (kind, value) => {
  if (!trace || busy) return;
  busy = true;
  append(trace, `${JSON.stringify([kind, value])}\n`);
  busy = false;
};

if (process.env.LT_FAKE_NODE) {
  Object.defineProperty(process, 'versions', { value: Object.assign({}, process.versions, { node: process.env.LT_FAKE_NODE }) });
}
if (process.env.LT_FAKE_UID) process.getuid = () => Number(process.env.LT_FAKE_UID);

const load = Module._load;
Module._load = function traced(request, ...rest) {
  note('load', request);
  return load.call(this, request, ...rest);
};

const connect = net.Socket.prototype.connect;
net.Socket.prototype.connect = function traced(...args) {
  const o = Array.isArray(args[0]) ? args[0][0] : args[0];
  note('connect', String((o && (o.host || o.path)) || 'localhost'));
  return connect.apply(this, args);
};
if (process.env.LT_FAKE_HTTPS) {
  https.get = (options, answer) => {
    note('https', `https://${options.host}${options.port === 443 ? '' : `:${options.port}`}${options.path}`);
    setImmediate(() => answer({ statusCode: Number(process.env.LT_FAKE_HTTPS) }));
    return Object.assign(new EventEmitter(), { destroy() {} });
  };
}
require('./pipguard').hide(fs, (file) => note('pip', file));
const lookup = dns.lookup;
dns.lookup = function traced(name, ...rest) { note('lookup', name); return lookup.call(this, name, ...rest); };

for (const name of ['spawn', 'spawnSync', 'execFile', 'execFileSync']) {
  const real = childProcess[name];
  childProcess[name] = function traced(file, args, ...rest) { note('spawn', [String(file), ...(Array.isArray(args) ? args : [])]); return real.call(this, file, args, ...rest); };
}
require('./fswatch').watch(fs, (name, target) => note('write', [name, target]));
