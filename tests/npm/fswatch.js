'use strict';
// Перехват записи, создания и удаления в node:fs: пробный файл, который создан и тут же удалён, сравнение папок не увидит.

const CHANGES = ['writeFile', 'appendFile', 'mkdir', 'mkdtemp', 'rm', 'rmdir', 'unlink', 'rename', 'copyFile', 'cp', 'symlink', 'link',
  'chmod', 'lchmod', 'fchmod', 'chown', 'lchown', 'fchown', 'utimes', 'futimes', 'lutimes', 'truncate', 'ftruncate', 'write', 'writev'];

/** Подменяет изменяющие вызовы fs; report(имя, цель) – на каждый. Ответ – функция, которая возвращает всё как было. */
function watch(fs, report) {
  const saved = [];
  const wrap = (holder, name, when) => {
    const real = holder[name];
    if (typeof real !== 'function') return;
    saved.push([holder, name, real]);
    holder[name] = function watched(...args) {
      if (when(args)) report(name, String(args[0]));
      return real.apply(this, args);
    };
  };
  for (const name of CHANGES) {
    wrap(fs, name, () => true);
    wrap(fs, `${name}Sync`, () => true);
    wrap(fs.promises, name, () => true);
  }
  // открытие существующей папки на запись или дозапись ничего не создаёт (так на Windows спрашивается право), файла – уже запись
  const asks = ['r+', fs.constants.O_RDONLY | fs.constants.O_APPEND];
  const writes = ([target, flags]) => {
    const f = flags === undefined || flags === null || typeof flags === 'function' ? 'r' : flags;
    if (f === 'r' || f === 'rs' || f === fs.constants.O_RDONLY) return false;
    try { return !(asks.includes(f) && fs.statSync(target).isDirectory()); } catch { return true; }
  };
  for (const name of ['open', 'openSync']) wrap(fs, name, writes);
  wrap(fs.promises, 'open', writes);
  wrap(fs, 'createWriteStream', () => true);
  return () => { for (const [holder, name, real] of saved.reverse()) holder[name] = real; };
}

module.exports = { watch };
