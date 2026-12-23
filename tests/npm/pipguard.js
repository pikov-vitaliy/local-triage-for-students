'use strict';
// Общие файлы настроек pip этого компьютера (/etc/pip.conf, %ProgramData%\pip\pip.ini): для тестов их нет, что бы там ни было записано.

const SHARED = /[\\/]pip[\\/]pip\.(?:ini|conf)$|^\/etc\/pip\.conf$/i;

/** Подменяет чтение fs; report(путь) – на каждое обращение к общему файлу pip. */
function hide(fs, report) {
  for (const name of ['statSync', 'readFileSync']) {
    const real = fs[name];
    fs[name] = function hidden(target, ...rest) {
      if (!SHARED.test(String(target))) return real.call(this, target, ...rest);
      report(String(target));
      throw Object.assign(new Error(`ENOENT: ${target}`), { code: 'ENOENT' });
    };
  }
}

module.exports = { hide };
