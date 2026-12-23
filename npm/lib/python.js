'use strict';
// Python стенда (раздел 3.3 плана): свой uv или uv в PATH; иначе системный Python 3.12 (venv и
// pip); иначе официальный установщик uv закреплённой версии в служебную папку, без правки PATH. Пути – абсолютные,
// зависимости – по хешам (npm/requirements.txt). Отметка installed.json – только после проверки импорта.
//
// Python без ssl, sqlite3 или zlib (сборка из исходников без пакетов -dev) приложение не запустит. Системный такой Python
// пропускается, а окружение, которое uv сделал на нём, создаётся заново на Python, скачанном самим uv (ADR-0160).

const crypto = require('node:crypto');
const fs = require('node:fs');
const path = require('node:path');
const fsx = require('./fsx');

const { indexUrl } = require('./env');
const { StandError } = require('./paths');
const { t } = require('./lang');
const { run, tail, which } = require('./proc');
const { writeJsonAtomic, readJson } = require('./stand');

const UV_VERSION = '0.11.19';
const PYTHON = '3.12';
const STDLIB = ['ssl', 'sqlite3', 'zlib']; // модули самого Python, без которых приложение не запускается
const IMPORT_CHECK = `import ${STDLIB.join(', ')}, fastapi, uvicorn, psycopg, psycopg_pool, openpyxl, jinja2, multipart, pydantic`;
// имена модулей – аргументы; ответ – JSON с экранированием не-ASCII (кодовая страница консоли путь не искажает). missing –
// что не загрузилось, unread – почему, если дело не в отсутствии модуля. О модуле в закрытой папке Python тоже говорит «нет»
// (сверено запуском), поэтому «нет» принимается, только когда все папки, где он искал, открыты.
const PROBE = `import sys, json, os, errno
missing = []
unread = {}
def reason(e):
    return errno.errorcode.get(e.errno, 'OSError') if isinstance(e, OSError) and e.errno else ('%s: %s' % (type(e).__name__, e))[:200]
def closed():
    for folder in filter(None, sys.path):
        try:
            os.listdir(folder)
            os.stat(os.path.join(folder, '.'))
        except (FileNotFoundError, NotADirectoryError):
            pass
        except OSError as e:
            return '%s: %s' % (reason(e), folder)
    return ''
for name in sys.argv[1:]:
    try:
        __import__(name)
    except Exception as e:
        missing.append(name)
        why = closed() if isinstance(e, ModuleNotFoundError) else reason(e)
        if why:
            unread[name] = why
print(json.dumps({'version': '%d.%d' % sys.version_info[:2], 'executable': sys.executable,
    'base': getattr(sys, '_base_executable', '') or sys.executable, 'missing': missing, 'unread': unread}))`;

function sha256File(file) {
  return crypto.createHash('sha256').update(fs.readFileSync(file)).digest('hex');
}

function venvPython(venv, platform = process.platform) {
  return platform === 'win32' ? path.join(venv, 'Scripts', 'python.exe') : path.join(venv, 'bin', 'python');
}

/** Чем запускать внешние программы: в тестах и в --doctor подставляются свои run, which, платформа и рабочая папка. */
function tooling(deps = {}) {
  return { run: deps.run || run, which: deps.which || which, platform: deps.platform || process.platform, cwd: deps.cwd };
}

/** Интерпретатор: {version, executable, base, missing, unread} или null – не запустился. */
async function probePython(file, pre, modules, env, deps) {
  return (await askPython(file, pre, modules, env, deps)).found;
}

// аварийное завершение самой программы: сигналы Linux и macOS, коды исключений Windows. SIGKILL и SIGTERM приходят извне, SIGBUS
// бывает и от сбоя диска. Обычный код выхода о причине не говорит: без права на чтение своих папок Python пишет то же, что без самих папок.
const CRASHES = ['SIGSEGV', 'SIGABRT', 'SIGILL', 'SIGFPE', 0xC0000005, 0xC000001D, 0xC0000094, 0xC00000FD, 0xC0000409];

/** Проба интерпретатора: {found, crashed, failed}. found – ответ; crashed – упал сам; failed – почему ответа нет: система не
 * создала процесс, его остановили, вышло время, код выхода. -B: файлы .pyc не создаются. */
async function askPython(file, pre, modules, env, deps) {
  const { run: exec, cwd } = tooling(deps);
  const r = await exec(file, [...pre, '-E', '-s', '-B', '-X', 'utf8', '-c', PROBE, ...modules], { env, cwd, timeoutMs: 60000 });
  const no = (failed, crashed = false) => ({ found: null, crashed, failed });
  if (r.timedOut) return no('ETIMEDOUT');
  if (r.error) return no(r.error.code || String(r.error));
  if (r.code !== 0) return no(r.signal || t(`код ${r.code}`, `code ${r.code}`), CRASHES.includes(r.signal || r.code));
  try { return { found: JSON.parse(r.stdout), crashed: false, failed: '' }; } catch { return no(t('ответ не разобран', 'the answer was not understood')); } // причина: ответ не JSON
}

/** Что проба говорит о Python 3.12: {state, why}. fit – годен; unfit – негоден: упал сам или ответил, что модуля нет;
 * unknown – проверить не удалось. Удалить Python советуем только при unfit. */
function judge({ found, crashed, failed }) {
  if (crashed) return { state: 'unfit', why: '' };
  if (failed) return { state: 'unknown', why: failed };
  if (found.version !== PYTHON) return { state: 'unknown', why: t(`ответил как Python ${found.version}`, `answered as Python ${found.version}`) };
  if (!found.missing.length) return { state: 'fit', why: '' };
  return { state: found.missing.some((name) => !(name in (found.unread || {}))) ? 'unfit' : 'unknown', why: lacks(found) };
}

/** uv, которым стенд поставит Python: свой, затем из PATH. Ответ – {file, version} или null. */
async function findUv(home, env, deps) {
  const { run: exec, which: find, platform, cwd } = tooling(deps);
  const own = path.join(home, 'uv', platform === 'win32' ? 'uv.exe' : 'uv');
  for (const file of [own, find('uv', env, platform)]) {
    if (!file) continue;
    const probe = await exec(file, ['--version'], { env, cwd, timeoutMs: 30000 });
    if (probe.code === 0) return { file, version: uvVersion(probe.stdout) };
  }
  return null;
}

function uvVersion(text) {
  return (/\d+\.\d+\.\d+\S*/.exec(String(text)) || [''])[0];
}

/** Системный Python 3.12 с нужными модулями: {file, rejected}; rejected – найденные 3.12, которым чего-то не хватает. Поиск
 * кончается на первом полном; all – спросить всех: uv ищет в своём порядке и может взять не его. */
async function findSystemPython(env, deps, { all = false } = {}) {
  const { platform } = tooling(deps);
  const tries = platform === 'win32' ? [['py', ['-3.12']], ['python3.12', []], ['python', []]]
    : [['python3.12', []], ['python3', []]];
  const rejected = [];
  let full = '';
  for (const [file, pre] of tries) {
    const found = await probePython(file, pre, [...STDLIB, 'venv', 'ensurepip'], env, deps); // ensurepip – venv с pip создастся
    if (!found || found.version !== PYTHON) continue;
    if (!found.missing.length) {
      full = full || found.executable;
      if (all) continue;
      break;
    }
    if (!rejected.some((r) => r.file === found.executable)) rejected.push({ file: found.executable, missing: found.missing, unread: found.unread });
  }
  return { file: full, rejected };
}

/** Чего не хватает найденному Python для окружения, которое создаёт uv: venv и ensurepip ему не нужны, только STDLIB. */
function lacksForUv(rejected) {
  return rejected.missing.filter((name) => STDLIB.includes(name));
}

/** Чего не хватает, чтобы запустить установщик uv: на Windows – powershell.exe, на Linux и macOS – curl и sh. */
function installerMissing(env, deps) {
  const { which: find, platform } = tooling(deps);
  return (platform === 'win32' ? ['powershell.exe'] : ['curl', 'sh']).filter((name) => !find(name, env, platform));
}

function installerHint(platform) {
  return platform === 'win32'
    ? t('Поставьте Python 3.12 с python.org или uv вручную и запустите стенд снова.',
      'Install Python 3.12 from python.org or uv manually and start the stand again.')
    : t('Установщику нужны curl, sh и доступ к astral.sh и github.com. Другой путь – поставить uv самостоятельно, чтобы он ' +
      'был в PATH (https://docs.astral.sh/uv/getting-started/installation/). Затем запустите стенд снова.',
    'The installer needs curl, sh and access to astral.sh and github.com. Alternatively, install uv yourself so that it is ' +
      'in PATH (https://docs.astral.sh/uv/getting-started/installation/). Then start the stand again.');
}

function installerUrl(platform) {
  return `https://astral.sh/uv/${UV_VERSION}/install.${platform === 'win32' ? 'ps1' : 'sh'}`;
}

async function installUv(home, env, say, deps) {
  const { run: exec, platform } = tooling(deps);
  const dir = path.join(home, 'uv');
  fs.mkdirSync(dir, { recursive: true });
  const installEnv = { ...env, UV_INSTALL_DIR: dir, UV_UNMANAGED_INSTALL: dir, UV_NO_MODIFY_PATH: '1' };
  say(t(`Ставлю uv ${UV_VERSION} официальным установщиком в ${dir}…`, `Installing uv ${UV_VERSION} with the official installer into ${dir}…`));
  const result = platform === 'win32'
    ? await exec('powershell.exe', ['-NoProfile', '-NonInteractive', '-ExecutionPolicy', 'Bypass', '-Command',
      `irm ${installerUrl(platform)} | iex`], { env: installEnv, timeoutMs: 600000 })
    : await exec('sh', ['-c', `curl -LsSf ${installerUrl(platform)} | sh`],
      { env: installEnv, timeoutMs: 600000, group: true });
  const own = path.join(dir, platform === 'win32' ? 'uv.exe' : 'uv');
  if (result.code !== 0 || !fs.existsSync(own)) {
    const out = tail(result.stderr || result.stdout, 8);
    throw new StandError(`${t(`uv не установился (код ${result.code}).`, `uv was not installed (code ${result.code}).`)} ${out}\n${installerHint(platform)}`);
  }
  const probe = await exec(own, ['--version'], { env, timeoutMs: 30000 });
  return { file: own, version: uvVersion(probe.stdout) };
}

function failed(step, result) {
  return new StandError(t(`${step}: код ${result.code}.\n${tail(result.stderr || result.stdout, 15)}`, `${step}: code ${result.code}.\n${tail(result.stderr || result.stdout, 15)}`));
}

/** Чего не хватает интерпретатору: каких модулей нет и какие не загрузились, с причиной. */
function lacks({ missing, unread = {} }) {
  const absent = missing.filter((name) => !(name in unread));
  const said = missing.filter((name) => name in unread).map((name) => t(`модуль ${name} не загрузился (${unread[name]})`, `module ${name} could not be loaded (${unread[name]})`));
  if (absent.length) {
    said.unshift(absent.length === 1 ? t(`нет модуля ${absent[0]}`, `module ${absent[0]} is missing`)
      : t(`нет модулей ${absent.join(', ')}`, `modules ${absent.join(', ')} are missing`));
  }
  return said.join('; ');
}

function places(home, version, platform) {
  const base = path.join(home, version);
  const venv = path.join(base, 'venv');
  return { base, venv, python: venvPython(venv, platform), marker: path.join(base, 'installed.json') };
}

/** Окружение этой версии уже стоит: отметка совпадает с перечнем зависимостей и модули импортируются. mark – содержимое
 * отметки (null – её нет), если она уже прочитана. */
async function environmentReady({ home, version, requirements, env, deps, mark }) {
  const { run: exec, platform, cwd } = tooling(deps);
  const { python, marker } = places(home, version, platform);
  const done = mark === undefined ? readJson(marker) : mark;
  if (!done || done.requirements_sha256 !== sha256File(requirements) || !fs.existsSync(python)) return false;
  return (await exec(python, ['-E', '-s', '-B', '-c', IMPORT_CHECK], { env, cwd, timeoutMs: 120000 })).code === 0;
}

/**
 * Окружение Python для версии стенда: <служебная>/<версия>/venv. Готовое не трогается. Ответ – путь к python окружения.
 */
async function ensurePython({ home, version, requirements, env, say, reinstall = false, deps }) {
  const { run: exec, platform } = tooling(deps);
  const { base, venv, python, marker } = places(home, version, platform);
  if (!reinstall && await environmentReady({ home, version, requirements, env, deps })) return python;
  fsx.rmSync(marker, { force: true });
  const clean = () => fsx.rmSync(venv, { recursive: true, force: true });
  clean();
  fs.mkdirSync(base, { recursive: true });
  let uv = await findUv(home, env, deps);
  if (!uv) {
    const system = await findSystemPython(env, deps);
    for (const bad of system.rejected) {
      say(t(`Системный Python ${bad.file} не подходит: ${lacks(bad)}.`, `The system Python ${bad.file} is not suitable: ${lacks(bad)}.`));
    }
    if (system.file) {
      const viaSystem = await systemVenv(system.file);
      if (viaSystem.ok) return finish(viaSystem.base);
      say(t(`${viaSystem.why} Перехожу к установке Python через uv…`, `${viaSystem.why} Switching to installing Python with uv…`));
      clean();
    }
    uv = await installUv(home, env, say, deps);
  }
  say(t(`Готовлю Python ${PYTHON} (uv)…`, `Preparing Python ${PYTHON} (uv)…`));
  let made = await uvVenv([]);
  if (made.why) {
    // uv берёт найденный в системе Python раньше, чем скачивает свой: неполный – второй раз не выбирается
    say(t(`${made.why} Беру Python, который ставит сам uv…`, `${made.why} Using the Python that uv installs itself…`));
    clean();
    made = await uvVenv(['--managed-python']);
    if (made.why) {
      clean();
      throw new StandError(t(`${made.why} Стенду такой Python не подходит, другого uv не поставил. Запустите npx local-triage ` +
        '--doctor и покажите вывод преподавателю.', `${made.why} The stand cannot use this Python, and uv did not install another one. Run npx local-triage ` +
        '--doctor and show the output to your teacher.'));
    }
  }
  await dependencies(uv.file, ['pip', 'install', '--python', python, '--require-hashes', '--no-config',
    '--index-url', indexUrl('uv', env), '-r', requirements]);
  return finish(made.base);

  /** Окружение от uv и проверка Python, который uv на самом деле выбрал: {base} или {why} – каких модулей нет. */
  async function uvVenv(extra) {
    const r = await exec(uv.file, ['venv', venv, '--python', PYTHON, '--no-config', ...extra], { env, timeoutMs: 900000 });
    if (r.code !== 0) throw failed(t('uv venv не создал окружение Python', 'uv venv did not create the Python environment'), r);
    return inspect();
  }

  async function inspect() {
    const { found, crashed, failed: why } = await askPython(python, [], STDLIB, env, deps);
    if (crashed) return { why: t('Python нового окружения не запускается.', 'The Python of the new environment does not start.') };
    if (!found) return { why: t(`Python нового окружения проверить не удалось (${why}).`, `The Python of the new environment could not be checked (${why}).`) };
    if (found.missing.length) {
      const partial = judge({ found: { ...found, version: PYTHON } }).state === 'unfit';
      return { why: partial ? t(`Python ${found.base} неполный: ${lacks(found)}.`, `Python ${found.base} is incomplete: ${lacks(found)}.`)
        : t(`Python ${found.base} проверить не удалось: ${lacks(found)}.`, `Python ${found.base} could not be checked: ${lacks(found)}.`) };
    }
    return { base: found.base };
  }

  /** Окружение из системного Python 3.12: venv и pip по хешам. Окружение не создалось – {ok: false, why}, дальше uv. */
  async function systemVenv(system) {
    say(t(`Готовлю Python ${PYTHON} (системный, venv и pip)…`, `Preparing Python ${PYTHON} (system, venv and pip)…`));
    const r = await exec(system, ['-E', '-s', '-m', 'venv', venv], { env, timeoutMs: 600000 });
    if (r.code !== 0) return { ok: false, why: t(`Системный Python не создал окружение (код ${r.code}).`, `The system Python did not create the environment (code ${r.code}).`) };
    const found = await inspect();
    if (found.why) return { ok: false, why: found.why };
    await dependencies(python, ['-E', '-s', '-m', 'pip', 'install', '--isolated', '--disable-pip-version-check',
      '--no-input', '--index-url', indexUrl('pip', env), '--require-hashes', '-r', requirements]); // сеть или хеши – uv тут не поможет
    return { ok: true, base: found.base };
  }

  async function dependencies(file, args) {
    say(t('Ставлю зависимости приложения по хешам…', 'Installing the app dependencies by hash…'));
    const r = await exec(file, args, { env, timeoutMs: 1800000 });
    if (r.code !== 0) throw failed(t('Зависимости не установились', 'The dependencies were not installed'), r);
  }

  async function finish(basePython) {
    const check = await exec(python, ['-E', '-s', '-c', IMPORT_CHECK], { env, timeoutMs: 120000 });
    if (check.code !== 0) throw failed(t('Окружение Python собрано, но модули не импортируются', 'The Python environment is built, but the modules do not import'), check);
    writeJsonAtomic(marker, { requirements_sha256: sha256File(requirements), python: PYTHON, via: uv ? 'uv' : 'pip',
      uv: uv ? { path: uv.file, version: uv.version } : null, base_python: basePython, at: new Date().toISOString() });
    return python;
  }
}

module.exports = { ensurePython, environmentReady, askPython, judge, findUv, findSystemPython, lacksForUv, installerMissing, installerHint, installerUrl, places, lacks,
  venvPython, UV_VERSION, PYTHON, STDLIB, IMPORT_CHECK, PROBE };
