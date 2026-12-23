'use strict';
// Кластер учебного стенда (раздел 3.4 плана): разбор состояния при каждом запуске и обновление схемы на отдельном
// экземпляре кластера – оригинал не меняется, переключение по метке pg/switch.json.
//
// Разбор идёт по тому, какие папки и метки на месте, а не по тому, на каком шаге оборвался прошлый запуск. Остановка
// процесса на любом шаге оставляет одно из состояний таблицы decide(), и из каждого запуск доводит дело без потери
// оригинала. На Windows Node не умеет fsync папок, поэтому при потере питания гарантия слабее: при неясном
// состоянии стенд не продолжает сам, а сообщает, где лежат оригинал и копия.

const crypto = require('node:crypto');
const fs = require('node:fs');
const path = require('node:path');
const fsx = require('./fsx');

const { StandError, refusal } = require('./paths');
const { t } = require('./lang');
const { readJson, writeJsonAtomic } = require('./stand');
const { npmVersionOf } = require('./version');

const BOOKKEEPING = new Set(['meta', 'schema_version', 'storage_migrations']); // меняются самой миграцией

function fsyncFile(file) {
  const fd = fs.openSync(file, 'r+');
  try { fs.fsyncSync(fd); } finally { fs.closeSync(fd); }
}

function fsyncDir(dir) {
  if (process.platform === 'win32') return; // Node на Windows папки не синхронизирует (гарантия слабее, см. выше)
  const fd = fs.openSync(dir, 'r');
  try { fs.fsyncSync(fd); } finally { fs.closeSync(fd); }
}

function observe(pgDir) {
  const at = (name) => fsx.present(path.join(pgDir, name));
  const mark = readJson(path.join(pgDir, 'switch.json'));
  const nextInfo = readJson(path.join(pgDir, 'next.json'));
  return {
    data: at('data'), next: at('next'), nextTmp: at('next.tmp'), mark, nextInfo,
    markBackup: Boolean(mark && mark.backup && at(path.join('backups', mark.backup))),
    nextBackup: Boolean(nextInfo && nextInfo.backup && at(path.join('backups', nextInfo.backup))),
  };
}

/**
 * Шаги по состоянию – таблица раздела 3.4. Чистая функция:
 *   pg/next.tmp                                      → remove-next-tmp (сервер на копии не запускался)
 *   метка, pg/data и pg/next на месте                 → switch (переключение не началось)
 *   метка, pg/data нет, оригинал в backups, pg/next   → second-rename (первое переименование сделано)
 *   метка, pg/data на месте, pg/next нет              → drop-mark (переключение сделано)
 *   pg/next без метки, pg/data на месте               → remove-next (недоделанная подготовка)
 *   pg/next без метки, pg/data нет, фаза «готов»       → second-rename-unmarked (метка не дожила до носителя)
 *   pg/next без метки, pg/data нет, фаза не «готов»    → restore-original (вернуть оригинал, удалить pg/next)
 *   pg/next.json без pg/next и без метки              → drop-next-json
 *   иное с меткой или pg/next                         → unclear (стенд не продолжает сам)
 */
function decide(s) {
  const steps = s.nextTmp ? ['remove-next-tmp'] : [];
  if (s.mark) {
    if (s.data && s.next) steps.push('switch');
    else if (!s.data && s.markBackup && s.next) steps.push('second-rename');
    else if (s.data && !s.next) steps.push('drop-mark');
    else steps.push('unclear');
  } else if (s.next) {
    if (s.data) steps.push('remove-next');
    else if (s.nextInfo && s.nextInfo.phase === 'ready' && s.nextBackup) steps.push('second-rename-unmarked');
    else if (s.nextBackup) steps.push('restore-original');
    else steps.push('unclear');
  } else if (s.nextInfo) {
    steps.push('drop-next-json');
  }
  return steps;
}

function unclear(pgDir, s) {
  const where = [];
  if (s.data) where.push(t(`рабочий каталог: ${path.join(pgDir, 'data')}`, `working directory: ${path.join(pgDir, 'data')}`));
  if (s.next) where.push(t(`копия после обновления: ${path.join(pgDir, 'next')}`, `copy after the update: ${path.join(pgDir, 'next')}`));
  const name = (s.mark && s.mark.backup) || (s.nextInfo && s.nextInfo.backup);
  if (name) where.push(t(`оригинал до обновления: ${path.join(pgDir, 'backups', name)}`, `original before the update: ${path.join(pgDir, 'backups', name)}`));
  return refusal(t('Обновление схемы базы прервано в состоянии, из которого стенд не продолжает сам. Ничего не удалено. ' +
    `${where.join('; ')}.`, 'The database schema update was interrupted in a state from which the stand does not continue by itself. Nothing was deleted. ' +
    `${where.join('; ')}.`),
  t('Порядок возврата базы до обновления – в README пакета, раздел «Вернуть базу до обновления».',
    'How to restore the database from before the update: see the package README, section "Restore the database from before the update".'));
}

/** Отказ: прежняя установка осталась без базы (why – чего нет), и вернуть её нечем. */
function lost(pgDir, why) {
  const backups = path.join(pgDir, 'backups');
  return refusal(t(`${why} Это прежняя установка стенда, и пустую базу вместо неё стенд сам не создаёт.`,
    `${why} This is an existing stand installation, and the stand does not replace it with an empty database by itself.`),
  t(`Прежние базы – в ${backups}. Начать с новой базы: запустите стенд с ключом --new-database.`,
    `Previous databases are in ${backups}. To start with a new database, run the stand with --new-database.`));
}

/**
 * Что запуск сделает с прерванным обновлением: {s, steps, base, stuck}. base – каталог, который после этих шагов станет pg/data
 * ('' – базы не будет), stuck – отказ, если сам стенд не продолжит. verify(dir, required) – проверка каталогов, которые шаги тронут. Только чтение: по этому же
 * ответу --doctor говорит, встанет ли стенд.
 */
function recovery(pgDir, verify) {
  const s = observe(pgDir);
  const p = (name) => path.join(pgDir, name);
  const steps = decide(s);
  const named = (s.mark && s.mark.backup) || (s.nextInfo && s.nextInfo.backup);
  const original = named ? p(path.join('backups', String(named))) : '';
  const forward = steps.some((step) => ['switch', 'second-rename', 'second-rename-unmarked'].includes(step));
  const base = forward ? p('next') : steps.includes('restore-original') ? original : s.data ? p('data') : '';
  // мажорная версия каждого каталога, который шаги тронут, – до первого переноса или удаления (ревью круга 5)
  if (verify) {
    if (steps.some((step) => step !== 'drop-next-json')) {
      for (const dir of [p('data'), p('next'), p('next.tmp'), original]) {
        // будущий pg/data – целый кластер своей версии; pg/data на месте такой проверке подлежит, когда снимается метка
        if (dir && fsx.present(dir)) verify(dir, dir === base && (dir !== p('data') || steps.includes('drop-mark')));
      }
    }
  }
  return { s, steps, base, stuck: steps.includes('unclear') ? unclear(pgDir, s) : null };
}

/**
 * Доводит прерванное обновление. ops.ensureStopped(dir, port) – сервер на каталоге точно не работает (остановлен с
 * подтверждением каталога или не запущен); false – не установить, каталог не трогается.
 */
async function recover(pgDir, ops, say = () => {}) {
  const { s, steps, stuck } = recovery(pgDir, ops.verify);
  const p = (name) => path.join(pgDir, name);
  for (const step of steps) {
    if (step === 'remove-next-tmp') {
      fsx.rmSync(p('next.tmp'), { recursive: true, force: true });
    } else if (step === 'switch') {
      say(t('Довожу переключение базы после обновления схемы…', 'Finishing the database switch after the schema update…'));
      switchOver(pgDir, s.mark.backup);
    } else if (step === 'second-rename' || step === 'second-rename-unmarked') {
      say(t('Довожу второй шаг переключения базы…', 'Finishing the second step of the database switch…'));
      fsx.renameSync(p('next'), p('data'));
      fsyncDir(pgDir);
      if (fsx.present(p('backups'))) fsyncDir(p('backups'));
      finishSwitch(pgDir);
    } else if (step === 'drop-mark') {
      finishSwitch(pgDir);
    } else if (step === 'remove-next' || step === 'restore-original') {
      const port = s.nextInfo && s.nextInfo.port;
      if (!(await ops.ensureStopped(p('next'), port))) {
        throw new StandError(t(`Не удалось установить, остановлен ли сервер на ${p('next')}: каталог не тронут. Закройте ` +
          'процессы postgres этого стенда и запустите стенд снова.', `Could not determine whether the server on ${p('next')} is stopped: the directory was not touched. Close ` +
          'the postgres processes of this stand and start the stand again.'));
      }
      if (step === 'restore-original') {
        say(t('Обновление схемы не завершилось: возвращаю прежнюю базу на место…', 'The schema update did not finish: putting the previous database back…'));
        fsx.renameSync(p(path.join('backups', s.nextInfo.backup)), p('data'));
        fsyncDir(pgDir);
        fsyncDir(p('backups'));
      }
      fsx.rmSync(p('next'), { recursive: true, force: true });
      fsx.rmSync(p('next.json'), { force: true });
    } else if (step === 'drop-next-json') {
      fsx.rmSync(p('next.json'), { force: true });
    } else {
      throw stuck;
    }
  }
}

function switchOver(pgDir, backup) {
  const backups = path.join(pgDir, 'backups');
  fs.mkdirSync(backups, { recursive: true });
  fsx.renameSync(path.join(pgDir, 'data'), path.join(backups, backup));
  fsyncDir(pgDir);
  fsyncDir(backups);
  fsx.renameSync(path.join(pgDir, 'next'), path.join(pgDir, 'data'));
  fsyncDir(pgDir);
  finishSwitch(pgDir);
}

function finishSwitch(pgDir) {
  // перенос в backups – на диске до снятия меток в любой ветке завершения (ревью круга 4, Д2)
  if (fsx.present(path.join(pgDir, 'backups'))) fsyncDir(path.join(pgDir, 'backups'));
  fsx.rmSync(path.join(pgDir, 'switch.json'), { force: true });
  fsx.rmSync(path.join(pgDir, 'next.json'), { force: true });
  fsyncDir(pgDir);
}

// ---------------------------------------------------------------- копия кластера

function sha256(file) {
  return crypto.createHash('sha256').update(fs.readFileSync(file)).digest('hex');
}

/** Копия остановленного кластера с проверкой SHA-256 каждого файла; ответ – перечень {путь: sha256 оригинала}. */
function copyVerified(source, target) {
  if (fsx.present(path.join(source, 'postmaster.pid'))) {
    throw new StandError(t(`Сервер на ${source} не остановлен (есть postmaster.pid): копия не снимается.`, `The server on ${source} is not stopped (postmaster.pid exists): no copy is taken.`));
  }
  const files = {};
  const walk = (rel) => {
    const from = path.join(source, rel);
    const to = path.join(target, rel);
    fs.mkdirSync(to, { recursive: true });
    // права папки – как у оригинала: PostgreSQL на Linux и macOS принимает каталог данных только 0700 или 0750
    if (process.platform !== 'win32') fs.chmodSync(to, fs.statSync(from).mode & 0o777);
    for (const entry of fs.readdirSync(from, { withFileTypes: true })) {
      const name = path.join(rel, entry.name);
      if (entry.isDirectory()) walk(name);
      else if (entry.isFile()) {
        fs.copyFileSync(path.join(source, name), path.join(target, name));
        const original = sha256(path.join(source, name));
        if (sha256(path.join(target, name)) !== original) throw new StandError(t(`Копия файла базы ${name} не совпала с оригиналом.`, `The copy of database file ${name} does not match the original.`));
        files[name.split(path.sep).join('/')] = original;
      } else {
        throw new StandError(t(`В каталоге базы есть ссылка или особый файл ${name}: копия не снимается.`, `The database directory contains a link or special file ${name}: no copy is taken.`));
      }
    }
  };
  walk('');
  return files;
}

function writeExclusive(file, text) {
  const fd = fs.openSync(file, 'wx');
  try {
    fsx.writeAll(fd, text);
    fs.fsyncSync(fd);
  } finally {
    fs.closeSync(fd);
  }
}

/**
 * Метаданные копии рядом с ней: <имя>.json – вид, версия приложения и пакета npm (для npx local-triage@<версия>),
 * схема; <имя>.pg.pw – копия пароля кластера на момент копии, только для пользователя. Возврат по README берёт версию и
 * пароль отсюда, а не из имени (ревью сборки А, круг 3).
 */
function writeBackupMeta(pgDir, backup, meta, passwordFile, restrict = () => {}) {
  const dir = path.join(pgDir, 'backups');
  let password = '';
  if (passwordFile && fsx.present(passwordFile)) {
    // права – до записи пароля, копия появляется под своим именем только целой (ревью круга 5)
    fsx.writeSecret(path.join(dir, `${backup}.pg.pw`), fs.readFileSync(passwordFile), restrict, { exclusive: true });
    password = `${backup}.pg.pw`;
  }
  writeExclusive(path.join(dir, `${backup}.json`), `${JSON.stringify({ ...meta, password_file: password,
    created: new Date().toISOString() }, null, 1)}\n`);
}

/**
 * Свободное имя копии в pg/backups: ни папки, ни перечня с таким именем нет (ревью сборки А, круг 2) – совпадение до
 * минуты не перезаписывает прежнюю копию и не застревает на переключении.
 */
function uniqueBackupName(pgDir, base) {
  const names = new Set(fsx.namesIn(path.join(pgDir, 'backups')).map((name) => name.toLowerCase())); // не прочитана или не папка – отказ, а не «свободно»
  const taken = (name) => ['', '.files.json', '.json', '.pg.pw'].some((ext) => names.has(`${name}${ext}`.toLowerCase()));
  if (!taken(base)) return base;
  for (let n = 2; n < 1000; n += 1) if (!taken(`${base}-${n}`)) return `${base}-${n}`;
  throw new StandError(t(`В ${path.join(pgDir, 'backups')} нет свободного имени для копии ${base}.`, `There is no free name for copy ${base} in ${path.join(pgDir, 'backups')}.`));
}

function comparable(summary) {
  const out = {};
  for (const [table, count] of Object.entries((summary && summary.tables) || {})) {
    if (!BOOKKEEPING.has(table)) out[table] = count;
  }
  return out;
}

function flat(summary) {
  const out = comparable(summary);
  for (const [state, count] of Object.entries((summary && summary.hub_ops) || {})) out[`hub_ops:${state}`] = count;
  for (const [group, values] of Object.entries((summary && summary.groups) || {})) {
    for (const [value, count] of Object.entries(values || {})) out[`${group}:${value}`] = count;
  }
  return out;
}

/** Копия совпала с оригиналом: строки таблиц (кроме служебных миграции), операции Hub по состояниям, группировки. */
function sameCounts(before, after) {
  const a = flat(before);
  const b = flat(after);
  const differ = Object.keys(a).filter((key) => key in b && a[key] !== b[key]);
  const lost = Object.keys(a).filter((key) => !(key in b) && a[key] !== 0);
  const extra = Object.keys(b).filter((key) => !(key in a) && key.includes(':') && b[key] !== 0);
  return { ok: !differ.length && !lost.length && !extra.length, differ: differ.concat(extra), lost };
}

/**
 * Обновление схемы (раздел 3.4, шаги 1–7). ops: summary(port), stop(dir, port) – остановка с подтверждением
 * каталога, start(dir, port), status(port) – ответ tools status, migrate(port), syncOnly(dir), freePort().
 * Рабочий сервер к началу запущен на ctx.port; к концу – запущен на новом pg/data.
 */
async function updateSchema(pgDir, ctx, ops, say = () => {}) {
  const p = (name) => path.join(pgDir, name);
  const before = await ops.summary(ctx.port);
  if ((before.hub_ops || {}).taken) {
    throw new StandError(t(`Обновление схемы отложено: операций Hub в состоянии «выдана» – ${before.hub_ops.taken}. В стенде ` +
      'Hub выключен, выдавать их некому; обратитесь к преподавателю.', `Schema update postponed: Hub operations in the "issued" state – ${before.hub_ops.taken}. Hub is disabled on the ` +
      'stand, so nobody can issue them; contact your teacher.'));
  }
  const stamp = new Date().toISOString().replace(/[-:]/g, '').replace('T', '-').slice(0, 13);
  // в имени – версия пакета npm: её подставляют в npx local-triage@<версия> при ручном возврате (README пакета)
  let shown = ctx.fromVersion;
  try { shown = npmVersionOf(ctx.fromVersion); } catch { /* версия неизвестна – как есть */ }
  const backup = uniqueBackupName(pgDir, `${stamp}-schema${ctx.schema}-v${shown}`);
  say(t(`Обновляю схему базы ${ctx.schema} → ${ctx.expected}: сначала копия, оригинал не меняется…`, `Updating the database schema ${ctx.schema} → ${ctx.expected}: copy first, the original stays unchanged…`));
  await ops.stop(p('data'), ctx.port);
  fsx.rmSync(p('next.tmp'), { recursive: true, force: true });
  const files = copyVerified(p('data'), p('next.tmp'));
  fsx.renameSync(p('next.tmp'), p('next'));
  fsyncDir(pgDir);
  await ops.syncOnly(p('next'));
  const port = await ops.freePort();
  writeJsonAtomic(p('next.json'), { port, phase: 'preparing', backup, from_version: ctx.fromVersion, to_version: ctx.toVersion });
  fsyncDir(pgDir);
  await ops.start(p('next'), port);
  try {
    await migrateCopy(ops, port, before);
  } catch (error) {
    // временный сервер не переживает отказ: остановка с подтверждением каталога, копия остаётся для разбора при
    // следующем запуске (строка «pg/next без метки, pg/data на месте» – удаление)
    try { await ops.stop(p('next'), port); } catch { /* разберёт следующий запуск */ }
    throw error;
  }
  await ops.stop(p('next'), port);
  fs.writeFileSync(path.join(p('next'), 'local-triage.version'), `${ctx.toVersion}\n`); // схема уже новая (ревью круга 6)
  await ops.syncOnly(p('next'));
  writeJsonAtomic(p('next.json'), { port, phase: 'ready', backup, from_version: ctx.fromVersion, to_version: ctx.toVersion });
  fsyncDir(pgDir);
  fs.mkdirSync(path.join(pgDir, 'backups'), { recursive: true });
  // перечень, метаданные и пароль копии – на месте до переключения, без замены чужого (имя выбрано свободным)
  writeExclusive(path.join(pgDir, 'backups', `${backup}.files.json`), `${JSON.stringify(files, null, 1)}\n`);
  writeBackupMeta(pgDir, backup, { kind: 'schema-update', app_version: ctx.fromVersion, npm_version: shown, schema: ctx.schema },
    ctx.passwordFile, ops.restrict);
  fsyncDir(path.join(pgDir, 'backups'));
  writeJsonAtomic(p('switch.json'), { kind: 'schema-update', backup, from_version: ctx.fromVersion, to_version: ctx.toVersion,
    schema_from: ctx.schema, schema_to: ctx.expected });
  fsyncDir(pgDir);
  switchOver(pgDir, backup);
  await ops.start(p('data'), ctx.port);
  return backup;
}

async function migrateCopy(ops, port, before) {
  const copied = await ops.summary(port);
  const same = sameCounts(before, copied);
  if (!same.ok) throw new StandError(t(`Копия базы не совпала с оригиналом по числу строк (${same.differ.concat(same.lost).join(', ')}).`, `The database copy does not match the original by row count (${same.differ.concat(same.lost).join(', ')}).`));
  await ops.migrate(port);
  const status = await ops.status(port);
  if (status.state !== 'ok') throw new StandError(t(`После обновления схемы база в состоянии «${status.state}».`, `After the schema update the database is in the "${status.state}" state.`));
  const after = await ops.summary(port);
  const kept = sameCounts(before, after);
  if (!kept.ok) throw new StandError(t(`После обновления схемы изменилось число строк (${kept.differ.concat(kept.lost).join(', ')}).`, `The row count changed after the schema update (${kept.differ.concat(kept.lost).join(', ')}).`));
}

/**
 * Незаконченные переносы --new-database среди прежних копий: {name, pw, empty}. had – pg/data на месте, secret – байты файла
 * пароля или null. name – копия, где перенос продолжится, pw – пароль, который в ней уже лежит. Решает содержимое: пароль
 * уходит в копию раньше базы, поэтому такой же пароль и есть признак своей копии. База без пароля рядом или с другим паролем в
 * незаконченной копии – след прежней версии, которая переносила базу первой. Если такая база одна, пароля рядом с ней нет, а
 * метаданные целы, пароль её; иначе чей он, не известно – отказ.
 * empty – пустые копии. Только чтение: по этому же ответу --doctor судит, состоится ли перенос.
 */
function replacedCopies(backups, had, secret) {
  const names = fsx.namesIn(backups).sort();
  const live = [];
  for (const name of names) {
    const dir = path.join(backups, name);
    const meta = (names.includes(`${name}.json`) && readJson(`${dir}.json`)) || {};
    if (meta.state === 'done' || meta.kind === 'schema-update') continue;
    const data = fsx.present(path.join(dir, 'data'));
    if (had && data) continue; // здесь уже лежит другая база
    const pw = fsx.contentOf(path.join(dir, 'pg.pw'), null);
    live.push({ name, data, pw, known: meta.kind === 'replaced' && meta.state === 'moving', same: Boolean(secret && pw && pw.equals(secret)) });
  }
  const bases = live.filter((copy) => copy.data);
  const open = secret ? bases.filter((copy) => !copy.pw || copy.known) : []; // чья база, пароль рядом не говорит
  let found = secret ? bases.find((copy) => copy.same) : bases.filter((copy) => copy.known).pop(); // переносить уже нечего – отметить последнюю
  if (!found && open.length) {
    if (open.length > 1 || open[0].pw || !open[0].known) {
      const list = open.map((copy) => path.join(backups, copy.name)).join(', ');
      throw refusal(t(`В прежних копиях есть база без файла пароля или с другим паролем (${list}), а чей пароль лежит в папке secrets, не установлено. Ничего не изменено.`,
        `The previous copies contain a database without a password file or with a different password (${list}), and whose password is in the secrets folder is not known. Nothing was changed.`),
      t('Покажите это сообщение преподавателю.', 'Show this message to your teacher.'));
    }
    [found] = open;
  }
  const { name, pw } = found || live.find((copy) => copy.same) || { name: '', pw: null };
  return { name, pw, empty: live.filter((copy) => copy.known && !copy.data && !copy.pw).map((copy) => copy.name) };
}

/**
 * --new-database: база pg/data и её пароль (файл pwFile) уходят в копию pg/backups; сервер на pg/data уже остановлен. Ответ – папка
 * копии, '' – переносить нечего. ctx: version – версия стенда у этой базы, restrict(file) – права файла пароля, rebind() –
 * привязка к папке кода нового запуска. Порядок: пароль в копию, метаданные, база, последним – исходный файл пароля. На каком
 * бы шаге перенос ни прервался, у базы в копии уже есть её пароль, а следующий запуск доводит перенос в той же копии.
 */
function setAside(pgDir, pwFile, ctx) {
  const dataDir = path.join(pgDir, 'data');
  const backups = path.join(pgDir, 'backups');
  // всё читается до первой записи: отказ чтения оставляет всё на месте
  const had = fsx.present(dataDir);
  const secret = fsx.contentOf(pwFile, null);
  const { name: begun, pw: copied, empty } = replacedCopies(backups, had, secret);
  for (const one of begun ? [] : empty) { // пустые копии убираются: новая получит своё время и версию
    try {
      fs.rmdirSync(path.join(backups, one));
      fs.rmSync(path.join(backups, `${one}.json`), { force: true });
    } catch { /* причина: в папке что-то есть – она и должна остаться */ }
  }
  if (!begun && !had && !secret) return '';
  const before = (begun && readJson(path.join(backups, `${begun}.json`))) || {};
  let shown = ctx.version;
  try { shown = npmVersionOf(shown); } catch { /* причина: версия неизвестна – в имени копии она как есть */ }
  const created = new Date().toISOString();
  const meta = { kind: 'replaced', app_version: before.app_version || ctx.version, npm_version: before.npm_version || shown, created: before.created || created };
  const name = begun || uniqueBackupName(pgDir, `${created.replace(/[-:]/g, '').replace('T', '-').slice(0, 13)}-replaced-v${shown}`);
  const target = path.join(backups, name);
  if (!begun) {
    fs.mkdirSync(backups, { recursive: true });
    fs.mkdirSync(target); // эксклюзивно: прежняя копия с тем же именем не открывается заново
  }
  const copy = path.join(target, 'pg.pw');
  if (secret) {
    if (!copied) fsx.writeSecret(copy, secret, ctx.restrict); // права – до записи, на место – целым
    const written = fsx.contentOf(copy, null);
    if (!written || !written.equals(secret)) {
      throw new StandError(t(`Копия пароля ${copy} не совпала с ${pwFile}: исходный файл оставлен. Запустите стенд с --new-database снова.`, `The password copy ${copy} does not match ${pwFile}: the original file was kept. Start the stand with --new-database again.`));
    }
    fsyncDir(target);
  }
  if (before.state !== 'moving') writeJsonAtomic(path.join(backups, `${name}.json`), { ...meta, state: 'moving', password_file: '' });
  if (had) fsx.renameSync(dataDir, path.join(target, 'data'));
  // пароль убирается и перенос отмечается законченным, только когда каталог действительно ушёл в копию
  if (fsx.present(dataDir) || (had && !fsx.present(path.join(target, 'data')))) {
    throw new StandError(t(`Перенос прежней базы ${dataDir} в ${target} не подтверждён: пароль базы оставлен на месте. Запустите стенд с --new-database снова.`,
      `The move of the previous database ${dataDir} to ${target} is not confirmed: the database password was left in place. Start the stand with --new-database again.`));
  }
  for (const dir of [target, backups, pgDir]) fsyncDir(dir);
  fsx.rmSync(pwFile, { force: true });
  ctx.rebind(); // до отметки «done»: прерванный после неё запуск уже не ищет незавершённый перенос (ревью круга 6)
  writeJsonAtomic(path.join(backups, `${name}.json`), { ...meta, state: 'done', password_file: secret || copied ? `${name}/pg.pw` : '' });
  return target;
}

module.exports = { fsyncFile, fsyncDir, observe, decide, recovery, recover, lost, updateSchema, copyVerified, sameCounts, switchOver, uniqueBackupName, writeBackupMeta, replacedCopies, setAside,
  BOOKKEEPING };
