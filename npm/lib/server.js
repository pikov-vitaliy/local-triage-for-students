'use strict';
// Чей сервер PostgreSQL отвечает на каталоге стенда: разбор ответа whoami, pg_ctl status и postmaster.pid. Держатель
// (npm/lib/supervisor.js) решает по нему, подключаться, ждать или отказать; --doctor берёт отсюда postmaster.pid и текст.

const fs = require('node:fs');
const path = require('node:path');

const { unread } = require('./fsx');
const { StandError } = require('./paths');
const { tail } = require('./proc');
const { t } = require('./lang');

const STARTING = /starting up|not yet accepting connections|in recovery mode/i;

/** postmaster.pid каталога: первая строка – номер процесса, четвёртая – порт. Нет файла – null. */
function pidFile(dir) {
  try {
    const lines = fs.readFileSync(path.join(dir, 'postmaster.pid'), 'utf8').split(/\r?\n/);
    return { pid: Number(lines[0]) || 0, port: Number(lines[3]) || 0 };
  } catch (error) {
    if (error.code === 'ENOENT') return null;
    return { pid: 0, port: 0, unreadable: true, code: error.code }; // файл есть, но не прочитан: остановку он не доказывает
  }
}

/**
 * Разбор состояния сервера. deps: tools(args, port, ms) – служебная команда приложения, pgStatus(dir) – pg_ctl status,
 * portAnswers(port). last – почему whoami не подтвердил каталог: text и python (команда не ответила сама, сбой Python); pid и
 * serverPort – процесс и порт из прочитанного тогда postmaster.pid: второе чтение могло бы ответить иначе.
 *
 * running – отвечает, и это он; foreign – на порту другой каталог; starting – процесс жив и ещё восстанавливается;
 * unconfirmed – отвечает, но каталог не подтвердить (не подходит пароль или не работает Python стенда); elsewhere –
 * сохранённый порт молчит, а сервер отвечает на порту из postmaster.pid; stale – pg_ctl status видит живой процесс из
 * postmaster.pid, но PostgreSQL нигде не отвечает (номер процесса после сбоя достался другой программе); down – не
 * работает. Порт неизвестен (stand.json утрачен) – всё равно pg_ctl status: работающий сервер не принимается за
 * остановленный.
 */
function serverState({ tools, pgStatus, portAnswers }) {
  const last = {};
  const forget = () => Object.assign(last, { text: '', python: false, pid: 0, serverPort: 0 });
  forget();

  async function classify(dir, port) {
    forget();
    if (port) {
      const { code, answer, result } = await tools(['whoami', '--expect-data-dir', dir], port, 60000);
      if (code === 0) return 'running';
      // чужой – только по ответу самой команды: код 1 даёт и Python, который не смог загрузить модуль
      if (code === 1 && answer && answer.match === false) return 'foreign';
      if (answer && answer.error) last.text = String(answer.error);
      else {
        last.python = true;
        last.text = tail((result && (result.stderr || result.stdout || (result.error && result.error.message))) || '', 8) ||
          t(`код ${code}, вывода нет`, `code ${code}, no output`);
      }
    }
    const st = await pgStatus(dir);
    if (st.code === 3) return 'down';
    // 4 – каталог не признан кластером: pg_ctl ничего не проверял; ни «остановлен», ни «работает» (ревью круга 6)
    if (st.code === 4) return 'notcluster';
    if (st.code !== 0) {
      throw new StandError(t(`pg_ctl status для ${dir} не ответил штатно (код ${st.code}): состояние сервера неизвестно, ничего ` +
        'не изменено. Запустите стенд снова; если повторится – переустановите: npx local-triage --reinstall.', `pg_ctl status for ${dir} did not answer normally (code ${st.code}): the server state is unknown, nothing ` +
        'was changed. Start the stand again; if it happens again, reinstall: npx local-triage --reinstall.'));
    }
    if (STARTING.test(last.text)) return 'starting';
    const pf = pidFile(dir);
    if (pf) Object.assign(last, { pid: pf.pid, serverPort: pf.port });
    if (port && (await portAnswers(port))) {
      if (pf && pf.port && pf.port !== port) {
        const there = await tools(['whoami', '--expect-data-dir', dir], pf.port, 60000);
        if (there.code === 0) return 'elsewhere';
      }
      return 'unconfirmed';
    }
    if (pf && pf.port && pf.port !== port && (await portAnswers(pf.port))) return 'elsewhere';
    if (pf && pf.unreadable) throw unread(path.join(dir, 'postmaster.pid'), pf.code); // совет удалить файл – только когда он прочитан
    return 'stale';
  }

  return { classify, last };
}

/**
 * Остановка сервера на каталоге: сигнал – только подтверждённому, каталог сверяется по порту до сигнала. Ответ – точно ли
 * сервер остановлен; почему нет, сказано в окне. deps: serverOn(dir, port) – classify, awaitStartup – ждать конца
 * восстановления, confirmDown(dir) – точно ли не работает, pgStop(dir, режим) – pg_ctl stop, refusal(who, dir, port) –
 * текст отказа с причиной, last – причина последнего classify.
 */
function serverStop({ serverOn, awaitStartup, confirmDown, pgStop, say, last, refusal }) {
  return async function stopServer(dir, port) {
    let who = await serverOn(dir, port);
    if (who === 'starting') who = await awaitStartup(dir, port, 120000);
    if (who === 'notcluster') return confirmDown(dir); // только «точно остановлен», иначе каталог не трогается
    if (who === 'elsewhere') return stopServer(dir, last.serverPort);
    if (who === 'stale' || who === 'starting') {
      say(refusal(who, dir, port));
      return false;
    }
    if (who === 'foreign') {
      say(t(`На порту ${port} отвечает сервер с другим каталогом данных: сигнал остановки не посылается.`, `A server with a different data directory answers on port ${port}: no stop signal is sent.`));
      return false;
    }
    if (who === 'unconfirmed') { // причина – та же, что при запуске: сбой Python, пароль или ответ команды
      say(`${t(`Сервер на ${dir} работает, но его каталог не подтверждён: сигнал остановки не посылается.`, `The server on ${dir} is running, but its directory is not confirmed: no stop signal is sent.`)} ${refusal(who, dir, port)}`);
      return false;
    }
    if (who === 'down') return confirmDown(dir);
    const fast = await pgStop(dir, 'fast');
    if (fast.code !== 0) {
      // за 30 с сервер на каталоге мог смениться: сигнал – только снова подтверждённому
      const again = await serverOn(dir, port);
      if (again === 'running') {
        say(t('PostgreSQL не остановился штатно за 30 с – останавливаю немедленно.', 'PostgreSQL did not stop normally within 30 s – stopping it immediately.'));
        await pgStop(dir, 'immediate');
      } else if (again !== 'down') {
        const python = last.python ? t('\nСлужебная команда Python завершилась сбоем:', '\nThe Python service command failed:') : '';
        say(`${t(`Сервер на ${dir} после штатной остановки не подтверждён: немедленная остановка не посылается.`, `The server on ${dir} is not confirmed after the normal stop: no immediate stop is sent.`)}${python}${last.text ? `\n${last.text}` : ''}`);
        return false;
      }
    }
    return confirmDown(dir);
  };
}

/** Что сказать при выходе о сервере, которому сигнал не посылался: по последнему classify; '' – говорить не о чем. why –
 * причина, которой окно ещё не видело. */
function leftText(who, why = '') {
  if (who === 'running') return t('PostgreSQL стенда оставлен работать: сигнал остановки ему не посылался.', 'The stand PostgreSQL was left running: no stop signal was sent to it.');
  const reason = why ? ` ${why}` : '';
  if (['unconfirmed', 'starting', 'elsewhere', 'process'].includes(who)) {
    return `${t('На каталоге базы работает процесс PostgreSQL, но по SQL он не подтверждён: сигнал остановки не посылался.', 'A PostgreSQL process is running on the database directory, but it is not confirmed via SQL: no stop signal was sent.')}${reason}`;
  }
  if (['stale', 'foreign', 'error', 'notcluster'].includes(who)) {
    return `${t('Работает ли PostgreSQL стенда, не установлено: сигнал остановки не посылался.', 'Whether the stand PostgreSQL is running could not be determined: no stop signal was sent.')}${reason}`;
  }
  return '';
}

/** Отказ «каталог не подтверждён»: не подошёл пароль, другой ответ команды или сбой самого Python стенда. */
function unconfirmedText(last, { dir, port, pgCtl }) {
  const stop = `"${pgCtl}" stop -D "${dir}" -m fast`;
  if (last.python) {
    return t(`На порту ${port} отвечает PostgreSQL, но подтвердить, что это сервер стенда с каталогом ${dir}, не удалось: ` +
      `служебная команда Python завершилась сбоем.\n${last.text}\nНичего не изменено: порт, журнал и сервер оставлены как были. ` +
      `Поставьте окружение Python заново: npx local-triage --reinstall. Остановить сервер вручную: ${stop}`,
    `PostgreSQL answers on port ${port}, but it could not be confirmed as the stand server with directory ${dir}: ` +
      `the Python service command failed.\n${last.text}\nNothing was changed: the port, log and server are left as they were. ` +
      `Reinstall the Python environment: npx local-triage --reinstall. To stop the server manually: ${stop}`);
  }
  const auth = /password authentication failed/i.test(last.text);
  return t(`На порту ${port} отвечает PostgreSQL, но подтвердить, что это сервер стенда с каталогом ${dir}, не удалось – ` +
    `${auth ? 'не подходит пароль в secrets/pg.pw' : `ответ: ${last.text || 'нет ответа'}`}. Ничего не изменено: порт, ` +
    `журнал и сервер оставлены как были. ${auth ? 'Верните прежний файл пароля или остановите' : 'Остановите'} сервер ` +
    `вручную: ${stop}`, `PostgreSQL answers on port ${port}, but it could not be confirmed as the stand server with directory ${dir} – ` +
    `${auth ? 'the password in secrets/pg.pw does not match' : `answer: ${last.text || 'no answer'}`}. Nothing was changed: the port, ` +
    `log and server are left as they were. ${auth ? 'Restore the previous password file or stop' : 'Stop'} the server ` +
    `manually: ${stop}`);
}

/** Процесс из postmaster.pid есть, а PostgreSQL не отвечает: [что нашлось, что сделать]. pid – из уже прочитанного файла;
 * 0 – номера в нём не оказалось (файл исчез или перезаписывается): удалять нечего, проверять некого. */
function staleText(dir, pid) {
  if (!pid) {
    return [t(`pg_ctl status нашёл процесс PostgreSQL на ${dir}, но номера процесса в postmaster.pid уже нет, и ни на каком порту PostgreSQL не отвечает.`,
      `pg_ctl status found a PostgreSQL process on ${dir}, but postmaster.pid no longer contains its number, and PostgreSQL does not answer on any port.`),
    t('Подождите минуту и запустите стенд снова. Если повторится, покажите это сообщение преподавателю.',
      'Wait a minute and start the stand again. If it happens again, show this message to your teacher.')];
  }
  return [t(`В ${dir} лежит postmaster.pid процесса ${pid}: процесс работает, но PostgreSQL ни на каком порту не отвечает. Вероятно, файл остался после сбоя, а номер процесса достался другой программе.`,
    `${dir} contains postmaster.pid of process ${pid}: the process is running, but PostgreSQL does not answer on any port. The file probably remained after a crash and the process number went to another program.`),
  t(`Проверьте, что процесс ${pid} – не postgres (Диспетчер задач или ps), удалите файл postmaster.pid и запустите стенд снова.`,
    `Check that process ${pid} is not postgres (Task Manager or ps), delete postmaster.pid and start the stand again.`)];
}

/**
 * Почему служебная команда ensure-database не подтвердила базу: null – подтвердила; missing – сервер свой, базы нет;
 * foreign – другой каталог данных; failed – команда не ответила (text). Код 1 без ответа – сбой Python, а не «базы нет».
 */
function databaseAnswer({ code, answer, result }) {
  if (code === 0 && answer) return null;
  if (code === 1 && answer && answer.match === false) return { kind: 'foreign', directory: answer.data_directory };
  if (code === 1 && answer && answer.exists === false) return { kind: 'missing' };
  return { kind: 'failed', text: answer && answer.error ? String(answer.error) : silent(code, result) };
}

/** Отказ запуска по ответу databaseAnswer: null – база на месте; lost – база пропала, и её предлагают вернуть из копии. */
function baseProblem(base, port) {
  if (!base) return null;
  if (base.kind === 'missing') return { lost: true, text: t('Базы triage в кластере нет.', 'The cluster has no triage database.') };
  if (base.kind === 'foreign') {
    return { lost: false, text: t(`Сервер на порту ${port} – не кластер этого стенда (${base.directory}): записи не было.`,
      `The server on port ${port} is not this stand's cluster (${base.directory}): nothing was written.`) };
  }
  return { lost: false, text: t(`База не подготовлена: ${base.text}`, `The database is not prepared: ${base.text}`) };
}

/** Что сказала команда, которая не ответила как положено: хвост её вывода. */
function silent(code, result) {
  return tail(result.stderr || result.stdout, 8) || t(`код ${code}, вывода нет`, `code ${code}, no output`);
}

/** Состояние схемы из служебной команды status (код 0 или 1 с ответом) или {error} – команда не ответила: «неизвестно»
 * за состояние не выдаётся (§3.4, ревью круга 6). */
function schemaAnswer({ code, answer, result }) {
  if (answer && !answer.error && (code === 0 || code === 1)) return answer;
  return { error: answer && answer.error ? String(answer.error) : silent(code, result) };
}

/** Почему стенд нельзя открыть сразу после обновления схемы: текст отказа или '' – база на месте, схема готова. */
function updateProblem(base, schema) {
  if (base && base.kind === 'failed') {
    return t(`После обновления схемы база не проверена: ${base.text}`, `The database was not checked after the schema update: ${base.text}`);
  }
  if (base) return t('После обновления схемы база triage не найдена на рабочем сервере.', 'After the schema update the triage database was not found on the working server.');
  if (schema.state === 'ok') return '';
  return t(`После обновления схемы база в состоянии «${schema.state}».`, `After the schema update the database is in the "${schema.state}" state.`);
}

module.exports = { pidFile, serverState, serverStop, leftText, unconfirmedText, staleText, databaseAnswer, baseProblem, schemaAnswer, updateProblem };
