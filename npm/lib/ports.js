'use strict';
// Порты стенда на 127.0.0.1: кто отвечает на служебном порту и чем это заканчивается для запуска. Одни и те же опрос и
// тексты – у окна (npm/lib/window.js) и у --doctor (npm/lib/doctor.js).

const net = require('node:net');

const { getJson } = require('./http');
const { t } = require('./lang');

/** Ответ служебного порта: free, busy (соединение есть, ответа целиком нет), ours (+status) или foreign. */
async function getStatus(port) {
  const r = await getJson(port, '/status', 2000);
  if (r.state === 'ok') {
    return r.data && r.data.stand === 'local-triage' ? { state: 'ours', status: r.data } : { state: 'foreign' };
  }
  if (r.state === 'bad') return { state: 'foreign' };
  if (r.state === 'free' || r.state === 'busy') return { state: r.state };
  return new Promise((resolve) => { // прочие ошибки соединения: слушает ли кто-то порт вообще
    const socket = net.connect({ port, host: '127.0.0.1' });
    socket.setTimeout(1000, () => { socket.destroy(); resolve({ state: 'free' }); });
    socket.once('connect', () => { socket.destroy(); resolve({ state: 'foreign' }); });
    socket.once('error', () => resolve({ state: 'free' }));
  });
}

/** Опрос служебного порта с ожиданием, пока держатель занят (до 30 с): «занят» не принимается за чужую программу. */
async function settledStatus(port, ms = 30000) {
  const deadline = Date.now() + ms;
  let now = await getStatus(port);
  while (now.state === 'busy' && Date.now() < deadline) {
    await new Promise((r) => setTimeout(r, 1000));
    now = await getStatus(port);
  }
  return now;
}

function portAnswers(port) {
  return new Promise((resolve) => {
    const socket = net.connect({ port, host: '127.0.0.1' });
    const done = (value) => { socket.destroy(); resolve(value); };
    socket.setTimeout(800, () => done(false));
    socket.once('connect', () => done(true));
    socket.once('error', () => done(false));
  });
}

/**
 * Можно ли занять порт: '' – да, иначе код отказа. Порт занимается на миг и сразу отпускается. Соединением этого не
 * узнать: порт, который Windows зарезервировала для Hyper-V, WSL или Docker, не отвечает, но и занять его нельзя.
 */
function takeError(port, host = '127.0.0.1') {
  return new Promise((resolve) => {
    const server = net.createServer();
    server.once('error', (error) => resolve(error.code || String(error)));
    server.listen({ port, host, exclusive: true }, () => server.close(() => resolve('')));
  });
}

const TEXT = {
  busy: (port) => t(`Служебный порт стенда ${port} не отвечает: стенд в другом окне занят долгой операцией. Подождите и ` +
    'запустите стенд снова.', `The stand service port ${port} does not respond: the stand in the other window is busy with ` +
    'a long operation. Wait and start the stand again.'),
  otherHome: (port, home) => t(`Служебный порт ${port} занят стендом с другой служебной папкой (${home}). Запустите этот стенд с ` +
    'другой служебной папкой (--home) или закройте окно того стенда.',
  `Service port ${port} is used by a stand with a different home folder (${home}). Start this stand with ` +
    'a different home folder (--home) or close the window of that stand.'),
  otherVersion: (s) => t(`Работает версия ${s.version} в режиме ${s.mode}. Закройте её окно и запустите снова.`,
    `Version ${s.version} is running in ${s.mode} mode. Close its window and start again.`),
  foreign: (port) => t(`Служебный порт стенда ${port} занят другой программой. Запустите стенд с другой служебной папкой: ` +
    'npx local-triage --home <папка>.', `The stand service port ${port} is used by another program. Start the stand with a different ` +
    'home folder: npx local-triage --home <folder>.'),
  // резервирует порты Windows (для Hyper-V, WSL и Docker); прочие отказы – без догадки о причине
  refused: (port, code, platform = process.platform) => (platform === 'win32' && code === 'EACCES'
    ? t(`Служебный порт стенда ${port} недоступен (${code}): вероятно, Windows зарезервировала его для Hyper-V, WSL или ` +
      'Docker. Запустите стенд с другой служебной папкой: npx local-triage --home <папка>.',
    `The stand service port ${port} is unavailable (${code}): Windows has probably reserved it for Hyper-V, WSL or Docker. ` +
      'Start the stand with a different home folder: npx local-triage --home <folder>.')
    : t(`Служебный порт стенда ${port} занять не удалось (${code}). Запустите стенд с другой служебной папкой: npx ` +
      'local-triage --home <папка>. Если не помогло, покажите это сообщение преподавателю.',
    `The stand service port ${port} could not be taken (${code}). Start the stand with a different home folder: npx ` +
      'local-triage --home <folder>. If that does not help, show this message to your teacher.')),
};

module.exports = { getStatus, settledStatus, portAnswers, takeError, TEXT };
