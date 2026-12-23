(function () {
  'use strict';
  var runNode = document.getElementById('run');
  var runId = runNode ? runNode.dataset.events.split('/')[2] : null;
  var current = null, arrived = null, pollBusy = false, pollFailures = 0, historyBusy = false;
  var FRESH_MS=15000;  // дольше без ответа приложения показания на странице свежими не считаются
  function set(id, value) { var e=document.getElementById(id); if(e) e.textContent=value; }
  function age(stamp) { if(!stamp) return null; var t=typeof stamp==='number'?stamp*1000:Date.parse(stamp); return Number.isFinite(t)?Math.max(0,Math.floor((Date.now()-t)/1000)):null; }
  function ago(stamp) { var s=age(stamp); return s===null?ltT('ещё не было'):s<60?ltT('{n} с назад',{n:s}):ltT('{n} мин назад',{n:Math.floor(s/60)}); }
  function number(n) { return typeof n==='number'&&Number.isFinite(n)?n.toLocaleString(ltLocale(),{maximumFractionDigits:1}):'–'; }
  function finalState(s) { return ['done','stopped','error','interrupted'].indexOf(s)>=0; }
  function get(url) { var c=new AbortController(), t=setTimeout(function(){c.abort();},5000); return fetch(url,{signal:c.signal,cache:'no-store'}).then(function(r){if(!r.ok) throw new Error('HTTP'); return r.json();}).finally(function(){clearTimeout(t);}); }
  // Полосы «ход разбора» и «ход получения» на любой странице. Задача закончилась – полоса говорит итог, пока её не
  // скроют; началась следующая – она показана первой, а итог прежней остаётся рядом ссылкой. «Скрыть» – до перехода
  // на другую страницу и только для показанных задач: счётчик и страница «Задачи» от него не зависят.
  function taskBar(name,text,brief) {
    var root=document.getElementById('active-'+name+'-bar'), link=document.getElementById('active-'+name+'-link'), done=document.getElementById('active-'+name+'-finished');
    var close=document.getElementById('active-'+name+'-dismiss'), goingTitle=close&&close.title;
    var shown=null, finished=null, dismissed={};
    function draw() {
      if(!root) return;
      var main=shown&&!dismissed[shown.id]?shown:finished;  // первая задача скрыта или её нет – место итогу другой, если он есть
      root.hidden=!main;
      if(!main) return;
      link.href=main.url;link.textContent=text(main);
      root.classList.toggle('is-done',finalState(main.state));
      if(close) close.title=finalState(main.state)?ltT('Скрыть итог'):goingTitle;
      done.hidden=!finished||finished.id===main.id;
      if(!done.hidden){done.href=finished.url;done.textContent=brief(finished);}
    }
    if(close) close.onclick=function(){if(shown)dismissed[shown.id]=true;if(finished)dismissed[finished.id]=true;finished=null;root.hidden=true;};
    return {
      last:function(){return shown?shown.id:null;},
      patch:function(id,values){if(shown&&shown.id===id){Object.keys(values).forEach(function(k){shown[k]=values[k];});draw();}},
      // items – идущие, первая показывается; last – состояние показанной в прошлый раз (null – её больше нет)
      update:function(items,last){
        if(shown&&(!last||last.id!==shown.id)) last=null;
        if(last&&finalState(last.state)&&!dismissed[last.id]) finished=last;
        else if(finished&&((shown&&finished.id===shown.id)||items.some(function(i){return i.id===finished.id;}))) finished=null;  // удалена или снова идёт
        shown=items[0]||(last&&finalState(last.state)?last:null);
        draw();
      }
    };
  }
  function runText(r) {
    return (r.project_name?r.project_name+' · ':'')+(r.state==='done'?(r.failed?ltT('Завершён с ошибками'):ltT('Разбор завершён')):(r.state_label||r.state))+' · '+r.done+' / '+r.total+
      (r.eta_s!==null&&r.eta_s!==undefined?' · '+ltT('осталось ~{time}',{time:ltDuration(r.eta_s)}):'')+' · '+ltT('открыть ход разбора')+(r.slow_text?' · '+r.slow_text:'');
  }
  function researchHead(r) { return (r.project_name?r.project_name+' · ':'')+ltT('Исследование компонентов №{id}: {state}',{id:r.id,state:r.state_label||r.state}); }
  function researchText(r) {
    var parts=[researchHead(r),ltT('сохранено {saved} из {total}',{saved:r.rows_saved||0,total:r.rows_total||0})];
    if(r.rows_unchanged) parts.push(ltT('без изменений {n}',{n:r.rows_unchanged}));
    if(r.rows_failed) parts.push(ltT('не получено {n}',{n:r.rows_failed}));
    if(r.rows_unknown) parts.push(ltT('результат неизвестен {n}',{n:r.rows_unknown}));
    return parts.join(' · ')+' · '+ltT('открыть ход получения');
  }
  var runBar=taskBar('run',runText,function(r){return ltT('Прогон №{id}: {state}',{id:r.id,state:r.state_label||r.state})+' · '+r.done+' / '+r.total;});
  var researchBar=taskBar('research',researchText,researchHead);
  // Карточка SAST ждёт ответа модели: «идёт N с» – только пока модель занята этой находкой, «обычно около M» – ориентир
  // по прошлым прогонам; доли готовности нет (ADR-0070). Значения приходят опросом состояния карточки; ответов нет
  // дольше FRESH_MS – разбор мог закончиться, счёт не продолжается. Скрытая вкладка не опрашивается: после возврата на
  // неё о потере связи говорится, только если ответа нет ещё столько же.
  var pendingSince=null, pendingAt=null, visibleAt=0;  // начало счёта, последний ответ (null – разбор закончился), возврат на вкладку
  function pendingTick() {
    var box=document.getElementById('pending-time'), elapsed=document.getElementById('pending-elapsed'), now=performance.now();
    if(!box) return;
    var old=pendingAt!==null&&now-pendingAt>FRESH_MS, lost=old&&now-visibleAt>FRESH_MS;
    elapsed.hidden=!lost&&(old||pendingSince===null);
    elapsed.classList.toggle('text-warn',lost);
    if(!elapsed.hidden) elapsed.textContent=lost?ltT('нет свежих данных: состояние разбора неизвестно'):ltT('идёт {time}',{time:ltDuration((now-pendingSince)/1000)});
    box.hidden=elapsed.hidden&&document.getElementById('pending-usual').hidden;
  }
  function pendingShow(p) {
    var usual=document.getElementById('pending-usual');
    pendingAt=p?performance.now():null;
    pendingSince=p&&typeof p.elapsed_s==='number'?pendingAt-p.elapsed_s*1000:null;
    usual.hidden=!p||typeof p.usual_s!=='number';
    if(!usual.hidden) usual.textContent=ltT('обычно около {time} у этой модели',{time:ltDuration(p.usual_s)});
    if(p) set('pending-state',p.state_label);
    pendingTick();
  }
  var pendingBox=document.getElementById('pending-run');
  if(pendingBox) {
    var began=document.getElementById('pending-elapsed').getAttribute('data-elapsed');
    pendingAt=performance.now();
    if(began!==null) pendingSince=pendingAt-Number(began)*1000;
    pendingBox.addEventListener('lt:poll',function(e){pendingShow(e.detail&&e.detail.pending_run);});
    setInterval(pendingTick,1000);
  }
  function status(s) {
    if(!s || !s.run) return;
    current=s;arrived=performance.now();
    runBar.patch(s.run.id,{state:s.run.state,state_label:s.run.state_label,done:s.run.done,total:s.run.total,failed:s.run.failed,eta_s:s.eta_s,slow_text:(s.slow_model||{}).text||''});
    if(runNode) {
      var m=s.metrics||{}, host=m.host||{}, mem=host.memory;
      set('obs-ram',mem?number(mem.used_bytes/1073741824)+' / '+number(mem.total_bytes/1073741824)+' GiB':ltT('Недоступно'));
      set('obs-ram-source',host.status==='fresh'?'Windows · '+ago(host.sampled_at):host.status==='stale'?ltT('Данные хоста устарели')+' · '+ago(host.sampled_at):host.status==='remote'?ltT('Модель на сервере в сети: память и процессор этого компьютера не показываются'):ltT('Сборщик хоста не передал измерение'));
      set('obs-cpu',host.cpu_pct!==null&&host.cpu_pct!==undefined?number(host.cpu_pct)+'%':ltT('Недоступно'));
      // сборщик метрик компьютера не работает (HOSTCOL-01): предупреждение появляется и уходит вместе с ним
      // у прогона внешним провайдером – своё предупреждение: без сборщика не уходят внешние запросы (ревью круг 18)
      var cwx=document.getElementById('collector-warning-external');
      if(cwx){var cx=s.collector||{};cwx.hidden=!(cx.state==='stale'||cx.state==='missing');}
      var cw=document.getElementById('collector-warning'), c=s.collector||{};
      if(cw) {
        cw.hidden=!((c.state==='stale'||c.state==='missing')&&host.status!=='remote');
        var cd=cw.querySelector('[data-collector-detail]'), cdw=cw.querySelector('[data-collector-detail-wrap]');
        if(cd)cd.textContent=c.detail||'';if(cdw)cdw.hidden=!c.detail;
        // внешние запросы встают только в контейнере без свежих адресов компьютера (те же условия, что у отказа)
        var ce=cw.querySelector('[data-collector-external]');
        if(ce)ce.hidden=!(cw.getAttribute('data-external-on')==='1'&&c.expected&&!c.addresses);
      }
      var devices=((m.gpu||{}).gpus||[]), details=document.getElementById('obs-gpus'), list=document.getElementById('obs-gpu-list');
      if(details && list) {
        details.hidden=devices.length<2;
        while(list.children.length>devices.length) list.lastChild.remove();
        devices.forEach(function(g,i){
          var row=list.children[i];if(!row){row=document.createElement('li');list.appendChild(row);}
          row.textContent=(g.name||ltT('Неизвестная видеокарта'))+' · '+number(g.utilization_pct)+(g.utilization_pct==null?'':'%')+' · '+number(g.memory_used_mb)+' / '+number(g.memory_total_mb)+' MiB · '+number(g.temperature_c)+' °C · '+ltT('{n} Вт',{n:number(g.power_w)});
        });
      }
      var tiles=document.querySelector('section.tiles');if(tiles) tiles.classList.toggle('measurements-stale',m.resource_status!=='fresh');
      set('obs-resource-time',ltT('Ресурсы: {state}',{state:m.pending?ltT('измерение ещё не готово'):m.resource_status==='fresh'?ltT('измерение {ago}',{ago:ago(m.observed_at)}):m.resource_status==='stale'?ltT('снимок устарел'):ltT('недоступны')})+(m.error?' · Ollama: '+m.error:'')+(m.history_error?' · '+m.history_error:''));
      health();
    }
  }
  var MODEL_SILENCE_S=180;  // тот же порог «модель молчит», что и в подсказке ниже
  function health() {
    if(!current||!runNode) return;
    var r=current.run,c=current.current||{};
    var stale=arrived===null||performance.now()-arrived>FRESH_MS;
    var signal=c.last_model_event_at||c.request_started_at;
    var silent=!stale && r.state==='running' && !!signal && age(signal)>MODEL_SILENCE_S;
    var message=stale?ltT('Нет свежих данных страницы. Переподключение…'):r.state==='done'?(r.failed?ltT('Разбор завершён с ошибками: {n}',{n:r.failed}):ltT('Разбор завершён')):finalState(r.state)?(r.state_label||r.state):r.state==='paused'?ltT('Разбор на паузе'):c.last_model_event_at?ltT('Последние данные модели: {ago}',{ago:ago(c.last_model_event_at)}):ltT('Ожидаем данные модели. Это может включать загрузку модели и обработку входа.');
    if(silent) message=ltT('Долго нет новых данных модели: {ago}. Проверьте состояние запроса.',{ago:ago(signal)});
    set('obs-health',message);
    var el=document.getElementById('obs-health');if(el)el.classList.toggle('text-warn',stale||silent);
    set('obs-result-time',ltT('Последний сохранённый результат: {ago}',{ago:ago(current.last_result_at)})+' · '+(stale?ltT('связь со страницей устарела'):ltT('связь со страницей {n} с назад',{n:Math.floor((performance.now()-arrived)/1000)})));
  }
  // Один опрос на всё (план dev42, пункт 157): счётчик «Задачи», полосы, показания открытого прогона и страница
  // «Задачи» рисуются из одного ответа. Номера показанных последними – чтобы итог закончившейся задачи не пропал.
  var tasksPage=document.getElementById('tasks-lists'), tasksHtml=null;
  function poll() {
    if(pollBusy||document.hidden) return;
    pollBusy=true;
    var query=[];
    if(runId) query.push('run='+runId);
    if(runBar.last()) query.push('last_run='+runBar.last());
    if(researchBar.last()) query.push('last_research='+researchBar.last());
    if(tasksPage) query.push('page=1');
    get('/api/tasks/active'+(query.length?'?'+query.join('&'):'')).then(function(s){
      pollFailures=0;
      counter(s.count,s.failed);
      if(s.sources.runs.ok) runBar.update(s.sources.runs.items,s.last_run);
      if(s.sources.research.ok) researchBar.update(s.sources.research.items,s.last_research);
      if(s.open_run) status(s.open_run);
      lists(s.html);
    }).catch(function(){
      pollFailures+=1;
      if(pollFailures===3) counter(null,[]);
    }).finally(function(){
      var stale=document.getElementById('tasks-stale');if(stale)stale.hidden=pollFailures<3;
      pollBusy=false;
    });
  }
  // count: null – приложение не отвечает; failed – названия источников, которые не прочитались
  function counter(count,failed) {
    var link=document.getElementById('tasks-link'), badge=document.getElementById('tasks-count');
    if(!link) return;
    var unknown=count===null||failed.length>0;
    badge.hidden=!count&&!unknown;
    badge.classList.toggle('is-unknown',unknown);
    badge.textContent=(count||'')+(unknown?'?':'');
    var text=count===null?ltT('Нет связи с приложением: сколько задач идёт, неизвестно.')
      :(count?ltT('Идёт задач: {n}.',{n:count}):unknown?'':ltT('Сейчас ничего не идёт.'))+(failed.length?' '+ltT('Не удалось прочитать: {titles}.',{titles:failed.join(', ')}):'');
    link.title=ltT('Задачи')+'. '+text.trim();  // на узком экране подписи нет: раздел называют подсказка и имя ссылки
    link.setAttribute('aria-label',link.title);
  }
  function lists(html) {
    if(typeof html!=='string'||html===tasksHtml) return;  // разметка приходит только на page=1
    tasksHtml=html;
    var focused=tasksPage.contains(document.activeElement)?document.activeElement.getAttribute('href'):null;
    tasksPage.innerHTML=html;  // разметка шаблона приложения, значения экранированы (tasks/lists.html)
    if(window.ltLocalizeTimes) window.ltLocalizeTimes(tasksPage);
    var again=focused&&Array.from(tasksPage.querySelectorAll('a')).find(function(a){return a.getAttribute('href')===focused;});
    if(again) again.focus({preventScroll:true});
  }
  function graph(id,points,key) {
    var svg=document.getElementById(id);if(!svg)return;
    while(svg.firstChild)svg.removeChild(svg.firstChild);
    var values=points.map(function(p){return p[key];}).filter(function(v){return typeof v==='number'&&Number.isFinite(v);});
    if(!values.length){var t=document.createElementNS('http://www.w3.org/2000/svg','text');t.setAttribute('x','8');t.setAttribute('y','45');t.textContent=ltT('Нет измерений');svg.appendChild(t);return;}
    var max=key==='gpu'?100:Math.max.apply(null,values)*1.1||1;
    var d='',previous=null,begin=points[0].at,end=points[points.length-1].at;
    points.forEach(function(p){var v=p[key];if(typeof v!=='number'||!Number.isFinite(v)){previous=null;return;}var x=8+(p.at-begin)*304/Math.max(1,end-begin), y=77-v/max*52;var join=previous&&p.source_epoch===previous.source_epoch&&p.at-previous.at<130;d+=(join?' L':' M')+x.toFixed(1)+','+y.toFixed(1);previous=p;});
    var label=document.createElementNS('http://www.w3.org/2000/svg','text');label.setAttribute('x','8');label.setAttribute('y','15');label.textContent=ltT('Последний замер {last} · пик {peak}',{last:number(values[values.length-1]),peak:number(Math.max.apply(null,values))});svg.appendChild(label);
    var path=document.createElementNS('http://www.w3.org/2000/svg','path');path.setAttribute('d',d);path.setAttribute('fill','none');path.setAttribute('stroke','currentColor');path.setAttribute('stroke-width','2');svg.appendChild(path);
  }
  function history() {
    var choice=document.getElementById('obs-window');
    if(!runNode||!choice||historyBusy||document.hidden)return;  // у удалённого исполнителя истории ресурсов нет
    historyBusy=true;
    get('/api/metrics/history?window='+choice.value+(runId?'&run='+runId:'')).then(function(s){graph('obs-gpu-chart',s.points,'gpu');graph('obs-vram-chart',s.points,'vram');graph('obs-ram-chart',s.points,'ram');}).catch(function(){}).finally(function(){historyBusy=false;});
  }
  document.addEventListener('triage:status',function(e){status(e.detail);});
  document.addEventListener('visibilitychange',function(){if(!document.hidden){visibleAt=performance.now();pendingTick();poll();history();}});
  var choice=document.getElementById('obs-window');if(choice)choice.onchange=history;
  poll();history();setInterval(health,1000);setInterval(poll,5000);
  if(runNode)setInterval(history,10000);
})();
