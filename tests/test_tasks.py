"""«Задачи» (план dev42, пункты 157 и 156): один ответ /api/tasks/active для счётчика, полос, страницы прогона и страницы
«Задачи»; сбой одного источника виден и не прячет остальные; ориентир времени ответа – точная медиана прошлых прогонов
той же модели на том же сервере."""
from __future__ import annotations

import html
import json
import logging
import re
import threading
import time

import pytest

import test_web
from app import examples, i18n, journal, tasks, triage
from app.storage import DatabaseBusy, postgresql
from app.view import fmt_duration, fmt_mib, fmt_num
from fake_chat_api import FakeChatApi
from fake_ollama import default_reply
from run_helpers import run_execution
from test_sca_research_net import start_run as start_research
from test_web import ORIGIN, prepared, wait_run
from test_web import start_run as start_triage

web = test_web.web  # приложение с поддельной Ollama – та же подготовка, что у остальных проверок страниц
MODEL = "qwen2.5-coder:14b"
URL = "/api/tasks/active"


def quiet(web):
    """Очередь прогонов остановлена: состояния ставит тест."""
    web.app.state.runner.shutdown()
    return web.app.state.db


def make_run(db, pid: int, state: str, ids=(), execution=None, model: str = MODEL) -> int:
    run = db.create_run(pid, model, "all", "p", list(ids), execution=execution)
    if state != "queued":
        assert db.set_run_state(run, state)
    return run


def answer(db, run: int, seconds: float, *, state: str = "done", partial: bool = False, prep: float = 0.0,
           stats: dict | None = None) -> None:
    """Обработанная находка: ответ модели занял seconds, подготовка до него – prep; у ошибки вердикта нет. stats –
    другие замеры вердикта вместо времени ответа."""
    stats = {"total_s": seconds} if stats is None else stats
    item = db.next_pending_item(run)
    verdict = None if state == "error" else db.save_verdict("h", MODEL, "p", {"verdict": "unclear"}, stats)
    db.finish_item(run, item["id"], state, verdict_id=verdict, seconds=seconds + prep, model_call=True,
                   model_seconds=seconds, stats_partial=partial)


def rows_of(html: str) -> dict[str, str]:
    """Идущие задачи на странице: {data-task: первая ссылка строки}."""
    return dict(re.findall(r'data-task="([^"]+)">\s*<a class="task-name" href="([^"]+)"', html))


@pytest.fixture
def downloads():
    """Скачивание примера – состояние в памяти приложения; после теста снимается."""
    names = []

    def put(example_id: str, phase: str) -> None:
        names.append(example_id)
        examples._set_state(example_id, phase)

    yield put
    for name in names:
        examples._set_state(name, None)


@pytest.fixture
def four(web, downloads):
    """Два прогона, исследование и скачивание примера."""
    db = quiet(web)
    with FakeChatApi(models=["flash-model"]) as fake:
        pid, _, _, research = start_research(web, fake)
        first = db.create_project("Первый проект")
        second = db.create_project("Второй проект")
        waiting = make_run(db, first, "queued", ["1", "2"])
        running = make_run(db, second, "running", ["1", "2", "3"])
        downloads("juice-shop", "fetching")
        yield {"db": db, "waiting": waiting, "running": running, "research": research["id"], "pid": pid}


# ============================================================================ список и счётчик

def test_two_runs_research_and_download_are_four_tasks(web, four):
    data = web.client.get(URL).json()
    assert data["count"] == 4 and data["failed"] == []
    assert [r["id"] for r in data["sources"]["runs"]["items"]] == [four["running"], four["waiting"]]  # идущий – первым
    assert {name: source["ok"] for name, source in data["sources"].items()} == {
        "runs": True, "research": True, "feeds": True, "examples": True}
    page = web.client.get("/tasks").text
    assert rows_of(page) == {
        f"run-{four['running']}": f"/runs/{four['running']}", f"run-{four['waiting']}": f"/runs/{four['waiting']}",
        f"research-{four['research']}": f"/projects/{four['pid']}/components/research/{four['research']}",
        "example-juice-shop": "/examples#ex-juice-shop"}
    assert "Второй проект" in page and "Обработано 0 из 3" in page
    assert "Сейчас ничего не идёт." not in page
    assert rows_of(web.client.get(URL + "?page=1").json()["html"]) == rows_of(page)  # опрос рисует тот же список
    assert "html" not in data  # на остальных страницах разметка не передаётся


def test_feed_loading_is_a_task(web, monkeypatch):
    job = web.app.state.feed_job
    monkeypatch.setattr(job, "snapshot", lambda: {"state": "running", "kind": "bdu", "label": "БДУ ФСТЭК России",
                                                  "filename": "vulxml.zip", "message": "", "elapsed": 65})
    data = web.client.get(URL).json()
    assert data["count"] == 1
    page = web.client.get("/tasks").text
    assert rows_of(page) == {"feed-bdu": "/feeds"}
    assert "Загрузка справочника: БДУ ФСТЭК России" in page and "идёт 1 мин 05 с" in page and "vulxml.zip" in page


def test_nothing_runs(web):
    data = web.client.get(URL).json()
    assert (data["count"], data["failed"], data["open_run"], data["last_run"], data["last_research"]) == (0, [], None, None, None)
    page = web.client.get("/tasks").text
    assert "Сейчас ничего не идёт." in page and "Завершённых задач пока нет." in page and rows_of(page) == {}


BREAK = {"runs": lambda web: (web.app.state.db, "active_runs"),
         "research": lambda web: (web.app.state.db, "running_research_runs"),
         "feeds": lambda web: (web.app.state.feed_job, "snapshot"),
         "examples": lambda web: (examples, "active_downloads")}
TITLES = {"runs": "Разбор находок моделью", "research": "Исследование компонентов", "feeds": "Загрузка справочника",
          "examples": "Скачивание примеров"}
LEFT = {"runs": 2, "research": 3, "feeds": 4, "examples": 3}


@pytest.mark.parametrize("name", ["runs", "research", "feeds", "examples"])
def test_failed_source_is_visible_and_keeps_the_others(web, four, monkeypatch, name):
    def broken(*args, **kwargs):
        raise OSError("путь и подробности")

    owner, attr = BREAK[name](web)
    monkeypatch.setattr(owner, attr, broken)
    data = web.client.get(URL).json()
    assert data["failed"] == [TITLES[name]] and data["sources"][name]["ok"] is False
    assert data["count"] == LEFT[name]
    page = web.client.get("/tasks").text
    assert f"Не удалось прочитать: {TITLES[name]}." in page and f'data-source-failed="{name}"' in page
    assert len(rows_of(page)) == LEFT[name]
    assert "путь и подробности" not in page


@pytest.mark.parametrize("name", ["runs", "research", "feeds", "examples"])
def test_failed_source_alone_is_not_no_tasks(web, monkeypatch, name):
    """Ложный путь: источник не прочитался, других задач нет, а страница пишет «ничего не идёт»."""
    def broken(*args, **kwargs):
        raise DatabaseBusy("занято")

    owner, attr = BREAK[name](web)
    monkeypatch.setattr(owner, attr, broken)
    page = web.client.get("/tasks").text
    assert "Сейчас ничего не идёт." not in page
    assert f"Не удалось прочитать: {TITLES[name]}." in page and "База не отвечает." in page


@pytest.fixture
def stopped_base(web, monkeypatch):
    """База остановлена: каждое соединение ждут весь срок. Проверка сервера новым подключением занимает ещё 4 секунды:
    имени остановленного контейнера в сети Docker нет, а connect_timeout на поиск имени не действует. Сами ожидания не
    длятся, а складываются – stop() возвращает список ожиданий запроса."""
    db = quiet(web)
    waits: list[float] = []

    def getconn(timeout: float):
        waits.append(timeout)
        raise postgresql.PoolTimeout("нет соединений")

    def server_answers() -> bool:
        waits.append(4.0)
        return False

    def stop() -> list[float]:
        monkeypatch.setattr(db._store._pool, "getconn", getconn)
        monkeypatch.setattr(db._store, "_server_answers", server_answers)
        return waits

    return stop


@pytest.mark.parametrize("query", ["", "?page=1&run=1&last_run=1&last_research=1"])
def test_stopped_base_is_reported_before_the_page_gives_up(web, downloads, monkeypatch, stopped_base, query):
    """Страница обрывает опрос на 5-й секунде: ответ о неработающей базе приходит раньше, а загрузка справочника и
    скачивание примера (их состояние – в памяти приложения) остаются в счётчике и в списке."""
    downloads("juice-shop", "fetching")
    monkeypatch.setattr(web.app.state.feed_job, "snapshot", lambda: {
        "state": "running", "kind": "bdu", "label": "БДУ ФСТЭК России", "filename": "vulxml.zip", "message": "", "elapsed": 65})
    waits = stopped_base()
    data = web.client.get(URL + query).json()
    assert waits and sum(waits) < 5, waits
    assert {name: source["error"] for name, source in data["sources"].items()} == {
        "runs": "База не отвечает.", "research": "База не отвечает.", "feeds": "", "examples": ""}
    assert data["count"] == 2 and data["failed"] == ["Разбор находок моделью", "Исследование компонентов"]
    assert (data["open_run"], data["last_run"], data["last_research"]) == (None, None, None)
    if query:
        assert rows_of(data["html"]) == {"feed-bdu": "/feeds", "example-juice-shop": "/examples#ex-juice-shop"}
        assert "Завершённые задачи прочитать не удалось.</strong> База не отвечает." in data["html"]


def test_page_opens_while_the_base_is_stopped(web, downloads, stopped_base):
    """Страница «Задачи», открытая при неработающей базе: причина и то, что идёт без базы, а не «Ошибка 503»."""
    downloads("juice-shop", "fetching")
    waits = stopped_base()
    answer = web.client.get("/tasks", headers={"accept": "text/html"})
    assert answer.status_code == 200 and waits and sum(waits) < 5, (answer.status_code, waits)
    assert rows_of(answer.text) == {"example-juice-shop": "/examples#ex-juice-shop"}
    assert re.findall(r'data-source-failed="([^"]+)"', answer.text) == ["runs", "research", "recent", "hub"]
    assert answer.text.count("База не отвечает.") == 4
    # какие серверы включены, без базы не известно: подвал не обещает, что код не покидает компьютер, и называет все места
    footer = answer.text[answer.text.index('id="code-destination"'):]
    for place in ("на сервер модели по адресу этой машины", "на подтверждённые адреса сервера в сети организации",
                  "внешнему провайдеру через интернет"):
        assert place in footer, place
    assert "Код находок не покидает компьютер" not in answer.text


def test_busy_pool_that_frees_in_time_is_not_a_failure(web, four, monkeypatch):
    """Соединение освободилось через полторы секунды: это не «база не отвечает»."""
    pool = four["db"]._store._pool
    real = pool.getconn

    def getconn(timeout: float):
        if timeout < 1.5:
            raise postgresql.PoolTimeout("нет соединений")
        return real(timeout=timeout)

    monkeypatch.setattr(pool, "getconn", getconn)
    data = web.client.get(URL).json()
    assert data["failed"] == [] and data["count"] == 4


def test_failure_is_logged_once_until_it_recovers(web, monkeypatch, caplog):
    db = web.app.state.db
    good = db.running_research_runs

    def broken():
        raise OSError("диск")

    caplog.set_level(logging.ERROR, logger="local_triage.web")
    monkeypatch.setattr(db, "running_research_runs", broken)
    errors = {web.client.get(URL).json()["sources"]["research"]["error"] for _ in range(3)}
    assert len(errors) == 1 and re.fullmatch(r"Внутренняя ошибка, номер в журнале [0-9a-f]+\.", errors.pop())
    assert sum("долгие задачи не прочитаны" in r.message for r in caplog.records) == 1
    monkeypatch.setattr(db, "running_research_runs", good)
    assert web.client.get(URL).json()["sources"]["research"] == {
        "ok": True, "title": "Исследование компонентов", "error": "", "items": []}
    monkeypatch.setattr(db, "running_research_runs", broken)
    web.client.get(URL)
    assert sum("долгие задачи не прочитаны" in r.message for r in caplog.records) == 2


def test_unreadable_catalog_does_not_hide_a_download(web, downloads, monkeypatch):
    def broken(*args):
        raise examples.ExampleError("каталог повреждён")

    monkeypatch.setattr(examples, "load_catalog", broken)
    downloads("juice-shop", "queued")
    data = web.client.get(URL).json()
    assert data["count"] == 1 and data["failed"] == []
    item = data["sources"]["examples"]["items"][0]
    assert (item["title"], item["state"], item["state_label"]) == ("juice-shop", "queued", "в очереди")


def test_finished_download_is_not_a_task(web, downloads):
    downloads("juice-shop", "failed")
    downloads("dvwa", "done")
    assert web.client.get(URL).json()["count"] == 0


# ============================================================================ открытый прогон и итоги

def test_open_run_and_another_active_run_have_their_own_state(web):
    db = quiet(web)
    pid = db.create_project("П")
    opened = make_run(db, pid, "paused", ["1", "2"])
    other = make_run(db, pid, "running", ["3", "4", "5"])
    answer(db, other, 5.0)
    data = web.client.get(f"{URL}?run={opened}").json()
    assert (data["open_run"]["run"]["id"], data["open_run"]["run"]["done"], data["open_run"]["run"]["total"]) == (opened, 0, 2)
    first = data["sources"]["runs"]["items"][0]
    assert (first["id"], first["done"], first["total"]) == (other, 1, 3)
    assert "metrics" in data["open_run"]  # полное состояние страницы прогона, а не строка списка
    db.set_run_state(opened, "done")
    data = web.client.get(f"{URL}?run={opened}").json()
    assert data["open_run"]["run"]["state"] == "done" and data["open_run"]["run"]["state_label"] == "завершён"
    assert [r["id"] for r in data["sources"]["runs"]["items"]] == [other]
    assert f'href="/journal/{opened}"' in web.client.get(f"/runs/{opened}").text


def test_finished_run_and_research_are_reported_by_their_numbers(web):
    db = quiet(web)
    pid = db.create_project("Проект А")
    run = make_run(db, pid, "running", ["1"])
    answer(db, run, 4.0)
    db.set_run_state(run, "done")
    data = web.client.get(f"{URL}?last_run={run}").json()
    assert data["count"] == 0
    assert (data["last_run"]["id"], data["last_run"]["state"], data["last_run"]["state_label"], data["last_run"]["done"],
            data["last_run"]["project_name"], data["last_run"]["eta_s"]) == (run, "done", "завершён", 1, "Проект А", None)
    with FakeChatApi(models=["flash-model"]) as fake:
        _, _, _, research = start_research(web, fake)
        db.finish_research_run(research["id"], "done", "")
        data = web.client.get(f"{URL}?last_research={research['id']}").json()
        assert data["sources"]["research"]["items"] == [] and data["last_run"] is None
        assert (data["last_research"]["id"], data["last_research"]["state_label"]) == (research["id"], "завершено")


def test_unread_last_run_marks_its_source(web, monkeypatch):
    """Итог показанного прогона не прочитался – это сбой источника, а не «прогона больше нет»."""
    db = quiet(web)
    run = make_run(db, db.create_project("П"), "done")
    monkeypatch.setattr(db, "get_run", lambda number: (_ for _ in ()).throw(OSError("диск")))
    data = web.client.get(f"{URL}?last_run={run}").json()
    assert data["last_run"] is None and data["sources"]["runs"]["ok"] is False
    assert data["failed"] == ["Разбор находок моделью"]


def test_unknown_numbers_and_garbage(web):
    data = web.client.get(f"{URL}?run=999&last_run=999&last_research=999").json()
    assert (data["open_run"], data["last_run"], data["last_research"], data["failed"]) == (None, None, None, [])
    for bad in ("run=x", "last_run=0", "last_research=-1", "run=9223372036854775808"):
        assert web.client.get(f"{URL}?{bad}").status_code == 422, bad
    assert web.client.get(f"{URL}?last_run=9223372036854775807").json()["failed"] == []  # наибольший номер базы


def test_recent_list_is_newest_first_with_journal_links(web):
    db = quiet(web)
    pid = db.create_project("Проект")
    runs = [make_run(db, pid, "done") for _ in range(12)]
    with db._tx() as c:
        for n, run in enumerate(runs):
            c.execute("UPDATE runs SET finished_at = ? WHERE id = ?", (f"2026-01-{n + 1:02d}T00:00:00+00:00", run))
    page = web.client.get("/tasks").text
    assert re.findall(r'data-done="run-(\d+)"', page) == [str(run) for run in reversed(runs[2:])]
    assert re.findall(r'href="/journal/(\d+)"', page) == [str(run) for run in reversed(runs[2:])]


def test_recent_list_mixes_runs_and_research_by_time(web):
    db = quiet(web)
    with FakeChatApi() as fake:
        pid, _, _, research = start_research(web, fake)
    early, late, undated = (make_run(db, pid, "done") for _ in range(3))
    with db._tx() as c:
        c.execute("UPDATE sca2_research_runs SET state = 'done', finished_at = '2026-01-02T00:00:00+00:00' WHERE id = ?",
                  (research["id"],))
        for run, day in ((early, "2026-01-01T00:00:00+00:00"), (late, "2026-01-03T00:00:00+00:00"), (undated, None)):
            c.execute("UPDATE runs SET finished_at = ? WHERE id = ?", (day, run))
    assert re.findall(r'data-done="([^"]+)"', web.client.get("/tasks").text) == [
        f"run-{late}", f"research-{research['id']}", f"run-{early}", f"run-{undated}"]


def facts_of(html: str, row: str) -> list[str]:
    """Показания строки списка (data-task или data-done) – текстом, по одному."""
    block = re.search(rf'<li class="task-row" data-(?:task|done)="{row}">.*?</li>', html, re.S).group(0)
    return re.findall(r"<span>([^<]+)</span>", block[block.index('class="task-facts'):])


@pytest.mark.parametrize("state", ["running", "done"])
def test_errors_and_unknown_rows_are_shown_in_both_lists(web, state):
    """Прогон с ошибками и исследование с неполученными и неизвестными строками не выглядят чистыми: запрос по
    неизвестной строке мог быть оплачен."""
    db = quiet(web)
    with FakeChatApi() as fake:
        pid, _, _, research = start_research(web, fake)
    run = make_run(db, pid, "running", ["1"])
    with db._tx() as c:
        c.execute("UPDATE runs SET total = 9, done = 8, failed = 3, state = ? WHERE id = ?", (state, run))
        c.execute("UPDATE sca2_research_runs SET rows_total = 20, rows_saved = 4, rows_unchanged = 5, rows_failed = 6,"
                  " rows_unknown = 2, state = ? WHERE id = ?", (state, research["id"]))
    html = web.client.get(URL + "?page=1").json()["html"]
    for page in (web.client.get("/tasks").text, html):
        assert facts_of(page, f"run-{run}") == ["Обработано 8 из 9", "ошибок 3"]
        assert facts_of(page, f"research-{research['id']}") == [
            "сохранено 4 из 20", "без изменений 5", "не получено 6", "результат неизвестен 2"]


def test_task_has_the_name_of_its_page(web, four):
    """Имя в списке – то же, что в заголовке страницы, куда ведёт ссылка, на обоих языках."""
    names = {"ru": (f"Прогон №{four['running']}", f"Исследование компонентов №{four['research']}"),
             "en": (f"Run #{four['running']}", f"Component research #{four['research']}")}
    addresses = (f"/runs/{four['running']}", f"/projects/{four['pid']}/components/research/{four['research']}")
    four["db"].set_run_state(four["waiting"], "done")
    finished = {"ru": f"Прогон №{four['waiting']}", "en": f"Run #{four['waiting']}"}
    for lang, wanted in names.items():
        web.client.post("/settings/language", data={"lang": lang}, headers=ORIGIN)
        lists = web.client.get("/tasks").text
        assert f">{finished[lang]} · Первый проект</a>" in lists
        for name, address in zip(wanted, addresses, strict=True):
            assert f'<a class="task-name" href="{address}">{name} · ' in lists, (lang, name)
            page = web.client.get(address).text
            title = html.unescape(re.sub(r"<[^>]+>", "", re.search(r"<h1[^>]*>(.*?)</h1>", page, re.S).group(1)))
            assert " ".join(title.split()).startswith(name + " "), (lang, title)
            assert f"<title>{name} · " in page
            crumbs = re.search(r'<nav class="crumbs".*?</nav>', page, re.S).group(0)
            assert f'aria-current="page">{name}</span>' in html.unescape(crumbs).replace("\u00a0", " "), (lang, crumbs)


def test_refusals_name_the_running_research_as_its_page(web):
    """Второе исследование по проекту не начинается: отказ называет идущее так же, как «Задачи» и его страница."""
    db = quiet(web)
    with FakeChatApi(models=["flash-model"]) as fake:
        pid, task, _, research = start_research(web, fake)
        with pytest.raises(RuntimeError) as refused:
            start_research(web, fake, project=(pid, task))
    assert str(refused.value) == (f"По проекту уже идёт исследование компонентов №{research['id']}: остановите его или "
                                  "дождитесь конца.")
    db.update_project(pid, research_provider_id=next(p["id"] for p in db.list_providers() if p["name"] == "Исследователь"))
    card = web.client.get(f"/projects/{pid}/components/{db.task_rows(task['id'])[0]['input_ref']}").text
    assert f"По проекту идёт исследование компонентов №{research['id']}: дождитесь его конца." in card


def test_unread_recent_list_is_not_empty_list(web, monkeypatch):
    monkeypatch.setattr(tasks, "recent", lambda *args: (_ for _ in ()).throw(OSError("диск")))
    page = web.client.get("/tasks").text
    assert "Завершённые задачи прочитать не удалось." in page and "Завершённых задач пока нет." not in page


def finish_after(monkeypatch, name: str, finish) -> None:
    """Задача заканчивается сразу после чтения tasks.<name> – между двумя чтениями одного ответа."""
    real = getattr(tasks, name)

    def read(*args):
        result = real(*args)
        finish()
        return result

    monkeypatch.setattr(tasks, name, read)


@pytest.mark.parametrize("address", [URL + "?page=1", "/tasks"])
def test_task_finished_between_the_reads_is_only_in_the_finished_list(web, monkeypatch, address):
    db = quiet(web)
    with FakeChatApi() as fake:
        pid, _, _, research = start_research(web, fake)
    going, ended = make_run(db, pid, "running", ["1"]), make_run(db, pid, "running", ["1"])

    def finish():
        db.set_run_state(ended, "done")
        db.finish_research_run(research["id"], "done", "")

    finish_after(monkeypatch, "active_sources", finish)
    answer = web.client.get(address)
    page = answer.text if address == "/tasks" else answer.json()["html"]
    assert re.findall(r'data-task="([^"]+)"', page) == [f"run-{going}"]
    assert sorted(re.findall(r'data-done="([^"]+)"', page)) == [f"research-{research['id']}", f"run-{ended}"]
    if address != "/tasks":
        assert answer.json()["count"] == 1
        assert [r["id"] for r in answer.json()["sources"]["runs"]["items"]] == [going]


def test_task_finished_between_the_reads_is_not_counted_on_other_pages(web, monkeypatch):
    """Полоса и страница прогона: итог задачи уже в ответе – идущей она в нём не числится."""
    db = quiet(web)
    with FakeChatApi() as fake:
        pid, _, _, research = start_research(web, fake)
    shown, opened = make_run(db, pid, "running", ["1"]), make_run(db, pid, "running", ["1"])

    def finish():
        db.set_run_state(shown, "done")
        db.set_run_state(opened, "stopped")
        db.finish_research_run(research["id"], "done", "")

    finish_after(monkeypatch, "active_sources", finish)
    data = web.client.get(f"{URL}?run={opened}&last_run={shown}&last_research={research['id']}").json()
    assert data["count"] == 0
    assert data["sources"]["runs"]["items"] == [] and data["sources"]["research"]["items"] == []
    assert (data["last_run"]["state"], data["last_research"]["state"], data["open_run"]["run"]["state"]) == (
        "done", "done", "stopped")


def test_result_is_kept_when_the_shown_task_ends_before_the_last_read(web, monkeypatch):
    """Показанные в полосах задачи закончились после чтения их состояния, но до списка завершённых: ответ отдаёт их
    итог, иначе полоса закрылась бы молча."""
    db = quiet(web)
    with FakeChatApi() as fake:
        pid, _, _, research = start_research(web, fake)
    run = make_run(db, pid, "running", ["1"])
    real = tasks.recent

    def read(*args):
        db.set_run_state(run, "done")
        db.finish_research_run(research["id"], "done", "")
        return real(*args)

    monkeypatch.setattr(tasks, "recent", read)
    data = web.client.get(f"{URL}?page=1&last_run={run}&last_research={research['id']}").json()
    assert data["count"] == 0
    assert (data["last_run"]["id"], data["last_run"]["state"]) == (run, "done")
    assert (data["last_research"]["id"], data["last_research"]["state"]) == (research["id"], "done")


def test_open_run_is_read_before_the_shown_one(web, monkeypatch):
    """Открытый прогон закончился сразу после чтения его состояния: полоса, где он показан, получает его итог."""
    db = quiet(web)
    run = make_run(db, db.create_project("П"), "running", ["1"])
    from app.routes import tasks as route
    real = route.status_payload

    def read(*args):
        db.set_run_state(run, "done")
        return real(*args)

    monkeypatch.setattr(route, "status_payload", read)
    data = web.client.get(f"{URL}?run={run}&last_run={run}").json()
    assert data["count"] == 0 and data["open_run"]["run"]["state"] == "done"
    assert data["last_run"]["state"] == "done"


@pytest.mark.parametrize("state, seconds, done, progress", [("done", (30.0, 40.0), 5, 100.0), ("stopped", (30.0,), 4, 80.0)])
def test_open_run_that_ended_after_its_reading_is_read_again(web, monkeypatch, state, seconds, done, progress):
    """Открытый прогон закончился, когда его состояние уже прочитано: показанная в полосе задача – он же – прочитана
    законченной. Страница рисует полосу и показания по open_run последним, поэтому «идёт» в нём вернуло бы прежнее.
    Новое в нём всё, а не одно состояние: счётчик, проценты, остаток времени и текущая находка."""
    db = quiet(web)
    run, other = (make_run(db, db.create_project("П"), "running", ["1", "2", "3", "4", "5"]) for _ in range(2))
    for value in (10.0, 20.0, 90.0):
        answer(db, run, value)
    web.app.state.runner._set_live(run, hub_id="4", since=1.0, phase="model")
    from app.routes import tasks as route
    real, calls = route.status_payload, []

    def read(*args):
        result = real(*args)
        calls.append(result["run"]["state"])
        if len(calls) == 1:
            first.append(shown(result))
            for value in seconds:
                answer(db, run, value)
        db.set_run_state(run, state)
        return result

    def shown(status: dict) -> tuple:
        current = status["current"] and status["current"]["hub_id"]
        return status["run"]["done"], status["progress"], status["pending"], status["eta_s"], current

    first: list[tuple] = []
    monkeypatch.setattr(route, "status_payload", read)
    data = web.client.get(f"{URL}?run={run}&last_run={run}").json()
    assert (data["last_run"]["state"], data["open_run"]["run"]["state"]) == (state, state)
    assert first == [(3, 60.0, 2, 40, "4")] and shown(data["open_run"]) == (done, progress, 0, None, None)
    assert data["open_run"]["run"]["finished_at"] and len(data["open_run"]["feed"]) == done
    assert data["count"] == 1 and calls == ["running", state]
    web.client.get(f"{URL}?run={run}&last_run={run}")
    web.client.get(f"{URL}?run={other}&last_run={run}")
    assert calls[2:] == [state, "running"]  # законченный с самого начала и чужой прогон второй раз не читаются


def test_unread_hub_projects_do_not_close_the_page(web, four, monkeypatch):
    """Список ссылок на чтение из Hub не прочитался: задачи на месте, а вместо ссылок – причина."""
    monkeypatch.setattr(tasks, "hub_projects", lambda db: (_ for _ in ()).throw(DatabaseBusy("занято")))
    answer = web.client.get("/tasks")
    assert answer.status_code == 200 and len(rows_of(answer.text)) == 4
    assert 'data-source-failed="hub"' in answer.text
    assert "Не удалось прочитать список проектов со связью с Hub." in answer.text and "База не отвечает." in answer.text


def test_hub_reading_is_a_link_to_the_project_step(web):
    db = web.app.state.db
    assert 'id="tasks-hub"' not in web.client.get("/tasks").text and "со связью с Hub" not in web.client.get("/tasks").text
    pid = db.create_project("С Hub")
    with db._tx() as c:
        c.execute("UPDATE projects SET hub_app_id = 7 WHERE id = ?", (pid,))
    assert f'<a href="/projects/{pid}#step-hub">С Hub</a>' in web.client.get("/tasks").text


def test_names_are_escaped_in_the_polled_markup(web):
    db = quiet(web)
    make_run(db, db.create_project("<img src=x>"), "running", ["1"])
    html = web.client.get(URL + "?page=1").json()["html"]
    assert "<img" not in html and "&lt;img src=x&gt;" in html


def test_header_link_and_bars_are_on_any_page(web):
    for path in ("/", "/settings", "/journal", "/tasks"):
        page = web.client.get(path).text
        assert 'href="/tasks"' in page and 'id="tasks-count"' in page, path
        assert page.count('title="Скрыть только эту полосу: задача продолжается, её ход – в «Задачах»"') == 2, path
    assert re.search(r'id="tasks-link" href="/tasks" aria-current="page"', web.client.get("/tasks").text)


def test_page_in_english(web, four):
    assert web.client.post("/settings/language", data={"lang": "en"}, headers=ORIGIN,
                           follow_redirects=False).status_code in (302, 303)
    page = web.client.get("/tasks").text
    assert "In progress" in page and f"Run #{four['running']}" in page and "Processed 0 of 3" in page
    body = re.sub(r"Первый проект|Второй проект|Demo[^<]*", "", page[page.index("<main"):page.index("</main>")])
    assert not re.search(r"[А-Яа-я]", re.sub(r"<[^>]+>", " ", body)), re.findall(r"[^<>]*[А-Яа-я][^<>]*", body)[:5]


# ============================================================================ время

def test_remaining_time_comes_from_the_run_estimate(web):
    """Ответы 10, 20 и 90 с, осталось две группы: 2 × медиана 20 = 40 с (среднее дало бы 80)."""
    db = quiet(web)
    pid = db.create_project("П")
    run = make_run(db, pid, "running", ["1", "2", "3", "4", "5"])
    answer(db, run, 10.0)
    answer(db, run, 20.0)
    assert web.client.get(URL).json()["sources"]["runs"]["items"][0]["eta_s"] is None  # двух ответов мало
    assert "осталось" not in web.client.get("/tasks").text
    answer(db, run, 90.0)
    assert web.client.get(URL).json()["sources"]["runs"]["items"][0]["eta_s"] == 40
    assert "осталось ~40 с" in web.client.get("/tasks").text
    db.set_run_state(run, "paused")
    assert web.client.get(URL).json()["sources"]["runs"]["items"][0]["eta_s"] is None


def test_slow_model_note_stays_on_a_paused_run(web):
    db = quiet(web)
    run = make_run(db, db.create_project("П"), "running", ["1"])
    journal.slow_model_event(db, run, action="warning", tps=20, baseline=150, text="Модель работает медленно", reloads=0)
    for state in ("running", "paused"):
        db.set_run_state(run, state)
        assert web.client.get(URL).json()["sources"]["runs"]["items"][0]["slow_text"] == "Модель работает медленно", state
        assert "Модель работает медленно" in web.client.get("/tasks").text, state


def past(db, pid: int, execution, seconds, *, model: str = MODEL, **kwargs) -> int:
    """Прошлый прогон: ответы модели по seconds, перед каждым – 10 секунд подготовки, в ориентир она не входит."""
    run = make_run(db, pid, "running", [str(n) for n in range(len(seconds))], execution, model)
    for value in seconds:
        answer(db, run, value, prep=10.0, **kwargs)
    db.set_run_state(run, "done")
    return run


def test_usual_time_is_the_exact_median_of_past_runs(web):
    db = quiet(web)
    pid = db.create_project("П")
    mine = run_execution(db, web.settings, MODEL)
    current = db.get_run(make_run(db, pid, "running", ["1", "2", "3", "4"], mine))
    assert tasks.usual_seconds(db, current) is None
    past(db, pid, mine, [10.0, 100.0])
    assert tasks.usual_seconds(db, current) is None  # двух замеров мало
    # не считаются: другой сервер с тем же именем модели, другая модель, неполные замеры, ошибки, ответы из кэша,
    # нулевые замеры, вердикты без замера, текущий прогон
    past(db, pid, {**mine, "base_url": "http://192.0.2.10:11434"}, [1.0, 1.0, 1.0])
    past(db, pid, {**mine, "kind": "chat_completions"}, [1.0, 1.0, 1.0])
    past(db, pid, None, [1.0, 1.0, 1.0])
    past(db, pid, mine, [1.0, 1.0, 1.0], model="other:7b")
    past(db, pid, mine, [1.0, 1.0, 1.0], partial=True)
    past(db, pid, mine, [1.0, 1.0, 1.0], state="error")
    past(db, pid, mine, [1.0, 1.0, 1.0], state="cached")
    past(db, pid, mine, [0.0, 0.0, 0.0])
    past(db, pid, mine, [1.0, 1.0, 1.0], stats={})  # замера ответа в вердикте нет – время находки его не заменяет
    past(db, pid, mine, [1.0, 1.0, 1.0], stats={"total_s": None})
    for _ in range(3):
        answer(db, int(current["id"]), 1.0)
    assert tasks.usual_seconds(db, current) is None
    past(db, pid, mine, [30.0])
    assert tasks.usual_seconds(db, current) == 30.0  # 10, 30, 100
    past(db, pid, mine, [40.0])
    assert tasks.usual_seconds(db, current) == 35.0  # 10, 30, 40, 100
    legacy = db.get_run(make_run(db, pid, "queued", ["1"]))
    assert tasks.usual_seconds(db, legacy) is None  # сервер прогона не записан


def test_card_shows_elapsed_only_for_the_finding_under_analysis(web, monkeypatch):
    pid = prepared(web)
    db = quiet(web)
    runner = web.app.state.runner
    mine = run_execution(db, web.settings, MODEL)
    past(db, pid, mine, [40.0, 50.0, 60.0])
    run = make_run(db, pid, "running", ["510001", "510004"], mine)
    real = runner.run_status
    monkeypatch.setattr(runner, "run_status", lambda n: {**real(n), "current": {"hub_id": "510001", "seconds": 99, "model_s": 72}})

    def card(hub_id: str) -> tuple[str, dict]:
        url = f"/projects/{pid}/findings/{db.get_finding_by_hub_id(pid, hub_id)['id']}"
        page = web.client.get(url).text
        return page[page.index('id="pending-run"'):page.index('id="pending-run"') + 2500], web.client.get(url + "/state").json()["pending_run"]

    page, state = card("510001")
    assert "идёт 1 мин 12 с" in page and "обычно около 50 с у этой модели" in page
    assert state == {"id": run, "state": "running", "model": MODEL, "state_label": "идёт", "elapsed_s": 72, "usual_s": 50.0}
    page, state = card("510004")
    assert "1 мин 12 с" not in page and re.search(r'id="pending-elapsed" hidden>', page)
    assert "обычно около 50 с у этой модели" in page
    assert state["elapsed_s"] is None and state["usual_s"] == 50.0
    assert "%" not in re.sub(r"<[^>]+>", "", page[:1200])  # доли готовности нет (ADR-0070)


def test_half_a_second_is_rounded_as_in_the_browser(web):
    """Медиана 10,5 с: страница пишет то же число, что и скрипт после опроса (Math.round – половина вверх)."""
    pid = prepared(web)
    db = quiet(web)
    mine = run_execution(db, web.settings, MODEL)
    past(db, pid, mine, [8.0, 10.0, 11.0, 20.0])
    make_run(db, pid, "running", ["510001"], mine)
    url = f"/projects/{pid}/findings/{db.get_finding_by_hub_id(pid, '510001')['id']}"
    assert web.client.get(url + "/state").json()["pending_run"]["usual_s"] == 10.5
    assert "обычно около 11 с у этой модели" in web.client.get(url).text
    assert [fmt_duration(value) for value in (0.4, 0.5, 11.5, 12.49, 59.5, 3599.5)] == [
        "0 с", "1 с", "12 с", "12 с", "1 мин 00 с", "1 ч 00 мин"]
    assert [fmt_mib(value) for value in (512.5, 512.4)] == ["513 МБ", "512 МБ"]


def test_numbers_are_rounded_as_in_the_browser(web):
    """fmt_num и num() в app.js (toFixed) дают одно число: ровная половина – от нуля, а 0,15 и 0,35 в двоичной записи
    чуть меньше половины и округляются вниз. Ожидания – вывод toFixed."""
    assert [fmt_mib(value) for value in (1280, 2304, 1024, 1279, 11520)] == [
        "1,3 ГБ", "2,3 ГБ", "1,0 ГБ", "1,2 ГБ", "11,3 ГБ"]
    assert [fmt_num(value) for value in (0.25, 0.15, 0.35, 7.5, -0.25, 9.96, None, "x")] == [
        "0,3", "0,1", "0,3", "7,5", "-0,3", "10,0", "–", "–"]
    assert [fmt_num(value, 0) for value in (0.5, 42.5, 43.5, 42.49)] == ["1", "43", "44", "42"]
    assert fmt_num(1e300, 0).startswith("1000000000000000") and len(fmt_num(1e300, 0)) == 301
    with i18n.use("en"):
        assert fmt_mib(1280) == "1.3 GB"


def test_percent_of_the_run_is_rounded_as_in_the_browser(web):
    """Одна находка из восьми – 12,5 %: страница прогона пишет 13 %, как скрипт после первого же события."""
    db = quiet(web)
    run = make_run(db, db.create_project("П"), "running", [str(n) for n in range(8)])
    answer(db, run, 1.0)
    assert web.client.get(f"/runs/{run}/status").json()["progress"] == 12.5
    assert '<strong id="progress-pct">13%</strong>' in web.client.get(f"/runs/{run}").text


class Gate:
    """Первый вызов функции останавливается до open(): тест видит состояние именно этой фазы."""

    def __init__(self, real):
        self.real, self.reached, self.release = real, threading.Event(), threading.Event()

    def __call__(self, *args, **kwargs):
        if not self.reached.is_set():
            self.reached.set()
            assert self.release.wait(30)
        return self.real(*args, **kwargs)


def until(read, wanted, timeout: float = 15.0):
    deadline = time.monotonic() + timeout
    while not wanted(value := read()):
        assert time.monotonic() < deadline, value
        time.sleep(0.05)
    return value


def test_elapsed_counts_the_model_call_only(web, monkeypatch):
    """Настоящий исполнитель: подготовка кода – счёта нет; обращение к модели – счёт от его начала, повтор после ответа
    не по формату его не обнуляет; ответ сохраняется – счёта снова нет. Второй прогон берёт готовое – счёта нет совсем."""
    pid = prepared(web)
    db, runner = web.app.state.db, web.app.state.runner
    context = Gate(triage.build_context)
    monkeypatch.setattr(triage, "build_context", context)
    first, second, saving = Gate(lambda body: "не объект"), Gate(default_reply), Gate(db.save_verdict)
    web.fake.answers += [first, second]
    monkeypatch.setattr(db, "save_verdict", saving)
    gates = (context, first, second, saving)

    def pending() -> dict:
        return web.client.get(f"/projects/{pid}/findings/{finding}/state").json()["pending_run"]

    try:
        run = start_triage(web, pid)
        assert context.reached.wait(15)
        finding = runner.run_status(run)["current"]["finding_id"]
        time.sleep(1.6)
        assert runner.run_status(run)["current"]["seconds"] >= 1 and pending()["elapsed_s"] is None
        context.release.set()
        assert first.reached.wait(15)
        elapsed = pending()["elapsed_s"]
        assert elapsed is not None and runner.run_status(run)["current"]["seconds"] - elapsed >= 1  # без подготовки
        until(lambda: pending()["elapsed_s"], lambda value: value >= 2)
        first.release.set()
        assert second.reached.wait(15)
        assert runner.run_status(run)["current"]["attempt"] == 2 and pending()["elapsed_s"] >= 2
        second.release.set()
        assert saving.reached.wait(15)
        assert runner.run_status(run)["current"]["phase"] == "saving" and pending()["elapsed_s"] is None
        saving.release.set()
        assert wait_run(web, run)["state"] == "done"
        context = Gate(context.real)
        monkeypatch.setattr(triage, "build_context", context)
        again = start_triage(web, pid)
        assert context.reached.wait(15)
        assert pending()["id"] == again and pending()["elapsed_s"] is None
        assert pending()["usual_s"] is not None  # замеры первого прогона
        context.release.set()
        assert wait_run(web, again)["model_calls"] == 0
    finally:
        for gate in (*gates, context):
            gate.release.set()


def test_count_of_a_failed_finding_does_not_pass_to_the_next(web, monkeypatch):
    """Разбор первой находки закончился ошибкой, без сохранения вердикта: у следующей, пока готовится код, счёта нет."""
    pid = prepared(web)
    runner = web.app.state.runner
    second = Gate(triage.build_context)
    calls = []

    def build(*args, **kwargs):
        calls.append(1)
        return second.real(*args, **kwargs) if len(calls) == 1 else second(*args, **kwargs)

    monkeypatch.setattr(triage, "build_context", build)
    web.fake.answers += ["не объект", "и это не объект"]
    try:
        run = start_triage(web, pid)
        assert second.reached.wait(15)
        status = runner.run_status(run)
        assert (status["run"]["done"], status["run"]["failed"], status["current"]["phase"]) == (1, 1, "context")
        state = web.client.get(f"/projects/{pid}/findings/{status['current']['finding_id']}/state").json()
        assert state["pending_run"]["id"] == run and state["pending_run"]["elapsed_s"] is None
    finally:
        second.release.set()
    assert wait_run(web, run)["state"] == "done"


def test_connection_check_after_an_error_is_not_counted(web, monkeypatch):
    """Оба ответа модели не по формату, сервер медленно отвечает на проверку связи: находка ещё не записана, но
    обращение к модели закончилось – счёта нет."""
    pid = prepared(web)
    runner = web.app.state.runner
    alive = Gate(runner._server_alive)
    monkeypatch.setattr(runner, "_server_alive", alive)
    second = Gate(lambda body: "и это не объект")
    web.fake.answers += ["не объект", second]
    try:
        run = start_triage(web, pid)
        assert second.reached.wait(15)
        finding = runner.run_status(run)["current"]["finding_id"]

        def pending() -> dict:
            return web.client.get(f"/projects/{pid}/findings/{finding}/state").json()["pending_run"]

        until(lambda: pending()["elapsed_s"], lambda value: value is not None and value >= 1)
        second.release.set()
        assert alive.reached.wait(15)
        status = runner.run_status(run)
        assert (status["current"]["finding_id"], status["run"]["done"]) == (finding, 0)
        assert pending()["id"] == run and pending()["elapsed_s"] is None
    finally:
        second.release.set()
        alive.release.set()
    assert wait_run(web, run)["failed"] == 1


def test_card_without_history_shows_no_time(web):
    pid = prepared(web)
    db = quiet(web)
    make_run(db, pid, "queued", ["510001"], run_execution(db, web.settings, MODEL))
    page = web.client.get(f"/projects/{pid}/findings/{db.get_finding_by_hub_id(pid, '510001')['id']}").text
    assert re.search(r'id="pending-time" aria-live="off" hidden>', page) and "обычно около" not in page


def test_answer_is_plain_json(web, four):
    assert json.loads(web.client.get(f"{URL}?run={four['running']}&last_run={four['waiting']}").text)["count"] == 4
