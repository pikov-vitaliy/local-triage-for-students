"""«Задачи» в браузере (план dev42, пункты 157 и 156): один запрос за цикл на счётчик, полосы, открытый прогон и страницу;
итог закончившейся задачи не пропадает; «Скрыть» не прячет задачу; оставшееся время в полосе и ориентир в карточке.
Ответ /api/tasks/active подменяется – состояние задач выдумано."""
from __future__ import annotations

import re
from urllib.parse import parse_qs, urlsplit

import pytest
from e2e_support import create_demo, no_horizontal_scroll, run_triage
from playwright.sync_api import expect

pytestmark = pytest.mark.e2e


def run_of(number: int, state: str = "running", **more) -> dict:
    labels = {"running": "идёт", "queued": "в очереди", "done": "завершён", "paused": "на паузе"}
    return {"kind": "run", "id": number, "url": f"/runs/{number}", "project_name": f"Проект {number}", "model": "m",
            "state": state, "state_label": labels[state], "total": 10, "done": 3, "failed": 0, "eta_s": None,
            "slow_text": "", "finished_at": None, **more}


def research_of(number: int, state: str = "running", **more) -> dict:
    return {"kind": "research", "id": number, "url": f"/projects/3/components/research/{number}", "project_name": "Демо",
            "state": state, "state_label": {"running": "идёт", "done": "завершено", "stopped": "остановлено", "interrupted": "прервано"}[state], "finished_at": None,
            "rows_total": 15, "rows_saved": 9, "rows_unchanged": 0, "rows_failed": 0, "rows_unknown": 1, **more}


def answer(runs=(), research=(), **more) -> dict:
    sources = {name: {"ok": True, "title": name, "error": "", "items": list(items)}
               for name, items in (("runs", runs), ("research", research), ("feeds", ()), ("examples", ()))}
    return {"sources": sources, "count": len(runs) + len(research), "failed": [], "last_run": None, "last_research": None,
            "open_run": None, **more}


class Feed:
    """Подменённый ответ и адреса всех опросов страницы. Время страницы двигает step()."""

    def __init__(self, page):
        self.page, self.body, self.urls = page, answer(), []
        page.clock.install()
        page.route("**/api/tasks/active*", self.serve)

    def serve(self, route):
        self.urls.append(route.request.url.split("/api/tasks/active", 1)[1])
        route.fulfill(json=self.body) if self.body is not None else route.abort()

    def step(self, body=None) -> str:
        """Следующий цикл опроса с этим ответом; возвращает параметры запроса."""
        if body is not None:
            self.body = body
        before = len(self.urls)
        with self.page.expect_event("requestfinished" if self.body is not None else "requestfailed",
                                    lambda request: "/api/tasks/active" in request.url and len(self.urls) > before):
            self.page.clock.run_for(5000)
        assert len(self.urls) == before + 1, self.urls[before:]
        return self.urls[-1]


def test_bar_shows_remaining_time_and_counter(ui):
    page, _ = ui
    feed = Feed(page)
    feed.body = answer([run_of(5, eta_s=125), run_of(6, "queued")], [research_of(7)])
    page.goto("/settings")
    link = page.locator("#active-run-link")
    expect(link).to_have_text("Проект 5 · идёт · 3 / 10 · осталось ~2 мин 05 с · открыть ход разбора")
    expect(link).to_have_attribute("href", "/runs/5")
    expect(page.locator("#active-research-link")).to_contain_text("сохранено 9 из 15")
    expect(page.locator("#tasks-count")).to_have_text("3")
    expect(page.locator("#tasks-link")).to_have_attribute("aria-label", "Задачи. Идёт задач: 3.")
    feed.step(answer([run_of(5)]))
    expect(link).to_have_text("Проект 5 · идёт · 3 / 10 · открыть ход разбора")


def test_finished_run_keeps_its_result_and_hidden_bar_stays_hidden(ui):
    """Прогон не открыт, закончился между опросами, других нет – итог приходит тем же одним запросом."""
    page, _ = ui
    feed = Feed(page)
    feed.body = answer([run_of(5)])
    pid = create_demo(page)
    page.goto(f"/projects/{pid}")
    bar, link = page.locator("#active-run-bar"), page.locator("#active-run-link")
    expect(link).to_contain_text("идёт")
    done = answer(last_run=run_of(5, "done", done=10))
    assert feed.step(done) == "?last_run=5"
    expect(link).to_have_text("Проект 5 · Разбор завершён · 10 / 10 · открыть ход разбора")
    expect(page.locator("#tasks-count")).to_be_hidden()
    feed.step()
    expect(bar).to_be_visible()  # итог остаётся, пока его не скроют
    page.click("#active-run-dismiss")
    expect(bar).to_be_hidden()
    assert feed.step() == "?last_run=5"
    expect(bar).to_be_hidden()
    feed.step(answer([run_of(8)], last_run=run_of(5, "done")))  # новая задача полосу возвращает
    expect(link).to_contain_text("Проект 8")


def test_hidden_active_task_is_still_counted_and_listed(ui):
    page, _ = ui
    feed = Feed(page)
    feed.body = answer([run_of(5)])
    page.goto("/settings")
    page.click("#active-run-dismiss")
    feed.step()
    expect(page.locator("#active-run-bar")).to_be_hidden()
    expect(page.locator("#tasks-count")).to_have_text("1")
    feed.step(answer(last_run=run_of(5, "done")))
    expect(page.locator("#active-run-bar")).to_be_hidden()  # итог скрытой задачи полосу не возвращает


def test_all_shown_numbers_go_in_one_request(ui):
    """Открыт прогон, в полосах – другой прогон и исследование: один запрос несёт все три номера."""
    page, _ = ui
    pid = create_demo(page)
    rid = run_triage(page, pid)
    expect(page.locator("#run-state")).to_have_text("завершён", timeout=30000)
    state = page.request.get(f"/runs/{rid}/status").json()
    feed = Feed(page)
    feed.body = answer([run_of(rid + 1000)], [research_of(7)], open_run=state)
    page.reload()
    expect(page.locator("#active-research-link")).to_contain_text("идёт")
    over = answer(last_run=run_of(rid + 1000, "done", done=10), last_research=research_of(7, "done"), open_run=state)
    assert feed.step(over) == f"?run={rid}&last_run={rid + 1000}&last_research=7"
    expect(page.locator("#active-run-link")).to_contain_text("Разбор завершён")
    expect(page.locator("#active-research-link")).to_contain_text("завершено")


def test_next_run_does_not_erase_the_result_of_the_previous(ui):
    page, _ = ui
    feed = Feed(page)
    feed.body = answer([run_of(5), run_of(6, "queued")])
    page.goto("/settings")
    expect(page.locator("#active-run-link")).to_contain_text("Проект 5")
    expect(page.locator("#active-run-finished")).to_be_hidden()
    feed.step(answer([run_of(6)], last_run=run_of(5, "done", done=10)))
    expect(page.locator("#active-run-link")).to_contain_text("Проект 6 · идёт")
    finished = page.locator("#active-run-finished")
    expect(finished).to_have_text("Прогон №5: завершён · 10 / 10")
    expect(finished).to_have_attribute("href", "/runs/5")
    assert feed.step(answer([run_of(6)], last_run=run_of(6))) == "?last_run=6"
    expect(finished).to_be_visible()


def test_next_research_does_not_erase_the_result_of_the_previous(ui):
    """То же у исследований: №7 показано и закончилось, №8 идёт, ничего не скрыто – в полосе №8, рядом ссылка на итог №7."""
    page, _ = ui
    feed = Feed(page)
    feed.body = answer(research=[research_of(7), research_of(8)])
    page.goto("/settings")
    link, finished = page.locator("#active-research-link"), page.locator("#active-research-finished")
    expect(link).to_contain_text("Исследование компонентов №7: идёт")
    expect(finished).to_be_hidden()
    over = answer(research=[research_of(8)], last_research=research_of(7, "done", rows_saved=15))
    assert feed.step(over) == "?last_research=7"
    for _ in range(2):  # следующий опрос спрашивает уже о №8 – ссылка на итог №7 остаётся
        expect(link).to_be_visible()
        expect(link).to_contain_text("Исследование компонентов №8: идёт")
        expect(link).to_have_attribute("href", "/projects/3/components/research/8")
        expect(page.locator("#active-research-bar")).not_to_have_class(re.compile(r"\bis-done\b"))
        expect(finished).to_be_visible()
        expect(finished).to_have_text("Демо · Исследование компонентов №7: завершено")
        expect(finished).to_have_attribute("href", "/projects/3/components/research/7")
        assert feed.step(answer(research=[research_of(8)], last_research=research_of(8))) == "?last_research=8"
    page.click("#active-research-dismiss")
    expect(page.locator("#active-research-bar")).to_be_hidden()


@pytest.mark.parametrize("state, label", [("interrupted", "прервано"), ("stopped", "остановлено")])
def test_unfinished_research_keeps_its_result(ui, state, label):
    """Исследование прервал перезапуск приложения или остановил оператор: полоса это говорит, с числом строк, запрос по
    которым мог быть оплачен, и не исчезает молча."""
    page, _ = ui
    feed = Feed(page)
    feed.body = answer(research=[research_of(7)])
    page.goto("/settings")
    link = page.locator("#active-research-link")
    expect(link).to_contain_text("№7: идёт")
    assert feed.step(answer(last_research=research_of(7, state, rows_unknown=2))) == "?last_research=7"
    for _ in range(2):
        expect(page.locator("#active-research-bar")).to_be_visible()
        expect(page.locator("#active-research-bar")).to_have_class(re.compile(r"\bis-done\b"))
        expect(link).to_have_text(f"Демо · Исследование компонентов №7: {label} · сохранено 9 из 15 · результат неизвестен 2 · "
                                  "открыть ход получения")
        feed.step()


GOING = "Скрыть только эту полосу: задача продолжается, её ход – в «Задачах»"


@pytest.mark.parametrize("kind, item", [("run", run_of), ("research", research_of)])
def test_hide_button_says_what_it_hides(ui, kind, item):
    """Подсказка «Скрыть» – о показанной задаче: о продолжении речи нет, когда в полосе итог."""
    page, _ = ui
    feed = Feed(page)

    def body(*items, last=None) -> dict:
        return answer(**{"runs" if kind == "run" else "research": items, f"last_{kind}": last})

    feed.body = body(item(5))
    page.goto("/settings")
    link, button = page.locator(f"#active-{kind}-link"), page.locator(f"#active-{kind}-dismiss")
    expect(link).to_contain_text("идёт")
    expect(button).to_have_attribute("title", GOING)
    feed.step(body(last=item(5, "done")))
    expect(button).to_have_attribute("title", "Скрыть итог")
    feed.step(body(item(6), last=item(5, "done")))  # началась следующая: в полосе снова идущая задача
    expect(link).to_contain_text("идёт")
    expect(button).to_have_attribute("title", GOING)


@pytest.mark.parametrize("lang, section, idle, busy", [
    ("ru", "Задачи", "Сейчас ничего не идёт.", "Идёт задач: 1."),
    ("en", "Tasks", "Nothing is running now.", "Tasks in progress: 1.")])
def test_tasks_link_is_named_on_a_narrow_screen(ui, app_server, lang, section, idle, busy):
    """На ширине до 760 px подписи у ссылки нет – раздел называют её имя и подсказка, есть идущие задачи или нет."""
    page, _ = ui
    feed = Feed(page)
    page.request.post("/settings/language", form={"lang": lang}, headers={"Origin": app_server.url})
    try:
        page.set_viewport_size({"width": 390, "height": 860})
        page.goto("/settings")
        link = page.locator("#tasks-link")
        expect(link.locator("span")).to_be_hidden()
        for body, text in ((answer(), idle), (answer([run_of(5)]), busy), (answer(), idle)):
            feed.step(body)
            expect(link).to_have_accessible_name(f"{section}. {text}")
            expect(link).to_have_attribute("title", f"{section}. {text}")
    finally:
        page.request.post("/settings/language", form={"lang": "ru"}, headers={"Origin": app_server.url})


def test_hidden_task_does_not_hide_the_result_of_another(ui):
    """Скрыли A, он встал на паузу, B рядом показан и закончился: в списке один скрытый A, а итог B в полосе есть и
    остаётся, пока не скроют и его."""
    page, _ = ui
    feed = Feed(page)
    feed.body = answer([run_of(5), run_of(6, "queued")], [research_of(7), research_of(8)])
    page.goto("/settings")
    bar, link = page.locator("#active-run-bar"), page.locator("#active-run-link")
    expect(link).to_contain_text("Проект 5 · идёт")
    page.click("#active-run-dismiss")
    page.click("#active-research-dismiss")
    feed.step(answer([run_of(5), run_of(6, "queued")], [research_of(8), research_of(7)]))
    expect(bar).to_be_hidden()  # очередь скрытую полосу не возвращает
    expect(page.locator("#active-research-link")).to_contain_text("№8: идёт")
    paused = run_of(5, "paused")
    feed.step(answer([run_of(6), paused], [research_of(8), research_of(7)], last_run=run_of(5)))
    expect(link).to_contain_text("Проект 6 · идёт")
    over = answer([paused], [research_of(7)], last_run=run_of(6, "done", done=10), last_research=research_of(8, "done"))
    assert feed.step(over) == "?last_run=6&last_research=8"
    result = "Проект 6 · Разбор завершён · 10 / 10 · открыть ход разбора"
    for _ in range(2):  # следующий опрос спрашивает уже о скрытом A – итог B остаётся
        expect(bar).to_be_visible()
        expect(link).to_have_text(result)
        expect(link).to_have_attribute("href", "/runs/6")
        expect(bar).to_have_class(re.compile(r"\bis-done\b"))
        expect(page.locator("#active-run-finished")).to_be_hidden()  # тот же итог второй раз не повторяется
        expect(page.locator("#active-research-link")).to_contain_text("№8: завершено")
        assert feed.step(answer([paused], [research_of(7)], last_run=paused, last_research=research_of(7))) == "?last_run=5&last_research=7"
    page.click("#active-run-dismiss")
    expect(bar).to_be_hidden()
    feed.step()
    expect(bar).to_be_hidden()
    expect(page.locator("#tasks-count")).to_have_text("2")


def test_result_stays_when_the_next_run_is_deleted(ui):
    """Рядом с итогом A шёл B, проект B удалили: полоса говорит итог A, а остальное на странице по-прежнему обновляется."""
    page, _ = ui
    feed = Feed(page)
    feed.body = answer([run_of(5)])
    page.goto("/settings")
    link = page.locator("#active-run-link")
    expect(link).to_contain_text("Проект 5 · идёт")
    feed.step(answer([run_of(6)], last_run=run_of(5, "done", done=10)))
    expect(link).to_contain_text("Проект 6 · идёт")
    feed.step(answer())
    expect(link).to_contain_text("Проект 5 · Разбор завершён · 10 / 10")
    feed.step(answer(research=[research_of(7)]))  # ни одного прогона, а опрос разбирается до конца
    expect(page.locator("#active-research-link")).to_contain_text("№7: идёт")
    expect(link).to_contain_text("Проект 5 · Разбор завершён · 10 / 10")
    expect(page.locator("#active-run-bar")).to_be_visible()


def test_result_of_a_deleted_or_resumed_run_is_forgotten(ui):
    """Итог в полосе – только у закончившейся и существующей задачи: прогон удалили или продолжили – ссылки на итог нет."""
    page, _ = ui
    feed = Feed(page)
    feed.body = answer([run_of(5)])
    page.goto("/settings")
    link, finished = page.locator("#active-run-link"), page.locator("#active-run-finished")
    expect(link).to_contain_text("Проект 5 · идёт")
    feed.step(answer(last_run=run_of(5, "done")))
    expect(link).to_contain_text("Проект 5 · Разбор завершён")
    feed.step(answer())  # прогон 5 удалён вместе с проектом
    expect(page.locator("#active-run-bar")).to_be_hidden()
    feed.step(answer([run_of(6)]))
    expect(link).to_contain_text("Проект 6")
    expect(finished).to_be_hidden()
    feed.step(answer([run_of(7)], last_run=run_of(6, "done")))
    expect(finished).to_contain_text("Прогон №6")
    feed.step(answer([run_of(8)]))  # удалён 7 – итог 6 на месте
    expect(link).to_contain_text("Проект 8")
    expect(finished).to_contain_text("Прогон №6")
    feed.step(answer([run_of(8), run_of(6)], last_run=run_of(8)))  # 6 продолжили
    expect(finished).to_be_hidden()
    expect(link).to_contain_text("Проект 8")


def test_unread_source_and_lost_connection_are_not_zero_tasks(ui):
    page, watch = ui
    watch.allowed_errors.append("net::ERR_FAILED")  # причина: ниже запрос обрывает сам тест
    feed = Feed(page)
    feed.body = answer([run_of(5)])
    page.goto("/tasks")
    expect(page.locator("#tasks-count")).to_have_text("1")
    broken = answer()
    broken["sources"]["runs"].update(ok=False, error="База не отвечает.")
    feed.step({**broken, "failed": ["Разбор находок моделью"]})
    expect(page.locator("#tasks-count")).to_have_text("?")
    expect(page.locator("#tasks-link")).to_have_attribute("title", "Задачи. Не удалось прочитать: Разбор находок моделью.")
    expect(page.locator("#active-run-bar")).to_be_visible()  # не прочиталось – не «закончилось»
    feed.step(answer([run_of(5)]))
    expect(page.locator("#tasks-count")).to_have_text("1")
    feed.body = None
    feed.step()
    feed.step()
    expect(page.locator("#tasks-stale")).to_be_hidden()
    expect(page.locator("#tasks-count")).to_have_text("1")  # две неудачи подряд – ещё не потеря связи
    feed.step()
    expect(page.locator("#tasks-stale")).to_be_visible()
    expect(page.locator("#tasks-count")).to_have_text("?")
    feed.step(answer([run_of(5)]))
    expect(page.locator("#tasks-stale")).to_be_hidden()
    expect(page.locator("#tasks-count")).to_have_text("1")


def test_open_run_keeps_its_result_while_another_goes(ui):
    """Опрос на странице прогона тоже один: ни прежних двух адресов, ни отдельного состояния прогона."""
    page, _ = ui
    pid = create_demo(page)
    rid = run_triage(page, pid)
    expect(page.locator("#run-state")).to_have_text("завершён", timeout=30000)
    state = page.request.get(f"/runs/{rid}/status").json()
    feed = Feed(page)
    other = rid + 1000
    feed.body = answer([run_of(other)], open_run=state)
    asked = []
    page.on("request", lambda request: asked.append(request.url))
    page.reload()
    expect(page.locator("#active-run-link")).to_contain_text(f"Проект {other} · идёт · 3 / 10")
    expect(page.locator("#obs-health")).to_contain_text("Разбор завершён")
    assert feed.step() == f"?run={rid}&last_run={other}"
    expect(page.locator("#progress-text")).to_contain_text(f"из {state['run']['total']}")
    expect(page.locator("#run-state")).to_have_text("завершён")
    expect(page.locator("#run-journal")).to_have_attribute("href", f"/journal/{rid}")
    page.clock.run_for(30000)
    assert not [u for u in feed.urls if "page=1" in u]
    assert not [u for u in asked if u.endswith(("/api/runs/active", "/api/research/active", "/status"))]


def test_bar_on_the_open_run_follows_its_readings(ui):
    """Полоса показывает сам открытый прогон: счётчики и замечание о скорости – из его показаний, свежее строки списка."""
    page, _ = ui
    pid = create_demo(page)
    rid = run_triage(page, pid)
    expect(page.locator("#run-state")).to_have_text("завершён", timeout=30000)
    state = page.request.get(f"/runs/{rid}/status").json()
    state["run"].update(state="running", state_label="идёт", done=4, total=10)
    state.update(eta_s=60, slow_model={"text": "Модель работает медленно"})
    page.route(f"**/runs/{rid}/events", lambda route: route.fulfill(content_type="text/event-stream", body=": \n\n"))
    feed = Feed(page)
    feed.body = answer([run_of(rid)], open_run=state)
    page.reload()
    link = page.locator("#active-run-link")
    expect(link).to_have_text(f"Проект {rid} · идёт · 4 / 10 · осталось ~1 мин 00 с · открыть ход разбора · Модель работает медленно")
    feed.step(answer([run_of(rid)], open_run={**state, "slow_model": None}))
    expect(link).to_have_text(f"Проект {rid} · идёт · 4 / 10 · осталось ~1 мин 00 с · открыть ход разбора")


def test_bar_shows_the_result_of_the_open_run(ui):
    """Открытый прогон, он же в полосе, закончился между опросами, событий прогона нет: полоса и показания говорят итог."""
    page, _ = ui
    pid = create_demo(page)
    rid = run_triage(page, pid)
    expect(page.locator("#run-state")).to_have_text("завершён", timeout=30000)
    state = page.request.get(f"/runs/{rid}/status").json()
    total = state["run"]["total"]
    going = {**state, "eta_s": 9, "run": {**state["run"], "state": "running", "state_label": "идёт", "done": 1}}
    page.route(f"**/runs/{rid}/events", lambda route: route.fulfill(content_type="text/event-stream", body=": \n\n"))
    feed = Feed(page)
    feed.body = answer([run_of(rid)], open_run=going)
    page.reload()
    link = page.locator("#active-run-link")
    expect(link).to_contain_text(f"идёт · 1 / {total} · осталось ~9 с")
    app = page.request.get(f"/api/tasks/active?run={rid}&last_run={rid}").json()  # настоящий ответ о законченном прогоне
    assert feed.step(app) == f"?run={rid}&last_run={rid}"
    expect(link).to_have_text(re.compile(rf" · Разбор завершён · {total} / {total} · открыть ход разбора$"))
    expect(page.locator("#obs-health")).to_have_text("Разбор завершён")
    expect(page.locator("#tasks-count")).to_be_hidden()


def test_next_poll_waits_for_the_previous_one(ui):
    page, _ = ui
    held = []
    page.route("**/api/tasks/active*", lambda route: held.append(route))
    page.goto("/settings")
    page.wait_for_timeout(500)
    assert len(held) == 1
    page.evaluate("document.dispatchEvent(new Event('visibilitychange'))")  # возврат на вкладку просит опрос сразу
    page.wait_for_timeout(500)
    assert len(held) == 1
    held[0].fulfill(json=answer([run_of(5)]))
    expect(page.locator("#tasks-count")).to_have_text("1")
    page.evaluate("document.dispatchEvent(new Event('visibilitychange'))")
    page.wait_for_timeout(500)
    assert len(held) == 2
    held[1].fulfill(json=answer())
    expect(page.locator("#tasks-count")).to_be_hidden()


def test_page_lists_real_tasks_and_follows_the_poll(ui):
    """Настоящий ответ приложения: завершённый прогон – в нижнем списке; опрос заменяет список, фокус остаётся."""
    page, _ = ui
    pid = create_demo(page)
    rid = run_triage(page, pid)
    expect(page.locator("#run-state")).to_have_text("завершён", timeout=30000)
    page.click("#tasks-link")
    expect(page.locator("h1")).to_have_text("Задачи")
    row = page.locator(f'[data-done="run-{rid}"]')
    expect(row).to_contain_text(f"Прогон №{rid}")
    expect(row.locator(f'a[href="/journal/{rid}"]')).to_be_visible()
    expect(row.locator("time")).not_to_contain_text("UTC")  # местное время – и после опроса
    row.locator("a").first.focus()
    page.evaluate("document.body.style.paddingBottom = '3000px'; window.scrollTo(0, 2000)")
    scrolled = page.evaluate("window.scrollY")
    assert scrolled == 2000 and row.locator("a").first.bounding_box()["y"] < 0  # ссылка с фокусом – за краем экрана
    html = page.evaluate("async () => (await (await fetch('/api/tasks/active?page=1')).json()).html")
    changed = html.replace("Последние завершённые", "Последние завершённые!")

    def serve(route):  # как сервер: разметка – только на page=1
        page_asked = parse_qs(urlsplit(route.request.url).query).get("page") == ["1"]
        route.fulfill(json={**answer(), "html": changed} if page_asked else answer())

    page.route("**/api/tasks/active*", serve)
    expect(page.locator("#tasks-recent-title")).to_have_text("Последние завершённые!", timeout=12000)
    assert page.evaluate("document.activeElement.getAttribute('href')") == f"/runs/{rid}"
    assert page.evaluate("window.scrollY") == scrolled  # опрос страницу не прокручивает
    page.evaluate("document.querySelector('#tasks-recent-title').dataset.kept = '1'")
    with page.expect_response("**/api/tasks/active*", timeout=12000):
        pass
    page.wait_for_timeout(300)
    assert page.evaluate("document.querySelector('#tasks-recent-title').dataset.kept") == "1"  # тот же список не перерисован
    expect(row.locator("time")).not_to_contain_text("UTC")


def test_finished_task_moves_to_the_lower_list(ui, app_server):
    """Настоящий ответ приложения, без подмены: идущий прогон закончился – строка сама перешла в нижний список."""
    page, _ = ui
    pid = create_demo(page)
    rid = run_triage(page, pid)
    expect(page.locator("#run-state")).to_have_text("завершён", timeout=30000)
    model = page.request.get(f"/runs/{rid}/status").json()["run"]["model"]
    page.goto(finding_card(page, pid))
    app_server.fake.delay = 6
    try:
        reanalyze(page, model)
        expect(page.locator("#pending-run")).to_be_visible(timeout=8000)
        number = page.locator("#pending-run a").first.get_attribute("href").rsplit("/", 1)[1]
        page.goto("/tasks")
        expect(page.locator(f'[data-task="run-{number}"]')).to_be_visible()
        expect(page.locator(f'[data-done="run-{number}"]')).to_have_count(0)
        expect(page.locator(f'[data-done="run-{number}"]')).to_be_visible(timeout=25000)
        expect(page.locator(f'[data-task="run-{number}"]')).to_have_count(0)
        expect(page.locator("#tasks-count")).to_be_hidden()
    finally:
        app_server.fake.delay = 0


@pytest.mark.parametrize("theme", ["light", "dark"])
def test_page_and_header_fit(ui, theme):
    page, _ = ui
    feed = Feed(page)
    feed.body = answer([run_of(5, eta_s=4000, project_name="Очень длинное название проекта " * 3)], [research_of(7)],
                       last_run=None)
    page.goto("/tasks")
    page.evaluate("t => document.documentElement.setAttribute('data-theme', t)", theme)
    expect(page.locator("#tasks-count")).to_have_text("2")
    for width in (360, 390, 768, 1121, 1361, 1536, 1920):
        page.set_viewport_size({"width": width, "height": 860})
        assert no_horizontal_scroll(page), width
        expect(page.locator("#tasks-link")).to_be_visible()
        if width > 1000:  # шапка – одна строка: все пункты на одной высоте
            tops = page.locator(".topbar-actions > *").evaluate_all("els => [...new Set(els.map(e => Math.round(e.getBoundingClientRect().top + e.getBoundingClientRect().height / 2)))]")
            assert max(tops) - min(tops) <= 2, (width, tops)
            actions, brand = page.locator(".topbar-actions").bounding_box(), page.locator(".brand").bounding_box()
            assert actions["x"] >= brand["x"] + brand["width"], width
            assert actions["x"] + actions["width"] <= width, width


def test_header_leaves_room_for_the_project_name(ui):
    """Девятый пункт меню со счётчиком не съедает крошки: на 1536 и 1920 px название проекта и страница видны целиком."""
    page, _ = ui
    pid = create_demo(page)
    feed = Feed(page)
    feed.body = answer([run_of(n) for n in range(10, 22)])
    for path in ("/tasks", "/feeds", f"/projects/{pid}", f"/projects/{pid}/findings"):
        page.goto(path)
        expect(page.locator("#tasks-count")).to_have_text("12")
        for width in (1536, 1920):
            page.set_viewport_size({"width": width, "height": 860})
            shown, needed = page.locator(".crumbs").evaluate("e => [e.clientWidth, e.scrollWidth]")
            assert needed <= shown, (path, width, shown, needed)


def test_english_page_bar_and_header(ui, app_server):
    page, _ = ui
    pid = create_demo(page)
    feed = Feed(page)
    feed.body = answer([run_of(5, project_name="Demo", state_label="in progress", eta_s=125)])
    page.request.post("/settings/language", form={"lang": "en"}, headers={"Origin": app_server.url})
    try:
        page.goto("/tasks")
        expect(page.locator("h1")).to_have_text("Tasks")
        expect(page.locator("#active-run-link")).to_have_text("Demo · in progress · 3 / 10 · ~2 min 05 s left · open run progress")
        expect(page.locator("#tasks-link")).to_have_attribute("aria-label", "Tasks. Tasks in progress: 1.")
        text = page.locator("main").inner_text().replace("Демо: Demo Library", "")  # название проекта не переводится
        assert not re.search("[А-Яа-яЁё]", text), text
        page.goto(f"/projects/{pid}/findings")
        for width in (1536, 1920):
            page.set_viewport_size({"width": width, "height": 860})
            shown, needed = page.locator(".crumbs").evaluate("e => [e.clientWidth, e.scrollWidth]")
            assert needed <= shown and no_horizontal_scroll(page), (width, shown, needed)
    finally:
        page.request.post("/settings/language", form={"lang": "ru"}, headers={"Origin": app_server.url})


def finding_card(page, pid: int) -> str:
    page.goto(f"/projects/{pid}/findings?kind=SAST")
    return page.locator('a[href*="/findings/"]').evaluate_all(
        "els => els.map(e => e.getAttribute('href').split('?')[0]).find(h => /findings\\/\\d+$/.test(h))")


def reanalyze(page, model: str) -> None:
    page.evaluate("model => { document.querySelector('#reanalyze-model').value = model;"
                  " document.querySelector('#reanalyze-form').submit(); }", model)


def test_card_counts_seconds_while_the_model_works_on_it(ui, app_server):
    """Настоящая карточка: модель отвечает 9 секунд – счёт идёт, число растёт между опросами, ориентир – от прошлого
    прогона той же модели; пришёл ответ – блока ожидания нет."""
    page, _ = ui
    pid = create_demo(page)
    rid = run_triage(page, pid)
    expect(page.locator("#run-state")).to_have_text("завершён", timeout=30000)
    model = page.request.get(f"/runs/{rid}/status").json()["run"]["model"]
    page.goto(finding_card(page, pid))
    app_server.fake.delay = 9
    try:
        reanalyze(page, model)
        elapsed = page.locator("#pending-elapsed")
        expect(elapsed).to_be_visible(timeout=8000)
        expect(elapsed).to_have_text(re.compile(r"^идёт [1-9] с$"))
        expect(page.locator("#pending-state")).to_have_text("идёт")
        expect(page.locator("#pending-usual")).to_have_text(re.compile(r"^обычно около \d+ с у этой модели$"))
        seconds = [int(re.sub(r"\D", "", elapsed.inner_text()))]
        page.wait_for_timeout(2500)
        seconds.append(int(re.sub(r"\D", "", elapsed.inner_text())))
        assert 1 <= seconds[1] - seconds[0] <= 4, seconds
        expect(page.locator("#pending-run")).to_have_count(0, timeout=20000)
    finally:
        app_server.fake.delay = 0


def test_decision_is_chosen_while_the_model_works(ui, app_server):
    """Модель ещё отвечает по этой находке, а решение уже можно выбрать в нижней панели: переключается шаг 5, кнопка
    показывает выбранное, и опрос карточки выбор не сбрасывает."""
    page, _ = ui
    pid = create_demo(page)
    rid = run_triage(page, pid)
    expect(page.locator("#run-state")).to_have_text("завершён", timeout=30000)
    model = page.request.get(f"/runs/{rid}/status").json()["run"]["model"]
    card = finding_card(page, pid)
    page.goto(card)
    app_server.fake.delay = 12
    try:
        reanalyze(page, model)
        expect(page.locator("#pending-elapsed")).to_be_visible(timeout=8000)  # модель занята именно этой находкой
        expect(page.locator("input[name=decision]:checked")).to_have_count(0)
        for value in ("later", "false_positive"):
            button = page.locator(f".action-bar [data-decide={value}]")
            expect(button).to_have_attribute("aria-pressed", "false")
            button.click()
            expect(button).to_have_attribute("aria-pressed", "true")
            expect(page.locator(f"#decision input[name=decision][value={value}]")).to_be_checked()
            expect(page.locator(".action-bar [data-decide][aria-pressed=true]")).to_have_count(1)
        with page.expect_response(f"**{card}/state*") as polled:
            pass
        assert polled.value.json()["pending_run"]["state"] == "running"  # ответа модели всё ещё нет
        expect(page.locator("#pending-run")).to_be_visible()
        expect(page.locator("#decision input[name=decision][value=false_positive]")).to_be_checked()
    finally:
        app_server.fake.delay = 0
        page.goto(card)
        expect(page.locator("#pending-run")).to_have_count(0, timeout=30000)  # настоящий прогон закончился


def test_card_counts_from_the_first_paint(ui, app_server):
    """Опрос карточки ещё не ответил – секунды всё равно идут: счёт начинается от значения в самой странице."""
    page, _ = ui
    pid = create_demo(page)
    rid = run_triage(page, pid)
    expect(page.locator("#run-state")).to_have_text("завершён", timeout=30000)
    model = page.request.get(f"/runs/{rid}/status").json()["run"]["model"]
    card = finding_card(page, pid)
    page.goto(card)
    app_server.fake.delay = 9
    try:
        reanalyze(page, model)
        expect(page.locator("#pending-elapsed")).to_be_visible(timeout=8000)
        held = []
        page.route(f"**{card}/state*", lambda route: held.append(route))
        page.goto(card)
        first = int(page.locator("#pending-elapsed").get_attribute("data-elapsed"))
        page.wait_for_timeout(3500)
        shown = int(re.sub(r"\D", "", page.locator("#pending-elapsed").inner_text()))
        assert held and first + 2 <= shown <= first + 5, (first, shown)
    finally:
        app_server.fake.delay = 0
        page.unroute(f"**{card}/state*")
        page.goto(card)
        expect(page.locator("#pending-run")).to_have_count(0, timeout=30000)  # настоящий прогон закончился


def test_card_time_follows_the_queue_and_the_history(ui, app_server):
    """Ход ожидания по ответам карточки: в очереди счёта секунд нет; нет ориентира – нет и его строки; нет ничего –
    строка скрыта. Состояние карточки подменяется, сама карточка настоящая."""
    page, _ = ui
    pid = create_demo(page)
    rid = run_triage(page, pid)
    expect(page.locator("#run-state")).to_have_text("завершён", timeout=30000)
    model = page.request.get(f"/runs/{rid}/status").json()["run"]["model"]
    card = finding_card(page, pid)
    pending = {"id": rid + 1, "state": "queued", "state_label": "в очереди", "model": model, "elapsed_s": None, "usual_s": 50}
    page.route(f"**{card}/state*", lambda route: route.fulfill(json={"done": False, "pending_run": pending}))
    page.goto(card)
    app_server.fake.delay = 4
    try:
        reanalyze(page, model)
        box, elapsed, usual = (page.locator(f"#pending-{name}") for name in ("time", "elapsed", "usual"))
        expect(page.locator("#pending-state")).to_have_text("в очереди", timeout=8000)
        expect(elapsed).to_be_hidden()
        expect(usual).to_have_text("обычно около 50 с у этой модели")
        expect(usual).to_be_visible()
        pending.update(state="running", state_label="идёт", elapsed_s=70, usual_s=None)
        expect(usual).to_be_hidden(timeout=8000)
        expect(elapsed).to_be_visible()
        expect(elapsed).to_have_text(re.compile(r"^идёт 1 мин 1\d с$"))
        pending.update(elapsed_s=None)
        expect(box).to_be_hidden(timeout=8000)
        pending.update(elapsed_s=30, usual_s=10.5)
        expect(elapsed).to_be_visible(timeout=8000)
        expect(usual).to_be_visible()
        expect(usual).to_have_text("обычно около 11 с у этой модели")  # половина – вверх, как на самой странице
    finally:
        app_server.fake.delay = 0
        page.unroute(f"**{card}/state*")
        expect(page.locator("#pending-run")).to_have_count(0, timeout=30000)  # настоящий прогон закончился


LOST = "нет свежих данных: состояние разбора неизвестно"


def test_card_stops_counting_without_fresh_answers(ui, app_server):
    """Опрос карточки перестал отвечать: дольше 15 секунд счёт не продолжается, вместо него – предупреждение; пришёл
    свежий ответ – счёт снова идёт. Вкладку вернули после паузы – до первого ответа ни счёта, ни предупреждения.
    Разбор закончился, а страница не перезагрузилась – счёта нет."""
    page, watch = ui
    watch.allowed_errors.append("net::ERR_FAILED")  # причина: ниже запрос обрывает сам тест
    pid = create_demo(page)
    rid = run_triage(page, pid)
    expect(page.locator("#run-state")).to_have_text("завершён", timeout=30000)
    model = page.request.get(f"/runs/{rid}/status").json()["run"]["model"]
    card = finding_card(page, pid)
    pending = {"id": rid + 1, "state": "running", "state_label": "идёт", "model": model, "elapsed_s": 10, "usual_s": 50}
    answers = {"body": {"done": False, "pending_run": pending}}

    def serve(route):
        route.fulfill(json=answers["body"]) if answers["body"] else route.abort()

    page.route(f"**{card}/state*", serve)
    page.goto(card)
    app_server.fake.delay = 4
    try:
        page.clock.install()
        reanalyze(page, model)
        elapsed, usual = page.locator("#pending-elapsed"), page.locator("#pending-usual")
        expect(elapsed).to_have_text(re.compile(r"^идёт 1\d с$"), timeout=8000)
        good, answers["body"] = answers["body"], None
        page.clock.run_for(9000)
        expect(elapsed).to_have_text(re.compile(r"^идёт (19|2\d) с$"))  # короткая заминка счёт не прерывает
        page.clock.run_for(9000)
        expect(elapsed).to_have_text(LOST)
        expect(elapsed).to_have_class("text-warn")
        page.clock.run_for(60000)
        expect(elapsed).to_have_text(LOST)
        expect(usual).to_be_visible()
        answers["body"] = good
        page.clock.run_for(15000)
        expect(elapsed).to_have_text(re.compile(r"^идёт 1\d с$"))
        expect(elapsed).not_to_have_class("text-warn")
        page.evaluate("Object.defineProperty(document, 'hidden', {configurable: true, get: () => window.awayNow});"
                      "window.awayNow = true")
        page.clock.run_for(60000)
        answers["body"] = None
        page.evaluate("window.awayNow = false; document.dispatchEvent(new Event('visibilitychange'))")
        page.clock.run_for(1000)
        expect(elapsed).to_be_hidden()
        page.clock.run_for(16000)
        expect(elapsed).to_have_text(LOST)
        expect(elapsed).to_be_visible()
        answers["body"] = good
        page.clock.run_for(15000)
        expect(elapsed).to_have_text(re.compile(r"^идёт 1\d с$"))
        answers["body"] = {"done": True, "pending_run": None}
        page.clock.run_for(3000)
        expect(page.locator("#pending-time")).to_be_hidden()
        page.clock.run_for(60000)
        expect(page.locator("#pending-time")).to_be_hidden()
    finally:
        app_server.fake.delay = 0
        page.unroute(f"**{card}/state*")
        page.goto(card)
        expect(page.locator("#pending-run")).to_have_count(0, timeout=30000)  # настоящий прогон закончился
