"""«Компоненты»: устаревшее задание (бэклог 129, 131) и назначение вкладки (159).

Задание называется устаревшим по тому же отпечатку состава, который проверяет отправка: добавленная, убранная или
изменённая строка. Повторная загрузка той же выгрузки задание не портит. Кнопка «Обновить задание» стоит вне
сворачиваемых панелей; пояснение к нулевым показателям – пока не исследован ни один компонент. Данные выдуманы."""

from __future__ import annotations

import html
import re

import pytest

import test_web
from app import sca_research as research
from fake_chat_api import FakeChatApi
from hub_fixtures import SCA_ROWS, make_hub_xlsx
from test_package_transition import transition
from test_sca_research_net import make_profile
from test_sca_research_net_ui import preview, requeue, start, wait_run
from test_sca_research_routes import build_task, kit_answer, project_with_sca, upload_answer
from test_web import ORIGIN, create_project, upload

web = test_web.web  # приложение с тестовой базой

NEW_ROW = {**SCA_ROWS[2], "Issue id": "73009", "Component name": "demo-yaml", "Component version": "3.1.0",
           "CVE id": "CVE-2099-10009"}


def load(web, pid: int, rows, name: str = "newer.xlsx") -> None:
    assert upload(web.client, pid, make_hub_xlsx(web.tmp / name, sast=(), sca=rows)).status_code == 303


def page_of(web, pid: int, query: str = "") -> str:
    response = web.client.get(f"/projects/{pid}/components{query}")
    assert response.status_code == 200
    return html.unescape(response.text)


def outside_panels(page: str) -> str:
    """Страница до сворачиваемых панелей: то, что видно и при свёрнутых."""
    before, _, _ = page.partition('<div class="service-panels')
    return before


def task_badge(page: str) -> str:
    return re.search(r'id="component-task-title">.*?<span class="badge badge-(\w+">[^<]*)</span>', page, re.S).group(1)


def panel(page: str, panel_id: str) -> str:
    """Сворачиваемая панель целиком: до начала следующей панели или списка."""
    return re.search(rf'<details class="panel service-panel" id="{panel_id}".*?(?=<details class="panel|<section)',
                     page, re.S).group(0)


def choose_profile(web, pid: int) -> None:
    with FakeChatApi(models=["flash-model"]) as fake:
        profile = make_profile(web, fake)
        assert web.client.post(f"/projects/{pid}/components/research-provider", headers=ORIGIN, follow_redirects=False,
                               data={"research_provider_id": str(profile["id"])}).status_code == 303


def load_empty(web, pid: int) -> None:
    """Выгрузка без SCA поверх прежней: общих номеров нет – приложение просит подтвердить, что это тот же проект."""
    path = make_hub_xlsx(web.tmp / "empty.xlsx", sast=(), sca=())
    response = web.client.post(f"/projects/{pid}/import", headers=ORIGIN, follow_redirects=False,
                               data={"confirm_other": "1"}, files={"file": (path.name, path.read_bytes())})
    assert response.status_code == 303


def table_row(page: str, name: str) -> str:
    return next(row for row in re.findall(r'<tr id="component-.*?</tr>', page, re.S) if f">{name}</a>" in row)


CHANGED_FIX = [{**SCA_ROWS[0], "Non-vulnerable versions": "1.4.10"},
               {**SCA_ROWS[1], "Non-vulnerable versions": "1.4.10"}, SCA_ROWS[2]]
CHANGED_CVE = [SCA_ROWS[0], {**SCA_ROWS[1], "CVE id": "CVE-2099-10002"}, SCA_ROWS[2]]


@pytest.mark.parametrize("rows, numbers, marked", [
    ([*SCA_ROWS, NEW_ROW], "добавлено 1, изменено 0, убрано 0", ["demo-yaml"]),
    (SCA_ROWS[:2], "добавлено 0, изменено 0, убрано 1", []),
    (CHANGED_FIX, "добавлено 0, изменено 1, убрано 0", ["example-parser"]),
    (CHANGED_CVE, "добавлено 0, изменено 1, убрано 0", ["example-parser"]),
], ids=["добавлена", "убрана", "кандидат исправления", "уязвимость"])
def test_changed_composition_makes_the_task_outdated_until_it_is_updated(web, rows, numbers, marked):
    pid = project_with_sca(web)
    build_task(web, pid)
    page = page_of(web, pid)
    assert 'id="task-outdated"' not in page and 'id="update-task"' not in page
    assert task_badge(page) == 'ok">актуальное задание' and "нужно новое задание" not in page

    load(web, pid, rows)
    page = page_of(web, pid)
    top = outside_panels(page)
    assert "Задание устарело." in top and numbers in top
    form = re.search(r'<form method="post" action="([^"]+)">\s*<button type="submit"[^>]*id="update-task".*?</form>',
                     top, re.S)
    assert form and form.group(1) == f"/projects/{pid}/components/task" and "Обновить задание" in form.group(0)
    assert task_badge(page) == 'warn">задание устарело'
    history = re.search(r'id="task-history".*?</details>', page, re.S).group(0)
    assert "задание устарело" in history and "актуальное задание" not in history
    names = [n for n in ("example-parser", "demo-xml", "demo-yaml")
             if f">{n}</a>" in page and "нужно новое задание" in table_row(page, n)]
    assert names == marked

    build_task(web, pid)
    page = page_of(web, pid)
    assert 'id="task-outdated"' not in page and task_badge(page) == 'ok">актуальное задание'
    assert "нужно новое задание" not in page
    history = re.search(r'id="task-history".*?</details>', page, re.S).group(0)
    assert history.count("актуальное задание") == 1 and history.count("задание устарело") == 1


def test_coordinates_from_hub_make_the_task_outdated_without_a_new_export(web):
    """Исходный случай пункта 129: «Принять состояние Hub» уточнило имя пакета, новой выгрузки не было."""
    pid = project_with_sca(web)
    build_task(web, pid)
    choose_profile(web, pid)
    db = web.app.state.db
    imported = db.latest_import(pid)["id"]
    transition(db, pid, {"73003": ("maven", "org.example:demo-xml")})
    assert db.latest_import(pid)["id"] == imported
    page = page_of(web, pid)
    top = outside_panels(page)
    assert "Задание устарело." in top and "добавлено 1, изменено 0, убрано 1" in top and 'id="update-task"' in top
    assert task_badge(page) == 'warn">задание устарело'
    assert "нужно новое задание" in table_row(page, "org.example:demo-xml")
    assert "нужно новое задание" not in table_row(page, "example-parser")
    assert "все строки задания (2) – задание устарело" in page and 'id="research-task-outdated"' in page
    assert alert(page_of(web, pid, "?err=task_gone")) == REBUILD  # выгрузка та же, а состав другой

    build_task(web, pid)
    page = page_of(web, pid)
    assert 'id="task-outdated"' not in page and 'id="research-task-outdated"' not in page
    assert task_badge(page) == 'ok">актуальное задание' and "нужно новое задание" not in page
    assert "все строки задания (2)<" in page


def test_same_composition_from_a_later_export_keeps_the_task_current(web):
    """Новая загрузка с тем же составом: другие дата, номер загрузки и порядок строк задание не портят."""
    pid = project_with_sca(web)
    build_task(web, pid)
    first = web.app.state.db.latest_import(pid)["id"]
    load(web, pid, list(reversed(SCA_ROWS)))
    assert web.app.state.db.latest_import(pid)["id"] != first
    page = page_of(web, pid)
    assert 'id="task-outdated"' not in page and task_badge(page) == 'ok">актуальное задание'
    assert "Задание устарело" not in page_of(web, pid, "?err=task_gone")  # выгрузка другая, а состав тот же


TWO_FIXES = [{**SCA_ROWS[0], "Non-vulnerable versions": "1.4.10"},
             {**SCA_ROWS[1], "CVE id": "CVE-2099-10002", "Severity": SCA_ROWS[0]["Severity"],
              "CVSS score": SCA_ROWS[0]["CVSS score"], "Category": SCA_ROWS[0]["Category"], "Non-vulnerable versions": "1.5.0"},
             SCA_ROWS[2]]


def test_order_of_findings_with_different_fixes_keeps_the_task_current(web):
    """Две находки одного пакета с разными версиями исправления: в другом порядке кандидаты записаны иначе, а состав тот
    же – задание действует и ответ принимается. Другой набор кандидатов задание по-прежнему меняет."""
    pid = create_project(web.client)
    load(web, pid, TWO_FIXES, "first.xlsx")
    manifest = build_task(web, pid)
    db = web.app.state.db

    def candidate() -> str:
        rows, _ = research.task_rows(db.sca_components(pid))
        return next(r["hub_fix_candidate"] for r in rows if r["name"] == "example-parser")

    assert candidate() == "1.4.10, 1.5.0"
    load(web, pid, [TWO_FIXES[1], TWO_FIXES[0], TWO_FIXES[2]])
    assert candidate() == "1.5.0, 1.4.10", "порядок в выгрузке действительно другой"
    page = page_of(web, pid)
    assert 'id="task-outdated"' not in page and task_badge(page) == 'ok">актуальное задание'
    assert "нужно новое задание" not in page
    assert upload_answer(web, pid, kit_answer(manifest)).status_code == 303
    load(web, pid, [TWO_FIXES[1], TWO_FIXES[2]], "third.xlsx")
    page = page_of(web, pid)
    assert "добавлено 0, изменено 1, убрано 0" in page and "нужно новое задание" in table_row(page, "example-parser")


def test_the_page_says_outdated_exactly_when_the_answer_is_refused(web):
    """Обещание предупреждения: ответ по устаревшему заданию не принимается, после отмены изменения – принимается."""
    pid = project_with_sca(web)
    manifest = build_task(web, pid)
    load(web, pid, CHANGED_FIX)
    assert 'id="task-outdated"' in page_of(web, pid)
    refused = upload_answer(web, pid, kit_answer(manifest), headers={**ORIGIN, "Accept": "application/json"})
    assert refused.status_code == 409 and web.app.state.db.research(pid) == {}
    load(web, pid, SCA_ROWS, "back.xlsx")
    assert 'id="task-outdated"' not in page_of(web, pid)
    assert upload_answer(web, pid, kit_answer(manifest)).status_code == 303
    assert len(web.app.state.db.research(pid)) == 2


NOTHING_TO_BUILD = "Компонентов для нового задания в текущей выгрузке нет."


def test_no_components_left_offers_no_update_button(web):
    pid = project_with_sca(web)
    build_task(web, pid)
    choose_profile(web, pid)
    page = page_of(web, pid)
    assert 'id="build-task"' in panel(page, "component-task") and NOTHING_TO_BUILD not in page
    load_empty(web, pid)
    page = page_of(web, pid)
    assert "добавлено 0, изменено 0, убрано 2" in page
    assert NOTHING_TO_BUILD in outside_panels(page)
    # невозможное действие не предлагает ни одна панель, причина названа в каждой
    task, research = panel(page, "component-task"), panel(page, "component-research")
    assert NOTHING_TO_BUILD in task and "Обновить задание" not in page
    assert f'action="/projects/{pid}/components/task"' not in page
    hint = re.search(r'id="research-task-outdated">(.*?)</p>', research, re.S).group(1)
    assert hint == f"Числа в списке – по устаревшему заданию, запуск по нему будет отклонён. {NOTHING_TO_BUILD}"


REBUILD = "Задание устарело: состав проекта изменился, соберите задание заново."
NOTHING_LEFT = "Задание устарело: состав проекта изменился, а компонентов для нового задания в текущей выгрузке нет."
REPLACED = ("Это задание заменено новым. Работайте по новому на вкладке «Компоненты»: запустите исследование через "
            "предпросмотр или скачайте ZIP и загрузите ответ.")
BUILD_FIRST = "Задание ещё не собрано: сначала соберите его."


def alert(page: str) -> str:
    """Сообщение об отказе вверху страницы (тот же текст может стоять и в панелях)."""
    return re.search(r'<p class="flash flash-err" role="alert">(.*?)</p>', page, re.S).group(1)


def refusal_body(message: str) -> dict:
    """Отказ загрузки ответа для внешнего клиента целиком: код и поле ошибки – часть его формата."""
    return {"detail": message, "ok": False, "errors": [{"code": "SCA-T002", "path": "task_id", "message": message}]}


@pytest.mark.parametrize("name", ["some folder/внутр имя", "@demo/parser"], ids=["не похоже на пакет", "нужно уточнение"])
def test_excluded_components_are_not_called_missing_findings(web, name):
    """Находки SCA в выгрузке есть, но ни одна строка в задание не идёт: внутреннее имя и имя, требующее уточнения.
    Ни один отказ не утверждает, что находок нет."""
    pid = create_project(web.client)
    load(web, pid, [{**SCA_ROWS[0], "Component name": name}], "excluded.xlsx")
    db = web.app.state.db
    assert db.count_findings(pid)["sca"] == 1 and NOTHING_TO_BUILD in page_of(web, pid)
    as_json = {**ORIGIN, "Accept": "application/json"}
    refused = upload_answer(web, pid, "{}", headers=as_json)
    assert refused.status_code == 409 and refused.json() == refusal_body(NOTHING_TO_BUILD)
    build = f"/projects/{pid}/components/task"
    refused = web.client.post(build, headers=as_json, follow_redirects=False)
    assert refused.status_code == 409 and refused.json() == {"detail": NOTHING_TO_BUILD}
    refused = web.client.get(f"{build}.json", headers=as_json)
    assert refused.status_code == 404 and refused.json()["detail"] == NOTHING_TO_BUILD
    for response in (upload_answer(web, pid, "{}"), preview(web, pid),
                     web.client.post(build, headers=ORIGIN, follow_redirects=False)):
        assert response.status_code == 303 and "err=" in response.headers["location"]
        text = html.unescape(web.client.get(response.headers["location"]).text)
        assert alert(text) == NOTHING_TO_BUILD
        assert "нет находок" not in text


def test_preview_and_manifest_without_a_task_advise_to_build_it(web):
    """Задания нет, а собрать его есть из чего: отказ говорит именно это, а не «компонентов нет»."""
    pid = project_with_sca(web)
    choose_profile(web, pid)
    refused = web.client.get(f"/projects/{pid}/components/task.json", headers={"Accept": "application/json"})
    assert refused.status_code == 404 and refused.json()["detail"] == BUILD_FIRST
    started = web.client.post(f"/projects/{pid}/components/research/start", headers=ORIGIN, follow_redirects=False,
                              data={"selection": "all", "confirm": "1"})
    for response in (preview(web, pid), started):
        assert "err=no_task" in response.headers["location"]
        text = page_of(web, pid, "?" + response.headers["location"].split("?", 1)[1])
        assert alert(text) == BUILD_FIRST and NOTHING_TO_BUILD not in text


def test_filter_without_matches_keeps_the_update_button(web):
    """Собрать задание можно из всей выгрузки: отбор списка, под который ничего не попало, кнопку не убирает."""
    pid = project_with_sca(web)
    build_task(web, pid)
    load(web, pid, [*SCA_ROWS, NEW_ROW])
    page = page_of(web, pid, "?q=нет-такого")
    assert "Под этот отбор ничего не попало." in page
    top = outside_panels(page)
    assert 'id="update-task"' in top and "добавлено 1, изменено 0, убрано 0" in top
    assert top.count(f'action="/projects/{pid}/components/task"') == 1
    assert 'id="build-task"' in panel(page, "component-task") and NOTHING_TO_BUILD not in page


def test_refusals_advise_to_rebuild_only_when_there_is_something_to_build(web):
    """Отказ по устаревшему заданию: совет собрать его заново – только если в выгрузке есть компоненты."""
    pid = project_with_sca(web)
    first = build_task(web, pid)
    answer = kit_answer(first)
    choose_profile(web, pid)
    shown = preview(web, pid).text
    as_json = {**ORIGIN, "Accept": "application/json"}

    def refusals(expected: str) -> list[str]:
        """Что видит оператор и внешний клиент после отказа – все пути, которые говорят об устаревшем задании."""
        page = upload_answer(web, pid, answer)
        assert page.status_code == 409
        client = upload_answer(web, pid, answer, headers=as_json)
        assert client.status_code == 409 and client.json() == refusal_body(expected)
        started = start(web, pid, shown)
        assert "err=task_gone" in started.headers["location"]
        return [alert(html.unescape(page.text)),
                alert(html.unescape(web.client.get(started.headers["location"]).text))]

    load(web, pid, CHANGED_FIX)
    assert refusals(REBUILD) == [REBUILD, REBUILD]
    load_empty(web, pid)
    assert refusals(NOTHING_LEFT) == [NOTHING_LEFT, NOTHING_LEFT]
    assert web.app.state.db.research(pid) == {}


def test_old_refusal_address_after_the_task_is_updated(web):
    """Возврат по истории: адрес с прежним отказом открыт снова. Пока задание устарело, совет показан; после
    «Обновить задание» его нет, а новая смена состава возвращает."""
    pid = project_with_sca(web)
    build_task(web, pid)
    load(web, pid, CHANGED_FIX)
    address = f"/projects/{pid}/components?err=task_gone"
    assert alert(html.unescape(web.client.get(address).text)) == REBUILD
    build_task(web, pid)
    shown = html.unescape(web.client.get(address).text)
    assert "Задание устарело" not in shown and 'id="component-task-title"' in shown
    load(web, pid, CHANGED_CVE, "third.xlsx")
    assert alert(html.unescape(web.client.get(address).text)) == REBUILD


@pytest.mark.parametrize("code, advice", [
    ("no_task", "Задание ещё не собрано: сначала соберите его."),
    ("answers_no_task", "Сначала соберите задание: без него ответ некуда положить.")])
def test_old_address_without_a_task_after_the_task_is_built(web, code, advice):
    pid = project_with_sca(web)
    assert alert(page_of(web, pid, f"?err={code}")) == advice
    build_task(web, pid)
    assert advice not in page_of(web, pid, f"?err={code}")
    load(web, pid, CHANGED_FIX)  # задание устарело, но оно есть: «ещё не собрано» неверно и теперь
    page = page_of(web, pid, f"?err={code}")
    assert 'id="task-outdated"' in page and advice not in page


def test_old_empty_refusal_after_components_appear(web):
    pid = project_with_sca(web)
    load_empty(web, pid)
    refused = web.client.post(f"/projects/{pid}/components/task", headers=ORIGIN, follow_redirects=False)
    address = refused.headers["location"]
    assert address == f"/projects/{pid}/components?err=task_empty"
    assert alert(html.unescape(web.client.get(address).text)) == NOTHING_TO_BUILD
    load(web, pid, SCA_ROWS, "back.xlsx")
    shown = html.unescape(web.client.get(address).text)
    assert NOTHING_TO_BUILD not in shown and 'id="build-task"' in shown


def test_refusal_on_an_empty_export_in_english(web):
    from app import i18n
    pid = project_with_sca(web)
    answer = kit_answer(build_task(web, pid))
    load_empty(web, pid)
    i18n.set_saved("en")
    page = html.unescape(upload_answer(web, pid, answer).text)
    assert ("The task is out of date: the project composition has changed, and the current export has no components "
            "for a new task.") in page
    assert "build the task again" not in page


def test_old_kit_and_answer_without_a_task_on_an_empty_export(web):
    """Те же советы вне страницы списка: ZIP прежнего задания и ответ, когда задания ещё не было."""
    pid = project_with_sca(web)
    old = build_task(web, pid)
    load(web, pid, CHANGED_FIX)
    build_task(web, pid)
    kit = f"/projects/{pid}/components/task/{old['task_id']}.zip"
    refused = web.client.get(kit, headers={"Accept": "application/json"})
    assert refused.status_code == 409 and refused.json()["detail"] == REPLACED  # новое уже собрано и актуально
    load(web, pid, CHANGED_CVE, "third.xlsx")
    refused = web.client.get(kit, headers={"Accept": "application/json"})
    assert refused.status_code == 409 and refused.json()["detail"] == REBUILD  # и новое устарело: собрать есть что
    load_empty(web, pid)
    refused = web.client.get(kit, headers={"Accept": "application/json"})
    assert refused.status_code == 409 and refused.json()["detail"] == NOTHING_LEFT

    other = create_project(web.client, "второй")
    as_json = {**ORIGIN, "Accept": "application/json"}
    load(web, other, SCA_ROWS, "other.xlsx")
    refused = upload_answer(web, other, kit_answer(old), headers=as_json)
    assert refused.status_code == 409
    assert refused.json() == refusal_body("Сначала соберите задание: без него ответ некуда положить.")
    load_empty(web, other)
    refused = upload_answer(web, other, kit_answer(old), headers=as_json)
    assert refused.status_code == 409 and refused.json() == refusal_body(NOTHING_TO_BUILD)


def test_composition_changed_while_the_task_was_being_built(web, monkeypatch):
    """Состав сменился между чтением строк и записью задания: отказ клиенту JSON – по выгрузке на момент отказа."""
    from app.db import TaskSuperseded
    pid = project_with_sca(web)
    db = web.app.state.db

    def refused(*_args, **_kwargs):
        raise TaskSuperseded(0, "состав изменился")

    def emptied(*_args, **_kwargs):
        monkeypatch.setattr(db, "sca_components", lambda *_a, **_k: [])
        raise TaskSuperseded(0, "состав изменился")
    for insert, expected in ((refused, REBUILD), (emptied, NOTHING_LEFT)):
        monkeypatch.setattr(db, "insert_task", insert)
        response = web.client.post(f"/projects/{pid}/components/task", headers={**ORIGIN, "Accept": "application/json"},
                                   follow_redirects=False)
        assert response.status_code == 409 and response.json() == {"detail": expected}


def test_followup_refusal_on_the_run_page(web):
    """Страница получения: «Доисследовать оставшиеся» по устаревшему заданию – тот же совет по тому же правилу."""
    pid = project_with_sca(web)
    build_task(web, pid)
    with FakeChatApi(models=["flash-model"]) as fake:
        web.app.state.db.update_project(pid, research_provider_id=make_profile(web, fake)["id"])
        fake.answers += [("http", 500, {"error": {"message": "boom"}})] * 8
        run_id = int(start(web, pid, preview(web, pid).text).headers["location"].rsplit("/", 1)[1])
        assert wait_run(web, run_id)["rows_failed"] > 0

        def refusal() -> str:
            response = requeue(web, pid, run_id)
            assert "err=task_gone" in response.headers["location"], response.headers["location"]
            return html.unescape(web.client.get(response.headers["location"]).text)
        load(web, pid, CHANGED_FIX)
        assert REBUILD in refusal()
        load_empty(web, pid)
        page = refusal()
        assert NOTHING_LEFT in page and "соберите задание" not in page


def test_resume_of_an_outdated_run_is_refused_before_it_starts(web):
    """«Продолжить» после смены состава: отказ с причиной, а не «Получение продолжено»; получение остаётся
    остановленным, к провайдеру ничего не уходит. Состав вернулся – продолжается."""
    pid = project_with_sca(web)
    build_task(web, pid)
    db = web.app.state.db
    with FakeChatApi(models=["flash-model"]) as fake:
        db.update_project(pid, research_provider_id=make_profile(web, fake)["id"])

        def stopping(_body):  # оператор нажал «Остановить», пока шла первая строка: вторая осталась в очереди
            assert web.client.post(f"/projects/{pid}/components/research/{db.latest_research_run(pid)['id']}/stop",
                                   headers=ORIGIN, follow_redirects=False).status_code == 303
            return ("http", 500, {"error": {"message": "boom"}})
        fake.answers += [stopping]
        run_id = int(start(web, pid, preview(web, pid).text).headers["location"].rsplit("/", 1)[1])
        before = wait_run(web, run_id)
        assert before["state"] == "stopped"
        assert "queued" in [r["state"] for r in db.research_run_rows(run_id)]
        sent = len(fake.requests)

        def resume():
            return web.client.post(f"/projects/{pid}/components/research/{run_id}/resume", headers=ORIGIN,
                                   follow_redirects=False)

        def refusal() -> str:
            response = resume()
            assert "err=task_gone" in response.headers["location"], response.headers["location"]
            assert db.research_run(run_id) == before and len(fake.requests) == sent
            page = html.unescape(web.client.get(response.headers["location"]).text)
            assert "Получение продолжено" not in page
            return alert(page)
        load(web, pid, CHANGED_FIX)
        assert refusal() == REBUILD
        load_empty(web, pid)
        assert refusal() == NOTHING_LEFT
        load(web, pid, SCA_ROWS, "back.xlsx")
        assert "ok=research_resumed" in resume().headers["location"]
        wait_run(web, run_id)


def test_run_of_a_replaced_task_is_sent_to_the_new_task(web):
    """Новое задание уже собрано и актуально: «Продолжить» и «Доисследовать» по прежнему получению не советуют
    собирать задание (сборка вернула бы то же самое), а ведут к новому – и по нему предпросмотр открывается."""
    from app import i18n
    pid = project_with_sca(web)
    first = build_task(web, pid)
    db = web.app.state.db
    with FakeChatApi(models=["flash-model"]) as fake:
        db.update_project(pid, research_provider_id=make_profile(web, fake)["id"])
        fake.answers += [("http", 500, {"error": {"message": "boom"}})] * 16
        # два получения по одному заданию: номер второго совпадёт с номером нового задания, и путаница номеров видна
        for _ in range(2):
            run_id = int(start(web, pid, preview(web, pid).text).headers["location"].rsplit("/", 1)[1])
            assert wait_run(web, run_id)["rows_failed"] > 0
        assert db.reopen_research_run(run_id, "остановлено")
        before, rows, sent = db.research_run(run_id), db.research_run_rows(run_id), len(fake.requests)

        def refusals(code: str) -> list[str]:
            resumed = web.client.post(f"/projects/{pid}/components/research/{run_id}/resume", headers=ORIGIN,
                                      follow_redirects=False)
            places = [response.headers["location"] for response in (resumed, requeue(web, pid, run_id))]
            assert places == [f"/projects/{pid}/components/research/{run_id}?err={code}"] * 2
            assert (db.research_run(run_id), db.research_run_rows(run_id), len(fake.requests)) == (before, rows, sent)
            return [alert(html.unescape(web.client.get(place).text)) for place in places]
        load(web, pid, CHANGED_FIX)
        assert refusals("task_gone") == [REBUILD, REBUILD]
        assert build_task(web, pid)["task_id"] != first["task_id"]
        assert before["task_id"] != run_id == db.current_task(pid)["id"]
        assert 'id="task-outdated"' not in page_of(web, pid)
        assert refusals("task_replaced") == [REPLACED, REPLACED]
        again = web.client.post(f"/projects/{pid}/components/task", headers=ORIGIN, follow_redirects=False)
        assert "ok=task_same" in again.headers["location"]
        assert refusals("task_replaced") == [REPLACED, REPLACED]
        assert preview(web, pid).status_code == 200
        i18n.set_saved("en")
        shown = web.client.get(f"/projects/{pid}/components/research/{run_id}?err=task_replaced").text
        assert alert(html.unescape(shown)) == (
            "This task has been replaced by a new one. Use the new task on the Components tab: start the research "
            "through the preview, or download the ZIP and upload the answer.")
        i18n.set_saved("ru")
        # устарело и новое задание – сначала собрать; собирать не из чего – так и сказано
        load(web, pid, CHANGED_CVE, "third.xlsx")
        assert refusals("task_replaced") == [REBUILD, REBUILD]
        load_empty(web, pid)
        assert refusals("task_replaced") == [NOTHING_LEFT, NOTHING_LEFT]


def test_task_replaced_while_the_request_was_running(web, monkeypatch):
    """Новое задание собрали в другой вкладке между чтением прежнего и записью: загрузка ответа и запуск
    исследования говорят о замене, а не советуют собрать задание, которое уже собрано."""
    pid = project_with_sca(web)
    build_task(web, pid)
    db = web.app.state.db

    def replaced_during(name: str, rows, file: str) -> None:
        original = getattr(db, name)

        def slow(*args, **kwargs):
            monkeypatch.setattr(db, name, original)
            load(web, pid, rows, file)
            build_task(web, pid)
            return original(*args, **kwargs)
        monkeypatch.setattr(db, name, slow)
    with FakeChatApi(models=["flash-model"]) as fake:
        db.update_project(pid, research_provider_id=make_profile(web, fake)["id"])
        shown = preview(web, pid).text
        replaced_during("create_research_consent", CHANGED_FIX, "a.xlsx")
        started = start(web, pid, shown)
        assert started.headers["location"] == f"/projects/{pid}/components?err=task_replaced"
        assert alert(html.unescape(web.client.get(started.headers["location"]).text)) == REPLACED
        load(web, pid, SCA_ROWS, "b.xlsx")
        answer = kit_answer(build_task(web, pid))
        replaced_during("save_research", CHANGED_FIX, "c.xlsx")
        refused = upload_answer(web, pid, answer, headers={**ORIGIN, "Accept": "application/json"})
        assert refused.status_code == 409 and refused.json() == refusal_body(REPLACED)
        assert db.research(pid) == {} and db.latest_research_run(pid) is None
        # «Продолжить»: замена пришлась между проверкой задания и возобновлением получения
        load(web, pid, SCA_ROWS, "d.xlsx")
        build_task(web, pid)
        fake.answers += [("http", 500, {"error": {"message": "boom"}})] * 8
        run_id = int(start(web, pid, preview(web, pid).text).headers["location"].rsplit("/", 1)[1])
        wait_run(web, run_id)
        assert db.reopen_research_run(run_id, "остановлено")
        replaced_during("resume_research_run", CHANGED_FIX, "e.xlsx")
        page = f"/projects/{pid}/components/research/{run_id}"
        resumed = web.client.post(f"{page}/resume", headers=ORIGIN, follow_redirects=False)
        assert resumed.headers["location"] == f"{page}?err=task_replaced"
        assert db.research_run(run_id)["state"] == "stopped"


def test_interrupted_run_of_an_outdated_task_is_not_resumed(web):
    """То же для получения, прерванного перезапуском приложения: отказ до изменения состояния, причина прерывания
    и строки остаются, к провайдеру ничего не уходит. Состав вернулся – продолжается."""
    pid = project_with_sca(web)
    task = build_task(web, pid)
    db = web.app.state.db
    with FakeChatApi(models=["flash-model"]) as fake:
        db.update_project(pid, research_provider_id=make_profile(web, fake)["id"])
        fake.answers += [("http", 500, {"error": {"message": "boom"}})] * 8
        run_id = int(start(web, pid, preview(web, pid).text).headers["location"].rsplit("/", 1)[1])
        wait_run(web, run_id)
        # получение снова идёт, строка в очереди; приложение перезапускается
        assert db.reopen_research_run(run_id, "остановлено")
        db.finish_research_row(run_id, db.task_rows(db.current_task(pid)["id"])[0]["input_ref"], "queued")
        assert db.resume_research_run(run_id)["state"] == "running" and db.interrupt_research_runs() == 1
        before, rows, sent = db.research_run(run_id), db.research_run_rows(run_id), len(fake.requests)
        assert (before["state"], before["reason"]) == ("interrupted", "приложение перезапускалось")
        assert "queued" in [r["state"] for r in rows] and db.current_task(pid)["task_id"] == task["task_id"]

        def resume() -> str:
            return web.client.post(f"/projects/{pid}/components/research/{run_id}/resume", headers=ORIGIN,
                                   follow_redirects=False).headers["location"]
        for change, expected in ((lambda: load(web, pid, CHANGED_FIX), REBUILD),
                                 (lambda: load_empty(web, pid), NOTHING_LEFT)):
            change()
            place = resume()
            assert place == f"/projects/{pid}/components/research/{run_id}?err=task_gone"
            assert (db.research_run(run_id), db.research_run_rows(run_id), len(fake.requests)) == (before, rows, sent)
            assert alert(html.unescape(web.client.get(place).text)) == expected
        load(web, pid, SCA_ROWS, "back.xlsx")
        assert "ok=research_resumed" in resume()
        wait_run(web, run_id)
        assert len(fake.requests) > sent


def test_resume_needs_the_task_itself_not_only_the_same_composition(web):
    """Состав менялся и вернулся, задание каждый раз собирали заново: прежнее задание заменено, хотя состав в нём тот
    же, – получение по нему не продолжается и остаётся как было."""
    from app.db import TaskSuperseded
    pid = project_with_sca(web)
    first = build_task(web, pid)
    db = web.app.state.db
    with FakeChatApi(models=["flash-model"]) as fake:
        db.update_project(pid, research_provider_id=make_profile(web, fake)["id"])
        fake.answers += [("http", 500, {"error": {"message": "boom"}})] * 8
        run_id = int(start(web, pid, preview(web, pid).text).headers["location"].rsplit("/", 1)[1])
        wait_run(web, run_id)
    assert db.reopen_research_run(run_id, "остановлено")
    before = db.research_run(run_id)
    load(web, pid, CHANGED_FIX)
    build_task(web, pid)
    load(web, pid, SCA_ROWS, "back.xlsx")
    again = build_task(web, pid)
    assert again["task_id"] != first["task_id"] and again["manifest_sha256"] == first["manifest_sha256"]
    with pytest.raises(TaskSuperseded, match="состав изменился"):
        db.resume_research_run(run_id)
    assert db.research_run(run_id) == before


def marked_rows(page: str) -> set[str]:
    """Строки с галочкой: «имя версия» той строки таблицы, где она стоит; значение галочки – номер этой же строки."""
    found = set()
    for ref, row in re.findall(r'<tr id="component-([^"]+)"(.*?)</tr>', page, re.S):
        boxes = re.findall(r'type="checkbox" name="input_ref" value="([^"]*)" aria-label="Выбрать ([^"]*)"', row)
        assert [value for value, _ in boxes] in ([], [ref])
        found |= {label for _, label in boxes}
    return found


def test_marks_on_a_page_with_old_and_new_components(web):
    """Смешанный состав: для исследования отмечаются только строки задания; новая версия – только для общего решения
    в своей группе, и в исследование она не попадает."""
    pid = project_with_sca(web)
    build_task(web, pid)
    choose_profile(web, pid)
    newer = {**SCA_ROWS[0], "Issue id": "73010", "Component version": "1.5.0", "CVE id": "CVE-2099-10010"}
    load(web, pid, [*SCA_ROWS, NEW_ROW, newer])
    page = page_of(web, pid)
    assert "demo-yaml" in page and "1.5.0" in page
    assert marked_rows(page) == {"example-parser 1.4.2", "demo-xml 2.0.0"}
    links = set(re.findall(r"family=[^&\"]+", page_of(web, pid, "?group_by=family")))
    page, = [group for group in (page_of(web, pid, f"?{link}") for link in links)
             if 'aria-label="Выбрать example-parser' in group]
    assert marked_rows(page) == {"example-parser 1.4.2", "example-parser 1.5.0"}
    assert "Общее решение для выбранных версий" in page and 'id="research-picked"' in page
    outside = re.search(r'value="([^"]*)" aria-label="Выбрать example-parser 1\.5\.0"', page).group(1)
    refused = web.client.post(f"/projects/{pid}/components/research/preview", headers=ORIGIN, follow_redirects=False,
                              data={"selection": "picked", "input_ref": outside})
    assert "err=research_empty" in refused.headers["location"]


def test_marks_are_offered_only_when_a_shown_row_can_be_marked(web):
    """Кнопки над отмеченными строками и столбец «Выбор» – только если на странице есть строка с галочкой."""
    pid = project_with_sca(web)
    build_task(web, pid)
    choose_profile(web, pid)

    def offered(query: str = "") -> tuple[bool, bool, bool, bool]:
        page = page_of(web, pid, query)
        return ('type="checkbox" name="input_ref"' in page, '<th scope="col">Выбор</th>' in page,
                'id="research-picked"' in page, "Общее решение для выбранных версий" in page)
    family = html.unescape(re.search(r"family=[^&\"]+", page_of(web, pid, "?group_by=family")).group(0))
    assert offered() == (True, True, True, False)
    assert offered(f"?{family}") == (True, True, True, True)
    # на странице только строка, которой нет в задании: отметить её для исследования нельзя
    load(web, pid, [*SCA_ROWS, NEW_ROW])
    assert offered() == (True, True, True, False)
    assert offered("?q=demo-yaml") == (False, False, False, False)
    # остались только строки прежнего задания
    load_empty(web, pid)
    page = page_of(web, pid)
    assert "example-parser" in page and "demo-xml" in page
    assert offered() == (False, False, False, False)
    assert offered(f"?{family}") == (False, False, False, False)
    assert "Выберите версии на этой странице" not in page_of(web, pid, f"?{family}")


def test_export_without_components_does_not_offer_to_build_a_task(web):
    """То же без задания: выгрузка без SCA – сборка отклоняется, страница её не предлагает."""
    pid = create_project(web.client)
    load(web, pid, ())
    page = page_of(web, pid)
    assert f'action="/projects/{pid}/components/task"' not in page and "Сначала соберите задание" not in page
    assert NOTHING_TO_BUILD in panel(page, "component-task") and NOTHING_TO_BUILD in panel(page, "component-research")
    load(web, pid, SCA_ROWS)
    page = page_of(web, pid)
    assert page.count(f'action="/projects/{pid}/components/task"') == 2 and NOTHING_TO_BUILD not in page


def test_selection_link_leads_to_an_existing_block(web):
    """«Отбор компонентов и уточнение имён» ведёт к блоку страницы SCA. В выгрузке нет находок SCA – блока там нет, и
    ссылки тоже, даже когда на странице остались строки прежнего задания."""
    pid = create_project(web.client)

    def link_and_block() -> tuple[bool, bool]:
        link = f'href="/projects/{pid}/sca#component-research"' in page_of(web, pid)
        return link, 'id="component-research"' in web.client.get(f"/projects/{pid}/sca").text

    assert link_and_block() == (False, False)  # выгрузки ещё нет
    load(web, pid, SCA_ROWS)
    assert link_and_block() == (True, True)
    assert web.client.post(f"/projects/{pid}/components/task", headers=ORIGIN, follow_redirects=False).status_code == 303
    load_empty(web, pid)
    assert "example-parser" in page_of(web, pid)
    assert link_and_block() == (False, False)


def test_selection_list_names_the_outdated_task(web):
    pid = project_with_sca(web)
    build_task(web, pid)
    with FakeChatApi(models=["flash-model"]) as fake:
        profile = make_profile(web, fake)
        assert web.client.post(f"/projects/{pid}/components/research-provider", headers=ORIGIN, follow_redirects=False,
                               data={"research_provider_id": str(profile["id"])}).status_code == 303

        def options() -> list[str]:
            select = re.search(r'<select name="selection".*?</select>', page_of(web, pid), re.S).group(0)
            return re.findall(r"<option[^>]*>([^<]*)</option>", select)
        assert options() == ["все строки задания (2)", "без исследования (2)", "требующие пересмотра", "без дефекта (2)"]
        assert 'id="research-task-outdated"' not in page_of(web, pid)
        shown = preview(web, pid).text
        load(web, pid, [*SCA_ROWS, NEW_ROW])
        assert options() == ["все строки задания (2) – задание устарело", "без исследования (2) – задание устарело",
                             "требующие пересмотра – задание устарело", "без дефекта (2) – задание устарело"]
        assert re.search(r'id="research-task-outdated">(.*?)</p>', page_of(web, pid), re.S).group(1) == (
            "Числа в списке – по устаревшему заданию. Сначала обновите задание: запуск по нему будет отклонён.")
        # то, о чём предупреждает страница: согласие по этому заданию отклоняется, к провайдеру ничего не ушло
        refused = start(web, pid, shown)
        assert "err=task_gone" in refused.headers["location"] and fake.chats() == []


def test_report_and_card_name_the_same_state(web):
    pid = project_with_sca(web)
    manifest = build_task(web, pid)
    assert upload_answer(web, pid, kit_answer(manifest)).status_code == 303
    ref = next(r["input_ref"] for r in manifest["rows"] if r["component"] == "demo-xml")
    card = f"/projects/{pid}/components/{ref}"

    def shown(url: str) -> str:
        text = html.unescape(web.client.get(url).text)
        return re.search(r"<dt>Задание</dt><dd>(.*?)</dd>", text, re.S).group(1)

    def report(url: str = f"/projects/{pid}/components") -> dict:
        return web.client.get(f"{url}/report?format=json").json()

    def scope() -> dict:
        return report()["scope"]

    def row_states(document: dict) -> dict:
        return {row["name"]: row["task_state"] for row in document["components"]}
    assert row_states(report()) == {"demo-xml": "current", "example-parser": "current"}
    assert row_states(report(card)) == {"demo-xml": "current"}
    assert "актуальное задание" in shown(card) and scope()["task_state"] == "current"
    load(web, pid, CHANGED_FIX)
    assert "задание устарело" in shown(card) and scope()["task_state"] == "superseded"
    assert scope()["task_id"] == manifest["task_id"]
    assert report(card)["scope"]["task_state"] == "superseded"
    # строки отчёта – в том же состоянии, что задание, хотя изменился только соседний компонент
    assert row_states(report()) == {"demo-xml": "superseded", "example-parser": "superseded"}
    assert row_states(report(card)) == {"demo-xml": "superseded"}
    # строка ушла из выгрузки, задание собрано заново без неё, строка вернулась: факты есть, в задании её нет
    load(web, pid, SCA_ROWS[:2], "without.xlsx")
    build_task(web, pid)
    assert "задание устарело" in shown(card) and scope()["task_state"] == "current"
    assert row_states(report()) == {"demo-xml": "superseded", "example-parser": "current"}
    load(web, pid, SCA_ROWS, "back.xlsx")
    assert shown(card) == "в текущее задание не входит"
    assert row_states(report()) == {"demo-xml": "superseded", "example-parser": "superseded"}


def test_steps_and_explanation_of_zeros(web):
    pid = create_project(web.client)
    page = page_of(web, pid)
    assert 'id="component-steps"' in page and 'href="#component-task"' not in page, "панелей ещё нет – ссылок тоже"
    assert 'id="components-not-researched"' not in page
    load(web, pid, SCA_ROWS)
    page = page_of(web, pid)
    steps = re.search(r'<ol[^>]*id="component-steps".*?</ol>', page, re.S).group(0)
    assert re.findall(r'<strong><a href="(#[\w-]+)">([^<]+)</a></strong>', steps) == [
        ("#component-task", "Соберите задание"), ("#component-research", "Исследуйте"),
        ("#component-list", "Решите по версии")]
    for anchor in ("component-task", "component-research", "component-list"):
        assert page.count(f'id="{anchor}"') == 1
    assert "Решения по отдельным находкам – на вкладке SCA." in page
    note = re.search(r'<p class="hint" id="components-not-researched">.*?</p>', page, re.S).group(0)
    assert f'<a href="/projects/{pid}/sca">на вкладке SCA</a>' in note and "Ни один компонент ещё не исследован" in note
    # отбор списка на пояснение не влияет; собранное задание – ещё не исследование
    manifest = build_task(web, pid)
    assert 'id="components-not-researched"' in page_of(web, pid, "?q=нет-такого")
    assert upload_answer(web, pid, kit_answer(manifest)).status_code == 303
    assert 'id="components-not-researched"' not in page_of(web, pid)
    # исследована часть строк: пояснения нет, хотя новая строка не исследована
    load(web, pid, [*SCA_ROWS, NEW_ROW])
    page = page_of(web, pid)
    assert 'id="components-not-researched"' not in page and "не исследован" in table_row(page, "demo-yaml")


def test_export_without_sca_does_not_explain_zeros(web):
    pid = create_project(web.client)
    load(web, pid, ())
    assert 'id="components-not-researched"' not in page_of(web, pid)


def test_page_in_english(web):
    from app import i18n
    pid = project_with_sca(web)
    build_task(web, pid)
    load(web, pid, CHANGED_FIX)
    i18n.set_saved("en")
    page = page_of(web, pid)
    assert "The task is outdated." in page and "0 added, 1 changed, 0 removed" in page
    assert re.search(r'id="update-task"[^>]*>.*?Update task</button>', page, re.S)
    assert task_badge(page) == 'warn">task outdated'
    assert "No component has been researched yet, so the research figures are zero." in page


def test_empty_export_in_english(web):
    from app import i18n
    pid = create_project(web.client)
    load(web, pid, ())
    i18n.set_saved("en")
    page = page_of(web, pid)
    assert page.count("The current export has no components for a new task.") == 2
