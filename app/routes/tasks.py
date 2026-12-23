"""«Задачи» (план dev42, пункт 157): страница /tasks и один запрос /api/tasks/active, из которого рисуются счётчик в
шапке, полосы хода, показания открытого прогона и сама страница. Сбор – app/tasks.py."""
from __future__ import annotations

from typing import Annotated

from fastapi import APIRouter, Query, Request
from fastapi.responses import HTMLResponse

from app import tasks
from app.routes.common import db_of, render, runner_of, web_of
from app.routes.runs import status_payload
from app.storage import DatabaseBusy

router = APIRouter()
Number = Annotated[int | None, Query(ge=1, le=2**63 - 1)]


def failures_of(request: Request) -> tasks.Failures:
    return request.app.state.task_failures


def sources_of(request: Request, down: DatabaseBusy | None) -> dict[str, dict]:
    return tasks.active_sources(runner_of(request), db_of(request), request.app.state.feed_job, failures_of(request), down)


def overview(sources: dict[str, dict]) -> dict:
    """Идущие задачи: источники, общее число и названия непрочитанных источников."""
    return {"sources": sources, "count": sum(len(source["items"]) for source in sources.values()),
            "failed": [source["title"] for source in sources.values() if not source["ok"]]}


def recent_of(request: Request, down: DatabaseBusy | None) -> tuple[list[dict], str]:
    """(последние завершённые, причина сбоя)."""
    return failures_of(request).read("recent", lambda: tasks.recent(runner_of(request), db_of(request)), [], down)


@router.get("/api/tasks/active")
def active_tasks(request: Request, run: Number = None, last_run: Number = None, last_research: Number = None,
                 page: bool = False):
    """Все идущие долгие задачи одним ответом. run – прогон, открытый на странице: его полное состояние, в том числе
    завершённого. last_run и last_research – что полосы показали последним: по ним отдаётся итог, когда задача
    закончилась между опросами. page – страница «Задачи»: ещё и готовая разметка обоих списков.

    Чтения независимы, исполнитель может закончить задачу между ними. Поэтому порядок – от идущих к законченным: идущие,
    открытый прогон, показанные в полосах, завершённые; более позднее чтение поправляет прежние (tasks.settle). Открытый
    прогон, который закончился после своего чтения, читается ещё раз: страница рисует его последним."""
    runner, db, failures = runner_of(request), db_of(request), failures_of(request)
    down = tasks.database_down(db)
    sources = sources_of(request, down)

    def shown(number: int | None, name: str, read) -> dict | None:
        """Состояние последней показанной задачи; не прочиталось – её источник помечается непрочитанным."""
        if number is None:
            return None
        value, error = failures.read(f"last_{name}", read, None, down)
        if error and sources[name]["ok"]:
            sources[name].update(ok=False, error=error)
        return value

    def last_run_item() -> dict | None:
        row = db.get_run(last_run)
        return tasks.run_item(runner, db, row) if row else None

    def last_research_item() -> dict | None:
        row = db.research_run(last_research)
        return tasks.research_item(db, row) if row else None

    def open_run_state() -> dict | None:
        """Не прочиталось – пусто: страница прогона сама скажет, что свежих данных нет."""
        return failures.read("open_run", lambda: status_payload(request, run), None, down)[0]

    open_run = open_run_state() if run else None
    last = {"last_run": shown(last_run, "runs", last_run_item),
            "last_research": shown(last_research, "research", last_research_item)}
    recent, recent_error = recent_of(request, down) if page else ([], "")
    finished = {(item["kind"], item["id"]): item for item in recent}
    last = {name: item and finished.get((item["kind"], item["id"]), item) for name, item in last.items()}
    seen = [*recent, *filter(None, last.values())]
    if open_run and ("run", run) in tasks.over(seen) and not tasks.is_over({**open_run["run"], "kind": "run"}):
        open_run = open_run_state()
    tasks.settle(sources, [*seen, *([{**open_run["run"], "kind": "run"}] if open_run else [])])
    data = overview(sources)
    answer = {**data, **last, "open_run": open_run}
    if page:
        template = web_of(request).templates.get_template("tasks/lists.html")
        answer["html"] = template.render({"tasks": data, "recent": recent, "recent_error": recent_error})
    return answer


@router.get("/tasks", response_class=HTMLResponse)
def tasks_page(request: Request):
    db, web = db_of(request), web_of(request)
    down = tasks.database_down(db)
    sources = sources_of(request, down)
    recent, recent_error = recent_of(request, down)
    tasks.settle(sources, recent)
    hub, hub_error = [], ""
    if web.base.stand != "npm":
        hub, hub_error = failures_of(request).read("hub_projects", lambda: tasks.hub_projects(db), [], down)
    context = {"tasks": overview(sources), "recent": recent, "recent_error": recent_error, "hub_projects": hub,
               "hub_error": hub_error}
    if down is None:
        return render(request, "tasks/index.html", context)
    # render() читает базу: без неё страница собирается, как страница ошибки. Включены ли внешние серверы, не известно –
    # подвал называет все места, куда может уйти код
    return web.templates.TemplateResponse(request, "tasks/index.html", {
        **context, "settings": web.base, "ok_message": "", "error": "", "lan_in_use": True, "external_in_use": True,
        "own_chat_in_use": True})
