"""Долгие задачи в одном месте (план dev42, пункты 157 и 156): прогоны, исследования компонентов, загрузка справочника,
скачивание примеров – и ориентир времени ответа модели по прошлым прогонам.

Каждый источник читается отдельно: сбой одного – это «не удалось прочитать» у него, а не «задач нет» и не потеря
остальных. Чтение из Hub не входит: готового чтения по всем проектам без побочных действий нет.
"""
from __future__ import annotations

import logging
import statistics
import threading
from collections.abc import Callable, Mapping
from typing import Any

from app import examples, i18n, journal
from app.db import FINAL_RUN_STATES, Database
from app.logsafe import log_failure
from app.run_errors import shown_error
from app.storage import DatabaseBusy
from app.view import RUN_STATE_LABELS

log = logging.getLogger("local_triage.web")

USUAL_MIN = 3  # меньше замеров – ориентира нет
USUAL_LIMIT = 200  # последние замеры, как у ориентира скорости (Database.model_tps_samples)
RECENT_LIMIT = 10  # последних завершённых на странице
DB_WAIT = 2.0  # страница обрывает опрос через 5 с, а соединение может понадобиться дважды (PostgresStore.read)
RUN_ORDER = {"running": 0, "queued": 1, "paused": 2}
SOURCE_TITLES = i18n.Labels({"runs": "Разбор находок моделью", "research": "Исследование компонентов",
                             "feeds": "Загрузка справочника", "examples": "Скачивание примеров"})
EXAMPLE_STATES = i18n.Labels({"queued": "в очереди", "fetching": "скачивается"})
RESEARCH_COUNTS = ("rows_total", "rows_saved", "rows_unchanged", "rows_failed", "rows_unknown")


# ============================================================================ ориентир времени

def usual_seconds(db: Database, run: Mapping[str, Any]) -> float | None:
    """Медиана секунд ответа той же модели на том же сервере (протокол и адрес) по прошлым прогонам. Берётся замер
    обращения к модели из её вердикта (total_s), а не время находки (run_items.seconds): в том ещё подготовка кода и
    сохранение. Текущий прогон, неполные замеры, ошибки и готовые вердикты не считаются; меньше USUAL_MIN замеров или
    сервер прогона не записан (до 0.9.12) – None. Это ориентир, а не доля готовности (ADR-0070)."""
    execution = db.get_execution(run["execution_id"]) if run.get("execution_id") else None
    if not execution:
        return None
    spent = "(v.stats_json::json ->> 'total_s')::double precision"
    rows = db._all(f"SELECT {spent} AS seconds FROM run_items ri JOIN runs r ON r.id = ri.run_id"
                   " JOIN llm_executions e ON e.id = r.execution_id JOIN verdicts v ON v.id = ri.verdict_id"
                   " WHERE r.model = ? AND e.kind = ? AND e.base_url = ? AND r.id != ? AND ri.state = 'done'"
                   f" AND ri.stats_partial = 0 AND {spent} > 0 ORDER BY ri.id DESC LIMIT ?",
                   (str(run["model"]), str(execution["kind"]), str(execution["base_url"]), int(run["id"]), USUAL_LIMIT))
    return float(statistics.median(row["seconds"] for row in rows)) if len(rows) >= USUAL_MIN else None


def card_wait(runner: Any, db: Database, pending: Mapping[str, Any] | None, hub_id: str) -> dict | None:
    """Ожидание разбора в карточке: прогон (pending_run_for), сколько секунд модель занята именно этой находкой
    (elapsed_s; находка в очереди, готовится или уже сохраняется – None) и сколько обычно отвечает эта модель (usual_s)."""
    if pending is None:
        return None
    run = db.get_run(int(pending["id"]))
    current = (runner.run_status(int(pending["id"])) or {}).get("current") or {}  # есть только у идущего прогона
    elapsed = current.get("model_s") if str(current.get("hub_id") or "") == str(hub_id) else None
    return {**pending, "state_label": RUN_STATE_LABELS.get(pending["state"], pending["state"]),
            "elapsed_s": elapsed, "usual_s": usual_seconds(db, run) if run is not None else None}


# ============================================================================ источники

def _project_name(db: Database, project_id: int) -> str:
    return (db.get_project(int(project_id)) or {}).get("name") or i18n._("Проект")


def run_item(runner: Any, db: Database, row: Mapping[str, Any]) -> dict:
    """Прогон для полосы и страницы. Остаток времени есть только у идущего (eta_s страницы прогона)."""
    run_id = int(row["id"])
    eta = (runner.run_status(run_id) or {}).get("eta_s") if row["state"] == "running" else None
    slow = journal.slow_model_state(db, run_id).get("text") if row["state"] != "queued" else ""
    return {"kind": "run", "id": run_id, "url": f"/runs/{run_id}", "project_name": _project_name(db, row["project_id"]),
            "model": row["model"], "state": row["state"], "state_label": RUN_STATE_LABELS.get(row["state"], row["state"]),
            "total": row["total"], "done": row["done"], "failed": row["failed"], "eta_s": eta,
            "slow_text": shown_error(slow) if slow else "", "finished_at": row["finished_at"]}


def research_item(db: Database, row: Mapping[str, Any]) -> dict:
    from app.routes.components import RUN_STATE_LABELS as RESEARCH_LABELS
    return {"kind": "research", "id": int(row["id"]), "url": f"/projects/{row['project_id']}/components/research/{row['id']}",
            "project_name": _project_name(db, row["project_id"]), "state": row["state"],
            "state_label": RESEARCH_LABELS.get(row["state"], row["state"]), "finished_at": row["finished_at"],
            **{key: row[key] for key in RESEARCH_COUNTS}}


def feed_items(job: Mapping[str, Any]) -> list[dict]:
    if job["state"] != "running":
        return []
    return [{"kind": "feed", "id": job["kind"], "url": "/feeds", "label": job["label"], "filename": job["filename"],
             "elapsed_s": job["elapsed"]}]


def example_items() -> list[dict]:
    """Примеры в очереди и в скачивании. Состояние – в памяти приложения; каталог нужен только для названия, поэтому
    нечитаемый каталог идущее скачивание не прячет."""
    active = examples.active_downloads()
    if not active:
        return []
    try:
        titles = {entry["id"]: entry.get("title") for entry in examples.load_catalog()["examples"]}
    except examples.ExampleError:  # причину показывает страница «Примеры»; здесь вместо названия – id примера
        titles = {}
    return [{"kind": "example", "id": key, "url": f"/examples#ex-{key}", "title": i18n._(titles.get(key) or key),
             "state": phase, "state_label": EXAMPLE_STATES[phase]} for key, phase in active.items()]


class Failures:
    """Какие чтения сейчас не удаются: страница опрашивает раз в 5 секунд, в журнал сбой пишется один раз – до
    удачного чтения. Хранится в app.state."""

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._known: dict[str, tuple[str, str]] = {}  # что читали -> (тип ошибки, номер в журнале)

    def note(self, name: str, error: Exception) -> str:
        """Причина для оператора."""
        if isinstance(error, DatabaseBusy):
            return i18n._("База не отвечает.")
        kind = type(error).__name__
        with self._lock:
            known = self._known.get(name)
            if known is None or known[0] != kind:
                known = self._known[name] = (kind, log_failure(log, "долгие задачи не прочитаны (%s)", error, name))
        return i18n._("Внутренняя ошибка, номер в журнале {eid}.", eid=known[1])

    def clear(self, name: str) -> None:
        with self._lock:
            self._known.pop(name, None)

    def read(self, name: str, compute: Callable[[], Any], empty: Any, down: DatabaseBusy | None = None) -> tuple[Any, str]:
        """(результат, "") или (empty, причина). down (database_down) – причина уже известна: база ещё раз не спрашивается."""
        if down is not None:
            return empty, self.note(name, down)
        try:
            value = compute()
        except Exception as e:
            return empty, self.note(name, e)
        self.clear(name)
        return value, ""


def database_down(db: Database) -> DatabaseBusy | None:
    """Отвечает ли база: None или причина отказа. Обычное чтение ждёт соединение до 30 с, и каждое следующее – заново:
    страница обрывала опрос раньше и писала о потере связи с приложением. Поэтому до чтений – одна короткая проба."""
    try:
        db._store.read(lambda c: c.execute("SELECT 1").fetchone(), timeout=DB_WAIT)
    except DatabaseBusy as e:
        return e
    return None


def active_sources(runner: Any, db: Database, feed_job: Any, failures: Failures,
                   down: DatabaseBusy | None = None) -> dict[str, dict]:
    """{источник: {ok, title, error, items}} – все четыре источника всегда. Справочник и примеры базы не ждут: их
    состояние – в памяти приложения."""
    def runs() -> list[dict]:
        rows = sorted(db.active_runs(), key=lambda row: (RUN_ORDER.get(row["state"], 3), row["id"]))
        return [run_item(runner, db, row) for row in rows]

    def research() -> list[dict]:  # последнее начатое – первым: его показывает полоса
        return [research_item(db, row) for row in reversed(db.running_research_runs())]

    readers = {"runs": runs, "research": research, "feeds": lambda: feed_items(feed_job.snapshot()),
               "examples": example_items}
    result = {}
    for name, reader in readers.items():
        items, error = failures.read(name, reader, [], down if name in ("runs", "research") else None)
        result[name] = {"ok": not error, "title": SOURCE_TITLES[name], "error": error, "items": items}
    return result


def recent(runner: Any, db: Database) -> list[dict]:
    """Последние завершённые прогоны и исследования, новые сверху."""
    marks = ",".join("?" * len(FINAL_RUN_STATES))
    runs = db._all(f"SELECT * FROM runs WHERE state IN ({marks}) ORDER BY finished_at DESC NULLS LAST, id DESC LIMIT ?",
                   (*FINAL_RUN_STATES, RECENT_LIMIT))
    research = db._all("SELECT * FROM sca2_research_runs WHERE state != 'running'"
                       " ORDER BY finished_at DESC NULLS LAST, id DESC LIMIT ?", (RECENT_LIMIT,))
    items = [run_item(runner, db, row) for row in runs] + [research_item(db, row) for row in research]
    return sorted(items, key=lambda item: item["finished_at"] or "", reverse=True)[:RECENT_LIMIT]


def is_over(item: Mapping[str, Any]) -> bool:
    """Прогон или исследование закончились (данные run_item, research_item)."""
    return item["state"] in FINAL_RUN_STATES if item["kind"] == "run" else item["state"] != "running"


def over(seen: list[Mapping[str, Any]]) -> set[tuple[str, int]]:
    """(вид, номер) законченных среди прочитанных."""
    return {(item["kind"], item["id"]) for item in seen if is_over(item)}


def settle(sources: Mapping[str, dict], seen: list[Mapping[str, Any]]) -> None:
    """Задача закончилась между чтениями одного ответа: идущей прочитана раньше, законченной (seen) – позже. Верно
    позднее состояние, законченная задача снова не начинается: из идущих она убирается."""
    ended = over(seen)
    for source in sources.values():
        source["items"] = [item for item in source["items"] if (item["kind"], item["id"]) not in ended]


def hub_projects(db: Database) -> list[dict]:
    """Действующие проекты со связью с Hub: ход чтения из Hub виден на странице проекта."""
    return db._all("SELECT id, name FROM projects WHERE archived = 0 AND hub_app_id IS NOT NULL ORDER BY name, id")
