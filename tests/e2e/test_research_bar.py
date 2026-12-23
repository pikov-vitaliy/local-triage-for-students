"""Полоса «идёт получение» исследования компонентов на любой странице: как «ход разбора» у
прогона – текст со строками и ссылка на страницу хода; закончилось – итог в спокойном виде; «Скрыть» – до
следующего получения. Ответ /api/tasks/active подменяется в браузере – состояние получения выдумано."""

from __future__ import annotations

import json
from urllib.parse import parse_qs, urlsplit

import pytest
from playwright.sync_api import expect

pytestmark = pytest.mark.e2e

RUNNING = {"kind": "research", "id": 7, "state": "running", "state_label": "идёт", "rows_total": 15, "rows_saved": 9,
           "rows_unchanged": 0, "rows_failed": 0, "rows_unknown": 1, "project_name": "Демо",
           "url": "/projects/3/components/research/7"}


def answer(items: list[dict], last: dict | None = None) -> dict:
    """Ответ /api/tasks/active, где из задач – только исследование."""
    empty = {"ok": True, "title": "", "error": "", "items": []}
    return {"sources": {"runs": empty, "research": {**empty, "items": items}, "feeds": empty, "examples": empty},
            "count": len(items), "failed": [], "open_run": None, "last_run": None, "last_research": last}


def test_research_bar_shows_progress_link_and_result(ui):
    page, watch = ui
    finished = {**RUNNING, "state": "done", "state_label": "завершено", "rows_saved": 14}
    state = {"over": False}

    def serve(route):
        """Как сервер: итог закончившегося исследования – только по его номеру в запросе."""
        asked = parse_qs(urlsplit(route.request.url).query).get("last_research") == ["7"]
        body = answer([], finished if asked else None) if state["over"] else answer([RUNNING])
        route.fulfill(status=200, content_type="application/json", body=json.dumps(body, ensure_ascii=False))

    page.route("**/api/tasks/active*", serve)
    page.goto("/settings")
    bar = page.locator("#active-research-bar")
    expect(bar).to_be_visible()
    link = page.locator("#active-research-link")
    expect(link).to_have_attribute("href", "/projects/3/components/research/7")
    expect(link).to_contain_text("Исследование компонентов №7: идёт")
    expect(link).to_contain_text("сохранено 9 из 15")
    expect(link).to_contain_text("результат неизвестен 1")
    # закончилось – итог, спокойный вид; «Скрыть» – полоса уходит до следующего получения
    state["over"] = True
    expect(link).to_contain_text("завершено", timeout=12000)
    expect(bar).to_have_class("active-run-bar active-research-bar is-done")
    page.click("#active-research-dismiss")
    expect(bar).to_be_hidden()
    page.wait_for_timeout(6000)  # следующий опрос (раз в 5 с) того же получения полосу не возвращает
    expect(bar).to_be_hidden()
    assert not watch.problems(), watch.problems()


def test_no_research_no_bar(ui):
    page, watch = ui
    page.goto("/")
    page.wait_for_timeout(1500)
    expect(page.locator("#active-research-bar")).to_be_hidden()
    assert not watch.problems(), watch.problems()
