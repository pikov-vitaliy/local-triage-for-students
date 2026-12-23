"""«Компоненты» в Chrome: кнопка «Обновить задание» видна при свёрнутых панелях и обновляет устаревшее задание
(бэклог 129, 131); шаги под заголовком раскрывают свою панель, пояснение к нулям ведёт на SCA (159). Обе темы, от
360 до 1920 px без горизонтальной прокрутки. Данные выдуманы."""

from __future__ import annotations

import re

import pytest
from playwright.sync_api import expect

from e2e_support import no_horizontal_scroll
from hub_fixtures import SCA_ROWS, make_hub_xlsx

pytestmark = pytest.mark.e2e

PANELS = ("#component-task", "#component-research", "#component-answers")
XLSX = "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet"


def load(page, app_server, tmp_path, pid: int, rows, name: str) -> None:
    path = make_hub_xlsx(tmp_path / name, sast=(), sca=rows)
    response = page.request.post(f"/projects/{pid}/import", headers={"Origin": app_server.url}, max_redirects=0,
                                 multipart={"file": {"name": name, "mimeType": XLSX, "buffer": path.read_bytes()}})
    assert response.status == 303, response.text()


def sca_project(page, app_server, tmp_path) -> int:
    response = page.request.post("/projects", form={"name": "Компоненты Demo"}, headers={"Origin": app_server.url},
                                 max_redirects=0)
    assert response.status == 303
    pid = int(re.search(r"/projects/(\d+)", response.headers["location"]).group(1))
    load(page, app_server, tmp_path, pid, SCA_ROWS, "first.xlsx")
    return pid


def collapse(page) -> None:
    for selector in PANELS:
        panel = page.locator(selector)
        if panel.evaluate("el => el.open"):
            panel.locator("summary").first.click()
        expect(panel).not_to_have_attribute("open", "")


def test_update_button_is_visible_with_collapsed_panels(ui, app_server, tmp_path):
    page, _ = ui
    pid = sca_project(page, app_server, tmp_path)
    url = f"/projects/{pid}/components"
    page.goto(url)
    page.click("#build-task")
    page.wait_for_url(re.compile(r"ok=task"))
    collapse(page)
    load(page, app_server, tmp_path, pid, [{**r, "Non-vulnerable versions": "2.0.5"} if r["Component name"] == "demo-xml"
                                           else r for r in SCA_ROWS], "newer.xlsx")
    page.set_viewport_size({"width": 1920, "height": 1080})
    page.goto(url)
    for selector in PANELS:  # состояние панелей запомнено
        expect(page.locator(selector)).not_to_have_attribute("open", "")
    button = page.locator("#update-task")
    expect(button).to_be_visible()
    expect(button).to_have_text("Обновить задание")
    expect(button).to_be_in_viewport()
    expect(page.locator("#task-outdated")).to_contain_text("добавлено 0, изменено 1, убрано 0")
    expect(page.locator("#component-task > summary")).to_contain_text("задание устарело")
    row = page.locator("table.table-components tbody tr", has_text="demo-xml")
    expect(row).to_contain_text("нужно новое задание")
    for theme in ("light", "dark"):
        page.evaluate("t => document.documentElement.setAttribute('data-theme', t)", theme)
        for width in (1920, 1440, 768, 360):
            page.set_viewport_size({"width": width, "height": 900})
            assert no_horizontal_scroll(page), (theme, width)
            box, frame = button.bounding_box(), page.locator("#task-outdated").bounding_box()
            assert frame["x"] <= box["x"] and box["x"] + box["width"] <= frame["x"] + frame["width"], (theme, width)
    button.click()
    page.wait_for_url(re.compile(r"ok=task"))
    expect(page.locator("#component-task")).not_to_have_attribute("open", "")
    expect(page.locator("#task-outdated")).to_have_count(0)
    expect(page.locator("table.table-components")).not_to_contain_text("нужно новое задание")


def test_steps_open_their_panels_and_zeros_lead_to_sca(ui, app_server, tmp_path):
    page, _ = ui
    pid = sca_project(page, app_server, tmp_path)
    page.goto(f"/projects/{pid}/components")
    task = page.locator("#component-task")
    task.locator("summary").first.click()
    expect(task).not_to_have_attribute("open", "")
    page.locator("#component-steps").get_by_role("link", name="Соберите задание").click()
    expect(task).to_have_attribute("open", "")
    expect(page.locator("#build-task")).to_be_visible()
    # тот же шаг ещё раз: адрес уже с этим якорем, панель всё равно раскрывается
    task.locator("summary").first.click()
    expect(task).not_to_have_attribute("open", "")
    page.locator("#component-steps").get_by_role("link", name="Соберите задание").click()
    expect(task).to_have_attribute("open", "")
    expect(page.locator("#build-task")).to_be_visible()
    page.locator("#component-steps").get_by_role("link", name="Исследуйте").click()
    expect(page.locator("#component-research")).to_have_attribute("open", "")
    page.locator("#components-not-researched").get_by_role("link", name="на вкладке SCA").click()
    page.wait_for_url(re.compile(rf"/projects/{pid}/sca$"))
