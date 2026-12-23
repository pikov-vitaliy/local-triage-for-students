"""Выгрузка VEX в Chrome (ADR-0161): ссылка на вкладке SCA, счёт страницы, скачанный файл по схеме CycloneDX 1.6, обе темы,
ширина от 360 до 1920. Без ошибок скриптов и консоли."""

from __future__ import annotations

import json
import sys
from pathlib import Path

import pytest
from playwright.sync_api import expect

from e2e_support import create_demo, no_horizontal_scroll

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import cyclonedx_schema  # noqa: E402 – причина: модуль лежит папкой выше, путь к нему задан строкой раньше

pytestmark = pytest.mark.e2e


def test_vex_is_downloaded_from_the_sca_tab(ui, tmp_path):
    page, watch = ui
    pid = create_demo(page)
    page.goto(f"/projects/{pid}/sca")
    expect(page.locator("#sca-vex")).to_have_text("VEX (CycloneDX)")
    page.click("#sca-vex")
    page.wait_for_url(f"**/projects/{pid}/sca/vex")
    expect(page.locator("h1")).to_have_text("Выгрузка VEX (CycloneDX)")
    expect(page.locator("#vex-private")).to_contain_text("проверьте файл перед передачей")
    with page.expect_download() as waiting:
        page.click("#vex-download")
    assert waiting.value.suggested_filename.endswith(".cdx.json")
    waiting.value.save_as(tmp_path / "vex.json")
    doc = json.loads((tmp_path / "vex.json").read_text(encoding="utf-8"))
    assert cyclonedx_schema.errors_of(doc) == []
    assert doc["vulnerabilities"] and page.locator("#vex-records").inner_text() == str(len(doc["vulnerabilities"]))
    for theme in ("light", "dark"):
        page.evaluate("t => document.documentElement.setAttribute('data-theme', t)", theme)
        for width in (1920, 1000, 360):
            page.set_viewport_size({"width": width, "height": 900})
            for path in ("vex", ""):
                page.goto(f"/projects/{pid}/sca/{path}".rstrip("/"))
                page.evaluate("t => document.documentElement.setAttribute('data-theme', t)", theme)
                assert no_horizontal_scroll(page), (theme, width, path)
    assert not watch.problems(), watch.problems()
