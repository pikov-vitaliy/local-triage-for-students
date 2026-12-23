"""Карточка учебного примера: сколько находок анализаторов не вошло в выгрузку и почему (бэклог 161). Числа – из каталога
examples/catalog/catalog.json; ожидаемые здесь записаны буквально."""

from __future__ import annotations

import copy
import html
import io
import json
import re
import shutil
import sys
from pathlib import Path

import pytest
import test_web

from app import examples as ex
from app import i18n
from app.routes.examples import dropped_view

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts" / "examples"))  # сборщик каталога: build, catalog_step
web = test_web.web  # фикстура приложения с тестовой базой
DEMO = {"ru": "сведений нет: выгрузка поставляется с приложением", "en": "no data: the export ships with the app"}


def shown(web, lang: str = "ru") -> dict[str, str]:
    """{пример: строка «Отброшено» его карточки, практики через « · »}, как её видит человек."""
    with i18n.use(lang):
        page = web.client.get("/examples").text
    found = re.findall(r'id="ex-([\w-]+)">.*?<dd class="example-dropped">(.*?)</dd>', page, re.S)
    return {name: html.unescape(" ".join(text.replace("</span><span>", " · ").replace("<span>", "").replace("</span>", "").split())) for name, text in found}


def with_dropped(monkeypatch, name: str, change) -> None:
    """Каталог, в котором у одного примера другие сведения об отброшенном."""
    data = copy.deepcopy(ex.load_catalog())
    change(next(e for e in data["examples"] if e["id"] == name)["export"])
    monkeypatch.setattr(ex, "load_catalog", lambda: data)


def test_cards_show_the_real_numbers_by_reason(web):
    cards = shown(web)
    assert cards["juice-shop"] == ("SAST 87 (тесты: 59, сверх предела: 16, вендорские и собранные файлы: 11, "
                                   "повтор той же строки: 1) · SCA 0 · лицензии 0")
    assert cards["crapi"] == ("SAST 97 (сверх предела: 59, повтор той же строки: 19, тесты: 19) · "
                              "SCA 501 (сверх предела: 339, псевдопакет Go (stdlib, toolchain): 162) · "
                              "лицензии 17 (сверх предела: 15, псевдопакет Go (stdlib, toolchain): 2)")
    assert cards["go-test-bench"].endswith(" · лицензии 1 (псевдопакет Go (stdlib, toolchain): 1)")
    assert cards["railsgoat"].endswith(" · лицензии 167 (нет данных о лицензиях экосистемы: 167)"), "RubyGems"
    assert cards["nodegoat"] == "SAST 0 · SCA 251 (сверх предела: 251) · лицензии 17 (сверх предела: 17)"
    assert cards["demo-library"] == DEMO["ru"]
    assert set(cards) == {e["id"] for e in ex.load_catalog()["examples"]}, "строка есть у каждой карточки"


def test_cards_in_english(web):
    cards = shown(web, "en")
    assert cards["go-test-bench"] == ("SAST 5 (same line repeated: 5) · SCA 135 (Go pseudo-package (stdlib, toolchain): 128, "
                                      "over the limit: 7) · licences 1 (Go pseudo-package (stdlib, toolchain): 1)")
    assert cards["dvwa"].endswith(" · licences 6 (no licence data for the ecosystem: 6)"), "Packagist"
    assert cards["webgoat"] == "SAST 114 (vendored and built files: 113, over the limit: 1) · SCA 0 · licences 0"
    assert cards["demo-library"] == DEMO["en"]
    assert not [text for text in cards.values() if re.search("[А-Яа-я]", text)], "переведены все причины каталога"


@pytest.mark.parametrize("change,expected", [
    (lambda export: export.pop("dropped"), "сведений нет"),
    (lambda export: export.update(dropped={}), "сведений нет"),
    (lambda export: export.update(dropped=[1]), "сведений нет"),
    (lambda export: export["dropped"].pop("sca"), "SAST 5 (тесты: 5) · SCA: сведений нет · лицензии 0"),
    (lambda export: export["dropped"].update(sca={}), "SAST 5 (тесты: 5) · SCA: сведений нет · лицензии 0"),
    (lambda export: export["dropped"].update(sca={"сверх предела": None}), "SAST 5 (тесты: 5) · SCA: сведений нет · лицензии 0"),
    (lambda export: export["dropped"].update(sca={"сверх предела": 0}), "SAST 5 (тесты: 5) · SCA 0 · лицензии 0"),
])
def test_missing_numbers_are_not_shown_as_zero(web, monkeypatch, change, expected):
    def prepare(export):
        export["dropped"] = {"sast": {"тесты": 5}, "sca": {"сверх предела": 3}, "licenses": {"сверх предела": 0}}
        change(export)
    with_dropped(monkeypatch, "juice-shop", prepare)
    assert shown(web)["juice-shop"] == expected


@pytest.mark.parametrize("value", ["3", 1.5, True, -1])
def test_numbers_that_are_not_counts_are_unknown(value):
    view = dropped_view({"dropped": {"sast": {"тесты": 5, "сверх предела": value}}})
    assert [(d["label"], d["total"], d["reasons"]) for d in view][0] == ("SAST", None, [])


@pytest.mark.parametrize("name,go,no_data", [("go-test-bench", 1, 0), ("crapi", 2, 0), ("railsgoat", 0, 167), ("dvwa", 0, 6)])
def test_build_tells_go_pseudo_packages_from_missing_licence_data(tmp_path, name, go, no_data):
    """Сборщик по тем же входам: версия Go из директивы go – не «нет данных о лицензиях», сведения по Go у deps.dev есть. Книга и
    запись каталога, которые лежат в репозитории, – те же, что даёт сборка."""
    import build
    import catalog_step
    src = next(s for s in build.sources() if s["id"] == name)
    shutil.copytree(build.CATALOG / name, tmp_path / name)
    src["tree"] = {k: v for k, v in json.loads(build.tree_info_file(src).read_text(encoding="utf-8")).items() if k != "commit"}
    stored = ex.load_catalog()
    record = catalog_step.build_example(src, tmp_path, build.HEADERS, build.MITRE, build.ECOSYSTEM_TYPE, build.language_of,
                                        stored["build_date"], build.TOOLS)
    counts = record["export"]["dropped"]["licenses"]
    assert (counts.get("псевдопакет Go (stdlib, toolchain)", 0), counts["нет данных о лицензиях экосистемы"]) == (go, no_data)
    assert record["export"] == next(e for e in stored["examples"] if e["id"] == name)["export"]


def component(ecosystem: str, name: str, **fields) -> dict:
    return {"codebase": "go-test-bench", "dependency_groups": [], "ecosystem": ecosystem, "licenses": ["UNKNOWN"],
            "manifest": "go.mod", "name": name, "version": "1.0", **fields}


GO_MODULES = ("example.org", "example.org/stdlib", "example.org/toolchain", "stdlib.example.org/x", "toolchain.example.org/x")  # обычные модули


def test_both_go_pseudo_packages_are_left_out_of_the_licence_sheet(tmp_path):
    """Входы действующих примеров содержат только stdlib; toolchain и одноимённые пакеты других экосистем – выдуманные."""
    import build
    import catalog_step
    import openpyxl
    src = next(s for s in build.sources() if s["id"] == "go-test-bench")
    src["tree"] = {}
    shutil.copytree(build.CATALOG / "go-test-bench", tmp_path / "go-test-bench")
    path = tmp_path / "go-test-bench/inputs/licenses.json"
    doc = json.loads(path.read_text(encoding="utf-8"))
    doc["entries"] = [component("Go", "stdlib"), component("Go", "toolchain"), *(component("Go", name) for name in GO_MODULES),
                      component("npm", "toolchain"), component("npm", "stdlib", licenses=["GPL-3.0-only"]),
                      component("Packagist", "toolchain")]
    path.write_text(json.dumps(doc), encoding="utf-8")
    record = catalog_step.build_example(src, tmp_path, build.HEADERS, build.MITRE, build.ECOSYSTEM_TYPE, build.language_of,
                                        "2026-11-20", build.TOOLS)
    assert record["export"]["dropped"]["licenses"] == {"псевдопакет Go (stdlib, toolchain)": 2,
                                                       "нет данных о лицензиях экосистемы": 1, "сверх предела": 0}
    book = io.BytesIO((tmp_path / "go-test-bench/export.xlsx.new").read_bytes())  # имени .new openpyxl не знает
    rows = openpyxl.load_workbook(book)["SCA Compliance"].iter_rows(values_only=True)
    header = next(rows)
    left = [(row[header.index("Component name")], row[header.index("Licenses")]) for row in rows]
    assert left == [("stdlib", "GPL-3.0-only"), ("example.org", "UNKNOWN"), ("example.org/stdlib", "UNKNOWN"),
                    ("example.org/toolchain", "UNKNOWN"), ("stdlib.example.org/x", "UNKNOWN"), ("toolchain", "UNKNOWN"),
                    ("toolchain.example.org/x", "UNKNOWN")]


def test_both_go_pseudo_packages_are_left_out_of_the_vulnerabilities():
    import export_step
    entries = [component("Go", "stdlib", osv_id="GO-1"), component("Go", "toolchain", osv_id="GO-2"),
               component("npm", "stdlib", osv_id="X-3"), component("PyPI", "toolchain", osv_id="X-4"),
               *(component("Go", name, osv_id=f"GO-{number}") for number, name in enumerate(GO_MODULES, 5))]
    rows, dropped = export_step.sca_selected(entries)
    assert [(r["name"], r["osv_id"]) for r in rows] == [
        ("example.org", "GO-5"), ("example.org/stdlib", "GO-6"), ("example.org/toolchain", "GO-7"), ("stdlib", "X-3"),
        ("stdlib.example.org/x", "GO-8"), ("toolchain", "X-4"), ("toolchain.example.org/x", "GO-9")]
    assert dropped == {"псевдопакет Go (stdlib, toolchain)": 2, "сверх предела": 0}


def test_notice_names_the_same_reasons():
    notice = (ROOT / "examples/catalog/NOTICE.md").read_text(encoding="utf-8")
    assert "лицензии, псевдопакет Go (stdlib, toolchain) – 1\n" in notice, "go-test-bench"
    assert "лицензии, псевдопакет Go (stdlib, toolchain) – 2; " in notice, "crAPI"
    assert notice.count("лицензии, нет данных о лицензиях экосистемы – ") == 2, "DVWA и RailsGoat"


def test_reasons_of_the_build_are_translated():
    """Причины придумывает сборка примеров (scripts/examples); у каждой есть перевод – и у той, которой в каталоге пока ноль."""
    reasons = {reason for e in ex.load_catalog()["examples"] if e.get("export")
               for counts in e["export"]["dropped"].values() for reason in counts}
    assert len(reasons) >= 6
    assert not [reason for reason in reasons if i18n.translate(reason, "en") == reason]
