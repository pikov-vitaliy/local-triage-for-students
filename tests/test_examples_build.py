"""Сборщик каталога примеров: «не прочитал» – не «пусто», и обрабатывается каждый элемент, а не первый (бэклог 166)."""

from __future__ import annotations

import csv
import hashlib
import json
import os
import re
import shutil
import subprocess
import sys
import zipfile
from pathlib import Path

import openpyxl
import pytest
import test_examples_cpp as cpp
import test_web
import yaml

from app import examples as ex

build, catalog_step, export_step, sca_step = cpp.build, cpp.catalog_step, cpp.export_step, cpp.build.sca_step
web = test_web.web
clean_tmp = cpp.clean_tmp
CATALOG = cpp.CATALOG

SEMGREP = {"results": [cpp.HIT], "errors": [], "paths": {"scanned": ["/src/a.c", "/src/b.py", "/src/m.go"]}}
BANDIT = {"results": [{"test_id": "B602", "test_name": "shell", "filename": "/src/b.py", "line_number": 1,
                       "issue_severity": "HIGH", "issue_cwe": {"id": 78}}],
          "errors": [], "metrics": {"/src/b.py": {}, "_totals": {}}}
GOSEC = {"Issues": [{"rule_id": "G104", "file": "/src/m.go", "line": "2", "severity": "LOW", "cwe": {"id": "703"}}],
         "Golang errors": {}, "Stats": {"files": 1}}
LEFTOVERS = ("publish.journal.json", "*.bak", "*.part", "*.new")  # следы прерванной публикации: в журнале полные пути
GOOD = {"semgrep.json": SEMGREP, "bandit.json": BANDIT, "gosec-app.json": GOSEC}


def copy_catalog(target: Path, *skip: str, origin: Path = CATALOG) -> Path:
    """Копия каталога без следов прерванной публикации: по чужому журналу сборщик вернул бы файлы самого каталога."""
    shutil.copytree(origin, target, ignore=shutil.ignore_patterns(*LEFTOVERS, *skip))
    return target


def source(*languages: str, **fields) -> dict:
    """Пример toy: одна кодовая база на язык; первая – app в корне дерева, остальные – в своих папках."""
    names = ["app", "second", "third"]
    return {"id": "toy", "commit": "a" * 40, "manifests": [], "codebases": [
        {"name": names[i], "path": "" if i == 0 else names[i], "languages": lang} for i, lang in enumerate(languages)]} | fields


@pytest.fixture
def bench(tmp_path, monkeypatch):
    """Кэш, дерево и каталог toy во временной папке; saved() – входы SAST, main() – шаг сборщика для toy."""
    monkeypatch.setenv("LT_EXAMPLES_CACHE", str(tmp_path / "cache"))
    monkeypatch.setattr(build, "CATALOG", tmp_path / "examples" / "catalog")
    monkeypatch.setattr(build, "RULES", tmp_path / "examples" / "rules")
    shutil.copytree(cpp.RULES, build.RULES)
    build.CATALOG.mkdir()

    class Bench:
        src = source("C, Go, Python")

        def use(self, src: dict) -> dict:
            self.src = src
            for name in ("a.c", "b.py", "m.go", "second/b.py", "second/m.go", "third/m.go"):
                path = build.tree_dir(src) / name
                path.parent.mkdir(parents=True, exist_ok=True)
                path.write_bytes(b"1\n2\n3\n")
            build.reports_dir(src).mkdir(parents=True, exist_ok=True)
            return src

        def report(self, name: str, body) -> Path:
            """Отчёт в кэше и сведения о его происхождении, как после sast с нынешним описанием примера."""
            (build.reports_dir(self.src) / "made-by.json").write_text(json.dumps(build.made_by(self.src)), encoding="utf-8")
            path = build.reports_dir(self.src) / name
            path.write_bytes(body if isinstance(body, bytes) else json.dumps(body).encode())
            return path

        def main(self, step: str) -> int:
            return build.main([step])

        def saved(self) -> list[tuple]:
            doc = json.loads((build.CATALOG / "toy" / "inputs" / "sast.json").read_text(encoding="utf-8"))
            return sorted((e["tool"], e["codebase"], e["file"], e["line"]) for e in doc["entries"])
    b = Bench()
    monkeypatch.setattr(build, "sources", lambda: [b.src])
    return b


# ============================================================================ чтение отчётов из кэша

BROKEN = {
    "пустой файл": (b"", "отчёт не JSON"),
    "оборван": (b'{"results": [', "отчёт не JSON"),
    "не UTF-8": (b'{"results": ["\xff"]}', "отчёт не JSON"),
    "пустой объект": ({}, "в отчёте нет раздела"),
    "список вместо объекта": ([], "отчёт – не объект JSON"),
    "раздел null": ({"results": None, "Issues": None}, "не список"),
    "раздел – объект": ({"results": {}, "Issues": {}}, "не список"),
    "сведения о файлах не того вида": ({"results": [], "Issues": [], "errors": [], "paths": {"scanned": "[]"}, "metrics": ["a"],
                                        "Golang errors": {}, "Stats": {"files": "0"}}, "ни одного файла не просмотрено"),
    "файлы не названы": ({"results": [], "Issues": [], "errors": [], "paths": {"scanned": [""]}, "metrics": {"a.py": {}, "b.py": None},
                          "Golang errors": {}, "Stats": {"files": True}}, "ни одного файла не просмотрено"),
    "сведения о файлах null": ({"results": [], "Issues": [], "errors": [], "paths": None, "metrics": None,
                                "Golang errors": {}, "Stats": None}, "ни одного файла не просмотрено"),
    "просмотрено минус один": ({"results": [], "Issues": [], "errors": [], "paths": {"scanned": ["/src/a.c", 1]}, "metrics": {"_totals": {}},
                                "Golang errors": {}, "Stats": {"files": -1}}, "ни одного файла не просмотрено"),
    "ничего не просмотрено": ({"results": [], "Issues": [], "errors": [], "Golang errors": {}}, "ни одного файла не просмотрено"),
}


@pytest.mark.parametrize("name", GOOD)
@pytest.mark.parametrize("case", BROKEN)
def test_broken_report_in_the_cache_is_named_and_keeps_the_inputs(bench, name, case):
    bench.use(source("C, Go, Python"))
    for good, body in GOOD.items():
        bench.report(good, body)
    assert bench.main("inputs") == 0
    assert bench.saved() == [("bandit", "app", "b.py", 1), ("gosec", "app", "m.go", 2), ("semgrep", "app", "a.c", 3)]
    before = (build.CATALOG / "toy" / "inputs" / "sast.json").read_bytes()
    body, message = BROKEN[case]
    bench.report(name, body)
    with pytest.raises(RuntimeError, match=rf"{re.escape(name)}.*{message}.*повторите шаг sast"):
        bench.main("inputs")
    assert (build.CATALOG / "toy" / "inputs" / "sast.json").read_bytes() == before


@pytest.mark.parametrize(("name", "body", "message"), [
    ("semgrep.json", SEMGREP | {"errors": [cpp.PARTIAL, cpp.TIMEOUT]}, "Timeout"),
    ("bandit.json", BANDIT | {"errors": [cpp.PY_ERROR]}, "/src/bad.py"),
    ("bandit.json", BANDIT | {"errors": [cpp.PY_ERROR, {"filename": "/src/two.py", "reason": "syntax"}]}, "/src/two.py"),
    ("gosec-app.json", GOSEC | {"Golang errors": cpp.GO_FILE | cpp.GO_PACKAGE}, "importing dir"),
    ("semgrep.json", SEMGREP | {"results": [cpp.HIT, cpp.HIT | {"check_id": "rules.lt.c.gone"}]}, "правила lt.c.gone нет"),
])
def test_cached_report_of_a_failed_or_older_scan_is_refused(bench, name, body, message):
    """Кэш мог остаться от прежней версии сборщика, которая такие отчёты сохраняла, или от прежних правил."""
    bench.use(source("C, Go, Python"))
    for good, report in GOOD.items():
        bench.report(good, report)
    bench.report(name, body)
    with pytest.raises(RuntimeError, match=rf"{re.escape(name)}.*{re.escape(message)}"):
        bench.main("inputs")


TEXT, COUNT = "непустой текст", "целое число от 0"
DAMAGED = [  # (отчёт, изменение второй находки, поле, значение, чем оно должно быть)
    ("semgrep.json", {"check_id": None}, "check_id", "None", TEXT), ("semgrep.json", {"check_id": " "}, "check_id", "' '", TEXT),
    ("semgrep.json", {"path": ""}, "path", "''", TEXT), ("semgrep.json", {"start": {}}, "start.line", "None", COUNT),
    ("semgrep.json", {"start": {"line": "3"}}, "start.line", "'3'", COUNT),
    ("semgrep.json", {"start": {"line": -1}}, "start.line", "-1", COUNT),
    ("semgrep.json", {"extra": {}}, "extra.severity", "None", TEXT),
    ("semgrep.json", {"extra": {"severity": ["ERROR"]}}, "extra.severity", "['ERROR']", TEXT),
    ("bandit.json", {"test_id": None}, "test_id", "None", TEXT), ("bandit.json", {"test_name": None}, "test_name", "None", TEXT),
    ("bandit.json", {"test_name": " "}, "test_name", "' '", TEXT), ("bandit.json", {"filename": 5}, "filename", "5", TEXT),
    ("bandit.json", {"line_number": True}, "line_number", "True", COUNT),
    ("bandit.json", {"line_number": None}, "line_number", "None", COUNT),
    ("bandit.json", {"issue_severity": 3}, "issue_severity", "3", TEXT),
    ("bandit.json", {"issue_cwe": {"id": "78"}}, "issue_cwe.id", "'78'", COUNT),
    ("bandit.json", {"issue_cwe": {"id": False}}, "issue_cwe.id", "False", COUNT),
    ("gosec-app.json", {"rule_id": None}, "rule_id", "None", TEXT), ("gosec-app.json", {"file": None}, "file", "None", TEXT),
    ("gosec-app.json", {"severity": ""}, "severity", "''", TEXT),
    ("gosec-app.json", {"cwe": {"id": 703}}, "cwe.id", "703", "число текстом"),
    ("gosec-app.json", {"cwe": {"id": "CWE-703"}}, "cwe.id", "'CWE-703'", "число текстом"),
    *(("gosec-app.json", {"line": bad}, "line", repr(bad), "номер строки «12» или «12-15»") for bad in ("", 2, "2-")),
]
NOT_OBJECTS = [("semgrep.json", {"start": 3}, ".start – не объект (3)"), ("semgrep.json", {"extra": []}, ".extra – не объект ([])"),
               ("bandit.json", {"issue_cwe": []}, ".issue_cwe – не объект ([])"),
               ("gosec-app.json", {"cwe": "703"}, ".cwe – не объект ('703')"),
               *((name, None, " – не объект ('обрыв')") for name in GOOD)]


@pytest.mark.parametrize(("name", "change", "message"), [
    (name, change, f".{field} – {value}, нужно: {expected}") for name, change, field, value, expected in DAMAGED] + NOT_OBJECTS)
def test_damaged_second_record_is_named_and_keeps_the_inputs(bench, name, change, message):
    bench.use(source("C, Go, Python"))
    for good, body in GOOD.items():
        bench.report(good, body)
    assert bench.main("inputs") == 0
    before = (build.CATALOG / "toy" / "inputs" / "sast.json").read_bytes()
    key = "Issues" if name.startswith("gosec") else "results"
    first = GOOD[name][key][0]
    bench.report(name, GOOD[name] | {key: [first, "обрыв" if change is None else first | change]})
    with pytest.raises(RuntimeError, match=re.escape(f"{name}: раздел {key}, запись 2: находка{message} – повторите шаг sast")):
        bench.main("inputs")
    assert (build.CATALOG / "toy" / "inputs" / "sast.json").read_bytes() == before


SEMGREP_ERRORS = [({"type": None}, "type – None"), ({"type": []}, "type – []"), ({"type": [" "]}, "type – [' ']"),
                  ({"level": ""}, "level – ''"), ({"path": 5}, "path – 5"), ({"rule_id": ["x"]}, "rule_id – ['x']"),
                  ({"message": {}}, "message – {}")]
PROGRESS = [  # сведения о ходе анализа, где повреждена единственная, первая или последующая запись
    *(("semgrep.json", {"paths": {"scanned": files}}, f"не просмотрено: paths.scanned[{n}] – {files[n - 1]!r}, нужно: {TEXT}")
      for files, n in (([" "], 1), (["", "/src/a.c"], 1), (["/src/a.c", None], 2))),
    *(("semgrep.json", {"errors": [cpp.PARTIAL, cpp.PARTIAL | bad]}, f"errors[2].{message}, нужно: ") for bad, message in SEMGREP_ERRORS),
    ("semgrep.json", {"errors": [{}, cpp.PARTIAL]}, "errors[1].type – None"), ("semgrep.json", {"errors": [3]}, "errors[1] – не объект (3)"),
    *(("bandit.json", {"metrics": files}, f"не просмотрено: имена файлов metrics[{n}] – {name!r}, нужно: {TEXT}")
      for files, n, name in (({"": {}}, 1, ""), ({" ": {}, "_totals": {}}, 1, " "), ({"/src/b.py": {}, "": {}}, 2, ""))),
    ("bandit.json", {"metrics": {"/src/b.py": {}, "/src/c.py": None}}, "записи metrics[2] – не объект (None)"),
    ("bandit.json", {"errors": [{"filename": "", "reason": "x"}]}, "errors[1].filename – ''"),
    ("bandit.json", {"errors": [cpp.PY_ERROR, {"filename": "/src/two.py"}]}, "errors[2].reason – None"),
    ("bandit.json", {"errors": ["обрыв"]}, "errors[1] – не объект ('обрыв')"),
    *(("gosec-app.json", {"Golang errors": {"p": errors}}, f"Golang errors[1][{n}].{message}") for errors, n, message in (
        ([{}], 1, "error – None"), ([{"error": " ", "line": 4}], 1, "error – ' '"), ([{"error": ["x"], "line": 4}], 1, "error – ['x']"),
        ([{"error": "x"}], 1, "line – None"), ([{"error": "x", "line": "4"}], 1, "line – '4'"),
        ([{"error": "x", "line": 4}, {"error": "", "line": 4}], 2, "error – ''"))),
    ("gosec-app.json", {"Golang errors": cpp.GO_FILE | {"p": [{"line": 0}]}}, "Golang errors[2][1].error – None"),
    *(("gosec-app.json", {"Stats": {"files": n}}, f"не просмотрено: Stats.files – {n!r}, нужно: {COUNT}") for n in (None, "1", True, -1)),
]


@pytest.mark.parametrize(("name", "change", "message"), PROGRESS)
def test_damaged_progress_record_is_a_refusal(bench, name, change, message):
    """Повреждённая запись о ходе анализа не выглядит ни чистым, ни частичным разбором; прежние входы целы."""
    bench.use(source("C, Go, Python"))
    for good, body in GOOD.items():
        bench.report(good, body)
    assert bench.main("inputs") == 0
    before = (build.CATALOG / "toy" / "inputs" / "sast.json").read_bytes()
    bench.report(name, GOOD[name] | change)
    with pytest.raises(RuntimeError, match=rf"{re.escape(name)}: анализ не состоялся.*{re.escape(message)}"):
        bench.main("inputs")
    assert (build.CATALOG / "toy" / "inputs" / "sast.json").read_bytes() == before


def test_optional_fields_of_reports_may_be_absent(bench):
    """Чего анализатор вправе не назвать: место ошибки Semgrep, CWE у Bandit и gosec, строка (0) у ошибки пакета gosec."""
    assert export_step.mismatch({"a": "x", "b": None}, {"a": export_step.TEXT, "b?": [export_step.TEXT]}, "запись") == ""
    partial = {"type": ["PartialParsing", []], "level": "warn", "path": None}
    assert export_step.report_data(json.dumps(SEMGREP | {"errors": [partial]}).encode(), "Semgrep")[1] == ["PartialParsing: -: -"]
    hit = {k: v for k, v in BANDIT["results"][0].items() if k != "issue_cwe"}
    data, partial = export_step.report_data(json.dumps(BANDIT | {"results": [hit, hit | {"issue_cwe": {"id": None}}]}).encode(), "Bandit")
    assert len(data["results"]) == 2 and partial == []
    errors = {"": [{"line": 0, "column": 0, "error": "could not import C"}], "m.go": []}
    issue = GOSEC["Issues"][0]
    data, partial = export_step.report_data(json.dumps(
        GOSEC | {"Issues": [issue | {"cwe": None}, issue | {"cwe": {"id": None}}], "Golang errors": errors}).encode(), "gosec")
    assert len(data["Issues"]) == 2 and partial == ["-:0: could not import C"]
    with pytest.raises(export_step.ReportError, match=r"анализ не состоялся \(1\): p:0: importing dir"):
        export_step.report_data(json.dumps(GOSEC | {"Golang errors": cpp.GO_PACKAGE}).encode(), "gosec")


@pytest.mark.parametrize("errors", [None, [], {"m.go": None}, {"m.go": ["обрыв"]}])
def test_gosec_errors_of_another_shape_are_refused(bench, errors):
    bench.use(source("Go"))
    bench.report("semgrep.json", SEMGREP)
    bench.report("gosec-app.json", GOSEC | {"Golang errors": errors})
    with pytest.raises(RuntimeError, match=r"gosec-app\.json: .*Golang errors – не перечень ошибок по файлам"):
        bench.main("inputs")


def test_reports_of_several_codebases_reach_the_inputs(bench):
    """Два отчёта gosec, по две находки в каждом анализаторе, частичный разбор – не отказ."""
    bench.use(source("Python", "Python", "Go", ))
    bench.src["codebases"][0]["languages"] = "Go"
    more = [cpp.HIT | {"start": {"line": n}} for n in (1, 3)]
    bench.report("semgrep.json", SEMGREP | {"results": more, "errors": [cpp.PARTIAL]})
    bench.report("bandit.json", BANDIT | {"results": [BANDIT["results"][0] | {"filename": "/src/second/b.py", "line_number": n}
                                                      for n in (1, 2)]})
    issues = [GOSEC["Issues"][0] | {"line": n} for n in ("1", "2-3")]
    for name in ("gosec-app.json", "gosec-third.json"):
        bench.report(name, GOSEC | {"Issues": issues})
    assert bench.main("inputs") == 0
    assert bench.saved() == [
        ("bandit", "second", "b.py", 1), ("bandit", "second", "b.py", 2), ("gosec", "app", "m.go", 1),
        ("gosec", "app", "m.go", 2), ("gosec", "third", "m.go", 1), ("gosec", "third", "m.go", 2),
        ("semgrep", "app", "a.c", 1), ("semgrep", "app", "a.c", 3)]


def test_rule_text_and_cwe_come_from_every_rule_file(bench):
    """Правило не первого файла и не первое в файле: пояснение и CWE – его собственные."""
    bench.use(source("C++"))
    bench.report("semgrep.json", SEMGREP | {"results": [
        cpp.HIT | {"check_id": "rules.lt.cpp.unsafe-cast", "start": {"line": 1}},
        cpp.HIT | {"check_id": "rules.lt.c.command-exec", "start": {"line": 2}}]})
    assert bench.main("inputs") == 0
    doc = json.loads((build.CATALOG / "toy" / "inputs" / "sast.json").read_text(encoding="utf-8"))
    found = {e["rule"]: (e["cwe"], e["category"]) for e in doc["entries"]}
    assert set(found) == {"lt.cpp.unsafe-cast", "lt.c.command-exec"}
    c = "lt.c.command-exec: Команда операционной системы из данных – возможно внедрение команд"
    cast = "lt.cpp.unsafe-cast: Указатель приводится к другому классу без проверки типа – вызов может уйти в чужой объект"
    assert found == {"lt.c.command-exec": (["78"], c), "lt.cpp.unsafe-cast": (["843"], cast)}
    english = json.loads((Path(__file__).resolve().parents[1] / "app" / "locales" / "en" / "examples_data.json").read_text(encoding="utf-8"))
    assert english[c] == ("lt.c.command-exec: Operating system command taken from the data - "
                          "command injection is possible")
    assert english[cast].startswith("lt.cpp.unsafe-cast: A pointer is cast to another class without a type ch")


def test_severity_of_every_analyzer_comes_from_the_report(bench):
    bench.use(source("C, Go, Python"))
    bench.report("semgrep.json", SEMGREP | {"results": [
        cpp.HIT | {"start": {"line": n}, "extra": {"severity": level}} for n, level in ((1, "ERROR"), (2, "WARNING"), (3, "INFO"))]})
    bench.report("bandit.json", BANDIT)
    bench.report("gosec-app.json", GOSEC | {"Issues": [GOSEC["Issues"][0] | {"severity": "MEDIUM"}]})
    assert bench.main("inputs") == 0
    doc = json.loads((build.CATALOG / "toy" / "inputs" / "sast.json").read_text(encoding="utf-8"))
    assert sorted((e["tool"], e["line"], e["severity"]) for e in doc["entries"]) == [
        ("bandit", 1, "High"), ("gosec", 2, "Medium"), ("semgrep", 1, "High"), ("semgrep", 2, "Medium"), ("semgrep", 3, "Low")]


def test_cwe_of_bandit_comes_from_the_report(bench):
    bench.use(source("Python"))
    bench.report("semgrep.json", SEMGREP | {"results": []})
    hit = BANDIT["results"][0]
    bench.report("bandit.json", BANDIT | {"results": [hit, hit | {"line_number": 2, "issue_cwe": {}},
                                                      {k: v for k, v in hit.items() if k != "issue_cwe"} | {"line_number": 3}]})
    assert bench.main("inputs") == 0
    doc = json.loads((build.CATALOG / "toy" / "inputs" / "sast.json").read_text(encoding="utf-8"))
    assert [(e["line"], e["cwe"], e["severity"]) for e in doc["entries"]] == [(1, ["78"], "High"), (2, [], "High"), (3, [], "High")]


def test_cwe_of_a_gosec_rule_without_an_own_entry_comes_from_the_report(bench):
    bench.use(source("Go"))
    bench.report("semgrep.json", SEMGREP | {"results": []})
    bench.report("gosec-app.json", GOSEC | {"Issues": [GOSEC["Issues"][0] | {"rule_id": "G999", "cwe": {"id": "703"}},
                                                       GOSEC["Issues"][0] | {"rule_id": "G998", "line": "3", "cwe": None}]})
    assert bench.main("inputs") == 0
    doc = json.loads((build.CATALOG / "toy" / "inputs" / "sast.json").read_text(encoding="utf-8"))
    assert {e["rule"]: e["cwe"] for e in doc["entries"]} == {"G999": ["703"], "G998": []}


@pytest.mark.parametrize("name", ["sast.json", "sca.json", "licenses.json"])
def test_every_input_of_another_commit_is_named(tmp_path, monkeypatch, name):
    copy = tmp_path / "catalog"
    shutil.copytree(CATALOG / "nodegoat", copy / "nodegoat")
    src = next(s for s in build.sources() if s["id"] == "nodegoat")
    doc = json.loads((copy / "nodegoat" / "inputs" / name).read_text(encoding="utf-8")) | {"commit": "b" * 40}
    (copy / "nodegoat" / "inputs" / name).write_text(json.dumps(doc), encoding="utf-8")
    with pytest.raises(RuntimeError, match=f"nodegoat: {re.escape(name)} – другого коммита"):
        catalog_step.build_example(src, copy, {}, "", {}, None, "2026-11-20", {})


def test_snapshot_of_the_last_manifest_is_required(tmp_path):
    copy = tmp_path / "catalog"
    shutil.copytree(CATALOG / "crapi", copy / "crapi")
    src = next(s for s in build.sources() if s["id"] == "crapi")
    skipped = json.loads((copy / "crapi" / "inputs" / "sca.json").read_text(encoding="utf-8"))["excluded_manifests"]
    last = [m for m in src["manifests"] if m["path"] not in {x["manifest"] for x in skipped}][-1]
    (copy / "crapi" / "inputs" / "lock" / sca_step.slug(last["path"]) / sca_step.LOCK_NAMES[last["ecosystem"]]).unlink()
    with pytest.raises(RuntimeError, match=f"crapi: нет снимка зависимостей {re.escape(last['path'])}"):
        catalog_step.build_example(src, copy, {}, "", {}, None, "2026-11-20", {})


def test_findings_outside_the_codebases_are_counted(bench):
    src = bench.use(source("C"))
    src["codebases"][0]["path"] = "second"
    (build.tree_dir(src) / "second" / "a.c").write_bytes(b"1\n")
    places = [("a.c", 1), ("b.c", 2), ("second/a.c", 1)]
    bench.report("semgrep.json", SEMGREP | {"results": [cpp.HIT | {"path": f"/src/{f}", "start": {"line": n}}
                                                        for f, n in places]})
    assert bench.main("inputs") == 0 and bench.saved() == [("semgrep", "app", "a.c", 1)]
    doc = json.loads((build.CATALOG / "toy" / "inputs" / "sast.json").read_text(encoding="utf-8"))
    assert doc["dropped"] == {"вендорские и собранные файлы": 0, "тесты": 0, "повтор той же строки": 0,
                              "сверх предела": 0, "вне кодовых баз примера": 2}


def test_language_without_an_analyzer_is_not_a_clean_example(bench, monkeypatch):
    calls = _containers(monkeypatch)
    bench.use(source("Rust"))
    for step in ("sast", "inputs"):
        with pytest.raises(SystemExit, match="toy: для языков примера нет ни правил, ни анализатора"):
            bench.main(step)
    assert calls == [] and not (build.CATALOG / "toy").exists()


def test_unknown_example_is_named(bench, capsys):
    bench.use(source("C"))
    bench.report("semgrep.json", SEMGREP)
    assert build.main(["inputs", "toy", "tpyo", "other"]) == 2
    assert "нет в sources.json: other, tpyo" in capsys.readouterr().out
    assert not (build.CATALOG / "toy").exists()


@pytest.mark.parametrize(("body", "message"), [(b"", "не читается как JSON"), (b'{"a"', "не читается как JSON"),
                                               (b"[]", "не объект JSON")])
def test_broken_json_of_the_cache_and_inputs_is_named(bench, body, message):
    src = bench.use(source("C"))
    state = build.cache_root() / "state.json"
    state.write_bytes(body)
    with pytest.raises(RuntimeError, match=rf"state\.json: {message}"):
        bench.main("inputs")
    assert state.read_bytes() == body
    inputs = build.CATALOG / "toy" / "inputs"
    inputs.mkdir(parents=True)
    names = ("sast.json", "sca.json", "licenses.json")
    for broken in names:
        for name in names:
            (inputs / name).write_text(json.dumps({"commit": src["commit"]}), encoding="utf-8")
        (inputs / broken).write_bytes(body)
        with pytest.raises(RuntimeError, match=rf"{re.escape(broken)}: {message}"):
            catalog_step.build_example(src, build.CATALOG, {}, "", {}, None, "2026-11-20", {})
    (inputs / "tree.json").write_bytes(body)
    with pytest.raises(RuntimeError, match=rf"tree\.json: {message}"):
        bench.main("export")


def test_inputs_name_every_absent_report(bench):
    bench.use(source("C", "Go", "Python"))
    bench.report("semgrep.json", SEMGREP)
    with pytest.raises(SystemExit, match=r"toy: нет отчётов bandit\.json, gosec-second\.json"):
        bench.main("inputs")


# ============================================================================ набор отчётов

def _containers(monkeypatch, **answers) -> list[list[str]]:
    """Ответы контейнеров по анализатору; образцы правил отвечают ключом test. Возвращает аргументы вызовов."""
    calls: list[list[str]] = []
    bodies = {"semgrep": SEMGREP, "bandit": BANDIT, "gosec": GOSEC, "test": cpp._sample_answer()} | answers

    def docker(args, timeout=0):
        calls.append(args)
        name = "test" if "--test" in args else next(n for n in ("semgrep", "gosec", "bandit") if any(n in a for a in args))
        return subprocess.CompletedProcess(args, 0, json.dumps(bodies[name]).encode(), b"")
    monkeypatch.setattr(build, "_docker", docker)
    return calls


def test_reports_of_a_dropped_analyzer_leave_with_the_new_set(bench, monkeypatch):
    calls = _containers(monkeypatch)
    bench.use(source("C, Python", "Go", "Go"))
    bench.src["codebases"][2]["path"] = "third"
    others = {"osv-requirements.txt.json": b"{}", "gosec.txt": b"x", "bandit.json.bak": b"y"}
    for name, body in others.items():
        bench.report(name, body)
    assert bench.main("sast") == 0
    mounts = [a[1] for a in calls if any("gosec" in x for x in a)]
    assert [m.split("/src:ro")[0].rstrip(":").replace("\\", "/").rsplit("/", 1)[-1] for m in mounts] == ["second", "third"]
    folder = build.reports_dir(bench.src)
    assert {p.name for p in folder.iterdir()} == {"semgrep.json", "bandit.json", "gosec-second.json", "gosec-third.json",
                                                  "made-by.json", *others}
    assert bench.main("inputs") == 0 and ("bandit", "app", "b.py", 1) in bench.saved()
    # той же ревизии – другой состав: Python и обе базы Go из описания убрали
    bench.src = source("C, Python") | {"codebases": [{"name": "app", "path": "", "languages": "C"}]}
    before = bench.saved()
    with pytest.raises(SystemExit, match=r"bandit\.json, gosec-second\.json, gosec-third\.json – прежнего состава"):
        bench.main("inputs")
    assert bench.saved() == before
    assert bench.main("sast") == 0
    assert {p.name for p in folder.iterdir()} == {"semgrep.json", "made-by.json", *others}
    assert {name: (folder / name).read_bytes() for name in others} == others
    assert bench.main("inputs") == 0 and bench.saved() == [("semgrep", "app", "a.c", 3)]


def test_reports_of_a_changed_rule_text_are_refused(bench, monkeypatch):
    """Имя файла и ID правил прежние, изменён только шаблон: отчёты получены другими правилами. Концы строк не в счёт."""
    _containers(monkeypatch)
    bench.use(source("C++"))
    assert bench.main("sast") == 0 and bench.main("inputs") == 0
    saved = build.CATALOG / "toy" / "inputs" / "sast.json"
    before = saved.read_bytes()
    for name in ("c.yml", "cpp.yml"):
        path = build.RULES / name
        body = path.read_bytes()
        ids = [r["id"] for r in yaml.safe_load(body)["rules"]]
        changed = body.replace(b"pattern: ", b"pattern: not_", 1)
        assert changed != body and [r["id"] for r in yaml.safe_load(changed)["rules"]] == ids
        path.write_bytes(changed)
        with pytest.raises(SystemExit, match=r"toy: отчёты получены другим набором правил.*повторите шаг sast; входы не заменены"):
            bench.main("inputs")
        assert saved.read_bytes() == before
        path.write_bytes(body.replace(b"\r\n", b"\n").replace(b"\n", b"\r\n"))
        assert b"\r\n" in path.read_bytes() and bench.main("inputs") == 0, "рабочая копия с CRLF – те же правила"
    (build.RULES / "go.yml").write_bytes(b"rules: []\n")  # эти правила примеру не нужны
    assert bench.main("inputs") == 0
    path.write_bytes(changed)
    assert bench.main("sast") == 0 and bench.main("inputs") == 0, "повторный sast снимает отказ"


def test_rule_changed_during_the_scan_needs_another_scan(bench, monkeypatch):
    bench.use(source("C"))
    _containers(monkeypatch)
    answer = build._docker

    def edited_meanwhile(args, timeout=0):
        with (build.RULES / "c.yml").open("ab") as f:
            f.write("# правка во время анализа\n".encode())
        return answer(args, timeout)
    monkeypatch.setattr(build, "_docker", edited_meanwhile)
    assert bench.main("sast") == 0
    with pytest.raises(SystemExit, match="отчёты получены другим набором правил"):
        bench.main("inputs")


def test_rule_fingerprint_is_the_sha256_of_the_text_with_lf(bench):
    # SHA-256 текста «rules: []» с одним LF; посчитан sha256sum
    expected = "e0dfa70eb69d47fe9cb2be8a4fcd53e74cf7fe26fcbb1f06912b57a9c028e4e0"
    for body in (b"rules: []\n", b"rules: []\r\n"):
        (build.RULES / "c.yml").write_bytes(body)
        assert build.made_by(source("C"))["rules"] == {"c.yml": expected}


def test_reports_of_another_rule_set_are_refused(bench, monkeypatch):
    """Имя отчёта то же, а правила, версия анализатора или папка кодовой базы – другие."""
    _containers(monkeypatch)
    bench.use(source("C"))
    assert bench.main("sast") == 0 and bench.main("inputs") == 0
    saved = build.reports_dir(bench.src) / "made-by.json"
    assert json.loads(saved.read_text(encoding="utf-8")) == {
        "tools": {"semgrep": "semgrep/semgrep:1.181.1"}, "rules": {"c.yml": cpp.sha256_lf("c.yml")},
        "codebases": {"app": {"path": "", "rules": ["c.yml"], "bandit": False, "gosec": False}}}
    before = (build.CATALOG / "toy" / "inputs" / "sast.json").read_bytes()
    refusal = r"toy: отчёты получены другим набором.*повторите шаг sast; входы не заменены"
    app = bench.src["codebases"][0]
    for field, value in (("languages", "C++"), ("path", "second"), ("name", "core")):
        with monkeypatch.context() as patch:
            patch.setitem(app, field, value)
            with pytest.raises(SystemExit, match=refusal):
                bench.main("inputs")
    with monkeypatch.context() as patch:
        patch.setattr(build, "SEMGREP_IMAGE", "semgrep/semgrep:9.9.9")
        with pytest.raises(SystemExit, match=refusal):
            bench.main("inputs")
    with monkeypatch.context() as patch:  # этот анализатор примеру не нужен: его версия отчётов не касается
        patch.setattr(build, "GOSEC_IMAGE", "securego/gosec:9.9.9")
        assert bench.main("inputs") == 0
    body = saved.read_bytes()
    saved.unlink()
    with pytest.raises(SystemExit, match=refusal):
        bench.main("inputs")
    saved.write_bytes(body)
    assert (build.CATALOG / "toy" / "inputs" / "sast.json").read_bytes() == before
    app["languages"] = "C++"
    assert bench.main("sast") == 0 and bench.main("inputs") == 0


@pytest.mark.parametrize(("languages", "rules", "tools"), [
    ("C,Go", ["c.yml", "go.yml"], ["semgrep", "gosec"]),
    ("C/Go", ["c.yml", "go.yml"], ["semgrep", "gosec"]),
    ("C, Go (API)", ["c.yml", "go.yml"], ["semgrep", "gosec"]),
    ("Python/Go", ["go.yml", "python.yml"], ["semgrep", "bandit", "gosec"]),
    ("C#", ["csharp.yml"], ["semgrep"]),
    ("C++", ["c.yml", "cpp.yml"], ["semgrep"]),
    ("Java, JavaScript", ["java.yml", "javascript.yml"], ["semgrep"]),
    ("Java", ["java.yml"], ["semgrep"]),
    ("JavaScript", ["javascript.yml"], ["semgrep"]),
    ("Google Apps Script, IronPython, C", ["c.yml"], ["semgrep"]),
])
def test_languages_select_the_same_analyzers_everywhere(bench, monkeypatch, languages, rules, tools):
    """Правила, обязательные отчёты, запущенные контейнеры и сохранённые файлы – по одному разбору строки языков."""
    calls = _containers(monkeypatch)
    src = bench.use(source(languages))
    reports = [{"gosec": "gosec-app.json"}.get(tool, f"{tool}.json") for tool in tools]
    assert build.rule_files(src) == rules and build.required_reports(src) == reports
    assert bench.main("sast") == 0
    scans = [args for args in calls if "--test" not in args]
    assert [next(t for t in ("semgrep", "gosec", "bandit") if any(t in a for a in args)) for args in scans] == tools
    assert [scans[0][i + 1] for i, a in enumerate(scans[0]) if a == "--config"] == [f"/rules/{f}" for f in rules]
    assert {p.name for p in build.reports_dir(src).iterdir()} == {*reports, "made-by.json"}


def test_interrupted_removal_of_old_reports_blocks_the_inputs(bench, monkeypatch):
    _containers(monkeypatch)
    bench.use(source("C"))
    bench.report("bandit.json", BANDIT)
    real = Path.unlink

    def unlink(self, missing_ok=False):
        if self.name == "bandit.json":
            raise PermissionError(13, "файл занят", str(self))
        return real(self, missing_ok=missing_ok)
    with monkeypatch.context() as patch:
        patch.setattr(Path, "unlink", unlink)
        with pytest.raises(PermissionError):
            bench.main("sast")
    with pytest.raises(SystemExit, match="отчёты заменены не полностью"):
        bench.main("inputs")


@pytest.mark.parametrize(("tool", "language", "title", "code"), [
    ("semgrep", "C", "Semgrep", 2), ("bandit", "Python", "Bandit", 2), ("gosec", "Go", "gosec", 1)])
def test_failed_analyzer_is_named_with_its_code_and_stderr(bench, monkeypatch, tool, language, title, code):
    """Тело ответа верное, но код выхода – сбой; и наоборот: код 0, а отчёта нет. Прежний отчёт цел."""
    bench.use(source(language))
    name = {"gosec": "gosec-app.json"}.get(tool, f"{tool}.json")
    old = bench.report(name, b"old")
    _containers(monkeypatch)
    good = build._docker
    for body, exit_code, message in ((None, code, f"{title}: код выхода {code}: причина сбоя"),
                                     (b"", 0, f"{title}: отчёт не JSON; прежний отчёт не заменён. причина сбоя")):
        def docker(args, timeout=0, body=body, exit_code=exit_code):
            run = good(args, timeout)
            if "--test" in args or not any(tool in a for a in args):
                return run
            return subprocess.CompletedProcess(args, exit_code, run.stdout if body is None else body, "причина сбоя".encode())
        monkeypatch.setattr(build, "_docker", docker)
        with pytest.raises(SystemExit) as stop:
            bench.main("sast")
        assert str(stop.value) == message and old.read_bytes() == b"old"


def test_cpp_scan_waits_for_the_samples_of_both_rule_files(bench, monkeypatch):
    answer = cpp._sample_answer()
    del answer["results"]["/rules/cpp.yml"]
    calls = _containers(monkeypatch, test=answer)
    bench.use(source("C++"))
    old = bench.report("semgrep.json", b"old")
    with pytest.raises(SystemExit, match="lt.cpp.unsafe-cast не проверено на образцах cpp.cpp"):
        bench.main("sast")
    assert len(calls) == 1 and "--test" in calls[0], "рабочего сканирования не было"
    assert old.read_bytes() == b"old"


def test_every_rule_of_the_samples_and_every_excluded_folder_counts(bench, monkeypatch):
    """Не проверено последнее правило файла – отказ; рабочее сканирование получает весь перечень исключений."""
    bench.use(source("C"))
    answer = cpp._sample_answer()
    checks = answer["results"]["/rules/c.yml"]["checks"]
    last = list(checks)[-1]
    del checks[last]
    _containers(monkeypatch, test=answer)
    with pytest.raises(SystemExit, match=f"{re.escape(last)} не проверено"):
        bench.main("sast")
    calls = _containers(monkeypatch)
    assert bench.main("sast") == 0
    scan = calls[1]
    assert [scan[i + 1] for i, a in enumerate(scan) if a == "--exclude"] == [
        "node_modules", "vendor", "*.min.js", "frontend/src/assets", "data/static/codefixes", "test", "tests", "spec", "e2e",
        "cypress", "migrations", "dist", "build", ".github"]


def test_state_of_every_example_is_printed_and_stored(bench, monkeypatch, capsys):
    _containers(monkeypatch)
    first = bench.use(source("C"))
    second = bench.use(source("C", id="toy2"))
    monkeypatch.setattr(build, "sources", lambda: [first, second])
    assert build.main(["sast"]) == 0
    assert re.findall(r"^(\w+): находок 1", capsys.readouterr().out, re.M) == ["toy", "toy2"]
    assert build.main(["sast", "toy2"]) == 0 and capsys.readouterr().out.startswith("toy2:")
    assert set(json.loads((build.cache_root() / "state.json").read_text(encoding="utf-8"))) == {"toy", "toy2"}


# ============================================================================ шаг SCA

def _osv(*packages) -> dict:
    """Отчёт OSV-Scanner: первые два компонента – в одном результате, остальные – во втором; у каждого две уязвимости."""
    rows = [{"package": {"name": name, "version": "1.0", "ecosystem": "npm"}, "license_violations": ["GPL-3.0"],
             "licenses": ["GPL-3.0"], "vulnerabilities": [{"id": f"GHSA-{name}-{n}"} for n in (1, 2)]} for name in packages]
    return {"results": [{"packages": rows[:2]}, {"packages": rows[2:]}]}


def _sca_source(bench) -> dict:
    src = bench.use(source("C"))
    for name in ("one/package.json", "two/package.json"):
        path = build.tree_dir(src) / name
        path.parent.mkdir()
        path.write_text("{}", encoding="utf-8")
    src["manifests"] = [{"path": f"{n}/package.json", "codebase": "app", "ecosystem": "npm"} for n in ("one", "two")]
    return src


def _sca_inputs() -> tuple[dict, dict]:
    inputs = build.CATALOG / "toy" / "inputs"
    return tuple(json.loads((inputs / n).read_text(encoding="utf-8")) for n in ("sca.json", "licenses.json"))


def test_sca_step_covers_every_manifest_package_and_vulnerability(bench, monkeypatch):
    src = _sca_source(bench)

    def snapshot(tree, manifest, out_dir, build_date):
        out_dir.mkdir(parents=True, exist_ok=True)
        (out_dir / "package-lock.json").write_text("{}", encoding="utf-8")
        return out_dir / "package-lock.json", ""
    monkeypatch.setattr(sca_step, "make_snapshot", snapshot)
    monkeypatch.setattr(sca_step, "osv_scan", lambda snap: _osv(*(f"{snap.parent.name}-{p}" for p in "abc")))
    stale = build.CATALOG / "toy" / "inputs" / "lock" / "two__package.json" / "local-replace.txt"
    stale.parent.mkdir(parents=True)
    stale.write_text("gone/module\n", encoding="utf-8")
    build.sca(src, "2026-11-20")
    sca, licenses = _sca_inputs()
    names = [f"{m}__package.json-{p}" for m in ("one", "two") for p in "abc"]
    assert [(e["name"], e["osv_id"]) for e in sca["entries"]] == [(n, f"GHSA-{n}-{k}") for n in names for k in (1, 2)]
    assert [e["name"] for e in licenses["entries"]] == names
    assert sca["excluded_modules"] == [] and not stale.exists(), "список прежнего запуска не остаётся"
    pairs = json.loads((stale.parent / "resolved.json").read_text(encoding="utf-8"))
    assert [p["name"] for p in pairs] == names[3:]


def test_sca_step_records_every_excluded_manifest_and_module(bench, monkeypatch):
    src = _sca_source(bench)
    monkeypatch.setattr(sca_step, "make_snapshot", lambda *a: (None, "не разрешено"))
    build.sca(src, "2026-11-20")
    assert [x["manifest"] for x in _sca_inputs()[0]["excluded_manifests"]] == ["one/package.json", "two/package.json"]

    def with_local(tree, manifest, out_dir, build_date):
        out_dir.mkdir(parents=True, exist_ok=True)
        (out_dir / "local-replace.txt").write_text("m/a\nm/b\n", encoding="utf-8")
        return out_dir / "go.mod", ""
    monkeypatch.setattr(sca_step, "make_snapshot", with_local)
    monkeypatch.setattr(sca_step, "osv_scan", lambda snap: _osv("x"))
    build.sca(src, "2026-11-20")
    assert [(x["manifest"], x["module"]) for x in _sca_inputs()[0]["excluded_modules"]] == [
        (f"{n}/package.json", m) for n in ("one", "two") for m in ("m/a", "m/b")]


def test_absent_manifest_is_a_refusal_not_an_exclusion(bench, monkeypatch):
    src = _sca_source(bench)
    (build.tree_dir(src) / "two" / "package.json").unlink()
    monkeypatch.setattr(sca_step, "make_snapshot", lambda *a: pytest.fail("дерево неполно"))
    lock = build.CATALOG / "toy" / "inputs" / "lock" / "two__package.json" / "package-lock.json"
    lock.parent.mkdir(parents=True)
    lock.write_text("прежний", encoding="utf-8")
    with pytest.raises(SystemExit, match=r"toy: манифестов нет в дереве.*two/package\.json"):
        build.sca(src, "2026-11-20")
    assert lock.read_text(encoding="utf-8") == "прежний" and not (lock.parents[2] / "sca.json").exists()


@pytest.mark.parametrize("failed", ["one", "two"])
def test_failed_scan_leaves_the_former_inputs_whole(bench, monkeypatch, failed):
    """Отказ OSV-Scanner на любом манифесте: снимки, список компонентов и лицензии остаются прежними, все вместе."""
    src = _sca_source(bench)
    inputs = build.CATALOG / "toy" / "inputs"
    version = ["1"]

    def snapshot(tree, manifest, out_dir, build_date):
        out_dir.mkdir(parents=True, exist_ok=True)
        (out_dir / "package-lock.json").write_text(version[0], encoding="utf-8")
        return out_dir / "package-lock.json", ""

    def scan(snap):
        if version[0] == "2" and snap.parent.name.startswith(failed):
            raise RuntimeError("OSV-Scanner: код 127")
        return _osv(f"{snap.parent.name}-{snap.read_text(encoding='utf-8')}")
    monkeypatch.setattr(sca_step, "make_snapshot", snapshot)
    monkeypatch.setattr(sca_step, "osv_scan", scan)

    def files() -> dict[str, bytes]:
        return {p.relative_to(inputs).as_posix(): p.read_bytes() for p in inputs.rglob("*") if p.is_file()}
    build.sca(src, "2026-11-20")
    first = files()
    assert sorted(first) == ["licenses.json", "lock/one__package.json/package-lock.json", "lock/one__package.json/resolved.json",
                             "lock/two__package.json/package-lock.json", "lock/two__package.json/resolved.json", "sca.json"]
    version[0] = "2"
    with pytest.raises(RuntimeError, match="код 127"):
        build.sca(src, "2026-11-21")
    assert files() == first
    failed = "никакой"
    build.sca(src, "2026-11-21")
    assert sorted(files()) == sorted(first) and files()["lock/one__package.json/package-lock.json"] == b"2"
    assert [e["name"] for e in _sca_inputs()[0]["entries"][::2]] == ["one__package.json-2", "two__package.json-2"]


@pytest.mark.parametrize("failed", ["sca.json", "licenses.json"])
def test_interrupted_replacement_of_the_snapshots_blocks_the_export(bench, monkeypatch, failed):
    """Замена оборвалась после снимков: списка компонентов рядом с ними нет ни прежнего, ни нового, export отказывает."""
    src = _sca_source(bench)

    def snapshot(tree, manifest, out_dir, build_date):
        out_dir.mkdir(parents=True, exist_ok=True)
        (out_dir / "package-lock.json").write_text(build_date, encoding="utf-8")
        return out_dir / "package-lock.json", ""
    monkeypatch.setattr(sca_step, "make_snapshot", snapshot)
    monkeypatch.setattr(sca_step, "osv_scan", lambda snap: _osv("x"))
    build.sca(src, "2026-11-20")
    inputs = build.CATALOG / "toy" / "inputs"
    monkeypatch.setattr(build, "dump", lambda path, data: (_ for _ in ()).throw(OSError("диск полон"))
                        if path.name == failed else catalog_step.dump(path, data))
    with pytest.raises(OSError, match="диск полон"):
        build.sca(src, "2026-11-21")
    assert (inputs / "lock" / "one__package.json" / "package-lock.json").read_text(encoding="utf-8") == "2026-11-21"
    assert not (inputs / "sca.json").exists() and (inputs / "licenses.json").is_file()


NOTHING = "в отчёте нет ни одного компонента снимка с именем и версией"


@pytest.mark.parametrize(("body", "message"), [
    ("", "отчёт не JSON: stderr"), ("{}", "отчёт.results – не список (None)"), ("[]", "отчёт – не объект ([])"),
    ('{"results": null}', "отчёт.results – не список (None)"), ('{"results": []}', NOTHING),
    ('{"results": [{"packages": []}]}', NOTHING), ('{"results": [{"packages": [{}]}]}', NOTHING),
    ('{"results": [{"packages": [{"package": {"name": "six"}}, {"package": {"version": "1"}}]}]}', NOTHING),
    ('{"results": [{"packages": [{"package": {"name": "six", "version": " "}}, {"package": {"name": "\\t", "version": "1"}}]}]}', NOTHING),
    ('{"results": [{"packages": [{"package": {"name": "six", "version": "1"}}]}, "x"]}', "отчёт.results[2] – не объект ('x')"),
    ('{"results": [{"packages": [{"package": {"name": "six", "version": "1"}}]}, {"packages": {}}]}',
     "отчёт.results[2].packages – не список ({})"),
    ('{"results": [{"packages": [{"package": {"name": "six", "version": "1"}}, 5]}]}', "отчёт.results[1].packages[2] – не объект (5)"),
    ('{"results": [{"packages": [{"package": {"name": "six", "version": "1"}}, {"package": "six"}]}]}',
     "отчёт.results[1].packages[2].package – не объект ('six')"),
])
def test_osv_report_without_components_is_a_refusal(tmp_path, monkeypatch, body, message):
    snapshot = tmp_path / "package-lock.json"
    monkeypatch.setattr(sca_step, "_run", lambda *a, **k: subprocess.CompletedProcess([], 0, body.encode(), b"stderr"))
    with pytest.raises(RuntimeError, match=rf"package-lock\.json: {re.escape(message)}$"):
        sca_step.osv_scan(snapshot)
    good = {"results": [{"packages": []}, {"packages": [{}, {"package": {"name": "six", "version": "1.16.0"}}]}]}
    monkeypatch.setattr(sca_step, "_run", lambda *a, **k: subprocess.CompletedProcess([], 0, json.dumps(good).encode(), b""))
    assert sca_step.osv_scan(snapshot) == good


OSV_PACKAGE = {  # все поля, которые читает сборщик; значения – из ответа OSV-Scanner v2.2.4 от 22.12.2026, списки сокращены
    "package": {"name": "getobject", "version": "0.1.0", "ecosystem": "npm"}, "dependency_groups": ["dev"],
    "vulnerabilities": [{"id": "GHSA-957j-59c2-j692", "aliases": ["CVE-2020-28282"], "modified": "2023-11-08T04:03:24Z",
                         "database_specific": {"severity": "CRITICAL"},
                         "severity": [{"type": "CVSS_V3", "score": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"}],
                         "affected": [{"package": {"name": "getobject", "ecosystem": "npm"},
                                       "ranges": [{"type": "SEMVER", "events": [{"introduced": "0"}, {"fixed": "1.0.0"}]}]}]}],
    "groups": [{"ids": ["GHSA-957j-59c2-j692"], "aliases": ["CVE-2020-28282", "GHSA-957j-59c2-j692"], "max_severity": "9.8"}],
    "licenses": ["UNKNOWN"], "license_violations": ["UNKNOWN"]}


def _changed(record: dict, path: tuple, value) -> dict:
    """Копия записи, где по пути из ключей и номеров стоит value."""
    copy = json.loads(json.dumps(record))
    place = copy
    for step in path[:-1]:
        place = place[step]
    place[path[-1]] = value
    return copy


VULN, AFFECTED = ("vulnerabilities", 0), ("vulnerabilities", 0, "affected", 0)
RANGE = (*AFFECTED, "ranges", 0)
OSV_DAMAGED = [
    (("package",), [], "package – не объект ([])"), (("package",), "", "package – не объект ('')"),
    (("package", "name"), ["six"], "package.name – ['six'], нужно: текст"),
    (("package", "version"), True, "package.version – True, нужно: текст"), (("package", "version"), 0, "package.version – 0, нужно: текст"),
    (("package", "ecosystem"), 5, "package.ecosystem – 5, нужно: текст"),
    (("vulnerabilities",), {}, "vulnerabilities – не список ({})"), (VULN, "GHSA", "vulnerabilities[1] – не объект ('GHSA')"),
    ((*VULN, "id"), None, "vulnerabilities[1].id – None"), ((*VULN, "id"), " ", "vulnerabilities[1].id – ' '"),
    ((*VULN, "modified"), 2025, "vulnerabilities[1].modified – 2025"), ((*VULN, "aliases"), "CVE-1", "vulnerabilities[1].aliases – не список"),
    ((*VULN, "aliases", 0), "", "vulnerabilities[1].aliases[1] – ''"),
    ((*VULN, "database_specific"), [], "vulnerabilities[1].database_specific – не объект ([])"),
    ((*VULN, "severity"), "HIGH", "vulnerabilities[1].severity – не список"),
    ((*VULN, "severity", 0, "score"), 6.1, "vulnerabilities[1].severity[1].score – 6.1"),
    ((*VULN, "affected"), {}, "vulnerabilities[1].affected – не список ({})"),
    ((*AFFECTED, "package"), [], "vulnerabilities[1].affected[1].package – не объект ([])"),
    ((*AFFECTED, "package", "name"), 1, "vulnerabilities[1].affected[1].package.name – 1"),
    ((*AFFECTED, "package", "ecosystem"), False, "vulnerabilities[1].affected[1].package.ecosystem – False"),
    ((*AFFECTED, "ranges"), "", "vulnerabilities[1].affected[1].ranges – не список"),
    ((*RANGE, "type"), None, "vulnerabilities[1].affected[1].ranges[1].type – None"),
    ((*RANGE, "events"), {}, "vulnerabilities[1].affected[1].ranges[1].events – не список"),
    ((*RANGE, "events", 0, "introduced"), 0, "vulnerabilities[1].affected[1].ranges[1].events[1].introduced – 0"),
    ((*RANGE, "events", 1, "fixed"), "", "vulnerabilities[1].affected[1].ranges[1].events[2].fixed – ''"),
    ((*RANGE, "events", 1, "last_affected"), [], "vulnerabilities[1].affected[1].ranges[1].events[2].last_affected – []"),
    (("groups",), "", "groups – не список ('')"), (("groups", 0, "ids"), None, "groups[1].ids – не список (None)"),
    (("groups", 0, "ids", 0), 1, "groups[1].ids[1] – 1"), (("groups", 0, "aliases", 1), None, "groups[1].aliases[2] – None"),
    (("groups", 0, "max_severity"), 6.1, "groups[1].max_severity – 6.1"), (("groups", 0, "max_severity"), "HIGH", "groups[1].max_severity – 'HIGH'"),
    (("licenses",), "MIT", "licenses – не список ('MIT')"), (("licenses", 0), None, "licenses[1] – None"),
    (("license_violations",), {}, "license_violations – не список ({})"), (("license_violations", 0), "", "license_violations[1] – ''"),
    (("dependency_groups",), False, "dependency_groups – не список (False)"), (("dependency_groups", 0), 1, "dependency_groups[1] – 1"),
]


@pytest.mark.parametrize("position", [1, 2])
@pytest.mark.parametrize(("path", "value", "message"), OSV_DAMAGED)
def test_osv_field_of_another_type_is_a_refusal(tmp_path, monkeypatch, path, value, message, position):
    """Поле не того вида – отказ с его местом, первая это запись или последующая среди исправных."""
    packages = [OSV_PACKAGE, _changed(OSV_PACKAGE, path, value)][::1 if position == 2 else -1]
    body = json.dumps({"results": [{"packages": packages}]}).encode()
    monkeypatch.setattr(sca_step, "_run", lambda *a, **k: subprocess.CompletedProcess([], 1, body, b""))
    with pytest.raises(RuntimeError, match=re.escape(f"requirements.txt: отчёт.results[1].packages[{position}].{message}")):
        sca_step.osv_scan(tmp_path / "requirements.txt")


OSV_GROUPS = [
    ([{"ids": []}], ["GHSA-a"], "groups[1].ids – нет ни одной уязвимости этого компонента ([])"),
    ([{"ids": ["GHSA-b"]}], ["GHSA-a"], "groups[1].ids – нет ни одной уязвимости этого компонента (['GHSA-b'])"),
    ([{"ids": ["GHSA-a"]}, {"ids": ["GHSA-c"]}], ["GHSA-a"], "groups[2].ids – нет ни одной уязвимости этого компонента (['GHSA-c'])"),
    ([{"ids": ["GHSA-a"]}], ["GHSA-a", "PYSEC-2"], "groups – нет уязвимостей PYSEC-2"),
    ([{"ids": ["GHSA-a"]}, {"ids": ["GHSA-a", "PYSEC-2"]}], ["GHSA-a", "PYSEC-2"], "groups[2].ids – уже в другой группе: GHSA-a"),
    ([{"ids": ["GHSA-a", "PYSEC-2"]}, {"ids": ["GHSA-a"]}], ["GHSA-a", "PYSEC-2"], "groups[2].ids – уже в другой группе: GHSA-a"),
]


@pytest.mark.parametrize(("groups", "ids", "message"), OSV_GROUPS)
def test_osv_groups_that_lose_a_vulnerability_are_a_refusal(tmp_path, monkeypatch, groups, ids, message):
    package = {"package": {"name": "lib", "version": "1.0", "ecosystem": "PyPI"},
               "vulnerabilities": [{"id": i} for i in ids], "groups": groups}
    report = {"results": [{"packages": [OSV_PACKAGE, package]}]}
    monkeypatch.setattr(sca_step, "_run", lambda *a, **k: subprocess.CompletedProcess([], 1, json.dumps(report).encode(), b""))
    with pytest.raises(RuntimeError, match=re.escape(f"requirements.txt: отчёт.results[1].packages[2].{message}")):
        sca_step.osv_scan(tmp_path / "requirements.txt")
    package["groups"] = [{"ids": ids}]  # те же уязвимости, группа полная – отчёт принят
    assert sca_step.osv_scan(tmp_path / "requirements.txt") == report


def _osv_report(monkeypatch, *packages: tuple[list[dict], list[list[str]]]) -> dict:
    """Ответ сканера: компоненты lib1, lib2… с этими уязвимостями и группами номеров."""
    report = {"results": [{"packages": [
        {"package": {"name": f"lib{n}", "version": "1.0", "ecosystem": "PyPI"}, "vulnerabilities": vulns,
         "groups": [{"ids": ids} for ids in groups]} for n, (vulns, groups) in enumerate(packages, 1)]}]}
    monkeypatch.setattr(sca_step, "_run", lambda *a, **k: subprocess.CompletedProcess([], 1, json.dumps(report).encode(), b""))
    return report


@pytest.mark.parametrize("again", ["PYSEC-2", "GHSA-c"])
def test_vulnerability_repeated_in_the_third_group_is_a_refusal(tmp_path, monkeypatch, again):
    """Повтор номера из первой (не первого в ней) и из второй группы; те же три группы без повтора – отчёт принят."""
    vulns = [{"id": i} for i in ("GHSA-a", "PYSEC-2", "GHSA-c", "GHSA-d")]
    _osv_report(monkeypatch, (vulns, [["GHSA-a", "PYSEC-2"], ["GHSA-c"], ["GHSA-d", again]]))
    with pytest.raises(RuntimeError, match=rf"отчёт\.results\[1\]\.packages\[1\]\.groups\[3\]\.ids – уже в другой группе: {again}$"):
        sca_step.osv_scan(tmp_path / "requirements.txt")
    good = _osv_report(monkeypatch, (vulns, [["GHSA-a", "PYSEC-2"], ["GHSA-c"], ["GHSA-d"]]))
    assert sca_step.osv_scan(tmp_path / "requirements.txt") == good


NEWER = {"id": "GHSA-a", "modified": "2026-02-01T00:00:00Z", "aliases": ["CVE-2026-90001"]}
OLDER = {"id": "GHSA-a", "modified": "2026-01-01T00:00:00Z"}


@pytest.mark.parametrize(("vulns", "message"), [
    ([NEWER, OLDER], "vulnerabilities[2].id – уже есть в vulnerabilities[1]: GHSA-a"),
    ([OLDER, NEWER], "vulnerabilities[2].id – уже есть в vulnerabilities[1]: GHSA-a"),
    ([NEWER, NEWER], "vulnerabilities[2].id – уже есть в vulnerabilities[1]: GHSA-a"),
    ([{"id": "PYSEC-2"}, NEWER, {"id": "GHSA-c"}, OLDER], "vulnerabilities[4].id – уже есть в vulnerabilities[2]: GHSA-a")])
@pytest.mark.parametrize("grouped", [True, False])
def test_repeated_osv_record_is_a_refusal(tmp_path, monkeypatch, vulns, message, grouped):
    """Два описания одного номера у компонента – отказ с местом, а не последнее из них. Тот же номер у другого
    компонента – обычный отчёт."""
    groups = [[i] for i in dict.fromkeys(v["id"] for v in vulns)] if grouped else []
    _osv_report(monkeypatch, ([NEWER], [["GHSA-a"]]), (vulns, groups))
    with pytest.raises(RuntimeError, match=re.escape(f"requirements.txt: отчёт.results[1].packages[2].{message}")):
        sca_step.osv_scan(tmp_path / "requirements.txt")
    good = _osv_report(monkeypatch, ([NEWER], [["GHSA-a"]]), ([OLDER, {"id": "PYSEC-2"}], [["GHSA-a"], ["PYSEC-2"]]))
    assert sca_step.osv_scan(tmp_path / "requirements.txt") == good


@pytest.mark.parametrize("vulns", [[NEWER, OLDER], [OLDER, NEWER]])
def test_offline_import_refuses_a_repeated_osv_record(tmp_path, monkeypatch, vulns):
    """Прежний CSV цел при любом порядке двух редакций одной записи; одна редакция – в CSV есть её CVE."""
    import osv_sca_csv
    saved, out = tmp_path / "o.json", tmp_path / "r.csv"
    monkeypatch.setattr(sys, "argv", ["osv_sca_csv.py", "--osv-json", str(saved), "--out", str(out)])
    saved.write_text(json.dumps(_osv_report(monkeypatch, (vulns, [["GHSA-a"]]))), encoding="utf-8")
    out.write_text("old", encoding="utf-8")
    with pytest.raises(SystemExit, match=re.escape("packages[1].vulnerabilities[2].id – уже есть в vulnerabilities[1]: GHSA-a – CSV не записан")):
        osv_sca_csv.main()
    assert out.read_text(encoding="utf-8") == "old"
    saved.write_text(json.dumps(_osv_report(monkeypatch, ([NEWER], [["GHSA-a"]]))), encoding="utf-8")
    assert osv_sca_csv.main() == 0
    assert [(r["osv_id"], r["cve"]) for r in csv.DictReader(out.read_text(encoding="utf-8").splitlines())] == [("GHSA-a", "CVE-2026-90001")]


@pytest.mark.parametrize(("version", "groups", "message"), [
    ("1", [{"ids": ["GHSA-a"]}], ""), (1, [{"ids": ["GHSA-a"]}], "отчёт.results[1].packages[1].package.version – 1"),
    ("1", [{"ids": ["GHSA-b"]}], "отчёт.results[1].packages[1].groups[1].ids – нет ни одной уязвимости"),
    ("1", [{"ids": ["GHSA-a"]}, {"ids": ["GHSA-a"]}], "отчёт.results[1].packages[1].groups[2].ids – уже в другой группе")])
def test_offline_import_refuses_a_damaged_osv_report(tmp_path, version, groups, message):
    """Сохранённый отчёт проходит ту же проверку: повреждённая запись – отказ с её местом и прежний CSV, а не код 0 без
    уязвимости. Отчёт без единого компонента здесь допустим."""
    damaged, out = tmp_path / "o.json", tmp_path / "r.csv"
    damaged.write_text(json.dumps({"results": [{"packages": [{
        "package": {"name": "lib", "version": version, "ecosystem": "npm"}, "vulnerabilities": [{"id": "GHSA-a"}],
        "groups": groups}]}]}), encoding="utf-8")
    (tmp_path / "empty.json").write_text('{"results": []}', encoding="utf-8")
    out.write_text("old", encoding="utf-8")
    run = subprocess.run([sys.executable, str(Path(__file__).resolve().parents[1] / "scripts" / "osv_sca_csv.py"), "--osv-json", str(tmp_path / "empty.json"),
                          "--osv-json", str(damaged), "--out", str(out)], capture_output=True, timeout=120,
                         env={**os.environ, "PYTHONIOENCODING": "utf-8"})
    if message:
        said = run.stderr.decode("utf-8")
        assert run.returncode == 1 and str(damaged) in said and message in said and "Traceback" not in said
        assert out.read_text(encoding="utf-8") == "old"
    else:
        rows = list(csv.DictReader(out.read_text(encoding="utf-8").splitlines()))
        assert run.returncode == 0 and [(r["component"], r["version"], r["osv_id"]) for r in rows] == [("lib", "1", "GHSA-a")]


def test_incomplete_osv_components_are_skipped_and_absent_fields_allowed(tmp_path, monkeypatch):
    bare = {"package": {"name": "flask", "version": "1.0"}}
    nulls = {"package": {"name": "click", "version": "8.0", "ecosystem": None}, "vulnerabilities": [{"id": "GHSA-c", "modified": None}],
             "groups": None, "licenses": None, "license_violations": None, "dependency_groups": None}
    incomplete = [{}, {"package": None}, *(_changed(OSV_PACKAGE, ("package", field), value)
                                           for field in ("name", "version") for value in ("", " ", None))]
    report = {"results": [{"packages": [*incomplete, OSV_PACKAGE, bare, nulls]}]}
    monkeypatch.setattr(sca_step, "_run", lambda *a, **k: subprocess.CompletedProcess([], 1, json.dumps(report).encode(), b""))
    assert sca_step.osv_scan(tmp_path / "requirements.txt") == report
    assert sca_step.resolved_pairs(report) == [
        {"ecosystem": "", "name": "click", "version": "8.0"}, {"ecosystem": "", "name": "flask", "version": "1.0"},
        {"ecosystem": "npm", "name": "getobject", "version": "0.1.0"}]
    sca, licenses = sca_step.osv_entries(report, "app", "requirements.txt", build.fixed_version, build.cvss_score)
    assert [(e["name"], e["version"], e["cve"], e["cvss"], e["fixed"], e["osv_modified"]) for e in sca] == [
        ("getobject", "0.1.0", "CVE-2020-28282", "9.8", "1.0.0", "2023-11-08T04:03:24Z"), ("click", "8.0", "GHSA-c", "", "", "")]
    assert [e["name"] for e in licenses] == ["getobject"]


# ============================================================================ каталог: публикация и полная пересборка

@pytest.mark.parametrize("body", ['["half', "", "null", "{}", "[]", '{"a": 1}'])
def test_unreadable_journal_with_copies_is_a_refusal(tmp_path, monkeypatch, capsys, body):
    monkeypatch.setattr(build, "CATALOG", tmp_path)
    journal = tmp_path / "publish.journal.json"
    journal.write_text(body, encoding="utf-8")
    copy = tmp_path / "toy" / "export.xlsx.bak"
    copy.parent.mkdir()
    copy.write_bytes(b"old")
    with pytest.raises(SystemExit, match=r"publish\.journal\.json не читается, а копии прежнего комплекта есть \(1\)"):
        build.recover_publish()
    assert journal.exists() and copy.read_bytes() == b"old"
    copy.unlink()
    build.recover_publish()
    out = capsys.readouterr().out
    assert not journal.exists() and "каталог не менялся" in out and "откатана" not in out


def test_interrupted_publish_returns_every_file(tmp_path, monkeypatch):
    monkeypatch.setattr(build, "CATALOG", tmp_path)
    finals = [tmp_path / n for n in ("a.xlsx", "b.xlsx", "catalog.json")]
    for final in finals:
        final.write_text("новый", encoding="utf-8")
        final.with_name(final.name + ".bak").write_text("прежний", encoding="utf-8")
    (tmp_path / "publish.journal.json").write_text(json.dumps([str(f) for f in finals]), encoding="utf-8")
    build.recover_publish()
    assert [f.read_text(encoding="utf-8") for f in finals] == ["прежний"] * 3
    assert sorted(p.name for p in tmp_path.iterdir()) == ["a.xlsx", "b.xlsx", "catalog.json"]


def test_copy_of_the_catalog_never_restores_the_original(tmp_path, monkeypatch):
    """В исходном каталоге – следы прерванной публикации с его полными путями: копия их не получает, исходный цел."""
    origin, copy = tmp_path / "origin", tmp_path / "copy"
    (origin / "toy").mkdir(parents=True)
    book = origin / "toy" / "export.xlsx"
    for name in ("export.xlsx", "export.xlsx.bak", "export.xlsx.bak.part", "export.xlsx.new"):
        (origin / "toy" / name).write_text(name, encoding="utf-8")
    (origin / "publish.journal.json").write_text(json.dumps([str(book)]), encoding="utf-8")
    before = {p: p.read_bytes() for p in origin.rglob("*") if p.is_file()}
    copy_catalog(copy, origin=origin)
    monkeypatch.setattr(build, "CATALOG", copy)
    build.recover_publish()
    assert {p: p.read_bytes() for p in origin.rglob("*") if p.is_file()} == before and len(before) == 5
    assert [p.name for p in copy.rglob("*") if p.is_file()] == ["export.xlsx"]


def test_failed_publish_returns_every_replaced_file(tmp_path, monkeypatch):
    """Замена обрывается на последнем файле: книги и catalog.json, уже заменённые, возвращаются."""
    copy = tmp_path / "examples" / "catalog"
    copy_catalog(copy)
    names = ["vulnserver/export.xlsx", "exploit-me/export.xlsx", "catalog.json", "NOTICE.md"]
    for name in names:
        (copy / name).write_bytes(b"old " + name.encode())
    (copy / "catalog.json").write_text(json.dumps({"examples": []}), encoding="utf-8")
    before = {name: (copy / name).read_bytes() for name in names}
    monkeypatch.setattr(build, "CATALOG", copy)
    real = Path.replace

    def replace(self, target):
        if self.name == "NOTICE.md.new":
            raise PermissionError(13, "файл занят", str(self))
        return real(self, target)
    monkeypatch.setattr(Path, "replace", replace)
    with pytest.raises(PermissionError):
        build.main(["export", "vulnserver", "exploit-me"])
    assert {name: (copy / name).read_bytes() for name in names} == before


def test_partial_export_needs_the_existing_catalog(tmp_path, monkeypatch):
    monkeypatch.setattr(build, "CATALOG", tmp_path)
    with pytest.raises(SystemExit, match="catalog.json нет"):
        build.catalog_texts([], "2026-11-20", full=False)


def test_failed_write_of_inputs_keeps_the_previous_file(tmp_path, monkeypatch):
    path = tmp_path / "sast.json"
    build.dump(path, {"b": 1, "a": "имя"})
    assert path.read_bytes() == '{\n "a": "имя",\n "b": 1\n}\n'.encode()
    before = path.read_bytes()
    real = Path.write_text

    def write_text(self, data, **kwargs):
        real(self, data[:3], **kwargs)
        raise OSError(28, "No space left on device", str(self))
    monkeypatch.setattr(Path, "write_text", write_text)
    with pytest.raises(OSError, match="No space left"):
        build.dump(path, {"b": 2})
    assert path.read_bytes() == before and [p.name for p in tmp_path.iterdir()] == ["sast.json"]


def _members(book: Path) -> dict[str, bytes]:
    with zipfile.ZipFile(book) as z:
        return {name: z.read(name) for name in z.namelist()}


def test_whole_catalog_is_rebuilt_from_the_saved_inputs(tmp_path, monkeypatch):
    """Полный export во временной папке: состав 12 книг, catalog.json и NOTICE.md – те же, что в репозитории. Сравнивается
    содержимое книг, а не сжатые байты: сжатие зависит от сборки zlib."""
    copy = tmp_path / "examples" / "catalog"
    copy_catalog(copy, "export.xlsx", "catalog.json", "NOTICE.md")
    monkeypatch.setattr(build, "CATALOG", copy)
    assert build.main(["export"]) == 0
    stored = json.loads((CATALOG / "catalog.json").read_text(encoding="utf-8"))
    built = json.loads((copy / "catalog.json").read_text(encoding="utf-8"))
    checked = 0
    for old, new in zip(stored["examples"], built["examples"], strict=True):
        if not old.get("export"):
            continue
        book = copy / old["export"]["file"]
        assert new["export"].pop("sha256") == hashlib.sha256(book.read_bytes()).hexdigest()
        old["export"].pop("sha256")
        assert _members(book) == _members(CATALOG / old["export"]["file"]), old["id"]
        checked += 1
    assert checked == 12 and built == stored
    assert (copy / "NOTICE.md").read_text(encoding="utf-8") == (CATALOG / "NOTICE.md").read_text(encoding="utf-8")
    assert not [p for p in copy.rglob("*") if p.suffix in (".new", ".bak", ".part")]


def test_partial_export_updates_the_selected_and_keeps_the_others(tmp_path, monkeypatch):
    """Изменены входы обоих выбранных примеров, у каждого по-своему: книга, число находок и SHA-256 новые у обоих, остальные
    записи и книги прежние, и каждая запись в каталоге одна."""
    copy = tmp_path / "examples" / "catalog"
    copy_catalog(copy)
    monkeypatch.setattr(build, "CATALOG", copy)
    # пример: сколько находок убрано, строка первой находки, сколько их было и стало
    selected = {"vulnserver": (2, 6666, 31, 29), "exploit-me": (1, 7777, 51, 50)}
    for name, (removed, line, *_) in selected.items():
        inputs = copy / name / "inputs" / "sast.json"
        doc = json.loads(inputs.read_text(encoding="utf-8"))
        doc["entries"] = doc["entries"][:-removed]
        doc["entries"][0]["line"] = line
        inputs.write_text(json.dumps(doc), encoding="utf-8")
    assert build.main(["export", *selected]) == 0
    assert not [p for p in copy.rglob("*") if p.suffix in (".new", ".bak", ".part") or "journal" in p.name]
    before, after = (json.loads((root / "catalog.json").read_text(encoding="utf-8"))["examples"] for root in (CATALOG, copy))
    # списки сверяются до словарей: словарь скрыл бы повторную запись
    assert [e["id"] for e in after] == [e["id"] for e in before] and len(after) == 13
    old, new = ({e["id"]: e for e in entries} for entries in (before, after))
    assert len(new) == 13
    for name, (_, line, was, now) in selected.items():
        book = copy / name / "export.xlsx"
        changed = new[name]["export"]
        assert changed["sha256"] == hashlib.sha256(book.read_bytes()).hexdigest() != old[name]["export"]["sha256"], name
        assert (old[name]["export"]["sast"], changed["sast"]) == (was, now), name
        rows = list(openpyxl.load_workbook(book)["SAST"].iter_rows(values_only=True))
        assert len(rows) == now + 1 and rows[1][rows[0].index("Line number")] == str(line), name
    others = set(new) - {"demo-library", *selected}
    assert len(others) == 10 and all(new[i] == old[i] for i in others)
    assert all((copy / i / "export.xlsx").read_bytes() == (CATALOG / i / "export.xlsx").read_bytes() for i in others)


def test_export_of_unchanged_inputs_gives_the_same_book(tmp_path, monkeypatch):
    """Выбран, но не изменён: книга собрана заново с тем же содержимым (SHA-256 зависит от сборки zlib)."""
    copy = tmp_path / "examples" / "catalog"
    copy_catalog(copy)
    monkeypatch.setattr(build, "CATALOG", copy)
    book = copy / "vulnserver" / "export.xlsx"
    book.write_bytes(b"old")  # иначе пропущенный экспорт не отличить от выполненного
    assert build.main(["export", "vulnserver"]) == 0
    old, new = (next(e for e in json.loads((root / "catalog.json").read_text(encoding="utf-8"))["examples"] if e["id"] == "vulnserver")
                for root in (CATALOG, copy))
    assert new["export"].pop("sha256") == hashlib.sha256(book.read_bytes()).hexdigest() and old["export"].pop("sha256")
    assert new == old
    assert _members(copy / "vulnserver" / "export.xlsx") == _members(CATALOG / "vulnserver" / "export.xlsx")


# ============================================================================ настоящие выгрузки в приложении

def test_codebase_of_every_row_is_a_codebase_of_the_catalog():
    entries = [e for e in ex.load_catalog()["examples"] if e.get("export")]
    assert len(entries) == 12
    for entry in entries:
        book = openpyxl.load_workbook(CATALOG / entry["export"]["file"], read_only=True)
        seen = set()
        for sheet in ("SAST", "SCA Security", "SCA Compliance"):
            rows = list(book[sheet].iter_rows(values_only=True))
            seen |= {row[rows[0].index("Codebase")] for row in rows[1:]}
        book.close()
        assert seen and seen <= {cb["name"] for cb in entry["codebases"]}, (entry["id"], seen)
    names = {e["id"]: [cb["name"] for cb in e["codebases"]] for e in entries}
    assert names["vulnserver"] == ["vulnserver"] and names["exploit-me"] == ["exploit-me"]


@pytest.mark.parametrize(("example_id", "count", "file", "line"), [
    ("vulnserver", 31, "essfunc.c", 95), ("exploit-me", 51, "src/exploit.cpp", 415)])
def test_project_from_a_real_example_opens_with_an_empty_sca(web, monkeypatch, example_id, count, file, line):
    """Маршрут каталога без сети: вместо скачанного дерева – папка с маркером и файлами нужной длины."""
    entry = ex.entry_of(ex.load_catalog(), example_id)
    monkeypatch.setattr(ex, "download", lambda *a, **k: pytest.fail("сеть не нужна"))
    tree = ex.examples_root(web.settings.repos_root) / ex.folder_name(entry)
    for name, rules in cpp.COORDINATES[example_id].items():
        (tree / name).parent.mkdir(parents=True, exist_ok=True)
        last = max(n for lines in rules.values() for n in lines)
        (tree / name).write_text("".join(f"call_{n}();\n" for n in range(1, last + 1)), encoding="utf-8")
    (tree / ex.MARKER).write_text(json.dumps({"id": example_id, "commit": entry["source"]["commit"],
                                              "lines": ex.verified_lines(entry, tree)}), encoding="utf-8")
    created = web.client.post(f"/examples/{example_id}/project", headers=test_web.ORIGIN, follow_redirects=False)
    assert created.status_code == 303 and "error" not in created.headers["location"], created.headers["location"]
    pid = int(created.headers["location"].split("/")[2].split("?")[0])
    page = web.client.get(f"/projects/{pid}")
    assert page.status_code == 200 and entry["title"] in page.text and tree.name in page.text
    db = web.app.state.db
    stored, total = db.list_findings(pid, limit=100)
    assert total == count and {r["codebase"] for r in stored} == {example_id}
    assert {r["kind"] for r in stored} == {"SAST"}
    # Source code каждой находки – её строка поддельного дерева
    assert [r["data"]["snippet"] for r in stored] == [f"call_{r['data']['line']}();" for r in stored]
    assert {k: v["folder"] for k, v in db.get_codebase_map(pid).items()} == {example_id: tree.name}
    row = next(r for r in stored if (r["data"]["file"], int(r["data"]["line"])) == (file, line))
    card = web.client.get(f"/projects/{pid}/findings/{row['id']}")
    assert card.status_code == 200 and f"call_{line}();" in card.text
    sca = web.client.get(f"/projects/{pid}/sca")
    assert sca.status_code == 200 and 'id="sca-empty"' in sca.text
    assert "В выгрузке нет находок SCA Security" in sca.text
