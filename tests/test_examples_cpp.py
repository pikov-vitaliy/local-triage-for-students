"""Примеры на C и C++ в каталоге стенда (бэклог 166): правила сборщика, языки файлов, выгрузки без зависимостей, срез."""

from __future__ import annotations

import hashlib
import html
import importlib
import json
import re
import shutil
import subprocess
import sys
from pathlib import Path

import openpyxl
import pytest
import test_external_code_mark
import test_web
import yaml
from test_examples_catalog import _archive

from app import examples as ex
from app import i18n
from app.context import build_context
from app.example_tree import tree_hash
from app.hub_import import parse_workbook

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / "scripts"), str(ROOT / "scripts" / "examples")]
build = importlib.import_module("build")
catalog_step = importlib.import_module("catalog_step")
export_step = importlib.import_module("export_step")
make_hub = importlib.import_module("make_hub_from_sast")
web = test_web.web
external_loopback = test_external_code_mark.external_loopback
CATALOG = ROOT / "examples" / "catalog"
RULES = ROOT / "examples" / "rules"


@pytest.fixture(autouse=True)
def clean_tmp(tmp_path):
    """Деревья, кэш и копии каталога не копятся в системной временной папке."""
    yield
    shutil.rmtree(tmp_path)


def entry_of(example_id: str) -> dict:
    data = json.loads((CATALOG / "catalog.json").read_text(encoding="utf-8"))
    return next(e for e in data["examples"] if e["id"] == example_id)


def sha256_lf(name: str) -> str:
    """SHA-256 файла правил, прочитанного как текст: концы строк любой рабочей копии – LF."""
    return hashlib.sha256((RULES / name).read_text(encoding="utf-8").encode("utf-8")).hexdigest()


def rules_of(name: str) -> list[dict]:
    return yaml.safe_load((RULES / name).read_text(encoding="utf-8"))["rules"]


# ============================================================================ языки сборщика

@pytest.mark.parametrize(("languages", "files"), [
    ("C", ["c.yml"]),
    ("c", ["c.yml"]),
    ("C++", ["c.yml", "cpp.yml"]),
    ("cpp", ["c.yml", "cpp.yml"]),
    ("C, C++", ["c.yml", "cpp.yml"]),
    ("C#", ["csharp.yml"]),
    ("C# (.NET)", ["csharp.yml"]),
    ("csharp", ["csharp.yml"]),
    ("Java", ["java.yml"]),
    ("JavaScript (Node.js)", ["javascript.yml"]),
    ("TypeScript, JavaScript", ["javascript.yml"]),
    ("Python (Django)", ["python.yml"]),
    ("Ruby (Rails)", ["ruby.yml"]),
    ("PHP", ["php.yml"]),
    ("Go", ["go.yml"]),
    ("CSS", []),
])
def test_rule_files_match_the_whole_language_name(languages, files):
    assert build.rule_files({"codebases": [{"name": "x", "path": "", "languages": languages}]}) == files


def test_rule_files_cover_every_codebase_without_repeats():
    crapi = next(s for s in build.sources() if s["id"] == "crapi")
    assert len(crapi["codebases"]) == 6
    assert build.rule_files(crapi) == ["go.yml", "java.yml", "javascript.yml", "python.yml"]
    separate = {"codebases": [{"name": n, "path": n, "languages": lang} for n, lang in
                              (("core", "C"), ("gui", "C++"), ("service", "C#"), ("tools", "C"))]}
    assert build.rule_files(separate) == ["c.yml", "cpp.yml", "csharp.yml"]


def test_every_catalog_source_has_rules_on_disk():
    checked = 0
    for src in build.sources():
        files = build.rule_files(src)
        assert files and all((RULES / f).is_file() for f in files), (src["id"], files)
        checked += 1
    assert checked == 12


@pytest.mark.parametrize("languages", ["C", "C++"])
def test_c_and_cpp_need_only_the_semgrep_report(languages):
    src = {"codebases": [{"name": "x", "path": "", "languages": languages}]}
    assert build.required_reports(src) == ["semgrep.json"]


@pytest.mark.parametrize(("file", "language"), [
    ("src/main.c", "C"), ("inc/main.h", "C"), ("a.cpp", "C++"), ("a.cc", "C++"), ("a.CXX", "C++"), ("a.hpp", "C++"),
    ("a.hh", "C++"), ("Program.cs", "C#"), ("site.css", "-"),
])
def test_language_of_c_family_files(file, language):
    assert make_hub.language_of(file, "-") == language


@pytest.mark.parametrize(("chosen", "header"), [("C++", "C++"), ("c++", "c++"), ("cpp", "cpp"), ("C", "C"), ("-", "C"), ("Python", "C")])
def test_chosen_cpp_is_the_language_of_a_header(chosen, header):
    """Расширение .h общее у C и C++: явно выбранный C++ остаётся, без него – C. Прочие файлы языка не меняют."""
    hits = {"results": [{"check_id": "r", "path": p, "start": {"line": 1}, "extra": {}}
                        for p in ("include/widget.h", "include/BASE.H", "src/main.c", "src/widget.cpp")]}
    assert [r["Language"] for r in make_hub.semgrep_rows(hits, "demo", chosen)] == [header, header, "C", "C++"]


# ============================================================================ правила и выгрузки

def test_c_and_cpp_rules_have_cwe_and_both_languages():
    table = i18n.catalog_part("examples_data")
    ids = []
    for name, languages in (("c.yml", ["c", "cpp"]), ("cpp.yml", ["cpp"])):
        for rule in rules_of(name):
            ids.append(rule["id"])
            assert rule["languages"] == languages, rule["id"]
            assert re.fullmatch(r"CWE-\d+", rule["metadata"]["cwe"][0]) and len(rule["metadata"]["cwe"]) == 1, rule["id"]
            assert re.search("[а-яё]", rule["message"]), rule["id"]
            english = table[f"{rule['id']}: {rule['message']}"]
            assert english.startswith(rule["id"] + ": ") and not re.search("[а-яёА-ЯЁ]", english), rule["id"]
    assert len(ids) == len(set(ids)) == 26


@pytest.mark.parametrize(("rules", "sample"), [("c.yml", "c.c"), ("cpp.yml", "cpp.cpp")])
def test_every_c_and_cpp_rule_has_a_positive_and_a_negative_sample(rules, sample):
    """Сами образцы проверяет Semgrep в контейнере перед шагом sast (check_rules): здесь – что они есть у всех правил."""
    ids = {r["id"] for r in rules_of(rules)}
    text = (RULES / sample).read_text(encoding="utf-8")
    for mark in ("ruleid", "ok"):
        marked = {x.strip() for m in re.findall(rf"^\s*// {mark}: (.+)$", text, re.M) for x in m.split(",")}
        assert marked == ids, (sample, mark, marked ^ ids)
    assert build.RULE_SAMPLES[rules] == sample


def _called(node) -> set[str]:
    """Функции, вызов которых и есть находка: начала шаблонов pattern; исключения и источники данных – не в счёт."""
    if isinstance(node, list):
        return set().union(*map(_called, node))
    names = set()
    for key, value in node.items() if isinstance(node, dict) else ():
        if key == "pattern":
            names |= set(re.findall(r"^([A-Za-z_]\w*)\(", value))
        elif key in ("patterns", "pattern-either", "pattern-sinks"):
            names |= _called(value)
    return names


def test_rule_message_names_all_matched_functions_or_none():
    """Пояснение, где названа часть функций правила, сбивает в карточке другой функции: strcpy у вызова wcscpy."""
    family = {"lt.c.scanf-unbounded": {"fscanf", "sscanf"},  # речь о формате scanf, он общий
              "lt.c.weak-random": {"srand"}}  # начальное значение того же rand
    named_rules = set()
    for rule in rules_of("c.yml"):
        called = _called(rule)
        named = {f for f in called if re.search(rf"\b{f}\b", rule["message"])}
        assert not named or called - named <= family.get(rule["id"], set()), (rule["id"], called - named)
        named_rules |= {rule["id"]} if named else set()
    assert named_rules == {"lt.c.sprintf", "lt.c.gets", "lt.c.scanf-unbounded", "lt.c.strncpy-no-terminator",
                           "lt.c.weak-random", "lt.c.free-without-null"}


def test_sprintf_rule_advises_a_replacement_for_each_function():
    message = next(r["message"] for r in rules_of("c.yml") if r["id"] == "lt.c.sprintf")
    assert message.endswith("вместо sprintf нужен snprintf, вместо vsprintf – vsnprintf")
    english = i18n.catalog_part("examples_data")[f"lt.c.sprintf: {message}"]
    assert english.endswith("use snprintf instead of sprintf and vsnprintf instead of vsprintf")


def test_saved_sast_inputs_repeat_the_current_rule_texts():
    """Правку правила без пересборки входов видно: в выгрузке стояли бы прежние пояснение, CWE или критичность."""
    severity = {"ERROR": "High", "WARNING": "Medium", "INFO": "Low"}
    rules = {r["id"]: r for f in RULES.glob("*.yml") for r in yaml.safe_load(f.read_text(encoding="utf-8"))["rules"]}
    checked = 0
    for path in sorted(CATALOG.glob("*/inputs/sast.json")):
        for e in json.loads(path.read_text(encoding="utf-8"))["entries"]:
            if e["tool"] != "semgrep":
                continue
            rule = rules[e["rule"]]
            assert e["category"] == f"{rule['id']}: {rule['message']}", path
            assert e["cwe"] == [c.removeprefix("CWE-") for c in rule["metadata"]["cwe"]], path
            assert e["severity"] == severity[rule["severity"]], path
            checked += 1
    assert checked > 82


@pytest.mark.parametrize(("example_id", "number", "languages", "license_id", "commit", "sast", "rules"), [
    ("vulnserver", 11, ["C"], "BSD-3-Clause", "bbfc3a995bc9b8b0d1b350990fa328d5435c67d5", 31, 4),
    ("exploit-me", 12, ["C++"], "MIT", "3221bc691c110942439a35e27ebc46ceb5101223", 51, 19),
])
def test_c_and_cpp_examples_in_the_catalog(example_id, number, languages, license_id, commit, sast, rules):
    e = entry_of(example_id)
    assert (e["number"], e["languages"], e["source"]["license"], e["source"]["commit"]) == \
        (number, languages, license_id, commit)
    assert (e["export"]["sast"], e["export"]["sca"], e["export"]["compliance"]) == (sast, 0, 0)
    assert e["sca_inputs"] == [] and e["excluded_manifests"] == [] and e["excluded_modules"] == []
    assert e["export"]["dropped"]["sast"]["сверх предела"] == 0
    assert "Сторонних компонентов нет" in e["description"]
    findings = parse_workbook(CATALOG / e["export"]["file"]).findings
    assert len(findings) == sast and {f.language for f in findings} == set(languages)
    assert len({f.rule.split(":")[0] for f in findings}) == rules
    notice = (CATALOG / "NOTICE.md").read_text(encoding="utf-8")
    assert re.search(rf"^\| {number} \| .*`{commit}`\) \| {license_id} \| {sast} \| 0 \| 0 \|$", notice, re.M)


# Координаты находок двух выгрузок: файл → правило → строки. Сверены 22.12.2026 с исходниками закреплённых ревизий: в каждой из
# 82 строк стоит вызов, который ловит правило. Правятся только вместе с такой же сверкой, а не по пересобранным входам.
COORDINATES = {
    "vulnserver": {
        "essfunc.c": {
            "lt.c.unbounded-copy": [95, 100, 106, 112, 117],
        },
        "vulnserver.c": {
            "lt.c.copy-length": [176],
            "lt.c.leak": [162, 164, 185, 190, 195, 200, 205, 231, 237, 246, 261],
            "lt.c.strncpy-no-terminator": [52, 58, 187, 192, 197, 202, 209, 228, 232, 239],
            "lt.c.unbounded-copy": [141, 146, 151, 156],
        },
    },
    "exploit-me": {
        "src/exploit.cpp": {
            "lt.c.alloc-from-input": [1047],
            "lt.c.alloc-no-terminator": [331, 354],
            "lt.c.command-exec": [209, 341, 358, 406, 1292],
            "lt.c.copy-length": [136, 305, 1317],
            "lt.c.env-decision": [1329],
            "lt.c.format-string": [471, 1513],
            "lt.c.free-without-null": [225, 347, 363, 1051, 1115, 1417],
            "lt.c.hardcoded-secret": [589, 629],
            "lt.c.index-from-input": [1085, 1386],
            "lt.c.integer-truncation": [1162, 1441],
            "lt.c.leak": [231, 240, 1404],
            "lt.c.path-from-data": [132],
            "lt.c.scanf-unbounded": [830],
            "lt.c.strncpy-no-terminator": [232],
            "lt.c.temp-file": [1346],
            "lt.c.toctou-access": [1354],
            "lt.c.unbounded-copy": [333, 356, 420, 448, 509, 543, 592, 600, 615, 630, 1222, 1246, 1273, 1500],
            "lt.cpp.delete-through-base": [412, 413],
            "lt.cpp.unsafe-cast": [415],
        },
    },
}


def _flat(example_id: str) -> list[tuple[str, int, str]]:
    return sorted((file, line, rule) for file, rules in COORDINATES[example_id].items()
                  for rule, lines in rules.items() for line in lines)


@pytest.mark.parametrize(("example_id", "count"), [("vulnserver", 31), ("exploit-me", 51)])
def test_coordinates_of_the_real_exports_match_the_checked_lines(example_id, count):
    expected = _flat(example_id)
    assert len(expected) == count
    inputs = json.loads((CATALOG / example_id / "inputs" / "sast.json").read_text(encoding="utf-8"))["entries"]
    assert sorted((e["file"], e["line"], e["rule"]) for e in inputs) == expected
    sheet = openpyxl.load_workbook(CATALOG / example_id / "export.xlsx")["SAST"]
    col = {c.value: i for i, c in enumerate(sheet[1])}
    rows = [[c.value for c in row] for row in sheet.iter_rows(min_row=2)]
    assert sorted((r[col["File"]], int(r[col["Line number"]]), r[col["Category"]].split(":")[0]) for r in rows) == expected


def _inputs_of(tmp_path, *places, body: bytes = b"one\ntwo\nthree\n") -> dict:
    """Шаг inputs на дереве из a.c (body) и короткого b.c в одну строку; places – (файл, строка) находок отчёта."""
    tree, reports = tmp_path / "tree", tmp_path / "reports"
    for folder in (tree, reports, tmp_path / "examples" / "rules"):
        folder.mkdir(parents=True, exist_ok=True)
    (tmp_path / "examples" / "rules" / "c.yml").write_bytes((RULES / "c.yml").read_bytes())
    (tree / "a.c").write_bytes(body)
    (tree / "b.c").write_bytes(b"one\n")
    hits = [HIT | {"path": f"/src/{file}", "start": {"line": line}} for file, line in places]
    (reports / "semgrep.json").write_text(json.dumps({"results": hits, "errors": [], "paths": SCANNED}), encoding="utf-8")
    catalog_step.write_sast_inputs(_src("C"), tmp_path / "examples" / "catalog", tree, reports, "2026-11-20", {})
    return json.loads((tmp_path / "examples" / "catalog" / "toy" / "inputs" / "sast.json").read_text(encoding="utf-8"))


@pytest.mark.parametrize("body", [b"one\ntwo\nthree\n", b"one\ntwo\nthree", b"one\r\ntwo\r\nthree\r\n"])
def test_inputs_accept_lines_of_the_file_and_refuse_a_line_past_the_end(tmp_path, body):
    for line in (1, 3):
        assert [(e["file"], e["line"]) for e in _inputs_of(tmp_path, ("a.c", line), body=body)["entries"]] == [("a.c", line)]
    saved = (tmp_path / "examples" / "catalog" / "toy" / "inputs" / "sast.json").read_bytes()
    with pytest.raises(RuntimeError, match=r"app:a\.c:4 – в файле строк: 3"):
        _inputs_of(tmp_path, ("a.c", 4), body=body)
    with pytest.raises(RuntimeError, match=r"app:a\.c:0"):
        _inputs_of(tmp_path, ("a.c", 0), body=body)
    with pytest.raises(RuntimeError, match=r"app:c\.c"):
        _inputs_of(tmp_path, ("c.c", 1), body=body)
    assert (tmp_path / "examples" / "catalog" / "toy" / "inputs" / "sast.json").read_bytes() == saved


def test_every_finding_of_the_report_is_checked_against_its_own_file(tmp_path):
    saved = tmp_path / "examples" / "catalog" / "toy" / "inputs" / "sast.json"
    _inputs_of(tmp_path, ("a.c", 1))
    before = saved.read_bytes()
    with pytest.raises(RuntimeError, match=r"app:b\.c:2 – в файле строк: 1"):
        _inputs_of(tmp_path, ("a.c", 2), ("b.c", 2))
    with pytest.raises(RuntimeError, match=r"файлов SAST нет в дереве.*app:c\.c"):
        _inputs_of(tmp_path, ("a.c", 2), ("c.c", 1))
    assert saved.read_bytes() == before
    fixed = _inputs_of(tmp_path, ("a.c", 2), ("a.c", 3), ("b.c", 1))
    assert [(e["file"], e["line"]) for e in fixed["entries"]] == [("a.c", 2), ("a.c", 3), ("b.c", 1)]


def test_example_without_manifests_gets_empty_sca_inputs_without_a_scanner(tmp_path, monkeypatch):
    monkeypatch.setattr(build, "CATALOG", tmp_path / "catalog")
    monkeypatch.setenv("LT_EXAMPLES_CACHE", str(tmp_path / "cache"))
    monkeypatch.setattr(build.sca_step, "osv_scan", lambda *a, **k: pytest.fail("сканировать нечего"))
    src = {"id": "toy", "commit": "a" * 40, "manifests": [], "codebases": []}
    assert build.sca(src, "2026-11-20") == {}
    inputs = tmp_path / "catalog" / "toy" / "inputs"
    for name in ("sca.json", "licenses.json"):
        doc = json.loads((inputs / name).read_text(encoding="utf-8"))
        assert doc["entries"] == [] and doc["commit"] == "a" * 40, name


# ============================================================================ отчёты анализаторов: сбой и частичный разбор

# Записи errors – из настоящих ответов semgrep/semgrep:1.181.1, bandit 1.8.6 и securego/gosec:2.22.10 от 22.12.2026.
# Semgrep во всех этих случаях (кроме ненайденных правил) выходит с кодом 0, а сбойный файл остаётся в paths.scanned.
PARTIAL = {"code": 3, "level": "warn", "path": "/src/a.c", "message": "Syntax error at line /src/a.c:2:\n `WINAPI` was unexpected",
           "type": ["PartialParsing", [{"path": "/src/a.c", "start": {"line": 2, "col": 7, "offset": 0},
                                        "end": {"line": 2, "col": 13, "offset": 6}}]]}
SYNTAX = {"code": 3, "level": "warn", "type": "Syntax error", "path": "/src/a.c",
          "message": "Syntax error at line /src/a.c:1:\n `int main( {{{` was unexpected"}
TIMEOUT = {"code": 2, "level": "warn", "type": "Timeout", "path": "/src/a.c", "rule_id": "rules.lt.c.leak",
           "message": "Timeout when running rules.lt.c.leak on /src/a.c:\n "}
MEMORY = {"code": 2, "level": "warn", "type": "Out of memory", "path": "/src/a.c",
          "message": "Out of memory at line /src/a.c:1:\n Exceeded memory limit"}
BAD_RULE = {"code": 2, "level": "error", "type": "Rule parse error", "rule_id": "rules.lt.c.leak",
            "message": "Rule parse error in rule rules.lt.c.leak:\n Invalid pattern for C"}
HIT = {"check_id": "rules.lt.c.unbounded-copy", "path": "/src/a.c", "start": {"line": 3}, "extra": {"severity": "ERROR"}}
SCANNED = {"scanned": ["/src/a.c"]}
PY_ERROR = {"filename": "/src/bad.py", "reason": "syntax error while parsing AST from file"}
GO_FILE = {"/src/m.go": [{"line": 4, "column": 12, "error": "expected ')', found '{'"}]}
GO_PACKAGE = {"p": [{"line": 0, "column": 0, "error": "importing dir \"p\": p/z.go:1:1: expected 'package', found '{'"}]}
GO_HIT = {"rule_id": "G104", "file": "/src/m.go", "line": "3", "severity": "LOW"}


def _answers(monkeypatch, tmp_path, semgrep: dict, bandit: dict | None = None, gosec: dict | None = None) -> list[str]:
    """Подмена контейнеров: ответ по анализатору; возвращает журнал вызовов. Образцы правил считаются пройденными."""
    monkeypatch.setenv("LT_EXAMPLES_CACHE", str(tmp_path / "cache"))
    monkeypatch.setattr(build, "check_rules", lambda configs: calls.append("check_rules"))
    calls: list[str] = []

    def docker(args, timeout=0):
        name = next(n for n in ("semgrep", "gosec", "bandit") if any(n in a for a in args))
        calls.append(name)
        body = {"semgrep": semgrep, "bandit": bandit, "gosec": gosec}[name]
        return subprocess.CompletedProcess(args, 0, json.dumps(body).encode(), b"")
    monkeypatch.setattr(build, "_docker", docker)
    return calls


def _src(languages: str) -> dict:
    return {"id": "toy", "commit": "a" * 40, "codebases": [{"name": "app", "path": "", "languages": languages}]}


def _old_reports(src: dict) -> dict:
    folder = build.reports_dir(src)
    folder.mkdir(parents=True)
    for name in build.required_reports(src):
        (folder / name).write_text('{"прежний": 1}', encoding="utf-8")
    return {name: '{"прежний": 1}' for name in build.required_reports(src)}


def _saved(src: dict) -> dict:
    return {p.name: p.read_text(encoding="utf-8") for p in build.reports_dir(src).iterdir()}


@pytest.mark.parametrize(("semgrep", "message"), [
    ({"results": [], "errors": [SYNTAX], "paths": SCANNED}, "Syntax error: /src/a.c"),
    ({"results": [HIT], "errors": [TIMEOUT], "paths": SCANNED}, "Timeout: /src/a.c"),
    ({"results": [], "errors": [MEMORY], "paths": SCANNED}, "Out of memory: /src/a.c"),
    ({"results": [HIT], "errors": [PARTIAL, BAD_RULE], "paths": SCANNED}, "Rule parse error: rules.lt.c.leak"),
    ({"results": [], "errors": [PARTIAL | {"level": "error"}], "paths": SCANNED}, "PartialParsing: /src/a.c"),
    ({"results": [], "errors": ["обрыв"], "paths": SCANNED}, "обрыв"),
    ({"results": [], "errors": [], "paths": {"scanned": []}}, "ни одного файла"),
    ({"results": [], "errors": []}, "ни одного файла"),
    ({"results": None, "errors": [], "paths": SCANNED}, "results – не список"),
    ({"results": {"a": 1}, "errors": [], "paths": SCANNED}, "results – не список"),
    ({"results": [HIT], "errors": None, "paths": SCANNED}, "errors – не список"),
])
def test_failed_semgrep_scan_keeps_the_previous_report(tmp_path, monkeypatch, semgrep, message):
    src = _src("C")
    _answers(monkeypatch, tmp_path, semgrep)
    before = _old_reports(src)
    with pytest.raises(SystemExit, match=re.escape(message)) as failure:
        build.sast(src)
    assert "Semgrep" in str(failure.value) and _saved(src) == before


def test_partial_parsing_is_a_line_of_the_summary_not_a_refusal(tmp_path, monkeypatch, capsys):
    src = _src("C") | {"id": "vulnserver"}
    errors = [PARTIAL | {"path": f"/src/f{i}.c"} for i in range(5)]
    calls = _answers(monkeypatch, tmp_path, {"results": [HIT], "errors": errors, "paths": SCANNED})
    monkeypatch.setattr(build, "sources", lambda: [src])
    monkeypatch.setattr(build, "recover_publish", lambda: None)
    assert build.main(["sast", "vulnserver"]) == 0
    assert calls == ["check_rules", "semgrep"]
    saved = json.loads((build.reports_dir(src) / "semgrep.json").read_text(encoding="utf-8"))
    assert saved["results"] == [HIT] and sorted(_saved(src)) == ["made-by.json", "semgrep.json"]
    out = capsys.readouterr().out
    assert 'vulnserver: находок 1 – {"semgrep": {"unbounded-copy": 1}}' in out
    lines = [line.strip() for line in out.splitlines() if "разобрано не полностью" in line]
    assert lines == [f"разобрано не полностью – Semgrep: PartialParsing: /src/f{i}.c: Syntax error at line /src/a.c:2: "
                     "`WINAPI` was unexpected" for i in range(5)]


GOOD_SEMGREP = {"results": [], "errors": [], "paths": SCANNED}


@pytest.mark.parametrize(("languages", "configs"), [
    ("C", ["/rules/c.yml"]),
    ("C++", ["/rules/c.yml", "/rules/cpp.yml"]),
    ("C#", ["/rules/csharp.yml"]),
])
def test_scan_of_sources_gets_every_rule_file_of_the_language(tmp_path, monkeypatch, languages, configs):
    monkeypatch.setenv("LT_EXAMPLES_CACHE", str(tmp_path / "cache"))
    scans = []

    def docker(args, timeout=0):
        if "--test" not in args:
            scans.append(args)
        return subprocess.CompletedProcess(args, 0, json.dumps(_sample_answer() if "--test" in args else GOOD_SEMGREP)
                                           .encode(), b"")
    monkeypatch.setattr(build, "_docker", docker)
    build.sast(_src(languages))
    assert len(scans) == 1 and scans[0][-1] == "/src"
    assert [scans[0][i + 1] for i, a in enumerate(scans[0]) if a == "--config"] == configs


GOOD_BANDIT = {"results": [], "errors": [], "metrics": {"/src/a.py": {}, "_totals": {}}}


def test_failed_write_of_the_second_report_keeps_the_previous_set(tmp_path, monkeypatch):
    src = _src("Python")
    _answers(monkeypatch, tmp_path, GOOD_SEMGREP, bandit=GOOD_BANDIT)
    before = _old_reports(src)
    real = Path.write_bytes

    def write(self, data):
        if self.name.startswith("bandit.json"):
            real(self, data[:5])
            raise OSError(28, "No space left on device", str(self))
        return real(self, data)
    monkeypatch.setattr(Path, "write_bytes", write)
    with pytest.raises(OSError, match="No space left"):
        build.sast(src)
    assert _saved(src) == before, "прежний набор целиком, временных файлов нет"


def test_inputs_refuse_a_half_replaced_set_until_the_next_good_scan(tmp_path, monkeypatch):
    src = _src("Python")
    _answers(monkeypatch, tmp_path, GOOD_SEMGREP, bandit=GOOD_BANDIT)
    _old_reports(src)
    monkeypatch.setattr(build, "sources", lambda: [src])
    monkeypatch.setattr(build, "recover_publish", lambda: None)
    written = []
    monkeypatch.setattr(build.catalog_step, "write_sast_inputs", lambda *a: written.append(a) or 0)
    real = Path.replace

    def replace(self, target):
        if Path(target).name == "bandit.json":
            raise PermissionError(13, "файл занят", str(target))
        return real(self, target)
    with monkeypatch.context() as patch:
        patch.setattr(Path, "replace", replace)
        with pytest.raises(PermissionError):
            build.main(["sast"])
    assert not list(build.reports_dir(src).glob("*.part"))
    with pytest.raises(SystemExit, match="toy: отчёты заменены не полностью.*шаг sast"):
        build.main(["inputs"])
    assert written == []
    assert build.main(["sast"]) == 0 and build.main(["inputs"]) == 0 and len(written) == 1
    assert sorted(_saved(src)) == ["bandit.json", "made-by.json", "semgrep.json"]


@pytest.mark.parametrize(("bandit", "message"), [
    ({"results": [], "errors": [PY_ERROR], "metrics": {"/src/bad.py": {}, "_totals": {}}}, "/src/bad.py"),
    ({"results": [], "errors": [], "metrics": {"_totals": {}}}, "ни одного файла"),
    ({"results": None, "errors": [], "metrics": {"/src/a.py": {}}}, "results – не список"),
    ({"results": [], "errors": None, "metrics": {"/src/a.py": {}}}, "errors – не список"),
])
def test_failed_bandit_scan_keeps_all_previous_reports(tmp_path, monkeypatch, bandit, message):
    src = _src("Python")
    calls = _answers(monkeypatch, tmp_path, GOOD_SEMGREP, bandit=bandit)
    before = _old_reports(src)
    with pytest.raises(SystemExit, match=re.escape(message)):
        build.sast(src)
    assert calls[-1] == "bandit" and _saved(src) == before, "отчёт Semgrep тоже прежний: набор меняется целиком"


@pytest.mark.parametrize(("gosec", "message"), [
    ({"Issues": [GO_HIT], "Golang errors": GO_PACKAGE, "Stats": {"files": 1}}, "importing dir"),
    ({"Issues": [], "Golang errors": {}, "Stats": {"files": 0}}, "ни одного файла"),
    ({"Issues": [], "Golang errors": {}}, "ни одного файла"),
    ({"Issues": None, "Golang errors": {}, "Stats": {"files": 1}}, "Issues – не список"),
])
def test_failed_gosec_scan_keeps_all_previous_reports(tmp_path, monkeypatch, gosec, message):
    src = _src("Go")
    calls = _answers(monkeypatch, tmp_path, GOOD_SEMGREP, gosec=gosec)
    before = _old_reports(src)
    with pytest.raises(SystemExit, match=re.escape(message)):
        build.sast(src)
    assert calls[-1] == "gosec" and _saved(src) == before


def test_good_scans_replace_all_reports_and_gosec_type_errors_are_partial(tmp_path, monkeypatch):
    src = _src("Go, Python")
    hit = {"test_id": "B602", "test_name": "shell", "filename": "/src/a.py", "line_number": 1, "issue_severity": "HIGH"}
    bandit = {"results": [hit], "errors": [], "metrics": {"/src/a.py": {}, "_totals": {}}}
    gosec = {"Issues": [GO_HIT], "Golang errors": GO_FILE, "Stats": {"files": 1}}
    _answers(monkeypatch, tmp_path, GOOD_SEMGREP, bandit=bandit, gosec=gosec)
    _old_reports(src)
    summary = build.sast(src)
    assert {name: json.loads(text) for name, text in _saved(src).items()} == {
        "semgrep.json": GOOD_SEMGREP, "bandit.json": bandit, "gosec-app.json": gosec, "made-by.json": {
            "tools": {"semgrep": "semgrep/semgrep:1.181.1", "bandit": "bandit==1.8.6", "gosec": "securego/gosec:2.22.10"},
            "rules": {name: sha256_lf(name) for name in ("go.yml", "python.yml")},
            "codebases": {"app": {"path": "", "rules": ["go.yml", "python.yml"], "bandit": True, "gosec": True}}}}
    assert summary["semgrep"] == {} and summary["bandit"] == {"B602": 1} and summary["gosec-app.json"] == {"G104": 1}
    assert summary["partial"] == ["gosec: /src/m.go:4: expected ')', found '{'"]


# ---------------------------------------------------------------------------- образцы правил перед анализом

def _sample_answer(**changes) -> dict:
    """Ответ semgrep scan --test --json: по каждому правилу – ожидаемые и найденные строки образца."""
    results = {}
    for rules, sample in (("c.yml", "c.c"), ("cpp.yml", "cpp.cpp")):
        results[f"/rules/{rules}"] = {"checks": {r["id"]: {
            "passed": True, "matches": {f"/rules/{sample}": {"expected_lines": [5], "reported_lines": [5]}}, "errors": []}
            for r in rules_of(rules)}}
    return {"config_missing_tests": ["/rules/java.yml"], "config_missing_fixtests": [], "config_with_errors": [],
            "results": results, "fixtest_results": {}} | changes


def _run_check_rules(monkeypatch, body, configs, code=0) -> list:
    calls = []

    def docker(args, timeout=0):
        calls.append(args)
        return subprocess.CompletedProcess(args, code, json.dumps(body).encode(), "сбой".encode())
    monkeypatch.setattr(build, "_docker", docker)
    build.check_rules(configs)
    return calls


def test_rule_samples_are_checked_by_the_pinned_semgrep(monkeypatch):
    calls = _run_check_rules(monkeypatch, _sample_answer(), ["c.yml", "cpp.yml"])
    assert len(calls) == 1 and "semgrep/semgrep:1.181.1" in calls[0] and "--test" in calls[0]
    assert _run_check_rules(monkeypatch, _sample_answer(), ["java.yml"]) == [], "у правил Java образцов нет"


def test_rule_that_misses_its_sample_stops_the_build(tmp_path, monkeypatch):
    broken = _sample_answer()
    broken["results"]["/rules/c.yml"]["checks"]["lt.c.unbounded-copy"] = {
        "passed": False, "matches": {"/rules/c.c": {"expected_lines": [5, 9], "reported_lines": [9]}}, "errors": []}
    with pytest.raises(SystemExit, match=r"lt\.c\.unbounded-copy.*c\.c.*5, 9.*найдены 9"):
        _run_check_rules(monkeypatch, broken, ["c.yml"], code=1)
    with pytest.raises(SystemExit, match="lt.c.unbounded-copy"):
        _run_check_rules(monkeypatch, broken, ["c.yml"], code=0)
    # сбой образцов – до анализа исходников: прежний отчёт цел
    monkeypatch.setenv("LT_EXAMPLES_CACHE", str(tmp_path))
    before = _old_reports(_src("C"))
    with pytest.raises(SystemExit, match="lt.c.unbounded-copy"):
        build.sast(_src("C"))
    assert _saved(_src("C")) == before


@pytest.mark.parametrize("case", ["правило не проверено", "файл не проверен", "ошибка разбора правил", "не JSON", "код 2",
                                  "код 1 без расхождения"])
def test_incomplete_check_of_rule_samples_stops_the_build(monkeypatch, case):
    body, code = _sample_answer(), 0
    if case == "правило не проверено":
        del body["results"]["/rules/cpp.yml"]["checks"]["lt.cpp.unsafe-cast"]
    elif case == "файл не проверен":
        del body["results"]["/rules/cpp.yml"]
    elif case == "ошибка разбора правил":
        body["config_with_errors"] = [{"filename": "/rules/cpp.yml", "error": "x"}]
    elif case == "не JSON":
        body = "просто строка"
    else:
        code = int(case.split()[1])
    with pytest.raises(SystemExit, match="образц"):
        _run_check_rules(monkeypatch, body, ["c.yml", "cpp.yml"], code=code)


# ---------------------------------------------------------------------------- описания

def test_descriptions_of_all_sources_are_present():
    assert {s["id"] for s in build.sources()} == set(catalog_step.DESCRIPTIONS)


# ============================================================================ страница, проект и срез

C_SOURCE = b"""#include <string.h>

static int ready;

void copy_name(char *input) {
\tchar name[60];
\tstrcpy(name, input);
}

int main(int argc, char *argv[]) {
\tcopy_name(argv[1]);
\treturn ready;
}
"""
CPP_SOURCE = b"""#include <cstdlib>

class Run {
public:
    virtual void run(const char *cmd)
    {
        system(cmd);
    }
};
"""
TREE = {"server.c": C_SOURCE, "src/run.cpp": CPP_SOURCE}


def _toy_c_example(web, monkeypatch) -> dict:
    entry = {"id": "toy-c", "number": 1, "title": "Toy C", "description": "", "level": "", "languages": ["C", "C++"],
             "codebases": [{"name": "toy-c", "path": "", "languages": "C, C++"}],
             "source": {"commit": "a" * 40, "tree_sha256": tree_hash(TREE.items()), "files": len(TREE),
                        "unpacked_bytes": sum(len(v) for v in TREE.values()), "max_relpath": 11, "license": "MIT",
                        "repo_url": "https://github.com/o/toy-c",
                        "archive_url": "https://codeload.github.com/o/toy-c/tar.gz/" + "a" * 40},
             "export": {"file": "toy-c/export.xlsx", "sast": 2, "sca": 0, "compliance": 0}}
    rows = [{"Issue id": str(910001 + i), "Application": "Toy C", "Severity": "High", "Category": category, "File": file,
             "Line number": str(line), "Source code": "-", "Status": "To verify", "Type": "source",
             "Found By": "semgrep", "CWE ID": cwe, "CWE link": "-", "Codebase": "toy-c", "Artifact": "-",
             "Language": make_hub.language_of(file, "-")}
            for i, (file, line, cwe, category) in enumerate([
                ("server.c", 7, "120", "lt.c.unbounded-copy: Строка копируется или дописывается в буфер без проверки "
                                       "длины – возможно переполнение"),
                ("src/run.cpp", 7, "78", "lt.c.command-exec: Команда операционной системы из данных – возможно "
                                         "внедрение команд")])]
    catalog_dir = web.tmp / "catalog-c"
    book = catalog_dir / "toy-c" / "export.xlsx"
    export_step.write_book(book, "Toy C", rows, [], [], make_hub.HEADERS, "2026-11-20")
    entry["export"]["sha256"] = hashlib.sha256(book.read_bytes()).hexdigest()
    (catalog_dir / "catalog.json").write_text(json.dumps({"schema": 1, "examples": [entry]}), encoding="utf-8")
    monkeypatch.setattr(ex, "CATALOG_DIR", catalog_dir)
    monkeypatch.setattr(ex, "CATALOG_FILE", catalog_dir / "catalog.json")
    archive = web.tmp / "toy-c.tar.gz"
    archive.write_bytes(_archive(TREE))
    ex.unpack(archive, entry, ex.examples_root(web.settings.repos_root) / ex.folder_name(entry))
    return entry


def test_real_cards_of_c_and_cpp_examples_show_empty_sca(web):
    page = web.client.get("/examples")
    assert page.status_code == 200
    for example_id, language, sast in (("vulnserver", "C", 31), ("exploit-me", "C++", 51)):
        card = page.text.split(f'id="ex-{example_id}"')[1].split("</li>")[0]
        assert f"<dd>{language}</dd>" in card
        assert f"SAST {sast} · SCA 0 · лицензии 0" in card and "Сторонних компонентов нет" in card


def test_project_from_a_c_example_without_dependencies(web, monkeypatch):
    entry = _toy_c_example(web, monkeypatch)
    created = web.client.post("/examples/toy-c/project", headers=test_web.ORIGIN, follow_redirects=False)
    assert created.status_code == 303 and "error" not in created.headers["location"], created.headers["location"]
    pid = int(created.headers["location"].split("/")[2].split("?")[0])
    for url in (f"/projects/{pid}", f"/projects/{pid}/findings", f"/projects/{pid}/sca", "/examples"):
        assert web.client.get(url).status_code == 200, url
    stored, total = web.app.state.db.list_findings(pid)
    assert total == 2 and [(row["kind"], row["codebase"]) for row in stored] == [("SAST", "toy-c")] * 2
    folder = ex.examples_root(web.settings.repos_root) / ex.folder_name(entry)
    book, _ = ex.filled_export(entry, folder, web.tmp / "tmp")
    slices = {f.file: build_context(folder, f) for f in parse_workbook(book).findings}
    c, cpp = slices["server.c"], slices["src/run.cpp"]
    assert (c.status, c.language, c.enclosing, c.target_line) == ("ok", "c", "void copy_name(char *input)", 7)
    assert (cpp.status, cpp.language, cpp.target_line) == ("ok", "cpp", 7)
    assert cpp.enclosing.endswith("virtual void run(const char *cmd)")
    assert any("strcpy(name, input);" in line for line in c.lines) and any("char name[60];" in line for line in c.lines)
    assert any("system(cmd);" in line for line in cpp.lines)


@pytest.mark.parametrize(("lang", "title", "text"), [
    ("ru", "В выгрузке нет находок SCA Security", "Разбирать здесь нечего. Проверялись ли компоненты на уязвимости, из "
                                                 "выгрузки не видно."),
    ("en", "The export has no SCA Security findings", "Nothing to triage here. The export does not show whether the "
                                                      "components were checked for vulnerabilities."),
])
def test_empty_sca_page_does_not_claim_a_component_scan(web, monkeypatch, lang, title, text):
    _toy_c_example(web, monkeypatch)
    created = web.client.post("/examples/toy-c/project", headers=test_web.ORIGIN, follow_redirects=False)
    pid = int(created.headers["location"].split("/")[2].split("?")[0])
    switch_language(web, lang)
    page = web.client.get(f"/projects/{pid}/sca")
    assert page.status_code == 200
    empty = visible_text(page.text.split('id="sca-empty"')[1].split("</section>")[0])
    assert title in empty and text in empty
    assert not re.search("не нашёл|библиотек|analyzer|found no|librar", empty), empty


@pytest.mark.parametrize(("example_id", "hub_id", "file", "line", "titles"), [
    ("vulnserver", "9110001", "essfunc.c", 95, {
        "ru": "lt.c.unbounded-copy: Строка копируется или дописывается в буфер без проверки длины – возможно переполнение",
        "en": "lt.c.unbounded-copy: A string is copied or appended to a buffer without a length check - a buffer overflow "
              "is possible"}),
    ("exploit-me", "9120038", "src/exploit.cpp", 415, {
        "ru": "lt.cpp.unsafe-cast: Указатель приводится к другому классу без проверки типа – вызов может уйти в чужой объект",
        "en": "lt.cpp.unsafe-cast: A pointer is cast to another class without a type check - the call may go to the "
              "wrong object"}),
])
def test_cards_of_the_real_exports_in_both_languages(web, example_id, hub_id, file, line, titles):
    pid = test_web.create_project(web.client)
    assert test_web.upload(web.client, pid, CATALOG / example_id / "export.xlsx").status_code == 303
    stored, _ = web.app.state.db.list_findings(pid)
    row = next(r for r in stored if r["hub_id"] == hub_id)
    for lang in ("ru", "en"):
        switch_language(web, lang)
        page = web.client.get(f"/projects/{pid}/findings/{row['id']}")
        assert page.status_code == 200 and f'<html lang="{lang}"' in page.text
        head = page.text.split('<header class="finding-head"')[1].split("</header>")[0]
        assert visible_text(head.split("<h1")[1].split("</h1>")[0]).removeprefix('class="finding-title">').strip() == \
            f"{hub_id} · {titles[lang]}"
        where = visible_text(head.split('<p class="finding-where')[1].split("</p>")[0])
        assert f"{file}:{line}" in where, where


def test_filled_book_of_a_c_example_has_hidden_empty_sca_sheets(web, monkeypatch):
    entry = _toy_c_example(web, monkeypatch)
    folder = ex.examples_root(web.settings.repos_root) / ex.folder_name(entry)
    path, warnings = ex.filled_export(entry, folder, web.tmp / "tmp")
    book = openpyxl.load_workbook(path)
    assert warnings == []
    assert [r[6].value for r in book["SAST"].iter_rows(min_row=2)] == ["strcpy(name, input); : 7", "system(cmd); : 7"]
    assert book["SCA Security"].max_row == 1 and book["SCA Compliance"].max_row == 1


NUMERALS = (r"\d+|дв(?:а|е|ух|ум|умя)|тр(?:и|[её]х|[её]м|емя)|четыр\w+|пят(?:ь|и|ью)|шест(?:ь|и|ью)|сем(?:ь|и|ью)|"
            r"вос[еь]м\w+|девят(?:ь|и|ью)|десят(?:ь|и|ью|ок|ка)|\w+надцат(?:ь|и|ью)|двадцат(?:ь|и|ью)|тридцат(?:ь|и|ью)|"
            r"two|three|four|five|six|seven|eight|nine|ten|eleven|twelve|\w+teen|twenty|thirty|dozen")
COUNT_OF_EXAMPLES = re.compile(rf"\b(?:{NUMERALS})(?:[\s-]+[\w«»-]+){{0,4}}?[\s-]+(?:пример|приложени|example|application)|"
                               r"(?:пример\w*|приложени\w*|examples?|applications?)\s*(?::|–|-)\s*\d+", re.I)


@pytest.mark.parametrize("text", [
    "проекты 12 скачиваемых примеров", "проекты десяти скачиваемых примеров", "тринадцать примеров",
    "двенадцать открытых уязвимых приложений", "Скачиваемых примеров: 12", "the 12 downloadable examples",
    "the ten downloadable examples", "thirteen examples", "twelve open-source vulnerable applications", "Examples: 13"])
def test_count_of_examples_is_recognized(text):
    assert COUNT_OF_EXAMPLES.search(text)


@pytest.mark.parametrize("text", ["проекты скачиваемых примеров", "projects of the downloadable examples",
                                  "один пример на C", "SAST 31 · SCA 0", "Демо-пример из двух кодовых баз"])
def test_text_without_a_count_of_examples_is_not_flagged(text):
    assert not COUNT_OF_EXAMPLES.search(text)


def visible_text(page: str) -> str:
    page = re.sub(r"<(script|style)\b.*?</\1>", " ", page, flags=re.S | re.I)
    return " ".join(html.unescape(re.sub(r"<[^>]+>", " ", page)).split())


def switch_language(web, lang: str) -> None:
    r = web.client.post("/settings/language", data={"lang": lang}, headers=test_web.ORIGIN, follow_redirects=False)
    assert r.status_code == 303 and "ok=language_saved" in r.headers["location"]


CLOUD, OWN = "https://api.example.com", "http://127.0.0.1:11434"
FILE_MODE = {"ru": "файловый режим (ZIP-задание и answer.json)", "en": "file mode (ZIP task and answer.json)"}
LINK_NOT_RUN = {"ru": " Проверка связи: не проводилась после последней правки профиля",
                "en": " Connection check: not run since the profile was last changed"}
# где профиль для примеров назначается, панель говорит и о проекте, которому он не назначается
DEMO_DEFAULT = {"ru": " Demo Library работает с профилем по умолчанию; сменить его можно в «Параметрах проекта».",
                "en": ' Demo Library uses the default profile; you can change it in "Project settings".'}
ASSIGNED = {"внешний", "внешний с исследованием", "локальная сеть", "этот компьютер"}
# Вид панели: поля профиля примеров, внешние модели, дословный текст на двух языках. Число примеров в любом из них – отказ.
PANELS = {
    "не выбран": (None, True, {
        "ru": "Профиль для примеров не выбран: проекты из каталога разбирает профиль по умолчанию «{default}».",
        "en": 'No profile for examples is selected: catalog projects are triaged with the default profile "{default}".'}),
    "удалён": ("deleted", True, {
        "ru": "Выбранный профиль для примеров удалён: выберите другой. Пока проекты получают профиль по умолчанию.",
        "en": "The selected profile for examples was deleted: choose another one. Until then, projects get the default "
              "profile."}),
    "выключен": ({"kind": "ollama", "trust": "local", "base_url": OWN, "enabled": 0}, True, {
        "ru": "Профиль «Учебный» выключен: проекты из каталога получат профиль по умолчанию.",
        "en": 'Profile "Учебный" is disabled: catalog projects will get the default profile.'}),
    "внешний при --local-only": ({"kind": "chat_completions", "trust": "external", "base_url": CLOUD}, False, {
        "ru": "Профиль «Учебный» – модель в интернете, но внешние модели сейчас выключены (стенд запущен с --local-only): "
              "проекты из каталога получат профиль по умолчанию.",
        "en": 'Profile "Учебный" is a model on the internet, but external models are currently disabled (the stand was '
              "started with --local-only): catalog projects will get the default profile."}),
    "внешний": ({"kind": "chat_completions", "trust": "external", "base_url": CLOUD, "purposes_json": '["triage"]'}, True, {
        "ru": "Профиль «Учебный» – модель в интернете: проекты скачиваемых примеров получают отметку «код не секретный» при "
              "создании, и профиль назначается сразу; Demo Library – тоже с отметкой. Исследование компонентов – {files}: "
              "в профиле не включено назначение «исследование».",
        "en": 'Profile "Учебный" is a model on the internet: projects of the downloadable examples get the "code is not '
              'secret" mark on creation, and the profile is assigned right away; Demo Library gets the mark too. Component '
              'research - {files}: the "research" purpose is not enabled in the profile.'}),
    "внешний с исследованием": ({"kind": "chat_completions", "trust": "external", "base_url": CLOUD,
                                 "purposes_json": '["triage", "research"]'}, True, {
        "ru": "Профиль «Учебный» – модель в интернете: проекты скачиваемых примеров получают отметку «код не секретный» при "
              "создании, и профиль назначается сразу; Demo Library – тоже с отметкой. Исследование компонентов – через "
              "этот же профиль.",
        "en": 'Profile "Учебный" is a model on the internet: projects of the downloadable examples get the "code is not '
              'secret" mark on creation, and the profile is assigned right away; Demo Library gets the mark too. Component '
              "research - through this same profile."}),
    "локальная сеть": ({"kind": "chat_completions", "trust": "lan", "base_url": "http://10.0.0.5:8000",
                        "purposes_json": '["triage", "research"]'}, True, {
        "ru": "Профиль «Учебный» работает в локальной сети: назначается проекту сразу. Исследование компонентов – через "
              "этот же профиль.",
        "en": 'Profile "Учебный" runs on the local network: it is assigned to the project right away. Component research - '
              "through this same profile."}),
    "этот компьютер": ({"kind": "ollama", "trust": "local", "base_url": OWN}, True, {
        "ru": "Профиль «Учебный» работает на этом компьютере: назначается проекту сразу. Исследование компонентов – "
              "{files}.",
        "en": 'Profile "Учебный" runs on this computer: it is assigned to the project right away. Component research - '
              "{files}."}),
    "не годится": ({"kind": "messages", "trust": "lan", "base_url": "http://10.0.0.5:8000"}, True, {
        "ru": "Профиль «Учебный» не годится для разбора кода (Messages API в сети организации код не разбирает): проекты из "
              "каталога получат профиль по умолчанию.",
        "en": 'Profile "Учебный" is not suitable for code triage (a Messages API server in the organization network does '
              "not triage code): catalog projects will get the default profile."}),
}


@pytest.mark.parametrize("lang", ["ru", "en"])
@pytest.mark.parametrize("case", PANELS)
def test_start_panel_text_in_every_state_of_the_profile(web, monkeypatch, case, lang):
    """Абзац о профиле сверяется целиком: любое вписанное рукой число примеров меняет текст ветви."""
    values, external, texts = PANELS[case]
    monkeypatch.setenv("LLM_EXTERNAL", "1" if external else "0")
    db = web.app.state.db
    default = next(p["name"] for p in db.list_providers() if p["id"] == 1)
    if values:
        # удалённый профиль – номер в настройке, которого в таблице нет
        chosen = 999_999 if values == "deleted" else int(db.create_provider({"name": "Учебный"} | values)["id"])
        db.set_settings({"examples_provider_id": chosen})
    switch_language(web, lang)
    page = web.client.get("/examples").text
    label = {"ru": "Профиль для примеров.", "en": "Profile for examples."}[lang]
    shown = visible_text(page.split(f"<strong>{label}</strong>")[1].split('<form method="post" action="/examples/profile"')[0]
                         .split('<span class="dot-list')[0])
    checked = LINK_NOT_RUN[lang] if case.startswith("внешний") else ""  # у внешней модели – и строка о проверке связи
    demo = DEMO_DEFAULT[lang] if case in ASSIGNED else ""
    assert shown == texts[lang].format(default=default, files=FILE_MODE[lang]) + demo + checked
    assert not COUNT_OF_EXAMPLES.search(shown)


@pytest.mark.parametrize("lang", ["ru", "en"])
def test_examples_page_with_an_external_profile_names_no_count_of_examples(web, external_loopback, lang):
    """Число примеров берётся из каталога: число в тексте страницы устаревало с каждым новым примером."""
    profile = test_external_code_mark.external_profile(web, "https://external-test.example:9", name="Учебный")
    web.app.state.db.set_settings({"examples_provider_id": int(profile["id"])})
    switch_language(web, lang)
    page = web.client.get("/examples")
    assert page.status_code == 200 and f'<html lang="{lang}"' in page.text
    # карточки – данные каталога: «3 PyGoat … приложение» – номер карточки, а не число примеров
    parts = re.split(r'<li class="panel example-card" id="ex-[a-z0-9-]+">.*?</li>', page.text, flags=re.S)
    assert len(parts) == 14, "каркас страницы и 13 карточек"
    text = visible_text(" | ".join(parts))
    assert PANELS["внешний с исследованием"][2][lang] in text
    found = COUNT_OF_EXAMPLES.search(text)
    assert not found, text[max(0, found.start() - 60):found.end() + 60]


EXAMPLES_NOTICES = {
    "cleared": {"ru": "Профиль для примеров больше не выбран: новые проекты из каталога получат профиль по умолчанию.",
                "en": "No profile for examples is selected any more: new catalog projects will get the default profile."},
    "unused": {"ru": "Профиль для примеров сохранён, но сейчас он не назначается: новые проекты из каталога получат профиль по "
                     "умолчанию. Причина – ниже, в блоке «Начало работы».",
               "en": "Profile for examples saved, but it is not assigned at the moment: new catalog projects will get the default "
                     'profile. The reason is below, in the "Getting started" block.'},
    "saved": {"ru": "Профиль для примеров сохранён. Он назначается новым проектам из каталога",
              "en": "Profile for examples saved. It is assigned to new catalog projects"}}


@pytest.mark.parametrize("lang", ["ru", "en"])
@pytest.mark.parametrize("fields, external, notice", [
    (None, "1", "cleared"),
    ({"kind": "chat_completions", "trust": "external", "base_url": CLOUD}, "0", "unused"),
    ({"kind": "messages", "trust": "lan", "base_url": "http://10.0.0.5:8000/v1"}, "1", "unused"),
    ({"kind": "chat_completions", "trust": "external", "base_url": CLOUD}, "1", "saved"),
    ({"kind": "chat_completions", "trust": "local", "base_url": "http://127.0.0.1:8000/v1"}, "0", "saved")])
def test_notice_about_the_examples_profile_matches_what_a_new_project_gets(web, monkeypatch, lang, fields, external, notice):
    """Сообщение после «Сохранить» – о том, что случится с новым проектом: профиль снят, сохранён, но не назначится, или
    назначается. Проект из каталога создаётся тут же и сверяется с обещанием."""
    monkeypatch.setenv("LLM_EXTERNAL", external)
    db = web.app.state.db
    chosen = int(db.create_provider({"name": "Учебный", "kind": "ollama", "trust": "local", "base_url": OWN, **(fields or {})})["id"])
    before = int(db.create_provider({"name": "Прежний", "kind": "ollama", "trust": "local", "base_url": OWN})["id"])
    db.set_settings({"examples_provider_id": before})
    switch_language(web, lang)
    r = web.client.post("/examples/profile", data={"provider_id": str(chosen) if fields else ""}, headers=test_web.ORIGIN,
                        follow_redirects=False)
    assert r.status_code == 303, r.text[:300]
    assert db.get_settings().get("examples_provider_id") == (chosen if fields else None), "выбор записала форма"
    page = visible_text(web.client.get(r.headers["location"]).text)
    assert [name for name, texts in EXAMPLES_NOTICES.items() if texts[lang] in page] == [notice]
    _toy_c_example(web, monkeypatch)
    created = web.client.post("/examples/toy-c/project", headers=test_web.ORIGIN, follow_redirects=False)
    project = db.get_project(int(created.headers["location"].split("/")[2].split("?")[0]))
    assert project["provider_id"] == (chosen if notice == "saved" else None)


@pytest.mark.parametrize("lang", ["ru", "en"])
def test_notice_after_saving_the_examples_profile_names_the_exception(web, lang):
    """Сообщение после выбора профиля для примеров: Demo Library его не получает – и правда не получает."""
    db = web.app.state.db
    chosen = int(db.create_provider({"name": "Учебный", "kind": "ollama", "trust": "local", "base_url": OWN})["id"])
    switch_language(web, lang)
    r = web.client.post("/examples/profile", data={"provider_id": str(chosen)}, headers=test_web.ORIGIN, follow_redirects=False)
    assert r.status_code == 303 and "ok=examples_profile" in r.headers["location"], r.text[:300]
    page = visible_text(web.client.get(r.headers["location"]).text)
    assert {"ru": "Профиль для примеров сохранён. Он назначается новым проектам из каталога, кроме Demo Library: она "
                  "работает с профилем по умолчанию.",
            "en": "Profile for examples saved. It is assigned to new catalog projects, except Demo Library: it uses the "
                  "default profile."}[lang] in page
    r = web.client.post("/examples/demo-library/project", headers=test_web.ORIGIN, follow_redirects=False)
    assert "ok=project_demo" in r.headers["location"], r.text[:300]
    assert db.list_projects()[0]["provider_id"] is None
