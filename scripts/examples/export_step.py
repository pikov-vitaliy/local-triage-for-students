"""Входы SAST без кода и выгрузка формата Hub для каталога примеров (план, разделы 4.2–4.3).

Публичный режим: колонка Source code пустая («-»); Category – идентификатор правила и постоянное описание (своё
учебное правило – его сообщение; Bandit – test_id и test_name без issue_text; gosec – rule_id и постоянный текст
правила из таблицы ниже, а не details); кодовая база – у каждой строки и в ключе устранения дублей. Книга пишется
детерминированно: дата сборки – в «Report created» и в docProps/core.xml, отметки времени записей ZIP постоянные."""

from __future__ import annotations

import io
import json
import re
import zipfile
from collections import defaultdict
from pathlib import Path

SAST_LIMIT = 80
SCA_LIMIT = 60
LICENSE_LIMIT = 30
# вендорские и собранные файлы – не код примера: срабатывания в них студенту ничего не дают
VENDORED = re.compile(r"(^|/)(node_modules|vendor|vendors|libs?|third[-_]?party|bower_components|dist|build|"
                      r"plugins|static/js/libs|assets/js|wwwroot/lib)/|\.min\.(js|css)$|jquery|bootstrap|angular\.js",
                      re.IGNORECASE)
TEST_PATH = re.compile(r"(^|/)(tests?|spec|__tests__|e2e|cypress)/|_test\.go$|\.spec\.(js|ts)$|test_[^/]*\.py$",
                       re.IGNORECASE)
GOSEC_TEXT = {
    "G101": "Возможные учётные данные в коде", "G104": "Ошибка не проверяется", "G107": "HTTP-запрос по адресу из переменной",
    "G108": "Профилировщик открыт на /debug/pprof", "G110": "Распаковка без ограничения объёма",
    "G112": "Сервер без ReadHeaderTimeout", "G114": "http.ListenAndServe без таймаутов", "G201": "SQL-запрос из fmt.Sprintf",
    "G202": "SQL-запрос склейкой строк", "G203": "Шаблон HTML без экранирования", "G204": "Запуск процесса с переменными аргументами",
    "G301": "Права папки шире нужного", "G302": "Права файла шире нужного", "G304": "Путь к файлу из переменной",
    "G306": "Права записываемого файла шире нужного", "G401": "Устаревшая хеш-функция", "G402": "Небезопасные настройки TLS",
    "G404": "Слабый генератор случайных чисел", "G501": "Импорт crypto/md5", "G505": "Импорт crypto/sha1",
    "G601": "Адрес переменной цикла", "G115": "Переполнение при преобразовании целых"}
GOSEC_CWE = {"G101": "798", "G104": "703", "G107": "88", "G108": "200", "G110": "409", "G112": "400", "G114": "676",
             "G201": "89", "G202": "89", "G203": "79", "G204": "78", "G301": "276", "G302": "276", "G304": "22",
             "G306": "276", "G401": "328", "G402": "295", "G404": "338", "G501": "327", "G505": "327", "G601": "118",
             "G115": "190"}
SEVERITY = {"ERROR": "High", "WARNING": "Medium", "INFO": "Low", "HIGH": "High", "MEDIUM": "Medium", "LOW": "Low"}


def _rel(path: str) -> str:
    """Путь от корня дерева: отчёты анализаторов в контейнере начинаются с /src/."""
    p = path.replace("\\", "/")
    for prefix in ("/src/", "./"):
        if p.startswith(prefix):
            p = p[len(prefix):]
    return p


def _codebase_of(file: str, codebases: list[dict]) -> tuple[str, str]:
    """(кодовая база, путь внутри неё) по самой длинной подходящей подпапке; база без подпапки – запасная."""
    best: tuple[int, str, str] | None = None
    for cb in codebases:
        prefix = cb["path"].strip("/")
        if not prefix:
            cand = (0, cb["name"], file)
        elif file.startswith(prefix + "/"):
            cand = (len(prefix), cb["name"], file[len(prefix) + 1:])
        else:
            continue
        if best is None or cand[0] > best[0]:
            best = cand
    return (best[1], best[2]) if best else ("", "")


def read_json(path: Path) -> dict:
    """Объект JSON из кэша или входов каталога; повреждённый файл – отказ с его именем, а не «пусто»."""
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except ValueError as e:
        raise RuntimeError(f"{path}: не читается как JSON ({e})") from None
    if not isinstance(data, dict):
        raise RuntimeError(f"{path}: не объект JSON")
    return data


class ReportError(ValueError):
    """Отчёт анализатора не прочитан или анализ не состоялся: это не то же, что отчёт без находок."""


def _count(value) -> bool:
    return isinstance(value, int) and not isinstance(value, bool) and value >= 0


def _text(value) -> bool:
    return isinstance(value, str) and bool(value.strip())


# виды значений в отчётах: (проверка, чем значение должно быть)
TEXT = (_text, "непустой текст")
COUNT = (_count, "целое число от 0")
DIGITS = (lambda v: isinstance(v, str) and re.fullmatch(r"[0-9]+", v) is not None, "число текстом")
SPAN = (lambda v: isinstance(v, str) and re.fullmatch(r"[0-9]+(-[0-9]+)?", v) is not None, "номер строки «12» или «12-15»")
KIND = (lambda v: _text(v[0] if isinstance(v, list) and v else v), "непустой текст или список с ним первым")
UNSEEN = "ни одного файла не просмотрено"


def mismatch(value, shape, place: str) -> str:
    """Первое место, где значение из отчёта не того вида («» – всё верно). Единственная проверка полей всех отчётов. Форма:
    словарь – объект с этими полями, «?» в конце имени – поля может не быть или в нём null; список из одного элемента –
    список таких значений; пара – (проверка, чем значение должно быть)."""
    if isinstance(shape, dict):
        if not isinstance(value, dict):
            return f"{place} – не объект ({value!r:.80})"
        for name, inner in shape.items():
            key = name.removesuffix("?")
            if name != key and value.get(key) is None:
                continue
            if wrong := mismatch(value.get(key), inner, f"{place}.{key}"):
                return wrong
        return ""
    if isinstance(shape, list):
        if not isinstance(value, list):
            return f"{place} – не список ({value!r:.80})"
        return next((wrong for n, item in enumerate(value, start=1) if (wrong := mismatch(item, shape[0], f"{place}[{n}]"))), "")
    check, expected = shape
    return "" if check(value) else f"{place} – {value!r:.80}, нужно: {expected}"


def _semgrep_gaps(data: dict) -> tuple[list[str], list[str]]:
    """(несостоявшееся, частичное) по разделу errors. Semgrep 1.181.1 и при тайм-ауте, нехватке памяти, целиком
    неразобранном файле и ошибке в правиле выходит с кодом 0, level у них чаще warn, а файл остаётся в paths.scanned.
    Различает случаи type: у частичного разбора это список с PartialParsing первым, у остальных – строка."""
    error = {"type": KIND, "level": TEXT, "path?": TEXT, "rule_id?": TEXT, "message?": TEXT}
    if wrong := mismatch(data.get("paths"), {"scanned": [TEXT]}, "paths"):
        return [f"{UNSEEN}: {wrong}"], []
    if not data["paths"]["scanned"]:
        return [UNSEEN], []
    if wrong := mismatch(data.get("errors"), [error], "errors"):
        return [wrong], []
    failed, incomplete = [], []
    for e in data["errors"]:
        name = e["type"][0] if isinstance(e["type"], list) else e["type"]
        line = f"{name}: {e.get('path') or e.get('rule_id') or '-'}: {' '.join((e.get('message') or '-').split())}"[:300]
        (incomplete if name == "PartialParsing" and e["level"] == "warn" else failed).append(line)
    return failed, incomplete


def _bandit_gaps(data: dict) -> tuple[list[str], list[str]]:
    """Bandit пишет в errors файлы, которые не разобрал совсем; код выхода при этом тот же, что без находок."""
    if wrong := mismatch(data.get("metrics"), {}, "metrics"):
        return [f"{UNSEEN}: {wrong}"], []
    files = {name: stats for name, stats in data["metrics"].items() if name != "_totals"}
    if wrong := mismatch(list(files), [TEXT], "имена файлов metrics") or mismatch(list(files.values()), [{}], "записи metrics"):
        return [f"{UNSEEN}: {wrong}"], []
    if not files:
        return [UNSEEN], []
    if wrong := mismatch(data.get("errors"), [{"filename": TEXT, "reason": TEXT}], "errors"):
        return [wrong], []
    return [f"{e['filename']}: {e['reason']}" for e in data["errors"]], []


def _gosec_gaps(data: dict) -> tuple[list[str], list[str]]:
    """gosec с -no-fail выходит с кодом 0 всегда. Пакет, который не удалось прочитать, помечен «importing dir»;
    остальное в Golang errors – ошибки типов и синтаксиса: пакет при этом просмотрен, но, возможно, не весь. У ошибки
    пакета без места имя файла пустое, а номер строки 0."""
    packages = data.get("Golang errors")
    if wrong := mismatch(packages, {}, "Golang errors") or mismatch(
            list(packages.values()), [[{"error": TEXT, "line": COUNT}]], "Golang errors"):
        return [f"раздел Golang errors – не перечень ошибок по файлам: {wrong}"], []
    failed, incomplete = [], []
    for file, errors in packages.items():
        for e in errors:
            text = " ".join(e["error"].split())
            (failed if text.startswith("importing dir ") else incomplete).append(f"{file or '-'}:{e['line']}: {text}"[:300])
    if not failed:
        wrong = mismatch(data.get("Stats"), {"files": COUNT}, "Stats")
        if wrong or not data["Stats"]["files"]:
            failed.append(f"{UNSEEN}: {wrong}" if wrong else UNSEEN)
    return failed, incomplete


# анализатор: раздел с находками, проверка хода анализа, форма находки
REPORTS = {
    "Semgrep": ("results", _semgrep_gaps, {"check_id": TEXT, "path": TEXT, "start": {"line": COUNT}, "extra": {"severity": TEXT}}),
    "Bandit": ("results", _bandit_gaps, {"test_id": TEXT, "test_name": TEXT, "filename": TEXT, "line_number": COUNT,
                                         "issue_severity": TEXT, "issue_cwe?": {"id?": COUNT}}),
    "gosec": ("Issues", _gosec_gaps, {"rule_id": TEXT, "file": TEXT, "line": SPAN, "severity": TEXT, "cwe?": {"id?": DIGITS}}),
}


def report_data(body: bytes, tool: str) -> tuple[dict, list[str]]:
    """(отчёт, частично разобранные места) или ReportError. Одна проверка для ответа анализатора и для файла кэша."""
    key, gaps, shape = REPORTS[tool]
    try:
        data = json.loads(body.decode("utf-8"))
    except ValueError:
        raise ReportError("отчёт не JSON") from None
    if not isinstance(data, dict):
        raise ReportError("отчёт – не объект JSON")
    if key not in data:
        raise ReportError(f"в отчёте нет раздела {key}")
    if not isinstance(data[key], list):
        raise ReportError(f"раздел {key} – не список")
    failed, incomplete = gaps(data)
    if failed:
        raise ReportError(f"анализ не состоялся ({len(failed)}): " + "; ".join(failed[:5]))
    for number, record in enumerate(data[key], start=1):
        if wrong := mismatch(record, shape, "находка"):
            raise ReportError(f"раздел {key}, запись {number}: {wrong}")
    return data, incomplete


def report_files(reports: Path) -> list[Path]:
    """Отчёты SAST в папке кэша – по известным именам; отчёты SCA и прочие файлы сюда не входят."""
    return [p for p in (reports / "semgrep.json", reports / "bandit.json", *sorted(reports.glob("gosec-*.json")))
            if p.is_file()]


def _semgrep_rows(data: dict, path: Path, codebases: list[dict], rules_meta: dict) -> list[dict]:
    rows = []
    for r in data["results"]:
        rule = r["check_id"]
        rule = rule[rule.index("lt."):] if "lt." in rule else rule
        meta = rules_meta.get(rule)
        if meta is None:
            raise RuntimeError(f"{path}: правила {rule} нет в examples/rules – повторите шаг sast; входы не заменены")
        rows.append({"tool": "semgrep", "rule": rule, "file": _rel(r["path"]), "line": r["start"]["line"],
                     "cwe": [re.sub(r"\D", "", c) for c in meta.get("cwe") or []],
                     "severity": SEVERITY.get(r["extra"]["severity"].upper(), "Low"),
                     "category": f"{rule}: {meta.get('message', '')}"})
    return rows


def _bandit_rows(data: dict, path: Path, codebases: list[dict], rules_meta: dict) -> list[dict]:
    return [{"tool": "bandit", "rule": r["test_id"], "file": _rel(r["filename"]), "line": r["line_number"],
             "cwe": [str(cwe)] if (cwe := (r.get("issue_cwe") or {}).get("id")) else [],
             "severity": SEVERITY.get(r["issue_severity"].upper(), "Low"),
             "category": f"{r['test_id']} {r['test_name']}"} for r in data["results"]]


def _gosec_rows(data: dict, path: Path, codebases: list[dict], rules_meta: dict) -> list[dict]:
    cb = next((c for c in codebases if c["name"] == path.stem[len("gosec-"):]), None)
    prefix = (cb or {}).get("path", "").strip("/")
    rows = []
    for r in data["Issues"]:
        rule = r["rule_id"]
        file = _rel(r["file"])
        rows.append({"tool": "gosec", "rule": rule, "file": f"{prefix}/{file}" if prefix else file,
                     "line": int(r["line"].split("-")[0]),
                     "cwe": [GOSEC_CWE.get(rule, (r.get("cwe") or {}).get("id") or "")],
                     "severity": SEVERITY.get(r["severity"].upper(), "Low"),
                     "category": f"{rule} {GOSEC_TEXT.get(rule, 'Правило gosec')}"})
    return rows


def sast_entries(reports: Path, codebases: list[dict], rules_meta: dict) -> tuple[list[dict], dict]:
    """Записи SAST из сырых отчётов: (записи, сведения об отборе). Повреждённый отчёт – отказ с именем файла."""
    raw: list[dict] = []
    for path in report_files(reports):
        tool = {"semgrep": "Semgrep", "bandit": "Bandit"}.get(path.stem, "gosec")
        try:
            data = report_data(path.read_bytes(), tool)[0]
        except ReportError as e:
            raise RuntimeError(f"{path}: {e} – повторите шаг sast; входы не заменены") from None
        raw += {"Semgrep": _semgrep_rows, "Bandit": _bandit_rows, "gosec": _gosec_rows}[tool](data, path, codebases,
                                                                                             rules_meta)
    dropped = {"вендорские и собранные файлы": 0, "тесты": 0, "повтор той же строки": 0, "сверх предела": 0}
    by_rule: dict[tuple[str, str], list[dict]] = defaultdict(list)
    seen: set[tuple[str, str, int]] = set()
    for e in sorted(raw, key=lambda e: (e["file"], e["line"], e["tool"] != "semgrep", e["rule"])):
        if VENDORED.search(e["file"]):
            dropped["вендорские и собранные файлы"] += 1
            continue
        if TEST_PATH.search(e["file"]):
            dropped["тесты"] += 1
            continue
        cb, inner = _codebase_of(e["file"], codebases)
        if not cb:
            dropped["вне кодовых баз примера"] = dropped.get("вне кодовых баз примера", 0) + 1
            continue
        key = (cb, inner, e["line"])
        if key in seen:
            dropped["повтор той же строки"] += 1
            continue
        seen.add(key)
        e = {**e, "codebase": cb, "file": inner, "cwe": [c for c in e["cwe"] if c]}
        by_rule[(e["tool"], e["rule"])].append(e)
    # отбор по кругу между правилами: разнообразие классов важнее числа срабатываний одного правила
    picked: list[dict] = []
    queues = [by_rule[k] for k in sorted(by_rule)]
    i = 0
    while len(picked) < SAST_LIMIT and any(queues):
        q = queues[i % len(queues)]
        if q:
            picked.append(q.pop(0))
        i += 1
    dropped["сверх предела"] = sum(len(q) for q in queues)
    picked.sort(key=lambda e: ({"High": 0, "Medium": 1, "Low": 2}[e["severity"]], e["codebase"], e["file"], e["line"]))
    return picked, dropped


def sca_selected(entries: list[dict]) -> tuple[list[dict], dict]:
    dropped = {"псевдопакет Go (stdlib, toolchain)": 0, "сверх предела": 0}
    rows = []
    for e in entries:
        if e["ecosystem"].lower() == "go" and e["name"] in ("stdlib", "toolchain"):
            dropped["псевдопакет Go (stdlib, toolchain)"] += 1
            continue
        rows.append(e)
    def score(e):
        try:
            return -float(e.get("cvss") or 0)
        except ValueError:
            return 0.0
    rows.sort(key=lambda e: ("dev" in (e.get("dependency_groups") or []), score(e), e["codebase"], e["name"],
                             e["version"], e["osv_id"]))
    dropped["сверх предела"] = max(0, len(rows) - SCA_LIMIT)
    return rows[:SCA_LIMIT], dropped


def write_book(out: Path, application: str, sast: list[dict], sca: list[dict], compliance: list[dict],
               headers: dict, build_date: str) -> None:
    """Книга формата Hub, байт в байт одинаковая при одинаковых входах."""
    import openpyxl

    wb = openpyxl.Workbook()
    ws = wb.active
    assert ws is not None
    ws.title = "Summary Report"
    sheets = {"SAST": sast, "SCA Security": sca, "SCA Compliance": compliance, "DAST": []}
    severities: dict[str, int] = {}
    for rows in sheets.values():
        for row in rows:
            severities[row["Severity"]] = severities.get(row["Severity"], 0) + 1
    ws["A3"], ws["B3"] = "Application", application
    ws["A5"] = "Severity Summary"
    ws.cell(row=6, column=1, value="Severity type")
    ws.cell(row=7, column=1, value="Count")
    for k, name in enumerate(("Critical", "High", "Medium", "Low"), start=2):
        ws.cell(row=6, column=k, value=name)
        ws.cell(row=7, column=k, value=str(severities.get(name, 0)))
    ws["A8"], ws["B8"] = "Total", str(sum(severities.values()))
    ws["A10"] = "Practices Summary"
    ws.cell(row=11, column=1, value="Practice")
    ws.cell(row=12, column=1, value="Count")
    for k, (name, rows) in enumerate(sheets.items(), start=2):
        ws.cell(row=11, column=k, value=name)
        ws.cell(row=12, column=k, value=str(len(rows)))
    ws["A13"], ws["B13"] = "Total", str(sum(len(r) for r in sheets.values()))
    ws["A15"], ws["B15"] = "Report created", f"{build_date} 00:00:00"
    for name, rows in sheets.items():
        sheet = wb.create_sheet(name)
        sheet.append(headers[name])
        for row in rows:
            sheet.append([str(row.get(h, "-") or "-") for h in headers[name]])
        if not rows:
            sheet.sheet_state = "hidden"
    buf = io.BytesIO()
    wb.save(buf)
    stamp = f"{build_date}T00:00:00Z"
    src = zipfile.ZipFile(io.BytesIO(buf.getvalue()))
    res = io.BytesIO()
    with zipfile.ZipFile(res, "w", zipfile.ZIP_DEFLATED) as dst:
        for info in src.infolist():
            data = src.read(info.filename)
            if info.filename == "docProps/core.xml":
                text = data.decode("utf-8")
                text = re.sub(r"(<dcterms:created[^>]*>)[^<]*(</dcterms:created>)", rf"\g<1>{stamp}\g<2>", text)
                text = re.sub(r"(<dcterms:modified[^>]*>)[^<]*(</dcterms:modified>)", rf"\g<1>{stamp}\g<2>", text)
                data = text.encode("utf-8")
            fixed = zipfile.ZipInfo(info.filename, date_time=(1980, 1, 1, 0, 0, 0))
            fixed.compress_type = zipfile.ZIP_DEFLATED
            fixed.external_attr = 0o600 << 16
            dst.writestr(fixed, data)
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_bytes(res.getvalue())
