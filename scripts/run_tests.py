"""Полный набор тестов параллельными частями; проверки с меткой timing (предел по времени) – после них, без другой нагрузки.

    python scripts/run_tests.py                      – все тесты, кроме проверок в браузере
    python scripts/run_tests.py --e2e                – проверки в браузере (tests/e2e)
    python scripts/run_tests.py --n 2 tests/test_db.py tests/test_sca.py    – только эти файлы, две части
    python scripts/run_tests.py -m "not docker_db"   – без тестов с этой меткой (кластер учебного стенда, ADR-0155)

Запуск – из окружения разработки: тем же Python выполняются и тесты. Тестовая база уже должна работать (scripts/test-db.ps1).
Каждый файл идёт ровно в одной параллельной части. До запуска тесты собираются, после – сверяются с отчётами частей: файл,
из которого тест не собран или не выполнен, – ошибка, а не успех. Выполнен – значит вызвано тело теста, одной подготовки
фикстур мало. Журналы и отчёты – dist/tests (ключ --logs).

Условие на метки (-m, иначе -m из PYTEST_ADDOPTS) действует в обеих группах вместе с делением по timing; файлы, из которых оно
исключило всё, перечисляются в итоге.

Код выхода: 0 – выполнены все собранные тесты, падений нет; 1 – есть упавшие тесты; 2 – неверный вызов; 3 – проверить не
удалось: тесты не собрались, часть оборвалась или выполнила не всё, ни один тест не выполнен."""

from __future__ import annotations

import argparse
import json
import os
import re
import shlex
import shutil
import stat
import subprocess
import sys
import tempfile
import time
import xml.etree.ElementTree as ET
from collections import Counter
from collections.abc import Sequence
from dataclasses import dataclass, field
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
E2E = "tests/e2e"
SECONDS_PER_TEST = {False: 0.45, True: 4.0}  # пока нет замера прошлого запуска; ключ – проверки в браузере


@dataclass
class Report:
    """Что на самом деле выполнили части – по их отчётам JUnit."""

    done: Counter = field(default_factory=Counter)  # файл -> выполнено тестов, вместе с пропущенными
    prepared: int = 0  # тестов, у которых прошла только подготовка: тело не вызвано
    seconds: Counter = field(default_factory=Counter)
    skipped: int = 0
    failed: list[str] = field(default_factory=list)
    problems: list[str] = field(default_factory=list)


def arguments(argv: Sequence[str] | None, root: Path) -> argparse.Namespace:
    p = argparse.ArgumentParser(description="Тесты параллельными частями", allow_abbrev=False)
    p.add_argument("--n", type=int, default=6, help="сколько частей идёт одновременно (по умолчанию 6)")
    p.add_argument("--e2e", action="store_true", help="проверки в браузере, а не остальные тесты")
    p.add_argument("-m", dest="marks", metavar="УСЛОВИЕ", help="условие на метки, как у pytest -m; без ключа – из PYTEST_ADDOPTS")
    p.add_argument("--logs", type=Path, default=root / "dist" / "tests", help="папка журналов (по умолчанию dist/tests)")
    p.add_argument("--keep-tmp", action="store_true", help="не удалять временные папки тестов (в них app.log проверок в браузере)")
    p.add_argument("files", nargs="*", help="файлы тестов относительно корня репозитория; без них – весь набор")
    a = p.parse_args(argv)
    if a.n < 1:
        p.error("--n: нужна хотя бы одна часть")
    names = []
    for name in a.files:
        path = (root / name).resolve()
        if not path.is_file() or not path.is_relative_to(root / "tests"):
            p.error(f"нет такого файла тестов: {name}")
        names.append(path.relative_to(root).as_posix())
        if names[-1].startswith(E2E + "/") != a.e2e:
            p.error(f"{names[-1]}: проверки в браузере запускаются с --e2e и отдельно от остальных")
    a.files = sorted(set(names))
    return a


def pytest_command(root: Path, e2e: bool, *args: str) -> list[str]:
    # --verbosity=-1 – то же, что -q, но не складывается с -q и -v из PYTEST_ADDOPTS: от них меняется вид перечня тестов
    return [sys.executable, "-m", "pytest", "--verbosity=-1", "-p", "no:cacheprovider", f"--rootdir={root}",
            *(["--e2e"] if e2e else []), *args]


def test_files(root: Path, a: argparse.Namespace) -> list[str]:
    found = (p.relative_to(root).as_posix() for p in (root / (E2E if a.e2e else "tests")).rglob("test_*.py"))
    return a.files or sorted(f for f in found if a.e2e or not f.startswith(E2E + "/"))


def marks_of_environment(env: dict[str, str]) -> str:
    """Условие -m из PYTEST_ADDOPTS, последнее из нескольких, как у pytest. Свой -m сценария иначе молча отменил бы его."""
    marks = ""
    try:
        words = iter(shlex.split(env.get("PYTEST_ADDOPTS", "")))
        for word in words:
            if m := re.match(r"-[qvsxl]*m(.*)", word, re.S):  # -m X, -mX, -m=X и вместе с ключами без значения: -qm X
                marks = m[1].removeprefix("=") or next(words)
    except (ValueError, StopIteration) as e:
        raise RuntimeError(f"PYTEST_ADDOPTS не разобран ({e or 'у -m нет значения'}): {env['PYTEST_ADDOPTS']}") from None
    return marks


def group(marks: str, own: str) -> str:
    """Условие части: деление по timing вместе с условием запуска."""
    return f"({marks}) and ({own})" if marks else own


def collect(root: Path, files: list[str], e2e: bool, env: dict[str, str], marks: str) -> tuple[Counter, Counter]:
    """(файл -> тестов для параллельных частей, файл -> тестов с меткой timing). Любая ошибка сборки – RuntimeError: файл с
    ошибкой импорта иначе просто исчез бы из подсчёта."""
    if not files:  # без имён файлов pytest собрал бы всё подряд
        raise RuntimeError(f"нет ни одного файла тестов: {E2E if e2e else 'tests'}")

    def collected(names: list[str], *selection: str) -> Counter:
        out = subprocess.run(pytest_command(root, e2e, "--collect-only", *selection, *names), cwd=root, env=env,
                             capture_output=True, text=True, encoding="utf-8", errors="replace")
        if out.returncode not in (0, 5):  # 5 – с такой меткой нет ни одного теста
            raise RuntimeError(f"тесты не собраны, код pytest {out.returncode}\n{out.stdout[-3000:]}{out.stderr[-3000:]}")
        return Counter(m[1] for line in out.stdout.splitlines() if (m := re.match(r"(tests/[^:]+\.py)::", line)))
    parallel, timing = (collected(files, "-m", group(marks, own)) for own in ("not timing", "timing"))
    empty = [f for f in files if not parallel[f] and not timing[f]]
    if empty:  # исключены условием отбора или не собраны – видно по сборке без условий
        there = collected(empty, "-m", "", "-k", "")
        if lost := [f for f in empty if not there[f]]:
            raise RuntimeError("в файлах не собрано ни одного теста: " + ", ".join(lost))
        if len(empty) == len(files):
            raise RuntimeError("не собрано ни одного теста: условие отбора исключило все")
        print("условием отбора исключены целиком: " + ", ".join(empty))
    return parallel, timing


def split(counts: Counter, seconds: dict[str, float], n: int, e2e: bool) -> list[list[str]]:
    """Файлы по частям: самый долгий из оставшихся – в наименее загруженную часть."""
    weight = {f: seconds.get(f) or tests * SECONDS_PER_TEST[e2e] for f, tests in counts.items()}
    parts: list[list[str]] = [[] for _ in range(n)]
    load = [0.0] * n
    for f in sorted(weight, key=lambda f: (-weight[f], f)):
        i = load.index(min(load))
        parts[i].append(f)
        load[i] += weight[f]
    return [sorted(part) for part in parts if part]


def run_parts(root: Path, parts: dict[str, list[str]], mark: str, e2e: bool, env: dict[str, str], logs: Path,
              tmp: Path) -> dict[str, int]:
    """Выполнить части одновременно; {часть: код pytest}. При прерывании запущенные части останавливаются."""
    running: dict[str, subprocess.Popen] = {}
    try:
        for name, files in parts.items():
            command = pytest_command(root, e2e, "--part", "-m", mark, "--durations=0", "--durations-min=0.05", f"--basetemp={tmp / name}",
                                     "-o", "junit_family=xunit1", f"--junitxml={logs / (name + '.xml')}", *files)
            with (logs / f"{name}.log").open("w", encoding="utf-8") as out:
                running[name] = subprocess.Popen(command, cwd=root, env=env, stdout=out, stderr=subprocess.STDOUT)
        return {name: process.wait() for name, process in running.items()}
    finally:
        for process in running.values():
            if process.poll() is None:
                process.kill()


def read_reports(logs: Path, codes: dict[str, int]) -> Report:
    report = Report()
    for name, code in codes.items():
        failed_before = len(report.failed)
        try:
            cases = list(ET.parse(logs / f"{name}.xml").getroot().iter("testcase"))
        except (OSError, ET.ParseError) as e:
            report.problems.append(f"{name}: отчёта нет, часть оборвалась (код {code}, {type(e).__name__}) – {logs / name}.log")
            continue
        tests: dict[tuple[str, str, str], set[str]] = {}  # отказ тела и отказ уборки одного теста – две записи отчёта
        for case in cases:
            file = str(case.get("file") or "").replace("\\", "/")
            report.seconds[file] += float(case.get("time") or 0)
            marks = tests.setdefault((file, str(case.get("classname")), str(case.get("name"))), set())
            marks.update(mark for mark in ("skipped", "failure", "error") if case.find(mark) is not None)
            if case.find("properties/property[@name='test_called']") is not None:  # ставит tests/conftest.py перед телом теста
                marks.add("called")
        for (file, _, test), marks in tests.items():
            skipped, failed = "skipped" in marks, bool(marks & {"failure", "error"})
            if "called" in marks or skipped:
                report.done[file] += 1
            elif not failed:
                report.prepared += 1
            report.skipped += skipped
            if failed:  # и отказ подготовки: тест упал, но не выполнялся
                report.failed.append(f"{name}: {file}::{test}")
        if code and len(report.failed) == failed_before:
            report.problems.append(f"{name}: код pytest {code} без упавших тестов – {logs / name}.log")
    return report


def exit_code(expected: Counter, report: Report) -> int:
    """Итог по сверке собранного с выполненным; недостающее дописывается в report.problems."""
    for f in sorted(expected):
        if report.done[f] < expected[f]:
            report.problems.append(f"{f}: собрано {expected[f]}, выполнено {report.done[f]}")
    if report.prepared:
        report.problems.append(f"тестов, у которых прошла только подготовка: {report.prepared} – уберите --setup-only и --setup-plan "
                               "из PYTEST_ADDOPTS")
    if report.failed:
        return 1
    if report.done.total() == report.skipped:
        report.problems.append("ни один тест не выполнен" + (": все пропущены" if report.skipped and not report.prepared else ""))
    return 3 if report.problems else 0


def remove_tree(folder: Path) -> None:
    def writable(function, path, _error):  # Windows не удаляет файлы «только чтение» (объекты git)
        try:
            os.chmod(path, stat.S_IWRITE)
            function(path)
        except OSError:
            pass  # причина: что осталось, называет сообщение ниже
    shutil.rmtree(folder, onerror=writable)
    if folder.exists():
        print(f"временная папка удалена не полностью: {folder}")


def read_times(path: Path) -> dict[str, float]:
    try:
        return {str(k): float(v) for k, v in json.loads(path.read_text(encoding="utf-8")).items()}
    except FileNotFoundError:
        return {}  # причина: первый запуск, замеров ещё нет
    except (OSError, ValueError, TypeError, AttributeError) as e:  # нужны только для равномерных частей
        print(f"длительности прошлого запуска не прочитаны, части – по числу тестов: {path} ({type(e).__name__})")
        return {}


def main(argv: Sequence[str] | None = None, root: Path = ROOT) -> int:
    if hasattr(sys.stdout, "reconfigure"):
        sys.stdout.reconfigure(encoding="utf-8", errors="replace")
    root = root.resolve()
    a = arguments(argv, root)
    env = {**os.environ, "PYTHONUTF8": "1", "PYTHONIOENCODING": "utf-8"}
    if a.e2e:
        env.setdefault("E2E_TIMEOUT_MS", "30000")  # браузеры идут одновременно: предел ожидания, как советует run-e2e.ps1
    logs = a.logs.resolve()
    logs.mkdir(parents=True, exist_ok=True)
    began = time.monotonic()
    try:
        marks = marks_of_environment(env) if a.marks is None else a.marks
        parallel, timing = collect(root, test_files(root, a), a.e2e, env, marks)
    except RuntimeError as e:
        print(f"СБОЙ: {e}")
        return 3
    times_file = logs / ("times-e2e.json" if a.e2e else "times.json")
    times = read_times(times_file)
    parts = {f"part{i}": files for i, files in enumerate(split(parallel, times, a.n, a.e2e), start=1)}
    for name in (*parts, "timing"):
        (logs / f"{name}.xml").unlink(missing_ok=True)  # отчёт прошлого запуска не сойдёт за сегодняшний
    tmp = Path(tempfile.mkdtemp(prefix="lt-tests-"))
    try:
        codes = run_parts(root, parts, group(marks, "not timing"), a.e2e, env, logs, tmp)
        if timing:
            codes |= run_parts(root, {"timing": sorted(timing)}, group(marks, "timing"), a.e2e, env, logs, tmp)
    finally:
        if a.keep_tmp:
            print(f"временные папки тестов: {tmp}")
        else:
            remove_tree(tmp)
    report = read_reports(logs, codes)
    expected = parallel + timing
    code = exit_code(expected, report)
    fresh = times_file.with_suffix(".tmp")
    fresh.write_text(json.dumps({**times, **{f: round(s, 1) for f, s in report.seconds.items()}}, indent=0, sort_keys=True),
                     encoding="utf-8", newline="\n")
    fresh.replace(times_file)
    print(f"собрано {expected.total()} (с меткой timing – {timing.total()}), выполнено {report.done.total() - report.skipped}, "
          f"пропущено {report.skipped}, упало {len(report.failed)}; частей {len(parts)}, коды {codes}; "
          f"{(time.monotonic() - began) / 60:.1f} мин; журналы – {logs}")
    if not a.e2e and not a.files:
        print("проверки в браузере сюда не входят: ключ --e2e")
    for line in (*report.failed, *report.problems):
        print("  " + line)
    return code


if __name__ == "__main__":
    sys.exit(main())
