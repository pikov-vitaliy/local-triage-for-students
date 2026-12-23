"""Замер скорости: искусственно замедленный вызов проверку проваливает, разовая чужая нагрузка – нет; каждая проверка с пределом
по времени помечена `timing`, иначе scripts/run_tests.py выполнит её под нагрузкой параллельных частей (бэклог 150)."""

from __future__ import annotations

import ast
from pathlib import Path

import pytest
from speed import first_within, within

TESTS = Path(__file__).resolve().parent
CLOCKS = {"monotonic", "perf_counter"}
# длительности, которые приложение измерило само и записало в журнал, базу или обмен: предел для них – тот же предел по времени
MEASURED = {"model_durations", "model_seconds", "seconds", "eval_seconds", "elapsed_s", "duration_ms"}
LIMITS = {"within", "first_within"}


class Clock:
    """Часы, которые идут только на время вызова: n-й вызов длится spent[n] секунд, лишний вызов – ошибка."""

    def __init__(self, *spent: float):
        self.now, self.left, self.calls, self.pauses = 0.0, list(spent), 0, []

    def __call__(self) -> float:
        return self.now

    def work(self) -> int:
        self.now += self.left.pop(0)
        self.calls += 1
        return self.calls

    def sleep(self, seconds: float) -> None:
        self.now += seconds
        self.pauses.append(seconds)

    def within(self, limit: float) -> int:
        return within(limit, self.work, clock=self, sleep=self.sleep)


def test_a_call_that_is_slow_itself_fails():
    clock = Clock(0.064, 0.061, 0.06, 0.07, 0.065)
    with pytest.raises(AssertionError) as failed:
        clock.within(0.05)
    assert str(failed.value) == "лучший из 5 замеров – 0.060 с при пределе 0.05 с"
    assert clock.calls == 5 and clock.pauses == [0.5, 1, 2, 4]  # паузы в замер не входят


def test_the_limit_itself_is_already_too_slow():
    clock = Clock(*[0.5] * 5)
    with pytest.raises(AssertionError, match="0.500 с при пределе 0.5 с"):
        clock.within(0.5)


def test_foreign_load_during_some_calls_does_not_fail():
    clock = Clock(0.2, 0.09, 0.08, 0.06, 0.03)
    assert clock.within(0.05) == 5, "уложился последний из пяти"
    clock = Clock(0.03)
    assert clock.within(0.05) == 1 and clock.pauses == [], "уложился первый – повторы не нужны"


def test_the_first_call_is_measured_once():
    """Первое открытие 4 с, следующие по 1 с: повтор не выдаётся за первое."""
    clock = Clock(4, 1, 1)
    with pytest.raises(AssertionError) as failed:
        first_within(3, clock.work, clock=clock)
    assert str(failed.value) == "первый вызов – 4.000 с при пределе 3 с"
    assert clock.calls == 1
    clock = Clock(2.9, 4)
    assert first_within(3, clock.work, clock=clock) == 1 and clock.calls == 1
    clock = Clock(3)
    with pytest.raises(AssertionError, match="3.000 с при пределе 3 с"):
        first_within(3, clock.work, clock=clock)


def test_a_failure_inside_the_call_is_not_repeated():
    calls = []

    def broken():
        calls.append(1)
        raise AssertionError("неверный ответ")
    with pytest.raises(AssertionError, match="неверный ответ"):
        within(10, broken)
    assert calls == [1]


# ============================================================================ пометка

def _is_elapsed(node: ast.AST) -> bool:
    """Выражение «часы() - начало» или обращение к измеренной приложением длительности: row["seconds"], row.get("seconds")."""
    def measured(n: ast.AST) -> bool:
        key = n.slice if isinstance(n, ast.Subscript) else n.args[0] if isinstance(n, ast.Call) and n.args \
            and getattr(n.func, "attr", "") == "get" else None
        return isinstance(key, ast.Constant) and key.value in MEASURED
    return any(measured(n) or isinstance(n, ast.BinOp) and isinstance(n.op, ast.Sub) and isinstance(n.left, ast.Call)
               and getattr(n.left.func, "attr", "") in CLOCKS for n in ast.walk(node))


def _limits_time(function: ast.AST) -> bool:
    """Тест сравнивает прошедшее время с пределом сверху – сам или через within() и first_within()."""
    names = {t.id for n in ast.walk(function) if isinstance(n, ast.Assign) and _is_elapsed(n.value)
             for t in n.targets if isinstance(t, ast.Name)}

    def elapsed(node: ast.AST) -> bool:
        return _is_elapsed(node) or any(isinstance(n, ast.Name) and n.id in names for n in ast.walk(node))
    for n in ast.walk(function):
        if isinstance(n, ast.Call) and getattr(n.func, "id", "") in LIMITS:
            return True
        if isinstance(n, ast.Compare) and any(
                elapsed(left) if isinstance(op, ast.Lt | ast.LtE) else isinstance(op, ast.Gt | ast.GtE) and elapsed(right)
                for left, op, right in zip([n.left, *n.comparators], n.ops, n.comparators, strict=False)):
            return True
    return False


def unmarked(text: str) -> tuple[list[str], int]:
    """(тесты с пределом по времени без пометки, сколько тестов с пределом всего)."""
    tree = ast.parse(text)
    whole = any(isinstance(n, ast.Assign) and any(getattr(t, "id", "") == "pytestmark" for t in n.targets)
                and "mark.timing" in ast.unparse(n.value) for n in tree.body)
    timed = [n for n in ast.walk(tree) if isinstance(n, ast.FunctionDef) and n.name.startswith("test_") and _limits_time(n)]
    return [n.name for n in timed
            if not whole and not any("mark.timing" in ast.unparse(d) for d in n.decorator_list)], len(timed)


@pytest.mark.parametrize("body", [
    "started = time.monotonic()\n    work()\n    assert time.monotonic() - started < 3",
    "took = _time.perf_counter() - started\n    assert took <= 2, took",
    "assert 5 > time.monotonic() - started",
    "within(3, work)",
    "first_within(3, work)",
    "durations = journal.detail(db, 1)['snapshot']['model_durations']\n    assert len(durations) == 3 and max(durations) < 0.95",
    "assert max(first['seconds'], again['seconds']) < 3",
    "assert row.get('duration_ms') <= 500",
])
def test_the_guard_sees_a_limit_without_the_mark(body):
    text = f"def test_x():\n    {body}\n"
    assert unmarked(text) == (["test_x"], 1)
    assert unmarked("@pytest.mark.timing\n" + text) == ([], 1)
    assert unmarked("pytestmark = [pytest.mark.timing]\n" + text) == ([], 1)


@pytest.mark.parametrize("body", [
    "while time.monotonic() < deadline:\n        pass",
    "assert time.monotonic() - started > 3",
    "record_property('seconds', time.monotonic() - started)",
    "row = page()\n    assert row['sql'] < 120 and row['seconds'] >= 0",
    "assert row['seconds'] == 1.5 and settings.get('timeout') < 5",
])
def test_the_guard_ignores_waiting_and_plain_measurements(body):
    assert unmarked(f"def test_x():\n    {body}\n") == ([], 0)


def test_every_check_with_a_time_limit_is_marked():
    found, timed = [], 0
    for path in sorted(TESTS.rglob("test_*.py")):
        if path == Path(__file__).resolve():
            continue
        names, count = unmarked(path.read_text(encoding="utf-8"))
        timed += count
        found += [f"{path.relative_to(TESTS).as_posix()}::{name}" for name in names]
    assert timed >= 15, f"проверок с пределом найдено мало ({timed}): поиск сломан"
    assert not found, "пометьте @pytest.mark.timing: " + ", ".join(found)
