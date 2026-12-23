"""Параллельный запуск набора (scripts/run_tests.py, бэклог 150): пропавшая часть, несобранный файл и падение – не успех;
проверки с меткой timing идут после остальных. Запускается настоящий pytest на маленьких выдуманных наборах; тесты
приложения и база здесь не участвуют."""

from __future__ import annotations

import ast
import json
import os
import sys
import tempfile
from collections import Counter
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))
import run_tests  # noqa: E402  – причина: папка scripts добавлена в путь строкой выше

REAL_CONFTEST = (run_tests.ROOT / "tests/conftest.py").read_text(encoding="utf-8")
CALLED = next(ast.get_source_segment(REAL_CONFTEST, node) for node in ast.parse(REAL_CONFTEST).body
              if isinstance(node, ast.FunctionDef) and node.name == "pytest_runtest_call")  # настоящая отметка о вызове теста
CONFTEST = f"""
import pytest

{CALLED}

def pytest_addoption(parser):
    parser.addoption("--e2e", action="store_true", default=False)
    parser.addoption("--part", action="store_true", default=False)

def pytest_configure(config):
    config.addinivalue_line("markers", "timing: предел по времени")
    config.addinivalue_line("markers", "docker_db: нужен Docker")
"""
GOOD = "def test_one():\n    pass\n\ndef test_two():\n    pass\n"


@pytest.fixture
def suite(tmp_path, monkeypatch):
    """Набор из файлов {имя: текст}; временные папки запуска – внутри tmp_path, чтобы увидеть, что они убраны. Условия, с
    которыми запущен сам набор приложения, на вложенный не действуют: какие нужны, тест задаёт сам."""
    monkeypatch.delenv("PYTEST_ADDOPTS", raising=False)
    root, temp = tmp_path / "repo", tmp_path / "temp"
    temp.mkdir()
    monkeypatch.setattr(tempfile, "tempdir", str(temp))

    def make(files: dict[str, str]):
        for name, text in {"conftest.py": CONFTEST, **files}.items():
            path = root / "tests" / name
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text(text, encoding="utf-8")

        def run(*args: str) -> int:
            code = run_tests.main(["--n", "2", *args], root)
            assert list(temp.iterdir()) == [] or "--keep-tmp" in args, "временные папки убраны при любом исходе"
            return code
        return run
    return make


def test_green_suite_counts_every_test(suite, capsys, tmp_path):
    # причина: пропуск – во вложенном выдуманном наборе, на нём проверяется подсчёт
    run = suite({"test_a.py": GOOD, "test_b.py": GOOD, "test_c.py": "import pytest\n\n@pytest.mark.skip\ndef test_s():\n    pass\n",
                 "e2e/test_page.py": "raise RuntimeError('без --e2e не собирается')\n"})
    assert run() == 0
    out = capsys.readouterr().out
    assert "собрано 5 (с меткой timing – 0), выполнено 4, пропущено 1, упало 0; частей 2" in out
    assert "проверки в браузере сюда не входят: ключ --e2e" in out
    times = json.loads((tmp_path / "repo/dist/tests/times.json").read_text(encoding="utf-8"))
    assert sorted(times) == ["tests/test_a.py", "tests/test_b.py", "tests/test_c.py"]


def test_failed_part_is_named_and_does_not_stop_the_others(suite, capsys):
    run = suite({"test_a.py": GOOD, "test_bad.py": "def test_no():\n    assert 1 == 2\n"})
    assert run() == 1
    out = capsys.readouterr().out
    assert "собрано 3 (с меткой timing – 0), выполнено 3, пропущено 0, упало 1" in out
    assert ": tests/test_bad.py::test_no\n" in out


def test_failed_preparation_is_a_failure_and_not_a_done_test(suite, capsys):
    """Подготовка упала – тело не вызвано; упала уборка – тест выполнен."""
    run = suite({"test_a.py": GOOD, "test_bad.py": (
        "import pytest\n\n@pytest.fixture\ndef broken():\n    raise OSError('нет базы')\n\n"
        "@pytest.fixture\ndef untidy():\n    yield\n    raise OSError('не убрано')\n\n"
        "def test_no(broken):\n    pass\n\ndef test_left(untidy):\n    pass\n")})
    assert run() == 1
    out = capsys.readouterr().out
    assert "собрано 4 (с меткой timing – 0), выполнено 3, пропущено 0, упало 2" in out
    assert ": tests/test_bad.py::test_no\n" in out and ": tests/test_bad.py::test_left\n" in out
    assert "  tests/test_bad.py: собрано 2, выполнено 1\n" in out and "только подготовка" not in out


def test_body_and_cleanup_of_one_test_failed_together(suite, capsys):
    """В отчёте pytest это две записи; тест один, и лишняя единица не скрывает соседний, который не выполнялся."""
    run = suite({"test_a.py": GOOD, "test_bad.py": (
        "import pytest\n\n@pytest.fixture\ndef untidy():\n    yield\n    raise OSError('не убрано')\n\n"
        "@pytest.fixture\ndef broken():\n    raise OSError('нет базы')\n\n"
        "class TestA:\n    def test_no(self, untidy):\n        assert 1 == 2\n\n"
        "class TestB:\n    def test_no(self):\n        assert 1 == 2\n\ndef test_not_called(broken):\n    pass\n")})
    assert run() == 1
    out = capsys.readouterr().out
    assert "собрано 5 (с меткой timing – 0), выполнено 4, пропущено 0, упало 3" in out
    assert "  tests/test_bad.py: собрано 3, выполнено 2\n" in out
    assert out.count(": tests/test_bad.py::test_no\n") == 2 and out.count(": tests/test_bad.py::test_not_called\n") == 1


def test_part_that_vanished_with_code_zero_is_not_a_success(suite, capsys):
    """Процесс части исчез посреди работы и вернул 0 – без отчёта и без единого упавшего теста."""
    run = suite({"test_a.py": GOOD, "test_gone.py": "import os\n\ndef test_x():\n    os._exit(0)\n"})
    assert run() == 3
    out = capsys.readouterr().out
    assert "отчёта нет, часть оборвалась (код 0" in out
    assert "tests/test_gone.py: собрано 1, выполнено 0" in out
    assert "tests/test_a.py: собрано" not in out


def test_part_that_stopped_early_with_code_zero_is_not_a_success(suite, capsys):
    """Отчёт есть, код 0, падений нет – но выполнено не всё, что собрано."""
    run = suite({"test_a.py": GOOD, "test_early.py": "import pytest\n\ndef test_one():\n    pass\n\ndef test_two():\n"
                                                     "    pytest.exit('хватит', returncode=0)\n\ndef test_three():\n    pass\n"})
    assert run() == 3
    out = capsys.readouterr().out
    assert "упало 0" in out and "tests/test_early.py: собрано 3, выполнено 1" in out


def test_report_of_the_previous_run_is_not_reused(suite, tmp_path):
    run = suite({"test_a.py": GOOD, "test_b.py": GOOD})
    assert run() == 0
    (tmp_path / "repo/tests/test_b.py").write_text(
        "import os\n\ndef test_one():\n    os._exit(0)\n\ndef test_two():\n    pass\n", encoding="utf-8")
    assert run() == 3


@pytest.mark.parametrize("text,reason", [
    ("import no_such_module_here\n\ndef test_x():\n    pass\n", "no_such_module_here"),
    ("import pytest\npytest.importorskip('no_such_module_here')\n\ndef test_x():\n    pass\n", "не собрано ни одного теста: tests/test_b.py"),
])
def test_file_that_was_not_collected_is_not_forgotten(suite, capsys, text, reason):
    run = suite({"test_a.py": GOOD, "test_b.py": text})
    assert run() == 3
    out = capsys.readouterr().out
    assert out.startswith("СБОЙ: ") and reason in out


def test_all_skipped_is_not_a_success(suite, capsys):
    # причина: пропуск – во вложенном выдуманном наборе, на нём проверяется отказ
    run = suite({"test_a.py": "import pytest\npytestmark = pytest.mark.skip\n\ndef test_x():\n    pass\n"})
    assert run() == 3
    assert "ни один тест не выполнен" in capsys.readouterr().out


@pytest.mark.parametrize("files,args,reason", [
    ({}, [], "нет ни одного файла тестов: tests"),
    ({"test_a.py": GOOD, "e2e/notes.txt": "x"}, ["--e2e"], "нет ни одного файла тестов: tests/e2e"),
    ({"test_a.py": GOOD}, ["--e2e"], "нет ни одного файла тестов: tests/e2e"),
])
def test_empty_set_is_refused_and_foreign_tests_do_not_run(suite, capsys, files, args, reason):
    """Без имён файлов pytest собрал бы всё подряд: пустой набор в браузере выполнил бы обычные тесты."""
    assert suite(files)(*args) == 3
    out = capsys.readouterr().out
    assert out.startswith("СБОЙ: ") and reason in out and "собрано" not in out.replace("не собрано", "")


PREPARED = ("import pytest\n\n@pytest.fixture\ndef ready():\n    return 1\n\ndef test_no(ready):\n    assert ready == 2\n\n"
            "@pytest.mark.timing\ndef test_slow(ready):\n    assert ready == 2\n")


@pytest.mark.parametrize("addopts", ["--setup-only", "--setup-plan", "-q --setup-only -m 'not docker_db'"])
def test_preparation_without_the_test_itself_is_not_a_success(suite, capsys, monkeypatch, addopts):
    """С этими ключами pytest готовит фикстуры и пишет тест в отчёт, но тело не вызывает: падающий тест выглядел выполненным."""
    monkeypatch.setenv("PYTEST_ADDOPTS", addopts)
    # причина: пропуск – во вложенном выдуманном наборе, он не должен сойти за единственную причину
    run = suite({"test_a.py": PREPARED, "test_s.py": "import pytest\n\n@pytest.mark.skip\ndef test_s():\n    pass\n"})
    assert run() == 3
    out = capsys.readouterr().out
    assert "собрано 3 (с меткой timing – 1), выполнено 0, пропущено 1, упало 0" in out
    assert "  tests/test_a.py: собрано 2, выполнено 0\n" in out
    assert "  тестов, у которых прошла только подготовка: 2 – уберите --setup-only и --setup-plan из PYTEST_ADDOPTS\n" in out
    assert out.endswith("  ни один тест не выполнен\n")


def test_shown_preparation_does_not_hide_the_failure(suite, capsys, monkeypatch):
    monkeypatch.setenv("PYTEST_ADDOPTS", "--setup-show")
    assert suite({"test_a.py": PREPARED})() == 1
    out = capsys.readouterr().out
    assert "выполнено 2, пропущено 0, упало 2" in out and "только подготовка" not in out


def test_nothing_done_is_not_a_success():
    report = run_tests.Report()
    assert run_tests.exit_code(Counter(), report) == 3
    assert report.problems == ["ни один тест не выполнен"]


MARKED = ("import pathlib, pytest\nHERE = pathlib.Path(__file__).parent\n\ndef test_plain():\n    pass\n\n"
          "@pytest.mark.timing\ndef test_fast():\n    pass\n\n"
          "@pytest.mark.docker_db\ndef test_docker():\n    (HERE / 'docker.ran').touch()\n\n"
          "@pytest.mark.docker_db\n@pytest.mark.timing\ndef test_docker_fast():\n    (HERE / 'docker.ran').touch()\n")
ALL_DOCKER = "import pathlib, pytest\npytestmark = pytest.mark.docker_db\n\ndef test_x():\n    (pathlib.Path(__file__).parent / 'docker.ran').touch()\n"


@pytest.mark.parametrize("addopts,args", [
    ("-m 'not docker_db'", []), ('-q -m "not docker_db"', []), ("-m'not docker_db'", []), ("-qm 'not docker_db' -x", []),
    ("-m='not docker_db'", []), ("-m docker_db -m 'not docker_db'", []), ("-m 'timing or not docker_db' -k 'not docker'", []),
    ("", ["-m", "not docker_db"]), ("-m docker_db", ["-m", "not docker_db"]),
])
def test_condition_on_marks_holds_in_both_groups(suite, capsys, monkeypatch, tmp_path, addopts, args):
    """Кластер учебного стенда: тесты копий в Docker исключены (ADR-0155). Деление на части это условие не отменяет, а файл, из
    которого исключено всё, – не потеря."""
    monkeypatch.setenv("PYTEST_ADDOPTS", addopts)
    run = suite({"test_a.py": MARKED, "test_b.py": GOOD, "test_docker.py": ALL_DOCKER})
    assert run(*args) == 0
    out = capsys.readouterr().out
    assert "собрано 4 (с меткой timing – 1), выполнено 4, пропущено 0, упало 0" in out
    assert "условием отбора исключены целиком: tests/test_docker.py\n" in out
    assert not (tmp_path / "repo/tests/docker.ran").exists()


def test_without_a_condition_everything_runs(suite, capsys, monkeypatch, tmp_path):
    monkeypatch.setenv("PYTEST_ADDOPTS", "-p no:cacheprovider")
    assert suite({"test_a.py": MARKED, "test_docker.py": ALL_DOCKER})() == 0
    out = capsys.readouterr().out
    assert "собрано 5 (с меткой timing – 2), выполнено 5" in out and "исключены" not in out
    assert (tmp_path / "repo/tests/docker.ran").exists()


@pytest.mark.parametrize("addopts,reason", [
    ("-m 'no_such_mark'", "не собрано ни одного теста"),
    ("-m 'not docker_db", "PYTEST_ADDOPTS не разобран"),
    ("-q -m", "PYTEST_ADDOPTS не разобран"),
    ("-m 'not ('", "тесты не собраны, код pytest 4"),
])
def test_wrong_condition_is_not_a_success(suite, capsys, monkeypatch, addopts, reason):
    monkeypatch.setenv("PYTEST_ADDOPTS", addopts)
    assert suite({"test_a.py": GOOD})() == 3
    out = capsys.readouterr().out
    assert out.startswith("СБОЙ: ") and reason in out


def test_uncollected_file_is_not_taken_for_an_excluded_one(suite, capsys, monkeypatch):
    monkeypatch.setenv("PYTEST_ADDOPTS", "-m 'not docker_db'")
    run = suite({"test_a.py": GOOD, "test_docker.py": ALL_DOCKER,
                 "test_b.py": "import pytest\npytest.importorskip('no_such_module_here')\n\ndef test_x():\n    pass\n"})
    assert run() == 3
    assert "в файлах не собрано ни одного теста: tests/test_b.py\n" in capsys.readouterr().out


def test_parts_run_together_and_timing_runs_alone_after_them(suite, capsys, tmp_path):
    """Два обычных файла ждут друг друга – поодиночке они не прошли бы; проверка скорости начинается, когда оба закончены."""
    meet = ("import pathlib, time\nHERE = pathlib.Path(__file__).parent\n\ndef test_meet():\n"
            "    (HERE / '{own}.here').touch()\n    end = time.monotonic() + 30\n"
            "    while not (HERE / '{other}.here').exists():\n        assert time.monotonic() < end\n        time.sleep(0.02)\n"
            "    time.sleep(0.5)\n    (HERE / '{own}.done').touch()\n")
    fast = ("import pathlib, pytest\nHERE = pathlib.Path(__file__).parent\n\ndef test_plain():\n    pass\n\n"
            "@pytest.mark.timing\ndef test_fast():\n    assert (HERE / 'a.done').exists() and (HERE / 'b.done').exists()\n")
    run = suite({"test_a.py": meet.format(own="a", other="b"), "test_b.py": meet.format(own="b", other="a"), "test_c.py": fast,
                 "test_only_fast.py": "import pytest\npytestmark = pytest.mark.timing\n\ndef test_x():\n    pass\n"})
    assert run() == 0
    assert "собрано 5 (с меткой timing – 2), выполнено 5, пропущено 0, упало 0; частей 2" in capsys.readouterr().out
    logs = tmp_path / "repo/dist/tests"
    assert "2 passed, 1 deselected" in (logs / "timing.log").read_text(encoding="utf-8")


def test_failed_timing_check_fails_the_run(suite, capsys):
    run = suite({"test_a.py": GOOD, "test_t.py": "import pytest\n\n@pytest.mark.timing\ndef test_slow():\n    assert False\n"})
    assert run() == 1
    assert "timing: tests/test_t.py::test_slow" in capsys.readouterr().out


def test_conditions_of_the_outer_run_do_not_reach_the_made_up_suite(monkeypatch, request, capsys):
    """Набор приложения запущен без проверок скорости: проверки самого сценария от этого не меняются."""
    monkeypatch.setenv("PYTEST_ADDOPTS", "-m 'not timing' -k 'not slow'")
    test_failed_timing_check_fails_the_run(request.getfixturevalue("suite"), capsys)


def test_browser_checks_only_with_their_key(suite, capsys, monkeypatch):
    monkeypatch.delenv("E2E_TIMEOUT_MS", raising=False)
    page = ("import os\n\ndef test_page(request):\n    assert request.config.getoption('--e2e')\n"
            "    assert os.environ['E2E_TIMEOUT_MS'] == '30000'\n")
    run = suite({"test_a.py": "def test_no():\n    assert False\n", "e2e/test_page.py": page})
    assert run("--e2e") == 0
    assert "собрано 1 " in capsys.readouterr().out
    assert run("--e2e", "tests/e2e/test_page.py") == 0


def browser_suite() -> dict[str, str]:
    """Настоящая проверка итога из tests/e2e/conftest.py и файл, весь пропускаемый без --real-model."""
    text = (run_tests.ROOT / "tests/e2e/conftest.py").read_text(encoding="utf-8")
    ending = text.split("# ============================================================================ итог запуска\n")[1]
    assert "def pytest_sessionfinish" in ending
    return {"e2e/conftest.py": "import pytest\n" + ending,
            # причина: пропуск – во вложенном выдуманном наборе, как у настоящей проверки с моделью
            "e2e/test_model.py": "import pytest\npytestmark = pytest.mark.skip(reason='нужен --real-model')\n\ndef test_x():\n    pass\n"}


@pytest.mark.parametrize("n", ["1", "2"])
def test_part_of_skipped_browser_checks_does_not_fail_the_run(suite, capsys, n):
    """Проверка с настоящей моделью пропускается; попала ли она в отдельную часть, итог не меняет."""
    run = suite({**browser_suite(), "e2e/test_page.py": "def test_page():\n    pass\n"})
    assert run("--e2e", "--n", n) == 0
    assert f"выполнено 1, пропущено 1, упало 0; частей {n}" in capsys.readouterr().out


@pytest.mark.parametrize("n", ["1", "2"])
def test_browser_run_without_a_single_check_is_not_a_success(suite, capsys, n):
    files = browser_suite()
    run = suite({**files, "e2e/test_model2.py": files["e2e/test_model.py"]})
    assert run("--e2e", "--n", n) == 3
    assert "ни один тест не выполнен: все пропущены" in capsys.readouterr().out


def test_real_browser_checks_are_collected(monkeypatch):
    """Настоящий tests/e2e/conftest.py: перечень проверок – не запуск, ни одной выполненной проверки там и не должно быть."""
    monkeypatch.delenv("PYTEST_ADDOPTS", raising=False)  # условия внешнего запуска – не для вложенного сбора
    name = "tests/e2e/test_examples_page.py"
    parallel, timing = run_tests.collect(run_tests.ROOT, [name], True, {**os.environ, "PYTHONUTF8": "1"}, "")
    assert parallel[name] >= 5 and not timing


@pytest.mark.parametrize("addopts", ["-k test_run_tests", "--deselect tests/e2e/test_examples_page.py"])
def test_conditions_of_the_outer_run_do_not_reach_the_real_browser_checks(monkeypatch, addopts):
    monkeypatch.setenv("PYTEST_ADDOPTS", addopts)
    test_real_browser_checks_are_collected(monkeypatch)


def test_chosen_files_only(suite, capsys):
    run = suite({"test_a.py": GOOD, "test_b.py": "def test_no():\n    assert False\n"})
    assert run("tests/test_a.py", "tests/test_a.py") == 0
    out = capsys.readouterr().out
    assert "собрано 2 " in out and "частей 1," in out and "--e2e" not in out


@pytest.mark.parametrize("args,reason", [
    (["--n", "0"], "нужна хотя бы одна часть"),
    (["tests/test_none.py"], "нет такого файла тестов: tests/test_none.py"),
    (["../outside.py"], "нет такого файла тестов: ../outside.py"),
    (["tests/e2e/test_page.py"], "проверки в браузере запускаются с --e2e"),
    (["--e2e", "tests/test_a.py"], "проверки в браузере запускаются с --e2e"),
])
def test_wrong_call_is_code_two(suite, capsys, tmp_path, args, reason):
    run = suite({"test_a.py": GOOD, "e2e/test_page.py": GOOD})
    (tmp_path / "outside.py").write_text(GOOD, encoding="utf-8")
    with pytest.raises(SystemExit) as stop:
        run(*args)
    assert stop.value.code == 2 and reason in capsys.readouterr().err


def test_split_keeps_every_file_once_and_balances():
    counts = Counter({"a": 1, "b": 1, "c": 1, "d": 10})
    parts = run_tests.split(counts, {"a": 100.0, "b": 60.0, "c": 50.0}, 2, False)
    assert parts == [["a", "d"], ["b", "c"]]  # 100 + 10 × 0,45 против 60 + 50
    assert run_tests.split(Counter({"a": 1}), {}, 6, False) == [["a"]]


def test_unreadable_times_are_reported_and_ignored(tmp_path, capsys):
    path = tmp_path / "times.json"
    assert run_tests.read_times(path) == {} and capsys.readouterr().out == ""
    path.write_text("[1]", encoding="utf-8")
    assert run_tests.read_times(path) == {}
    assert "длительности прошлого запуска не прочитаны" in capsys.readouterr().out
    path.write_text('{"tests/test_a.py": 2}', encoding="utf-8")
    assert run_tests.read_times(path) == {"tests/test_a.py": 2.0}


def test_leftover_and_read_only_folders(tmp_path, capsys):
    folder = tmp_path / "tmp"
    folder.mkdir()
    locked = folder / "object"
    locked.write_text("x", encoding="utf-8")
    locked.chmod(0o444)
    run_tests.remove_tree(folder)
    assert not folder.exists() and capsys.readouterr().out == ""
