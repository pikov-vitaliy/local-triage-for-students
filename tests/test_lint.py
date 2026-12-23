"""Целевой lint ruff (ruff.toml; бэклог п. 24 и 127) прогоняется вместе с тестами: обязательный набор правил для app, tests,
scripts и deploy должен быть чистым, остальные папки – тоже, кроме исключённых поимённо. Без ruff в окружении тест падает,
а не пропускается."""
from __future__ import annotations

import importlib.util
import subprocess
import sys
import tomllib
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
REQUIRED = ["app", "tests", "scripts", "deploy"]


def ruff(*args: str, text: str | None = None) -> subprocess.CompletedProcess:
    assert importlib.util.find_spec("ruff") is not None, \
        "ruff не установлен – lint обязателен: .venv\\Scripts\\python -m pip install -r requirements-dev.txt"
    return subprocess.run([sys.executable, "-m", "ruff", "check", "--no-cache", *args], cwd=ROOT, input=text,
                          capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=300)


@pytest.mark.parametrize("paths", [REQUIRED, ["."]], ids=["обязательные папки", "весь репозиторий"])
def test_targeted_lint_is_clean(paths):
    result = ruff(*paths, "--output-format", "concise")
    assert result.returncode == 0, "ruff нашёл замечания по обязательному набору (ruff.toml):\n" + \
        (result.stdout or "") + (result.stderr or "")


def test_deploy_scripts_are_really_checked():
    """Папка могла бы быть «чистой» и потому, что ruff её пропускает."""
    result = ruff(*REQUIRED, "--show-files")
    assert result.returncode == 0, result.stderr
    seen = {Path(line).resolve().relative_to(ROOT).as_posix() for line in result.stdout.splitlines() if line.strip()}
    own = {p.relative_to(ROOT).as_posix() for p in (ROOT / "deploy").rglob("*.py") if "__pycache__" not in p.parts}
    assert own and own <= seen, sorted(own - seen)
    unused = "def run():\n    started = 1\n"
    for name in ("app", "tests", "scripts", "deploy/vm"):
        bad = ruff("--stdin-filename", f"{name}/sample.py", "--output-format", "concise", "-", text=unused)
        assert bad.returncode == 1 and "F841" in bad.stdout, (name, bad.stdout, bad.stderr)


def test_lint_exclusions_name_existing_audit_scripts():
    """Исключения – файлы, а не папки и не маски: новый сценарий рядом проверяется."""
    config = tomllib.loads((ROOT / "ruff.toml").read_text(encoding="utf-8"))
    assert "exclude" not in config and "exclude" not in config["lint"], "список исключений один – extend-exclude"
    assert config["extend-exclude"] == [
        "docs/codex/audits/2026-10-15/build-report.py",
        "docs/codex/audits/2026-10-16/reverify.py",
        "docs/codex/audits/2026-10-21/reproduce.py",
        "docs/kimi/audits/2026-10-28/reproduce.py",
    ]
    # в публичном снимке папок с протоколами аудитов нет (scripts/public_snapshot.py)
    assert not [name for name in config["extend-exclude"]
                if (ROOT / name).parents[2].is_dir() and not (ROOT / name).is_file()]
