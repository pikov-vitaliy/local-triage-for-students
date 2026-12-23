"""Журнал PostgreSQL в Docker-установке – без текста запросов и подробностей ошибок (бэклог 134): служба базы запускается с теми же двумя
настройками, что и база учебного стенда. Проверяется то, что получит Docker, – разобранный `docker compose config`, со
всеми файлами-дополнениями. Окружение и файлы – во временной папке; контейнеры не создаются и не запускаются."""

from __future__ import annotations

import json
import os
import shutil
import subprocess
from pathlib import Path

import pytest
from db_support import _admin

ROOT = Path(__file__).resolve().parents[1]
DOCKER = shutil.which("docker")
EXPECTED = {"log_min_error_statement": "panic", "log_error_verbosity": "terse"}
OWN_PREFIXES = ("TRIAGE_", "POSTGRES_", "PG", "DB_", "COMPOSE_", "OLLAMA_", "REPOS_", "TRUSTED_HOSTS")
OVERLAYS = {"основной файл": [], "видеокарта": ["docker-compose.gpu.yml"], "сеть": ["docker-compose.lan.yml"],
            "разработка": ["docker-compose.dev.yml"], "демо-ВМ": ["deploy/vm/guest/docker-compose.vm.yml"],
            "сеть и видеокарта": ["docker-compose.lan.yml", "docker-compose.gpu.yml"]}


def server_settings(command: list[str] | None) -> dict[str, str]:
    """Настройки сервера из команды службы: пары «-c имя=значение»; у повторённой действует последняя, как в PostgreSQL.
    Команда целиком состоит из таких пар: с незавершённой или лишней частью сервер не запустится – ValueError."""
    command = list(command or [])
    if not command or not (command[0] == "postgres" or command[0].startswith("-")):  # иначе образ запустит не сервер
        return {}
    words = command[1:] if command[0] == "postgres" else command
    flags, pairs = words[::2], words[1::2]
    if len(flags) != len(pairs) or set(flags) - {"-c"} or not all("=" in pair for pair in pairs):
        raise ValueError(f"команда сервера – не пары «-c имя=значение»: {command}")
    return dict(pair.split("=", 1) for pair in pairs)


def compose_config(folder: Path, files: list[str], main_text: str | None = None) -> dict:
    """Разобранная конфигурация из копии файлов в отдельной папке: .env репозитория и окружение процесса не участвуют."""
    names = ["docker-compose.yml", *files]
    for name in names:
        shutil.copyfile(ROOT / name, folder / Path(name).name)
    if main_text is not None:
        (folder / "docker-compose.yml").write_text(main_text, encoding="utf-8", newline="\n")
    (folder / "test.env").write_text("POSTGRES_PASSWORD=synthetic\nTRIAGE_LAN_ADDR=192.0.2.10\n", encoding="utf-8")
    env = {k: v for k, v in os.environ.items() if not k.upper().startswith(OWN_PREFIXES)}
    out = subprocess.run([str(DOCKER), "compose", "-p", "local-triage-config-test", "--env-file", str(folder / "test.env"),
                          *(part for name in names for part in ("-f", str(folder / Path(name).name))),
                          "config", "--format", "json"],
                         cwd=folder, env=env, capture_output=True, text=True, encoding="utf-8", timeout=60)
    assert out.returncode == 0, out.stderr
    return json.loads(out.stdout)["services"]


# причина: разобрать файлы Compose без docker нечем
@pytest.mark.skipif(not DOCKER, reason="нет Docker")
@pytest.mark.parametrize("files", OVERLAYS.values(), ids=OVERLAYS.keys())
def test_database_service_logs_neither_statements_nor_details(tmp_path: Path, files: list[str]):
    services = compose_config(tmp_path, files)
    assert server_settings(services["db"].get("command")) == EXPECTED
    assert services["db"]["volumes"][0]["target"] == "/var/lib/postgresql/data", "том базы прежний"


# причина: разобрать файлы Compose без docker нечем
@pytest.mark.skipif(not DOCKER, reason="нет Docker")
@pytest.mark.parametrize("lost", ['"-c", "log_min_error_statement=panic"', '"-c", "log_error_verbosity=terse"'])
def test_check_notices_a_lost_setting(tmp_path: Path, lost: str):
    """Проверка самой проверки: без любой из двух настроек разобранная конфигурация уже не та."""
    text = (ROOT / "docker-compose.yml").read_text(encoding="utf-8")
    assert text.count(lost) == 1
    broken = text.replace(", " + lost, "", 1)
    assert broken != text
    command = compose_config(tmp_path, [], broken)["db"]["command"]
    assert server_settings(command) != EXPECTED and len(server_settings(command)) == 1


def test_server_settings_reads_the_command_as_the_server_does():
    assert server_settings(None) == {} == server_settings(["sh", "-c", "log_error_verbosity=terse"])
    assert server_settings(["-c", "log_error_verbosity=terse"]) == {"log_error_verbosity": "terse"}, "postgres добавит образ"
    assert server_settings(["postgres", "-c", "a=1", "-c", "a=2"]) == {"a": "2"}


@pytest.mark.parametrize("extra", [["-c"], ["-c", "log_statement"], ["-c", "-c", "a=1"], ["log_statement=all"], ["--single", "a=1"]])
def test_command_the_server_would_refuse_is_not_accepted(extra: list[str]):
    """Обе настройки на месте, но команда с незавершённой или лишней частью: PostgreSQL 17 с «-c» в конце не запускается."""
    good = ["postgres", *(word for name, value in EXPECTED.items() for word in ("-c", f"{name}={value}"))]
    assert server_settings(good) == EXPECTED
    with pytest.raises(ValueError, match="не пары «-c имя=значение»"):
        server_settings([*good, *extra])


def test_postgresql_accepts_both_settings():
    """Имена и значения настоящие: с опечаткой контейнер базы не запустился бы. Проверяет тестовый сервер, в своей транзакции."""
    connection = _admin()
    with connection.transaction(force_rollback=True):
        for name, value in EXPECTED.items():
            connection.execute(f"SET LOCAL {name} = {value}")
            assert connection.execute(f"SHOW {name}").fetchone()[0] == value
