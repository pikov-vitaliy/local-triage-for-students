"""Что новые ветки клиента своего сервера (план dev40, раздел 4.1) не трогают: внешние провайдеры, Messages API и
OSV (раздел 6.6 и 6.2 плана). Сырые байты тела POST внешних чат-завершений (chat_json, probe, chat_turn) и хода
Messages API, порядок путей (без GET /models перед отправкой), 502 у внешнего провайдера – один POST и «результат
неизвестен»; тексты ошибок Messages API в сети организации и OSV; тело chat_turn и ход исследования одной строки у
профиля этого компьютера. Эталоны сняты на 0.10.0.dev39 до правки клиента: синтетический текст с кириллицей,
кавычками, переводом строки и обратной косой чертой проверяет порядок полей, разделители и экранирование – сравнение
разобранных значений этого не доказывает. Данные выдуманы."""

from __future__ import annotations

import json
import re
import socket
import sys
from contextlib import contextmanager
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).parent))

from app.db import UNKNOWN_RESULT_NOTE  # noqa: E402
from app.llm import LlmError, outcome_unknown  # noqa: E402
from app.llm_chat import ChatCompletionsClient  # noqa: E402
from app.llm_messages import MessagesClient  # noqa: E402
from app.osv import make_client as osv_client  # noqa: E402
from fake_chat_api import FakeChatApi  # noqa: E402
from fake_messages_api import FakeMessagesApi  # noqa: E402
from fake_ollama import verdict_answer  # noqa: E402
from test_external_code_mark import external_loopback, mark  # noqa: E402, F401
from test_lan_0912 import lan_loopback  # noqa: E402, F401
from test_providers_chat_ui import post as post_profile  # noqa: E402
from test_web import ORIGIN, prepared, start_run, wait_run, web  # noqa: E402, F401

KEY = "sk-wire-test-0123456789"
MESSAGES = [{"role": "system", "content": "Ответь объектом JSON по правилам."},
            {"role": "user", "content": 'Находка 90001: строка «пароль» = "demo"\n\tпуть src\\demo\\file.c – проверь.'}]
FIELDS = {"verdict": "вердикт", "why": "почему"}
REQUIRED = ["verdict", "why"]
ENUMS = {"verdict": ["true_positive", "false_positive", "uncertain"]}
GOOD = {"verdict": "false_positive", "why": "значение – константа"}
# 502 с кодом, по которому свой сервер откатывает формат (ADR-0159): у внешнего профиля – прежний путь dev39
STRUCTURED_502 = ("http", 502, {"error": {"type": "structured_output_failed", "message": "upstream"}})
TOOLS = [{"type": "function", "function": {
    "name": "search", "description": "Поиск по открытым источникам",
    "parameters": {"type": "object", "properties": {"query": {"type": "string"}}, "required": ["query"]}}}]

# Тела запросов и порядок путей 0.10.0.dev39 – байт в байт (UTF-8); research_paths – пути хода исследования
WIRE: dict[str, str] = {
    "chat_json": (
        '{"model": "flash-model", "messages": [{"role": "system", "content": "Ответь объектом JSON '
        'по правилам."}, {"role": "user", "content": "Находка 90001: строка «пароль» = \\"demo\\"\\n\\t'
        'путь src\\\\demo\\\\file.c – проверь."}], "stream": false, "max_tokens": 8192, "response_forma'
        't": {"type": "json_object"}, "thinking": {"type": "disabled"}}'
    ),
    "chat_json_schema": (
        '{"model": "flash-model", "messages": [{"role": "system", "content": "Ответь объектом JSON '
        'по правилам."}, {"role": "user", "content": "Находка 90001: строка «пароль» = \\"demo\\"\\n\\t'
        'путь src\\\\demo\\\\file.c – проверь."}], "stream": false, "max_tokens": 4096, "response_forma'
        't": {"type": "json_schema", "json_schema": {"name": "answer", "schema": {"type": "object",'
        ' "properties": {"verdict": {"type": "string", "enum": ["true_positive", "false_positive", '
        '"uncertain"]}, "why": {"type": "string"}}, "required": ["verdict", "why"], "additionalProp'
        'erties": false}}}, "reasoning_effort": "high"}'
    ),
    "probe": (
        '{"model": "flash-model", "messages": [{"role": "user", "content": "Ответь объектом JSON {\\'
        '"ok\\": true}."}], "stream": false, "max_tokens": 2048, "response_format": {"type": "json_o'
        'bject"}, "thinking": {"type": "disabled"}}'
    ),
    "chat_turn": (
        '{"model": "flash-model", "messages": [{"role": "system", "content": "Ответь объектом JSON '
        'по правилам."}, {"role": "user", "content": "Находка 90001: строка «пароль» = \\"demo\\"\\n\\t'
        'путь src\\\\demo\\\\file.c – проверь."}], "stream": false, "max_tokens": 8192, "tools": [{"typ'
        'e": "function", "function": {"name": "search", "description": "Поиск по открытым источника'
        'м", "parameters": {"type": "object", "properties": {"query": {"type": "string"}}, "require'
        'd": ["query"]}}}], "tool_choice": "auto"}'
    ),
    "messages_json": (
        '{"model": "test-model", "max_tokens": 8192, "messages": [{"role": "user", "content": [{"ty'
        'pe": "text", "text": "Находка 90001: строка «пароль» = \\"demo\\"\\n\\tпуть src\\\\demo\\\\file.c '
        '– проверь."}]}], "system": "Ответь объектом JSON по правилам.", "tools": [{"name": "answer'
        '", "description": "Ответ по правилам системного сообщения: один объект с полями verdict, w'
        'hy", "input_schema": {"type": "object", "properties": {"verdict": {"type": "string", "enum'
        '": ["true_positive", "false_positive", "uncertain"]}, "why": {"type": "string"}}, "require'
        'd": ["verdict", "why"], "additionalProperties": false}}], "tool_choice": {"type": "tool", '
        '"name": "answer"}}'
    ),
    "messages_turn": (
        '{"model": "test-model", "max_tokens": 8192, "messages": [{"role": "user", "content": [{"ty'
        'pe": "text", "text": "Находка 90001: строка «пароль» = \\"demo\\"\\n\\tпуть src\\\\demo\\\\file.c '
        '– проверь."}]}], "system": "Ответь объектом JSON по правилам.", "tools": [{"name": "search'
        '", "description": "Поиск по открытым источникам", "input_schema": {"type": "object", "prop'
        'erties": {"query": {"type": "string"}}, "required": ["query"]}}], "tool_choice": {"type": '
        '"auto"}}'
    ),
    "local_chat_turn": (
        '{"model": "test-model", "messages": [{"role": "system", "content": "Ответь объектом JSON п'
        'о правилам."}, {"role": "user", "content": "Находка 90001: строка «пароль» = \\"demo\\"\\n\\tп'
        'уть src\\\\demo\\\\file.c – проверь."}], "stream": false, "max_tokens": 8192, "tools": [{"type'
        '": "function", "function": {"name": "search", "description": "Поиск по открытым источникам'
        '", "parameters": {"type": "object", "properties": {"query": {"type": "string"}}, "required'
        '": ["query"]}}}], "tool_choice": "auto", "thinking": {"type": "disabled"}, "reasoning_effo'
        'rt": "low"}'
    ),
    "chat_json_format_retry": (
        '{"model": "flash-model", "messages": [{"role": "system", "content": "Ответь объектом JSON '
        'по правилам."}, {"role": "user", "content": "Находка 90001: строка «пароль» = \\"demo\\"\\n\\t'
        'путь src\\\\demo\\\\file.c – проверь."}, {"role": "assistant", "content": "не JSON вовсе"}, {"'
        'role": "user", "content": "Предыдущий ответ не принят: в ответе нет объекта JSON. Ответь з'
        'аново: только один объект JSON, без Markdown и без текста до и после него. Ключи: verdict,'
        ' why. Допустимые значения: verdict – true_positive, false_positive, uncertain."}], "stream'
        '": false, "max_tokens": 8192, "response_format": {"type": "json_object"}, "thinking": {"ty'
        'pe": "disabled"}}'
    ),
    "research_paths": (
        '["/v1/chat/completions", "/v1/tools/search", "/v1/chat/completions", "/v1/chat/completions'
        '"]'
    ),
}


def _wire(key: str, raw: bytes) -> None:
    assert raw == WIRE[key].encode("utf-8"), f"{key}: {raw.decode('utf-8', 'replace')}"


def chat_client(url: str, **kw) -> ChatCompletionsClient:
    client = ChatCompletionsClient(url, timeout=30)
    client.sleep = lambda _s: None
    for k, v in kw.items():
        setattr(client, k, v)
    return client


def messages_client(url: str, **kw) -> MessagesClient:
    client = MessagesClient(url, timeout=30)
    client.sleep = lambda _s: None
    client.auth = lambda: {"x-api-key": KEY}
    for k, v in kw.items():
        setattr(client, k, v)
    return client


@contextmanager
def silent_port():
    """Порт, который принимает соединение и не отвечает: «нет ответа за N»."""
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        s.listen(8)
        yield s.getsockname()[1]


# ============================================================================ внешние провайдеры – байт в байт

def test_external_chat_completions_bodies_are_byte_for_byte(external_loopback):  # noqa: F811
    with FakeChatApi(tls=True) as server:
        server.answers += [GOOD, GOOD, {"ok": True}, ("message", {"role": "assistant", "content": "готово"}, "stop")]
        chat_client(server.url, thinking="disabled").chat_json("flash-model", MESSAGES, FIELDS, REQUIRED, ENUMS)
        chat_client(server.url, response_mode="json_schema", effort="high", max_output=4096).chat_json(
            "flash-model", MESSAGES, FIELDS, REQUIRED, ENUMS)
        chat_client(server.url, thinking="disabled", max_output=2048).probe("flash-model")
        chat_client(server.url).chat_turn("flash-model", MESSAGES, tools=TOOLS)
        assert server.paths() == [server.prefix + "/chat/completions"] * 4, "без GET /models перед отправкой"
        for key, request in zip(("chat_json", "chat_json_schema", "probe", "chat_turn"), server.requests):
            _wire(key, request["raw"])


def test_external_messages_api_bodies_are_byte_for_byte(external_loopback):  # noqa: F811
    with FakeMessagesApi(tls=True) as server:
        server.answers += [GOOD, ("tools", [("search", {"query": "demo 1.0"})])]
        client = messages_client(server.url)
        assert client.trust == "external"
        client.chat_json("test-model", MESSAGES, FIELDS, REQUIRED, ENUMS)
        client.chat_turn("test-model", MESSAGES, tools=TOOLS)
        assert server.paths() == [server.prefix + "/messages"] * 2 and server.violations == []
        for key, request in zip(("messages_json", "messages_turn"), server.requests):
            _wire(key, request["raw"])


def test_external_502_is_one_post_with_unknown_result(external_loopback):  # noqa: F811
    """502 с кодом structured_output_failed (как у Strata): у внешнего профиля отката формата нет – один POST,
    «результат неизвестен», код ответа клиент не читает."""
    with FakeChatApi(tls=True) as server:
        server.answers.append(STRUCTURED_502)
        with pytest.raises(LlmError) as info:
            chat_client(server.url).chat_json("flash-model", MESSAGES, FIELDS, REQUIRED, ENUMS)
        assert server.paths() == [server.prefix + "/chat/completions"]
        assert outcome_unknown(info.value) and info.value.status == 502 and info.value.reason is None
        assert info.value.error_code == "" and not getattr(info.value, "stats_partial", None)
        assert str(info.value) == (f"Сервер модели ({server.url}) ответил HTTP 502 на /chat/completions: сбой шлюза "
                                   "провайдера. Ответ сервера: upstream")


def test_external_retries_keep_paths_and_bodies(external_loopback):  # noqa: F811
    """Повтор после 503 – то же тело; повтор не по формату – прежний ответ и перечень ошибок; GET /models нет."""
    with FakeChatApi(tls=True) as server:
        server.answers += [("http", 503, {"error": {"message": "busy"}}), GOOD, "не JSON вовсе", GOOD]
        client = chat_client(server.url, thinking="disabled")
        assert client.chat_json("flash-model", MESSAGES, FIELDS, REQUIRED, ENUMS)[0] == GOOD
        assert client.chat_json("flash-model", MESSAGES, FIELDS, REQUIRED, ENUMS)[0] == GOOD
        assert server.paths() == [server.prefix + "/chat/completions"] * 4
        raws = [r["raw"] for r in server.requests]
        _wire("chat_json", raws[0])
        _wire("chat_json", raws[1])
        _wire("chat_json", raws[2])
        _wire("chat_json_format_retry", raws[3])


@pytest.mark.parametrize("status", [400, 403, 503])
def test_external_error_texts_are_unchanged(external_loopback, status):  # noqa: F811
    with FakeChatApi(tls=True) as server:
        server.answers += [("http", status, {"error": {"message": "nope"}})] * 2
        with pytest.raises(LlmError) as info:
            chat_client(server.url).chat_json("flash-model", MESSAGES, FIELDS, REQUIRED, ENUMS)
        assert str(info.value) == (f"Сервер модели ({server.url}) ответил HTTP {status} на /chat/completions: "
                                   f"{LAN_TEXTS[status]}. Ответ сервера: nope")
        assert server.paths() == [server.prefix + "/chat/completions"] * (2 if status == 503 else 1)
        assert getattr(info.value, "server_unavailable", False) is False


@pytest.mark.parametrize("retry_on_drop", [False, True])
def test_external_run_keeps_the_dev39_502_path(web, external_loopback, retry_on_drop):  # noqa: F811
    """Прогон на внешнем профиле с форматом json_object: 502 (с кодом structured_output_failed, как у Strata) –
    «результат неизвестен», без повтора; с «Повторять после обрыва» – второй POST с тем же телом байт в байт и тем же
    response_format (ADR-0107), без отката формата своего сервера."""
    db = web.app.state.db
    with FakeChatApi(tls=True, models=["flash-model"]) as fake:
        pid = prepared(web)
        fields = {"name": "Внешний", "trust": "external", "base_url": fake.url, "default_model": "flash-model",
                  "thinking": "disabled", "max_output": "4096", "action": "save"}
        if retry_on_drop:
            fields["retry_on_drop"] = "1"
        assert post_profile(web, "/settings/providers/new", **fields).status_code == 303
        profile = next(p for p in db.list_providers() if p["name"] == "Внешний")
        assert "ok=external_marked" in mark(web, pid).headers["location"]
        r = web.client.post(f"/projects/{pid}/provider", headers=ORIGIN, follow_redirects=False,
                            data={"provider_id": str(profile["id"])})
        assert r.status_code == 303, r.text[:500]
        total = len(db.sast_queue(pid, "all"))
        fake.answers += [STRUCTURED_502] * (2 if retry_on_drop else 1)
        fake.default_answer = verdict_answer("false_positive")
        run = wait_run(web, start_run(web, pid, model="flash-model"))
        first = db._all("SELECT * FROM run_items WHERE run_id = ? ORDER BY seq", (run["id"],))[0]
        assert first["state"] == "error" and first["error"].startswith(UNKNOWN_RESULT_NOTE), first["error"]
        assert "«без формата»" not in first["error"]
        chats = fake.chats()
        assert len(chats) == total + (1 if retry_on_drop else 0)
        assert not [p for p in fake.paths() if p.endswith("/models")][1:], "GET /models – только на старте прогона"
        if retry_on_drop:
            raws = [r["raw"] for r in fake.requests if r["path"].endswith("/chat/completions")]
            assert raws[0] == raws[1] and chats[1]["response_format"] == {"type": "json_object"}
        else:
            assert chats[0]["response_format"] == {"type": "json_object"}
        from app import i18n, run_errors
        with i18n.use("en"):  # причина: требование изменилось (план dev42, пункт 144) – перевод и у внешнего провайдера
            shown = run_errors.shown_error(first["error"])
            assert "HTTP 502" in shown and "provider gateway failure" in shown and not re.search("[А-Яа-яЁё]", shown)


# ============================================================================ Messages API в сети и OSV – тексты dev39

LAN_TEXTS = {
    400: "запрос не принят (неверный формат)",
    403: "доступ запрещён – проверьте ключ и права в личном кабинете",
    503: "сервер провайдера перегружен",
}


@pytest.mark.parametrize("status", sorted(LAN_TEXTS))
def test_messages_lan_errors_keep_dev39_texts(lan_loopback, status):  # noqa: F811
    with FakeMessagesApi() as server:
        server.answers += [("http", status, {"type": "error", "error": {"type": "x", "message": "nope"}})] * 2
        client = messages_client(server.url, trust="lan", confirmed=("127.0.0.1",))
        with pytest.raises(LlmError) as info:
            client.chat_json("test-model", MESSAGES, FIELDS, REQUIRED, ENUMS)
        assert str(info.value) == (f"Сервер модели ({server.url}) ответил HTTP {status} на /messages: "
                                   f"{LAN_TEXTS[status]}. Ответ сервера: nope")
        assert info.value.error_code == "", "код ответа читают только ветки своего сервера"
        assert not [p for p in server.paths() if p.endswith("/models")], "перед отправкой нет GET /models"
        assert len(server.paths()) == (2 if status == 503 else 1)


def test_messages_lan_timeout_keeps_dev39_text(lan_loopback):  # noqa: F811
    with silent_port() as port:
        base = f"http://127.0.0.1:{port}/v1"
        client = messages_client(base, trust="lan", confirmed=("127.0.0.1",), timeout=1)
        with pytest.raises(LlmError) as info:
            client.chat_json("test-model", MESSAGES, FIELDS, REQUIRED, ENUMS)
    assert re.fullmatch(rf"Нет ответа от сервера модели \({re.escape(base)}\) за [0-9,]+ с на /messages\.",
                        str(info.value)), str(info.value)


@pytest.mark.parametrize("status", sorted(LAN_TEXTS))
def test_osv_errors_keep_dev39_texts(status):
    with FakeChatApi() as server:
        root = server.url[:-len(server.prefix)]
        server.osv_answers.append(("http", status, {"error": {"message": "nope", "code": "bad-host"}}))
        client = osv_client(root)
        with pytest.raises(LlmError) as info:
            client.post_json("/v1/query", {"package": {"name": "demo", "ecosystem": "npm"}, "version": "1.0.0"}, 10)
        assert str(info.value) == (f"Сервер модели ({root}) ответил HTTP {status} на /v1/query: {LAN_TEXTS[status]}. "
                                   "Ответ сервера: nope")
        assert info.value.error_code == ""
        assert server.paths() == ["/v1/query"]


def test_osv_timeout_keeps_dev39_text():
    with silent_port() as port:
        root = f"http://127.0.0.1:{port}"
        with pytest.raises(LlmError) as info:
            osv_client(root).post_json("/v1/query", {"package": {"name": "demo", "ecosystem": "npm"}}, 1)
    assert str(info.value) == f"Нет ответа от сервера модели ({root}) за 1 с на /v1/query."


# ============================================================================ этот компьютер: исследование не меняется

def test_local_chat_turn_body_and_paths_are_unchanged():
    with FakeChatApi() as server:
        server.answers.append(("message", {"role": "assistant", "content": "готово"}, "stop"))
        chat_client(server.url, trust="local", thinking="disabled", effort="low").chat_turn(
            "test-model", MESSAGES, tools=TOOLS)
        assert server.paths() == [server.prefix + "/chat/completions"], "без GET /models перед ходом"
        _wire("local_chat_turn", server.requests[0]["raw"])


def test_local_research_row_walks_the_same_paths(web):  # noqa: F811
    from test_sca_research_net import good_row, manifest_rows, runner_for
    from test_sca_research_net import start_run as research_run
    with FakeChatApi(models=["flash-model"]) as fake:
        _pid, task, _consent, run = research_run(web, fake)
        rows = manifest_rows(web, task)
        fake.answers += [
            ("message", {"role": "assistant", "content": "", "tool_calls": [{"id": "c1", "type": "function", "function": {
                "name": "search", "arguments": json.dumps({"query": "example-parser advisory"})}}]}, "tool_calls"),
            ("message", {"role": "assistant", "content": json.dumps(good_row(rows[0], task), ensure_ascii=False)},
             "stop"),
            ("message", {"role": "assistant", "content": json.dumps(good_row(rows[1], task), ensure_ascii=False)},
             "stop"),
        ]
        runner_for(web).run(run["id"])
        assert web.app.state.db.research_run(run["id"])["state"] == "done"
        _wire("research_paths", json.dumps(fake.paths()).encode("utf-8"))


def test_external_timeout_and_drop_keep_the_dev39_error_group():
    """Нет ответа за срок и обрыв связи до отправки у внешнего провайдера – группа «прочие ошибки», как в dev39:
    признаки группы «модель недоступна» для этих текстов (ADR-0159) действуют только у своего сервера (ревью кода,
    круг 2)."""
    from app import run_errors
    client = chat_client("https://api.example.test/v1")
    target = client._target()
    texts = [str(client._transport_error(error, target, "/chat/completions", 600, False))
             for error in (TimeoutError(), ConnectionResetError())]
    assert texts[0].startswith("Нет ответа от сервера модели") and texts[1].startswith("Связь с сервером модели")
    for text in texts:
        assert run_errors.error_group(text) == "other" and run_errors.error_label(text) == "ошибка разбора"
        assert run_errors.error_reason(text) == "сбой разбора"
    grouped = run_errors.group_run_errors([{"hub_id": "90001", "error": text, "finding_id": 1, "rule": "r",
                                            "retryable": True} for text in texts], 7)
    assert {g["key"]: g["count"] for g in grouped["groups"]} == {"format": 0, "unavailable": 0, "other": 2,
                                                                 "unknown": 0}


def test_external_models_list_has_no_window(external_loopback):  # noqa: F811
    """Окно модели из /models (context_length) берёт только свой сервер; у внешнего провайдера – как в dev39."""
    with FakeChatApi(tls=True) as server:
        server.context_length = 65536
        assert {m["context_length"] for m in chat_client(server.url).list_models()} == {None}


def test_external_error_texts_are_shown_in_english():
    """Ошибка внешнего провайдера переводится целиком вместе с подсказкой паузы и пометкой о неполных замерах; ответ
    сервера – как пришёл. Причина: требование изменилось (план dev42, пункт 144), прежде эти тексты оставались
    русскими."""
    from app import i18n, run_errors
    from app.triage import PARTIAL_NOTE, PAUSE_PROVIDER_NOTE
    base = "https://api.example.test/v1"
    bare = f"Сервер модели ({base}) ответил HTTP 502 на /chat/completions: сбой шлюза провайдера. Ответ сервера: upstream"
    plain = f"Сервер модели ({base}) ответил HTTP 503 на /chat/completions: сервер провайдера перегружен."
    bare_en = f"The model server ({base}) answered HTTP 502 to /chat/completions: provider gateway failure. Server answer: upstream"
    plain_en = f"The model server ({base}) answered HTTP 503 to /chat/completions: the provider server is overloaded."
    with i18n.use("en"):
        assert run_errors.shown_error(bare) == bare_en
        assert run_errors.shown_error(plain) == plain_en
        assert (run_errors.shown_error(f"{plain} {PAUSE_PROVIDER_NOTE}")
                == f"{plain_en} {i18n.translate(PAUSE_PROVIDER_NOTE)}")
        assert run_errors.shown_error(bare + PARTIAL_NOTE) == bare_en + i18n.translate(PARTIAL_NOTE)
