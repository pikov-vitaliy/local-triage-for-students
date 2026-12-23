"""Ошибки обращения к модели и к OSV на английском (план dev42, пункт 144): каждый текст, который клиент кладёт в
LlmError, узнаётся при показе. Тексты берутся из кода модулей, поэтому новая ошибка без записи в SHOWN_TEXTS или без
перевода роняет тест. Русский текст в базе прежний. Данные выдуманы."""

from __future__ import annotations

import ast
import importlib
import re
import socket
from pathlib import Path
from typing import Any

import pytest

from app import i18n, llm_net, llm_ollama, osv
from app.db import QUESTION_UNKNOWN, UNKNOWN_AFTER_RESTART, UNKNOWN_BEFORE_RESUME, UNKNOWN_RESULT_NOTE
from app.executors import DROP_PAUSE_NOTE
from app.llm import SendNotAllowed, TYPE_NAMES, check_answer
from app.llm_chat import OWN_FORMAT_FAILED, ChatCompletionsClient
from app.prompts import check_verdict_answer
from app.run_errors import shown_error, stored_texts
from app.triage import (PARTIAL_NOTE, PAUSE_PROVIDER_NOTE, RETRY_ALSO_SILENT, RETRY_NO_ANSWER, pause_text)
from test_osv_note_shown import english, stored

CYR = re.compile(r"[А-Яа-яЁё]")
APP = Path(llm_net.__file__).parent
MODULES = sorted(p.stem for p in APP.glob("llm*.py")) + ["executors", "provider_keys"]
ERRORS = {"LlmError", "ResolveError", "SendNotAllowed", "PromptOverflowError", "ProfileBusy", "NotPublicAddress"}
FOR_THE_MODEL = {"check_fetch_url"}  # причина: отказ читает модель как ответ инструмента, оператору он не показывается
# подстановки, от которых зависит вид текста; прочие – «x1»
VALUES = {"tries": [" (1 попытка подряд)", " (3 попытки подряд)"], "action": ["выполнить поиск", "получить страницу"],
          "where": ["этот компьютер"], "known": ["адреса сервера в профиле не подтверждены"]}
# тексты, которые собирает функция: проверены вызовом в test_texts_built_by_functions
BUILT = {"message", "_one_line", "_cloud_text", "_server_error_message", "_length_text", "text.format"}


def shown(text: str) -> str:
    with i18n.use("en"):
        return shown_error(text)


def samples(node: ast.AST, module: Any) -> list[str] | None:
    """Виды текста по выражению из кода; None – текст собирает функция."""
    if isinstance(node, ast.Constant):
        return [str(node.value)]
    if isinstance(node, ast.JoinedStr):
        parts = [[v.value] if isinstance(v, ast.Constant) else inserted(v.value, module) for v in node.values]
    elif isinstance(node, ast.BinOp):
        parts = [samples(node.left, module) or ["x1"], samples(node.right, module) or ["x1"]]
    elif isinstance(node, ast.BoolOp):  # «why or …»: известны только виды, написанные в коде
        return [text for value in node.values for text in samples(value, module) or []] or None
    elif isinstance(node, ast.IfExp):
        return (samples(node.body, module) or ["x1"]) + (samples(node.orelse, module) or ["x1"])
    elif isinstance(node, ast.Name):
        value = getattr(module, node.id, None)
        return VALUES.get(node.id) or ([value] if isinstance(value, str) else None)
    elif isinstance(node, ast.Call) and ast.unparse(node.func).endswith("N_"):
        return samples(node.args[0], module)
    elif isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute) and node.func.attr == "format":
        base = samples(node.func.value, module)
        return base and [t.format(**{name: "x1" for name in i18n.placeholders(t)}) for t in base]
    else:
        return None
    out = [""]
    for part in parts:
        out = [head + tail for head in out for tail in part]
    return out


def inserted(node: ast.AST, module: Any) -> list[str]:
    if isinstance(node, ast.Call) and ast.unparse(node.func) == "_seconds":
        return ["5 с"]
    return samples(node, module) or ["x1"]


def error_texts(name: str, source: str, module: Any) -> tuple[list[tuple[str, str]], set[str]]:
    """(место и текст каждой ошибки модуля, чем собраны тексты без образца)."""
    found, built = [], set()

    def remarks(value: ast.AST) -> None:
        """Замечание к ответу модели – как его видит оператор: внутри «ответила не по формату»."""
        found.extend((f"{name}:{value.lineno}", f"Модель ответила не по формату: {text}.")
                     for text in samples(value, module) or [])

    def visit(node: ast.AST) -> None:
        if isinstance(node, ast.FunctionDef) and node.name in FOR_THE_MODEL:
            return
        if isinstance(node, ast.Assign) and ast.unparse(node.targets[0]) == "problems" and isinstance(node.value, ast.List):
            for item in node.value.elts:
                remarks(item)
        if isinstance(node, ast.Call) and ast.unparse(node.func) == "problems.append":
            remarks(node.args[0])
        if isinstance(node, ast.Call) and isinstance(node.func, ast.Name) and node.args:
            kind = node.func.id
            texts = [node.args[0]] if kind in ERRORS else [node.args[1]] if kind == "_resolve_error" else []
            for arg in texts + [k.value for k in node.keywords if k.arg == "note" and texts]:
                got = samples(arg, module)
                if got is None:
                    built.add(ast.unparse(arg.func) if isinstance(arg, ast.Call) else ast.unparse(arg))
                elif kind == "_resolve_error":
                    found.extend((f"{name}:{node.lineno}", str(llm_net._resolve_error("h.example", text, trust)))
                                 for text in got for trust in ("local", "lan", "external"))
                else:
                    found.extend((f"{name}:{node.lineno}", text) for text in got)
        for child in ast.iter_child_nodes(node):
            visit(child)

    visit(ast.parse(source))
    return found, built


def untranslated(found: list[tuple[str, str]]) -> list[tuple[str, str]]:
    return [(place, text) for place, text in found if CYR.search(shown(text)) or "{" in shown(text)]


def test_the_check_itself_sees_an_unknown_text():
    source = 'raise LlmError(f"Небывалая ошибка {code}.")\nraise LlmError(f"Модель не ответила: {why}.")\n'
    source += 'problems = [why or "небывалое замечание"]\n'
    found, _ = error_texts("sample", source, llm_net)
    assert [place for place, _text in untranslated(found)] == ["sample:1", "sample:3"] and len(found) == 3


def test_every_error_of_the_clients_is_shown_in_english():
    found, built = [], set()
    for name in [*MODULES, "prompts"]:
        module = importlib.import_module(f"app.{name}")
        texts, functions = error_texts(name, (APP / f"{name}.py").read_text(encoding="utf-8"), module)
        found += texts
        built |= functions
    assert len(found) >= 150, "ошибки клиентов в коде не найдены"
    assert untranslated(found) == []
    assert built <= BUILT, "новый способ собрать текст: добавьте вызов в test_texts_built_by_functions"


def test_every_template_is_recognised():
    """Каждый шаблон общего перечня узнаёт свой же текст и целиком переводится: ни один не перехватывает другой."""
    texts = stored_texts()
    assert len(texts) > 200
    for msgid in texts:
        text = msgid.format(**{name: "x1" for name in i18n.placeholders(msgid)}) if "{" in msgid else msgid
        assert not CYR.search(shown(text)) and "{" not in shown(text), (msgid, shown(text))


def test_texts_built_by_functions():
    texts = [llm_ollama._cloud_text("x:cloud")]
    for thinking in ("", "думаю"):
        for think in (True, False):
            texts.append(llm_ollama._length_text(4096, "", {"thinking": thinking}, think))
    for detail in ("out of memory", "does not support chat", "not found", "prompt is too long", "exit status 2", "other", ""):
        texts += [llm_ollama._server_error_message("Ollama вернула ошибку на /api/chat", detail),
                  llm_ollama._server_error_message("Ollama (http://127.0.0.1:11434) ответила ошибкой HTTP 500 на /api/tags",
                                                   detail)]
    client = ChatCompletionsClient("http://10.0.0.5:8080/v1")
    client.trust = "lan"
    target = client._target()
    texts += [str(client._transport_error(TimeoutError(), target, path, 5, True)) for path in ("/models", "/chat/completions")]
    for error in (ConnectionResetError(), OSError(113, "x"), OSError()):
        texts.append(f"Ollama не отвечает по адресу http://127.0.0.1:11434 (/api/ps): {llm_net._os_error_text(error)}.")
    assert len(texts) == 24
    assert [t for t in texts if CYR.search(shown(t))] == []


def test_format_remarks_are_shown_in_english():
    """Замечания к ответу модели внутри «ответила не по формату»: все типы полей и проверка вердикта по существу."""
    types = {f"f{i}": kind for i, kind in enumerate(TYPE_NAMES)}
    _, wrong = check_answer({**{key: {"a": [None]} for key in types}, "level": "x", "t": "-"}, ["gone"],
                            {"level": ["low", "high"]}, {**types, "t": "text"})
    # тип text у объекта – «нужен тип», у прочерка – «пусто»
    assert len(wrong) >= len(TYPE_NAMES), wrong
    remarks = wrong + check_verdict_answer({"verdict": "true_positive"})
    assert len(remarks) == len(wrong) + 4
    for start in ("Модель ответила не по формату", "Модель дважды ответила не по формату"):
        text = shown(f"{start}: {'; '.join(remarks)}.")
        assert not CYR.search(text), text
        assert 'the key "gone" is missing' in text and "list of objects" in text


@pytest.mark.parametrize("obj, required, enums, types, known", [
    ({}, ["verdict", "confidence"], {}, {}, 'the key "verdict" is missing; the key "confidence" is missing'),
    ({}, ["a", "b", "c"], {}, {}, 'the key "a" is missing; the key "b" is missing; the key "c" is missing'),
    ({"a": "x", "b": "y"}, [], {"a": ["да", "нет"], "b": ["low"]}, {},
     '"a": the value is not in the list (да, нет); "b": the value is not in the list (low)'),
    ({"a": "-", "b": "-"}, [], {}, {"a": "text", "b": "text"},
     '"a": empty - meaningful text is needed; "b": empty - meaningful text is needed'),
    ({"a": 1, "b": 2}, [], {}, {"a": "list[str]", "b": "list[str]"},
     '"a": the required type is "list of strings"; "b": the required type is "list of strings"'),
    ({"a": {}, "b": {}}, [], {}, {"a": "str", "b": "str"},
     '"a": the required type is "string"; "b": the required type is "string"'),
    ({"a": 1, "b": {}, "c": "-", "d": 1}, ["e"], {}, {"a": "list[str]", "b": "str", "c": "text", "d": "list[str]"},
     'the key "e" is missing; "a": the required type is "list of strings"; "b": the required type is "string"; '
     '"c": empty - meaningful text is needed; "d": the required type is "list of strings"')])
def test_several_remarks_of_one_kind_are_translated_one_by_one(obj, required, enums, types, known):
    """Шаблон одного замечания не накрывает весь список: «ключ» не тянется от первого замечания до последнего."""
    wrong = "; ".join(check_answer(obj, required, enums, types)[1])
    assert shown(f"Модель ответила не по формату: {wrong}.") == f"The model answered in the wrong format: {known}."
    twice = f"Модель дважды ответила не по формату: {wrong}."
    assert shown(twice) == f"The model answered in the wrong format twice: {known}."
    assert shown(twice + PARTIAL_NOTE) == f"The model answered in the wrong format twice: {known}.{shown(PARTIAL_NOTE)}"


REASON = "Нет ответа от сервера модели (https://api.example.com/v1) за 900 с на /chat/completions."
REASON_EN = "No answer from the model server (https://api.example.com/v1) within 900 s on /chat/completions."
PAID = "Сервер модели (https://api.example.com/v1) ответил HTTP 402 на /chat/completions: на счёте провайдера нет средств – " \
       "пополните баланс в личном кабинете."


@pytest.mark.parametrize("note", [UNKNOWN_RESULT_NOTE, UNKNOWN_AFTER_RESTART, UNKNOWN_BEFORE_RESUME, QUESTION_UNKNOWN])
def test_unknown_result_with_its_reason(note):
    """Предупреждение об оплате с причиной: «; » внутри самой фразы – не граница частей."""
    with i18n.use("en"):
        known = i18n.translate(note).strip()
    assert shown(f"{note} {REASON}") == f"{known} {REASON_EN}"
    silent = shown(f"{note} {REASON}{RETRY_ALSO_SILENT}")
    assert silent.startswith(f"{known} {REASON_EN} The automatic retry") and not CYR.search(silent)
    paid = shown(f"{note} {REASON}{RETRY_NO_ANSWER.format(error=PAID)}")
    assert paid.startswith(f"{known} {REASON_EN} The automatic retry") and "HTTP 402" in paid and not CYR.search(paid)
    # ответ сервера – только у повтора: первая ошибка не сливается с ним в один шаблон
    first = PAID.replace("402", "503").replace("на счёте провайдера нет средств – пополните баланс в личном кабинете",
                                               "сервер провайдера перегружен")
    both = shown(f"{note} {first}{RETRY_NO_ANSWER.format(error=PAID + ' Ответ сервера: top up')}")
    assert "HTTP 503" in both and both.endswith("Server answer: top up") and not CYR.search(both), both
    assert shown_error(f"{note} {REASON}") == f"{note} {REASON}", "русский интерфейс показывает сохранённое"


def test_error_with_a_pause_note():
    for text in (f"{REASON} {PAUSE_PROVIDER_NOTE}", REASON + PARTIAL_NOTE):
        assert shown(text).startswith(REASON_EN + " ") and not CYR.search(shown(text))
    for note in (PARTIAL_NOTE, RETRY_ALSO_SILENT):  # и ошибка, и приписка – целые фразы без подстановок
        text = shown(OWN_FORMAT_FAILED + note)
        assert text.startswith(shown(OWN_FORMAT_FAILED) + " ") and not CYR.search(text)
    with_answer = shown(f"{PAID} Ответ сервера: top up {PAUSE_PROVIDER_NOTE}")
    assert "Server answer: top up The run is paused" in with_answer and not CYR.search(with_answer)
    refused = SendNotAllowed(llm_net.EXTERNAL_OFF)
    assert not CYR.search(shown(pause_text(refused)))
    assert not CYR.search(shown(DROP_PAUSE_NOTE.format(drops=5, done=9, streak=3)))


def test_unknown_text_keeps_its_words():
    """Незнакомый текст остаётся как есть: короткие части ошибок (названия типов, «этот компьютер») в нём не ищутся."""
    text = "Своё число проверок: этот компьютер"
    assert shown(text) == text


@pytest.mark.parametrize("url", ["https://10.0.0.5", "http://osv.corp:8080", "http://host.docker.internal:8080"])
def test_osv_address_refusal_in_the_coverage_note(monkeypatch, url):
    """Отказ проверки адреса OSV_URL – в пометке покрытия, целиком на английском; до сети дело не доходит."""
    monkeypatch.setattr(llm_net, "_sleep", lambda s: None)
    monkeypatch.setenv("LLM_EXTERNAL", "1")
    answers: list[Any] = [socket.gaierror(socket.EAI_NONAME, "x"),
                          [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("192.168.7.7", 8080))]]
    seen = set()
    for answer in answers:
        def lookup(*args: Any, answer: Any = answer, **kw: Any) -> Any:
            if isinstance(answer, Exception):
                raise answer
            return answer
        monkeypatch.setattr(llm_net.socket, "getaddrinfo", lookup)
        got = osv.lookup(url, {"ecosystem": "npm", "component": "lib", "version": "1.0"})
        assert got["status"] == "error" and CYR.search(got["note"]), got
        for prefix in ("", "классификатор или тип артефакта отброшены: OSV ждёт groupId:artifactId; "):
            text = english(stored(prefix + got["note"]))
            assert not CYR.search(text) and "OSV query failed: " in text, text
        seen.add(got["note"])
    assert len(seen) == (2 if "docker" in url else 1)


def test_osv_busy_profile_in_the_coverage_note():
    from app.profile_gate import ProfileGate
    gate = ProfileGate()
    client = osv.make_client("https://api.osv.dev")
    client.gate = lambda: gate.read(0.01)
    with gate.write(1):
        got = osv.lookup("https://api.osv.dev", {"ecosystem": "npm", "component": "lib", "version": "1.0"}, client)
    assert got["status"] == "error" and "слишком долго правится" in got["note"]
    assert not CYR.search(english(stored(got["note"])))
