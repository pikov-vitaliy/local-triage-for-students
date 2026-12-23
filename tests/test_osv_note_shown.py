"""Диагностики на двух языках (план dev42, пункт 144): пометка приложения об исходе OSV в покрытии источников и ошибки
проверки адреса Ollama. Русский текст хранится прежним, перевод – при показе; шаблоны сверяются с настоящими текстами
app/osv.py, llm_chat и llm_net, поэтому новая формулировка без перевода роняет тест. Данные выдуманы."""

from __future__ import annotations

import html
import http.client
import re
import socket
import sys
from pathlib import Path
from urllib.parse import quote

import pytest

sys.path.insert(0, str(Path(__file__).parent))

from app import i18n, llm_net, llm_ollama, osv
from app.llm import LlmError
from app.llm_http import _TooLarge
from app.llm_ollama import OllamaClient
from app.osv_texts import coverage_note
from app.run_errors import shown_error
from app.sca_research_net import apply_osv_outcome
from fake_chat_api import FakeChatApi
from test_sca_research_net import (_answer, good_row, make_profile, manifest_rows, npm_project, osv_base,
                                   runner_for, start_run)
from test_web import ORIGIN, web  # noqa: F401 – причина: фикстуры pytest

CYR = re.compile(r"[А-Яа-яЁё]")
ROW = {"ecosystem": "Maven", "component": "org.example:lib", "version": "1.0"}
MAVEN = "классификатор или тип артефакта отброшены: OSV ждёт groupId:artifactId"


def stored(note: str, status: str = "error", own: str = "") -> str:
    """Текст, который приложение кладёт в покрытие OSV (apply_osv_outcome)."""
    answer = {"research_coverage": [{"source": "OSV", "purpose": "vulnerabilities", "note": own}]}
    return apply_osv_outcome(answer, ROW, {"status": status, "note": note}, "2026-01-02")["research_coverage"][0]["note"]


def english(text: str) -> str:
    with i18n.use("en"):
        return coverage_note(text)


def test_mark_in_both_languages_and_the_own_comment_untouched():
    text = stored("запрос OSV не удался: Нет ответа от сервера модели (https://api.osv.dev) за 10 с на /v1/query.",
                  own="Проверено вручную; данные за май")
    assert text == ("Проверено вручную; данные за май; по данным приложения: ответ OSV – error (запрос OSV не удался: Нет "
                    "ответа от сервера модели (https://api.osv.dev) за 10 с на /v1/query.)")
    assert coverage_note(text) == text, "русский интерфейс показывает сохранённое"
    assert english(text) == ("Проверено вручную; данные за май; according to the application: OSV answer - error (OSV "
                             "query failed: No answer from the model server (https://api.osv.dev) within 10 s on "
                             "/v1/query.)")
    assert english(stored("")) == "according to the application: OSV answer - error"
    for other in ("", None, "Обычный комментарий модели", "по данным приложения: ответ OSV – неизвестно что"):
        assert english(other) == (other or "")


def client_errors() -> list[LlmError]:
    """Настоящие тексты клиента OSV: каждая ветка ошибок транспорта и ответа."""
    client = osv.make_client("https://api.osv.dev")
    target = client._target()
    transport = [TimeoutError(), _TooLarge("x"), ConnectionRefusedError(), ConnectionResetError(),
                 http.client.BadStatusLine("x"), OSError(113, "x"), OSError()]
    import ssl
    transport += [ssl.SSLCertVerificationError("x"), ssl.SSLZeroReturnError("x"), type("ConnectionOther", (OSError,), {})()]
    errors = [client._transport_error(e, target, "/v1/query", 10, False) for e in transport]
    errors.append(client._connect_timeout_error(target, 5))
    for status, body in [(s, b'{"message": "boom"}') for s in (400, 401, 402, 403, 404, 418, 422, 429, 500, 502, 503, 504)] + [
            (500, b""), (302, b""), (200, b""), (200, b"<html>")]:
        with pytest.raises(LlmError) as caught:
            client._finish(target, "/v1/query", status, body, (), {})
        errors.append(caught.value)
    return errors


def name_errors(monkeypatch) -> list[LlmError]:
    """Настоящие тексты сбоев службы имён и правила публичного адреса."""
    monkeypatch.setattr(llm_net, "_sleep", lambda s: None)
    monkeypatch.setattr(llm_net, "in_container", lambda: False)
    monkeypatch.setenv("LLM_EXTERNAL", "1")
    errors = []

    def failing(error):
        def lookup(*a, **kw):
            if error is not None:
                raise error
            return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("127.0.0.1", 443))]
        return lookup
    for attempts in (1, 3):
        monkeypatch.setattr(llm_net, "RESOLVE_ATTEMPTS", attempts)
        for error in (socket.gaierror(socket.EAI_AGAIN, "x"), socket.gaierror(socket.EAI_NONAME, "x"), OSError("x"), None):
            monkeypatch.setattr(llm_net.socket, "getaddrinfo", failing(error))
            with pytest.raises(LlmError) as caught:
                llm_net._resolve("api.osv.dev", 443, 10, trust="external", confirmed=())
            errors.append(caught.value)
    for text in ("не разрешилось за 5 с: служба имён (DNS) не отвечает", "не разобран как адрес",
                 "не разрешается: служба имён (DNS) не ответила на прежние запросы",
                 "не разрешено: не удалось запустить поток"):
        assert text.split(" за ")[0] in Path(llm_net.__file__).read_text(encoding="utf-8")
        errors.append(llm_net._resolve_error("api.osv.dev", text, "external"))
    return errors


def test_every_request_failure_is_translated(monkeypatch):
    errors = client_errors() + name_errors(monkeypatch)
    assert len(errors) == 39 and len({str(e) for e in errors}) >= 34
    for error in errors:
        for prefix in ("", MAVEN + "; "):
            text = english(stored(f"{prefix}запрос OSV не удался: {error}"))
            assert not CYR.search(text) and "{" not in text, (str(error), text)
            assert text.startswith("according to the application: OSV answer - error (")


def test_every_skipped_or_partial_answer_is_translated():
    rows = [{**ROW, "ecosystem": "exotic"}, {**ROW, "version": ""}, {**ROW, "identity_kind": "short_name"}]
    notes = [osv.query_for(r)[1] for r in rows]
    entry = {"id": "OSV-1", "summary": "x"}
    huge = {"id": "OSV-2", "summary": "y" * (osv.MAX_CHARS + 10)}
    notes += [osv.trim(data, "PyPI", "lib")["note"] for data in (
        {"vulns": [entry, "bad"]}, {"vulns": [entry], "next_page_token": "t"}, {"vulns": [huge]}, {"vulns": [entry, huge]},
        {"vulns": [entry] * (osv.MAX_VULNS + 2)})]
    for data in ([], {"other": 1}, {"vulns": 5}, {"vulns": ["bad"]}, {"vulns": [{"id": "x" * (osv.MAX_CHARS + 10)}]},
                 {"next_page_token": 5}):
        with pytest.raises(ValueError) as caught:
            osv.trim(data, "PyPI", "lib")
        notes.append(f"ответ OSV не по формату: {caught.value}")
    assert len(notes) == 14 and all(notes)
    for note in notes:
        for status in ("unsupported", "partial"):
            text = english(stored(note, status))
            assert not CYR.search(text) and "{" not in text, (note, text)
            assert f"OSV answer - {status} (" in text


def test_note_cut_in_the_middle_of_a_known_phrase():
    """Примечание длиннее 300 знаков обрезано посреди известной фразы: она узнаётся, а не остаётся русской."""
    long = (f"{MAVEN}; запрос OSV не удался: Имя «api.osv.dev» указывает на адрес 10.11.12.13, 10.11.12.14 – это не адрес в "
            "интернете (внутренняя сеть, этот компьютер или служебный диапазон). Запрос не отправлен: внешний провайдер "
            "принимается только с публичным адресом.")
    assert len(long) > 300
    text = stored(long)
    assert not text.endswith("публичным адресом.)")
    assert english(text).endswith("an external provider is accepted only with a public address.)")
    assert not CYR.search(english(text))


def test_component_page_shows_the_mark_in_the_interface_language(web):
    """Настоящее получение с ошибкой OSV: страница компонента – на языке интерфейса (таблица и список ограничений), в
    базе и в отчёте JSON – прежний русский текст."""
    db = web.app.state.db
    pid, task = npm_project(web, ("zod",))
    with FakeChatApi(models=["flash-model"]) as fake:
        make_profile(web, fake)
        row = manifest_rows(web, task)[0]
        ref = row["input_ref"]
        pid, task, _consent, run = start_run(web, fake, project=(pid, task), osv_url=osv_base(fake), rows=[ref])
        fake.osv_answers += [("http", 500, {"error": "boom"})]
        fake.answers += [_answer(good_row(row, task))]
        runner_for(web).run(run["id"])
    url = f"/projects/{pid}/components/{quote(ref)}"
    russian, translated = "по данным приложения: ответ OSV – error (запрос OSV не удался: ", (
        "according to the application: OSV answer - error (OSV query failed: The model server (")
    page = html.unescape(web.client.get(url).text)
    assert page.count(russian) == 2 and translated not in page
    web.client.post("/settings/language", data={"lang": "en"}, headers=ORIGIN, follow_redirects=False)
    try:
        page = html.unescape(web.client.get(url).text)
        assert page.count(translated) == 2 and russian not in page
        assert "provider server failure" in page
        assert russian in str(db.research(pid)[ref]["payload"]["research_coverage"])
        assert russian in str(web.client.get(url + "/report?format=json").json())
    finally:
        web.client.post("/settings/language", data={"lang": "ru"}, headers=ORIGIN, follow_redirects=False)


def test_note_cut_at_any_place_of_a_phrase():
    """Любая длина уцелевшего хвоста: от 12 знаков фраза узнаётся, короче – остаётся как сохранена, без догадки."""
    tail = "» не найдено службой имён (DNS) (1 попытка подряд): проверьте адрес сервера в профиле и сеть; если имя верное, "
    start = "запрос OSV не удался: Имя сервера «"
    for kept in range(1, len(tail)):
        note = start + "h" * (300 - len(start) - kept) + tail[:kept]
        assert len(note) == 300
        shown = english(stored(note + "остаток, который не поместился"))
        if kept >= 12:
            assert not CYR.search(shown) and shown.endswith("if the name is correct, try again in a minute.)"), kept
        else:
            assert shown.endswith(tail[:kept] + ")") and "OSV query failed: " in shown, kept
    short = start + "h" * 20 + tail[:40]  # короче предела – не обрезано: незнакомый текст не дописывается
    assert english(stored(short)).endswith(tail[:40] + ")")


# ============================================================================ проверка адреса Ollama

ADDRESSES = [
    ("", "local", "Адрес сервера Ollama не задан (страница «Настройки»): нужен адрес вида http://127.0.0.1:11434; "
                  "разрешённые хосты: localhost, 127.0.0.1, ::1, host.docker.internal, ollama.",
     'The Ollama server address is not set ("Settings" page): use an address like http://127.0.0.1:11434; allowed hosts: '
     "localhost, 127.0.0.1, ::1, host.docker.internal, ollama."),
    ("ftp://x", "lan", "Адрес сервера Ollama не распознан: нужен адрес сервера в сети организации, например "
                       "http://10.0.0.5:11434.",
     "The Ollama server address is not recognized: use a server address in the organization's network, for example "
     "http://10.0.0.5:11434."),
    ("http://[bad", "local", "Адрес сервера Ollama не распознан: ", "The Ollama server address is not recognized: "),
    ("http://u:p@127.0.0.1", "local", "В адресе сервера Ollama не должно быть имени пользователя и пароля: ",
     "The Ollama server address must not contain a user name or password: "),
    ("http://example.org:11434", "local", "Сервер Ollama «example.org» не входит в разрешённые – запрос не отправлен, код "
                                          "находок не должен покидать компьютер: ",
     'The Ollama server "example.org" is not one of the allowed hosts - the request was not sent, the code of findings '
     "must not leave this computer: "),
    ("http://8.8.8.8:11434", "lan", "Адрес сервера «8.8.8.8» – не частная сеть: запрос не отправлен, нужен адрес сервера в "
                                    "сети организации, например http://10.0.0.5:11434.",
     'The server address "8.8.8.8" is not in a private network: the request was not sent, use a server address in the '
     "organization's network, for example http://10.0.0.5:11434."),
    ("http://127.0.0.1:99999", "local", "В адресе сервера Ollama неверный порт: ",
     "The port in the Ollama server address is invalid: "),
    ("http://127.0.0.1:0", "local", "В адресе сервера Ollama неверный порт: ",
     "The port in the Ollama server address is invalid: "),
    ("http://10.0.0.5:0", "lan", "В адресе сервера Ollama неверный порт: ",
     "The port in the Ollama server address is invalid: "),
    ("http://127.0.0.1/?a=1", "local", "В адресе сервера Ollama не должно быть «?» и «#»: ",
     'The Ollama server address must not contain "?" or "#": '),
    ("http://:11434", "local", "Адрес сервера Ollama не распознан: нужен адрес вида http://127.0.0.1:11434; ",
     "The Ollama server address is not recognized: use an address like http://127.0.0.1:11434; "),
    ("http://:11434", "lan", "Адрес сервера Ollama не распознан: нужен адрес сервера в сети организации, например ",
     "The Ollama server address is not recognized: use a server address in the organization's network, "),
    ("http://127.0.0.1", "moon", "Класс доверия «moon» не поддерживается: запрос к модели не отправлен.",
     'The trust class "moon" is not supported: the request to the model was not sent.'),
]


@pytest.mark.parametrize("url,trust,russian,translated", ADDRESSES)
def test_ollama_address_errors(url, trust, russian, translated):
    """Канонический текст ошибки – прежний русский и при английском интерфейсе, показ – на языке интерфейса."""
    check_address_text(url, trust, russian, translated)


@pytest.mark.parametrize("url,trust", [("http://127.0.0.1:11434", "local"), ("http://10.0.0.5:11434", "lan"),
                                       ("http://models.example.org:11434", "lan")])
def test_ollama_address_that_fits_its_class(url, trust):
    """Верный адрес рядом с отказами: имя сервера в сети организации проверяется при запросе, а не здесь."""
    client = OllamaClient(url)
    client.trust = trust
    assert client.check_url() == url


def test_ollama_https_without_tls_in_python(monkeypatch):
    monkeypatch.setattr(llm_ollama, "_PinnedHTTPSConnection", None)
    check_address_text("https://127.0.0.1", "local",
                       "В этой сборке Python нет поддержки https: укажите адрес Ollama с http://.",
                       "This Python build does not support https: use an Ollama address with http://.")


def check_address_text(url, trust, russian, translated):
    client = OllamaClient(url)
    client.trust = trust
    with i18n.use("en"), pytest.raises(LlmError) as caught:
        client.check_url()
    text = str(caught.value)
    assert text.startswith(russian), text
    assert shown_error(text) == text
    with i18n.use("en"):
        shown = shown_error(text)
    assert shown.startswith(translated) and not CYR.search(shown), shown


def test_profile_form_shows_the_address_error_in_the_interface_language(web):
    """Ошибка поля «Адрес сервера» в форме профиля Ollama."""
    data = {"name": "Чужой", "kind": "ollama", "trust": "local", "base_url": "http://example.org:11434", "enabled": "1",
            "think": "auto", "action": "save"}
    r = web.client.post("/settings/providers/new", headers=ORIGIN, data=data)
    assert r.status_code == 400 and "Сервер Ollama «example.org» не входит в разрешённые" in html.unescape(r.text)
    web.client.post("/settings/language", data={"lang": "en"}, headers=ORIGIN, follow_redirects=False)
    try:
        r = web.client.post("/settings/providers/new", headers=ORIGIN, data=data)
        page = html.unescape(r.text)
        assert 'The Ollama server "example.org" is not one of the allowed hosts' in page and "не входит в разрешённые" not in page
    finally:
        web.client.post("/settings/language", data={"lang": "ru"}, headers=ORIGIN, follow_redirects=False)
