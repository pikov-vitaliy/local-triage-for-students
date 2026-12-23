"""Отказ до отправки повтора (план dev42, ревью группы связи): первый запрос получил ответ 429, а повтор транспорта не ушёл –
имя ведёт во внутреннюю сеть, профиль правят, соединения нет, профиль выключили. Обрыва не было: исход известен, лишнего
запроса и слов «мог быть принят и оплачен» нет у разбора и у вопроса (ADR-0107, п. 2; ADR-0113, п. 6). У исследования – то
же, кроме отказа допуска: профиль выключили после отправки – строка «результат неизвестен» (ADR-0111, п. 3). Последний
запрос в «Начале работы» называет и ответ провайдера, и причину, по которой повтор не ушёл. Провайдер – поддельный
Messages API на loopback по https, данные выдуманы."""

from __future__ import annotations

import contextlib
import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).parent))

from app import executors, i18n, llm_chat, llm_link, llm_messages, llm_net, profile_gate, provider_keys
from app.ask import QUESTION_UNKNOWN
from app.db import UNKNOWN_RESULT_NOTE
from app.executors import server_of, service_client
from app.llm import LlmError, PromptOverflowError, ResolveError, SendNotAllowed, outcome_unknown
from fake_messages_api import FakeMessagesApi
from fake_ollama import verdict_answer
from test_external_code_mark import external_loopback  # noqa: F401 – причина: фикстура pytest
from test_findings_ui import AS_JSON, card_of
from test_messages_paths import _messages_research, messages_project
from test_web import start_run, wait_run, web  # noqa: F401 – причина: фикстура pytest

BUSY = ("http", 429, {"type": "error", "error": {"type": "rate_limit_error", "message": "slow down"}},
        {"retry-after": "0"})
REFUSALS = {"address": "это не адрес в интернете", "busy": "слишком долго правится", "connect": "соединение отклонено"}


def refuse_the_retry(monkeypatch, fake, kind: str, status: list[int] | None = None) -> list[str]:
    """Один отказ до отправки – сразу после первого запроса генерации: в настоящем месте клиента, не подменой ошибки."""
    hits: list[str] = []

    def now() -> bool:
        if hits or len(fake.messages_calls()) != 1:
            return False
        hits.append(kind)
        return True
    if kind == "address":
        monkeypatch.setattr(llm_net, "external_address_ok", lambda ip, hosts=None: not now())
    elif kind == "busy":
        real_read = profile_gate.ProfileGate.read

        def read(self, *args, **kwargs):
            if now():
                raise TimeoutError("профиль правится слишком долго")
            return real_read(self, *args, **kwargs)
        monkeypatch.setattr(profile_gate.ProfileGate, "read", read)
    else:
        real_connect = llm_net._connect_any

        def connect(entries, deadline):
            if now():
                raise ConnectionRefusedError(10061, "refused")
            return real_connect(entries, deadline)
        monkeypatch.setattr(llm_net, "_connect_any", connect)
    return hits


@pytest.mark.parametrize("retry_on_drop", ["1", ""])
@pytest.mark.parametrize("kind", list(REFUSALS))
def test_run_sends_nothing_extra_after_a_refused_retry(web, external_loopback, monkeypatch, kind, retry_on_drop):
    """429 → отказ до отправки повтора: с отметкой «Повторять после обрыва» и без неё – ни одного лишнего POST, причина
    названа, «результат неизвестен» нет, остальные находки разобраны."""
    db = web.app.state.db
    with FakeMessagesApi(tls=True, models=["flash-model"]) as fake:
        pid, _profile = messages_project(web, fake, **({"retry_on_drop": "1"} if retry_on_drop else {}))
        total = len(db.sast_queue(pid, "all"))
        fake.answers += [BUSY]
        fake.default_answer = verdict_answer("false_positive")
        hits = refuse_the_retry(monkeypatch, fake, kind)
        run = wait_run(web, start_run(web, pid, model="flash-model"))
        assert hits == [kind] and run["state"] == "done" and (run["done"], run["failed"]) == (total, 1), run
        first = db._all("SELECT * FROM run_items WHERE run_id = ? ORDER BY seq", (run["id"],))[0]
        assert first["state"] == "error" and REFUSALS[kind] in first["error"], first["error"]
        assert UNKNOWN_RESULT_NOTE not in first["error"]
        assert len(fake.messages_calls()) == total, "429 первой находки и по одному запросу на остальные"


@pytest.mark.parametrize("kind,recorded", [("address", "private"), ("busy", "busy"), ("connect", "no_link")])
def test_question_after_a_refused_retry_is_not_unknown(web, external_loopback, monkeypatch, kind, recorded):
    """Вопрос: тот же случай. Последний запрос провайдеру – этот, а не прежний удачный: 429 провайдер отдал."""
    db = web.app.state.db
    with FakeMessagesApi(tls=True, models=["flash-model"]) as fake:
        pid, profile = messages_project(web, fake)
        fake.default_answer = verdict_answer("false_positive")
        assert wait_run(web, start_run(web, pid, model="flash-model"))["state"] == "done"
        fid, _card = card_of(web, pid, db.sast_queue(pid, "all")[0])
        fake.requests.clear()
        fake.answers += [BUSY]
        hits = refuse_the_retry(monkeypatch, fake, kind)
        web.client.post(f"/projects/{pid}/findings/{fid}/ask", headers=AS_JSON,
                        data={"question": "А если параметр из сессии?", "model": "flash-model"})
        error = db._all("SELECT error FROM questions ORDER BY id DESC")[0]["error"]
        assert hits == [kind] and REFUSALS[kind] in error and QUESTION_UNKNOWN not in error
        assert len(fake.messages_calls()) == 1
        entry = db.get_settings()["provider_last_request"][str(profile["id"])]
        assert (entry["work"], entry["outcome"], entry["status"]) == ("ask", recorded, 429)


@pytest.mark.parametrize("kind", list(REFUSALS))
def test_research_row_after_a_refused_retry_is_not_unknown(web, external_loopback, monkeypatch, kind):
    """Исследование: строка «не получена» с причиной, в расходе одна отправка – 429; автоповтора «после обрыва» нет."""
    with FakeMessagesApi(tls=True, models=["flash-model"]) as fake:
        db, _task, run, runner = _messages_research(web, fake, retry_on_drop="1")
        fake.answers += [BUSY]
        hits = refuse_the_retry(monkeypatch, fake, kind)
        runner.run(run["id"])
        first = db.research_run_rows(run["id"])[0]
        assert hits == [kind] and first["state"] == "failed" and REFUSALS[kind] in first["reason"], first
        assert "Результат неизвестен" not in first["reason"] and "повтор после обрыва" not in first["reason"]
        assert int(first["usage"]["sends"]) == 1, "неотправленный повтор – не отправка"


def client_with(web, fake, **fields):
    db = web.app.state.db
    _pid, profile = messages_project(web, fake, **fields)
    client = service_client(web.app.state.web.make_client, server_of(profile), db)
    client.response_mode = "none"
    return client


def ask_client(client) -> LlmError:
    with pytest.raises(LlmError) as info:
        client.chat_json("flash-model", [{"role": "user", "content": "?"}], {"ok": "x"}, ["ok"], {})
    return info.value


def test_refusals_of_the_application_itself(web, external_loopback):
    """Профиль выключили во время ожидания; запрос исправления не поместился в окно профиля: прежние отправки получили
    ответ, исход известен. Рядом – настоящий обрыв повтора: он по-прежнему неизвестен."""
    with FakeMessagesApi(tls=True, models=["flash-model"]) as fake:
        client = client_with(web, fake)

        def guard():
            if fake.messages_calls():
                raise SendNotAllowed("профиль выключен")
        client.before_send = guard
        fake.answers += [BUSY]
        e = ask_client(client)
        assert isinstance(e, SendNotAllowed) and e.sent is True and not outcome_unknown(e)
        client.before_send, client.context_window = None, client.max_output + 60
        fake.answers += [("blocks", [{"type": "text", "text": "не JSON " * 40}], "end_turn")]
        e = ask_client(client)
        assert isinstance(e, PromptOverflowError) and e.sent is True and not outcome_unknown(e)
        client.context_window = None
        fake.answers += [BUSY, ("drop",)]
        e = ask_client(client)
        assert e.sent is True and outcome_unknown(e) and e.stats.attempts == 2


def test_nothing_sent_is_no_attempt(web, external_loopback, monkeypatch):
    """Соединения не было ни разу: попыток ноль, исход известен."""
    with FakeMessagesApi(tls=True, models=["flash-model"]) as fake:
        client = client_with(web, fake)

        def refused(entries, deadline):
            raise ConnectionRefusedError(10061, "refused")
        monkeypatch.setattr(llm_net, "_connect_any", refused)
        e = ask_client(client)
        assert e.sent is False and not outcome_unknown(e) and e.stats.attempts == 0 and fake.messages_calls() == []


# ============================================================================ последний запрос: ответ и причина отказа

LIMIT = ("превышен предел запросов провайдера (HTTP 429)", "the provider's request limit is exceeded (HTTP 429)")
FAILED = ("сбой на стороне провайдера (HTTP 500)", "failure on the provider's side (HTTP 500)")
FORMAT = ("ответ получен, но не по формату", "answer received but in the wrong format")
NO_RETRY = ("; повторный запрос не отправлен: ", "; the repeat request was not sent: ")
REASONS = {
    "address": ("имя сервера ведёт не в интернет, а во внутреннюю сеть или на этот компьютер",
                "the server name points to an internal network or this computer, not to the internet"),
    "name": ("имя сервера не определилось через DNS", "DNS did not return the server address"),
    "connect": ("соединения с сервером нет", "no connection to the server"),
    "busy": ("профиль в это время правили", "the profile was being edited at that moment"),
    "off": ("профиль выключен или внешние провайдеры выключены на этой установке",
            "the profile is off or external providers are switched off on this installation"),
    "mark": ("отметка проекта «код не секретный» не действует",
             'the project\'s "code is not secret" mark is not in effect'),
    "key_missing": ("ключ профиля не задан", "the profile key is not set"),
    "key_other": ("ключ профиля задан для другого адреса сервера",
                  "the profile key was set for another server address"),
    "host_unknown": ("сборщик метрик не передал адреса этого компьютера",
                     "the metrics collector did not provide the addresses of this computer"),
    "deadline": ("истёк срок одного обращения", "the timeout per request has expired"),
    "window": ("вместе с ответом он не помещается в окно модели из профиля",
               "together with the answer it does not fit into the model window from the profile"),
}


@contextlib.contextmanager
def refused_question(db):
    """Обращение «вопрос» профиля 77, которое кончается ошибкой: итог записан в «последний запрос»."""
    with pytest.raises(LlmError), llm_link.recorded_request(db, {"trust": "external", "provider_id": 77}, "ask"):
        yield


class NothingAllowed:
    """База, где профиля и отметки проекта уже нет: отказы допуска создают настоящие проверки приложения."""

    def get_provider(self, _provider_id):
        return None

    def get_project(self, _project_id):
        return None


def refuse_by(kind: str, monkeypatch, client, fake) -> None:
    """Причина отказа повтора – в настоящем месте: первый запрос обращения уже получил ответ."""
    if kind == "busy":
        free = client.gate

        def gate():
            if fake.messages_calls():
                raise TimeoutError("профиль правится слишком долго")
            return free()
        client.gate = gate
        return
    if kind in REFUSALS:
        refuse_the_retry(monkeypatch, fake, kind)
        return
    if kind == "window":
        client.context_window = client.max_output + 60
        return
    if kind == "deadline":
        client.timeout, now = 60, [1000.0]
        clock = type("Clock", (), {"monotonic": staticmethod(lambda: now[0])})
        monkeypatch.setattr(llm_chat, "time", clock)
        monkeypatch.setattr(llm_messages, "time", clock)
        client.sleep = lambda _seconds: now.__setitem__(0, 1060.0)
        return

    def guard():
        if not fake.messages_calls():
            return
        if kind == "name":
            def lost(*_args, **_kwargs):
                raise ResolveError("Имя сервера не найдено службой имён (DNS)")
            monkeypatch.setattr(llm_net, "_getaddrinfo", lost)
        elif kind == "host_unknown":
            monkeypatch.setattr(llm_net, "in_container", lambda: True)
            monkeypatch.setattr(llm_net, "_fresh_host_addresses", lambda: None)
        elif kind == "off":
            executors.send_guard(NothingAllowed(), {"provider_id": 1, "trust": "external"})()
        elif kind == "mark":
            executors.external_code_allowed(NothingAllowed(), {"trust": "external"}, 1)
        else:
            entry = {"key": "k", "base_url": "https://other.example/v1", "addresses": []}
            monkeypatch.setattr(provider_keys, "load_key", lambda *_a: None if kind == "key_missing" else entry)
            provider_keys.auth_headers(object(), 1, "https://api.example.com/v1", [])
    client.before_send = guard


@pytest.mark.parametrize("answer,first,kind", [
    *[(BUSY, LIMIT, kind) for kind in REASONS if kind != "window"],
    (("http", 500, {"type": "error", "error": {"type": "api_error", "message": "x"}}, {"retry-after": "0"}), FAILED, "connect"),
    (("blocks", [{"type": "text", "text": "не JSON"}], "end_turn"), FORMAT, "off"),
    (("blocks", [{"type": "text", "text": "не JSON"}], "end_turn"), FORMAT, "connect"),
    (("blocks", [{"type": "text", "text": "не JSON " * 40}], "end_turn"), FORMAT, "window"),
])
def test_last_request_names_the_answer_and_the_reason_of_the_refusal(web, external_loopback, monkeypatch, answer, first,
                                                                     kind):
    """«Начало работы»: после ответа с отказом повтор не ушёл – видны и статус ответа, и своя причина у каждого отказа."""
    db = web.app.state.db
    with FakeMessagesApi(tls=True, models=["flash-model"]) as fake:
        client = client_with(web, fake)
        fake.answers += [answer]
        refuse_by(kind, monkeypatch, client, fake)
        with refused_question(db):
            client.chat_json("flash-model", [{"role": "user", "content": "?"}], {"ok": "x"}, ["ok"], {})
        assert len(fake.messages_calls()) == 1
    for lang, prefix in enumerate(("Последний запрос к провайдеру (вопрос к модели): ",
                                   "Last request to the provider (question to the model): ")):
        with i18n.use(("ru", "en")[lang]):
            view = llm_link.last_request_view(db, 77)
        assert view["text"] == prefix + first[lang] + NO_RETRY[lang] + REASONS[kind][lang] and view["ok"] is False


def test_last_request_names_the_latest_of_two_different_answers(web, external_loopback):
    """429, затем ответ не по формату, третья отправка отклонена: показан последний ответ, а не первый."""
    db = web.app.state.db
    with FakeMessagesApi(tls=True, models=["flash-model"]) as fake:
        client = client_with(web, fake)
        client.sleep = lambda _seconds: None
        fake.answers += [BUSY, ("blocks", [{"type": "text", "text": "не JSON"}], "end_turn")]

        def guard():
            if len(fake.messages_calls()) == 2:
                executors.send_guard(NothingAllowed(), {"provider_id": 1, "trust": "external"})()
        client.before_send = guard
        with refused_question(db):
            client.chat_json("flash-model", [{"role": "user", "content": "?"}], {"ok": "x"}, ["ok"], {})
        assert len(fake.messages_calls()) == 2
    assert db.get_settings()["provider_last_request"]["77"]["status"] == 200
    for lang, prefix in enumerate(("Последний запрос к провайдеру (вопрос к модели): ",
                                   "Last request to the provider (question to the model): ")):
        with i18n.use(("ru", "en")[lang]):
            assert llm_link.last_request_view(db, 77)["text"] == (
                prefix + FORMAT[lang] + NO_RETRY[lang] + REASONS["off"][lang])


@pytest.mark.parametrize("kind", ["address", "name", "connect"])
def test_request_that_never_left_is_not_called_a_retry(web, external_loopback, monkeypatch, kind):
    """Рядом: ответа не было ни одного – «запрос не ушёл», без статуса и слова «повторный»."""
    db = web.app.state.db

    def lost(*_args, **_kwargs):
        raise ResolveError("Имя сервера не найдено службой имён (DNS)")

    def refused(_entries, _deadline):
        raise ConnectionRefusedError(10061, "refused")
    with FakeMessagesApi(tls=True, models=["flash-model"]) as fake:
        client = client_with(web, fake)
        name, value = {"address": ("external_address_ok", lambda ip, hosts=None: False), "name": ("_getaddrinfo", lost),
                       "connect": ("_connect_any", refused)}[kind]
        monkeypatch.setattr(llm_net, name, value)
        with refused_question(db):
            client.chat_json("flash-model", [{"role": "user", "content": "?"}], {"ok": "x"}, ["ok"], {})
        assert fake.messages_calls() == []
    assert db.get_settings()["provider_last_request"]["77"]["status"] is None
    assert llm_link.last_request_view(db, 77)["text"] == (
        "Последний запрос к провайдеру (вопрос к модели): запрос не ушёл: " + REASONS[kind][0])
    with i18n.use("en"):
        assert llm_link.last_request_view(db, 77)["text"] == (
            "Last request to the provider (question to the model): the request was not sent: " + REASONS[kind][1])


@pytest.mark.parametrize("kind", list(REFUSALS))
def test_refused_repeat_does_not_hide_the_broken_request(web, external_loopback, monkeypatch, kind):
    """Обрыв без ответа, а повтор по отметке профиля не ушёл: последний настоящий запрос – оборвавшийся, и слова «мог быть
    принят и оплачен» остаются."""
    db = web.app.state.db
    with FakeMessagesApi(tls=True, models=["flash-model"]) as fake:
        pid, profile = messages_project(web, fake, retry_on_drop="1")
        only = db.sast_queue(pid, "all")[0]
        fake.answers += [("drop",)]
        hits = refuse_the_retry(monkeypatch, fake, kind)
        run = wait_run(web, start_run(web, pid, model="flash-model", scope="selected", hub_id=only))
        assert hits == [kind] and len(fake.messages_calls()) == 1 and run["failed"] == 1, run
    assert llm_link.last_request_view(db, profile["id"])["text"] == (
        "Последний запрос к провайдеру (разбор находки): результат неизвестен: запрос мог быть принят и оплачен")
