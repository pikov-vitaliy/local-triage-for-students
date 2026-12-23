"""«Сохранить и проверить связь» и «последний запрос к провайдеру» (план dev42, пункт 155, развилка 6): шаги имя,
соединение, TLS, список моделей; каждый исход провайдера – своя фраза; один логический проход и один GET /models; без
сети при выключенном профиле и снятом LLM_EXTERNAL; ключ не попадает ни в журнал, ни в итог; правка профиля и ключа
делает итог устаревшим; отказ настоящего запроса и успешная проверка видны вместе. Провайдер – поддельный сервер на
loopback по https, данные выдуманы."""

from __future__ import annotations

import html
import json
import logging
import re
import socket
import sys
import threading
import time
from html.parser import HTMLParser
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).parent))

from app import i18n, llm_link, llm_net
from app.executors import server_of, service_client
from app.llm import LlmError, PromptOverflowError, ResolveError, SendNotAllowed
from app.llm_chat import ChatCompletionsClient
from fake_chat_api import FakeChatApi
from fake_messages_api import FakeMessagesApi
from fake_ollama import ask_answer, verdict_answer
from test_external_code_mark import external_loopback, external_profile  # noqa: F401 – причина: фикстуры pytest
from test_external_code_triage import external_project
from test_findings_ui import AS_JSON, card_of
from test_providers_chat_ui import post as post_profile
from test_web import ORIGIN, start_run, wait_run, web  # noqa: F401 – причина: фикстуры pytest

KEY = "sk-link-" + "Qw8" * 7
CYR = re.compile(r"[А-Яа-яЁё]")
NOT_RUN = "Проверка связи: не проводилась после последней правки профиля"


def link_post(web, profile: dict, **fields):
    """Кнопка «Сохранить и проверить связь»: форма сохранённого профиля без изменений."""
    data = {"name": profile["name"], "trust": "external", "base_url": profile["base_url"],
            "default_model": profile["default_model"], "thinking": "disabled", "max_output": "4096",
            "action": "link_check", **fields}
    return post_profile(web, f"/settings/providers/{profile['id']}", **data)


def saved(web, profile: dict) -> dict:
    return web.app.state.db.get_settings()["provider_checks"][str(profile["id"])]["link"]


def states(web, profile: dict) -> list[str]:
    return [s["state"] for s in saved(web, profile)["steps"]]


def text_of(page: str, element: str) -> str:
    found = re.search(rf'<p[^>]*id="{element}"[^>]*>(.*?)</p>', page, re.S)
    return " ".join(html.unescape(re.sub(r"<[^>]+>", "", found.group(1))).split()) if found else ""


def summary(response) -> str:
    return text_of(response.text, "provider-link-summary")


def start_page(web, profile: dict) -> tuple[str, str]:
    """Строки «Начала работы»: (проверка связи, последний запрос)."""
    web.app.state.db.set_settings({"examples_provider_id": int(profile["id"])})
    page = web.client.get("/examples").text
    return text_of(page, "profile-link"), text_of(page, "profile-last-request")


class ProviderForm(HTMLParser):
    """Форма профиля, как её видит человек: адрес отправки, заполненные поля и кнопки (id -> имя, значение, подсказка)."""

    def __init__(self, page: str) -> None:
        super().__init__()
        self.action, self.fields, self.buttons, self._open, self._select = "", {}, {}, False, ""
        self.feed(page)

    def handle_starttag(self, tag, attrs):
        a = dict(attrs)
        if tag == "form":
            self._open = "provider-form" in (a.get("class") or "")
            self.action = a["action"] if self._open else self.action
        elif not self._open or "disabled" in a:
            return
        elif tag == "input" and (a.get("type") not in ("radio", "checkbox") or "checked" in a):
            self.fields[a.get("name")] = a.get("value") or ""
        elif tag == "select":
            self._select = a.get("name")
        elif tag == "option" and "selected" in a:
            self.fields[self._select] = a.get("value") or ""
        elif tag == "button":
            self.buttons[a.get("id")] = a

    def handle_endtag(self, tag):
        self._open = self._open and tag != "form"


def provider_form(web, profile: dict) -> ProviderForm:
    return ProviderForm(web.client.get(f"/settings/providers/{profile['id']}").text)


@pytest.fixture
def fake():
    with FakeChatApi(tls=True, models=["flash-model", "pro-model"]) as server:
        server.default_answer = verdict_answer("false_positive")
        yield server


# ============================================================================ успешный проход

def test_the_check_makes_one_pass_and_one_request(web, external_loopback, fake, monkeypatch):
    """Один логический проход клиента и один GET /models; шаги пройдены, время у каждого; модель найдена."""
    profile = external_profile(web, fake.url)
    passes = []
    real = ChatCompletionsClient._request
    monkeypatch.setattr(ChatCompletionsClient, "_request",
                        lambda self, path, *a, **kw: passes.append(path) or real(self, path, *a, **kw))
    r = link_post(web, profile)
    assert r.status_code == 200 and passes == ["/models"] and fake.paths() == ["/v1/models"]
    entry = saved(web, profile)
    assert entry["ok"] is True and entry["outcome"] == "ok" and entry["models"] == 2 and entry["status"] is None
    assert [(s["step"], s["state"]) for s in entry["steps"]] == [
        ("name", "passed"), ("connect", "passed"), ("tls", "passed"), ("models", "passed")]
    assert all(isinstance(s["ms"], int) and s["ms"] >= 0 for s in entry["steps"])
    assert summary(r) == ("Связь есть: провайдер отдал список моделей (2), модель «flash-model» в нём есть. Отвечает ли "
                          "модель, покажет «Пробный ответ».")
    assert entry["at"] and f'<time datetime="{entry["at"]}">' in r.text
    # итог виден и при повторном открытии страницы, запроса это не вызывает
    assert 'id="provider-link"' in web.client.get(f"/settings/providers/{profile['id']}").text
    link, last = start_page(web, profile)
    assert link.startswith("Проверка связи: Связь есть") and last == ""
    assert fake.paths() == ["/v1/models"], "страницы сами связь не проверяют"


def test_the_form_is_saved_before_the_check(web, external_loopback, fake):
    """Кнопка сначала сохраняет форму: проверяется новое имя модели, а не прежнее. Новый профиль – сначала сохраните."""
    profile = external_profile(web, fake.url)
    r = link_post(web, profile, default_model="absent-model")
    assert web.app.state.db.get_provider(profile["id"])["default_model"] == "absent-model"
    assert saved(web, profile)["outcome"] == "model_missing" and saved(web, profile)["ok"] is False
    assert summary(r).startswith("Связь есть, но модели «absent-model» нет в списке провайдера (2).")
    assert states(web, profile) == ["passed"] * 4
    before = fake.paths()
    r = post_profile(web, "/settings/providers/new", name="Ещё один", trust="external", base_url=fake.url,
                     default_model="flash-model", action="link_check")
    assert r.status_code == 400 and "Сначала сохраните профиль." in r.text and fake.paths() == before
    r = link_post(web, profile, name="")  # форма с ошибкой не сохраняется и не проверяется
    assert r.status_code == 400 and fake.paths() == before


def test_profile_without_a_model_gets_its_own_words(web, external_loopback, fake):
    view = llm_link.link_view({"base_url": fake.url, "default_model": ""}, {"outcome": "ok", "models": 2})
    assert view["summary"].endswith("Модель в профиле не выбрана – выберите её и сохраните профиль.")


# ============================================================================ обрыв на каждом шаге

def closed_port() -> int:
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def test_break_at_the_name(web, external_loopback, fake, monkeypatch):
    """Имя не определилось: соединение, TLS и список моделей не выполнялись – а не «прошли»."""
    profile = external_profile(web, fake.url)
    monkeypatch.setattr(llm_net, "RESOLVE_RETRY_WAIT_S", (0.0,))
    monkeypatch.setattr(llm_net.socket, "getaddrinfo",
                        lambda *a, **kw: (_ for _ in ()).throw(socket.gaierror(socket.EAI_NONAME, "no name")))
    r = link_post(web, profile)
    assert saved(web, profile)["outcome"] == "name" and saved(web, profile)["ok"] is False
    assert states(web, profile) == ["failed", "skipped", "skipped", "skipped"]
    assert [s["ms"] for s in saved(web, profile)["steps"]][1:] == [None, None, None]
    assert summary(r).startswith("Обрыв на имени: адрес сервера «external-test.example» не определился через DNS.")
    assert r.text.count("не выполнялся") == 3 and fake.paths() == []


def test_name_that_leads_to_this_computer(web, external_loopback, fake, monkeypatch):
    profile = external_profile(web, fake.url)
    monkeypatch.setattr(llm_net, "external_address_ok", lambda ip, hosts=None: False)
    r = link_post(web, profile)
    assert saved(web, profile)["outcome"] == "private"
    assert states(web, profile) == ["failed", "skipped", "skipped", "skipped"]
    assert "ведёт не в интернет" in summary(r) and "VPN" in summary(r) and fake.paths() == []


def test_break_at_the_connection(web, external_loopback):
    port = closed_port()
    profile = external_profile(web, f"https://external-test.example:{port}/v1")
    r = link_post(web, profile)
    assert saved(web, profile)["outcome"] == "connect"
    assert states(web, profile) == ["passed", "failed", "skipped", "skipped"]
    assert summary(r).startswith(f"Обрыв на соединении: имя найдено, но external-test.example, порт {port}, не отвечает.")
    assert "Прокси-сервер системы и браузера приложение не использует." in summary(r)


def test_break_at_tls(web, external_loopback, fake, monkeypatch):
    """Сертификат неизвестного центра: соединение прошло, список моделей не запрашивался, ключ не ушёл."""
    import ssl
    profile = external_profile(web, fake.url)
    monkeypatch.setattr(llm_net, "_tls_context", ssl.create_default_context)
    r = link_post(web, profile)
    assert saved(web, profile)["outcome"] == "tls"
    assert states(web, profile) == ["passed", "passed", "failed", "skipped"]
    assert summary(r).startswith("Обрыв на защищённом канале: сервер external-test.example принял соединение")
    assert fake.paths() == []


def test_break_before_the_answer(web, external_loopback, fake):
    fake.models_answers = [("drop",)]
    profile = external_profile(web, fake.url)
    r = link_post(web, profile)
    assert saved(web, profile)["outcome"] == "no_answer"
    assert states(web, profile) == ["passed", "passed", "passed", "failed"]
    assert "ответа на запрос списка моделей нет" in summary(r)
    assert fake.paths() == ["/v1/models"], "обрыв ответа повтором не лечится"


@pytest.mark.parametrize("status,outcome", [(401, "key"), (402, "balance"), (300, "address"), (302, "address"),
                                            (503, "provider"),
                                            (200, "no_answer")])
def test_break_in_the_middle_of_the_answer_keeps_the_refusal(web, external_loopback, fake, status, outcome):
    """Статус отказа пришёл, тело оборвалось: причина известна. Оборванный список моделей (200) – нет ответа."""
    fake.models_answers = [("cut", status)]
    profile = external_profile(web, fake.url)
    link_post(web, profile, key=KEY, requires_key="1")
    entry = saved(web, profile)
    assert (entry["outcome"], entry["status"]) == (outcome, None if status == 200 else status)
    assert states(web, profile) == ["passed", "passed", "passed", "failed"]
    assert fake.paths() == ["/v1/models"], "повтора нет"


def test_cut_refusal_names_the_reason_and_a_cut_post_stays_unknown(external_loopback):
    """Та же причина – в ошибке кнопки «Проверить» и паузы прогона. У POST обрыв посреди ответа – прежний неизвестный
    исход, хотя статус пришёл: повтор и пометка об оплате от него не меняются."""
    with FakeChatApi(tls=True) as server:
        server.models_answers = [("cut", 401)]
        server.search_answers = [("cut", 503)]
        client = ChatCompletionsClient(server.url)
        client.trust = "external"
        with pytest.raises(LlmError) as refused:
            client.list_models()
        with pytest.raises(LlmError) as posted:
            client.search(server.search_path, "zod")
    assert str(refused.value) == (f"Сервер модели ({server.url}) ответил HTTP 401 на /models: ключ API не принят – "
                                  "проверьте ключ в профиле.")
    assert posted.value.status is None and "сервер закрыл соединение, не дослав ответ" in str(posted.value)
    assert len(server.paths()) == 2


def models_client(server, wanted: str = "", full_list: bool = True):
    from app.llm_messages import MessagesClient
    client = MessagesClient(server.url)
    client.trust, client.fallback_model, client.full_list = "external", wanted, full_list
    return client


FIRST, SECOND = "/v1/models", "/v1/models?limit=1000"


@pytest.mark.parametrize("model,outcome,count,pages", [
    ("m3", "ok", 20, [FIRST]), ("m25", "ok", 26, [FIRST, SECOND]), ("m30", "model_missing", 26, [FIRST, SECOND]),
    ("", "ok", 20, [FIRST])])
def test_second_page_is_asked_only_for_a_model_that_is_not_on_the_first(external_loopback, model, outcome, count, pages):
    """Messages API без limit отдаёт 20 моделей и has_more. Проверка связи – один запрос; второй – только когда выбранной
    модели на первой странице нет."""
    with FakeMessagesApi(models=[f"m{i}" for i in range(26)], tls=True, require_key=False) as server:
        result = llm_link.check_link(models_client(server), "messages", model)
        assert (result["outcome"], result["models"], result["more"]) == (outcome, count, count == 20)
        assert [s["state"] for s in result["steps"]] == ["passed"] * 4
        assert [r["path"] for r in server.requests] == pages


@pytest.mark.parametrize("second", [400, 401, 404, 429, 500, "not_a_list", {"data": [{}]}, {"data": []}, {"data": [{"id": 7}]},
                                    {"data": [{"id": "m3"}], "has_more": False}])
def test_useless_second_page_cancels_nothing(external_loopback, second):
    """Запрос с limit=1000 сорвался или не дал ни одной новой модели: первая страница остаётся, а модель, которой на ней
    нет, – не подтверждена, а не «отсутствует»."""
    with FakeMessagesApi(models=[f"m{i}" for i in range(26)], tls=True, require_key=False) as server:
        server.full_list_mode = second
        client = models_client(server, "m3")
        assert {m["name"] for m in client.list_models()} == {f"m{i}" for i in range(20)}
        assert client.models_unavailable is False and client.version() == "Messages API, моделей: 20"
        assert [r["path"] for r in server.requests] == [FIRST, SECOND], "без повтора"
        result = llm_link.check_link(models_client(server), "messages", "m25")
        assert (result["outcome"], result["status"], result["models"], result["more"]) == ("unconfirmed", None, 20, True)
        assert [s["state"] for s in result["steps"]] == ["passed"] * 4


def test_damaged_records_of_the_second_page_do_not_cancel_the_good_ones(external_loopback):
    with FakeMessagesApi(models=[f"m{i}" for i in range(26)], tls=True, require_key=False) as server:
        server.full_list_mode = {"data": [{}, {"id": "m25"}, {"id": 7}], "has_more": False}
        client = models_client(server, "m25")
        assert {m["name"]: m["source"] for m in client.list_models()} == {
            **{f"m{i}": "server" for i in range(20)}, "m25": "server"}
        assert llm_link.check_link(models_client(server), "messages", "m99")["outcome"] == "model_missing"


@pytest.mark.parametrize("total, page_max, received", [(1001, 1000, 1000), (60, 50, 50), (26, 20, 20)])
def test_model_beyond_the_longest_page_is_not_confirmed_rather_than_missing(external_loopback, total, page_max, received):
    """Список не помещается и во второй ответ, или шлюз ограничивает страницу сам."""
    names = [f"m{i}" for i in range(total)]
    with FakeMessagesApi(models=names, tls=True, require_key=False) as server:
        server.page_max = page_max
        result = llm_link.check_link(models_client(server), "messages", names[-1])
        assert (result["outcome"], result["models"]) == ("unconfirmed", received)
        client = models_client(server, names[-1])
        assert [m["name"] for m in client.list_models() if m["source"] == "unlisted"] == [names[-1]]
        assert client.version() == f"Messages API, моделей: {received}"
        assert llm_link.check_link(models_client(server), "messages", names[received - 1])["outcome"] == "ok"


@pytest.mark.parametrize("api", [FakeMessagesApi, FakeChatApi])
def test_server_is_asked_anew_after_a_failure(external_loopback, api):
    """После сбоя запроса прогон решает, жив ли сервер. Список, полученный секунду назад, этого не доказывает."""
    from app.triage import TriageRunner
    with api(tls=True) as server:
        client = models_client(server) if api is FakeMessagesApi else ChatCompletionsClient(server.url)
        client.trust = "external"
        client.auth = lambda: {"x-api-key": "test"} if api is FakeMessagesApi else {}
        client.version()
        assert TriageRunner._server_alive(client) is True
        assert len([r for r in server.requests if r["path"].endswith("/models")]) == 2
    client.version()  # сервер выключен, а недавний список ещё помнится
    assert TriageRunner._server_alive(client) is False


def test_slow_second_page_is_not_asked_again(external_loopback, monkeypatch):
    """Вторая страница оборвалась по сроку, который длиннее повторного использования списка: версия и список – всё ещё два
    запроса, а не четыре, и первая страница цела."""
    from app import llm_chat
    clock = [100.0]
    monkeypatch.setattr(llm_chat.time, "monotonic", lambda: clock[0])
    with FakeMessagesApi(models=[f"m{i}" for i in range(26)], tls=True, require_key=False) as server:
        client = models_client(server, "m25")
        asked, page = [], client._models_page

        def slow(path):
            asked.append(path)
            if "limit" not in path:
                return page(path)
            clock[0] += 10
            raise LlmError("Нет ответа от сервера модели за 10 с.")

        client._models_page = slow
        assert client.version() == "Messages API, моделей: 20" and len(client.list_models()) == 21
        assert asked == ["/models", "/models?limit=1000"]
        clock[0] += llm_chat.ChatCompletionsClient.MODELS_REUSE_S + 1
        client.list_models()
        assert len(asked) == 4, "позже список спрашивается заново"


@pytest.mark.parametrize("second", [500, {"data": [], "has_more": True}, {"data": []}])
def test_empty_first_page_with_more_to_come_is_not_an_empty_list(external_loopback, second):
    """Первая страница пуста, но сервер сообщил о продолжении, а его не дал: модель не подтверждена, прогон её находит."""
    with FakeMessagesApi(tls=True, require_key=False) as server:
        server.first_page, server.full_list_mode = {"data": [], "has_more": True}, second
        result = llm_link.check_link(models_client(server), "messages", "m3")
        assert (result["outcome"], result["models"], result["more"]) == ("unconfirmed", 0, True)
        for full_list in (True, False):  # форма профиля и прогон
            found = models_client(server, "m3", full_list=full_list).list_models()
            assert [(m["name"], m["source"]) for m in found] == [("m3", "unlisted")]
        assert llm_link.check_link(models_client(server), "messages", "")["outcome"] == "empty"
        server.first_page = {"data": [], "has_more": False}
        assert llm_link.check_link(models_client(server), "messages", "m3")["outcome"] == "empty"
        assert models_client(server, "m3").list_models() == []


@pytest.mark.parametrize("first", [[{}], [{"id": 7}]])
def test_pages_without_a_single_model_are_a_wrong_server(external_loopback, first):
    """Ни на одной странице нет ни одной записи модели – не «не подтверждена» и не «список пуст»."""
    with FakeChatApi(tls=True) as server:
        server.models_answers = [("http", 200, {"data": first, "has_more": True}), ("http", 200, {"data": []})]
        result = llm_link.check_link(models_client(server), "messages", "m3")
    assert (result["outcome"], result["models"]) == ("wrong_server", 0)


@pytest.mark.parametrize("lang, unconfirmed, found", [
    ("ru", "Связь есть, но модель «flash-model» не подтверждена: провайдер отдал не весь список моделей (получено 1000), и в "
           "полученной части её нет. Есть ли она, покажет «Пробный ответ».",
     "Связь есть: провайдер отдал список моделей (не меньше 20), модель «flash-model» в нём есть. Отвечает ли модель, "
     "покажет «Пробный ответ»."),
    ("en", 'The connection works, but the model "flash-model" is not confirmed: the provider returned only part of its model list '
           '(1000 received), and the model is not in that part. "Test response" shows whether it exists.',
     'The connection works: the provider returned its model list (at least 20), and the model "flash-model" is in it. '
     '"Test response" shows whether the model answers.')])
def test_partial_list_is_shown_as_partial(lang, unconfirmed, found):
    profile = {"base_url": "https://external-test.example", "default_model": "flash-model"}
    with i18n.use(lang):
        view = llm_link.link_view(profile, {"outcome": "unconfirmed", "models": 1000, "more": True, "steps": []})
        assert (view["tone"], view["summary"]) == ("warn", unconfirmed)
        assert llm_link.link_view(profile, {"outcome": "ok", "models": 20, "more": True, "steps": []})["summary"] == found
        # итог, записанный прежней версией, – без признака неполноты
        assert "(20)" in llm_link.link_view(profile, {"outcome": "ok", "models": 20, "steps": []})["summary"]


def test_refused_admission_of_the_full_list_is_not_hidden(external_loopback):
    """Профиль выключили между двумя запросами списка: отказ допуска виден, хотя первая страница уже есть."""
    from app.llm_messages import MessagesClient
    with FakeMessagesApi(models=[f"m{i}" for i in range(26)], tls=True, require_key=False) as server:
        client = MessagesClient(server.url)
        client.trust, client.fallback_model = "external", "m3"

        def admission() -> None:
            if server.requests:
                raise SendNotAllowed("Профиль выключен.")
        client.admission = admission
        with pytest.raises(SendNotAllowed):
            client.list_models()
        assert len(server.requests) == 1


def test_a_recovered_name_and_the_second_address_stay_one_pass(web, external_loopback, fake, monkeypatch):
    """Повтор после временной ошибки имён и переход ко второму адресу работают внутри одного прохода; порт – тот же."""
    profile = external_profile(web, fake.url)
    monkeypatch.setattr(llm_net, "RESOLVE_RETRY_WAIT_S", (0.0,))
    monkeypatch.setattr(llm_net, "external_address_ok", lambda ip, hosts=None: str(ip) in ("127.0.0.1", "127.0.0.9"))
    asked, tried = [], []

    def names(host, port, *a, **kw):
        asked.append((host, port))
        if len(asked) == 1:
            raise socket.gaierror(socket.EAI_AGAIN, "temporary")
        return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", (ip, port)) for ip in ("127.0.0.9", "127.0.0.1")]
    real = socket.socket.connect

    def connect(self, address):
        tried.append(address)
        if address[0] == "127.0.0.9":
            raise ConnectionRefusedError(10061, "refused")
        return real(self, address)
    monkeypatch.setattr(llm_net.socket, "getaddrinfo", names)
    monkeypatch.setattr(llm_net.socket.socket, "connect", connect)
    link_post(web, profile)
    assert saved(web, profile)["outcome"] == "ok" and states(web, profile) == ["passed"] * 4
    assert asked == [("external-test.example", fake.port)] * 2
    assert [a[1] for a in tried] == [fake.port] * 2 and [a[0] for a in tried] == ["127.0.0.9", "127.0.0.1"]
    assert fake.paths() == ["/v1/models"], "второго прохода нет"


def test_system_proxy_is_not_used(web, external_loopback, fake, monkeypatch):
    for name in ("HTTPS_PROXY", "https_proxy", "ALL_PROXY"):
        monkeypatch.setenv(name, "http://127.0.0.1:9")
    profile = external_profile(web, fake.url)
    link_post(web, profile)
    assert saved(web, profile)["outcome"] == "ok" and fake.paths() == ["/v1/models"]


# ============================================================================ ответы провайдера

@pytest.mark.parametrize("status,outcome,words", [
    (401, "key", "провайдер не принял ключ (HTTP 401)"),
    (403, "key", "провайдер не принял ключ (HTTP 403)"),
    (402, "balance", "на счёте провайдера нет средств (HTTP 402). Пополните баланс"),
    (404, "address", "списка моделей по адресу профиля нет (HTTP 404)"),
    (405, "address", "списка моделей по адресу профиля нет (HTTP 405)"),
    (302, "address", "списка моделей по адресу профиля нет (HTTP 302)"),
    (429, "limit", "превышен предел запросов провайдера (HTTP 429). Подождите минуту"),
    (500, "provider", "сбой на стороне провайдера (HTTP 500)"),
    (503, "provider", "сбой на стороне провайдера (HTTP 503)"),
    (422, "refused", "отклонил запрос списка моделей (HTTP 422)"),
])
def test_chat_api_answers(web, external_loopback, fake, status, outcome, words):
    headers = {"Location": "https://example.com/v1/models"} if status == 302 else None
    fake.models_answers = [("http", status, {"error": {"message": f"echo {KEY}"}}, headers)] * 2
    profile = external_profile(web, fake.url)
    r = link_post(web, profile, key=KEY, requires_key="1")
    entry = saved(web, profile)
    assert (entry["outcome"], entry["status"], entry["ok"]) == (outcome, status, False)
    assert states(web, profile) == ["passed", "passed", "passed", "failed"], "ответ с отказом – не список моделей"
    assert words in summary(r) and "callout-err provider-link" in r.text
    assert fake.paths() == ["/v1/models"], "ни повтора, ни перехода по перенаправлению"


@pytest.mark.parametrize("body,outcome", [({"object": "page"}, "wrong_server"), ([1], "wrong_server"),
                                          ({"data": []}, "empty")])
def test_success_status_with_a_wrong_body(web, external_loopback, fake, body, outcome):
    """200 с чужим телом – ответил не тот сервер; пустой список моделей связью подтверждён, моделью – нет."""
    fake.models_answers = [("http", 200, body)]
    profile = external_profile(web, fake.url)
    r = link_post(web, profile)
    assert saved(web, profile)["outcome"] == outcome and saved(web, profile)["ok"] is False
    assert states(web, profile)[-1] == ("failed" if outcome == "wrong_server" else "passed")
    assert ("похоже, это не тот сервер" in summary(r)) is (outcome == "wrong_server")


@pytest.mark.parametrize("data,outcome", [([{"name": "m"}], "wrong_server"), ([1, None], "wrong_server"),
                                          ([{"id": " "}], "wrong_server"), ([], "empty"),
                                          ([{"id": {"name": "flash-model"}}], "wrong_server"),
                                          ([{"id": ["flash-model"]}], "wrong_server"), ([{"id": 7}], "wrong_server"),
                                          ([{"id": True}], "wrong_server"), ([{"id": 7}, {"id": "flash-model"}], "ok"),
                                          ([{"name": "m"}, {"id": "flash-model"}], "ok")])
@pytest.mark.parametrize("kind", ["chat_completions", "messages"])
@pytest.mark.parametrize("model", ["flash-model", ""])
def test_list_without_a_single_model_is_not_an_empty_list(external_loopback, kind, data, outcome, model):
    """Массив data есть, но ни одной записи модели в нём нет – ответил не тот сервер, а не «список пуст» и не «модели нет
    в списке». Имя модели – только непустая строка: число или объект в id пишет чужой сервер."""
    from app.llm_messages import MessagesClient
    with FakeChatApi(tls=True) as server:
        server.models_answers = [("http", 200, {"data": data})]
        client = (MessagesClient if kind == "messages" else ChatCompletionsClient)(server.url)
        client.trust = "external"
        result = llm_link.check_link(client, kind, model)
    assert result["outcome"] == outcome and result["models"] == (1 if outcome == "ok" else 0)
    assert result["steps"][-1]["state"] == ("failed" if outcome == "wrong_server" else "passed")


@pytest.mark.parametrize("status", [401, 403])
def test_refusal_without_a_key_does_not_blame_the_key(web, external_loopback, fake, status):
    """Профиль без ключа: «не принял ключ» было бы неправдой – ключа в запросе не было."""
    fake.models_answers = [("http", status, {"error": {"message": "no"}})]
    profile = external_profile(web, fake.url)
    r = link_post(web, profile)
    assert "Authorization" not in fake.headers[-1]
    assert summary(r) == (f"Связь есть, но провайдер отказал в доступе (HTTP {status}), а запрос шёл без ключа. Отметьте в "
                          "профиле «Сервер требует ключ» и введите ключ.")


def test_step_says_whether_the_key_is_sent_and_the_button_does_not_guess(web, external_loopback, fake):
    """Шаг выполненного запроса называет способ входа. Кнопка сначала сохраняет форму, где «Сервер требует ключ» могли
    только что отметить или снять, поэтому её подсказка о ключе не говорит – ни у профиля с ключом, ни без него."""
    profile = external_profile(web, fake.url)

    def words(**fields) -> tuple[str, bool]:
        page = link_post(web, profile, **fields).text
        return re.findall(r'<li data-state="[a-z]+"><span>(.*?)</span>', page)[-1], "Authorization" in fake.headers[-1]

    def hint(lang: str = "ru") -> str:
        web.client.post("/settings/language", data={"lang": lang}, headers=ORIGIN, follow_redirects=False)
        return provider_form(web, profile).buttons["provider-link-check"]["title"]
    # причина: длинный список Messages API запрашивается ещё раз, «один запрос» было бы неверно
    russian = "Запрос списка моделей: видно, на каком шаге обрыв. Токены не расходуются."
    english = "A model list request: it shows the step where the connection breaks. No tokens are spent."
    assert (hint("en"), hint()) == (english, russian)
    assert words() == ("Список моделей (запрос без ключа)", False)
    assert words(key=KEY, requires_key="1") == ("Список моделей (запрос с ключом)", True)
    assert (hint("en"), hint()) == (english, russian)


@pytest.mark.parametrize("lang,shown", [
    ("ru", [("Имя сервера (DNS)", "прошёл", "7 мс"), ("Соединение", "прошёл", "1,2 с"),
            ("Защищённый канал (TLS)", "не прошёл", "345 мс"), ("Список моделей (запрос без ключа)", "не выполнялся", "")]),
    ("en", [("Server name (DNS)", "passed", "7 ms"), ("Connection", "passed", "1.2 s"),
            ("Secure channel (TLS)", "failed", "345 ms"), ("Model list (request without a key)", "not run", "")])])
def test_page_shows_the_state_and_time_of_every_step(web, external_loopback, fake, lang, shown):
    """То, что видит человек: у каждого выполненного шага – число и единица, у пропущенного времени нет."""
    db = web.app.state.db
    profile = external_profile(web, fake.url)
    link_post(web, profile)
    checks = db.get_settings()["provider_checks"]
    checks[str(profile["id"])]["link"].update(outcome="tls", ok=False, steps=[
        {"step": "name", "state": "passed", "ms": 7}, {"step": "connect", "state": "passed", "ms": 1234},
        {"step": "tls", "state": "failed", "ms": 345}, {"step": "models", "state": "skipped", "ms": None}])
    db.set_settings({"provider_checks": checks})
    web.client.post("/settings/language", data={"lang": lang}, headers=ORIGIN, follow_redirects=False)
    page = web.client.get(f"/settings/providers/{profile['id']}").text
    steps = re.search(r'<ol class="link-steps">(.*?)</ol>', page, re.S).group(1)
    rows = re.findall(r'<li data-state="(\w+)"><span>(.*?)</span> <strong>(.*?)</strong>(.*?)</li>', steps, re.S)
    assert [r[0] for r in rows] == ["passed", "passed", "failed", "skipped"]
    assert [(label, word, re.sub(r"<[^>]+>", "", rest).strip()) for _state, label, word, rest in rows] == shown


@pytest.mark.parametrize("kind", ["chat_completions", "messages"])
def test_port_zero_is_refused_and_not_replaced(web, external_loopback, fake, monkeypatch, kind):
    """Порт 0 – неверный адрес, а не «порт не указан»: форма не сохраняется, прежний адрес цел, к порту 443 никто не идёт.
    Рядом: адрес без порта и с портом 443 принимается."""
    from app.llm_messages import MessagesClient
    profile = external_profile(web, fake.url)
    looked = []
    monkeypatch.setattr(llm_net.socket, "getaddrinfo", lambda *a, **kw: looked.append(a) or [])
    r = link_post(web, profile, kind=kind, base_url="https://external-test.example:0/v1")
    assert r.status_code == 400 and "В адресе внешнего сервера неверный порт" in r.text
    assert web.app.state.db.get_provider(profile["id"])["base_url"] == profile["base_url"]
    web.client.post("/settings/language", data={"lang": "en"}, headers=ORIGIN, follow_redirects=False)
    r = link_post(web, profile, kind=kind, base_url="https://external-test.example:0/v1")
    page = html.unescape(r.text)
    assert r.status_code == 400 and "неверный порт" not in page
    assert "The port in the external server address is invalid: use an address like https://api.example.com." in page
    client = (MessagesClient if kind == "messages" else ChatCompletionsClient)("https://external-test.example:0/v1")
    client.trust = "external"
    with pytest.raises(LlmError, match="неверный порт"):
        client.list_models()
    assert looked == [] and fake.paths() == []
    for url in ("https://external-test.example/v1", "https://external-test.example:443/v1"):
        assert llm_net.external_target(url).port == 443


@pytest.mark.parametrize("url,trust", [("http://127.0.0.1:0/v1", "local"), ("https://10.0.0.5:0/v1", "lan")])
def test_port_zero_of_an_own_server_is_refused(url, trust):
    client = ChatCompletionsClient(url)
    client.trust = trust
    with pytest.raises(LlmError, match="В адресе сервера модели неверный порт"):
        client.check_url()


@pytest.mark.parametrize("path,sent", [("/модель", "/%D0%BC%D0%BE%D0%B4%D0%B5%D0%BB%D1%8C/models"),
                                       ("/my api/v1", "/my%20api/v1/models"), ("/a%20b", "/a%20b/models")])
def test_path_that_is_not_plain_latin_is_encoded(web, external_loopback, fake, path, sent):
    """Кириллица и пробел в пути адреса – обычный ответ сервера (404), а не внутренняя ошибка приложения."""
    profile = external_profile(web, f"https://external-test.example:{fake.port}{path}")
    r = link_post(web, profile)
    assert r.status_code == 200 and fake.paths() == [sent]
    assert saved(web, profile)["outcome"] == "address" and states(web, profile) == ["passed"] * 3 + ["failed"]
    assert link_post(web, profile, action="probe").status_code == 200
    assert fake.paths()[-1] == sent.replace("/models", "/chat/completions")


def header(server, name: str) -> str | None:
    """Заголовок первого запроса к поддельному серверу; имена заголовков – без учёта регистра."""
    return {k.lower(): v for k, v in server.requests[0]["headers"].items()}.get(name)


@pytest.mark.parametrize("mode,outcome,last", [("ok", "ok", "passed"), (401, "key", "failed"), (403, "key", "failed"),
                                               (404, "no_list", "failed"), (405, "no_list", "failed"),
                                               (501, "no_list", "failed"), (402, "balance", "failed"),
                                               (429, "limit", "failed"), (500, "provider", "failed"),
                                               (503, "provider", "failed"), (529, "provider", "failed")])
@pytest.mark.parametrize("model", ["flash-model", ""])
def test_messages_api_answers(external_loopback, mode, outcome, last, model):
    """Messages API без списка моделей (404, 405, 501): связь есть, модель не подтверждена – и когда имя модели в
    профиле есть, и когда его нет; имя из профиля вместо списка успехом не считается. Остальные отказы – те же, что у
    чат-завершений: баланс, предел, сбой провайдера. Запрос всегда один."""
    from app.llm_messages import MessagesClient
    with FakeMessagesApi(models=["flash-model"], tls=True) as server:
        server.models_mode = mode
        client = MessagesClient(server.url)
        client.trust, client.fallback_model = "external", model
        client.auth = lambda: {"x-api-key": KEY}
        result = llm_link.check_link(client, "messages", model)
    assert result["outcome"] == outcome and [s["state"] for s in result["steps"]] == ["passed"] * 3 + [last]
    view = llm_link.link_view({"kind": "messages", "auth": "bearer", "base_url": server.url, "default_model": model}, result)
    assert view["tone"] == {"ok": "ok", "no_list": "warn"}.get(outcome, "err")
    assert [r["path"] for r in server.requests] == ["/v1/models"], "без повтора"
    assert header(server, "x-api-key") == KEY, "запрос шёл с ключом"
    assert result["status"] == (None if mode == "ok" or outcome == "no_list" and model else mode)
    words = {"key": f"Связь есть, но провайдер не принял ключ (HTTP {mode}). Проверьте ключ в профиле и его права",
             "balance": "на счёте провайдера нет средств (HTTP 402). Пополните баланс",
             "limit": "превышен предел запросов провайдера (HTTP 429). Подождите минуту",
             "provider": f"сбой на стороне провайдера (HTTP {mode}). Повторите позже"}
    if outcome in words:
        assert words[outcome] in view["summary"]
    else:
        assert outcome in ("ok", "no_list")
    if outcome == "no_list":
        assert result["models"] == 0
        assert view["summary"].startswith("Сервер доступен, но список моделей не отдаёт: ни модель, ни ключ")


@pytest.mark.parametrize("status", [401, 403])
def test_messages_api_refusal_without_a_key(external_loopback, status):
    """Messages API, профиль без ключа: ключа в запросе не было, и совет – ввести его, а не проверить."""
    from app.llm_messages import MessagesClient
    with FakeMessagesApi(models=["flash-model"], tls=True) as server:
        server.models_mode, server.require_key = status, False  # отказ – по заданному статусу
        client = MessagesClient(server.url)
        client.trust, client.fallback_model = "external", "flash-model"
        result = llm_link.check_link(client, "messages", "flash-model")
        assert header(server, "x-api-key") is None and len(server.requests) == 1
    profile = {"kind": "messages", "auth": "none", "base_url": server.url, "default_model": "flash-model"}
    assert llm_link.link_view(profile, result)["summary"] == (
        f"Связь есть, но провайдер отказал в доступе (HTTP {status}), а запрос шёл без ключа. Отметьте в профиле «Сервер "
        "требует ключ» и введите ключ.")


# ============================================================================ без сети

def test_disabled_profile_and_switched_off_internet_make_no_requests(web, external_loopback, fake, monkeypatch):
    profile = external_profile(web, fake.url)
    link_post(web, profile)
    looked = []
    monkeypatch.setattr(llm_net.socket, "getaddrinfo", lambda *a, **kw: looked.append(a) or [])
    before = fake.paths()
    r = link_post(web, profile, enabled="0")
    assert r.status_code == 400 and "Связь не проверена: профиль выключен." in r.text
    assert web.app.state.db.get_provider(profile["id"])["enabled"] in (0, False)
    monkeypatch.setenv("LLM_EXTERNAL", "0")
    r = link_post(web, profile, enabled="0")
    assert r.status_code == 400 and "внешние провайдеры выключены на этой установке" in r.text
    assert link_post(web, profile, enabled="1").status_code == 400
    assert looked == [] and fake.paths() == before


def test_refusal_inside_the_client_is_not_a_step(web, external_loopback, fake, monkeypatch):
    """Профиль выключили между сохранением и отправкой: отказ клиента до сети – все шаги «не выполнялся»."""
    profile = external_profile(web, fake.url)
    db = web.app.state.db
    client = service_client(web.app.state.web.make_client, server_of(profile), db)
    db.update_provider(profile["id"], {"enabled": 0})
    result = llm_link.check_link(client, "chat_completions", "flash-model")
    assert result["outcome"] == "not_sent" and {s["state"] for s in result["steps"]} == {"skipped"}
    db.update_provider(profile["id"], {"enabled": 1})
    monkeypatch.setenv("LLM_EXTERNAL", "0")  # отказ внутри шага имени – тоже до службы имён
    client = service_client(web.app.state.web.make_client, server_of(db.get_provider(profile["id"])), db)
    result = llm_link.check_link(client, "chat_completions", "flash-model")
    assert result["outcome"] == "not_sent" and {s["state"] for s in result["steps"]} == {"skipped"}
    assert fake.paths() == [] and client.on_step is None


def test_container_without_the_collector_names_the_collector(web, external_loopback, fake, monkeypatch):
    """Контейнер не знает адресов компьютера: причина – сборщик метрик, а не профиль и не ключ; до службы имён не дошло."""
    profile = external_profile(web, fake.url)
    looked = []
    monkeypatch.setattr(llm_net, "in_container", lambda: True)
    monkeypatch.setattr(llm_net, "HOST_SOURCE", None)
    monkeypatch.setattr(llm_net.socket, "getaddrinfo", lambda *a, **kw: looked.append(a) or [])
    r = link_post(web, profile)
    assert saved(web, profile)["outcome"] == "host_unknown" and states(web, profile) == ["skipped"] * 4
    assert summary(r) == ("Запрос не отправлен, связь не проверена: сборщик метрик не передал адреса этого компьютера. "
                          "Запустите его в PowerShell из папки приложения: .\\scripts\\host-metrics.ps1 -Action Start – и "
                          "повторите проверку.")
    assert looked == [] and fake.paths() == []


def busy_client(web, profile: dict):
    """Клиент профиля, который прямо сейчас правят: блокировку получить не удалось."""
    client = service_client(web.app.state.web.make_client, server_of(profile), web.app.state.db)

    def gate():
        raise TimeoutError("профиль правится слишком долго")
    client.gate = gate
    return client


def test_profile_locked_by_an_edit_asks_to_repeat(web, external_loopback, fake):
    profile = external_profile(web, fake.url)
    result = llm_link.check_link(busy_client(web, profile), "chat_completions", "flash-model")
    assert result["outcome"] == "busy" and [s["state"] for s in result["steps"]] == ["skipped"] * 4
    assert llm_link.link_view(profile, result)["summary"] == (
        "Запрос не отправлен, связь не проверена: профиль в это время правили. Повторите проверку.")
    assert fake.paths() == []


def test_link_button_of_a_saved_external_profile(web, external_loopback, fake):
    """Кнопка есть на странице сохранённого внешнего профиля и сама запускает проверку – с полями открытой формы; у
    нового профиля кнопки нет."""
    profile = external_profile(web, fake.url)
    form = provider_form(web, profile)
    button = form.buttons["provider-link-check"]
    assert (button["type"], button["name"], button["value"]) == ("submit", "action", "link_check")
    r = web.client.post(form.action, headers=ORIGIN, data={**form.fields, button["name"]: button["value"]})
    assert r.status_code == 200 and summary(r).startswith("Связь есть") and fake.paths() == ["/v1/models"]
    new = ProviderForm(web.client.get("/settings/providers/new?preset=deepseek").text)
    assert "provider-save" in new.buttons and "provider-link-check" not in new.buttons


def test_own_server_has_no_such_check(web, fake):
    """Свой сервер проверяет «Проверить»: кнопки нет, прямой запрос получает отказ."""
    with FakeChatApi() as own:
        assert post_profile(web, "/settings/providers/new", name="Свой", base_url=own.url, default_model="m",
                            action="save").status_code == 303
        profile = next(p for p in web.app.state.db.list_providers() if p["name"] == "Свой")
        assert 'id="provider-link-check"' not in web.client.get(f"/settings/providers/{profile['id']}").text
        before = own.paths()
        r = post_profile(web, f"/settings/providers/{profile['id']}", name="Свой", base_url=own.url, default_model="m",
                         action="link_check")
        assert r.status_code == 400 and "для профиля внешнего провайдера" in r.text and own.paths() == before


# ============================================================================ ключ и устаревание

def test_the_key_stays_out_of_the_log_and_the_result(web, external_loopback, fake, caplog):
    """Провайдер вернул ключ в тексте ошибки: в журнале, в сохранённом итоге и на странице ключа нет."""
    profile = external_profile(web, fake.url)
    fake.models_answers = [("http", 401, {"error": {"message": f"bad key {KEY}"}})]
    with caplog.at_level(logging.DEBUG):
        r = link_post(web, profile, key=KEY, requires_key="1")
    assert fake.headers[-1].get("Authorization") == f"Bearer {KEY}", "проверка шла с ключом профиля"
    assert saved(web, profile)["outcome"] == "key"
    everything = json.dumps(web.app.state.db.get_settings(), ensure_ascii=False, default=str) + caplog.text + r.text
    assert KEY not in everything and "bad key" not in json.dumps(saved(web, profile))
    assert f"проверка связи: профиль {profile['id']}, исход key, HTTP 401" in caplog.text


def test_profile_and_key_changes_make_the_result_stale(web, external_loopback, fake):
    db = web.app.state.db
    profile = external_profile(web, fake.url)
    link_post(web, profile, key=KEY, requires_key="1")
    assert start_page(web, profile)[0].startswith("Проверка связи: Связь есть")

    def page_link() -> bool:
        return 'id="provider-link"' in web.client.get(f"/settings/providers/{profile['id']}").text
    assert page_link()
    db.update_provider(profile["id"], {"name": "Переименован"})
    assert start_page(web, profile)[0] == NOT_RUN and not page_link()
    from app.provider_keys import delete_key, load_key, save_key
    for change in (lambda: save_key(db, profile["id"], KEY + "9", fake.url, ()), lambda: delete_key(db, profile["id"])):
        current = db.get_provider(profile["id"])
        link_post(web, current, requires_key="1")
        assert page_link()
        assert load_key(db, profile["id"])
        change()
        assert start_page(web, profile)[0] == NOT_RUN and not page_link()


def test_key_replaced_during_the_check_does_not_inherit_its_result(web, external_loopback, fake, monkeypatch):
    from app.provider_keys import save_key
    db = web.app.state.db
    profile = external_profile(web, fake.url)
    real = llm_link.check_link

    def replaced(*args):
        result = real(*args)
        save_key(db, profile["id"], KEY + "8", fake.url, ())
        return result
    monkeypatch.setattr(llm_link, "check_link", replaced)
    link_post(web, profile, key=KEY, requires_key="1")
    assert start_page(web, profile)[0] == NOT_RUN


# ============================================================================ последний настоящий запрос

def test_payment_refusal_stays_next_to_the_successful_check(web, external_loopback, fake):
    """Разбор получил 402 → связь проверена → «Продолжить»: до следующего обращения видны и 402, и успешная проверка;
    следующее обращение запись заменило."""
    db = web.app.state.db
    pid, profile = external_project(web, fake)
    assert start_page(web, profile) == (NOT_RUN, "")
    assert 'traffic" id="profile-link"' in web.client.get("/examples").text
    fake.answers += [("http", 402, {"error": {"message": f"no funds {KEY}"}})]
    run_id = start_run(web, pid, model="flash-model")
    assert wait_run(web, run_id)["state"] == "paused"
    refused = "Последний запрос к провайдеру (разбор находки): на счёте провайдера нет средств (HTTP 402)"
    assert start_page(web, profile)[1].startswith(refused)
    link_post(web, profile)
    link, last = start_page(web, profile)
    assert link.startswith("Проверка связи: Связь есть: провайдер отдал список моделей (2)") and last.startswith(refused)
    page = web.client.get("/examples").text
    assert 'traffic text-ok" id="profile-link"' in page and 'traffic text-err" id="profile-last-request"' in page
    assert re.search(r" · \d{4}-\d\d-\d\d|· \d\d\.\d\d\.\d{4}", last), last  # время записи показано
    entry = db.get_settings()["provider_last_request"][str(profile["id"])]
    assert (entry["work"], entry["outcome"], entry["status"]) == ("triage", "balance", 402) and KEY not in str(entry)
    # пробный ответ – не настоящий запрос: запись прежняя
    link_post(web, profile, action="probe")
    assert db.get_settings()["provider_last_request"][str(profile["id"])] == entry
    # «Продолжить»: обращение ушло и ещё без ответа – видны и прежний отказ 402, и успешная проверка
    release, sent = threading.Event(), len(fake.chats())
    fake.answers[:] = [("hold", release, verdict_answer("false_positive"))]
    try:
        web.client.post(f"/runs/{run_id}/resume", headers=ORIGIN, follow_redirects=False)
        until = time.monotonic() + 20
        while len(fake.chats()) == sent and time.monotonic() < until:
            time.sleep(0.02)
        assert len(fake.chats()) == sent + 1, "прогон продолжен и ждёт ответа модели"
        link, last = start_page(web, profile)
        assert link.startswith("Проверка связи: Связь есть") and last.startswith(refused)
        assert db.get_settings()["provider_last_request"][str(profile["id"])] == entry
    finally:
        release.set()
    assert wait_run(web, run_id)["state"] == "done"
    assert start_page(web, profile)[1].startswith("Последний запрос к провайдеру (разбор находки): ответ получен")
    assert 'traffic text-ok" id="profile-last-request"' in web.client.get("/examples").text


def test_question_counts_and_cache_and_other_profiles_do_not(web, external_loopback, fake):
    db = web.app.state.db
    pid, profile = external_project(web, fake)
    other = external_profile(web, fake.url, name="Другой")
    assert wait_run(web, start_run(web, pid, model="flash-model"))["state"] == "done"
    entry = db.get_settings()["provider_last_request"][str(profile["id"])]
    sent = len(fake.chats())
    assert wait_run(web, start_run(web, pid, model="flash-model"))["cached"] > 0  # готовые ответы: запросов нет
    assert len(fake.chats()) == sent and db.get_settings()["provider_last_request"] == {str(profile["id"]): entry}
    assert start_page(web, other)[1] == "", "запрос другого профиля сюда не относится"
    fid, _card = card_of(web, pid, db.sast_queue(pid, "all")[0])
    ask = {"question": "А если параметр из сессии?", "model": "flash-model"}
    fake.answers += [("http", 429, {"error": {"message": "slow down"}})] * 4
    web.client.post(f"/projects/{pid}/findings/{fid}/ask", headers=AS_JSON, data=ask)
    assert start_page(web, profile)[1].startswith(
        "Последний запрос к провайдеру (вопрос к модели): превышен предел запросов провайдера (HTTP 429)")
    fake.answers[:] = [ask_answer("Нет.", "нет")]
    web.client.post(f"/projects/{pid}/findings/{fid}/ask", headers=AS_JSON, data=ask)
    assert start_page(web, profile)[1].startswith("Последний запрос к провайдеру (вопрос к модели): ответ получен")


def test_failed_record_is_logged_and_does_not_stop_the_run(web, external_loopback, fake, monkeypatch, caplog):
    db = web.app.state.db
    pid, _profile = external_project(web, fake)
    real = type(db).update_json_entry

    def broken(self, key, *args, **kw):
        if key == "provider_last_request":
            raise RuntimeError("no write")
        return real(self, key, *args, **kw)
    monkeypatch.setattr(type(db), "update_json_entry", broken)
    with caplog.at_level(logging.ERROR):
        run = wait_run(web, start_run(web, pid, model="flash-model"))
    assert run["state"] == "done" and run["failed"] == 0
    assert "итог последнего запроса к провайдеру не записан" in caplog.text
    assert "provider_last_request" not in db.get_settings()


def error(kind=LlmError, *, sent=False, status=None, reason=None) -> LlmError:
    e = kind("текст") if kind is not LlmError else LlmError("текст", status=status, reason=reason)
    e.sent = sent
    return e


@pytest.mark.parametrize("raised,outcome", [
    (None, "ok"),
    (error(SendNotAllowed), ""), (error(PromptOverflowError), ""),
    (error(SendNotAllowed, sent=True), "off"), (error(PromptOverflowError, sent=True), "window"),
    (error(sent=True, reason="deadline"), "deadline"), (error(sent=True, reason="budget"), "stopped"),
    (error(ResolveError), "name"), (error(), "no_link"),
    (error(sent=True), "unknown"), (error(sent=True, status=502), "unknown"), (error(sent=True, status=500), "provider"),
    (error(sent=True, status=401), "key"), (error(sent=True, status=404), "address"),
    (error(sent=True, reason="length"), "rejected"), (error(sent=True, reason="bad_format"), "rejected"),
])
def test_request_outcomes(raised, outcome):
    assert llm_link.request_outcome(raised) == outcome


def test_refusals_before_the_network_are_named_as_they_are(web, external_loopback, fake, monkeypatch):
    """Настоящие ошибки клиента: имя ведёт во внутреннюю сеть – так и сказано, а не «соединения нет»; правка профиля
    обращения не дала – прежняя запись остаётся."""
    db = web.app.state.db
    profile = external_profile(web, fake.url)
    execution = {"trust": "external", "provider_id": profile["id"]}
    link_post(web, profile, key=KEY, requires_key="1")
    client = service_client(web.app.state.web.make_client, server_of(db.get_provider(profile["id"])), db)

    def ask(client) -> None:
        with pytest.raises(LlmError), llm_link.recorded_request(db, execution, "ask"):
            client.chat_json("flash-model", [{"role": "user", "content": "?"}], {"ok": "x"}, ["ok"], {})
    monkeypatch.setattr(llm_net, "external_address_ok", lambda ip, hosts=None: False)
    ask(client)
    shown = llm_link.last_request_view(db, profile["id"])["text"]
    assert shown == ("Последний запрос к провайдеру (вопрос к модели): запрос не ушёл: имя сервера ведёт не в интернет, а во "
                     "внутреннюю сеть или на этот компьютер")
    ask(busy_client(web, db.get_provider(profile["id"])))
    assert llm_link.last_request_view(db, profile["id"])["text"] == shown
    assert fake.paths() == ["/v1/models"]


def test_only_external_profiles_are_recorded(web):
    db = web.app.state.db
    for execution in ({"trust": "local", "provider_id": 1}, {"trust": "lan", "provider_id": 1},
                      {"trust": "external", "provider_id": None}, None):
        with llm_link.recorded_request(db, execution, "triage"):
            pass
    assert "provider_last_request" not in db.get_settings()
    with pytest.raises(LlmError), llm_link.recorded_request(db, {"trust": "external", "provider_id": 5}, "ask"):
        raise error(sent=True, status=402)
    assert db.get_settings()["provider_last_request"]["5"]["outcome"] == "balance"


# ============================================================================ английский и время шага

def test_every_text_is_in_english(web, external_loopback, fake):
    db = web.app.state.db
    profile = external_profile(web, fake.url, name="Provider")
    steps = [{"step": s, "state": "passed", "ms": 1500} for s in ("name", "connect", "tls", "models")]
    with i18n.use("en"):
        for outcome in [k for k in llm_link.SUMMARIES if k != "no_model"]:
            view = llm_link.link_view(profile, {"outcome": outcome, "status": 402, "models": 3, "steps": steps})
            assert not CYR.search(json.dumps(view, ensure_ascii=False)) and "{" not in view["summary"], view
            keyed = llm_link.link_view({**profile, "auth": "bearer"}, {"outcome": outcome, "status": 402, "steps": steps})
            assert not CYR.search(json.dumps(keyed, ensure_ascii=False)), keyed
        assert view["steps"][0]["time"] == "1.5 s"
        for work in ("triage", "ask"):
            for outcome in (*llm_link.REQUEST_TEXTS, *llm_link.UNSENT_TEXTS):
                for status in (402, 200, None):
                    db.set_settings({"provider_last_request": {str(profile["id"]): {
                        "at": "2026-01-02T03:04:05Z", "work": work, "outcome": outcome, "status": status}}})
                    text = llm_link.last_request_view(db, profile["id"])["text"]
                    assert not CYR.search(text) and "{" not in text, text


@pytest.mark.parametrize("status,answer", [
    (200, "ответ получен, но не по формату"), (299, "ответ получен, но не по формату"),
    (300, "адрес или модель не найдены (HTTP 300)"), (429, "превышен предел запросов провайдера (HTTP 429)")])
def test_answer_before_the_refused_repeat(web, status, answer):
    db = web.app.state.db
    db.set_settings({"provider_last_request": {"5": {"at": "", "work": "ask", "outcome": "busy", "status": status}}})
    assert llm_link.last_request_view(db, 5)["text"] == ("Последний запрос к провайдеру (вопрос к модели): " + answer +
                                                         "; повторный запрос не отправлен: профиль в это время правили")


def test_absent_or_unknown_record_shows_nothing(web):
    """Записи нет, она не объект или исход незнаком (база новее приложения) – строки «последний запрос» нет."""
    db = web.app.state.db
    assert llm_link.last_request_view(db, 5) is None
    for entry in ("balance", {"outcome": "teleport", "status": 402}):
        db.set_settings({"provider_last_request": {"5": entry}})
        assert llm_link.last_request_view(db, 5) is None


@pytest.mark.parametrize("status,outcome", [(300, "address"), (399, "address"), (400, "refused"), (410, "address"),
                                            (418, "refused"), (499, "refused"), (500, "provider"), (529, "provider")])
def test_status_boundaries(status, outcome):
    assert llm_link.status_outcome(status) == outcome


def test_messages_profile_without_a_model_on_the_page(web, external_loopback):
    """Настоящая форма: шлюз Messages API без /models, модель в профиле не выбрана – «список не отдаёт», а не 404."""
    from test_messages_paths import post as post_messages
    with FakeMessagesApi(models=["flash-model"], tls=True) as server:
        server.models_mode = 404
        fields = {"name": "Шлюз", "base_url": server.url, "key": KEY, "default_model": "", "max_output": "4096"}
        assert post_messages(web, "/settings/providers/new", action="save", **fields).status_code == 303
        profile = next(p for p in web.app.state.db.list_providers() if p["name"] == "Шлюз")
        r = post_messages(web, f"/settings/providers/{profile['id']}", action="link_check", **fields)
    assert saved(web, profile)["outcome"] == "no_list" and "callout-warn provider-link" in r.text
    assert start_page(web, profile)[0].startswith("Проверка связи: Сервер доступен, но список моделей не отдаёт")


def test_step_time_words():
    assert [llm_link.step_time(x) for x in (0, 999, 1000, 12340, None)] == ["0 мс", "999 мс", "1,0 с", "12,3 с", ""]


def test_step_times_are_the_time_between_marks():
    """Время шага – до начала следующего."""
    now = iter([1.0, 1.25, 1.75, 2.75, 6.75, 7.25])
    trace = llm_link.LinkTrace(clock=lambda: next(now))
    for name in ("name", "connect", "tls", "models", "answer"):
        trace(name)
    assert [s["ms"] for s in trace.steps("ok")] == [250, 500, 1000, 4500]


# ============================================================================ адрес сервера в форме – на двух языках

EXTERNAL_HINT = ("нужен адрес вида https://api.example.com", "use an address like https://api.example.com")
LAN_HINT = ("нужен адрес сервера в сети организации, например http://10.0.0.5:8000/v1",
            "use a server address in the organization's network, for example http://10.0.0.5:8000/v1")
LOCAL_HINT = ("нужен адрес вида http://127.0.0.1:8080/v1; разрешённые хосты: localhost, 127.0.0.1, ::1, "
              "host.docker.internal, ollama",
              "use an address like http://127.0.0.1:8080/v1; allowed hosts: localhost, 127.0.0.1, ::1, "
              "host.docker.internal, ollama")
ADDRESS_ERRORS = [
    ("external", "", "Адрес внешнего сервера не задан: {}.", "The external server address is not set: {}."),
    ("external", "https://[bad", "Адрес внешнего сервера не распознан: {}.",
     "The external server address is not recognized: {}."),
    ("external", "http://api.example.com", "Внешний сервер – только https: {}.", "An external server must use https: {}."),
    ("external", "https://u:p@api.example.com", "В адресе внешнего сервера не должно быть имени пользователя и пароля: {}.",
     "The external server address must not contain a user name or password: {}."),
    ("external", "https://10.0.0.5", "Адрес «10.0.0.5» – не адрес в интернете: внешний сервер принимается только с публичным "
     "адресом, {}.", 'The address "10.0.0.5" is not an internet address: an external server is accepted only with a public '
     "address, {}."),
    ("external", "https://api.example.com:0/v1", "В адресе внешнего сервера неверный порт: {}.",
     "The port in the external server address is invalid: {}."),
    ("external", "https://api.example.com/v1?x=1", "В адресе внешнего сервера не должно быть «?» и «#»: {}.",
     'The external server address must not contain "?" or "#": {}.'),
    ("external", "https://:443", "Адрес внешнего сервера не распознан: {}.",
     "The external server address is not recognized: {}."),
    ("external", "http:///v1", "Внешний сервер – только https: {}.", "An external server must use https: {}."),
    ("external", "https:///v1", "Адрес внешнего сервера не распознан: {}.",
     "The external server address is not recognized: {}."),
    ("external", "https:// /v1", "Адрес внешнего сервера не распознан: {}.",
     "The external server address is not recognized: {}."),
    ("external", "https://  :443/v1", "Адрес внешнего сервера не распознан: {}.",
     "The external server address is not recognized: {}."),
    ("external", "https://api.example.com :443/v1", "Адрес внешнего сервера не распознан: {}.",
     "The external server address is not recognized: {}."),
    ("external", "https://api\u00a0example.com/v1", "Адрес внешнего сервера не распознан: {}.",
     "The external server address is not recognized: {}."),
    ("lan", "http:// :8000/v1", "Адрес сервера модели не распознан: {}.", "The model server address is not recognized: {}."),
    ("lan", "http://llm server/v1", "Адрес сервера модели не распознан: {}.",
     "The model server address is not recognized: {}."),
    ("local", "http://:8080/v1", "Адрес сервера модели не распознан: {}.", "The model server address is not recognized: {}."),
    ("lan", "http://:8000/v1", "Адрес сервера модели не распознан: {}.", "The model server address is not recognized: {}."),
    ("lan", "", "Адрес сервера модели не задан: {}.", "The model server address is not set: {}."),
    ("local", "http://[bad", "Адрес сервера модели не распознан: {}.", "The model server address is not recognized: {}."),
    ("lan", "http://u:p@10.0.0.5", "Адрес сервера модели не распознан (без имени и пароля): {}.",
     "The model server address is not recognized (no user name or password): {}."),
    ("local", "http://example.org:8080/v1", "Сервер «example.org» не входит в разрешённые – запрос не отправлен, код "
     "находок не должен покидать компьютер: {}.", 'The server "example.org" is not one of the allowed hosts - the request '
     "was not sent, the code of findings must not leave this computer: {}."),
    ("lan", "http://8.8.8.8:8000/v1", "Адрес сервера «8.8.8.8» – не частная сеть: запрос не отправлен, {}.",
     'The server address "8.8.8.8" is not in a private network: the request was not sent, {}.'),
    ("local", "http://127.0.0.1:0/v1", "В адресе сервера модели неверный порт: {}.",
     "The port in the model server address is invalid: {}."),
    ("lan", "http://10.0.0.5:0/v1", "В адресе сервера модели неверный порт: {}.",
     "The port in the model server address is invalid: {}."),
    ("lan", "http://10.0.0.5/v1?x=1", "В адресе сервера модели не должно быть «?» и «#»: {}.",
     'The model server address must not contain "?" or "#": {}.'),
]


@pytest.mark.parametrize("trust,url,russian,english", ADDRESS_ERRORS)
def test_address_error_is_in_the_interface_language(trust, url, russian, english):
    """Текст ошибки – прежний русский, показ – на языке интерфейса; таблица – все отказы проверки адреса чат-завершений."""
    from app.run_errors import shown_error
    hint = {"external": EXTERNAL_HINT, "lan": LAN_HINT, "local": LOCAL_HINT}[trust]
    client = ChatCompletionsClient(url)
    client.trust = trust
    with i18n.use("en"), pytest.raises(LlmError) as caught:
        client.check_url()
    assert str(caught.value) == russian.format(hint[0])
    with i18n.use("en"):
        assert shown_error(str(caught.value)) == english.format(hint[1])
    assert shown_error(str(caught.value)) == russian.format(hint[0])


OLLAMA_HINTS = {
    "local": ("нужен адрес вида http://127.0.0.1:11434; разрешённые хосты: localhost, 127.0.0.1, ::1, "
              "host.docker.internal, ollama", "use an address like http://127.0.0.1:11434; allowed hosts: localhost, 127.0.0.1, "
              "::1, host.docker.internal, ollama"),
    "lan": ("нужен адрес сервера в сети организации, например http://10.0.0.5:11434",
            "use a server address in the organization's network, for example http://10.0.0.5:11434")}


@pytest.mark.parametrize("trust,url,russian,english", [
    ("local", "", "Адрес сервера Ollama не задан (страница «Настройки»): {}.",
     'The Ollama server address is not set ("Settings" page): {}.'),
    ("lan", "", "Адрес сервера Ollama не задан (страница «Настройки»): {}.",
     'The Ollama server address is not set ("Settings" page): {}.'),
    ("local", "http://[bad", "Адрес сервера Ollama не распознан: {}.", "The Ollama server address is not recognized: {}."),
    ("lan", "http://:11434", "Адрес сервера Ollama не распознан: {}.", "The Ollama server address is not recognized: {}."),
    ("lan", "http:// :11434", "Адрес сервера Ollama не распознан: {}.", "The Ollama server address is not recognized: {}."),
    ("lan", "http://llm server:11434", "Адрес сервера Ollama не распознан: {}.",
     "The Ollama server address is not recognized: {}."),
    ("local", "ftp://127.0.0.1", "Адрес сервера Ollama не распознан: {}.", "The Ollama server address is not recognized: {}."),
    ("local", "http://u:p@127.0.0.1:11434", "В адресе сервера Ollama не должно быть имени пользователя и пароля: {}.",
     "The Ollama server address must not contain a user name or password: {}."),
    ("local", "http://127.0.0.1:0", "В адресе сервера Ollama неверный порт: {}.",
     "The port in the Ollama server address is invalid: {}."),
    ("lan", "http://10.0.0.5:11434/?x=1", "В адресе сервера Ollama не должно быть «?» и «#»: {}.",
     'The Ollama server address must not contain "?" or "#": {}.'),
    ("local", "http://127.0.0.1:11434/#x", "В адресе сервера Ollama не должно быть «?» и «#»: {}.",
     'The Ollama server address must not contain "?" or "#": {}.')])
def test_ollama_address_error_is_in_the_interface_language(trust, url, russian, english):
    """То же для Ollama: свой текст у каждого отказа и подсказка по классу сервера – своя сеть или этот компьютер."""
    from app.llm_ollama import OllamaClient
    from app.run_errors import shown_error
    ru, en = OLLAMA_HINTS[trust]
    client = OllamaClient(url)
    client.trust = trust
    with pytest.raises(LlmError) as caught:
        client._target()
    assert str(caught.value) == russian.format(ru) == shown_error(str(caught.value))
    with i18n.use("en"):
        assert shown_error(str(caught.value)) == english.format(en)
