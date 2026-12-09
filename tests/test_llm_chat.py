"""Клиент API чат-завершений (0.9.13, шаг A4, К3–К5 плана): список моделей в общем виде, формат ответа по профилю,
поля рассуждения, общий бюджет отправок (повтор после 429 с Retry-After и повтор не по формату вместе – не больше
трёх), 402 и сбой после отправки – без повтора и с sent, обрыв по длине, фильтр содержимого, один ход с
инструментами (сообщение ассистента целиком), окно модели, статистика «неизвестно», ключ в заголовке и вне ответа;
внешний класс через https с тестовым удостоверяющим центром. Данные выдуманы."""

from __future__ import annotations

import json
import socket
import ssl
import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).parent))

from app import llm_net  # noqa: E402
from app.llm import LlmError, PromptOverflowError, SendNotAllowed  # noqa: E402
from app.llm_chat import ChatCompletionsClient, message_tokens  # noqa: E402
from fake_chat_api import CERTS, FakeChatApi  # noqa: E402

FIELDS = {"verdict": "вердикт", "why": "почему"}
REQUIRED = ["verdict", "why"]
ENUMS = {"verdict": ["true_positive", "false_positive", "uncertain"]}
GOOD = {"verdict": "false_positive", "why": "значение – константа"}
MESSAGES = [{"role": "system", "content": "Ответь объектом JSON."}, {"role": "user", "content": "Находка 1"}]


@pytest.fixture
def fake():
    with FakeChatApi() as server:
        yield server


def client_of(fake: FakeChatApi, **kw) -> ChatCompletionsClient:
    client = ChatCompletionsClient(fake.url, timeout=30)
    client.trust = "local"  # поддельный сервер на 127.0.0.1; внешний класс – отдельный тест ниже
    client.sleep = lambda s: None
    for k, v in kw.items():
        setattr(client, k, v)
    return client


def ask(client: ChatCompletionsClient, **kw):
    return client.chat_json("test-model", MESSAGES, FIELDS, REQUIRED, ENUMS, **kw)


# ============================================================================ сведения о сервере

def test_version_and_list_cost_one_models_request(fake):
    """Без лишних запросов: опрос версии и списка моделей (страница проекта, «Проверить»,
    кэш списка) – один GET /models, а не два; спустя MODELS_REUSE_S – снова запрос."""
    client = client_of(fake)
    client.version()
    client.list_models()
    client.model_info("test-model")
    assert [p for p in fake.paths() if p.endswith("/models")] == [fake.prefix + "/models"]
    client._models_memo = (client._models_memo[0] - client.MODELS_REUSE_S - 1, client._models_memo[1])
    client.list_models()
    assert len([p for p in fake.paths() if p.endswith("/models")]) == 2


def test_models_in_common_shape_and_exact_names(fake):
    fake.models = ["Deep-Model", "a-model"]
    client = client_of(fake)
    models = client.list_models()
    assert [m["name"] for m in models] == ["a-model", "Deep-Model"], "имена как у провайдера, без нормализации"
    assert all(m["capabilities"] is None and m["size"] == 0 and m["digest"] == "" for m in models)
    assert client.model_info("Deep-Model")["name"] == "Deep-Model"
    assert client.model_info("deep-model") == {"name": "deep-model", "digest": ""}, "без :latest и смены регистра"
    assert client.version().startswith("API чат-завершений") and client.ps() == []
    with pytest.raises(LlmError, match="не поддерживается"):
        client.unload_model("a-model")


# ============================================================================ ответ модели

def test_json_object_mode_and_reasoning_fields(fake):
    fake.answers.append(GOOD)
    client = client_of(fake, thinking="enabled", effort="high", max_output=4096)
    obj, stats = ask(client)
    assert obj == GOOD
    body = fake.chats()[0]
    assert body["response_format"] == {"type": "json_object"} and body["thinking"] == {"type": "enabled"}
    assert body["reasoning_effort"] == "high" and body["max_tokens"] == 4096 and body["stream"] is False
    assert "temperature" not in body and "seed" not in body
    assert stats.prompt_tokens == 120 and stats.output_tokens == 40 and stats.attempts == 1
    assert stats.eval_tps == 0.0 and stats.prompt_tps == 0.0 and stats.load_s == 0.0, "скорость неизвестна"
    assert stats.think == "enabled,high"


def test_json_schema_and_no_format_modes(fake):
    fake.answers += [GOOD, GOOD]
    ask(client_of(fake, response_mode="json_schema"))
    ask(client_of(fake, response_mode="none"))
    first, second = fake.chats()
    assert first["response_format"]["type"] == "json_schema"
    assert set(first["response_format"]["json_schema"]["schema"]["required"]) == set(REQUIRED)
    assert "response_format" not in second and "thinking" not in second and "reasoning_effort" not in second


def test_profile_limit_wins_over_ollama_num_predict(fake):
    """Прежде num_predict разбора (3072, параметр Ollama) перекрывал предел профиля (8192) – рассуждающая
    модель обрывалась. Предел ответа удалённого протокола – max_output профиля (ADR-0106 п. 9);
    явный max_tokens вызывающего (пробный ответ) – его."""
    fake.answers += [GOOD, GOOD]
    ask(client_of(fake, max_output=8192), options={"num_predict": 3072})
    assert fake.chats()[0]["max_tokens"] == 8192
    client_of(fake, max_output=8192).chat_json("test-model", MESSAGES, FIELDS, REQUIRED, ENUMS, max_tokens=500)
    assert fake.chats()[1]["max_tokens"] == 500


def test_format_retry_then_good(fake):
    fake.answers += ["не JSON вовсе", GOOD]
    obj, stats = ask(client_of(fake))
    assert obj == GOOD and stats.attempts == 2
    retry = fake.chats()[1]["messages"]
    assert retry[-1]["role"] == "user" and retry[-2]["role"] == "assistant"


def test_blank_lines_before_the_body_are_fine(fake):
    fake.answers.append(("blank_then", GOOD))
    assert ask(client_of(fake))[0] == GOOD


def test_one_budget_for_http_and_format_retries(fake):
    """429 с Retry-After → не по формату → годный: три отправки, ожидание по заголовку."""
    waits = []
    fake.answers += [("http", 429, {"error": {"message": "slow down"}}, {"Retry-After": "7"}), "мусор", GOOD]
    client = client_of(fake)
    client.sleep = waits.append
    obj, stats = ask(client)
    assert obj == GOOD and stats.attempts == 3 and waits == [7.0] and len(fake.chats()) == 3


def test_budget_never_exceeds_three_sends(fake):
    fake.answers += [("http", 503, "busy"), "мусор", "мусор", GOOD]
    with pytest.raises(LlmError, match="не по формату"):
        ask(client_of(fake))
    assert len(fake.chats()) == 3


def test_second_429_is_not_retried(fake):
    fake.answers += [("http", 429, "a"), ("http", 429, "b"), GOOD]
    with pytest.raises(LlmError, match="HTTP 429") as info:
        ask(client_of(fake))
    assert len(fake.chats()) == 2 and info.value.status == 429 and info.value.sent is True


def test_retry_after_is_capped(fake):
    waits = []
    fake.answers += [("http", 429, "a", {"Retry-After": "3600"}), GOOD]
    client = client_of(fake)
    client.timeout = 600
    client.sleep = waits.append
    ask(client)
    assert waits == [60.0]


# 400 своего сервера (класс local, ADR-0159) – с советом про имя модели, окно и формат; прежний текст 400 внешнего
# провайдера («неверный формат») – tests/test_external_wire_bytes.py::test_external_error_texts_are_unchanged
@pytest.mark.parametrize("status, text", [(402, "пополните баланс"), (401, "ключ API не принят"),
                                          (422, "параметры запроса не приняты"),
                                          (400, "проверьте имя модели, окно контекста и формат ответа")])
def test_client_errors_are_not_retried(fake, status, text):
    fake.answers += [("http", status, {"error": {"message": "nope"}}), GOOD]
    with pytest.raises(LlmError, match=text) as info:
        ask(client_of(fake))
    assert len(fake.chats()) == 1 and info.value.status == status and info.value.sent is True
    assert "nope" in info.value.detail


def test_drop_after_send_is_unknown_and_not_retried(fake):
    fake.answers += [("drop",), GOOD]
    with pytest.raises(LlmError) as info:
        ask(client_of(fake))
    assert len(fake.chats()) == 1, "после начала отправки повтора нет: запрос мог быть оплачен"
    assert info.value.sent is True and info.value.status is None


def test_refused_connection_is_not_sent():
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        port = s.getsockname()[1]
    client = ChatCompletionsClient(f"http://127.0.0.1:{port}/v1", timeout=5)
    client.trust = "local"
    with pytest.raises(LlmError) as info:
        ask(client)
    assert info.value.sent is False


def test_length_cut_is_an_error_without_retry(fake):
    fake.answers += [("message", {"role": "assistant", "content": '{"verdict": "tr'}, "length"), GOOD]
    with pytest.raises(LlmError, match="оборван"):
        ask(client_of(fake))
    assert len(fake.chats()) == 1


def test_content_filter_is_an_error(fake):
    fake.answers.append(("message", {"role": "assistant", "content": ""}, "content_filter"))
    with pytest.raises(LlmError, match="фильтром"):
        ask(client_of(fake))


def test_admission_is_checked_before_each_send(fake):
    fake.answers += ["мусор", GOOD]
    client = client_of(fake)
    calls = []

    def before_send():
        calls.append(1)
        if len(calls) == 2:
            raise SendNotAllowed("профиль выключен")

    client.before_send = before_send
    with pytest.raises(SendNotAllowed) as info:
        ask(client)
    assert len(fake.chats()) == 1 and info.value.sent is True


def test_window_from_profile_refuses_before_sending(fake):
    client = client_of(fake, context_window=50, max_output=40)
    with pytest.raises(PromptOverflowError):
        ask(client)
    assert fake.chats() == []
    assert message_tokens([{"role": "assistant", "content": "", "reasoning_content": "x" * 400}]) > 50


def test_key_goes_in_header_and_not_into_the_answer(fake):
    key = "test-chat-key-" + "Zq7" * 5
    fake.answers.append({"verdict": "false_positive", "why": f"ключ {key} отражён"})
    client = client_of(fake)
    client.auth = lambda: {"Authorization": f"Bearer {key}"}
    obj, _ = ask(client)
    assert fake.headers[-1]["Authorization"] == f"Bearer {key}"
    assert key not in obj["why"]


# ============================================================================ один ход с инструментами

def test_turn_returns_the_whole_assistant_message(fake):
    message = {"role": "assistant", "content": "", "reasoning_content": "думаю",
               "tool_calls": [{"id": "c1", "type": "function",
                               "function": {"name": "search", "arguments": "{\"query\": \"demo 1.0\"}"}}]}
    fake.answers.append(("message", message, "tool_calls"))
    tools = [{"type": "function", "function": {"name": "search", "parameters": {"type": "object"}}}]
    turn = client_of(fake, thinking="enabled").chat_turn("test-model", MESSAGES, tools=tools)
    assert turn.message == message and turn.finish_reason == "tool_calls" and turn.tool_calls[0]["id"] == "c1"
    body = fake.chats()[0]
    assert body["tools"] == tools and body["tool_choice"] == "auto" and "response_format" not in body
    assert turn.usage["prompt_tokens"] == 120 and turn.usage["reasoning_tokens"] == 10 and turn.sends == 1


def test_turn_drop_is_unknown(fake):
    fake.answers.append(("drop",))
    with pytest.raises(LlmError) as info:
        client_of(fake).chat_turn("test-model", MESSAGES)
    assert info.value.sent is True and len(fake.chats()) == 1


# ============================================================================ внешний класс по https

def test_external_over_https_with_name_check(monkeypatch):
    """Настоящий путь класса external: https, имя → закреплённый адрес, сертификат по имени, LLM_EXTERNAL. Адрес
    127.0.0.1 в тесте считается публичным (подмена правила адресов) – иначе поддельный сервер недостижим."""
    monkeypatch.setenv("LLM_EXTERNAL", "1")
    monkeypatch.setattr(llm_net, "in_container", lambda: False)
    monkeypatch.setattr(llm_net, "external_address_ok", lambda ip, hosts=None: str(ip) == "127.0.0.1")
    monkeypatch.setattr(llm_net, "_tls_context", lambda: ssl.create_default_context(cafile=str(CERTS / "ca.pem")))
    real = socket.getaddrinfo

    def getaddrinfo(host, port, *args, **kwargs):
        if host == "external-test.example":
            return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("127.0.0.1", port))]
        return real(host, port, *args, **kwargs)
    monkeypatch.setattr(llm_net.socket, "getaddrinfo", getaddrinfo)
    with FakeChatApi(tls=True) as server:
        server.answers.append(GOOD)
        client = ChatCompletionsClient(server.url, timeout=30)
        assert client.trust == "external"
        assert ask(client)[0] == GOOD
        monkeypatch.delenv("LLM_EXTERNAL")
        with pytest.raises(SendNotAllowed, match="LLM_EXTERNAL=1"):
            ask(client)
        assert len(server.chats()) == 1
        plain = ChatCompletionsClient(server.url.replace("https://", "http://"))
        with pytest.raises(LlmError, match="только https"):
            plain.version()


# ============================================================================ фабрики: протокол из профиля и снимка

def test_factories_pick_the_protocol(fake):
    import json as _json

    from app.executors import Server, chat_settings, client_for, new_client, server_of, service_client
    from app.llm_ollama import OllamaClient
    made = []

    def make_ollama(url):
        made.append(url)
        return OllamaClient(url)

    assert isinstance(new_client(make_ollama, "ollama", "http://127.0.0.1:1"), OllamaClient) and made
    assert isinstance(new_client(make_ollama, "chat_completions", fake.url), ChatCompletionsClient)
    from app.llm_messages import MessagesClient
    assert isinstance(new_client(make_ollama, "messages", fake.url), MessagesClient)  # 0.9.14
    with pytest.raises(LlmError, match="не поддерживается"):
        new_client(make_ollama, "responses", fake.url)
    profile = {"id": 5, "kind": "chat_completions", "base_url": fake.url, "trust": "local", "auth": "none",
               "confirmed_addresses_json": "[]",
               "generation_json": _json.dumps({"context_window": 64000, "max_output": 2048, "timeout_s": 60}),
               "capabilities_json": _json.dumps({"response_mode": "json_schema", "thinking": "disabled",
                                                 "effort": "low"})}
    server = server_of(profile)
    assert server == Server(fake.url, True, "local", (), 5, "none", "chat_completions")
    models = service_client(make_ollama, server).list_models()
    assert [m["name"] for m in models] == ["other-model", "test-model"]
    settings = chat_settings(profile)
    assert (settings["response_mode"], settings["thinking"], settings["effort"], settings["max_output"],
            settings["context_window"]) == ("json_schema", "disabled", "low", 2048, 64000)
    snapshot = {"provider_id": None, "kind": "chat_completions", "base_url": fake.url, "trust": "local",
                "options_json": _json.dumps({"timeout_s": 45, "chat": {"response_mode": "none", "max_output": 512}})}
    client = client_for(make_ollama, snapshot)
    assert isinstance(client, ChatCompletionsClient) and client.response_mode == "none" and client.max_output == 512
    assert client.timeout == 45 and client.trust == "local"
    fake.answers.append(GOOD)
    assert ask(client)[0] == GOOD and fake.chats()[-1]["max_tokens"] == 512


# ============================================================================ ревью A4, круг 1

@pytest.mark.parametrize("status", [502, 504])
def test_gateway_timeouts_are_not_retried(fake, status):
    """Шлюз не дождался провайдера: запрос мог быть обработан и оплачен – повтора нет (неизвестный результат)."""
    fake.answers += [("http", status, "gateway"), GOOD]
    with pytest.raises(LlmError) as info:
        ask(client_of(fake))
    assert len(fake.chats()) == 1 and info.value.sent is True


def test_retry_after_as_http_date():
    from app.llm_chat import _retry_after
    assert _retry_after({"Retry-After": "Wed, 21 Oct 2015 07:28:10 GMT"}, now=1445412480.0) == pytest.approx(10.0)
    assert _retry_after({"retry-after": "5"}) == 5.0 and _retry_after({"Retry-After": "soon"}) is None


def test_turn_budget_counts_the_response_schema(fake):
    big = {"type": "json_schema", "json_schema": {"name": "x", "schema": {"description": "y" * 4000}}}
    with pytest.raises(PromptOverflowError):
        client_of(fake, context_window=600, max_output=100).chat_turn("test-model", MESSAGES, response_format=big)
    assert fake.chats() == []


@pytest.mark.parametrize("payload", ["null", "[]", '{"choices": []}', '{"choices": [5]}'])
def test_broken_top_level_answer_is_an_error_after_send(fake, payload):
    fake.answers.append(lambda body: ("http", 200, payload))
    with pytest.raises(LlmError) as info:
        ask(client_of(fake))
    assert info.value.sent is True and len(fake.chats()) == 1


def test_stats_keep_reasoning_and_cache_tokens(fake):
    fake.answers.append(lambda body: ("http", 200, {
        "choices": [{"message": {"role": "assistant", "content": json.dumps(GOOD)}, "finish_reason": "stop"}],
        "usage": {"prompt_tokens": 50, "completion_tokens": 30, "prompt_cache_hit_tokens": 20,
                  "completion_tokens_details": {"reasoning_tokens": 12}}}))
    _, stats = ask(client_of(fake))
    assert (stats.reasoning_tokens, stats.cache_hit_tokens, stats.timing) == (12, 20, "app")
    from app.models import LlmStats
    old = LlmStats.from_dict({"model": "m", "prompt_tokens": 1, "output_tokens": 2, "eval_tps": 3.0, "prompt_tps": 4.0,
                              "total_s": 5.0, "load_s": 0.0, "attempts": 1})
    assert (old.reasoning_tokens, old.cache_hit_tokens, old.timing) == (0, 0, ""), "записи 0.9.12 читаются"


def test_closed_json_with_length_is_accepted_like_ollama(fake):
    fake.answers.append(("message", {"role": "assistant", "content": json.dumps(GOOD)}, "length"))
    assert ask(client_of(fake))[0] == GOOD


def test_snapshot_keeps_chat_settings_and_purpose(fake):
    from app.executors import client_for, execution_values
    profile = {"id": 9, "version": 3, "kind": "chat_completions", "base_url": fake.url, "trust": "local",
               "auth": "none", "confirmed_addresses_json": "[]",
               "generation_json": json.dumps({"context_window": 64000, "max_output": 2048}),
               "capabilities_json": json.dumps({"response_mode": "json_schema", "thinking": "enabled",
                                                "effort": "high"})}
    values = execution_values(profile, "test-model", "triage", 16384, "", purpose="research")
    assert values["purpose"] == "research"
    snapshot = {**values, "id": 1}
    client = client_for(lambda url: None, snapshot)
    assert (client.context_window, client.max_output, client.response_mode, client.thinking, client.effort) == (
        64000, 2048, "json_schema", "enabled", "high")


def test_broken_answer_keeps_usage_and_is_known(fake):
    """Ревью круг 16: ответ получен (HTTP 200), но без choices или не JSON – известная ошибка bad_response, расход
    этой попытки не теряется ни в chat_json, ни в chat_turn."""
    from app.llm import outcome_unknown
    fake.answers.append(lambda body: ("http", 200, {"choices": [], "usage": {"prompt_tokens": 120, "completion_tokens": 40}}))
    with pytest.raises(LlmError) as info:
        ask(client_of(fake))
    assert info.value.reason == "bad_response" and outcome_unknown(info.value) is False
    assert info.value.stats.prompt_tokens == 120 and info.value.stats.output_tokens == 40
    fake.answers.append(lambda body: ("http", 200, {"choices": [], "usage": {"prompt_tokens": 70, "completion_tokens": 5}}))
    with pytest.raises(LlmError) as info:
        client_of(fake).chat_turn("test-model", MESSAGES)
    assert info.value.reason == "bad_response" and info.value.stats.prompt_tokens == 70
    fake.answers.append(lambda body: ("http", 200, "not-json"))
    with pytest.raises(LlmError) as info:
        ask(client_of(fake))
    assert info.value.reason == "bad_response" and outcome_unknown(info.value) is False


# ============================================================================ свой сервер: local и lan (ADR-0159)

def models_paths(fake: FakeChatApi) -> list[str]:
    return [p.rsplit("/", 1)[-1] for p in fake.paths()]


def test_own_server_checks_the_model_with_a_fresh_list_before_each_send(fake):
    """Свежий GET /models перед каждой отправкой – и перед повтором после 503; память списка (version, list_models)
    для проверки не используется."""
    fake.answers += [GOOD, ("http", 503, {"error": {"message": "busy"}}), GOOD]
    client = client_of(fake)
    client.list_models()
    ask(client)
    ask(client)
    assert models_paths(fake) == ["models", "models", "completions", "models", "completions", "models", "completions"]


def test_own_server_model_missing_before_send_is_server_unavailable(fake):
    fake.models = ["other-model"]
    with pytest.raises(LlmError) as info:
        ask(client_of(fake))
    assert str(info.value) == "Модели «test-model» нет в списке моделей сервера: загрузите её на сервере модели."
    assert info.value.server_unavailable and info.value.reason is None and fake.chats() == []


def test_own_server_dropped_model_check_is_server_unavailable_unless_the_profile_is_off(fake):
    """Обрыв самого GET /models перед отправкой – server_unavailable (пауза прогона), POST нет; если профиль к этому
    моменту выключили – SendNotAllowed: своя причина важнее «сервер не отвечает»."""
    fake.models_answers += [("drop",)]
    with pytest.raises(LlmError) as info:
        ask(client_of(fake))
    assert info.value.server_unavailable and not isinstance(info.value, SendNotAllowed) and fake.chats() == []
    fake.models_answers += [("drop",)]
    client = client_of(fake)
    calls = []

    def before_send():
        calls.append(1)
        if len(calls) == 2:  # первый вызов – перед проверкой модели, второй – после её сбоя
            raise SendNotAllowed("профиль выключен")
    client.before_send = before_send
    with pytest.raises(SendNotAllowed):
        ask(client)
    assert fake.chats() == [] and len(calls) == 2


def test_own_server_model_gone_before_the_transport_retry(fake):
    def busy_and_unloaded(body):
        fake.models = []
        return ("http", 503, {"error": {"message": "engine restarting"}})
    fake.answers += [busy_and_unloaded, GOOD]
    with pytest.raises(LlmError) as info:
        ask(client_of(fake))
    assert info.value.server_unavailable and "нет в списке моделей сервера" in str(info.value)
    assert models_paths(fake) == ["models", "completions", "models"], "второго POST нет"


def test_own_server_texts_without_provider_account(fake):
    fake.answers += [("http", 400, {"error": {"message": "context too long"}}),
                     ("http", 403, {"error": {"message": "forbidden"}}),
                     ("http", 403, {"error": "Host not allowed", "code": "bad-host"}),
                     ("http", 503, {"error": {"message": "paused"}}), ("http", 503, {"error": {"message": "paused"}}),
                     ("http", 502, {"error": {"message": "fetch failed", "type": "server_error"}})]
    errors = []
    for _ in range(5):
        with pytest.raises(LlmError) as info:
            ask(client_of(fake))
        errors.append(info.value)
    base = fake.url
    assert str(errors[0]) == (f"Сервер модели ({base}) ответил HTTP 400 на /chat/completions: запрос не принят – "
                              "проверьте имя модели, окно контекста и формат ответа в профиле. Ответ сервера: "
                              "context too long")
    assert str(errors[1]) == (f"Сервер модели ({base}) ответил HTTP 403 на /chat/completions: доступ запрещён – сервер "
                              "не принял запрос: проверьте ключ профиля и настройки доступа на сервере модели. Ответ "
                              "сервера: forbidden")
    assert str(errors[2]).startswith("Сервер модели отклонил имя узла из адреса профиля (403 bad-host).")
    assert "STRATA_ALLOW_DOCKER_HOST=1" in str(errors[2]) and errors[2].error_code == "bad-host"
    assert "временно не принимает запросы" in str(errors[3]) and errors[3].server_unavailable
    assert "шлюз сервера модели не получил ответа от движка" in str(errors[4]) and not errors[4].server_unavailable
    for error in errors:
        assert "личном кабинете" not in str(error) and "провайдера" not in str(error)
    assert not any(e.server_unavailable for e in errors[:3])


def test_own_server_structured_output_failure_falls_back_to_no_format(fake):
    """502 structured_output_failed: ответа модели в нём нет – один повтор без response_format с исходными сообщениями
    в том же бюджете; второй такой ответ – известный исход с советом «без формата»."""
    failed = ("http", 502, {"error": {"type": "structured_output_failed", "message": "bad json"}})
    fake.answers += [failed, GOOD]
    obj, stats = ask(client_of(fake, response_mode="json_object"))
    assert obj == GOOD and stats.attempts == 2
    first, second = fake.chats()
    assert first["response_format"] == {"type": "json_object"} and "response_format" not in second
    assert second["messages"] == MESSAGES
    fake.answers += [failed, failed]
    with pytest.raises(LlmError) as info:
        ask(client_of(fake, response_mode="json_schema"))
    assert info.value.reason == "bad_format" and "«без формата»" in str(info.value) and len(fake.chats()) == 4
    fake.answers.append(failed)
    with pytest.raises(LlmError, match="structured_output_failed"):
        ask(client_of(fake, response_mode="none"))
    assert len(fake.chats()) == 5, "без формата повторять нечего"


def test_own_server_unmetered_send_after_the_format_fallback(fake):
    """Отправка, которую сервер отклонил своей проверкой формата, сгенерирована без расхода в ответе: успешный повтор
    несёт unmetered_sends, ошибка после отката – stats_partial (замеры неполные, app/triage.py)."""
    failed = ("http", 502, {"error": {"type": "structured_output_failed", "message": "bad json"}})
    fake.answers += [failed, GOOD]
    _obj, stats = ask(client_of(fake, response_mode="json_object"))
    assert stats.unmetered_sends == 1 and stats.attempts == 2 and stats.output_tokens == 40
    fake.answers += [failed, failed]
    with pytest.raises(LlmError) as info:
        ask(client_of(fake, response_mode="json_object"))
    assert info.value.reason == "bad_format" and info.value.stats_partial is True
    assert info.value.stats.unmetered_sends == 2
    fake.answers.append(GOOD)
    _obj, stats = ask(client_of(fake, response_mode="json_object"))
    assert stats.unmetered_sends == 0, "без отката расход известен"


@pytest.mark.parametrize("mode", ["none", "json_object"])
def test_own_server_structured_code_on_the_model_check_is_not_a_format_failure(fake, mode):
    """502 structured_output_failed на GET /models перед отправкой – сбой проверки модели (server_unavailable, пауза
    прогона), а не ответ модели: ни совета «без формата», ни повтора без формата, POST нет."""
    fake.models_answers.append(("http", 502, {"error": {"type": "structured_output_failed", "message": "bad"}}))
    fake.answers.append(GOOD)
    with pytest.raises(LlmError) as info:
        ask(client_of(fake, response_mode=mode))
    assert info.value.server_unavailable and info.value.reason is None
    assert "«без формата»" not in str(info.value) and "/models" in str(info.value)
    assert fake.chats() == [] and models_paths(fake) == ["models"]


def test_own_server_404_with_the_model_gone_is_server_unavailable(fake):
    """POST ответил 404, а модели уже нет в свежем /models (выгрузили между проверкой и отправкой) – server_unavailable
    с текстом «модели нет»; модель в списке есть – 404 остаётся ошибкой обращения."""
    def unloaded(body):
        fake.models = []
        return ("http", 404, {"error": {"message": "The model `test-model` does not exist."}})
    fake.answers.append(unloaded)
    with pytest.raises(LlmError) as info:
        ask(client_of(fake))
    assert info.value.server_unavailable and "нет в списке моделей сервера" in str(info.value)
    assert models_paths(fake) == ["models", "completions", "models"]
    fake.models = ["test-model"]
    fake.answers.append(("http", 404, {"error": {"message": "not found"}}))
    with pytest.raises(LlmError) as info:
        ask(client_of(fake))
    assert info.value.status == 404 and not info.value.server_unavailable and "HTTP 404" in str(info.value)
    assert info.value.final_error, "модель в списке – окончательная ошибка без опроса «сервер жив» (круг 2)"
    assert models_paths(fake)[3:] == ["models", "completions", "models"]


def test_own_server_slow_model_list_does_not_suggest_the_request_timeout(fake, monkeypatch):
    """GET /models ждёт INFO_TIMEOUT_S (перед отправкой – и не дольше остатка срока профиля), а не весь срок профиля:
    при медленном списке совета увеличить «Срок одного обращения» нет, подсказка называет оба предела (ревью кода,
    круг 2); сбой проверки – server_unavailable, POST нет."""
    import threading
    from app import llm_chat
    monkeypatch.setattr(llm_chat, "INFO_TIMEOUT_S", 0.5)
    release = threading.Event()

    def slow(_body):
        release.wait(10)
        return None
    fake.models_answers.append(slow)
    try:
        with pytest.raises(LlmError) as info:
            ask(client_of(fake, timeout=290))
    finally:
        release.set()
    assert str(info.value) == (f"Нет ответа от сервера модели ({fake.url}) за 1 с на запрос списка моделей /models: "
                               "сервер перегружен или не отвечает. Этот запрос ждёт до 1 с, а перед отправкой запроса "
                               "модели – и не дольше остатка «Срока одного обращения»: перед повторной отправкой "
                               "остаток бывает меньше 1 с.")
    assert info.value.server_unavailable and fake.chats() == []
    from app import i18n, run_errors
    with i18n.use("en"):
        shown = run_errors.shown_error(str(info.value))
    import re
    assert "waits up to 1 s" in shown and not re.search("[А-Яа-яЁё]", shown), shown


def test_own_server_emits_phase_events_and_window_from_models(fake):
    events = []
    fake.answers += [("http", 503, "busy"), GOOD]
    fake.context_length = 65536
    client = client_of(fake)
    ask(client, progress=events.append)
    assert events == [{"event": "request_started", "attempt": 1}, {"event": "request_started", "attempt": 2},
                      {"event": "response_done"}]
    assert {m["context_length"] for m in client.list_models()} == {65536}
    fake.context_length = True
    client._models_memo = None
    assert {m["context_length"] for m in client.list_models()} == {None}, "не число – окно неизвестно"


def test_own_server_failure_forgets_the_models_list(fake):
    """После сбоя обращения опрос «сервер жив» идёт на сервер, а не к списку в памяти клиента (5 с)."""
    client = client_of(fake)
    client.version()
    fake.answers.append(("drop",))
    with pytest.raises(LlmError):
        ask(client)
    before = len(models_paths(fake))
    client.version()
    assert len(models_paths(fake)) == before + 1


def test_own_server_timeout_suggests_the_queue(fake):
    import threading
    release = threading.Event()
    fake.answers.append(("hold", release, GOOD))
    try:
        with pytest.raises(LlmError) as info:
            ask(client_of(fake, timeout=1))
    finally:
        release.set()
    assert str(info.value) == (f"Нет ответа от сервера модели ({fake.url}) за 1 с на /chat/completions. Сервер мог "
                               "держать запрос в очереди за другими приложениями. Увеличьте «Срок одного обращения» или "
                               "освободите сервер.")
