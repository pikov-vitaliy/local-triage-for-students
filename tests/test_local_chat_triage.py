"""Разбор SAST сервером API чат-завершений на этом компьютере и в сети организации (ADR-0159, план dev40, раздел 6.4)
на поддельном сервере tests/fake_chat_api.py без LLM_EXTERNAL: прогон, повтор не по формату, откат формата после
structured_output_failed, обрыв и срок, 403 (bad-host) и 503 – пауза, модель пропала из /models – пауза и в начале
прогона, сбой сразу после проверки модели, код structured_output_failed на проверке модели и 404 на отправку после
выгрузки модели – пауза, 404 при модели в списке – ошибка без второго опроса сервера, неполные замеры после отката
формата (и через паузу, и при отказе по окну на повторе), паспорт прогона, «Продолжить», «Повторить ошибочные»,
пересмотр и вопрос, окно профиля (и без имени модели), тексты на английском, группа ошибок «модель недоступна», класс
«сеть организации» с ключом и маской принадлежности. Задержка ответа управляется тестом.
Данные выдуманы."""

from __future__ import annotations

import json
import re
import sys
import threading
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).parent))

from app import affiliation, i18n, model_traffic, run_errors  # noqa: E402
from app.triage import PAUSE_SERVER_NOTE, PAUSE_SERVER_TEXT, REMOTE_WINDOW_NOTE  # noqa: E402
from fake_chat_api import FakeChatApi  # noqa: E402
from fake_ollama import ask_answer, verdict_answer  # noqa: E402
from hub_fixtures import INVOICE  # noqa: E402
from test_findings_ui import card_of  # noqa: E402
from test_lan_0912 import lan_loopback  # noqa: E402, F401
from test_providers_chat_ui import post as post_profile  # noqa: E402
from test_web import ORIGIN, prepared, start_run, wait_run, web  # noqa: E402, F401

AS_JSON = {**ORIGIN, "Accept": "application/json"}
MODEL = "test-model"
BAD_HOST = ("http", 403, {"error": "Host not allowed", "code": "bad-host"})
STRUCTURED = ("http", 502, {"error": {"type": "structured_output_failed", "message": "bad json"}})
SECRET = "Zq7demoSecret90001"
CYR = re.compile(r"[А-Яа-яЁё]")


def local_project(web, fake: FakeChatApi, name: str = "Сервер модели", **fields) -> tuple[int, dict]:  # noqa: F811
    """Проект с выгрузкой и папкой; профиль API чат-завершений класса «этот компьютер» – профиль модели проекта."""
    pid = prepared(web)
    r = post_profile(web, "/settings/providers/new", name=name, base_url=fake.url, default_model=MODEL,
                     action="save", **fields)
    assert r.status_code == 303, r.text[:1500]
    profile = next(p for p in web.app.state.db.list_providers() if p["name"] == name)
    use_profile(web, pid, profile)
    return pid, profile


def use_profile(web, pid: int, profile: dict) -> None:  # noqa: F811
    r = web.client.post(f"/projects/{pid}/provider", headers=ORIGIN, follow_redirects=False,
                        data={"provider_id": str(profile["id"])})
    assert r.status_code == 303, r.text[:500]


def set_generation(web, profile: dict, **values) -> None:  # noqa: F811
    db = web.app.state.db
    current = json.loads(db.get_provider(profile["id"])["generation_json"] or "{}")
    db.update_provider(profile["id"], {"generation_json": json.dumps({**current, **values})})


def items_of(web, run_id: int) -> list[dict]:  # noqa: F811
    return web.app.state.db._all("SELECT * FROM run_items WHERE run_id = ? ORDER BY seq", (run_id,))


def kinds(fake: FakeChatApi) -> list[str]:
    """Пути запросов коротко: models или completions."""
    return [p.rsplit("/", 1)[-1] for p in fake.paths()]


def run(web, pid: int, **data) -> dict:  # noqa: F811
    return wait_run(web, start_run(web, pid, model=MODEL, **data))


def resume(web, run_id: int) -> dict:  # noqa: F811
    r = web.client.post(f"/runs/{run_id}/resume", headers=ORIGIN, follow_redirects=False)
    assert r.status_code == 303 and r.headers["location"] == f"/runs/{run_id}", r.headers.get("location")
    return wait_run(web, run_id)


@pytest.fixture
def fake():
    with FakeChatApi() as server:
        server.default_answer = verdict_answer("false_positive")
        yield server


# ============================================================================ 1–4: прогон, формат, обрыв, срок

def test_run_masks_the_code_and_keeps_the_body_and_journal(web, fake, tmp_path):  # noqa: F811
    path = web.tmp / "repos" / "team" / "billing-core" / INVOICE
    lines = path.read_text(encoding="utf-8").splitlines()
    lines[54] = f'        String password = "{SECRET}";'
    path.write_text("\n".join(lines) + "\n", encoding="utf-8")
    recorder = model_traffic.Recorder(tmp_path / "traffic")
    model_traffic.set_recorder(recorder)
    try:
        pid, _profile = local_project(web, fake)
        total = len(web.app.state.db.sast_queue(pid, "all"))
        done = run(web, pid)
    finally:
        model_traffic.set_recorder(None)
    assert done["state"] == "done" and done["failed"] == 0 and done["done"] == total, done
    chats = fake.chats()
    assert len(chats) == total
    for body in chats:
        assert body["stream"] is False and "temperature" not in body and "seed" not in body
    wire = json.dumps(chats, ensure_ascii=False)
    assert SECRET not in wire and "<SECRET_" in wire
    events = [json.loads(line) for f in (tmp_path / "traffic").glob("*.jsonl")
              for line in f.read_text("utf-8").splitlines()]
    sent = {e["id"] for e in events if e["event"] == "request" and str(e.get("url", "")).endswith("/chat/completions")}
    assert len(sent) == total and sent == {e["id"] for e in events if e["event"] == "response" and e["id"] in sent}
    assert SECRET not in json.dumps(events, ensure_ascii=False)
    assert kinds(fake) == ["models"] + ["models", "completions"] * total


def test_answer_not_by_schema_is_asked_again_then_fails_after_three(web, fake):  # noqa: F811
    pid, _profile = local_project(web, fake)
    total = len(web.app.state.db.sast_queue(pid, "all"))
    fake.answers += [{"confidence": 50}, verdict_answer("true_positive")]
    first = run(web, pid)
    assert first["state"] == "done" and first["failed"] == 0, first
    retry = fake.chats()[1]["messages"]
    assert retry[-2]["role"] == "assistant" and retry[-1]["role"] == "user" and "verdict" in retry[-1]["content"]
    fake.answers += [{"confidence": 50}] * 3
    second = run(web, pid, fresh="1")
    assert second["state"] == "done" and second["failed"] == 1 and second["done"] == total, second
    assert "не по формату" in items_of(web, second["id"])[0]["error"]


def test_english_cwe_fit_is_accepted_without_a_second_request(web, fake):  # noqa: F811
    """Бэклог 149: cwe_fit на английском («partially») принимается с первого ответа, повторного запроса нет."""
    pid, _profile = local_project(web, fake)
    total = len(web.app.state.db.sast_queue(pid, "all"))
    fake.answers += [verdict_answer("true_positive", cwe_fit="partially")] * total
    result = run(web, pid)
    assert result["state"] == "done" and result["failed"] == 0 and result["done"] == total, result
    assert len(fake.chats()) == total  # по одному запросу на находку, без повтора


def test_structured_output_failure_falls_back_to_no_format(web, fake):  # noqa: F811
    """502 structured_output_failed (json_object профиля): второй запрос – без response_format, с исходными
    сообщениями; два подряд – ошибка находки с советом «без формата». У внешнего профиля 502 – прежний путь
    (tests/test_external_wire_bytes.py::test_external_run_keeps_the_dev39_502_path)."""
    pid, _profile = local_project(web, fake)
    fake.answers += [STRUCTURED]
    first = run(web, pid)
    assert first["state"] == "done" and first["failed"] == 0, first
    chats = fake.chats()
    assert chats[0]["response_format"] == {"type": "json_object"} and "response_format" not in chats[1]
    assert chats[1]["messages"] == chats[0]["messages"]
    fake.answers += [STRUCTURED, STRUCTURED]
    second = run(web, pid, fresh="1")
    assert second["state"] == "done" and second["failed"] == 1, second
    assert "«без формата»" in items_of(web, second["id"])[0]["error"]


def test_structured_output_fallback_marks_the_measures_partial(web, fake):  # noqa: F811
    """Отправка, которую сервер отклонил без расхода в ответе: замеры находки неполные и после успешного повтора
    (run_items.stats_partial, runs.partial_stats), и после второго отказа; у остальных находок – полные."""
    db = web.app.state.db
    pid, _profile = local_project(web, fake)
    fake.answers += [STRUCTURED]
    first = run(web, pid)
    assert first["state"] == "done" and first["failed"] == 0, first
    items = items_of(web, first["id"])
    assert items[0]["stats_partial"] == 1 and not any(i["stats_partial"] for i in items[1:]), items
    assert db.get_run(first["id"])["partial_stats"] == 1
    fake.answers += [STRUCTURED, STRUCTURED]
    second = run(web, pid, fresh="1")
    item = items_of(web, second["id"])[0]
    assert item["state"] == "error" and item["stats_partial"] == 1 and "«без формата»" in item["error"], item
    assert db.get_run(second["id"])["partial_stats"] == 1


@pytest.mark.parametrize("mode", ["none", "json_object"])
def test_structured_code_on_the_model_check_pauses(web, fake, mode):  # noqa: F811
    """502 structured_output_failed на GET /models перед отправкой – сбой проверки модели, а не ответ модели: пауза
    прогона, находка в очереди, POST нет (ни ошибки «без формата», ни повтора без формата); «Продолжить» доводит тот же
    прогон."""
    pid, _profile = local_project(web, fake, response_mode=mode)
    fake.models_answers += [None, STRUCTURED]
    first = run(web, pid)
    assert first["state"] == "paused" and first["last_error"].endswith(PAUSE_SERVER_NOTE), first
    assert "«без формата»" not in first["last_error"]
    item = items_of(web, first["id"])[0]
    assert item["state"] == "pending" and not item["error"]
    assert fake.chats() == [] and kinds(fake) == ["models", "models"]
    done = resume(web, first["id"])
    assert done["state"] == "done" and done["failed"] == 0 and done["execution_id"] == first["execution_id"], done


def test_drop_is_a_finding_error_and_timeout_suggests_the_queue(web, fake):  # noqa: F811
    pid, profile = local_project(web, fake)
    total = len(web.app.state.db.sast_queue(pid, "all"))
    fake.answers += [("drop",)]
    first = run(web, pid)
    assert first["state"] == "done" and first["failed"] == 1 and first["done"] == total, first
    error = items_of(web, first["id"])[0]["error"]
    assert "неизвестен" not in error and "прервана" in error
    set_generation(web, profile, timeout_s=1)
    release = threading.Event()
    fake.answers += [("hold", release, verdict_answer())]
    try:
        second = run(web, pid, fresh="1")
    finally:
        release.set()
    assert second["state"] == "done" and second["failed"] == 1, second
    error = items_of(web, second["id"])[0]["error"]
    assert error.startswith("Нет ответа от сервера модели") and "в очереди за другими приложениями" in error
    # обрыв и срок своего сервера – группа «модель недоступна», а не «прочие ошибки» (сбой подготовки данных); у
    # внешнего провайдера – как в dev39 (tests/test_external_wire_bytes.py)
    first_error = items_of(web, first["id"])[0]["error"]
    own = {"own_server": True}
    assert run_errors.error_group(first_error, **own) == "unavailable"
    assert run_errors.error_group(error, **own) == "unavailable"
    assert run_errors.error_reason(first_error, **own) == "связь с сервером модели прервалась"
    assert run_errors.error_reason(error, **own) == "сервер модели не ответил за срок обращения"
    with i18n.use("en"):
        assert run_errors.error_group(run_errors.shown_error(error), **own) == "unavailable"
    # страница прогона берёт признак своего сервера из снимка исполнителя прогона
    status = web.client.get(f"/runs/{first['id']}/status").json()
    groups = {g["key"]: g["count"] for g in status["errors"]["groups"]}
    assert groups["unavailable"] == 1 and groups["other"] == 0, groups
    assert [i["error_label"] for i in status["feed"] if i.get("error_label")] == ["модель недоступна"]


# ============================================================================ 5, 6, 10, 11: пауза вместо ошибки

def test_bad_host_on_start_pauses_with_the_strata_hint(web, fake):  # noqa: F811
    pid, _profile = local_project(web, fake)
    fake.models_answers += [BAD_HOST]
    first = run(web, pid)
    assert first["state"] == "paused" and "STRATA_ALLOW_DOCKER_HOST=1" in first["last_error"], first
    assert first["last_error"].endswith(PAUSE_SERVER_NOTE) and "Ollama" not in first["last_error"]
    assert fake.chats() == []


def test_forbidden_server_mid_run_pauses_and_asks_the_server_again(web, fake):  # noqa: F811
    """403 bad-host на POST и на /models: пауза, находка в очереди; после отказа POST – свежий GET /models (память
    списка от начала прогона не используется). 403 только на POST при живом /models – ошибка находки."""
    pid, _profile = local_project(web, fake)
    fake.models_answers += [None, None, BAD_HOST]
    fake.answers += [BAD_HOST]
    first = run(web, pid)
    assert first["state"] == "paused" and first["last_error"].endswith(PAUSE_SERVER_NOTE), first
    assert kinds(fake) == ["models", "models", "completions", "models"]
    assert [i["state"] for i in items_of(web, first["id"])][0] == "pending"
    web.client.post(f"/runs/{first['id']}/stop", headers=ORIGIN)
    total = len(web.app.state.db.sast_queue(pid, "all"))
    fake.answers += [("http", 403, {"error": {"message": "forbidden"}})]
    second = run(web, pid)
    assert second["state"] == "done" and second["failed"] == 1 and second["done"] == total, second
    error = items_of(web, second["id"])[0]["error"]
    assert "сервер не принял запрос" in error and "личном кабинете" not in error


def test_model_unloaded_mid_run_pauses_until_it_is_back(web, fake):  # noqa: F811
    """Модель выгрузили после первой находки: GET /models перед второй ушёл, POST нет – пауза, находка в очереди.
    «Продолжить» без модели – снова пауза (не ошибка прогона); модель вернулась – тот же прогон доходит до конца."""
    pid, _profile = local_project(web, fake)
    total = len(web.app.state.db.sast_queue(pid, "all"))

    def answer_then_unload(body):
        fake.models = ["other-model"]
        return verdict_answer("false_positive")
    fake.answers += [answer_then_unload]
    first = run(web, pid)
    assert first["state"] == "paused", first
    assert first["last_error"] == PAUSE_SERVER_TEXT.format(
        error=f"Модели «{MODEL}» нет в списке моделей сервера: загрузите её на сервере модели.")
    assert len(fake.chats()) == 1 and kinds(fake)[-2:] == ["completions", "models"]
    states = [i["state"] for i in items_of(web, first["id"])]
    assert states[0] == "done" and states[1] == "pending"
    again = resume(web, first["id"])
    assert again["state"] == "paused" and "нет в списке моделей сервера" in again["last_error"], again
    fake.models = [MODEL]
    done = resume(web, first["id"])
    assert done["state"] == "done" and done["done"] == total and done["failed"] == 0, done
    assert done["execution_id"] == first["execution_id"]


def test_model_unloaded_during_the_transport_retry(web, fake):  # noqa: F811
    pid, _profile = local_project(web, fake)

    def busy_and_unloaded(body):
        fake.models = []
        return ("http", 503, {"error": {"message": "engine restarting"}})
    fake.answers += [busy_and_unloaded]
    first = run(web, pid)
    assert first["state"] == "paused" and "нет в списке моделей сервера" in first["last_error"], first
    assert kinds(fake) == ["models", "models", "completions", "models"], "второго POST нет"
    assert items_of(web, first["id"])[0]["state"] == "pending"


def test_model_unloaded_between_the_check_and_the_post(web, fake):  # noqa: F811
    """Модель выгрузили между GET /models и POST: POST ответил 404, свежий /models модели не знает – пауза, находка в
    очереди (не ошибка); после загрузки модели «Продолжить» доводит тот же прогон, и эта находка разбирается. 404 при
    модели в списке – ошибка находки."""
    pid, _profile = local_project(web, fake)
    total = len(web.app.state.db.sast_queue(pid, "all"))

    def unloaded(body):
        fake.models = []
        return ("http", 404, {"error": {"message": "The model `test-model` does not exist."}})
    fake.answers += [unloaded]
    first = run(web, pid)
    assert first["state"] == "paused" and "нет в списке моделей сервера" in first["last_error"], first
    assert kinds(fake) == ["models", "models", "completions", "models"]
    item = items_of(web, first["id"])[0]
    assert item["state"] == "pending" and not item["error"], item
    fake.models = [MODEL]
    done = resume(web, first["id"])
    assert done["state"] == "done" and done["failed"] == 0 and done["done"] == total, done
    assert done["execution_id"] == first["execution_id"]
    assert items_of(web, first["id"])[0]["state"] == "done"
    fake.answers += [("http", 404, {"error": {"message": "not found"}})]
    second = run(web, pid, fresh="1")
    assert second["state"] == "done" and second["failed"] == 1, second
    assert "HTTP 404" in items_of(web, second["id"])[0]["error"]


def test_404_with_the_model_listed_is_a_finding_error_without_another_probe(web, fake):  # noqa: F811
    """404 на POST, свежий /models модель знает: находка – ошибка сразу (ADR-0159 п. 5), без опроса «сервер жив»:
    лишнего GET /models нет, а обрыв следующего GET не оставляет её в очереди и не отправляет снова после
    «Продолжить» (ревью кода, круг 2)."""
    pid, _profile = local_project(web, fake)
    total = len(web.app.state.db.sast_queue(pid, "all"))
    assert total >= 2
    fake.answers += [("http", 404, {"error": {"message": "not found"}})]
    first = run(web, pid)
    assert first["state"] == "done" and first["failed"] == 1 and first["done"] == total, first
    assert kinds(fake) == ["models", "models", "completions", "models"] + ["models", "completions"] * (total - 1)
    fake.answers += [("http", 404, {"error": {"message": "not found"}})]
    # старт прогона, проверка перед отправкой, проверка после 404 – обычный список; следующий GET обрывается
    fake.models_answers += [None, None, None, ("drop",)]
    second = run(web, pid, fresh="1")
    items = items_of(web, second["id"])
    assert items[0]["state"] == "error" and "HTTP 404" in items[0]["error"], items[0]
    assert second["state"] == "paused" and items[1]["state"] == "pending", second
    sent = len(fake.chats())
    done = resume(web, second["id"])
    assert done["state"] == "done" and done["failed"] == 1 and done["done"] == total, done
    assert len(fake.chats()) == sent + total - 1, "находка с 404 повторно не отправляется"


def test_partial_measures_survive_the_pause(web, fake):  # noqa: F811
    """502 structured_output_failed, перед повтором без формата модель пропала из /models: пауза, находка в очереди с
    отметкой неполных замеров; после «Продолжить» она разобрана, замеры неполные, в оценку времени она не входит,
    прогон считает её один раз (ревью кода, круг 2)."""
    db = web.app.state.db
    pid, _profile = local_project(web, fake)
    total = len(db.sast_queue(pid, "all"))

    def rejected_then_unloaded(body):
        fake.models = []
        return STRUCTURED
    fake.answers += [rejected_then_unloaded]
    first = run(web, pid)
    assert first["state"] == "paused" and "нет в списке моделей сервера" in first["last_error"], first
    item = items_of(web, first["id"])[0]
    assert item["state"] == "pending" and item["stats_partial"] == 1 and not item["error"], item
    assert len(fake.chats()) == 1
    fake.models = [MODEL]
    done = resume(web, first["id"])
    assert done["state"] == "done" and done["failed"] == 0 and done["done"] == total, done
    items = items_of(web, first["id"])
    assert items[0]["state"] == "done" and items[0]["stats_partial"] == 1, items[0]
    assert not any(i["stats_partial"] for i in items[1:]), items
    assert db.get_run(first["id"])["partial_stats"] == 1
    row = db._one("SELECT payload_json FROM run_journal WHERE run_id = ?", (first["id"],))
    assert len(json.loads(row["payload_json"]).get("model_durations", [])) == total - 1, "в оценку времени не входит"


def test_window_overflow_on_the_retry_after_the_format_fallback(web, fake):  # noqa: F811
    """Окно профиля не вместило повтор не по формату после отката формата: запрос не ушёл – ошибка окна профиля
    (не совет про MODEL_NUM_CTX Ollama), замеры неполные (ревью кода, круг 2)."""
    from app.llm import estimate_tokens
    from app.llm_chat import message_tokens
    from app.triage import PARTIAL_NOTE
    db = web.app.state.db
    pid, profile = local_project(web, fake)
    assert run(web, pid)["state"] == "done"
    body = fake.chats()[0]
    prompt = message_tokens(body["messages"]) + estimate_tokens(json.dumps(body["response_format"], ensure_ascii=False))
    set_generation(web, profile, context_window=prompt + body["max_tokens"] + 20)
    # ответ без формата – не JSON; с ним и просьбой исправить ответ история в окно профиля уже не помещается
    fake.answers += [STRUCTURED, "!" * 5000]
    before = len(fake.chats())
    second = run(web, pid, fresh="1")
    item = items_of(web, second["id"])[0]
    assert item["state"] == "error" and item["stats_partial"] == 1, item
    assert item["error"].endswith(REMOTE_WINDOW_NOTE + PARTIAL_NOTE) and "MODEL_NUM_CTX" not in item["error"], item
    chats = fake.chats()[before:]
    assert chats[0]["response_format"] == {"type": "json_object"} and "response_format" not in chats[1]
    assert chats[1]["messages"] == chats[0]["messages"]
    assert all("response_format" in c for c in chats[2:]), "третьего POST по этой находке нет"
    assert db.get_run(second["id"])["partial_stats"] == 1


@pytest.mark.parametrize("failure", ["models_dropped", "closed_after_models"])
def test_failure_right_after_the_model_check_pauses(web, fake, failure):  # noqa: F811
    """Сбой сразу после успешной проверки модели: память /models от начала прогона не выдаёт сервер за живой.
    Один оборванный GET /models перед отправкой (следующий GET ответил бы обычным списком) – тоже пауза, а не ошибка
    находки: запрос с кодом не ушёл."""
    pid, _profile = local_project(web, fake)
    if failure == "models_dropped":
        fake.models_answers += [None, ("drop",)]
    else:
        fake.models_answers += [None, ("close_after",)]
    first = run(web, pid)
    assert first["state"] == "paused" and first["last_error"].endswith(PAUSE_SERVER_NOTE), first
    item = items_of(web, first["id"])[0]
    assert item["state"] == "pending" and not item["error"]
    assert fake.chats() == []
    if failure == "models_dropped":
        assert kinds(fake) == ["models", "models"], "после обрыва проверки – без опроса «сервер жив» и без POST"
        done = resume(web, first["id"])
        assert done["state"] == "done" and done["failed"] == 0 and done["execution_id"] == first["execution_id"], done


def test_server_busy_pauses_and_continue_finishes_the_same_run(web, fake):  # noqa: F811
    pid, _profile = local_project(web, fake)
    total = len(web.app.state.db.sast_queue(pid, "all"))
    fake.answers += [("http", 503, {"error": {"message": "paused"}})] * 2
    first = run(web, pid)
    assert first["state"] == "paused" and "временно не принимает запросы" in first["last_error"], first
    assert "перегружен" not in first["last_error"]
    item = items_of(web, first["id"])[0]
    assert item["state"] == "pending" and not item["error"]
    done = resume(web, first["id"])
    assert done["state"] == "done" and done["failed"] == 0 and done["done"] == total, done
    assert done["execution_id"] == first["execution_id"]


# ============================================================================ 7, 12: вопрос, пересмотр, повтор

def test_question_and_busy_model_during_a_run(web, fake):  # noqa: F811
    db = web.app.state.db
    pid, _profile = local_project(web, fake)
    assert run(web, pid)["state"] == "done"
    hub_id = db.sast_queue(pid, "all")[0]
    fid, _card = card_of(web, pid, hub_id)
    fake.answers += [ask_answer("Нет: параметр проверяется на строке 12.", "нет")]
    r = web.client.post(f"/projects/{pid}/findings/{fid}/ask", headers=AS_JSON,
                        data={"question": "А если параметр из сессии?", "model": MODEL})
    assert r.status_code == 200 and r.json()["answered"], r.text[:500]
    release = threading.Event()
    fake.answers += [("hold", release, verdict_answer())]
    before = len(fake.chats())
    run_id = start_run(web, pid, model=MODEL, fresh="1")
    try:
        for _ in range(200):  # прогон держит право на генерацию, пока сервер не ответил
            if len(fake.chats()) > before:
                break
            threading.Event().wait(0.05)
        r = web.client.post(f"/projects/{pid}/findings/{fid}/ask", headers=AS_JSON,
                            data={"question": "Ещё вопрос?", "model": MODEL})
        assert "разбирает находки в прогоне" in r.text, r.text[:500]
        assert len(fake.chats()) == before + 1, "вопрос во время прогона к серверу не ушёл"
    finally:
        release.set()
    assert wait_run(web, run_id)["state"] == "done"


def test_retry_reanalysis_and_question_after_the_profile_changed(web, fake):  # noqa: F811
    """«Повторить ошибочные» с переносом снимка и без снимка; после смены профиля проекта пересмотр идёт на текущем
    профиле проекта, а вопрос – на профиле исполнителя прежнего вердикта."""
    db = web.app.state.db
    pid, _profile = local_project(web, fake)
    fake.answers += [("http", 400, {"error": {"message": "nope"}})]
    first = run(web, pid)
    assert first["state"] == "done" and first["failed"] == 1, first
    r = web.client.post(f"/runs/{first['id']}/retry-errors", headers=ORIGIN, follow_redirects=False, data={})
    retry = wait_run(web, int(r.headers["location"].split("/runs/")[1].split("?")[0]))
    assert retry["state"] == "done" and retry["failed"] == 0 and retry["execution_id"] == first["execution_id"]
    fake.answers += [("http", 400, {"error": {"message": "nope"}})]
    second = run(web, pid, fresh="1")
    assert second["failed"] == 1
    with db._tx() as c:  # прогон без снимка исполнителя (до 0.9.12): повтор – новый прогон через choose_profile
        c.execute("UPDATE runs SET execution_id = NULL WHERE id = ?", (second["id"],))
    r = web.client.post(f"/runs/{second['id']}/retry-errors", headers=ORIGIN, follow_redirects=False, data={})
    again = wait_run(web, int(r.headers["location"].split("/runs/")[1].split("?")[0]))
    assert again["state"] == "done" and again["failed"] == 0 and again["execution_id"] not in (None, first["execution_id"])
    hub_id = db.sast_queue(pid, "all")[0]
    fid, _card = card_of(web, pid, hub_id)
    with FakeChatApi() as other:
        other.default_answer = verdict_answer("true_positive")
        r = post_profile(web, "/settings/providers/new", name="Другой сервер", base_url=other.url,
                         default_model=MODEL, action="save")
        assert r.status_code == 303
        use_profile(web, pid, next(p for p in db.list_providers() if p["name"] == "Другой сервер"))
        sent = len(fake.chats())
        fake.answers += [ask_answer("Ответ прежнего сервера (строка 1).", "нет")]
        r = web.client.post(f"/projects/{pid}/findings/{fid}/ask", headers=AS_JSON,
                            data={"question": "Почему?", "model": MODEL})
        assert r.status_code == 200 and r.json()["answered"], r.text[:500]
        assert len(fake.chats()) == sent + 1 and other.chats() == [], "вопрос – на профиле исполнителя вердикта"
        r = web.client.post(f"/projects/{pid}/findings/{fid}/reanalyze", headers=ORIGIN, follow_redirects=False,
                            data={"model": MODEL, "fresh": "1"})
        assert r.status_code == 303, r.text[:500]
        assert wait_run(web, db.list_runs(pid, 1)[0]["id"])["state"] == "done"
        assert len(other.chats()) == 1 and len(fake.chats()) == sent + 1, "пересмотр – на текущем профиле проекта"


def test_run_passport_shows_what_the_server_got(web, fake):  # noqa: F811
    """Паспорт прогона в журнале у сервера API чат-завершений – поля профиля из снимка, ушедшие в запрос (предел
    ответа, формат, уровень рассуждения, окно), без temperature, seed и num_predict Ollama."""
    pid, _profile = local_project(web, fake, response_mode="none", effort="none", max_output="8192",
                                  context_window="65536")
    done = run(web, pid)
    assert done["state"] == "done" and done["failed"] == 0, done
    row = web.app.state.db._all("SELECT payload_json FROM run_journal WHERE run_id = ?", (done["id"],))[0]
    passport = json.loads(row["payload_json"])["environments"][-1]["data"]
    body = fake.chats()[0]
    assert "temperature" not in body and "seed" not in body and "response_format" not in body
    assert passport["options"] == {"max_tokens": body["max_tokens"], "response_mode": "none", "context_window": 65536}
    assert passport["think"] == body["reasoning_effort"] == "none" and passport["think_limit"] is None


# ============================================================================ 13: окно профиля

def test_window_of_the_profile_refuses_before_any_request(web, fake):  # noqa: F811
    pid, profile = local_project(web, fake)
    set_generation(web, profile, context_window=1024, max_output=900)
    first = run(web, pid)
    assert first["state"] == "done" and first["failed"] == first["done"], first
    error = items_of(web, first["id"])[0]["error"]
    assert error.endswith(REMOTE_WINDOW_NOTE) and "Промпт (до" in error
    assert kinds(fake) == ["models"], "ни GET /models перед отправкой, ни POST"


# ============================================================================ 14: тексты на английском

def test_own_server_errors_and_pauses_are_shown_in_english(web, fake):  # noqa: F811
    """Хранимые тексты своего сервера (ошибки находок и паузы прогона) показываются на английском без кириллицы."""
    db = web.app.state.db
    pid, profile = local_project(web, fake)
    assert len(db.sast_queue(pid, "all")) >= 4
    texts = []

    def stopped(result: dict) -> None:
        texts.append(result["last_error"])
        web.client.post(f"/runs/{result['id']}/stop", headers=ORIGIN)

    fake.models_answers += [BAD_HOST]
    stopped(run(web, pid))
    fake.answers += [("http", 503, {"error": {"message": "paused"}})] * 2
    stopped(run(web, pid))
    fake.answers += [("http", 503, "")] * 2
    stopped(run(web, pid))
    fake.models = ["other-model"]
    stopped(run(web, pid))
    fake.models = [MODEL]
    fake.answers += [("http", 400, {"error": {"message": "nope"}}), STRUCTURED, STRUCTURED,
                     ("http", 403, {"error": {"message": "forbidden"}}),
                     ("http", 502, {"error": {"message": "fetch failed", "type": "server_error"}})]
    done = run(web, pid)
    texts += [i["error"] for i in items_of(web, done["id"]) if i["error"]]
    set_generation(web, profile, timeout_s=1)
    release = threading.Event()
    fake.answers += [("hold", release, verdict_answer())]
    try:
        late = run(web, pid, fresh="1")
    finally:
        release.set()
    texts += [i["error"] for i in items_of(web, late["id"]) if i["error"]]
    assert len(texts) == 9 and all(texts), texts
    with i18n.use("en"):
        shown = [run_errors.shown_error(t) for t in texts]
    for text, english in zip(texts, shown):
        assert not CYR.search(english), (text, english)
    assert "check the model server" in shown[0] and "STRATA_ALLOW_DOCKER_HOST=1" in shown[0]
    assert db.get_run(done["id"])["failed"] == 4


# ============================================================================ 15: сеть организации

def test_lan_profile_with_key_masks_affiliation_and_obeys_confirmation(web, fake, tmp_path, lan_loopback):  # noqa: F811
    from app.provider_keys import save_key
    db = web.app.state.db
    key = "lan-test-key-" + "Zq7" * 6
    path = web.tmp / "repos" / "team" / "billing-core" / INVOICE
    lines = path.read_text(encoding="utf-8").splitlines()
    lines[54] = "    // ACME billing for Exampletown (Контора)"
    path.write_text("\n".join(lines) + "\n", encoding="utf-8")
    pid = prepared(web)
    profile = db.create_provider({"name": "Сервер в сети", "kind": "chat_completions", "trust": "lan",
                                  "base_url": fake.url, "default_model": MODEL, "enabled": 1, "auth": "bearer",
                                  "confirmed_addresses_json": json.dumps(["127.0.0.1"]),
                                  "purposes_json": json.dumps(["code", "research"])})
    save_key(db, profile["id"], key, fake.url, ["127.0.0.1"])
    use_profile(web, pid, profile)
    affiliation.configure(("Exampletown", "ACME*", "Контора"))
    recorder = model_traffic.Recorder(tmp_path / "traffic")
    model_traffic.set_recorder(recorder)
    try:
        first = run(web, pid)
    finally:
        model_traffic.set_recorder(None)
        affiliation.configure(())
    assert first["state"] == "done" and first["failed"] == 0, first
    wire = json.dumps(fake.chats(), ensure_ascii=False)
    for word in ("ACME", "Exampletown", "Контора"):
        assert word not in wire, word
    # FakeChatApi отвечает на POST и без ключа: заголовок проверяется у каждого принятого POST (как test_lan_0912)
    posts = [r["headers"] for r in fake.requests if r["path"].endswith("/chat/completions")]
    assert posts and all(h.get("Authorization") == f"Bearer {key}" for h in posts)
    assert all(h.get("Authorization") == f"Bearer {key}" for h in fake.headers)
    journal ="\n".join(f.read_text("utf-8") for f in (tmp_path / "traffic").glob("*.jsonl"))
    assert journal and key not in journal and "authorization" not in journal.lower()
    for word in ("ACME", "Exampletown", "Контора"):
        assert word not in journal, word
    sent = len(fake.chats())
    with db._tx() as c:  # подтверждение снято (без новой версии – проверяется сам запрос)
        c.execute("UPDATE llm_providers SET confirmed_addresses_json = '[]' WHERE id = ?", (profile["id"],))
    second = run(web, pid, fresh="1")
    assert second["state"] == "paused", second
    assert len(fake.chats()) == sent, "после снятия подтверждения код не уходит"


# ============================================================================ 8, 9: «Проверить» и страница прогона

def test_check_fills_the_empty_window_from_models(web, fake):  # noqa: F811
    fake.context_length = 65536
    r = post_profile(web, "/settings/providers/new", name="Сервер модели", base_url=fake.url, default_model=MODEL,
                     context_window="", action="check")
    assert r.status_code == 200, r.text[:500]
    assert 'name="context_window" value="65536"' in r.text and "окно до 65536 токенов" in r.text
    r = post_profile(web, "/settings/providers/new", name="Сервер модели", base_url=fake.url, default_model=MODEL,
                     context_window="32768", action="check")
    assert 'name="context_window" value="32768"' in r.text, "заполненное поле не меняется"


def test_check_without_a_model_name_fills_the_window_of_the_first_model(web, fake):  # noqa: F811
    """Имя модели не введено: в списке выбран первый пункт (явно, а не по умолчанию браузера), окно – его, из
    /models; окно, введённое оператором, не меняется."""
    fake.context_length = 65536
    r = post_profile(web, "/settings/providers/new", name="Сервер модели", base_url=fake.url, default_model="",
                     context_window="", action="check")
    assert r.status_code == 200, r.text[:500]
    assert '<option value="other-model" selected>' in r.text and '<option value="test-model">' in r.text
    assert 'name="context_window" value="65536"' in r.text and 'id="model-missing"' not in r.text
    r = post_profile(web, "/settings/providers/new", name="Сервер модели", base_url=fake.url, default_model="",
                     context_window="32768", action="check")
    assert 'name="context_window" value="32768"' in r.text, "заполненное поле не меняется"


def test_run_page_shows_waiting_for_the_answer_without_a_stream(web, fake, monkeypatch):  # noqa: F811
    from app import triage as triage_module
    phases = []
    real = triage_module.TriageRunner._set_live

    def record(self, run_id, **values):
        if values.get("phase"):
            phases.append(values["phase"])
        return real(self, run_id, **values)
    monkeypatch.setattr(triage_module.TriageRunner, "_set_live", record)
    pid, _profile = local_project(web, fake)
    release = threading.Event()
    fake.answers += [("hold", release, verdict_answer())]
    run_id = start_run(web, pid, model=MODEL)
    try:
        current = None
        for _ in range(200):
            current = web.client.get(f"/runs/{run_id}/status").json()["current"]
            if current and current.get("phase") == "waiting":
                break
            threading.Event().wait(0.05)
        assert current and current["phase"] == "waiting", current
        assert current["phase_label"] == "ожидание ответа модели" and current["attempt"] == 1
        page = web.client.get(f"/runs/{run_id}").text
        assert 'id="obs-window"' in page and "Где работает модель" not in page
    finally:
        release.set()
    assert wait_run(web, run_id)["state"] == "done"
    assert phases.index("waiting") < phases.index("validating"), phases
    assert "generating" not in phases, "без потока фазы генерации нет"
