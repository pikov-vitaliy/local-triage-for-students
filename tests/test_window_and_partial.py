"""Совет при непоместившемся промпте и отметка неполного замера (план dev42, пункты 147 и 148).

147: у любого удалённого API (API чат-завершений внешний и свой, Messages API) отказ по окну ведёт в профиль, и когда
запросы этой находки уже уходили; совет про окно Ollama – только у Ollama; то же у вопроса к модели. 148: отправка,
которую сервер отклонил без сведений о расходе, даёт отметку неполного замера ровно один раз при любом исходе находки,
а замер в оценку времени не входит. Серверы поддельные, данные выдуманы."""

from __future__ import annotations

import json
import re
import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).parent))

from app import i18n, triage
from app.db import Database, DatabaseBusy
from app.llm import PromptOverflowError
from app.llm_chat import ChatCompletionsClient
from app.llm_messages import MessagesClient
from app.llm_ollama import OllamaClient
from app.models import LlmStats
from app.run_errors import shown_error
from fake_chat_api import FakeChatApi
from fake_messages_api import FakeMessagesApi
from fake_ollama import ask_answer, verdict_answer
from test_external_code_mark import external_loopback  # noqa: F401 – причина: фикстуры pytest
from test_external_code_triage import external_project
from test_findings_ui import AS_JSON, card_of
from test_local_chat_triage import MODEL, STRUCTURED, items_of, local_project, resume
from test_messages_paths import messages_project
from test_web import ORIGIN, prepared, start_run, wait_run, web  # noqa: F401 – причина: фикстуры pytest

PROFILE_ADVICE = "Увеличьте «Окно контекста модели» или уменьшите «Предел ответа» в профиле провайдера"
OLLAMA_RUN_ADVICE = "Увеличьте окно контекста (MODEL_NUM_CTX)"
OLLAMA_ASK_ADVICE = "увеличьте окно контекста в настройках"


# ============================================================================ 147: совет по окну

@pytest.fixture(params=["chat_external", "messages_external", "chat_own", "ollama"])
def server(request, web, external_loopback):
    """(вид, номер проекта, модель, класс клиента) – проект с профилем этого вида."""
    kind = request.param
    if kind == "ollama":
        yield kind, prepared(web), "qwen2.5-coder:14b", OllamaClient
        return
    fake = (FakeMessagesApi(models=["flash-model"], tls=True) if kind == "messages_external" else
            FakeChatApi(models=["flash-model", MODEL], tls=kind == "chat_external"))
    with fake:
        fake.default_answer = verdict_answer("false_positive")
        project = {"chat_external": external_project, "messages_external": messages_project,
                   "chat_own": local_project}[kind]
        pid, _profile = project(web, fake)
        yield (kind, pid, MODEL if kind == "chat_own" else "flash-model",
               MessagesClient if kind == "messages_external" else ChatCompletionsClient)


def overflow(sent: bool):
    def refuse(self, *args, **kwargs):
        e = PromptOverflowError("Промпт не помещается в окно профиля.", stats=LlmStats("m", 0, 0, 0.0, 0.0, 0.0, 0.0, int(sent)))
        e.sent, e.stats_partial = sent, False
        raise e
    return refuse


@pytest.mark.parametrize("sent", [False, True], ids=["not_sent", "already_sent"])
def test_window_refusal_gives_the_advice_of_its_server(web, server, monkeypatch, sent):
    kind, pid, model, client = server
    assert wait_run(web, start_run(web, pid, model=model))["state"] == "done"  # вопрос – только по разобранной находке
    monkeypatch.setattr(client, "chat_json", overflow(sent))
    run = wait_run(web, start_run(web, pid, model=model, fresh="1"))
    assert run["state"] == "done" and run["failed"] == run["done"] > 0, run
    fid, _card = card_of(web, pid, web.app.state.db.sast_queue(pid, "all")[0])
    asked = web.client.post(f"/projects/{pid}/findings/{fid}/ask", headers=AS_JSON,
                            data={"question": "Почему?", "model": model}).json()["question"]["error"]
    for error, ollama_advice in [(items_of(web, run["id"])[0]["error"], OLLAMA_RUN_ADVICE), (asked, OLLAMA_ASK_ADVICE)]:
        if kind == "ollama":
            assert ollama_advice in error and PROFILE_ADVICE not in error, error
        else:
            assert PROFILE_ADVICE in error and ollama_advice not in error, error
            assert error.startswith("Промпт не помещается в окно профиля."), error


def in_english(text: str) -> str:
    with i18n.use("en"):
        return shown_error(text)


WINDOW_EN = (r"The prompt \(up to \d+ tokens\) and the answer \(\d+\) together do not fit in the model window of the "
             r"profile \(\d+ tokens\): the request was not sent\. Increase \"Model context window\" or reduce "
             r"\"Answer limit\" in the provider profile")


def test_real_retry_that_no_longer_fits_the_external_window(web, external_loopback):
    """Настоящий путь: внешний провайдер ответил не по формату, повтор с историей в окно профиля не помещается. Текст
    ошибки находки и вопроса в английском интерфейсе – целиком английский, с настоящими числами."""
    from app.llm import estimate_tokens
    from app.llm_chat import message_tokens
    from test_local_chat_triage import set_generation
    with FakeChatApi(models=["flash-model"], tls=True) as fake:
        fake.default_answer = verdict_answer("false_positive")
        pid, profile = external_project(web, fake)
        assert wait_run(web, start_run(web, pid, model="flash-model"))["state"] == "done"
        body = fake.chats()[0]
        prompt = message_tokens(body["messages"]) + estimate_tokens(json.dumps(body.get("response_format") or {}))
        set_generation(web, profile, context_window=prompt + body["max_tokens"] + 40)
        fake.answers += ["!" * 5000]
        run = wait_run(web, start_run(web, pid, model="flash-model", fresh="1"))
        item = items_of(web, run["id"])[0]
        set_generation(web, profile, context_window=0)
        fid, _card = card_of(web, pid, web.app.state.db.sast_queue(pid, "all")[0])

        def ask() -> dict:
            return web.client.post(f"/projects/{pid}/findings/{fid}/ask", headers=AS_JSON,
                                   data={"question": "Почему?", "model": "flash-model"}).json()["question"]
        fake.default_answer = ask_answer("Нет.", "нет")
        assert not ask()["error"]
        body = fake.chats()[-1]
        prompt = message_tokens(body["messages"]) + estimate_tokens(json.dumps(body.get("response_format") or {}))
        # длинный прежний ответ в историю повтора кладётся не весь (ECHO_KEEP): окно – с запасом меньше него
        set_generation(web, profile, context_window=prompt + body["max_tokens"] + prompt // 8)
        fake.answers += ["!" * 5000]
        asked = ask()["error"]
        stored = web.app.state.db._one("SELECT error FROM questions ORDER BY id DESC LIMIT 1")["error"]
    assert item["state"] == "error" and PROFILE_ADVICE in item["error"] and "MODEL_NUM_CTX" not in item["error"], item
    assert PROFILE_ADVICE in stored and asked == stored
    assert re.fullmatch(WINDOW_EN + r" and analyze the finding again\.", in_english(item["error"])), item["error"]
    assert re.fullmatch(WINDOW_EN + r"\.", in_english(stored)), stored


def test_window_error_with_the_partial_mark_is_translated_whole():
    e = window_error()
    text = in_english(f"{e} {triage.REMOTE_WINDOW_NOTE}{triage.PARTIAL_NOTE}")
    assert re.fullmatch(WINDOW_EN + r" and analyze the finding again\. Speed measurements for this finding are "
                        r"incomplete: .*", text) and not re.search("[А-Яа-я]", text), text


def window_error() -> PromptOverflowError:
    client = ChatCompletionsClient("https://api.example.test/v1")
    client.context_window = 100
    with pytest.raises(PromptOverflowError) as caught:
        client._check_size([{"role": "user", "content": "word " * 50}], 90)
    return caught.value


def test_ollama_window_refusal_is_translated():
    """Отказ клиента Ollama до отправки: промпт длиннее окна – тот же вид текста, на языке интерфейса."""
    from app.llm import LlmError, _check_prompt_size
    with pytest.raises(LlmError) as caught:
        _check_prompt_size([{"role": "user", "content": "word " * 5000}], {"num_ctx": 2048, "num_predict": 512})
    assert str(caught.value).startswith("Промпт (до ") and "(2048 токенов) вместе с ответом." in str(caught.value)
    assert re.fullmatch(r"The prompt \(up to \d+ tokens\) does not fit in the model context window \(2048 tokens\) together "
                        r"with the answer\. Reduce the code fragment or increase the context window \(MODEL_NUM_CTX\)\.",
                        in_english(str(caught.value)))


# ============================================================================ 148: отметка неполного замера

@pytest.fixture
def fake():
    with FakeChatApi() as chat:
        chat.default_answer = verdict_answer("false_positive")
        yield chat


def durations(web, run_id: int) -> int:
    row = web.app.state.db._one("SELECT payload_json FROM run_journal WHERE run_id = ?", (run_id,))
    return len(json.loads(row["payload_json"]).get("model_durations", []))


def sources(web) -> list[Path]:
    found = [p for p in (web.tmp / "repos" / "team").rglob("*") if p.suffix in (".java", ".py")]
    assert found
    return found


def change_code(web) -> None:
    for path in sources(web):
        path.write_text("\n".join(line + "  " + ("#" if path.suffix == ".py" else "//") + " changed"
                                  for line in path.read_text(encoding="utf-8").splitlines()) + "\n", encoding="utf-8")


def drop_finding(web, pid: int, monkeypatch) -> None:
    """Первая находка очереди пропала из выгрузки: разбор её пропускает, не обращаясь к модели."""
    first = web.app.state.db.sast_queue(pid, "all")[0]
    real = Database.case_input
    monkeypatch.setattr(Database, "case_input", lambda self, project_id, hub_id: (
        None if hub_id == first else real(self, project_id, hub_id)))


def marked_once(web, run_id: int, state: str) -> None:
    items = items_of(web, run_id)
    assert items[0]["state"] == state and items[0]["stats_partial"] == 1, items[0]
    assert [i["stats_partial"] for i in items[1:]] == [0] * (len(items) - 1)
    assert web.app.state.db.get_run(run_id)["partial_stats"] == 1
    assert durations(web, run_id) == sum(i["state"] == "done" for i in items[1:]), "замер не входит в оценку времени"


@pytest.mark.parametrize("ending", ["done", "skipped"])
def test_pause_then_success_or_skip(web, fake, ending, monkeypatch):
    """Отправка без расхода → пауза → «Продолжить»: находка разобрана или пропущена (её больше нет в выгрузке)."""
    pid, _profile = local_project(web, fake)

    def rejected_then_unloaded(body):
        fake.models = []
        return STRUCTURED
    fake.answers += [rejected_then_unloaded]
    first = wait_run(web, start_run(web, pid, model=MODEL))
    assert first["state"] == "paused" and items_of(web, first["id"])[0]["stats_partial"] == 1, first
    assert first["partial_stats"] == 0, "находка ещё в очереди: прогон её не считал"
    fake.models = [MODEL]
    if ending == "skipped":
        drop_finding(web, pid, monkeypatch)
    done = resume(web, first["id"])
    assert done["state"] == "done", done
    marked_once(web, first["id"], ending)


def test_skip_after_the_answer_without_a_pause(web, fake):
    """Отправка без расхода, повтор без формата получил ответ, а код за это время изменился: «пропущена» с отметкой."""
    pid, _profile = local_project(web, fake)

    def answer_while_code_changes(body):
        change_code(web)
        return verdict_answer("false_positive")
    fake.answers += [STRUCTURED, answer_while_code_changes]
    run = wait_run(web, start_run(web, pid, model=MODEL))
    assert items_of(web, run["id"])[0]["error"] == (
        "Код в клоне изменился, пока отвечала модель: ответ относится к прежнему коду и к находке не привязан. Запустите "
        "разбор этой находки заново.")
    marked_once(web, run["id"], "skipped")


def test_failure_after_the_answer_keeps_the_mark(web, fake, monkeypatch):
    pid, _profile = local_project(web, fake)
    calls = []
    real = Database.save_verdict

    def broken(self, *args, **kwargs):
        calls.append(1)
        if len(calls) == 1:
            raise ValueError("no save")
        return real(self, *args, **kwargs)
    monkeypatch.setattr(Database, "save_verdict", broken)
    fake.answers += [STRUCTURED]
    run = wait_run(web, start_run(web, pid, model=MODEL))
    marked_once(web, run["id"], "error")


def test_busy_database_after_the_answer_keeps_the_mark(web, fake, monkeypatch):
    """Ответ получен, а база занята: пауза, находка в очереди уже с отметкой; после «Продолжить» она одна."""
    monkeypatch.setattr(triage, "DB_RETRY_WAIT_S", 0.0)
    pid, _profile = local_project(web, fake)
    real = Database.save_verdict
    busy = [True]

    def save(self, *args, **kwargs):
        if busy[0]:
            raise DatabaseBusy("занято")
        return real(self, *args, **kwargs)
    monkeypatch.setattr(Database, "save_verdict", save)
    fake.answers += [STRUCTURED]
    first = wait_run(web, start_run(web, pid, model=MODEL))
    assert first["state"] == "paused", first
    item = items_of(web, first["id"])[0]
    assert item["state"] == "pending" and item["stats_partial"] == 1, item
    busy[0] = False
    assert resume(web, first["id"])["state"] == "done"
    marked_once(web, first["id"], "done")


@pytest.mark.parametrize("place", ["save_verdict", "reason_error", "server_gone"])
def test_mark_survives_a_double_database_failure(web, fake, monkeypatch, place):
    """База занята и при отметке неполного замера, и при записи результата: отметка дождётся свободной базы и встанет
    до повторного разбора находки. save_verdict – после ответа модели; reason_error – сервер отклонил и повтор без
    формата; server_gone – модель пропала с сервера, находка остаётся в очереди."""
    monkeypatch.setattr(triage, "DB_RETRY_WAIT_S", 0.0)
    pid, _profile = local_project(web, fake)
    busy, refused = [True], []

    def fail_while_busy(name):
        real = getattr(Database, name)

        def call(self, *args, **kwargs):
            if busy[0]:
                refused.append(name)
                raise DatabaseBusy("занято")
            return real(self, *args, **kwargs)
        monkeypatch.setattr(Database, name, call)
    for name in ("mark_item_partial", "save_verdict", "finish_item"):
        fail_while_busy(name)

    def rejected_then_unloaded(body):
        fake.models = []
        return STRUCTURED
    fake.answers += {"save_verdict": [STRUCTURED], "reason_error": [STRUCTURED, STRUCTURED],
                     "server_gone": [rejected_then_unloaded]}[place]
    first = wait_run(web, start_run(web, pid, model=MODEL))
    assert first["state"] == "paused" and refused, first
    item = items_of(web, first["id"])[0]
    assert item["state"] == "pending" and item["stats_partial"] == 0, item
    if place == "server_gone":
        assert "Модели «" in first["last_error"], "причина паузы – сервер модели, а не база"
    fake.models, busy[0] = [MODEL], False
    assert resume(web, first["id"])["state"] == "done"
    marked_once(web, first["id"], "done")
    assert web.app.state.runner._unsaved_partials == set(), "отложенная отметка записана один раз"


def test_mark_that_cannot_be_written_early_does_not_stop_the_run(web, fake, monkeypatch, caplog):
    def busy(self, *args):
        raise DatabaseBusy("занято")
    monkeypatch.setattr(Database, "mark_item_partial", busy)
    pid, _profile = local_project(web, fake)
    fake.answers += [STRUCTURED]
    run = wait_run(web, start_run(web, pid, model=MODEL))
    assert run["state"] == "done" and "отметка неполного замера не записана заранее" in caplog.text
    marked_once(web, run["id"], "done")


def test_skip_without_a_request_has_no_mark(web, fake, monkeypatch):
    pid, _profile = local_project(web, fake)
    drop_finding(web, pid, monkeypatch)
    run = wait_run(web, start_run(web, pid, model=MODEL))
    items = items_of(web, run["id"])
    assert run["state"] == "done" and items[0]["state"] == "skipped", items[0]
    assert [i["stats_partial"] for i in items] == [0] * len(items)
    assert web.app.state.db.get_run(run["id"])["partial_stats"] == 0
