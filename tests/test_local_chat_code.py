"""Сервер API чат-завершений на этом компьютере и в сети организации разбирает код наравне с Ollama (ADR-0159, план
dev40, раздел 6.2): матрица протокол × класс доверия × отметка проекта «код не секретный» – правила допуска и
умолчания, выбор профиля, список профилей проекта, сохранение профиля проекта и список его моделей, профиль для
примеров, умолчание для кода; прогрев – только у Ollama. Данные выдуманы."""

from __future__ import annotations

import json
import re
import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).parent))

from app import providers  # noqa: E402
from app.executors import ProfileError, choose_profile, code_profile_fits  # noqa: E402
from app.providers import DEFAULT_UNFIT, code_default_ok  # noqa: E402
from app.routes.projects import CODE_PROFILE_REFUSED, NOT_FOR_CODE_YET, NOT_WITHOUT_MARK, provider_options  # noqa: E402
from fake_chat_api import FakeChatApi  # noqa: E402
from test_examples_profiles import example_project  # noqa: E402
from test_external_code_mark import REASON, external_loopback  # noqa: E402, F401
from test_lan_0912 import lan_loopback  # noqa: E402, F401
from test_web import ORIGIN, prepared, web  # noqa: E402, F401

# таблица 3.1 плана: (протокол, класс) -> (разбор без отметки, разбор с отметкой, умолчание для кода)
FITS = {
    ("ollama", "local"): (True, True, True),
    ("ollama", "lan"): (True, True, True),
    ("ollama", "external"): (False, False, False),  # форма не даёт создать – только правило функций
    ("chat_completions", "local"): (True, True, True),
    ("chat_completions", "lan"): (True, True, True),
    ("chat_completions", "external"): (False, True, True),
    ("messages", "local"): (False, False, False),  # форма не даёт создать – только правило функций
    ("messages", "lan"): (False, False, False),
    ("messages", "external"): (False, True, True),
}
CREATABLE = [key for key in FITS if key not in (("ollama", "external"), ("messages", "local"))]


@pytest.mark.parametrize("kind, trust", list(FITS))
def test_rules_follow_the_matrix(kind, trust):
    without, with_mark, default = FITS[(kind, trust)]
    profile = {"kind": kind, "trust": trust}
    assert code_profile_fits(profile, None) is without
    assert code_profile_fits(profile, {"external_allowed": 0}) is without
    assert code_profile_fits(profile, {"external_allowed": 1}) is with_mark
    assert code_default_ok(profile) is default


def _profile(db, kind: str, trust: str, local_url: str, external_url: str, ollama_url: str,
             purposes: tuple[str, ...] = ("code", "research")) -> dict:
    url = external_url if trust == "external" else ollama_url if kind == "ollama" else local_url
    return db.create_provider({"name": f"{kind}-{trust}", "kind": kind, "trust": trust, "base_url": url,
                               "default_model": "test-model", "enabled": 1,
                               "confirmed_addresses_json": json.dumps(["127.0.0.1"] if trust == "lan" else []),
                               "purposes_json": json.dumps(list(purposes))})


@pytest.mark.parametrize("kind, trust", CREATABLE)
def test_project_choice_follows_the_matrix(web, external_loopback, lan_loopback, monkeypatch, kind, trust):  # noqa: F811
    """choose_profile, список профилей проекта, сохранение профиля проекта (шаг «Триаж» и «Параметры проекта») и
    список моделей профиля – по одной таблице, без отметки и с отметкой «код не секретный»."""
    monkeypatch.setenv("LLM_EXTERNAL", "1")
    db, settings = web.app.state.db, web.app.state.settings
    with FakeChatApi() as local, FakeChatApi(tls=True) as external:
        profile = _profile(db, kind, trust, local.url, external.url, web.fake.url)
        pid = prepared(web)
        for marked in (False, True):
            if marked:
                assert db.set_external_mark(pid, REASON)
            fits = FITS[(kind, trust)][1 if marked else 0]
            project = db.get_project(pid)
            if fits:
                assert choose_profile(db, settings, project, profile["id"])["id"] == profile["id"]
            else:
                text = ("отметкой «код не секретный»" if trust == "external" else "не поддерживаются для разбора кода")
                with pytest.raises(ProfileError, match=text):
                    choose_profile(db, settings, project, profile["id"])
            option = next(o for o in provider_options(db, settings, project) if o["value"] == str(profile["id"]))
            if fits:
                assert not option.get("disabled"), option
            else:
                why = NOT_WITHOUT_MARK if trust == "external" else NOT_FOR_CODE_YET
                assert option.get("disabled") and option["label"].endswith(why), option
            r = web.client.post(f"/projects/{pid}/provider", headers=ORIGIN, follow_redirects=False,
                                data={"provider_id": str(profile["id"])})
            assert r.status_code == (303 if fits else 400), r.text[:500]
            if not fits:
                assert "не разбирает код" in r.text
            r = web.client.post(f"/projects/{pid}/params", headers=ORIGIN, follow_redirects=False,
                                data={"name": "Проект", "model": "", "provider_id": str(profile["id"])})
            assert r.status_code == (303 if fits else 400), r.text[:500]
            r = web.client.get(f"/projects/{pid}/models.json", params={"provider_id": str(profile["id"])})
            if fits:
                assert r.status_code == 200 and "options" in r.json(), r.text[:500]
            else:
                assert r.status_code == 400 and r.json()["detail"] == CODE_PROFILE_REFUSED
            assert db.get_project(pid)["provider_id"] == (profile["id"] if fits else None)
            db.update_project(pid, provider_id=None)


@pytest.mark.parametrize("kind, trust", CREATABLE)
def test_default_for_code_follows_the_matrix(web, monkeypatch, kind, trust):  # noqa: F811
    monkeypatch.setenv("LLM_EXTERNAL", "1")
    db = web.app.state.db
    url = {"external": "https://api.example.com/v1", "lan": "http://10.0.0.5:8000/v1"}.get(
        trust, "http://127.0.0.1:47831/v1" if kind != "ollama" else "http://127.0.0.1:11434")
    values = {"name": f"{kind}-{trust}", "kind": kind, "trust": trust, "base_url": url, "enabled": 1}
    if FITS[(kind, trust)][2]:
        saved, _ = providers.save_profile(db, None, values, make_default=True)
        assert int(db.get_settings()["default_provider_id"]) == saved["id"]
    else:
        with pytest.raises(providers.ProfileInvalid) as info:
            providers.save_profile(db, None, values, make_default=True)
        assert str(info.value) == DEFAULT_UNFIT
        assert not [p for p in db.list_providers() if p["name"] == values["name"]]


def test_examples_profile_follows_the_matrix(web, external_loopback, lan_loopback, monkeypatch):  # noqa: F811
    """Профиль для примеров: назначается, если годится для кода проекта из каталога; внешний без отметки – ждёт
    отметки; негодный – нет. Сервер API чат-завершений с назначением «исследование» назначается проекту и для
    исследования компонентов, без него профиль исследования проекта не меняется."""
    from app.routes.examples import apply_examples_profile
    monkeypatch.setenv("LLM_EXTERNAL", "1")
    db = web.app.state.db
    pid = example_project(web, monkeypatch)
    with FakeChatApi() as local, FakeChatApi(tls=True) as external:
        for kind, trust in CREATABLE:
            for marked in (False, True):
                if marked:
                    assert db.set_external_mark(pid, REASON)
                else:
                    db.clear_external_mark(pid)
                db.update_project(pid, provider_id=None, research_provider_id=None)
                profile = _profile(db, kind, trust, local.url, external.url, web.fake.url)
                db.set_settings({"examples_provider_id": int(profile["id"])})
                fits = FITS[(kind, trust)][1 if marked else 0]
                expected = "assigned" if fits else "needs_mark" if trust == "external" else "unfit"
                assert apply_examples_profile(db, pid) == expected, (kind, trust, marked)
                assert db.get_project(pid)["provider_id"] == (profile["id"] if fits else None)
        db.clear_external_mark(pid)
        db.update_project(pid, provider_id=None, research_provider_id=None)
        code_only = _profile(db, "chat_completions", "local", local.url, external.url, web.fake.url, ("code",))
        db.set_settings({"examples_provider_id": int(code_only["id"])})
        assert apply_examples_profile(db, pid) == "assigned"
        assert db.get_project(pid)["provider_id"] == code_only["id"]
        assert db.get_project(pid)["research_provider_id"] is None
        both = _profile(db, "chat_completions", "local", local.url, external.url, web.fake.url)
        db.set_settings({"examples_provider_id": int(both["id"])})
        assert apply_examples_profile(db, pid) == "assigned"
        assert db.get_project(pid)["research_provider_id"] == both["id"]
        assert "Исследование компонентов – через этот же профиль." in web.client.get("/examples").text


# ============================================================================ прогрев (ADR-0102 п. 10)

def test_warmup_skips_a_chat_server_default_without_requests(web):  # noqa: F811
    db = web.app.state.db
    with FakeChatApi() as fake:
        chat = db.create_provider({"name": "Чат", "kind": "chat_completions", "base_url": fake.url, "trust": "local",
                                   "default_model": "test-model", "enabled": 1})
        db.set_settings({"default_provider_id": chat["id"]})
        r = web.client.post("/api/model/warmup", headers=ORIGIN)
        assert r.status_code == 200 and r.json()["state"] == "skipped", r.text
        assert fake.requests == [], "к серверу API чат-завершений прогрев не обращается"
    db.set_settings({"default_provider_id": 1})
    assert web.client.post("/api/model/warmup", headers=ORIGIN).json()["state"] == "warm"


# ============================================================================ пауза прогона по исполнителю

def test_pause_note_by_executor_and_shown_templates():
    from app.triage import (PARTIAL_NOTE, PARTIAL_TEXT, PAUSE_OLLAMA_NOTE, PAUSE_PROVIDER_NOTE, PAUSE_SERVER_NOTE,
                            PAUSE_SERVER_TEXT, pause_note)
    assert pause_note({"kind": "ollama", "trust": "local"}) == PAUSE_OLLAMA_NOTE
    assert pause_note({"kind": "ollama", "trust": "lan"}) == PAUSE_OLLAMA_NOTE
    assert pause_note(None) == PAUSE_OLLAMA_NOTE
    assert pause_note({"kind": "chat_completions", "trust": "external"}) == PAUSE_PROVIDER_NOTE
    assert pause_note({"kind": "chat_completions", "trust": "local"}) == PAUSE_SERVER_NOTE
    assert pause_note({"kind": "chat_completions", "trust": "lan"}) == PAUSE_SERVER_NOTE
    assert pause_note({"kind": "messages", "trust": "lan"}) == PAUSE_OLLAMA_NOTE, "как в dev39: код ему не уходит"
    # шаблоны показа – тот же текст, что составляет прогон: «{ошибка} {подсказка}» и «{ошибка}» + пометка о замерах
    assert PAUSE_SERVER_TEXT.format(error="x") == f"x {PAUSE_SERVER_NOTE}"
    assert PARTIAL_TEXT.format(error="x") == "x" + PARTIAL_NOTE


# ============================================================================ интерфейс (шаг 5 плана)

def _run_on(web, profile: dict, model: str) -> dict:  # noqa: F811
    from test_web import start_run, wait_run
    pid = prepared(web)
    r = web.client.post(f"/projects/{pid}/provider", headers=ORIGIN, follow_redirects=False,
                        data={"provider_id": str(profile["id"])})
    assert r.status_code == 303, r.text[:500]
    run = wait_run(web, start_run(web, pid, model=model))
    assert run["state"] == "done", run
    return run


def test_run_page_shows_this_computer_for_a_local_chat_server(web, lan_loopback):  # noqa: F811
    """Чат-завершения local: метрики и графики этого компьютера, скорость – подписью удалённого протокола, плиток «Где
    работает модель» и «Модель прогона в памяти» нет. Чат-завершения lan – прежняя удалённая ветка; Ollama lan –
    прежняя ветка Ollama (модель в памяти и видеопамять по /api/ps сервера)."""
    from fake_ollama import verdict_answer
    db = web.app.state.db
    with FakeChatApi() as fake:
        fake.default_answer = verdict_answer("false_positive")
        local = _profile(db, "chat_completions", "local", fake.url, "", "")
        run = _run_on(web, local, "test-model")
        page = web.client.get(f"/runs/{run['id']}").text
        assert "Где работает модель" not in page and 'id="obs-window"' in page and 'id="obs-gpu-chart"' in page
        assert "RAM этого компьютера" in page and "RAM компьютера с Ollama" not in page
        assert "Скорость ответа, ток/с" in page and "Модель прогона в памяти" not in page and 'id="m-model"' not in page
        status = web.client.get(f"/runs/{run['id']}/status").json()
        assert status["remote_executor"] is True and status["host_metrics"] is True
        lan = _profile(db, "chat_completions", "lan", fake.url, "", "")
        run = _run_on(web, lan, "test-model")
        page = web.client.get(f"/runs/{run['id']}").text
        assert "Где работает модель" in page and "на сервере в сети организации" in page
        assert 'id="obs-window"' not in page and "RAM этого компьютера" not in page
        assert web.client.get(f"/runs/{run['id']}/status").json()["host_metrics"] is False
    ollama_lan = _profile(db, "ollama", "lan", "", "", web.fake.url)
    run = _run_on(web, ollama_lan, "qwen2.5-coder:14b")
    page = web.client.get(f"/runs/{run['id']}").text
    assert "Модель прогона в памяти" in page and 'id="m-model"' in page and 'id="m-vram"' in page
    assert "RAM компьютера с Ollama" in page and "Где работает модель" not in page
    status = web.client.get(f"/runs/{run['id']}/status").json()
    assert status["remote_executor"] is False


@pytest.mark.parametrize("in_container", [True, False])
def test_chat_local_preset_address_notice_and_examples_box(web, monkeypatch, in_container):  # noqa: F811
    import re

    from app import llm_net
    monkeypatch.setattr(llm_net, "in_container", lambda: in_container)
    page = web.client.get("/settings/providers/new?preset=chat-local").text
    host = "host.docker.internal" if in_container else "127.0.0.1"
    assert f'value="http://{host}:47831/v1"' in page and 'value="qwen4-35b-a3b-ud-q4_k_xl"' in page
    assert "ollama pull" not in page and "STRATA_ALLOW_DOCKER_HOST=1" in page
    assert re.search(r'name="examples_profile" value="1">', page), "галочка профиля для примеров снята"
    assert re.search(r'name="kind" value="chat_completions" checked', page)
    assert re.search(r'name="trust" value="local" checked', page)
    assert '<option value="none" selected>' in page and 'name="chat_timeout_s" value="290"' in page
    assert 'name="context_window" value="65536"' in page
    ollama = web.client.get("/settings/providers/new?preset=ollama-local").text
    assert f'value="{web.settings.ollama_url}"' in ollama and "ollama pull gpt-oss:20b" in ollama
    assert re.search(r'name="examples_profile" value="1" checked', ollama)


def test_form_hint_about_the_operator_responsibility(web):  # noqa: F811
    """Подсказка об ответственности оператора – элементом формы, который виден только у API чат-завершений этого
    компьютера и сети организации (правило app.css); у внешнего класса и у других протоколов скрыта."""
    css = (Path(__file__).resolve().parents[1] / "app" / "static" / "app.css").read_text(encoding="utf-8")
    assert ('.provider-form:not(:has(input[name="kind"][value="chat_completions"]:checked)) .provider-own-chat'
            in css)
    assert '.provider-form:has(input[name="trust"][value="external"]:checked) .provider-own-chat' in css
    assert ('.provider-form:not(:has(input[name="trust"][value="external"]:checked)) .provider-external-only'
            in css)
    page = web.client.get("/settings/providers/new?preset=chat-local").text
    assert ('<span class="field-hint provider-own-chat" id="provider-own-chat-note">Вы отвечаете за то, чтобы выбранный '
            'сервер исполнял модель сам.</span>') in page, "подсказка – одна строка"
    assert 'class="field-hint provider-external-only" id="provider-code-default-note"' in page
    # подпись класса «Этот компьютер»: у Ollama – прежняя, у API чат-завершений – о проверке адреса (правило .provider-chat)
    assert ('<span class="provider-ollama">Этот компьютер – код не покидает компьютер</span><span class="provider-chat">'
            'Этот компьютер – приложение проверяет, что адрес сервера принадлежит этому компьютеру</span>') in page


def footer_of(page: str) -> str:
    return re.search(r'<p id="code-destination">(.*?)</p>', page, re.S).group(1)


def test_footer_promises_the_computer_only_for_ollama(web, monkeypatch):  # noqa: F811
    """С одной Ollama подвал – прежний, «код не покидает компьютер»; включённый сервер API чат-завершений этого
    компьютера называется по адресу (приложение проверяет только адрес) – без обещания и без «или … или» подряд."""
    db = web.app.state.db
    footer = footer_of(web.client.get("/settings").text)
    assert ("Код находок не покидает компьютер: модель работает в Ollama на этой машине, внешних запросов интерфейс не "
            "делает.") in footer
    chat = db.create_provider({"name": "Чат", "kind": "chat_completions", "trust": "local",
                               "base_url": "http://127.0.0.1:47831/v1", "enabled": 1})
    footer = footer_of(web.client.get("/settings").text)
    assert "не покидает компьютер" not in footer and footer.count(" или ") == 1, footer
    assert "в Ollama на этой машине или на сервер модели по адресу этой машины – приложение проверяет адрес" in footer
    lan = db.create_provider({"name": "Сеть", "kind": "chat_completions", "trust": "lan",
                              "base_url": "http://10.0.0.5:8000/v1", "enabled": 1})
    footer = footer_of(web.client.get("/settings").text)
    assert footer.count(" или ") == 1, footer
    assert ("в Ollama на этой машине, на сервер модели по адресу этой машины или на подтверждённые адреса сервера в "
            "сети организации") in footer
    monkeypatch.setenv("LLM_EXTERNAL", "1")
    db.create_provider({"name": "Внешний", "kind": "chat_completions", "base_url": "https://api.example.test",
                        "trust": "external"})
    footer = footer_of(web.client.get("/settings").text)
    assert footer.count(" или ") == 1 and "на сервер модели по адресу этой машины, на подтверждённые адреса" in footer
    with db._tx() as c:
        c.execute("UPDATE llm_providers SET enabled = 0 WHERE id IN (?, ?)", (chat["id"], lan["id"]))
    footer = footer_of(web.client.get("/settings").text)
    assert "сервер модели" not in footer and "в Ollama на этой машине или – только у проектов" in footer


def test_project_page_names_the_address_check_for_a_chat_server(web):  # noqa: F811
    """Страница проекта: у профиля API чат-завершений «Этот компьютер» – проверка адреса, а не «код не покидает
    компьютер»; у Ollama подпись прежняя."""
    db = web.app.state.db
    pid = prepared(web)
    page = web.client.get(f"/projects/{pid}").text
    assert re.search(r'id="run-profile">[^<]*этот компьютер, код не покидает компьютер', page)
    chat = db.create_provider({"name": "Чат", "kind": "chat_completions", "trust": "local",
                               "base_url": "http://127.0.0.1:47831/v1", "enabled": 1})
    r = web.client.post(f"/projects/{pid}/provider", headers=ORIGIN, follow_redirects=False,
                        data={"provider_id": str(chat["id"])})
    assert r.status_code == 303, r.text[:500]
    page = web.client.get(f"/projects/{pid}").text
    assert re.search(r'id="run-profile">[^<]*этот компьютер, приложение проверяет адрес сервера', page)
    assert "код не покидает компьютер" not in page


def test_chat_local_preset_form_in_english_has_no_russian_text(tmp_path, monkeypatch):
    """Каталог проверяет только msgid; форма заготовки целиком на английском – отдельной проверкой."""
    import re

    from fastapi.testclient import TestClient

    from app import i18n, metrics
    from app.config import Settings
    from app.main import create_app
    from fake_ollama import FakeOllama
    from test_i18n import _cyrillic_runs, _visible
    from test_web import BASE, GPU, write_repos
    monkeypatch.setattr(metrics, "gpu_stats", lambda: dict(GPU))
    monkeypatch.delenv("TRIAGE_LANG", raising=False)
    i18n.set_saved(None)
    fake = FakeOllama()
    write_repos(tmp_path / "repos")
    settings = Settings(data_dir=tmp_path / "data", repos_root=tmp_path / "repos", ollama_url=fake.url, osv_url="")
    try:
        with TestClient(create_app(settings), base_url=BASE) as client:
            page = client.get("/settings/providers/new?preset=chat-local").text
    finally:
        fake.close()
    assert '<html lang="en"' in page and re.search(r'id="provider-own-chat-note"', page)
    assert _cyrillic_runs(_visible(page), allowed=("Русский", "Язык")) == []


def test_saving_the_chat_local_preset_makes_the_code_default_without_examples(web):  # noqa: F811
    """Заготовка сохраняется умолчанием для разбора кода; галочка профиля для примеров снята – профиль для примеров
    не меняется (решение владельца 13)."""
    from app.providers import read_form
    db = web.app.state.db
    before = db.get_settings().get("examples_provider_id")
    form = {"preset": "chat-local", "name": "Сервер модели", "kind": "chat_completions", "trust": "local",
            "base_url": "http://127.0.0.1:47831/v1", "default_model": "qwen4-35b-a3b-ud-q4_k_xl", "enabled": "1",
            "think": "auto", "response_mode": "none", "thinking": "", "effort": "none", "context_window": "65536",
            "max_output": "8192", "chat_timeout_s": "290", "default_code": "1"}
    assert not read_form(form, None).errors
    r = web.client.post("/settings/providers/new", headers=ORIGIN, follow_redirects=False,
                        data={**form, "action": "save"})
    assert r.status_code == 303, r.text[:1500]
    profile = next(p for p in db.list_providers() if p["name"] == "Сервер модели")
    assert int(db.get_settings()["default_provider_id"]) == profile["id"]
    assert db.get_settings().get("examples_provider_id") == before
    caps, gen = json.loads(profile["capabilities_json"]), json.loads(profile["generation_json"])
    assert (caps["response_mode"], caps["effort"], gen["context_window"], gen["timeout_s"]) == ("none", "none", 65536, 290)


def test_card_list_project_and_probe_texts_for_a_local_chat_server(web):  # noqa: F811
    """Карточка и список без моделей советуют проверить адрес и загруженную модель, а не ключ; на шаге «Триаж» перед
    версией сервера нет «Ollama»; «Пробный ответ» у своего сервера – без «(расходует токены)»."""
    import socket

    from test_findings_ui import card_of
    db = web.app.state.db
    with FakeChatApi() as fake:
        live = _profile(db, "chat_completions", "local", fake.url, "", "")
        pid = prepared(web)
        assert web.client.post(f"/projects/{pid}/provider", headers=ORIGIN, follow_redirects=False,
                               data={"provider_id": str(live["id"])}).status_code == 303
        page = web.client.get(f"/projects/{pid}").text
        assert ", API чат-завершений, моделей: 2" in page and "Ollama API чат-завершений" not in page
        form = web.client.get(f"/settings/providers/{live['id']}").text
        assert 'id="provider-probe"' in form and "(расходует токены)" not in form
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        closed = f"http://127.0.0.1:{s.getsockname()[1]}/v1"
    dead = db.create_provider({"name": "Сервер выключен", "kind": "chat_completions", "trust": "local",
                               "base_url": closed, "default_model": "test-model", "enabled": 1,
                               "purposes_json": json.dumps(["code", "research"])})
    other = prepared(web)
    assert web.client.post(f"/projects/{other}/provider", headers=ORIGIN, follow_redirects=False,
                           data={"provider_id": str(dead["id"])}).status_code == 303
    hub_id = db.sast_queue(other, "all")[0]
    _fid, card = card_of(web, other, hub_id)
    advice = "Проверьте адрес профиля и что модель загружена на сервере"
    assert 'id="run-models-missing"' in card and advice in card and "Проверьте ключ и адрес профиля" not in card
    listing = web.client.get(f"/projects/{other}/findings").text
    assert advice in listing and "проверьте ключ и адрес профиля" not in listing
