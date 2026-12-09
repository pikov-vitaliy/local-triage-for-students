"""Разбор SAST сервером API чат-завершений на этом компьютере (ADR-0159, план dev40, раздел 6.5): заготовка профиля,
«Проверить» с окном модели, сохранение умолчанием для разбора кода, разбор из карточки, «Спросить модель», страница
прогона с метриками этого компьютера, форма заготовки на английском. Сервер приложения – свой (проверки меняют
умолчание для кода и профиль для примеров), сервер модели – поддельный (tests/fake_chat_api.py). Данные выдуманы."""

from __future__ import annotations

import re

import pytest
from playwright.sync_api import expect

from e2e_support import create_demo, make_fake_ollama, open_page, run_triage, start_app, stop_app
from fake_chat_api import FakeChatApi
from fake_ollama import ask_answer, is_ask_request, verdict_answer
from test_hub_status_card import open_first_sast

pytestmark = pytest.mark.e2e

MODEL = "test-model"
CYR = re.compile(r"[А-Яа-яЁё]")


def answer(body):
    """Вопрос к модели – ответ на вопрос, разбор находки – вердикт."""
    return ask_answer() if is_ask_request(body) else verdict_answer("false_positive")


def test_local_chat_server_triages_code(browser, tmp_path):
    with make_fake_ollama() as ollama, FakeChatApi(models=[MODEL]) as fake:
        fake.default_answer = answer
        fake.context_length = 65536
        server = start_app(tmp_path, ollama.url, extra_env={"LLM_EXTERNAL": "1"})
        context, page, watch = open_page(browser, server.url)
        try:
            # 1. заготовка: протокол и класс, своё уведомление, галочка профиля для примеров снята
            page.goto("/settings/providers/new?preset=chat-local")
            expect(page.locator('input[name="kind"][value="chat_completions"]')).to_be_checked()
            expect(page.locator('input[name="trust"][value="local"]')).to_be_checked()
            expect(page.locator("#provider-notice")).to_contain_text("сервера API чат-завершений")
            expect(page.locator("#provider-notice")).not_to_contain_text("ollama pull")
            expect(page.locator('input[name="examples_profile"]')).not_to_be_checked()
            expect(page.locator(".provider-code-default")).to_be_visible()
            expect(page.locator("#provider-code-default-note")).to_be_hidden()
            expect(page.locator("#provider-own-chat-note")).to_be_visible()
            page.check('input[name="trust"][value="external"]')
            expect(page.locator("#provider-code-default-note")).to_be_visible()
            expect(page.locator("#provider-own-chat-note")).to_be_hidden()
            page.check('input[name="trust"][value="local"]')
            page.fill('input[name="base_url"]', fake.url)
            page.fill('input[name="default_model"]', MODEL)
            page.locator("#provider-chat > summary").click()
            page.fill('input[name="context_window"]', "")
            page.click("#provider-check")
            expect(page.locator("#provider-models")).to_contain_text("окно до 65536 токенов")
            expect(page.locator('input[name="context_window"]')).to_have_value("65536")
            # 3. умолчание для разбора кода сохраняется без ошибки
            page.check('input[name="default_code"]')
            page.click("#provider-save")
            page.wait_for_url(re.compile(r"/settings/providers/\d+\?ok="))
            profile_id = re.search(r"/settings/providers/(\d+)\?ok=", page.url).group(1)
            pid = create_demo(page)
            # 2. профиль проекта – сам профиль, а не пункт «Как в настройках: …» с тем же именем (умолчание – новый
            # профиль); разбор, карточка, вопрос
            page.goto(f"/projects/{pid}#step3")
            select = page.locator('#project-provider-form select[name="provider_id"]')
            option = select.locator(f'option[value="{profile_id}"]')
            expect(option).to_be_enabled()
            expect(option).to_contain_text("Сервер API чат-завершений на этом компьютере")
            select.select_option(value=profile_id)
            page.wait_for_url(re.compile(r"ok=provider_changed"))
            expect(page.locator("#run-provider-not-for-code")).to_have_count(0)
            run_triage(page, pid, model=MODEL)
            # 5. страница прогона: метрики этого компьютера, плитки «Где работает модель» нет
            expect(page.locator("#obs-window")).to_be_visible()
            expect(page.get_by_text("Где работает модель")).to_have_count(0)
            assert fake.chats(), "разбор шёл на сервере API чат-завершений"
            open_first_sast(page, pid)
            old_id = page.locator('input[name="verdict_id"]').input_value()
            page.click("#reanalyze-box summary")
            page.click("#reanalyze-btn")
            expect(page.locator('input[name="verdict_id"]')).not_to_have_value(old_id, timeout=60000)
            page.locator("#ask summary").click()
            page.fill("#ask-question", "А если значение приходит из сессии, а не из запроса?")
            page.click("#ask-btn")
            page.wait_for_url(re.compile(r"ok=asked"))
            expect(page.locator("#qa-list")).to_be_visible()
            # 4. форма заготовки на английском – без кириллицы
            page.goto("/settings")
            page.request.post("/settings/language", form={"lang": "en"}, headers={"Origin": server.url})
            page.goto("/settings/providers/new?preset=chat-local")
            text = page.locator("main").inner_text()
            assert not CYR.search(text), [line for line in text.splitlines() if CYR.search(line)][:5]
            assert not watch.problems(), watch.problems()
        finally:
            context.close()
            stop_app(server.process)
