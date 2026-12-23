"""Карточки SAST и SCA в браузере, 0.10.0.dev42: решение в нижней панели – второй вид поля шага 5 (ADR-0162), высота
карточки и видимость вердикта и кода, «Сохранить» без выбора у SCA (бэклог 130), отметки и версия из исследования у
текста дефекта SCA (бэклог 107). Данные выдуманы, модель поддельная."""

from __future__ import annotations

import re
from pathlib import Path
from urllib.parse import parse_qsl

import pytest

pytest.importorskip("playwright.sync_api")

from playwright.sync_api import expect

from app.db import Database
from e2e_support import create_demo, no_horizontal_scroll, open_page, run_triage, start_app, stop_app
from fake_ollama import FakeOllama, verdict_answer
# причина: заготовку pytest берут по имени параметра, анализатор такого использования импорта не видит
from test_defect_where_flow import stand  # noqa: F401
from test_operator_sast_route import (TRUE_FIX, TRUE_REASON, blur, card_urls, open_first_sast, save_tp,
                                      seeded, stage)
from test_hub_status_routes import decide, fid, project, sast, sca
from test_sca_applicability import payload, put_research, tp_with_text
# причина: то же – заготовка web
from test_web import web  # noqa: F401

pytestmark = pytest.mark.e2e

CHOICES = {"false_positive": ("Ложное срабатывание", "n"), "true_positive": ("Подтверждаю дефект", "y"),
           "later": ("Отложить", "l")}
# Начало шага 5 и конец шага 7 от верха страницы, px. До 0.10.0.dev42 на той же находке: шаг 5 – 2248 и 2375, конец –
# 2955 и 3082
DEMO_SOURCE = (Path(__file__).resolve().parents[2] / "examples/demo/repos/billing-core/src/main/java/org/example/billing"
               / "InvoiceRepository.java")
LIMITS = {(1600, 790): (1750, 2450), (1536, 864): (1850, 2550)}


def panel(page, value: str):
    return page.locator(f".action-bar [data-decide='{value}']")


def pressed(page) -> list[str]:
    return page.evaluate("() => [...document.querySelectorAll('[data-decide][aria-pressed=true]')]"
                         ".map(b => b.dataset.decide)")


def chosen(page) -> list[str]:
    return page.evaluate("() => [...document.querySelectorAll('input[name=decision]:checked')].map(r => r.value)")


@pytest.fixture
def card(browser, tmp_path):
    """Карточка выдуманной находки с разбором: (page, url, база)."""
    pid, repos = seeded(tmp_path, 1)
    with FakeOllama(default_answer=verdict_answer(evidence_lines=[2])) as fake:
        server = start_app(tmp_path, fake.url, repos_root=repos)
        context, page, watch = open_page(browser, server.url, width=1600, height=790)
        try:
            run_triage(page, pid)
            (url,) = card_urls(page, pid)
            page.goto(url)
            yield page, url, watch, lambda: review_of(tmp_path, pid)
            assert not watch.problems(), watch.problems()
        finally:
            context.close()
            stop_app(server.process)


def review_of(tmp_path, pid: int):
    db = Database(tmp_path / "data" / "triage.db")
    try:
        return db.get_review(pid, "993000")
    finally:
        db.close()


def expect_verdict_and_code_readable(page, verdict: str) -> None:
    """Вердикт и код читаются глазами: размеры строки и to_contain_text у скрытой ячейки прежние, а to_be_visible
    прозрачность не считает, в том числе у родителя. В обоих окнах – весь файл примера, строка в строку."""
    expect(page.locator(".verdict-big")).to_be_visible()
    expect(page.locator(".verdict-big")).to_have_text(verdict, use_inner_text=True, ignore_case=True)
    assert page.locator(".verdict-big").evaluate(
        "e => e.checkVisibility({ visibilityProperty: true, opacityProperty: true })"), "вердикт прозрачен или скрыт"
    source = DEMO_SOURCE.read_text(encoding="utf-8").splitlines()
    assert len(source) == 51 and "executeQuery" in source[28]
    for sel in ("#code", "#code-plain"):
        expect(page.locator(f"{sel} tr.is-target td.src")).to_be_visible()
        expect(page.locator(f"{sel} tr.is-target td.src")).to_contain_text("executeQuery")
        shown = page.locator(f"{sel} td.src").evaluate_all(
            "els => els.map(e => [e.innerText.trimEnd(), e.checkVisibility("
            "{ visibilityProperty: true, opacityProperty: true })])")
        assert shown == [[line.rstrip(), True] for line in source], sel


@pytest.mark.parametrize("size", list(LIMITS))
def test_card_is_shorter_with_verdict_and_code_in_place(browser, app_server, size):
    """Предел высоты. Ложный путь: высота сокращена скрытием вердикта или кода."""
    context, page, watch = open_page(browser, app_server.url, width=size[0], height=size[1])
    try:
        pid = create_demo(page)
        run_triage(page, pid)
        open_first_sast(page, pid)
        page.goto(page.url.split("#")[0])
        page.wait_for_timeout(300)
        box = page.evaluate("""() => {
          const r = sel => { const b = document.querySelector(sel).getBoundingClientRect();
            return { top: b.top + scrollY, bottom: b.bottom + scrollY, height: b.height, left: b.left, right: b.right,
                     screen: b.top, screenBottom: b.bottom }; };
          return { five: r('#decision'), six: r('#step-6'), end: r('#step-7'), code: r('#code'), verdict: r('.verdict-big'),
            plain: r('#code-plain .code'), plainTarget: r('#code-plain tr.is-target'), target: r('#code tr.is-target'),
            aside: r('.step-aside'), step2: r('#step-2'), step3: r('#step-3'), bar: r('.action-bar') }; }""")
        five, end = LIMITS[size]
        assert box["five"]["top"] <= five and box["end"]["bottom"] <= end, box
        # вердикт и код на месте: код – не ниже 400 px, строка срабатывания на экране и не закрыта панелью
        assert box["verdict"]["height"] > 20 and box["code"]["height"] >= 400, box
        assert 0 <= box["target"]["screen"] and box["target"]["screenBottom"] <= box["bar"]["screen"], box
        expect_verdict_and_code_readable(page, "истинная · 85%")
        for sel in ("#check-by-eye", "#glossary", "#code-plain", "#verdict-more"):
            expect(page.locator(sel)).to_be_visible()
        # второе окно (текущий файл) ниже, но строка срабатывания видна в нём целиком и читается
        assert box["plain"]["height"] >= 180
        assert box["plain"]["top"] <= box["plainTarget"]["top"], box
        assert box["plainTarget"]["bottom"] <= box["plain"]["bottom"], box
        # «Что проверить» – справа, под вердиктом, рядом с кодом
        assert box["aside"]["top"] >= box["step2"]["bottom"] and box["aside"]["left"] >= box["step3"]["right"], box
        assert box["bar"]["height"] <= 64, "панель – в один ряд"
        order = page.locator("#route .route-link").evaluate_all("els => els.map(e => e.getAttribute('href'))")
        assert order == ["#trace", "#step-2", "#step-3", "#step-4", "#decision", "#step-6", "#step-7"]
        assert page.evaluate("() => [...document.querySelectorAll('[data-route-step]')].map(e => e.id)") == [
            "trace", "step-2", "step-3", "step-4", "decision", "step-6", "step-7"]
        # то же глазами на английском: код ещё развёрнут
        try:
            page.request.post("/settings/language", form={"lang": "en"}, headers={"Origin": app_server.url})
            page.reload()
            expect_verdict_and_code_readable(page, "true positive · 85%")
        finally:  # сервер общий на модуль
            page.request.post("/settings/language", form={"lang": "ru"}, headers={"Origin": app_server.url})
        page.reload()
        # «Свернуть код» запоминается, развёрнутый по умолчанию код никто не сворачивает
        expect(page.locator("#code-toggle")).to_have_attribute("aria-expanded", "true")
        page.click("#code-toggle")
        page.reload()
        expect(page.locator("#code-toggle")).to_have_attribute("aria-expanded", "false")
        assert no_horizontal_scroll(page)
        assert not watch.problems(), watch.problems()
    finally:
        context.close()


def test_panel_and_step_five_are_one_choice(card):
    """Выбор в панели сразу виден в шаге 5 и наоборот, клавиши меняют оба; сам выбор ничего не отправляет и страницу
    не прокручивает."""
    page, url, watch, review = card
    posts = []
    page.on("request", lambda r: posts.append(r.url) if r.method == "POST" else None)
    for value, (label, key) in CHOICES.items():
        button = panel(page, value)
        expect(button).to_be_visible()
        assert button.inner_text().split() == [*label.split(), key]
    assert pressed(page) == [] and chosen(page) == []
    page.evaluate("() => window.scrollTo(0, 0)")
    for value in CHOICES:
        spot = panel(page, value).bounding_box()  # мышью по месту: Locator.click сам прокручивает страницу к кнопке
        page.mouse.click(spot["x"] + spot["width"] / 2, spot["y"] + spot["height"] / 2)
        expect(panel(page, value)).to_have_attribute("aria-pressed", "true")
        assert pressed(page) == [value] and chosen(page) == [value]
        assert page.evaluate("window.scrollY") == 0
    for value in ("true_positive", "false_positive", "later"):
        page.locator(f".decision-choice label:has(input[value={value}])").click()
        expect(panel(page, value)).to_have_attribute("aria-pressed", "true")
        assert pressed(page) == [value]
    for value, (_, key) in CHOICES.items():
        blur(page)
        page.keyboard.press(key)
        expect(panel(page, value)).to_have_attribute("aria-pressed", "true")
        assert pressed(page) == [value] and chosen(page) == [value]
    # главная кнопка – по этапу, как при выборе в шаге 5
    panel(page, "false_positive").click()
    stage(page).to_have_attribute("data-stage", "copy")
    panel(page, "true_positive").click()
    stage(page).to_have_attribute("data-stage", "save")
    expect(page.locator("#save-bar")).to_have_class(re.compile(r"\bbtn-primary\b"))
    # не хватает обоснования: сказано в панели, экран ведёт к полю
    page.click("#save-bar")
    expect(page.locator("#copy-status")).to_be_visible()
    expect(page.locator("#copy-status")).not_to_have_text("")
    expect(page.locator("#comment")).to_be_focused()
    expect(page.locator("#comment")).to_be_in_viewport()
    assert posts == [] and not (review() or {}).get("decision")


@pytest.mark.parametrize("value", list(CHOICES))
def test_both_views_send_the_same_request_with_one_decision(card, value):
    page, url, watch, review = card
    sent = []

    def catch(route):
        sent.append(parse_qsl(route.request.post_data or "", keep_blank_values=True))
        route.fulfill(status=200, content_type="text/html", body="<!DOCTYPE html><meta charset=utf-8><p>принято</p>")

    page.route(re.compile(r"/review(\?|$)"), catch)
    for choose in (lambda: panel(page, value).click(),
                   lambda: page.locator(f".decision-choice label:has(input[value={value}])").click()):
        page.goto(url)
        assert chosen(page) == []
        choose()
        expect(panel(page, value)).to_have_attribute("aria-pressed", "true")
        page.fill("#comment", TRUE_REASON)
        if value == "true_positive":
            page.fill("#fix", TRUE_FIX)
        page.click("#save-btn")
        expect(page.locator("body")).to_have_text("принято")
        page.evaluate("() => { sessionStorage.clear(); localStorage.clear(); }")  # черновик этой вкладки
    assert len(sent) == 2 and sent[0] == sent[1]
    assert [v for k, v in sent[0] if k == "decision"] == [value]
    assert dict(sent[0])["comment"] == TRUE_REASON


def test_choice_in_the_panel_is_saved_by_the_same_button(card):
    page, url, watch, review = card
    panel(page, "true_positive").click()
    page.fill("#comment", TRUE_REASON)
    page.fill("#fix", TRUE_FIX)
    page.click("#save-bar")
    page.wait_for_url(re.compile(r"ok=saved"))
    assert (review()["decision"], review()["final_verdict"]) in (("agree", "true_positive"), ("disagree", "true_positive"))
    page.goto(url)
    expect(panel(page, "true_positive")).to_have_attribute("aria-pressed", "true")


def test_decision_changed_in_another_tab_refuses_the_panel_choice(card):
    page, url, watch, review = card
    other = page.context.new_page()
    other.goto(url)
    save_tp(other, TRUE_REASON, TRUE_FIX)
    other.close()
    watch.allowed_errors.append("status of 409")
    panel(page, "later").click()
    page.click("#save-btn")
    expect(page.locator(".flash-err")).to_have_count(1)
    assert review()["final_verdict"] == "true_positive", "решение другой вкладки не перезаписано"
    expect(panel(page, "later")).to_have_attribute("aria-pressed", "true")  # выбор оператора не потерян


def test_previous_decision_is_named_with_a_way_to_step_five(browser, tmp_path):
    """«Риск принят» кнопкой панели не выбирается: показано прежнее решение и ссылка на шаг 5."""
    pid, repos = seeded(tmp_path, 1, legacy=True)
    with FakeOllama(default_answer=verdict_answer(evidence_lines=[2])) as fake:
        server = start_app(tmp_path, fake.url, repos_root=repos)
        context, page, watch = open_page(browser, server.url, width=1600, height=790)
        try:
            (url,) = card_urls(page, pid)
            page.goto(url)
            legacy = page.locator("#bar-legacy")
            expect(legacy).to_contain_text("Прежнее решение «риск принят» – выберите заново")
            assert pressed(page) == []
            for width in (1600, 1181, 900, 850, 820, 800, 768, 761, 760, 390):  # панель не шире окна, кнопки – внутри неё
                page.set_viewport_size({"width": width, "height": 1000})
                bar = page.locator(".action-bar").bounding_box()
                for part in (legacy, *(panel(page, value) for value in CHOICES)):
                    box = part.bounding_box()
                    assert box["x"] >= bar["x"] and box["x"] + box["width"] <= bar["x"] + bar["width"], (width, box, bar)
                assert no_horizontal_scroll(page), width
            page.set_viewport_size({"width": 1600, "height": 790})
            legacy.get_by_role("link", name="к шагу 5").click()
            expect(page.locator(".decision-choice")).to_be_in_viewport()
            panel(page, "later").click()
            expect(legacy).to_be_hidden()
            assert not watch.problems(), watch.problems()
        finally:
            context.close()
            stop_app(server.process)


@pytest.mark.parametrize("width", [360, 390])
def test_narrow_panel_does_not_cover_the_input(card, width):
    page, url, watch, review = card
    page.set_viewport_size({"width": width, "height": 740})
    page.goto(url)
    panel(page, "true_positive").click()
    page.locator("#comment").focus()
    page.keyboard.type("Обоснование")
    page.wait_for_timeout(200)
    box = page.evaluate("""() => {
      const r = e => { const b = e.getBoundingClientRect(); return { top: b.top, bottom: b.bottom, left: b.left, right: b.right }; };
      return { field: r(document.getElementById('comment')), bar: r(document.querySelector('.action-bar')),
               buttons: [...document.querySelectorAll('[data-decide]')].map(r) }; }""")
    assert box["bar"]["bottom"] - box["bar"]["top"] <= 740 / 2, box
    assert 0 <= box["field"]["top"] and box["field"]["top"] + 60 <= box["bar"]["top"], "строка ввода не закрыта панелью"
    assert all(b["left"] >= 0 and b["right"] <= width and b["bottom"] - b["top"] >= 24 for b in box["buttons"]), box
    assert no_horizontal_scroll(page)


# ============================================================================ карточка SCA

def test_sca_save_without_choice_leads_to_the_panel(browser, stand):
    """«Сохранить» без решения: форма не уходит, причина – в нижней панели, курсор – на вариантах, введённое цело."""
    from test_component_research_ui import project_with_components
    web, base = stand
    pid = project_with_components(web)
    context, page, watch = open_page(browser, base, width=1600, height=790)
    posts = []
    page.on("request", lambda r: posts.append(r.url) if r.method == "POST" else None)
    try:
        page.goto(f"/projects/{pid}/sca/findings/{fid(web, pid, '73001')}")
        assert chosen(page) == []
        page.fill("#comment", "Введённый комментарий")
        for button in ("#review-form button[value=save]", "#next-btn"):
            page.locator(button).last.click()
            status = page.locator(".action-bar #copy-status")
            expect(status).to_have_text("Не сохранено: выберите решение в этой панели")
            expect(status).to_be_in_viewport()
            expect(status).to_have_class(re.compile(r"\bis-error\b"))
            expect(page.locator(".action-bar fieldset.segmented")).to_have_class(re.compile(r"\bis-missing\b"))
            assert page.evaluate("document.activeElement.name") == "decision"
            expect(page.locator("#comment")).to_have_value("Введённый комментарий")
        assert posts == [] and chosen(page) == []
        page.locator(".action-bar label:has(input[value=later])").click()
        expect(status).to_have_text("")
        expect(page.locator(".action-bar fieldset.segmented")).not_to_have_class(re.compile(r"\bis-missing\b"))
        page.locator("#review-form button[value=save]").last.click()
        page.wait_for_url(re.compile(r"ok=sca_saved"))
        assert web.app.state.db.get_review(pid, "73001")["decision"] == "later"
        assert watch.page_errors == []
    finally:
        context.close()


def test_sca_unavailable_previous_agreement_is_not_a_choice(browser, stand):
    """Сохранено «Согласен с агентом», а ответа агента к находке больше нет: переключатель отмечен и недоступен, в запрос
    он не попадёт. «Сохранить» ведёт к доступным вариантам, форма не уходит."""
    from test_component_research_ui import project_with_components
    web, base = stand
    pid = project_with_components(web)
    web.app.state.db.save_review(pid, "73001", decision="agree", final_verdict="true_positive",
                                 final_comment="Обновить.", reviewed=True)
    context, page, watch = open_page(browser, base, width=1600, height=790)
    posts = []
    page.on("request", lambda r: posts.append(r.url) if r.method == "POST" else None)
    try:
        page.goto(f"/projects/{pid}/sca/findings/{fid(web, pid, '73001')}")
        agree = page.locator("input[name=decision][value=agree]")
        expect(agree).to_be_checked()
        expect(agree).to_be_disabled()
        page.fill("#comment", "Введённый комментарий")
        page.locator("#review-form button[value=save]").last.click()
        status = page.locator(".action-bar #copy-status")
        expect(status).to_have_text("Не сохранено: выберите решение в этой панели")
        assert page.evaluate("[document.activeElement.name, document.activeElement.value]") == ["decision", "disagree"]
        expect(page.locator("#comment")).to_have_value("Введённый комментарий")
        assert posts == []
        page.locator(".action-bar label:has(input[value=later])").click()
        expect(status).to_have_text("")
        page.locator("#review-form button[value=save]").last.click()
        page.wait_for_url(re.compile(r"ok=sca_saved"))
        assert web.app.state.db.get_review(pid, "73001")["decision"] == "later"
        assert watch.page_errors == []
    finally:
        context.close()


def test_sca_defect_text_marks_and_advised_version(browser, stand):
    """Наверху раздела – что мешает и ссылка на поле; версия из исследования подставляется кнопкой; действующая отметка –
    строкой, правка текста возвращает флажок."""
    web, base = stand
    pid, url = tp_with_text(web)
    db = web.app.state.db
    put_research(db, pid, db.sca_snapshot(pid, "73001").input_ref, payload(disputed_fixed=None))
    advised = payload()["package_advice"]["target_version"]
    context, page, watch = open_page(browser, base, width=1600, height=790)
    try:
        page.goto(url)
        page.fill("#package-target", "9.9.8")
        page.fill("#package-explanation", page.input_value("#package-explanation") + "\nCVE-2099-10002: Уязвимость "
                  "разбора документа позволяет прочитать файлы сервера при обработке вложений.")
        page.click("#package-text-save")
        page.wait_for_url(re.compile(r"ok=sca_text_saved"))
        link = page.locator("#sca-set-next a")
        expect(page.locator("#sca-set-next")).to_contain_text("Дефект пока не готов. Не отмечено, что остаточный риск проверен.")
        link.click()
        expect(page.locator("#package-residual-checked")).to_be_in_viewport()
        expect(page.locator("#package-residual-checked")).to_be_focused()
        page.check("#package-residual-checked")
        page.click("#package-text-save")  # отметки – по одной: вторая не возвращает флажок первой
        residual_done = page.locator("[data-mark-done='package-residual-checked']")
        expect(residual_done).to_be_visible()
        page.check("#package-version-checked")
        expect(residual_done).to_be_visible()
        expect(page.locator("#package-residual-checked")).to_be_hidden()
        page.click("#package-text-save")
        page.wait_for_url(re.compile(r"ok=sca_text_saved.*(hub-defect-section|sca-set)$"))
        expect(page.locator("#sca-set-next")).to_have_count(0)
        expect(page.locator("#package-version-checked")).to_be_hidden()
        expect(page.locator("[data-mark-done]")).to_have_count(2)
        expect(page.locator("[data-mark-done]").first).to_be_visible()
        page.click("#package-text-save")  # текст тот же, флажков нет – отметки остаются
        page.wait_for_load_state()
        expect(page.locator("#sca-set-problems")).to_have_count(0)
        expect(page.locator("[data-mark-done]")).to_have_count(2)
        page.locator("#package-explanation").press_sequentially(" ")
        expect(page.locator("#package-version-checked")).to_be_visible()
        expect(page.locator("[data-mark-done]").first).to_be_hidden()
        for field, change in (("#package-target", lambda el: el.fill("9.9.7")), ("#package-no-fix", lambda el: el.check()),
                              ("#package-recommendation-note", lambda el: el.fill("Иначе."))):
            page.reload()  # каждая правка, от которой зависит текст или проверка, возвращает флажок
            expect(page.locator("#package-version-checked")).to_be_hidden()
            change(page.locator(field))
            expect(page.locator("#package-version-checked")).to_be_visible()
            expect(page.locator("[data-mark-done]").first).to_be_hidden()
        page.reload()
        page.click("#take-research-target")
        expect(page.locator("#package-version-checked")).to_be_visible()
        expect(page.locator("#package-target")).to_have_value(advised)
        expect(page.locator("#package-no-fix")).not_to_be_checked()
        assert no_horizontal_scroll(page)
        assert watch.page_errors == []
    finally:
        context.close()


# ============================================================================ нижняя панель в низком и узком окне

LOOKS = [("ru", "light"), ("en", "dark")]
# по обе стороны границы «узкий или низкий экран» (760 и 640 px)
EDGES = [(759, 740), (760, 740), (761, 740), (762, 740), (1280, 639), (1280, 640), (1280, 641), (1280, 642)]
PANEL = """() => {
  const bar = document.querySelector('.action-bar'), b = bar.getBoundingClientRect();
  const r = e => { const x = e.getBoundingClientRect(); return { top: x.top, bottom: x.bottom, left: x.left, right: x.right, width: x.width }; };
  // видимая часть панели без рамки и полосы прокрутки
  const inside = { top: b.top + bar.clientTop, left: b.left + bar.clientLeft };
  inside.bottom = Math.min(inside.top + bar.clientHeight, innerHeight); inside.right = inside.left + bar.clientWidth;
  // строка состояния: в узком и низком окне закреплены только сообщения (.bar-live), в обычном они – часть .bar-status
  const live = bar.querySelector('.bar-live'), status = live.getClientRects().length ? live : bar.querySelector('.bar-status');
  const choice = bar.querySelector('.segmented'), a = document.activeElement;
  const focus = !bar.contains(a) ? null : a.type === 'radio' ? a.closest('label') : a;
  return { inside, status: status.getClientRects().length ? r(status) : null, choice: r(choice), actions: r(bar.querySelector('.bar-actions')),
    options: [...choice.querySelectorAll('label, button')].map(e => ({ ...r(e), spill: e.scrollWidth - e.clientWidth })), focus: focus && { name: focus.id || focus.innerText, ...r(focus) },
    sideways: bar.scrollWidth - bar.clientWidth }; }"""


def resize(page, size: tuple[int, int]) -> None:
    page.set_viewport_size({"width": size[0], "height": size[1]})
    page.wait_for_function("size => innerWidth === size[0] && innerHeight === size[1]", arg=list(size))
    # разметка после смены размера (окно узнаёт о нём не сразу): шрифт загружен, два кадра прошли
    page.evaluate("async () => { await document.fonts.ready;"
                  " await new Promise(done => requestAnimationFrame(() => requestAnimationFrame(done))); }")


def narrow(size: tuple[int, int]) -> bool:
    return size[0] <= 760 or size[1] <= 640


def seen(box: dict, inside: dict) -> bool:
    return (box["top"] >= inside["top"] - .5 and box["bottom"] <= inside["bottom"] + .5
            and box["left"] >= inside["left"] - .5 and box["right"] <= inside["right"] + .5)


@pytest.fixture(params=LOOKS, ids="-".join)
def small_panel(request, browser, stand):
    """Карточка с решением «ложное срабатывание», которое можно отправить: open_card(kind) – (page, показать размер)."""
    lang, theme = request.param
    web, base = stand
    pid = project(web, [sast("101"), sca("50001")])
    decide(web, pid, "101")
    decide(web, pid, "50001", decision="disagree")
    context, page, watch = open_page(browser, base, width=1280, height=740)
    page.emulate_media(reduced_motion="reduce")

    def open_card(kind: str):
        page.request.post("/settings/language", form={"lang": lang}, headers={"Origin": base})
        page.goto(f"/projects/{pid}/" + (f"findings/{fid(web, pid, '101')}" if kind == "sast"
                                         else f"sca/findings/{fid(web, pid, '50001')}"))
        expect(page.locator("html")).to_have_attribute("lang", lang)
        page.evaluate("t => document.documentElement.setAttribute('data-theme', t)", theme)  # сама тема – по часам
        expect(page.locator("#go-send")).to_be_visible()
        return page

    yield open_card
    context.close()
    assert not watch.problems(), watch.problems()


def without_reason(page, kind: str) -> None:
    if kind == "sca":  # у «Своего решения» причину называет приложение, а не панель
        page.locator(".action-bar label:has(input[value=risk_accepted])").click()
    page.fill("#comment", "")


@pytest.mark.parametrize("kind", ["sast", "sca"])
def test_refused_save_is_said_in_view_of_a_small_panel(small_panel, kind):
    """Отказ сохранения и «Есть несохранённые изменения» видны целиком: в узком и низком окне строка состояния – вверху
    панели, в обычном – на прежнем месте, под кнопками."""
    page = small_panel(kind)
    without_reason(page, kind)
    for size in [(640, 360), (683, 330), (360, 560), *EDGES]:
        resize(page, size)
        page.evaluate("() => { document.querySelector('.action-bar').scrollTop = 9999; }")
        page.locator("#review-form button[value=save]").last.click()
        expect(page.locator("#copy-status")).not_to_have_text("")
        expect(page.locator("#dirty-note")).to_be_visible()
        expect(page.locator("#comment")).to_be_focused()
        box = page.evaluate(PANEL)
        assert seen(box["status"], box["inside"]), (size, box)
        assert (box["status"]["bottom"] <= box["choice"]["top"]) is narrow(size), (size, box)
        assert (box["status"]["top"] >= box["actions"]["bottom"]) is not narrow(size), (size, box)
        page.evaluate("() => { document.querySelector('.action-bar').scrollTop = 9999; }")  # и при прокрутке панели
        box = page.evaluate(PANEL)
        assert seen(box["status"], box["inside"]), (size, box)
        page.locator("#comment").press_sequentially("а")  # отказ гаснет – следующий размер начинается с чистой строки
        expect(page.locator("#copy-status")).to_have_text("")
        page.fill("#comment", "")


@pytest.mark.parametrize("kind", ["sast", "sca"])
def test_choices_fit_into_a_narrow_panel(small_panel, kind):
    """Варианты решения – внутри панели при любом выборе, панель вбок не прокручивается. 330 px – окно 360 px с двумя
    обычными полосами прокрутки (у страницы и у панели): у Chrome без окна полосы скрыты."""
    page = small_panel(kind)
    options = page.locator(".action-bar .segmented").locator("label:not(:has(:disabled)), button")
    assert options.count() == 3
    for index in range(3):
        options.nth(index).click()
        for size in [(330, 740), (345, 740), (360, 740), (390, 740), (430, 740), (640, 360), *EDGES]:
            resize(page, size)
            box = page.evaluate(PANEL)
            assert box["sideways"] <= 0 and no_horizontal_scroll(page), (index, size, box)
            for option in box["options"]:
                assert option["left"] >= box["inside"]["left"] and option["right"] <= box["inside"]["right"], (index, size, box)
                assert option["spill"] <= 0, ("подпись шире своей кнопки", index, size, box)


# сообщение в строке состояния, которое само не гаснет (о копировании гаснет через 6 секунд): короткое и длинное
NOTES = {"refused": without_reason, "unsaved": lambda page, kind: page.fill("#comment", "Другая причина.")}


@pytest.mark.parametrize("note", NOTES)
@pytest.mark.parametrize("kind", ["sast", "sca"])
def test_focus_going_up_is_not_under_the_status_line(small_panel, kind, note):
    """Shift+Tab от «Дальше» вверх по панели: кнопка или флажок с фокусом не закрыты строкой состояния, и после
    «Отметить: … внесены в Hub» при несохранённых правках – там строка вдвое выше."""
    page = small_panel(kind)
    resize(page, (360, 640))  # сообщение появляется уже в узком окне: первый проход – без смены размера
    NOTES[note](page, kind)
    page.locator({"refused": "#review-form button[value=save]", "unsaved": "#mark-entered"}[note]).last.click()
    expect(page.locator("#copy-status")).not_to_have_text("")
    for size in [(360, 640), (683, 400), (683, 330), (640, 360), (360, 740), (360, 560), (390, 560), *EDGES]:
        resize(page, size)
        page.locator("#next-btn").focus()
        names = []
        while box := page.evaluate(PANEL):
            focus = box["focus"]
            if focus is None:
                break
            names.append(focus["name"])
            assert seen(focus, box["inside"]), (size, box)
            assert focus["top"] >= box["status"]["bottom"] - .5 or focus["bottom"] <= box["status"]["top"] + .5, (size, box)
            page.keyboard.press("Shift+Tab")
        assert {"next-btn", "copy-hub", "go-send"} <= set(names) and len(names) >= 5, (size, names)


# при каком положении прокрутки панели элемент виден целиком и не закрыт строкой состояния; hidden – ни при каком
REACH = """() => {
  const bar = document.querySelector('.action-bar'), live = bar.querySelector('.bar-live'), start = bar.scrollTop;
  const status = live.getClientRects().length ? live : bar.querySelector('.bar-status');
  const all = [...bar.querySelectorAll('.segmented label, button, a.btn, #unenter-defect-row')].filter(e => e.getClientRects().length);
  const free = new Set(), short = new Set(), name = e => e.id || e.innerText;
  for (let y = 0; y <= bar.scrollHeight - bar.clientHeight + 1; y += 2) {
    bar.scrollTop = y;
    const top = bar.getBoundingClientRect().top + bar.clientTop, bottom = Math.min(top + bar.clientHeight, innerHeight);
    const s = status.getBoundingClientRect();
    if (s.top < top - .5 || s.bottom > bottom + .5) short.add(y);
    for (const e of all) {
      const r = e.getBoundingClientRect();
      if (r.top >= top - .5 && r.bottom <= bottom + .5 && (status.contains(e) || r.top >= s.bottom - .5 || r.bottom <= s.top + .5)) free.add(e);
    }
  }
  bar.scrollTop = start;
  return { names: all.map(name), hidden: all.filter(e => !free.has(e)).map(name), short: [...short] }; }"""


@pytest.mark.parametrize("lang", ["ru", "en"])
@pytest.mark.parametrize("kind", ["sast", "sca"])
def test_unmark_question_leaves_the_panel_usable(browser, stand, kind, lang):
    """Находка с дефектом в Hub, черновик восстановлен, «Снять отметку» – отказ с вопросом: вопрос с флажком виден сразу,
    а каждая кнопка панели – при какой-то её прокрутке; «Есть несохранённые изменения» и сообщение видны при любой."""
    from test_hub_block_version import created_sca
    from test_hub_defect_guard import created, sast_ready
    web, base = stand
    if kind == "sast":
        pid, url = sast_ready(web)
        created(web, pid, url)
    else:
        pid = created_sca(web)[0]
        url = f"/projects/{pid}/sca/findings/{fid(web, pid, '73001')}"
    for size in [(640, 360), (683, 330), (360, 560), (360, 640), (1280, 740)]:
        context, page, watch = open_page(browser, base, width=size[0], height=size[1])
        watch.allowed_errors.append("status of 409")  # вопрос приходит отказом 409, так и задумано
        page.emulate_media(reduced_motion="reduce")
        try:
            page.request.post("/settings/language", form={"lang": lang}, headers={"Origin": base})
            page.goto(url)
            expect(page.locator("html")).to_have_attribute("lang", lang)
            assert page.evaluate("document.querySelector('.bar-live').getBoundingClientRect().height") == 0, "сообщений нет – места не занято"
            page.fill("#comment", "Другое обоснование.")
            page.reload()
            expect(page.locator("#dirty-note")).to_be_visible()
            expect(page.locator("#copy-status")).not_to_have_text("")
            page.evaluate("() => { document.querySelector('.action-bar').scrollTop = 9999; }")
            page.click("#unmark-entered")
            question = page.locator("#unenter-defect-row")
            expect(question).to_be_visible()
            expect(page.locator("#unenter-defect-confirm")).to_be_focused()
            resize(page, size)
            box = page.evaluate(PANEL)
            for part in ("#unenter-defect-text", "#unenter-defect-confirm"):  # в обычном окне вопрос – часть строки состояния
                row = page.locator(part).bounding_box()
                assert not narrow(size) or row["y"] >= box["status"]["bottom"] - .5, ("вопрос закрыт строкой состояния", part, size, row, box)
                assert row["y"] + row["height"] <= box["inside"]["bottom"] + .5, ("вопрос за краем панели", part, size, row, box)
            reach = page.evaluate(REACH)
            assert {"next-btn", "unmark-entered", "unenter-defect-row"} <= set(reach["names"]), (size, reach)
            assert len(reach["names"]) >= 7 and reach["hidden"] == [] and reach["short"] == [], (size, reach, box)
            assert no_horizontal_scroll(page)
            assert not watch.problems(), watch.problems()
        finally:
            context.close()
