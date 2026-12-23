"""Карточки находок, 0.10.0.dev42: пометка «ответ не на языке интерфейса» (бэклог 152), отметки и первый шаг у текста
дефекта SCA (бэклог 107), разметка выбора решения в нижней панели (ADR-0162). Поведение в браузере –
tests/e2e/test_dev42_cards_flow.py."""

from __future__ import annotations

import html
import json
import re

import pytest

from app import i18n
from app.answer_language import other_language
from app.db import ScaSnapshot, dumps
from app.llm import check_answer
from app.model_traffic import clean_value
from app.models import Verdict
from app.prompts import VERDICT_ENUMS, VERDICT_REQUIRED, VERDICT_TYPES, parse_verdict, with_fences
from app.routes import sca as sca_routes
from fake_ollama import verdict_answer
from speed import within
from test_db_stage2 import load, sca
from test_review_k_group import card_value, tp_with_text
from test_sca import AS_JSON
# причина: заготовки pytest берут по имени параметра, анализатор такого использования импорта не видит
from test_sca_applicability import payload, put_research, residual, text_form  # noqa: F401
# причина: то же – заготовка env
from test_sca_residual import FIXED, defect, env, finding, research  # noqa: F401
# причина: то же – заготовка web
from test_web import ORIGIN, prepared, start_run, wait_run, web  # noqa: F401
from test_web_workflow import write_steering_line

RUSSIAN = ["Значение берётся из параметра запроса и без проверки попадает в текст запроса к базе."]
ENGLISH = ["The value comes from a request parameter and reaches the database query without any check."]


# ============================================================================ язык ответа (бэклог 152)

@pytest.mark.parametrize("why, lang, expected", [
    (ENGLISH, "ru", True), (RUSSIAN, "en", True), (RUSSIAN, "ru", False), (ENGLISH, "en", False),
    (["Yes, line 12 is unsafe."], "ru", False),  # короткий ответ: 17 букв
    (["Да, строка 12."], "en", False), ([], "ru", False)])
def test_answer_language_is_compared_with_the_interface(why, lang, expected):
    assert other_language(Verdict("true_positive", 80, why=why), lang) is expected


def test_no_answer_has_no_language():
    assert other_language(None, "ru") is False and other_language(None, "en") is False


def test_forty_letters_and_more_than_half_are_the_limits():
    assert other_language(Verdict("uncertain", 50, summary="abcd " * 10), "ru") is True  # ровно 40 букв
    assert other_language(Verdict("uncertain", 50, summary="abcd " * 9 + "abc"), "ru") is False  # 39
    half = "abcd " * 10 + "абвг " * 10
    assert other_language(Verdict("uncertain", 50, summary=half), "ru") is False  # поровну – не «больше половины»
    assert other_language(Verdict("uncertain", 50, summary=half), "en") is False
    assert other_language(Verdict("uncertain", 50, summary=half + "a"), "ru") is True


def test_code_inside_a_russian_answer_is_not_a_language():
    code = ("Вызов `String sql = select all columns from table where name equals value` небезопасен.\n"
            "~~~java\nStatement statement = connection createStatement and executeQuery with plain text\n~~~\n"
            "Метод InvoiceRepository.findByCustomer(String customerId) в src/main/java/org/example/InvoiceRepository.java "
            "вызывает executeQuery, а SQL HTTP CSRF – сокращения. Ещё ``select all columns from this other table``.")
    assert other_language(Verdict("true_positive", 80, what_code_does=code), "ru") is False
    # только код и ничего больше – языка нет
    only = "```\n" + "plain words of code " * 9 + "\n```"
    assert other_language(Verdict("true_positive", 80, summary=only), "ru") is False
    # код не прячет и английский текст рядом: ни в другом поле, ни после закрытого блока
    assert other_language(Verdict("true_positive", 80, what_code_does=code, why=ENGLISH * 3), "ru") is True
    assert other_language(Verdict("true_positive", 80, summary=f"{only}\n{ENGLISH[0]}"), "ru") is True


SQL = "select customer, address, balance from accounts where active = true"  # 55 букв латиницей
PLAIN_SQL = "select customer, address, balance, region\nfrom accounts\nwhere customer like name\norder by balance desc"
BLOCK = ("String sql = plain text and customer name together\nif (active) {\nwhile more rows && still active customers\n"
         f"}}\n{SQL}")


@pytest.mark.parametrize("name", ["summary", "what_code_does", "why"])
def test_code_block_in_the_story_is_not_a_language(name):
    """Чистка ответа снимает ограду с блока кода: где он был, видно по исходному ответу. Весь путь: разбор ответа
    модели, запись в базу, чтение."""
    for story, marked in ((f"{RUSSIAN[0]}\n```sql\n{BLOCK}\n```", ["en"]),
                          (f"Запрос опасен.\n```sql\n{SQL}\n```", []),
                          (f"Запрос опасен.\n```sql\n{PLAIN_SQL}\n```", []),
                          (f"Запрос опасен.\n~~~\n{PLAIN_SQL}\n~~~", []),
                          (f"Запрос `{SQL}` опасен.\n```\n{PLAIN_SQL}\n```", []),
                          (f"```\n{PLAIN_SQL}\n```\n{ENGLISH[0]}", ["ru"]),
                          (f"```\n{PLAIN_SQL}\n```\n{RUSSIAN[0]}", ["en"]),
                          (f"{ENGLISH[0]}\n```java\n{BLOCK}\n```\n{ENGLISH[0]}", ["ru"])):
        fields = {"summary": "", "what_code_does": "", "why": [], name: [story] if name == "why" else story}
        fresh = parse_verdict(verdict_answer("true_positive", 80, **{"explanation": "", "data_flow": [], **fields}))
        assert "```" not in str(getattr(fresh, name)), "ограды в готовом вердикте уже нет"
        assert PLAIN_SQL not in story or PLAIN_SQL in "\n".join([*fresh.why, fresh.summary, fresh.what_code_does])
        for shown in (fresh, Verdict.from_dict(json.loads(dumps(fresh.to_dict())))):
            assert [x for x in ("ru", "en") if other_language(shown, x)] == marked, story


@pytest.mark.parametrize("name", ["why", "data_flow"])
@pytest.mark.parametrize("story, marked", [
    (f"Запрос опасен.\n```sql\n{PLAIN_SQL}\n```", []),
    (f"Запрос опасен.\n~~~\n{PLAIN_SQL}\n~~~", []),
    (f"Запрос опасен.\n~~~sql\n{PLAIN_SQL}\n~~~", []),
    (f"Запрос опасен.\n```sql\n{PLAIN_SQL}", []),  # блок не закрыт – как и в остальных полях, до конца текста
    (f"- Запрос опасен.\n- Дальше код:\n```sql\n{PLAIN_SQL}\n```", []),
    (f"```sql\n{PLAIN_SQL}\n```\n{ENGLISH[0]}", ["ru"]),
    (f"```sql\n{PLAIN_SQL}\n```\n{RUSSIAN[0]}", ["en"]),
    (f"Запрос опасен.\n{PLAIN_SQL}", ["ru"])])  # без ограды код от рассказа не отличить
def test_list_field_returned_as_one_string_keeps_its_code_block(name, story, marked):
    """Модель вернула список одной строкой: строки кода становятся отдельными пунктами, а показ прежний. Весь путь:
    проверка ответа, запись, чтение; то же, когда проверка ответа уже разложила строку в список."""
    for value in (story, [line.removeprefix("- ") for line in story.split("\n")]):
        fresh = parse_verdict(verdict_answer("true_positive", 80, **{**QUIET, "why": ["Да."], name: value}))
        assert getattr(fresh, name) == [line.removeprefix("- ") for line in story.split("\n")
                                        if line not in ("```", "```sql", "~~~")], "показ прежний"
        for shown in (fresh, Verdict.from_dict(json.loads(dumps(fresh.to_dict())))):
            assert [x for x in ("ru", "en") if other_language(shown, x)] == marked, value


@pytest.mark.parametrize("name", ["why", "data_flow"])
@pytest.mark.parametrize("sign", ["```", "~~~"])
def test_code_in_one_item_between_separate_fences_is_not_a_language(name, sign):
    """Ограды – отдельными пунктами, а код между ними – одним пунктом из нескольких строк."""
    for tail, marked in (([], []), ([RUSSIAN[0]], ["en"]), ([ENGLISH[0]], ["ru"])):
        value = ["Запрос опасен.", sign + "sql", PLAIN_SQL, sign, *tail]
        fresh = parse_verdict(verdict_answer("true_positive", 80, **{**QUIET, "why": ["Да."], name: value}))
        assert PLAIN_SQL in getattr(fresh, name), "показ прежний"
        for shown in (fresh, Verdict.from_dict(json.loads(dumps(fresh.to_dict())))):
            assert [x for x in ("ru", "en") if other_language(shown, x)] == marked, value


def test_lines_the_card_does_not_show_do_not_count():
    """Показаны восемь пунктов: текст после них в языке ответа не участвует, другой исходный ответ не берётся."""
    lines = ["```sql", *PLAIN_SQL.split("\n"), "```", *(f"Шаг {i}." for i in range(4)), ENGLISH[0]]
    fresh = parse_verdict(verdict_answer("true_positive", 80, **{**QUIET, "why": "\n".join(lines)}))
    assert len(fresh.why) == 8 and fresh.why[-1] == "Шаг 3." and other_language(fresh, "ru") is False
    other = Verdict("true_positive", 80, why=[ENGLISH[0]], raw={"why": f"```\n{ENGLISH[0]} More.\n```"})
    assert other_language(other, "ru") is True
    short = Verdict("true_positive", 80, why=[ENGLISH[0], "It is not safe."], raw={"why": f"```\n{ENGLISH[0]}\n```"})
    assert other_language(short, "ru") is True


@pytest.mark.parametrize("text", [
    "* the value is read from the request without any check at all;", "- a - b: the parameter reaches the query completely unchanged",
    "The parameter id is concatenated into the query, so the attacker controls it when mode == null and the check is "
    "skipped by the caller.",
    "The check a==b compares only the first part of the whole value", "The value (see line 12) reaches the query; it is used right there"])
def test_prose_with_punctuation_is_still_a_language(text):
    assert other_language(Verdict("true_positive", 80, summary=text), "ru") is True


def test_fences_are_found_in_every_item_and_only_in_the_text_that_is_shown():
    """Ограда ищется в том пункте, который показан: лишние пункты и ответ, не давший показанного, не берутся."""
    steps = [f"Шаг {i}." for i in range(8)]
    fenced = f"Запрос.\n```sql\n{PLAIN_SQL}\n```"
    for why, marked in (([fenced, "```", fenced, *steps[:6]], []), ([*steps, ENGLISH[0]], []), ([fenced, ENGLISH[0]], ["ru"])):
        fresh = parse_verdict(verdict_answer("true_positive", 80, **{**QUIET, "why": why}))
        assert [x for x in ("ru", "en") if other_language(fresh, x)] == marked, why
    # прежний вердикт без исходного ответа или с другим: показанный текст берётся как есть
    for raw in ({}, {"summary": f"```\n{ENGLISH[0]}\n```"}, {"summary": {"a": 1}}):
        assert other_language(Verdict("true_positive", 80, summary=ENGLISH[0] + " It is not safe.", raw=raw), "ru") is True


@pytest.mark.parametrize("text", [
    "Условие длина = ноль в этой ветке никогда не проверяется, и пустое значение проходит",
    "Пустое значение проходит дальше, потому что в этой ветке нет проверки size == 0"])
def test_code_sign_in_a_russian_line_does_not_hide_the_line(text):
    assert other_language(Verdict("true_positive", 80, summary=text), "en") is True


def test_code_next_to_a_word_does_not_hide_the_word():
    text = "Методы(`a.b`) класса(`c`) проверяют(`d()`) входные(`e_f`) значения(`g`) неполностью(`h`)"  # 45 букв
    assert other_language(Verdict("true_positive", 80, summary=text), "en") is True


def test_double_backquotes_are_code_too():
    assert other_language(Verdict("true_positive", 80, summary=f"Запрос ``{SQL}`` опасен."), "ru") is False


@pytest.mark.parametrize("text, marked", [
    ("``id`` {} ``sql``", True), ("`id` {} ``sql``", True), ("``id`` {} `sql`", True),
    ("```id``` {} ``sql``", True), ("~~~id~~~ {} ``sql``", True),
    ("``id {}``", False),
    ("``id ` {}``", False), ("`id `` {}`", False),  # ряд другой длины внутри вставку не закрывает
    ("`id {}`", False), ("``id {}", True)])  # вставка без пары – обычный текст, как и в карточке
def test_text_between_two_code_spans_counts(text, marked):
    """Закрывает вставку такой же ряд кавычек: две вставки не прячут рассказ между ними."""
    assert other_language(Verdict("true_positive", 80, summary=text.format(ENGLISH[0])), "ru") is marked


def test_unclosed_block_ends_with_its_own_item():
    """Чистка ответа убирает закрывающую ограду с отдельной строки: блок идёт до конца своего пункта, не дальше."""
    block = f"Так: ```sql\n{SQL}"
    assert other_language(Verdict("true_positive", 80, why=[block, "Запрос опасен."]), "ru") is False
    assert other_language(Verdict("true_positive", 80, why=[block, ENGLISH[0]]), "ru") is True


@pytest.mark.parametrize("name", ["summary", "what_code_does", "why", "data_flow", "explanation"])
def test_every_narrative_field_counts(name):
    value = ENGLISH if name in ("why", "data_flow") else ENGLISH[0]
    assert other_language(Verdict("true_positive", 80, **{name: value}), "ru") is True


@pytest.mark.parametrize("fields, marked", [
    ({"summary": "abcde " * 5, "why": ["fghij " * 3]}, ["ru"]),  # 25 + 15 = 40 букв
    ({"summary": "abcde " * 5, "why": ["fghij " * 2, "klmn"]}, []),  # 25 + 14 = 39
    ({"what_code_does": "абвгд " * 5, "data_flow": ["ежзик " * 3]}, ["en"]),
    ({"what_code_does": "абвгд " * 5, "data_flow": ["ежзик " * 2, "лмно"]}, []),
    ({"why": ["абвгд " * 10]}, ["en"]), ({"why": ["абвгд " * 10], "summary": "abcde " * 11}, ["ru"]),
    ({"why": ["abcde " * 10]}, ["ru"]), ({"why": ["abcde " * 10], "summary": "абвгд " * 11}, ["en"])])
def test_letters_of_all_fields_are_counted_together(fields, marked):
    """Порог и большинство – по всему рассказу, а не по одному полю."""
    verdict = Verdict("true_positive", 80, **fields)
    assert [lang for lang in ("ru", "en") if other_language(verdict, lang)] == marked


@pytest.mark.parametrize("fields", [
    {"fix": SQL * 9}, {"check_by_eye": [SQL * 9]}, {"missing_context": SQL * 9},
    {"terms": [{"term": "prepared statement", "meaning": SQL * 9}]}, {"raw": {"summary": SQL * 9, "why": [SQL * 9]}},
    {"hub_comment": ENGLISH[0] * 9}, {"hub_comment": f"``id`` {ENGLISH[0]} ``sql``"},
    {"explanation": ENGLISH[0] * 9}, {"evidence_quotes": [{"line": 1, "code": SQL * 9}]}])
def test_code_fields_and_hidden_fields_do_not_count(fields):
    """В fix, пунктах проверки, словарике и цитатах – код и имена; explanation рядом с why в карточке не показано."""
    verdict = Verdict("true_positive", 80, **{"why": RUSSIAN, **fields})
    assert other_language(verdict, "ru") is False
    assert other_language(verdict, "en") is True


def test_explanation_counts_only_without_the_steps():
    """Признак тот же, что в карточке: у разбора по шагам explanation не показан, даже если why пуст."""
    assert other_language(Verdict("true_positive", 80, explanation=ENGLISH[0]), "ru") is True
    for steps in ({"why": ["Да."]}, {"what_code_does": "Да."}, {"check_by_eye": ["Да."]},
                  {"terms": [{"term": "санитайзер", "meaning": "проверка"}]}):
        assert other_language(Verdict("true_positive", 80, explanation=ENGLISH[0], **steps), "ru") is False, steps


QUIET = {"summary": "Да.", "explanation": "", "what_code_does": "Да.", "why": RUSSIAN, "data_flow": [],
         "check_by_eye": ["Да."], "fix": "Нет.", "hub_comment": "Запрос опасен.", "terms": []}
LONG_SQL = "\n".join([SQL] * 9)


@pytest.mark.parametrize("verdict, fields, marked", [
    # отступ срезан, ограда разорвана числом, SQL без ограды: в fix язык не определяется
    ("true_positive", {"fix": f"    {LONG_SQL}\nЗапрос опасен."}, []),
    ("true_positive", {"fix": ["```sql", LONG_SQL, 1, "```", "Запрос опасен."]}, []),
    ("true_positive", {"fix": f"{LONG_SQL}\nЗапрос опасен."}, []),
    # девять терминов словарём: в базе ключи стоят в другом порядке
    ("true_positive", {"terms": {**{f"{c}term": "Да." for c in "bcdefghi"}, "aterm": LONG_SQL}}, []),
    # рекомендацию составило приложение на языке прогона
    ("uncertain", {"fix": "-", "check_by_eye": [f"Check fields {LONG_SQL}"]}, []),
    ("true_positive", {"explanation": ENGLISH[0] * 9}, []),
    ("true_positive", {"why": ENGLISH}, ["ru"])])
def test_answer_reads_the_same_after_the_key_filter_and_the_database(verdict, fields, marked):
    """Путь ответа: приведение типов, очистка от ключа профиля, разбор, запись в базу и чтение. Пометка на каждом
    языке интерфейса одна и та же, а русский ответ с кодом помечен только в английском."""
    obj, problems = check_answer(verdict_answer(verdict, 80, **{**QUIET, **fields}),
                                 VERDICT_REQUIRED, VERDICT_ENUMS, VERDICT_TYPES)
    assert not problems
    for secrets in ([], ["synthetic-key-0001"]):
        fresh = parse_verdict(clean_value(obj, secrets))
        stored = Verdict.from_dict(json.loads(dumps(fresh.to_dict())))
        for shown in (fresh, stored):
            for current in ("ru", "en"):  # язык запроса на показанное не влияет
                with i18n.use(current):
                    assert [x for x in ("ru", "en") if other_language(shown, x)] == (marked or ["en"])


@pytest.mark.parametrize("why, languages", [(ENGLISH * 3, ["ru"]), (RUSSIAN * 3, ["en"])])
def test_card_marks_the_answer_and_asks_the_model_once(web, why, languages):
    """Пометка – только при языках интерфейса из languages. Модель спрашивают один раз: ни при разборе, ни при показе и
    переключении языка повторного запроса из-за языка ответа нет."""
    web.fake.default_answer = verdict_answer(
        "true_positive", 80, summary=why[0], why=why, what_code_does=why[0], data_flow=[], check_by_eye=[why[0]],
        fix=why[0], hub_comment=why[0], terms=[])
    pid = prepared(web)
    assert wait_run(web, start_run(web, pid, scope="selected", hub_id=["510001"]))["state"] == "done"
    assert len(web.fake.chats()) == 1, "одна находка – один запрос к модели"
    row = web.app.state.db.get_finding_by_hub_id(pid, "510001")
    marked = {}
    note = {"ru": "Ответ модели не на языке интерфейса.", "en": "answer is not in the interface language."}
    for lang in ("ru", "en", "ru"):
        switched = web.client.post("/settings/language", data={"lang": lang}, headers=ORIGIN, follow_redirects=False)
        assert switched.status_code == 303
        card = web.client.get(f"/projects/{pid}/findings/{row['id']}").text
        assert f'<html lang="{lang}"' in card
        marked[lang] = 'id="answer-language"' in card
        assert (note[lang] in card) is marked[lang]
    assert [lang for lang, on in marked.items() if on] == languages
    assert len(web.fake.chats()) == 1, "показ карточки модель не спрашивает"


@pytest.mark.parametrize("verdict, fields", [
    ("true_positive", {"fix": f"    {LONG_SQL}\nЗапрос опасен.", "explanation": ENGLISH[0] * 9}),
    ("true_positive", {"summary": "Запрос опасен.\n```sql\n" + f"{PLAIN_SQL}\n" * 9 + "```"}),
    ("true_positive", {"fix": ["```sql", LONG_SQL, 1, "```", "Запрос опасен."]}),
    ("true_positive", {"terms": {**{f"{c}term": "Да." for c in "bcdefghi"}, "aterm": LONG_SQL}}),
    ("uncertain", {"fix": "-", "check_by_eye": [f"Check fields {LONG_SQL}"]})])
def test_card_of_a_russian_answer_with_code_is_marked_only_in_english(web, verdict, fields):
    """Полный путь: разбор, база, карточка. Лишнее английское explanation у разбора по шагам карточка не показывает."""
    web.fake.default_answer = verdict_answer(verdict, 80, **{**QUIET, **fields})
    pid = prepared(web)
    assert wait_run(web, start_run(web, pid, scope="selected", hub_id=["510001"]))["state"] == "done"
    row = web.app.state.db.get_finding_by_hub_id(pid, "510001")
    marked = {}
    for lang in ("ru", "en"):
        web.client.post("/settings/language", data={"lang": lang}, headers=ORIGIN, follow_redirects=False)
        card = web.client.get(f"/projects/{pid}/findings/{row['id']}").text
        assert f'<html lang="{lang}"' in card and RUSSIAN[0] in card and ENGLISH[0] not in card
        marked[lang] = 'id="answer-language"' in card
    assert marked == {"ru": False, "en": True}


def test_card_of_the_former_format_shows_the_explanation_and_counts_it(web):
    """Вердикт прежнего формата, без шагов: карточка показывает explanation, по нему и считается язык."""
    web.fake.default_answer = verdict_answer("true_positive", 80, **QUIET)
    pid = prepared(web)
    assert wait_run(web, start_run(web, pid, scope="selected", hub_id=["510001"]))["state"] == "done"
    db = web.app.state.db
    former = Verdict("true_positive", 80, summary="Да.", explanation=ENGLISH[0])
    with db._tx() as c:
        c.execute("UPDATE verdicts SET data_json = ?", (dumps(former.to_dict()),))
    row = db.get_finding_by_hub_id(pid, "510001")
    card = web.client.get(f"/projects/{pid}/findings/{row['id']}").text
    assert ENGLISH[0] in card and 'id="answer-language"' in card


@pytest.mark.parametrize("steering", [True, False])
@pytest.mark.parametrize("why, comment, languages", [(RUSSIAN, ENGLISH * 2, ["en"]), (ENGLISH, RUSSIAN * 2, ["ru"])])
def test_comment_for_hub_does_not_count(web, why, comment, languages, steering):
    """Язык – по рассказу в карточке: комментарий для Hub не считается, предложен он или нет (указания в коде)."""
    if steering:
        write_steering_line(web)
    web.fake.default_answer = verdict_answer("true_positive", 80, **{
        **QUIET, "why": why, "hub_comment": " ".join(comment)})
    pid = prepared(web)
    assert wait_run(web, start_run(web, pid, scope="selected", hub_id=["510001"]))["state"] == "done"
    row = web.app.state.db.get_finding_by_hub_id(pid, "510001")
    marked = []
    for lang in ("ru", "en"):
        web.client.post("/settings/language", data={"lang": lang}, headers=ORIGIN, follow_redirects=False)
        card = web.client.get(f"/projects/{pid}/findings/{row['id']}").text
        assert f'<html lang="{lang}"' in card and why[0] in card
        assert (" ".join(comment) in card) is not steering
        marked += [lang] if 'id="answer-language"' in card else []
    assert marked == languages


# ============================================================================ панель решения SAST (ADR-0162)

def test_panel_choice_has_no_field_of_its_own(web):
    pid = prepared(web)
    row = web.app.state.db.get_finding_by_hub_id(pid, "510001")
    card = web.client.get(f"/projects/{pid}/findings/{row['id']}").text
    bar = re.search(r'<div class="bar-decision js-only" id="bar-choice">.*?</div>', card, re.S).group(0)
    assert re.findall(r'<button type="button" data-decide="(\w+)" aria-pressed="(\w+)">([^<]+) <kbd>(\w)</kbd>', bar) == [
        ("false_positive", "false", "Ложное срабатывание", "n"), ("true_positive", "false", "Подтверждаю дефект", "y"),
        ("later", "false", "Отложить", "l")]
    assert "name=" not in bar and "<input" not in bar and "form=" not in bar
    assert re.findall(r'<input type="radio" name="decision" value="(\w+)"', card) == [
        "false_positive", "true_positive", "later"], "поле решения – одно, в шаге 5"


# ============================================================================ текст дефекта SCA (бэклог 107)

def boxes(card: str) -> set[str]:
    """Отметки, которые карточка просит поставить (флажок виден), – без data-mark-again."""
    return set(re.findall(r'<label class="check"><input type="checkbox" name="(\w+_checked)"', card))


def done_marks(card: str) -> set[str]:
    return set(re.findall(r'data-mark-done="package-([\w-]+)-checked"', card))


def save(web, url: str, **fields) -> dict:
    answer = web.client.post(f"{url}/package-text", headers=AS_JSON, data={**text_form(web.client.get(url).text), **fields})
    assert answer.status_code == 200, answer.text
    return answer.json()


def test_confirmed_marks_survive_saving_the_same_text(residual, web):
    """Ложный путь: скрытая отметка уходит пустой и стирает подтверждение."""
    pid, url, db, ref = residual
    text = text_form(web.client.get(url).text)["explanation"] + (
        "\nCVE-2099-10002: Уязвимость разбора документа позволяет прочитать файлы сервера при обработке вложений.")
    save(web, url, target_version="9.9.8", explanation=text)
    card = web.client.get(url).text
    assert boxes(card) == {"version_checked", "residual_checked"} and done_marks(card) == set()
    assert save(web, url, target_version="9.9.8", version_checked="1", residual_checked="1")["ready"] is True
    before = db.sca_package_text(pid, ref, 0)
    assert before["version_checked_sig"] and before["residual_checked_sig"]
    card = web.client.get(url).text
    assert boxes(card) == set() and done_marks(card) == {"version", "residual"}
    again = save(web, url, target_version="9.9.8")  # флажков в форме нет – как из карточки
    after = db.sca_package_text(pid, ref, 0)
    assert again["ready"] is True and again["confirm_dropped"] is False
    assert (after["version_checked_sig"], after["residual_checked_sig"]) == (
        before["version_checked_sig"], before["residual_checked_sig"])
    assert after["revision"] == before["revision"] + 1


@pytest.mark.parametrize("neighbour", [False, True], ids=["у набора 0 текста нет", "у набора 0 свой текст"])
def test_confirmed_marks_of_another_set_survive_saving_the_same_text(residual, web, neighbour):
    """Ложный путь: прежние подписи берутся у набора 0, и отметки второго набора стираются каждым сохранением."""
    pid, url, db, ref = residual
    if not neighbour:
        with db._tx() as c:
            c.execute("DELETE FROM sca_package_texts WHERE project_id = ?", (pid,))
    card = web.client.get(url).text
    form = re.search(r'<form[^>]*id="sca-set-form".*?</form>', card, re.S).group(0)
    moved = web.client.post(f"{url}/set", headers=AS_JSON, data={
        **dict(re.findall(r'name="(set_rev_\d+)" value="(\d+)"', form)), "set_no": "new"})
    assert moved.status_code == 200, moved.text
    save(web, url, target_version="9.9.8")
    save(web, url, target_version="9.9.8", version_checked="1", residual_checked="1")
    before = db.sca_package_text(pid, ref, 1)
    assert before["version_checked_sig"] and before["residual_checked_sig"]
    save(web, url, target_version="9.9.8")
    after = db.sca_package_text(pid, ref, 1)
    assert (after["version_checked_sig"], after["residual_checked_sig"], after["revision"]) == (
        before["version_checked_sig"], before["residual_checked_sig"], before["revision"] + 1)
    assert done_marks(web.client.get(url).text) == {"version", "residual"}
    assert (db.sca_package_text(pid, ref, 0) is not None) is neighbour


@pytest.mark.parametrize("change", ["target", "text", "note"])
def test_marks_are_reset_when_their_ground_changes(residual, web, change):
    pid, url, db, ref = residual
    text = text_form(web.client.get(url).text)["explanation"] + (
        "\nCVE-2099-10002: Уязвимость разбора документа позволяет прочитать файлы сервера при обработке вложений.")
    save(web, url, target_version="9.9.8", explanation=text)
    assert save(web, url, target_version="9.9.8", version_checked="1", residual_checked="1")["ready"] is True
    fields = {"target": {"target_version": "9.9.7"}, "text": {"target_version": "9.9.8", "explanation": text + " Иначе."},
              "note": {"target_version": "9.9.8", "recommendation_note": "Проверить совместимость."}}[change]
    answer = save(web, url, **fields)
    row = db.sca_package_text(pid, ref, 0)
    assert answer["ready"] is False and row["version_checked_sig"] == "" and row["residual_checked_sig"] == ""
    card = web.client.get(url).text
    assert boxes(card) == {"version_checked", "residual_checked"} and done_marks(card) == set()


FIRST = "CVE-2099-10001: Первая строка Объяснения.\nВторая строка Объяснения."


@pytest.mark.parametrize("name, before, after", [
    ("recommendation_note", "Первая строка.\nВторая строка.", "Первая строка.\n\nВторая строка."),
    ("recommendation_note", "Первая строка.\n\nВторая строка.", "Первая строка.\nВторая строка."),
    ("recommendation_note", "Первая строка.", "  Первая строка."),
    ("explanation", FIRST, "  " + FIRST)])
def test_marks_are_reset_when_only_the_layout_changes(residual, web, name, before, after):
    """Ложный путь: подпись прежнего формата текста (без пустых строк и отступов) узнаёт и правленый текст."""
    pid, url, db, ref = residual
    save(web, url, target_version="9.9.8", **{name: before})
    signed = save(web, url, target_version="9.9.8", version_checked="1", residual_checked="1", **{name: before})
    first = db.sca_package_text(pid, ref, 0)
    assert first["version_checked_sig"] and first["residual_checked_sig"]
    same = save(web, url, target_version="9.9.8", **{name: before})
    kept = db.sca_package_text(pid, ref, 0)
    assert same["body"] == signed["body"] and kept["version_checked_sig"] and kept["residual_checked_sig"]
    changed = save(web, url, target_version="9.9.8", **{name: after})
    row = db.sca_package_text(pid, ref, 0)
    assert changed["body"] != signed["body"], "правка меняет текст дефекта"
    assert row["version_checked_sig"] == "" and row["residual_checked_sig"] == "" and changed["ready"] is False


# Подписи, которые поставило само приложение до 0.10.0.dev21 (коммит 45ada12d) для набора из фикстуры residual: цель 9.9.8,
# добавление из двух строк с пустой между ними, все три отметки. Записаны буквально, а не взяты из проверяемого кода
FORMER_NOTE = "Первая строка.\n\nВторая строка."
FORMER_MARKS = {"version": "dc566b79ecf5af613d77726529eb7801", "residual": "62e3a17696d687afc292bb6ad79c2bd1",
                "text": "34b086f1d77e2038c7900bc0afbc7602"}


def test_mark_of_the_former_format_survives_only_without_an_edit(residual, web):
    """Отметка, поставленная по тексту прежнего формата, действует, пока текст не правили (ADR-0149 п. 6)."""
    pid, url, db, ref = residual

    def stored() -> dict:
        row = db.sca_package_text(pid, ref, 0)
        return {kind: row[f"{kind}_checked_sig"] for kind in FORMER_MARKS}

    save(web, url, target_version="9.9.8", recommendation_note=FORMER_NOTE)
    with db._tx() as c:
        c.execute("UPDATE sca_package_texts SET version_checked_sig = ?, residual_checked_sig = ?, text_checked_sig = ?"
                  " WHERE project_id = ?",
                  (FORMER_MARKS["version"], FORMER_MARKS["residual"], FORMER_MARKS["text"], pid))
    assert done_marks(web.client.get(url).text) >= {"version", "residual"}
    revision = db.sca_package_text(pid, ref, 0)["revision"]
    save(web, url, target_version="9.9.8", recommendation_note=FORMER_NOTE)
    assert stored() == FORMER_MARKS
    assert db.sca_package_text(pid, ref, 0)["revision"] == revision + 1, "сохранение записано, а не пропущено"
    save(web, url, target_version="9.9.8", recommendation_note="Первая строка.\nВторая строка.")
    assert stored() == {"version": "", "residual": "", "text": ""}


@pytest.mark.parametrize("name, before, after", [
    ("recommendation_note", "Первая строка.\nВторая строка.", "Первая строка.\n\nВторая строка."),
    ("recommendation_note", "Первая строка.", "  Первая строка."), ("explanation", FIRST, "  " + FIRST)])
def test_layout_edit_resets_the_mark_of_a_blocked_defect(residual, web, name, before, after):
    """Ложный путь: пока дефект не готов, его тела в ответе нет, и пустое сравнивается с пустым – правка незаметна."""
    pid, url, db, ref = residual
    save(web, url, target_version="9.9.8", **{name: before})
    blocked = save(web, url, target_version="9.9.8", residual_checked="1", **{name: before})
    first = db.sca_package_text(pid, ref, 0)["residual_checked_sig"]
    assert blocked["ready"] is False and blocked["body"] == "" and first
    save(web, url, target_version="9.9.8", **{name: before})
    assert db.sca_package_text(pid, ref, 0)["residual_checked_sig"] == first, "тот же текст отметку не снимает"
    save(web, url, target_version="9.9.8", **{name: after})
    assert db.sca_package_text(pid, ref, 0)["residual_checked_sig"] == ""
    assert "residual_checked" in boxes(web.client.get(url).text)


def test_text_mark_is_asked_only_for_a_foreign_explanation(web):
    pid, url = tp_with_text(web)
    db = web.app.state.db
    ref = db.sca_snapshot(pid, "73001").input_ref
    assert "text_checked" not in web.client.get(url).text
    first = save(web, url, target_version="9.9.9", version_checked="1",
                 explanation="CVE-2099-10001: External entity expansion lets an attacker read server files.")
    assert first["ready"] is True, "язык текста выдаче не мешает"
    assert any("Объяснение не на русском (CVE-2099-10001)" in c for c in first["cautions"])
    assert "text_checked" in boxes(web.client.get(url).text)
    marked = save(web, url, target_version="9.9.9", text_checked="1")
    assert not any("не на русском" in c for c in marked["cautions"])
    signature = db.sca_package_text(pid, ref, 0)["text_checked_sig"]
    card = web.client.get(url).text
    assert signature and "text" in done_marks(card) and "text_checked" not in boxes(card)
    save(web, url, target_version="9.9.9")
    assert db.sca_package_text(pid, ref, 0)["text_checked_sig"] == signature


def test_refused_form_with_other_text_shows_the_checkboxes(residual, web):
    """Текст изменили в другой вкладке: в форме – несохранённое, прежние отметки к нему не относятся."""
    pid, url, db, ref = residual
    text = text_form(web.client.get(url).text)["explanation"] + (
        "\nCVE-2099-10002: Уязвимость разбора документа позволяет прочитать файлы сервера при обработке вложений.")
    save(web, url, target_version="9.9.8", explanation=text)
    save(web, url, target_version="9.9.8", version_checked="1", residual_checked="1")
    stale = {**text_form(web.client.get(url).text), "text_revision": "1", "target_version": "9.9.8",
             "explanation": "Другой текст."}
    page = web.client.post(f"{url}/package-text", headers=ORIGIN, data=stale, follow_redirects=False)
    assert page.status_code == 409 and "Другой текст." in page.text
    assert boxes(page.text) == {"version_checked", "residual_checked"} and done_marks(page.text) == set()


def dead_links(card: str) -> list[str]:
    """Ссылки карточки на места этой же страницы, которых на ней нет."""
    links = re.findall(r'href="#([\w-]+)"', card)
    assert links, "ссылок не нашлось – проверять нечего"
    return [name for name in links if f'id="{name}"' not in card]


@pytest.mark.parametrize("refusal", ["both", "stale"])
def test_refused_form_has_no_link_to_a_missing_mark(residual, web, refusal):
    """Подсказка о первом препятствии относится к сохранённому тексту, а форма после отказа – другая."""
    pid, url, db, ref = residual
    text = text_form(web.client.get(url).text)["explanation"] + (
        "\nCVE-2099-10002: Уязвимость разбора документа позволяет прочитать файлы сервера при обработке вложений.")
    save(web, url, target_version="9.9.8", explanation=text)
    save(web, url, target_version="9.9.8", residual_checked="1")
    card = web.client.get(url).text
    assert "#package-version-checked" in card and dead_links(card) == []
    form = {**text_form(card), "target_version": "9.9.8", "no_fix": "1"}
    if refusal == "stale":
        form.update(target_version="", text_revision="1")
    page = web.client.post(f"{url}/package-text", headers=ORIGIN, data=form, follow_redirects=False)
    assert page.status_code == {"both": 400, "stale": 409}[refusal]
    reason = {"both": "одно из двух", "stale": "Ваш текст не сохранён"}[refusal]
    assert reason in page.text and re.search(r'id="package-no-fix" checked', page.text)
    assert dead_links(page.text) == [] and next_line(page.text) == ""


def next_line(card: str) -> str:
    found = re.search(r'id="sca-set-next">(.*?)</p>', card, re.S)
    return " ".join(html.unescape(re.sub(r"<[^>]+>", " ", found.group(1))).split()) if found else ""


def test_first_obstacle_is_one_phrase_with_an_action(residual, web):
    pid, url, db, ref = residual
    text = text_form(web.client.get(url).text)["explanation"] + (
        "\nCVE-2099-10002: Уязвимость разбора документа позволяет прочитать файлы сервера при обработке вложений.")
    save(web, url, target_version="9.9.8", explanation="")
    card = web.client.get(url).text
    assert next_line(card) == ("Дефект пока не готов. Не отмечено, что остаточный риск проверен. Ещё условий: 2. "
                               "К отметке")
    assert 'href="#package-residual-checked">К отметке</a>' in card and 'id="package-residual-checked"' in card
    save(web, url, target_version="9.9.8", explanation=text, residual_checked="1")
    save(web, url, target_version="9.9.8", residual_checked="1")
    card = web.client.get(url).text
    assert next_line(card) == "Дефект пока не готов. Целевая версия 9.9.8 не проверена. К отметке"
    assert 'href="#package-version-checked">К отметке</a>' in card and 'id="package-version-checked"' in card
    save(web, url, target_version="9.9.8", version_checked="1")
    card = web.client.get(url).text
    assert next_line(card) == "" and 'id="sca-set-problems"' not in card


RECORD = {"target_basis": "manual", "target_version": "1.5.0",
          "explanation": "CVE-2099-1001: Уязвимость разбора позволяет выполнить код при подстановке параметров.\n"
                         "GHSA-nnnn-oooo-ffff: Разбор файла сертификата без ограничения размера ведёт к отказу."}


@pytest.mark.parametrize("record, kind, text, action, href, more", [
    ({"target_version": "1.1.0"}, "not_newer", "Целевая версия 1.1.0 не новее текущей.", "Указать другую версию",
     "#package-target", 0),
    ({"target_basis": "no_fix", "target_version": ""}, "measures", "Не описаны меры вместо обновления.", "Описать меры",
     "#package-recommendation-note", None),
    ({}, "residual", "Не отмечено, что остаточный риск проверен.", "К отметке", "#package-residual-checked", 0),
    ({"explanation": "AST-2099-000001"}, "residual", "Не отмечено, что остаточный риск проверен.", "К отметке",
     "#package-residual-checked", 1)])
def test_first_obstacle_kinds(env, record, kind, text, action, href, more):
    db, store, pid = env
    view = defect(db, store, pid, {**RECORD, **record})
    step = view["next_step"]
    assert (step["kind"], step["text"], step["action"], step["href"]) == (kind, text, action, href)
    assert step["more"] == len(view["problems"]) - 1 and (more is None or step["more"] == more)


@pytest.mark.parametrize("record, kind, text, action, href", [
    ({"target_basis": "", "target_version": ""}, "target", "Нет целевой версии.", "Указать версию", "#package-target"),
    ({"target_basis": "no_fix", "target_version": ""}, "no_fix",
     "По исследованию не подтверждено, что исправленной версии нет.", "Указать версию", "#package-target"),
    ({"target_version": "1.9.0"}, "version", "Целевая версия 1.9.0 не проверена.", "К отметке",
     "#package-version-checked")])
def test_first_obstacle_without_research(env, monkeypatch, record, kind, text, action, href):
    db, store, pid = env
    monkeypatch.setattr(ScaSnapshot, "research", property(lambda self: None))
    step = defect(db, store, pid, {**RECORD, **record})["next_step"]
    assert (step["kind"], step["text"], step["action"], step["href"]) == (kind, text, action, href)


def test_first_obstacle_without_public_ids_and_with_a_draft(env, monkeypatch):
    db, store, pid = env
    internal = research(finding("AST-2099-000001", [{"introduced": "1.0.0", "fixed": "1.2.5"}], ["1.2.5"]))
    clean = research(FIXED)
    monkeypatch.setattr(ScaSnapshot, "research", property(
        lambda self: {"payload": clean, "observed_at": "2026-10-22", "revision": 1}))
    step = defect(db, store, pid, {**RECORD, "explanation": ""})["next_step"]
    assert (step["kind"], step["text"], step["href"], step["more"]) == (
        "draft", "Объяснение подставлено автоматически и ещё не утверждено.", "#package-explanation", 0)
    load(db, pid, [sca("1", version="1.2.0", vuln="AST-2099-000001", fixed="1.2.5")])
    db.save_review(pid, "1", decision="disagree", final_verdict="true_positive", final_comment="Обновить.",
                   reviewed=True)
    monkeypatch.setattr(ScaSnapshot, "research", property(
        lambda self: {"payload": internal, "observed_at": "2026-10-22", "revision": 1}))
    step = defect(db, store, pid, RECORD)["next_step"]
    assert (step["kind"], step["text"], step["action"], step["href"]) == (
        "no_ids", "У уязвимостей набора нет публичного идентификатора.", "Открыть компоненты", "components")


@pytest.mark.parametrize("kind, target", [("no_ids", "components"), ("target", "#package-target"),
                                          ("no_fix", "#package-target"), ("draft", "#package-explanation"),
                                          ("empty", "#package-explanation"), ("version", "#package-version-checked")])
def test_every_obstacle_leads_to_an_existing_place(kind, target):
    step = sca_routes.next_step([kind], "2.0")
    assert step["href"] == target and step["more"] == 0 and step["text"].endswith(".") and "{" not in step["text"]
    with i18n.use("en"):
        assert not re.search("[А-Яа-я]", step_text := " ".join(map(str, sca_routes.next_step([kind], "2.0").values()))), step_text
    assert sca_routes.next_step([], "2.0") is None


def test_advised_version_is_offered_only_when_it_helps(env, monkeypatch):
    db, store, pid = env
    assert defect(db, store, pid, {**RECORD, "target_version": "1.4.0"})["advised_target"] == "1.5.0"
    assert defect(db, store, pid, RECORD)["advised_target"] == "", "она и так действует"
    assert defect(db, store, pid, {**RECORD, "target_basis": "no_fix", "target_version": ""})["advised_target"] == "1.5.0"
    for bad in ("1.2.0", "1.2.1"):  # не новее текущей; затронута уязвимостью, исправленной в 1.2.5
        monkeypatch.setattr(ScaSnapshot, "research", property(lambda self, bad=bad: {
            "payload": research(FIXED, target=bad), "observed_at": "2026-10-22", "revision": 1}))
        assert defect(db, store, pid, RECORD)["advised_target"] == "", bad


def test_card_offers_the_advised_version(residual, web):
    pid, url, db, ref = residual
    save(web, url, target_version="9.9.8")
    card = web.client.get(url).text
    advised = payload()["package_advice"]["target_version"]
    button = re.search(r'<button type="button"[^>]*id="take-research-target"[^>]*data-fill-fields="([^"]*)"[^>]*>(.*?)'
                       r"</button>", card, re.S)
    assert html.unescape(button.group(1)) == f'{{"no_fix": false, "target_version": "{advised}"}}'
    assert advised in button.group(2) and card_value(card, "text_revision")


@pytest.mark.timing
@pytest.mark.parametrize("part", ["~", "`", "~~~a", "```a", "~ ", "~~~\n"])
def test_long_run_of_fence_signs_is_read_at_once(part):
    """Модель повторяет один знак: карточка не ждёт. Прежнее выражение на 32 тысячах «~» считало почти четыре секунды."""
    raw = part * (32000 // len(part)) + " x"
    assert within(1, lambda: with_fences([raw, "Итог."], ["Итог."])) == ["Итог."]


@pytest.mark.parametrize("fence", ["~~~", "~~~~~", "~~~python", "```", "```py~x", "~~~a~b"])
def test_lone_fence_line_still_opens_a_block(fence):
    lines = ["Проблема в запросе.", fence, "select 1", fence[:3], "Исправить."]
    shown = [line for line in lines if re.search(r"\w", line)]  # карточка показывает строки, где есть буквы или цифры
    assert with_fences(lines, shown) == ["\n".join(lines)]
