"""Дефекты в Hub, 0.10.0.dev42: ключ текста по местам шаблона (145), версия в служебном блоке – только по компоненту дефекта
(143), основание отметки на обоих языках (142), два переработанных Hub блока (109), что именно не совпало (108).
Данные, адреса и номера выдуманы; настоящего Hub нет."""

from __future__ import annotations

import html
import json
import re

import pytest

from app import defect, hub_block_version as hbv, hub_defects as hd, hub_text_scale, i18n, sca_text
from app.db import dumps, text_hash
from app.hub_block_builder import build_block
from app.models import Finding
from test_defect import sast, save_sast
from test_hub_block_units_confirm import HUB_BLOCK, SENT_BLOCK
from test_hub_block_version import LINKS, SCA_BLOCK, sca_preview, unconfirmed_target
from test_hub_defect_guard import created
from test_hub_defect_update import act, hub_body, note, phase, put_click, read_job, sca_ready, sent_body, to_preview
from test_hub_defects import AS_JSON, BLANK, FIX, REASON, SERVICE, blank, create, hub_job, no_job, pair_project, sast_ready, verify
from test_hub_defect_import import deliver, take
# причина: web – фикстура pytest, имя берётся из импорта, а анализатор считает его неиспользуемым
from speed import within
from test_web import web  # noqa: F401

# ============================================================================ 145: ключ текста


SCA_BLOCK_999 = SCA_BLOCK.replace("1.1.1", "9.9.9")  # блок с целевой версией набора sca_ready и sca_preview


def sast_text(lang: str, reason: str = REASON, fix: str = FIX) -> str:
    with i18n.use(lang):
        return defect.sast_body(sast(), "true_positive", reason, fix, "Альфа")


def sca_body(lang: str, explanation: str = "Разбор архива читает записи без проверки.", note: str = "", target: str = "2.0") -> str:
    vulns = [sca_text.Vuln(ids=("CVE-2099-0001",)), sca_text.Vuln(ids=("CVE-2099-0002",))]
    with i18n.use(lang):
        return sca_text.body("demo", vulns, explanation, target, ["https://nvd.example.org/1"], recommendation_note=note)


SAST_REASONS = [REASON, "Первая строка.\n\nRecommendation:\n1) не пункт\n\nконец", "Rationale:\nа\nSources\nб"]


@pytest.mark.parametrize("reason", SAST_REASONS)
def test_generated_sast_text_has_one_key_in_both_languages(reason):
    ru, en = sast_text("ru", reason, "Первая мера.\nВторая мера."), sast_text("en", reason, "Первая мера.\nВторая мера.")
    assert "\nRationale:\n" in en and "\nRecommendation:\n1) Первая мера.\n2) Вторая мера." in en, "собран английский текст"
    assert defect.body_key(en) == ru == defect.body_key(ru)


@pytest.mark.parametrize("shown, pressed", [("ru", "en"), ("en", "ru")])
@pytest.mark.parametrize("no_fix", [True, False])
def test_sca_preview_is_created_in_the_other_language(web, monkeypatch, shown, pressed, no_fix):
    """Предпросмотр собран на одном языке, «Создать» нажато на другом: текст – того же решения. В тексте есть строка об
    остаточном риске, которую пишет генератор, и цитата, похожая на его строки."""
    i18n.set_saved(shown)
    try:
        if no_fix:
            pid, row = no_fix_preview(web, monkeypatch, note="Update other to version 3.0")
            assert ("No fix in any published version" if shown == "en" else "Исправления нет ни в одной") in row["command_text"]
        else:
            pid, row, _target = sca_preview(web)
            assert ("Update example-parser to version 9.9.9" if shown == "en" else
                    "Обновление example-parser до версии 9.9.9") in row["command_text"].split("\n")
        assert row["command_text"].startswith("Description\n" if shown == "en" else "Описание\n")
        i18n.set_saved(pressed)
        assert create(web, pid, row["id"]).status_code == 200
        sent = hub_job(web, body={"id": 777})["body"]["description"]
        assert row["command_text"].split("\n")[0] in sent
        assert sent.endswith(SCA_BLOCK if no_fix else SCA_BLOCK_999)
    finally:
        i18n.set_saved(None)


@pytest.mark.parametrize("shown, refusal", [
    ("ru", "Набор SCA изменился после предпросмотра (текст, исследование или состав): нажмите «Отменить предпросмотр» и "
           "запросите заготовку заново."),
    ("en", "The SCA set changed after the preview (text, research or composition): click \"Cancel preview\" and request "
           "the template again.")])
def test_sca_preview_with_other_operator_words_is_not_created(web, monkeypatch, shown, refusal):
    """Строка оператора похожа на строку генератора, а текст строки дефекта несёт её на другом языке: это другой текст."""
    pid, row = no_fix_preview(web, monkeypatch, note="Update other to version 3.0")
    db = web.app.state.db
    i18n.set_saved(shown)
    try:
        text = row["command_text"].replace("Update other to version 3.0", "Обновление other до версии 3.0")
        assert text != row["command_text"]
        db.hub_defect_update(row["id"], command_text=text)
        refused = create(web, pid, row["id"])
        assert refused.status_code == 400 and refused.json()["detail"] == refusal
        no_job(web)
    finally:
        i18n.set_saved(None)


@pytest.mark.parametrize("one, two", [
    ("Description\nПоле обязательно.", "Описание\nПоле обязательно."),
    ("Поле ответа.\nRationale:\nне проверяется", "Поле ответа.\nОбоснование:\nне проверяется"),
    (sca_body("en", note="Update other to version 2", target=""), sca_body("en", note="Обновление other до версии 2", target="")),
    (sca_body("en", note="Update other to version 2"), sca_body("en", note="Обновление other до версии 2")),
])
def test_text_without_the_standard_phrase_is_compared_literally(one, two):
    """Ручной текст и текст SCA: по одному тексту не узнать, чья строка, поэтому ни одна не переводится."""
    assert defect.body_key(one) == one.rstrip() != two.rstrip() == defect.body_key(two)


def test_recommendation_without_the_rationale_is_not_the_template():
    """Фраза команды есть, а «Rationale:» под ней нет: «Recommendation:» ниже – слова оператора."""
    phrase, russian = sast_text("en").split("\n")[0], sast_text("ru").split("\n")[0]
    assert defect.body_key(f"{phrase}\n\nВводная.\nRecommendation:\n1) Мера.") == (
        f"{russian}\n\nВводная.\nRecommendation:\n1) Мера.")


HEADS = [("Description", "Описание"), ("Recommendations", "Рекомендации"), ("Sources", "Источники"),
         ("Rationale:", "Обоснование:"), ("Recommendation:", "Рекомендация:"), ("Explanation", "Объяснение")]


@pytest.mark.parametrize("lang", ["ru", "en"])
@pytest.mark.parametrize("en, ru", HEADS)
def test_head_quoted_by_the_operator_is_his_text(lang, en, ru):
    one, two = (sast_text(lang, f"Поле ответа:\n{word}\nне проверяется.") for word in (en, ru))
    assert defect.body_key(one) != defect.body_key(two)
    one, two = (sca_body(lang, f"Поле ответа:\n{word}\nне проверяется.") for word in (en, ru))
    assert defect.body_key(one) != defect.body_key(two)


@pytest.mark.parametrize("lang", ["ru", "en"])
def test_quoted_update_line_in_two_languages_is_two_texts(lang):
    quotes = ("Рекомендации\nUpdate demo to version 2.0", "Рекомендации\nОбновление demo до версии 2.0")
    one, two = (sast_text(lang, f"Цитата:\n{quote}") for quote in quotes)
    assert defect.body_key(one) != defect.body_key(two)
    one, two = (sca_body(lang, f"Цитата:\n{quote}\nконец цитаты") for quote in quotes)
    assert defect.body_key(one) != defect.body_key(two)


def neighbours(web, first: str, second: str, lang: str = "ru") -> str:
    """Дефект №555 по решению first (русский интерфейс) и карточка соседа с решением second на языке lang."""
    pid = pair_project(web)
    url, _ = save_sast(web, pid, "510001", "true_positive", "", first, FIX)
    created(web, pid, url)
    save_sast(web, pid, "510005", "true_positive", "", second, FIX)
    sibling = web.app.state.db.get_finding_by_hub_id(pid, "510005")["id"]
    i18n.set_saved(lang)
    try:
        return web.client.get(f"/projects/{pid}/findings/{sibling}").text
    finally:
        i18n.set_saved(None)


@pytest.mark.parametrize("one, two", [
    ("Description", "Описание"),
    ("Рекомендации\nUpdate demo to version 2.0", "Рекомендации\nОбновление demo до версии 2.0"),
])
@pytest.mark.parametrize("lang", ["ru", "en"])
def test_neighbour_with_other_quote_is_not_offered(web, lang, one, two):
    card = neighbours(web, f"{REASON}\n{one}\nконец", f"{REASON}\n{two}\nконец", lang)
    assert 'id="hub-defect-link-button"' not in card and 'id="hub-defect-button"' in card


@pytest.mark.parametrize("lang", ["ru", "en"])
def test_neighbour_with_the_same_quote_is_offered_in_both_languages(web, lang):
    text = f"{REASON}\nDescription\nконец"
    assert 'id="hub-defect-link-button"' in neighbours(web, text, text, lang)


# ============================================================================ 143: версия – из строки своего компонента

UPDATE = "Рекомендации\nОбновление demo до версии 2.0"
FOREIGN = "Рекомендации\nОбновление other до версии 3.0"
NO_LINE = "Рекомендации\nОграничить доступ."
TWO = "Рекомендации\nОбновление demo до версии 2.0\nUpdate demo to version 2.1"
UNREAD_RU = ("В тексте дефекта версия обновления его компонента не распознана: проверьте строку «Обновление … до версии …». Версия в "
             "служебном блоке Hub оставлена как есть.")
UNREAD_EN = ("The update version of the defect's component was not recognized in the defect text: check the \"Update … to version …\" "
             "line. The version in the Hub service block is left as is.")


def decision(target="2.0", components=("demo",), ready=True, no_fix=False) -> dict:
    return {"components": list(components), "target": target, "ready": ready, "no_fix": no_fix}


@pytest.mark.parametrize("known", [
    {"ready": True}, {"ready": False}, {"target": ""}, {"target": "", "ready": False}, {"target": "3.0", "ready": False}],
    ids=["ready", "unready", "no-target", "unready-no-target", "unready-other"])
def test_block_takes_the_version_of_its_own_line(known):
    """Готовность набора и его цель замене не мешают: версия – из текста, строка чужого пакета рядом ничего не меняет."""
    known = decision(**known)
    got = hbv.for_defect("SCA", SCA_BLOCK, known, UPDATE)
    assert got.block == SCA_BLOCK.replace("1.1.1", "2.0") and got.places == 3 and got.notes == ()
    assert hbv.for_defect("SCA", SCA_BLOCK, known, UPDATE + "\nUpdate other to version 3.0") == got
    assert hbv.for_defect("SCA", SCA_BLOCK, known, FOREIGN + "\nUpdate demo to version 2.0") == got
    assert hbv.for_defect("SAST", SCA_BLOCK, known, UPDATE).block == SCA_BLOCK
    assert hbv.for_defect("SCA", "<p>форм нет</p>", known, NO_LINE) == hbv.Retarget("<p>форм нет</p>")


SEVERAL_RU = ("В тексте дефекта разные версии обновления его компонента: 2.0, 2.1. Оставьте одну. Версия в служебном блоке Hub "
              "оставлена как есть.")
SEVERAL_EN = ("The defect text has different update versions for the defect's component: 2.0, 2.1. Keep one. The version in the Hub "
              "service block is left as is.")


@pytest.mark.parametrize("phrase", [
    "Обновление demo до версии 3.0 потребует миграции.", "Update demo to version 3.0 requires a migration",
    "Обновление demo до версии 3.0-1 потребует миграции", "Обновление demo до версии 3.0, потребует миграции",
    "Update demo to version 3.0 (LTS) - after a migration", "Обновление demo до версии 3.0 – или новее"])
def test_phrase_that_starts_like_the_update_line_is_not_one(phrase):
    """Пояснение оператора рядом со строкой обновления: версия – из строки, блок обновляется, лишнего предупреждения нет."""
    want = hbv.Retarget(SCA_BLOCK.replace("1.1.1", "2.0"), "2.0", ("1.1.1",), 3)
    assert hbv.for_defect("SCA", SCA_BLOCK, decision(), f"Описание\n{phrase}\n{UPDATE}") == want
    assert hbv.for_defect("SCA", SCA_BLOCK, decision(), f"Описание\n{phrase}").block == SCA_BLOCK


@pytest.mark.parametrize("ready", [True, False])
@pytest.mark.parametrize("text, ru, en", [
    (TWO, SEVERAL_RU, SEVERAL_EN),
    (UPDATE.replace("2.0", "."), UNREAD_RU, UNREAD_EN), (UPDATE.replace(" 2.0", ""), UNREAD_RU, UNREAD_EN),
    (UPDATE.replace(" 2.0", "") + "\nИсточники", UNREAD_RU, UNREAD_EN),
    (UPDATE + "\nUpdate demo to version", UNREAD_RU, UNREAD_EN),  # вторая строка своего компонента – без версии
    (FOREIGN, UNREAD_RU, UNREAD_EN), (NO_LINE, UNREAD_RU, UNREAD_EN), ("", UNREAD_RU, UNREAD_EN),
], ids=["several", "dot", "empty", "head", "second-empty", "foreign", "none", "no-text"])
def test_block_stays_without_one_version_of_its_component(text, ru, en, ready):
    """Выбирать версию за оператора нельзя, даже когда у набора есть готовая цель: блок прежний, причина названа."""
    got = hbv.for_defect("SCA", SCA_BLOCK, decision(ready=ready), text)
    assert got == hbv.Retarget(SCA_BLOCK, notes=(ru,))
    with i18n.use("en"):
        assert hbv.for_defect("SCA", SCA_BLOCK, decision(ready=ready), text).notes == (en,)


def test_other_version_than_the_ready_decision_is_named():
    """В блок идёт версия текста, расхождение с готовым решением названо; неготовое решение сравнивать не с чем."""
    text = UPDATE.replace("2.0", "3.1")
    got = hbv.for_defect("SCA", SCA_BLOCK, decision(), text)
    assert got.block == SCA_BLOCK.replace("1.1.1", "3.1") and got.target == "3.1" and got.previous == ("1.1.1",)
    assert got.notes == ("По решению – версия 2.0, в тексте дефекта другая: 3.1. Проверьте текст.",)
    with i18n.use("en"):
        assert hbv.for_defect("SCA", SCA_BLOCK, decision(), text).notes == (
            "The decision gives version 2.0, the defect text has a different one: 3.1. Check the text.",)
    unready = hbv.for_defect("SCA", SCA_BLOCK, decision(ready=False), text)
    assert unready.block == got.block and unready.notes == ()


def test_notes_do_not_claim_a_replacement_that_did_not_happen():
    """Значение со сложной разметкой осталось прежним: пометки говорят о решении, тексте и незаменённой версии, но не о том,
    что в блоке уже новая версия."""
    block = "<p>Версия исправления: <b>1.</b>0</p>"
    got = hbv.for_defect("SCA", block, decision(), UPDATE.replace("2.0", "3.1"))
    assert got.block == block and got.places == 0
    assert got.notes == ("По решению – версия 2.0, в тексте дефекта другая: 3.1. Проверьте текст.",
                         "В служебном блоке Hub не заменена версия: 1. 0. Рядом с ней другой текст или сложная разметка. "
                         "Проверьте её в предпросмотре.")
    with i18n.use("en"):
        notes = hbv.for_defect("SCA", block, decision(), UPDATE.replace("2.0", "3.1")).notes
    assert "1. 0" in notes[1] and not re.search("[а-яё]", " ".join(notes))


@pytest.mark.parametrize("known, ru, en", [
    (decision(no_fix=True), "По решению исправленной версии нет: версия в служебном блоке Hub оставлена как есть, проверьте её в "
     "предпросмотре.", "According to the decision, there is no fixed version: the version in the Hub service block is left as is, "
     "check it in the preview."),
    (None, "Компонент дефекта в заготовке не записан: версия в служебном блоке Hub оставлена как есть. Нажмите «Отменить "
     "предпросмотр» и запросите заготовку заново.", "The defect component was not recorded with the template: the version in the "
     "Hub service block is left as is. Click \"Cancel preview\" and request the template again."),
], ids=["no-fix", "not-recorded"])
def test_block_without_a_fix_or_a_known_component_stays(known, ru, en):
    assert hbv.for_defect("SCA", SCA_BLOCK, known, UPDATE) == hbv.Retarget(SCA_BLOCK, notes=(ru,))
    with i18n.use("en"):
        assert hbv.for_defect("SCA", SCA_BLOCK, known, UPDATE).notes == (en,)


def test_no_warning_when_there_is_nothing_to_compare():
    for known in (None, {}, decision(no_fix=True)):
        assert hbv.text_note(known, NO_LINE) == ""
    assert hbv.text_note(decision(), UPDATE) == hbv.text_note(decision(ready=False), UPDATE.replace("2.0", "3.1")) == ""
    assert hbv.text_note(decision(""), UPDATE) == ""
    assert hbv.text_note(decision(ready=False), NO_LINE) == UNREAD_RU


@pytest.mark.parametrize("tail, versions", [
    (" 2.0", ("2.0",)), (" 2.0.", ("2.0",)), (" 2.0;", ("2.0",)), (" 2.0 .", ("2.0",)), ("  v2.0-rc.1, ", ("v2.0-rc.1",)),
    (" 1.0.Final", ("1.0.Final",)), (" RELEASE_1_0", ("RELEASE_1_0",)), ("\t2", ("2",)), (" 1:2.0+dfsg", ("1:2.0+dfsg",)),
    # строка есть, а версии в ней нет – None; после подписи нет пробела – это не строка обновления
    ("", (None,)), (" ", (None,)), (" .", (None,)), (" ,", (None,)), (" ;", (None,)), (" ...", (None,)), (" –", (None,)),
    (" Источники", (None,)), (" Sources", (None,)), (" Описание:", (None,)), (" 2.0 потребует миграции", ()), (" 2.0 потребует миграции.", ()),
    (": 2.0", ()), ("2.0", ()), ("\nИсточники", (None,)), ("\r\n\r\nSources", (None,)), (" \r2.0", (None,)),
])
@pytest.mark.parametrize("line", ["Обновление demo до версии", "Update demo to version"])
def test_version_read_from_the_text(line, tail, versions):
    assert hbv.text_versions(f"Рекомендации\n{line}{tail}\nhttps://a.example.org/1", ["demo"]) == versions


@pytest.mark.parametrize("text, versions", [
    (UPDATE, ("2.0",)), (TWO, ("2.0", "2.1")), (FOREIGN, ()), (NO_LINE, ()), ("", ()), (None, ()),
    (UPDATE + "\nОбновление demo до версии", ("2.0", None)), (UPDATE + "\nUpdate demo to version 2.0.", ("2.0",)),
    ("Обновление\ndemo до версии 3.0", ()), ("Update demo\nto version 3.0", ()),
])
def test_versions_of_the_whole_text(text, versions):
    assert hbv.text_versions(text, ["demo", ""]) == versions
    assert hbv.text_versions(text, []) == hbv.text_versions(text, [""]) == ()


@pytest.mark.parametrize("before, after, previous", [
    ("<p>Обновление demo до версии .</p>", "<p>Обновление demo до версии 2.0</p>", ()),  # записано до исправления точки
    ("<p>Версия исправления: ;</p>", "<p>Версия исправления: 2.0</p>", ()),
    ("<p>Обновление demo до версии 1.0.</p>", "<p>Обновление demo до версии 2.0</p>", ("1.0.",)),
    ("<p>Обновление demo до версии<br>Источники<br>https://a.example.org/1.0</p>",
     "<p>Обновление demo до версии 2.0<br>Источники<br>https://a.example.org/1.0</p>", ()),
    ("<p>Обновление demo до версии <br><br><b>Sources</b></p>", "<p>Обновление demo до версии 2.0<br><br><b>Sources</b></p>", ()),
])
def test_version_read_from_the_hub_block(before, after, previous):
    got = hbv.retarget(before, "2.0")
    assert got.block == after and got.previous == previous and got.notes == ()
    assert hbv.retarget(after, "2.0").places == 0 and hbv.masked(before) == hbv.masked(after)


SPRING = "org.springframework.data:spring-data-jpa"


def test_component_changed_by_the_title_cleaning_is_still_own():
    """В заголовке чистка вырезает «data:», в строке обновления имя полное: пометки о расхождении нет."""
    title = defect.sca_title(3, SPRING, "2.7.0")
    assert "org.springframework.spring-data-jpa" in title, title
    row = {"kind": "SCA", "summary": title, "command_text": f"Рекомендации\n{sca_text.update_line(SPRING, '2.7.18')}\n",
           "blank_json": json.dumps({"description": SCA_BLOCK, "_block_target": decision("2.7.18", [SPRING])})}
    got = hd.blank_for_send(row)
    assert got.places == 3 and got.notes == () and got.block == SCA_BLOCK.replace("1.1.1", "2.7.18")


def push_base(row: dict, block: str = SCA_BLOCK) -> dict:
    return hub_body(links=((73001, "SCA_S"), (73002, "SCA_S")), summary=row["summary"],
                    description="<p>Прежний текст</p>" + block)


@pytest.mark.parametrize("line, version, words", [
    ("Обновление example-parser до версии", "1.1.1", "не распознана"), ("Update example-parser to version", "1.1.1", "не распознана"),
    ("Обновление example-parser до версии .", "1.1.1", "не распознана"), ("Update example-parser to version ;", "1.1.1", "не распознана"),
    ("Обновление example-parser до версии 7.7.7", "7.7.7", "По решению – версия 9.9.9, в тексте дефекта другая: 7.7.7."),
    ("Update other to version 3.0", "1.1.1", "не распознана"),
])
def test_push_block_follows_the_line_of_its_component(web, line, version, words):
    """Черновик Push с пустой, испорченной или чужой версией: в предпросмотре и в PUT блок прежний; с другой версией своего
    компонента – с ней. Причина или расхождение названы, точка вместо версии в Hub не уходит."""
    block = SCA_BLOCK.replace("1.1.1", version)
    pid, row, _url = sca_ready(web)
    db = web.app.state.db
    text = row["draft_command_text"].replace("Обновление example-parser до версии 9.9.9", line)
    assert text != row["draft_command_text"]
    db.hub_defect_update(row["id"], draft_command_text=text)
    base = push_base(row)
    to_preview(web, pid, row, base)
    state = hd.update_state(db.hub_defect(row["id"]))
    assert state["phase"] == "preview" and state["block"] == block, note(db, row["id"])
    assert [w for w in state["warnings"] if words in w]
    assert put_click(web, pid, row).status_code == 200
    read_job(web, base)
    put = take(web)
    assert put["method"] == "PUT" and put["body"]["description"].endswith(block), note(db, row["id"])


OWN = "Обновление example-parser до версии 9.9.9"


@pytest.mark.parametrize("lang", ["ru", "en"])
@pytest.mark.parametrize("line, version, ru, en", [
    ("", "1.1.1", UNREAD_RU, UNREAD_EN), ("Update Other to version 3.0", "1.1.1", UNREAD_RU, UNREAD_EN),
    (OWN + "\nUpdate example-parser to version 3.0", "1.1.1", SEVERAL_RU.replace("2.0, 2.1", "9.9.9, 3.0"),
     SEVERAL_EN.replace("2.0, 2.1", "9.9.9, 3.0")),
    ("Update example-parser to version 7.7.7", "7.7.7", "По решению – версия 9.9.9, в тексте дефекта другая: 7.7.7. Проверьте текст.",
     "The decision gives version 9.9.9, the defect text has a different one: 7.7.7. Check the text."),
], ids=["none", "foreign", "several", "other"])
def test_warning_is_shown_before_and_after_the_push(web, line, version, ru, en, lang):
    """Строки своего компонента нет, стоит строка чужого пакета, версий несколько – блок Hub прежний; версия другая – блок с ней.
    Предупреждение есть в предпросмотре и на карточке после записи."""
    block = SCA_BLOCK.replace("1.1.1", version)
    pid, row, _url = sca_ready(web)
    db = web.app.state.db
    assert OWN in row["draft_command_text"]
    db.hub_defect_update(row["id"], draft_command_text=row["draft_command_text"].replace(OWN, line))
    i18n.set_saved(lang)
    words, base = {"ru": ru, "en": en}[lang], push_base(row)
    to_preview(web, pid, row, base)
    card = html.unescape(web.client.get(f"/projects/{pid}/defects/{row['id']}").text)
    warnings = card.split(f'id="hub-update-warnings-{row["id"]}"', 1)[1].split("</ul>", 1)[0]
    assert words in warnings, note(db, row["id"])
    assert put_click(web, pid, row).status_code == 200
    read_job(web, base)
    put = take(web)
    assert put["method"] == "PUT" and put["body"]["description"].endswith(block), note(db, row["id"])
    deliver(web, put, 204, text="")
    read_job(web, sent_body(db, row["id"], links=((73001, "SCA_S"), (73002, "SCA_S"))))
    assert phase(db, row["id"]) == "done", note(db, row["id"])
    card = html.unescape(web.client.get(f"/projects/{pid}/defects/{row['id']}").text)
    assert "hub-update-warnings" not in card, "предпросмотра уже нет"
    assert words in card.split('id="defect-hub-block-note">', 1)[1].split("</p>", 1)[0]
    shown = card.split('id="defect-hub-block">', 1)[1].split("</div>", 1)[0]
    assert [shown.count(v) for v in ("1.1.1", "9.9.9", "3.0", "7.7.7")] == (
        [3, 0, 0, 0] if version == "1.1.1" else [0, 0, 0, 3])


def test_card_without_divergence_has_no_warning(web):
    pid, row, url = sca_ready(web)
    db = web.app.state.db
    db.hub_defect_update(row["id"], confirmed_object_json=dumps(push_base(row, SCA_BLOCK_999)))
    page = f"/projects/{pid}/defects/{row['id']}"
    card = web.client.get(page).text
    assert 'id="defect-hub-block"' in card and "defect-hub-block-note" not in card
    db.hub_defect_update(row["id"], draft_command_text=row["draft_command_text"].replace("9.9.9", "3.0"))
    assert 'id="defect-hub-block-note"' in web.client.get(page).text
    unconfirmed_target(web, url, "8.8.8")
    assert "defect-hub-block-note" not in web.client.get(page).text, "готового решения нет – сравнивать не с чем"


def test_block_without_a_version_and_sast_have_no_warning():
    """Решение запрашивается только там, где в блоке есть версия."""
    row = {"kind": "SCA", "draft_command_text": NO_LINE}
    with_version, without = {"description": "<p>Текст</p>" + SCA_BLOCK}, {"description": "<p>Текст</p>" + SENT_BLOCK.split("<h3>Сводка", 1)[0]}
    assert "не распознана" in hd.block_text_note(row, with_version, decision)
    asked = []
    assert hd.block_text_note(row, without, lambda: asked.append(1)) == ""
    assert hd.block_text_note({**row, "kind": "SAST"}, with_version, lambda: asked.append(1)) == ""
    assert asked == []


def test_push_with_an_unready_set_takes_the_version_of_the_text(web):
    """Цель набора поменяли, а версию не подтвердили: в блок идёт версия текста, а не новая цель."""
    pid, row, url = sca_ready(web)
    db = web.app.state.db
    unconfirmed_target(web, url, "8.8.8")
    to_preview(web, pid, row, push_base(row))
    state = hd.update_state(db.hub_defect(row["id"]))
    assert state["phase"] == "preview" and state["block"] == SCA_BLOCK_999, note(db, row["id"])
    assert not [w for w in state["warnings"] if "По решению" in w or "не распознана" in w or "разные версии" in w]


def edit_row(web, row: dict, text: str, summary: str | None = None) -> dict:
    db = web.app.state.db
    fields = {"command_text": text, "draft_command_text": text, **({"summary": summary} if summary else {})}
    db.hub_defect_update(row["id"], **fields)
    return db.hub_defect(row["id"])


def test_creation_block_follows_the_line_of_its_component(web):
    """Показ, подпись предпросмотра и отправляемый блок – от одной замены: чужая строка блока не меняет, своя – меняет."""
    pid, row, _target = sca_preview(web)
    own = "Обновление example-parser до версии 9.9.9"
    assert own in row["command_text"] and hd.blank_for_send(row).block == SCA_BLOCK_999
    foreign = edit_row(web, row, row["command_text"].replace(own, "Обновление other до версии 3.0"))
    assert hd.blank_for_send(foreign).block == SCA_BLOCK
    card = web.client.get(f"/projects/{pid}/defects/{row['id']}").text
    assert UNREAD_RU in card and 'id="hub-defect-block-version"' not in card and "Обновление demo до версии 1.1.1" in card
    edited = edit_row(web, row, row["command_text"].replace(own, "Update example-parser to version 7.7.7"))
    assert hd.blank_for_send(edited).block == SCA_BLOCK.replace("1.1.1", "7.7.7")
    card = web.client.get(f"/projects/{pid}/defects/{row['id']}").text
    assert "на 7.7.7, мест: 3" in card and "в тексте дефекта другая: 7.7.7" in card
    assert "Обновление demo до версии 7.7.7" in card


def test_preview_without_a_recorded_decision_is_not_sent(web):
    """Предпросмотр прежней сборки компонента не записал: блок показан как есть, «Создать» просит собрать заготовку заново."""
    pid, row, _target = sca_preview(web)
    db = web.app.state.db
    db.hub_defect_update(row["id"], blank_json=dumps(
        {k: v for k, v in json.loads(row["blank_json"]).items() if k != "_block_target"}))
    card = web.client.get(f"/projects/{pid}/defects/{row['id']}").text
    assert "Компонент дефекта в заготовке не записан" in card and "Обновление demo до версии 1.1.1" in card
    refused = create(web, pid, row["id"])
    assert refused.status_code == 400 and refused.json()["detail"] == (
        "Набор SCA изменился после предпросмотра (текст, исследование или состав): нажмите «Отменить предпросмотр» и "
        "запросите заготовку заново.")
    no_job(web)


def test_recorded_component_names_are_not_replaced_by_the_short_one(web):
    """Своя строка узнаётся по именам, записанным с заготовкой: уходит показанный блок. Сверка по одному короткому имени нужна
    только записям без компонента, иначе «Создать» просил бы собирать заготовку заново без конца."""
    pid, row, _target = sca_preview(web)
    db = web.app.state.db
    saved = json.loads(row["blank_json"])
    saved["_block_target"]["components"] = ["org.example:example-parser"]
    db.hub_defect_update(row["id"], blank_json=dumps(saved))
    assert UNREAD_RU in web.client.get(f"/projects/{pid}/defects/{row['id']}").text
    assert create(web, pid, row["id"]).status_code == 200
    assert hub_job(web, body={"id": 777})["body"]["description"].endswith(SCA_BLOCK)


def no_fix_preview(web, monkeypatch, note: str = "", explanation: str = "") -> tuple[int, dict]:
    """Набор example-parser с решением «Исправленной версии нет» и предпросмотр создания с заготовкой SCA_BLOCK."""
    from app.db import ScaSnapshot
    from test_hub_defects import hub_settings
    from test_sca import sca_card, shown_fields
    from test_sca_no_fix_mode import finding, research
    from test_sca_package_decision import UPD, post_package
    from test_web import prepared
    pid = prepared(web)
    db = web.app.state.db
    hub_settings(web, pid)
    payload = research(finding("CVE-2099-10001", [{"introduced": "0", "fixed": None, "last_affected": "1.4.2"}],
                               fix_status={"status": "no_fix_published", "scope": "package", "source_refs": ["adv"]},
                               cvss={"score": 7.5, "vector": None, "version": "3.1"}), latest="1.4.2", target="1.4.2")
    monkeypatch.setattr(ScaSnapshot, "research", property(
        lambda self: {"payload": payload, "observed_at": "2026-10-22", "revision": 1}))
    assert post_package(web, pid, "73002", ["73002"], **UPD).status_code == 200
    fid, _ = sca_card(web, pid, "73002")
    url = f"/projects/{pid}/sca/findings/{fid}"
    form = {"no_fix": "1", "recommendation_note": f"Ограничить доступ.\n{note}".strip(),
            "explanation": f"CVE-2099-10001: Подстановка имени класса ведёт к выполнению кода.\n{explanation}".strip()}
    first = web.client.post(f"{url}/package-text", headers=AS_JSON, data={**form, "text_revision": "0"})
    second = web.client.post(f"{url}/package-text", headers=AS_JSON, data={
        **shown_fields(web.client.get(url).text), **form, "text_revision": str(first.json()["text_revision"]),
        "residual_checked": "1"})
    assert second.status_code == 200 and second.json()["ready"] is True, second.text
    assert blank(web, url).status_code == 200
    hub_job(web, body={**BLANK, "description": SCA_BLOCK, "linkedIssues": [LINKS[1]]})
    hub_job(web, body=SERVICE)
    return pid, db.hub_defects(pid)[0]


@pytest.mark.parametrize("line", ["Обновление example-parser до версии 3.0", "Update example-parser to version 3.0"])
def test_no_fix_set_with_own_line_in_the_explanation_keeps_the_block(web, monkeypatch, line):
    """Проверка текста смотрит только «Рекомендации»: строка про свой компонент в «Объяснении» проходит, а блок при
    «Исправленной версии нет» всё равно не меняется – в предпросмотре и в запросе."""
    pid, row = no_fix_preview(web, monkeypatch, explanation=line)
    assert line in row["command_text"].split("\n")
    card = web.client.get(f"/projects/{pid}/defects/{row['id']}").text
    assert "По решению исправленной версии нет" in card and 'id="hub-defect-block-version"' not in card
    assert create(web, pid, row["id"]).status_code == 200
    body = hub_job(web, body={"id": 777})["body"]
    assert body["description"].endswith(SCA_BLOCK) and not [k for k in body if k.startswith("_")]


def test_no_fix_preview_saved_before_dev42_is_sent_with_the_block_as_it_came(web, monkeypatch):
    """Предпросмотр прежней сборки не помнит решения набора: версия из строки в тексте в блок не попадает."""
    pid, row = no_fix_preview(web, monkeypatch, explanation="Обновление example-parser до версии 3.0")
    db = web.app.state.db
    old = {k: v for k, v in json.loads(row["blank_json"]).items() if k != "_block_target"}
    db.hub_defect_update(row["id"], blank_json=dumps(old))
    assert create(web, pid, row["id"]).status_code == 200
    assert hub_job(web, body={"id": 777})["body"]["description"].endswith(SCA_BLOCK)


@pytest.mark.parametrize("line, where", [
    ("Обновление other до версии 3.0", "note"),
    ("Обновление example-parser до версии 3.0", "explanation"), ("Update example-parser to version 3.0", "explanation"),
])
def test_no_fix_set_is_created_with_the_block_as_it_came(web, monkeypatch, line, where):
    """«Исправленной версии нет», в мерах – строка про другой пакет, в «Объяснении» – про свой: предпросмотр, запрос
    создания, «Push в Hub» и второе чтение несут заготовку Hub без изменений."""
    db = web.app.state.db
    links = [LINKS[1]]
    pid, row = no_fix_preview(web, monkeypatch, **{where: line})
    assert line in row["command_text"].split("\n")
    assert "По решению исправленной версии нет" in web.client.get(f"/projects/{pid}/defects/{row['id']}").text
    assert create(web, pid, row["id"]).status_code == 200
    job = hub_job(web, body={"id": 777})
    assert job["body"]["description"].endswith(SCA_BLOCK)
    observed = {**hub_body(links=((73002, "SCA_S"),)), **job["body"], "id": 777, "linkedIssues": links}
    hub_job(web, body=observed, raw=True)
    assert db.hub_defect(row["id"])["state"] == "done", db.hub_defect(row["id"])["error"]
    # «Push в Hub»: правка текста, предпросмотр, второе чтение, PUT
    fresh = db.hub_defect(row["id"])
    db.hub_defect_update(row["id"], draft_command_text=fresh["draft_command_text"].replace("Ограничить доступ.", "Закрыть доступ."))
    to_preview(web, pid, fresh, observed)
    assert phase(db, row["id"]) == "preview", note(db, row["id"])
    state = hd.update_state(db.hub_defect(row["id"]))
    assert state["block"] == SCA_BLOCK and any("исправленной версии нет" in w for w in state["warnings"])
    assert put_click(web, pid, fresh).status_code == 200
    read_job(web, observed)
    put = take(web)
    assert put is not None and put["method"] == "PUT", note(db, row["id"])
    assert "Закрыть доступ." in put["body"]["description"] and put["body"]["description"].endswith(SCA_BLOCK)


def test_push_preview_and_second_read_name_own_component(web):
    """Набор example-parser с целью: в предпросмотре Push и в PUT служебный блок – с версией из текста, один и тот же."""
    pid, row, _url = sca_ready(web)
    db = web.app.state.db
    body = hub_body(links=((73001, "SCA_S"), (73002, "SCA_S")), summary=row["summary"],
                    description="<p>Прежний текст</p>" + SCA_BLOCK)
    to_preview(web, pid, row, body)
    state = hd.update_state(db.hub_defect(row["id"]))
    assert state["phase"] == "preview", note(db, row["id"])
    want = SCA_BLOCK_999
    assert state["block"] == want and want != SCA_BLOCK
    assert put_click(web, pid, row).status_code == 200
    read_job(web, body)
    put = take(web)
    assert put["method"] == "PUT" and put["body"]["description"].endswith(want)


def test_blank_requested_by_push_is_stored_with_the_same_snapshot(web):
    """В Hub блока нет, Push запросил новую заготовку: карточка показывает её с той же версией, что уйдёт в Hub, и когда
    заголовок черновика компонент уже не называет."""
    from test_hub_blank_update_dev31 import blank_job
    pid, row, _url = sca_ready(web)
    db = web.app.state.db
    links = ((73001, "SCA_S"), (73002, "SCA_S"))
    to_preview(web, pid, row, hub_body(links=links, summary=row["summary"], description="<p>Прежний текст</p>"))
    blank_job(web, body={"description": SCA_BLOCK})
    web.client.get(f"/projects/{pid}/defects/{row['id']}")
    fresh = db.hub_defect(row["id"])
    want = SCA_BLOCK_999
    assert hd.update_state(fresh)["block"] == want, note(db, row["id"])
    saved = json.loads(fresh["blank_json"])
    assert saved["description"] == SCA_BLOCK and saved["_targets"] == [73001, 73002]
    assert saved["_block_target"]["no_fix"] is False and "example-parser" in saved["_block_target"]["components"]
    assert saved["_block_target"]["target"] == "9.9.9"
    assert hd.block_for_display(fresh, None) == (hd.sanitize_hub_html(want), "blank")


def card_block(web, pid: int, row: dict) -> str:
    card = web.client.get(f"/projects/{pid}/defects/{row['id']}").text
    assert "(из заготовки)" in card
    return card.split('id="defect-hub-block">', 1)[1].split("</div>", 1)[0]


@pytest.mark.parametrize("draft", [None, "7.7.7"])
def test_card_shows_the_block_the_next_push_will_send(web, monkeypatch, draft):
    """В Hub блока нет: раздел карточки «из заготовки» и предпросмотр Push – один и тот же блок, в том числе когда
    черновик правили и когда решение сменилось после того, как заготовка получена."""
    from test_hub_blank_update_dev31 import blank_job
    from test_sca import sca_text_ready
    pid, row, url = sca_ready(web)
    db = web.app.state.db
    if draft:
        db.hub_defect_update(row["id"], draft_command_text=row["draft_command_text"].replace("9.9.9", draft))
    base = push_base(row, "")
    db.hub_defect_update(row["id"], confirmed_object_json=dumps(  # принятое состояние Hub – тоже без блока
        {**json.loads(row["confirmed_object_json"]), "description": base["description"]}))
    to_preview(web, pid, row, base)
    blank_job(web, body={"description": SCA_BLOCK})
    shown = card_block(web, pid, row)
    state = hd.update_state(db.hub_defect(row["id"]))
    block = SCA_BLOCK.replace("1.1.1", draft or "9.9.9")
    assert state["phase"] == "preview" and state["block"] == block, note(db, row["id"])
    assert shown == hd.sanitize_hub_html(block)
    sca_text_ready(web, url, "8.8.8")
    assert json.loads(db.hub_defect(row["id"])["blank_json"])["_block_target"]["target"] == "9.9.9", "запись прежняя"
    assert card_block(web, pid, row) == hd.sanitize_hub_html(block), "версия – из текста черновика"
    monkeypatch.setattr("app.routes.hub_defect_routes.block_target",
                        lambda *args: decision("", ["example-parser"], no_fix=True))
    assert card_block(web, pid, row) == hd.sanitize_hub_html(SCA_BLOCK), "по нынешнему решению исправленной версии нет"


# ============================================================================ 142: основание отметки


def mark(db, pid: int, hub_id: str, sig: str) -> None:
    """Ручная отметка «Внесено в Hub» с отпечатком текста (у набора SCA – с подписью тела)."""
    with db._tx() as c:
        c.execute("UPDATE reviews SET entered_hub = 1, entered_origin = 'manual', entered_text_hash = ?, entered_decision_hash = ''"
                  " WHERE project_id = ? AND hub_id = ?", (sig, pid, hub_id))


def scale(web, pid: int, lang: str) -> dict:
    with i18n.use(lang):
        return hub_text_scale.report(web.app.state.db, web.app.state.settings, pid, web.app.state.feeds)


BASIS = {"ru": {"now": "по нынешнему тексту", "prior": "по прежнему тексту", "other": "по другому тексту"},
         "en": {"now": "by the current text", "prior": "by the previous text", "other": "by a different text"}}


@pytest.mark.parametrize("shown", ["ru", "en"])
@pytest.mark.parametrize("marked", ["ru", "en"])
def test_basis_of_a_sast_mark_does_not_depend_on_the_interface_language(web, marked, shown):
    from app.models import Finding
    from app.routes import findings
    from test_hub_status_routes import project as hub_project, sast as hub_sast
    pid = hub_project(web, [hub_sast("101")])
    db = web.app.state.db
    save_sast(web, pid, "101", "true_positive", "", "Подтверждено: ввод попадает в запрос.", FIX)
    f, review = Finding.from_dict(db.get_finding_by_hub_id(pid, "101")["data"]), db.get_review(pid, "101")
    with i18n.use(marked):
        now = findings.sast_entered_text(db, web.app.state.settings, pid, f, review)
    prior = findings.saved_hub_text_v4(f, review, web.app.state.settings.team_name)
    assert now and prior and now != prior
    for text, basis in ((now, "now"), (prior, "prior"), (now + " Дописано.", "other")):
        mark(db, pid, "101", text_hash(text))
        assert [r["basis"] for r in scale(web, pid, shown)["sast"]] == [BASIS[shown][basis]]


@pytest.mark.parametrize("shown", ["ru", "en"])
@pytest.mark.parametrize("marked", ["ru", "en"])
def test_basis_of_a_set_mark_does_not_depend_on_the_interface_language(web, monkeypatch, marked, shown):
    from app.models import Finding
    from app.routes import sca as sca_routes
    from test_hub_text_as_written import _sca_set
    pid, _ref, _view = _sca_set(web, monkeypatch, "  CVE-2099-0001: разбор архива читает записи без проверки.")
    db = web.app.state.db
    f = Finding.from_dict(db.get_finding_by_hub_id(pid, "81")["data"])
    db.save_review(pid, "81", decision="disagree", final_verdict="true_positive", final_comment="Вызывается.", reviewed=True)
    with i18n.use(marked):
        view = sca_routes.sca_defect(db, web.app.state.feeds, pid, f, db.get_review(pid, "81"))
    for sig, basis in ((view["text_sig"], "now"), (view["legacy_text_sig_v4"], "prior"), ("0" * 32, "other")):
        mark(db, pid, "81", sig)
        sets = scale(web, pid, shown)["sets"]
        assert [m["basis"] for m in sets[0]["members"]] == [BASIS[shown][basis]]


@pytest.mark.parametrize("shown", ["ru", "en"])
@pytest.mark.parametrize("comment, changed", [("Функция не вызывается.", False), ("Функция <b>f</b> не вызывается.", True)])
def test_basis_of_a_short_sca_comment_does_not_depend_on_the_interface_language(web, comment, changed, shown):
    from app.models import Finding
    from app.routes import sca as sca_routes
    from test_hub_status_routes import project as hub_project, sca as hub_sca
    pid = hub_project(web, [hub_sca("71")])
    db, settings = web.app.state.db, web.app.state.settings
    db.save_review(pid, "71", decision="disagree", final_verdict="false_positive", final_comment=comment, reviewed=True)
    f, review = Finding.from_dict(db.get_finding_by_hub_id(pid, "71")["data"]), db.get_review(pid, "71")
    texts = {}
    for lang in ("ru", "en"):
        with i18n.use(lang):
            texts[lang] = sca_routes.saved_hub_text(db, settings, pid, f, review)
    assert texts["ru"] and texts["ru"] != texts["en"], "короткий комментарий зависит от языка"
    mark(db, pid, "71", text_hash(texts["en" if shown == "ru" else "ru"]))
    assert [r["basis"] for r in scale(web, pid, shown)["sca"]] == ([BASIS[shown]["now"]] if changed else [])


@pytest.mark.parametrize("shown", ["ru", "en"])
def test_unchanged_text_is_not_reported_in_either_language(web, shown):
    """Прежний текст – русский: в английском интерфейсе он отличался бы от нынешнего только языком."""
    from test_hub_status_routes import project as hub_project, sast as hub_sast
    pid = hub_project(web, [hub_sast("101")])
    save_sast(web, pid, "101", "true_positive", "", "Ввод попадает в запрос.", FIX)
    assert scale(web, pid, shown)["sast"] == []


@pytest.mark.parametrize("shown", ["ru", "en"])
@pytest.mark.parametrize("comment, changed", [("Ввод попадает в запрос.", False), (f"Ввод {chr(0x2014)} из запроса.", True)])
def test_dast_text_is_reported_only_when_its_words_changed(web, monkeypatch, comment, changed, shown):
    from app.routes import findings
    from test_hub_status_routes import project as hub_project, sast as hub_sast
    pid = hub_project(web, [hub_sast("101")])
    db = web.app.state.db
    save_sast(web, pid, "101", "true_positive", "", comment, FIX)
    row = {**db.get_finding_by_hub_id(pid, "101")}
    row.update(kind="DAST", decision=db.get_review(pid, "101")["decision"], data={**row["data"], "kind": "DAST", "location": "https://app.example.org/x"})
    monkeypatch.setattr(db, "list_findings", lambda *a, **k: ([row], 1))
    f, review = findings.Finding.from_dict(row["data"]), db.get_review(pid, "101")
    with i18n.use("en" if shown == "ru" else "ru"):
        mark(db, pid, "101", text_hash(findings.saved_hub_text(f, review, web.app.state.settings.hub_status_map)))
    assert [r["basis"] for r in scale(web, pid, shown)["other"]] == ([BASIS[shown]["now"]] if changed else [])


# ============================================================================ 109 и 108: чтение после создания


BLOCK = ("<td>2.8.1</td>", "<td>2.8.2</td>")
BOUNDARY = ("сканирования:</h3>", "сканирования</h3>")


def sent_defect(web, status: int = 200) -> tuple[int, dict, dict]:
    """Создание дефекта SAST с заготовкой, которую Hub перерабатывает сильнее канонической формы: строка и тело POST."""
    pid, url = sast_ready(web)
    db = web.app.state.db
    assert blank(web, url).status_code == 200
    hub_job(web, body={**BLANK, "description": SENT_BLOCK})
    hub_job(web, body=SERVICE)
    row = db.hub_defects(pid)[0]
    assert create(web, pid, row["id"]).status_code == 200
    sent = hub_job(web, status=status, body={"id": 555})["body"]
    assert sent["description"].endswith(SENT_BLOCK)
    return pid, row, sent


def answer(web, sent: dict, description: str, **extra) -> None:
    hub_job(web, body={**sent, "id": 555, "description": description, **extra}, raw=True)


def test_two_blocks_rewritten_by_hub_are_confirmed(web):
    pid, row, sent = sent_defect(web)
    db = web.app.state.db
    text = sent["description"][:-len(SENT_BLOCK)]
    described = text + HUB_BLOCK + HUB_BLOCK
    assert hd.block_start(described, SENT_BLOCK) < 0, "каноническая форма такую переработку не покрывает"
    answer(web, sent, described)
    fresh = db.hub_defect(row["id"])
    assert fresh["state"] == "done", fresh["error"]
    assert fresh["command_text"] == row["command_text"] == fresh["draft_command_text"], "текст команды не потерян"
    assert db.get_review(pid, "510001")["entered_hub"] == 1
    assert json.loads(fresh["confirmed_object_json"])["description"] == described
    no_job(web)


@pytest.mark.parametrize("change", [
    lambda t, a, b: t + a + b.replace("Сводка по", "Перечень по"),  # заголовок в дописанном блоке
    lambda t, a, b: t + a.replace("Сводка по", "Перечень по") + b,  # и в отправленном
    lambda t, a, b: t.replace(FIX, "Удалить проверку.") + a + b,  # текст команды
    lambda t, a, b: t + a + b.replace("SCA_S/1\">1", "SCA_S/2\">1"),  # адрес ссылки
    lambda t, a, b: t + a + b.replace("<td>2.8.1</td>", "<td>2.8.2</td>"),  # ячейка
    lambda t, a, b: t + a + b.replace("<td>pkg:npm/lib</td><td>2.8.1</td>", "<td>2.8.1</td><td>pkg:npm/lib</td>"),
    lambda t, a, b: t + a + b + "<p>Лишняя строка</p>",
    lambda t, a, b: a + t + b,  # порядок: блок раньше текста
    lambda t, a, b: t + a + b + b,
])
def test_changed_second_answer_is_not_confirmed(web, change):
    pid, row, sent = sent_defect(web)
    db = web.app.state.db
    text = sent["description"][:-len(SENT_BLOCK)]
    described = change(text, HUB_BLOCK, HUB_BLOCK)
    assert described != text + HUB_BLOCK + HUB_BLOCK
    answer(web, sent, described)
    fresh = db.hub_defect(row["id"])
    # блоки одинаковы – «содержимое не подтверждено», разные – «текст команды не выделен»: оба без последствий
    assert fresh["state"] in ("unconfirmed", "unknown") and fresh["error"], fresh["state"]
    assert not db.get_review(pid, "510001")["entered_hub"] and not fresh["confirmed_object_json"]


@pytest.mark.parametrize("second, state", [
    (HUB_BLOCK, "done"), (HUB_BLOCK.replace("<td>2.8.1</td>", "<td>2.8.2</td>"), "unconfirmed"),
    (HUB_BLOCK.replace("<td>pkg:npm/lib</td>", "<td>pkg:npm/other</td>"), "unknown")])
def test_two_blocks_after_unknown_creation(web, second, state):
    """Ответа на создание нет, дефект найден сверкой: два переработанных блока подтверждаются, разные – нет."""
    pid, row, sent = sent_defect(web, status=503)
    db = web.app.state.db
    assert verify(web, pid, row["id"]).status_code == 200
    hub_job(web, body={"filteredEntities": [{"id": 555, "summary": sent["summary"]}], "totalEntitiesCount": 1})
    answer(web, sent, sent["description"][:-len(SENT_BLOCK)] + HUB_BLOCK + second)
    fresh = db.hub_defect(row["id"])
    assert fresh["state"] == state, fresh["error"]
    assert bool(db.get_review(pid, "510001")["entered_hub"]) is (state == "done")
    assert fresh["command_text"] == row["command_text"]


LINK = ('SCA_S/1">1', 'SCA_S/2">1')  # адрес ссылки в ячейке


@pytest.mark.parametrize("parts", [["block"], ["summary", "block"], ["text", "block"], ["summary", "text", "block"]])
@pytest.mark.parametrize("status", [200, 503])
def test_two_different_blocks_name_what_differs(web, status, parts):
    """Второй блок изменён не только в версии – текст команды не выделен, исход «неизвестно», как раньше; карточка при этом
    называет, что не совпало, и показывает различия. Так и после создания, и после сверки."""
    pid, row, sent = sent_defect(web, status=status)
    db = web.app.state.db
    if status == 503:
        assert verify(web, pid, row["id"]).status_code == 200
        hub_job(web, body={"filteredEntities": [{"id": 555, "summary": sent["summary"]}], "totalEntitiesCount": 1})
    text = sent["description"][:-len(SENT_BLOCK)]
    answer(web, sent, (text.replace(FIX, "Удалить проверку.") if "text" in parts else text) + HUB_BLOCK + HUB_BLOCK.replace(*LINK),
           **({"summary": sent["summary"] + " иной"} if "summary" in parts else {}))
    fresh = db.hub_defect(row["id"])
    assert fresh["state"] == "unknown" and "текст команды не выделен" in fresh["error"]
    assert not db.get_review(pid, "510001")["entered_hub"] and not fresh["confirmed_object_json"]
    found = json.loads(fresh["verify_json"])["confirmation"]
    assert found["parts"] == parts and "SCA_S/2" in found["diff"]
    words = ("Отличается только служебный блок Hub: заголовок и текст команды совпали." if parts == ["block"]
             else f"Отличается: {', '.join(NAMES[p] for p in parts)}.")
    view = hd.view(fresh)
    assert view["differs"] == words and words in view["text"]
    section = web.client.get(f"/projects/{pid}/defects/{row['id']}").text.split(
        f'id="defect-confirmation-diff-{row["id"]}"', 1)[1].split("</section>", 1)[0]
    assert words in section and "SCA_S/2" in section


def test_two_different_blocks_with_another_level_name_both(web):
    _pid, row, sent = sent_defect(web)
    answer(web, sent, sent["description"][:-len(SENT_BLOCK)] + HUB_BLOCK + HUB_BLOCK.replace(*LINK), priority={"name": "Иной", "rank": 77})
    fresh = web.app.state.db.hub_defect(row["id"])
    view = hd.view(fresh)
    assert fresh["state"] == "unknown" and view["differs"] == "Отличается: служебный блок Hub."
    assert view["diff"].startswith("priority: отправлено") and "SCA_S/2" in view["diff"]


def test_unknown_reason_is_replaced_by_the_next_reading(web):
    """Повторная сверка прочитала верное описание: прежнее различие не остаётся ни в записи, ни на карточке."""
    pid, row, sent = sent_defect(web)
    text = sent["description"][:-len(SENT_BLOCK)]
    answer(web, sent, text + HUB_BLOCK + HUB_BLOCK.replace(*LINK))
    db = web.app.state.db
    assert hd.view(db.hub_defect(row["id"]))["differs"]
    assert verify(web, pid, row["id"]).status_code == 200
    assert "Отличается" not in hd.view(db.hub_defect(row["id"]))["text"], "сверка идёт – итога ещё нет"
    answer(web, sent, text + HUB_BLOCK)
    fresh = db.hub_defect(row["id"])
    assert fresh["state"] == "done", fresh["error"]
    assert "confirmation" not in json.loads(fresh["verify_json"]) and hd.view(fresh)["differs"] == ""


OTHER_LINK = {"id": 999999, "type": "SAST"}


@pytest.mark.parametrize("first, state", [
    (HUB_BLOCK + HUB_BLOCK.replace(*LINK), "unknown"), (HUB_BLOCK.replace(*LINK), "unconfirmed")], ids=["two", "one"])
def test_composition_answer_replaces_the_earlier_content_reason(web, first, state):
    """Содержимое сначала не совпало, при повторном чтении совпало, а в составе лишняя находка: карточка называет только
    состав, прежних строк различий нет."""
    pid, row, sent = sent_defect(web)
    db = web.app.state.db
    text = sent["description"][:-len(SENT_BLOCK)]
    answer(web, sent, text + first)
    before = db.hub_defect(row["id"])
    assert before["state"] == state and "SCA_S/2" in hd.view(before)["diff"]
    assert verify(web, pid, row["id"]).status_code == 200
    answer(web, sent, text + HUB_BLOCK, linkedIssues=[*sent["linkedIssues"], OTHER_LINK])
    fresh = db.hub_defect(row["id"])
    view = hd.view(fresh)
    assert fresh["state"] == "unconfirmed" and "Лишние связи: SAST:999999" in view["text"], fresh["error"]
    assert "Отличается" not in view["text"] and view["differs"] == view["diff"] == ""
    assert sorted(set(json.loads(fresh["verify_json"])) & {"composition", "confirmation"}) == ["composition"]
    section = web.client.get(f"/projects/{pid}/defects/{row['id']}").text.split(
        f'id="defect-confirmation-diff-{row["id"]}"', 1)[1].split("</section>", 1)[0]
    assert "Отличается" not in section and "hub-text" not in section and "SCA_S/2" not in section


@pytest.mark.parametrize("second, state", [
    (HUB_BLOCK + HUB_BLOCK.replace(*LINK), "unknown"), (HUB_BLOCK.replace(*LINK), "unconfirmed")], ids=["two", "one"])
def test_content_answer_replaces_the_earlier_composition_reason(web, second, state):
    """Наоборот: сначала лишняя находка, затем другое содержимое – в записи только причина последнего чтения."""
    pid, row, sent = sent_defect(web)
    db = web.app.state.db
    text = sent["description"][:-len(SENT_BLOCK)]
    answer(web, sent, text + HUB_BLOCK, linkedIssues=[*sent["linkedIssues"], OTHER_LINK])
    assert "Лишние связи" in hd.view(db.hub_defect(row["id"]))["text"]
    assert verify(web, pid, row["id"]).status_code == 200
    answer(web, sent, text + second)
    fresh = db.hub_defect(row["id"])
    assert fresh["state"] == state and hd.view(fresh)["differs"].startswith("Отличается только служебный блок Hub")
    assert sorted(set(json.loads(fresh["verify_json"])) & {"composition", "confirmation"}) == ["confirmation"]


def refuse_link_queue(web, monkeypatch) -> None:
    """Очередь не принимает привязку, остальные постановки идут как обычно."""
    db = web.app.state.db
    real = db.hub_defect_advance

    def advance(*args, **kw):
        if kw.get("op_field") == "link_op_id":
            raise ValueError("цель занята")
        return real(*args, **kw)

    monkeypatch.setattr(db, "hub_defect_advance", advance)


@pytest.mark.parametrize("second", [HUB_BLOCK + HUB_BLOCK.replace(*LINK), HUB_BLOCK.replace(*LINK)], ids=["two", "one"])
@pytest.mark.parametrize("link, state, words", [
    ("queue", "mismatch", "привязка не поставлена: цель занята"),
    ("waiting", "linking", "Привязываю находки к дефекту №555"),
    (400, "mismatch", "привязка находок отклонена"),
    (503, "unknown", "привязка находок: ")])
def test_confirmed_content_drops_the_difference_before_the_link(web, monkeypatch, second, link, state, words):
    """Содержимое сначала не совпало, при повторном чтении совпало, а находка не привязана: дальше карточка говорит только о
    привязке – пока она идёт, после отказа очереди, отказа Hub и при неизвестном исходе."""
    pid, row, sent = sent_defect(web)
    db = web.app.state.db
    text = sent["description"][:-len(SENT_BLOCK)]
    answer(web, sent, text + second)
    assert "SCA_S/2" in hd.view(db.hub_defect(row["id"]))["diff"]
    assert verify(web, pid, row["id"]).status_code == 200
    if link == "queue":
        refuse_link_queue(web, monkeypatch)
    answer(web, sent, text + HUB_BLOCK, linkedIssues=[])
    if isinstance(link, int):
        assert hub_job(web, status=link, body={"message": "нет"})["purpose"] == "defect_link"
    fresh = db.hub_defect(row["id"])
    view = hd.view(fresh)
    assert fresh["state"] == state and words in view["text"], (fresh["state"], view["text"])
    assert "Отличается" not in view["text"] and view["differs"] == view["diff"] == ""
    assert not {"composition", "confirmation"} & set(json.loads(fresh["verify_json"]))
    card = web.client.get(f"/projects/{pid}/defects/{row['id']}").text
    assert "Отличается" not in card and "+++ Прочитано в Hub" not in card


def test_matching_content_drops_the_earlier_difference(web):
    _pid, row, sent = sent_defect(web)
    db = web.app.state.db
    saved = dumps({"page": 1, "confirmation": {"op_id": 1, "parts": ["block"], "diff": "прежнее"}})
    fresh = db.hub_defect(row["id"])
    assert json.loads(hd._with_difference(db, fresh, {"id": 2}, {**sent, "id": 555}, saved)) == {"page": 1}
    other = json.loads(hd._with_difference(db, fresh, {"id": 2}, {**sent, "id": 555, "summary": "Иной"}, saved))
    assert other["confirmation"]["op_id"] == 2 and other["confirmation"]["parts"] == ["summary"]


def test_push_verification_with_two_different_blocks_names_the_block(web):
    """Тот же случай у «Сверить» после «Push в Hub»: исход неизвестен, а что не совпало – названо."""
    pid, row, _url = sca_ready(web)
    db = web.app.state.db
    base = push_base(row)
    to_preview(web, pid, row, base)
    assert put_click(web, pid, row).status_code == 200
    read_job(web, base)
    deliver(web, take(web), 0, text="", error="исполнитель прервал запрос")
    assert phase(db, row["id"]) == "unknown" and hd.view(db.hub_defect(row["id"]))["differs"] == ""
    assert act(web, pid, row["id"], "update-verify").status_code == 200
    seen = sent_body(db, row["id"], links=((73001, "SCA_S"), (73002, "SCA_S")))
    seen["description"] += SCA_BLOCK.replace("73002", "73009")
    read_job(web, seen)
    assert phase(db, row["id"]) == "unknown", note(db, row["id"])
    view = hd.view(db.hub_defect(row["id"]))
    words = "Отличается только служебный блок Hub: заголовок и текст команды совпали."
    assert view["differs"] == words and words in view["text"] and "73009" in view["diff"]


def test_changed_title_with_two_rewritten_blocks_is_not_confirmed(web):
    _pid, row, sent = sent_defect(web)
    answer(web, sent, sent["description"][:-len(SENT_BLOCK)] + HUB_BLOCK + HUB_BLOCK, summary=sent["summary"] + " иной")
    fresh = web.app.state.db.hub_defect(row["id"])
    assert fresh["state"] == "unconfirmed"
    found = json.loads(fresh["verify_json"])["confirmation"]
    assert found["parts"] == ["summary"], "повтор блока допустим и причиной не назван"
    assert "служебный блок" not in found["diff"] and "2.8.1" not in found["diff"]


def test_changed_boundary_of_the_first_block_is_named(web):
    """Hub убрал двоеточие в заголовке отправленного блока и дописал исходную заготовку: различие одно, повтор в него не входит."""
    _pid, row, sent = sent_defect(web)
    answer(web, sent, sent["description"][:-len(SENT_BLOCK)] + HUB_BLOCK.replace(*BOUNDARY) + HUB_BLOCK)
    fresh = web.app.state.db.hub_defect(row["id"])
    found = json.loads(fresh["verify_json"])["confirmation"]
    assert fresh["state"] == "unconfirmed" and found["parts"] == ["description"]
    changed = [x for x in found["diff"].split("\n") if x[:1] in "+-" and x[:3] not in ("+++", "---")]
    assert changed == ["-Информация об объекте сканирования:", "+Информация об объекте сканирования"]


@pytest.mark.parametrize("change, parts", [
    (lambda t, a, b: t.replace(FIX, "Удалить проверку.") + a + b, ["text"]),
    (lambda t, a, b: t.replace(FIX, "Удалить проверку.") + a.replace(*BLOCK) + b, ["text", "block"]),
    (lambda t, a, b: t + a.replace(*BLOCK) + b, ["block"]),
    (lambda t, a, b: t + a + b + b, ["block"]),
    (lambda t, a, b: t.replace(FIX, "Удалить проверку.") + b, ["text"]),
    # граница отправленного блока изменена, следом – верный повтор
    (lambda t, a, b: t + a.replace(*BOUNDARY) + b, ["description"]),
    (lambda t, a, b: t.replace(FIX, "Удалить проверку.") + a.replace(*BOUNDARY) + b, ["description"]),
    (lambda t, a, b: t + a.replace(*BOUNDARY).replace(*BLOCK) + b, ["description"]),
    # блок один и верный, а выше него – лишние строки: это правка текста, а не остаток блока
    (lambda t, a, b: t + "<p>Лишняя строка</p>" + b, ["text"]),
    (lambda t, a, b: t + "<p>Сводка по уязвимостям:</p>" + b, ["text"]),
])
def test_repeated_block_is_not_a_difference(change, parts):
    text = SENT["description"][:-len(SENT_BLOCK)] + f"<p>{FIX}</p>"
    sent = {**SENT, "description": text + SENT_BLOCK}
    found = hd.content_difference(sent, {**sent, "description": change(text, HUB_BLOCK, HUB_BLOCK)}, SENT_BLOCK)
    assert found["parts"] == parts


def changed_lines(found: dict) -> list:
    """Строки «-» и «+» различий, как их видит оператор."""
    return [line for line in found["diff"].split("\n") if line[:1] in "+-" and line[:3] not in ("---", "+++")]


OLD_BOUNDARY, NEW_BOUNDARY = "-Информация об объекте сканирования:", "+Информация об объекте сканирования"
NO_START_RU = "Отличается: описание (начало служебного блока Hub не найдено)."
NO_START_EN = "What differs: description (the start of the Hub service block was not found)."


# причина: требование изменилось – без строки границы начало служебного блока больше не угадывается (решение после ревью выпуска)
@pytest.mark.parametrize("change, expected", [
    (lambda t, b: t + b.replace(*BOUNDARY), [OLD_BOUNDARY, NEW_BOUNDARY]),
    (lambda t, b: t.replace(*TEXT) + b.replace(*BOUNDARY), ["-Вторая строка", OLD_BOUNDARY, "+Иная строка", NEW_BOUNDARY]),
    # следом дописан верный повтор: граница есть только в нём
    (lambda t, b: t.replace(*TEXT) + b.replace(*BOUNDARY) + b, ["-Вторая строка", OLD_BOUNDARY, "+Иная строка", NEW_BOUNDARY]),
    (lambda t, b: b.replace(*BOUNDARY), ["-Первая строка", "-Вторая строка", OLD_BOUNDARY, NEW_BOUNDARY]),
    # строка границы пропала целиком, осталась пустой, стала абзацем с другими словами
    (lambda t, b: t + b.split("</h3>", 1)[1], [OLD_BOUNDARY]),
    (lambda t, b: t + b.replace(OLD_BOUNDARY[1:], ""), [OLD_BOUNDARY]),
    (lambda t, b: t + b.replace("<h3>" + OLD_BOUNDARY[1:] + "</h3>", "<p>Объект</p>"), [OLD_BOUNDARY, "+Объект"]),
    # выше блока вставлены заголовки прежнего уровня, а заголовки блока подняты и переименованы
    (lambda t, b: t + "<h3>Решение команды</h3><h4>Меры</h4><p>Обновить компонент</p>"
     + b.replace("<h3>" + OLD_BOUNDARY[1:] + "</h3>", "<h2>Объект</h2>"),
     [OLD_BOUNDARY, "+Решение команды", "+Меры", "+Обновить компонент", "+Объект"]),
])
def test_without_the_boundary_the_description_is_compared_as_a_whole(change, expected):
    """Строки границы нет или она в повторе: где текст команды, а где блок, приложение не решает и ни о том, ни о другом не судит."""
    text = SENT["description"][:-len(SENT_BLOCK)]
    found = hd.content_difference(SENT, {**SENT, "description": change(text, HUB_BLOCK)}, SENT_BLOCK)
    assert found["parts"] == ["description"] and changed_lines(found) == expected
    assert found["diff"].split("\n")[:2] == ["--- Отправлено: описание (начало служебного блока Hub не найдено)",
                                             "+++ Прочитано в Hub: описание (начало служебного блока Hub не найдено)"]
    assert hd.difference_text(found) == NO_START_RU
    with i18n.use("en"):
        assert hd.difference_text(found) == NO_START_EN
        assert hd.shown_difference(found).startswith("--- Sent: description (the start of the Hub service block was not found)\n")


@pytest.mark.parametrize("change, parts, expected", [
    # граница первого блока изменена или пропала: оставшаяся граница – второго, началом первого она не считается
    (lambda t, b: t + b.replace(*BOUNDARY) + b, ["description"], [OLD_BOUNDARY, NEW_BOUNDARY]),
    (lambda t, b: t + b.split("</h3>", 1)[1] + b, ["description"], [OLD_BOUNDARY]),
    (lambda t, b: t.replace(*TEXT) + b.replace(*BOUNDARY) + b, ["description"],
     ["-Вторая строка", OLD_BOUNDARY, "+Иная строка", NEW_BOUNDARY]),
    (lambda t, b: b.replace(*BOUNDARY) + b, ["description"], ["-Первая строка", "-Вторая строка", OLD_BOUNDARY, NEW_BOUNDARY]),
    # текст команды и первая граница на месте: начало блока известно, изменён только он
    (lambda t, b: t + b + b.replace(*BOUNDARY), ["block"], [OLD_BOUNDARY, NEW_BOUNDARY]),
    # правлен текст, а граница прочитана одна: которая из двух, неизвестно
    (lambda t, b: t.replace(*TEXT) + b + b.replace(*BOUNDARY), ["description"],
     ["-Вторая строка", "+Иная строка", OLD_BOUNDARY, NEW_BOUNDARY]),
    # обе границы на месте: текст команды и блок называются отдельно
    (lambda t, b: t.replace(*TEXT) + b + b, ["text"], ["-Вторая строка", "+Иная строка"]),
])
@pytest.mark.parametrize("path", ["push", "create", "create and repeat"])
def test_changed_first_boundary_of_two_sent_blocks(path, change, parts, expected):
    """Отправлены два служебных блока (ADR-0137): «Push в Hub» и создание с такой заготовкой, в том числе дописанной Hub ещё раз."""
    text = SENT["description"][:-len(SENT_BLOCK)]
    twice = SENT_BLOCK + SENT_BLOCK
    sent = {**SENT, "description": text + twice}
    seen = {**sent, "description": change(text, HUB_BLOCK) + (HUB_BLOCK * 2 if path == "create and repeat" else "")}
    found = hd._sent_difference({"sent": sent}, seen) if path == "push" else hd.content_difference(sent, seen, twice)
    assert found["parts"] == parts and changed_lines(found) == expected


def test_changed_title_is_named_next_to_the_whole_description():
    found = hd.content_difference(SENT, {**SUMMARY, "description": SENT["description"].replace(*BOUNDARY)}, SENT_BLOCK)
    assert found["parts"] == ["summary", "description"]
    assert changed_lines(found) == ["-ID1 - Заголовок (SAST)", "+ID1 - Другой (SAST)", OLD_BOUNDARY, NEW_BOUNDARY]


@pytest.mark.parametrize("left, total, parts", [(2, 4, ["description"]), (1, 4, ["text"]), (2, 5, ["text"]), (3, 5, ["description"])])
def test_half_of_the_block_is_enough_to_recognize_it(left, total, parts):
    """Граница изменена и часть строк блока пропала: половина строк на месте – это блок, меньше – строки в тексте команды."""
    rows = [f"<p>Строка {n}</p>" for n in range(total)]
    block = "<p>Информация об объекте сканирования:</p>" + "".join(rows)
    seen = "<p>Текст</p>" + "".join(rows[:left]) + block
    found = hd.content_difference({"summary": "", "description": "<p>Текст</p>" + block}, {"summary": "", "description": seen}, block)
    assert found["parts"] == parts


def test_block_quoted_in_the_text_is_not_a_remainder_of_the_block():
    """В обосновании процитированы строки служебного блока, а блок в ответе один и верный: изменена только команда."""
    quote = "<br>".join(html.escape(line) for line in hd._reading_lines(HUB_BLOCK)[1:])
    text = f"<p>Цитата:<br>{quote}</p>"
    found = hd.content_difference({**SENT, "description": text + SENT_BLOCK},
                                  {**SENT, "description": text.replace("Цитата:", "Выдержка:") + HUB_BLOCK}, SENT_BLOCK)
    assert found["parts"] == ["text"] and "-Цитата:" in found["diff"].split("\n")


def test_blank_instead_of_the_text_is_a_text_difference():
    """Отправлен только текст, а прочитана одна заготовка Hub: её появление допустимо, пропажа текста – нет."""
    found = hd.content_difference({**SENT, "description": "<p>Текст</p>"}, {**SENT, "description": HUB_BLOCK}, SENT_BLOCK)
    assert found["parts"] == ["text"] and "-Текст" in found["diff"].split("\n")


@pytest.mark.parametrize("parts, words", [
    (["text"], "Отличается: текст команды."), (["block"], "Отличается: служебный блок Hub."), ([], "")])
@pytest.mark.parametrize("level", ["priority", "severity"])
def test_level_and_content_are_both_named(web, level, parts, words):
    """Не совпали и уровень, и содержимое: названо и показано то и другое."""
    pid, row, sent = sent_defect(web)
    text = sent["description"][:-len(SENT_BLOCK)]
    described = (text.replace(FIX, "Удалить проверку.") if "text" in parts else text) + (
        HUB_BLOCK.replace(*BLOCK) if "block" in parts else HUB_BLOCK)
    answer(web, sent, described, **{level: {"name": "Иной", "rank": 77}})
    fresh = web.app.state.db.hub_defect(row["id"])
    found = json.loads(fresh["verify_json"])["confirmation"]
    assert fresh["state"] == "unconfirmed" and found.get("parts", []) == parts
    assert found["diff"].startswith(f"{level}: отправлено") and "77" in found["diff"].split("\n")[0]
    assert "Приоритет или серьёзность не подтверждены чтением." in fresh["error"]
    assert ("Заголовок или описание не подтверждены чтением." in fresh["error"]) is bool(parts)
    assert ("+Рекомендация" in found["diff"] or "+1) Удалить проверку." in found["diff"]) is ("text" in parts)
    assert ("+" + CELLS in found["diff"]) is ("block" in parts)
    view = hd.view(fresh)
    assert view["differs"] == words and words in view["text"]
    assert not web.app.state.db.get_review(pid, "510001")["entered_hub"]


def test_two_blocks_with_another_level_name_only_the_level(web):
    _pid, row, sent = sent_defect(web)
    answer(web, sent, sent["description"][:-len(SENT_BLOCK)] + HUB_BLOCK + HUB_BLOCK, priority={"name": "Иной", "rank": 77})
    fresh = web.app.state.db.hub_defect(row["id"])
    found = json.loads(fresh["verify_json"])["confirmation"]
    assert fresh["state"] == "unconfirmed" and "parts" not in found and found["diff"].count("\n") == 0
    assert fresh["error"] == "Приоритет или серьёзность не подтверждены чтением."


def test_blank_with_two_boundaries_appended_by_hub_is_found():
    """Граница повторяется в самой заготовке (ADR-0137): дописанный блок начинается с нужной по счёту границы."""
    twice = SENT_BLOCK + SENT_BLOCK.replace("2.8.1", "2.9.0")
    hub = HUB_BLOCK + HUB_BLOCK.replace("2.8.1", "2.9.0")
    described = "<p>Текст</p>" + hub + hub
    assert hd._appended_block_start(described, twice) == len("<p>Текст</p>") + len(hub)
    assert hd._appended_block_start("<p>Текст</p>" + HUB_BLOCK, twice) == -1
    # отправляли только текст (создание до 0.9.26.dev30): дописанный блок – единственный
    assert hd._appended_block_start("<p>Текст</p>" + HUB_BLOCK, SENT_BLOCK) == len("<p>Текст</p>")
    assert hd._appended_block_start(described, "<p>Заготовка без границы</p>") == -1


# ============================================================================ 108: что именно отличается

SENT = {"summary": "ID1 - Заголовок (SAST)", "description": "<p>Первая строка<br>Вторая строка</p>" + SENT_BLOCK}
SUMMARY = {"summary": "ID1 - Другой (SAST)"}
TEXT = ("Вторая строка", "Иная строка")


def observed(*parts: str) -> dict:
    text = SENT["description"][:-len(SENT_BLOCK)]
    return {"summary": SUMMARY["summary"] if "summary" in parts else SENT["summary"],
            "description": (text.replace(*TEXT) if "text" in parts else text)
            + (HUB_BLOCK.replace(*BLOCK) if "block" in parts else HUB_BLOCK)}


CELLS = "1 (https://hub.example.org/issues/SCA_S/1) | pkg:npm/lib | 2.8.2"
LINES = {"summary": ["--- Отправлено: заголовок", "+++ Прочитано в Hub: заголовок", "-ID1 - Заголовок (SAST)", "+ID1 - Другой (SAST)"],
         "text": ["--- Отправлено: текст команды", "+++ Прочитано в Hub: текст команды", "-Вторая строка", "+Иная строка"],
         "block": ["--- Отправлено: служебный блок Hub", "+++ Прочитано в Hub: служебный блок Hub", "+" + CELLS]}
NAMES = {"summary": "заголовок", "text": "текст команды", "block": "служебный блок Hub"}


@pytest.mark.parametrize("parts", [
    ["summary"], ["text"], ["block"], ["summary", "text"], ["summary", "block"], ["text", "block"], ["summary", "text", "block"]])
def test_difference_names_every_combination(parts):
    assert not hd.update_content_new(observed(*parts), SENT)
    found = hd.content_difference(SENT, observed(*parts))
    assert found["parts"] == parts
    shown = found["diff"].split("\n")
    for part, lines in LINES.items():
        assert all((line in shown) is (part in parts) for line in lines), (part, shown)
    assert "<td>" not in found["diff"] and "<p>" not in found["diff"], "различия – текстом, без разметки"
    assert hd.difference_text(found) == ("Отличается только служебный блок Hub: заголовок и текст команды совпали."
                                         if parts == ["block"] else f"Отличается: {', '.join(NAMES[p] for p in parts)}.")


def test_difference_in_english():
    with i18n.use("en"):
        found = hd.content_difference(SENT, observed("text", "block"))
        assert hd.difference_text(found) == "What differs: team text, Hub service block."
        assert hd.difference_text({"parts": ["block"]}) == (
            "Only the Hub service block differs: the title and the team text match.")
        assert hd.difference_text({"parts": ["markup"]}) == "What differs: description formatting, the words are the same."
    assert hd.difference_text({}) == hd.difference_text(None) == hd.difference_text({"diff": "прежняя запись"}) == ""


def test_block_missing_or_same_words_in_other_layout():
    gone = hd.content_difference(SENT, {**SENT, "description": SENT["description"][:-len(SENT_BLOCK)]})
    assert gone["parts"] == ["description"] and "-Сводка по уязвимостям:" in gone["diff"].split("\n")
    listed = {**SENT, "description": "<ol><li>Мера</li></ol>"}
    plain = {**SENT, "description": "<p>1) Мера</p>"}
    assert not hd.update_content_new(listed, plain)
    assert hd.content_difference(plain, listed) == {"parts": ["markup"], "diff": ""}
    cells = "<h3>Информация об объекте сканирования:</h3><table><tr><td>{}</td></tr></table>"
    split = hd.content_difference({"summary": "", "description": cells.format("а | б")},
                                  {"summary": "", "description": cells.format("а</td><td>б")})
    assert split["parts"] == ["block"] and "[ячейка]" in split["diff"], "различие видно и там, где слова те же"


@pytest.mark.parametrize("base, seen, parts", [
    ("<p>Прежний текст</p>", observed(), None),  # текст правили, Hub переписал только разметку: слова подтверждены
    (SENT["description"], SENT, None),  # описание Hub оставлено как есть и прочитано байт в байт
    (SENT["description"], observed(), ["markup"]),  # как есть, а прочитано с другой разметкой – подтверждение побайтное
    (SENT["description"], observed("block"), ["block"]),
])
def test_push_difference_follows_the_confirmation_rule(base, seen, parts):
    """Отличаются только другие поля дефекта – части текста не называются."""
    assert hd._sent_difference({"sent": SENT, "base": {"description": base}}, seen).get("parts") == parts


def test_card_names_the_block_after_creation(web):
    pid, row, sent = sent_defect(web)
    answer(web, sent, sent["description"][:-len(SENT_BLOCK)] + HUB_BLOCK.replace(*BLOCK))
    card = web.client.get(f"/projects/{pid}/defects/{row['id']}").text
    section = card.split(f'id="defect-confirmation-diff-{row["id"]}"', 1)[1].split("</section>", 1)[0]
    assert "Отличается только служебный блок Hub: заголовок и текст команды совпали." in section
    assert "+" + CELLS in section and "&lt;td&gt;" not in section
    i18n.set_saved("en")
    assert "Only the Hub service block differs" in web.client.get(f"/projects/{pid}/defects/{row['id']}").text


def test_old_record_without_parts_is_shown_as_before(web):
    pid, row, sent = sent_defect(web)
    answer(web, sent, sent["description"][:-len(SENT_BLOCK)] + HUB_BLOCK.replace(*BLOCK))
    db = web.app.state.db
    saved = json.loads(db.hub_defect(row["id"])["verify_json"])
    saved["confirmation"] = {"op_id": saved["confirmation"]["op_id"], "sent": sent, "diff": "--- Отправлено\n+прежняя запись"}
    db.hub_defect_update(row["id"], verify_json=dumps(saved))
    card = web.client.get(f"/projects/{pid}/defects/{row['id']}").text
    assert "+прежняя запись" in card and "Отличается" not in card


@pytest.mark.parametrize("unknown", [False, True])
@pytest.mark.parametrize("parts", [["block"], ["summary", "text"]])
def test_push_names_what_differs(web, parts, unknown):
    """Подтверждающее чтение Push и «Сверить» после неизвестного исхода называют части и показывают их различия."""
    pid, row, _url = sca_ready(web)
    db = web.app.state.db
    links = ((73001, "SCA_S"), (73002, "SCA_S"))
    base = hub_body(links=links, summary=row["summary"], description="<p>Прежний текст</p>" + SCA_BLOCK)
    to_preview(web, pid, row, base)
    assert put_click(web, pid, row).status_code == 200
    read_job(web, base)
    put = take(web)
    assert put["method"] == "PUT", note(db, row["id"])
    seen = sent_body(db, row["id"], links=links)
    if "summary" in parts:
        seen["summary"] += " иной"
    if "text" in parts:
        seen["description"] = seen["description"].replace("нарушителю нарушить", "нарушителю исказить")
    if "block" in parts:
        seen["description"] = seen["description"].replace("<td>9.9.9</td>", "<td>5.5.5</td>")
    if unknown:
        deliver(web, put, 0, text="", error="исполнитель прервал запрос")
        assert phase(db, row["id"]) == "unknown", note(db, row["id"])
        assert act(web, pid, row["id"], "update-verify").status_code == 200
    else:
        deliver(web, put, 204, text="")
    read_job(web, seen)
    assert phase(db, row["id"]) == ("unclear" if unknown else "unconfirmed"), note(db, row["id"])
    words = hd.difference_text({"parts": parts})
    view = hd.view(db.hub_defect(row["id"]))
    assert view["differs"] == words and words in view["text"]
    assert ("+ID" in view["diff"]) is ("summary" in parts) and ("5.5.5" in view["diff"]) is ("block" in parts)
    card = web.client.get(f"/projects/{pid}/defects/{row['id']}").text
    assert f'id="defect-confirmation-diff-{row["id"]}"' in card and words in card
    # дефект, созданный из приложения: то же; различия, оставшиеся от создания, итог Push не заслоняют
    old = {"confirmation": {"op_id": 1, "parts": ["markup"], "diff": "различия создания"}}
    db.hub_defect_update(row["id"], origin="app", verify_json=dumps(old))
    fresh = db.hub_defect(row["id"])
    assert hd.view(fresh) | {"text": ""} == view | {"text": ""} and words in hd.view(fresh)["text"]
    db.hub_defect_update(row["id"], update_json="")
    assert hd.view(db.hub_defect(row["id"]))["diff"] == "различия создания", "без попытки Push – как раньше"


# причина: требование изменилось – после версии не должно быть ни одной цифры, раньше «потребует Java 17» было пояснением
@pytest.mark.parametrize("value", [
    "2.0 потребует Java 17", "2.0 requires Java 17", "2.0 requires Java 17 or 21", "2.0 (LTS) or 3", "2.0 и миграция 2 таблиц",
    "2.0 потребует Java версии 17", "2.0 потребует Java-17", "2.0 потребует JDK (17)", "2.0 закрывает CVE-2099-0001", "2.0 потребует ES2020",
    "2.0 - после миграции на Java 17", "2.0 вместе со Spring 5.3", "3 - 4", "3- 4", "2.0 LTS- 3", "2.0 LTS + 3", "2.0 LTS & 3",
    "2.0/3.0 LTS", "2.0,3.0 stable", "2.0/3.0 потребует миграции", "2.0 LTS … 3", "2.0 LTS \u2010 3", "2.0 LTS \u2212 3", "2.0 или 3.0", "2.0 to 3", "2.0 3", "2.0 (3)", "2.0, 3", "2.0/ 3", "2.0 ③"])
@pytest.mark.parametrize("line", ["Обновление demo до версии {}", "Update demo to version {}"])
def test_any_digit_after_the_version_leaves_it_unread(line, value):
    """Цифра после версии может быть второй версией: блок прежний, рядом с годной строкой – тоже, оператор предупреждён."""
    wrong = line.format(value)
    for text in (wrong, f"{wrong}\n{UPDATE}", f"{UPDATE}\n{wrong}"):
        for ready in (True, False):
            assert hbv.for_defect("SCA", SCA_BLOCK, decision(ready=ready), text) == hbv.Retarget(SCA_BLOCK, notes=(UNREAD_RU,))
    # та же фраза о чужом компоненте на решение не влияет
    foreign = wrong.replace("demo", "other")
    assert hbv.for_defect("SCA", SCA_BLOCK, decision(), f"{foreign}\n{UPDATE}") == hbv.for_defect("SCA", SCA_BLOCK, decision(), UPDATE)


BULLETIN = "Обновление lib до версии 1.0 требует переноса базы."


@pytest.mark.parametrize("head", ["<p><strong>{}</strong></p>\n<p>", "<h4>{}:</h4><p>", "<p>{}<br>"])
@pytest.mark.parametrize("names", [("Описание", "Объяснение", "Рекомендации"), ("Description", "Explanation", "Recommendations")])
@pytest.mark.parametrize("text", [BULLETIN, "Версия исправления: 1.0 и перенос базы",
                                  "<b>Рекомендации</b> производителя изменились.<br>" + BULLETIN,
                                  'Read <a href="https://example.org/r">Recommendations</a><br>' + BULLETIN,
                                  "См. раздел <b>Рекомендации</b> производителя.<br>" + BULLETIN,
                                  'See <a href="https://example.org/r">Recommendations</a> of the vendor.<br>' + BULLETIN, "Обновление lib до версии 1.0<br>Второй абзац"])
def test_bulletin_text_of_the_block_is_not_a_version_form(head, names, text):
    """Фраза бюллетеня начинается как форма Hub: меняются только сводка и рекомендация, в «Описании» и «Объяснении» – ничего. У
    второй находки в том же блоке – то же."""
    description, explanation, advice = (head.format(name) for name in names)
    detail = (f"{description}{text}</p>\n{explanation}{text}</p>\n<table><tr><th>Версия исправления</th><td>1.0</td></tr></table>"
              f"{advice}Обновление demo до версии {{0}}</p>\n<p><strong>Источники</strong></p>\n<p>https://example.org/1.0</p>")
    block = ("<h3>Информация об объекте сканирования:</h3><table><tr><th>Описание</th><th>Версия исправления</th></tr>"
             f"<tr><td>demo</td><td>{{0}}</td></tr></table><p>Версия исправления: {{0}}</p>{detail}<p>----------</p>{detail}")
    got = hbv.retarget(block.replace("{0}", "1.0"), "2.0")
    assert got == hbv.Retarget(block.replace("{0}", "2.0"), "2.0", ("1.0",), 4)
    assert hbv.masked(block.replace("{0}", "1.0")) == hbv.masked(got.block)


def test_second_block_after_a_bulletin_is_not_the_bulletin():
    """В первом блоке после «Описания» разделов нет, а Hub дописал второй блок: его сводка – снова форма."""
    paragraphs = ("<p>Информация об объекте сканирования:</p><p>Версия исправления: 2.8.1</p><p><strong>Описание</strong></p><p>Уязвимость.</p>")
    for block in (paragraphs, paragraphs.replace("<p>И", "<div>И").replace(":</p>", ":</div>")):
        assert hbv.retarget(block * 2, "9.9") == hbv.Retarget(block.replace("2.8.1", "9.9") * 2, "9.9", ("2.8.1",), 2)
    for block in (HUB_BLOCK, SENT_BLOCK):
        got = hbv.retarget(block + block, "9.9")
        assert got.places == 2 and got.block == block.replace("<td>2.8.1</td>", "<td>9.9</td>") * 2


@pytest.mark.parametrize("value", ["1.0 требует переноса базы.", "1.0, затем миграция", "1.0 requires a migration", "1.0 LTS", "1.0 или новее",
                                   "1.0 (CVE-2099-0001)", "1.0 (x64)", "1.0(RHEL8)", "1.0 CVE-2099-0001", "1.0 x64", "не указана",
                                   "1.0 64-bit", "1.0, 64-bit", "1.0 32-бит", "1.0, 32-бит", "1.0, x64", "1.0, x86_64",
                                   "1.0, 64-Bit", "1.0 1.5", "только 1.0", "кроме 1.0", "except 1.0", "отсутствует"])
def test_text_next_to_the_version_is_never_replaced(value):
    """Чей бы это ни был текст и где бы ни стоял: ничего не пропадает, оператор видит, какая строка не изменена."""
    for table in (f"<table><tr><th>Версия исправления</th><td>{value}</td></tr></table>",
                  f"<table><tr><th>ID</th><th>Версия исправления</th></tr><tr><td>1</td><td>{value}</td></tr></table>"):
        got = hbv.retarget(table, "2.0")
        assert got.block == table and got.places == 0 and value in got.notes[0] and hbv.masked(table) == table
    for line in (f"Обновление lib до версии {value}", f"Версия исправления: {value}"):
        block = (f"<section><header>Описание</header>Проблема.<p>{line}</p></section><p>Рекомендации</p><p>{line}</p>"
                 "<p>Обновление demo до версии 1.0</p>")
        got = hbv.retarget(block, "2.0")
        assert got.block == block.replace("demo до версии 1.0", "demo до версии 2.0") and got.places == 1
        assert len(got.notes) == 1 and value in got.notes[0]


FORMS = ["<p>Версия исправления: {}</p>", "<p>Обновление demo до версии {}</p>", "<table><tr><th>Версия исправления</th><td>{}</td></tr></table>",
         "<table><tr><th>ID</th><th>Версия исправления</th></tr><tr><td>1</td><td>{}</td></tr></table>"]


@pytest.mark.parametrize("value", ["1.0", "v1.0", "1.0, 1.5", "1.0,1.5", "1.0; 1.5", "1.0/1.5", "1.0 - 1.5", "RELEASE_1_0", "1.5.", "&gt;= 2.1", "&gt;=1.0, &lt;2.0",
                                   "1:1.0~rc1", "4.17.21+dfsg", "1.0 || 2.1", "latest", "1.x", ""])
@pytest.mark.parametrize("form", FORMS)
def test_versions_lists_and_bounds_are_replaced(form, value):
    got = hbv.retarget(form.format(value), "3.0")
    assert got.block == form.format("3.0") and got.places == 1 and got.notes == ()


@pytest.mark.parametrize("form", FORMS)
def test_bound_with_a_bare_sign_is_left_whole(form):
    """«>= 2.0» без экранирования: раньше в ячейке оставалось «>3.0»."""
    got = hbv.retarget(form.format(">= 2.0"), "3.0")
    assert got.block == form.format(">= 2.0") and got.places == 0 and ">= 2.0" in got.notes[0]


@pytest.mark.parametrize("values", [("1.0 LTS", "1.5"), ("1.5", "1.0 LTS")])
def test_row_after_a_kept_one_is_still_replaced(values):
    """Одна ячейка остаётся с пометкой, соседняя строка таблицы и абзац ниже меняются."""
    rows = "".join(f"<tr><td>1</td><td>{v}</td></tr>" for v in values)
    block = f"<table><tr><th>ID</th><th>Версия исправления</th></tr>{rows}</table>" + "".join(f"<p>Версия исправления: {v}</p>" for v in values)
    got = hbv.retarget(block, "3.0")
    assert got.block == block.replace("1.5", "3.0") and got.places == 2 and len(got.notes) == 1 and "1.0 LTS" in got.notes[0]
    assert hbv.masked(block) == hbv.masked(got.block)


@pytest.mark.timing
@pytest.mark.parametrize("part", ["1-", "1.", "1, ", "1 - ", "1~", ">= 1 ", "a_", "1/"])
def test_long_value_is_read_at_once(part):
    assert not within(2, lambda: hbv._replaceable(part * 4000 + "(x)"))


@pytest.mark.parametrize("tag", ["section", "article", "header", "footer", "div"])
@pytest.mark.parametrize("names", [("Описание", "Рекомендации"), ("Description", "Recommendations")])
def test_heading_in_any_block_tag_opens_and_closes_the_bulletin(tag, names):
    form = "Проблема.<p>Версия исправления: {}</p>"
    text = "".join(f"<{tag}>{name}</{tag}>{form.format(v)}" for name, v in zip(names, ("1.0", "{0}"), strict=True))
    assert hbv.retarget(text.replace("{0}", "1.0"), "2.0") == hbv.Retarget(text.replace("{0}", "2.0"), "2.0", ("1.0",), 1)


def test_bulletin_alone_has_no_version_places():
    text = f"<p><strong>Объяснение</strong></p><p>{BULLETIN}</p>"
    assert not hbv.has_version_places(text) and hbv.has_version_places(text.replace("Объяснение", "Рекомендации"))
    for plain in ("<p>Обновление demo до версии 1.0</p>", "<table><tr><th>Версия исправления</th><td>1.0</td></tr></table>"):
        assert hbv.retarget(plain, "2.0").block == plain.replace("1.0", "2.0"), "заголовков выше нет – форма, как раньше"


def test_built_block_keeps_the_explanation_of_the_bulletin():
    """Блок, собранный приложением из ответа Hub: объяснение остаётся слово в слово."""
    issue = {"id": "ID1", "title": "demo:1.0", "fixVersion": "1.5",
             "description": f"<h3>Description</h3><p>Текст</p><h3>Explanation</h3><p>{BULLETIN}</p>"}
    block = build_block("SCA", [{"issues": [issue]}])
    assert block.count(BULLETIN) == 1 and "до версии 1.5" in block
    got = hbv.retarget(block, "2.0").block
    assert got.count(BULLETIN) == 1 and got == block.replace("1.5", "2.0")


@pytest.mark.parametrize("empty", ["Обновление demo до версии", "Update demo to version",
                                   "Обновление demo до версии последней доступной"])
def test_unread_line_before_a_good_one_leaves_the_block(empty):
    """Порядок строк не важен: пустая строка своего компонента стоит первой – версия в блоке прежняя."""
    found = hbv.for_defect("SCA", SCA_BLOCK, decision(), f"{empty}\n{UPDATE}")
    assert (found.block, found.target, found.places) == (SCA_BLOCK, "", 0) and len(found.notes) == 1


HEADED = ("<h3>Информация об объекте сканирования:</h3><h3>Сводка по уязвимостям:</h3><p>Строка 1</p>"
          '<p><a href="https://hub.example.org/1">1</a></p>')


def test_line_like_the_block_above_an_unchanged_block_is_command_text():
    """Блок прочитан таким, как отправлен, а выше в текст добавлена строка, похожая на его строку: изменён текст."""
    blank = "<h3>Информация об объекте сканирования:</h3><p>Компонент: demo</p><p>Версия исправления: 1.0</p>"
    block = blank.replace("1.0", "2.0")
    found = hd.content_difference({"summary": "", "description": "<p>Текст</p>" + block},
                                  {"summary": "", "description": "<p>Текст</p><p>Компонент: demo</p>" + block}, blank)
    assert found["parts"] == ["text"] and "+Компонент: demo" in found["diff"].split("\n")


def test_block_of_one_boundary_line_is_not_looked_for_in_the_text():
    """В заготовке одна строка границы: искать остаток блока в тексте команды не по чему, изменён только текст."""
    blank = "<h3>Информация об объекте сканирования:</h3>"
    found = hd.content_difference({"summary": "", "description": "<p>Текст</p>" + blank},
                                  {"summary": "", "description": "<p>Иной текст</p>" + blank}, blank)
    assert found["parts"] == ["text"]


@pytest.mark.parametrize("line", ["Строка 1", "Строка изменена"])
@pytest.mark.parametrize("title", ["Информация об объекте сканирования", "Объект"])
def test_boundary_of_a_changed_second_block_is_not_the_start_of_the_first(title, line):
    """Граница первого блока изменена, а во втором, дописанном, – другая ссылка: граница второго началом первого не считается."""
    first = HEADED.replace("Информация об объекте сканирования:", title).replace("Строка 1", line)
    second = HEADED.replace("example.org/1", "example.org/2")
    found = hd.content_difference({"summary": "", "description": "<p>Текст</p>" + HEADED},
                                  {"summary": "", "description": "<p>Текст</p>" + first + second}, HEADED)
    assert found["parts"] == ["description"]
    assert f"+{title}" in found["diff"].split("\n")


# ============================================================================ ревью выпуска: сверка блока, сравнение, версия

ROWS = ("<h3>Информация об объекте сканирования:</h3><table><tr><td>Альфа</td><td>2</td></tr><tr><td>Бета</td></tr></table>"
        "<table><tr><td>Гамма</td><td></td></tr></table><p>Архив 1 KB</p>")
HUB_ROWS = ("<h3>Информация об объекте сканирования:</h3>\n<table><tbody><tr>\n<td><p>Альфа</p></td>\n<td>2</td></tr>\n<tr></tr><tr><td>Бета</td>"
            "</tr></tbody></table><table><thead><tr><th>Гамма</th><td>&nbsp;</td></tr></thead></table><p>Архив 1&nbsp;KB</p>")


def rows_defect(block: str) -> dict:
    return {"summary": "ID1", "description": "<p>Текст</p>" + block}


def test_table_rows_rewritten_by_hub_are_the_same_block():
    """Hub добавил tbody, абзац в ячейке, пустую строку без ячеек и неразрывный пробел: значения стоят в прежних строках."""
    assert hd.block_start("<p>Текст</p>" + HUB_ROWS, ROWS) == -1, "каноническая форма такую переработку не покрывает"
    assert hd.update_content_new(rows_defect(HUB_ROWS), rows_defect(ROWS))
    assert hd._appended_block_start("<p>Текст</p>" + HUB_ROWS, ROWS) == len("<p>Текст</p>")
    # таблицы без <tr>: строку Hub дописывает сам, в том числе во второй таблице
    bare = ROWS.replace("</tr><tr>", "").replace("<tr>", "").replace("</tr>", "")
    dressed = HUB_ROWS.replace("</tr>\n<tr></tr><tr>", "")
    assert hd.update_content_new(rows_defect(dressed), rows_defect(bare))


def test_rows_added_to_each_part_of_a_table_are_the_same_block():
    """Ячейки без <tr> в заголовке и теле таблицы: Hub дописывает строку в каждой части."""
    bare = ("<h3>Информация об объекте сканирования:</h3><table><thead><th>Название</th></thead><tbody><td>demo</td></tbody>"
            "<tfoot><td>итог</td></tfoot></table>")
    dressed = bare
    for part in ("thead", "tbody", "tfoot"):
        dressed = dressed.replace(f"<{part}>", f"<{part}><tr>").replace(f"</{part}>", f"</tr></{part}>")
    assert hd.update_content_new(rows_defect(dressed), rows_defect(bare))
    joined = dressed.replace("</tr></thead><tbody><tr>", "")  # заголовок и тело стали одной строкой
    assert not hd.update_content_new(rows_defect(joined), rows_defect(bare))


@pytest.mark.parametrize("moved", [
    HUB_ROWS.replace("\n<td>2</td></tr>\n<tr></tr><tr>", "</tr><tr><td>2</td>"),  # «2» перешла из строки «Альфа» в строку «Бета»
    HUB_ROWS.replace("</tr>\n<tr></tr><tr>", ""),  # две строки стали одной
    HUB_ROWS.replace("<td>2</td></tr>", "</tr><tr><td>2</td></tr>"),  # одна строка стала двумя
])
def test_cell_moved_to_another_row_is_not_confirmed(moved):
    """Значения и их порядок те же, а строка таблицы другая: содержание блока изменилось."""
    assert moved != HUB_ROWS
    assert not hd.update_content_new(rows_defect(moved), rows_defect(ROWS))
    assert hd._appended_block_start("<p>Текст</p>" + moved, ROWS) == -1
    found = hd.content_difference(rows_defect(ROWS), rows_defect(moved))
    assert found["parts"] == ["block"] and [x for x in found["diff"].split("\n") if x[:1] in "+-" and x[:3] not in ("+++", "---")]


def test_moved_cell_is_shown_when_the_lines_read_the_same():
    """Каждая ячейка с абзацем внутри читается своей строкой: перенос между строками таблицы виден по пометкам – и в итоге
    записи, и в предпросмотре Pull."""
    block = "<h3>Информация об объекте сканирования:</h3><table><tr><td><p>А</p></td><td><p>2</p></td></tr><tr><td><p>Б</p></td></tr></table>"
    moved = block.replace("<td><p>2</p></td></tr><tr>", "</tr><tr><td><p>2</p></td>")
    found = hd.content_difference(rows_defect(block), rows_defect(moved))
    assert found["parts"] == ["block"]
    assert [x for x in found["diff"].split("\n") if x[:1] in "+-"][2:] == ["+[строка]", "-[строка]"]
    row = {"confirmed_object_json": dumps(rows_defect(block))}
    assert hd._block_diff(row, rows_defect(block.replace("<tr>", "<tr class='x'>"))) == []
    assert sorted(hd._block_diff(row, rows_defect(moved))) == ["+ [строка]", "− [строка]"]


def test_blank_with_two_boundaries_is_found_inside_containers():
    """В заготовке две границы, Hub обернул каждую копию в div: дописанная копия – последний div, а не оба."""
    twice = SENT_BLOCK + SENT_BLOCK.replace("2.8.1", "2.9.0")
    hub = "<div>" + HUB_BLOCK + HUB_BLOCK.replace("2.8.1", "2.9.0") + "</div>"
    start = len("<p>Текст</p>") + len(hub)
    assert hd._appended_block_start("<p>Текст</p>" + hub + hub, twice) == start
    # своя обёртка у каждой границы, контейнер без границы ниже неё
    apart = f"<div>{HUB_BLOCK}</div><div>{HUB_BLOCK.replace('2.8.1', '2.9.0')}</div>"
    assert hd._appended_block_start("<p>Текст</p>" + hub + apart, twice) == start
    assert hd._appended_block_start("<p>Текст</p>" + hub + hub.replace("SCA_S/1", "SCA_S/2"), twice) == -1
    assert hd._appended_block_start("<p>Текст</p>" + hub + "<p>Лишнее</p>", twice) == -1
    # границ в хвосте больше, чем в заготовке: последний div – не она
    assert hd._appended_block_start("<p>Текст</p>" + hub + hub, SENT_BLOCK) == -1


@pytest.mark.parametrize("change, confirmed", [(("SCA_S/1", "SCA_S/1"), True), (("SCA_S/1", "SCA_S/2"), False)])
def test_creation_with_the_repeated_blank_in_containers_is_confirmed(change, confirmed):
    twice = SENT_BLOCK + SENT_BLOCK.replace("2.8.1", "2.9.0")
    hub = "<div>" + HUB_BLOCK + HUB_BLOCK.replace("2.8.1", "2.9.0") + "</div>"
    sent = {"summary": "ID1", "description": "<p>Текст</p>" + twice}

    class Queue:
        def hub_op(self, _id):
            return {"request_json": dumps({"body": sent})}

    row = {"create_op_id": 1, "blank_json": dumps({"description": twice})}
    seen = {"summary": "ID1", "description": "<p>Текст</p>" + hub + hub.replace(*change)}
    assert hd._blank_appended_twice(Queue(), row, seen) is confirmed


@pytest.mark.parametrize("unknown, state", [(False, "unconfirmed"), (True, "unclear")])
def test_push_with_another_field_does_not_say_only_the_block(web, unknown, state):
    """Чтение вернуло другой служебный блок и другой приоритет: названы оба отличия, слова «только» нет."""
    pid, row, _url = sca_ready(web)
    db = web.app.state.db
    base = push_base(row)
    to_preview(web, pid, row, base)
    assert put_click(web, pid, row).status_code == 200
    read_job(web, base)
    put = take(web)
    seen = sent_body(db, row["id"], links=((73001, "SCA_S"), (73002, "SCA_S")), priority={"name": "Low"})
    seen["description"] = seen["description"].replace("<td>9.9.9</td>", "<td>5.5.5</td>")
    if unknown:
        deliver(web, put, 0, text="", error="исполнитель прервал запрос")
        assert act(web, pid, row["id"], "update-verify").status_code == 200
    else:
        deliver(web, put, 204, text="")
    read_job(web, seen)
    assert phase(db, row["id"]) == state, note(db, row["id"])
    view = hd.view(db.hub_defect(row["id"]))
    assert "priority" in view["text"] and view["text"].endswith("Отличается: служебный блок Hub.")
    assert view["differs"] == "Отличается: служебный блок Hub." and "5.5.5" in view["diff"]


@pytest.mark.parametrize("link, state", [(400, "mismatch"), (503, "unknown")])
def test_difference_saved_before_the_link_does_not_outlive_it(web, link, state):
    """Строка прежней сборки: привязка уже шла, а различие прежнего чтения осталось в записи. После отказа и обрыва привязки
    карточка говорит только о ней."""
    pid, row, sent = sent_defect(web)
    db = web.app.state.db
    text = sent["description"][:-len(SENT_BLOCK)]
    answer(web, sent, text + HUB_BLOCK, linkedIssues=[])
    assert db.hub_defect(row["id"])["state"] == "linking"
    db.hub_defect_update(row["id"], verify_json=dumps(
        {"page": 1, "confirmation": {"op_id": 1, "sent": sent, "diff": "--- Отправлено\n+++ Прочитано в Hub\n-прежняя\n+иная"}}))
    assert hub_job(web, status=link, body={"message": "нет"})["purpose"] == "defect_link"
    fresh = db.hub_defect(row["id"])
    assert fresh["state"] == state and hd.view(fresh)["diff"] == ""
    assert json.loads(fresh["verify_json"]) == {"page": 1}
    assert "-прежняя" not in web.client.get(f"/projects/{pid}/defects/{row['id']}").text


@pytest.mark.parametrize("refused", [False, True])
def test_difference_saved_before_the_link_does_not_outlive_a_successful_one(web, monkeypatch, refused):
    """Привязка прошла, следующее чтение поставлено или очередь его не приняла: прежнего различия в карточке нет."""
    pid, row, sent = sent_defect(web)
    db = web.app.state.db
    answer(web, sent, sent["description"][:-len(SENT_BLOCK)] + HUB_BLOCK, linkedIssues=[])
    db.hub_defect_update(row["id"], verify_json=dumps(
        {"page": 1, "confirmation": {"op_id": 1, "sent": sent, "diff": "--- Отправлено\n+++ Прочитано в Hub\n-прежняя\n+иная"}}))
    if refused:
        def full(*a, **k):
            raise ValueError("очередь занята")
        monkeypatch.setattr(db, "hub_defect_advance", full)
    assert hub_job(web, status=204, body=None)["purpose"] == "defect_link"
    fresh = db.hub_defect(row["id"])
    assert fresh["state"] == ("unknown" if refused else "created") and hd.view(fresh)["diff"] == ""
    assert json.loads(fresh["verify_json"]) == {"page": 1}


# «Отправлено» и «Прочитано в Hub» внутри описания – слова оператора, а не подписи
SAVED_RU = ("priority: отправлено {\"name\": \"High\"}, прочитано {\"name\": \"Low\"}\npriorityId: отправлено 2, прочитано 5\n"
            "--- Отправлено: текст команды\n+++ Прочитано в Hub: текст команды\n@@ -1 +1 @@\n-Отправлено: заголовок\n+Прочитано в Hub: заголовок\n-[cell]\n+[ячейка]\n"
            "--- Отправлено: служебный блок Hub\n+++ Прочитано в Hub: служебный блок Hub\n@@ -1,3 +1,3 @@\n [строка]\n-[ячейка]\n+А [ячейка]")
SAVED_EN = ("priority: sent {\"name\": \"High\"}, read {\"name\": \"Low\"}\npriorityId: sent 2, read 5\n"
            "--- Sent: team text\n+++ Read in Hub: team text\n@@ -1 +1 @@\n-Отправлено: заголовок\n+Прочитано в Hub: заголовок\n-[cell]\n+[ячейка]\n"
            "--- Sent: Hub service block\n+++ Read in Hub: Hub service block\n@@ -1,3 +1,3 @@\n [row]\n-[cell]\n+А [ячейка]")


@pytest.mark.parametrize("saved, ru, en", [
    (SAVED_RU, SAVED_RU, SAVED_EN), (SAVED_EN, SAVED_RU, SAVED_EN),
    # записи прежних сборок: подписи без названия части, исходная разметка, произвольный текст
    ("--- Отправлено\n+++ Прочитано в Hub\n@@ -1 +1 @@\n-а\n+б", "--- Отправлено\n+++ Прочитано в Hub\n@@ -1 +1 @@\n-а\n+б",
     "--- Sent\n+++ Read in Hub\n@@ -1 +1 @@\n-а\n+б"),
    ("--- Sent description\n+++ Hub description\n@@ -1 +1 @@\n-<p>а</p>\n+<p>б</p>",
     "--- Отправленное описание\n+++ Описание Hub\n@@ -1 +1 @@\n-<p>а</p>\n+<p>б</p>",
     "--- Sent description\n+++ Hub description\n@@ -1 +1 @@\n-<p>а</p>\n+<p>б</p>"),
    ("--- Отправлено\n+прежняя запись", "--- Отправлено\n+прежняя запись", "--- Отправлено\n+прежняя запись"), ("", "", ""),
], ids=["ru", "en", "dev41", "dev41-markup", "other", "empty"])
def test_saved_comparison_is_shown_in_the_current_language(saved, ru, en):
    """Подписи сравнения – на нынешнем языке, на каком бы оно ни было записано; строки описаний прежние."""
    assert hd.shown_difference({"diff": saved}) == ru
    with i18n.use("en"):
        assert hd.shown_difference({"diff": saved}) == en


def test_levels_of_the_saved_comparison_name_the_field_and_the_code():
    lines = hd.level_diffs({"priority": {"name": "High"}, "priorityId": 2}, {"priority": {"name": "Low"}, "priorityId": 5})
    assert lines == SAVED_RU.split("\n")[:2]


def test_card_shows_the_saved_comparison_in_the_other_language(web):
    pid, row, sent = sent_defect(web)
    answer(web, sent, sent["description"][:-len(SENT_BLOCK)] + HUB_BLOCK.replace(*BLOCK), priority={"name": "Иной", "rank": 77})
    page = f"/projects/{pid}/defects/{row['id']}"
    card = html.unescape(web.client.get(page).text)
    assert "--- Отправлено: служебный блок Hub\n+++ Прочитано в Hub: служебный блок Hub" in card and "priority: отправлено" in card
    i18n.set_saved("en")
    card = html.unescape(web.client.get(page).text)
    assert "--- Sent: Hub service block\n+++ Read in Hub: Hub service block" in card and "priority: sent" in card
    assert "+" + CELLS in card and "Отправлено" not in card and "отправлено" not in card


def test_push_comparison_is_shown_in_the_current_language():
    """То же у итога «Push в Hub» – у дефекта из приложения и у занесённого."""
    state = dumps({"phase": "unconfirmed", "content_difference": {"parts": ["text"], "diff": SAVED_RU}})
    with i18n.use("en"):
        for origin in ("app", "import"):
            row = {"state": "done", "origin": origin, "hub_defect_id": "777", "update_json": state}
            assert hd.view(row)["diff"] == SAVED_EN


@pytest.mark.parametrize("value", ["1,2", "2.0,3.0", "2.0;3.0", "2.0/3.0", "2.0|3.0", "2.0–3.0", "2.0\u20143", "2.0…3.0", "2.0..3.0", "2.0&3",
                                   "2.0/latest LTS", "2.0,x и новее", "2.0+", "«2.0»", "последней", "последней доступной", "latest stable"])
@pytest.mark.parametrize("line", ["Обновление demo до версии {}", "Update demo to version {}"])
def test_anything_but_one_plain_word_is_not_a_target(line, value):
    """Версия – одно слово из знаков версии. Всё остальное не распознано: блок прежний, оператор предупреждён."""
    wrong = line.format(value)
    for text in (wrong, f"{wrong}\n{UPDATE}", f"{UPDATE}\n{wrong}"):
        for ready in (True, False):
            assert hbv.for_defect("SCA", SCA_BLOCK, decision(ready=ready), text) == hbv.Retarget(SCA_BLOCK, notes=(UNREAD_RU,))


@pytest.mark.parametrize("value", ["2", "v2.0", "2.x", "1:2.0~rc1", "4.17.21+dfsg+~cs8.31.198", "1!2.0.post1", "2.0^20260101", "2.0-SNAPSHOT",
                                   "1.0.0-20260101-abcdef", "RELEASE_1_0", "r09", "2.0_1", "3.0-1", "1.2.3+build", "2:1.0", "latest"])
def test_one_word_of_version_signs_is_the_version(value):
    text = f"Обновление demo до версии {value}."
    got = hbv.for_defect("SCA", SCA_BLOCK, decision(value), text)
    assert got.target == value and got.places == 3 and got.notes == ()


def to_own_set(db, pid: int, hub_ids: list[str], **default) -> None:
    """Находки и текст их набора переходят из набора 0 в набор 1; у набора 0 остаётся такой же текст с полями default."""
    ref = db.sca_snapshot(pid, hub_ids[0]).input_ref
    with db._tx() as c:
        for hub_id in hub_ids:
            c.execute("INSERT INTO sca_set_members(project_id, hub_id, input_ref, set_no, updated_at) VALUES (?, ?, ?, 1, '2026-12-22')"
                      " ON CONFLICT (project_id, hub_id) DO UPDATE SET set_no = 1", (pid, hub_id, ref))
        c.execute("UPDATE sca_package_texts SET set_no = 1 WHERE project_id = ? AND input_ref = ?", (pid, ref))
        text = dict(c.execute("SELECT * FROM sca_package_texts WHERE project_id = ? AND input_ref = ?", (pid, ref)).fetchone())
        text.update(set_no=0, **default)
        c.execute(f"INSERT INTO sca_package_texts({', '.join(text)}) VALUES ({', '.join('?' * len(text))})", tuple(text.values()))
    snap = db.sca_snapshot(pid, hub_ids[0])
    assert snap.package_text(0)["target_basis"] == default["target_basis"] != snap.package_text(1)["target_basis"]


def test_block_of_the_second_set_follows_its_own_version(web):
    """У набора 0 «Исправленной версии нет», находки стоят в наборе 1 с версией 9.9.9: блок создания и Push – с ней."""
    from test_hub_defects import cancel
    pid, row, _target = sca_preview(web)
    db = web.app.state.db
    to_own_set(db, pid, ["73001", "73002"], target_basis="no_fix", target_version="")
    assert cancel(web, pid, row["id"]).status_code == 200
    url = f"/projects/{pid}/sca/findings/{db.get_finding_by_hub_id(pid, '73001')['id']}"
    assert blank(web, url).status_code == 200
    hub_job(web, body={**BLANK, "description": SCA_BLOCK, "linkedIssues": LINKS})
    fresh = max(db.hub_defects(pid), key=lambda r: r["id"])
    assert fresh["state"] == "preview" and fresh["id"] != row["id"], fresh["error"]
    assert create(web, pid, fresh["id"]).status_code == 200
    assert hub_job(web, body={"id": 777})["body"]["description"].endswith(SCA_BLOCK_999)


def test_push_of_the_second_set_follows_its_own_version(web):
    pid, row, _url = sca_ready(web)
    db = web.app.state.db
    to_own_set(db, pid, ["73001", "73002"], target_basis="no_fix", target_version="")
    to_preview(web, pid, row, push_base(row))
    state = hd.update_state(db.hub_defect(row["id"]))
    assert state["phase"] == "preview" and state["block"] == SCA_BLOCK_999, note(db, row["id"])
    assert not [w for w in state["warnings"] if "исправленной версии нет" in w]


def test_second_set_without_a_fix_keeps_the_block(web, monkeypatch):
    """Наоборот: версия – у набора 0, а у набора 1 её нет. Строка своего компонента в «Объяснении» блок не меняет."""
    from test_hub_defects import cancel
    line = "Обновление example-parser до версии 3.0"
    pid, row = no_fix_preview(web, monkeypatch, explanation=line)
    db = web.app.state.db
    to_own_set(db, pid, ["73002"], target_basis="manual", target_version="3.0")
    assert cancel(web, pid, row["id"]).status_code == 200
    url = f"/projects/{pid}/sca/findings/{db.get_finding_by_hub_id(pid, '73002')['id']}"
    assert blank(web, url).status_code == 200
    hub_job(web, body={**BLANK, "description": SCA_BLOCK, "linkedIssues": [LINKS[1]]})
    fresh = max(db.hub_defects(pid), key=lambda r: r["id"])
    assert fresh["state"] == "preview" and fresh["id"] != row["id"] and line in fresh["command_text"], fresh["error"]
    assert create(web, pid, fresh["id"]).status_code == 200
    job = hub_job(web, body={"id": 777})
    assert job["body"]["description"].endswith(SCA_BLOCK)
    # тот же набор в «Push в Hub»
    observed = {**hub_body(links=((73002, "SCA_S"),)), **job["body"], "id": 777, "linkedIssues": [LINKS[1]]}
    hub_job(web, body=observed, raw=True)
    done = db.hub_defect(fresh["id"])
    assert done["state"] == "done", done["error"]
    db.hub_defect_update(done["id"], draft_command_text=done["draft_command_text"].replace("Ограничить доступ.", "Закрыть доступ."))
    to_preview(web, pid, done, observed)
    state = hd.update_state(db.hub_defect(done["id"]))
    assert state["phase"] == "preview" and state["block"] == SCA_BLOCK, note(db, done["id"])
    assert [w for w in state["warnings"] if "исправленной версии нет" in w]


def test_push_finds_the_line_with_the_name_from_the_export(web):
    """Текст собран до того, как Hub сообщил имя пакета: своя строка узнаётся по имени из выгрузки, версия идёт в блок."""
    from test_sca import sca_text_ready
    from test_sca_package_decision import UPD, post_package
    pid, row, url = sca_ready(web)
    db = web.app.state.db
    assert OWN in row["draft_command_text"]
    with db._tx() as c:
        c.execute("UPDATE findings SET pkg_ecosystem = 'maven', pkg_name = 'org.example:full-parser', pkg_source = 'hub', pkg_note = '',"
                  " pkg_scope = 'h|7' WHERE project_id = ? AND hub_id IN ('73001', '73002')", (pid,))
    # решение и текст набора – уже под новым именем, черновик дефекта прежний
    assert post_package(web, pid, "73001", ["73001", "73002"], **UPD).status_code == 200
    sca_text_ready(web, url)
    to_preview(web, pid, row, push_base(row))
    state = hd.update_state(db.hub_defect(row["id"]))
    assert state["phase"] == "preview" and state["block"] == SCA_BLOCK_999, note(db, row["id"])
    now = Finding.from_dict(db.get_finding_by_hub_id(pid, "73001")["data"])
    assert "example-parser" not in (now.package_display_name, now.package_name) and now.component == "example-parser"
    assert not [w for w in state["warnings"] if "не распознана" in w]
