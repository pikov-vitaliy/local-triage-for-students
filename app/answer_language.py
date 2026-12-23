"""Язык ответа модели: совпадает ли он с языком интерфейса (бэклог 152).

Только пометка в карточке: вердикт не меняется, запрос не повторяется – у внешнего провайдера повтор платный.
Считается готовый вердикт – то, что показано; из исходного ответа берутся только ограды вокруг блоков кода."""
from __future__ import annotations

import re

from app.mask_display import shown_detail_fields
from app.models import Verdict
from app.prompts import with_fences

MIN_LETTERS = 40  # в коротком ответе («Да, строка 12») язык не определяется – пометки нет

# Код внутри текста – не язык ответа: блоки в ограде (незакрытый – до конца текста) и вставки в одинарных или двойных
# обратных кавычках, а среди слов – адреса, пути и имена (внутри есть точка, скобка, «_», «/», «$», «=» или цифра),
# имена вида findByName и сокращения из прописных букв (SQL, HTTP). Вставку закрывает такой же ряд кавычек, что её
# открыл: иначе две вставки прятали бы текст между ними
_CODE = re.compile(r"(`{3,}|~{3,}).*?(?:\1|\Z)|(?<!`)(`{1,2})(?!`)[^\n]*?(?<!`)\2(?!`)", re.S)
_CODE_WORD = re.compile(r"[_./\\$(){}\[\]<>=0-9]|[a-z][A-Z]|^[A-Z]{2,}$")
_EDGES = ".,;:!?()[]«»\"'–-"
_CYRILLIC = re.compile(r"[А-Яа-яЁё]")
_LATIN = re.compile(r"[A-Za-z]")


def narrative(verdict: Verdict) -> list[str]:
    """Тексты, где модель рассказывает карточке своими словами: итог и подробности разбора. Не берутся fix, «Что
    проверить», словарик и «какого кода не хватило» – в них код, имена и текст, составленный приложением, – и комментарий
    для Hub: он предлагается не всегда, а чистка снимает в нём кавычки с кода. Ограды блоков кода – на месте."""
    texts: list[str] = []
    for name in ("summary", *shown_detail_fields(verdict)):
        texts += with_fences((verdict.raw or {}).get(name), getattr(verdict, name))
    return texts


def other_language(verdict: Verdict | None, lang: str) -> bool:
    """Ответ не на языке интерфейса lang ("ru" или "en"): в рассказе модели без кода не меньше MIN_LETTERS букв и больше
    половины из них – другого алфавита. Граница: код, который модель не взяла ни в ограду, ни в кавычки, неотличим от
    текста – текстом он здесь и считается."""
    if verdict is None:
        return False
    # код убирается из каждого текста отдельно: незакрытый блок кончается вместе со своим пунктом
    words = (word.strip(_EDGES) for text in narrative(verdict) for word in _CODE.sub(" ", text).split())
    text = " ".join(word for word in words if not _CODE_WORD.search(word))
    cyrillic, latin = len(_CYRILLIC.findall(text)), len(_LATIN.findall(text))
    if cyrillic + latin < MIN_LETTERS:
        return False
    return (latin if lang == "ru" else cyrillic) * 2 > cyrillic + latin
