"""Пометка приложения об исходе запроса OSV в покрытии источников – на языке интерфейса при показе.

В базу и отчёты уходит прежний русский текст («по данным приложения: ответ OSV – error (…)»): по нему его узнают, и он
часть сохранённого ответа. Здесь – шаблоны этих примечаний (app/osv.py); тексты ошибок транспорта, которые в них
попадают, – у клиентов (run_errors.client_texts); совпадение с настоящими текстами сверяет tests/test_osv_note_shown.py. Собственный комментарий
модели слева от пометки не переводится.
"""

from __future__ import annotations

import re
import string
from typing import Any

from app import i18n
from app.i18n import N_
from app.run_errors import _pattern, client_texts, known_text

MARK = "по данным приложения: ответ OSV – "
TAIL_MIN = 12
NOTE_LIMIT = 300  # столько знаков примечания оставляет sca_research_net.apply_osv_outcome
SHOWN_MARK = N_("по данным приложения: ответ OSV – {status}")
SHOWN_MARK_NOTE = N_("по данным приложения: ответ OSV – {status} ({note})")
MAVEN_NOTE = N_("классификатор или тип артефакта отброшены: OSV ждёт groupId:artifactId")

NOTE_TEXTS = (
    MAVEN_NOTE,
    # запрос не делался
    N_("экосистема «{ecosystem}» в OSV не поддерживается – запрос не делался"),
    N_("нет имени или версии компонента – запрос не делался"),
    N_("координаты не разрешены (короткое имя без groupId): точный запрос OSV до разрешения идентичности не делался – "
       "пустой ответ по короткому имени ничего бы не доказывал"),
    # ответ не весь
    N_("показаны {n} из {total} уязвимостей"),
    N_("показаны {n} из {total} уязвимостей (остальные не помещаются в предел размера)"),
    N_("показаны только идентификаторы: подробности не помещаются в {n} знаков"),
    N_("записей с неверной структурой пропущено: {n}"),
    N_("у OSV есть продолжение ответа (next_page_token), показана первая страница"),
    # ответ не по формату
    N_("ответ OSV не по формату: {error}"),
    N_("ответ OSV – не объект JSON"),
    N_("в ответе OSV нет поля vulns"),
    N_("поле vulns ответа OSV – не список"),
    N_("все просмотренные записи ответа OSV не по формату ({n} из {total})"),
    N_("идентификатор первой записи длиннее предела {n} знаков"),
    N_("next_page_token – не строка"),
    # запрос не удался: сами ошибки – тексты клиента (run_errors.client_texts)
    N_("запрос OSV не удался: {error}"),
)


def _uncut(text: str) -> str:
    """Примечание, обрезанное на NOTE_LIMIT посреди постоянного хвоста известного шаблона или последней подстановки, – с
    дописанным хвостом: иначе шаблон его не узнает. Обрезано в другом месте – как есть."""
    if len(text) < NOTE_LIMIT:
        return text
    texts = (*NOTE_TEXTS, *client_texts())
    tails = [list(string.Formatter().parse(msgid))[-1][0] for msgid in texts]
    # сколько знаков хвоста уцелело; совпадение короче TAIL_MIN ничего не доказывает
    kept, tail = max(((n, tail) for tail in tails for n in range(TAIL_MIN, len(tail)) if text.endswith(tail[:n])),
                     default=(0, ""))
    # обрезана подстановка перед последней точкой («…: {hint}.»): не хватает одной точки
    if not kept and any(re.search(_pattern(msgid).pattern + r"\Z", text + ".", re.S)
                        for msgid, end in zip(texts, tails, strict=True) if end == "."):
        return text + "."
    return text + tail[kept:]


def _note(text: str) -> str:
    texts = (*NOTE_TEXTS, *client_texts())
    if text.startswith(MAVEN_NOTE + "; "):  # первая часть – своя, в остальной «; » бывает частью одной фразы
        return i18n._(MAVEN_NOTE) + "; " + known_text(text[len(MAVEN_NOTE) + 2:], texts)
    return known_text(text, texts)


def coverage_note(note: Any) -> str:
    """Комментарий записи покрытия для показа: пометка приложения – на языке интерфейса, остальное – как сохранено."""
    text = str(note or "")
    if i18n.current() == "ru":
        return text
    own, mark, rest = text.rpartition(MARK)
    match = re.fullmatch(r"(error|unsupported|partial)(?: \((.*)\))?", rest, re.S) if mark else None
    if match is None:
        return text
    status, inner = match.groups()
    return own + (i18n._(SHOWN_MARK_NOTE, status=status, note=_note(_uncut(inner))) if inner else
                  i18n._(SHOWN_MARK, status=status))
