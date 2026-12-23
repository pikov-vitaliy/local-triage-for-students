"""Версия обновления в служебном блоке Hub у дефектов SCA (ADR-0132).

Hub один раз, при создании дефекта, формирует описание с «Версией исправления» из данных сканера, а рекомендацию команды
приложение берёт из исследования компонента. Читатель дефекта должен видеть одну версию: в блоке она заменяется на целевую
версию рекомендации, дальше описание синхронизируется целиком.

Заменяются только значения в формах Hub, не поиск по всему тексту: тот же номер встречается в ссылках и именах файлов.

- таблица «Сводка по уязвимостям»: колонка «Версия исправления»;
- таблица «поле – значение»: строка с заголовком «Версия исправления»;
- сводка одной находки: абзац «Версия исправления: X»;
- подробности находки: абзац «Обновление <компонент> до версии X».

Те же слова в разделах «Описание» и «Объяснение» – текст бюллетеня уязвимости, он не меняется.

Версия берётся из текста дефекта, строка «Обновление X до версии V», где X – его компонент. Компонент и признак «Исправленной
версии нет» – из снимка набора находок, по которому собран текст (бэклог 143). Строки своего компонента нет, версия не распознана,
версии разные или исправленной версии нет – блок не меняется: выбирать за оператора нельзя. Версия в тексте не та, что в готовом
решении, – в блок идёт версия текста. О каждом таком случае – пометка оператору.

Ссылка внутри значения остаётся: меняется текст, `href` нет. Значение со сложной разметкой и строка, где кроме
версий есть другой текст, не трогаются, оператор видит пометку.
"""

from __future__ import annotations

import html
import re
from collections.abc import Callable, Iterable, Mapping
from dataclasses import dataclass, replace
from typing import Any

from app import defect_where, i18n

_FLAGS = re.S | re.I
_TABLE = re.compile(r"<table\b.*?</table>", _FLAGS)
_ROW = re.compile(r"<tr\b[^>]*>.*?</tr>", _FLAGS)
_CELL = re.compile(r"<(t[hd])\b[^>]*>(.*?)</t[hd]>", _FLAGS)
_TAG = re.compile(r"<[^>]+>")
_VERSION_LIKE = re.compile(r"^v?\d")
_PARAGRAPH = re.compile(r"<p\b[^>]*>(.*?)</p>", _FLAGS)
_BREAK = re.compile(r"<br\b[^>]*>", _FLAGS)
_LINE_EDGE = re.compile(r"</?(?:p|div|h[1-6]|br|hr|ul|ol|li|table|pre|blockquote|section|article|header|footer)\b[^>]*>|\0+", _FLAGS)  # \0 – вырезанная таблица
# После «до версии» значение может быть пустым: `_plain` срезает хвостовой пробел, поэтому пробел перед значением необязателен.
_LINE_VALUE = re.compile(r"^(?:Версия исправления:\s*|Обновление\s+.+?\s+до\s+версии(?:\s+|$))(.*)$", re.S)
# строка обновления текста дефекта – на любом из двух языков (ADR-0158, defect_where.UPDATE_LINE)
_TEXT_LINE = re.compile(r"\s*(?:Обновление\s+(.+?)\s+до\s+версии|Update\s+(.+?)\s+to\s+version)(?:\s+(.*?))?\s*")
_HEAD_KEYS = ("description", "explanation", "recommendations", "sources", "reason", "recommendation", "where")
# разделы с текстом бюллетеня уязвимости: форм Hub в них нет, фраза «Обновление X до версии V …» – часть самого текста
_BULLETIN = tuple(name for key in ("description", "explanation") for name in defect_where.variants(defect_where.HEADS[key]))
HEADER = "Версия исправления"
BOUNDARY = "Информация об объекте сканирования:"  # граница блока Hub в описании: единственная такая строка
# пометки – предупреждения предпросмотра: собираются на языке интерфейса, как остальные предупреждения
UNREAD_VERSION_NOTE = i18n.N_("В тексте дефекта версия обновления его компонента не распознана: проверьте строку «Обновление … до "
                              "версии …». Версия в служебном блоке Hub оставлена как есть.")
SEVERAL_VERSIONS_NOTE = i18n.N_("В тексте дефекта разные версии обновления его компонента: {seen}. Оставьте одну. Версия в служебном "
                                "блоке Hub оставлена как есть.")
NO_COMPONENT_NOTE = i18n.N_("Компонент дефекта в заготовке не записан: версия в служебном блоке Hub оставлена как есть. Нажмите "
                            "«Отменить предпросмотр» и запросите заготовку заново.")
NO_FIX_NOTE = i18n.N_("По решению исправленной версии нет: версия в служебном блоке Hub оставлена как есть, проверьте её в "
                      "предпросмотре.")
# о блоке не говорится: версия со сложной разметкой могла остаться в нём прежней (COMPLEX_NOTE)
OTHER_VERSION_NOTE = i18n.N_("По решению – версия {target}, в тексте дефекта другая: {seen}. Проверьте текст.")
COMPLEX_NOTE = i18n.N_("В служебном блоке Hub не заменена версия: {values}. Рядом с ней другой текст или сложная разметка. Проверьте её "
                       "в предпросмотре.")


@dataclass(frozen=True)
class Retarget:
    """Итог замены: block – блок после неё; target – целевая версия; previous – прежние значения; places – сколько мест изменено;
    notes – что оператору нужно знать: цели нет, значение не заменено."""

    block: str
    target: str = ""
    previous: tuple[str, ...] = ()
    places: int = 0
    notes: tuple[str, ...] = ()

    def view(self) -> dict:
        """Сведения для предпросмотра: пусто, если блок не менялся."""
        if not self.places:
            return {}
        return {"to": self.target, "from": list(self.previous), "places": self.places}


def _plain(value: str) -> str:
    return " ".join(html.unescape(_TAG.sub(" ", value)).split())


def _name(value: str) -> str:
    return " ".join(str(value or "").split())


def _is_section_head(line: str) -> bool:
    return any(line.rstrip(": ") == name.rstrip(":") for key in _HEAD_KEYS for name in defect_where.variants(defect_where.HEADS[key]))


# версия – одно слово: буквы, цифры и знаки версий между ними («1:2.0~rc1», «4.17.21+dfsg+~cs8.31»), две точки подряд – диапазон
_VERSION = re.compile(r"[A-Za-z0-9]+(?:(?:\.|[_+~:!^-]+)[A-Za-z0-9]+)*")


def read_version(value: Any) -> str | None:
    """Версия, записанная после своей подписи: одно слово (_VERSION) без завершающих знаков предложения. Всё остальное, в том
    числе пустое значение, фраза и заголовок следующего раздела, – None, «версия не распознана»."""
    text = _name(value).rstrip(".;, ")
    return text if _VERSION.fullmatch(text) and not _is_section_head(text) else None


def _is_remark(value: Any) -> bool:
    """После версии идут слова без единой цифры: «2.0 потребует миграции». Цифра может быть второй версией, поэтому «2.0 потребует
    Java 17» – не пояснение: блок останется прежним, а оператор увидит предупреждение."""
    first, _, rest = _name(value).rstrip(".;, ").partition(" ")
    number = _VERSION.match(first)
    if not rest or number is None or not any(ch.isdigit() for ch in number[0]):
        return False
    return not re.search(r"\w", first[number.end():]) and not any(ch.isdigit() for ch in rest)


def text_versions(command_text: str, components: Iterable[str]) -> tuple[str | None, ...]:
    """Разные версии из строк «Обновление X до версии V» текста дефекта, где X – его компонент (components – написания: короткое
    имя, полное имя пакета, имя из выгрузки). None – строка есть, а версия в ней не распознана; строк нет – (). Фраза, которая начинается так же, строкой не считается."""
    own = {_name(c) for c in components} - {""}
    text = str(command_text or "").replace("\r\n", "\n").replace("\r", "\n")  # форма карточки сохраняет переводы строк браузера
    # каждая строка отдельно: иначе за пустой версией значением стал бы заголовок следующего раздела
    found = [m for m in (_TEXT_LINE.fullmatch(line) for line in text.split("\n")) if m]
    # «до версии 2.0 потребует миграции» – пояснение, а не строка обновления
    found = [m for m in found if not _is_remark(m.group(3))]
    return tuple(dict.fromkeys(read_version(m.group(3)) for m in found if _name(m.group(1) or m.group(2)) in own))


def _bulletin_at(block: str) -> Callable[[int], bool]:
    """Проверка места: стоит ли оно в «Описании» или «Объяснении» уязвимости, то есть последний заголовок выше – один из них.
    Заголовок раздела – целая видимая строка: выделенное слово внутри предложения им не считается. Любой другой <h1>–<h6>
    («Сводка по уязвимостям:» второго блока) и граница блока раздел закрывают. В таблицах те же слова бывают названием колонки, там заголовков нет."""
    text = _TABLE.sub(lambda t: "\0" * len(t.group(0)), block)
    heads = [(m.start(), "") for m in re.finditer(r"<h[1-6]\b", text, re.I)]
    ends = [(m.start(), m.end()) for m in _LINE_EDGE.finditer(text)]
    for start, end in zip([0, *(b for _, b in ends)], [*(a for a, _ in ends), len(text)], strict=True):
        line = _plain(text[start:end])
        if _is_section_head(line) or line == BOUNDARY:
            heads.append((start, line))
    heads.sort(reverse=True)
    return lambda at: next((name.rstrip(": ") in _BULLETIN for start, name in heads if start < at), False)


def _form_lines(block: str) -> list[tuple[int, int, str, str]]:
    """Строки абзацев с формой версии: (начало, конец, разметка, следующая непустая строка абзаца). Строка – часть абзаца между
    `<br>`: Hub может соединить заголовок «Рекомендации» и саму рекомендацию в один абзац. Текст бюллетеня – не форма."""
    found: list[tuple[int, int, str, str]] = []
    in_bulletin = _bulletin_at(block)
    for para in _PARAGRAPH.finditer(block):
        start = para.start(1)
        pieces = _BREAK.split(para.group(1))
        breaks = [m.group(0) for m in _BREAK.finditer(para.group(1))] + [""]
        for at, (piece, gap) in enumerate(zip(pieces, breaks, strict=True)):
            if _LINE_VALUE.match(_plain(piece)) and not in_bulletin(start):
                following = next((line for line in map(_plain, pieces[at + 1:]) if line), "")
                found.append((start, start + len(piece), piece, following))
            start += len(piece) + len(gap)
    return found


# список или ограничение: «1.0, 1.5», «>= 2.0», «1.0 - 2.0». Каждая часть начинается с цифры («64-bit» – не версия), между
# частями – знак: в «1.0 64-bit» и «только 1.0» это уже текст. Дефис-разделитель – с пробелами, без них он часть версии
_PART = r"(?:[<>=~^!]{1,3}\s*)?v?(?!\d+-?bits?\b)\d[A-Za-z0-9.+~:!^*_-]*"
_VERSION_SET = re.compile(rf"{_PART}(?:(?:\s*(?:[,;/]|\|\|?)\s*|\s+[–-]\s+){_PART})*[.,;]*", re.I)


def _replaceable(value: str) -> bool:
    """Меняется только значение, которое целиком состоит из версий, пустое и из одних знаков. Одно слово – версия по тому же
    правилу, что и цель (read_version: «latest»): записанное приложением заменяется снова. Любое другое – чей-то текст («1.0
    требует переноса базы», «1.0 (CVE-2099-0001)»): он остаётся, где бы ни стоял, а оператор видит пометку."""
    return not any(ch.isalnum() for ch in value) or read_version(value) is not None or _VERSION_SET.fullmatch(value) is not None


def _line_places(block: str) -> tuple[list[tuple[int, int, str, str]], list[str]]:
    """Абзацы «Версия исправления: X» и «Обновление … до версии X»: где значение, какое и что вставить перед новым значением.
    Значение – конец последнего текстового узла: вложенные теги перед ним и ссылка вокруг него остаются. Значение не умещается в один
    узел – в список пропущенных, оператор видит пометку."""
    places: list[tuple[int, int, str, str]] = []
    skipped: list[str] = []
    for line_start, _, inner, after in _form_lines(block):
        found = _LINE_VALUE.match(_plain(inner))
        value = found.group(1).strip() if found else ""
        nodes = [m for m in re.finditer(r"[^<>]+", _TAG.sub(lambda t: "<" * len(t.group(0)), inner)) if m.group(0).strip()]
        text = nodes[-1].group(0).rstrip()
        end = nodes[-1].start() + len(text)
        if not value:
            if after and not _is_section_head(after) and not _plain(inner).startswith("Версия исправления"):
                # «Обновление … до версии» без номера, а в том же абзаце дальше текст («<br>1.0», «<br>V1.0»): это может быть само
                # значение, вставка оставила бы две версии – абзац не трогается, оператор видит пометку. Форма «Версия исправления:»
                # заполняется как до 0.10.0.dev12: иначе маска ранее записанного блока разошлась бы с пустой заготовкой.
                skipped.append(after.split()[0])
                continue
            # пробел перед номером решается по видимому тексту: последняя буква может быть записана сущностью
            seen = html.unescape(nodes[-1].group(0))
            at = line_start + nodes[-1].end()
            # только после буквы или цифры («до версии»); после «:» – как раньше, без пробела: иначе маска записанной формы
            # «:2.0» и пустой «:» разошлась бы
            places.append((at, at, "", " " if seen[-1:].isalnum() else ""))
            continue
        if not _replaceable(value):
            skipped.append(value)
            continue
        raw = next((form for form in (value, html.escape(value, quote=False)) if text.endswith(form)), "")
        if not raw:
            skipped.append(value)
            continue
        places.append((line_start + end - len(raw), line_start + end, value, ""))
    return places, skipped


def _value_span(cell_start: int, inner: str) -> tuple[int, int] | None:
    """Где в ячейке само значение: единственный непустой текстовый узел, без ведущих и хвостовых пробелов. Узлов нет – пустое
    значение: место прямо внутри ячейки. Узлов несколько – разметка сложная, None."""
    nodes = [m for m in re.finditer(r"[^<>]+", _TAG.sub(lambda t: "\0" * len(t.group(0)), inner).replace("\0", "<"))
             if m.group(0).strip()]
    if not nodes:
        return cell_start, cell_start + len(inner) if not _TAG.search(inner) else cell_start
    if len(nodes) > 1:
        return None
    text = nodes[0].group(0)
    start = nodes[0].start() + len(text) - len(text.lstrip())
    return cell_start + start, cell_start + start + len(text.strip())


def _table_cells(block: str) -> tuple[list[tuple[int, int, str]], list[str]]:
    """Ячейки «Версии исправления» в таблицах блока: (начало внутренней части, конец, разметка) и значения, которые трогать нельзя. Два
    вида таблиц: колонка с заголовком в первой строке и строка «заголовок – значение» из двух ячеек. Заголовки колонок бывают и в `<td>`:
    две ячейки `<td>` подряд считаются парой, только если вторая похожа на версию или пуста, иначе понять нельзя, оператор видит пометку."""
    found: list[tuple[int, int, str]] = []
    unclear: list[str] = []
    in_bulletin = _bulletin_at(block)
    for table in _TABLE.finditer(block):
        if in_bulletin(table.start()):
            continue
        column: int | None = None
        for row in _ROW.finditer(table.group(0)):
            cells = list(_CELL.finditer(row.group(0)))
            names = [_plain(c.group(2)) for c in cells]
            base = table.start() + row.start()
            if HEADER in names:
                at = names.index(HEADER)
                if at == 0 and len(cells) == 2 and cells[1].group(1).lower() == "td":  # «заголовок – значение» в одной строке
                    cell = cells[1]
                    if cells[0].group(1).lower() == "th" or not names[1] or _VERSION_LIKE.match(names[1]):
                        found.append((base + cell.start(2), base + cell.end(2), cell.group(2)))
                    else:
                        unclear.append(names[1])
                    continue
                column = at
                continue
            if column is not None and column < len(cells):
                cell = cells[column]
                found.append((base + cell.start(2), base + cell.end(2), cell.group(2)))
    return found, unclear


def retarget(block: str, target: str) -> Retarget:
    """Заменить версию в формах блока на target. Без целевой версии блок не меняется. Диапазоны замен не пересекаются: абзац формы
    внутри ячейки считается абзацем, сама ячейка не заменяется. Повторный вызов ничего не меняет."""
    text = str(block or "")
    if not text or not target:
        return Retarget(text, target)
    spans, skipped = _line_places(text)
    paragraphs = [(start, end) for start, end, _, _ in _form_lines(text)]
    cells, unclear = _table_cells(text)
    skipped = skipped + unclear
    for start, end, inner in cells:
        if any(start <= a and b <= end for a, b in paragraphs):
            continue
        value = _plain(inner)
        if value == target:
            continue
        span = _value_span(start, inner)
        # заменяется ровно прочитанное значение: знак «>» без экранирования делит текст, и часть его осталась бы
        if span is None or not _replaceable(value) or _name(html.unescape(text[span[0]:span[1]])) != value:
            skipped.append(value)
            continue
        spans.append((span[0], span[1], value, ""))
    changes = [s for s in spans if s[2] != target]
    notes = (i18n._(COMPLEX_NOTE, values=", ".join(sorted(set(skipped)))),) if skipped else ()
    if not changes:
        return Retarget(text, target, notes=notes)
    escaped = html.escape(target, quote=False)
    out = text
    for start, end, _, glue in sorted(changes, key=lambda item: item[0], reverse=True):
        # glue – пробел перед номером у пустой рекомендации без пробела («до версии</p>»), чтобы номер не прилип к слову
        out = out[:start] + glue + escaped + out[end:]
    previous = tuple(sorted({value for _, _, value, _ in changes if any(ch.isalnum() for ch in value)}))  # одни знаки – не версия
    return Retarget(out, target, previous, len(changes), notes)


def has_version_places(block: str) -> bool:
    """В блоке есть хотя бы одна форма версии: без цели об этом нужно сказать оператору."""
    text = str(block or "")
    return bool(_form_lines(text) or any(_table_cells(text)))


def _version_for_block(decision: Mapping[str, Any], command_text: str) -> tuple[str, str]:
    """Версия для блока из строки обновления своего компонента и пометка оператору. Версии нет («») – блок не меняется."""
    seen = text_versions(command_text, decision.get("components") or ())
    known = [version for version in seen if version is not None]
    if len(known) > 1:
        return "", i18n._(SEVERAL_VERSIONS_NOTE, seen=", ".join(known))
    if not known or len(seen) > 1:  # вторая строка своего компонента не распознана – одной версии нет
        return "", i18n._(UNREAD_VERSION_NOTE)
    target = str(decision.get("target") or "")
    differs = decision.get("ready") and target and target != known[0]
    return known[0], i18n._(OTHER_VERSION_NOTE, target=target, seen=known[0]) if differs else ""


def text_note(decision: Mapping[str, Any] | None, command_text: str) -> str:
    """Предупреждение о версии в тексте дефекта: не распознана, их несколько или она не та, что в готовом решении. Решение
    неизвестно или «Исправленной версии нет» – ""."""
    if not decision or decision.get("no_fix"):
        return ""
    return _version_for_block(decision, command_text)[1]


def for_defect(kind: str, block: str, decision: Mapping[str, Any] | None, command_text: str) -> Retarget:
    """Замена для дефекта SCA: версия – из его текста (command_text). decision – сведения снимка, по которому собран текст:
    {components, target, ready, no_fix}; None – заготовка до 0.10.0.dev42, компонент не записан. «Исправленной версии нет»,
    компонент неизвестен или одной версии в тексте нет – блок не меняется. Готовность набора замене не мешает."""
    text = str(block or "")
    if str(kind or "") != "SCA" or not has_version_places(text):
        return Retarget(text)
    if not decision:
        return Retarget(text, notes=(i18n._(NO_COMPONENT_NOTE),))
    if decision.get("no_fix"):
        return Retarget(text, notes=(i18n._(NO_FIX_NOTE),))
    version, note = _version_for_block(decision, command_text)
    got = retarget(text, version) if version else Retarget(text)
    return replace(got, notes=(note, *got.notes)) if note else got


VERSION_MASK = "0"  # одно значение на все формы версии: блоки сравниваются без них


def masked(description: str) -> str:
    """Описание, где значения версии в формах Hub заменены одним и тем же: так два блока, отличающиеся только версией, совпадают,
    а номера находок и компоненты в сравнении остаются. Hub дописывает исходную заготовку к описанию, уже несущему блок с целевой
    версией."""
    return retarget(description, VERSION_MASK).block
