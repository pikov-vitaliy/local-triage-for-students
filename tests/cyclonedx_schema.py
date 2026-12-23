"""Проверка документа по закреплённой схеме CycloneDX 1.6 (`tests/data/cyclonedx-1.6`, JSON Schema draft-07).

Библиотеки jsonschema в окружении проекта нет, поэтому здесь свой разбор. Он знает все ключевые слова этих трёх схем, а
незнакомое слово или формат – ошибка `UnknownKeyword`, а не молчаливый пропуск: иначе проверка стала бы слабее схемы и
никто бы этого не заметил. Что проверка ловит плохие документы, доказывает `tests/test_vex.py`."""

from __future__ import annotations

import json
import re
from datetime import datetime
from functools import lru_cache
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

FOLDER = Path(__file__).resolve().parent / "data" / "cyclonedx-1.6"
MAIN = "bom-1.6.SNAPSHOT.schema.json"

NOTES = {"$schema", "$id", "$comment", "title", "description", "examples", "default", "deprecated", "meta:enum",
         "definitions"}
ONE = {"items", "additionalItems", "additionalProperties", "if", "then"}  # схема (items – ещё и список схем)
MANY = {"oneOf", "anyOf", "allOf"}
VALUES = {"$ref", "type", "required", "enum", "const", "pattern", "minimum", "maximum", "format", "minItems", "maxItems",
          "uniqueItems", "minLength", "maxLength"}
FORMATS = {"date-time", "iri-reference", "idn-email", "uri"}


class UnknownKeyword(AssertionError):
    """В схеме есть слово или формат, которых разбор не знает."""


def check_keywords(schema: Any, where: str = "#") -> int:
    """Обходит схему целиком; возвращает число пройденных подсхем. Незнакомое слово – UnknownKeyword."""
    if isinstance(schema, bool):
        return 1
    seen = 1
    for word, value in schema.items():
        at = f"{where}/{word}"
        if word in ("properties", "definitions"):
            seen += sum(check_keywords(sub, f"{at}/{name}") for name, sub in value.items())
        elif word in MANY or (word == "items" and isinstance(value, list)):
            seen += sum(check_keywords(sub, f"{at}/{n}") for n, sub in enumerate(value))
        elif word in ONE:
            seen += check_keywords(value, at)
        elif word == "format" and value not in FORMATS:
            raise UnknownKeyword(f"{at}: формат {value!r}")
        elif word not in NOTES | VALUES:
            raise UnknownKeyword(at)
    return seen


@lru_cache
def load(name: str) -> dict:
    schema = json.loads((FOLDER / name).read_text(encoding="utf-8"))
    check_keywords(schema, name)
    return schema


def _resolve(ref: str, base: str) -> tuple[Any, str]:
    name, _, pointer = ref.partition("#")
    name = name or base
    node: Any = load(name)
    for part in filter(None, pointer.split("/")):
        node = node[part.replace("~1", "/").replace("~0", "~")]
    return node, name


def _is(value: Any, kind: str) -> bool:
    if kind in ("integer", "number"):
        number = isinstance(value, (int, float)) and not isinstance(value, bool)
        return number and (kind == "number" or float(value).is_integer())
    return isinstance(value, {"object": dict, "array": list, "string": str, "boolean": bool, "null": type(None)}[kind])


def _same(a: Any, b: Any) -> bool:
    return json.dumps(a, sort_keys=True) == json.dumps(b, sort_keys=True)  # 1 и true – разные


def _format_ok(kind: str, value: str) -> bool:
    if kind == "date-time":
        if not re.fullmatch(r"\d{4}-\d\d-\d\d[Tt]\d\d:\d\d:\d\d(\.\d+)?([Zz]|[+-]\d\d:\d\d)", value):
            return False
        try:
            datetime.fromisoformat(value.upper().replace("Z", "+00:00"))
        except ValueError:  # причина: ошибка не проглочена – такое значение и есть нарушение формата, его назовёт _check
            return False
        return True
    if kind == "idn-email":
        return "@" in value
    if re.search(r"[\s<>\"{}|\\^`]", value):
        return False
    try:
        return kind == "iri-reference" or bool(urlsplit(value).scheme)
    except ValueError:  # причина: ошибка не проглочена – такое значение и есть нарушение формата, его назовёт _check
        return False


def _check(value: Any, schema: Any, base: str, at: str) -> list[str]:
    if isinstance(schema, bool):
        return [] if schema else [f"{at}: здесь ничего быть не должно"]
    if "$ref" in schema:  # draft-07: соседние с $ref слова не действуют
        target, name = _resolve(schema["$ref"], base)
        return _check(value, target, name, at)
    errors: list[str] = []

    def bad(text: str) -> None:
        errors.append(f"{at}: {text}")

    def sub(inner: Any, item: Any, name: str) -> list[str]:
        return _check(item, inner, base, f"{at}/{name}")

    kinds = schema.get("type")
    if kinds is not None and not any(_is(value, k) for k in ([kinds] if isinstance(kinds, str) else kinds)):
        bad(f"тип не {kinds}")
        return errors
    if "enum" in schema and not any(_same(value, x) for x in schema["enum"]):
        bad(f"{value!r} не из перечня")
    if "const" in schema and not _same(value, schema["const"]):
        bad(f"не {schema['const']!r}")
    if isinstance(value, str):
        if len(value) < schema.get("minLength", 0) or len(value) > schema.get("maxLength", len(value)):
            bad("длина строки")
        if "pattern" in schema and not re.search(schema["pattern"], value):
            bad(f"{value!r} не по образцу")
        if "format" in schema and not _format_ok(schema["format"], value):
            bad(f"{value!r} – не {schema['format']}")
    if _is(value, "number") and not schema.get("minimum", value) <= value <= schema.get("maximum", value):
        bad("число вне пределов")
    if isinstance(value, dict):
        known = schema.get("properties", {})
        errors += [f"{at}: нет поля {name}" for name in schema.get("required", []) if name not in value]
        for name, item in value.items():
            if name in known:
                errors += sub(known[name], item, name)
            elif schema.get("additionalProperties", True) is not True:
                if schema["additionalProperties"] is False:
                    bad(f"лишнее поле {name}")
                else:
                    errors += sub(schema["additionalProperties"], item, name)
    if isinstance(value, list):
        if len(value) < schema.get("minItems", 0) or len(value) > schema.get("maxItems", len(value)):
            bad("число элементов")
        if schema.get("uniqueItems") and len({json.dumps(x, sort_keys=True) for x in value}) != len(value):
            bad("повторы в списке")
        items = schema.get("items", True)
        for n, item in enumerate(value):
            inner = items if not isinstance(items, list) else (
                items[n] if n < len(items) else schema.get("additionalItems", True))
            errors += sub(inner, item, str(n))
    for inner in schema.get("allOf", []):
        errors += _check(value, inner, base, at)
    if "anyOf" in schema and all(_check(value, inner, base, at) for inner in schema["anyOf"]):
        bad("не подходит ни под один вариант anyOf")
    if "oneOf" in schema and sum(not _check(value, inner, base, at) for inner in schema["oneOf"]) != 1:
        bad("подходит не ровно под один вариант oneOf")
    if "if" in schema and not _check(value, schema["if"], base, at) and "then" in schema:
        errors += _check(value, schema["then"], base, at)
    return errors


def errors_of(document: Any) -> list[str]:
    """Нарушения схемы CycloneDX 1.6; пустой список – документ схеме соответствует."""
    return _check(document, load(MAIN), MAIN, "#")
