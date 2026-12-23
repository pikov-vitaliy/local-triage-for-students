"""Выгрузка решений SCA в CycloneDX VEX 1.6 (ADR-0161): правила состояний, пакетов, записей и счёта.

Здесь только чистые функции: базы, снимков и страниц модуль не знает. Находки проекта собирает `routes/vex.py`; он же
определяет, действует ли решение (`decision_state`) и какая целевая версия проверена (`sca_defect`).

Порядок: `state_of` – состояние находки; `component_of` – компонент и его `purl`; `strip_number` – обоснование без
внутренних номеров; `public_ids` – номера уязвимостей;
`fix_applies` – закрывает ли проверенная версия именно эту уязвимость; `collect` – записи и счётчики;
`document` – сам документ."""

from __future__ import annotations

import re
from collections.abc import Iterable, Mapping
from dataclasses import dataclass
from typing import Any
from urllib.parse import quote

from app import i18n, sca, sca_text
from app.db import KAPO_STATES_BY_OUTCOME
from app.sca_contract import range_contains

SPEC_VERSION = "1.6"
MEDIA_TYPE = "application/vnd.cyclonedx+json; version=1.6"

IN_TRIAGE, EXPLOITABLE, NOT_AFFECTED, FALSE_POSITIVE = "in_triage", "exploitable", "not_affected", "false_positive"

# причины пропуска находки; у находки одна – первая по порядку
NO_COORDINATES, NO_PUBLIC_ID = "coordinates", "identifier"


# ---------------------------------------------------------------------------- состояние

def refinement(outcome: str, decision: str, kapo_state: str) -> str:
    """Уточнение по ГОСТ Р КАПО, которое относится к этому решению. Недопустимое для итога и оставшееся под решением из
    Hub (`decision='hub'` заменяет решение, а прежнее уточнение в строке остаётся) читаются как пустое."""
    if decision == "hub" or kapo_state not in KAPO_STATES_BY_OUTCOME.get(outcome, ()):
        return ""
    return kapo_state


def state_of(decision_state: str, outcome: str, decision: str, kapo_state: str) -> tuple[str, bool]:
    """(analysis.state, есть ли действующий вывод). decision_state и outcome – от одноимённой функции карточки. Без
    действующего вывода (решения нет, отложено, «неясно», устарело) обоснование в файл не идёт."""
    if decision_state not in ("ok", "not_ready"):
        return IN_TRIAGE, False
    known = refinement(outcome, decision, kapo_state)
    if outcome == "true_positive":
        return (EXPLOITABLE if known == "actual" else IN_TRIAGE), True
    if outcome == "risk_accepted":
        return {"neutralized": EXPLOITABLE, "not_actual": NOT_AFFECTED}.get(known, IN_TRIAGE), True
    if outcome == "false_positive":
        return FALSE_POSITIVE, True
    return IN_TRIAGE, False


# ---------------------------------------------------------------------------- компонент

# имя в purl – строчными. npm здесь нет: по purl-spec его имя и область различают регистр (JSONStream и jsonstream – разные)
_LOWER = frozenset(("apk", "composer", "deb", "golang", "hex", "pypi"))
_LOWER_SPACE = frozenset(("apk", "composer", "deb", "golang", "hex", "rpm"))  # и пространство имён тоже
_NEEDS_SPACE = frozenset(("apk", "composer", "deb", "golang", "rpm", "swift"))  # без пространства имён purl неполон


# первая часть имени модуля Go или Swift – домен: последняя метка из букв. «.cache» и «python3.11» – папки
_DOMAIN = re.compile(r"[a-z0-9-]+(?:\.[a-z0-9-]+)*\.[a-z][a-z0-9-]+", re.I)
_DISK_PATH = re.compile(r"(?:[A-Za-z]:|~[^/]*)/")
# после «.tar» – любое сжатие: в его расширении есть z (gz, Z, lz, zst…), кроме br. Версия и код – не сжатие: «some.tar.v2».
# Слитные записи (tgz, taz, tbz, tz2, tlz…) – все, что знает GNU tar --auto-compress
_ARCHIVE = re.compile(r"\.(?:jar|war|ear|aar|dll|exe|whl|egg|gem|nupkg|zip|tar|tar\.(?:[a-z0-9]{0,2}z[a-z0-9]{0,3}|br)|"
                      r"tgz|taz|tz2|tbz2?|tlz|txz|tzst|gz|bz2|xz|zst|lzma|lz4|7z|rar)$", re.I)
_NPM_SCOPED = re.compile(r"@[A-Za-z0-9._-]+/[A-Za-z0-9._-]+")  # то же правило, что в sca.looks_like_path


def _is_path(text: str) -> bool:
    """Имя или версия – путь к файлу в любой экосистеме: обратная косая черта, диск или «~» в начале, а у записи с «/» –
    часть с точки или архив. Имя с файлом кода в конце путём здесь не считается: «github.com/nats-io/nats.go» – настоящий
    модуль, страница его только называет."""
    if "\\" in text or _DISK_PATH.match(text):
        return True
    parts = text.split("/")
    return len(parts) > 1 and any(p.startswith(".") or _ARCHIVE.search(p) for p in parts)


def _name_is_path(ecosystem: str, name: str) -> bool:
    """Имя – путь. Одно правило на координаты (_split) и на предупреждение страницы (path_like). Имя пакета npm с областью
    допускает архив: «@example/reader.jar» – пакет, а у других экосистем папка на «@» – обычная папка."""
    if ecosystem == "npm" and _NPM_SCOPED.fullmatch(name):
        return "/." in name
    return _is_path(name)


def _version_is_path(ecosystem: str, version: str) -> bool:
    """Версия – путь: от корня («/opt/build»), относительный или от диска («C:parser.jar»; эпоха deb – цифры). В номере
    версии «/» не бывает, кроме ветки Composer – «dev-fix/console»."""
    return _is_path(version) or bool(re.match(r"[A-Za-z]:", version)) or ("/" in version and not (ecosystem == "composer" and version.startswith("dev-")))


def _split(ecosystem: str, name: str) -> tuple[str, str] | None:
    """(пространство имён, имя) пакета или None, если координаты неполны либо записаны не по правилам экосистемы. Путь к
    файлу координатами не бывает: диск Windows – не группа Maven; пробелов в имени пакета нет ни в одной экосистеме."""
    if re.search(r"\s", name) or _name_is_path(ecosystem, name) or name.startswith("~") or (ecosystem != "maven" and re.match(r"[A-Za-z]:", name)):
        return None
    if ecosystem == "maven":
        parts = name.split(":")
        return (parts[0], parts[1]) if len(parts) == 2 and all(p.strip() for p in parts) and "/" not in name else None
    space, _, base = name.rpartition("/")
    # «/core» – не «core»: область или пространство имён потеряны, а не отсутствуют
    if not base.strip() or ("/" in name and not all(part.strip() for part in space.split("/"))):
        return None
    if ecosystem == "npm":
        scoped = name.startswith("@")
        return (space, base) if scoped == bool(space) and "/" not in space and space != "@" else None
    if ecosystem in _NEEDS_SPACE:
        return (space, base) if space and (ecosystem in ("golang", "swift") or "/" not in space) else None
    if ecosystem == "docker":
        return space, base  # «реестр/пользователь/образ»: частей может быть несколько
    if ecosystem in ("conan", "hex"):
        return (space, base) if "/" not in space else None
    return ("", base) if "/" not in name else None


def _quoted(text: str) -> str:
    return quote(text, safe=":")


def purl_of(ecosystem: str, name: str, version: str) -> str:
    """Package URL по правилам экосистемы или "" – экосистема неизвестна, координаты неполны либо вместо имени или версии
    записан путь: группа Maven и пространство имён не угадываются."""
    split = _split(ecosystem, name) if ecosystem and not _version_is_path(ecosystem, version) else None
    if split is None:
        return ""
    space, base = split
    if ecosystem in _LOWER:
        base = base.lower()
    if ecosystem in _LOWER_SPACE:
        space = space.lower()
    if ecosystem == "pypi":
        base = base.replace("_", "-")
    if ecosystem == "pub":
        base = re.sub(r"[^a-z0-9]", "_", base.lower())
    path = "/".join(_quoted(part) for part in [*(space.split("/") if space else []), base])
    return f"pkg:{ecosystem}/{path}@{_quoted(version)}"


def component_of(ecosystem: str, name: str, version: str) -> dict[str, str] | None:
    """Компонент документа по эффективной тройке пакета или None – нет имени или версии. `bom-ref` – `purl`, а без него
    – экосистема, имя и версия: разные тройки одного значения не дают. Имя и версия – целиком: пределы задания
    исследования (sca.package_key) здесь слили бы две длинные версии в одну."""
    name, version = sca.one_line(name, len(name)), sca.one_line(version, len(version))
    if not name or not version:
        return None
    purl = purl_of(ecosystem, name, version)
    item = {"type": "library", "bom-ref": purl or f"component:{quote(ecosystem, safe='')}/{quote(name, safe='')}"
                                                  f"@{quote(version, safe='')}"}
    space, base = (_split(ecosystem, name) or ("", name)) if ecosystem in ("maven", "npm") else ("", name)
    if space:
        item["group"] = space
    item.update(name=base, version=version)
    if purl:
        item["purl"] = purl
    return item


def path_like(ecosystem: str, name: str, version: str) -> bool:
    """Имя или версия похожи на путь, а не на координаты пакета: в файл они идут как есть, поэтому страница называет их до
    скачивания. Сверх правила координат (_name_is_path) путём названы любая версия с «/» и имя с «/» без правил своей
    экосистемы, если его первая часть не домен."""
    if _name_is_path(ecosystem, name) or sca.looks_like_path(name) or "/" in version or _version_is_path(ecosystem, version):
        return True
    if "/" not in name:
        return False
    if ecosystem in ("", "golang", "swift"):
        return not _DOMAIN.fullmatch(name.split("/")[0])
    return not purl_of(ecosystem, name, version)


def title_of(component: Mapping[str, str]) -> str:
    """Полное имя пакета для текста: `группа:имя` у Maven, `@область/имя` у npm."""
    group = component.get("group", "")
    return component["name"] if not group else f"{group}{'/' if group.startswith('@') else ':'}{component['name']}"


# ---------------------------------------------------------------------------- обоснование

# внутренний номер анализатора; граница – любой знак, кроме буквы и цифры: в имени файла рядом с номером часто стоит «_»,
# а в адресе знак перед номером бывает записан кодом %XX
_NUMBER = r"(?:(?<![^\W_])|(?<=%[0-9A-F]{2}))AST-\d{4}-\d+(?![^\W_])"
_HIDDEN = re.compile(_NUMBER, re.I)
_SCHEME = re.compile(r"https?://", re.I)


def _url_end(line: str, start: int) -> int:
    """Где кончается адрес, который начинается в start: на пробеле, на скобке, открытой до адреса, или на знаке препинания
    после него. Парные скобки – часть адреса. Открытая и не закрытая в адресе скобка после номера – уже текст."""
    opened: list[int] = []
    end = start
    while end < len(line) and not line[end].isspace():
        if line[end] == "(":
            opened.append(end)
        elif line[end] == ")":
            if not opened:
                break
            opened.pop()
        end += 1
    if opened and _HIDDEN.search(line[start:opened[0]]):
        end = opened[0]
    return start + len(line[start:end].rstrip(".,;:"))


def _drop_urls(line: str) -> str:
    """Строка без адресов, в которых есть внутренний номер: адрес уходит целиком, вместе со скобками вокруг него и
    пробелами перед ним."""
    out, done, found = "", 0, _SCHEME.search(line)
    while found:
        start, end = found.start(), _url_end(line, found.start())
        if _HIDDEN.search(line[start:end]):
            before = line[done:start]
            if before.endswith("(") and line[end:end + 1] == ")":
                before, end = before[:-1], end + 1
            out, done = out + before.rstrip(" \t"), end
        found = _SCHEME.search(line, max(end, found.end()))
    return out + line[done:]


def strip_number(text: str) -> str:
    """Обоснование без номеров анализатора. Сначала целиком уходят адреса с номером, затем работает общий фильтр
    (`sca_text.strip_ids_keep_indent`), последними – номера, которых он не узнаёт: рядом стоит «_», как в имени файла. Сам
    фильтр не меняется: по нему построены тексты и подписи дефекта (ADR-0161). Отступ строки остаётся; строка, от которой
    остались одни знаки препинания, – пустая. Строка без номера не меняется."""
    out = []
    for line in text.split("\n"):
        if _HIDDEN.search(line):
            body = line.lstrip(" \t")
            body = sca_text.strip_ids_keep_indent(_drop_urls(body).lstrip(" \t"))
            line = line[:len(line) - len(line.lstrip(" \t"))] + _HIDDEN.sub("", body)
            line = line if re.search(r"[^\W_]", line) else ""
        out.append(line)
    return "\n".join(out)


# ---------------------------------------------------------------------------- номера уязвимостей

def norm_id(vuln_id: Any) -> str:
    """Номер в верхнем регистре; у GHSA прописная только приставка – так его пишет сам GitHub, и другую запись
    Dependency-Track не узнаёт (ADR-0161)."""
    text = str(vuln_id or "").strip()
    return "GHSA" + text[4:].lower() if sca_text.kind_of(text) == "ghsa" else text.upper()


def public_ids(ids: Iterable[str], aliases: Mapping[str, Mapping[str, Any]]) -> list[str]:
    """Публичные номера находки: свои – как есть, вместо внутреннего номера анализатора – его публичные соответствия
    (aliases – `sca.aliases_for`). Повторы сняты, псевдонимы публичных номеров не добавляются."""
    found = []
    for vuln_id in ids:
        names = [vuln_id] if sca.is_target_id(vuln_id) else (aliases.get(vuln_id) or {}).get("aliases") or []
        found += [norm_id(name) for name in names if sca.is_target_id(str(name).strip())]
    return list(dict.fromkeys(found))


def source_of(vuln_id: str) -> dict[str, str]:
    """Источник номера. Имена – те, по которым Dependency-Track узнаёт источник: запись без `source` он пропускает."""
    prefix = re.split(r"[-:]", vuln_id, maxsplit=1)[0]
    name = {"CVE": "NVD", "GHSA": "GITHUB", "BDU": i18n._("БДУ ФСТЭК России"), "GSD": "GSD"}.get(prefix, "OSV")
    links = sca.check_links(vuln_id)
    return {"name": name, "url": links[0][1]} if links else {"name": name}


def _any_case(rep: Mapping[str, str]) -> dict[str, str]:
    """Карта классов, в которой номер один при любом регистре. Общая карта (`sca_text.union_classes`) приводит только CVE,
    GHSA и БДУ, а PYSEC, GO, RUSTSEC, OSV и GSD оставляет как написаны."""
    return sca_text.union_classes([norm_id(vuln_id), norm_id(root)] for vuln_id, root in rep.items())


def fix_applies(ecosystem: str, target: str, vuln_id: str, payload: Mapping[str, Any] | None,
                rep: Mapping[str, str]) -> bool:
    """Закрывает ли целевая версия именно эту уязвимость. Берутся все записи исследования о её классе, какой бы ни была
    роль проверки; записи есть, у каждой есть диапазоны, и цель доказанно вне каждого. rep – классы пакета, как у
    дефекта: с соответствиями номеров. Своя запись исследования нужна обязательно: соответствие, которое объединило две
    уязвимости, сведений о второй не добавляет."""
    records = sca_text.research_records(payload)

    def related(classes: Mapping[str, str]) -> list[Mapping[str, Any]]:
        known = _any_case(classes)
        root = sca_text.class_root(known, norm_id(vuln_id))
        return [r for r in records if sca_text.class_root(known, norm_id(r.get("id"))) == root]

    if not related(sca_text.union_classes(sca_text.class_groups([], {}, payload))):
        return False
    found = related(rep)
    return bool(found) and all(
        not sca_text._no_ranges(r) and all(range_contains(ecosystem, target, interval) is False
                                           for interval in sca_text.record_intervals(r))
        for r in found)


# ---------------------------------------------------------------------------- записи и счёт

@dataclass(frozen=True)
class Item:
    """Находка для выгрузки: номер в Hub (в файл не идёт – только порядок), компонент, публичные номера, состояние,
    есть ли действующий вывод, обоснование и целевая версия по номерам, у которых она доказана; path_like – имя или версия
    компонента похожи на путь; draft – обоснование отброшено как заготовка агента к другому выводу."""

    number: str
    component: dict[str, str] | None
    ids: tuple[str, ...]
    state: str
    concluded: bool
    detail: str
    targets: Mapping[str, str]
    path_like: bool = False
    draft: bool = False

    @property
    def skipped(self) -> str:
        """Причина пропуска – первая из двух, "" – находка представлена."""
        if self.component is None:
            return NO_COORDINATES
        return "" if self.ids else NO_PUBLIC_ID


@dataclass(frozen=True)
class Export:
    """Записи документа и счёт. Сходятся две суммы: findings = represented + skipped; pairs = records + repeats. Для
    страницы, не для файла: paths – компоненты, имя или версия которых похожи на путь; drafts – номера находок, у которых
    обоснование отброшено."""

    components: list[dict[str, str]]
    records: list[dict[str, Any]]
    findings: int
    represented: int
    skipped: dict[str, int]
    pairs: int
    diverged: int
    bare: int
    paths: list[str]
    drafts: list[str]

    @property
    def repeats(self) -> int:
        return self.pairs - len(self.records)

    @property
    def without_purl(self) -> int:
        return sum("purl" not in c for c in self.components)


def _number_key(number: str) -> tuple[int, int, str]:
    """Порядок номеров находок: числа – по величине, прочие – после них по тексту."""
    return (0, int(number), number) if re.fullmatch(r"[0-9]+", number) else (1, 0, number)


def _record(vuln_id: str, component: Mapping[str, str], items: list[Item]) -> tuple[dict[str, Any], bool]:
    """Одна запись по одинаковым номеру и компоненту и признак «состояния находок разные»."""
    states = {i.state for i in items}
    diverged = len(states) > 1
    analysis: dict[str, Any] = {"state": IN_TRIAGE if diverged else items[0].state}
    record: dict[str, Any] = {"id": vuln_id, "source": source_of(vuln_id), "analysis": analysis}
    if not diverged:
        targets = {i.targets.get(vuln_id, "") for i in items}
        if len(targets) == 1 and "" not in targets:
            analysis["response"] = ["update"]
            record["recommendation"] = i18n._("Обновить {component} до {target}.", component=title_of(component),
                                              target=targets.pop())
        detail = "\n\n".join(dict.fromkeys(i.detail for i in items if i.detail))
        if detail:
            analysis["detail"] = detail
    record["affects"] = [{"ref": component["bom-ref"]}]
    return record, diverged


def collect(items: Iterable[Item]) -> Export:
    """Записи и счётчики по находкам в любом порядке: результат от порядка не зависит."""
    ordered = sorted(items, key=lambda i: _number_key(i.number))
    shown = [i for i in ordered if not i.skipped]
    components: dict[str, dict[str, str]] = {}
    pairs: dict[tuple[str, str], list[Item]] = {}
    for item in shown:
        ref = item.component["bom-ref"]
        # записи одного пакета в разном регистре дают один purl: имя – наименьшее, чтобы не зависело от порядка
        components[ref] = min(components.get(ref, item.component), item.component, key=lambda c: c["name"])
        for vuln_id in item.ids:
            pairs.setdefault((vuln_id, ref), []).append(item)
    built = [_record(vuln_id, components[ref], group) for (vuln_id, ref), group in sorted(pairs.items())]
    reasons = [i.skipped for i in ordered if i.skipped]
    odd = sorted({i.component["bom-ref"] for i in shown if i.path_like})
    return Export(components=[components[ref] for ref in sorted(components)], records=[record for record, _ in built],
                  findings=len(ordered), represented=len(shown),
                  skipped={key: reasons.count(key) for key in (NO_COORDINATES, NO_PUBLIC_ID)},
                  pairs=sum(len(group) for group in pairs.values()), diverged=sum(d for _, d in built),
                  bare=sum(i.concluded and not i.detail for i in shown),
                  paths=[f"{title_of(components[ref])} {components[ref]['version']}" for ref in odd],
                  drafts=[i.number for i in shown if i.draft])


def document(export: Export, *, serial: str, timestamp: str, app_version: str) -> dict[str, Any]:
    """Документ CycloneDX. Названия проекта, номеров находок, кодовых баз и путей к файлам приложение в него не добавляет.
    Имя и версия компонента – как в выгрузке или в сведениях Hub: путь, записанный там вместо имени, останется, и страница
    называет такие имена (`path_like`)."""
    return {"$schema": "http://cyclonedx.org/schema/bom-1.6.schema.json", "bomFormat": "CycloneDX",
            "specVersion": SPEC_VERSION, "serialNumber": f"urn:uuid:{serial}", "version": 1,
            "metadata": {"timestamp": timestamp, "tools": {"components": [
                {"type": "application", "name": "Local Triage", "version": app_version}]}},
            "components": export.components, "vulnerabilities": export.records}
