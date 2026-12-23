"""«Справка» 0.10.0.dev42 (план dev42, развилка 12): сведения о стенде берутся из программы, оглавление ведёт к разделам,
названия кнопок в справке – те же, что в интерфейсе на обоих языках, таблица VEX совпадает с выгрузкой."""

from __future__ import annotations

import html
import json
import re
import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).parent))

from app import examples, vex  # noqa: E402
from app.routes import examples as route  # noqa: E402
from test_i18n import web_en  # noqa: E402, F401
from test_npm_stand import stand  # noqa: E402, F401
from test_web import ORIGIN, web  # noqa: E402, F401

ROOT = Path(__file__).resolve().parents[1]
TEMPLATE = (ROOT / "app/templates/help.html").read_text(encoding="utf-8")
MSGIDS = list(dict.fromkeys(re.findall(r'_\("((?:[^"\\]|\\.)*)"', TEMPLATE)))
SUPERVISOR = (ROOT / "npm/lib/supervisor.js").read_text(encoding="utf-8")


@pytest.fixture(autouse=True)
def no_background_downloads(monkeypatch):
    """Стенд npm при запуске скачивает примеры в фоне: справке это не нужно, а неудача осталась бы в памяти приложения и
    попала бы на страницу «Примеры» соседних тестов."""
    monkeypatch.setattr(examples, "fetch_all_background", lambda *a, **k: None)


def catalog() -> dict[str, str]:
    result: dict[str, str] = {}
    for path in sorted((ROOT / "app/locales/en").glob("*.json")):
        result.update(json.loads(path.read_text(encoding="utf-8")))
    return result


def fact(page: str, element: str) -> str:
    m = re.search(rf'<dd id="{element}">(.*?)</dd>', page, re.S)
    assert m, f"в справке нет строки {element}"
    return html.unescape(re.sub(r"<[^>]+>", "", m.group(1)))


# ------------------------------------------------------------------ сведения о стенде


def test_npm_stand_shows_its_own_folders_address_and_version(stand):  # noqa: F811
    from app.build_info import build_info

    page = stand.client.get("/help", headers={"host": "127.0.0.1:8791"}).text
    home = stand.settings.data_dir.parent
    assert fact(page, "help-address") == "http://127.0.0.1:8791/" and fact(page, "help-port") == "8791"
    assert fact(page, "help-home").startswith(f"{home} –")
    assert fact(page, "help-logs").startswith(f"{home / 'logs'} –")
    assert fact(page, "help-code") == str(stand.settings.repos_root)
    assert fact(page, "help-examples-folder") == str(examples.examples_root(stand.settings.repos_root))
    version = re.search(r'id="help-stand">\s*<dt>[^<]+</dt><dd>([^ <]+)', page)
    assert version and version.group(1) == build_info()["version"]
    assert 'id="help-data"' not in page and "--local-only" in page and "Скачать заново" in page
    assert "Проверить установку" in page and "local-triage --doctor --network" in page
    assert "Стенд сам скачивает недостающие примеры при запуске – запрос архивов" in page and "codeload.github.com" in page and "Диспетчер задач" in page
    assert 'id="help-net-hub"' not in page and 'id="help-start-other"' not in page


def test_npm_supervisor_keeps_the_layout_the_help_describes():
    """Справка выводит папки из DATA_DIR: данные и журналы – соседи в служебной папке, имена журналов – как в обёртке."""
    for part in ("logs: path.join(home, 'logs')", "data: path.join(home, 'data')", "`app-${day}.log`",
                 "`supervisor-${", "'postgres.log'"):
        assert part in SUPERVISOR, part


@pytest.mark.parametrize("docker", [True, False])
def test_other_installations_show_the_data_folder_instead(web, monkeypatch, docker):  # noqa: F811
    monkeypatch.setattr(route, "in_container", lambda: docker)
    page = web.client.get("/help").text
    data = fact(page, "help-data")
    assert data.startswith(str(web.settings.data_dir)) and ("docker-compose.yml" in data) is docker
    assert ("docker compose logs triage" in fact(page, "help-logs")) is docker
    assert 'id="help-home"' not in page and "--local-only" not in page and "Скачать заново" not in page
    # проверка npx --doctor, скачивание кнопкой и окно стенда – только у стенда npm; в Hub отправляет исполнитель
    assert "Проверить установку" not in page and "--doctor --network" not in page and "Диспетчер задач" not in page
    assert "При скачивании примера" not in page and "Исходники примера скачивает команда с его карточки" in page
    assert 'id="help-net-hub"' in page and 'id="help-start-other"' in page
    assert re.search(r"^  triage:$", (ROOT / "docker-compose.yml").read_text(encoding="utf-8"), re.M)


def test_port_without_number_and_host_path_of_docker(web, monkeypatch):  # noqa: F811
    from dataclasses import replace
    from types import SimpleNamespace

    from starlette.datastructures import URL

    shown = {}
    for host in ("D:/work/repos", "/srv/repos"):
        monkeypatch.setattr(route, "settings_of", lambda request, h=host: replace(web.settings, repos_root_host=h))
        for url, port in (("http://localhost/", 80), ("https://localhost/", 443), ("http://localhost:9000/", 9000)):
            facts = route.stand_facts(SimpleNamespace(base_url=URL(url)))
            assert (facts["address"], facts["port"]) == (url, port)
        shown[host] = (facts["code"], facts["examples"])
    assert shown == {"D:/work/repos": ("D:\\work\\repos", "D:\\work\\repos\\examples"),
                     "/srv/repos": ("/srv/repos", "/srv/repos/examples")}


# ------------------------------------------------------------------ содержание


def test_contents_match_the_sections(web):  # noqa: F811
    page = web.client.get("/help").text
    toc = re.search(r'<nav class="panel help-toc".*?</nav>', page, re.S).group(0)
    links = re.findall(r'<a href="#([^"]+)">([^<]+)</a>', toc)
    sections = re.findall(r'<section class="panel" id="([^"]+)"><h2>([^<]+)</h2>', page)
    assert len(sections) >= 12 and links == sections
    assert len({i for i, _ in sections}) == len(sections)


def test_links_inside_the_program_open(web):  # noqa: F811
    page = web.client.get("/help").text
    body = page[page.index('id="help-start"'):page.index('id="help-glossary"')]
    urls = sorted(set(re.findall(r'href="(/[^"]*)"', body)))
    assert {"/examples", "/tasks", "/settings/providers"} <= set(urls)
    for url in urls:
        assert web.client.get(html.unescape(url)).status_code == 200, url


def test_named_hosts_are_the_ones_the_program_uses(web):  # noqa: F811
    from urllib.parse import urlsplit

    from app.config import Settings

    page = web.client.get("/help").text
    assert f"<code>{urlsplit(Settings.from_env({}).osv_url).hostname}</code>" in page
    assert f"<code>{examples.HOST}</code>" in page


@pytest.mark.parametrize("fixture, suffix", [("web", ""), ("web_en", ".en")])
def test_repository_links_lead_to_existing_files_in_the_interface_language(request, fixture, suffix):
    page = request.getfixturevalue(fixture).client.get("/help").text
    prefix = "https://github.com/pikov-vitaliy/local-triage-for-students/blob/main/"
    files = re.findall(rf'href="{re.escape(prefix)}([^"]+)"', page)
    assert files == [f"docs/stand-student-guide{suffix}.md", f"docs/stand-teacher-guide{suffix}.md", "LICENSE",
                     "THIRD-PARTY-NOTICES.md", "examples/catalog/NOTICE.md"]
    assert all((ROOT / name).is_file() for name in files)


def test_network_list_names_every_column_of_the_research_preview():
    """Строка о провайдере перечисляет всё, что показывает предпросмотр (sca_research.row_text), а не только координаты."""
    from app import sca_research

    row = sca_research.row_text({"name": "demo", "version": "1.0", "ecosystem": "npm"})
    named = {"ecosystem": "экосистема", "component": "имя", "version": "версия компонента", "identity_kind": "вид идентичности",
             "hub_fix_candidate": "версия исправления из выгрузки", "vulnerability_ids": "номера уязвимостей"}
    assert set(row) == {"input_ref", *named}
    line = next(m for m in MSGIDS if m.startswith("При исследовании компонентов провайдером"))
    assert all(words in line for words in named.values()) and "ответ OSV" in line


def test_pages_name_everything_a_question_sends():
    """Справка, карточка и предпросмотр отметки называют то, что вопрос добавляет к данным разбора (prompts.build_ask_messages):
    текст вопроса, прежний разбор и историю – столько прежних вопросов, сколько берёт app/ask.py."""
    from app import ask

    assert ask.ASK_HISTORY_MAX == 3
    for name in ("help.html", "findings/card.html", "projects/external.html"):
        text = (ROOT / "app/templates" / name).read_text(encoding="utf-8")
        line = next(m for m in re.findall(r'_\("((?:[^"\\]|\\.)*)"', text) if "прежних вопросов с ответами" in m)
        assert "до трёх прежних вопросов" in line and ("прежний разбор" in line or "свой разбор" in line), name
        assert "текст вопроса" in line or "получает вопрос" in line, name
        english = catalog()[line]
        assert "up to three earlier questions with answers" in english and "analysis" in english, name


def test_tasks_section_says_what_the_page_lists_as_finished():
    """Завершёнными страница «Задачи» показывает только разборы и исследования: загрузок и скачиваний среди них нет."""
    import inspect

    from app import tasks

    source = inspect.getsource(tasks.recent)
    assert "run_item(" in source and "research_item(" in source
    assert "feed_items(" not in source and "example_items(" not in source
    assert any("последние завершённые разборы и исследования" in m for m in MSGIDS)
    assert any(m.startswith("Страница {link} в шапке показывает, что идёт сейчас:") and "заверш" not in m for m in MSGIDS)


def test_time_estimates_need_the_number_of_answers_the_help_names():
    from types import SimpleNamespace

    from app import journal, tasks

    def eta(*seconds):
        payload = json.dumps({"model_durations": list(seconds)})
        return journal.eta_median(SimpleNamespace(_one=lambda *a: {"payload_json": payload}), 1)

    assert eta(5, 6) is None and eta(5, 6, 7) == 6 and tasks.USUAL_MIN == 3
    # замеров нужно три, но первый ответ может не считаться: справка числа не обещает
    line = next(m for m in MSGIDS if "оценка оставшегося времени" in m)
    assert "после нескольких ответов модели, первые могут не считаться" in line and "трёх" not in line
    assert any("не меньше трёх замеров, текущий прогон не считается" in m for m in MSGIDS)


def test_last_request_line_covers_every_kind_of_work():
    from app import llm_link

    line = next(m for m in MSGIDS if "последний запрос к провайдеру" in m)
    assert set(llm_link.WORK_LABELS) == {"triage", "ask"}
    assert "разбор находки" in line and "вопрос к модели" in line


def test_help_does_not_count_examples_by_hand():
    texts = MSGIDS + [catalog()[m] for m in MSGIDS]
    bad = [t for t in texts if re.search(r"десят|одиннадцат|двенадцат|\bten\b|\beleven\b|\btwelve\b|\d+ (?:пример|example)", t, re.I)]
    assert not bad, bad


def test_c_and_cpp_examples_are_in_the_catalog_without_components():
    found = {e["title"]: (e["languages"], e["export"]["sca"]) for e in examples.load_catalog()["examples"]
             if e["title"] in ("Vulnserver", "exploit_me")}
    assert found == {"Vulnserver": (["C"], 0), "exploit_me": (["C++"], 0)}
    assert any("Vulnserver (C) и exploit_me (C++)" in m for m in MSGIDS)


# названия в кавычках, которых нет в каталоге отдельной строкой: русский текст – английский; оба стоят внутри одной строки
# каталога
INSIDE = {"код не секретный": "code is not secret", "Задание устарело": "The task is outdated",
          "лицензия не установлена": "licence not determined", "анализ не завершён": "analysis not finished",
          "Готово": "Done"}
# надпись кнопки, которую шаблон собирает из двух строк каталога
JOINED = {"Сохранить и пробный ответ (расходует токены)": ("Сохранить и пробный ответ", "(расходует токены)")}


def test_button_names_are_the_ones_on_the_screen_in_both_languages():
    known = catalog()
    outside = {k: v for k, v in known.items() if k not in MSGIDS}  # сама справка себе не источник
    checked = 0
    for msgid in MSGIDS:
        for name in re.findall(r"«([^«»]+)»", msgid):
            english = known[msgid].lower()
            if name == "VEX (CycloneDX)":  # в шаблоне это имя не переводится
                assert name in (ROOT / "app/templates/sca/index.html").read_text(encoding="utf-8")
                shown = name
            elif name == "?":  # знак счётчика «Задач»
                assert "(unknown?'?':'')" in (ROOT / "app/static/observability.js").read_text(encoding="utf-8")
                shown = name
            elif name.startswith("Прежний процесс приложения"):  # сообщение окна стенда
                shown = re.search(r"say\(t\('" + re.escape(name) + r"', '([^']+)'\)\)", SUPERVISOR).group(1)
            elif name in JOINED:
                shown = " ".join(known[part] for part in JOINED[name])
            elif name in INSIDE:
                shown = INSIDE[name]
                assert any(name in k and shown in v for k, v in outside.items()), name
            else:
                full = next((k for k in (name, name + " ({n})") if k in known), None)
                assert full, f"в интерфейсе нет «{name}»: {msgid[:80]}"
                shown = known[full].removesuffix(" ({n})")
            assert f'"{shown.lower()}"' in english, f"«{name}» в английской справке – не \"{shown}\": {known[msgid]}"
            checked += 1
    assert checked >= 50


def test_vex_table_repeats_the_rules_of_the_export(web):  # noqa: F811
    page = web.client.get("/help").text
    table = re.search(r'id="help-vex-states">(.*?)</table>', page, re.S).group(1)
    rows = dict(re.findall(r'<tr><td>([^<]+)</td><td class="mono">([^<]+)</td></tr>', table))
    ok = "ok"
    component = vex.component_of("npm", "demo", "1.0")
    pair = [vex.Item(number=str(n), component=component, ids=("CVE-2020-0001",), state=state, concluded=True, detail="Текст.",
                     targets={}) for n, state in enumerate((vex.FALSE_POSITIVE, vex.NOT_AFFECTED), 1)]
    diverged = vex.collect(pair).records
    assert len(diverged) == 1 and "detail" not in diverged[0]["analysis"]
    expected = {
        "нет решения, «Отложить», «неясно» или решение устарело": {vex.state_of("stale", "true_positive", "agree", "actual")[0],
                                                               vex.state_of("none", "", "", "")[0]},
        "«обновить», уточнение «актуальна»": {vex.state_of(ok, "true_positive", "agree", "actual")[0]},
        "«обновить», уточнение «анализ не завершён» или не выбрано": {vex.state_of(ok, "true_positive", "agree", s)[0]
                                                                for s in ("not_finished", "")},
        "«Риск принят», уточнение «неактуальна для продукта»": {vex.state_of(ok, "risk_accepted", "risk_accepted", "not_actual")[0]},
        "«Риск принят», уточнение «нейтрализована принятыми мерами»": {vex.state_of(ok, "risk_accepted", "risk_accepted", "neutralized")[0]},
        "«Риск принят» без уточнения, например принятый из Hub": {vex.state_of(ok, "risk_accepted", "hub", "not_actual")[0]},
        "«ложное срабатывание»": {vex.state_of(ok, "false_positive", "disagree", "")[0]},
        "решения по находкам с одной уязвимостью и одним компонентом дают разные состояния": {diverged[0]["analysis"]["state"]},
    }
    assert {k: {v} for k, v in rows.items()} == expected


def test_english_help_has_every_section_and_no_russian(web_en):  # noqa: F811
    page = web_en.client.get("/help").text
    body = page[page.index('<nav class="panel help-toc"'):page.index("</main>")]
    assert body.count('<section class="panel" id="help-') == TEMPLATE.count('<section class="panel" id="help-')
    data = str(web_en.settings.data_dir)
    assert not re.findall(r"[А-Яа-яЁё]+", html.unescape(body).replace(data, "")), "русский текст в английской справке"


# ------------------------------------------------------------------ прежние неверные фразы

# Правило пересказывали в нескольких местах, и каждый пересказ терял своё условие. Полная формулировка теперь одна (справка или
# руководство), а эти пересказы не возвращаются. Сравнение – без учёта регистра, переносов и разметки «**».
RETIRED = {
    "кто отвечает на вопрос": (
        "отвечает модель того профиля, которым сделан разбор", "профилю, которым этот разбор получен",
        "отвечает профиль, которым сделан разбор", "профилем, которым получен разбор", "модель профиля разбора",
        "goes to the profile that produced that analysis", "the model of the profile that made the analysis replies"),
    "что уходит провайдеру и OSV": (
        "первый запрос заранее показывает предпросмотр", "первое сообщение провайдеру целиком", "первая строка, целиком",
        "the first request beforehand", "first message to the provider in full", "first row, in full",
        "если запрос включён и экосистема поддерживается"),
    "«Согласен с агентом»": (
        "только если в исследовании есть вывод", "если компонент исследован и в исследовании есть вывод",
        "исследовании компонента есть вывод по этой находке", "у одной отмеченной находки вывод исследования",
        "запишет решение каждой отмеченной", "запишет решение всем отмеченным", "запишется всем отмеченным",
        "запишутся каждой отмеченной", "запишут каждой отмеченной", "запишутся всем отмеченным",
        "only if the research has a conclusion", "research has a conclusion for this", "for every ticked finding",
        "give every ticked finding", "for all findings ticked"),
    "обоснование в файле VEX": (
        "исключений два", "в трёх случаях", "two exceptions", "in three cases", "только без внутренних номеров анализатора",
        "как написано, без внутренних номеров анализатора", "идёт в файл как написано: прочитайте",
        "only without the analyzer's internal numbers", "goes into the file as written: read"),
    "когда начнётся разбор находки": (
        "прогона нет – нажмите «разобрать моделью»", "otherwise press analyze with the model"),
    "оценка времени": (
        "первый ответ после загрузки модели", "оценка после трёх ответов", "не раньше чем после трёх ответов",
        "когда набралось три", "first answer after the model loads", "estimate after three answers",
        "at least three answers in this run", "three suitable measurements"),
    "решения SAST": (
        "выберите «не согласен»", "выбрать «не согласен»", "«не согласен» без итогового вердикта",
        "«согласен» использует текущий вердикт", "«согласен» можно выбрать", "сначала выберите «согласен»",
        "or choose \"disagree\"", "first choose \"agree\"", "\"agree\" can be chosen"),
    # когда нет и файла, и среза, уходит код из выгрузки, а в нём бывает не одна строка; при сохранённом срезе – срез
    "что получает модель при разборе": (
        "модель видит только одну строку", "модель видит только строку кода из выгрузки", "модель видит только строку из выгрузки",
        "модель увидит только строку из выгрузки", "the model sees only the export line", "will see only the export line",
        "sees only the code line from the export", "видит только код из выгрузки", "увидит только код из выгрузки",
        "sees only the code from the export"),
    # значения имени и версий берутся из выгрузки: чего в них нет, программа не проверяет – обещать отсутствие нельзя
    "состав задания SCA": (
        "номеров ast, кода, путей", "кодовые базы, пути, номера находок", "отдельных полей для путей", "кода и номеров ast в нём нет",
        "после подтверждения сомнительного имени он", "номерами уязвимостей, без кода", "с версиями, без кода",
        "других данных проекта провайдер не получает", "код репозитория не отправляются", "обезличенный состав задания",
        "the system name, codebases, paths, finding numbers", "no separate fields for", "vulnerability numbers, no code",
        "their versions, no code", "receives no other project data", "repository code are not sent"),
    "какой стенд затронет команда": (
        "обратится к стенду в обычной папке", "works with the stand in the usual folder", "просто откроет браузер со стендом",
        "just opens the browser with the running",
        "она откроет браузер с этим стендом, иначе", "it opens the browser with this stand, otherwise",
        "прежние базы лежат", "previous databases are in", "стенд ставил python без uv", "installed python without uv"),
    "профиль для примеров": (
        "каждому новому проекту из скачиваемых", "every new project created from a downloadable"),
    "куда ведёт «Дальше»": (
        "сохраняет и открывает следующую непроверенную", "saves it and opens the next unreviewed"),
    # сколько повторов и какой кэш – только в ARCHITECTURE, и там по протоколам
    "повторы и кэш": (
        "отправляется на один повтор", "берётся готовый вердикт", "берут готовый вердикт", "этой же модели для неизменившихся",
        "reuse the existing verdict"),
    # язык ответа модель выбирает сама, пометка ставится, когда расхождение видно
    "язык ответа модели": (
        "объяснения модель пишет на языке", "объяснения она пишет на языке", "writes its explanations in the interface",
        "пришёл не на языке интерфейса, карточка это отмечает"),
    "отказ 401 и 403": (
        "провайдер не принял ключ (http 401", "или 403 – провайдер не принял ключ", "did not accept the key (http 401",
        "or 403: the provider did not accept"),
    # npmShown в журнале окна стоит после «пакет npm» или npm package, а не после npm
    "как найти версию в журнале": ("где есть npm <версия>", "contains npm <version>"),
    # запрос строит row_text, и номера в нём есть (решение П19)
    "номера уязвимостей в задании": ("в задание сейчас не входят", "идентификаторы уязвимостей в строки не входят"),
    "дубли и окно контекста": (
        "на то, что видит модель, не влияет", "всё равно получают вердикт, полученный"),
    "что нужно установке стенда": (
        "на linux нужны программы curl", "the stand needs the curl", "сам скачает python и", "downloads python and everything"),
    "WARN и пропавшая база": (
        "он закончит прерванное обновление и вернёт базу сам", "it finishes the interrupted update and puts the database"),
    "вердикт есть не у каждой находки": (
        "итог всегда видны", "are always visible in step 2", "вердикт по каждой находке sast", "verdict for each sast finding"),
}


def plain(text: str) -> str:
    return " ".join(text.replace("**", "").replace("`", "").replace('\\"', '"').split()).casefold()


def reader_texts(root: Path) -> dict[str, str]:
    """Тексты, которые читает человек: документы (без ADR, журналов и истории изменений), страницы, сценарии, каталог."""
    paths = [*root.glob("README*.md"), root / "npm/README.md", *root.glob("docs/*.md"), *root.glob("app/templates/**/*.html"),
             *root.glob("app/static/*.js"), *root.glob("app/locales/en/*.json")]
    return {p.relative_to(root).as_posix(): plain(p.read_text(encoding="utf-8")) for p in paths}


def retired_in(texts: dict[str, str]) -> list[str]:
    return [f"{name}: {phrase} ({rule})" for name, text in texts.items() for rule, phrases in RETIRED.items()
            for phrase in phrases if phrase in text]


def test_retired_phrases_do_not_come_back():
    planted = {"образец.md": plain("Отвечает модель того **профиля**,\n  которым сделан разбор.")}
    assert len(retired_in(planted)) == 1  # проверка видит фразу через перенос и разметку
    assert all(phrase == plain(phrase) for phrases in RETIRED.values() for phrase in phrases)
    texts = reader_texts(ROOT)
    assert {"README.md", "npm/README.md"} <= set(texts) and ("README.ru.md" in texts) == (ROOT / "README.ru.md").is_file()
    assert len([n for n in texts if n.startswith("docs/")]) > 20 and len([n for n in texts if n.endswith(".html")]) > 50
    assert not retired_in(texts), "\n".join(retired_in(texts))


# полная формулировка правила – дословно в каждом месте, где она приведена
CANON = {
    "На вопрос отвечает модель профиля, которым сделан разбор; если профиль разбора не записан – модель профиля проекта.":
        ("app/templates/help.html", "app/templates/projects/external.html", "README.md", "docs/external-providers.md"),
    "«Согласен с агентом» у всех отмеченных находок должен быть одинаковый вывод агента, иначе не сохранится ничего.":
        ("app/templates/help.html", "app/templates/sca/card.html", "docs/stand-student-guide.md",
         "docs/stand-teacher-guide.md"),
    "With \"Agree with agent\", all ticked findings must have the same agent conclusion, otherwise nothing is saved.":
        ("app/locales/en/dev42_docs.json", "app/locales/en/sca_tpl.json", "docs/stand-teacher-guide.en.md"),
    "Разбор начнётся, если модель доступна, находка есть в текущей выгрузке, а у проекта нет незавершённого прогона, в том "
    "числе на паузе.": ("app/templates/help.html", "docs/stand-student-guide.md"),
    "без внутренних номеров анализатора и ссылок, в которых они есть":
        ("app/templates/help.html", "app/templates/sca/vex.html", "docs/stand-student-guide.md", "npm/README.md", "README.md"),
    "Код берётся из клона, а если файла в клоне нет – из сохранённого среза. Нет ни файла, ни среза – модель видит код из "
    "выгрузки. Если строка из выгрузки в файле не подтвердилась, модель получает и её.":
        ("app/templates/help.html", "README.md", "docs/external-providers.md", "docs/lan-model-server.md"),
    "просмотрите строки задания в предпросмотре: провайдер получит всё, что в них записано":
        ("app/templates/help.html", "README.md", "docs/external-providers.md"),
    "той же командой, что и в первый раз":
        ("app/templates/help.html", "npm/README.md", "docs/stand-student-guide.md", "docs/stand-teacher-guide.md"),
    "with the same command as the first time":
        ("app/locales/en/dev42_docs.json", "npm/README.md", "docs/stand-student-guide.en.md", "docs/stand-teacher-guide.en.md"),
    "--new-database и --reinstall не повторяйте":
        ("app/templates/help.html", "npm/README.md", "docs/stand-student-guide.md"),
    "do not repeat --new-database and --reinstall":
        ("app/locales/en/dev42_docs.json", "npm/README.md", "docs/stand-student-guide.en.md"),
    "Приложение просит модель отвечать на языке интерфейса": ("app/templates/help.html", "npm/README.md"),
    "The app asks the model to answer in the interface language":
        ("app/locales/en/dev42_docs.json", "npm/README.md", "docs/stand-student-guide.en.md"),
    "Файл сохраняется на ваш компьютер, передаёте его вы сами":
        ("app/templates/help.html", "app/templates/sca/vex.html", "npm/README.md", "docs/stand-student-guide.md", "README.md"),
    "The file is saved to your computer; you pass it on yourself":
        ("app/locales/en/dev42_docs.json", "app/locales/en/dev42_vex.json", "npm/README.md", "docs/stand-student-guide.en.md"),
    "Копии может не быть. --new-database создаст пустую базу и не восстановит пропавшие решения":
        ("docs/stand-student-guide.md", "docs/stand-teacher-guide.md"),
    "A backup may not exist. --new-database creates an empty database and does not recover the missing decisions":
        ("docs/stand-student-guide.en.md", "docs/stand-teacher-guide.en.md"),
}


def test_rules_are_worded_the_same_in_every_place():
    texts = reader_texts(ROOT)
    if (ROOT / "README.ru.md").is_file():  # открытый снимок: русский README лежит в README.ru.md, README.md – английский
        texts["README.md"] = plain((ROOT / "README.ru.md").read_text(encoding="utf-8"))
    missing = [(name, phrase) for phrase, names in CANON.items() for name in names if plain(phrase) not in texts[name]]
    assert not missing, missing


# ------------------------------------------------------------------ сверка перед выпуском dev42


@pytest.mark.parametrize(("lang", "quoted"), [("ru", r"кнопкой «([^»]+)»"), ("en", r'with the "([^"]+)" button')])
def test_archive_hint_names_the_button_as_it_is_labelled(request, lang, quoted):
    """Подсказка пустого архива зовёт нажать кнопку: подпись кнопки в списке проектов – та же, на обоих языках."""
    from test_web import create_project

    client = request.getfixturevalue("web" if lang == "ru" else "web_en").client
    pid = create_project(client, "Проверка подписи")
    row = client.get("/").text
    form = row[row.index(f'action="/projects/{pid}/archive"'):]
    label = html.unescape(re.sub(r"<[^>]+>", "", re.search(r"<button[^>]*>(.*?)</button>", form, re.S).group(1))).strip()
    hint = re.search(quoted, html.unescape(client.get("/projects/archive").text))
    assert hint and hint.group(1) == label


def test_readme_names_the_real_page_size_and_no_old_worker():
    readme = next(p for p in (ROOT / "README.ru.md", ROOT / "README.md") if p.is_file()).read_text(encoding="utf-8")
    assert re.findall(r"перейти к номеру; по умолчанию (\d+)", readme) == ["200"]  # выдачу проверяет соседний тест
    assert "Замените исполнитель на поставляемый с этой версией" in readme and "0.9.25.dev2, протокол 2" not in readme


def test_tables_named_in_the_readme_show_200_rows_by_default(web, tmp_path):  # noqa: F811
    """Размер страницы – по строкам в выдаче, а не по константе и не по подписи: 200 на первой странице, 5 на второй."""
    from test_feeds import load_cwe
    from test_sca_cvss import row, upload_table
    from test_web import create_project

    pid = create_project(web.client, "Большая выгрузка")
    upload_table(web, pid, [row(str(n), f"org.demo:lib-{n}", "5.0") for n in range(1, 206)])
    weakness = ('<Weakness ID="{n}" Name="Demo {n}" Abstraction="Base" Structure="Simple" Status="Draft">'
                '<Description>Demo.</Description></Weakness>')
    load_cwe(web, tmp_path, '<Weakness_Catalog xmlns="http://cwe.mitre.org/cwe-7" Name="CWE" Version="9.9" Date="2026-01-01">'
             '<Weaknesses>' + "".join(weakness.format(n=n) for n in range(5001, 5206)) + '</Weaknesses></Weakness_Catalog>')
    for address, mark in ((f"/projects/{pid}/findings", r'<tr id="finding-(\d+)"'),
                          (f"/projects/{pid}/sca", r'data-component="([^"]+)"'),
                          (f"/projects/{pid}/components", r'<tr id="component-([^"]+)"'),
                          ("/cwe", r'data-label="ID"[^>]*><strong[^>]*>\s*<a [^>]*href="/cwe/CWE-(\d+)"')):
        pages = [web.client.get(address + tail).text for tail in ("", "?page=2")]
        first, second = (re.findall(mark, page) for page in pages)  # список, а не множество: повтор строки – ошибка
        assert (len(first), len(second), len({*first, *second})) == (200, 5, 205), address
        for page, span in zip(pages, ("1–200", "201–205"), strict=True):
            assert re.search(r'<option value="200" selected', page), address
            assert re.search(span + r"\D+205", re.sub(r"<[^>]+>|\s+", "", page)), (address, span)


@pytest.mark.parametrize(("lang", "label", "first", "ready"), [("ru", "Повторить", "Если первое скачивание", "Demo Library готова сразу"),
                                                               ("en", "Retry", "If the first download", "Demo Library is ready right away")])
def test_start_block_names_the_button_shown_after_a_failed_download(stand, monkeypatch, lang, label, first, ready):  # noqa: F811
    entry = next(e for e in examples.load_catalog()["examples"] if examples.is_downloadable(e))
    monkeypatch.setitem(examples._STATE, entry["id"], {"phase": "failed", "message": "нет сети"})
    assert stand.client.post("/settings/language", data={"lang": lang}, headers=ORIGIN,
                             follow_redirects=False).status_code == 303
    page = html.unescape(stand.client.get("/examples").text)
    card = page[page.index(f'id="ex-{entry["id"]}"'):]
    button = re.search(rf'action="/examples/{entry["id"]}/fetch".*?</svg>(.*?)</button>', card, re.S).group(1).strip()
    start = re.sub(r"<[^>]+>", "", page[page.index('id="start"'):page.index('class="example-grid')])
    assert button == label
    assert re.search(rf'[«"]{label}[»"]', start) and first in start and ready in start
