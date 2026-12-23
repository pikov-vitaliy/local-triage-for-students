"""Выгрузка VEX через приложение (ADR-0161): решения, ответы агента, исследование и наборы дефекта – из базы, документ –
скачанный файл, счёт – со страницы. Каждый файл проверяется закреплённой схемой CycloneDX 1.6 и отдельно – по тому, чего
схема не требует. Пакеты, версии и номера выдуманы."""

from __future__ import annotations

import json
import re

import pytest

import cyclonedx_schema as schema
from app import __version__
from app.models import Finding, ScaAnswer
from app.routes import sca as sca_routes
from test_db_stage2 import load
from test_sca_applicability import put_research
from test_sca_residual import finding as record
from test_sca_residual import research
# причина: web – общая заготовка pytest, она подставляется по имени параметра (так во всех тестах маршрутов)
from test_web import ORIGIN, create_project, web  # noqa: F401

CVE, OTHER, AST = "CVE-2099-1001", "CVE-2099-1002", "AST-2026-000101"
OUTSIDE, INSIDE = [{"introduced": "1.0.0", "fixed": "1.2.5"}], [{"introduced": "1.0.0", "fixed": "1.6.0"}]
PARSER = "pkg:maven/org.example/example-parser@1.2.0"


class Stand:
    """Проект с находками SCA и обращения к нему: решение, файл, страница."""

    def __init__(self, web):  # noqa: F811 – причина: параметр назван как заготовка pytest
        self.client, self.db, self.store = web.client, web.app.state.db, web.app.state.feeds
        self.pid = create_project(web.client, "Проект Полярная звезда")

    def load(self, *findings: Finding) -> None:
        load(self.db, self.pid, list(findings))

    def decide(self, number, verdict="true_positive", kapo="actual", comment="Обоснование оператора.", decision=None,
               **extra) -> None:
        if verdict == "risk_accepted":  # «Риск принят» – само решение, а не вывод
            verdict, decision = "", "risk_accepted"
        self.db.save_review(self.pid, number, final_verdict=verdict, final_comment=comment, reviewed=True, kapo_state=kapo,
                            decision=decision or "disagree", **extra)

    def set_review(self, number, **columns) -> None:
        """Правка строки решения мимо формы: принятие из Hub и пары, которых форма не допускает."""
        with self.db._tx() as c:
            c.execute(f"UPDATE reviews SET {', '.join(f'{k} = ?' for k in columns)} WHERE project_id = ? AND hub_id = ?",
                      (*columns.values(), self.pid, number))

    def research(self, data, number="90001") -> int:
        return put_research(self.db, self.pid, self.db.sca_snapshot(self.pid, number).research_ref, data)

    def answer(self, **fields) -> dict:
        """Ответ агента по пакету; возвращает его, как его видит карточка."""
        self.db.save_sca_answers(self.pid, "агент", [ScaAnswer(**{
            "component": "org.example:example-parser", "version": "1.2.0", "ecosystem": "maven", "conclusion": "update",
            "recommended_version": "1.5.0", "explanation": "Пояснение агента.", "vulnerabilities": [AST], **fields})])
        return self.db.sca_snapshot(self.pid, "90001").latest_answer

    def agree(self, number="90001", verdict="true_positive", kapo="actual", comment="Согласен.") -> None:
        latest = self.db.sca_snapshot(self.pid, number).latest_answer
        self.decide(number, verdict, kapo, comment, "agree", answer_sig=sca_routes.answer_signature(latest))

    def defect(self, number="90001") -> dict:
        snap = self.db.sca_snapshot(self.pid, number)
        return sca_routes.sca_defect(snap, self.store, self.pid, Finding.from_dict(snap.row["data"]), snap.review)

    def file(self) -> dict:
        answer = self.client.get(f"/projects/{self.pid}/sca/vex.json")
        assert answer.status_code == 200, answer.text
        assert answer.headers["content-type"] == "application/vnd.cyclonedx+json; version=1.6"
        assert re.fullmatch(r'attachment; filename="vex-\d{4}-\d\d-\d\d\.cdx\.json"', answer.headers["content-disposition"])
        doc = json.loads(answer.content.decode("utf-8"))
        check_document(doc)
        return doc

    def records(self) -> dict[tuple[str, str], dict]:
        found = {(v["id"], v["affects"][0]["ref"]): v for v in self.file()["vulnerabilities"]}
        return found

    def one(self) -> dict:
        found = self.file()["vulnerabilities"]
        assert len(found) == 1, found
        return found[0]

    def page(self) -> str:
        answer = self.client.get(f"/projects/{self.pid}/sca/vex")
        assert answer.status_code == 200, answer.text
        return answer.text

    def screen(self) -> dict[str, int]:
        found = dict(re.findall(r'id="vex-([a-z-]+)">(\d+)<', self.page()))
        assert len(found) == 12, found
        shown = {k: int(v) for k, v in found.items()}
        assert shown["findings"] == shown["represented"] + shown["skipped-coordinates"] + shown["skipped-identifier"]
        assert shown["pairs"] == shown["records"] + shown["repeats"]
        return shown


def check_document(doc: dict) -> None:
    """Схема, а сверх неё – версия, непустой состав, серийный номер, уникальные bom-ref и разрешимость ссылок."""
    assert schema.errors_of(doc) == []
    assert (doc["bomFormat"], doc["specVersion"], doc["version"]) == ("CycloneDX", "1.6", 1)
    assert re.fullmatch(r"urn:uuid:[0-9a-f]{8}(-[0-9a-f]{4}){3}-[0-9a-f]{12}", doc["serialNumber"])
    refs = [c["bom-ref"] for c in doc["components"]]
    assert refs and doc["vulnerabilities"] and len(set(refs)) == len(refs)
    used = [a["ref"] for v in doc["vulnerabilities"] for a in v["affects"]]
    assert set(used) == set(refs), "каждая ссылка указывает на компонент, лишних компонентов нет"
    assert all(len(v["affects"]) == 1 and v["source"]["name"] for v in doc["vulnerabilities"])
    assert all("justification" not in v["analysis"] for v in doc["vulnerabilities"])


def lib(number, *ids, component="org.example:example-parser", version="1.2.0", build="maven", **extra) -> Finding:
    """Находка SCA: номера CVE идут в cve, прочие – в vuln_ids."""
    return Finding(hub_id=number, kind="SCA", component=component, version=version, cvss=9.8, policy_severity="Critical",
                   codebase=extra.pop("codebase", "billing-core"), build_type=build, sheet="SCA Security", row=1,
                   cve=[i for i in ids if i.startswith("CVE")], vuln_ids=[i for i in ids if not i.startswith("CVE")],
                   fixed_version=extra.pop("fixed", "1.2.5"), cwe=["CWE-502"], **extra)


@pytest.fixture
def stand(web):  # noqa: F811 – причина: параметр назван как заготовка pytest
    return Stand(web)


# ============================================================================ файл

def test_two_exports_differ_only_in_the_serial_number(stand, monkeypatch):
    from app.routes import vex as routes
    monkeypatch.setattr(routes, "now_iso", lambda: "2026-12-22T09:00:00+00:00")
    stand.load(lib("90001", CVE), lib("90002", OTHER, component="@example/core", version="2.0.0", build="npm"))
    stand.decide("90001")
    first, second = stand.file(), stand.file()
    assert first.pop("serialNumber") != second.pop("serialNumber")
    assert first == second
    raw = stand.client.get(f"/projects/{stand.pid}/sca/vex.json").content.decode("utf-8")
    assert "Обоснование оператора." in raw, "русский текст в файле читается глазами"
    assert first["metadata"]["timestamp"] == "2026-12-22T09:00:00+00:00"
    assert first["metadata"]["tools"]["components"][0]["version"] == __version__


def test_reading_changes_nothing_in_the_database(stand):
    stand.load(lib("90001", CVE), lib("90002", CVE))
    stand.decide("90001")
    stand.research(research(record(CVE, OUTSIDE)))

    def dump() -> dict:
        names = [r["table_name"] for r in stand.db._all(
            "SELECT table_name FROM information_schema.tables WHERE table_schema = current_schema()"
            " AND table_type = 'BASE TABLE' ORDER BY table_name")]
        assert "reviews" in names and "hub_ops" in names
        return {n: stand.db._all(f"SELECT md5(string_agg(t::text, '|' ORDER BY t::text)) AS sum FROM {n} t") for n in names}
    before = dump()
    assert before["reviews"][0]["sum"], "решение записано"
    stand.file()
    stand.page()
    assert dump() == before


def test_application_fields_hold_no_private_data(stand):
    stand.load(lib("90001", AST, CVE, dep_path="org.example:billing-core > example-parser"), lib("90002", OTHER))
    stand.decide("90001", comment="Свой текст.")
    doc = stand.file()
    assert doc.pop("serialNumber").startswith("urn:uuid:")  # случайный: в нём могут встретиться и цифры номера находки
    text = json.dumps(doc, ensure_ascii=False)
    for private in ("90001", "90002", "billing-core", "Полярная", AST, "report.xlsx"):
        assert private not in text, private
    page = stand.page()
    assert "Обоснование оператора идёт в файл как написано" in page and "проверьте файл перед передачей" in page


def test_button_is_on_the_sca_tab_and_only_with_findings(stand):
    tab = f"/projects/{stand.pid}/sca"
    assert 'id="sca-vex"' not in stand.client.get(tab).text
    stand.load(lib("90001", CVE))
    page = stand.client.get(tab).text
    assert re.search(rf'<a class="btn" id="sca-vex" href="{tab}/vex">.*?VEX \(CycloneDX\)</a>', page, re.S)
    assert f'href="{tab}/vex.json"' in stand.page()


def test_unknown_project_is_not_found(stand):
    for tail in ("vex", "vex.json"):
        assert stand.client.get(f"/projects/999999/sca/{tail}").status_code == 404


def test_missing_findings_are_not_exported(stand):
    stand.load(lib("90001", CVE), lib("90002", OTHER, component="org.example:gone"))
    stand.load(lib("90001", CVE))
    assert stand.one()["id"] == CVE and stand.screen()["findings"] == 1


def test_english_page_and_recommendation(stand):
    stand.load(lib("90001", CVE), lib("90002", AST), lib("90003", OTHER, component="C:/work/parser.jar"))
    stand.decide("90001")
    stand.decide("90003", "risk_accepted", "neutralized", "Обновить нельзя.")
    stand.research(research(record(CVE, OUTSIDE)))

    def language(lang):
        answer = stand.client.post("/settings/language", data={"lang": lang}, headers=ORIGIN, follow_redirects=False)
        assert answer.status_code == 303, answer.text
    language("en")
    try:
        full = stand.page().replace("Проект Полярная звезда", "")
        page = re.search(r"<main.*?</main>", full, re.S).group(0)
        assert "Download VEX" in page and "SCA findings in the current export" in page
        assert not re.findall("[А-Яа-яё]+", page)
        assert "Components whose name or version looks like a path" in page and "Findings: 90003." in page
        assert stand.records()[(CVE, PARSER)]["recommendation"] == "Update org.example:example-parser to 1.5.0."
        stand.load(lib("90002", AST))
        assert "No SCA finding can go into the file" in stand.page()
    finally:
        language("ru")


# ============================================================================ состояния

@pytest.mark.parametrize("verdict, kapo, state", [
    ("true_positive", "not_finished", "in_triage"), ("true_positive", "", "in_triage"),
    ("true_positive", "actual", "exploitable"), ("risk_accepted", "neutralized", "exploitable"),
    ("risk_accepted", "not_actual", "not_affected"), ("risk_accepted", "", "in_triage"),
    ("false_positive", "false_positive", "false_positive"), ("false_positive", "", "false_positive")])
def test_decision_gives_its_state_with_the_rationale(stand, verdict, kapo, state):
    stand.load(lib("90001", CVE))
    stand.decide("90001", verdict, kapo, "Меры приняты.")
    assert stand.one()["analysis"] == {"state": state, "detail": "Меры приняты."}


def test_no_effective_conclusion_gives_in_triage_without_a_rationale(stand):
    stand.load(*(lib(str(90001 + n), f"CVE-2099-200{n}") for n in range(3)))
    stand.decide("90002", "", "", "Позже.", "later")
    stand.decide("90003", "uncertain", "", "Не ясно.")
    assert [v["analysis"] for v in stand.file()["vulnerabilities"]] == [{"state": "in_triage"}] * 3
    assert stand.screen()["bare"] == 0 and 'id="vex-drafts"' not in stand.page()


@pytest.mark.parametrize("verdict, kapo, state", [
    ("true_positive", "neutralized", "in_triage"), ("true_positive", "not_actual", "in_triage"),
    ("risk_accepted", "actual", "in_triage"), ("false_positive", "not_actual", "false_positive")])
def test_inadmissible_refinement_is_read_as_empty(stand, verdict, kapo, state):
    stand.load(lib("90001", CVE))
    stand.decide("90001", verdict, "")
    stand.set_review("90001", kapo_state=kapo)
    assert stand.one()["analysis"]["state"] == state


def test_changed_finding_makes_the_decision_stale(stand):
    stand.load(lib("90001", CVE))
    stand.decide("90001", "false_positive", "")
    assert stand.one()["analysis"]["state"] == "false_positive"
    stand.load(lib("90001", CVE, dep_path="org.example:other > example-parser"))
    assert stand.one()["analysis"] == {"state": "in_triage"}


def test_stale_agreement_is_in_triage(stand):
    stand.load(lib("90001", CVE))
    stand.answer(vulnerabilities=[CVE])
    stand.agree()
    assert stand.one()["analysis"]["state"] == "exploitable"
    stand.answer(vulnerabilities=[CVE], recommended_version="1.6.0")
    assert stand.one()["analysis"] == {"state": "in_triage"}


@pytest.mark.parametrize("kapo, before", [("not_actual", "not_affected"), ("neutralized", "exploitable")])
def test_hub_decision_over_an_operator_refinement(stand, kapo, before):
    stand.load(lib("90001", CVE))
    stand.decide("90001", "risk_accepted", kapo)
    assert stand.one()["analysis"]["state"] == before
    # как hub_pull.accept_issue: меняются поля решения Hub, уточнение остаётся
    stand.set_review("90001", decision="hub", final_verdict="risk_accepted", final_comment="Основание Hub.")
    assert stand.db.get_review(stand.pid, "90001")["kapo_state"] == kapo
    assert stand.one()["analysis"] == {"state": "in_triage", "detail": "Основание Hub."}
    stand.decide("90001", "risk_accepted", kapo, "Снова решил оператор.")
    assert stand.one()["analysis"] == {"state": before, "detail": "Снова решил оператор."}


# ============================================================================ пакеты

def test_packages_are_written_literally(stand):
    stand.load(lib("90001", CVE), lib("90002", CVE, component="org.other:example-parser"),
               lib("90003", CVE, component="example-parser"), lib("90004", CVE, component="@example/core", build="npm"),
               lib("90005", CVE, component="org.example:tool", build="Gradle-like"))
    components = {c["bom-ref"]: c for c in stand.file()["components"]}
    assert components == {
        PARSER: {"type": "library", "bom-ref": PARSER, "group": "org.example", "name": "example-parser",
                 "version": "1.2.0", "purl": PARSER},
        "pkg:maven/org.other/example-parser@1.2.0": {
            "type": "library", "bom-ref": "pkg:maven/org.other/example-parser@1.2.0", "group": "org.other",
            "name": "example-parser", "version": "1.2.0", "purl": "pkg:maven/org.other/example-parser@1.2.0"},
        "component:maven/example-parser@1.2.0": {"type": "library", "bom-ref": "component:maven/example-parser@1.2.0",
                                                 "name": "example-parser", "version": "1.2.0"},
        "pkg:npm/%40example/core@1.2.0": {"type": "library", "bom-ref": "pkg:npm/%40example/core@1.2.0",
                                          "group": "@example", "name": "core", "version": "1.2.0",
                                          "purl": "pkg:npm/%40example/core@1.2.0"},
        "component:/org.example%3Atool@1.2.0": {"type": "library", "bom-ref": "component:/org.example%3Atool@1.2.0",
                                                "name": "org.example:tool", "version": "1.2.0"}}
    assert stand.screen()["without-purl"] == 2


def test_long_versions_are_two_components(stand):
    head = "1.2.0-" + "0" * 120
    stand.load(lib("90001", CVE, version=head + "a"), lib("90002", CVE, version=head + "b"))
    stand.decide("90001")
    stand.decide("90002", "false_positive", "false_positive")
    doc = stand.file()
    assert [c["version"] for c in doc["components"]] == [head + "a", head + "b"]
    assert [v["analysis"]["state"] for v in doc["vulnerabilities"]] == ["exploitable", "false_positive"]
    assert stand.screen()["diverged"] == 0


def test_component_with_a_path_is_named_before_the_download(stand):
    stand.load(lib("90001", CVE, component="C:/work/<billing>/lib/parser.jar"), lib("90002", CVE))
    page = stand.page()
    assert stand.screen()["paths"] == 1 and stand.screen()["represented"] == 2, "находка остаётся в файле"
    names = re.search(r'<ul[^>]*id="vex-path-names".*?</ul>', page, re.S).group(0)
    assert "C:/work/&lt;billing&gt;/lib/parser.jar 1.2.0" in names and "example-parser" not in names
    stand.load(lib("90002", CVE))
    assert stand.screen()["paths"] == 0 and 'id="vex-path-names"' not in stand.page()


def test_hidden_folder_and_windows_path_are_named_and_stay_whole(stand):
    """Скрытый каталог – не домен, а диск Windows – не группа Maven: оба имени идут в файл целиком и без purl, страница
    называет их до скачивания."""
    hidden, disk = ".cache/deps/parser.jar", "C:\\work\\parser.jar"
    stand.load(lib("90001", CVE, component=hidden, build=""), lib("90002", CVE, component=disk), lib("90003", CVE))
    shown = stand.screen()
    assert (shown["paths"], shown["without-purl"], shown["represented"]) == (2, 2, 3)
    names = re.search(r'<ul[^>]*id="vex-path-names".*?</ul>', stand.page(), re.S).group(0)
    assert re.findall(r"<li[^>]*>(.*?)</li>", names) == [f"{hidden} 1.2.0", f"{disk} 1.2.0"]
    odd = [c for c in stand.file()["components"] if c["bom-ref"] != PARSER]
    assert [(c["name"], c.get("group"), c.get("purl")) for c in odd] == [(hidden, None, None), (disk, None, None)]


def test_archive_and_hidden_folder_are_whole_and_named_whatever_the_ecosystem(stand):
    """Путь к архиву у Composer и скрытый каталог после домена у Go (VEX-R3-04, VEX-R3-05): координат пакета нет, оба
    счётчика и перечень на странице их называют, обычный модуль Go рядом – с purl и без предупреждения."""
    stand.load(lib("90001", CVE, component="lib/parser.jar", build="composer"),
               lib("90002", CVE, component="github.com/.cache/parser", build="go"),
               lib("90003", CVE, component="github.com/example/parser", build="go"))
    found = {c["name"]: c for c in stand.file()["components"]}
    assert found["lib/parser.jar"] == {"type": "library", "bom-ref": "component:composer/lib%2Fparser.jar@1.2.0",
                                       "name": "lib/parser.jar", "version": "1.2.0"}
    assert found["github.com/.cache/parser"] == {
        "type": "library", "bom-ref": "component:golang/github.com%2F.cache%2Fparser@1.2.0",
        "name": "github.com/.cache/parser", "version": "1.2.0"}
    assert found["github.com/example/parser"]["purl"] == "pkg:golang/github.com/example/parser@1.2.0"
    shown = stand.screen()
    assert (shown["without-purl"], shown["paths"]) == (2, 2)
    names = re.search(r'id="vex-path-names">(.*?)</ul>', stand.page(), re.S).group(1)
    assert re.findall(r">([^<>]+)</li>", names) == ["lib/parser.jar 1.2.0", "github.com/.cache/parser 1.2.0"]


def test_path_instead_of_a_version_has_no_purl_in_the_file(stand):
    """Путь от корня на месте версии и архив в папке на «@» (VEX-R4-01, VEX-R4-02): в файле нет purl, оба счётчика и
    перечень их называют. Пакет npm с областью и таким же именем и версия «ветка» Composer – с purl."""
    stand.load(lib("90001", CVE, version="/opt/build"), lib("90002", CVE, component="@dir/parser.jar", build="composer"),
               lib("90003", CVE, component="@dir/parser.jar", build="npm"),
               lib("90004", CVE, component="vendor/console", version="dev-fix/console", build="composer"),
               lib("90005", CVE, component="vendor/console", version="@dir/parser.jar", build="composer"))
    assert {c["bom-ref"]: c.get("purl") for c in stand.file()["components"]} == {
        "component:maven/org.example%3Aexample-parser@%2Fopt%2Fbuild": None,
        "component:composer/%40dir%2Fparser.jar@1.2.0": None,
        "pkg:npm/%40dir/parser.jar@1.2.0": "pkg:npm/%40dir/parser.jar@1.2.0",
        "pkg:composer/vendor/console@dev-fix%2Fconsole": "pkg:composer/vendor/console@dev-fix%2Fconsole",
        "component:composer/vendor%2Fconsole@%40dir%2Fparser.jar": None}
    shown = stand.screen()
    assert (shown["without-purl"], shown["paths"], shown["represented"]) == (3, 4, 5)
    names = re.search(r'id="vex-path-names">(.*?)</ul>', stand.page(), re.S).group(1)
    assert sorted(re.findall(r">([^<>]+)</li>", names)) == [
        "@dir/parser.jar 1.2.0", "org.example:example-parser /opt/build", "vendor/console @dir/parser.jar",
        "vendor/console dev-fix/console"]


def test_package_name_comes_from_the_hub_library(stand):
    """Эффективная тройка – та же, что у карточки: группу назвал Hub, а в выгрузке её нет."""
    stand.load(lib("90001", CVE, component="example-parser"))
    with stand.db._tx() as c:
        c.execute("UPDATE findings SET pkg_source = 'hub', pkg_ecosystem = 'maven', pkg_name = 'org.example:example-parser'"
                  " WHERE project_id = ?", (stand.pid,))
    assert stand.file()["components"][0]["purl"] == PARSER


# ============================================================================ целевая версия

FIX = {"response": ["update"], "recommendation": "Обновить org.example:example-parser до 1.5.0."}


def fix_of(entry: dict) -> dict:
    return {k: v for k, v in {"response": entry["analysis"].get("response"),
                              "recommendation": entry.get("recommendation")}.items() if v}


def fixes(stand) -> dict[str, dict]:
    """Рекомендации по номерам; текст и проверка дефекта до и после выгрузки одни и те же."""
    before = stand.defect()
    found = {v["id"]: fix_of(v) for v in stand.file()["vulnerabilities"]}
    assert stand.defect() == before
    return found


def set_text(stand, basis, version="", excluded=()):
    """Цель и исключения набора 0 – как их сохраняет форма текста."""
    ref = stand.db.sca_snapshot(stand.pid, "90001").input_ref
    with stand.db._tx() as c:
        c.execute("INSERT INTO sca_defect_sets(project_id, input_ref, set_no, revision, excluded_json, updated_at)"
                  " VALUES (?, ?, 0, 1, ?, '2026-10-23')", (stand.pid, ref, json.dumps(list(excluded))))
    stand.db.save_sca_package_text(stand.pid, ref, 0, expect_revision=0, explanation="", ast={}, target_version=version,
                                   target_basis=basis, version_checked_sig="", text_checked_sig="", text_sig="")


def two(stand, *findings, checks=(), **extra):
    """Набор с двумя уязвимостями одного пакета, обе «актуальны»; исследование – как передано."""
    stand.load(lib("90001", CVE), lib("90002", OTHER))
    stand.decide("90001")
    stand.decide("90002")
    stand.research(research(*findings, checks=checks, **extra))


def test_verified_target_gives_response_and_version(stand):
    two(stand, record(CVE, OUTSIDE), record(OTHER, OUTSIDE))
    assert stand.defect()["check"]["state"] == "verified"
    assert fixes(stand) == {CVE: FIX, OTHER: FIX}


@pytest.mark.parametrize("verdict, kapo", [("true_positive", "not_finished"), ("risk_accepted", "neutralized"),
                                           ("false_positive", "false_positive")])
def test_only_an_actual_finding_gets_the_version(stand, verdict, kapo):
    two(stand, record(CVE, OUTSIDE), record(OTHER, OUTSIDE))
    stand.decide("90002", verdict, kapo)
    assert fixes(stand) == {CVE: FIX, OTHER: {}}


@pytest.mark.parametrize("name, target, state", [("не новее", "1.1.0", "not_newer"), ("в диапазоне", "1.2.2", "affected"),
                                                 ("не проверена", "1.4.0", "unverified")])
def test_other_check_results_give_no_version(stand, name, target, state):
    two(stand, record(CVE, OUTSIDE), record(OTHER, OUTSIDE))
    set_text(stand, "manual", target)
    assert stand.defect()["check"]["state"] == state, name
    assert fixes(stand) == {CVE: {}, OTHER: {}}


def test_no_fix_choice_gives_no_version(stand):
    two(stand, record(CVE, OUTSIDE), record(OTHER, OUTSIDE))
    set_text(stand, "no_fix")
    assert stand.defect()["check"] is None
    assert fixes(stand) == {CVE: {}, OTHER: {}}


def test_finding_without_a_defect_set_gives_no_version(stand):
    two(stand, record(CVE, OUTSIDE), record(OTHER, OUTSIDE))
    ref = stand.db.sca_snapshot(stand.pid, "90001").input_ref
    with stand.db._tx() as c:
        c.execute("INSERT INTO sca_set_members(project_id, input_ref, hub_id, set_no, no_defect_reason, updated_at)"
                  " VALUES (?, ?, '90001', NULL, 'Дефект заведён раньше.', '2026-10-23')", (stand.pid, ref))
    found = {v["id"]: v["analysis"]["state"] for v in stand.file()["vulnerabilities"]}
    assert found == {CVE: "exploitable", OTHER: "exploitable"}
    assert {v["id"]: fix_of(v) for v in stand.file()["vulnerabilities"]} == {CVE: {}, OTHER: FIX}


def test_version_is_compared_by_the_rules_of_the_package_ecosystem(stand):
    """1.5.0.post1 сравнивают только правила PyPI: по правилам Maven цель вне диапазона не доказана."""
    stand.load(lib("90001", CVE, component="demo-parser", build="pypi"))
    stand.decide("90001")
    stand.research(research(record(CVE, OUTSIDE), latest="1.5.0.post1", target="1.5.0.post1"))
    assert stand.defect()["check"]["state"] == "verified"
    assert fix_of(stand.one()) == {"response": ["update"], "recommendation": "Обновить demo-parser до 1.5.0.post1."}


def test_proof_of_one_vulnerability_is_counted_once_per_package(stand, monkeypatch):
    """Пакет во многих кодовых базах: для одной цели и одного номера расчёт один, а рекомендация – та же (VEX-5)."""
    from app import vex
    stand.load(*(lib(f"9000{n}", CVE, OTHER, codebase=f"billing-{n}") for n in range(1, 5)))
    for n in range(1, 5):
        stand.decide(f"9000{n}")
    stand.research(research(record(CVE, OUTSIDE), record(OTHER, OUTSIDE)))
    calls, real = [], vex.fix_applies
    monkeypatch.setattr(vex, "fix_applies", lambda *args: calls.append(args[1:3]) or real(*args))
    assert {v["id"]: fix_of(v) for v in stand.file()["vulnerabilities"]} == {CVE: FIX, OTHER: FIX}
    assert sorted(calls) == [("1.5.0", CVE), ("1.5.0", OTHER)]


def test_target_is_the_one_of_the_own_set(stand):
    two(stand, record(CVE, OUTSIDE), record(OTHER, OUTSIDE))
    ref = stand.db.sca_snapshot(stand.pid, "90001").input_ref
    with stand.db._tx() as c:
        c.execute("INSERT INTO sca_defect_sets(project_id, input_ref, set_no, revision, excluded_json, updated_at)"
                  " VALUES (?, ?, 1, 1, '[]', '2026-10-23')", (stand.pid, ref))
        c.execute("INSERT INTO sca_set_members(project_id, input_ref, hub_id, set_no, no_defect_reason, updated_at)"
                  " VALUES (?, ?, '90002', 1, '', '2026-10-23')", (stand.pid, ref))
    stand.db.save_sca_package_text(stand.pid, ref, 1, expect_revision=0, explanation="", ast={}, target_version="1.4.0",
                                   target_basis="manual", version_checked_sig="", text_checked_sig="", text_sig="")
    assert {v["id"]: fix_of(v) for v in stand.file()["vulnerabilities"]} == {CVE: FIX, OTHER: {}}


NOFIX = [{"introduced": "0", "fixed": None, "last_affected": "1.5.0"}]


def test_residual_vulnerability_of_the_set_gets_no_version(stand):
    two(stand, record(CVE, OUTSIDE), record(OTHER, NOFIX))
    view = stand.defect()
    assert view["check"]["state"] == "verified" and [r["id"] for r in view["residual"]] == [OTHER]
    assert fixes(stand) == {CVE: FIX, OTHER: {}}


def test_residual_under_an_alias_gets_no_version(stand):
    two(stand, record(CVE, OUTSIDE), record("GHSA-nnnn-oooo-ffff", NOFIX, aliases=[OTHER]))
    assert stand.defect()["check"]["state"] == "verified"
    assert fixes(stand) == {CVE: FIX, OTHER: {}}


def test_operator_applicability_decision_does_not_soften_the_check(stand):
    two(stand, record(CVE, OUTSIDE), record(OTHER, INSIDE, ["1.6.0"]))
    assert stand.defect()["check"]["state"] == "affected"
    applicability(stand, OTHER, "not_product", 1)
    assert stand.defect()["check"]["state"] == "verified", "решение оператора убрало класс из проверки дефекта"
    assert fixes(stand) == {CVE: FIX, OTHER: {}}


@pytest.mark.parametrize("ranges", [[], [{"introduced": "1.0.0-vendor", "fixed": "1.2.9-vendor"}]],
                         ids=["диапазонов нет", "диапазон не сравнивается"])
def test_unproven_range_gives_no_version_even_when_the_operator_dropped_it(stand, ranges):
    two(stand, record(CVE, OUTSIDE), record(OTHER, ranges))
    applicability(stand, OTHER, "not_product", 1)
    assert stand.defect()["check"]["state"] == "verified"
    assert fixes(stand) == {CVE: FIX, OTHER: {}}


def test_vulnerability_absent_from_the_research_gets_no_version(stand):
    two(stand, record(CVE, OUTSIDE))
    assert stand.defect()["check"]["state"] == "verified"
    assert fixes(stand) == {CVE: FIX, OTHER: {}}


def hub_check(ranges, version="1.4.2", number=CVE):
    return {"role": "hub", "version": version, "findings": [record(number, ranges)],
            "coverage": [{"purpose": "vulnerabilities", "status": "ok", "complete": True}]}


HUB_OUTSIDE = [{"introduced": "1.0.0", "fixed": "1.4.5"}]  # версию Hub 1.4.2 затрагивает, цель 1.5.0 – нет


@pytest.mark.parametrize("ranges, want", [(INSIDE, {}), (HUB_OUTSIDE, FIX), ([], {})],
                         ids=["включает цель", "не включает", "диапазонов нет"])
def test_records_of_the_hub_version_check_are_read(stand, ranges, want):
    two(stand, record(CVE, OUTSIDE), record(OTHER, OUTSIDE), checks=[hub_check(ranges)])
    assert stand.defect()["check"]["state"] == "verified", "проверка дефекта записи версии Hub не читает"
    assert fixes(stand) == {CVE: want, OTHER: FIX}


@pytest.mark.parametrize("own", [record(CVE, HUB_OUTSIDE), record("GHSA-aaaa-bbbb-cccc", HUB_OUTSIDE, aliases=[CVE])],
                         ids=["сама CVE", "псевдоним"])
def test_only_record_in_the_hub_version_check_gives_the_version(stand, own):
    """О проверяемой CVE говорит одна запись – в проверке версии Hub; общие находки – о другой уязвимости."""
    stand.load(lib("90001", CVE))
    stand.decide("90001")
    stand.research(research(record(OTHER, OUTSIDE), checks=[{**hub_check([]), "findings": [own]}]))
    assert stand.defect()["check"]["state"] == "verified"
    entry = stand.one()
    assert entry["analysis"]["response"] == ["update"]
    assert entry["recommendation"] == "Обновить org.example:example-parser до 1.5.0."


@pytest.mark.parametrize("ids", [(CVE, OTHER), (OTHER, CVE)], ids=["закрытая первой", "закрытая второй"])
@pytest.mark.parametrize("other", [(), (record(OTHER, [{"introduced": "0", "fixed": None, "last_affected": "1.5.0"}]),)],
                         ids=["второй нет в исследовании", "вторая остаётся"])
def test_two_numbers_of_one_finding_are_checked_apart(stand, ids, other):
    stand.load(lib("90001", *ids))
    assert stand.db.get_finding_by_hub_id(stand.pid, "90001")["data"]["cve"] == list(ids), "порядок номеров сохранён"
    stand.decide("90001")
    stand.research(research(record(CVE, OUTSIDE), *other))
    assert stand.defect()["check"]["state"] == "verified"
    found = {v["id"]: v for v in stand.file()["vulnerabilities"]}
    assert fix_of(found[CVE]) == FIX
    assert "response" not in found[OTHER]["analysis"] and "recommendation" not in found[OTHER]


def test_hub_version_equal_to_the_target_without_ranges(stand):
    """Запись без диапазонов в проверке самой версии 1.5.0 значит, что эта версия уязвима."""
    two(stand, record(CVE, OUTSIDE), record(OTHER, OUTSIDE), checks=[hub_check([], "1.5.0")])
    view = stand.defect()
    assert (view["target"], view["check"]["state"]) == ("1.5.0", "verified")
    assert fixes(stand) == {CVE: {}, OTHER: FIX}


def test_number_in_another_case_is_the_same_vulnerability(stand):
    """Проверка версии Hub, равной цели, записала номер строчными и без диапазонов: версия уязвима, рекомендации нет."""
    stand.load(lib("90001", "PYSEC-2099-1"))
    stand.decide("90001")
    check = {**hub_check([], "1.5.0"), "findings": [record("pysec-2099-1", [])]}
    stand.research(research(record("PYSEC-2099-1", OUTSIDE), checks=[check]))
    assert stand.defect()["check"]["state"] == "verified"
    assert fixes(stand) == {"PYSEC-2099-1": {}}


def test_only_record_under_an_alias_gives_the_version(stand):
    stand.load(lib("90001", CVE))
    stand.decide("90001")
    stand.research(research(record("GHSA-aaaa-bbbb-cccc", OUTSIDE, aliases=[CVE])))
    assert fixes(stand) == {CVE: FIX}


def test_component_decision_target_expires_on_the_export_date(stand, monkeypatch):
    """Цель берётся на дату выгрузки: срок решения по компоненту вышел – действует цель исследования."""
    from app.db import ScaSnapshot
    from app.routes import vex as routes
    two(stand, record(CVE, OUTSIDE), record(OTHER, OUTSIDE), latest="1.6.0")
    decision = {"action": "update", "target_version": "1.6.0", "review_at": "2026-12-22", "revision": 1}
    monkeypatch.setattr(ScaSnapshot, "component_decision", property(lambda self: decision))
    got = {}
    for day in ("2026-12-21", "2026-12-22"):
        monkeypatch.setattr(routes, "now_iso", lambda day=day: f"{day}T09:00:00+00:00")
        got[day] = [v.get("recommendation") for v in stand.file()["vulnerabilities"]]
    assert got == {"2026-12-21": ["Обновить org.example:example-parser до 1.6.0."] * 2,
                   "2026-12-22": ["Обновить org.example:example-parser до 1.5.0."] * 2}


# ============================================================================ обоснование

def test_draft_for_the_opposite_conclusion_is_not_a_rationale(stand):
    from app import sca
    stand.load(lib("90001", CVE))
    answer = stand.answer(vulnerabilities=[CVE], conclusion="not_applicable", recommended_version="")
    f = Finding.from_dict(stand.db.get_finding_by_hub_id(stand.pid, "90001")["data"])
    draft = sca.suggested_comment(f, answer, sca.aliases_for([CVE], {}, answer))
    assert sca_routes.comment_origin(stand.db, stand.pid, f, draft) == "false_positive"
    stand.decide("90001", comment=draft)
    assert stand.one()["analysis"] == {"state": "exploitable"} and stand.screen()["bare"] == 1
    stand.decide("90001", "false_positive", "false_positive", draft)
    assert stand.one()["analysis"] == {"state": "false_positive", "detail": draft}, "к своему выводу – обоснование"
    assert stand.screen()["bare"] == 0
    stand.decide("90001", comment="Проверено: вызов разбора доступен извне.")
    assert stand.one()["analysis"]["detail"] == "Проверено: вызов разбора доступен извне."


def test_own_text_taken_for_a_draft_is_named_on_the_page(stand):
    """Свой текст, который начинается как заготовка к другому выводу, в файл не идёт – как в карточке; страница называет
    находку и говорит, что сделать."""
    stand.load(lib("90001", CVE), lib("90002", OTHER))
    stand.decide("90001", "risk_accepted", "neutralized", "Обновить компонент нельзя: нет совместимой версии. Меры приняты.")
    stand.decide("90002", "risk_accepted", "neutralized", "")
    assert [v["analysis"] for v in stand.file()["vulnerabilities"]] == [{"state": "exploitable"}] * 2
    assert stand.screen()["bare"] == 2
    named = re.search(r'<p[^>]*id="vex-drafts".*?</p>', stand.page(), re.S).group(0)
    assert "90001" in named and "90002" not in named and "начните его иначе" in named
    stand.decide("90001", "risk_accepted", "neutralized", "Меры приняты: обновить компонент нельзя.")
    assert 'id="vex-drafts"' not in stand.page() and stand.screen()["bare"] == 1


def test_rationale_loses_a_number_inside_a_file_name(stand):
    stand.load(lib("90001", CVE))
    stand.decide("90001", comment=f"Отчёт src/{AST}_report.txt.")
    assert stand.one()["analysis"]["detail"] == "Отчёт src/_report.txt."


@pytest.mark.parametrize("comment", [f"https://hub.example/a(b)/x_{AST}.html", f"https://hub.example/x_{AST}.",
                                     f"(https://hub.example/x_{AST}(b))."])
def test_rationale_of_one_link_with_brackets_is_absent(stand, comment):
    """От обоснования из одной ссылки с номером ничего не остаётся, в том числе когда в адресе есть скобки (VEX-R4-03)."""
    stand.load(lib("90001", CVE))
    stand.decide("90001", comment=comment)
    assert stand.one()["analysis"] == {"state": "exploitable"} and stand.screen()["bare"] == 1


MAIN_BODY = """Описание
CVE-2099-1001 (https://nvd.nist.gov/vuln/detail/CVE-2099-1001)

Объяснение
  CVE-2099-1001: разбор файла src/AST-2026-000101_report.txt.

Рекомендации
Первая мера.

  Удалить src/AST-2026-000101_report.txt.
Обновление org.example:example-parser до версии 1.5.0

Источники
https://nvd.nist.gov/vuln/detail/CVE-2099-1001
https://github.com/example/driver/security/advisories/GHSA-nnnn-oooo-ffff
"""
MAIN_SIGS = {
    "version": ["008a7574824f490902b5f6e167ecca5d", "daa44b00e4894c714be69d2fac59f41c"],
    "text": ["1a4e62112dd00b4d481d728e5022d30d", "d2e7fc3eb5e1fefe0a799773b9e09c09"],
    "residual": ["365f963f1a9f70d43fb41627a0629700", "66abba9885e01289f687d082ac9172c7"],
    "entered": ["41971e974fd173af5ac654722cc8cf14"], "legacy": ["b6521a06da02af136ed082ef222ff0fb"],
    "legacy_v4": ["5e2aed1d233416932351fc080cebdea1"]}


def test_defect_text_and_signatures_do_not_depend_on_the_export_filter(stand):
    """Правило для номера рядом с «_» – только у файла VEX: дефект и подписи набора прежние до последнего знака. Тело и
    подписи ниже получены на 0.10.0.dev41 и записаны буквально."""
    stand.load(lib("90001", CVE))
    stand.decide("90001", comment=f"Отчёт src/{AST}_report.txt.")
    stand.research(research(record(CVE, OUTSIDE)))
    ref = stand.db.sca_snapshot(stand.pid, "90001").input_ref
    set_text(stand, "manual", "1.5.0")
    stand.db.save_sca_package_text(
        stand.pid, ref, 0, expect_revision=1, ast={}, target_version="1.5.0", target_basis="manual", version_checked_sig="",
        text_checked_sig="", text_sig="", explanation=f"  {CVE}: разбор файла src/{AST}_report.txt (это {AST}).",
        recommendation_note=f"Первая мера.\n\n  Удалить src/{AST}_report.txt.")
    view = stand.defect()
    assert view["body"] == MAIN_BODY
    assert view["sig_sets"] == MAIN_SIGS
    detail = stand.one()["analysis"]["detail"]
    assert detail == "Отчёт src/_report.txt.", "а в файле номера нет"
    assert stand.defect() == view


def test_rationale_loses_internal_numbers_and_keeps_what_the_operator_wrote(stand):
    stand.load(lib("90001", CVE))
    stand.decide("90001", comment=f"{CVE} (это {AST}): вызов в src/main/Parser.java.\n  Проект «Альбатрос».")
    assert stand.one()["analysis"]["detail"] == f"{CVE}: вызов в src/main/Parser.java.\n  Проект «Альбатрос»."


@pytest.mark.parametrize("comment", [
    f"  {AST}\n", f"{AST}.", f"(https://hub.example/a(b)/{AST}).", f"(https://hub.example/a(b)/x_{AST}.html)."])
def test_rationale_empty_after_the_filter_is_absent(stand, comment):
    stand.load(lib("90001", CVE))
    stand.decide("90001", comment=comment)
    assert stand.one()["analysis"] == {"state": "exploitable"} and stand.screen()["bare"] == 1


# ============================================================================ внутренний номер

def test_vendor_mapping_and_own_number_give_one_pair(stand):
    stand.load(lib("90001", AST, CVE))
    stand.db.save_ast_map([(AST, CVE)], "поставщик")
    assert stand.one()["id"] == CVE and stand.screen()["pairs"] == 1


def test_vendor_mapping_does_not_depend_on_the_case_of_the_number(stand):
    from app import sca
    stand.load(lib("90001", AST.lower()))
    stand.answer(ids={AST: [OTHER]}, vulnerabilities=[AST.lower()])
    stand.agree()
    assert stand.one()["id"] == OTHER, "поставщик молчит – действует согласие с агентом"
    stand.db.save_ast_map(sca.parse_ast_map(f"{AST};{CVE}").pairs, "поставщик")
    assert stand.one()["id"] == CVE, "соответствие поставщика важнее"
    assert stand.db.sca_snapshot(stand.pid, "90001").ast_map([AST.lower()]) == {}, "чтение карточки и дефекта прежнее"


@pytest.mark.parametrize("saved", ["GHSA-cfgh-jmpq-rvwx", "GHSA-CFGH-JMPQ-RVWX", "GHSA-Cfgh-jmPQ-rvwx",
                                   "ghsa-cfgh-jmpq-rvwx"])
def test_vendor_mapping_of_a_ghsa_number_in_another_case(stand, saved):
    """В выгрузке хвост GHSA прописной, в сохранённой карте – любой, в том числе вперемежку (строка вставлена напрямую, как
    от прежней загрузки). Соответствие объединяет его с CVE, у которой в проверке версии Hub нет диапазонов: рекомендации
    нет, как и при одинаковой записи."""
    ghsa = "GHSA-CFGH-JMPQ-RVWX"
    stand.load(lib("90001", ghsa))
    stand.decide("90001")
    stand.research(research(record(ghsa, OUTSIDE), checks=[hub_check([], "1.5.0")]))
    assert fixes(stand) == {"GHSA-cfgh-jmpq-rvwx": FIX}, "соответствия ещё нет"
    save_pair(stand, saved, CVE)
    assert fixes(stand) == {"GHSA-cfgh-jmpq-rvwx": {}}


def save_pair(stand, ast_id, vuln_id) -> None:
    with stand.db._tx() as c:
        c.execute("INSERT INTO ast_map(ast_id, vuln_id, source, created_at) VALUES (?, ?, '', '')", (ast_id, vuln_id))


def test_pairs_saved_in_different_spellings_are_read_together(stand):
    """Одно соответствие в двух написаниях номера – один ключ: ни одна пара не теряется и не повторяется."""
    stand.load(lib("90001", AST), lib("90002", AST.lower(), component="org.example:other"))
    for ast_id, vuln_id in ((AST, CVE), (AST.lower(), OTHER), ("Ast-2026-000101", CVE), (AST + "1", "CVE-2099-1009")):
        save_pair(stand, ast_id, vuln_id)
    assert set(stand.records()) == {(i, ref) for i in (CVE, OTHER) for ref in (PARSER, "pkg:maven/org.example/other@1.2.0")}


def test_vendor_mapping_of_a_public_number_counts_for_the_version(stand):
    """Поставщик связал саму CVE находки с уязвимостью без диапазонов в проверке версии Hub: рекомендации нет."""
    stand.load(lib("90001", CVE))
    stand.decide("90001")
    stand.research(research(record(CVE, OUTSIDE), checks=[hub_check([], "1.5.0", OTHER)]))
    assert fixes(stand) == {CVE: FIX}
    save_pair(stand, CVE.lower(), OTHER)
    assert fixes(stand) == {CVE: {}}


def test_repeated_upload_of_the_same_map_adds_nothing(stand):
    """Карта, сохранённая с прописным хвостом GHSA, загружена ещё раз: новых пар ноль, строка одна, отпечаток пакета тот же
    (VEX-R3-02)."""
    ghsa = "GHSA-CFGH-JMPQ-RVWX"
    stand.load(lib("90001", ghsa))
    save_pair(stand, ghsa, CVE)
    before = stand.db.sca_snapshot(stand.pid, "90001").fingerprint
    answer = stand.client.post(f"/projects/{stand.pid}/sca/ast-map", data={"mapping": f"{ghsa};{CVE}"},
                               headers=ORIGIN, follow_redirects=False)
    assert answer.status_code == 303 and "n=0" in answer.headers["location"], answer.headers
    assert stand.db.ast_map() == {ghsa: [CVE]}
    assert stand.db.sca_snapshot(stand.pid, "90001").fingerprint == before


def test_stale_agreement_does_not_touch_the_neighbour_version(stand):
    """Находка 90002 согласована с прежним ответом. Новый ответ связал её номер с CVE соседней находки и с уязвимостью без
    диапазонов: соответствие никто не подтвердил, версия у соседа остаётся. Подтвердили – версии нет (VEX-R3-03)."""
    stand.load(lib("90001", CVE), lib("90002", AST))
    stand.decide("90001")
    stand.research(research(record(CVE, OUTSIDE), checks=[hub_check([], "1.5.0", OTHER)]))
    stand.answer(ids={AST: []})
    stand.agree("90002")
    stand.answer(ids={AST: [CVE, OTHER]})
    assert stand.defect()["check"]["state"] == "verified"
    assert fixes(stand) == {CVE: FIX}
    stand.agree("90002")
    assert fixes(stand)[CVE] == {}
    stand.load(lib("90001", CVE))
    assert fixes(stand) == {CVE: {}}, "согласованная находка пропала из выгрузки – подтверждённая связь остаётся"


def test_agent_mapping_acts_only_under_a_current_agreement(stand):
    stand.load(lib("90001", AST), lib("90002", OTHER, component="org.example:other"))
    stand.answer(ids={AST: [CVE]})
    assert set(stand.records()) == {(OTHER, "pkg:maven/org.example/other@1.2.0")}, "решения нет"
    stand.agree()
    assert stand.records()[(CVE, PARSER)]["analysis"]["state"] == "exploitable"
    stand.decide("90001")
    assert (CVE, PARSER) not in stand.records(), "своё решение соответствия агента не подтверждает"
    assert stand.screen()["skipped-identifier"] == 1


def test_agent_changed_the_mapping_after_the_agreement(stand):
    stand.load(lib("90001", AST), lib("90002", OTHER, component="org.example:other"))
    stand.answer(ids={AST: [CVE]})
    stand.agree()
    stand.answer(ids={AST: ["CVE-2099-1009"]})
    text = json.dumps(stand.file())
    assert CVE not in text and "CVE-2099-1009" not in text and stand.screen()["skipped-identifier"] == 1


def test_changed_dependency_path_drops_the_agent_mapping(stand):
    other = lib("90002", OTHER, component="org.example:other")
    stand.load(lib("90001", AST), other)
    stand.answer(ids={AST: [CVE]})
    stand.agree()
    assert (CVE, PARSER) in stand.records()
    stand.load(lib("90001", AST, dep_path="org.example:other > example-parser"), other)
    assert (CVE, PARSER) not in stand.records() and stand.screen()["skipped-identifier"] == 1


def test_vendor_mapping_wins_over_the_agent(stand):
    stand.load(lib("90001", AST))
    stand.answer(ids={AST: [CVE]})
    stand.agree()
    stand.db.save_ast_map([(AST, OTHER)], "поставщик")
    assert [v["id"] for v in stand.file()["vulnerabilities"]] == [OTHER]


# ============================================================================ счёт на экране

ZERO = {"skipped-coordinates": 0, "skipped-identifier": 0, "repeats": 0, "diverged": 0, "bare": 0, "without-purl": 0,
        "paths": 0, "applicability": 0}


def test_screen_counts_are_zero_when_there_is_nothing_to_tell(stand):
    stand.load(lib("90001", CVE))
    stand.decide("90001")
    assert stand.screen() == {**ZERO, "findings": 1, "represented": 1, "pairs": 1, "records": 1}


def test_screen_counts_skipped_findings_by_the_first_reason(stand):
    stand.load(lib("90001", CVE, OTHER), lib("90002", CVE), lib("90003", CVE, version=""), lib("90004", AST),
               lib("90005", AST, version=""))
    assert stand.screen() == {**ZERO, "findings": 5, "represented": 2, "skipped-coordinates": 2, "skipped-identifier": 1,
                              "pairs": 3, "records": 2, "repeats": 1}


def test_one_divergence_of_three_findings(stand):
    stand.load(lib("90001", CVE), lib("90002", CVE), lib("90003", CVE))
    stand.decide("90001")
    stand.decide("90002", "false_positive", "")
    stand.decide("90003", "risk_accepted", "not_actual")
    assert stand.one()["analysis"] == {"state": "in_triage"}
    assert stand.screen() == {**ZERO, "findings": 3, "represented": 3, "pairs": 3, "records": 1, "repeats": 2,
                              "diverged": 1}


@pytest.mark.parametrize("findings, reason", [
    ((), "В текущей выгрузке нет находок SCA."),
    ((lib("90001", AST), lib("90002", CVE, version="")), "Ни одна находка SCA не попадает в файл")])
def test_empty_export_is_refused_with_a_reason(stand, findings, reason):
    stand.load(*findings)
    page = stand.page()
    assert reason in page and 'id="vex-download"' not in page
    assert stand.screen()["findings"] == len(findings)
    answer = stand.client.get(f"/projects/{stand.pid}/sca/vex.json")
    assert answer.status_code == 409 and reason in answer.text and "bomFormat" not in answer.text


def applicability(stand, vuln_id, decision, research_revision, revision=0, number="90001"):
    snap = stand.db.sca_snapshot(stand.pid, number)
    stand.db.save_sca_applicability(stand.pid, number, vuln_id, [vuln_id], decision, "Проверено по коду.",
                                    expect_revision=revision, expect_research_revision=research_revision,
                                    expect_fp=snap.fingerprint)


def card_decisions(stand, number="90002") -> dict[str, str]:
    """Действующие решения о применимости, как их показывает карточка находки: {номер: решение}."""
    return {x["key"]: x["decision"] for x in stand.defect(number)["applicability"] if x["decision"]}


def test_applicability_counts_current_decisions_once_per_vulnerability(stand):
    third = "CVE-2099-1003"
    two(stand, record(CVE, OUTSIDE), record(OTHER, OUTSIDE), record(third, OUTSIDE))
    assert stand.screen()["applicability"] == 0
    applicability(stand, CVE, "not_product", 1)
    assert stand.screen()["applicability"] == 1, "находок у пакета две, решение одно"
    stand.research(research(record(CVE, OUTSIDE), record(OTHER, OUTSIDE), record(third, OUTSIDE)))
    assert stand.screen()["applicability"] == 0, "исследование обновлено – решение устарело"
    applicability(stand, OTHER, "applies", 2)
    applicability(stand, third, "not_product", 2)
    assert stand.screen()["applicability"] == 2
    applicability(stand, third, "", 2, 1)
    assert stand.screen()["applicability"] == 1, "снятое не считается"
    assert CVE in {v["id"] for v in stand.file()["vulnerabilities"]}, "решение о применимости находку не убирает"


def test_applicability_uses_the_vulnerability_classes_of_the_defect(stand):
    """Классы – по всем находкам пакета, в том числе пропавшим из выгрузки, и по их соответствиям: соответствие объединило
    две уязвимости – решение об одной из них устарело, как и в карточке."""
    gone = lib("90002", AST)
    stand.load(lib("90001", CVE), gone)
    stand.load(lib("90001", CVE))
    stand.research(research(record("CVE-2099-1003", OUTSIDE)))
    applicability(stand, CVE, "not_product", 1)
    assert stand.screen()["applicability"] == 1, "уязвимости нет в исследовании, но она есть у находки"
    stand.db.save_ast_map([(AST, CVE), (AST, OTHER)], "поставщик")
    assert stand.screen()["applicability"] == 0


def test_applicability_takes_the_agent_mapping_only_from_agreed_findings(stand):
    stand.load(lib("90001", AST), lib("90002", CVE))
    stand.answer(ids={AST: [CVE, OTHER]})
    stand.research(research(record("CVE-2099-1003", OUTSIDE)))
    applicability(stand, CVE, "not_product", 1, number="90002")
    assert stand.screen()["applicability"] == 1
    stand.agree()
    assert stand.db.sca_snapshot(stand.pid, "90001").latest_answer["ids"] == {AST: [CVE, OTHER]}
    assert stand.screen()["applicability"] == 0


def test_applicability_follows_the_card_after_the_agreement_went_stale(stand):
    """Число решений о применимости – как в карточке: она берёт ответ агента и при устаревшем согласии."""
    stand.load(lib("90001", AST), lib("90002", CVE))
    stand.answer(ids={AST: []})
    stand.agree()
    stand.research(research(record("CVE-2099-1003", OUTSIDE)))
    applicability(stand, CVE, "not_product", 1, number="90002")
    assert stand.screen()["applicability"] == 1
    stand.answer(ids={AST: [CVE, OTHER]})
    assert stand.screen()["applicability"] == 0


def test_applicability_reads_the_vendor_map_like_the_card_and_the_file_in_any_case(stand):
    """Номер в выгрузке строчный, в карте поставщика прописной. Файл соответствие берёт, а карточка сравнивает номер точно:
    решение о CVE в ней действует, и страница считает его (VEX-R4-04). Номер в том же написании решение снимает у обеих."""
    stand.load(lib("90001", AST.lower()), lib("90002", CVE))
    stand.decide("90002")  # без решения карточка дефект и раздел применимости не строит
    stand.research(research(record(CVE, OUTSIDE)))
    applicability(stand, CVE, "not_product", 1, number="90002")
    stand.db.save_ast_map([(AST, CVE), (AST, OTHER)], "поставщик")
    assert card_decisions(stand) == {CVE: "not_product"}
    assert stand.screen()["applicability"] == 1
    assert set(stand.records()) == {(CVE, PARSER), (OTHER, PARSER)}, "а для файла соответствие найдено"
    stand.db.save_ast_map([(AST.lower(), CVE), (AST.lower(), OTHER)], "поставщик")
    assert card_decisions(stand) == {}
    assert stand.screen()["applicability"] == 0


def test_applicability_is_summed_over_the_packages(stand):
    """Три решения у трёх пакетов: 2, 1 и 0 – последний пакет прежние числа не заменяет."""
    names = {"90001": "org.example:a-parser", "90002": "org.example:b-parser", "90003": "org.example:c-parser"}
    stand.load(*(lib(number, CVE, OTHER, component=name) for number, name in names.items()))
    for number in names:
        stand.research(research(record(CVE, OUTSIDE), record(OTHER, OUTSIDE)), number)
    applicability(stand, CVE, "not_product", 1)
    applicability(stand, OTHER, "applies", 1)
    applicability(stand, CVE, "not_product", 1, number="90002")
    assert stand.screen()["applicability"] == 3


def test_applicability_of_packages_outside_the_file_is_not_counted(stand):
    stand.load(lib("90001", AST), lib("90002", CVE, component="org.example:other"))
    stand.research(research(record(OTHER, OUTSIDE)))
    applicability(stand, OTHER, "not_product", 1)
    assert stand.screen()["applicability"] == 0


# ============================================================================ чтение базы

def test_package_snapshots_equal_the_single_ones(stand):
    """Снимки всех пакетов одним чтением – те же, что снимок пакета по одной находке (эталон – sca_snapshot)."""
    stand.load(lib("90001", CVE, AST), lib("90002", OTHER), lib("90003", CVE, component="org.example:other"),
               lib("90004", CVE, component="org.example:gone"))
    stand.load(lib("90001", CVE, AST), lib("90002", OTHER), lib("90003", CVE, component="org.example:other"))
    stand.decide("90002")
    stand.db.save_ast_map([(AST, CVE)], "поставщик")
    stand.answer(vulnerabilities=[CVE])
    stand.research(research(record(CVE, OUTSIDE)))
    snaps = stand.db.sca_package_snapshots(stand.pid)
    assert [s.hub_id for s in snaps] == ["90001", "90003"], "пропавший из выгрузки пакет не читается"
    for number, snap in (("90001", snaps[0]), ("90002", snaps[0].for_finding("90002")), ("90003", snaps[1])):
        single = stand.db.sca_snapshot(stand.pid, number)
        assert (snap._state, snap.row, snap.review) == (single._state, single.row, single.review)
    assert snaps[0].project_exists and snaps[0].for_finding("90002").project_exists
    with pytest.raises(LookupError):
        snaps[0].for_finding("90003")
    assert stand.db.sca_snapshot(stand.pid, "99999").row is None, "нет находки – пустой снимок, а не сбой"


def test_findings_are_read_once_for_any_number_of_packages(stand):
    from app import timing
    counts = []
    for size in (2, 12):
        stand.load(*(lib(str(90001 + n), CVE, component=f"org.example:lib-{n}") for n in range(size)))
        page = timing.PageTiming()
        token = timing.CURRENT.set(page)
        try:
            assert len(stand.db.sca_package_snapshots(stand.pid)) == size
        finally:
            timing.CURRENT.reset(token)
        counts.append(sum(c for place, (c, _) in page.places.items() if "_sca_rows" in place))
    assert counts == [1, 1], counts
