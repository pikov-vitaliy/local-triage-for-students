"""Правила выгрузки VEX (ADR-0161) без базы: состояния, purl, номера, доказанность версии, слияние записей и счёт; здесь же
доказательство, что проверка по схеме CycloneDX ловит плохие документы. Пакеты, версии и номера выдуманы."""

from __future__ import annotations

import copy
import dataclasses
import hashlib
import itertools

import pytest

import cyclonedx_schema as schema
from app import sca_text, vex
from test_sca_residual import finding, research

SERIAL = "0b6b1c1e-3f0a-4c55-8f0e-6a1f0a4a2b10"
WHEN = "2026-12-22T09:00:00+00:00"


# ============================================================================ проверка по схеме

def test_schema_files_are_the_pinned_ones():
    want = {"bom-1.6.SNAPSHOT.schema.json": "82b9b74b543d5b32859f685c5941b71cffe733d7f64c4c5bba7a0da93d8d495c",
            "jsf-0.82.SNAPSHOT.schema.json": "8bae002c25e723db7ee1f26afde680ae1a2b1a8f6b4b4b0fd65dc3becb090aae",
            "spdx.SNAPSHOT.schema.json": "54a6288292bc6c90b0d3952f5f939f17436fa76704ffe68a46e5b78539c7cc1b"}
    got = {name: hashlib.sha256((schema.FOLDER / name).read_bytes()).hexdigest() for name in want}
    assert got == want


def test_every_keyword_of_the_schemas_is_known():
    counted = {name: schema.check_keywords(schema.load(name)) for name in (
        "bom-1.6.SNAPSHOT.schema.json", "jsf-0.82.SNAPSHOT.schema.json", "spdx.SNAPSHOT.schema.json")}
    assert counted["bom-1.6.SNAPSHOT.schema.json"] > 1000, "обойдена вся схема, а не её начало"
    assert all(counted.values())


@pytest.mark.parametrize("bad", [{"contains": {}}, {"properties": {"a": {"minProperties": 1}}},
                                 {"definitions": {"x": {"oneOf": [{"not": {}}]}}}, {"items": [{"propertyNames": {}}]},
                                 {"format": "hostname"}])
def test_unknown_keyword_is_an_error(bad):
    with pytest.raises(schema.UnknownKeyword):
        schema.check_keywords(bad)


def good() -> dict:
    lib = vex.component_of("maven", "org.example:parser", "1.2.0")
    export = vex.collect([vex.Item("90001", lib, ("CVE-2099-1001",), vex.EXPLOITABLE, True, "Доступно извне.",
                                   {"CVE-2099-1001": "1.5.0"})])
    return copy.deepcopy(vex.document(export, serial=SERIAL, timestamp=WHEN, app_version="1.0"))


def change(path: str, value):
    def apply(doc):
        *steps, last = [int(p) if p.isdigit() else p for p in path.split("/")]
        node = doc
        for step in steps:
            node = node[step]
        if value is None:
            del node[last]
        else:
            node[last] = value
    return apply


def test_good_document_passes():
    assert schema.errors_of(good()) == []


@pytest.mark.parametrize("path, value, says", [
    ("bomFormat", None, "нет поля bomFormat"),
    ("specVersion", 1.6, "тип не string"),
    ("version", 0, "число вне пределов"),
    ("serialNumber", "urn:uuid:42", "не по образцу"),
    ("metadata/timestamp", "22.12.2026", "не date-time"),
    ("metadata/timestamp", "2026-13-45T00:00:00Z", "не date-time"),
    ("components/0/type", "jar", "не из перечня"),
    ("components/0/name", None, "нет поля name"),
    ("components/0/author_name", "x", "лишнее поле author_name"),
    ("components", [{"type": "library", "name": "a"}] * 2, "повторы в списке"),
    ("vulnerabilities/0/analysis/state", "fixed", "не из перечня"),
    ("vulnerabilities/0/analysis/response", ["upgrade"], "не из перечня"),
    ("vulnerabilities/0/analysis/response", "update", "тип не array"),
    ("vulnerabilities/0/affects", [{}], "нет поля ref"),
    ("vulnerabilities/0/affects", [{"ref": ""}], "anyOf"),
    ("vulnerabilities/0/cwes", [0], "число вне пределов"),
    ("components/0/licenses", [{"license": {"id": "Нет-такой"}}], "oneOf"),
])
def test_bad_document_is_caught(path, value, says):
    doc = good()
    change(path, value)(doc)
    errors = schema.errors_of(doc)
    assert any(says in e for e in errors), errors


def test_empty_document_passes_the_schema_so_content_is_checked_apart():
    assert schema.errors_of({"bomFormat": "CycloneDX", "specVersion": "1.6"}) == []


# ============================================================================ документ

def test_document_fields_are_literal():
    assert good() == {
        "$schema": "http://cyclonedx.org/schema/bom-1.6.schema.json", "bomFormat": "CycloneDX", "specVersion": "1.6",
        "serialNumber": "urn:uuid:0b6b1c1e-3f0a-4c55-8f0e-6a1f0a4a2b10", "version": 1,
        "metadata": {"timestamp": "2026-12-22T09:00:00+00:00",
                     "tools": {"components": [{"type": "application", "name": "Local Triage", "version": "1.0"}]}},
        "components": [{"type": "library", "bom-ref": "pkg:maven/org.example/parser@1.2.0", "group": "org.example",
                        "name": "parser", "version": "1.2.0", "purl": "pkg:maven/org.example/parser@1.2.0"}],
        "vulnerabilities": [{
            "id": "CVE-2099-1001",
            "source": {"name": "NVD", "url": "https://nvd.nist.gov/vuln/detail/CVE-2099-1001"},
            "analysis": {"state": "exploitable", "response": ["update"], "detail": "Доступно извне."},
            "recommendation": "Обновить org.example:parser до 1.5.0.",
            "affects": [{"ref": "pkg:maven/org.example/parser@1.2.0"}]}]}


# ============================================================================ состояние

@pytest.mark.parametrize("status, outcome, decision, kapo, want", [
    ("none", "", "", "", ("in_triage", False)),
    ("later", "", "later", "actual", ("in_triage", False)),
    ("not_ready", "uncertain", "disagree", "", ("in_triage", False)),
    ("changed", "true_positive", "disagree", "actual", ("in_triage", False)),
    ("stale", "false_positive", "agree", "false_positive", ("in_triage", False)),
    ("missing", "false_positive", "disagree", "", ("in_triage", False)),
    ("ok", "true_positive", "disagree", "not_finished", ("in_triage", True)),
    ("ok", "true_positive", "disagree", "", ("in_triage", True)),
    ("ok", "true_positive", "disagree", "actual", ("exploitable", True)),
    ("ok", "true_positive", "agree", "actual", ("exploitable", True)),
    ("ok", "true_positive", "disagree", "neutralized", ("in_triage", True)),  # недопустимая пара
    ("ok", "true_positive", "disagree", "not_actual", ("in_triage", True)),  # недопустимая пара
    ("not_ready", "risk_accepted", "risk_accepted", "neutralized", ("exploitable", True)),
    ("not_ready", "risk_accepted", "risk_accepted", "not_actual", ("not_affected", True)),
    ("not_ready", "risk_accepted", "risk_accepted", "", ("in_triage", True)),
    ("not_ready", "risk_accepted", "risk_accepted", "actual", ("in_triage", True)),  # недопустимая пара
    ("not_ready", "risk_accepted", "hub", "not_actual", ("in_triage", True)),
    ("not_ready", "risk_accepted", "hub", "neutralized", ("in_triage", True)),
    ("ok", "false_positive", "disagree", "false_positive", ("false_positive", True)),
    ("ok", "false_positive", "disagree", "", ("false_positive", True)),
    ("ok", "false_positive", "disagree", "actual", ("false_positive", True)),
    ("ok", "false_positive", "hub", "not_actual", ("false_positive", True)),
])
def test_state_table(status, outcome, decision, kapo, want):
    assert vex.state_of(status, outcome, decision, kapo) == want


# ============================================================================ компонент

@pytest.mark.parametrize("ecosystem, name, version, want", [
    ("maven", "org.example:example-parser", "1.4.2", "pkg:maven/org.example/example-parser@1.4.2"),
    ("maven", "org.other:example-parser", "1.4.2", "pkg:maven/org.other/example-parser@1.4.2"),
    ("maven", "example-parser", "1.4.2", ""),
    ("maven", ":example-parser", "1.4.2", ""),
    ("maven", "org.example:", "1.4.2", ""),
    ("maven", "org.example:parser:jar", "1.4.2", ""),
    ("npm", "@example/core", "2.0.0", "pkg:npm/%40example/core@2.0.0"),
    # причина: ожидание изменено – по purl-spec имя и область пакета npm различают регистр (types/npm-definition.json)
    ("npm", "Left-Pad", "1.0.0", "pkg:npm/Left-Pad@1.0.0"),
    ("npm", "@Example/Core", "1.0.0", "pkg:npm/%40Example/Core@1.0.0"),
    ("npm", "example/core", "2.0.0", ""),
    ("npm", "@example", "2.0.0", ""),
    ("npm", "@example/", "2.0.0", ""),
    ("npm", "@/core", "2.0.0", ""),
    ("npm", "/core", "2.0.0", ""),
    ("", "org.example:example-parser", "1.4.2", ""),
    ("pypi", "Foo_Bar.x", "1.0+b", "pkg:pypi/foo-bar.x@1.0%2Bb"),
    ("golang", "github.com/Example/Toml", "v1.0+incompatible", "pkg:golang/github.com/example/toml@v1.0%2Bincompatible"),
    ("golang", "toml", "v1.0", ""),
    ("composer", "Vendor/Console", "1.0", "pkg:composer/vendor/console@1.0"),
    ("composer", "console", "1.0", ""),
    ("composer", "a/b/c", "1.0", ""),
    ("nuget", "New.Json", "1.0", "pkg:nuget/New.Json@1.0"),
    ("nuget", "a/b", "1.0", ""),
    ("pub", "Foo-B", "1.0", "pkg:pub/foo_b@1.0"),
    ("hex", "Acme/Foo", "1.0", "pkg:hex/acme/foo@1.0"),
    ("hex", "foo", "1.0", "pkg:hex/foo@1.0"),
    ("hex", "/foo", "1.0", ""),
    ("pypi", "/foo", "1.0", ""),
    ("deb", "curl", "1:7.0", ""),
    ("deb", "debian/curl", "1:7.0~1", "pkg:deb/debian/curl@1:7.0~1"),
    ("deb", "Debian/Curl", "1.0", "pkg:deb/debian/curl@1.0"),
    ("rpm", "Fedora/Curl", "1.0", "pkg:rpm/fedora/Curl@1.0"),  # у rpm имя различает регистр
    ("swift", "github.com/a//b", "1.0", ""),
    ("apk", "Alpine/Curl", "7.83.0-r0", "pkg:apk/alpine/curl@7.83.0-r0"),
    ("cargo", "Inflector", "0.11.4", "pkg:cargo/Inflector@0.11.4"),
    ("gem", "RedCloth", "4.3.2", "pkg:gem/RedCloth@4.3.2"),
    # пространство имён у docker и conan необязательно, у docker – из нескольких частей (VEX-3)
    ("docker", "nginx", "1.25", "pkg:docker/nginx@1.25"),
    ("docker", "smartentry/debian", "1", "pkg:docker/smartentry/debian@1"),
    ("docker", "registry.example.org/team/web", "1", "pkg:docker/registry.example.org/team/web@1"),
    ("docker", "/nginx", "1", ""),
    ("docker", "team//web", "1", ""),
    ("docker", "lib/parser.jar", "1", ""),
    ("conan", "openssl", "3.0.3", "pkg:conan/openssl@3.0.3"),
    ("conan", "openssl.org/openssl", "3.0.3", "pkg:conan/openssl.org/openssl@3.0.3"),
    ("conan", "a/b/openssl", "3.0.3", ""),
    ("cargo", "a/b", "1.0", ""),
    # путь к файлу – не координаты пакета ни в одной экосистеме (VEX-R2-05)
    ("maven", "C:\\work\\parser.jar", "1.2.0", ""),
    ("maven", "org.example:lib\\parser", "1.2.0", ""),
    ("nuget", "lib\\New.Json", "1.0", ""),
    ("pypi", "C:\\work\\parser", "1.0", ""),
    ("golang", "C:/work/parser", "1.0", ""),
    ("golang", "~/go/parser", "1.0", ""),
    ("golang", ".cache/deps/parser", "1.0", ""),
    ("composer", "../parser", "1.0", ""),
    ("deb", "debian/./curl", "1.0", ""),
    ("swift", "github.com/Org/Lib", "1.0", "pkg:swift/github.com/Org/Lib@1.0"),
    # архив в пути – файл, а не пакет (VEX-R3-04)
    ("composer", "lib/parser.jar", "1.0", ""),
    ("golang", "billing.war/WEB-INF/parser", "1.0", ""),
    ("hex", "lib/parser.WHL", "1.0", ""),
    ("deb", "lib/parser.jar", "1.0", ""),
    ("swift", "repo.example.org/lib/parser.dll", "1.0", ""),
    ("pypi", "parser.jar", "1.0", "pkg:pypi/parser.jar@1.0"),  # без папки – обычное имя
    ("npm", "@example/reader.jar", "1.0", "pkg:npm/%40example/reader.jar@1.0"),
    ("golang", "github.com/example/jar", "1.0", "pkg:golang/github.com/example/jar@1.0"),
    ("golang", "github.com/nats-io/nats.go", "1.0", "pkg:golang/github.com/nats-io/nats.go@1.0"),
    ("nuget", "~parser", "1.0", ""),
    ("pypi", "C:parser", "1.0", ""),
    ("maven", "c:parser", "1.0", "pkg:maven/c/parser@1.0"),  # группа из одной буквы допустима
    # путь вместо версии – тоже не координаты
    ("maven", "org.example:parser", "C:/work/build", ""),
    ("maven", "org.example:parser", "..\\build", ""),
    ("maven", "org.example:parser", "lib/parser-1.2.0.jar", ""),
    ("maven", "org.example:parser", "~/build/1.2.0", ""),
    ("npm", "left-pad", "~1.2.0", "pkg:npm/left-pad@~1.2.0"),
    ("composer", "vendor/console", "dev-fix/console", "pkg:composer/vendor/console@dev-fix%2Fconsole"),
    # путь от корня и относительный путь вместо версии; «/» в версии бывает только у ветки Composer (VEX-R4-01)
    ("maven", "org.example:parser", "/opt/build", ""),
    ("maven", "org.example:parser", "/tmp/release.zip", ""),
    ("maven", "org.example:parser", "/1.2.0", ""),
    ("maven", "org.example:parser", "//share/build", ""),
    ("maven", "org.example:parser", "lib/build", ""),
    ("golang", "github.com/example/parser", "opt/build", ""),
    ("composer", "vendor/console", "/opt/build", ""),
    ("composer", "vendor/console", "opt/build", ""),
    ("npm", "left-pad", "dev-fix/console", ""),
    # архив в имени допустим только у пакета npm с областью (VEX-R4-02)
    ("composer", "@dir/parser.jar", "1.0", ""),
    ("golang", "@dir/parser.jar", "1.0", ""),
    ("deb", "@dir/parser.jar", "1.0", ""),
    ("hex", "@dir/parser.jar", "1.0", ""),
    ("npm", "@dir/lib/parser.jar", "1.0", ""),
    ("npm", "@dir/.cache", "1.0", ""),
    ("npm", "@dir\\lib/parser.jar", "1.0", ""),
    ("composer", "vendor/console", "dev-fix/../parser", ""),
    ("composer", "vendor/console", "dev-fix\\console", ""),
    ("npm", "@dir/parser.jar", "1.0", "pkg:npm/%40dir/parser.jar@1.0"),
    ("npm", "@example/core", "@dir/parser.jar", ""),
    ("composer", "example/parser", "@dir/parser.jar", ""),
    # версия от диска Windows; эпоха deb – цифры (VEX-R5-02)
    ("maven", "org.example:parser", "C:parser.jar", ""),
    ("composer", "vendor/console", "d:build", ""),
    ("deb", "debian/curl", "1:7.0", "pkg:deb/debian/curl@1:7.0"),
    # прочие архивы в составе пути (VEX-R5-03)
    ("composer", "@dir/parser.zip", "1.0", ""),
    ("composer", "@dir/parser.tar.gz", "1.0", ""),
    ("golang", "github.com/example/parser.TGZ", "1.0", ""),
    ("composer", "lib/parser.tar.zst", "1.0", ""),
    ("composer", "lib/parser.tbz2", "1.0", ""),
    ("composer", "lib/parser.tbz", "1.0", ""),
    ("composer", "lib/parser.txz", "1.0", ""),
    ("composer", "lib/parser.tzst", "1.0", ""),
    ("composer", "lib/parser.tar.lzma", "1.0", ""),
    ("composer", "lib/parser.tar.lz4", "1.0", ""),
    # любое сжатие после .tar; версия, код и слово tar без точки перед ним – не архив (TAIL3-06)
    ("composer", "lib/parser.tar.lz", "1.0", ""),
    ("composer", "lib/parser.tar.Z", "1.0", ""),
    ("golang", "github.com/example/parser.tar.lzo", "1.0", ""),
    ("composer", "lib/parser.tar.br", "1.0", ""),
    ("composer", "lib/parser.tar.zstd", "1.0", ""),
    ("composer", "lib/parser.tar.lrz", "1.0", ""),
    ("composer", "vendor/console", "lib/parser.tar.lz", ""),
    ("composer", "lib/parser.tlz", "1.0", ""),
    ("composer", "lib/parser.taZ", "1.0", ""),
    ("composer", "lib/parser.tz2", "1.0", ""),
    ("golang", "gopkg.in/some.tar.v2", "2.0.0", "pkg:golang/gopkg.in/some.tar.v2@2.0.0"),
    ("golang", "github.com/example/some.tar.go", "1.0", "pkg:golang/github.com/example/some.tar.go@1.0"),
    ("composer", "vendor/some.tar.reader", "1.0", "pkg:composer/vendor/some.tar.reader@1.0"),
    ("composer", "vendor/tar.lz", "1.0", "pkg:composer/vendor/tar.lz@1.0"),
    ("npm", "@dir/parser.tar.lz", "1.0", "pkg:npm/%40dir/parser.tar.lz@1.0"),
    ("golang", "github.com/klauspost/zstd", "1.0", "pkg:golang/github.com/klauspost/zstd@1.0"),
    ("npm", "@dir/parser.tbz2", "1.0", "pkg:npm/%40dir/parser.tbz2@1.0"),
    ("golang", "github.com/ulikunitz/xz", "1.0", "pkg:golang/github.com/ulikunitz/xz@1.0"),
    ("npm", "@dir/parser.zip", "1.0", "pkg:npm/%40dir/parser.zip@1.0"),
    # пробел в имени – не координаты, область npm с пробелом – папка (VEX-R5-04)
    ("npm", "@build dir/parser.jar", "1.0", ""),
    ("npm", "@build dir/core", "1.0", ""),
    ("maven", "org.example:my parser", "1.0", ""),
])
def test_purl_is_literal(ecosystem, name, version, want):
    assert vex.purl_of(ecosystem, name, version) == want


def test_components_without_purl_keep_the_name_and_an_own_ref():
    bare = vex.component_of("maven", "example-parser", "1.4.2")
    assert bare == {"type": "library", "bom-ref": "component:maven/example-parser@1.4.2", "name": "example-parser",
                    "version": "1.4.2"}, "группа не угадана"
    unknown = vex.component_of("", "org.example:example-parser", "1.4.2")
    assert unknown == {"type": "library", "bom-ref": "component:/org.example%3Aexample-parser@1.4.2",
                       "name": "org.example:example-parser", "version": "1.4.2"}
    assert vex.component_of("npm", "@example/core", "2.0.0") == {
        "type": "library", "bom-ref": "pkg:npm/%40example/core@2.0.0", "group": "@example", "name": "core",
        "version": "2.0.0", "purl": "pkg:npm/%40example/core@2.0.0"}
    # разделитель внутри имени или версии двух пакетов в один не сводит
    assert vex.component_of("", "a@1", "2")["bom-ref"] != vex.component_of("", "a", "1@2")["bom-ref"]


@pytest.mark.parametrize("name, version", [("", "1.0"), ("parser", ""), ("  ", "1.0"), ("parser", " \t"), ("", "")])
def test_no_name_or_version_gives_no_component(name, version):
    assert vex.component_of("maven", name, version) is None


def test_windows_path_keeps_the_whole_name_and_gets_no_group():
    assert vex.component_of("maven", "C:\\work\\parser.jar", "1.2.0") == {
        "type": "library", "bom-ref": "component:maven/C%3A%5Cwork%5Cparser.jar@1.2.0", "name": "C:\\work\\parser.jar",
        "version": "1.2.0"}


def test_long_names_and_versions_stay_whole_and_apart():
    """Пределы задания исследования (имя 300, версия 100 знаков) к выгрузке не относятся: импорт хранит до 1000."""
    base, tail = "org.example:" + "n" * 400, "1." + "0" * 200
    for ecosystem in ("maven", ""):
        found = [vex.component_of(ecosystem, name, version)
                 for name, version in ((base + "a", "1"), (base + "b", "1"), ("a:b", tail + "1"), ("a:b", tail + "2"))]
        assert len({c["bom-ref"] for c in found}) == 4, ecosystem
        assert found[0]["name"].endswith("na") and found[2]["version"] == tail + "1"
    clean = vex.component_of("maven", " org.example:par\u200bser ", "1.2.0\n")
    assert clean["bom-ref"] == "pkg:maven/org.example/parser@1.2.0", "невидимые знаки по-прежнему убраны"


def test_name_with_a_lost_scope_is_not_another_package():
    lost, core = vex.component_of("npm", "/core", "1.0"), vex.component_of("npm", "core", "1.0")
    assert lost == {"type": "library", "bom-ref": "component:npm/%2Fcore@1.0", "name": "/core", "version": "1.0"}
    assert core["bom-ref"] == "pkg:npm/core@1.0"


@pytest.mark.parametrize("ecosystem, name, version, want", [
    ("maven", "C:/work/billing-core/lib/parser.jar", "1.2.0", True),
    ("maven", "billing-core/lib/parser.jar", "1.2.0", True),
    ("nuget", "lib/New.Json", "1.0", True),
    ("", "billing-core/parser", "1.0", True),
    ("golang", "billing-core/lib/parser", "1.0", True),
    ("npm", "/core", "1.0", True),
    ("", "lib\\parser", "1.0", True),
    ("maven", "org.example:parser", "C:/work/build", True),
    ("maven", "org.example:parser", "..\\build", True),
    ("maven", "org.example:parser", "1.2.0", False),
    ("maven", "parser", "1.2.0", False),
    ("", "github.com/org/lib", "1.0", False),
    ("golang", "github.com/aws/aws-sdk-go-v2/service/s3", "1.0", False),
    ("npm", "@example/core", "1.0", False),
    ("npm", "chart.js", "1.0", False),
    ("composer", "vendor/console", "1.0", False),
    ("deb", "debian/curl", "1:7.0~1", False),
    # скрытый каталог, папка с точкой в имени и архив – не домен (VEX-R2-01)
    ("", ".cache/deps/parser.jar", "1.2.0", True),
    ("", ".venv/lib/site-packages/demo", "1.2.0", True),
    ("golang", ".cache/deps/parser", "1.2.0", True),
    ("swift", ".build/checkouts/parser", "1.2.0", True),
    ("", "python3.11/site-packages/demo", "1.2.0", True),
    ("", "billing-1.2.0/lib/parser", "1.2.0", True),
    ("", "billing.war/WEB-INF/parser", "1.2.0", True),
    ("", "repo.example.org/lib/parser.JAR", "1.2.0", True),
    ("composer", "lib/parser.jar", "1.2.0", True),
    ("", "parser.jar", "1.2.0", False),
    ("golang", "gopkg.in/yaml.v3", "3.0.1", False),
    ("golang", "k8s.io/api", "0.30.0", False),
    ("golang", "example.xn--p1ai/lib", "1.0", False),
    # скрытый каталог после домена (VEX-R3-05)
    ("golang", "github.com/.cache/parser", "1.0", True),
    ("swift", "example.org/.build/checkouts/parser", "1.0", True),
    ("", "github.com/org/.cache", "1.0", True),
    ("golang", "github.com/org/lib.v2/sub", "1.0", False),
    ("swift", "github.com/Org/Lib", "1.0", False),
    ("maven", "org.example:parser", "~/build", True),
    ("npm", "left-pad", "~1.2.0", False),
    ("maven", "org.example:parser", "/opt/build", True),
    ("composer", "@dir/parser.jar", "1.0", True),
    ("golang", "@dir/parser.jar", "1.0", True),
    ("npm", "@dir/parser.jar", "1.0", False),
    ("npm", "@dir/.cache", "1.0", True),
    ("golang", "github.com/nats-io/nats.go", "1.0", True),  # называется, хотя purl есть
    ("maven", "~parser", "1.0", True),
    ("npm", "@example/core", "@dir/parser.jar", True),
    ("composer", "vendor/console", "dev-fix/console", True),  # называется, хотя purl есть (VEX-R5-05)
    ("composer", "vendor/console", "dev-main", False),
    ("maven", "org.example:parser", "C:parser.jar", True),
    ("deb", "debian/curl", "1:7.0", False),
    ("composer", "@dir/parser.zip", "1.0", True),
    ("composer", "@dir/parser.tar.gz", "1.0", True),
    ("npm", "@dir/parser.zip", "1.0", False),
    ("npm", "@dir/parser.tar.lz", "1.0", False),
    ("golang", "gopkg.in/some.tar.v2", "2.0.0", False),
    ("composer", "vendor/some.tar.reader", "1.0", False),
    ("npm", "@build dir/parser.jar", "1.0", True),
    ("golang", "github.com/ulikunitz/xz", "1.0", False),
    ("docker", "smartentry/debian", "1", False),
    ("docker", "registry.example.org/team/web", "1", False),
    ("docker", "lib/parser.jar", "1", True),
    ("conan", "openssl.org/openssl", "3.0.3", False),
    ("conan", "a/b/openssl", "3.0.3", True),
])
def test_names_that_look_like_a_path(ecosystem, name, version, want):
    assert vex.path_like(ecosystem, name, version) is want


@pytest.mark.parametrize("ecosystem, name", [
    ("composer", "lib/parser.jar"), ("golang", "billing.war/WEB-INF/parser"), ("golang", "github.com/.cache/parser"),
    ("swift", "example.org/.build/checkouts/parser"), ("hex", "lib/parser.jar"), ("deb", "lib/parser.jar"),
    ("composer", "opt/parser.jar"), ("golang", "/opt/build"), ("composer", "lib/parser.tar.lz"), ("composer", "lib/parser.tar.Z"),
    ("golang", "github.com/example/parser.tar.lz/sub"), ("composer", "lib/parser.tar.br"), ("composer", "lib/parser.tlz")])
def test_a_path_is_named_and_has_no_coordinates(ecosystem, name):
    """Одно правило на оба ответа: названное путём координат пакета не получает и остаётся целиком."""
    assert vex.path_like(ecosystem, name, "1.0") is True
    found = vex.component_of(ecosystem, name, "1.0")
    assert found == {"type": "library", "bom-ref": f"component:{ecosystem}/{name.replace('/', '%2F')}@1.0", "name": name,
                     "version": "1.0"}


# ============================================================================ обоснование

@pytest.mark.parametrize("text, want", [
    ("Файл src/AST-2026-000101_report.txt.", "Файл src/_report.txt."),
    ("  Файл report_AST-2026-000101.txt", "  Файл report_.txt"),
    ("разбор _ast-2026-000101_", "разбор __"),
    ("два: a_AST-2026-000101_b, c_AST-2026-000102", "два: a__b, c_"),
    ("Строка.\n\n  См. https://hub.example/AST-2026-000101_x и код.", "Строка.\n\n  См. и код."),
    ("  https://hub.example/x_AST-2026-000101 – адрес", "  – адрес"),
    ("Отчёт (https://hub.example/x_AST-2026-000101.html).", "Отчёт."),
    ("Лежит на https://hub.example/x_AST-2026-000101.", "Лежит на."),
    # скобки внутри адреса – его часть, скобка текста вокруг адреса – нет (VEX-R4-03)
    ("Read https://hub.example/a(b)/x_AST-2026-000101.html and code.", "Read and code."),
    ("Read https://hub.example/x_AST-2026-000101(b).html and code.", "Read and code."),
    ("https://hub.example/a(b(c))/x_AST-2026-000101(d)/(e)", ""),
    ("Лежит на https://hub.example/x_(AST-2026-000101_b).", "Лежит на."),
    ("Код.\n  (https://hub.example/a(b)/x_AST-2026-000101).\nВывод.", "Код.\n\nВывод."),  # от строки остался один знак
    ("_AST-2026-000101_.", ""),
    ("Отчёт (https://hub.example/a(b)/x_AST-2026-000101.html).", "Отчёт."),
    ("Отчёт (см. https://hub.example/a(b)/x_AST-2026-000101(c)), код", "Отчёт (см.), код"),
    ("https://hub.example/x_AST-2026-000101(см. ниже) и код", "(см. ниже) и код"),
    ("https://hub.example/a(b/x_AST-2026-000101.html и код", "и код"),
    ("https://hub.example/x_AST-2026-000101 https://osv.dev/a(b) и HTTPS://hub.example/(y)_AST-2026-000102",
     "https://osv.dev/a(b) и"),
    ("https://osv.dev/a(b) и x_AST-2026-000101(c)", "https://osv.dev/a(b) и x_(c)"),
    # номер без подчёркивания: адрес и знаки вокруг него уходят так же (VEX-R5-01)
    ("(https://hub.example/a(b)/AST-2026-000101).", ""),
    ("AST-2026-000101.", ""),
    ("  (AST-2026-000101)", ""),
    ("Отчёт (https://hub.example/a(b)/AST-2026-000101.html).", "Отчёт."),
    ("  CVE-2099-1001 (это AST-2026-000101): код и src/AST-2026-000102_x", "  CVE-2099-1001: код и src/_x"),
    # знак перед номером или после него записан в адресе кодом %XX (VEX-2)
    ("см. https://hub.example.org/f?q=id%3AAST-2026-000101 здесь", "см. здесь"),
    ("https://hub.example.org/f?q=%22AST-2026-000101%22", ""),
    ("https://hub.example.org/x%2fAST-2026-000101 и код", "и код"),
    ("https://osv.dev/x%2FFAST-2026-000101", "https://osv.dev/x%2FFAST-2026-000101"),
    ("...", "..."),  # без номера строка не меняется, даже из одних знаков
    # не номер: буква или цифра вплотную; без номера строка не меняется
    ("FAST-2026-000101 и AST-2026-000101b", "FAST-2026-000101 и AST-2026-000101b"),
    ("  https://osv.dev/x  и   пробелы ", "  https://osv.dev/x  и   пробелы "),
    ("https://osv.dev/FAST-2026-000101 и x_AST-2026-000101", "https://osv.dev/FAST-2026-000101 и x_"),
    ("", ""),
])
def test_rationale_loses_a_number_next_to_an_underscore(text, want):
    assert vex.strip_number(text) == want


# ============================================================================ номера

def test_public_ids_are_normalized_and_internal_go_through_the_mapping():
    aliases = {"AST-2026-000101": {"aliases": ["cve-2099-1001", "CVE-2099-1002"]},
               "CVE-2099-1001": {"aliases": ["GHSA-aaaa-bbbb-cccc"]}, "AST-2026-000102": {"aliases": []}}
    assert vex.public_ids(["cve-2099-1001"], aliases) == ["CVE-2099-1001"], "псевдоним не добавляется"
    assert vex.public_ids(["AST-2026-000101", "CVE-2099-1001"], aliases) == ["CVE-2099-1001", "CVE-2099-1002"]
    assert vex.public_ids(["AST-2026-000102", "AST-2026-000999", "внутренний 7"], aliases) == []
    assert vex.public_ids(["ghsa-AAAA-bbbb-CCCC", "bdu:2099-00001", "pysec-2099-1"], {}) == [
        "GHSA-aaaa-bbbb-cccc", "BDU:2099-00001", "PYSEC-2099-1"]


@pytest.mark.parametrize("vuln_id, want", [
    ("CVE-2099-1001", {"name": "NVD", "url": "https://nvd.nist.gov/vuln/detail/CVE-2099-1001"}),
    ("GHSA-aaaa-bbbb-cccc", {"name": "GITHUB", "url": "https://github.com/advisories/GHSA-aaaa-bbbb-cccc"}),
    ("PYSEC-2099-1", {"name": "OSV", "url": "https://osv.dev/vulnerability/PYSEC-2099-1"}),
    ("RUSTSEC-2099-0001", {"name": "OSV", "url": "https://osv.dev/vulnerability/RUSTSEC-2099-0001"}),
    ("BDU:2099-00001", {"name": "БДУ ФСТЭК России", "url": "https://bdu.fstec.ru/vul/2099-00001"}),
])
def test_source_names_are_the_ones_dependency_track_knows(vuln_id, want):
    assert vex.source_of(vuln_id) == want


# ============================================================================ доказанность версии

CVE, OTHER = "CVE-2099-1001", "CVE-2099-1002"
OUTSIDE, INSIDE = [{"introduced": "1.0.0", "fixed": "1.2.5"}], [{"introduced": "1.0.0", "fixed": "1.6.0"}]


def applies(data, vuln_id=CVE, target="1.5.0", mapping=None):
    rep = sca_text.union_classes(sca_text.class_groups([[vuln_id]], mapping or {}, data))
    return vex.fix_applies("maven", target, vuln_id, data, rep)


def role(name, *findings, version="1.4.2"):
    return {"role": name, "version": version, "findings": list(findings),
            "coverage": [{"purpose": "vulnerabilities", "status": "ok", "complete": True}]}


def test_fix_needs_an_own_record_with_ranges_that_exclude_the_target():
    assert applies(research(finding(CVE, OUTSIDE))) is True
    assert applies(research(finding(CVE, INSIDE))) is False
    assert applies(research(finding(CVE, []))) is False
    assert applies(research(finding(OTHER, OUTSIDE))) is False, "о номере записей нет"
    assert applies(research()) is False and applies(None) is False
    assert applies(research(finding(CVE, [{"introduced": "1.0.0-vendor", "fixed": "1.2.9-vendor"}]))) is False, \
        "диапазон не сравнивается"


def test_fix_reads_records_of_every_role():
    common = finding(CVE, OUTSIDE)
    for name in ("current", "target", "hub"):
        assert applies(research(common, checks=[role(name, finding(CVE, INSIDE))])) is False, name
        assert applies(research(common, checks=[role(name, finding(CVE, OUTSIDE))])) is True, name
        assert applies(research(common, checks=[role(name, finding(CVE, []))])) is False, name


def test_fix_reads_the_whole_class_and_positions_of_sources():
    alias = finding("GHSA-aaaa-bbbb-cccc", INSIDE, aliases=[CVE])
    assert applies(research(finding(CVE, OUTSIDE), alias)) is False
    assert applies(research(finding(CVE, OUTSIDE), finding("GHSA-aaaa-bbbb-cccc", INSIDE))) is True, "другая уязвимость"
    spread = finding(CVE, OUTSIDE, source_positions=[{"source": "GitHub", "affects": "yes", "ranges": INSIDE}])
    assert applies(research(spread)) is False
    # единственная запись – под псевдонимом: о самой CVE сведения есть, цель вне диапазона (ADR-0161, п. 5)
    assert applies(research(finding("GHSA-aaaa-bbbb-cccc", OUTSIDE, aliases=[CVE]))) is True
    # соответствие номеров поставщика объединило две CVE: записи о второй нет – доказательства о ней нет
    mapping = {"AST-2026-000001": [CVE, OTHER]}
    assert applies(research(finding(OTHER, OUTSIDE)), mapping=mapping) is False
    assert applies(research(finding(CVE, OUTSIDE)), mapping=mapping) is True
    assert applies(research(finding(CVE, OUTSIDE), finding(OTHER, INSIDE)), mapping=mapping) is False


@pytest.mark.parametrize("own, other", [("PYSEC-2099-1", "pysec-2099-1"), ("pysec-2099-1", "PYSEC-2099-1"),
                                        ("GO-2099-0001", "go-2099-0001"), ("rustsec-2099-0001", "RUSTSEC-2099-0001"),
                                        ("GHSA-aaaa-bbbb-cccc", "ghsa-AAAA-BBBB-CCCC")])
def test_fix_reads_the_same_number_in_another_case(own, other):
    """Регистр номера в исследовании класс не делит: запись без диапазонов в проверке версии Hub запрещает рекомендацию,
    как бы номер ни был написан, а единственная запись в другом регистре остаётся записью о той же уязвимости."""
    number = vex.norm_id(own)
    hub = [role("hub", finding(other, []), version="1.5.0")]
    assert applies(research(finding(own, OUTSIDE), checks=hub), number) is False
    assert applies(research(finding(own, OUTSIDE), checks=[role("hub", finding(other, OUTSIDE))]), number) is True
    assert applies(research(finding(other, OUTSIDE)), number) is True
    assert applies(research(finding(OTHER, OUTSIDE, aliases=[other]), finding(own, INSIDE)), number) is False


def test_fix_reads_a_mapping_in_another_case():
    data = research(finding("PYSEC-2099-1", OUTSIDE), finding(OTHER, INSIDE))
    assert applies(data, "PYSEC-2099-1") is True
    assert applies(data, "PYSEC-2099-1", mapping={"AST-2026-000001": ["pysec-2099-1", OTHER]}) is False


# ============================================================================ записи и счёт

LIB = vex.component_of("maven", "org.example:parser", "1.2.0")
CORE = vex.component_of("npm", "@example/core", "2.0.0")


def item(number, ids=(CVE,), state=vex.EXPLOITABLE, detail="", target="", component=LIB, concluded=True):
    return vex.Item(number, component, tuple(ids), state, concluded, detail, {i: target for i in ids if target})


def every_order(*items):
    """Выгрузка при любом порядке находок: она обязана быть одной и той же."""
    results = [vex.collect(order) for order in itertools.permutations(items)]
    assert all(r == results[0] for r in results), "порядок находок изменил результат"
    assert results[0].findings == results[0].represented + sum(results[0].skipped.values())
    assert results[0].pairs == len(results[0].records) + results[0].repeats
    return results[0]


def test_one_finding_with_two_ids_gives_two_records():
    got = every_order(item("90001", (OTHER, CVE), detail="Основание."))
    assert [r["id"] for r in got.records] == [CVE, OTHER] and (got.pairs, got.repeats) == (2, 0)
    assert all(r["analysis"] == {"state": "exploitable", "detail": "Основание."} for r in got.records)


def test_one_vulnerability_in_two_components_gives_two_records():
    got = every_order(item("90001"), item("90002", component=CORE, state=vex.NOT_AFFECTED))
    assert [(r["analysis"]["state"], r["affects"]) for r in got.records] == [
        ("exploitable", [{"ref": "pkg:maven/org.example/parser@1.2.0"}]),
        ("not_affected", [{"ref": "pkg:npm/%40example/core@2.0.0"}])]
    assert [c["bom-ref"] for c in got.components] == ["pkg:maven/org.example/parser@1.2.0",
                                                      "pkg:npm/%40example/core@2.0.0"]


def test_equal_states_join_details_in_the_order_of_numbers():
    got = every_order(item("90010", detail="Десятая."), item("9002", detail="Вторая."),
                      item("90003", detail="Вторая."), item("AB-1", detail="Последняя."))
    assert len(got.records) == 1 and got.repeats == 3 and got.diverged == 0
    assert got.records[0]["analysis"]["detail"] == "Вторая.\n\nДесятая.\n\nПоследняя."


def test_different_states_give_in_triage_without_detail_and_one_divergence():
    got = every_order(item("90001", detail="Да.", target="1.5.0"), item("90002", state=vex.FALSE_POSITIVE, detail="Нет."),
                      item("90003", state=vex.NOT_AFFECTED, detail="Не затронута."))
    assert got.records[0]["analysis"] == {"state": "in_triage"} and "recommendation" not in got.records[0]
    assert (got.diverged, got.repeats) == (1, 2), "расхождение считается записями, а не находками"


@pytest.mark.parametrize("targets, want", [(("1.5.0", "1.5.0"), "1.5.0"), (("1.5.0", "1.6.0"), ""), (("1.5.0", ""), ""),
                                           (("", ""), "")])
def test_version_is_given_only_when_all_findings_agree(targets, want):
    record = every_order(*(item(f"9000{n}", target=t) for n, t in enumerate(targets))).records[0]
    assert record["analysis"].get("response") == (["update"] if want else None)
    assert record.get("recommendation") == (f"Обновить org.example:parser до {want}." if want else None)


def test_version_of_one_id_is_not_given_to_another():
    got = every_order(vex.Item("90001", LIB, (CVE, OTHER), vex.EXPLOITABLE, True, "", {CVE: "1.5.0"}))
    assert ["recommendation" in r for r in got.records] == [True, False]


def test_recommendation_names_the_whole_package():
    got = every_order(item("90001", target="3.0.0", component=CORE))
    assert got.records[0]["recommendation"] == "Обновить @example/core до 3.0.0."


def test_items_and_export_cannot_be_changed_after_the_count():
    entry = item("90001")
    with pytest.raises(dataclasses.FrozenInstanceError):
        entry.state = vex.NOT_AFFECTED
    with pytest.raises(dataclasses.FrozenInstanceError):
        vex.collect([entry]).findings = 7


def test_counts_add_up_and_a_skipped_finding_has_one_reason():
    got = every_order(item("90001", (CVE, OTHER)), item("90002"), item("90003", component=None),
                      item("90004", ids=()), item("90005", ids=(), component=None))
    assert (got.findings, got.represented) == (5, 2)
    assert got.skipped == {"coordinates": 2, "identifier": 1}, "нет ни имени, ни номера – первая причина"
    assert (got.pairs, len(got.records), got.repeats) == (3, 2, 1)
    empty = every_order(item("90004", ids=()))
    assert empty.represented == 0 and empty.components == [] and empty.records == []


def test_bare_counts_concluded_findings_of_the_file_without_a_rationale():
    got = every_order(item("90001"), item("90002", detail="Есть."), item("90003", concluded=False, state=vex.IN_TRIAGE),
                      item("90004", ids=()))
    assert got.bare == 1


def test_same_purl_of_two_spellings_is_one_component():
    first, second = vex.component_of("pypi", "Foo_Bar", "1.0"), vex.component_of("pypi", "foo-bar", "1.0")
    got = every_order(item("90001", component=second), item("90002", component=first))
    assert [c["bom-ref"] for c in got.components] == ["pkg:pypi/foo-bar@1.0"] and len(got.records) == 1
    assert got.without_purl == 0
    assert every_order(item("90001", component=vex.component_of("", "a", "1"))).without_purl == 1


def test_npm_packages_that_differ_in_case_stay_apart():
    """JSONStream и jsonstream – разные пакеты реестра: два компонента, у каждого своё решение."""
    upper, lower = vex.component_of("npm", "JSONStream", "1.3.5"), vex.component_of("npm", "jsonstream", "1.3.5")
    got = every_order(item("90001", component=upper, state=vex.NOT_AFFECTED), item("90002", component=lower))
    assert [(r["analysis"]["state"], r["affects"][0]["ref"]) for r in got.records] == [
        ("not_affected", "pkg:npm/JSONStream@1.3.5"), ("exploitable", "pkg:npm/jsonstream@1.3.5")]
    assert [c["name"] for c in got.components] == ["JSONStream", "jsonstream"] and got.diverged == 0


def test_paths_and_drafts_are_named_once_and_only_from_the_file():
    odd = vex.component_of("maven", "C:/work/parser.jar", "1.2.0")
    first = dataclasses.replace(item("90010", component=odd), path_like=True)
    got = every_order(first, dataclasses.replace(first, number="9002", draft=True), item("90003"),
                      dataclasses.replace(item("90001"), draft=True),
                      dataclasses.replace(item("90004", ids=()), component=odd, path_like=True, draft=True))
    assert got.paths == ["C:/work/parser.jar 1.2.0"]
    assert got.drafts == ["9002", "90001"], "по величине номера; пропущенной находки нет"
    assert every_order(item("90001", component=CORE)).paths == []


@pytest.mark.parametrize("outcome, decision, kapo_state", [
    ("risk_accepted", "hub", "not_actual"),
    ("true_positive", "agree", "not_actual"),
    ("risk_accepted", "risk_accepted", ""),
])
def test_foreign_refinement_is_read_as_an_empty_string(outcome, decision, kapo_state):
    assert vex.refinement(outcome, decision, kapo_state) == ""
    assert vex.refinement("risk_accepted", "risk_accepted", "not_actual") == "not_actual"
