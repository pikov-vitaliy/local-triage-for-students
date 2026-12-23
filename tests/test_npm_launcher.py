"""Обёртка npm учебного стенда (ADR-0155): тесты на Node (tests/npm/*.test.js), сборка архива при npm 11 и 12, синтаксис всех модулей, перечень состава пакета, версия пакета и приложения, страж
пакета на синтетических архивах. Без Node тесты обёртки пропускаются."""

from __future__ import annotations

import io
import json
import os
import re
import shutil
import subprocess
import sys
import tarfile
import tempfile
import zipfile
from pathlib import Path

import pytest

from app import __version__

ROOT = Path(__file__).resolve().parents[1]
NODE = shutil.which("node")
needs_node = pytest.mark.skipif(NODE is None, reason="нет Node.js")
sys.path.insert(0, str(ROOT / "scripts"))
import npm_package_guard as guard  # noqa: E402


NODE_TESTS = sorted(path.name for path in (ROOT / "tests" / "npm").glob("*.test.js"))


def test_node_test_files_are_found():
    assert NODE_TESTS == ["doctor.test.js", "gate.test.js", "launcher.test.js", "network.test.js", "ports.test.js", "python.test.js", "server.test.js",
                          "supervisor.test.js"]


@needs_node
@pytest.mark.parametrize("name", NODE_TESTS)
def test_node_unit_tests_pass(name: str):
    # временная папка – своя и с коротким путём: у tmp_path он такой длинный, что --doctor предупреждает о длине
    with tempfile.TemporaryDirectory(prefix="lt-") as temp:
        run_node_tests(name, Path(temp))


def run_node_tests(name: str, temp: Path):
    own = dict.fromkeys(("TEMP", "TMP", "TMPDIR"), str(temp))
    run = subprocess.run([NODE, "--test", str(ROOT / "tests" / "npm" / name)], capture_output=True,
                         text=True, encoding="utf-8", timeout=300, env={**os.environ, **own})
    left = sorted(path.name for path in temp.iterdir() if path.name.startswith("lt-"))
    assert run.returncode == 0, run.stdout[-4000:] + run.stderr[-2000:]
    assert re.search(r"^\S+ pass [1-9]", run.stdout, re.M), run.stdout[-1000:]  # набор не пустой
    assert left == [], "тесты оставили временные папки"


@needs_node
def test_python_probe_names_missing_module():
    """Проба Python стенда – на настоящем интерпретаторе: отсутствующий модуль назван, имеющиеся – нет."""
    script = ("const p = require(process.argv[1]); const { run } = require(process.argv[2]);"
              "run(process.argv[3], ['-E', '-s', '-B', '-c', p.PROBE, 'ssl', 'no_such_module', 'zlib'])"
              ".then((r) => { process.stdout.write(r.stdout); process.exitCode = r.code; });")
    lib = ROOT / "npm" / "lib"
    run = subprocess.run([NODE, "-e", script, str(lib / "python.js"), str(lib / "proc.js"), sys.executable],
                         capture_output=True, text=True, encoding="utf-8", timeout=60)
    assert run.returncode == 0, run.stderr
    found = json.loads(run.stdout)
    assert found["missing"] == ["no_such_module"]
    assert found["unread"] == {}
    assert found["version"] == f"{sys.version_info.major}.{sys.version_info.minor}"
    assert Path(found["executable"]).samefile(sys.executable) and Path(found["base"]).exists()


@needs_node
def test_python_probe_tells_unread_module_from_missing(tmp_path: Path):
    """Модуль есть, но не читается или не загружается – не «модуля нет»: удалить Python по такому ответу не посоветуют."""
    script = "process.stdout.write(require(process.argv[1]).PROBE)"
    probe = subprocess.run([NODE, "-e", script, str(ROOT / "npm" / "lib" / "python.js")], capture_output=True, text=True,
                           encoding="utf-8", timeout=60, check=True).stdout
    (tmp_path / "broken_one.py").write_text("raise ImportError('cannot open shared object file')", encoding="utf-8")
    # отказы чтения подставлены в самом интерпретаторе: права на файл на Windows и у root не действуют
    setup = f"""import builtins, errno, os, sys
sys.path.insert(0, {str(tmp_path)!r})
real, listing, stat = builtins.__import__, os.listdir, os.stat
def load(name, *rest, **more):
    if name == 'shut': raise PermissionError(errno.EACCES, 'Permission denied', 'shut.py')
    if name == 'disk': raise OSError(errno.EIO, 'Input/output error')
    return real(name, *rest, **more)
builtins.__import__ = load
def names(folder):
    if CLOSED == 'list' and folder == sys.path[0]: raise PermissionError(errno.EACCES, 'Permission denied', folder)
    return listing(folder)
os.listdir = names
def inside(path, *rest, **more):  # имена в папке видны, а войти в неё нельзя
    if CLOSED == 'enter' and path == os.path.join(sys.path[0], '.'): raise PermissionError(errno.EACCES, 'Permission denied', path)
    return stat(path, *rest, **more)
os.stat = inside
"""
    def ask(closed: str = "") -> dict:
        run = subprocess.run([sys.executable, "-E", "-s", "-B", "-X", "utf8", "-c", f"CLOSED = {closed!r}\n{setup}{probe}",
                              "zlib", "shut", "disk", "broken_one", "absent"], capture_output=True, text=True, encoding="utf-8", timeout=60)
        assert run.returncode == 0, run.stderr
        return json.loads(run.stdout)
    unread = {"shut": "EACCES", "disk": "EIO", "broken_one": "ImportError: cannot open shared object file"}
    found = ask()
    assert found["missing"] == ["shut", "disk", "broken_one", "absent"]
    assert found["unread"] == unread
    judge = "const p = require(process.argv[1]); process.stdout.write(JSON.stringify(p.judge({ found: { ...JSON.parse(process.argv[2]), version: p.PYTHON } })))"
    def verdict(answer: dict) -> dict:
        run = subprocess.run([NODE, "-e", judge, str(ROOT / "npm" / "lib" / "python.js"), json.dumps(answer)], capture_output=True, text=True,
                             encoding="utf-8", timeout=60, check=True)
        return json.loads(run.stdout)
    assert verdict(found)["state"] == "unfit"
    # папка, где искался модуль, закрыта на чтение или для входа: «нет» от самого Python ничего не доказывает
    for closed in ("list", "enter"):
        shut = ask(closed)
        assert shut["missing"] == found["missing"]
        assert shut["unread"] == {**unread, "absent": f"EACCES: {tmp_path}"}, closed
        assert verdict(shut)["state"] == "unknown", closed


@needs_node
def test_every_launcher_module_parses():
    for file in [ROOT / "npm" / "cli.js", *sorted((ROOT / "npm" / "lib").glob("*.js"))]:
        run = subprocess.run([NODE, "--check", str(file)], capture_output=True, text=True, timeout=60)
        assert run.returncode == 0, f"{file.name}: {run.stderr}"


@needs_node
def test_package_manifest_matches_rules():
    run = subprocess.run([NODE, str(ROOT / "npm" / "pack.mjs"), "check"], capture_output=True, text=True,
                         encoding="utf-8", timeout=120)
    assert run.returncode == 0, run.stderr


@needs_node
def test_host_metrics_follow_app_contract(tmp_path: Path):
    """Снимок держателя стенда читается приложением как свежий: тот же контракт, что у scripts/host-metrics.ps1."""
    from app.telemetry import host_snapshot
    script = ("const m = require(process.argv[1]); const stop = m.startCollector(process.argv[2]); "
              "setTimeout(() => { stop(); }, 200);")
    run = subprocess.run([NODE, "-e", script, str(ROOT / "npm" / "lib" / "metrics.js"), str(tmp_path)], capture_output=True,
                         text=True, timeout=60)
    assert run.returncode == 0, run.stderr
    snap = host_snapshot(tmp_path / "telemetry" / "host.json")
    assert snap["status"] == "fresh" and snap["scope"] == "ollama_host"
    assert snap["memory"]["total_bytes"] > 0 and isinstance(snap["addresses"], list)


def test_package_version_follows_app_version():
    """0.10.0.devNN в приложении – 0.10.0-dev.NN в package.json (раздел 3.1)."""
    package = json.loads((ROOT / "package.json").read_text(encoding="utf-8"))
    main, _, dev = __version__.partition(".dev")
    assert package["version"] == (f"{main}-dev.{dev}" if dev else main)
    assert package["bin"] == {"local-triage": "npm/cli.js"}
    assert set(package["optionalDependencies"].values()) == {"17.12.0-beta.19"}
    shrink = json.loads((ROOT / "npm-shrinkwrap.json").read_text(encoding="utf-8"))
    for name in package["optionalDependencies"]:
        entry = shrink["packages"][f"node_modules/{name}"]
        assert entry["version"] == "17.12.0-beta.19" and entry["integrity"].startswith("sha512-")


# ---------------------------------------------------------------- сборка архива при разных npm

# Замена npm и npx: --version – заданная версия, pack – архив из текущей папки. npm 12 и новее не кладёт
# npm-shrinkwrap.json и отдаёт отчёт объектом, npm 11 – массивом; закреплённый npm 11 через npx – как npm 11. Вызовы – в calls.txt.
NPM_STUB = """
import json, os, sys, tarfile
from pathlib import Path
tool, args, version = sys.argv[1], sys.argv[2:], os.environ["LT_NPM_VERSION"]
with open(os.environ["LT_NPM_CALLS"], "a", encoding="utf-8") as calls:
    calls.write(" ".join([tool, *args[:3]]) + chr(10))
if args == ["--version"]:
    print(version)
    sys.exit(0)
pinned = tool == "npx" and args[:2] == ["--yes", "npm@11.21.3"]
if tool == "npx":
    if not pinned:
        sys.exit("неожиданный npx")
    args = args[2:]
if args[:3] != ["pack", "--json", "--pack-destination"]:
    sys.exit("неожиданный вызов")
skip = set(os.environ.get("LT_NPM_DROP", "").split())
if not pinned and int(version.split(".")[0]) >= 12:
    skip.add("npm-shrinkwrap.json")
with tarfile.open(Path(args[3]) / "local-triage-test.tgz", "w:gz") as archive:
    for path in sorted(Path(".").rglob("*")):
        if path.is_file() and path.as_posix() not in skip:
            archive.add(path, arcname="package/" + path.as_posix())
report = {"filename": "local-triage-test.tgz"}
print(json.dumps({"local-triage": report} if int(version.split(".")[0]) >= 12 and not pinned else [report]))
sys.exit(os.environ.get("LT_NPM_FAIL") or 0)
"""


def run_pack(tmp_path: Path, version: str, drop: str = "", fail: str = "") -> tuple[subprocess.CompletedProcess, list[str], set[str]]:
    bin_dir, out = tmp_path / "bin", tmp_path / "out"
    bin_dir.mkdir(parents=True)
    stub = bin_dir / "stub.py"
    stub.write_text(NPM_STUB, encoding="utf-8")
    for tool in ("npm", "npx"):
        if os.name == "nt":
            (bin_dir / f"{tool}.cmd").write_text(f'@"{sys.executable}" -X utf8 "{stub}" {tool} %*\n', encoding="utf-8")
        else:
            script = bin_dir / tool
            script.write_text(f'#!/bin/sh\nexec "{sys.executable}" "{stub}" {tool} "$@"\n', encoding="utf-8")
            script.chmod(0o755)
    calls = tmp_path / "calls.txt"
    env = {**os.environ, "PATH": f"{bin_dir}{os.pathsep}{os.environ['PATH']}", "LT_NPM_VERSION": version,
           "LT_NPM_CALLS": str(calls), "LT_NPM_DROP": drop, "LT_NPM_FAIL": fail, "LT_PYTHON": sys.executable}
    run = subprocess.run([NODE, str(ROOT / "npm" / "pack.mjs"), "pack", "--out", str(out)], capture_output=True, text=True,
                         encoding="utf-8", env=env, timeout=300)
    names: set[str] = set()
    for file in out.glob("*.tgz"):
        with tarfile.open(file) as archive:
            names |= {member.name.removeprefix("package/") for member in archive if member.isfile()}
    return run, calls.read_text(encoding="utf-8").splitlines(), names


@needs_node
@pytest.mark.parametrize("version", ["12.2.3", "13.0.0"])
def test_package_is_the_same_with_npm_11_and_newer(tmp_path: Path, version: str):
    """Состав архива не зависит от npm в PATH: с npm 12 и новее, без npm-shrinkwrap.json, собирает закреплённый 11.21.3."""
    old, old_calls, old_names = run_pack(tmp_path / "11", "11.5.1")
    new, new_calls, new_names = run_pack(tmp_path / "new", version)
    assert old.returncode == 0, old.stderr
    assert new.returncode == 0, new.stderr
    assert old_calls == ["npm --version", "npm pack --json --pack-destination"]
    assert new_calls == ["npm --version", "npx --yes npm@11.21.3 pack"]
    assert old_names == new_names
    assert {"npm-shrinkwrap.json", "package.json", "npm/cli.js", "npm/lib/window.js", "npm/lib/doctor.js"} <= new_names


@needs_node
def test_incomplete_package_is_refused(tmp_path: Path):
    run, _, names = run_pack(tmp_path, "12.2.3", drop="npm-shrinkwrap.json")
    assert run.returncode == 1 and names == set()
    assert "npm-shrinkwrap.json: в перечне есть, в пакете нет" in run.stdout + run.stderr
    run, calls, names = run_pack(tmp_path / "unknown", "странная версия")
    assert run.returncode == 1 and names == set() and calls == ["npm --version"]
    assert "npm --version" in run.stderr


@needs_node
def test_failed_npm_is_refused_even_with_an_archive(tmp_path: Path):
    run, _, names = run_pack(tmp_path, "12.2.3", fail="нет сети")
    assert run.returncode == 1 and names == set()
    assert "npx --yes npm@11.21.3: " in run.stderr


def test_requirements_are_hashed_for_every_package():
    text = (ROOT / "npm" / "requirements.txt").read_text(encoding="utf-8")
    pins = re.findall(r"^([a-z0-9-]+)==", text, re.M)
    assert len(pins) >= 20
    for block in re.split(r"\n(?=[a-z0-9-]+==)", text.strip()):
        if "==" in block.splitlines()[0]:
            assert "--hash=sha256:" in block, block.splitlines()[0]


# ---------------------------------------------------------------- страж пакета


def make_tgz(tmp_path: Path, files: dict[str, bytes], name: str = "pkg.tgz") -> Path:
    path = tmp_path / name
    with tarfile.open(path, "w:gz") as archive:
        for rel, data in files.items():
            info = tarfile.TarInfo(f"package/{rel}")
            info.size = len(data)
            archive.addfile(info, io.BytesIO(data))
    return path


def manifest(tmp_path: Path, names: list[str]) -> Path:
    path = tmp_path / "files.manifest"
    path.write_text("# перечень\n" + "\n".join(names) + "\n", encoding="utf-8")
    return path


def test_guard_accepts_clean_package(tmp_path: Path):
    files = {"package.json": b"{}", "app/x.py": "print('ok')\n".encode(), "app/llm_net.py": b'_PRIVATE_NETWORKS = tuple(ipaddress.ip_network(n) for n in ("10.0.0.0/8",\n'}
    assert guard.check(make_tgz(tmp_path, files), manifest(tmp_path, list(files))) == []


def test_guard_refuses_extra_missing_and_no_package_json(tmp_path: Path):
    files = {"app/x.py": b"x = 1\n", "app/templates/extra.html": b"<p>x</p>\n"}
    problems = guard.check(make_tgz(tmp_path, files), manifest(tmp_path, ["app/x.py", "app/gone.py"]))
    text = "\n".join(problems)
    assert "app/templates/extra.html: файла нет в перечне" in text
    assert "app/gone.py: в перечне есть, в пакете нет" in text
    assert "нет package.json" in text


def test_guard_exceptions_do_not_hide_stand_subnet(tmp_path: Path, monkeypatch):
    """Разрешённый частный адрес из перечня не прячет подсеть стенда владельца в том же файле, а в другом файле тот
    же адрес – нарушение."""
    lan = "198.51.100." + "7"
    monkeypatch.setattr(guard, "STAND_LAN", re.compile(r"198\.51\.100\.\d+"))  # правило – из файла вне репозитория
    files = {"package.json": b"{}", "app/llm_net.py": f'_PRIVATE_NETWORKS = tuple(ipaddress.ip_network(n) for n in ("10.0.0.0/8",\nHOME = "{lan}"\n'.encode(),
             "app/other.py": b'X = "10.0.0.0"\n'}
    text = "\n".join(guard.check(make_tgz(tmp_path, files), manifest(tmp_path, list(files))))
    assert "подсети стенда" in text and "app/other.py:1: частный адрес 10.0.0.0" in text


def test_guard_checks_emails_but_not_in_license_texts(tmp_path: Path):
    files = {"package.json": b"{}", "app/a.py": b"# person@company.org\n# ok@example.com\n# https://u:pw@host.org/\n",
             "THIRD-PARTY-NOTICES.md": b"Copyright author@zlib.net\n"}
    text = "\n".join(guard.check(make_tgz(tmp_path, files), manifest(tmp_path, list(files))))
    assert "person@company.org" in text
    assert "example.com" not in text and "zlib.net" not in text and "pw@host" not in text


def test_guard_exceptions_are_narrow(tmp_path: Path):
    """Исключения – только в своём контексте: адрес после «mailto:», числовой ящик без «узел:порт» и разрешённый
    частный адрес вне строки-примера – нарушения (ревью сборки А, В16)."""
    files = {"package.json": b"{}",
             "app/a.py": b"# mailto:person@corp.org\n# 123@corp.org\n# host.example.org:443@osv.dev ok\n",
             "app/llm_chat.py": ('HINT = "нужен адрес сервера в сети организации, например http://10.0.0.5:8000/v1")\n'
                                 'SERVER = "10.0.0.5"\n'
                                 '# например http://10.0.0.5:8000/v1 – посторонний комментарий\n').encode(),
             "app/llm_net.py": b'_PRIVATE_NETWORKS = tuple(ipaddress.ip_network(n) for n in ("10.0.0.0/8",\nGATEWAY = "10.0.0.0"\n'}
    text = "\n".join(guard.check(make_tgz(tmp_path, files), manifest(tmp_path, list(files))))
    assert "person@corp.org" in text and "123@corp.org" in text and "osv.dev" not in text
    assert "app/llm_chat.py:2: частный адрес 10.0.0.5" in text and "app/llm_chat.py:1" not in text
    assert "app/llm_chat.py:3: частный адрес 10.0.0.5" in text  # слово и адрес вне самой подсказки (ревью круга 4)
    assert "app/llm_net.py:2: частный адрес 10.0.0.0" in text and "app/llm_net.py:1" not in text


def test_guard_allows_the_address_hint_with_its_translation_only(tmp_path: Path):
    """Подсказка с адресом-заглушкой есть и в каталоге перевода: разрешён только её текст, в другом тексте, с другим
    адресом или в другом каталоге – нарушение."""
    hint = ('{"нужен адрес сервера в сети организации, например http://10.0.0.5:11434": '
            '"use a server address in the organization\'s network, for example http://10.0.0.5:11434",\n'
            '"Сервер http://10.0.0.5:11434": "Server 10.0.0.5",\n'
            '"нужен адрес сервера в сети организации, например http://10.0.0.6:11434": "x"}\n').encode()
    files = {"package.json": b"{}", "app/locales/en/dev42_link.json": hint, "app/locales/en/other.json": hint,
             "app/llm_ollama.py": ('    "организации, например http://10.0.0.5:11434.")\nHOST = "10.0.0.5"\n').encode()}
    found = guard.check(make_tgz(tmp_path, files), manifest(tmp_path, list(files)))
    assert [p for p in found if "dev42_link.json" in p] == [
        "app/locales/en/dev42_link.json:2: частный адрес 10.0.0.5 вне перечня разрешённых",
        "app/locales/en/dev42_link.json:2: частный адрес 10.0.0.5 вне перечня разрешённых",
        "app/locales/en/dev42_link.json:3: частный адрес 10.0.0.6 вне перечня разрешённых"]
    assert "other.json:1: частный адрес 10.0.0.5" in "\n".join(found)
    assert [p for p in found if "llm_ollama" in p] == ["app/llm_ollama.py:2: частный адрес 10.0.0.5 вне перечня разрешённых"]


@pytest.mark.parametrize("hint", ["нужен адрес сервера в сети организации, например ",
                                  "use a server address in the organization's network, for example "])
@pytest.mark.parametrize(("address", "allowed"), [
    ("http://10.0.0.5:11434", True), ("http://10.0.0.5:8000/v1", True), ("http://10.0.0.5:8000/v10", False),
    ("http://10.0.0.5:11434/internal", False), ("http://10.0.0.5:8000/v1/x", False), ("http://10.0.0.5:11434 и ещё", False)])
def test_guard_allows_the_hint_address_without_a_continuation(tmp_path: Path, hint, address, allowed):
    name = "app/locales/en/dev42_link.json"
    files = {"package.json": b"{}", name: json.dumps({"x": hint + address}, ensure_ascii=False).encode()}
    found = [p for p in guard.check(make_tgz(tmp_path, files), manifest(tmp_path, list(files))) if name in p]
    assert found == ([] if allowed else [f"{name}:1: частный адрес 10.0.0.5 вне перечня разрешённых"])


@pytest.mark.parametrize("start", ["это не частная сеть (", "this is not a private network ("])
@pytest.mark.parametrize(("networks", "wrong"), [
    ("10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16, fc00::/7).", 0), ("10.0.0.0/8, 172.16.0.0/12, 192.168.7.0/24, fc00::/7).", 3),
    ("10.0.0.0/80, 172.16.0.0/12, 192.168.0.0/16, fc00::/7).", 3),
    ("10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16, fc00::/7). 192.168.0.0/16", 1)])
def test_guard_allows_the_names_of_private_networks_in_the_refusal_only(tmp_path: Path, start, networks, wrong):
    """Отказ «это не частная сеть (…)» называет три сети целиком; другая маска, другая сеть или та же сеть рядом – нарушение."""
    name = "app/locales/en/dev42_link.json"
    files = {"package.json": b"{}", name: json.dumps({"x": start + networks}, ensure_ascii=False).encode()}
    found = [p for p in guard.check(make_tgz(tmp_path, files), manifest(tmp_path, list(files))) if name in p]
    assert len(found) == wrong and all("вне перечня разрешённых" in p for p in found)


@pytest.mark.parametrize(("tail", "address"), [
    ('"10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16"', ""), ('"10.0.0.0/80"', "10.0.0.0"), ('"172.16.0.0/12/3"', "172.16.0.0"),
    ('"http://10.0.0.5:8000/v1"', "10.0.0.5")])
def test_guard_allows_only_whole_networks_in_their_declaration(tmp_path: Path, tail, address):
    name = "app/llm_net.py"
    files = {"package.json": b"{}", name: f"_PRIVATE_NETWORKS = tuple(ipaddress.ip_network(n) for n in ({tail}))\n".encode()}
    found = [p for p in guard.check(make_tgz(tmp_path, files), manifest(tmp_path, list(files))) if name in p]
    assert found == ([f"{name}:1: частный адрес {address} вне перечня разрешённых"] if address else [])


def test_guard_allows_the_hint_at_the_end_of_a_sentence_only(tmp_path: Path):
    """Подсказка бывает концом предложения: точка и кавычка после порта. Продолжение адреса после точки – нарушение."""
    name = "app/locales/en/dev42_link.json"
    lines = [hint + tail for hint in ("нужен адрес сервера в сети организации, например http://10.0.0.5:11434",
                                      "use a server address in the organization's network, for example http://10.0.0.5:11434")
             for tail in (".", ".5", ". И ещё")]
    files = {"package.json": b"{}", name: json.dumps(lines, ensure_ascii=False, indent=0).encode()}
    assert guard.check(make_tgz(tmp_path, files), manifest(tmp_path, list(files))) == [
        f"{name}:{n}: частный адрес 10.0.0.5 вне перечня разрешённых" for n in (3, 4, 6, 7)]


def test_guard_passes_every_real_file_of_the_package(tmp_path: Path):
    """Не выдуманные строки, а настоящие файлы перечня – то, что проверит сборка пакета (EX-1)."""
    names = [n for n in (ROOT / "npm" / "files.manifest").read_text(encoding="utf-8").splitlines() if n and not n.startswith("#")]
    real = {n: (ROOT / ("npm/README.md" if n == "README.md" else n)).read_bytes() for n in names if n != "npm/build.json"}
    assert len([n for n in real if n.startswith("app/")]) > 200 and b"10.0.0.5" in real["app/locales/en/dev42_link.json"]
    assert guard.check(make_tgz(tmp_path, real), manifest(tmp_path, list(real))) == []


def test_guard_reads_workbook_cells_properties_and_link_targets(tmp_path: Path, monkeypatch):
    """Книга: ячейка с подсетью стенда, свойство с личным путём и цель гиперссылки вида file: – три нарушения (Д21)."""
    lan = "198.51.100." + "7"
    monkeypatch.setattr(guard, "STAND_LAN", re.compile(r"198\.51\.100\.\d+"))  # правило – из файла вне репозитория
    book = io.BytesIO()
    with zipfile.ZipFile(book, "w") as z:
        z.writestr("xl/sharedStrings.xml", f"<sst><si><t>{lan}</t></si></sst>")
        z.writestr("docProps/core.xml", '<cp:coreProperties xmlns:cp="urn:cp" xmlns:dc="urn:dc"><dc:creator>'
                   + "V" + ":&#92;work</dc:creator></cp:coreProperties>")  # &#92; – обратная косая черта ссылкой
        z.writestr("xl/worksheets/_rels/sheet1.xml.rels",
                   '<Relationships><Relationship Target="file:///secret/report.xlsx" TargetMode="External"/></Relationships>')
    files = {"package.json": b"{}", "examples/demo/demo-hub-report.xlsx": book.getvalue()}
    text = "\n".join(guard.check(make_tgz(tmp_path, files), manifest(tmp_path, list(files))))
    assert "подсети стенда" in text and "путь с диска" in text and "цель ссылки не http(s)" in text


def test_guard_checks_split_cell_and_network_outside_declaration(tmp_path: Path):
    """Ячейка из двух фрагментов с разным оформлением проверяется целиком; сеть с маской в постороннем комментарии
    llm_net.py – нарушение, в объявлении – нет (ревью сборки А, круг 2)."""
    book = io.BytesIO()
    with zipfile.ZipFile(book, "w") as z:
        z.writestr("xl/sharedStrings.xml", "<sst><si><r><t>10.2.</t></r><r><t>3.4</t></r></si></sst>")
    files = {"package.json": b"{}", "examples/demo/demo-hub-report.xlsx": book.getvalue(),
             "app/llm_net.py": b'_PRIVATE_NETWORKS = tuple(ipaddress.ip_network(n) for n in ("10.0.0.0/8",\n'
                               b'# 10.0.0.0/16 - other comment\n'}
    text = "\n".join(guard.check(make_tgz(tmp_path, files), manifest(tmp_path, list(files))))
    assert "10.2.3.4" in text
    assert "app/llm_net.py:2: частный адрес 10.0.0.0" in text and "app/llm_net.py:1" not in text


def test_guard_refuses_unknown_binary(tmp_path: Path):
    files = {"package.json": b"{}", "app/static/blob.bin": b"\0\1\2"}
    text = "\n".join(guard.check(make_tgz(tmp_path, files), manifest(tmp_path, list(files))))
    assert "двоичный файл" in text


def test_guard_refuses_repeated_member_name(tmp_path: Path):
    """Два члена архива с одним именем: второй заменил бы первый в проверке – нарушение (ревью круга 4)."""
    import tarfile
    tgz = tmp_path / "dup.tgz"
    with tarfile.open(tgz, "w:gz") as archive:
        for body in (b'{"name": "x"}', b"{}"):
            info = tarfile.TarInfo("package/package.json")
            info.size = len(body)
            archive.addfile(info, io.BytesIO(body))
    text = "\n".join(guard.check(tgz, manifest(tmp_path, ["package.json"])))
    assert "package.json: имя повторяется в архиве" in text


def test_guard_round5_classes(tmp_path: Path):
    """Ревью круга 5: одноимённые части книги, внешняя относительная ссылка, частный IPv6, почта с кириллическим
    доменом, разрешённое поле внутри многострочного HTML-комментария – нарушения."""
    book = io.BytesIO()
    with zipfile.ZipFile(book, "w") as z:
        z.writestr("docProps/core.xml", "<p>person@corp.org</p>")
        import warnings
        with warnings.catch_warnings():
            warnings.simplefilter("ignore")
            z.writestr("docProps/core.xml", "<p>чисто</p>")
        z.writestr("xl/worksheets/_rels/sheet1.xml.rels",
                   '<Relationships><Relationship Target="../other/report.xlsx" TargetMode="External"/>'
                   '<Relationship Target="../sharedStrings.xml"/></Relationships>')
    html = ('<!--\n<input type="text" class="input-mono" name="base_url" placeholder="http://10.0.0.5:11434">\n-->\n'
            '<input type="text" class="input-mono" name="base_url" placeholder="http://10.0.0.5:11434">\n')
    files = {"package.json": b"{}", "examples/demo/book.xlsx": book.getvalue(),
             "app/a.py": "# fd12:3456:789a::1 и кто@почта.рф\n".encode(),
             "app/templates/settings/provider.html": html.encode()}
    text = "\n".join(guard.check(make_tgz(tmp_path, files), manifest(tmp_path, list(files))))
    assert "имя части повторяется" in text
    assert "../other/report.xlsx" in text and "../sharedStrings.xml" not in text
    assert "частный адрес IPv6 fd12:3456:789a::1" in text and "почта.рф" in text
    assert "provider.html:2: частный адрес 10.0.0.5" in text and "provider.html:4" not in text


def test_guard_backlog_137(tmp_path: Path):
    """Бэклог 137: статическая цель HYPERLINK в формуле книги и частный IPv6 любой записью (с сокращением в конце) –
    нарушения; сеть fc00::/7 и публичный IPv6 – нет."""
    book = io.BytesIO()
    with zipfile.ZipFile(book, "w") as z:
        z.writestr("xl/worksheets/sheet1.xml", '<worksheet><sheetData><row><c r="A1"><f>HYPERLINK("other.xlsx","x")</f>'
                   '</c><c r="A2"><f>HYPERLINK("https://example.org/a","ok")</f></c></row></sheetData></worksheet>')
    files = {"package.json": b"{}", "examples/demo/book.xlsx": book.getvalue(),
             "app/a.py": b"# fd12:3456:: fd00:1:2::5 2001:db8::1 fc00::/7 fc00::/70\n"}
    text = "\n".join(guard.check(make_tgz(tmp_path, files), manifest(tmp_path, list(files))))
    assert "other.xlsx" in text and "example.org" not in text
    assert "IPv6 fd12:3456::" in text and "IPv6 fd00:1:2::5" in text and "2001:db8" not in text
    assert text.count("IPv6 fc00::") == 1  # /70 – не сеть fc00::/7


@pytest.mark.parametrize(("line", "address"), [
    ("Сервер 10.23.45.67.", "10.23.45.67 вне"), ("Сервер 172.22.1.4. Далее", "172.22.1.4 вне"), ("Сервер 192.168.9.9.", "192.168.9.9 вне"),
    ("host:fd12::1", "IPv6 fd12::1"), ("ip:fd12:3456:789a::1", "IPv6 fd12:3456:789a::1"), ("[fd12::1]:80", "IPv6 fd12::1"),
    ("IPv6:fd12::1", "IPv6 fd12::1"), ("node:fd12::1", "IPv6 fd12::1"), ("узел:fd12::1", "IPv6 fd12::1"),
    ("node001:fd12::1", "IPv6 fd12::1"), ("db-01:fd12::1", "IPv6 fd12::1"),
    ("2001:db8::1-fd12::5", "IPv6 fd12::5"), ("db-01:2001:db8:fd12::1", ""), ("interface0:fd12::1", "IPv6 fd12::1"), ("localhost\\nfd12::1", "IPv6 fd12::1"),
    ("a\\tfd12::1:", "IPv6 fd12::1"), ("host::fd12::1", "IPv6 fd12::1"), ("::ffff:10.23.45.67", "10.23.45.67 вне"),
    ("localhost\\n2001:fd12::1", ""), ("node001:2001:db8:fd12::1", ""), ("12:30:45 fd:12:34:56:78:9a", ""), ("node:2001:db8:fd12::1", ""), ("2001:db8:fd12::1", ""),
    ("версия 10.23.45.67.8", ""), ("версия 1.10.23.45.67", ""), ("host:2001:db8::1", ""), ("сеть:fc00::/7", ""), ("std::vector ::1", "")])
def test_guard_sees_private_addresses_next_to_punctuation(tmp_path: Path, line, address):
    """Точка в конце предложения и двоеточие подписи – не часть адреса; номер из пяти частей – не адрес."""
    files = {"package.json": b"{}", "app/a.py": f"# {line}\n".encode()}
    found = guard.check(make_tgz(tmp_path, files), manifest(tmp_path, list(files)))
    assert (len(found) == 1 and address in found[0]) if address else found == []


def test_guard_hyperlink_argument_forms(tmp_path: Path):
    """HYPERLINK: склейка литералов https проходит, ссылка на ячейку – цель статически не проверить (ревью круга 8)."""
    book = io.BytesIO()
    with zipfile.ZipFile(book, "w") as z:
        z.writestr("xl/worksheets/sheet1.xml", '<worksheet><sheetData><row><c r="A1"><f>HYPERLINK("https"&amp;"://example.org/a","o")'
                   '</f></c><c r="A2"><f>HYPERLINK(B1,"o")</f></c></row></sheetData></worksheet>')
    files = {"package.json": b"{}", "examples/demo/book.xlsx": book.getvalue()}
    text = "\n".join(guard.check(make_tgz(tmp_path, files), manifest(tmp_path, list(files))))
    assert "example.org" not in text and "статически не проверить «B1»" in text  # B1 пустая – цель не определить


def test_guard_refuses_release_without_private_rules(tmp_path: Path):
    """Без файла правил с реальными значениями страж не объявляет пакет чистым (код 3); явный флаг – только проверка."""
    rules = tmp_path / "rules.txt"
    rules.write_text("# пусто\n", encoding="utf-8")
    tgz = make_tgz(tmp_path, {"package.json": b"{}"})
    env = {**__import__("os").environ, "LOCAL_TRIAGE_PRIVATE_RULES": str(rules)}
    script = Path(__file__).resolve().parents[1] / "scripts" / "npm_package_guard.py"
    base = [sys.executable, "-X", "utf8", str(script), str(tgz), "--manifest", str(manifest(tmp_path, ["package.json"]))]
    assert subprocess.run(base, env=env, capture_output=True, timeout=60).returncode == 3
    assert subprocess.run(base + ["--without-private-rules"], env=env, capture_output=True, timeout=60).returncode == 0


@pytest.mark.parametrize("args", [["--new-database=false"], ["--home="], ["--code-dir=", "--version"], ["--no-open=1"]])
def test_cli_flags_without_values_and_empty_folders_are_refused(args):
    """Флаг без значения с «=значение» и пустая папка – отказ до любых действий (ревью круга 10: --new-database=false
    включал замену базы)."""
    node = shutil.which("node")
    if not node:
        pytest.skip("нет Node")
    out = subprocess.run([node, str(ROOT / "npm" / "cli.js"), *args], capture_output=True, timeout=60)
    assert out.returncode == 1, out
    text = (out.stdout + out.stderr).decode("utf-8", "replace")
    assert "без значения" in text or "пустое значение" in text
