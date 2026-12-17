#!/usr/bin/env python3
"""Build the seven packages of this repository and hold each to what may ship, with nothing sent anywhere.

The five Python packages are built with the hash-pinned build backend of ``scripts/requirements-build.txt`` (an sdist,
then the wheel built from that sdist), and the two npm packages are packed from their own build (``npm pack``), all into
``out/publish/``. Each artifact is then opened and held to:

- its version: the one its manifest, its lock, its own constant and, for the MCP server, its registry entry state. The
  Python and npm cores are one release, and every package of this tree that another depends on is asked for as the
  release this tree builds (``>=X,<next minor`` in Python, ``^X`` for the npm peer): that is the one its tests ran with.
- its files: each one a committable file of this tree, byte for byte, or the metadata its builder writes, and nothing
  else (no tests, no fixtures, no file git ignores, no link). Every module of its sources is in it, and every file of an
  npm build is the build of a source module.
- its metadata: Apache-2.0 with the repository's own LICENSE, the dependencies its manifest states, a pure wheel whose
  RECORD holds every file it ships, no npm script that runs on install.
- secrets: the pinned gitleaks, with the repository's own configuration, over every file of every artifact;
- installs: the artifacts installed as a user installs them, from out/publish/ alone and with no network, then imported
  (the Python packages that need nothing beyond this tree, and both npm packages), each stating its own version.

``out/publish/SHA256SUMS`` lists what was built. ``--commands`` checks those files against it on a tree with nothing
uncommitted, and prints how to publish exactly them. Nothing here uploads anything: publishing is a step a person takes.
"""

from __future__ import annotations

import argparse
import base64
import csv
import email.parser
import hashlib
import io
import json
import os
import re
import shutil
import subprocess
import sys
import tarfile
import tempfile
import tomllib
import zipfile
from dataclasses import dataclass
from pathlib import Path, PurePosixPath

ROOT = Path(__file__).resolve().parents[1]
OUT = ROOT / "out" / "publish"
BUILD_CONSTRAINTS = ROOT / "scripts" / "requirements-build.txt"
#: The interpreter the build environment runs: the integrations' own, so that a build is made the same way each time.
BUILD_PYTHON = "3.13"
LICENSE = "Apache-2.0"
#: npm scripts that run when a package is installed: a package of this repository runs nothing on your machine.
INSTALL_SCRIPTS = ("preinstall", "install", "postinstall")
#: Settings that would make a build skip what pins it: never passed on to it.
UNPINNING = ("UV_NO_VERIFY_HASHES", "UV_NO_BUILD_ISOLATION", "UV_NO_BUILD_ISOLATION_PACKAGE", "UV_BUILD_CONSTRAINT", "UV_CONSTRAINT", "UV_OVERRIDE")


@dataclass(frozen=True)
class PythonPackage:
    folder: str
    name: str
    #: The folder, inside ``folder``, that holds what the wheel ships: ``src``, or ``""`` for a namespace package.
    sources: str
    #: The top-level folders of the wheel, inside ``sources``.
    roots: tuple[str, ...]
    #: The file, inside ``folder``, that states ``__version__`` (none for a namespace package).
    version_file: str | None
    #: Other files its sdist ships, beside its manifest, README and LICENSE.
    extra: tuple[str, ...] = ()
    #: The packages of this tree it depends on.
    internal: tuple[str, ...] = ()

    @property
    def stem(self) -> str:
        """The name as its file names spell it (PEP 625)."""
        return re.sub(r"[-_.]+", "_", self.name).lower()

    def source_of(self, member: str) -> str:
        return f"{self.folder}/{self.sources}/{member}" if self.sources else f"{self.folder}/{member}"


@dataclass(frozen=True)
class NpmPackage:
    folder: str
    name: str
    #: The file, inside ``folder``, that states ``VERSION``.
    version_file: str
    #: The folders of the package that each hold a build of every module of ``src/``, the most nested first.
    builds: tuple[str, ...]
    #: The package of this tree it takes as a peer.
    peer: str | None = None


PYTHON = (
    PythonPackage("python", "milliframe", "src", ("milliframe",), "src/milliframe/_version.py"),
    PythonPackage("integrations/guard", "milliframe-guard", "src", ("milliframe_guard",), "src/milliframe_guard/_version.py", internal=("milliframe",)),
    PythonPackage("integrations/mcp", "milliframe-mcp", "src", ("milliframe_mcp",), "src/milliframe_mcp/__init__.py", extra=("server.json",), internal=("milliframe-guard",)),
    PythonPackage("integrations/langchain", "langchain-milliframe", "src", ("langchain_milliframe",), "src/langchain_milliframe/__init__.py", internal=("milliframe-guard",)),
    PythonPackage("integrations/llamaindex", "llama-index-postprocessor-milliframe", "", ("llama_index",), None, internal=("milliframe-guard",)),
)
NPM = (
    NpmPackage("typescript", "milliframe", "src/version.ts", ("dist/cjs", "dist")),
    NpmPackage("integrations/agent-frameworks/vercel-ai-sdk", "milliframe-ai-sdk", "src/index.ts", ("dist",), peer="milliframe"),
)
#: The order to publish in: what a package depends on before it (``npm:`` before an npm package's name).
PUBLISH_ORDER = (
    "milliframe",
    "npm:milliframe",
    "milliframe-guard",
    "milliframe-mcp",
    "langchain-milliframe",
    "llama-index-postprocessor-milliframe",
    "npm:milliframe-ai-sdk",
)

PY_VERSION = re.compile(r'^__version__ = "([^"]+)"$', re.M)
TS_VERSION = re.compile(r"^export const VERSION = '([^']+)';$", re.M)


def git(*args: str) -> str:
    return subprocess.run(["git", *args], cwd=ROOT, capture_output=True, check=True).stdout.decode("utf-8", "surrogateescape")


def committable() -> set[str]:
    """Every file git would publish: tracked or not ignored, and present."""
    return {name for name in git("ls-files", "-z", "--cached", "--others", "--exclude-standard").split("\0") if name and (ROOT / name).is_file()}


def next_minor(version: str) -> str:
    major, minor = (int(part) for part in version.split(".")[:2])
    return f"0.{minor + 1}" if major == 0 else str(major + 1)


def digest(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def safe(name: str) -> bool:
    path = PurePosixPath(name)
    return not path.is_absolute() and ".." not in path.parts and "\\" not in name and name == path.as_posix()


def requirement(text: str) -> tuple[str, frozenset[str], str]:
    """A requirement as metadata may spell it: its name, its specifiers in any order, its marker however quoted."""
    spec, _, marker = text.partition(";")
    match = re.match(r"\s*([A-Za-z0-9][A-Za-z0-9._-]*)\s*(.*)", spec)
    if match is None:
        return (text, frozenset(), "")
    name = re.sub(r"[-_.]+", "-", match.group(1)).lower()
    specifiers = frozenset(part.replace(" ", "") for part in match.group(2).split(",") if part.strip())
    return (name, specifiers, " ".join(marker.replace('"', "'").split()))


class Check:
    """Every problem found, each said once, and the files to scan for secrets."""

    def __init__(self) -> None:
        self.problems: list[str] = []
        self.committed = committable()

    def fail(self, problem: str) -> None:
        self.problems.append(problem)

    def same(self, label: str, shipped: bytes, source: str) -> None:
        if source not in self.committed:
            self.fail(f"{label}: ships {source}, which is no committable file of this tree")
        elif (ROOT / source).read_bytes() != shipped:
            self.fail(f"{label}: its {source} is not the tree's own")

    # --- versions ------------------------------------------------------------------------------------------------

    def versions(self) -> dict[str, str]:
        versions: dict[str, str] = {}
        projects: dict[str, dict] = {}
        for package in PYTHON:
            project = tomllib.loads((ROOT / package.folder / "pyproject.toml").read_text(encoding="utf-8"))["project"]
            projects[package.name] = project
            if project.get("name") != package.name:
                self.fail(f"{package.folder}: pyproject.toml names {project.get('name')!r}, and this check {package.name!r}")
            versions[package.name] = version = str(project.get("version"))
            if package.version_file is not None:
                stated = PY_VERSION.findall((ROOT / package.folder / package.version_file).read_text(encoding="utf-8"))
                if stated != [version]:
                    self.fail(f"{package.folder}: {package.version_file} states __version__ {stated}, and pyproject.toml {version}")
        server = json.loads((ROOT / "integrations/mcp/server.json").read_text(encoding="utf-8"))
        entries = [entry.get("version") for entry in server.get("packages", []) if entry.get("identifier") == "milliframe-mcp"]
        if server.get("version") != versions["milliframe-mcp"] or entries != [versions["milliframe-mcp"]]:
            self.fail(f"integrations/mcp/server.json states {server.get('version')} and {entries} for milliframe-mcp {versions['milliframe-mcp']}")
        for package in PYTHON:
            dependencies = projects[package.name].get("dependencies", [])
            for internal in package.internal:
                wanted = (internal, frozenset({f">={versions[internal]}", f"<{next_minor(versions[internal])}"}), "")
                found = [requirement(dependency) for dependency in dependencies if requirement(dependency)[0] == internal]
                if found != [wanted]:
                    self.fail(
                        f"{package.folder}: depends on {internal} as {[dep for dep in dependencies if requirement(dep)[0] == internal]}, and "
                        f"this tree builds {internal} {versions[internal]}: ask for {internal}>={versions[internal]},<{next_minor(versions[internal])}"
                    )
        for package in NPM:
            manifest = json.loads((ROOT / package.folder / "package.json").read_text(encoding="utf-8"))
            lock = json.loads((ROOT / package.folder / "package-lock.json").read_text(encoding="utf-8"))
            if manifest.get("name") != package.name:
                self.fail(f"{package.folder}: package.json names {manifest.get('name')!r}, and this check {package.name!r}")
            version = str(manifest.get("version"))
            locked = (lock.get("version"), lock.get("packages", {}).get("", {}).get("version"))
            if locked != (version, version):
                self.fail(f"{package.folder}: package-lock.json states {locked}, and package.json {version}")
            stated = TS_VERSION.findall((ROOT / package.folder / package.version_file).read_text(encoding="utf-8"))
            if stated != [version]:
                self.fail(f"{package.folder}: {package.version_file} states VERSION {stated}, and package.json {version}")
            versions[f"npm:{package.name}"] = version
            if package.peer is not None:
                wanted_peer = {package.peer: f"^{versions['npm:' + package.peer]}"}
                if manifest.get("peerDependencies") != wanted_peer:
                    self.fail(f"{package.folder}: peerDependencies {manifest.get('peerDependencies')}, and this tree builds {package.peer} {versions['npm:' + package.peer]}: ask for {wanted_peer}")
        if versions["milliframe"] != versions["npm:milliframe"]:
            self.fail(f"the Python core is {versions['milliframe']} and the npm core {versions['npm:milliframe']}: both are one release")
        self.projects = projects
        return versions

    # --- Python ----------------------------------------------------------------------------------------------------

    def sources(self, package: PythonPackage) -> set[str]:
        """The committable files a package's wheel ships, as wheel members."""
        prefix = f"{package.folder}/{package.sources}/" if package.sources else f"{package.folder}/"
        return {name[len(prefix):] for name in self.committed if name.startswith(prefix) and name[len(prefix):].split("/")[0] in package.roots}

    def metadata(self, label: str, text: str, package: PythonPackage, version: str) -> None:
        project = self.projects[package.name]
        meta = email.parser.Parser().parsestr(text)
        said = {
            "Name": meta.get("Name"),
            "Version": meta.get("Version"),
            "License-Expression": meta.get("License-Expression"),
            "License-File": meta.get_all("License-File"),
            "Requires-Python": meta.get("Requires-Python"),
        }
        wanted = {"Name": package.name, "Version": version, "License-Expression": LICENSE, "License-File": ["LICENSE"], "Requires-Python": project.get("requires-python")}
        for key, value in wanted.items():
            if said[key] != value:
                self.fail(f"{label}: {key} is {said[key]!r}, and {value!r} is wanted")
        stated = sorted(requirement(item) for item in meta.get_all("Requires-Dist") or [])
        expected = [requirement(item) for item in project.get("dependencies", [])]
        for extra, items in (project.get("optional-dependencies") or {}).items():
            expected += [requirement(f"{item}; extra == '{extra}'") for item in items]
        if stated != sorted(expected):
            self.fail(f"{label}: Requires-Dist {meta.get_all('Requires-Dist')}, and its pyproject.toml asks for {project.get('dependencies')}")

    def sdist(self, package: PythonPackage, path: Path, version: str, into: Path) -> None:
        label, top = path.name, f"{package.stem}-{version}/"
        shipped: dict[str, bytes] = {}
        with tarfile.open(path, "r:gz") as archive:
            for member in archive.getmembers():
                if not member.name.startswith(top) or not safe(member.name):
                    self.fail(f"{label}: {member.name!r} is outside its one folder {top}")
                    continue
                if member.isdir():
                    continue
                if not member.isfile():
                    self.fail(f"{label}: {member.name} is a link or a device, not a file")
                    continue
                handle = archive.extractfile(member)
                shipped[member.name[len(top):]] = handle.read() if handle is not None else b""
        unpack(shipped, into / label)
        fixed = {"pyproject.toml", "README.md", "LICENSE", *package.extra}
        for name, data in sorted(shipped.items()):
            if name == "PKG-INFO":
                self.metadata(f"{label} PKG-INFO", data.decode("utf-8"), package, version)
            elif name == ".gitignore":  # the ignore rules the builder read, which it keeps beside the sources
                if data != (ROOT / ".gitignore").read_bytes():
                    self.fail(f"{label}: its .gitignore is not the repository's own")
            elif name in fixed:
                self.same(label, data, f"{package.folder}/{name}")
                if name == "LICENSE" and data != (ROOT / "LICENSE").read_bytes():
                    self.fail(f"{label}: its LICENSE is not the repository's own")
            elif (package.sources and name.startswith(package.sources + "/")) or (not package.sources and name.split("/")[0] in package.roots):
                member = name[len(package.sources) + 1 :] if package.sources else name
                if member.split("/")[0] not in package.roots:
                    self.fail(f"{label}: ships {name}, outside the package's own modules")
                self.same(label, data, f"{package.folder}/{name}")
            else:
                self.fail(f"{label}: ships {name}, which a release never carries (tests, fixtures and notes stay in the repository)")
        for name in sorted({"PKG-INFO", *fixed} - set(shipped)):
            self.fail(f"{label}: has no {name}")
        prefix = f"{package.sources}/" if package.sources else ""
        for module in sorted(self.sources(package) - {name[len(prefix):] for name in shipped if name.startswith(prefix)}):
            self.fail(f"{label}: leaves out {package.source_of(module)}")

    def wheel(self, package: PythonPackage, path: Path, version: str, into: Path) -> None:
        label, info = path.name, f"{package.stem}-{version}.dist-info/"
        if path.name != f"{package.stem}-{version}-py3-none-any.whl":
            self.fail(f"{label}: not a pure wheel of {package.name} {version} (py3-none-any)")
        with zipfile.ZipFile(path) as archive:
            names = archive.namelist()
            if len(names) != len(set(names)):
                self.fail(f"{label}: names a file twice")
            shipped = {name: archive.read(name) for name in names if not name.endswith("/")}
        unpack({name: data for name, data in shipped.items() if safe(name)}, into / label)
        record: dict[str, tuple[str, str]] = {}
        if f"{info}RECORD" in shipped:
            for row in csv.reader(io.StringIO(shipped[f"{info}RECORD"].decode("utf-8"))):
                if row:
                    record[row[0]] = (row[1], row[2]) if len(row) >= 3 else ("", "")
        scripts = bool(self.projects[package.name].get("scripts"))
        allowed_info = {"METADATA", "WHEEL", "RECORD", "licenses/LICENSE"} | ({"entry_points.txt"} if scripts else set())
        for name, data in sorted(shipped.items()):
            if not safe(name):
                self.fail(f"{label}: {name!r} is no plain relative path")
                continue
            if name.startswith(info):
                rel = name[len(info) :]
                if rel not in allowed_info:
                    self.fail(f"{label}: ships {name}, which its builder has no reason to write")
                if rel == "licenses/LICENSE" and data != (ROOT / "LICENSE").read_bytes():
                    self.fail(f"{label}: its LICENSE is not the repository's own")
                if rel == "METADATA":
                    self.metadata(f"{label} METADATA", data.decode("utf-8"), package, version)
                if rel == "WHEEL":
                    lines = set(data.decode("utf-8").splitlines())
                    if not {"Root-Is-Purelib: true", "Tag: py3-none-any"} <= lines:
                        self.fail(f"{label}: its WHEEL does not say it is pure Python for every platform")
            elif name.split("/")[0] in package.roots:
                self.same(label, data, package.source_of(name))
            else:
                self.fail(f"{label}: ships {name}, outside the package's own modules")
            if name != f"{info}RECORD":
                stated = record.get(name)
                wanted = ("sha256=" + base64.urlsafe_b64encode(hashlib.sha256(data).digest()).rstrip(b"=").decode(), str(len(data)))
                if stated != wanted:
                    self.fail(f"{label}: its RECORD does not hold {name}")
        for name in sorted(set(record) - set(shipped)):
            self.fail(f"{label}: its RECORD lists {name}, which it does not ship")
        for name in sorted({f"{info}{rel}" for rel in allowed_info} - set(shipped)):
            self.fail(f"{label}: has no {name}")
        for module in sorted(self.sources(package) - set(shipped)):
            self.fail(f"{label}: leaves out {package.source_of(module)}")

    # --- npm -------------------------------------------------------------------------------------------------------

    def npm(self, package: NpmPackage, path: Path, version: str, into: Path) -> None:
        label = path.name
        shipped: dict[str, bytes] = {}
        with tarfile.open(path, "r:gz") as archive:
            for member in archive.getmembers():
                if not member.name.startswith("package/") or not safe(member.name):
                    self.fail(f"{label}: {member.name!r} is outside package/")
                    continue
                if member.isdir():
                    continue
                if not member.isfile():
                    self.fail(f"{label}: {member.name} is a link or a device, not a file")
                    continue
                handle = archive.extractfile(member)
                shipped[member.name[len("package/") :]] = handle.read() if handle is not None else b""
        unpack(shipped, into / label)
        modules = {name[len(f"{package.folder}/src/") : -len(".ts")] for name in self.committed if name.startswith(f"{package.folder}/src/") and name.endswith(".ts")}
        built: dict[str, set[str]] = {build: set() for build in package.builds}
        for name, data in sorted(shipped.items()):
            if name == "package.json":
                manifest = json.loads(data)
                if manifest != json.loads((ROOT / package.folder / "package.json").read_text(encoding="utf-8")):
                    self.fail(f"{label}: its package.json is not the tree's own")
                self.manifest(label, manifest, version, package)
            elif name == "README.md":
                self.same(label, data, f"{package.folder}/README.md")
            elif name == "LICENSE":
                if data != (ROOT / "LICENSE").read_bytes():
                    self.fail(f"{label}: its LICENSE is not the repository's own")
            else:
                build = next((build for build in package.builds if name.startswith(build + "/")), None)
                inner = name[len(build) + 1 :] if build is not None else ""
                module = inner[: -len(".d.ts")] if inner.endswith(".d.ts") else inner[: -len(".js")] if inner.endswith(".js") else None
                if build == "dist/cjs" and inner == "package.json":
                    if json.loads(data) != {"type": "commonjs"}:
                        self.fail(f"{label}: dist/cjs/package.json says more than that its modules are CommonJS")
                elif build is None or module is None or module not in modules:
                    self.fail(f"{label}: ships {name}, which is no build of a module of {package.folder}/src")
                else:
                    built[build].add(inner)
        for build, files in built.items():
            for module in sorted(modules):
                for suffix in (".js", ".d.ts"):
                    if module + suffix not in files:
                        self.fail(f"{label}: leaves out {build}/{module}{suffix}, the build of {package.folder}/src/{module}.ts")
        for name in ("package.json", "README.md", "LICENSE"):
            if name not in shipped:
                self.fail(f"{label}: has no {name}")

    def manifest(self, label: str, manifest: dict, version: str, package: NpmPackage) -> None:
        if manifest.get("version") != version or manifest.get("license") != LICENSE:
            self.fail(f"{label}: package.json states {manifest.get('version')} under {manifest.get('license')!r}, and {version} under {LICENSE} is wanted")
        if manifest.get("dependencies"):
            self.fail(f"{label}: has runtime dependencies {sorted(manifest['dependencies'])}: every package of this tree has none")
        running = sorted(name for name in INSTALL_SCRIPTS if name in (manifest.get("scripts") or {}))
        if running:
            self.fail(f"{label}: runs {running} when it is installed")
        if not isinstance(manifest.get("files"), list):
            self.fail(f"{label}: package.json lists no files: what it ships would be whatever the folder holds")
        if package.peer is None and manifest.get("peerDependencies"):
            self.fail(f"{label}: takes peers {sorted(manifest['peerDependencies'])}, and none is expected")

    # --- secrets ---------------------------------------------------------------------------------------------------

    def secrets(self, folder: Path, gitleaks: str, version: str, binary_sha256: str, config_sha256: str) -> None:
        config = ROOT / ".gitleaks.toml"
        if not config.is_file() or digest(config.read_bytes()) != config_sha256:
            self.fail(".gitleaks.toml is not the configuration the secrets gate pins")
            return
        found = subprocess.run([gitleaks, "version"], capture_output=True, text=True).stdout.strip() if gitleaks and Path(gitleaks).is_file() else ""
        if found != version:
            self.fail(f"gitleaks {version} is needed to scan the artifacts, found {found or 'none'}")
            return
        if binary_sha256 and digest(Path(gitleaks).read_bytes()) != binary_sha256:
            self.fail(f"gitleaks at {gitleaks} is not the binary its SHA-256 pins")
            return
        if not binary_sha256:
            print(f"package-check: WARNING: gitleaks {version} runs unverified by SHA-256 on this platform (set GITLEAKS_SHA256 to pin it)", file=sys.stderr)
        environment = {name: value for name, value in os.environ.items() if not name.startswith("GITLEAKS_")}
        scan = subprocess.run(
            [gitleaks, "dir", "--config", str(config), "--ignore-gitleaks-allow", "--max-archive-depth", "4", str(folder), "--redact", "--no-banner", "--exit-code", "1"],
            capture_output=True,
            text=True,
            env=environment,
        )
        if scan.returncode != 0:
            self.fail("gitleaks found a secret in the artifacts:\n" + (scan.stdout + scan.stderr).strip())


#: What each installed package answers when it is imported, as a Python expression or an ES module's: its version.
PYTHON_IMPORTS = {"milliframe": "milliframe.__version__", "milliframe-guard": "milliframe_guard.__version__", "milliframe-mcp": "milliframe_mcp.__version__"}


def installs(check: Check, versions: dict[str, str], uv: str, npm: str, folder: Path) -> None:
    """The artifacts installed as a user installs them, from out/publish/ alone and with no network, and imported.

    The Python packages that depend on nothing beyond this tree go into a fresh environment from their wheels; each
    imports and states its version. Both npm packages are installed from their tarballs, the AI SDK package beside the
    core it takes as its peer; each is imported as an ES module and the core required as CommonJS too.
    """
    environment = {name: value for name, value in os.environ.items() if name not in UNPINNING}
    venv = folder / "venv"
    steps = [
        [uv, "venv", "-q", "--python", BUILD_PYTHON, str(venv)],
        [uv, "pip", "install", "-q", "--offline", "--no-index", "--find-links", str(OUT / "pypi"), "--python", str(venv / "bin" / "python"), *PYTHON_IMPORTS],
    ]
    for step in steps:
        run = subprocess.run(step, capture_output=True, text=True, env=environment)
        if run.returncode != 0:
            check.fail(f"the wheels do not install from out/publish alone: {run.stderr.strip()[-2000:]}")
            return
    expression = "[" + ", ".join(f"__import__({module.split('.')[0]!r}).{module.split('.', 1)[1]}" for module in PYTHON_IMPORTS.values()) + "]"
    run = subprocess.run([str(venv / "bin" / "python"), "-I", "-c", f"import json; print(json.dumps({expression}))"], capture_output=True, text=True, cwd=folder)
    stated = json.loads(run.stdout) if run.returncode == 0 else run.stderr.strip()[-2000:]
    if stated != [versions[name] for name in PYTHON_IMPORTS]:
        check.fail(f"the installed wheels state {stated}, and {[versions[name] for name in PYTHON_IMPORTS]} were built")
    if not (venv / "bin" / "milliframe-mcp").is_file():
        check.fail("the installed milliframe-mcp wheel gives no milliframe-mcp command")
    app = folder / "app"
    app.mkdir()
    (app / "package.json").write_text('{"name": "publish-check-app", "private": true}\n', encoding="utf-8")
    tarballs = [str(OUT / "npm" / f"{package.name}-{versions['npm:' + package.name]}.tgz") for package in NPM]
    run = subprocess.run([npm, "install", "--offline", "--no-audit", "--no-fund", "--ignore-scripts", "--silent", *tarballs], cwd=app, capture_output=True, text=True)
    if run.returncode != 0:
        check.fail(f"the npm tarballs do not install from out/publish alone: {run.stderr.strip()[-2000:]}")
        return
    script = (
        "const core = await import('milliframe'); const sdk = await import('milliframe-ai-sdk');"
        "const { createRequire } = await import('node:module'); const cjs = createRequire(import.meta.url)('milliframe');"
        "const browser = await import('milliframe/browser');"
        "console.log(JSON.stringify([core.VERSION, cjs.VERSION, sdk.VERSION, typeof core.MilliframeClient, typeof sdk.guardTools, typeof browser.WasmRuntime]));"
    )
    run = subprocess.run(["node", "--input-type=module", "-e", script], cwd=app, capture_output=True, text=True)
    stated = json.loads(run.stdout) if run.returncode == 0 else run.stderr.strip()[-2000:]
    wanted = [versions["npm:milliframe"], versions["npm:milliframe"], versions["npm:milliframe-ai-sdk"], "function", "function", "function"]
    if stated != wanted:
        check.fail(f"the installed npm packages answer {stated}, and {wanted} is wanted")


def unpack(files: dict[str, bytes], folder: Path) -> None:
    """The files of one artifact, written out for the secrets scan (only plain relative paths reach here)."""
    for name, data in files.items():
        target = folder / name
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_bytes(data)


def build(check: Check, versions: dict[str, str], uv: str, npm: str) -> list[Path]:
    """Every artifact, built into a fresh ``out/publish/``."""
    shutil.rmtree(OUT, ignore_errors=True)
    (OUT / "pypi").mkdir(parents=True)
    (OUT / "npm").mkdir(parents=True)
    environment = {name: value for name, value in os.environ.items() if name not in UNPINNING}
    artifacts: list[Path] = []
    for package in PYTHON:
        run = subprocess.run(
            [uv, "build", "--python", BUILD_PYTHON, "--build-constraints", str(BUILD_CONSTRAINTS), "--require-hashes", "--no-create-gitignore", "--out-dir", str(OUT / "pypi"), str(ROOT / package.folder)],
            capture_output=True,
            text=True,
            env=environment,
        )
        if run.returncode != 0:
            check.fail(f"{package.folder}: uv build failed:\n{run.stderr.strip()[-3000:]}")
            continue
        version = versions[package.name]
        for name in (f"{package.stem}-{version}.tar.gz", f"{package.stem}-{version}-py3-none-any.whl"):
            if not (OUT / "pypi" / name).is_file():
                check.fail(f"{package.folder}: uv build made no {name}")
            else:
                artifacts.append(OUT / "pypi" / name)
    for package in NPM:
        run = subprocess.run([npm, "pack", "--json", "--ignore-scripts", "--pack-destination", str(OUT / "npm")], cwd=ROOT / package.folder, capture_output=True, text=True)
        if run.returncode != 0:
            check.fail(f"{package.folder}: npm pack failed:\n{run.stderr.strip()[-3000:]}")
            continue
        packed = OUT / "npm" / json.loads(run.stdout)[0]["filename"]
        if packed.name != f"{package.name}-{versions['npm:' + package.name]}.tgz":
            check.fail(f"{package.folder}: npm pack made {packed.name}")
        artifacts.append(packed)
    made = {path for path in OUT.rglob("*") if path.is_file()}
    for stray in sorted(made - set(artifacts)):
        check.fail(f"out/publish holds {stray.relative_to(OUT)}, which no package is")
    return artifacts


def inspect(check: Check, versions: dict[str, str], artifacts: list[Path], into: Path) -> None:
    by_name = {path.name: path for path in artifacts}
    for package in PYTHON:
        version = versions[package.name]
        sdist, wheel = by_name.get(f"{package.stem}-{version}.tar.gz"), by_name.get(f"{package.stem}-{version}-py3-none-any.whl")
        if sdist is not None:
            check.sdist(package, sdist, version, into)
        if wheel is not None:
            check.wheel(package, wheel, version, into)
    for package in NPM:
        version = versions[f"npm:{package.name}"]
        packed = by_name.get(f"{package.name}-{version}.tgz")
        if packed is not None:
            check.npm(package, packed, version, into)


def sums(artifacts: list[Path]) -> str:
    return "".join(f"{digest(path.read_bytes())}  {path.relative_to(OUT).as_posix()}\n" for path in sorted(artifacts))


def owner(name: str) -> str | None:
    """The package an artifact of ``out/publish/`` is of (``npm:`` before an npm package's name)."""
    path = PurePosixPath(name)
    candidates = [(f"npm:{package.name}", package.name) for package in NPM] if path.parts[0] == "npm" else [(package.name, package.stem) for package in PYTHON]
    for package, stem in candidates:
        if path.name.startswith(stem + "-") and path.name[len(stem) + 1 : len(stem) + 2].isdigit():
            return package
    return None


def commands() -> int:
    """How to publish the files ``out/publish/`` holds, once they are the ones SHA256SUMS lists and nothing is uncommitted."""
    listed = OUT / "SHA256SUMS"
    if not listed.is_file():
        print("FAIL: publish-check: out/publish/SHA256SUMS is missing: run make publish-check", file=sys.stderr)
        return 1
    problems = []
    entries = [line.split("  ", 1) for line in listed.read_text(encoding="utf-8").splitlines() if line]
    for expected, name in entries:
        path = OUT / name
        if not path.is_file() or digest(path.read_bytes()) != expected:
            problems.append(f"out/publish/{name} is not the file SHA256SUMS lists")
    held = {path.relative_to(OUT).as_posix() for path in OUT.rglob("*") if path.is_file()} - {"SHA256SUMS"}
    problems += [f"out/publish/{name} is not listed in SHA256SUMS" for name in sorted(held - {name for _, name in entries})]
    changed = git("status", "--porcelain")
    if changed.strip():
        problems.append("the tree has changes git would commit, so these files are no commit's:\n" + changed.rstrip())
    if problems:
        print("FAIL: publish-check:\n  " + "\n  ".join(problems), file=sys.stderr)
        return 1
    print(f"publish-check ok: {len(entries)} artifacts of commit {git('rev-parse', 'HEAD').strip()}, every gate green, nothing uploaded")
    print(listed.read_text(encoding="utf-8").rstrip())
    print("\nPublish exactly these files, in this order (what a package depends on first; a registry refuses a version it has):")
    for package in PUBLISH_ORDER:
        files = sorted(f"out/publish/{name}" for _, name in entries if owner(name) == package)
        if package.startswith("npm:"):
            print("".join(f"  npm publish {file}\n" for file in files), end="")
        elif files:
            print(f"  uv publish {' '.join(files)}")
    return 0


def main() -> int:
    parser = argparse.ArgumentParser(description="Build the seven packages of this repository and hold each to what may ship. Nothing is uploaded.")
    parser.add_argument("--commands", action="store_true", help="hold out/publish to SHA256SUMS on a tree with nothing uncommitted, and print how to publish it")
    parser.add_argument("--uv", default=os.environ.get("UV", "uv"))
    parser.add_argument("--npm", default=os.environ.get("NPM", "npm"))
    parser.add_argument("--gitleaks", default="")
    parser.add_argument("--gitleaks-version", default="")
    parser.add_argument("--gitleaks-sha256", default="")
    parser.add_argument("--gitleaks-config-sha256", default="")
    args = parser.parse_args()
    if args.commands:
        return commands()
    check = Check()
    versions = check.versions()
    artifacts = build(check, versions, args.uv, args.npm)
    with tempfile.TemporaryDirectory(prefix="publish-check-") as folder:
        unpacked = Path(folder) / "unpacked"
        inspect(check, versions, artifacts, unpacked)
        check.secrets(unpacked, args.gitleaks, args.gitleaks_version, args.gitleaks_sha256, args.gitleaks_config_sha256)
        if not check.problems:
            installs(check, versions, args.uv, args.npm, Path(folder))
    if check.problems:
        print("FAIL: publish-check:\n  " + "\n  ".join(check.problems), file=sys.stderr)
        return 1
    (OUT / "SHA256SUMS").write_text(sums(artifacts), encoding="utf-8")
    python, npm = len([path for path in artifacts if path.parent.name == "pypi"]), len([path for path in artifacts if path.parent.name == "npm"])
    print(
        f"package-check ok: {len(PYTHON)} Python packages ({python} sdists and wheels) and {len(NPM)} npm packages built into out/publish, "
        f"each file the tree's own or its builder's, versions aligned (core {versions['milliframe']}), no secret found, installed and "
        "imported from out/publish alone; nothing uploaded"
    )
    return 0


if __name__ == "__main__":
    sys.exit(main())
