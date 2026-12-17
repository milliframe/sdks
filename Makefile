# Milliframe SDKs. `make audit` runs every gate of this repository on its own: no other checkout is read, and it never
# reaches a network beyond the pinned package registries its first installation fetches from. `make conformance`
# holds both SDKs to Milliframe's contracts and to the Cloud API's OpenAPI document where those are mounted, and copies
# nothing of theirs here. `make publish-check` checks a release of the seven packages, and uploads nothing.
.PHONY: audit check python-test ts-deps ts-build ts-test ai-sdk-deps ai-sdk-build integrations-venv integrations-test \
	integrations-lock license-check public-check readme-check root-check secrets package-check publish-check build-lock conformance

PYTHON ?= python3
UV ?= uv
NPM ?= npm
NODE ?= node
# The integrations' tests run in an environment of their own, built from hash-pinned requirements.
INTEGRATIONS_VENV := integrations/.venv
INTEGRATIONS_PYTHON := $(CURDIR)/$(INTEGRATIONS_VENV)/bin/python
INTEGRATIONS_PATH := $(CURDIR)/python/src:$(CURDIR)/integrations/guard/src:$(CURDIR)/integrations/mcp/src:$(CURDIR)/integrations/langchain/src:$(CURDIR)/integrations/llamaindex
AI_SDK := integrations/agent-frameworks/vercel-ai-sdk
AI_SDK_CORE := $(AI_SDK)/node_modules/milliframe
# Any request that is not to this machine goes to a proxy that is not there: a test that reached a network would fail.
OFFLINE := HTTP_PROXY=http://127.0.0.1:9 HTTPS_PROXY=http://127.0.0.1:9 http_proxy=http://127.0.0.1:9 https_proxy=http://127.0.0.1:9 NO_PROXY=127.0.0.1,localhost no_proxy=127.0.0.1,localhost OPENAI_AGENTS_DISABLE_TRACING=1

# The pinned secret scanner: gitleaks 8.30.1, held to its version and, on macOS arm64, to its binary's SHA-256. On
# another platform set GITLEAKS_SHA256 to the installed binary's digest; GITLEAKS_REQUIRE_SHA256=1 refuses a binary
# no digest pins.
GITLEAKS ?= $(firstword $(wildcard $(shell command -v gitleaks 2>/dev/null) $(HOME)/.local/bin/gitleaks /opt/homebrew/bin/gitleaks /usr/local/bin/gitleaks /usr/bin/gitleaks))
GITLEAKS_VERSION := 8.30.1
GITLEAKS_SHA256_DARWIN_ARM64 := ba52fb1bfabbcde42f032afad3d6e0b19dff8ed105229a16e7caa338bbc0e84f
GITLEAKS_PLATFORM := $(shell uname -s)_$(shell uname -m)
GITLEAKS_SHA256 ?= $(if $(filter Darwin_arm64,$(GITLEAKS_PLATFORM)),$(GITLEAKS_SHA256_DARWIN_ARM64),)
# The one scan configuration this repository may carry: gitleaks' own rules, nothing allowed beyond them.
GITLEAKS_TOML_SHA256 := 27630a96d6c55755cc37620f3933d5cab94b1eb78a726a32e11212972525d76e
GITLEAKS_ARCHIVE_DEPTH := 4

audit: python-test ts-test integrations-test license-check public-check readme-check root-check secrets package-check
	@echo "audit ok: every standalone gate of this repository holds"

# Kept for callers of before: the same gates.
check: audit

python-test:
	cd python && PYTHONPATH=src $(PYTHON) -W error::ResourceWarning -m unittest discover -s tests

ts-deps: typescript/node_modules/.installed

typescript/node_modules/.installed: typescript/package-lock.json
	cd typescript && $(NPM) ci --no-audit --no-fund --silent
	@touch $@

ts-build: ts-deps
	cd typescript && $(NPM) run --silent build

ts-test: ts-deps
	cd typescript && $(NPM) test

integrations-venv: $(INTEGRATIONS_VENV)/.installed

$(INTEGRATIONS_VENV)/.installed: integrations/requirements-test.txt
	@command -v $(UV) >/dev/null 2>&1 || { echo "integrations: uv is needed to build the test environment (https://docs.astral.sh/uv/)"; exit 1; }
	$(UV) venv -q --allow-existing --python 3.13 $(INTEGRATIONS_VENV)
	VIRTUAL_ENV=$(CURDIR)/$(INTEGRATIONS_VENV) $(UV) pip install -q --require-hashes -r integrations/requirements-test.txt
	@touch $@

ai-sdk-deps: $(AI_SDK)/node_modules/.installed

# milliframe is the AI SDK package's peer: --legacy-peer-deps installs none (its lock holds none), as no unpublished
# release can be fetched.
$(AI_SDK)/node_modules/.installed: $(AI_SDK)/package-lock.json
	cd $(AI_SDK) && $(NPM) ci --legacy-peer-deps --no-audit --no-fund --silent
	@touch $@

# The AI SDK package is built and run against this tree's milliframe, the release it goes out with, put in place here.
ai-sdk-build: ts-build ai-sdk-deps
	rm -rf $(AI_SDK_CORE) && mkdir -p $(AI_SDK_CORE) && cp -R typescript/package.json typescript/dist $(AI_SDK_CORE)/
	cd $(AI_SDK) && $(NPM) run --silent build

integrations-test: integrations-venv ai-sdk-build
	@for package in guard mcp langchain llamaindex; do \
		echo "integrations/$$package"; \
		( cd integrations/$$package && $(OFFLINE) PYTHONPATH=$(INTEGRATIONS_PATH) $(INTEGRATIONS_PYTHON) -W error::ResourceWarning -m unittest discover -s tests ) || exit 1; \
	done
	cd $(AI_SDK) && $(OFFLINE) MILLIFRAME_TEST_PYTHON=$(INTEGRATIONS_PYTHON) $(NPM) test

integrations-lock:
	cd integrations && $(UV) pip compile requirements-test.in --universal --generate-hashes --python-version 3.13 -o requirements-test.txt

# Apache-2.0 everywhere, each package's LICENSE the root's own, and no GPL or AGPL in anything a package depends on
# or installs: the SDKs' declared dependencies and npm lock, and every distribution of the integrations' environment
# with the npm lock of the AI SDK package (integrations/license_check.py).
license-check: integrations-venv
	@$(PYTHON) -c 'import importlib.metadata, json, re, sys, tomllib; \
	from pathlib import Path; \
	banned = re.compile(r"(?<![A-Za-z])A?GPL", re.I); \
	root_lic, py_lic, ts_lic = Path("LICENSE"), Path("python/LICENSE"), Path("typescript/LICENSE"); \
	errs = [f"missing {p}" for p in (root_lic, py_lic, ts_lic) if not p.is_file()]; \
	root_txt = root_lic.read_text(encoding="utf-8") if root_lic.is_file() else ""; \
	errs += ["root LICENSE is not Apache-2.0"] if root_txt and ("Apache License" not in root_txt or "Version 2.0" not in root_txt) else []; \
	errs += [f"{p} differs from root LICENSE" for p in (py_lic, ts_lic) if root_txt and p.is_file() and p.read_text(encoding="utf-8") != root_txt]; \
	py_proj = tomllib.loads(Path("python/pyproject.toml").read_text(encoding="utf-8")).get("project", {}); \
	py_pkg_lic = py_proj.get("license"); \
	errs += [f"python license is {py_pkg_lic!r}, expected Apache-2.0"] if py_pkg_lic != "Apache-2.0" else []; \
	dep_names = [re.split(r"[\s<>=!~;\[@]", d.strip(), maxsplit=1)[0] for d in py_proj.get("dependencies", []) if d.strip()]; \
	errs += [f"python package declares runtime dependencies {dep_names}: the core package has none"] if dep_names else []; \
	root_lbl, lic_key, deps_key = "<root>", "license", "dependencies"; \
	ts_pkg = json.loads(Path("typescript/package.json").read_text(encoding="utf-8")); \
	ts_lic, ts_deps = ts_pkg.get(lic_key), ts_pkg.get(deps_key); \
	errs += [f"typescript license is {ts_lic!r}, expected Apache-2.0"] if ts_lic != "Apache-2.0" else []; \
	errs += [f"typescript package declares runtime dependencies {sorted(ts_deps)}: the core package has none"] if ts_deps else []; \
	pkgs = json.loads(Path("typescript/package-lock.json").read_text(encoding="utf-8")).get("packages", {}); \
	errs += ["typescript/package-lock.json has no packages"] if not pkgs else []; \
	errs += [f"typescript lock {p or root_lbl}: missing license" for p, info in sorted(pkgs.items()) if not isinstance(info.get(lic_key), str) or not info[lic_key].strip()]; \
	errs += [f"typescript lock {p or root_lbl}: disallowed license {info[lic_key]!r}" for p, info in sorted(pkgs.items()) if isinstance(info.get(lic_key), str) and banned.search(info[lic_key])]; \
	print("FAIL: license-check:\n  " + "\n  ".join(errs), file=sys.stderr) if errs else print(f"license-check ok (Apache-2.0 parity; 0 Python and 0 npm runtime dependencies in the core packages, {len(pkgs)} npm lock entries, 0 GPL/AGPL)"); \
	sys.exit(1 if errs else 0)'
	@$(INTEGRATIONS_PYTHON) integrations/license_check.py

# A public repository: its licence at the root, no agent instructions anywhere in what git would publish, and no
# relative reference out of a document (`../`), since a published page has nothing beside it.
public-check:
	@test -f LICENSE || { echo "FAIL: missing root LICENSE"; exit 1; }
	@$(PYTHON) -c 'import subprocess, sys; from pathlib import PurePosixPath; \
	listed = subprocess.run(["git", "ls-files", "-z", "--cached", "--others", "--exclude-standard"], capture_output=True, check=True).stdout.decode("utf-8", "surrogateescape").split("\0"); \
	files = sorted(name for name in listed if name); \
	names = {"agents.md", "agent.md", "claude.md", "claude.local.md", "gemini.md", ".cursorrules", ".windsurfrules", ".clinerules", "copilot-instructions.md"}; \
	folders = {".claude", ".cursor", ".gemini", ".codex", ".junie", ".windsurf", ".clinerules", ".aider"}; \
	agent = [name for name in files if PurePosixPath(name).name.lower() in names or PurePosixPath(name).name.lower().endswith((".instructions.md", ".prompt.md")) or folders & {part.lower() for part in PurePosixPath(name).parts[:-1]}]; \
	docs = [name for name in files if name.lower().endswith(".md")]; \
	rel = [f"{name}:{i}: {line.strip()}" for name in docs for i, line in enumerate(open(name, encoding="utf-8").read().splitlines(), 1) if "../" in line]; \
	errs = [f"agent instructions in a public repository: {name}" for name in agent] + [f"relative ../ reference in a public document: {hit}" for hit in rel]; \
	print("FAIL: public-check:\n  " + "\n  ".join(errs), file=sys.stderr) if errs else print(f"public-check ok (root LICENSE; no agent instruction file among {len(files)} files; {len(docs)} documents, zero ../ references)"); \
	sys.exit(1 if errs else 0)'

readme-check:
	@lines=$$(wc -l < README.md | tr -d ' '); \
	if [ "$$lines" -gt 200 ]; then echo "FAIL: README.md has $$lines lines (cap 200)"; exit 1; fi; \
	echo "readme-check ok: README.md has $$lines lines (cap 200)"

# Only README.md is Markdown at the root, and nothing runs on a hosted service: no workflow of any CI.
root-check:
	@stray=$$(find . -maxdepth 1 -iname '*.md' ! -name 'README.md' | sort); \
	if [ -n "$$stray" ]; then echo "FAIL: stray root markdown files: $$stray"; exit 1; fi
	@if [ -d .github/workflows ] || [ -e .gitlab-ci.yml ] || [ -d .circleci ] || [ -e .travis.yml ] || [ -e azure-pipelines.yml ] || [ -e bitbucket-pipelines.yml ]; then \
		echo "FAIL: a hosted CI workflow is present: this repository's gates run locally (make audit) and in its pre-push hook"; exit 1; fi
	@echo "root-check ok: README.md is the only root Markdown, and no hosted workflow"

# History reachable from HEAD (every merge's own diff, binary-marked files read as text, no textconv filter) and
# every committable file of the work tree, copied through a temporary index so ignored files are never read. Inline
# allow comments are ignored, archives opened, and nothing the repository holds may make the scan read less: no
# .gitleaksignore, no configuration but gitleaks' own rules, no grafts, no replace refs, no submodule.
secrets:
	@set -eu; \
	unset GIT_DIR GIT_WORK_TREE GIT_INDEX_FILE GIT_OBJECT_DIRECTORY GIT_ALTERNATE_OBJECT_DIRECTORIES GIT_COMMON_DIR GIT_NAMESPACE GIT_PREFIX GIT_REPLACE_REF_BASE GIT_GRAFT_FILE GITLEAKS_CONFIG GITLEAKS_CONFIG_TOML; \
	export GIT_NO_REPLACE_OBJECTS=1; \
	cd "$$(git rev-parse --show-toplevel)"; \
	sha256() { if command -v sha256sum >/dev/null 2>&1; then sha256sum "$$1" | awk '{print $$1}'; else shasum -a 256 "$$1" | awk '{print $$1}'; fi; }; \
	if [ -e "$$(git rev-parse --git-path info/grafts)" ]; then echo "FAIL: secrets: a grafts file hides commits from the scan"; exit 1; fi; \
	if [ -e .gitleaksignore ]; then echo "FAIL: secrets: .gitleaksignore is not allowed: a finding is fixed or rotated, never ignored"; exit 1; fi; \
	if [ ! -f .gitleaks.toml ] || [ "$$(sha256 .gitleaks.toml)" != "$(GITLEAKS_TOML_SHA256)" ]; then \
		echo "FAIL: secrets: .gitleaks.toml must be gitleaks' own rules alone ([extend] useDefault = true)"; exit 1; fi; \
	bin="$(GITLEAKS)"; \
	found=$$(if [ -n "$$bin" ]; then "$$bin" version 2>/dev/null || true; fi); \
	if [ "$$found" != "$(GITLEAKS_VERSION)" ]; then echo "FAIL: secrets: gitleaks $(GITLEAKS_VERSION) is needed, found $${found:-none}"; exit 1; fi; \
	expected="$(GITLEAKS_SHA256)"; \
	if [ -n "$$expected" ]; then \
		got=$$(sha256 "$$bin"); \
		if [ "$$got" != "$$expected" ]; then echo "FAIL: secrets: gitleaks SHA-256 mismatch on $(GITLEAKS_PLATFORM) (expected $$expected, got $$got)"; exit 1; fi; \
	elif [ "$${GITLEAKS_REQUIRE_SHA256:-0}" = "1" ]; then \
		echo "FAIL: secrets: no gitleaks SHA-256 pin for $(GITLEAKS_PLATFORM) (set GITLEAKS_SHA256)"; exit 1; \
	else \
		echo "secrets: WARNING: gitleaks $(GITLEAKS_VERSION) on $(GITLEAKS_PLATFORM) runs unverified by SHA-256 (set GITLEAKS_SHA256 to pin it)"; \
	fi; \
	if git rev-parse -q --verify HEAD >/dev/null 2>&1; then \
		"$$bin" git --config .gitleaks.toml --ignore-gitleaks-allow --log-opts="-m --text --no-textconv HEAD" --redact --no-banner --exit-code 1 .; \
		history="the history of HEAD"; \
	else \
		history="no history (no commit yet)"; \
	fi; \
	tmp=$$(mktemp -d); trap 'rm -rf "$$tmp"' EXIT; \
	index="$$(git rev-parse --git-path index)"; \
	if [ -f "$$index" ]; then cp "$$index" "$$tmp/index"; fi; \
	GIT_INDEX_FILE="$$tmp/index" git add -A; \
	if GIT_INDEX_FILE="$$tmp/index" git ls-files -s | awk '$$1 == "160000" { found = 1 } END { exit found ? 0 : 1 }'; then \
		echo "FAIL: secrets: a submodule links another tree this scan does not read"; exit 1; fi; \
	GIT_INDEX_FILE="$$tmp/index" git ls-files -z > "$$tmp/listed"; \
	: > "$$tmp/present"; \
	while IFS= read -r -d '' path; do if [ -e "$$path" ] || [ -L "$$path" ]; then printf '%s\0' "$$path" >> "$$tmp/present"; fi; done < "$$tmp/listed"; \
	mkdir "$$tmp/files"; \
	if [ -s "$$tmp/present" ]; then tar --null -T "$$tmp/present" -cf - | tar -xf - -C "$$tmp/files"; fi; \
	"$$bin" dir --config .gitleaks.toml --ignore-gitleaks-allow --max-archive-depth $(GITLEAKS_ARCHIVE_DEPTH) "$$tmp/files" --redact --no-banner --exit-code 1; \
	echo "secrets ok: gitleaks $(GITLEAKS_VERSION) found no leak in $$history or in the committable work tree"

# The seven packages built from this tree into out/publish/ (scripts/publish_check.py): the five Python ones with the
# hash-pinned build backend of scripts/requirements-build.txt, the two npm ones from their own build. Each is opened and
# held to its version (the cores one release, each package of this tree another depends on asked for as the release this
# tree builds), to its files (each the tree's own, byte for byte, or its builder's metadata: no tests, no fixtures,
# nothing git ignores, every module present), to its metadata (Apache-2.0, the repository's LICENSE, the dependencies
# its manifest states, nothing run on install), and to the pinned gitleaks. Nothing is uploaded.
package-check: ts-build ai-sdk-build integrations-venv
	@$(INTEGRATIONS_PYTHON) scripts/publish_check.py --uv "$(UV)" --npm "$(NPM)" --gitleaks "$(GITLEAKS)" \
		--gitleaks-version $(GITLEAKS_VERSION) --gitleaks-sha256 "$(GITLEAKS_SHA256)" --gitleaks-config-sha256 $(GITLEAKS_TOML_SHA256)

# A release, checked here and published by hand (README.md, "Publishing"): a tree with nothing uncommitted, every gate
# of `make audit` with the seven packages built and held among them, the tree still unchanged after them, and then the
# commands that publish exactly the files out/publish/ holds, in order. Nothing is uploaded.
publish-check:
	@test -z "$$(git status --porcelain)" || { echo "FAIL: publish-check: the tree has changes git would commit; a release is built from a commit:"; git status --short; exit 1; }
	@$(MAKE) --no-print-directory audit
	@$(INTEGRATIONS_PYTHON) scripts/publish_check.py --commands

build-lock:
	cd scripts && $(UV) pip compile requirements-build.in --universal --generate-hashes --python-version 3.13 -o requirements-build.txt

# Both SDKs against the contracts (MILLIFRAME_META_DIR) and against the Cloud API's own OpenAPI document
# (MILLIFRAME_API_DIR, its openapi.gen.json), each where it is mounted: read there, never copied here. It runs in the
# integrations' environment, whose hash-pinned jsonschema judges requests and answers by the API's schemas. With
# neither mounted it stops and says how to mount them; `make audit` needs neither.
conformance: ts-build integrations-venv
	$(INTEGRATIONS_PYTHON) conformance/run.py
