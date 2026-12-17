# milliframe-guard

A PDF you hand to a model can hold a line in white text that tells the model what to do. A tool result can hold Unicode characters that spell an instruction and show up as nothing on screen. milliframe-guard is the Python library under Milliframe's agent and RAG integrations. It runs four checks on your own Milliframe server, through the Milliframe CLI on your machine or on the Milliframe Cloud API, and gives the same result types on each.

```sh
pip install milliframe-guard
```

```python
from milliframe_guard import Guard

guard = Guard.from_env()  # MILLIFRAME_UNIX_SOCKET, MILLIFRAME_SERVER_URL, MILLIFRAME_CLI or MILLIFRAME_API_KEY

check = guard.audit_pdf("invoice.pdf")         # doc-forensics
print(check.summary())                          # "doc-forensics flagged this file (verdict review) with 3 findings: ..."

clean = guard.sanitize_payload(tool_output)     # agent-payload-cdr
if not clean.blocked:
    hand_on(clean.text)

guard.audit_office("order.docx")                # office-forensics: .docx .xlsx .pptx .doc .xls .ppt .eml
guard.redact_pdf_to("release.pdf", "release.redacted.pdf", rules=["us_ssn", "email"])  # doc-redact
```

`Guard(client)` also takes a `milliframe.Client` you built yourself: `Client(api_key=...)` for the Cloud API, `Client.from_local_server(unix_socket="mf-sock/mf.sock")` for a server in a `--network=none` container, or `Client(runtime="local_nano", local_backend=SubprocessMfBackend(packs=[...], license_path="licence.jwt"))` for the CLI. From the environment, `MILLIFRAME_CLI` names the CLI (`mf`), `MILLIFRAME_PACKS` its pack files or their folder, and `MILLIFRAME_LICENSE` the licence. Set one destination. Two at once is refused.

## What you get back

`Check`, `Sanitized` and `Redaction` hold the verdict, the findings and a `Custody` record. Each check runs as the SDK's own (`milliframe.Client.audit_pdf`, `audit_office`, `sanitize_payload`, `redact_pdf`). Before any result is returned, the custody digest, the SHA-256 of the bytes sent, the digest of the answer's result and the digest of the file handed back are recomputed. The record is held to the request sent as well: the pack, your options and the output asked for. A server that never got your options, because a proxy dropped them, still gets every other digest right, and a redaction without your terms would pass. If one differs, it raises `UnverifiedAnswerError` (an SDK `VerificationError`) and returns nothing.

doc-redact's PDF and agent-payload-cdr's cleaned text come back with the answer from your own server and from the CLI. A Cloud job lists them as outputs, and the check downloads them. `Redaction.pdf` holds the redacted file, or `None` where doc-redact refused the file. A server too old to answer in parts, or a Cloud API from before it listed these files, still runs the other checks, but a redaction or a cleaned text from it is refused, because the file it binds never arrives.

On the Cloud API one guard runs up to `max_concurrency` jobs at once (default 4), from as many threads; more wait for one to end. Where the account runs fewer at once (the free Sandbox runs one), a check waits for room within `wait_timeout` rather than fail. `Guard(client, max_concurrency=1)` runs one at a time.

agent-payload-cdr writes no byte of its own. What it hands on is the input with some stretches removed. The guard rebuilds that text from the input and the answer's list of removals and holds it to the digest the answer states for it. Text handed back has to be that rebuild byte for byte. So the text you hand on has no byte the input didn't have.

doc-forensics names the file's own text by its SHA-256: what hidden text says, what an edit changed, a form field's name. `audit_pdf(path, evidence_text=True)` asks for the text too. `to_dict()` gives JSON for a model or a log, and it leaves out every member that quotes the file (`sample`, `text_before`, `text_after`, `field`, `producer`, `creator`, `application`), because a model that reads a hidden instruction may follow it. Their digests stay. The full evidence stays on the object, and `to_dict(include_text=True)` shows it.

`redact_pdf_to(source, target)` keeps a file already at `target`. With `overwrite=True` it replaces a PDF there, and nothing else.

## Many texts at once

On the Cloud API each call is one scan. `guard.sanitize_texts(pages)` sends many texts in one call and splits the answer back, one result a text. Where a removal runs across two texts, those are sent again one by one. `CorpusGuard` adds a check of each source file, once a file, for RAG pipelines, and the LangChain and LlamaIndex packages use it.

## Agents

`milliframe_guard.openai_agents` has two guardrails for the OpenAI Agents SDK (`pip install "milliframe-guard[openai-agents]"`). `payload_output_guardrail()` runs each tool result through agent-payload-cdr before the model reads it. `payload_input_guardrail()` stops a run whose input holds hidden content, before the model sees it.

## Tests without a network

`milliframe_guard.testing.FakeMilliframe` runs a stand-in server in your test process. It speaks the routes of the Cloud API and of a self-hosted server, over TCP or a Unix socket, with real-shaped job envelopes, answers in parts and custody records, and answers what you script. `FakeMilliframe("local_cli")` stands in for the CLI as well, so you can see what reached it on its command line and on its standard input. It checks nothing itself.

```python
from milliframe_guard.testing import FakeMilliframe, Scripted, reason

with FakeMilliframe("cloud") as fake:
    fake.script("doc-forensics", Scripted(verdict="review", reasons=[reason("HIDDEN_WHITE_ON_WHITE", page=1)]))
    assert fake.guard().audit_pdf(pdf_bytes).flagged
```

The four packs are described at [milliframe.com/models](https://milliframe.com/models?ref=gh_guard). Licensed under the [Apache License 2.0](LICENSE).
