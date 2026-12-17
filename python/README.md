# milliframe

Official `Apache-2.0` Python client for [Milliframe](https://milliframe.com?ref=pypi_milliframe): compact specialist models for video, audio, image, and document analysis behind one API.

- **Zero core runtime dependencies** (Python 3.9+ standard library only).
- **One interface across runtimes:** Hosted Cloud API (**Zero training on customer uploads**), self-hosted `--network=none` containers, and the Milliframe CLI on your machine.
- **Built-in offline verification:** Canonical SHA-256 chain-of-custody verification and constant-time HMAC-SHA256 webhook verification.
- **Fails closed:** an answer that contradicts itself, a refusal that hands a file on, or an input handed back as a transformed output is refused before you can use it, and a job's receipt is verified before anything is downloaded.

## Installation

```sh
pip install "milliframe>=0.3.0"
```

## Quickstart

### Check API status (no key required)

```python
import milliframe

state = milliframe.status()
print(state.status, state.open, state.message)
```

### Checks: one call and one answer on every runtime

`audit_pdf`, `audit_office`, `redact_pdf` (and `redact_pdf_to`), `sanitize_payload` and `audit_weights` each run one pack over one file and return an `Analysis`, wherever the client points: the event, and the file the pack hands on (`payload`: the redacted PDF, the sanitized message), held to the event's custody record. On the Cloud API a check is a job. It uploads the file once, submits the job under an idempotency key of its own and waits for it. Then it fetches the job's events and the file it hands on, and holds them to its receipt and to the request you sent (`analysis.job` is the job). Where the account runs as many jobs as it may at once, a check waits for room (`wait_timeout` bounds both waits). Through the CLI the record is held to the request the CLI was given. A job that ends without an answer raises `JobFailedError`.

```python
from milliframe import Client

client = Client.from_env()  # MILLIFRAME_UNIX_SOCKET, MILLIFRAME_SERVER_URL, MILLIFRAME_CLI or MILLIFRAME_API_KEY: exactly one
audit = client.audit_pdf("invoice.pdf", evidence_text=True)
print(audit.event.fused_verdict, [reason.code for reason in audit.event.reason_codes])
client.redact_pdf_to("contract.pdf", "contract.redacted.pdf", rules="all", terms=["Jane Roe"])
cleaned = client.sanitize_payload(open("tool-result.json", encoding="utf-8").read())  # payload None: passes as it came, or nothing may
weights = client.audit_weights("model.pkl")  # block + quarantine_artifact: never load it
```

`read_events(job)` reads a Cloud job's `events.jsonl` once its receipt holds. A Cloud call names the packs it runs (`model` or `models`); none is chosen for one that names none. A self-hosted server and the CLI run the packs they are given where a call names none.

### Hosted Cloud API (presigned upload + batch job)

```python
from milliframe import Client

client = Client(api_key="YOUR_API_KEY")  # or set MILLIFRAME_API_KEY

# Nothing is charged per job: it runs on the minutes and scans your plan includes this month, then on unit packs
job = client.analyze(
    file="clip.mp4",
    model="pii-video@2026.12",
    output="both",
    model_options={"pii-video": {"blur_style": "pixelate"}},
    max_duration_sec=720,  # reserves 12 minutes while it runs, not the four-hour cap
    wait=True,
)

# The job's receipt is verified before the download, and the file against it before it takes its name
saved_path = client.download_output(job, destination="redacted.mp4")
receipt = client.get_receipt(job.job_id)
```

You can also control each stage explicitly with `client.upload_file(...)`, `client.create_job(...)`, `client.get_job(job_id)`, `client.list_jobs()`, and `client.wait_for_job(job_id)`. A file given by its path is read a piece at a time as it is sent, never held whole, and its SHA-256 is taken from the very pieces sent: a check of it holds the custody receipt to that, and a file that grows or shrinks while it is sent is refused (`ValidationError`, code `input_changed`). A job draws on minutes of media (video, audio) or scans (an image, a document, a 3D asset): first those your plan includes this month, then your unit packs. With neither, or with `sandbox=True`, it runs in the free, watermarked Sandbox. `create_job` answers with what pays for the job (`job.funding`: `"plan"`, `"pack"` or `"sandbox"`) and what it reserves while it runs (`job.reserved`): one scan, or the minutes of `max_duration_sec`, four hours when you state none. A job they cannot cover raises `PaymentRequiredError` before it runs, and says how far short it is. The client says before sending when `max_duration_sec` passes the four-hour media cap (14400 s) or `output_ttl_sec` is outside 3600 to 78000 s.

`download_output(job, artifact=...)` verifies the job's custody receipt before it sends any request: its digest, its key family, the request it binds, the Cloud's signature boundary, and that a failed job names no file. The artifact must have a digest of its own in `custody.outputs_sha256`, and never the input's own digest. The bytes are then checked against that digest before they are returned or written. Any of these raises `VerificationError`; `verify_digest=False` skips only the last comparison. A bare URL carries no receipt and comes back as it is. With `destination` the artifact is never held in memory: it is written a piece at a time, each hashed as it comes, into a file of its own beside `destination`, which takes that name only once its digest holds. A download that fails or stops half way leaves nothing behind, and a file already there is left as it was. `redact_pdf_to` writes its PDF the same way.

### Self-hosted `--network=none` container

`mf-server` answers on a Unix socket in a mounted folder: the container keeps no network, and your process on the host still reaches it. Start it as your own user so that the socket is yours. `MILLIFRAME_IMAGE` is the engine image your Pro trial or licence names; the pack and its licence come with it:

```sh
mkdir -p mf-sock
docker run -d --name mf --network=none --user "$(id -u):$(id -g)" \
  -v "$PWD/packs:/packs:ro" -v "$PWD/mf-sock:/sock" "$MILLIFRAME_IMAGE" \
  mf-server --pack /packs/doc-forensics-2026.12.0.mfpack --license /packs/licence.jwt --unix /sock/mf.sock
```

```python
from milliframe import Client

local = Client.from_local_server(unix_socket="mf-sock/mf.sock")
event = local.analyze(
    file="invoice.pdf",
    model="doc-forensics",
    mode="enforce",
)
print(event.ok, event.fused_verdict, [c.code for c in event.reason_codes])
```

A doc-forensics finding names the file's own text by its SHA-256: what hidden text says, what an edit changed, a form field's name. Pass `model_options={"doc-forensics": {"evidence_text": True}}` to get the text beside each digest. The pack takes no other option.

Two packs hand back a file in place of yours. doc-redact gives the redacted PDF, and agent-payload-cdr gives the message with its hidden text taken out. Ask for it with `payload=True`:

```python
from pathlib import Path

result = local.analyze(file="contract.pdf", model="doc-redact", payload=True)
print(result.event.fused_verdict)
if result.payload is not None:
    Path("contract.redacted.pdf").write_bytes(result.payload.data)
```

Every answer is held to what it says as well: `ok` is true exactly when `fused_verdict` is `"ok"` (`ok: false` alone is no failure: a redaction is `flag_segment`, a refusal `block`), a `block` verdict binds no file and recommends no release, and a transformed answer (any verdict but `ok`) binds no output under the input's own digest: only a clean pass-through may hand its input on unchanged. A plain `analyze` holds a server's answer to its receipt, your input and your request too.

The server sends the file beside the event. Before `analyze` returns, the client checks the file's SHA-256 against the digest in the event's custody record, the event against its own digests, your input against `input_sha256`, and your request against `params_sha256`. So a PDF made with other options than the ones you sent is refused, a lost options header included. Terms count by their number only, so other terms of the same number can't be told apart. If anything differs it raises `VerificationError` and returns nothing. A pack that answers in JSON alone gives `result.payload is None`. `SubprocessMfBackend` does the same with the local CLI, but `analyze` skips the request check: your options go straight to the CLI on its standard input, so nothing on the way can drop them. The checks hold it there all the same. On the Cloud API the file is an output of the job, fetched with `cloud.download_output(job, artifact="redacted_pdf")`.

With `--listen 127.0.0.1:8080` in place of `--unix`, use `Client.from_local_server("http://127.0.0.1:8080")` from a container that joins the server's network (`docker run --rm --network=container:mf ...`): a `--network=none` container publishes no port.

### The Milliframe CLI on your machine

```python
from milliframe import Client, SubprocessMfBackend

# Pro packs also require license_path="licence.jwt" or MF_LICENSE_PATH
with Client(
    runtime="local_nano",
    local_backend=SubprocessMfBackend(packs=["doc-forensics-2026.12.0.mfpack"]),
) as cli_client:  # leaving the block ends the CLI kept running between calls
    for invoice in ("invoice.pdf", "receipt.pdf"):
        event = cli_client.analyze(file=invoice, model="doc-forensics")
```

`SubprocessMfBackend` keeps `mf analyze --files-from -` running between calls: the CLI checks its packs once, as it starts, and then answers one call after another, so a call costs its own run and not a start. Calls at the same time each get a CLI of their own, and up to `keep_warm` (4) wait between calls. A CLI that fails or times out is ended and the next call starts another, as it does when the CLI, its packs, its licence or receipt key, the environment or the current folder change, or the licence ends. `Client.close()`, leaving a `with` block, or Python's exit ends them; `persistent=False` starts the CLI for every call. Each call's file and `model_options` reach the CLI on its standard input, never on its command line: any user of the machine can read a command line (`ps`), and doc-redact's options name what a document is redacted of. With `output_dir`, the CLI writes what `output` asks for and its receipt binds that: `"both"` (the default) writes the file a pack hands on, and `"json"` writes none. It runs the pack files it is given (every one of them where a call names no `model`) and names each session after the file, so a version pin (`model@version`) or a `session_id` is refused rather than dropped. To stand in for the CLI (in tests, say), subclass `LocalNanoBackend` and pass it as `local_backend`.

### Offline custody digest & webhook verification

```python
import os

from milliframe import verify_custody_digest, verify_webhook_headers

# Continuing from the self-hosted `event` above: verify its canonical SHA-256 custody digest offline
check = verify_custody_digest(event, input_file="invoice.pdf")
assert check.ok, check.problems


# In your webhook handler: the body bytes exactly as received, and the request's headers
# (X-Milliframe-Signature + X-Milliframe-Timestamp are checked, with a 5-minute window)
def is_from_milliframe(raw_body: bytes, headers: dict) -> bool:
    return verify_webhook_headers(raw_body, headers, secret=os.environ["MILLIFRAME_WEBHOOK_SECRET"], tolerance_sec=300)
```

`verify_custody_digest` also holds a job's receipt to the job's own request (`check.checked_files["request"]`), an event or a job to what it says (`milliframe.semantic_problems`), and a customer's key to a name outside Milliframe's four key families (`lic-key-`, `rcpt-key-`, `mfpack-key-`, `rel-key-`); `check.codes` names each kind of problem. It does not check a receipt's signature: that takes the signer's public key. For any other receipt, compare its `params_sha256` with `compute_params_sha256(models, model_options=..., output=..., mode=...)` over the request you sent. doc-redact's `deny_terms` count by their number only: your list and a job's `{"count": n}` give the same digest, and no receipt holds a term.

## What 0.3.0 changes

- A Cloud call names its packs: `create_job` and `analyze` on the Cloud no longer run `pii-video` when no `model` or `models` is given, and raise `ValidationError` before sending. Through the CLI a call that names none runs every pack it is given, as a server does.
- The checks (`audit_pdf`, `audit_office`, `redact_pdf`, `redact_pdf_to`, `sanitize_payload`, `audit_weights`), `read_events(job)` and `Client.from_env()` are new. `JobFailedError` (an `ApiError`, with `job_id` and `retryable`) is what a check, and `wait_for_job(raise_on_failure=True)`, raises for a job that ended without an answer. An `Analysis` may carry its `job`.

- A Cloud job is counted in minutes of media and scans and is never charged on its own, as the API now has it: `create_quote`, `Quote`, `QuoteLine`, `Accept` and `accept=` on `create_job` / `analyze` are gone. A job runs on what the plan includes each month, then on unit packs, or in the Sandbox.
- `create_job`'s answer states what the job reserves while it runs (`job.reserved`, a `Reserved`) beside `funding`, `watermark` and `max_duration_sec`; `quote_id`, `ceiling_usd` and `hold_usd` are gone, and `JobBilling.billed_usd` is `0.0`.
- `PaymentRequiredError` says how far short a job is: `unit`, `needed`, `plan_left`, `packs_left` and `resets_on`.
- A Sandbox month that is used up (429 `sandbox_quota_exceeded`) is not asked again, `health()` on the Cloud API raises `ValidationError` before sending (the Cloud API has no `/health`, and `status()` says whether it is open), and a version pin's patch has one to four digits, as the API takes it.
- `analyze()` raises `ValidationError` for an option the runtime would leave unread, where it dropped it before: a Cloud job's own options (`webhook_url`, `max_duration_sec`, `sandbox=True`, `wait=True`, `preset`, ...) on a self-hosted server or the CLI, `output_dir` off the CLI, a version pin on a self-hosted server, and an `output` other than what the answer binds. `poll_interval` and `wait_timeout` need `wait=True`; `output`, `poll_interval` and `wait_timeout` default to `None`, the runtime's own.
- `SubprocessMfBackend` keeps the CLI running between calls (`persistent=True`, `keep_warm=4`) instead of starting it for each one, and `Client.close()` (also called on leaving a `with` block) ends what it keeps.
- `OnnxNanoBackend` and the `milliframe[local]` extra are gone: they installed onnxruntime, numpy and Pillow and ran nothing. `SubprocessMfBackend` (the Milliframe CLI) is the local runtime. A local client given no `local_backend` says so (`status()` is `unavailable`) instead of making one up, and `local_backend` on another runtime is refused.

## Error handling

Every exception inherits from `milliframe.MilliframeError`:

- `AuthenticationError` (HTTP `401`)
- `PaymentRequiredError` (HTTP `402`; `.code` is `allowance_exhausted` when the plan's month and unit packs do not cover a job, `units_exhausted` when the packs of an account with no plan do not; `.unit`, `.needed`, `.plan_left`, `.packs_left` and `.resets_on` say by how much)
- `PermissionDeniedError` (HTTP `403`)
- `NotFoundError` (HTTP `404`)
- `ConflictError` (HTTP `409`)
- `ValidationError` (HTTP `400` / `422` and invalid arguments)
- `RateLimitError` (HTTP `429`; `.code` is `concurrency_limit`, or `sandbox_quota_exceeded`, which is never asked again; `.retry_after` when the server names a wait)
- `ServiceUnavailableError` (HTTP `503`; `.code == "not_open"` while the hosted API is not open, raised at once and never retried)
- `ApiError` (all HTTP errors including `5xx`, with `.status_code`, `.code`, `.reasons`, `.body`)
- `JobFailedError` (a job that ended `failed` or `expired`: `.job_id`, `.code`, `.retryable`; an `ApiError`)
- `JobTimeoutError` (polling timeout in `wait_for_job`)
- `LocalRuntimeError` (no local runtime configured, the CLI not found, or a CLI run that failed)
- `VerificationError` (an answer that does not hold to its custody record or contradicts itself, raised by `analyze` in place of a result, and by `download_output(job, ...)` before any request for a receipt that does not hold and after it for bytes the job does not bind; `.problems` lists each mismatch and `.codes` names each kind, such as `ok_contradicts_verdict`, `refusal_binds_output`, `input_as_output`, `output_unbound` or `key_family`)

## Enterprise licensing & custom rules

Need self-hosted `--network=none` enterprise licensing, additional formats, or custom rules for your environment? [Contact us](https://milliframe.com/contact?ref=pypi_milliframe).

Licensed under the Apache License, Version 2.0.
