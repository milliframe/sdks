# Milliframe SDKs

Official `Apache-2.0` Python (`milliframe` on PyPI) and JavaScript/TypeScript (`milliframe` on npm) clients for [Milliframe](https://milliframe.com?ref=gh_sdks): compact specialist models for video, audio, image, and document analysis behind one API.

Both packages ship with **zero core runtime dependencies** and share one interface across:

- **Hosted Cloud API** (`https://api.milliframe.com`) — **Zero training on customer uploads** (never trains on your files, free or paid), direct-to-storage presigned uploads, async batch jobs, signed webhooks, and verifiable custody receipts.
- **Self-hosted `--network=none` containers** — runs on your own servers with zero outbound internet access via `Client.from_local_server(...)` / `MilliframeClient.fromLocalServer(...)`.
- **The Milliframe CLI & browser WebAssembly** — local Python execution through the Milliframe CLI (`SubprocessMfBackend`, one CLI kept running across calls) and zero-upload browser execution (`milliframe/browser`: PDF redaction, agent-payload sanitizing and model-file checks in the page or a Web Worker, every answer held to its custody record, and a SHA-256 verified OPFS cache).

```text
python/        Python package (`milliframe` on PyPI, 0.3.0, zero core deps)
typescript/    JavaScript/TypeScript package (`milliframe` on npm, 0.3.0, ESM + CJS, zero core deps)
integrations/  MCP server, LangChain, LlamaIndex, OpenAI Agents and Vercel AI SDK packages over the SDKs
conformance/   `make conformance`: both SDKs held to Milliframe's contracts and the Cloud API's OpenAPI document
```

## Python quickstart (`0.3.0`)

```sh
pip install "milliframe>=0.3.0"
```

```python
import milliframe
from milliframe import Client, verify_custody_digest, verify_webhook_headers

# 1. Check API availability (no key required)
state = milliframe.status()
print(state.status, state.open)

# 2. Hosted Cloud batch job: uploaded via presigned PUT, then POST /v1/analyze and poll. Nothing is charged per job:
#    it runs on the minutes and scans your plan includes this month, then on unit packs
cloud = Client(api_key="YOUR_API_KEY")  # or set MILLIFRAME_API_KEY
job = cloud.analyze(
    file="clip.mp4",
    model="pii-video@2026.12",
    output="both",
    model_options={"pii-video": {"blur_style": "pixelate"}},
    max_duration_sec=720,  # reserves 12 minutes while it runs, not the four-hour cap
    wait=True,
)
redacted_path = cloud.download_output(job, destination="redacted.mp4")  # receipt first; named once its digest holds

# 3. Switch in one line to a self-hosted --network=none container (its Unix socket: see below)
local = Client.from_local_server(unix_socket="mf-sock/mf.sock")
event = local.analyze(file="invoice.pdf", model="doc-forensics")

# 4. Verify custody digests offline (pure stdlib SHA-256)
check = verify_custody_digest(event, input_file="invoice.pdf")
assert check.ok

# 5. The checks: one call and one answer, held to its custody record, wherever the environment points
client = Client.from_env()  # exactly one of MILLIFRAME_UNIX_SOCKET, _SERVER_URL, _CLI, _API_KEY
redaction = client.redact_pdf("contract.pdf", rules="all")  # .event, .payload.data (the redacted PDF)
```

## JavaScript / TypeScript quickstart (`0.3.0`)

Works in Node 18+ (ESM and CommonJS) with zero runtime dependencies. In a browser, `status()` and the `milliframe/browser` WebAssembly runtime work; the Cloud calls carry an API key and are for a server:

```sh
npm install milliframe
```

```ts
import { openAsBlob } from 'node:fs';
import { readFile } from 'node:fs/promises';
import { MilliframeClient, status, verifyCustodyDigest, verifyWebhookHeaders } from 'milliframe';

// 1. Check API availability (no key required)
const state = await status();
console.log(state.status, state.open);

// 2. Hosted Cloud batch job, on the minutes and scans your plan includes this month, then on unit packs
const cloud = new MilliframeClient({ apiKey: process.env.MILLIFRAME_API_KEY });
const job = await cloud.analyze({
	data: await openAsBlob('clip.mp4'), // read from disk as it uploads, never held whole
	filename: 'clip.mp4',
	model: 'pii-video@2026.12',
	output: 'both',
	maxDurationSec: 720, // reserves 12 minutes while it runs, not the four-hour cap
	wait: true
});
await cloud.downloadOutput(job, { destination: 'redacted.mp4' }); // receipt first; named once its digest holds

// 3. Switch in one line to a self-hosted --network=none container (its Unix socket: see below)
const local = MilliframeClient.fromLocalServer(undefined, { unixSocket: 'mf-sock/mf.sock' });
const pdfBytes = await readFile('invoice.pdf');
const event = await local.analyze({
	data: new Uint8Array(pdfBytes),
	filename: 'invoice.pdf',
	model: 'doc-forensics'
});

// 4. Verify custody digests offline (native SubtleCrypto SHA-256)
const check = await verifyCustodyDigest(event, { inputBytes: new Uint8Array(pdfBytes) });
console.log(check.ok);

// 5. The checks: one call and one answer, held to its custody record, wherever the environment points
const { payload } = await MilliframeClient.fromEnv().redactPdf(pdfBytes, { rules: 'all' });
```

In a browser, `milliframe/browser` runs a signed pack in the page or in a Web Worker (`BrowserPackWorker`), and the file never leaves it. `redact()` hands back the redacted PDF, `disarm()` the sanitized agent payload, each held to its custody record. `auditWeightFile(file)` judges a multi-gigabyte model file from the stretches of it the gate asks for (`File.slice()`), and `toolPin()` pins an MCP tool listing.

## Self-hosted server (`--network=none`)

`mf-server` in the engine image answers on a Unix socket in a folder you mount: the container keeps no network at all, and a process on the host still reaches it. Run it as your own user so that the socket is yours. `MILLIFRAME_IMAGE` is the engine image your Pro trial or licence names; the pack and its licence come with it:

```sh
mkdir -p mf-sock
docker run -d --name mf --network=none --user "$(id -u):$(id -g)" \
  -v "$PWD/packs:/packs:ro" -v "$PWD/mf-sock:/sock" "$MILLIFRAME_IMAGE" \
  mf-server --pack /packs/doc-forensics-2026.12.0.mfpack --license /packs/licence.jwt --unix /sock/mf.sock
```

Then `Client.from_local_server(unix_socket="mf-sock/mf.sock")` (Python) or `MilliframeClient.fromLocalServer(undefined, { unixSocket: 'mf-sock/mf.sock' })` (Node.js). doc-redact and agent-payload-cdr also hand back a file, the redacted PDF or the cleaned message. Pass `payload=True` (`payload: true` in Node.js) and `analyze` returns the event with that file, after checking its SHA-256 against the event's custody record. With `--listen 127.0.0.1:8080` in place of `--unix`, only a container that joins the server's network reaches it (`docker run --network=container:mf ...`): a `--network=none` container publishes no port.

## Key capabilities

- **Single or stacked models & CalVer pinning:** Pass `model="pii-video"` (or pin a release with `model="pii-video@2026.12"`) or stack the models your plan has open in one pass with `models=[...]`. A Cloud call names its packs, and none is chosen for you; a self-hosted server, the CLI and a browser pack run the packs they mount where a call names none.
- **Checks on every runtime:** `audit_pdf` / `auditPdf`, `audit_office`, `redact_pdf`, `sanitize_payload` and `audit_weights` run one pack over one file and return the same `Analysis` everywhere. On the Cloud they upload once, submit under an idempotency key, wait, and fetch the job's events and file, each held to its receipt and to your request. Choose `output="media"|"json"|"both"` for a Cloud job. A self-hosted server answers with the event, and with the file a pack hands back under `payload=True`. It also takes `mode="enforce"|"shadow"` (the Cloud API has no shadow mode, and the client says so).
- **Nothing dropped in silence:** an option the runtime would leave unread (a Cloud job's `webhook_url` or `wait` on your own server, a version pin where the server runs the pack it mounts, `output_dir` off the CLI) is refused with `ValidationError` before anything is sent.
- **Long transfers and retries:** `timeout` (`timeoutMs`) is how long a request may wait for its answer, never the cap of a whole upload or download. A file given by its path (Python) or as a `Blob` (`fs.openAsBlob` in Node.js 20+, a `File` in a page) goes out a piece at a time and is never held whole; its SHA-256 is taken in pieces too, and the custody receipt is held to it. With `destination`, `download_output` / `downloadOutput` writes an artifact the same way, into a file of its own that takes that name only once its digest holds: a download that fails or stops half way leaves nothing behind. An `idempotency_key` covers one request: with a local file every run uploads anew, so to make a retry safe upload once (`upload_file` / `uploadBytes`) and submit its `source_uri` with the key.
- **Typed error hierarchy:** Dedicated subclasses (`AuthenticationError`, `PaymentRequiredError`, `PermissionDeniedError`, `NotFoundError`, `ConflictError`, `ValidationError`, `RateLimitError`, `ServiceUnavailableError`, `ApiError`, `JobTimeoutError`, `LocalRuntimeError`, `VerificationError`) all inheriting from `MilliframeError`. While the hosted API is not open, every call answers `ServiceUnavailableError` with `code` `not_open` at once, as `status()` says.
- **Chain-of-custody & webhook verification:** Pure-stdlib Python and WebCrypto TypeScript helpers validate canonical SHA-256 custody digests (`verify_custody_digest` / `verifyCustodyDigest`) and `X-Milliframe-Signature` HMAC webhooks (`verify_webhook_signature` / `verifyWebhookSignature`). A receipt's signature takes the signer's public key and is checked by the runtime, not here.
- **Plans and unit packs, never a charge per job:** a Cloud job runs on the minutes of media and scans your plan includes each month, then on unit packs, or in the free, watermarked Sandbox (`sandbox=True` / `sandbox: true` asks for it). Its answer states what pays for it (`funding`) and what it reserves while it runs (`reserved`: one scan, or the minutes of `max_duration_sec`, at most four hours). A job they cannot cover is refused with `PaymentRequiredError` (402), whose `unit`, `needed`, `plan_left` / `planLeft`, `packs_left` / `packsLeft` and `resets_on` / `resetsOn` say how far short it is.

## What the clients refuse

`ok: false` is no failure by itself: a redaction (`flag_segment`) and a valid refusal (`block`) both carry it. Each answer is read for what it decides, recommends and binds, apart from its digests, and both clients refuse it before you can use it, with a `VerificationError` whose `codes` name each problem:

| Check | Code |
|---|---|
| `ok: true` beside a `flag_segment`, `block` or any verdict but `ok` (and `ok: false` beside `ok`) | `ok_contradicts_verdict` |
| A refusal (`block`, a failed job) that binds an output or names a file, or recommends a release | `refusal_binds_output`, `refusal_release_action` |
| A job's custody receipt that does not hold, verified before `download_output` / `downloadOutput` sends any request | `digest_mismatch`, `request_mismatch`, `signer_boundary`, `receipt_missing`, ... |
| An artifact with no digest of its own in `custody.outputs_sha256`, refused before any request | `output_unbound` |
| A transformed answer's output (any verdict but `ok`) or a job's artifact bound under the input's own digest, or bytes that fail their digest | `input_as_output`, `output_mismatch` |
| A customer's key named in one of Milliframe's key families (`lic-key-`, `rcpt-key-`, `mfpack-key-`, `rel-key-`) | `key_family` |

## Integrations

[integrations/](integrations) checks documents and tool output before a model reads them, in the tools agents already run: an MCP server (`uvx milliframe-mcp`), LangChain middleware and tools, LlamaIndex postprocessors, OpenAI Agents guardrails and a Vercel AI SDK wrapper. Each runs on the Cloud API or on your own server, the Python ones also through the Milliframe CLI, and every answer is held to its custody record before it is used. `make integrations-test` runs their tests with no network.

## Enterprise licensing & custom rules

Need self-hosted `--network=none` enterprise licensing, additional formats, or custom rules for your environment? [Contact us](https://milliframe.com/contact?ref=gh_sdks).

## Test and verify

Every gate runs from the repository root, with no other checkout beside it: the Python and TypeScript tests, the integrations' tests with the network blocked, the licence rule (Apache-2.0, nothing GPL or AGPL installed), public hygiene, a pinned gitleaks 8.30.1 scan of the history and the work tree, and the seven packages built and held to what may ship (`make package-check`, below):

```sh
make audit
```

`make conformance` holds both SDKs to what they are written against, read where it is mounted and never copied here. With `MILLIFRAME_META_DIR`, Milliframe's own contracts, fixtures and signing vectors: each accepted document must verify in both languages, and each refused one must be refused for the reason the contract names. With `MILLIFRAME_API_DIR`, the Cloud API's own OpenAPI document (`openapi.gen.json`): every request either SDK makes must be one the API takes, a member either checks before sending must be checked at the API's own bound, every member of every answer must be read, and the SDKs' types must state the API's members. Every `/v1` operation, member and public method is covered or said why not, and the two SDKs must agree on every item. With neither mounted it stops and says so.

Or test each package directly:

```sh
cd python
PYTHONPATH=src python3 -m unittest discover -s tests
```

```sh
cd typescript
npm install
npm test
npm pack --dry-run
```

Tests run exclusively against local loopback servers and mock bindings and never call the live internet. `git config core.hooksPath .githooks` runs `make audit` before each push.

## Publishing

A release is published by hand, from a commit, with exactly the files this check built and held. Nothing here uploads anything:

```sh
make publish-check
```

It refuses a tree with anything uncommitted, then runs every gate of `make audit`. Among them `make package-check` builds the seven packages into `out/publish/` (listed with their SHA-256 in `SHA256SUMS`): the five Python ones with the hash-pinned build backend of `scripts/requirements-build.txt`, the two npm ones from their own build. Each is held to its version (the Python and npm cores are one release, and a package another depends on is asked for as the release this tree builds), to its files (each the tree's own or its builder's metadata: no tests, no fixtures, nothing git ignores), to its licence and metadata, and to gitleaks, and is installed from `out/publish/` alone and imported. It ends with the commands that publish those files, in the order dependents need, as for this release:

```sh
uv publish out/publish/pypi/milliframe-0.3.0*
npm publish out/publish/npm/milliframe-0.3.0.tgz
uv publish out/publish/pypi/milliframe_guard-0.1.1*
uv publish out/publish/pypi/milliframe_mcp-0.1.0* out/publish/pypi/langchain_milliframe-0.1.0* out/publish/pypi/llama_index_postprocessor_milliframe-0.1.0*
npm publish out/publish/npm/milliframe-ai-sdk-0.1.0.tgz
```

`uv publish` reads a PyPI token from `UV_PUBLISH_TOKEN`, and `npm publish` uses your `npm login`. A registry refuses a version it already has, so a package published again needs a new version, in its manifest, its lock and its own constant alike (the check holds them together). `integrations/mcp/server.json` is the MCP Registry's entry for `milliframe-mcp`, published with the registry's `mcp-publisher` once the package is on PyPI.

## License

Licensed under the [Apache License, Version 2.0](LICENSE). Each package includes an identical copy of the license.
