# Milliframe SDKs

Official `Apache-2.0` Python (`milliframe` on PyPI) and JavaScript/TypeScript (`milliframe` on npm) clients for [Milliframe](https://milliframe.com?ref=gh_sdks): compact specialist models for video, audio, image, and document analysis behind one API.

Both packages ship with **zero core runtime dependencies** and share one interface across:

- **Hosted Cloud API** (`https://api.milliframe.com`) — **100% Zero Training on Customer Uploads** (never trains on your files, free or paid), direct-to-storage presigned uploads, async batch jobs, signed webhooks, and verifiable custody receipts.
- **Self-hosted `--network=none` containers** — runs on your own servers with zero outbound internet access via `Client.from_local_server(...)` / `MilliframeClient.fromLocalServer(...)`.
- **Local `Nano` & browser WebAssembly** — pluggable local Python execution (`milliframe[local]` optional extras or local CLI) and zero-upload browser execution (`milliframe/browser` WebAssembly, SHA-256 verified OPFS cache, and Web Worker RPC).

```text
python/        Python package (`milliframe` on PyPI, 0.2.0, zero core deps)
typescript/    JavaScript/TypeScript package (`milliframe` on npm, 0.2.0, ESM + CJS, zero core deps)
integrations/  MCP server, LangChain, LlamaIndex, OpenAI Agents and Vercel AI SDK packages over the SDKs
conformance/   `make conformance`: both SDKs held to Milliframe's contracts where they are mounted
```

## Python quickstart (`0.2.0`)

```sh
pip install "milliframe>=0.2.0"
# Optional local Nano helpers:
# pip install "milliframe[local]>=0.2.0"
```

```python
import milliframe
from milliframe import Client, verify_custody_digest, verify_webhook_headers

# 1. Check API availability (no key required)
state = milliframe.status()
print(state.status, state.open)

# 2. Hosted Cloud batch job: priced and agreed to, uploaded via presigned PUT, then POST /v1/analyze and poll
cloud = Client(api_key="YOUR_API_KEY")  # or set MILLIFRAME_API_KEY
quote = cloud.create_quote(request_id="clip-0001-quote", media_kind="video", model="pii-video@2026.12", duration_sec=720)
job = cloud.analyze(
    file="clip.mp4",
    model="pii-video@2026.12",
    output="both",
    model_options={"pii-video": {"blur_style": "pixelate"}},
    accept=quote.accept(consent=True, ceiling=quote.max_hold_usd),
    wait=True,
)
redacted_path = cloud.download_output(job, destination="redacted.mp4")  # receipt first, then the bytes

# 3. Switch in one line to a self-hosted --network=none container (its Unix socket: see below)
local = Client.from_local_server(unix_socket="mf-sock/mf.sock")
event = local.analyze(file="invoice.pdf", model="doc-forensics")

# 4. Verify custody digests offline (pure stdlib SHA-256)
check = verify_custody_digest(event, input_file="invoice.pdf")
assert check.ok
```

## JavaScript / TypeScript quickstart (`0.2.0`)

Works in Node 18+ (ESM and CommonJS) with zero runtime dependencies. In a browser, `status()` and the `milliframe/browser` WebAssembly runtime work; the Cloud calls carry an API key and are for a server:

```sh
npm install milliframe
```

```ts
import { readFile } from 'node:fs/promises';
import { MilliframeClient, acceptQuote, status, verifyCustodyDigest, verifyWebhookHeaders } from 'milliframe';

// 1. Check API availability (no key required)
const state = await status();
console.log(state.status, state.open);

// 2. Hosted Cloud batch job, priced and agreed to first
const cloud = new MilliframeClient({ apiKey: process.env.MILLIFRAME_API_KEY });
const quote = await cloud.createQuote({ requestId: 'clip-0001-quote', mediaKind: 'video', model: 'pii-video@2026.12', durationSec: 720 });
const videoBytes = await readFile('clip.mp4');
const job = await cloud.analyze({
	data: new Uint8Array(videoBytes),
	filename: 'clip.mp4',
	model: 'pii-video@2026.12',
	output: 'both',
	accept: acceptQuote(quote, { consent: true, ceilingUsd: quote.max_hold_usd }),
	wait: true
});
const redactedBytes = await cloud.downloadOutput(job); // receipt first, then the bytes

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
```

For zero-upload client-side execution in browsers, import `milliframe/browser` (`WasmRuntime`, `OpfsModelCache`, `BrowserRedactorWorker`, `detectBrowserCapabilities`).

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

- **Single or stacked models & CalVer pinning:** Pass `model="pii-video"` (or pin a release with `model="pii-video@2026.12"`) or stack the models your plan has open in one pass with `models=[...]`. Choose `output="media"|"json"|"both"` for a Cloud job. A self-hosted server answers with the event, and with the file a pack hands back under `payload=True`. It also takes `mode="enforce"|"shadow"` (the Cloud API has no shadow mode, and the client says so).
- **Long transfers and retries:** `timeout` (`timeoutMs`) is how long a request may wait for its answer, never the cap of a whole upload or download. An `idempotency_key` covers one request: with a local file every run uploads anew, so to make a retry safe upload once (`upload_file` / `uploadBytes`) and submit its `source_uri` with the key.
- **Typed error hierarchy:** Dedicated subclasses (`AuthenticationError`, `PaymentRequiredError`, `PermissionDeniedError`, `NotFoundError`, `ConflictError`, `ValidationError`, `RateLimitError`, `ServiceUnavailableError`, `ApiError`, `JobTimeoutError`, `LocalRuntimeError`, `VerificationError`) all inheriting from `MilliframeError`. While the hosted API is not open, every call answers `ServiceUnavailableError` with `code` `not_open` at once, as `status()` says.
- **Chain-of-custody & webhook verification:** Pure-stdlib Python and WebCrypto TypeScript helpers validate canonical SHA-256 custody digests (`verify_custody_digest` / `verifyCustodyDigest`) and `X-Milliframe-Signature` HMAC webhooks (`verify_webhook_signature` / `verifyWebhookSignature`). A receipt's signature takes the signer's public key and is checked by the runtime, not here.
- **Quotes and consent:** a Cloud job that is not free is priced first (`create_quote` / `createQuote`) and agreed to in so many words (`quote.accept(consent=True, ceiling=...)` / `acceptQuote(quote, { consent: true, ceilingUsd })`); a job holds at most its ceiling and covers at most four hours of media.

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

Every gate runs from the repository root, with no other checkout beside it: the Python and TypeScript tests, the integrations' tests with the network blocked, the licence rule (Apache-2.0, nothing GPL or AGPL installed), public hygiene, and a pinned gitleaks 8.30.1 scan of the history and the work tree:

```sh
make audit
```

`make conformance` holds both SDKs to Milliframe's own contracts, fixtures and signing vectors, read from where those are mounted (`MILLIFRAME_META_DIR`, `MILLIFRAME_MODELS_DIR`) and never copied here. Each accepted document must verify in both languages, each refused one must be refused for the reason the contract names, and the two SDKs must agree on every item. Without the mounts it stops and says so.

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

## License

Licensed under the [Apache License, Version 2.0](LICENSE). Each package includes an identical copy of the license.
