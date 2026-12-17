# milliframe

Official `Apache-2.0` JavaScript and TypeScript client for [Milliframe](https://milliframe.com?ref=npm_milliframe): compact specialist models for video, audio, image, and document analysis behind one API.

- **Zero runtime dependencies** (native `fetch`, `WebAssembly`, `Worker`, and `SubtleCrypto`).
- **Node 18+ (ESM & CommonJS)** with full TypeScript declarations; in a browser, `status()` and `milliframe/browser` (the Cloud calls carry an API key and are for a server).
- **One interface across runtimes:** Hosted Cloud API (**Zero training on customer uploads**), self-hosted `--network=none` containers, and zero-upload client-side browser WebAssembly packs.
- **Fails closed:** an answer that contradicts itself, a refusal that hands a file on, or an input handed back as a transformed output is refused before you can use it, and a job's receipt is verified before anything is downloaded.

## Installation

```sh
npm install milliframe
```

## Quickstart

### Check API status (no key required)

```ts
import { status } from 'milliframe';

const state = await status();
console.log(state.status, state.open, state.message);
```

### Checks: one call and one answer on every runtime

`auditPdf`, `auditOffice`, `redactPdf`, `sanitizePayload` and `auditWeights` each run one pack over one file and give back an `Analysis`, wherever the client points: the event, and the file the pack hands on (`payload`: the redacted PDF, the sanitized message), held to the event's custody record. On the Cloud API a check is a job. It uploads the file once, submits the job under an idempotency key of its own and waits for it. Then it fetches the job's events and the file it hands on, and holds them to its receipt and to the request you sent (`analysis.job` is the job). Where the account runs as many jobs as it may at once, a check waits for room (`waitTimeoutMs` bounds both waits). A job that ends without an answer throws `JobFailedError`.

```ts
import { readFile } from 'node:fs/promises';
import { MilliframeClient } from 'milliframe';

const client = MilliframeClient.fromEnv(); // MILLIFRAME_UNIX_SOCKET, MILLIFRAME_SERVER_URL or MILLIFRAME_API_KEY: exactly one
const audit = await client.auditPdf(await readFile('invoice.pdf'), { evidenceText: true });
console.log(audit.event.fused_verdict, audit.event.reason_codes.map((reason) => reason.code));
const { payload } = await client.redactPdf(await readFile('contract.pdf'), { rules: 'all', terms: ['Jane Roe'] });
const cleaned = await client.sanitizePayload(await readFile('tool-result.json', 'utf8')); // payload null: passes as it came, or nothing may
const weights = await client.auditWeights(await readFile('model.pkl'), { filename: 'model.pkl' }); // block: never load it
```

`readEvents(job)` reads a Cloud job's `events.jsonl` once its receipt holds. A Cloud call names the packs it runs (`model` or `models`); none is chosen for one that names none. A self-hosted server and a browser pack run the packs they mount where a call names none.

### Hosted Cloud API (presigned upload + batch job)

```ts
import { openAsBlob } from 'node:fs';
import { MilliframeClient } from 'milliframe';

const client = new MilliframeClient({ apiKey: process.env.MILLIFRAME_API_KEY });

// Nothing is charged per job: it runs on the minutes and scans your plan includes this month, then on unit packs
const job = await client.analyze({
	data: await openAsBlob('clip.mp4'), // read from disk as it uploads, never held whole (Node.js 20+)
	filename: 'clip.mp4',
	model: 'pii-video@2026.12',
	output: 'both',
	modelOptions: { 'pii-video': { blur_style: 'pixelate' } },
	maxDurationSec: 720, // reserves 12 minutes while it runs, not the four-hour cap
	wait: true
});

// The job's receipt is verified before the download, and the file against it before it takes its name
await client.downloadOutput(job, { destination: 'redacted.mp4' });
const receipt = await client.getReceipt(job.job_id);
```

You can also call `createUpload()`, `uploadBytes()`, `createJob()`, `getJob()`, `listJobs()`, and `waitForJob()` directly. A `Blob` (a file `openAsBlob` opened, or a `File` in a page) goes out a piece at a time wherever data is taken, and is never held whole; a check of one holds its custody receipt to the SHA-256 taken of it, in pieces in Node.js. A job draws on minutes of media (video, audio) or scans (an image, a document, a 3D asset): first those your plan includes this month, then your unit packs. With neither, or with `sandbox: true`, it runs in the free, watermarked Sandbox. `createJob()` answers with what pays for the job (`job.funding`: `'plan'`, `'pack'` or `'sandbox'`) and what it reserves while it runs (`job.reserved`): one scan, or the minutes of `maxDurationSec`, four hours when you state none. A job they cannot cover throws `PaymentRequiredError` before it runs, and says how far short it is. The client says before sending when `maxDurationSec` passes the four-hour media cap (14400 s) or `outputTtlSec` is outside 3600 to 78000 s.

`downloadOutput(job, { artifact })` verifies the job's custody receipt before it sends any request: its digest, its key family, the request it binds, the Cloud's signature boundary, and that a failed job names no file. The artifact must have a digest of its own in `custody.outputs_sha256`, and never the input's own digest. The bytes are then checked against that digest before they are returned. Any of these throws `VerificationError`; `verifyDigest: false` skips only the last comparison. A bare URL carries no receipt and comes back as it is. With `{ destination }` (Node.js) the artifact is never held in memory: it is written a piece at a time, each hashed as it comes, into a file of its own beside `destination`, which takes that name only once its digest holds. A download that fails or stops half way leaves nothing behind, and a file already there is left as it was.

### Self-hosted `--network=none` container

`mf-server` answers on a Unix socket in a mounted folder: the container keeps no network, and your Node.js process on the host still reaches it. Start it as your own user so that the socket is yours. `MILLIFRAME_IMAGE` is the engine image your Pro trial or licence names; the pack and its licence come with it:

```sh
mkdir -p mf-sock
docker run -d --name mf --network=none --user "$(id -u):$(id -g)" \
  -v "$PWD/packs:/packs:ro" -v "$PWD/mf-sock:/sock" "$MILLIFRAME_IMAGE" \
  mf-server --pack /packs/doc-forensics-2026.12.0.mfpack --license /packs/licence.jwt --unix /sock/mf.sock
```

```ts
import { readFile } from 'node:fs/promises';
import { MilliframeClient } from 'milliframe';

const local = MilliframeClient.fromLocalServer(undefined, { unixSocket: 'mf-sock/mf.sock' });
const pdfBytes = await readFile('invoice.pdf');
const event = await local.analyze({
	data: pdfBytes,
	filename: 'invoice.pdf',
	model: 'doc-forensics',
	mode: 'enforce'
});
console.log(event.ok, event.fused_verdict, event.reason_codes.map((c) => c.code));
```

A doc-forensics finding names the file's own text by its SHA-256: what hidden text says, what an edit changed, a form field's name. Pass `modelOptions: { 'doc-forensics': { evidence_text: true } }` to get the text beside each digest. The pack takes no other option, and `DocForensicsOptions` types that one.

Two packs hand back a file in place of yours. doc-redact gives the redacted PDF, and agent-payload-cdr gives the message with its hidden text taken out. Ask for it with `payload: true`:

```ts
import { writeFile } from 'node:fs/promises';

const contract = await readFile('contract.pdf');
const result = await local.analyze({ data: contract, filename: 'contract.pdf', model: 'doc-redact', payload: true });
console.log(result.event.fused_verdict);
if (result.payload) await writeFile('contract.redacted.pdf', result.payload.bytes);
```

Every answer is held to what it says as well: `ok` is true exactly when `fused_verdict` is `'ok'` (`ok: false` alone is no failure: a redaction is `flag_segment`, a refusal `block`), a `block` verdict binds no file and recommends no release, and a transformed answer (any verdict but `ok`) binds no output under the input's own digest: only a clean pass-through may hand its input on unchanged. A plain `analyze` holds a server's answer (or a browser pack's) to its receipt and your input too, and a server's to your request.

The server sends the file beside the event. Before `analyze` resolves, the client checks the file's SHA-256 against the digest in the event's custody record, the event against its own digests, your input against `input_sha256`, and your request against `params_sha256`. So a PDF made with other options than the ones you sent is refused, a lost options header included. Terms count by their number only, so other terms of the same number can't be told apart. If anything differs it throws `VerificationError` and returns nothing. A pack that answers in JSON alone gives `result.payload === null`. On the Cloud API the file is an output of the job, fetched with `cloud.downloadOutput(job, { artifact: 'redacted_pdf' })`.

With `--listen 127.0.0.1:8080` in place of `--unix`, use `MilliframeClient.fromLocalServer('http://127.0.0.1:8080')` from a container that joins the server's network (`docker run --rm --network=container:mf ...`): a `--network=none` container publishes no port.

### Browser / Edge WebAssembly (zero media upload)

A pack bundle comes with its JavaScript glue and `.wasm` file, a signed pack (its address and SHA-256) and a licence for your site's domain. `WasmRuntime.init` instantiates glue built for the web from the bytes you pass (once), and names every event's engine by their SHA-256. The PDF never leaves the page:

```ts
import { OpfsModelCache, WasmRuntime } from 'milliframe/browser';
import * as glue from './engine/mf_pdf_redact.js';

export async function redactInPage(file: File, wasmBytes: Uint8Array, pack: { url: string; sha256: string }, license: string) {
	const { bytes: packBytes } = await new OpfsModelCache().fetchAndCache('doc-redact.mfpack', pack.url, pack.sha256);
	const mounted = (await WasmRuntime.init(glue, { wasmBytes })).mount(packBytes, { license });
	try {
		const { event, payload } = await mounted.redact(new Uint8Array(await file.arrayBuffer()), { modelOptions: { 'doc-redact': { rules: 'all' } } });
		return { verdict: event.fused_verdict, pdf: payload?.bytes ?? null };
	} finally {
		mounted.dispose(); // frees the pack's WebAssembly memory
	}
}
```

`redact()` (doc-redact) and `disarm()` (agent-payload-cdr) hold the event and the file to the event's custody record before they resolve: the event's digests, your input, your request, and the file's SHA-256. Any mismatch throws `VerificationError`. `new MilliframeClient({ runtime: 'browser_wasm', localAdapter: mounted })` runs the same pack through `analyze()`, `payload: true` included, and through the checks above.

agent-payload-cdr's bundle also pins a tool listing (`runtime.toolPin(listingText)`, held to its own set digest) and judges a model file of any size without loading it: `auditWeightFile(file)` reads only the stretches the gate asks for with `File.slice()` (a 7 GB `.safetensors` is judged from its header). It holds the verdict to its own digest and to the file's length. On a `MountedPack` it uses the pack's rulebook and takes `allowedGlobals` and `trustedDomains`; on the `WasmRuntime` it uses the engine's own rules.

To keep the page responsive, run the pack in a Web Worker. The worker hands back what the pack wrote, and the page holds it as it would a pack mounted in the page. Bytes go in copied and come back moved, and a file to judge goes as its handle:

```ts
// pack-worker.ts
import * as glue from './engine/mf_pdf_redact.js';
import { servePackWorker } from 'milliframe/browser';
servePackWorker(self, { bindings: glue });

// in the page
import { BrowserPackWorker } from 'milliframe/browser';
const worker = new BrowserPackWorker(new Worker(new URL('./pack-worker.ts', import.meta.url), { type: 'module' }));
await worker.init({ wasmBytes });
await worker.mount(packBytes, { license });
const { payload } = await worker.redact(pdfBytes); // or: new MilliframeClient({ runtime: 'browser_wasm', localAdapter: worker })
```

`detectBrowserCapabilities()` says whether WebAssembly and Web Workers run here, beside WebGPU, SIMD, WebCodecs and OPFS.

### Offline custody digest & webhook verification

```ts
import { verifyCustodyDigest, verifyWebhookHeaders } from 'milliframe';

// Continuing from the self-hosted `event` and `pdfBytes` above
const check = await verifyCustodyDigest(event, { inputBytes: pdfBytes });
if (!check.ok) throw new Error(check.problems.join('; '));

// In your webhook handler: the body bytes exactly as received, and the request's headers
// (X-Milliframe-Signature + X-Milliframe-Timestamp are checked, with a 5-minute window)
export async function isFromMilliframe(rawBody: Uint8Array, headers: Headers): Promise<boolean> {
	return verifyWebhookHeaders(rawBody, headers, process.env.MILLIFRAME_WEBHOOK_SECRET ?? '');
}
```

`verifyCustodyDigest` also works out the event's answer again and holds it to `outputs_sha256.result` (`check.checkedFiles.result`). The digest covers floats such as `1.0` exactly as the engine wrote them. An event this SDK read keeps them. One you read with `JSON.parse` has turned `1.0` into `1` and rounded any whole number past 2^53, so read it with `parseJson(text)` or pass the text itself: otherwise a digest it changed is refused, and the problem says why. For a Cloud job, pass a line of its `events.jsonl` as `event` and each file you downloaded under its name in `outputs` (`redacted_pdf` for doc-redact).

It also holds a job's receipt to the job's own request (`check.checkedFiles.request`), an event or a job to what it says (`semanticProblems`), and a customer's key to a name outside Milliframe's four key families (`lic-key-`, `rcpt-key-`, `mfpack-key-`, `rel-key-`); `check.codes` names each kind of problem (`ProblemCode`). It does not check a receipt's signature: that takes the signer's public key. For any other receipt, compare its `params_sha256` with `computeParamsSha256({ models, modelOptions, output, mode })` over the request you sent. doc-redact's `deny_terms` count by their number only: your list and a job's `{ count: n }` give the same digest, and no receipt holds a term. A box's sides count the same whether you write `72` or `72.0`. Read a job with `parseJson(text)` as well: if its options hold a float such as `1.0` (a normalized box `[0.0, 0.85, 1.0, 1.0]`, say), the same job read by `JSON.parse` is refused.

## What 0.3.0 changes

- A Cloud call names its packs: `createJob()` and `analyze()` on the Cloud no longer run `pii-video` when no `model` or `models` is given, and throw `ValidationError` before sending.
- The checks (`auditPdf`, `auditOffice`, `redactPdf`, `sanitizePayload`, `auditWeights`), `readEvents(job)` and `MilliframeClient.fromEnv()` are new. `JobFailedError` (an `ApiError`, with `jobId` and `retryable`) is what a check, and `waitForJob({ throwOnFailure: true })`, throws for a job that ended without an answer. An `Analysis` may carry its `job`.
- `milliframe/browser`: `MountedPack.redact()`, `disarm()`, `rulebook()` and `auditWeightFile()`, `WasmRuntime.toolPin()`, `rulebook()` and `auditWeightFile()`, and `payload: true` on `runtime: 'browser_wasm'`. A browser answer is held to the request it was sent, and a mount refuses to run without the `.wasm` file's digest. `BrowserPackWorker` and `servePackWorker` take the place of `BrowserRedactorWorker`, `attachRedactorWorkerHost`, `BROWSER_MODEL_PROFILES` and the frame types, which ran no pack. `detectBrowserCapabilities()` states `webAssembly` and `workers` in place of `recommendedBackend`.

- A Cloud job is counted in minutes of media and scans and is never charged on its own, as the API now has it: `createQuote`, `acceptQuote`, the `Quote`, `QuoteLine`, `Accept` and `CreateQuoteOptions` types, and `accept` on `createJob` / `analyze` are gone. A job runs on what the plan includes each month, then on unit packs, or in the Sandbox.
- `createJob()`'s answer states what the job reserves while it runs (`job.reserved`, a `Reserved`) beside `funding` (now typed `Funding`), `watermark` and `max_duration_sec`; `quote_id`, `ceiling_usd` and `hold_usd` are gone, and `JobBilling.billed_usd` is `0`.
- `PaymentRequiredError` says how far short a job is: `unit` (a `Unit`), `needed`, `planLeft`, `packsLeft` and `resetsOn`.
- A Sandbox month that is used up (429 `sandbox_quota_exceeded`) is not asked again, `health()` on the Cloud API throws `ValidationError` before sending (the Cloud API has no `/health`, and `status()` says whether it is open), and a version pin's patch has one to four digits, as the API takes it.
- `analyze()` throws `ValidationError` for an option the runtime would leave unread, where it dropped it before: a Cloud job's own options (`webhookUrl`, `maxDurationSec`, `sandbox: true`, `wait: true`, `preset`, ...) and `sourceUri` on a self-hosted server or a browser pack, a version pin there, and an `output` other than what the answer binds. `pollIntervalMs` and `waitTimeoutMs` need `wait: true`, and `localAdapter` is for `runtime: 'browser_wasm'` alone.

## Error handling

Every error extends `MilliframeError`: `ApiError`, `AuthenticationError` (401), `PaymentRequiredError` (402; `code` `allowance_exhausted` when the plan's month and unit packs do not cover a job, `units_exhausted` when the packs of an account with no plan do not; `unit`, `needed`, `planLeft`, `packsLeft` and `resetsOn` say by how much), `PermissionDeniedError` (403), `NotFoundError` (404), `ConflictError` (409), `ValidationError` (400/422), `RateLimitError` (429; `code` `concurrency_limit`, or `sandbox_quota_exceeded`, which is never asked again), `ServiceUnavailableError` (503; `code` `not_open` while the hosted API is not open, thrown at once and never retried), `JobFailedError` (a job that ended `failed` or `expired`: `jobId`, `code`, `retryable`), `JobTimeoutError`, `LocalRuntimeError`, and `VerificationError` (an answer that does not hold to its custody record or contradicts itself, thrown by `analyze` in place of a result, and by `downloadOutput(job)` before any request for a receipt that does not hold and after it for bytes the job does not bind; each mismatch is in `problems`, and each kind in `codes`, such as `ok_contradicts_verdict`, `refusal_binds_output`, `input_as_output`, `output_unbound` or `key_family`).

## Enterprise licensing & custom rules

Need self-hosted `--network=none` enterprise licensing, additional formats, or custom rules for your environment? [Contact us](https://milliframe.com/contact?ref=npm_milliframe).

Licensed under the Apache License, Version 2.0.
