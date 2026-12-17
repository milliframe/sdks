// Compile-time checks (test/types.test.mjs runs tsc over this file): the client's runtime decides what analyze()
// is typed as, with no cast, so the README's blocks compile under `strict` as written.
import { JobFailedError, MilliframeClient, PaymentRequiredError, type AgentPayloadCdrOptions, type Analysis, type AnalyzeOptions, type BatchJob, type DocForensicsOptions, type DocRedactOptions, type DownloadOutputOptions, type DownloadToFileOptions, type Funding, type InferenceEvent, type ModelOptionsMap, type Reserved, type Unit } from '../../dist/index.js';
import { BrowserPackWorker, WasmRuntime, servePackWorker, type PackWorkerPort, type ToolPin, type WeightAudit } from '../../dist/browser/index.js';

export async function cloudJob(): Promise<BatchJob> {
	const cloud = new MilliframeClient({ apiKey: 'mf_key' });
	const job = await cloud.analyze({ data: new Uint8Array([1]), filename: 'clip.mp4', model: 'pii-video', wait: true });
	const bytes: Uint8Array = await cloud.downloadOutput(job);
	const jobId: string = job.job_id;
	void bytes;
	void jobId;
	return job;
}

export async function downloadsToBytesOrToAFile(job: BatchJob): Promise<void> {
	const cloud = new MilliframeClient({ apiKey: 'mf_key' });
	// Options typed as those of before still give the bytes: a file is asked for by its own options type.
	const options: DownloadOutputOptions = { artifact: 'redacted_pdf' };
	const bytes: Uint8Array = await cloud.downloadOutput(job, options);
	const toFile: DownloadToFileOptions = { artifact: 'redacted_pdf', destination: 'out/redacted.pdf' };
	const written: string = await cloud.downloadOutput(job, toFile);
	const inline: string = await cloud.downloadOutput(job, { destination: 'out/clip.mp4' });
	// A Blob (a File, or fs.openAsBlob in Node.js) is sent as it is read, wherever data is taken.
	const blob = new Blob([new Uint8Array([1])]);
	await cloud.uploadBytes(blob, { filename: 'clip.mp4' });
	await cloud.auditWeights(blob, { filename: 'model.safetensors' });
	// @ts-expect-error a file written answers with its path, never its bytes
	const wrong: Uint8Array = await cloud.downloadOutput(job, { destination: 'out/clip.mp4' });
	void bytes;
	void written;
	void inline;
	void wrong;
}

export async function selfHostedEvent(): Promise<InferenceEvent> {
	const local = MilliframeClient.fromLocalServer(undefined, { unixSocket: 'mf-sock/mf.sock' });
	const event = await local.analyze({ data: new Uint8Array([1]), filename: 'a.pdf', model: 'doc-forensics' });
	const verdict: string = event.fused_verdict;
	const codes: string[] = event.reason_codes.map((code) => code.code);
	void verdict;
	void codes;
	return event;
}

export async function namedRuntime(): Promise<InferenceEvent> {
	const local = new MilliframeClient({ runtime: 'self_hosted', baseUrl: 'http://127.0.0.1:8080' });
	return local.analyze({ data: new Uint8Array([1]) });
}

export async function eitherRuntime(runtime: 'cloud' | 'self_hosted'): Promise<BatchJob | InferenceEvent> {
	const client = new MilliframeClient({ runtime, apiKey: 'mf_key' });
	return client.analyze({ data: new Uint8Array([1]) });
}

export async function aMistakeStillFails(): Promise<void> {
	const cloud = new MilliframeClient({ apiKey: 'mf_key' });
	// @ts-expect-error a Cloud client's analyze() gives a BatchJob, never an InferenceEvent
	const wrong: InferenceEvent = await cloud.analyze({ data: new Uint8Array([1]) });
	void wrong;
}

export async function selfHostedPayload(): Promise<Uint8Array | null> {
	const local = MilliframeClient.fromLocalServer(undefined, { unixSocket: 'mf-sock/mf.sock' });
	const result: Analysis = await local.analyze({ data: new Uint8Array([1]), filename: 'a.pdf', model: 'doc-redact', payload: true });
	const verdict: string = result.event.fused_verdict;
	const name: string | undefined = result.payload?.name;
	void verdict;
	void name;
	// Without it, or with it false, the call is the call of before.
	const event: InferenceEvent = await local.analyze({ data: new Uint8Array([1]), payload: false });
	void event;
	return result.payload?.bytes ?? null;
}

export async function aPayloadIsNoEvent(): Promise<void> {
	const local = MilliframeClient.fromLocalServer();
	// @ts-expect-error analyze({ payload: true }) gives an Analysis, never an InferenceEvent
	const wrong: InferenceEvent = await local.analyze({ data: new Uint8Array([1]), payload: true });
	void wrong;
}

export async function optionsTypedAsBefore(options: AnalyzeOptions): Promise<InferenceEvent> {
	// Options built ahead and typed as AnalyzeOptions are the call of before: an event, never a union.
	const local = MilliframeClient.fromLocalServer();
	const event = await local.analyze(options);
	const verdict: string = event.fused_verdict;
	void verdict;
	return event;
}

export async function aFlagKnownOnlyAtRunTime(flag: boolean): Promise<InferenceEvent | Analysis> {
	const local = MilliframeClient.fromLocalServer();
	return local.analyze({ data: new Uint8Array([1]), payload: flag });
}

export function docForensicsOptions(): ModelOptionsMap {
	const asked: DocForensicsOptions = { evidence_text: true };
	// @ts-expect-error doc-forensics takes evidence_text alone: max_pages is no option of it
	const retired: DocForensicsOptions = { max_pages: 10 };
	void retired;
	// @ts-expect-error nor inside the map of every pack's options
	const inMap: ModelOptionsMap = { 'doc-forensics': { checks: ['fonts'] } };
	void inMap;
	return { 'doc-forensics': asked };
}

export async function unitsNotMoney(): Promise<BatchJob> {
	const client = new MilliframeClient({ apiKey: 'mf_key' });
	const job = await client.createJob({ sourceUri: 'r2://scratch/org/clip.mp4', model: 'pii-video@2026.12', maxDurationSec: 720 });
	const funding: Funding | undefined = job.funding;
	const reserved: Reserved | undefined = job.reserved;
	const minutes: number | undefined = reserved?.unit === 'minute' ? reserved.units : undefined;
	void funding;
	void minutes;
	// @ts-expect-error a job is never agreed to at a price: there is no accept to send
	await client.createJob({ sourceUri: 'r2://scratch/org/clip.mp4', model: 'pii-video', accept: { quote_id: 'quo_1', consent: true, ceiling_usd: 1 } });
	try {
		return await client.analyze({ data: new Uint8Array([1]), filename: 'clip.mp4', model: 'pii-video@2026.12', wait: true });
	} catch (err) {
		if (err instanceof PaymentRequiredError) {
			const unit: Unit | undefined = err.unit;
			const short: number | undefined = err.needed !== undefined ? err.needed - (err.planLeft ?? 0) - (err.packsLeft ?? 0) : undefined;
			const renews: string | undefined = err.resetsOn;
			void unit;
			void short;
			void renews;
		}
		throw err;
	}
}

export async function checksAreOneTypeOnEveryRuntime(bytes: Uint8Array): Promise<Analysis[]> {
	const cloud = MilliframeClient.fromEnv({ MILLIFRAME_API_KEY: 'mf_key' });
	const audit: Analysis = await cloud.auditPdf(bytes, { evidenceText: true, waitTimeoutMs: 120_000 });
	const job: BatchJob | undefined = audit.job;
	const events: InferenceEvent[] = job ? await cloud.readEvents(job) : [];
	void events;
	const local = MilliframeClient.fromLocalServer();
	const redacted = await local.redactPdf(bytes, { rules: 'all', terms: ['Jane Roe'], regions: [{ page: 1, bbox_pt: [72, 596, 260, 612] }], fill: 'white' });
	const pdf: Uint8Array | undefined = redacted.payload?.bytes;
	void pdf;
	try {
		return [audit, redacted, await local.sanitizePayload('text', { asText: true }), await local.auditOffice(bytes), await local.auditWeights(bytes, { extension: 'gguf' })];
	} catch (err) {
		if (err instanceof JobFailedError) {
			const retry: boolean = err.retryable;
			const id: string = err.jobId;
			void retry;
			void id;
		}
		throw err;
	}
}

export async function aCheckTakesItsOwnOptions(bytes: Uint8Array): Promise<void> {
	const local = MilliframeClient.fromLocalServer();
	// @ts-expect-error fill is black or white
	await local.redactPdf(bytes, { fill: 'red' });
	// @ts-expect-error a box has four sides
	await local.redactPdf(bytes, { regions: [{ page: 1, bbox_pt: [0, 0, 1] }] });
}

// What a bundle built for the web declares beside its glue (mf_pdf_redact.d.ts, mf_agent_cdr.d.ts), in the shape that
// `import * as glue` gives: WasmRuntime.init() takes it as it comes, with no cast.
type InitInput = RequestInfo | URL | Response | BufferSource | WebAssembly.Module;
declare class Redacted {
	private constructor();
	free(): void;
	pdf(): Uint8Array | undefined;
	readonly event: string;
}
declare class RedactMounted {
	free(): void;
	analyze(input: Uint8Array | number[], request_json: string): string;
	models(): string;
	constructor(bundle: Uint8Array | number[], options_json: string);
	redact(input: Uint8Array | number[], request_json: string): Redacted;
	rulebook(): string;
	trial_notice(): string | undefined;
}
declare const redactGlue: {
	Mounted: typeof RedactMounted;
	Redacted: typeof Redacted;
	dev_keys(): boolean;
	redact(input: Uint8Array | number[], options_json: string): Redacted;
	rulebook(): string;
	verify_license(token: string, now_unix: number, hostname?: string | null): string;
	verify_pack(bundle: Uint8Array | number[], run_golden: boolean): string;
	version(): string;
	initSync(module: { module: BufferSource | WebAssembly.Module } | BufferSource | WebAssembly.Module): unknown;
	default(module_or_path?: { module_or_path: InitInput | Promise<InitInput> } | InitInput | Promise<InitInput>): Promise<unknown>;
};
declare class GlueWindow {
	free(): void;
	audit(extension: string): string;
	bytes_held(): number;
	constructor(total_bytes: number);
	supply(offset: number, bytes: Uint8Array | number[]): void;
}
declare class CdrMounted {
	free(): void;
	analyze(input: Uint8Array | number[], request_json: string): string;
	audit_window(window: GlueWindow, request_json: string): string;
	disarm(payload: Uint8Array | number[], request_json: string): string;
	models(): string;
	constructor(bundle: Uint8Array | number[], options_json: string);
	trial_notice(): string | undefined;
}
declare const cdrGlue: {
	Mounted: typeof CdrMounted;
	Window: typeof GlueWindow;
	audit(input: Uint8Array | number[], extension: string): string;
	dev_keys(): boolean;
	sanitize(input: Uint8Array | number[], pin_json: string): string;
	tool_pin(listing: Uint8Array | number[]): string;
	verify_license(token: string, now_unix: number, hostname?: string | null): string;
	verify_pack(bundle: Uint8Array | number[], run_golden: boolean): string;
	version(): string;
	default(module_or_path?: { module_or_path: InitInput | Promise<InitInput> } | InitInput | Promise<InitInput>): Promise<unknown>;
};

export async function bundlesAsTheirGlueTypesThem(bytes: Uint8Array, file: File): Promise<WeightAudit> {
	const redact = await WasmRuntime.init(redactGlue, { wasmBytes: bytes });
	const { event, payload }: Analysis = await redact.mount(bytes, { license: 'token' }).redact(bytes, { modelOptions: { 'doc-redact': { rules: 'all' } } });
	void event;
	void payload;
	const cdr = await WasmRuntime.init(cdrGlue, { wasmBytes: bytes });
	const pin: ToolPin = await cdr.toolPin('{"tools": []}');
	const pack = cdr.mount(bytes);
	const sanitized: Analysis = await pack.disarm('a tool result', { modelOptions: { 'agent-payload-cdr': { tool_pin: pin } } });
	void sanitized;
	await pack.auditWeightFile(file, { allowedGlobals: [['collections', 'OrderedDict']] });
	return cdr.auditWeightFile(file);
}

export async function aWorkerIsAnAdapter(worker: Worker, bytes: Uint8Array): Promise<Analysis> {
	// A page's Worker is a pack worker's port as it is.
	const pack = new BrowserPackWorker(worker);
	await pack.init({ wasmBytes: bytes });
	await pack.mount(bytes, { license: 'token' });
	const browser = new MilliframeClient({ runtime: 'browser_wasm', localAdapter: pack });
	const event: InferenceEvent = await browser.analyze({ data: bytes, model: 'doc-redact' });
	void event;
	return browser.analyze({ data: bytes, model: 'doc-redact', payload: true });
}

export function aWorkerServesItsBundle(self: PackWorkerPort, port: MessagePort): () => void {
	servePackWorker(port, { bindings: cdrGlue });
	return servePackWorker(self, { bindings: redactGlue });
}

export function everyDocumentPackTypesItsOptions(): ModelOptionsMap {
	const redact: DocRedactOptions = { rules: 'all', deny_terms: ['Jane Roe'], regions: [{ page: 1, bbox_pt: [72, 596, 260, 612], exemption: null }], fill: 'white' };
	const cdr: AgentPayloadCdrOptions = { input: 'artifact', extension: 'pkl', allowed_globals: [['collections', 'OrderedDict']] };
	// @ts-expect-error doc-redact fills black or white
	const red: ModelOptionsMap = { 'doc-redact': { fill: 'red' } };
	void red;
	// @ts-expect-error agent-payload-cdr reads a payload, a text or an artifact
	const weights: ModelOptionsMap = { 'agent-payload-cdr': { input: 'weights' } };
	void weights;
	return { 'doc-redact': redact, 'agent-payload-cdr': cdr, 'office-forensics': { evidence_text: true } };
}
