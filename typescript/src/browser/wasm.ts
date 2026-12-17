/**
 * Milliframe's WebAssembly packs in a page or a worker, with no dependency: a signed pack verified, licensed and
 * mounted (`WasmRuntime.mount`), then run over bytes that never leave the page, with the native engine's answer byte for
 * byte. doc-redact's bundle redacts a PDF (`MountedPack.redact`), agent-payload-cdr's sanitizes an agent payload
 * (`MountedPack.disarm`), pins a tool listing (`WasmRuntime.toolPin`) and judges a model file of any size from the
 * slices of it the gate asks for (`auditWeightFile`).
 */

import { LocalRuntimeError, ValidationError, VerificationError } from '../errors.js';
import { parseJson } from '../json.js';
import { analyzeLocally, localRequestJson } from '../local.js';
import { ProblemCode } from '../semantics.js';
import type {
	Analysis,
	DeliveryMode,
	InferenceEvent,
	LocalAnalyzeAdapter,
	LocalPayloadAnswer,
	LocalRunOptions,
	ReasonSeverity
} from '../types.js';
import { canonicalJson, sha256Bytes, toUint8Array } from '../verification.js';

/** What a redaction hands back from the module: the record as one line of JSON, and the redacted document, once. */
export interface WasmRedacted {
	readonly event: string;
	pdf(): Uint8Array | undefined;
	free?: () => void;
}

/** The slices of one file the module holds (agent-payload-cdr's bundle): the file itself stays a handle in the page. */
export interface WasmWindow {
	supply(offset: number, bytes: Uint8Array): void;
	bytes_held(): number;
	audit(extension: string): string;
	free?: () => void;
}

/** Raw instance exposed by a mounted pack inside the WebAssembly module. */
export interface WasmMountedInstance {
	models(): string;
	trial_notice(): string | undefined | null;
	analyze(input: Uint8Array, requestJson: string): string;
	/** doc-redact's bundle: the run `analyze()` makes, with the redacted document beside its event. */
	redact?(input: Uint8Array, requestJson: string): WasmRedacted;
	/** doc-redact's bundle: the mounted pack's rulebook. */
	rulebook?(): string;
	/** agent-payload-cdr's bundle: the run `analyze()` makes, with the sanitized payload beside its event. */
	disarm?(payload: Uint8Array, requestJson: string): string;
	/** agent-payload-cdr's bundle: a model file judged from the slices a page holds, by the mounted pack's rulebook. */
	audit_window?(window: WasmWindow, requestJson: string): string;
	free?: () => void;
}

/**
 * The exports of a compiled Milliframe WebAssembly bundle: its JavaScript glue, imported (`import * as glue from
 * './mf_pdf_redact.js'`). Each bundle exports what its packs do; the members marked optional are some bundles' alone.
 */
export interface WasmCoreBindings {
	version(): string;
	dev_keys(): boolean;
	verify_pack(bundle: Uint8Array, runGolden: boolean): string;
	verify_license(token: string, nowUnix: number, hostname?: string | null): string;
	Mounted: new (bundle: Uint8Array, optionsJson: string) => WasmMountedInstance;
	/** doc-redact's bundle: the rulebook this build was written with. */
	rulebook?(): string;
	/** agent-payload-cdr's bundle: the pin of a tool listing. */
	tool_pin?(listing: Uint8Array): string;
	/** agent-payload-cdr's bundle: the slices of one file. */
	Window?: new (totalBytes: number) => WasmWindow;
	/** Glue built for the web (`--target web`): instantiates the module once, from the bytes given or the `.wasm` beside it. */
	default?(init?: { module_or_path: unknown }): Promise<unknown>;
}

export interface WasmRuntimeInitOptions {
	/** The `.wasm` file's bytes: glue built for the web is instantiated from them, and `engine_bundle_hash` is their SHA-256. */
	wasmBytes?: Uint8Array | ArrayBuffer;
	/** Pre-computed `"sha256:<64-hex>"` digest of the `.wasm` binary. */
	wasmHash?: string;
	/** Explicitly permit a development WASM build that trusts test keys (default `false`). */
	allowDevKeys?: boolean;
}

export interface PackVerificationResult {
	ok: boolean;
	report?: Record<string, unknown>;
	problems: string[];
}

export interface LicenseVerificationResult {
	ok: boolean;
	jti?: string;
	tier?: string;
	models?: string[];
	watermark?: boolean;
	max_clip_sec?: number | null;
	exp?: number;
	terms?: Record<string, unknown>;
	problems: string[];
}

export interface MountPackOptions {
	/** Optional offline signed browser license token. */
	license?: string | null;
	/** Explicit Unix epoch timestamp in seconds (defaults to current clock). */
	nowUnix?: number;
	/** Page hostname bound by `allowed_domains` (defaults to `location.hostname` in browsers). */
	hostname?: string | null;
	/** Override delivery mode reported in emitted events (default `"browser_wasm"`). */
	deliveryMode?: DeliveryMode;
	/** Override engine bundle label (defaults to `bindings.version()`). */
	engineBundle?: string;
	/** Override engine bundle SHA-256 digest (defaults to the runtime's computed hash). */
	engineBundleHash?: string;
}

/** What a mounted pack is asked to run: `LocalRunOptions` (`models`, `modelOptions`, `mode`, `sessionId`). */
export type WasmAnalyzeOptions = LocalRunOptions;

/** doc-redact's rulebook: its version, the rules it can run and the exemption codes a region may cite. */
export interface Rulebook {
	version: string;
	rules: string[];
	exemptions: string[];
}

/**
 * The pin of a tool listing (`"schema": "milliframe.agent_payload_cdr.tool_pin.v1"`): every tool by the SHA-256 of its
 * definition and of each leaf, and `set_sha256` over them all. Keep it, and hand it back to hold a later listing to it:
 * `modelOptions: { 'agent-payload-cdr': { tool_pin: pin } }`. It holds the tools' names and nothing else in clear.
 */
export interface ToolPin {
	schema: 'milliframe.agent_payload_cdr.tool_pin.v1';
	set_sha256: string;
	tools: Record<string, { sha256: string; leaves: Record<string, string> }>;
}

/** What judging a model file from its slices takes: each member optional. */
export interface WeightFileOptions {
	/** The file's extension without its dot (`safetensors`, `gguf`, `pkl`); taken from the file's name where it has one. */
	extension?: string;
	/** A mounted pack's: `[module, name]` pairs a pickle may import beside the engine's list. */
	allowedGlobals?: Array<[string, string]>;
	/** A mounted pack's: operator domains an ONNX graph may use beside ONNX's own and ONNX Runtime's. */
	trustedDomains?: string[];
}

/** The verdict on a model file (`"schema": "milliframe.agent_payload_cdr.weights.v1"`). */
export interface WeightReport {
	schema: string;
	/** `quarantine` where something in the file runs code or cannot be read whole; `pass` otherwise. */
	verdict: 'pass' | 'quarantine';
	state: string;
	format: string | null;
	/** `sha256` is null: nothing read the file whole. */
	input: { sha256: string | null; bytes: number; bytes_fetched_by_the_gate: number };
	reason_codes: Array<{ code: string; severity: ReasonSeverity; layer: string; evidence: Record<string, unknown> }>;
	metadata: Record<string, unknown>;
	engine: Record<string, unknown>;
	/** The SHA-256 of the canonical JSON of every other member, held here before the report is returned. */
	result_sha256: string;
}

/**
 * A model file judged from the slices the gate asked for: the verdict the whole file has, and how little of it was read.
 * It is no event: no custody record is made of a file nothing read whole, so the report is held to its own digest.
 */
export interface WeightAudit {
	report: WeightReport;
	/** How many bytes of the file were read: its headers, never its tensors. */
	bytesRead: number;
	/** The file's length in bytes. */
	fileBytes: number;
	/** How many stretches the gate asked for. */
	reads: number;
}

/** A file to judge from its slices: a `File` or a `Blob`, or anything with a size and slices of its own. */
export interface SliceableFile {
	readonly size: number;
	readonly name?: string;
	slice(start: number, end: number): { arrayBuffer(): Promise<ArrayBuffer> };
}

const SHA256_RE = /^sha256:[0-9a-f]{64}$/;
const EXTENSION_RE = /^[A-Za-z0-9]{1,16}$/;
const textEncoder = new TextEncoder();

function defaultHostname(): string | null {
	const loc = (globalThis as { location?: { hostname?: string } }).location;
	return typeof loc?.hostname === 'string' && loc.hostname.length > 0 ? loc.hostname : null;
}

function isRecord(value: unknown): value is Record<string, unknown> {
	return value !== null && typeof value === 'object' && !Array.isArray(value);
}

function detail(cause: unknown): string {
	return cause instanceof Error ? cause.message : String(cause);
}

function parseJsonObject(raw: string, label: string): Record<string, unknown> {
	let parsed: unknown;
	try {
		parsed = parseJson(raw);
	} catch (cause) {
		throw new LocalRuntimeError(`WASM ${label} returned invalid JSON.`, { cause });
	}
	if (!isRecord(parsed)) {
		throw new LocalRuntimeError(`WASM ${label} did not return a JSON object.`);
	}
	return parsed;
}

/**
 * One line a pack answered, read with every number literal kept (so that its digests can be taken again from it), or a
 * `ValidationError` where it refused the request (`{"error": {"code": "request_refused", "reasons": [...]}}`).
 */
export function readPackAnswer(raw: string, label: string): Record<string, unknown> {
	const parsed = parseJsonObject(raw, label);
	if (isRecord(parsed.error)) {
		const err = parsed.error;
		const reasons = Array.isArray(err.reasons) ? err.reasons.map(String) : [];
		const code = typeof err.code === 'string' ? err.code : 'request_refused';
		const said = reasons.length > 0 ? reasons.join('; ') : 'WASM analysis refused.';
		throw new ValidationError(`WASM analysis refused (${code}): ${said}`, { code, reasons, body: parsed });
	}
	return parsed;
}

/** What agent-payload-cdr hands on, typed as the engine types it: JSON where it read a message or JSON, else UTF-8 text. */
function sanitizedMediaType(event: Record<string, unknown>): string {
	const models = isRecord(event.models) ? event.models : {};
	const model = isRecord(models['agent-payload-cdr']) ? models['agent-payload-cdr'] : {};
	return model.payload === 'text' ? 'text/plain; charset=utf-8' : 'application/json';
}

/** doc-redact's rulebook line, or a `ValidationError` where the pack refused (no rulebook mounted). */
export function readRulebook(raw: string): Rulebook {
	const read = readPackAnswer(raw, 'rulebook()');
	if (typeof read.version !== 'string' || !Array.isArray(read.rules) || !Array.isArray(read.exemptions)) {
		throw new LocalRuntimeError('WASM rulebook() did not return a rulebook.');
	}
	return { version: read.version, rules: read.rules.map(String), exemptions: read.exemptions.map(String) };
}

/**
 * A tool pin as the module wrote it, held to its own set digest (`set_sha256`: the SHA-256 of the canonical JSON object
 * `{tool name: tool sha256}`) before it is returned. Throws `VerificationError` where it does not hold.
 */
export async function readToolPin(raw: string): Promise<ToolPin> {
	const pin = parseJsonObject(raw, 'tool_pin()');
	const tools = pin.tools;
	if (pin.schema !== 'milliframe.agent_payload_cdr.tool_pin.v1' || typeof pin.set_sha256 !== 'string' || !isRecord(tools)) {
		throw new LocalRuntimeError('WASM tool_pin() did not return a tool pin.');
	}
	const set: Record<string, unknown> = {};
	for (const name of Object.keys(tools)) {
		const tool = tools[name];
		Object.defineProperty(set, name, { value: isRecord(tool) ? tool.sha256 : null, enumerable: true, writable: true, configurable: true });
	}
	if ((await sha256Bytes(textEncoder.encode(canonicalJson(set)))) !== pin.set_sha256) {
		throw new VerificationError('The tool pin does not hold: set_sha256 is not the digest of the tools it lists.', {
			problems: ['set_sha256 is not the digest of the tools the pin lists'],
			codes: [ProblemCode.DIGEST_MISMATCH]
		});
	}
	return pin as unknown as ToolPin;
}

/** A listing as the module takes it: the bytes it came in, or its text as UTF-8. */
function listingBytes(listing: Uint8Array | ArrayBuffer | string): Uint8Array {
	if (typeof listing === 'string') return textEncoder.encode(listing);
	if (listing instanceof Uint8Array || listing instanceof ArrayBuffer) return toUint8Array(listing);
	throw new ValidationError('A tool listing is the bytes or the text it came in (a tools/list response, its result, or the list of tools).', {
		code: 'invalid_request'
	});
}

/** A weights report as the module wrote it, held to its own digest (`result_sha256`) before it is returned. */
async function sealedReport(report: Record<string, unknown>): Promise<WeightReport> {
	const { result_sha256: stated, ...rest } = report;
	const computed = await sha256Bytes(textEncoder.encode(canonicalJson(rest, { allowFloats: true })));
	if (stated !== computed) {
		throw new VerificationError('The weights report does not hold: result_sha256 is not the digest of its other members.', {
			problems: ['result_sha256 is not the digest of the report it seals'],
			codes: [ProblemCode.RESULT_MISMATCH]
		});
	}
	return report as unknown as WeightReport;
}

/** The extension a file is read by: the one given, or the one its name ends in, lowercase and without its dot. */
export function extensionOf(file: SliceableFile, given: string | undefined): string {
	if (given !== undefined) {
		const bare = given.startsWith('.') ? given.slice(1) : given;
		if (!EXTENSION_RE.test(bare)) {
			throw new ValidationError(`extension ${JSON.stringify(given)} is not a file extension (1 to 16 letters and digits).`, {
				code: 'invalid_request'
			});
		}
		return bare.toLowerCase();
	}
	const name = typeof file.name === 'string' ? file.name : '';
	const dot = name.lastIndexOf('.');
	const tail = dot > 0 ? name.slice(dot + 1) : '';
	return EXTENSION_RE.test(tail) ? tail.toLowerCase() : '';
}

/** The request a mounted pack judges a model file by: its options (`extension`, `allowed_globals`, `trusted_domains`). */
export function weightRequestJson(file: SliceableFile, options: WeightFileOptions): string {
	const asked: Record<string, unknown> = {};
	const extension = extensionOf(file, options.extension);
	if (extension) asked.extension = extension;
	if (options.allowedGlobals !== undefined) asked.allowed_globals = options.allowedGlobals;
	if (options.trustedDomains !== undefined) asked.trusted_domains = options.trustedDomains;
	return localRequestJson({ modelOptions: { 'agent-payload-cdr': asked } });
}

/** What the engine alone takes: the extension; a mounted pack's options are refused, never dropped. */
export function engineWeightExtension(file: SliceableFile, options: WeightFileOptions): string {
	if (options.allowedGlobals !== undefined || options.trustedDomains !== undefined) {
		throw new ValidationError(
			"allowedGlobals and trustedDomains are a mounted pack's options: the engine alone reads neither. Mount agent-payload-cdr and use its auditWeightFile().",
			{ code: 'invalid_request' }
		);
	}
	return extensionOf(file, options.extension);
}

function checkSliceable(file: SliceableFile): number {
	if (file === null || typeof file !== 'object' || typeof file.slice !== 'function') {
		throw new ValidationError('auditWeightFile() reads a File or a Blob: something with a size and slices of its own.', {
			code: 'invalid_request'
		});
	}
	if (!Number.isSafeInteger(file.size) || file.size < 0) {
		throw new ValidationError(`The file's size (${String(file.size)}) is not a whole number of bytes.`, { code: 'invalid_request' });
	}
	return file.size;
}

/** A model file's last answer from the gate, as the module wrote it, with what reading it took: before it is held. */
export interface RawWeightAudit {
	line: string;
	bytesRead: number;
	fileBytes: number;
	reads: number;
}

/**
 * Judge `file` from its slices: the gate runs over what is held and names the first stretch it needs that is not; that
 * stretch is read (`file.slice()`) and handed over, and the gate runs again, until it ran with every byte it asked
 * for. That run is the run a whole file would have had, read by read, so its verdict is the file's own. Exactly the
 * stretches asked for are read: a file's headers, never its tensors. Every round holds more bytes than the one before,
 * and the module holds at most 256 MiB of one file, so the loop ends. The last answer comes back as it was written.
 */
export async function auditSlices(
	file: SliceableFile,
	WindowOf: new (totalBytes: number) => WasmWindow,
	judge: (window: WasmWindow) => string
): Promise<RawWeightAudit> {
	const size = checkSliceable(file);
	let window: WasmWindow;
	try {
		window = new WindowOf(size);
	} catch (cause) {
		throw new ValidationError(`A file of ${size} bytes cannot be judged from slices: ${detail(cause)}`, { code: 'invalid_request' });
	}
	try {
		for (let reads = 0; ; reads += 1) {
			const line = judge(window);
			const answer = readPackAnswer(line, 'weight gate');
			if (isRecord(answer.report)) {
				return { line, bytesRead: window.bytes_held(), fileBytes: size, reads };
			}
			const need = isRecord(answer.need) ? answer.need : {};
			const offset = need.offset;
			const length = need.bytes;
			if (
				typeof offset !== 'number' ||
				typeof length !== 'number' ||
				!Number.isSafeInteger(offset) ||
				!Number.isSafeInteger(length) ||
				offset < 0 ||
				length < 1 ||
				offset + length > size
			) {
				throw new LocalRuntimeError(`The weight gate asked for no stretch of the file it could be given (${JSON.stringify(answer.need)}).`);
			}
			const before = window.bytes_held();
			let bytes: Uint8Array;
			try {
				bytes = new Uint8Array(await file.slice(offset, offset + length).arrayBuffer());
			} catch (cause) {
				throw new LocalRuntimeError(`Bytes ${offset} to ${offset + length} of the file could not be read: ${detail(cause)}`, { cause });
			}
			if (bytes.byteLength !== length) {
				throw new LocalRuntimeError(`Bytes ${offset} to ${offset + length} of the file read as ${bytes.byteLength}: the file changed while it was judged.`);
			}
			try {
				window.supply(offset, bytes);
			} catch (cause) {
				throw new LocalRuntimeError(`The weight gate holds no more of the file: ${detail(cause)}`, { cause });
			}
			if (window.bytes_held() <= before) {
				throw new LocalRuntimeError(`The weight gate asked again for bytes ${offset} to ${offset + length}, which it holds: nothing more can be read for it.`);
			}
		}
	} finally {
		window.free?.();
	}
}

/**
 * The gate's last answer read, its report held to its own digest and to the file judged: a report about a file of
 * another length than `fileBytes` (the page's own count) is about another file.
 */
export async function readWeightAudit(raw: RawWeightAudit, fileBytes: number): Promise<WeightAudit> {
	const answer = readPackAnswer(raw.line, 'weight gate');
	if (!isRecord(answer.report)) throw new LocalRuntimeError('The weight gate gave no report.');
	const report = await sealedReport(answer.report);
	const stated = isRecord(report.input) ? report.input.bytes : undefined;
	if (stated !== fileBytes) {
		throw new VerificationError(`The weights report is about a file of ${String(stated)} bytes, and the file judged has ${fileBytes}.`, {
			problems: ['input.bytes is not the length of the file judged'],
			codes: [ProblemCode.INPUT_MISMATCH]
		});
	}
	return { report, bytesRead: raw.bytesRead, fileBytes, reads: raw.reads };
}

/** One run of a pack that may hand something on, as the module wrote it: its line, and the document it handed on. */
export interface RawPayloadRun {
	/** `analyze`: the event; `redact`: the event, beside `handed`; `disarm`: `{"event", "sanitized_payload"}`. */
	kind: 'analyze' | 'redact' | 'disarm';
	line: string;
	handed: Uint8Array | null;
}

/** Run `instance` asked for what it hands on: doc-redact's `redact()`, agent-payload-cdr's `disarm()`, else `analyze()`. */
export function runPayload(instance: WasmMountedInstance, input: Uint8Array, requestJson: string): RawPayloadRun {
	if (typeof instance.redact === 'function') {
		const redacted = instance.redact(input, requestJson);
		try {
			const pdf = redacted.pdf();
			return { kind: 'redact', line: redacted.event, handed: pdf === undefined || pdf === null ? null : pdf };
		} finally {
			redacted.free?.();
		}
	}
	if (typeof instance.disarm === 'function') {
		return { kind: 'disarm', line: instance.disarm(input, requestJson), handed: null };
	}
	return { kind: 'analyze', line: instance.analyze(input, requestJson), handed: null };
}

/** A pack's run read as an answer with what it handed on, by the name its custody record binds it under: before it is held. */
export function readPayloadRun(raw: RawPayloadRun): LocalPayloadAnswer {
	if (raw.kind === 'analyze') {
		return { event: readPackAnswer(raw.line, 'Mounted.analyze()') as unknown as InferenceEvent, payload: null, output: 'json' };
	}
	if (raw.kind === 'redact') {
		const event = readPackAnswer(raw.line, 'Mounted.redact()');
		return {
			event: event as unknown as InferenceEvent,
			payload: raw.handed === null ? null : { name: 'redacted_pdf', bytes: raw.handed, filename: 'redacted.pdf', contentType: 'application/pdf' },
			output: 'both'
		};
	}
	const answer = readPackAnswer(raw.line, 'Mounted.disarm()');
	if (!isRecord(answer.event)) throw new LocalRuntimeError('WASM Mounted.disarm() did not return an event.');
	const text = answer.sanitized_payload;
	if (text !== null && typeof text !== 'string') throw new LocalRuntimeError('WASM Mounted.disarm() returned a payload that is no text.');
	return {
		event: answer.event as unknown as InferenceEvent,
		payload:
			text === null
				? null
				: { name: 'sanitized_payload', bytes: textEncoder.encode(text), filename: 'sanitized', contentType: sanitizedMediaType(answer.event) },
		output: 'both'
	};
}

/** Mount `bundle` under `bindings`: the module verifies, licenses and mounts it, or throws every reason it refuses. */
export function mountInstance(bindings: WasmCoreBindings, bundle: Uint8Array, options: MountPackOptions, bundleHash: string): WasmMountedInstance {
	const named = options.engineBundleHash ?? bundleHash;
	if (!SHA256_RE.test(named)) {
		// Every event names the engine it ran on by the SHA-256 of its .wasm file, and the engine runs nothing without it.
		throw new ValidationError(
			'Events name the engine they ran on by the SHA-256 of its .wasm file, and none is known: pass the .wasm file\'s bytes ' +
				'(wasmBytes) or its digest (wasmHash) where the runtime is initialized (WasmRuntime.init, BrowserPackWorker.init), ' +
				'or engineBundleHash to mount().',
			{ code: 'invalid_request' }
		);
	}
	const mountPayload = {
		license: options.license ?? null,
		now_unix: options.nowUnix ?? Math.floor(Date.now() / 1000),
		hostname: options.hostname !== undefined ? options.hostname : defaultHostname(),
		delivery_mode: options.deliveryMode ?? 'browser_wasm',
		engine_bundle: options.engineBundle ?? bindings.version(),
		engine_bundle_hash: named
	};
	try {
		return new bindings.Mounted(bundle, JSON.stringify(mountPayload));
	} catch (cause) {
		throw new LocalRuntimeError(`Failed to mount pack in WebAssembly runtime: ${detail(cause)}`, { cause });
	}
}

/** The pin of `listing` as the module wrote it, or a `ValidationError` naming why it pins none. */
export function pinListing(bindings: WasmCoreBindings, listing: Uint8Array | ArrayBuffer | string): string {
	if (typeof bindings.tool_pin !== 'function') {
		throw new ValidationError("toolPin() is agent-payload-cdr's bundle's; this one has none.", { code: 'invalid_request' });
	}
	const bytes = listingBytes(listing);
	try {
		return bindings.tool_pin(bytes);
	} catch (cause) {
		throw new ValidationError(detail(cause), { code: 'request_refused' });
	}
}

/**
 * A verified, mounted pack running inside the page's WebAssembly runtime. `analyze()` and `analyzePayload()` hand back
 * what the pack wrote: `MilliframeClient` (`runtime: 'browser_wasm'`, `localAdapter: pack`) holds it to its custody
 * record before it returns it. `redact()` and `disarm()` hold it themselves.
 */
export class MountedPack implements LocalAnalyzeAdapter {
	private instance: WasmMountedInstance | null;
	private readonly cachedModels: Record<string, string>;
	private readonly windowOf?: new (totalBytes: number) => WasmWindow;

	constructor(instance: WasmMountedInstance, windowOf?: new (totalBytes: number) => WasmWindow) {
		this.instance = instance;
		this.windowOf = windowOf;
		this.cachedModels = parseJsonObject(instance.models(), 'Mounted.models()') as Record<string, string>;
	}

	/** Whether `dispose()` has already freed the underlying WASM memory. */
	get isDisposed(): boolean {
		return this.instance === null;
	}

	private live(): WasmMountedInstance {
		if (!this.instance) {
			throw new LocalRuntimeError('MountedPack has already been disposed.');
		}
		return this.instance;
	}

	private label(): string {
		return Object.keys(this.cachedModels).join(', ') || 'the mounted pack';
	}

	/** Mounted pack versions (`model_id -> version`). */
	models(): Record<string, string> {
		return { ...this.cachedModels };
	}

	/** Optional trial notice banner line, or `null`. */
	trialNotice(): string | null {
		const notice = this.live().trial_notice();
		return typeof notice === 'string' && notice.length > 0 ? notice : null;
	}

	/** Analyze raw bytes locally with zero uploads and return the `InferenceEvent` the pack wrote (its record binds output json). */
	analyze(input: Uint8Array | ArrayBuffer, options: WasmAnalyzeOptions = {}): InferenceEvent {
		const raw = this.live().analyze(toUint8Array(input), localRequestJson(options));
		return readPackAnswer(raw, 'Mounted.analyze()') as unknown as InferenceEvent;
	}

	/**
	 * Run as `analyze()` does, with what the pack hands on beside the event, its custody record binding output both:
	 * doc-redact's redacted PDF (`redacted_pdf`), agent-payload-cdr's sanitized payload (`sanitized_payload`, `null` where
	 * the input passes as it came or nothing passes). A pack that hands nothing on runs as `analyze()` does.
	 */
	analyzePayload(input: Uint8Array | ArrayBuffer, options: WasmAnalyzeOptions = {}): LocalPayloadAnswer {
		return readPayloadRun(runPayload(this.live(), toUint8Array(input), localRequestJson(options)));
	}

	/**
	 * Redact one PDF with doc-redact, in this page: the event and the redacted PDF (`payload.bytes`; `null` where the
	 * pack refused the file and wrote nothing), held to the event's custody record before they are returned: its
	 * digests, the input read, the request sent and the PDF's SHA-256. Throws `VerificationError` where anything does
	 * not hold, `ValidationError` where the pack refused the request.
	 */
	async redact(input: Uint8Array | ArrayBuffer, options: WasmAnalyzeOptions = {}): Promise<Analysis> {
		if (typeof this.live().redact !== 'function') {
			throw new ValidationError(`redact() runs doc-redact; this bundle mounts ${this.label()}.`, { code: 'invalid_request' });
		}
		return analyzeLocally(this, toUint8Array(input), options, true, 'the browser pack');
	}

	/**
	 * Sanitize one agent payload with agent-payload-cdr, in this page: the event and the payload to hand on in its place
	 * (`payload.bytes`; `null` where the input passes as it came, verdict `ok`, or nothing passes, `block`), held to the
	 * event's custody record before they are returned. Throws `VerificationError` where anything does not hold.
	 */
	async disarm(payload: Uint8Array | ArrayBuffer | string, options: WasmAnalyzeOptions = {}): Promise<Analysis> {
		if (typeof this.live().disarm !== 'function') {
			throw new ValidationError(`disarm() runs agent-payload-cdr; this bundle mounts ${this.label()}.`, { code: 'invalid_request' });
		}
		const bytes = typeof payload === 'string' ? textEncoder.encode(payload) : toUint8Array(payload);
		return analyzeLocally(this, bytes, options, true, 'the browser pack');
	}

	/** doc-redact's mounted rulebook: its version, its rules and the exemption codes a region may cite. */
	rulebook(): Rulebook {
		const instance = this.live();
		if (typeof instance.rulebook !== 'function') {
			throw new ValidationError(`rulebook() is doc-redact's; this bundle mounts ${this.label()}.`, { code: 'invalid_request' });
		}
		return readRulebook(instance.rulebook());
	}

	/**
	 * Judge a model file of any size by agent-payload-cdr's mounted rulebook, reading only the stretches of it the gate
	 * asks for (`file.slice()`): a multi-gigabyte `.safetensors` or `.gguf` never enters memory. `extension`,
	 * `allowedGlobals` and `trustedDomains` are read as a request's options are. The report is held to its own digest.
	 */
	async auditWeightFile(file: SliceableFile, options: WeightFileOptions = {}): Promise<WeightAudit> {
		const instance = this.live();
		if (typeof instance.audit_window !== 'function' || this.windowOf === undefined) {
			throw new ValidationError(`auditWeightFile() runs agent-payload-cdr; this bundle mounts ${this.label()}.`, { code: 'invalid_request' });
		}
		const request = weightRequestJson(file, options);
		const audit = instance.audit_window.bind(instance);
		return readWeightAudit(await auditSlices(file, this.windowOf, (window) => audit(window, request)), file.size);
	}

	/** Release the underlying WebAssembly instance memory. */
	dispose(): void {
		if (this.instance) {
			try {
				this.instance.free?.();
			} finally {
				this.instance = null;
			}
		}
	}
}

/** High-level wrapper around the Milliframe WebAssembly bindings. */
export class WasmRuntime {
	private readonly bindings: WasmCoreBindings;
	private readonly bundleHash: string;

	private constructor(bindings: WasmCoreBindings, bundleHash: string) {
		this.bindings = bindings;
		this.bundleHash = bundleHash;
	}

	/**
	 * Initialize a `WasmRuntime` from loaded WebAssembly bindings. Glue built for the web is instantiated here, once:
	 * from `wasmBytes` where they are given, else from the `.wasm` file beside it (a second call does nothing).
	 */
	static async init(bindings: WasmCoreBindings, options: WasmRuntimeInitOptions = {}): Promise<WasmRuntime> {
		if (options.wasmHash !== undefined && !SHA256_RE.test(options.wasmHash)) {
			throw new ValidationError(`wasmHash ${JSON.stringify(options.wasmHash)} is not "sha256:" and 64 lowercase hex digits.`, {
				code: 'invalid_request'
			});
		}
		if (typeof bindings.default === 'function') {
			try {
				await bindings.default(options.wasmBytes !== undefined ? { module_or_path: options.wasmBytes } : undefined);
			} catch (cause) {
				throw new LocalRuntimeError(`The WebAssembly module could not be instantiated: ${detail(cause)}`, { cause });
			}
		}
		if (bindings.dev_keys() && !options.allowDevKeys) {
			throw new LocalRuntimeError(
				'Refusing to initialize a WebAssembly build compiled with development test keys. ' +
					'Use a production release build, or pass { allowDevKeys: true } explicitly for local testing.'
			);
		}
		let bundleHash = options.wasmHash ?? '';
		if (!bundleHash && options.wasmBytes !== undefined) {
			bundleHash = await sha256Bytes(options.wasmBytes);
		}
		return new WasmRuntime(bindings, bundleHash);
	}

	/** Runtime release identifier reported by the WASM module. */
	version(): string {
		return this.bindings.version();
	}

	/** True only for development test builds. */
	devKeys(): boolean {
		return this.bindings.dev_keys();
	}

	/** Computed or supplied `"sha256:<64-hex>"` hash of the `.wasm` binary. */
	engineBundleHash(): string {
		return this.bundleHash;
	}

	/** Verify a signed pack archive under the compiled keyring (and optionally its golden fixture). */
	verifyPack(bundle: Uint8Array | ArrayBuffer, options: { runGolden?: boolean } = {}): PackVerificationResult {
		const raw = this.bindings.verify_pack(toUint8Array(bundle), options.runGolden ?? true);
		const parsed = parseJsonObject(raw, 'verify_pack()');
		return {
			ok: parsed.ok === true,
			report: isRecord(parsed.report) ? parsed.report : undefined,
			problems: Array.isArray(parsed.problems) ? parsed.problems.map(String) : []
		};
	}

	/** Verify an offline browser license token against the compiled keyring, clock, and hostname. */
	verifyLicense(
		token: string,
		options: { nowUnix?: number; hostname?: string | null } = {}
	): LicenseVerificationResult {
		const nowUnix = options.nowUnix ?? Math.floor(Date.now() / 1000);
		const hostname = options.hostname !== undefined ? options.hostname : defaultHostname();
		const raw = this.bindings.verify_license(token, nowUnix, hostname);
		const parsed = parseJsonObject(raw, 'verify_license()');
		return {
			ok: parsed.ok === true,
			jti: typeof parsed.jti === 'string' ? parsed.jti : undefined,
			tier: typeof parsed.tier === 'string' ? parsed.tier : undefined,
			models: Array.isArray(parsed.models) ? parsed.models.map(String) : undefined,
			watermark: typeof parsed.watermark === 'boolean' ? parsed.watermark : undefined,
			max_clip_sec:
				typeof parsed.max_clip_sec === 'number' || parsed.max_clip_sec === null
					? parsed.max_clip_sec
					: undefined,
			exp: typeof parsed.exp === 'number' ? parsed.exp : undefined,
			terms: isRecord(parsed.terms) ? parsed.terms : undefined,
			problems: Array.isArray(parsed.problems) ? parsed.problems.map(String) : []
		};
	}

	/** Verify and mount a pack archive for zero-upload local analysis. */
	mount(bundle: Uint8Array | ArrayBuffer, options: MountPackOptions = {}): MountedPack {
		return new MountedPack(mountInstance(this.bindings, toUint8Array(bundle), options, this.bundleHash), this.bindings.Window);
	}

	/** doc-redact's bundle: the rulebook this build was written with (no pack needed). */
	rulebook(): Rulebook {
		if (typeof this.bindings.rulebook !== 'function') {
			throw new ValidationError("rulebook() is doc-redact's bundle's; this one has none.", { code: 'invalid_request' });
		}
		return readRulebook(this.bindings.rulebook());
	}

	/**
	 * agent-payload-cdr's bundle: the pin of a tool listing (a `tools/list` response, its result alone `{"tools": [...]}`
	 * or the list of definitions), read as strictly as a payload is and pinned as it came, so pass the bytes or the text
	 * it came in. The pin is held to its own set digest before it is returned. Throws `ValidationError` where the listing
	 * is not read, names no tools or is one no pin can hold.
	 */
	async toolPin(listing: Uint8Array | ArrayBuffer | string): Promise<ToolPin> {
		return readToolPin(pinListing(this.bindings, listing));
	}

	/**
	 * agent-payload-cdr's bundle, with no pack: judge a model file of any size by the engine's own rules, reading only
	 * the stretches the gate asks for (`file.slice()`). A mounted pack's rulebook judges it with
	 * `MountedPack.auditWeightFile()`, which also takes `allowedGlobals` and `trustedDomains`.
	 */
	async auditWeightFile(file: SliceableFile, options: WeightFileOptions = {}): Promise<WeightAudit> {
		const WindowOf = this.bindings.Window;
		if (typeof WindowOf !== 'function') {
			throw new ValidationError("auditWeightFile() is agent-payload-cdr's bundle's; this one has none.", { code: 'invalid_request' });
		}
		const extension = engineWeightExtension(file, options);
		return readWeightAudit(await auditSlices(file, WindowOf, (window) => window.audit(extension)), file.size);
	}
}
