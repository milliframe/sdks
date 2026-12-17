/**
 * Milliframe's WebAssembly packs in a Web Worker, so the page stays responsive while a pack redacts a PDF, sanitizes an
 * agent payload or judges a model file. The worker runs the pack and hands back what it wrote, as it wrote it; the page
 * reads it and holds it to its custody record before anything of it is used, as it would a pack mounted in the page.
 *
 * In the worker, beside the bundle's glue:
 *
 *     import * as glue from './engine/mf_pdf_redact.js';
 *     import { servePackWorker } from 'milliframe/browser';
 *     servePackWorker(self, { bindings: glue });
 *
 * In the page:
 *
 *     const worker = new BrowserPackWorker(new Worker(new URL('./pack-worker.js', import.meta.url), { type: 'module' }));
 *     await worker.init({ wasmBytes }); // the .wasm file's bytes: events name their engine by its SHA-256
 *     await worker.mount(packBytes, { license });
 *     const { event, payload } = await worker.redact(pdfBytes, { modelOptions: { 'doc-redact': { rules: 'all' } } });
 *
 * Bytes sent to the worker are copied once, so the page's own stay as they were; what the worker hands back is moved,
 * never copied. A file judged from its slices goes as its handle (`File`, `Blob`): only the stretches the gate asks for
 * are ever read, and in the worker.
 */

import { LocalRuntimeError, MilliframeError, ValidationError, VerificationError } from '../errors.js';
import { analyzeLocally, localRequestJson } from '../local.js';
import type { Analysis, InferenceEvent, LocalAnalyzeAdapter, LocalPayloadAnswer, LocalRunOptions } from '../types.js';
import { toUint8Array } from '../verification.js';
import {
	type MountPackOptions,
	type RawPayloadRun,
	type RawWeightAudit,
	type Rulebook,
	type SliceableFile,
	type ToolPin,
	type WasmCoreBindings,
	type WasmMountedInstance,
	type WasmRuntimeInitOptions,
	type WeightAudit,
	type WeightFileOptions,
	WasmRuntime,
	auditSlices,
	engineWeightExtension,
	mountInstance,
	pinListing,
	readPackAnswer,
	readPayloadRun,
	readRulebook,
	readToolPin,
	readWeightAudit,
	runPayload,
	weightRequestJson
} from './wasm.js';

export interface BrowserCapabilities {
	/** WebAssembly runs here: what every Milliframe pack bundle needs. */
	webAssembly: boolean;
	/** A Web Worker can be started here: what `BrowserPackWorker` runs a pack in. */
	workers: boolean;
	webgpu: boolean;
	webgpuFp16: boolean;
	wasmSimd: boolean;
	sharedArrayBuffer: boolean;
	offscreenCanvas: boolean;
	webCodecs: boolean;
	opfs: boolean;
}

// Minimal valid WebAssembly module exercising one v128 SIMD opcode (v128.const).
const WASM_SIMD_PROBE = new Uint8Array([
	0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00, 0x01, 0x05, 0x01, 0x60, 0x00, 0x01, 0x7b, 0x03,
	0x02, 0x01, 0x00, 0x0a, 0x16, 0x01, 0x14, 0x00, 0xfd, 0x0c, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
	0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x0b
]);

/** Probe what this runtime offers: whether Milliframe's WebAssembly packs run here, in a worker too, and its other features. */
export async function detectBrowserCapabilities(): Promise<BrowserCapabilities> {
	const g = globalThis as {
		WebAssembly?: typeof WebAssembly;
		Worker?: unknown;
		SharedArrayBuffer?: unknown;
		OffscreenCanvas?: unknown;
		VideoDecoder?: unknown;
		navigator?: {
			gpu?: { requestAdapter?: () => Promise<{ features?: { has?: (f: string) => boolean } } | null> };
			storage?: { getDirectory?: unknown };
		};
	};

	const webAssembly = typeof g.WebAssembly?.instantiate === 'function';
	let wasmSimd = false;
	if (typeof g.WebAssembly?.validate === 'function') {
		try {
			wasmSimd = g.WebAssembly.validate(WASM_SIMD_PROBE);
		} catch {
			wasmSimd = false;
		}
	}

	let webgpu = false;
	let webgpuFp16 = false;
	if (typeof g.navigator?.gpu?.requestAdapter === 'function') {
		try {
			const adapter = await g.navigator.gpu.requestAdapter();
			if (adapter) {
				webgpu = true;
				webgpuFp16 = Boolean(adapter.features?.has?.('shader-f16'));
			}
		} catch {
			webgpu = false;
			webgpuFp16 = false;
		}
	}

	return {
		webAssembly,
		workers: typeof g.Worker === 'function',
		webgpu,
		webgpuFp16,
		wasmSimd,
		sharedArrayBuffer: typeof g.SharedArrayBuffer !== 'undefined',
		offscreenCanvas: typeof g.OffscreenCanvas !== 'undefined',
		webCodecs: typeof g.VideoDecoder !== 'undefined',
		opfs: typeof g.navigator?.storage?.getDirectory === 'function'
	};
}

/**
 * Either end of a pack worker's channel: a `Worker` in the page, the worker's own `self`, or a `MessagePort`. A port is
 * started once it is listened to.
 */
export interface PackWorkerPort {
	postMessage(message: unknown, transfer?: Transferable[]): void;
	addEventListener(type: 'message' | 'messageerror' | 'error', listener: (event: { data?: unknown; message?: string }) => void): void;
	removeEventListener(type: 'message' | 'messageerror' | 'error', listener: (event: { data?: unknown; message?: string }) => void): void;
	start?: () => void;
	terminate?: () => void;
}

/** What a bundle in the worker can run, as it says once it is mounted: which of a pack worker's calls it answers. */
export interface PackWorkerAbilities {
	redact: boolean;
	disarm: boolean;
	rulebook: boolean;
	auditWindow: boolean;
	toolPin: boolean;
	engineRulebook: boolean;
	engineWindow: boolean;
}

/** What a pack worker says once its bundle is instantiated. */
export interface PackWorkerInfo {
	version: string;
	devKeys: boolean;
	engineBundleHash: string;
}

/** A request to a pack worker; its answer carries the same `id`. Bytes travel as transferred `ArrayBuffer`s. */
type PackRequest =
	| { id: number; kind: 'init'; wasmBytes?: ArrayBuffer; wasmHash?: string }
	| { id: number; kind: 'mount'; bundle: ArrayBuffer; license?: string | null; nowUnix?: number; hostname?: string | null }
	| { id: number; kind: 'analyze' | 'analyze_payload'; input: ArrayBuffer; request: string }
	| { id: number; kind: 'rulebook'; mounted: boolean }
	| { id: number; kind: 'tool_pin'; listing: ArrayBuffer }
	| { id: number; kind: 'audit_weight_file'; file: SliceableFile; extension: string; request: string | null }
	| { id: number; kind: 'dispose' };

/** A request before it is given its `id`, kind by kind. */
type PackCall = PackRequest extends infer Each ? (Each extends PackRequest ? Omit<Each, 'id'> : never) : never;

/** An error as it crosses the channel: its kind, and what it carried. */
interface CarriedError {
	name: string;
	message: string;
	code?: string;
	reasons?: string[];
	problems?: string[];
	codes?: string[];
}

type PackReply = { id: number; ok: true; result: unknown } | { id: number; ok: false; error: CarriedError };

/** The marker every message of a pack worker carries, so another message on the same port is left alone. */
const CHANNEL = 'milliframe.pack-worker.v1';

function carried(error: unknown): CarriedError {
	if (error instanceof ValidationError) {
		return { name: 'ValidationError', message: error.message, code: error.code, reasons: [...error.reasons] };
	}
	if (error instanceof VerificationError) {
		return { name: 'VerificationError', message: error.message, problems: [...error.problems], codes: [...error.codes] };
	}
	if (error instanceof LocalRuntimeError) return { name: 'LocalRuntimeError', message: error.message };
	return { name: 'Error', message: error instanceof Error ? error.message : String(error) };
}

function rethrown(error: CarriedError): MilliframeError {
	if (error.name === 'ValidationError') return new ValidationError(error.message, { code: error.code, reasons: error.reasons });
	if (error.name === 'VerificationError') return new VerificationError(error.message, { problems: error.problems, codes: error.codes });
	if (error.name === 'LocalRuntimeError') return new LocalRuntimeError(error.message);
	return new LocalRuntimeError(`The pack worker failed: ${error.message}`);
}

/** Bytes that move: the buffer itself where the view is all of it, a copy of the view's own bytes otherwise. */
function movable(bytes: Uint8Array): ArrayBuffer {
	return bytes.byteOffset === 0 && bytes.byteLength === bytes.buffer.byteLength && bytes.buffer instanceof ArrayBuffer
		? bytes.buffer
		: (bytes.slice().buffer as ArrayBuffer);
}

/** A copy of `data` in a buffer of its own: what is sent to the worker, so that the page's own bytes stay as they were. */
function copied(data: Uint8Array | ArrayBuffer): ArrayBuffer {
	return toUint8Array(data).slice().buffer as ArrayBuffer;
}

/** How a pack worker serves its bundle: the glue, imported in the worker, and whether a development build may run. */
export interface PackWorkerHostOptions {
	bindings: WasmCoreBindings;
	/** Let a development build that trusts the selftest keys run (default `false`); the page cannot ask for it. */
	allowDevKeys?: boolean;
}

/**
 * Serve a pack worker's requests on `port` (the worker's `self`): instantiate the bundle, mount a pack, run it, judge
 * a model file from its slices. One pack is mounted at a time; mounting another frees the one before. What the bundle
 * writes goes back as it was written, for the page to read and hold. Returns a function that stops serving.
 */
export function servePackWorker(port: PackWorkerPort, options: PackWorkerHostOptions): () => void {
	const { bindings } = options;
	// The bundle's instantiation, once, shared by every request that needs it (requests run side by side): a request
	// that comes before init() starts it with no digest, and init() starts it again with one. One that fails is
	// forgotten, so that the next request tries again.
	let starting: Promise<WasmRuntime> | null = null;
	let instance: WasmMountedInstance | null = null;
	const begin = (init: WasmRuntimeInitOptions): Promise<WasmRuntime> => {
		const begun = WasmRuntime.init(bindings, { ...init, allowDevKeys: options.allowDevKeys });
		starting = begun;
		begun.catch(() => {
			if (starting === begun) starting = null;
		});
		return begun;
	};
	const mounted = (): WasmMountedInstance => {
		if (instance === null) throw new LocalRuntimeError('No pack is mounted in this worker: mount() one first.');
		return instance;
	};
	const started = (): Promise<WasmRuntime> => starting ?? begin({});
	const abilities = (): PackWorkerAbilities => ({
		redact: typeof instance?.redact === 'function',
		disarm: typeof instance?.disarm === 'function',
		rulebook: typeof instance?.rulebook === 'function',
		auditWindow: typeof instance?.audit_window === 'function' && typeof bindings.Window === 'function',
		toolPin: typeof bindings.tool_pin === 'function',
		engineRulebook: typeof bindings.rulebook === 'function',
		engineWindow: typeof bindings.Window === 'function'
	});

	const answer = async (request: PackRequest): Promise<{ result: unknown; transfer: Transferable[] }> => {
		switch (request.kind) {
			case 'init': {
				// Before a pack is mounted, init() may come at any time: after a mount() that instantiated the bundle with no
				// digest to name it by, say. The glue instantiates its module once whatever comes after.
				if (instance !== null) throw new LocalRuntimeError('init() comes before mount(): a pack is mounted in this worker already.');
				const runtime = await begin({ wasmBytes: request.wasmBytes, wasmHash: request.wasmHash });
				const info: PackWorkerInfo = { version: runtime.version(), devKeys: runtime.devKeys(), engineBundleHash: runtime.engineBundleHash() };
				return { result: info, transfer: [] };
			}
			case 'mount': {
				const ready = await started();
				const asked = { license: request.license, nowUnix: request.nowUnix, hostname: request.hostname };
				const next = mountInstance(bindings, new Uint8Array(request.bundle), asked, ready.engineBundleHash());
				instance?.free?.();
				instance = next;
				const notice = next.trial_notice();
				return { result: { models: next.models(), trialNotice: typeof notice === 'string' && notice ? notice : null, abilities: abilities() }, transfer: [] };
			}
			case 'analyze':
				return { result: mounted().analyze(new Uint8Array(request.input), request.request), transfer: [] };
			case 'analyze_payload': {
				const run = runPayload(mounted(), new Uint8Array(request.input), request.request);
				const handed = run.handed === null ? null : movable(run.handed);
				return { result: { kind: run.kind, line: run.line, handed }, transfer: handed === null ? [] : [handed] };
			}
			case 'rulebook': {
				if (request.mounted) {
					const pack = mounted();
					if (typeof pack.rulebook !== 'function') throw new ValidationError("rulebook() is doc-redact's; this worker mounts another pack.", { code: 'invalid_request' });
					return { result: pack.rulebook(), transfer: [] };
				}
				await started();
				if (typeof bindings.rulebook !== 'function') throw new ValidationError("rulebook() is doc-redact's bundle's; this one has none.", { code: 'invalid_request' });
				return { result: bindings.rulebook(), transfer: [] };
			}
			case 'tool_pin':
				await started();
				return { result: pinListing(bindings, new Uint8Array(request.listing)), transfer: [] };
			case 'audit_weight_file': {
				await started();
				const WindowOf = bindings.Window;
				if (typeof WindowOf !== 'function') throw new ValidationError("auditWeightFile() is agent-payload-cdr's bundle's; this one has none.", { code: 'invalid_request' });
				let raw: RawWeightAudit;
				if (request.request === null) {
					raw = await auditSlices(request.file, WindowOf, (window) => window.audit(request.extension));
				} else {
					const pack = mounted();
					if (typeof pack.audit_window !== 'function') throw new ValidationError('auditWeightFile() runs agent-payload-cdr; this worker mounts another pack.', { code: 'invalid_request' });
					const asked = request.request;
					raw = await auditSlices(request.file, WindowOf, (window) => pack.audit_window!(window, asked));
				}
				return { result: raw, transfer: [] };
			}
			case 'dispose':
				instance?.free?.();
				instance = null;
				return { result: true, transfer: [] };
			default: {
				// A page and a worker of two builds: said, so that the request ends at once and not at its time limit.
				const unknown: never = request;
				throw new LocalRuntimeError(`This pack worker does not answer ${JSON.stringify((unknown as { kind?: unknown }).kind)}: the page and the worker are of two builds.`);
			}
		}
	};

	const listener = (event: { data?: unknown }): void => {
		const message = event.data as { channel?: unknown; request?: PackRequest } | undefined;
		if (message?.channel !== CHANNEL || message.request === undefined || typeof message.request.id !== 'number') return;
		const { request } = message;
		answer(request).then(
			({ result, transfer }) => port.postMessage({ channel: CHANNEL, reply: { id: request.id, ok: true, result } satisfies PackReply }, transfer),
			(error: unknown) => port.postMessage({ channel: CHANNEL, reply: { id: request.id, ok: false, error: carried(error) } satisfies PackReply })
		);
	};
	port.addEventListener('message', listener);
	port.start?.();
	return () => port.removeEventListener('message', listener);
}

export interface BrowserPackWorkerOptions {
	/** The longest one request may take, in milliseconds (default 300000); `0` for no limit. */
	timeoutMs?: number;
}

/**
 * A pack running in a Web Worker, seen from the page. It is a local adapter: `new MilliframeClient({ runtime:
 * 'browser_wasm', localAdapter: worker })` runs `analyze()` there, the payload too, and holds every answer to its
 * custody record here. `redact()`, `disarm()`, `toolPin()` and `auditWeightFile()` hold theirs themselves.
 */
export class BrowserPackWorker implements LocalAnalyzeAdapter {
	private readonly port: PackWorkerPort;
	private readonly timeoutMs: number;
	private readonly pending = new Map<number, { resolve: (value: unknown) => void; reject: (reason: Error) => void; timer?: ReturnType<typeof setTimeout> }>();
	private counter = 0;
	private disposed = false;
	private mountedModels: Record<string, string> = {};
	private notice: string | null = null;
	private can: PackWorkerAbilities | null = null;

	private readonly onMessage = (event: { data?: unknown }): void => {
		const message = event.data as { channel?: unknown; reply?: PackReply } | undefined;
		if (message?.channel !== CHANNEL || message.reply === undefined) return;
		const reply = message.reply;
		const entry = this.pending.get(reply.id);
		if (entry === undefined) return;
		this.pending.delete(reply.id);
		if (entry.timer !== undefined) clearTimeout(entry.timer);
		if (reply.ok) entry.resolve(reply.result);
		else entry.reject(rethrown(reply.error));
	};

	private readonly onFailure = (event: { message?: string }): void => {
		this.failAll(new LocalRuntimeError(`The pack worker stopped: ${event.message ?? 'it failed, or sent what could not be read'}.`));
	};

	constructor(port: PackWorkerPort, options: BrowserPackWorkerOptions = {}) {
		const timeoutMs = options.timeoutMs ?? 300_000;
		if (typeof timeoutMs !== 'number' || !Number.isFinite(timeoutMs) || timeoutMs < 0) {
			throw new ValidationError('timeoutMs must be a number of milliseconds, 0 for no limit.', { code: 'invalid_request' });
		}
		this.port = port;
		this.timeoutMs = timeoutMs;
		this.port.addEventListener('message', this.onMessage);
		this.port.addEventListener('messageerror', this.onFailure);
		this.port.addEventListener('error', this.onFailure);
		this.port.start?.();
	}

	private failAll(error: Error): void {
		for (const [id, entry] of this.pending) {
			if (entry.timer !== undefined) clearTimeout(entry.timer);
			entry.reject(error);
			this.pending.delete(id);
		}
	}

	private call<T>(request: PackCall, transfer: Transferable[] = [], timeoutMs = this.timeoutMs): Promise<T> {
		if (this.disposed) return Promise.reject(new LocalRuntimeError('This BrowserPackWorker has been disposed.'));
		this.counter += 1;
		const id = this.counter;
		return new Promise<T>((resolve, reject) => {
			const entry: { resolve: (value: unknown) => void; reject: (reason: Error) => void; timer?: ReturnType<typeof setTimeout> } = {
				resolve: resolve as (value: unknown) => void,
				reject
			};
			if (timeoutMs > 0) {
				entry.timer = setTimeout(() => {
					this.pending.delete(id);
					reject(new LocalRuntimeError(`The pack worker gave no answer to ${request.kind} within ${timeoutMs} ms: dispose() it to stop what it runs.`));
				}, timeoutMs);
			}
			this.pending.set(id, entry);
			try {
				this.port.postMessage({ channel: CHANNEL, request: { ...request, id } }, transfer);
			} catch (cause) {
				this.pending.delete(id);
				if (entry.timer !== undefined) clearTimeout(entry.timer);
				reject(new LocalRuntimeError(`The request could not be sent to the pack worker: ${cause instanceof Error ? cause.message : String(cause)}`, { cause }));
			}
		});
	}

	private able(what: keyof PackWorkerAbilities, call: string, pack: string): void {
		if (this.can === null) throw new LocalRuntimeError('No pack is mounted in this worker: mount() one first.');
		if (!this.can[what]) {
			const mounts = Object.keys(this.mountedModels).join(', ') || 'another pack';
			throw new ValidationError(`${call} runs ${pack}; this worker mounts ${mounts}.`, { code: 'invalid_request' });
		}
	}

	/**
	 * Instantiate the worker's bundle from `wasmBytes` (copied), whose SHA-256 the events then name as their engine's
	 * (`engine_bundle_hash`), or say that digest (`wasmHash`). Call it before `mount()`, which refuses to mount without
	 * that digest. `toolPin()`, `rulebook({ mounted: false })` and `auditWeightFile(..., { engine: true })` need no pack
	 * and no digest: before `init()` they instantiate the bundle from the `.wasm` file beside its glue.
	 */
	async init(options: { wasmBytes?: Uint8Array | ArrayBuffer; wasmHash?: string } = {}): Promise<PackWorkerInfo> {
		const wasmBytes = options.wasmBytes === undefined ? undefined : copied(options.wasmBytes);
		return this.call<PackWorkerInfo>({ kind: 'init', wasmBytes, wasmHash: options.wasmHash }, wasmBytes === undefined ? [] : [wasmBytes]);
	}

	/** Verify, license and mount a pack in the worker (the one before is freed): the packs it mounts, by version. */
	async mount(bundle: Uint8Array | ArrayBuffer, options: Omit<MountPackOptions, 'deliveryMode' | 'engineBundle' | 'engineBundleHash'> = {}): Promise<Record<string, string>> {
		const bytes = copied(bundle);
		const answer = await this.call<{ models: string; trialNotice: string | null; abilities: PackWorkerAbilities }>(
			{ kind: 'mount', bundle: bytes, license: options.license, nowUnix: options.nowUnix, hostname: options.hostname },
			[bytes]
		);
		const models = readPackAnswer(answer.models, 'Mounted.models()');
		this.mountedModels = Object.fromEntries(Object.entries(models).map(([name, version]) => [name, String(version)]));
		this.notice = answer.trialNotice;
		this.can = answer.abilities;
		return { ...this.mountedModels };
	}

	/** The mounted pack, by version (empty before `mount()`). */
	models(): Record<string, string> {
		return { ...this.mountedModels };
	}

	/** The mounted pack's trial notice, or `null`. */
	trialNotice(): string | null {
		return this.notice;
	}

	/** The event the pack wrote, as it wrote it: `MilliframeClient` holds it to its record. */
	async analyze(input: Uint8Array | ArrayBuffer, options: LocalRunOptions = {}): Promise<InferenceEvent> {
		const request = localRequestJson(options);
		const bytes = copied(input);
		const line = await this.call<string>({ kind: 'analyze', input: bytes, request }, [bytes]);
		return readPackAnswer(line, 'Mounted.analyze()') as unknown as InferenceEvent;
	}

	/** The event and what the pack handed on, as it wrote them: `MilliframeClient` holds them to the event's record. */
	async analyzePayload(input: Uint8Array | ArrayBuffer, options: LocalRunOptions = {}): Promise<LocalPayloadAnswer> {
		const request = localRequestJson(options);
		const bytes = copied(input);
		const raw = await this.call<{ kind: RawPayloadRun['kind']; line: string; handed: ArrayBuffer | null }>(
			{ kind: 'analyze_payload', input: bytes, request },
			[bytes]
		);
		return readPayloadRun({ kind: raw.kind, line: raw.line, handed: raw.handed === null ? null : new Uint8Array(raw.handed) });
	}

	/** doc-redact in the worker: the event and the redacted PDF, held here to the event's custody record (see `MountedPack.redact`). */
	async redact(input: Uint8Array | ArrayBuffer, options: LocalRunOptions = {}): Promise<Analysis> {
		this.able('redact', 'redact()', 'doc-redact');
		return analyzeLocally(this, toUint8Array(input), options, true, 'the pack worker');
	}

	/** agent-payload-cdr in the worker: the event and the payload to hand on, held here to the event's record (see `MountedPack.disarm`). */
	async disarm(payload: Uint8Array | ArrayBuffer | string, options: LocalRunOptions = {}): Promise<Analysis> {
		this.able('disarm', 'disarm()', 'agent-payload-cdr');
		const bytes = typeof payload === 'string' ? new TextEncoder().encode(payload) : toUint8Array(payload);
		return analyzeLocally(this, bytes, options, true, 'the pack worker');
	}

	/** doc-redact's rulebook: the mounted pack's, or with `{ mounted: false }` the one the bundle was written with. */
	async rulebook(options: { mounted?: boolean } = {}): Promise<Rulebook> {
		const fromPack = options.mounted ?? true;
		if (fromPack) this.able('rulebook', 'rulebook()', 'doc-redact');
		return readRulebook(await this.call<string>({ kind: 'rulebook', mounted: fromPack }));
	}

	/** agent-payload-cdr's bundle: the pin of a tool listing, held here to its own set digest (see `WasmRuntime.toolPin`). */
	async toolPin(listing: Uint8Array | ArrayBuffer | string): Promise<ToolPin> {
		const bytes = copied(typeof listing === 'string' ? new TextEncoder().encode(listing) : listing);
		return readToolPin(await this.call<string>({ kind: 'tool_pin', listing: bytes }, [bytes]));
	}

	/**
	 * Judge a model file of any size in the worker, from the stretches of it the gate asks for, by the mounted
	 * agent-payload-cdr pack's rulebook, or with `{ engine: true }` by the engine's own (no pack needed). The file goes
	 * as its handle; its report is held here to its own digest.
	 */
	async auditWeightFile(file: SliceableFile, options: WeightFileOptions & { engine?: boolean } = {}): Promise<WeightAudit> {
		const { engine, ...asked } = options;
		let request: string | null = null;
		let extension = '';
		if (engine) {
			extension = engineWeightExtension(file, asked);
		} else {
			this.able('auditWindow', 'auditWeightFile()', 'agent-payload-cdr');
			request = weightRequestJson(file, asked);
		}
		const raw = await this.call<RawWeightAudit>({ kind: 'audit_weight_file', file, extension, request });
		return readWeightAudit(raw, file.size);
	}

	/** Free the worker's pack, stop listening and end the worker. */
	async dispose(): Promise<void> {
		if (this.disposed) return;
		try {
			await this.call<boolean>({ kind: 'dispose' }, [], 5_000);
		} catch {
			// The worker may already be gone: it is ended below all the same.
		} finally {
			this.disposed = true;
			this.port.removeEventListener('message', this.onMessage);
			this.port.removeEventListener('messageerror', this.onFailure);
			this.port.removeEventListener('error', this.onFailure);
			this.failAll(new LocalRuntimeError('This BrowserPackWorker was disposed while a request was in flight.'));
			this.port.terminate?.();
		}
	}
}
