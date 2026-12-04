/**
 * Zero-dependency Web Worker protocol and browser edge execution seam.
 *
 * Ready to host caller-supplied ONNX WebAssembly SIMD (int8) or WebGPU (fp16)
 * inference providers (such as `onnxruntime-web`) inside a Web Worker without
 * bundling heavy runtime dependencies into core `milliframe`.
 */

import { LocalRuntimeError, ValidationError } from '../errors.js';
import type { AnalysisMode, InferenceEvent, ModelOptionsMap } from '../types.js';
import { toArrayBuffer } from '../verification.js';

export type BrowserExecutionBackend = 'webgpu_fp16' | 'wasm_int8' | 'custom';

export interface BrowserModelProfile {
	id: string;
	backend: BrowserExecutionBackend;
	inputWidth: number;
	inputHeight: number;
	precision: 'fp16' | 'int8';
	description: string;
}

/** Standard browser inference profiles matching Milliframe edge vision models. */
export const BROWSER_MODEL_PROFILES: Readonly<Record<'wasm_fast' | 'webgpu_hd', BrowserModelProfile>> = {
	wasm_fast: {
		id: 'pii-video-nano-wasm',
		backend: 'wasm_int8',
		inputWidth: 640,
		inputHeight: 384,
		precision: 'int8',
		description: 'Compact quantized WebAssembly SIMD profile (640x384) for universal browser fallback.'
	},
	webgpu_hd: {
		id: 'pii-video-nano-webgpu',
		backend: 'webgpu_fp16',
		inputWidth: 640,
		inputHeight: 640,
		precision: 'fp16',
		description: 'Half-precision WebGPU profile for hardware-accelerated browser inference.'
	}
};

export interface BrowserCapabilities {
	webgpu: boolean;
	webgpuFp16: boolean;
	wasmSimd: boolean;
	sharedArrayBuffer: boolean;
	offscreenCanvas: boolean;
	webCodecs: boolean;
	opfs: boolean;
	recommendedBackend: BrowserExecutionBackend | 'unsupported';
}

// Minimal valid WebAssembly module exercising one v128 SIMD opcode (v128.const).
const WASM_SIMD_PROBE = new Uint8Array([
	0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00, 0x01, 0x05, 0x01, 0x60, 0x00, 0x01, 0x7b, 0x03,
	0x02, 0x01, 0x00, 0x0a, 0x16, 0x01, 0x14, 0x00, 0xfd, 0x0c, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
	0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x0b
]);

/** Probe browser runtime features and recommend the best zero-upload execution backend. */
export async function detectBrowserCapabilities(): Promise<BrowserCapabilities> {
	const g = globalThis as {
		WebAssembly?: typeof WebAssembly;
		SharedArrayBuffer?: unknown;
		OffscreenCanvas?: unknown;
		VideoDecoder?: unknown;
		navigator?: {
			gpu?: { requestAdapter?: () => Promise<{ features?: { has?: (f: string) => boolean } } | null> };
			storage?: { getDirectory?: unknown };
		};
	};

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

	const sharedArrayBuffer = typeof g.SharedArrayBuffer !== 'undefined';
	const offscreenCanvas = typeof g.OffscreenCanvas !== 'undefined';
	const webCodecs = typeof g.VideoDecoder !== 'undefined';
	const opfs = typeof g.navigator?.storage?.getDirectory === 'function';

	const recommendedBackend: BrowserCapabilities['recommendedBackend'] = webgpuFp16
		? 'webgpu_fp16'
		: wasmSimd
			? 'wasm_int8'
			: 'unsupported';

	return {
		webgpu,
		webgpuFp16,
		wasmSimd,
		sharedArrayBuffer,
		offscreenCanvas,
		webCodecs,
		opfs,
		recommendedBackend
	};
}

export interface FrameInput {
	/** RGBA8 pixel buffer (`width * height * 4` bytes). */
	rgba: Uint8Array;
	width: number;
	height: number;
	ptsMs: number;
}

export interface DetectionBox {
	/** Normalized [x1, y1, x2, y2] in [0, 1]. */
	bbox: [number, number, number, number];
	label: string;
	confidence: number;
	trackId?: number;
}

export interface FrameResult {
	ptsMs: number;
	runtimeMs: number;
	detections: DetectionBox[];
	maskedRgba?: Uint8Array;
}

/**
 * Pluggable inference provider seam (e.g. a thin adapter around `onnxruntime-web`)
 * that runs inside a Web Worker without adding runtime dependencies to `milliframe`.
 */
export interface BrowserExecutionProvider {
	readonly backend: BrowserExecutionBackend;
	load(modelBytes: Uint8Array, options?: { inputWidth?: number; inputHeight?: number }): Promise<void>;
	runFrame(frame: FrameInput, options?: { modelOptions?: ModelOptionsMap }): Promise<FrameResult>;
	dispose(): Promise<void> | void;
}

export interface WorkerInitPayload {
	backend?: BrowserExecutionBackend;
	modelId: string;
	modelUrl?: string;
	modelBytes?: ArrayBuffer;
	expectedSha256?: string;
	inputWidth?: number;
	inputHeight?: number;
	license?: string | null;
}

export interface WorkerStatusPayload {
	ready: boolean;
	backend?: BrowserExecutionBackend;
	modelId?: string;
	models?: Record<string, string>;
}

export type WorkerRequestBody =
	| { type: 'init'; payload: WorkerInitPayload }
	| { type: 'status' }
	| {
			type: 'analyze_document';
			payload: {
				bytes: ArrayBuffer;
				models?: string[];
				modelOptions?: ModelOptionsMap;
				mode?: AnalysisMode;
				sessionId?: string;
			};
	  }
	| {
			type: 'process_frame';
			payload: {
				rgba: ArrayBuffer;
				width: number;
				height: number;
				ptsMs: number;
				modelOptions?: ModelOptionsMap;
			};
	  }
	| { type: 'dispose' };

export type WorkerRequest = WorkerRequestBody & { id: string };

export type WorkerResponse =
	| { id: string; ok: true; result: unknown }
	| { id: string; ok: false; error: { code: string; message: string } };

/** Minimal Web Worker / MessagePort transport abstraction for zero-dependency RPC. */
export interface WorkerMessagePortLike {
	postMessage(message: unknown, transfer?: Transferable[]): void;
	addEventListener(type: 'message' | 'error', listener: (event: { data?: unknown; message?: string }) => void): void;
	removeEventListener(
		type: 'message' | 'error',
		listener: (event: { data?: unknown; message?: string }) => void
	): void;
	terminate?: () => void;
}

/** Main-thread client communicating with a Milliframe redaction/analysis Web Worker. */
export class BrowserRedactorWorker {
	private readonly port: WorkerMessagePortLike;
	private readonly defaultTimeoutMs: number;
	private readonly pending = new Map<
		string,
		{
			resolve: (value: unknown) => void;
			reject: (reason: Error) => void;
			timer: ReturnType<typeof setTimeout>;
		}
	>();
	private counter = 0;
	private disposed = false;

	private readonly onMessage = (event: { data?: unknown }): void => {
		const msg = event.data as WorkerResponse | undefined;
		if (!msg || typeof msg !== 'object' || typeof msg.id !== 'string') return;
		const entry = this.pending.get(msg.id);
		if (!entry) return;
		this.pending.delete(msg.id);
		clearTimeout(entry.timer);
		if (msg.ok) {
			entry.resolve(msg.result);
		} else {
			const code = msg.error?.code ?? 'worker_error';
			const text = msg.error?.message ?? 'Worker request failed.';
			entry.reject(new LocalRuntimeError(`Worker error (${code}): ${text}`));
		}
	};

	private readonly onError = (event: { message?: string }): void => {
		const err = new LocalRuntimeError(`Worker crashed: ${event.message ?? 'unknown error'}`);
		for (const [id, entry] of this.pending.entries()) {
			clearTimeout(entry.timer);
			entry.reject(err);
			this.pending.delete(id);
		}
	};

	constructor(port: WorkerMessagePortLike, options: { timeoutMs?: number } = {}) {
		this.port = port;
		this.defaultTimeoutMs = options.timeoutMs ?? 60_000;
		this.port.addEventListener('message', this.onMessage);
		this.port.addEventListener('error', this.onError);
	}

	private call<T>(request: WorkerRequestBody, transfer?: Transferable[], timeoutMs?: number): Promise<T> {
		if (this.disposed) {
			return Promise.reject(new LocalRuntimeError('BrowserRedactorWorker has already been disposed.'));
		}
		this.counter += 1;
		const id = `mf_req_${this.counter}`;
		const payload = { ...request, id } as WorkerRequest;
		const limit = timeoutMs ?? this.defaultTimeoutMs;

		return new Promise<T>((resolve, reject) => {
			const timer = setTimeout(() => {
				this.pending.delete(id);
				reject(new LocalRuntimeError(`Worker request ${payload.type} timed out after ${limit}ms.`));
			}, limit);
			this.pending.set(id, {
				resolve: resolve as (v: unknown) => void,
				reject,
				timer
			});
			this.port.postMessage(payload, transfer);
		});
	}

	/** Initialize a pack or edge model inside the worker. */
	async init(payload: WorkerInitPayload, options: { timeoutMs?: number } = {}): Promise<WorkerStatusPayload> {
		const transfer: Transferable[] = [];
		if (payload.modelBytes) {
			transfer.push(payload.modelBytes);
		}
		return this.call<WorkerStatusPayload>({ type: 'init', payload }, transfer, options.timeoutMs);
	}

	/** Query worker readiness and loaded model metadata. */
	async status(): Promise<WorkerStatusPayload> {
		return this.call<WorkerStatusPayload>({ type: 'status' });
	}

	/** Analyze raw document bytes inside the worker (zero copy via transferable ArrayBuffer). */
	async analyzeDocument(
		input: Uint8Array | ArrayBuffer,
		options: {
			models?: string[];
			modelOptions?: ModelOptionsMap;
			mode?: AnalysisMode;
			sessionId?: string;
			timeoutMs?: number;
		} = {}
	): Promise<InferenceEvent> {
		const buffer = toArrayBuffer(input);
		return this.call<InferenceEvent>(
			{
				type: 'analyze_document',
				payload: {
					bytes: buffer,
					models: options.models,
					modelOptions: options.modelOptions,
					mode: options.mode,
					sessionId: options.sessionId
				}
			},
			[buffer],
			options.timeoutMs
		);
	}

	/** Run one RGBA video frame through the worker's edge execution provider. */
	async processFrame(
		frame: FrameInput,
		options: { modelOptions?: ModelOptionsMap; timeoutMs?: number } = {}
	): Promise<FrameResult> {
		if (frame.width <= 0 || frame.height <= 0) {
			throw new ValidationError('Frame width and height must be positive integers.', { code: 'invalid_frame' });
		}
		const expectedBytes = frame.width * frame.height * 4;
		if (frame.rgba.byteLength !== expectedBytes) {
			throw new ValidationError(
				`RGBA buffer length (${frame.rgba.byteLength}) does not match ${frame.width}x${frame.height}x4 (${expectedBytes}).`,
				{ code: 'invalid_frame' }
			);
		}
		const buffer = toArrayBuffer(frame.rgba);
		const raw = await this.call<{
			ptsMs: number;
			runtimeMs: number;
			detections: DetectionBox[];
			maskedRgba?: ArrayBuffer | Uint8Array;
		}>(
			{
				type: 'process_frame',
				payload: {
					rgba: buffer,
					width: frame.width,
					height: frame.height,
					ptsMs: frame.ptsMs,
					modelOptions: options.modelOptions
				}
			},
			[buffer],
			options.timeoutMs
		);
		return {
			ptsMs: raw.ptsMs,
			runtimeMs: raw.runtimeMs,
			detections: raw.detections,
			maskedRgba:
				raw.maskedRgba instanceof ArrayBuffer
					? new Uint8Array(raw.maskedRgba)
					: raw.maskedRgba
		};
	}

	/** Gracefully dispose worker resources and detach listeners. */
	async dispose(): Promise<void> {
		if (this.disposed) return;
		try {
			await this.call<void>({ type: 'dispose' }, undefined, 5_000);
		} catch {
			// Best-effort remote disposal before terminating transport.
		} finally {
			this.disposed = true;
			this.port.removeEventListener('message', this.onMessage);
			this.port.removeEventListener('error', this.onError);
			for (const entry of this.pending.values()) {
				clearTimeout(entry.timer);
				entry.reject(new LocalRuntimeError('BrowserRedactorWorker disposed while request was in flight.'));
			}
			this.pending.clear();
			this.port.terminate?.();
		}
	}
}

export interface RedactorWorkerHostHandlers {
	init(payload: WorkerInitPayload): Promise<WorkerStatusPayload> | WorkerStatusPayload;
	status(): Promise<WorkerStatusPayload> | WorkerStatusPayload;
	analyzeDocument?(payload: {
		bytes: Uint8Array;
		models?: string[];
		modelOptions?: ModelOptionsMap;
		mode?: AnalysisMode;
		sessionId?: string;
	}): Promise<InferenceEvent> | InferenceEvent;
	processFrame?(frame: FrameInput, modelOptions?: ModelOptionsMap): Promise<FrameResult> | FrameResult;
	dispose?(): Promise<void> | void;
}

/**
 * Attach worker-side RPC handlers to a Web Worker `self` or `MessagePort`.
 * Returns a detach callback for clean teardown.
 */
export function attachRedactorWorkerHost(
	port: WorkerMessagePortLike,
	handlers: RedactorWorkerHostHandlers
): () => void {
	const listener = async (event: { data?: unknown }): Promise<void> => {
		const req = event.data as WorkerRequest | undefined;
		if (!req || typeof req !== 'object' || typeof req.id !== 'string') return;
		try {
			let result: unknown;
			const transfer: Transferable[] = [];
			switch (req.type) {
				case 'init':
					result = await handlers.init(req.payload);
					break;
				case 'status':
					result = await handlers.status();
					break;
				case 'analyze_document': {
					if (!handlers.analyzeDocument) {
						throw new LocalRuntimeError('This worker does not implement analyzeDocument().');
					}
					result = await handlers.analyzeDocument({
						bytes: new Uint8Array(req.payload.bytes),
						models: req.payload.models,
						modelOptions: req.payload.modelOptions,
						mode: req.payload.mode,
						sessionId: req.payload.sessionId
					});
					break;
				}
				case 'process_frame': {
					if (!handlers.processFrame) {
						throw new LocalRuntimeError('This worker does not implement processFrame().');
					}
					const frameRes = await handlers.processFrame(
						{
							rgba: new Uint8Array(req.payload.rgba),
							width: req.payload.width,
							height: req.payload.height,
							ptsMs: req.payload.ptsMs
						},
						req.payload.modelOptions
					);
					if (frameRes.maskedRgba) {
						const outBuf = toArrayBuffer(frameRes.maskedRgba);
						transfer.push(outBuf);
						result = { ...frameRes, maskedRgba: outBuf };
					} else {
						result = frameRes;
					}
					break;
				}
				case 'dispose':
					await handlers.dispose?.();
					result = { disposed: true };
					break;
			}
			const reply: WorkerResponse = { id: req.id, ok: true, result };
			port.postMessage(reply, transfer);
		} catch (err) {
			const code =
				err instanceof ValidationError
					? (err.code ?? 'validation_error')
					: err instanceof LocalRuntimeError
						? 'local_runtime_error'
						: 'worker_error';
			const message = err instanceof Error ? err.message : String(err);
			const reply: WorkerResponse = { id: req.id, ok: false, error: { code, message } };
			port.postMessage(reply);
		}
	};

	port.addEventListener('message', listener);
	return () => port.removeEventListener('message', listener);
}
