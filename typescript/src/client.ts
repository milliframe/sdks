/** Unified JavaScript/TypeScript client for Cloud API, self-hosted containers, and browser WASM. */

import {
	ApiError,
	AuthenticationError,
	JobFailedError,
	JobTimeoutError,
	LocalRuntimeError,
	MilliframeError,
	RateLimitError,
	ValidationError,
	VerificationError,
	apiErrorFromResponse
} from './errors.js';
import {
	MAX_MEDIA_DURATION_SEC,
	type Analysis,
	type AnalyzeOptions,
	type AnalyzeResult,
	type AuditOfficeOptions,
	type AuditPdfOptions,
	type AuditWeightsOptions,
	type BatchJob,
	type CheckOptions,
	type ClientOptions,
	type ClientRuntime,
	type CreateJobOptions,
	type CreateUploadOptions,
	type CustodyReceipt,
	type DownloadOutputOptions,
	type DownloadToFileOptions,
	type Funding,
	type LocalAnalyzeAdapter,
	type InferenceEvent,
	type MediaKind,
	type ModelOptionsMap,
	type OutputMode,
	type PayloadOption,
	type RedactPdfOptions,
	type RedactRegion,
	type Reserved,
	type SanitizePayloadOptions,
	type Status,
	type StatusOptions,
	type StatusResult,
	type UploadBytesOptions,
	type UploadTarget,
	type WaitForJobOptions,
	normalizeModels,
	validateMediaKind,
	validateMode,
	validateOutput
} from './types.js';
import { type SentInput, type SentRequest, heldToCustody, verificationError } from './custody.js';
import { isBlob, nodeFiles, readBack, receiveToFile, sha256Blob } from './files.js';
import { parseJson } from './json.js';
import { analyzeLocally } from './local.js';
import { type FormPart, MultipartError, formDataBoundary, readFormData } from './multipart.js';
import { ProblemCode, semanticProblems } from './semantics.js';
import { unixSocketFetch } from './unix.js';
import { bufferSource, canonicalJson, computeParamsSha256, sha256Bytes, verifyCustody, wireJson, wireOptions } from './verification.js';
import { BASE_URL, LOCAL_SERVER_URL } from './version.js';

const RETRYABLE_STATUSES = new Set([429, 502, 503, 504]);
/**
 * Refusals that are a state, not a blip: the hosted API is not open, or the Sandbox's month is used up. Asking again in
 * a second changes nothing, so a request that could be retried is not.
 */
const LASTING_CODES = new Set(['not_open', 'sandbox_quota_exceeded']);
/** The host a request over a Unix socket names: the socket, not the name, decides where it goes. */
const UNIX_SOCKET_BASE_URL = 'http://localhost';
const VIDEO_EXTS = new Set(['.mp4', '.mov', '.mkv', '.avi', '.webm', '.m4v', '.ts', '.mts', '.m2ts', '.mpg', '.mpeg']);
const AUDIO_EXTS = new Set(['.wav', '.mp3', '.flac', '.ogg', '.oga', '.m4a', '.aac', '.opus', '.wma']);
const IMAGE_EXTS = new Set(['.jpg', '.jpeg', '.png', '.webp', '.tif', '.tiff', '.bmp', '.gif', '.heic', '.avif']);
const DOCUMENT_EXTS = new Set(['.pdf', '.docx', '.xlsx', '.pptx', '.eml', '.dcm', '.ddd', '.geojson', '.dxf', '.json', '.txt']);

const MIME_BY_EXT: Record<string, string> = {
	'.mp4': 'video/mp4',
	'.mov': 'video/quicktime',
	'.mkv': 'video/x-matroska',
	'.avi': 'video/x-msvideo',
	'.webm': 'video/webm',
	'.wav': 'audio/wav',
	'.mp3': 'audio/mpeg',
	'.flac': 'audio/flac',
	'.ogg': 'audio/ogg',
	'.jpg': 'image/jpeg',
	'.jpeg': 'image/jpeg',
	'.png': 'image/png',
	'.webp': 'image/webp',
	'.tif': 'image/tiff',
	'.tiff': 'image/tiff',
	'.pdf': 'application/pdf',
	'.docx': 'application/vnd.openxmlformats-officedocument.wordprocessingml.document',
	'.xlsx': 'application/vnd.openxmlformats-officedocument.spreadsheetml.sheet',
	'.pptx': 'application/vnd.openxmlformats-officedocument.presentationml.presentation',
	'.doc': 'application/msword',
	'.xls': 'application/vnd.ms-excel',
	'.ppt': 'application/vnd.ms-powerpoint',
	'.eml': 'message/rfc822',
	'.json': 'application/json',
	'.txt': 'text/plain'
};

function readEnv(name: string): string | undefined {
	const proc = (globalThis as { process?: { env?: Record<string, string | undefined> } }).process;
	const value = proc?.env?.[name];
	return typeof value === 'string' && value.trim().length > 0 ? value.trim() : undefined;
}

function validateHttpUrl(url: string): string {
	if (typeof url !== 'string' || !/^https?:\/\//.test(url)) {
		throw new MilliframeError(`${JSON.stringify(url)} is not an http or https address.`);
	}
	let parsed: URL;
	try {
		parsed = new URL(url);
	} catch {
		throw new MilliframeError(`${JSON.stringify(url)} is not a valid URL.`);
	}
	if (!parsed.host) {
		throw new MilliframeError(`${JSON.stringify(url)} is missing a host.`);
	}
	return url.replace(/\/+$/, '');
}

function extensionOf(filename?: string): string {
	if (!filename) return '';
	const clean = filename.split('?')[0].split('#')[0];
	const slash = Math.max(clean.lastIndexOf('/'), clean.lastIndexOf('\\'));
	const base = slash >= 0 ? clean.slice(slash + 1) : clean;
	const dot = base.lastIndexOf('.');
	return dot > 0 ? base.slice(dot).toLowerCase() : '';
}

function guessContentType(filename?: string): string | undefined {
	const ext = extensionOf(filename);
	return ext ? MIME_BY_EXT[ext] : undefined;
}

function inferMediaKind(filename?: string, contentType?: string): MediaKind | undefined {
	if (contentType) {
		const ct = contentType.split(';')[0].trim().toLowerCase();
		if (ct.startsWith('video/')) return 'video';
		if (ct.startsWith('audio/')) return 'audio';
		if (ct.startsWith('image/')) return 'image';
		if (ct === 'application/pdf' || ct === 'application/json' || ct === 'application/dicom' || ct.startsWith('text/')) {
			return 'document';
		}
	}
	const ext = extensionOf(filename);
	if (VIDEO_EXTS.has(ext)) return 'video';
	if (AUDIO_EXTS.has(ext)) return 'audio';
	if (IMAGE_EXTS.has(ext)) return 'image';
	if (DOCUMENT_EXTS.has(ext)) return 'document';
	return undefined;
}

async function normalizeBytes(input: Uint8Array | ArrayBuffer | Blob): Promise<Uint8Array> {
	if (input instanceof Uint8Array) return input;
	if (input instanceof ArrayBuffer) return new Uint8Array(input);
	return new Uint8Array(await input.arrayBuffer());
}

/**
 * What a request sends for `data`: a `Blob` as it is, which `fetch` reads a piece at a time (a file `fs.openAsBlob`
 * opened is read from disk as it goes), and bytes as a view of themselves, never copied first.
 */
function sendable(data: Uint8Array | ArrayBuffer | Blob): { body: Blob | ArrayBuffer | Uint8Array<ArrayBuffer>; size: number } {
	if (isBlob(data)) return { body: data, size: data.size };
	const bytes = data instanceof ArrayBuffer ? new Uint8Array(data) : data;
	return { body: bufferSource(bytes), size: bytes.byteLength };
}

/**
 * The input as a custody record is held to it: bytes as they are, and a `Blob` by its digest and length, taken before it
 * is sent (a piece at a time where the runtime hashes in pieces). A file that changes before it is sent is sent as what
 * it became, and the record of it then binds another input than the one held: it is refused.
 */
async function heldInput(data: Uint8Array | Blob): Promise<SentInput> {
	return isBlob(data) ? { sha256: await sha256Blob(data), size: data.size } : data;
}

/** The input as `verifyCustody` takes it: its bytes as an option, or its digest beside the options. */
function custodyInput(sent: SentInput): [{ inputBytes?: Uint8Array }, string | undefined] {
	return sent instanceof Uint8Array ? [{ inputBytes: sent }, undefined] : [{}, sent.sha256];
}

function sleepMs(ms: number): Promise<void> {
	return new Promise((resolve) => setTimeout(resolve, ms));
}

/**
 * What a self-hosted server is asked for when the payload is wanted too: the answer in parts, which a server from
 * before payload delivery does not make; its JSON answer is then held to the same record, and refused where the event
 * binds a payload it did not hand back.
 */
const PARTS_ACCEPT = 'multipart/form-data, application/json;q=0.9';

/**
 * `modelOptions` as the `x-mf-model-options` header carries them: the options as the engine reads them (`wireOptions`:
 * a float read by `parseJson` keeps its fraction, a caller's own object goes as `JSON.stringify` sends it), on one line
 * in visible ASCII, every other character escaped (`\u00e9`), since a header value holds no other. A term in any
 * script reaches the server as written. Options with no JSON form (a BigInt, a cycle) are a `ValidationError`.
 */
function optionsHeader(modelOptions: Record<string, unknown>): string {
	let text: string;
	try {
		text = wireJson(wireOptions(modelOptions));
	} catch (cause) {
		throw new ValidationError(`modelOptions cannot be sent as JSON: ${cause instanceof Error ? cause.message : String(cause)}`, {
			code: 'invalid_request'
		});
	}
	return text.replace(/[\u007f-\uffff]/g, (unit) => `\\u${unit.charCodeAt(0).toString(16).padStart(4, '0')}`);
}

/**
 * The options header read back as the server reads it: what this reader refuses (a lone surrogate, nesting past 64
 * levels), the server refuses too, so it is said before anything is sent.
 */
function readOptionsBack(sentOptions: string | undefined): Record<string, Record<string, unknown>> | undefined {
	try {
		return sentOptions === undefined ? undefined : (parseJson(sentOptions) as Record<string, Record<string, unknown>>);
	} catch (cause) {
		throw new ValidationError(`modelOptions is not JSON a server reads: ${cause instanceof Error ? cause.message : String(cause)}`, {
			code: 'invalid_request'
		});
	}
}

/** The members a batch job always states, as the Python SDK reads them: a job without one is no job this SDK can read. */
const JOB_MEMBERS = ['schema_version', 'job_id', 'status', 'delivery_mode', 'source_uri', 'media_kind', 'created_at_utc'] as const;

function isBatchJob(value: unknown): boolean {
	if (value === null || typeof value !== 'object' || Array.isArray(value)) return false;
	const job = value as Record<string, unknown>;
	return (
		JOB_MEMBERS.every((member) => job[member] !== undefined && job[member] !== null) &&
		Array.isArray(job.models) &&
		typeof job.output_ttl_sec === 'number' &&
		Number.isFinite(job.output_ttl_sec)
	);
}

/** A whole-number request member within the bounds the API holds it to, said before anything is sent. */
function checkBounds(label: string, value: number | undefined, low: number, high: number): void {
	if (value === undefined) return;
	if (typeof value !== 'number' || !Number.isInteger(value) || value < low || value > high) {
		throw new ValidationError(`${label} must be a whole number from ${low} to ${high}.`, { code: 'invalid_request' });
	}
}

/** Why downloaded audit-certificate bytes are not the job's own receipt (the API serves the same object), or null. */
function certificateProblem(bytes: Uint8Array, receipt: CustodyReceipt): string | null {
	let stated: unknown;
	try {
		stated = parseJson(bytes);
	} catch {
		return 'it is not JSON.';
	}
	if (stated === null || typeof stated !== 'object' || Array.isArray(stated)) return 'it is not a JSON object.';
	try {
		return canonicalJson(stated) === canonicalJson(receipt) ? null : 'its members differ from the receipt the job carries.';
	} catch (cause) {
		return `it has no canonical form (${cause instanceof Error ? cause.message : String(cause)}).`;
	}
}

function isTerminalStatus(state: string): boolean {
	return state === 'completed' || state === 'failed' || state === 'expired';
}

/** A job that ended without an answer, as the error it is: its error's code and word, or `job_failed` / `expired`. */
function jobFailed(job: BatchJob): JobFailedError {
	const code = job.error?.code ?? (job.status === 'failed' ? 'job_failed' : job.status);
	const message = job.error?.message ?? (job.status === 'expired' ? 'it expired before it gave an answer' : 'it gave no answer');
	return new JobFailedError(`Job ${job.job_id} ended ${job.status} (${code}): ${message}`, {
		code,
		jobId: job.job_id,
		retryable: job.error?.retryable === true,
		body: job
	});
}

/** A random key for one submission, so that a retry of it cannot run the job twice. */
function submissionKey(): string {
	const bytes = new Uint8Array(16);
	globalThis.crypto.getRandomValues(bytes);
	return `milliframe-${Array.from(bytes, (byte) => byte.toString(16).padStart(2, '0')).join('')}`;
}

/** The events of a job's `events.jsonl`, each read with every number literal kept, so that its digests can be taken again. */
function eventLines(bytes: Uint8Array, jobId: string): Record<string, unknown>[] {
	let text: string;
	try {
		text = new TextDecoder('utf-8', { fatal: true }).decode(bytes);
	} catch (cause) {
		throw new MilliframeError(`Job ${jobId}'s events.jsonl is not UTF-8.`, { cause });
	}
	return text
		.split('\n')
		.filter((line) => line.trim().length > 0)
		.map((line, index) => {
			let event: unknown;
			try {
				event = parseJson(line);
			} catch (cause) {
				throw new MilliframeError(`Line ${index + 1} of job ${jobId}'s events.jsonl is not JSON.`, { cause });
			}
			if (event === null || typeof event !== 'object' || Array.isArray(event)) {
				throw new MilliframeError(`Line ${index + 1} of job ${jobId}'s events.jsonl is not an event.`);
			}
			return event as Record<string, unknown>;
		});
}

/** Where the four variables `fromEnv` reads are, by name: exactly one of them names where files go. */
const ENV_DESTINATIONS = ['MILLIFRAME_UNIX_SOCKET', 'MILLIFRAME_SERVER_URL', 'MILLIFRAME_CLI', 'MILLIFRAME_API_KEY'] as const;

function processEnv(): Record<string, string | undefined> {
	return (globalThis as { process?: { env?: Record<string, string | undefined> } }).process?.env ?? {};
}

/** What a check runs: one pack, over one file, with its options, asked for what it hands on or not. */
interface PackRun extends CheckOptions {
	contentType: string;
	options: Record<string, unknown> | undefined;
	payload: boolean;
	call: string;
}

const EXTENSION_RE = /^[A-Za-z0-9]{1,16}$/;

function textList(value: unknown, label: string): string[] {
	if (!Array.isArray(value) || !value.every((item) => typeof item === 'string' && item.trim().length > 0)) {
		throw new ValidationError(`${label} must be a list of non-empty strings.`, { code: 'invalid_request' });
	}
	return [...value];
}

function flag(value: unknown, label: string): boolean {
	if (typeof value !== 'boolean') throw new ValidationError(`${label} must be true or false.`, { code: 'invalid_request' });
	return value;
}

const REGION_MEMBERS = new Set(['page', 'bbox_pt', 'exemption']);

function region(value: RedactRegion): Record<string, unknown> {
	if (value === null || typeof value !== 'object' || Array.isArray(value)) {
		throw new ValidationError('A region is { page, bbox_pt: [x0, y0, x1, y1] } and an exemption where it has one.', { code: 'invalid_request' });
	}
	const unknown = Object.keys(value).filter((member) => !REGION_MEMBERS.has(member));
	if (unknown.length > 0) {
		// Nothing dropped in silence: a misspelt exemption would redact under none.
		throw new ValidationError(`A region takes page, bbox_pt and exemption, and no ${unknown.sort().join(', ')}.`, { code: 'invalid_request' });
	}
	const page = value.page;
	const box = value.bbox_pt;
	if (typeof page !== 'number' || !Number.isInteger(page) || page < 1) {
		throw new ValidationError("A region's page is a whole number from 1.", { code: 'invalid_request' });
	}
	if (!Array.isArray(box) || box.length !== 4 || !box.every((side) => typeof side === 'number' && Number.isFinite(side))) {
		throw new ValidationError("A region's bbox_pt is four numbers: x0, y0, x1, y1 in the page's own units.", { code: 'invalid_request' });
	}
	const bound: Record<string, unknown> = { page, bbox_pt: [...box] };
	if (value.exemption !== undefined) bound.exemption = value.exemption;
	return bound;
}

/** The extension a model file is read by: the one given, or the one `filename` ends in, without its dot. */
function weightExtension(given: string | undefined, filename: string | undefined): string | undefined {
	if (given !== undefined) {
		const bare = given.startsWith('.') ? given.slice(1) : given;
		if (!EXTENSION_RE.test(bare)) {
			throw new ValidationError(`extension ${JSON.stringify(given)} is not a file extension (1 to 16 letters and digits).`, { code: 'invalid_request' });
		}
		return bare.toLowerCase();
	}
	const tail = extensionOf(filename).slice(1);
	return EXTENSION_RE.test(tail) ? tail : undefined;
}

/**
 * Asks the API whether it is open: one GET request to `/v1/status`, sent and read as `MilliframeClient.status()` does.
 *
 * Nothing about you or your machine is sent beyond what any HTTP request carries: no API key, whatever
 * `MILLIFRAME_API_KEY` holds, and no retry. Rejects with a `MilliframeError` if the API cannot be reached or answers with
 * anything but a status (an `ApiError` for an error status).
 */
export async function status(options: StatusOptions = {}): Promise<Status> {
	const client = new MilliframeClient({
		baseUrl: options.baseUrl ?? BASE_URL,
		timeoutMs: options.timeoutMs ?? 10_000,
		fetch: options.fetch,
		maxRetries: 0
	});
	const { status: state, message, open } = await client.status();
	return { status: state, message, open };
}

/** The names of the options given: any value but `undefined` or `null`, and a flag only when true (false asks for nothing). */
function given(options: Record<string, unknown>): string[] {
	return Object.entries(options)
		.filter(([, value]) => value !== undefined && value !== null && value !== false)
		.map(([name]) => name);
}

/**
 * Unified Milliframe client for Cloud API, self-hosted containers, and browser WASM runtimes. The runtime is
 * also the type parameter (inferred from `runtime`, `'cloud'` when none is given), so `analyze()` is typed as
 * what that runtime gives back: a `BatchJob` on the Cloud, an `InferenceEvent` from a server or a browser pack.
 */
export class MilliframeClient<R extends ClientRuntime = 'cloud'> {
	readonly runtime: R;
	readonly baseUrl: string;
	readonly timeoutMs: number;
	readonly transferTimeoutMs: number | null;
	readonly maxRetries: number;
	readonly retryBackoffMs: number;
	/** The socket `mf-server --unix` listens on, when requests go there instead of to a TCP address. */
	readonly unixSocket?: string;

	private readonly apiKey?: string;
	private readonly fetchImpl: typeof fetch;
	private readonly extraHeaders: Record<string, string>;
	private readonly localAdapter?: LocalAnalyzeAdapter;

	constructor(options: ClientOptions<R> = {}) {
		const runtime = (options.runtime ?? 'cloud') as R;
		if (runtime !== 'cloud' && runtime !== 'self_hosted' && runtime !== 'browser_wasm') {
			throw new ValidationError(`Invalid runtime ${JSON.stringify(runtime)}.`, { code: 'invalid_request' });
		}
		const timeoutMs = options.timeoutMs ?? 30_000;
		if (timeoutMs <= 0) {
			throw new ValidationError('timeoutMs must be > 0.', { code: 'invalid_request' });
		}
		const maxRetries = options.maxRetries ?? 2;
		if (maxRetries < 0) {
			throw new ValidationError('maxRetries must be >= 0.', { code: 'invalid_request' });
		}

		const transferTimeoutMs = options.transferTimeoutMs ?? null;
		if (transferTimeoutMs !== null && transferTimeoutMs <= 0) {
			throw new ValidationError('transferTimeoutMs must be > 0.', { code: 'invalid_request' });
		}

		if (options.localAdapter !== undefined && runtime !== 'browser_wasm') {
			throw new ValidationError(
				"localAdapter is the pack a browser client (runtime: 'browser_wasm') runs; the Cloud API and a self-hosted server run files themselves.",
				{ code: 'invalid_request' }
			);
		}
		if (options.unixSocket !== undefined) {
			if (runtime !== 'self_hosted') {
				throw new ValidationError(
					"unixSocket is for a self-hosted server (runtime: 'self_hosted'); the Cloud API is reached over HTTPS.",
					{ code: 'invalid_request' }
				);
			}
			if (typeof options.unixSocket !== 'string' || options.unixSocket.length === 0) {
				throw new ValidationError('unixSocket must be the path of a socket file.', { code: 'invalid_request' });
			}
			if (options.fetch !== undefined) {
				throw new ValidationError('Pass unixSocket or fetch, not both.', { code: 'invalid_request' });
			}
		}

		this.runtime = runtime;
		this.unixSocket = options.unixSocket;
		this.timeoutMs = timeoutMs;
		this.transferTimeoutMs = transferTimeoutMs;
		this.maxRetries = maxRetries;
		this.retryBackoffMs = options.retryBackoffMs ?? 500;
		this.fetchImpl = options.fetch ?? globalThis.fetch;
		this.extraHeaders = { ...(options.headers ?? {}) };
		this.localAdapter = options.localAdapter;

		const rawKey = options.apiKey !== undefined ? options.apiKey : readEnv('MILLIFRAME_API_KEY');
		this.apiKey = rawKey && rawKey.trim().length > 0 ? rawKey.trim() : undefined;

		const envBase = readEnv('MILLIFRAME_BASE_URL');
		const resolvedBase =
			options.baseUrl ??
			(runtime !== 'browser_wasm' && envBase ? envBase : runtime === 'self_hosted' ? LOCAL_SERVER_URL : BASE_URL);
		this.baseUrl = runtime === 'browser_wasm' ? resolvedBase.replace(/\/+$/, '') : validateHttpUrl(resolvedBase);
		if (this.unixSocket !== undefined) {
			// Over the socket go only the server's own addresses; any other is reached as usual.
			const overSocket = unixSocketFetch(this.unixSocket);
			const origin = new URL(this.baseUrl).origin;
			const direct = globalThis.fetch.bind(globalThis);
			this.fetchImpl = ((input: RequestInfo | URL, init?: RequestInit) =>
				new URL(typeof input === 'string' ? input : input instanceof URL ? input.href : input.url).origin === origin
					? overSocket(input, init)
					: direct(input, init)) as typeof fetch;
		}
	}

	/**
	 * Create a client targeting a local self-hosted Milliframe HTTP container server: at `baseUrl` (default
	 * `http://127.0.0.1:8080`), or over `options.unixSocket`, the socket file `mf-server --unix PATH` listens on.
	 */
	static fromLocalServer(
		baseUrl?: string,
		options: Omit<ClientOptions, 'baseUrl' | 'runtime' | 'apiKey'> = {}
	): MilliframeClient<'self_hosted'> {
		return new MilliframeClient<'self_hosted'>({
			...options,
			baseUrl: baseUrl ?? (options.unixSocket !== undefined ? UNIX_SOCKET_BASE_URL : LOCAL_SERVER_URL),
			runtime: 'self_hosted',
			apiKey: undefined,
			timeoutMs: options.timeoutMs ?? 60_000,
			maxRetries: options.maxRetries ?? 1
		});
	}

	/**
	 * A client for the one place the environment says files go, from four variables, exactly one of them set:
	 * `MILLIFRAME_UNIX_SOCKET` (your own `mf-server --unix PATH`, reached with no network), `MILLIFRAME_SERVER_URL` (your
	 * own server over TCP) or `MILLIFRAME_API_KEY` (the Cloud API; `MILLIFRAME_BASE_URL` points it elsewhere).
	 * `MILLIFRAME_CLI` names the Milliframe CLI, which the Python SDK runs: here it is refused, as is any two of them or
	 * none, with a `ValidationError` that says which. `env` defaults to `process.env`.
	 */
	static fromEnv(
		env: Record<string, string | undefined> = processEnv(),
		options: Omit<ClientOptions, 'baseUrl' | 'runtime' | 'apiKey' | 'unixSocket' | 'localAdapter'> = {}
	): MilliframeClient<'cloud' | 'self_hosted'> {
		const value = (name: string): string => (typeof env[name] === 'string' ? (env[name] as string).trim() : '');
		const chosen = ENV_DESTINATIONS.filter((name) => value(name).length > 0);
		if (chosen.length > 1) {
			throw new ValidationError(`${chosen.join(' and ')} are both set. Each sends your files to a different place: keep one of them.`, {
				code: 'invalid_request'
			});
		}
		if (chosen.length === 0) {
			throw new ValidationError(
				'Say where files go: set MILLIFRAME_UNIX_SOCKET to your own server\'s socket, MILLIFRAME_SERVER_URL to its address, ' +
					'or MILLIFRAME_API_KEY for the Milliframe Cloud API.',
				{ code: 'invalid_request' }
			);
		}
		const [name] = chosen;
		if (name === 'MILLIFRAME_CLI') {
			throw new ValidationError(
				'MILLIFRAME_CLI names the Milliframe CLI, which the Python SDK runs (runtime local_nano). In Node.js, run mf-server ' +
					'and set MILLIFRAME_UNIX_SOCKET or MILLIFRAME_SERVER_URL.',
				{ code: 'invalid_request' }
			);
		}
		if (name === 'MILLIFRAME_UNIX_SOCKET') return MilliframeClient.fromLocalServer(undefined, { ...options, unixSocket: value(name) });
		if (name === 'MILLIFRAME_SERVER_URL') return MilliframeClient.fromLocalServer(value(name), options);
		return new MilliframeClient<'cloud'>({ ...options, apiKey: value(name), baseUrl: value('MILLIFRAME_BASE_URL') || BASE_URL, runtime: 'cloud' });
	}

	private requireApiKey(): string {
		if (!this.apiKey) {
			throw new AuthenticationError(
				'An API key is required for hosted Cloud API calls. Pass apiKey or set MILLIFRAME_API_KEY.',
				{ statusCode: 401, code: 'missing_api_key' }
			);
		}
		return this.apiKey;
	}

	private buildHeaders(opts: {
		authenticated?: boolean;
		contentType?: string;
		accept?: string;
		extra?: Record<string, string>;
	}): Record<string, string> {
		const headers: Record<string, string> = {
			accept: opts.accept ?? 'application/json',
			...this.extraHeaders
		};
		if (opts.contentType) {
			headers['content-type'] = opts.contentType;
		}
		if (opts.authenticated) {
			headers.authorization = `Bearer ${this.requireApiKey()}`;
		}
		if (opts.extra) {
			Object.assign(headers, opts.extra);
		}
		return headers;
	}

	private async requestRaw(
		method: string,
		url: string,
		options: {
			body?: BodyInit;
			headers?: Record<string, string>;
			/** `null`: no limit at all (a transfer whose length nobody knows beforehand). */
			timeoutMs?: number | null;
			retryable?: boolean;
		} = {}
	): Promise<Response> {
		validateHttpUrl(url);
		const attempts = options.retryable ? this.maxRetries + 1 : 1;
		const timeout = options.timeoutMs === undefined ? this.timeoutMs : options.timeoutMs;

		for (let attempt = 0; attempt < attempts; attempt += 1) {
			let response: Response;
			try {
				response = await this.fetchImpl(url, {
					method,
					body: options.body,
					headers: options.headers,
					...(timeout === null ? {} : { signal: AbortSignal.timeout(timeout) })
				});
			} catch (cause) {
				if (options.retryable && attempt + 1 < attempts) {
					await sleepMs(Math.min(this.retryBackoffMs * 2 ** attempt, 30_000));
					continue;
				}
				const reason = cause instanceof Error ? cause.message : String(cause);
				const where = this.unixSocket !== undefined && new URL(url).origin === new URL(this.baseUrl).origin ? ` over the Unix socket ${this.unixSocket}` : '';
				throw new MilliframeError(`${url} could not be reached${where}: ${reason}`, { cause });
			}

			if (response.ok) {
				return response;
			}

			const rawText = await response.text();
			const err = apiErrorFromResponse(response.status, rawText, url, response.headers);
			const transient = !(err instanceof ApiError && err.code !== undefined && LASTING_CODES.has(err.code));
			if (options.retryable && transient && attempt + 1 < attempts && RETRYABLE_STATUSES.has(response.status)) {
				const retryDelayMs =
					err instanceof RateLimitError && err.retryAfterSec !== undefined
						? err.retryAfterSec * 1000
						: this.retryBackoffMs * 2 ** attempt;
				await sleepMs(Math.min(retryDelayMs, 30_000));
				continue;
			}
			throw err;
		}

		throw new MilliframeError(`${url} failed after ${attempts} attempts.`);
	}

	private async requestJson(
		method: string,
		path: string,
		options: {
			jsonBody?: Record<string, unknown>;
			rawBody?: Uint8Array | Blob;
			authenticated?: boolean;
			contentType?: string;
			extraHeaders?: Record<string, string>;
			retryable?: boolean;
			timeoutMs?: number;
		} = {}
	): Promise<unknown> {
		const url = this.baseUrl + path;
		let body: BodyInit | undefined;
		let contentType = options.contentType;
		if (options.jsonBody !== undefined) {
			body = JSON.stringify(options.jsonBody);
			contentType = contentType ?? 'application/json';
		} else if (options.rawBody !== undefined) {
			body = sendable(options.rawBody).body;
		}
		const headers = this.buildHeaders({
			authenticated: options.authenticated,
			contentType,
			extra: options.extraHeaders
		});
		const response = await this.requestRaw(method, url, {
			body,
			headers,
			retryable: options.retryable,
			timeoutMs: options.timeoutMs
		});
		const text = await response.text();
		try {
			// Read with every number literal kept, so that an event's result digest can be taken again from it.
			return parseJson(text);
		} catch (cause) {
			throw new MilliframeError(`${url} did not answer with JSON.`, { cause });
		}
	}

	/** Query `GET /v1/status` (or local WASM adapter readiness). */
	async status(): Promise<StatusResult> {
		if (this.runtime === 'browser_wasm') {
			if (!this.localAdapter) {
				const message = 'No browser WASM pack is mounted on this client.';
				return { status: 'unavailable', message, open: false, delivery_mode: 'browser_wasm', raw: { status: 'unavailable', message } };
			}
			const models = this.localAdapter.models();
			return {
				status: 'ok',
				message: `Browser WASM pack ready (${Object.keys(models).join(', ')}).`,
				open: true,
				models,
				delivery_mode: 'browser_wasm',
				raw: { status: 'ok', models, delivery_mode: 'browser_wasm' }
			};
		}

		const body = await this.requestJson('GET', '/v1/status', { authenticated: false, retryable: true });
		if (typeof body !== 'object' || body === null || Array.isArray(body)) {
			throw new MilliframeError(`${this.baseUrl}/v1/status answered without a status.`);
		}
		const obj = body as Record<string, unknown>;
		if (typeof obj.status !== 'string') {
			throw new MilliframeError(`${this.baseUrl}/v1/status answered without a status.`);
		}
		if (this.runtime === 'cloud' && typeof obj.message !== 'string') {
			throw new MilliframeError(`${this.baseUrl}/v1/status answered without a status.`);
		}
		const message = typeof obj.message === 'string' ? obj.message : '';
		return {
			status: obj.status,
			message,
			open: obj.status === 'ok',
			models:
				obj.models && typeof obj.models === 'object' && !Array.isArray(obj.models)
					? (obj.models as Record<string, string>)
					: undefined,
			delivery_mode: typeof obj.delivery_mode === 'string' ? obj.delivery_mode : undefined,
			engine_bundle: typeof obj.engine_bundle === 'string' ? obj.engine_bundle : undefined,
			engine_bundle_hash: typeof obj.engine_bundle_hash === 'string' ? obj.engine_bundle_hash : undefined,
			license:
				obj.license === null || (typeof obj.license === 'object' && !Array.isArray(obj.license))
					? (obj.license as Record<string, unknown> | null)
					: undefined,
			receipts: typeof obj.receipts === 'string' ? obj.receipts : undefined,
			dev_keys: typeof obj.dev_keys === 'boolean' ? obj.dev_keys : undefined,
			raw: obj
		};
	}

	/**
	 * Query `GET /health` on a self-hosted server (or the mounted pack's readiness for `browser_wasm`). The Cloud API
	 * serves no such route: on `runtime: 'cloud'` this throws `ValidationError` before anything is sent, and `status()`
	 * says whether the Cloud API is open.
	 */
	async health(): Promise<Record<string, unknown>> {
		if (this.runtime === 'cloud') {
			throw new ValidationError('health() asks a self-hosted server; the Cloud API has no /health. status() says whether it is open.', {
				code: 'invalid_request'
			});
		}
		if (this.runtime === 'browser_wasm') {
			return { status: this.localAdapter ? 'ok' : 'unavailable', delivery_mode: 'browser_wasm' };
		}
		const body = await this.requestJson('GET', '/health', { authenticated: false, retryable: true });
		if (typeof body !== 'object' || body === null || Array.isArray(body)) {
			throw new MilliframeError(`${this.baseUrl}/health did not answer with a JSON object.`);
		}
		return body as Record<string, unknown>;
	}

	/** Request a presigned direct-to-storage upload URL via `POST /v1/uploads`. */
	async createUpload(options: CreateUploadOptions): Promise<UploadTarget> {
		if (this.runtime !== 'cloud') {
			throw new ValidationError("createUpload() is only supported for runtime='cloud'.", {
				code: 'invalid_request'
			});
		}
		if (!options.filename || options.filename.trim().length === 0) {
			throw new ValidationError('filename must be a non-empty string.', { code: 'invalid_request' });
		}
		if (!Number.isInteger(options.sizeBytes) || options.sizeBytes < 1) {
			throw new ValidationError('sizeBytes must be a positive integer.', { code: 'invalid_request' });
		}
		const jsonBody: Record<string, unknown> = {
			filename: options.filename,
			size_bytes: options.sizeBytes
		};
		if (options.contentType !== undefined) {
			jsonBody.content_type = options.contentType;
		}
		const payload = await this.requestJson('POST', '/v1/uploads', {
			jsonBody,
			authenticated: true,
			retryable: true
		});
		if (typeof payload !== 'object' || payload === null || Array.isArray(payload)) {
			throw new MilliframeError('POST /v1/uploads returned an unexpected payload.');
		}
		return payload as UploadTarget;
	}

	/**
	 * Create a presigned upload link and `PUT` raw bytes with exact signed headers. A `Blob` is sent as it is read and
	 * never held whole: in Node.js, `await fs.openAsBlob(path)` uploads a file of many gigabytes from disk.
	 */
	async uploadBytes(data: Uint8Array | ArrayBuffer | Blob, options: UploadBytesOptions): Promise<UploadTarget> {
		const { body, size } = sendable(data);
		if (size < 1) {
			throw new ValidationError('Cannot upload an empty 0-byte payload.', { code: 'invalid_request' });
		}
		const contentType = options.contentType ?? guessContentType(options.filename);
		const target = await this.createUpload({
			filename: options.filename,
			sizeBytes: size,
			contentType
		});

		const putHeaders: Record<string, string> = { ...(target.upload_headers ?? {}) };
		if (!putHeaders['Content-Length'] && !putHeaders['content-length']) {
			putHeaders['Content-Length'] = String(size);
		}
		const signedLength = putHeaders['Content-Length'] ?? putHeaders['content-length'];
		if (signedLength !== String(size)) {
			throw new MilliframeError(`Presigned upload Content-Length (${signedLength}) does not match payload size (${size}).`);
		}

		// Never leak Authorization to the presigned storage URL.
		await this.requestRaw(target.upload_method || 'PUT', target.upload_url, {
			body,
			headers: putHeaders,
			// `timeoutMs` is the wait for an answer: it would cut off any upload that takes longer to send.
			timeoutMs: this.transferTimeoutMs,
			retryable: false
		});
		return target;
	}

	private parseJobResponse(payload: unknown): BatchJob {
		if (typeof payload !== 'object' || payload === null || Array.isArray(payload)) {
			throw new MilliframeError('Expected a JSON object for batch job response.');
		}
		const obj = payload as Record<string, unknown>;
		if (obj.job && typeof obj.job === 'object' && !Array.isArray(obj.job)) {
			if (!isBatchJob(obj.job)) throw new MilliframeError('Malformed batch job response envelope.');
			const job = { ...(obj.job as BatchJob) };
			if (typeof obj.funding === 'string') job.funding = obj.funding as Funding;
			if (typeof obj.watermark === 'boolean') job.watermark = obj.watermark;
			if (typeof obj.max_duration_sec === 'number' || obj.max_duration_sec === null) {
				job.max_duration_sec = obj.max_duration_sec;
			}
			if (obj.reserved !== null && typeof obj.reserved === 'object' && !Array.isArray(obj.reserved)) {
				const reserved = obj.reserved as Record<string, unknown>;
				if (typeof reserved.unit !== 'string' || typeof reserved.units !== 'number' || !Number.isFinite(reserved.units)) {
					throw new MilliframeError('Malformed batch job response envelope.');
				}
				job.reserved = { ...reserved } as unknown as Reserved;
			}
			return job;
		}
		if (!isBatchJob(obj)) throw new MilliframeError('Malformed batch job response.');
		return obj as unknown as BatchJob;
	}

	/**
	 * Queue a Cloud batch job via `POST /v1/analyze`, from a `sourceUri` or from `data`, which is uploaded first
	 * (`POST /v1/uploads`, then a direct `PUT`).
	 *
	 * Nothing is charged per job: a job draws on minutes of media (video, audio) or scans (an image, a document, a 3D
	 * asset) that were included or bought before. It runs on the minutes and scans the plan includes this month, then
	 * on unit packs; with no plan, on the packs bought of its unit; with neither, or when asked (`sandbox: true`), in
	 * the free, watermarked Sandbox. The answer says which (`job.funding`) and what the job reserves while it runs
	 * (`job.reserved`): one scan, or the minutes of `maxDurationSec`, four hours (14400 s) when none is stated, so state
	 * it to reserve less. A job none of them can cover is refused before it runs: `PaymentRequiredError`, whose
	 * members say how far short it is, or `RateLimitError` (`sandbox_quota_exceeded`) once the Sandbox's month is used
	 * up. `outputTtlSec` is 3600 to 78000 s. Name the packs to run (`model` or `models`): no pack is chosen for a job that
	 * names none, and a job that does is a `ValidationError` before anything is sent.
	 */
	async createJob(options: CreateJobOptions): Promise<BatchJob> {
		if (this.runtime !== 'cloud') {
			throw new ValidationError("createJob() requires runtime='cloud'.", { code: 'invalid_request' });
		}
		if (options.sourceUri !== undefined && options.data !== undefined) {
			throw new ValidationError("Pass either 'sourceUri' or 'data', not both.", { code: 'invalid_request' });
		}
		if (options.sourceUri === undefined && options.data === undefined) {
			throw new ValidationError("Either 'sourceUri' or 'data' is required.", { code: 'invalid_request' });
		}

		// The Cloud runs the packs a job names and no other: none is chosen for a job that names none.
		const { models, modelVersions } = normalizeModels({
			model: options.model,
			models: options.models,
			modelVersions: options.modelVersions
		});
		const output = validateOutput(options.output ?? 'both');
		checkBounds('chunkSec', options.chunkSec, 5, 300);
		checkBounds('outputTtlSec', options.outputTtlSec, 3600, 78000);
		checkBounds('maxDurationSec', options.maxDurationSec, 1, MAX_MEDIA_DURATION_SEC);

		if (options.modelOptions) {
			const modelSet = new Set(models);
			for (const key of Object.keys(options.modelOptions)) {
				if (!modelSet.has(key)) {
					throw new ValidationError(`modelOptions references ${JSON.stringify(key)}, which is not in models.`, {
						code: 'invalid_request'
					});
				}
			}
		}

		let filename = options.filename;
		let contentType = options.contentType;
		if (options.data !== undefined) {
			filename = filename ?? 'input.bin';
			contentType = contentType ?? guessContentType(filename);
		} else if (!filename && options.sourceUri) {
			try {
				filename = new URL(options.sourceUri).pathname;
			} catch {
				filename = options.sourceUri;
			}
		}

		// What the job is, said before anything is uploaded: data whose kind cannot be told is not sent at all.
		const mediaKind = options.mediaKind ?? inferMediaKind(filename, contentType);
		if (!mediaKind) {
			throw new ValidationError(
				"Could not infer mediaKind from filename or contentType; pass mediaKind: 'video' | 'audio' | 'image' | 'document'.",
				{ code: 'invalid_request' }
			);
		}
		validateMediaKind(mediaKind);
		if (options.idempotencyKey !== undefined && (options.idempotencyKey.length < 8 || options.idempotencyKey.length > 200)) {
			throw new ValidationError('idempotencyKey must be between 8 and 200 characters.', {
				code: 'invalid_idempotency_key'
			});
		}
		const sourceUri =
			options.data !== undefined ? (await this.uploadBytes(options.data, { filename: filename as string, contentType })).source_uri : options.sourceUri;

		const jsonBody: Record<string, unknown> = {
			models,
			media_kind: mediaKind,
			source_uri: sourceUri,
			output
		};
		if (modelVersions) jsonBody.model_versions = modelVersions;
		if (options.modelOptions) jsonBody.model_options = options.modelOptions;
		if (options.preset !== undefined) jsonBody.preset = options.preset;
		if (options.chunkSec !== undefined) jsonBody.chunk_sec = options.chunkSec;
		if (options.outputTtlSec !== undefined) jsonBody.output_ttl_sec = options.outputTtlSec;
		if (options.webhookUrl !== undefined) jsonBody.webhook_url = options.webhookUrl;
		if (options.maxDurationSec !== undefined) jsonBody.max_duration_sec = options.maxDurationSec;
		if (options.sandbox !== undefined) jsonBody.sandbox = options.sandbox;

		const extraHeaders: Record<string, string> = {};
		if (options.idempotencyKey !== undefined) {
			extraHeaders['Idempotency-Key'] = options.idempotencyKey;
		}

		const payload = await this.requestJson('POST', '/v1/analyze', {
			jsonBody,
			authenticated: true,
			extraHeaders: Object.keys(extraHeaders).length > 0 ? extraHeaders : undefined,
			retryable: options.idempotencyKey !== undefined
		});
		return this.parseJobResponse(payload);
	}

	/** List recent batch jobs via `GET /v1/jobs`. */
	async listJobs(options: { limit?: number } = {}): Promise<BatchJob[]> {
		if (this.runtime !== 'cloud') {
			throw new ValidationError("listJobs() requires runtime='cloud'.", { code: 'invalid_request' });
		}
		const limit = options.limit ?? 20;
		if (!Number.isInteger(limit) || limit < 1 || limit > 100) {
			throw new ValidationError('limit must be an integer between 1 and 100.', { code: 'invalid_request' });
		}
		const payload = await this.requestJson('GET', `/v1/jobs?limit=${limit}`, {
			authenticated: true,
			retryable: true
		});
		if (typeof payload !== 'object' || payload === null || !Array.isArray((payload as { jobs?: unknown }).jobs)) {
			throw new MilliframeError('GET /v1/jobs returned an unexpected payload.');
		}
		const jobs = (payload as { jobs: unknown[] }).jobs;
		if (!jobs.every(isBatchJob)) throw new MilliframeError('GET /v1/jobs returned an unexpected payload.');
		return jobs as BatchJob[];
	}

	/** Fetch one batch job via `GET /v1/jobs/{job_id}` (with freshly signed artifact URLs). */
	async getJob(jobId: string): Promise<BatchJob> {
		if (this.runtime !== 'cloud') {
			throw new ValidationError("getJob() requires runtime='cloud'.", { code: 'invalid_request' });
		}
		if (!jobId || jobId.trim().length === 0) {
			throw new ValidationError('jobId must be a non-empty string.', { code: 'invalid_request' });
		}
		const payload = await this.requestJson('GET', `/v1/jobs/${encodeURIComponent(jobId.trim())}`, {
			authenticated: true,
			retryable: true
		});
		return this.parseJobResponse(payload);
	}

	/** Fetch the standalone custody receipt via `GET /v1/jobs/{job_id}/receipt`. */
	async getReceipt(jobId: string): Promise<CustodyReceipt> {
		if (this.runtime !== 'cloud') {
			throw new ValidationError("getReceipt() requires runtime='cloud'.", { code: 'invalid_request' });
		}
		if (!jobId || jobId.trim().length === 0) {
			throw new ValidationError('jobId must be a non-empty string.', { code: 'invalid_request' });
		}
		const payload = await this.requestJson('GET', `/v1/jobs/${encodeURIComponent(jobId.trim())}/receipt`, {
			authenticated: true,
			retryable: true
		});
		if (typeof payload !== 'object' || payload === null || Array.isArray(payload)) {
			throw new MilliframeError('GET /v1/jobs/{job_id}/receipt returned an unexpected payload.');
		}
		return payload as CustodyReceipt;
	}

	/** Poll `GET /v1/jobs/{job_id}` with bounded exponential backoff until terminal state. */
	async waitForJob(jobId: string, options: WaitForJobOptions = {}): Promise<BatchJob> {
		const pollIntervalMs = options.pollIntervalMs ?? 1_000;
		const maxPollIntervalMs = options.maxPollIntervalMs ?? 10_000;
		const backoffFactor = options.backoffFactor ?? 1.5;
		const timeoutMs = options.timeoutMs ?? 600_000;
		if (pollIntervalMs <= 0 || maxPollIntervalMs <= 0 || timeoutMs <= 0) {
			throw new ValidationError('pollIntervalMs, maxPollIntervalMs, and timeoutMs must be > 0.', {
				code: 'invalid_request'
			});
		}
		if (backoffFactor < 1) {
			throw new ValidationError('backoffFactor must be >= 1.', { code: 'invalid_request' });
		}

		const deadline = Date.now() + timeoutMs;
		let delay = pollIntervalMs;

		while (true) {
			const job = await this.getJob(jobId);
			if (isTerminalStatus(job.status)) {
				if (options.throwOnFailure && job.status === 'failed') {
					throw jobFailed(job);
				}
				return job;
			}
			const remaining = deadline - Date.now();
			if (remaining <= 0) {
				throw new JobTimeoutError(
					`Timed out after ${timeoutMs}ms waiting for job ${jobId} (last status: ${job.status}).`
				);
			}
			await sleepMs(Math.min(delay, remaining));
			delay = Math.min(delay * backoffFactor, maxPollIntervalMs);
		}
	}

	/**
	 * Download a job artifact by `BatchJob` (verified), or by URL (as it comes).
	 *
	 * From a `BatchJob`, the job's custody receipt is verified before any request is sent: its digest, its structure and
	 * key family, the request it binds (the job's own), the Cloud signing boundary, and what the job says (a failed job
	 * hands nothing on). The artifact must then have a digest of its own in the receipt (`custody.outputs_sha256`;
	 * `output_media` may be bound as `output_sha256`), and that digest must not be the input's own: an input bound as its
	 * own transformed output is refused. Any of these throws `VerificationError` and nothing is requested. The bytes
	 * downloaded are held to that digest before they are returned (`VerificationError` otherwise); `audit_certificate`
	 * is held to the job's own receipt. `verifyDigest: false` skips only that last comparison, to inspect bytes that do
	 * not match; the receipt is verified all the same.
	 *
	 * With `destination` (Node.js) the artifact is never held in memory: it is written a piece at a time, each hashed as it
	 * comes, into a file of its own beside `destination`, and takes that name (replacing what was there) only once it is
	 * whole and its digest holds. A download that fails its digest or stops half way leaves nothing behind, and a file
	 * already at `destination` is left as it was. The path is returned.
	 *
	 * A bare URL carries no receipt, so its bytes come back as they are: pass the job to have them verified.
	 */
	downloadOutput(urlOrJob: string | BatchJob, options: DownloadToFileOptions): Promise<string>;
	downloadOutput(urlOrJob: string | BatchJob, options?: DownloadOutputOptions): Promise<Uint8Array>;
	async downloadOutput(
		urlOrJob: string | BatchJob,
		options: DownloadOutputOptions & { destination?: string } = {}
	): Promise<Uint8Array | string> {
		const artifact = options.artifact ?? 'output_media';
		const verifyDigest = options.verifyDigest ?? true;
		const destination = options.destination;
		if (destination !== undefined && (typeof destination !== 'string' || destination.length === 0)) {
			throw new ValidationError('destination is the path of the file to write the artifact to.', { code: 'invalid_request' });
		}
		let url: string;
		let expectedDigest: string | null = null;
		let certificateOf: CustodyReceipt | null = null;

		if (typeof urlOrJob === 'string') {
			url = urlOrJob;
		} else {
			// The receipt before the download: nothing is requested on a record that does not hold.
			const resolved = await this.verifiedJobArtifact(urlOrJob, artifact);
			url = resolved.url;
			expectedDigest = resolved.digest;
			if (artifact === 'audit_certificate') certificateOf = urlOrJob.custody ?? null;
		}

		validateHttpUrl(url);
		const headers: Record<string, string> = {};
		if (this.runtime === 'cloud' && this.apiKey) {
			try {
				if (new URL(url).origin === new URL(this.baseUrl).origin) {
					headers.authorization = `Bearer ${this.apiKey}`;
				}
			} catch {
				// Ignore malformed comparison; validateHttpUrl already verified.
			}
		}

		// The digest before the bytes: nothing that fails is returned or given its name.
		const held = async (actual: string | null, read: () => Promise<Uint8Array>): Promise<void> => {
			if (verifyDigest && expectedDigest !== null && actual !== expectedDigest) {
				throw new VerificationError(
					`Downloaded artifact ${JSON.stringify(artifact)} failed SHA-256 verification: expected ${expectedDigest}, got ${actual}.`,
					{ problems: [`${artifact} is not the file the job's custody record binds`], codes: [ProblemCode.OUTPUT_MISMATCH] }
				);
			}
			if (verifyDigest && certificateOf !== null) {
				const mismatch = certificateProblem(await read(), certificateOf);
				if (mismatch !== null) {
					throw new VerificationError(`The downloaded audit certificate is not the job's own receipt: ${mismatch}`, {
						problems: ["audit_certificate is not the job's own custody record"],
						codes: [ProblemCode.OUTPUT_MISMATCH]
					});
				}
			}
		};

		if (destination !== undefined && (await nodeFiles()) === null) {
			throw new ValidationError('destination names a file to write, which a client does in Node.js only: leave it out to have the bytes.', {
				code: 'invalid_request'
			});
		}
		const response = await this.requestRaw('GET', url, { headers, timeoutMs: this.transferTimeoutMs, retryable: true });
		if (destination !== undefined) {
			// A certificate is the job's receipt, a small file: read back whole to be compared with it.
			return receiveToFile(response, destination, url, (actual, written) => held(actual, () => readBack(written)));
		}
		let bytes: Uint8Array;
		try {
			bytes = new Uint8Array(await response.arrayBuffer());
		} catch (cause) {
			const reason = cause instanceof Error ? cause.message : String(cause);
			throw new MilliframeError(`${url} could not be read to its end: ${reason}`, { cause });
		}
		await held(verifyDigest && expectedDigest !== null ? await sha256Bytes(bytes) : null, async () => bytes);
		return bytes;
	}

	/** Where `artifact` is and the digest its bytes must have, once the job's receipt holds: before any request. */
	private async verifiedJobArtifact(job: BatchJob, artifact: string): Promise<{ url: string; digest: string | null }> {
		const custody = job.custody ?? null;
		if (custody === null || typeof custody !== 'object') {
			throw new VerificationError(
				`Job ${job.job_id} carries no custody receipt (status: ${job.status}): nothing vouches for what it hands on, so nothing is downloaded.`,
				{ problems: ['the job has no custody record'], codes: [ProblemCode.RECEIPT_MISSING] }
			);
		}
		const { problems: found } = await verifyCustody(job);
		// An output bound under the input's own digest is judged for the artifact asked for, below: another output's does
		// not keep the job's own record (its events) from being read.
		const problems = found.filter((problem) => problem.code !== ProblemCode.INPUT_AS_OUTPUT);
		if (problems.length > 0) {
			throw verificationError(`Job ${job.job_id}'s custody receipt does not hold, so nothing is downloaded.`, problems);
		}
		const resolved = this.resolveJobArtifact(job, artifact);
		if (artifact === 'audit_certificate') return { url: resolved.url, digest: null };
		if (resolved.digest === null) {
			throw new VerificationError(
				`Job ${job.job_id}'s receipt binds no digest for ${JSON.stringify(artifact)}: nothing could vouch for its bytes, so nothing is downloaded.`,
				{ problems: [`outputs_sha256.${artifact} is not bound`], codes: [ProblemCode.OUTPUT_UNBOUND] }
			);
		}
		if (resolved.digest === custody.input_sha256) {
			// A job states no verdict of its own, so nothing here can show a clean pass-through: refused, strictly.
			throw new VerificationError(
				`Job ${job.job_id} binds ${JSON.stringify(artifact)} under the input's own digest: the source stands in for its output, so nothing is downloaded.`,
				{ problems: [`outputs_sha256.${artifact} is the input's own digest`], codes: [ProblemCode.INPUT_AS_OUTPUT] }
			);
		}
		return resolved;
	}

	private resolveJobArtifact(job: BatchJob, artifact: string): { url: string; digest: string | null } {
		if (!job.artifacts) {
			throw new ValidationError(`Job ${job.job_id} has no downloadable artifacts (status: ${job.status}).`, {
				code: 'artifacts_unavailable'
			});
		}
		const outputsSha = job.custody?.outputs_sha256 ?? null;
		let url: string | null | undefined;
		let digest: string | null = null;

		if (artifact === 'output_media') {
			url = job.artifacts.output_media_url;
			digest = outputsSha?.output_media ?? job.custody?.output_sha256 ?? null;
		} else if (artifact === 'events_jsonl') {
			url = job.artifacts.events_jsonl_url;
			digest = outputsSha?.events_jsonl ?? null;
		} else if (artifact === 'audit_certificate') {
			url = job.artifacts.audit_certificate_url;
			digest = null;
		} else {
			url = job.artifacts.output_media_urls?.[artifact] ?? job.artifacts.structured_urls?.[artifact];
			digest = outputsSha !== null && Object.prototype.hasOwnProperty.call(outputsSha, artifact) ? (outputsSha[artifact] ?? null) : null;
		}

		if (!url) {
			throw new ValidationError(`Artifact ${JSON.stringify(artifact)} is not present on job ${job.job_id}.`, {
				code: 'artifact_not_found'
			});
		}
		return { url, digest };
	}

	/**
	 * Run analysis across Cloud API, self-hosted containers, or local browser WASM:
	 * - `cloud`: uploads local bytes (if needed), submits `POST /v1/analyze` (`BatchJob`),
	 *   and optionally polls to completion when `wait: true`.
	 * - `self_hosted`: posts raw bytes to `POST /v1/analyze` (`InferenceEvent`).
	 * - `browser_wasm`: executes in-process via the attached `localAdapter` (`InferenceEvent`).
	 *
	 * An option the runtime would leave unread is refused with `ValidationError` before anything is sent, never dropped:
	 * - A Cloud job's own options (`preset`, `chunkSec`, `outputTtlSec`, `webhookUrl`, `maxDurationSec`, `sandbox`,
	 *   `idempotencyKey`, `wait`, `pollIntervalMs`, `waitTimeoutMs`) on a self-hosted server or a browser pack, which
	 *   analyze the data within the call and keep nothing; `sandbox` and `wait` only when true. `pollIntervalMs` and
	 *   `waitTimeoutMs` on the Cloud as well, without `wait: true`.
	 * - `sourceUri` off the Cloud, and a version pin (`modelVersions`, `model@version`) on a self-hosted server or a
	 *   browser pack, which run the pack they mount (`status().models` names its version).
	 * - On the Cloud API, which has none of them: a `mode` other than enforce, `sessionId` and `payload: true`.
	 * - `output` says what a run delivers, and its custody record binds it (`'both'` on the Cloud by default). A
	 *   self-hosted server and a browser pack deliver the event (`'json'`), and the payload as well under
	 *   `payload: true` (`'both'`): another `output` there is refused.
	 *
	 * The Cloud runs the packs a job names (`model`, `models`) and no other, so a Cloud call that names none is refused.
	 * A self-hosted server and a browser pack run the packs they mount where a call names none.
	 *
	 * `filename`, `contentType` and `mediaKind` say what the data is: the Cloud API reads them, a self-hosted server is
	 * sent the content type, and a browser pack reads the data itself.
	 *
	 * Every event is held to what it says before it is returned (`semantics`): `ok` is the boolean its verdict fixes, a
	 * refusal hands nothing on and recommends no release, no output is the input's own digest. An event from a
	 * self-hosted server or a browser pack that carries a receipt is held to it as well: its digest, its result, the
	 * input sent and the request sent (an answer of the event alone binds `output` json). Anything that does not hold
	 * throws `VerificationError` in place of a result. What pays for a Cloud job, and what it reserves while it runs,
	 * are as `createJob` says.
	 *
	 * `payload: true` (a self-hosted server, or a browser pack whose adapter hands back what it hands on:
	 * `MountedPack`, `BrowserPackWorker`) answers with an `Analysis`: the event, and what a pack handed on in place of
	 * the input (doc-redact's redacted PDF, agent-payload-cdr's sanitized message) as a `Payload`, or `null` where the
	 * event binds none. Before it is returned, the payload's SHA-256 is held to `custody.outputs_sha256.<name>`,
	 * the event to its own result digest and custody digest, the input to `input_sha256`, and the request it was sent
	 * (packs, `modelOptions`, `mode`) to `params_sha256`, so a document made from other options than yours is refused;
	 * doc-redact's terms are bound by their number, never hashed. Anything that does not hold throws
	 * `VerificationError`.
	 */
	analyze(options: AnalyzeOptions & { payload: true }): Promise<Analysis>;
	analyze(options: AnalyzeOptions & { payload?: false }): Promise<AnalyzeResult<R>>;
	analyze(options: AnalyzeOptions & PayloadOption): Promise<AnalyzeResult<R> | Analysis>;
	async analyze(options: AnalyzeOptions & PayloadOption): Promise<AnalyzeResult<R> | Analysis> {
		const mode = validateMode(options.mode ?? 'enforce');
		if (options.output !== undefined) validateOutput(options.output);
		if (options.mediaKind !== undefined) validateMediaKind(options.mediaKind);
		if (options.payload !== undefined && typeof options.payload !== 'boolean') {
			throw new ValidationError('payload must be true or false.', { code: 'invalid_request' });
		}
		const payload = options.payload === true;

		if (this.runtime === 'cloud') {
			if (payload) {
				throw new ValidationError(
					'payload: true is for a self-hosted server or a browser pack. A Cloud job hands its payload on as an output of the job: ' +
						"downloadOutput(job, { artifact: 'redacted_pdf' }) fetches it and checks its digest, and redactPdf() and sanitizePayload() wait for the job and fetch it.",
					{ code: 'invalid_request' }
				);
			}
			if (mode !== 'enforce' || options.sessionId !== undefined) {
				// The Cloud API takes neither (it answers 422 to both): said here, never dropped in silence.
				throw new ValidationError('mode and sessionId are settings of a self-hosted server; the Cloud API has neither.', {
					code: 'invalid_request'
				});
			}
			const unwaited = given({ pollIntervalMs: options.pollIntervalMs, waitTimeoutMs: options.waitTimeoutMs });
			if (unwaited.length > 0 && options.wait !== true) {
				const one = unwaited.length === 1;
				throw new ValidationError(
					`${unwaited.join(' and ')} only ${one ? 'says' : 'say'} how analyze() waits for the job: pass wait: true, or leave ${one ? 'it' : 'them'} out.`,
					{ code: 'invalid_request' }
				);
			}
			const job = await this.createJob(options);
			if (options.wait) {
				return (await this.waitForJob(job.job_id, {
					pollIntervalMs: options.pollIntervalMs,
					timeoutMs: options.waitTimeoutMs
				})) as AnalyzeResult<R>;
			}
			return job as AnalyzeResult<R>;
		}

		// A self-hosted server and a browser pack: the data is analyzed within the call, and nothing is kept.
		const here = this.runtime === 'self_hosted' ? 'a self-hosted server' : 'a browser pack';
		const unread = given({
			preset: options.preset,
			chunkSec: options.chunkSec,
			outputTtlSec: options.outputTtlSec,
			webhookUrl: options.webhookUrl,
			maxDurationSec: options.maxDurationSec,
			sandbox: options.sandbox,
			idempotencyKey: options.idempotencyKey,
			wait: options.wait,
			pollIntervalMs: options.pollIntervalMs,
			waitTimeoutMs: options.waitTimeoutMs
		});
		if (unread.length > 0) {
			const one = unread.length === 1;
			throw new ValidationError(
				`${unread.join(', ')} ${one ? 'is an option' : 'are options'} of a Cloud job (runtime: 'cloud'); ${here} analyzes the data ` +
					`within the call and keeps nothing, so ${one ? 'it' : 'they'} would do nothing here.`,
				{ code: 'invalid_request' }
			);
		}
		if (options.sourceUri !== undefined) {
			throw new ValidationError(`sourceUri names a file a Cloud job reads from storage; ${here} analyzes the data you pass.`, {
				code: 'invalid_request'
			});
		}
		if (options.data === undefined) {
			throw new ValidationError(`'data' is required for ${this.runtime} analysis.`, { code: 'invalid_request' });
		}
		const delivered = payload ? 'both' : 'json';
		if (options.output !== undefined && options.output !== delivered) {
			throw new ValidationError(
				`output: '${options.output}': ${here} answers with the event (output 'json'), and with the payload a pack hands on ` +
					"as well under payload: true (output 'both').",
				{ code: 'invalid_request' }
			);
		}
		// A server and a browser pack run the packs they mount: a pin, inline or in modelVersions, would select nothing.
		const named = options.model !== undefined || options.models !== undefined;
		const { models: resolvedModels, modelVersions: pins } = named
			? normalizeModels({ model: options.model, models: options.models, modelVersions: options.modelVersions })
			: { models: [] as string[], modelVersions: options.modelVersions };
		if (pins !== undefined && Object.keys(pins).length > 0) {
			throw new ValidationError(
				`A version pin (modelVersions, or model@version) is resolved by the Cloud API; ${here} runs the pack it mounts, ` +
					'and status().models names its version.',
				{ code: 'invalid_request' }
			);
		}

		if (this.runtime === 'browser_wasm') {
			if (!this.localAdapter) {
				throw new LocalRuntimeError(
					"runtime='browser_wasm' requires a mounted localAdapter (e.g. from WasmRuntime.mount(...))."
				);
			}
			const bytes = await normalizeBytes(options.data);
			// Held to what it says and, where it carries a receipt, to that receipt, the bytes it read and the request it
			// was sent; with the payload, to the payload's digest as well, and refused without a receipt.
			const held = await analyzeLocally(
				this.localAdapter,
				bytes,
				{ models: named ? resolvedModels : undefined, modelOptions: options.modelOptions, mode, sessionId: options.sessionId },
				payload,
				'the browser pack'
			);
			return payload ? held : (held.event as AnalyzeResult<R>);
		}

		// A Blob goes out as it is read, never held whole; bytes as a view of themselves.
		const data = isBlob(options.data) ? options.data : await normalizeBytes(options.data);
		const params = new URLSearchParams();
		if (resolvedModels.length > 0) params.set('models', resolvedModels.join(','));
		if (mode !== 'enforce') params.set('mode', mode);
		const query = params.toString() ? `?${params.toString()}` : '';

		const extraHeaders: Record<string, string> = {};
		let sentOptions: string | undefined;
		if (options.modelOptions) {
			sentOptions = optionsHeader(options.modelOptions as Record<string, unknown>);
			extraHeaders['x-mf-model-options'] = sentOptions;
		}
		if (options.sessionId) {
			extraHeaders['x-mf-session-id'] = options.sessionId;
		}
		const contentType = options.contentType ?? guessContentType(options.filename) ?? 'application/octet-stream';
		// What the server will read, read back before anything is sent: the request its receipt must bind.
		const request: SentRequest = { models: resolvedModels, modelOptions: readOptionsBack(sentOptions), mode };
		const input = await heldInput(data);

		if (payload) {
			return this.analyzeInParts(`/v1/analyze${query}`, data, input, contentType, extraHeaders, request);
		}
		const answer = await this.requestJson('POST', `/v1/analyze${query}`, {
			rawBody: data,
			authenticated: false,
			contentType,
			extraHeaders: Object.keys(extraHeaders).length > 0 ? extraHeaders : undefined,
			retryable: false
		});
		// Its JSON answer binds the request with output json: held to what it says, its receipt, the input sent and the
		// request sent.
		const { event: verified } = await heldToCustody(answer, null, input, `${this.baseUrl}/v1/analyze`, request, 'json', false);
		return verified as AnalyzeResult<R>;
	}

	/**
	 * Check a PDF with doc-forensics: text a reader cannot see, instructions written for an AI, black boxes over text that
	 * is still there, edits made after the file was first saved. One call on every runtime: on the Cloud API a job is
	 * submitted and waited for, and its events fetched; on your own server or a browser pack the event comes back at
	 * once. Every answer is held to its custody record before it is returned (`Analysis`): its digests, the input sent,
	 * the request sent and its result. `evidenceText` puts the file's own text beside its digest.
	 */
	async auditPdf(data: Uint8Array | ArrayBuffer | Blob, options: AuditPdfOptions = {}): Promise<Analysis> {
		const asked: Record<string, unknown> = {};
		if (options.evidenceText !== undefined && flag(options.evidenceText, 'evidenceText')) asked.evidence_text = true;
		return this.runPack('doc-forensics', data, {
			...options,
			filename: options.filename ?? 'document.pdf',
			contentType: 'application/pdf',
			options: asked,
			payload: false,
			call: 'auditPdf()'
		});
	}

	/**
	 * Check a Word, Excel or PowerPoint file (`.docx`, `.xlsx`, `.pptx`, legacy `.doc`, `.xls`, `.ppt`) or an `.eml`
	 * message with office-forensics: hidden text, very hidden sheets, macros, tracked changes that still hold deleted
	 * text. As `auditPdf` runs, and `evidenceText` likewise.
	 */
	async auditOffice(data: Uint8Array | ArrayBuffer | Blob, options: AuditOfficeOptions = {}): Promise<Analysis> {
		const asked: Record<string, unknown> = {};
		if (options.evidenceText !== undefined && flag(options.evidenceText, 'evidenceText')) asked.evidence_text = true;
		const filename = options.filename ?? 'document.bin';
		return this.runPack('office-forensics', data, {
			...options,
			filename,
			contentType: options.contentType ?? guessContentType(filename) ?? 'application/octet-stream',
			options: asked,
			payload: false,
			call: 'auditOffice()'
		});
	}

	/**
	 * Cut text, images and shapes out of a PDF for good with doc-redact, and check the result: the event and the redacted
	 * PDF (`payload.bytes`), held to its custody record (its SHA-256 among it) before they are returned; `payload` is
	 * `null` where the pack refused the file and wrote nothing. `terms` never reach any answer, log or record. With no
	 * `rules`, `terms` or `regions`, the pack runs every rule it has.
	 */
	async redactPdf(data: Uint8Array | ArrayBuffer | Blob, options: RedactPdfOptions = {}): Promise<Analysis> {
		const asked: Record<string, unknown> = {};
		if (options.rules !== undefined) asked.rules = options.rules === 'all' ? 'all' : textList(options.rules, "rules (a list of rule names, or 'all')");
		if (options.terms !== undefined && options.terms.length > 0) asked.deny_terms = textList(options.terms, 'terms');
		if (options.regions !== undefined && options.regions.length > 0) {
			if (!Array.isArray(options.regions)) throw new ValidationError('regions must be a list of boxes.', { code: 'invalid_request' });
			asked.regions = options.regions.map(region);
		}
		if (options.exemption !== undefined) asked.exemption = options.exemption;
		if (options.fill !== undefined) {
			if (options.fill !== 'black' && options.fill !== 'white') throw new ValidationError("fill is 'black' or 'white'.", { code: 'invalid_request' });
			asked.fill = options.fill;
		}
		if (options.allowUndecodableText !== undefined) asked.allow_undecodable_text = flag(options.allowUndecodableText, 'allowUndecodableText');
		return this.runPack('doc-redact', data, {
			...options,
			filename: options.filename ?? 'document.pdf',
			contentType: 'application/pdf',
			options: asked,
			payload: true,
			call: 'redactPdf()'
		});
	}

	/**
	 * Take out of an agent's payload (an MCP JSON-RPC message, any JSON, or text such as a tool result or a fetched page)
	 * what a model reads and a person does not see, with agent-payload-cdr: the event and the payload to hand on in its
	 * place (`payload.bytes`), held to the event's custody record. `payload` is `null` where the input passes as it came
	 * (verdict `ok`) or nothing may pass (`block`): the event's verdict says which.
	 */
	async sanitizePayload(payload: string | Uint8Array | ArrayBuffer, options: SanitizePayloadOptions = {}): Promise<Analysis> {
		const bytes = typeof payload === 'string' ? new TextEncoder().encode(payload) : await normalizeBytes(payload);
		const asText = options.asText !== undefined && flag(options.asText, 'asText');
		const asked: Record<string, unknown> = { input: asText ? 'text' : 'payload' };
		if (options.imageHosts !== undefined) asked.image_hosts = textList(options.imageHosts, 'imageHosts');
		if (options.plain !== undefined) asked.plain = flag(options.plain, 'plain');
		if (options.toolPin !== undefined) {
			if (options.toolPin === null || typeof options.toolPin !== 'object' || Array.isArray(options.toolPin)) {
				throw new ValidationError('toolPin must be the pin object an earlier tools/list was pinned to.', { code: 'invalid_request' });
			}
			asked.tool_pin = options.toolPin;
		}
		let first = 0;
		while (first < bytes.length && (bytes[first] === 0x20 || bytes[first] === 0x09 || bytes[first] === 0x0a || bytes[first] === 0x0d)) first += 1;
		const asJson = !asText && (bytes[first] === 0x7b || bytes[first] === 0x5b);
		return this.runPack('agent-payload-cdr', bytes, {
			...options,
			filename: options.filename ?? (asJson ? 'payload.json' : 'payload.txt'),
			contentType: asJson ? 'application/json' : 'text/plain; charset=utf-8',
			options: asked,
			payload: true,
			call: 'sanitizePayload()'
		});
	}

	/**
	 * Judge a model file (`.safetensors`, `.gguf`, `.onnx`, a pickle or a PyTorch archive) with agent-payload-cdr's weight
	 * gate: what in it runs code when it is loaded, and whether it can be read whole. The event's verdict is `block`
	 * (`recommended_action` `quarantine_artifact`) for a file that must not be loaded, and the event is held to its
	 * custody record like every check's. In a page, `auditWeightFile()` of `milliframe/browser` judges a file of any size
	 * from the stretches of it the gate asks for, without holding it in memory.
	 */
	async auditWeights(data: Uint8Array | ArrayBuffer | Blob, options: AuditWeightsOptions = {}): Promise<Analysis> {
		const named = (data as unknown as { name?: unknown }).name;
		const filename = options.filename ?? (typeof named === 'string' && named.length > 0 ? named : 'model.bin');
		const asked: Record<string, unknown> = { input: 'artifact' };
		const extension = weightExtension(options.extension, filename);
		if (extension !== undefined) asked.extension = extension;
		if (options.allowedGlobals !== undefined) {
			if (!Array.isArray(options.allowedGlobals) || !options.allowedGlobals.every((pair) => Array.isArray(pair) && pair.length === 2 && pair.every((part) => typeof part === 'string' && part.length > 0))) {
				throw new ValidationError('allowedGlobals must be a list of [module, name] pairs.', { code: 'invalid_request' });
			}
			asked.allowed_globals = options.allowedGlobals.map((pair) => [...pair]);
		}
		if (options.trustedDomains !== undefined) asked.trusted_domains = textList(options.trustedDomains, 'trustedDomains');
		return this.runPack('agent-payload-cdr', data, {
			...options,
			filename,
			contentType: 'application/octet-stream',
			options: asked,
			payload: false,
			call: 'auditWeights()'
		});
	}

	/**
	 * The events a Cloud job wrote (its `events.jsonl`), each read with every number kept as it was written. The job's
	 * receipt is verified before anything is fetched, the file is held to its digest once it is, and each event to what it
	 * says; where the receipt binds an event's result (a document job writes one event), that event is held to it too.
	 */
	async readEvents(job: BatchJob): Promise<InferenceEvent[]> {
		if (this.runtime !== 'cloud') {
			throw new ValidationError("readEvents() reads a Cloud job's events; a self-hosted server and a browser pack answer with the event itself.", {
				code: 'invalid_request'
			});
		}
		const events = eventLines(await this.downloadOutput(job, { artifact: 'events_jsonl' }), job.job_id);
		for (const event of events) {
			const said = semanticProblems(event);
			if (said.length > 0) throw verificationError(`An event of job ${job.job_id} contradicts itself.`, said);
		}
		if (job.custody?.outputs_sha256 && Object.prototype.hasOwnProperty.call(job.custody.outputs_sha256, 'result')) {
			if (events.length !== 1) {
				throw new VerificationError(`Job ${job.job_id}'s receipt binds one event's result, and its events.jsonl holds ${events.length}.`, {
					problems: [`events.jsonl holds ${events.length} events, and the receipt binds the result of one`],
					codes: [ProblemCode.RESULT_UNBOUND]
				});
			}
			const { problems } = await verifyCustody(job, { event: events[0] });
			const found = problems.filter((problem) => problem.code !== ProblemCode.INPUT_AS_OUTPUT);
			if (found.length > 0) throw verificationError(`Job ${job.job_id}'s event does not hold to its receipt.`, found);
		}
		return events as unknown as InferenceEvent[];
	}

	/**
	 * One pack over one file, on whichever runtime this client is, and its answer held before it is returned. On a
	 * self-hosted server and a browser pack, `analyze()` holds what it sends and what comes back; an answer that carries
	 * no custody record vouches for nothing and is refused. On the Cloud API, the job's.
	 */
	private async runPack(model: string, data: Uint8Array | ArrayBuffer | Blob, run: PackRun): Promise<Analysis> {
		// A Blob sent to the Cloud API or to a server is read as it goes out, never held whole; a browser pack reads bytes.
		const input = isBlob(data) && this.runtime !== 'browser_wasm' ? data : await normalizeBytes(data);
		if ((isBlob(input) ? input.size : input.byteLength) < 1) {
			throw new ValidationError(`${run.call} was given an empty file: there is nothing to check.`, { code: 'invalid_request' });
		}
		const modelOptions = run.options !== undefined && Object.keys(run.options).length > 0 ? ({ [model]: run.options } as ModelOptionsMap) : undefined;
		if (this.runtime === 'cloud') {
			// How the job is waited for is said before anything is uploaded or submitted.
			for (const [label, value] of [['waitTimeoutMs', run.waitTimeoutMs], ['pollIntervalMs', run.pollIntervalMs]] as const) {
				if (value !== undefined && (typeof value !== 'number' || !Number.isFinite(value) || value <= 0)) {
					throw new ValidationError(`${label} must be a number of milliseconds above 0.`, { code: 'invalid_request' });
				}
			}
			return this.runPackJob(model, input, modelOptions, run);
		}
		const unwaited = given({ waitTimeoutMs: run.waitTimeoutMs, pollIntervalMs: run.pollIntervalMs });
		const here = this.runtime === 'self_hosted' ? 'a self-hosted server' : 'a browser pack';
		if (unwaited.length > 0) {
			throw new ValidationError(`${unwaited.join(' and ')} say how a Cloud job is waited for; ${here} answers within the call.`, {
				code: 'invalid_request'
			});
		}
		let analysis: Analysis;
		if (this.runtime === 'browser_wasm') {
			const adapter = this.localAdapter;
			if (!adapter) throw new LocalRuntimeError("runtime='browser_wasm' requires a mounted localAdapter (e.g. from WasmRuntime.mount(...)).");
			const mounts = Object.keys(adapter.models());
			if (!mounts.includes(model)) {
				throw new ValidationError(`${run.call} runs ${model}; this browser pack mounts ${mounts.join(', ') || 'nothing'}.`, { code: 'invalid_request' });
			}
			analysis = await analyzeLocally(adapter, input as Uint8Array, { models: [model], modelOptions, mode: 'enforce' }, run.payload, 'the browser pack');
		} else if (run.payload) {
			analysis = await this.analyze({ data: input, filename: run.filename, contentType: run.contentType, model, modelOptions, payload: true });
		} else {
			const event = (await this.analyze({ data: input, filename: run.filename, contentType: run.contentType, model, modelOptions })) as InferenceEvent;
			analysis = { event, payload: null };
		}
		if (analysis.event.custody === null || analysis.event.custody === undefined) {
			throw new VerificationError(`The answer to ${run.call} carries no custody record, so nothing vouches for it.`, {
				problems: ['the answer has no custody record'],
				codes: [ProblemCode.RECEIPT_MISSING]
			});
		}
		return analysis;
	}

	/**
	 * A check on the Cloud API: the file uploaded once, the job submitted with a key of its own (a retry of the submission
	 * cannot run it twice) and waited for; then its events and the file it hands on fetched, and held. Where the account
	 * runs as many jobs as it may (`concurrency_limit`), the submission waits for room: `waitTimeoutMs` bounds the wait for
	 * room and for the job together. `downloadOutput`
	 * holds the job's receipt before it fetches anything, and each file to its digest; then the one event to the receipt
	 * beside the input sent, and the receipt to the request this client sent, which the job's own statement of it could
	 * differ from.
	 */
	private async runPackJob(model: string, data: Uint8Array | Blob, modelOptions: ModelOptionsMap | undefined, run: PackRun): Promise<Analysis> {
		const output: OutputMode = run.payload ? 'both' : 'json';
		const deadline = Date.now() + (run.waitTimeoutMs ?? 600_000);
		// Held by its digest, taken before it is uploaded once (a Blob is read as it goes out, never held whole).
		const sent = await heldInput(data);
		const upload = await this.uploadBytes(data, { filename: run.filename ?? 'input.bin', contentType: run.contentType });
		const key = submissionKey();
		let job: BatchJob;
		for (let pause = run.pollIntervalMs ?? 1_000; ; pause = Math.min(pause * 1.5, 10_000)) {
			try {
				job = await this.createJob({
					sourceUri: upload.source_uri,
					filename: run.filename,
					contentType: run.contentType,
					model,
					mediaKind: 'document',
					modelOptions,
					output,
					idempotencyKey: key
				});
				break;
			} catch (error) {
				// The account runs as many jobs as it may at once. A refused submission leaves nothing behind (no job, no
				// reservation), so it goes again under the same key once one may have ended, until the check's time is up.
				const left = deadline - Date.now();
				if (!(error instanceof RateLimitError) || error.code !== 'concurrency_limit' || left <= 0) throw error;
				await sleepMs(Math.min(error.retryAfterSec !== undefined ? error.retryAfterSec * 1000 : pause, left, 30_000));
			}
		}
		if (!isTerminalStatus(job.status)) {
			job = await this.waitForJob(job.job_id, { pollIntervalMs: run.pollIntervalMs, timeoutMs: Math.max(deadline - Date.now(), 1) });
		}
		if (job.status !== 'completed') throw jobFailed(job);
		const custody = job.custody;
		if (custody === null || custody === undefined) {
			throw new VerificationError(`Job ${job.job_id} carries no custody receipt, so nothing vouches for its answer.`, {
				problems: ['the job has no custody record'],
				codes: [ProblemCode.RECEIPT_MISSING]
			});
		}
		const events = eventLines(await this.downloadOutput(job, { artifact: 'events_jsonl' }), job.job_id);
		if (events.length !== 1) throw new MilliframeError(`A document job answers with one event; job ${job.job_id}'s events.jsonl holds ${events.length}.`);
		const [event] = events;
		const [inputOption, sentSha256] = custodyInput(sent);
		const { verification, problems } = await verifyCustody(job, { ...inputOption, event }, sentSha256);
		if (problems.length > 0) throw verificationError(`Job ${job.job_id}'s answer does not hold to its receipt.`, problems);
		if (verification.checkedFiles.result !== true) {
			throw new VerificationError(`Job ${job.job_id}'s receipt binds no result, so nothing vouches for its answer.`, {
				problems: ['custody.outputs_sha256.result is missing'],
				codes: [ProblemCode.RESULT_UNBOUND]
			});
		}
		const wanted = await computeParamsSha256({ models: [model], modelOptions: modelOptions as Record<string, Record<string, unknown>> | undefined, output, mode: 'enforce' });
		if (wanted !== custody.params_sha256) {
			throw new VerificationError(
				`Job ${job.job_id}'s receipt binds another request than the one sent (${model}, its options, output ${output}): what ran is not what was asked.`,
				{ problems: ['params_sha256 is not the hash of the request that was sent'], codes: [ProblemCode.REQUEST_MISMATCH] }
			);
		}
		return { event: event as unknown as InferenceEvent, payload: run.payload ? await this.jobPayload(job, event) : null, job };
	}

	/**
	 * The one payload a held job hands on, fetched from the link the job states and held to the digest its receipt binds;
	 * `null` where the receipt binds none. A receipt that binds one the job states no link for is refused: its file
	 * cannot be had, and nothing stands in for it.
	 */
	private async jobPayload(job: BatchJob, event: Record<string, unknown>): Promise<Analysis['payload']> {
		const outputs = job.custody?.outputs_sha256 ?? {};
		const bound = Object.keys(outputs).filter((name) => name !== 'result' && name !== 'events_jsonl' && name !== 'output_media');
		if (bound.length === 0) return null;
		if (bound.length > 1) {
			throw new VerificationError(`Job ${job.job_id} binds ${bound.length} payloads (${bound.sort().join(', ')}): a check hands on one.`, {
				problems: bound.map((name) => `outputs_sha256.${name} is one of several payloads bound`),
				codes: [ProblemCode.PAYLOADS_AMBIGUOUS]
			});
		}
		const [name] = bound;
		const url = job.artifacts?.structured_urls?.[name] ?? job.artifacts?.output_media_urls?.[name];
		if (!url) {
			throw new VerificationError(
				`Job ${job.job_id} binds a payload (${name}) and states no link to it: an API from before payloads were handed on. Nothing stands in for it.`,
				{ problems: [`outputs_sha256.${name} is bound and was not handed back`], codes: [ProblemCode.PAYLOAD_MISSING] }
			);
		}
		const digest = outputs[name];
		const fetched = await this.downloadOutput(url, { verifyDigest: false });
		if ((await sha256Bytes(fetched)) !== digest) {
			throw new VerificationError(`The ${name} job ${job.job_id} handed on is not the file its receipt binds.`, {
				problems: [`${name} is not the file the job's custody record binds`],
				codes: [ProblemCode.OUTPUT_MISMATCH]
			});
		}
		const models = (event.models ?? {}) as Record<string, Record<string, unknown> | undefined>;
		const contentType =
			name === 'redacted_pdf' ? 'application/pdf' : models['agent-payload-cdr']?.payload === 'text' ? 'text/plain; charset=utf-8' : 'application/json';
		return { name, filename: name === 'redacted_pdf' ? 'redacted.pdf' : name === 'sanitized_payload' ? 'sanitized' : null, contentType, sha256: digest, bytes: fetched };
	}

	/**
	 * `POST /v1/analyze` asking for the answer in parts: the event, and the payload a pack handed on. An answer in parts
	 * binds the request with output both (the event and the document), a JSON answer with output json.
	 */
	private async analyzeInParts(
		path: string,
		data: Uint8Array | Blob,
		input: SentInput,
		contentType: string,
		extraHeaders: Record<string, string>,
		request: SentRequest
	): Promise<Analysis> {
		const url = this.baseUrl + path;
		const headers = this.buildHeaders({
			contentType,
			accept: PARTS_ACCEPT,
			extra: Object.keys(extraHeaders).length > 0 ? extraHeaders : undefined
		});
		const response = await this.requestRaw('POST', url, { body: sendable(data).body, headers, retryable: false });
		const body = new Uint8Array(await response.arrayBuffer());
		let parts: FormPart[] | null;
		try {
			const boundary = formDataBoundary(response.headers.get('content-type'));
			parts = boundary === null ? null : readFormData(body, boundary);
		} catch (cause) {
			if (!(cause instanceof MultipartError)) throw cause;
			throw new MilliframeError(`${url} did not answer with a readable answer in parts: ${cause.message}`, { cause });
		}
		if (parts === null) {
			// In JSON: a server from before answers in parts. Its event is held to the same record, and refused where it
			// binds a payload it did not hand back.
			let eventValue: unknown;
			try {
				eventValue = parseJson(body);
			} catch (cause) {
				throw new MilliframeError(`${url} did not answer with JSON.`, { cause });
			}
			return heldToCustody(eventValue, null, input, url, request, 'json');
		}
		const events = parts.filter((part) => part.name === 'event');
		if (events.length !== 1 || events[0].filename !== null) {
			throw new MilliframeError(`${url} answered in parts without its one event part.`);
		}
		const [eventPart] = events;
		if ((eventPart.contentType ?? '').split(';', 1)[0].trim().toLowerCase() !== 'application/json') {
			throw new MilliframeError(`${url} answered with an event part that is not JSON (${eventPart.contentType}).`);
		}
		let eventValue: unknown;
		try {
			// Read with every number literal kept, so that the event's result digest can be taken again from it.
			eventValue = parseJson(eventPart.bytes);
		} catch (cause) {
			throw new MilliframeError(`${url} answered with an event part that is not valid JSON.`, { cause });
		}
		const others = parts.filter((part) => part !== eventPart);
		if (others.length > 1) {
			throw new VerificationError(
				`${url} handed back ${others.length} payloads (${others.map((part) => part.name).join(', ')}): a run hands on one.`,
				{ problems: others.map((part) => `${part.name} is one of several payloads handed back`), codes: [ProblemCode.PAYLOADS_AMBIGUOUS] }
			);
		}
		return heldToCustody(eventValue, others[0] ?? null, input, url, request, 'both');
	}
}
