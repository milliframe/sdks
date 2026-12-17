/** Typed error hierarchy for the Milliframe JavaScript/TypeScript SDK. */

import type { Unit } from './types.js';

export interface ApiErrorOptions {
	cause?: unknown;
	statusCode?: number;
	code?: string;
	reasons?: readonly string[];
	extra?: Record<string, unknown>;
	body?: unknown;
}

/** Base error thrown by the Milliframe SDK. */
export class MilliframeError extends Error {
	constructor(message: string, options?: { cause?: unknown }) {
		super(message, options);
		this.name = 'MilliframeError';
	}
}

/** Structured error returned by the Milliframe Cloud API or a self-hosted server. */
export class ApiError extends MilliframeError {
	readonly statusCode?: number;
	readonly code?: string;
	readonly reasons: readonly string[];
	readonly extra: Record<string, unknown>;
	readonly body?: unknown;

	constructor(message: string, options: ApiErrorOptions = {}) {
		super(message, options.cause !== undefined ? { cause: options.cause } : undefined);
		this.name = 'ApiError';
		this.statusCode = options.statusCode;
		this.code = options.code;
		this.reasons = options.reasons ? [...options.reasons] : [];
		this.extra = options.extra ? { ...options.extra } : {};
		this.body = options.body;
	}
}

/** Raised on HTTP 401 when the API key is missing, invalid, or revoked. */
export class AuthenticationError extends ApiError {
	constructor(message: string, options: ApiErrorOptions = {}) {
		super(message, options);
		this.name = 'AuthenticationError';
	}
}

function finiteNumber(value: unknown): number | undefined {
	return typeof value === 'number' && Number.isFinite(value) ? value : undefined;
}

/**
 * Raised on HTTP 402: what pays for hosted jobs cannot cover this one, so it was not queued and nothing was reserved.
 * Nothing is charged per job: a job draws on minutes of media (video, audio) or scans that a plan includes each month
 * or that unit packs hold.
 *
 * `code` says which fell short: `'allowance_exhausted'`, the plan's month and the unit packs together;
 * `'units_exhausted'`, the unit packs of an account with no plan. The members say by how much, each `undefined` where
 * the answer does not state it. A shorter `maxDurationSec`, another pack or the plan's next month lets the job run.
 */
export class PaymentRequiredError extends ApiError {
	/** What the job is counted in: `'media_minutes'` (video, audio) or `'scans'`. */
	readonly unit?: Unit;
	/** What the job would reserve, in `unit`: one scan, or the minutes of its `maxDurationSec`. */
	readonly needed?: number;
	/** What the plan has left this month, in `unit` (`allowance_exhausted` only). */
	readonly planLeft?: number;
	/** What the unit packs hold that no job has reserved, in `unit`. */
	readonly packsLeft?: number;
	/** The day the plan's month renews, `YYYY-MM-01` (`allowance_exhausted` only). */
	readonly resetsOn?: string;

	constructor(message: string, options: ApiErrorOptions = {}) {
		super(message, options);
		this.name = 'PaymentRequiredError';
		const { unit, needed, plan_left: planLeft, packs_left: packsLeft, resets_on: resetsOn } = this.extra;
		this.unit = typeof unit === 'string' ? (unit as Unit) : undefined;
		this.needed = finiteNumber(needed);
		this.planLeft = finiteNumber(planLeft);
		this.packsLeft = finiteNumber(packsLeft);
		this.resetsOn = typeof resetsOn === 'string' ? resetsOn : undefined;
	}
}

/** Raised on HTTP 403 when the account lacks permission or terms acceptance. */
export class PermissionDeniedError extends ApiError {
	constructor(message: string, options: ApiErrorOptions = {}) {
		super(message, options);
		this.name = 'PermissionDeniedError';
	}
}

/** Raised on HTTP 404 when the requested job, receipt, or resource does not exist. */
export class NotFoundError extends ApiError {
	constructor(message: string, options: ApiErrorOptions = {}) {
		super(message, options);
		this.name = 'NotFoundError';
	}
}

/** Raised on HTTP 409 on state conflicts (unavailable model, reused idempotency key). */
export class ConflictError extends ApiError {
	constructor(message: string, options: ApiErrorOptions = {}) {
		super(message, options);
		this.name = 'ConflictError';
	}
}

/** Raised on HTTP 400/422 or invalid client arguments. */
export class ValidationError extends ApiError {
	constructor(message: string, options: ApiErrorOptions = {}) {
		super(message, options);
		this.name = 'ValidationError';
	}
}

/**
 * Raised on HTTP 429: `concurrency_limit`, as many jobs are running as the account runs at once; or
 * `sandbox_quota_exceeded`, the free Sandbox's month is used up until `extra.resets_on`, and a request that could be
 * retried is not.
 */
export class RateLimitError extends ApiError {
	readonly retryAfterSec?: number;

	constructor(message: string, options: ApiErrorOptions & { retryAfterSec?: number } = {}) {
		super(message, options);
		this.name = 'RateLimitError';
		this.retryAfterSec = options.retryAfterSec;
	}
}

/**
 * Raised on HTTP 503. `code === 'not_open'`: the hosted API is not open yet (`status()` says the same), and
 * asking again changes nothing until it opens; any other code is a passing outage.
 */
export class ServiceUnavailableError extends ApiError {
	constructor(message: string, options: ApiErrorOptions = {}) {
		super(message, options);
		this.name = 'ServiceUnavailableError';
	}
}

/** Raised when local browser WASM or local edge execution fails. */
export class LocalRuntimeError extends MilliframeError {
	constructor(message: string, options?: { cause?: unknown }) {
		super(message, options);
		this.name = 'LocalRuntimeError';
	}
}

/**
 * Thrown when a Cloud job ended without an answer: `failed` (its `error` says why, and whether running it again may
 * help) or `expired`. `jobId` names the job, `code` is its error's code (or its status where it states none),
 * `retryable` its error's own word, and `body` the job as it was read. An `ApiError`, as the job's refusal is the API's.
 */
export class JobFailedError extends ApiError {
	readonly jobId: string;
	readonly retryable: boolean;

	constructor(message: string, options: ApiErrorOptions & { jobId: string; retryable?: boolean }) {
		super(message, options);
		this.name = 'JobFailedError';
		this.jobId = options.jobId;
		this.retryable = options.retryable ?? false;
	}
}

/** Raised when polling a batch job exceeds the caller's timeout. */
export class JobTimeoutError extends MilliframeError {
	constructor(message: string, options?: { cause?: unknown }) {
		super(message, options);
		this.name = 'JobTimeoutError';
	}
}

/**
 * Thrown when an answer does not hold to its own custody record or contradicts itself, and is never returned.
 * `analyze({ payload: true })` throws it for a payload whose SHA-256 is not the one the event binds, a payload the event
 * binds and the server did not hand back, a part the event binds nothing under, an event whose own digests do not hold,
 * or an event about other bytes than the input sent. Every `analyze` throws it for an event that contradicts itself
 * (`ok: true` beside a `block` verdict, a refusal that hands a file on, an input bound as its own output).
 * `downloadOutput(job)` throws it before any request when the job's receipt does not hold or binds no digest for the
 * artifact, and after the download for bytes the job does not bind. `problems` lists every reason; `codes` names each
 * kind (`ProblemCode`).
 */
export class VerificationError extends MilliframeError {
	readonly problems: readonly string[];
	readonly codes: readonly string[];

	constructor(message: string, options: { cause?: unknown; problems?: readonly string[]; codes?: readonly string[] } = {}) {
		super(message, options.cause !== undefined ? { cause: options.cause } : undefined);
		this.name = 'VerificationError';
		this.problems = options.problems ? [...options.problems] : [];
		this.codes = options.codes ? [...new Set(options.codes)] : [];
	}
}

function parseRetryAfter(headers?: Headers): number | undefined {
	if (!headers) return undefined;
	const raw = headers.get('retry-after')?.trim();
	if (!raw) return undefined;
	const asNum = Number(raw);
	if (Number.isFinite(asNum) && asNum >= 0) return asNum;
	const parsedDate = Date.parse(raw);
	if (!Number.isNaN(parsedDate)) {
		return Math.max(0, (parsedDate - Date.now()) / 1000);
	}
	return undefined;
}

function extractReasons(value: unknown): string[] {
	if (!Array.isArray(value)) return [];
	return value.filter((item) => item !== null && item !== undefined).map((item) => String(item));
}

/** Parse an HTTP error response from either Cloud API or a self-hosted server. */
export function apiErrorFromResponse(
	statusCode: number,
	rawText: string,
	url: string,
	headers?: Headers
): ApiError {
	let parsed: unknown = undefined;
	if (rawText.trim().length > 0) {
		try {
			parsed = JSON.parse(rawText);
		} catch {
			parsed = undefined;
		}
	}

	let code: string | undefined;
	let detail: string | undefined;
	let reasons: string[] = [];
	const extra: Record<string, unknown> = {};

	if (parsed !== null && typeof parsed === 'object' && !Array.isArray(parsed)) {
		const obj = parsed as Record<string, unknown>;
		const errField = obj.error;
		if (errField !== null && typeof errField === 'object' && !Array.isArray(errField)) {
			// Self-hosted server format: {"error": {"code": ..., "message": ..., "reasons": [...]}}
			const nested = errField as Record<string, unknown>;
			if (typeof nested.code === 'string') code = nested.code;
			if (typeof nested.message === 'string' && nested.message.trim().length > 0) {
				detail = nested.message.trim();
			}
			reasons = extractReasons(nested.reasons);
			for (const [key, val] of Object.entries(nested)) {
				if (key !== 'code' && key !== 'message' && key !== 'reasons') {
					extra[key] = val;
				}
			}
		} else {
			// Cloud API format: {"error": "<code_str>", "message": "...", ...extra}
			if (typeof errField === 'string') code = errField;
			if (typeof obj.message === 'string' && obj.message.trim().length > 0) {
				detail = obj.message.trim();
			}
			if ('problems' in obj) {
				reasons = extractReasons(obj.problems);
			} else if ('reasons' in obj) {
				reasons = extractReasons(obj.reasons);
			}
			for (const [key, val] of Object.entries(obj)) {
				if (key !== 'error' && key !== 'message') {
					extra[key] = val;
				}
			}
		}
	}

	let message: string;
	if (detail && code) {
		message = `HTTP ${statusCode} (${code}): ${detail}`;
	} else if (detail) {
		message = `HTTP ${statusCode}: ${detail}`;
	} else if (code) {
		message = `HTTP ${statusCode} (${code}) from ${url}.`;
	} else {
		message = `${url} answered with HTTP ${statusCode}.`;
	}

	const options: ApiErrorOptions = {
		statusCode,
		code,
		reasons,
		extra,
		body: parsed !== undefined ? parsed : rawText || undefined
	};

	switch (statusCode) {
		case 400:
		case 422:
			return new ValidationError(message, options);
		case 401:
			return new AuthenticationError(message, options);
		case 402:
			return new PaymentRequiredError(message, options);
		case 403:
			return new PermissionDeniedError(message, options);
		case 404:
			return new NotFoundError(message, options);
		case 409:
			return new ConflictError(message, options);
		case 429:
			return new RateLimitError(message, { ...options, retryAfterSec: parseRetryAfter(headers) });
		case 503:
			return new ServiceUnavailableError(message, options);
		default:
			return new ApiError(message, options);
	}
}
