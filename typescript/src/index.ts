/**
 * The Milliframe client.
 *
 * The API is not open yet. This release does one thing: it asks the API
 * whether it is open. Models, prices and docs: https://milliframe.com
 */

export const VERSION = '0.0.1';

/** Where the API answers. */
export const BASE_URL = 'https://api.milliframe.com';

/** The API could not be reached, or its answer could not be read. */
export class MilliframeError extends Error {
	constructor(message: string, options?: { cause?: unknown }) {
		super(message, options);
		this.name = 'MilliframeError';
	}
}

/** What the API says about itself. */
export interface Status {
	/** `"not_open"` until the API opens, `"ok"` once it has. */
	status: string;
	/** The same in a sentence. */
	message: string;
	/** True once the API can be called. */
	open: boolean;
}

export interface StatusOptions {
	/** Another address than the API's own, for a test. */
	baseUrl?: string;
	/** How long to wait for the answer, in milliseconds. */
	timeoutMs?: number;
	/** Another `fetch` than the global one, for a test or an older runtime. */
	fetch?: typeof fetch;
}

/**
 * Asks the API whether it is open: one GET request to `/v1/status`.
 *
 * Nothing about you or your machine is sent beyond what any HTTP request
 * carries. Rejects with a `MilliframeError` if the API cannot be reached or
 * answers with anything but a status.
 */
export async function status(options: StatusOptions = {}): Promise<Status> {
	const base = options.baseUrl ?? BASE_URL;
	if (!/^https?:\/\//.test(base)) {
		throw new MilliframeError(`${JSON.stringify(base)} is not an http or https address.`);
	}
	const url = base.replace(/\/+$/, '') + '/v1/status';
	const send = options.fetch ?? globalThis.fetch;

	let response: Response;
	try {
		response = await send(url, {
			headers: { accept: 'application/json' },
			signal: AbortSignal.timeout(options.timeoutMs ?? 10_000)
		});
	} catch (cause) {
		const reason = cause instanceof Error ? cause.message : String(cause);
		throw new MilliframeError(`${url} could not be reached: ${reason}`, { cause });
	}
	if (!response.ok) {
		throw new MilliframeError(`${url} answered with HTTP ${response.status}.`);
	}

	let body: unknown;
	try {
		body = await response.json();
	} catch (cause) {
		throw new MilliframeError(`${url} did not answer with JSON.`, { cause });
	}
	if (
		typeof body !== 'object' ||
		body === null ||
		Array.isArray(body) ||
		typeof (body as Record<string, unknown>).status !== 'string' ||
		typeof (body as Record<string, unknown>).message !== 'string'
	) {
		throw new MilliframeError(`${url} answered without a status.`);
	}
	const { status: state, message } = body as { status: string; message: string };
	return { status: state, message, open: state === 'ok' };
}
