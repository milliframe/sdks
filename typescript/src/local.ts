/**
 * A pack that runs here, in this page or in a worker of it (`milliframe/browser`): the request it is sent, as one line
 * of JSON, and its answer held to the custody record it carries before anything of it is handed on. Internal: the
 * client (`runtime: 'browser_wasm'`), `MountedPack` and `BrowserPackWorker` all run a pack through `analyzeLocally`.
 */

import { type HandedBack, type SentRequest, heldToCustody } from './custody.js';
import { ValidationError } from './errors.js';
import { parseJson } from './json.js';
import type { Analysis, AnalysisMode, LocalAnalyzeAdapter, LocalRunOptions } from './types.js';
import { wireJson, wireOptions } from './verification.js';

/**
 * The request a pack here is sent, as one line of JSON: `models`, `model_options`, `mode` and `session_id`, each only
 * where it is given, and the options as `wireOptions` sends them (a float read by `parseJson` keeps its fraction), so
 * that what the pack reads is what this SDK holds its custody record to. Options with no JSON form (a BigInt, a
 * cycle) are a `ValidationError`.
 */
export function localRequestJson(options: LocalRunOptions = {}): string {
	try {
		const request: Record<string, unknown> = {};
		if (options.models !== undefined) request.models = [...options.models];
		if (options.modelOptions !== undefined) request.model_options = wireOptions(options.modelOptions as Record<string, unknown>);
		if (options.mode !== undefined) request.mode = options.mode;
		if (options.sessionId !== undefined) request.session_id = options.sessionId;
		return wireJson(request);
	} catch (cause) {
		throw new ValidationError(`modelOptions cannot be sent as JSON: ${cause instanceof Error ? cause.message : String(cause)}`, {
			code: 'invalid_request'
		});
	}
}

/**
 * What a pack reads of `json`, read back as it reads it: the request its receipt must bind. What this reader refuses (a
 * lone surrogate, which reaches a pack as another character, or nesting past 64 levels) is refused before anything
 * runs.
 */
export function readLocalRequest(json: string, mode: AnalysisMode): SentRequest {
	let read: unknown;
	try {
		read = parseJson(json);
	} catch (cause) {
		throw new ValidationError(`modelOptions is not JSON a pack reads: ${cause instanceof Error ? cause.message : String(cause)}`, {
			code: 'invalid_request'
		});
	}
	const request = read as Record<string, unknown>;
	return {
		models: Array.isArray(request.models) ? request.models.map(String) : [],
		modelOptions: request.model_options as SentRequest['modelOptions'],
		mode
	};
}

/**
 * Run `adapter` over `input` and hold its answer before it is returned: what it says (`semantics`), its custody record's
 * digest, its result, the input it read and the request it was sent (`params_sha256`), and with `payload` what the pack
 * handed on, by name and by SHA-256. An answer that asked for no payload may carry no record, and is then held to what
 * it says alone; one that asked for the payload is refused without one. Throws `VerificationError` with every reason.
 */
export async function analyzeLocally(
	adapter: LocalAnalyzeAdapter,
	input: Uint8Array,
	options: LocalRunOptions,
	payload: boolean,
	source: string
): Promise<Analysis> {
	const request = readLocalRequest(localRequestJson(options), options.mode ?? 'enforce');
	if (!payload) {
		return heldToCustody(await adapter.analyze(input, options), null, input, source, request, 'json', false);
	}
	if (typeof adapter.analyzePayload !== 'function') {
		throw new ValidationError(
			`${source} hands no payload back: payload: true needs a pack that runs here and is asked for what it hands on ` +
				'(MountedPack, BrowserPackWorker).',
			{ code: 'invalid_request' }
		);
	}
	const answer = await adapter.analyzePayload(input, options);
	const handed: HandedBack | null =
		answer.payload === null
			? null
			: {
					name: answer.payload.name,
					filename: answer.payload.filename ?? null,
					contentType: answer.payload.contentType ?? null,
					bytes: answer.payload.bytes
				};
	return heldToCustody(answer.event, handed, input, source, request, answer.output, true);
}
