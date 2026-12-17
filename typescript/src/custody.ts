/**
 * An answer from a self-hosted server or a browser pack, held to the custody record it carries before the client returns
 * it (`heldToCustody`), with the request it was sent (`requestProblems`).
 */

import { MilliframeError, VerificationError } from './errors.js';
import { type Problem, ProblemCode, codesOf, semanticProblems } from './semantics.js';
import type { AnalysisMode, Analysis, InferenceEvent, OutputMode, Payload } from './types.js';
import { computeParamsSha256, sha256Bytes, verifyCustody } from './verification.js';

/** A payload as a server handed it back, before it is held to the event. */
export interface HandedBack {
	name: string;
	filename: string | null;
	contentType: string | null;
	bytes: Uint8Array;
}

/**
 * What a call asked a self-hosted server to run, as the server read it: the packs it named (none where it named none,
 * and the server ran every pack it mounts), the options as sent (read back from the header) and the mode.
 */
export interface SentRequest {
	models: string[];
	modelOptions: Record<string, Record<string, unknown>> | undefined;
	mode: AnalysisMode;
}

/**
 * A server runs the packs a call names in that order, and where it names none every pack it mounts, in the order it
 * mounted them. No event states that order, so a request that named no pack is held in each order of the packs the
 * event states, up to this many packs (720 orders).
 */
const MAX_UNNAMED_PACKS = 6;

/** Each order of `items`, the order given first. */
function* ordersOf<T>(items: readonly T[]): Generator<T[]> {
	if (items.length <= 1) {
		yield [...items];
		return;
	}
	for (let index = 0; index < items.length; index += 1) {
		const rest = [...items.slice(0, index), ...items.slice(index + 1)];
		for (const tail of ordersOf(rest)) yield [items[index], ...tail];
	}
}

/**
 * Why the event's custody record does not bind the request that was sent (`params_sha256`), or nothing. A server that
 * ran with other options than the ones sent (a proxy that dropped the header, say) hands back a document made from
 * another request, which every other digest would still vouch for. doc-redact's terms are bound by their number, so
 * this holds a request that names terms without any record of them.
 */
export async function requestProblems(event: Record<string, unknown>, request: SentRequest, output: OutputMode): Promise<string[]> {
	const custody = event.custody;
	const stated =
		custody !== null && typeof custody === 'object' && !Array.isArray(custody)
			? (custody as Record<string, unknown>).params_sha256
			: undefined;
	if (typeof stated !== 'string') return []; // verifyCustodyDigest has said so already
	const ran = event.models;
	const packs =
		request.models.length > 0 ? request.models : ran !== null && typeof ran === 'object' && !Array.isArray(ran) ? Object.keys(ran) : [];
	// A server refuses options for a pack it does not run, and options that are no object. An answer from a run that left
	// out a pack the options name is the answer to a request without them: the header did not reach the server.
	const sent: unknown = request.modelOptions;
	if (sent !== undefined && (sent === null || typeof sent !== 'object' || Array.isArray(sent))) {
		return ['model_options was sent as no object, and no server runs such a request: the answer is to another one'];
	}
	const given = (sent ?? {}) as Record<string, unknown>;
	const unrun = Object.keys(given).filter((name) => !packs.includes(name)).sort();
	if (unrun.length > 0) {
		return [
			`model_options names ${unrun.join(', ')}, which did not run: the options did not reach the server (a proxy ` +
				'may have dropped the x-mf-model-options header), so the answer is to another request'
		];
	}
	const shapeless = Object.keys(given)
		.filter((name) => given[name] === null || typeof given[name] !== 'object' || Array.isArray(given[name]))
		.sort();
	if (shapeless.length > 0) {
		return [`model_options.${shapeless[0]} was sent as no object, and no server runs such a request`];
	}
	let orders: Iterable<string[]>;
	if (request.models.length > 0) {
		orders = [request.models];
	} else {
		if (packs.length > MAX_UNNAMED_PACKS) {
			return [
				`${packs.length} packs ran that the call did not name, in an order the event does not state: name them ` +
					'(models: [...]) to have the request held to params_sha256'
			];
		}
		orders = ordersOf(packs);
	}
	try {
		for (const order of orders) {
			if ((await computeParamsSha256({ models: order, modelOptions: request.modelOptions, output, mode: request.mode })) === stated) {
				return [];
			}
		}
	} catch (cause) {
		return [`the request that was sent has no canonical form: ${cause instanceof Error ? cause.message : String(cause)}`];
	}
	return [
		`params_sha256 is not the hash of the request that was sent (its packs, model_options, output ${output}, ` +
			`mode ${request.mode}): the server ran another request`
	];
}

export function verificationError(message: string, problems: readonly Problem[]): VerificationError {
	return new VerificationError(message, { problems: problems.map((problem) => problem.message), codes: codesOf(problems) });
}

/** The input a call sent: its bytes, or the digest and length taken of it as it was sent (a file never held whole). */
export type SentInput = Uint8Array | { readonly sha256: string; readonly size: number };

function sameBytes(left: Uint8Array, right: Uint8Array): boolean {
	if (left.byteLength !== right.byteLength) return false;
	for (let index = 0; index < left.byteLength; index += 1) if (left[index] !== right[index]) return false;
	return true;
}

/**
 * The event and the payload `source` handed back, held to the event's own custody record and to what it says. The event
 * must not contradict itself (`semantics`: `ok` and its verdict, a refusal that hands nothing on, no input bound as its
 * own output). Its record must bind the event's result and the input that was sent (its bytes, or the digest taken of
 * it as it was sent), and its digest must be the one of what it binds. A payload must be the one the record binds, by name and by SHA-256; a record that binds a payload nobody
 * handed back (when one was asked for), or two, is refused. Where `request` is given, the record must bind it as well
 * (`params_sha256`, with `output`). An answer to a call that asked for no payload (`payloadAsked: false`) may carry no
 * record at all; it is then held to what it says alone. Throws `VerificationError` with every reason and its code;
 * nothing that fails is returned.
 */
export async function heldToCustody(
	eventValue: unknown,
	handed: HandedBack | null,
	input: SentInput,
	source: string,
	request: SentRequest | null,
	output: OutputMode,
	payloadAsked = true
): Promise<Analysis> {
	if (eventValue === null || typeof eventValue !== 'object' || Array.isArray(eventValue)) {
		throw new MilliframeError(`${source} did not answer with an event.`);
	}
	const event = eventValue as Record<string, unknown>;
	const custody = event.custody;
	if ((custody === null || custody === undefined) && !payloadAsked) {
		// An event that carries no receipt (an event may carry none): nothing to recompute, and what it says is held
		// all the same.
		const said = semanticProblems(event);
		if (said.length > 0) throw verificationError(`The answer of ${source} contradicts itself.`, said);
		return { event: event as unknown as InferenceEvent, payload: null };
	}
	const outputs =
		custody !== null && typeof custody === 'object' && !Array.isArray(custody)
			? (custody as Record<string, unknown>).outputs_sha256
			: undefined;
	const outputRecord = outputs !== null && typeof outputs === 'object' && !Array.isArray(outputs) ? (outputs as Record<string, unknown>) : null;
	const problems: Problem[] = [];
	let headline: string | null = null;
	const bound = outputRecord === null ? [] : Object.entries(outputRecord).filter(([name]) => name !== 'result');
	if (outputRecord === null || !Object.prototype.hasOwnProperty.call(outputRecord, 'result')) {
		problems.push({ code: ProblemCode.RESULT_UNBOUND, message: 'custody.outputs_sha256.result is missing' });
		headline = `${source} answered with an event whose custody record binds no result: nothing vouches for it.`;
	}
	let name: string | null = null;
	if (bound.length > 1) {
		const names = bound.map(([each]) => each).sort();
		problems.push(...names.map((each) => ({ code: ProblemCode.PAYLOADS_AMBIGUOUS, message: `outputs_sha256.${each} is one of several payloads bound` })));
		headline ??= `The event binds ${bound.length} payloads (${names.join(', ')}): a run hands on one.`;
	} else if (handed === null) {
		if (bound.length === 1 && payloadAsked) {
			const [missing] = bound[0];
			problems.push({ code: ProblemCode.PAYLOAD_MISSING, message: `outputs_sha256.${missing} is bound and was not handed back` });
			headline ??=
				`The event binds a payload (${missing}) that ${source} did not hand back. A server from before payload delivery ` +
				'answers with the event alone: run a newer engine image to have it handed back.';
		}
	} else if (bound.length === 0 || bound[0][0] !== handed.name) {
		problems.push({ code: ProblemCode.OUTPUT_UNBOUND, message: `outputs_sha256.${handed.name} is not bound` });
		headline ??= `${source} handed back a payload (${handed.name}) that the event binds nothing under.`;
	} else {
		name = handed.name;
	}
	// A transformed answer never hands its input back as the output; a clean pass-through (an ok verdict) may.
	if (
		handed !== null &&
		event.fused_verdict !== 'ok' &&
		(input instanceof Uint8Array
			? sameBytes(handed.bytes, input)
			: handed.bytes.byteLength === input.size && (await sha256Bytes(handed.bytes)) === input.sha256)
	) {
		problems.push({ code: ProblemCode.INPUT_AS_OUTPUT, message: `The payload ${source} handed back is the input itself, byte for byte.` });
	}
	const { verification: check, problems: found } = await verifyCustody(
		event,
		{
			...(input instanceof Uint8Array ? { inputBytes: input } : {}),
			...(handed !== null && name !== null ? { outputs: { [name]: handed.bytes } } : {})
		},
		input instanceof Uint8Array ? undefined : input.sha256
	);
	problems.push(...found);
	const held: Record<string, ProblemCode> = { input: ProblemCode.INPUT_MISMATCH, result: ProblemCode.RESULT_UNBOUND };
	if (name !== null) held[`output:${name}`] = ProblemCode.OUTPUT_UNBOUND;
	if (problems.some((problem) => problem.code === ProblemCode.RESULT_UNBOUND)) delete held.result; // said already
	for (const [key, code] of Object.entries(held)) {
		if (!(key in check.checkedFiles)) problems.push({ code, message: `${key} was not checked` });
	}
	if (request !== null) {
		for (const said of await requestProblems(event, request, output)) problems.push({ code: ProblemCode.REQUEST_MISMATCH, message: said });
	}
	if (problems.length > 0) {
		throw verificationError(headline ?? `The answer of ${source} does not hold to its own custody record.`, problems);
	}
	const payload: Payload | null =
		handed === null || name === null
			? null
			: {
					name,
					filename: handed.filename,
					contentType: handed.contentType ?? 'application/octet-stream',
					sha256: String(bound[0][1]),
					bytes: handed.bytes
				};
	return { event: event as unknown as InferenceEvent, payload };
}
