/**
 * Fail-closed checks of what an answer says, before anything it hands on is used.
 *
 * A runtime's answer can be internally consistent byte for byte (every digest matches) and still say two contradictory
 * things: `ok: true` beside a `block` verdict, a refusal that names a file to release, or a "transformed" output whose
 * digest is the input's own. A caller that reads `ok` alone, or releases whatever file comes back, would then pass what
 * was refused or hand on the unredacted source. These checks read the decision, the action and the custody record of an
 * event or a job independently of one another and refuse any contradiction. They never judge a pack's own answer (each
 * pack's verdict is the runtime's alone): only the members every pack states alike.
 *
 * `ok: false` is no failure by itself. A successful transformation (`flag_segment`) and a valid refusal (`block`) both
 * carry it; what tells them apart is the verdict and what the record binds.
 *
 * Every problem has a stable `code` (`ProblemCode`), the same in the Python SDK, so a caller can branch on why an answer
 * was refused without reading its message.
 */

/** The kinds of problem a verification reports, by stable code. */
export const ProblemCode = {
	/** `ok` is not the boolean its verdict fixes: true exactly when `fused_verdict` is `ok`. */
	OK_CONTRADICTS_VERDICT: 'ok_contradicts_verdict',
	/** A refusal (a `block` verdict, a `failed` job) that binds or names an output, or a payload handed back with one. */
	REFUSAL_BINDS_OUTPUT: 'refusal_binds_output',
	/** A refusal whose recommended action releases or forwards content. */
	REFUSAL_RELEASE_ACTION: 'refusal_release_action',
	/** An output of a transformed answer (any verdict but `ok`) or of a job bound under the input's own digest. */
	INPUT_AS_OUTPUT: 'input_as_output',
	/** An event's custody record binds no result (`outputs_sha256.result`): it vouches for nothing the event says. */
	RESULT_UNBOUND: 'result_unbound',
	/** `model_versions` does not name exactly the packs under `models`. */
	VERSIONS_MISMATCH: 'versions_mismatch',
	/** A job states options for a pack it does not run. */
	OPTIONS_FOR_ABSENT_PACK: 'options_for_absent_pack',
	/** A Cloud job not signed by the Cloud, or an offline run that claims the Cloud's signature. */
	SIGNER_BOUNDARY: 'signer_boundary',
	/** A signing key named in another family than its signer's. */
	KEY_FAMILY: 'key_family',
	/** A receipt member is missing or not of its form. */
	RECEIPT_MALFORMED: 'receipt_malformed',
	/** A receipt's members contradict each other. */
	RECEIPT_BINDING: 'receipt_binding',
	/** `digest_sha256` is not the digest of the members it binds. */
	DIGEST_MISMATCH: 'digest_mismatch',
	/** `outputs_sha256.result` is not the digest of the event's own result. */
	RESULT_MISMATCH: 'result_mismatch',
	/** `params_sha256` is not the digest of the request that was sent or that the job states. */
	REQUEST_MISMATCH: 'request_mismatch',
	/** The input that was sent is not the one `input_sha256` binds. */
	INPUT_MISMATCH: 'input_mismatch',
	/** Bytes handed back or downloaded are not the ones their name binds. */
	OUTPUT_MISMATCH: 'output_mismatch',
	/** A pack file is not the one `bundle_sha256s` binds. */
	PACK_MISMATCH: 'pack_mismatch',
	/** An output asked for has no digest in the receipt, so nothing could vouch for its bytes. */
	OUTPUT_UNBOUND: 'output_unbound',
	/** A payload the record binds was not handed back. */
	PAYLOAD_MISSING: 'payload_missing',
	/** More than one payload is bound or handed back, and a run hands on one. */
	PAYLOADS_AMBIGUOUS: 'payloads_ambiguous',
	/** There is no custody record to hold an answer or a download to. */
	RECEIPT_MISSING: 'receipt_missing'
} as const;

export type ProblemCode = (typeof ProblemCode)[keyof typeof ProblemCode];

/** One reason an answer does not hold: a stable `code` and a sentence for people. */
export interface Problem {
	code: ProblemCode;
	message: string;
}

/** Delivery modes that run without the hosted API: their receipts are unsigned or signed by the customer's own key. */
export const OFFLINE_DELIVERY_MODES: ReadonlySet<string> = new Set([
	'self_hosted_container',
	'local_nano',
	'browser_webgpu',
	'browser_wasm'
]);
/** The signer kind prefixes of the two signing sides (the suffix names the algorithm, which the receipt states). */
export const CLOUD_SIGNER_PREFIX = 'milliframe_cloud_';
export const CUSTOMER_SIGNER_PREFIX = 'customer_';
/** Outputs of a record that are no transformed content: the event's own result, and a job's events. */
const EVENT_RECORD_OUTPUTS: ReadonlySet<string> = new Set(['result']);
const JOB_RECORD_OUTPUTS: ReadonlySet<string> = new Set(['result', 'events_jsonl']);
/** Recommended actions that hand content on. A refusal never recommends one. */
const RELEASE_ACTION_PREFIXES = ['release', 'forward'];

type Doc = Record<string, unknown>;

function record(value: unknown): Doc | null {
	return value !== null && typeof value === 'object' && !Array.isArray(value) ? (value as Doc) : null;
}

const has = (container: Doc, member: string): boolean => Object.prototype.hasOwnProperty.call(container, member);

/** Whether a recommended action hands content on (`release_redacted_document`, `forward_sanitized_payload`). */
export function isReleaseAction(action: unknown): boolean {
	return typeof action === 'string' && RELEASE_ACTION_PREFIXES.some((prefix) => action === prefix || action.startsWith(`${prefix}_`));
}

function echoedOutputs(custody: Doc, records: ReadonlySet<string>): Problem[] {
	const found: Problem[] = [];
	const source = custody.input_sha256;
	if (typeof source !== 'string') return found;
	const outputs = record(custody.outputs_sha256) ?? {};
	for (const name of Object.keys(outputs).sort()) {
		if (!records.has(name) && outputs[name] === source) {
			found.push({
				code: ProblemCode.INPUT_AS_OUTPUT,
				message: `outputs_sha256.${name} is the input's own digest: the source stands in for the output it should be.`
			});
		}
	}
	if (custody.output_sha256 === source) {
		found.push({ code: ProblemCode.INPUT_AS_OUTPUT, message: "output_sha256 is the input's own digest: the source stands in for the output." });
	}
	return found;
}

function boundOutputs(custody: Doc | null, records: ReadonlySet<string>): string[] {
	if (custody === null) return [];
	const outputs = record(custody.outputs_sha256) ?? {};
	const named = Object.keys(outputs)
		.filter((name) => !records.has(name))
		.sort();
	if (custody.output_sha256 !== null && custody.output_sha256 !== undefined && !named.includes('output_media')) {
		named.push('output_sha256');
	}
	return named;
}

function namedFiles(artifacts: Doc | null, members: readonly string[]): string[] {
	if (artifacts === null) return [];
	return members.filter((member) => {
		const value = artifacts[member];
		if (typeof value === 'string') return value.length > 0;
		const urls = record(value);
		return urls !== null && Object.values(urls).some((url) => typeof url === 'string' && url.length > 0);
	});
}

function sameNames(left: Doc, right: Doc): boolean {
	const a = Object.keys(left).sort();
	const b = Object.keys(right).sort();
	return a.length === b.length && a.every((name, index) => name === b[index]);
}

/**
 * What an inference event says that contradicts itself (the rules across an inference event's members):
 * - `ok` is `true` exactly when `fused_verdict` is `ok`: `ok: true` beside `flag_segment`, `block` or any other verdict
 *   is refused, and so is `ok: false` beside `ok`;
 * - a `block` verdict is a refusal: it binds no output beyond its own result, names no file to fetch and recommends no
 *   action that releases or forwards content;
 * - a transformed event (any verdict but `ok`: `flag_segment`, `review`, `block`, or none) binds no output under the
 *   input's own digest. An `ok` verdict transformed nothing, so a clean pass-through may hand its input on as it came,
 *   and its bytes are still held to the digest it binds;
 * - a custody record binds the event's result, and `model_versions` names exactly the packs under `models`;
 * - an offline delivery mode never carries the Cloud's signature.
 */
export function eventProblems(event: Doc): Problem[] {
	const problems: Problem[] = [];
	const ok = event.ok;
	const verdict = event.fused_verdict;
	if (typeof ok !== 'boolean') {
		problems.push({ code: ProblemCode.OK_CONTRADICTS_VERDICT, message: `ok is ${JSON.stringify(ok) ?? 'undefined'}, not a boolean: nothing can be read from it.` });
	} else if (typeof verdict === 'string' && ok !== (verdict === 'ok')) {
		problems.push({
			code: ProblemCode.OK_CONTRADICTS_VERDICT,
			message: ok
				? `ok is true beside a ${JSON.stringify(verdict)} verdict: only an 'ok' verdict passes, so the event contradicts itself.`
				: "ok is false beside an 'ok' verdict: the event contradicts itself."
		});
	}

	const custody = record(event.custody);
	if (verdict === 'block') {
		const bound = boundOutputs(custody, EVENT_RECORD_OUTPUTS);
		if (bound.length > 0) {
			problems.push({
				code: ProblemCode.REFUSAL_BINDS_OUTPUT,
				message: `A block verdict is a refusal and hands nothing on, and its record binds ${bound.join(', ')}.`
			});
		}
		const files = namedFiles(record(event.artifacts), ['output_media_url', 'output_media_urls']);
		if (files.length > 0) {
			problems.push({
				code: ProblemCode.REFUSAL_BINDS_OUTPUT,
				message: `A block verdict is a refusal and hands nothing on, and the event names a file at artifacts.${files[0]}.`
			});
		}
		if (isReleaseAction(event.recommended_action)) {
			problems.push({
				code: ProblemCode.REFUSAL_RELEASE_ACTION,
				message: `A block verdict is a refusal, and the event recommends ${JSON.stringify(event.recommended_action)}, an action that hands content on.`
			});
		}
	}

	const models = record(event.models);
	const versions = record(event.model_versions);
	if (models !== null && versions !== null && !sameNames(models, versions)) {
		problems.push({
			code: ProblemCode.VERSIONS_MISMATCH,
			message: `model_versions names ${JSON.stringify(Object.keys(versions).sort())}, and the event answers for ${JSON.stringify(Object.keys(models).sort())}.`
		});
	}

	if (custody !== null) {
		const outputs = record(custody.outputs_sha256);
		if (outputs === null || !has(outputs, 'result')) {
			problems.push({
				code: ProblemCode.RESULT_UNBOUND,
				message: "The event's custody record binds no result (outputs_sha256.result): it vouches for nothing the event says."
			});
		}
		if (verdict !== 'ok') {
			// Never substitute the input for a transformed output. A clean pass-through (an ok verdict) is no
			// transformation: what it hands on may be what it was given.
			problems.push(...echoedOutputs(custody, EVENT_RECORD_OUTPUTS));
		}
		const signer = custody.signer_kind;
		if (typeof event.delivery_mode === 'string' && OFFLINE_DELIVERY_MODES.has(event.delivery_mode) && typeof signer === 'string' && signer.startsWith(CLOUD_SIGNER_PREFIX)) {
			problems.push({
				code: ProblemCode.SIGNER_BOUNDARY,
				message: `A ${event.delivery_mode} event carries the Cloud's signature (${signer}): no offline runtime holds that key.`
			});
		}
	}
	return problems;
}

/**
 * What a batch job states that contradicts itself (the rules across a batch job's members):
 * - a `failed` job is a refusal: it names no file to fetch and its record binds no output beyond its events;
 * - no output is bound under the input's own digest: a job states no verdict of its own, so alone it is held strictly
 *   (`verifyCustodyDigest(job, { event })` lets the event its receipt binds decide, as for an event);
 * - options are stated only for packs the job runs;
 * - a `cloud_batch` receipt is signed by the Cloud, and a `self_hosted_container` one never is.
 */
export function jobProblems(job: Doc): Problem[] {
	const problems: Problem[] = [];
	const custody = record(job.custody);
	if (job.status === 'failed') {
		const files = namedFiles(record(job.artifacts), ['output_media_url', 'output_media_urls', 'structured_urls', 'events_jsonl_url']);
		if (files.length > 0) {
			problems.push({ code: ProblemCode.REFUSAL_BINDS_OUTPUT, message: `A failed job hands nothing on, and it names a file at artifacts.${files[0]}.` });
		}
		const bound = boundOutputs(custody, JOB_RECORD_OUTPUTS);
		if (bound.length > 0) {
			problems.push({ code: ProblemCode.REFUSAL_BINDS_OUTPUT, message: `A failed job hands nothing on, and its record binds ${bound.join(', ')}.` });
		}
	}

	const options = record(job.model_options);
	if (Array.isArray(job.models) && options !== null) {
		const absent = Object.keys(options)
			.filter((name) => !(job.models as unknown[]).includes(name))
			.sort();
		if (absent.length > 0) {
			problems.push({
				code: ProblemCode.OPTIONS_FOR_ABSENT_PACK,
				message: `model_options names ${absent.join(', ')}, which the job does not run (models ${JSON.stringify(job.models)}).`
			});
		}
	}

	if (custody !== null) {
		problems.push(...echoedOutputs(custody, JOB_RECORD_OUTPUTS));
		const signer = custody.signer_kind;
		if (typeof signer === 'string') {
			if (job.delivery_mode === 'cloud_batch' && !signer.startsWith(CLOUD_SIGNER_PREFIX)) {
				problems.push({
					code: ProblemCode.SIGNER_BOUNDARY,
					message: `A cloud_batch job's receipt is signed by the Cloud's receipt key, and this one is ${JSON.stringify(signer)}.`
				});
			} else if (job.delivery_mode === 'self_hosted_container' && signer.startsWith(CLOUD_SIGNER_PREFIX)) {
				problems.push({
					code: ProblemCode.SIGNER_BOUNDARY,
					message: `A self_hosted_container job carries the Cloud's signature (${signer}): no offline runtime holds that key.`
				});
			}
		}
	}
	return problems;
}

/** An inference event, told apart by its verdict and its reason codes. */
export function isEventDocument(document: Doc): boolean {
	return has(document, 'fused_verdict') && has(document, 'reason_codes');
}

/** A batch job, told apart as the runtime tells it: a `job_id` and a `status`, no `session_id`. */
export function isJobDocument(document: Doc): boolean {
	return has(document, 'job_id') && has(document, 'status') && !has(document, 'session_id') && !has(document, 'digest_sha256');
}

/**
 * The contradictions in an inference event or a batch job; none for anything else (a bare receipt says nothing more than
 * its digests). See `eventProblems` and `jobProblems`.
 */
export function semanticProblems(document: unknown): Problem[] {
	const doc = record(document);
	if (doc === null) return [];
	if (isEventDocument(doc)) return eventProblems(doc);
	if (isJobDocument(doc)) return jobProblems(doc);
	return [];
}

/** The distinct codes of some problems, in the order they first appear. */
export function codesOf(problems: readonly Problem[]): ProblemCode[] {
	return [...new Set(problems.map((problem) => problem.code))];
}
