/** Strict TypeScript data models for the Milliframe SDK wire contracts. */

import { ValidationError } from './errors.js';
import type { ProblemCode } from './semantics.js';

export type MediaKind = 'video' | 'audio' | 'image' | 'document' | '3d';
export type AnalysisMode = 'enforce' | 'shadow';
export type OutputMode = 'media' | 'json' | 'both';
export type DeliveryMode =
	| 'local_nano'
	| 'cloud_batch'
	| 'live_stream'
	| 'browser_webgpu'
	| 'browser_wasm'
	| 'self_hosted_container';

export type Verdict = 'ok' | 'review' | 'flag_segment' | 'block' | 'fail_open_timeout';
export type ReasonSeverity = 'info' | 'warning' | 'medium' | 'high' | 'critical';
export type ReasonLayer =
	| 'layer_a_media'
	| 'layer_a_binary'
	| 'layer_c_tracker'
	| 'layer_c_symbolic'
	| 'ml_audio'
	| 'ml_vision'
	| 'ml_document'
	| 'ml_crossmodal'
	| 'ml_kinematics';

export type SpanFlag =
	| 'shot_cut'
	| 'blur'
	| 'dark'
	| 'frozen'
	| 'hands_out_of_view'
	| 'flash_transition'
	| 'corrupt_gop'
	| 'vfr_jitter';

export type JobStatus = 'queued' | 'processing' | 'completed' | 'failed' | 'expired';
export type ClientRuntime = 'cloud' | 'self_hosted' | 'browser_wasm';
/**
 * What pays for a Cloud job: the free Sandbox (its outputs watermarked), the minutes and scans a plan includes each
 * month, or unit packs bought before. Nothing is charged per job.
 */
export type Funding = 'sandbox' | 'plan' | 'pack';
/** What hosted use is counted in: minutes of media (video, audio) or scans (an image, a document, a 3D asset). */
export type Unit = 'media_minutes' | 'scans';

/** What `analyze()` gives back on each runtime: a Cloud batch job, or the finished event of a self-hosted server or a browser pack. */
export type AnalyzeResult<R extends ClientRuntime> = R extends 'cloud' ? BatchJob : InferenceEvent;

/** Normalized [x1, y1, x2, y2] bounding box with coordinates in [0.0, 1.0]. */
export type NormalizedBBox = [number, number, number, number];

export interface PiiVideoOptions {
	classes?: Array<'face' | 'plate' | 'screen' | 'badge'>;
	blur_style?: 'blur' | 'pixelate' | 'solid' | 'noise';
	blur_target?: 'face' | 'head';
	screen_mode?: 'full' | 'selective_pii';
	compliance_preset?: 'default' | 'gdpr' | 'hipaa' | 'foia';
	exclude_track_ids?: number[];
	roi_exclude_zones?: NormalizedBBox[];
	roi_always_blur_zones?: NormalizedBBox[];
}

/**
 * Options of doc-forensics. The pack runs every family of its rules and takes no other member: a request that sets one
 * is refused.
 */
export interface DocForensicsOptions {
	/**
	 * Put the file's own text into the answer beside its digest: what hidden or injected text says (`sample`), what a
	 * later revision changed (`text_before`, `text_after`), a form field's name (`field`) and the names the file gives
	 * the software that wrote it (`producer`, `creator`). Each is stated by the SHA-256 of that same text whether or not
	 * it is asked for (`sample_sha256` and so on), so an answer without the text names the same text as one with it.
	 * Default `false`: an answer states no text of the file.
	 */
	evidence_text?: boolean;
}

/** Options of office-forensics: the file's own text beside its digest, as doc-forensics takes it. */
export interface OfficeForensicsOptions {
	/** Put clipped samples of what was found into the answer. Default `false`: a finding names text by its SHA-256 alone. */
	evidence_text?: boolean;
}

/** Options of doc-redact, as its request contract states them: every member optional, and no other. */
export interface DocRedactOptions {
	/** The rules to run (`us_ssn`, `us_ein`, `iban_mod97`, `luhn_pan`, `aba_routing`, `email`, `phone`, `dob`, `mrn`, `case_number`), or `'all'`. */
	rules?: string[] | 'all';
	/**
	 * Words to cut out wherever they stand: a request lists them. A receipt binds their number, never their text, and a
	 * job read back states that number alone (`{ count }`).
	 */
	deny_terms?: string[] | { count: number };
	/** Boxes to cut out. */
	regions?: RedactRegion[];
	/** The exemption code every cut is made under (printable ASCII, at most 24 characters). */
	exemption?: string | null;
	fill?: 'black' | 'white';
	/** Redact a page whose text cannot all be decoded, rather than refuse it. */
	allow_undecodable_text?: boolean;
}

/** Options of agent-payload-cdr, as its request contract states them: every member optional, and no other. */
export interface AgentPayloadCdrOptions {
	/** What the input is: a payload (a message where it begins as JSON does, else a text), a text whatever it begins with, or a model artifact. */
	input?: 'payload' | 'text' | 'artifact';
	/** An artifact's file extension without its dot: how to read a file with no magic number (a pickle of protocol 0 or 1). */
	extension?: string;
	/** The pin a `tools/list` result is held to (`toolPin()` of `milliframe/browser`). */
	tool_pin?: { schema: string; set_sha256: string; tools: Record<string, { sha256: string; leaves: Record<string, string> }> };
	/** Hosts whose images a payload may keep (a leading `*.` allows every host under a domain). */
	image_hosts?: string[];
	/** The text is not Markdown or HTML: only what no reader sees is taken out. */
	plain?: boolean;
	/** `[module, name]` pairs a pickle may import beside the engine's list. */
	allowed_globals?: Array<[string, string]>;
	/** Operator domains an ONNX graph may use beside ONNX's own and ONNX Runtime's. */
	trusted_domains?: string[];
	/** Leave the digests of the stretches out of the record. */
	bare?: boolean;
}

export interface ModelOptionsMap {
	'pii-video'?: PiiVideoOptions;
	'doc-forensics'?: DocForensicsOptions;
	'office-forensics'?: OfficeForensicsOptions;
	'doc-redact'?: DocRedactOptions;
	'agent-payload-cdr'?: AgentPayloadCdrOptions;
	[modelId: string]:
		| PiiVideoOptions
		| DocForensicsOptions
		| OfficeForensicsOptions
		| DocRedactOptions
		| AgentPayloadCdrOptions
		| Record<string, unknown>
		| undefined;
}

/** What the Milliframe status endpoint says about itself (backwards-compatible with 0.0.1). */
export interface Status {
	/** `"not_open"` until the API opens, `"ok"` once it has. */
	status: string;
	/** The same in a sentence. */
	message: string;
	/** True once the API can be called. */
	open: boolean;
}

/** Richer status object returned by `MilliframeClient.status()` across Cloud and self-hosted servers. */
export interface StatusResult extends Status {
	models?: Record<string, string>;
	delivery_mode?: string;
	engine_bundle?: string;
	engine_bundle_hash?: string;
	license?: Record<string, unknown> | null;
	receipts?: string;
	dev_keys?: boolean;
	raw: Record<string, unknown>;
}

export interface StatusOptions {
	/** Another address than the API's own, for a test. */
	baseUrl?: string;
	/** How long to wait for the answer, in milliseconds. */
	timeoutMs?: number;
	/** Another `fetch` than the global one, for a test or an older runtime. */
	fetch?: typeof fetch;
}

export interface ReasonCode {
	code: string;
	layer: ReasonLayer;
	severity: ReasonSeverity;
	confidence: number;
	model_id?: string | null;
	evidence?: Record<string, unknown> | null;
}

export interface UsableSpan {
	start_ms: number;
	end_ms: number;
	usable: boolean;
	flags: SpanFlag[];
}

export interface EventArtifacts {
	output_media_url?: string | null;
	output_media_urls?: Record<string, string> | null;
	audit_certificate_url?: string | null;
}

/** Standalone or embedded chain-of-custody receipt binding input, outputs, packs, and parameters. */
export interface CustodyReceipt {
	digest_sha256: string;
	input_sha256: string;
	output_sha256: string | null;
	outputs_sha256: Record<string, string> | null;
	bundle_sha256s: Record<string, string>;
	pipeline_sha256s: Record<string, string>;
	params_sha256: string;
	signer_kind: string;
	signing_key_id: string | null;
	signature: string | null;
	signed_at_utc: string | null;
}

/** Canonical deterministic analysis event emitted by Milliframe runtimes. */
export interface InferenceEvent {
	schema_version: '1.0.0';
	session_id: string;
	job_id?: string | null;
	delivery_mode: DeliveryMode;
	pts_ms?: number | null;
	mode: AnalysisMode;
	runtime_ms: number;
	engine_bundle: string;
	engine_bundle_hash: string;
	model_versions: Record<string, string>;
	unavailable_modalities?: Array<'audio' | 'video' | 'image' | 'document' | '3d'>;
	usable_spans?: UsableSpan[] | null;
	models: Record<string, Record<string, unknown>>;
	ok: boolean;
	fused_verdict: Verdict;
	recommended_action?: string | null;
	reason_codes: ReasonCode[];
	artifacts?: EventArtifacts | null;
	custody?: CustodyReceipt | null;
}

/**
 * What a pack handed on in place of its input, as a self-hosted server handed it back: doc-redact's redacted PDF,
 * agent-payload-cdr's sanitized message. Its SHA-256 was checked against the event's custody record before it got here.
 */
export interface Payload {
	/** The name its digest goes by under `custody.outputs_sha256`: `redacted_pdf`, `sanitized_payload`. */
	name: string;
	/** The file name the server gave it (`redacted.pdf`, `sanitized`), where it gave one. */
	filename: string | null;
	/** Its media type as the server stated it (`application/pdf`, `application/json`, `text/plain; charset=utf-8`). */
	contentType: string;
	/** `sha256:<64 hex>` of `bytes`: the digest the event binds it by. */
	sha256: string;
	bytes: Uint8Array;
}

/**
 * An answer held to its custody record: the event, and the payload a pack handed on in place of the input, held to the
 * event's record. `analyze({ payload: true })` gives one (a self-hosted server, a browser pack), and so does each check
 * (`auditPdf`, `redactPdf`, ...) on every runtime. `payload` is `null` exactly when the event binds none: a pack that
 * hands nothing on, or a run that handed nothing on (agent-payload-cdr passes a clean input as it came, and hands on
 * nothing it blocks).
 */
export interface Analysis {
	event: InferenceEvent;
	payload: Payload | null;
	/** The Cloud job that ran it, where a check ran on the Cloud API (its receipt is the event's record). */
	job?: BatchJob;
}

/** Presigned direct-to-storage upload target returned by `POST /v1/uploads`. */
export interface UploadTarget {
	upload_id: string;
	upload_url: string;
	upload_method: string;
	upload_headers: Record<string, string>;
	upload_expires_in_sec: number;
	source_uri: string;
}

/**
 * What a completed Cloud job used: `billable_units` of its `billing_unit`, counted against what paid for it (`funding`).
 * Nothing is charged per job, so `billed_usd` is `0`: it stays for the shape of the job record.
 */
export interface JobBilling {
	billing_unit: 'minute' | 'scan';
	billable_units: number;
	media_duration_sec: number | null;
	chunks_processed: number | null;
	source_fps: number | null;
	billed_usd: number;
}

export interface JobArtifacts {
	events_jsonl_url?: string | null;
	output_media_url?: string | null;
	output_media_urls?: Record<string, string> | null;
	structured_urls?: Record<string, string> | null;
	audit_certificate_url?: string | null;
}

export interface JobError {
	code: string;
	message: string;
	retryable?: boolean;
}

/** What a Cloud job reserves while it runs, as `POST /v1/analyze` answers it: one scan, or minutes of media. */
export interface Reserved {
	/** `'scan'` (an image, a document or a 3D asset) or `'minute'` (video, audio). */
	unit: 'scan' | 'minute';
	/** How many: `1` scan, or the minutes of the job's `max_duration_sec`. */
	units: number;
}

/** Async Cloud batch job returned by `POST /v1/analyze` and `GET /v1/jobs/{job_id}`. */
export interface BatchJob {
	schema_version: '1.0.0';
	job_id: string;
	status: JobStatus;
	delivery_mode: 'cloud_batch' | 'self_hosted_container';
	source_uri: string;
	media_kind: MediaKind;
	preset?: string | null;
	models: string[];
	model_versions?: Record<string, string> | null;
	resolved_model_versions?: Record<string, string> | null;
	output?: OutputMode;
	model_options?: ModelOptionsMap | null;
	chunk_sec: number | null;
	output_ttl_sec: number;
	webhook_url?: string | null;
	created_at_utc: string;
	completed_at_utc?: string | null;
	expires_at_utc?: string | null;
	billing?: JobBilling | null;
	artifacts?: JobArtifacts | null;
	custody?: CustodyReceipt | null;
	error?: JobError | null;
	/**
	 * What pays for the job. `POST /v1/analyze`'s answer states it, and the three members below; a job read back with
	 * `getJob` or `listJobs` states none of them.
	 */
	funding?: Funding;
	/** Whether the job's outputs carry the Sandbox's watermark. */
	watermark?: boolean;
	/**
	 * The most media a video or audio job runs on, in seconds: the cap it was queued under, which the Sandbox may set
	 * below what was asked; `null` for a scan.
	 */
	max_duration_sec?: number | null;
	/** What the job reserves of what pays for it while it runs: one scan, or the minutes of `max_duration_sec`. */
	reserved?: Reserved;
}

/** Result of offline chain-of-custody digest and artifact hash verification. */
export interface CustodyVerification {
	ok: boolean;
	computedDigest: string | null;
	expectedDigest: string | null;
	problems: string[];
	/** The kind of each problem, by its stable code (`ProblemCode`), each once, in the order found. */
	codes: ProblemCode[];
	/**
	 * Each file or member held to the receipt, and whether it matched (`input`, `output:<name>`, `pack:<id>`, `result`,
	 * and `request` for a job).
	 */
	checkedFiles: Record<string, boolean>;
}

/** What a pack that runs here (a browser mount, a pack worker) is asked to run: each member optional. */
export interface LocalRunOptions {
	/** The packs to run, by ID; left out, the pack runs every pack it mounts (a browser mount holds one). */
	models?: string[];
	modelOptions?: ModelOptionsMap;
	mode?: AnalysisMode;
	sessionId?: string;
}

/**
 * What a pack that runs here answers when asked for the payload as well, before anything of it is held: the event as
 * the pack wrote it, and what it handed on in place of the input, by the name its custody record binds it under.
 */
export interface LocalPayloadAnswer {
	event: InferenceEvent;
	payload: { name: string; bytes: Uint8Array; filename?: string | null; contentType?: string | null } | null;
	/**
	 * The output the event's custody record binds: `'both'` where the pack was asked for what it hands on (doc-redact's
	 * `redact()`, agent-payload-cdr's `disarm()`), `'json'` where it hands nothing on and ran as `analyze()` does.
	 */
	output: OutputMode;
}

/**
 * A pack that runs in this process or in a worker of it: `MountedPack` (a browser mount) and `BrowserPackWorker` (one in
 * a Web Worker). Each hands back what the pack wrote; `MilliframeClient` (`runtime: 'browser_wasm'`) holds it to its
 * custody record, and to the request it was sent, before it returns anything.
 */
export interface LocalAnalyzeAdapter {
	models(): Record<string, string>;
	analyze(input: Uint8Array | ArrayBuffer, options?: LocalRunOptions): InferenceEvent | Promise<InferenceEvent>;
	/** Run as `analyze()` does, and hand back what the pack handed on beside the event (`analyze({ payload: true })`). */
	analyzePayload?(input: Uint8Array | ArrayBuffer, options?: LocalRunOptions): LocalPayloadAnswer | Promise<LocalPayloadAnswer>;
}

export interface ClientOptions<R extends ClientRuntime = ClientRuntime> {
	apiKey?: string;
	baseUrl?: string;
	runtime?: R;
	/** How long one request may wait for its answer, in milliseconds [30000]. */
	timeoutMs?: number;
	/**
	 * The longest one upload or download may take, in milliseconds. Unset: no limit, since `timeoutMs`
	 * would cut off every transfer that takes longer than a request's answer may.
	 */
	transferTimeoutMs?: number;
	fetch?: typeof fetch;
	/**
	 * The socket file `mf-server --unix PATH` listens on (Node.js, `runtime: 'self_hosted'` only). A container
	 * started with `--network=none` and that folder mounted then answers this process with no network at all;
	 * `baseUrl` only names the `Host` header (default `http://localhost`).
	 */
	unixSocket?: string;
	maxRetries?: number;
	retryBackoffMs?: number;
	headers?: Record<string, string>;
	localAdapter?: LocalAnalyzeAdapter;
}

export interface CreateUploadOptions {
	filename: string;
	sizeBytes: number;
	contentType?: string;
}

export interface UploadBytesOptions {
	filename: string;
	contentType?: string;
}

export interface CreateJobOptions {
	sourceUri?: string;
	data?: Uint8Array | ArrayBuffer | Blob;
	filename?: string;
	contentType?: string;
	model?: string;
	models?: string[];
	mediaKind?: MediaKind;
	modelVersions?: Record<string, string>;
	modelOptions?: ModelOptionsMap;
	preset?: string;
	output?: OutputMode;
	chunkSec?: number;
	outputTtlSec?: number;
	webhookUrl?: string;
	/**
	 * The most media a video or audio job runs on, in seconds, at most four hours (14400 s): the job reserves its minutes
	 * while it runs, four hours when none is stated.
	 */
	maxDurationSec?: number;
	/** Run in the free, watermarked Sandbox, whatever else could pay for the job. */
	sandbox?: boolean;
	idempotencyKey?: string;
}

export interface WaitForJobOptions {
	pollIntervalMs?: number;
	maxPollIntervalMs?: number;
	backoffFactor?: number;
	timeoutMs?: number;
	throwOnFailure?: boolean;
}

export interface DownloadOutputOptions {
	artifact?: string;
	verifyDigest?: boolean;
}

/** `downloadOutput` writing the artifact to a file (Node.js), which it then answers with the path of. */
export interface DownloadToFileOptions extends DownloadOutputOptions {
	/**
	 * The file to write the artifact to. It is written a piece at a time, each hashed as it comes, into a file of its own
	 * beside `destination`, and takes that name (replacing what was there) only once it is whole and its digest holds: a
	 * download that fails its digest or stops half way leaves nothing behind. Folders it names are made.
	 */
	destination: string;
}

export interface AnalyzeOptions extends CreateJobOptions {
	mode?: AnalysisMode;
	sessionId?: string;
	wait?: boolean;
	pollIntervalMs?: number;
	waitTimeoutMs?: number;
}

/**
 * `analyze()` asked for the payload as well (a self-hosted server or a browser pack): what a pack handed on in place of
 * the input (doc-redact's redacted PDF, agent-payload-cdr's sanitized message), held to the event's custody record
 * before it is returned in an `Analysis`. A Cloud job hands its payload on as an output of the job instead:
 * `downloadOutput(job, { artifact: 'redacted_pdf' })`, or `redactPdf()` and `sanitizePayload()`, which wait for the job
 * and fetch it. Kept apart from `AnalyzeOptions`, so options typed as those are the call of before.
 */
export interface PayloadOption {
	payload?: boolean;
}

/**
 * What every check takes (`auditPdf`, `auditOffice`, `redactPdf`, `sanitizePayload`, `auditWeights`). On the Cloud API
 * a check is a job: the file is uploaded once, the job is submitted with an idempotency key of its own and waited for,
 * and its events and the file it hands on are fetched and held to its receipt. How it is waited for is the Cloud's
 * alone: a runtime that answers within the call refuses `waitTimeoutMs` and `pollIntervalMs`.
 */
export interface CheckOptions {
	/** The file's name, as the Cloud API and a self-hosted server are told it. */
	filename?: string;
	/**
	 * On the Cloud API, the longest a check waits, in milliseconds [600000]: for room to submit its job where the account
	 * runs as many jobs as it may at once (`concurrency_limit`), then for the job.
	 */
	waitTimeoutMs?: number;
	/** On the Cloud API, the first wait between two reads of the job, in milliseconds [1000]. */
	pollIntervalMs?: number;
}

export interface AuditPdfOptions extends CheckOptions {
	/**
	 * Put the file's own text into the answer beside its digest (`DocForensicsOptions.evidence_text`): what hidden or
	 * injected text says, what an edit changed. Default `false`: a finding names that text by its SHA-256 alone.
	 */
	evidenceText?: boolean;
}

export interface AuditOfficeOptions extends CheckOptions {
	/** Put the file's own text into the answer beside its digest, as for `auditPdf`. Default `false`. */
	evidenceText?: boolean;
	/** The file's media type; taken from its name where it has one. */
	contentType?: string;
}

/** A box doc-redact cuts out of one page, in the page's own units (points). */
export interface RedactRegion {
	page: number;
	bbox_pt: [number, number, number, number];
	/** The exemption code the box is cut out under (doc-redact's rulebook names them). */
	exemption?: string | null;
}

export interface RedactPdfOptions extends CheckOptions {
	/** The rules to run (`us_ssn`, `email`, ...), or `'all'`. With no rules, terms or regions, the pack runs every rule it has. */
	rules?: string[] | 'all';
	/** Words to cut out wherever they stand. Never written to any answer, log or record: a receipt binds their number. */
	terms?: string[];
	/** Boxes to cut out. */
	regions?: RedactRegion[];
	/** The exemption code every cut is made under. */
	exemption?: string;
	/** What a cut is filled with. */
	fill?: 'black' | 'white';
	/** Redact a page whose text cannot all be decoded, rather than refuse it. */
	allowUndecodableText?: boolean;
}

export interface SanitizePayloadOptions extends CheckOptions {
	/** Read the payload as text whatever it begins with (a document that opens with a bracket is no broken message). */
	asText?: boolean;
	/** Hosts whose images may stay (`*.example.org` for a whole domain). */
	imageHosts?: string[];
	/** The text is not Markdown or HTML: only what no reader sees is taken out. */
	plain?: boolean;
	/** The pin a `tools/list` result is held to (`toolPin()` of `milliframe/browser`, or `mf cdr-agent --write-pin`). */
	toolPin?: Record<string, unknown>;
}

export interface AuditWeightsOptions extends CheckOptions {
	/** The file's extension without its dot (`safetensors`, `gguf`, `pkl`); taken from `filename` where it has one. */
	extension?: string;
	/** `[module, name]` pairs a pickle may import beside the engine's list. */
	allowedGlobals?: Array<[string, string]>;
	/** Operator domains an ONNX graph may use beside ONNX's own and ONNX Runtime's. */
	trustedDomains?: string[];
}

const MODEL_ID_RE = /^[a-z0-9]+(-[a-z0-9]+)*$/;
/** A pack's CalVer pin as the API takes one: `YYYY.MM`, `YYYY.MM.PATCH` (a patch of one to four digits) or `latest-stable`. */
const VERSION_RE = /^(latest-stable|[0-9]{4}\.[0-9]{2}(\.[0-9]{1,4})?)$/;
const VALID_MODES: readonly AnalysisMode[] = ['enforce', 'shadow'];
const VALID_OUTPUTS: readonly OutputMode[] = ['media', 'json', 'both'];
const VALID_MEDIA_KINDS: readonly MediaKind[] = ['video', 'audio', 'image', 'document', '3d'];
/** The hosted media cap: four hours of video or audio a job, in seconds. */
export const MAX_MEDIA_DURATION_SEC = 14400;

/**
 * `model` or `models` as the packs to run, each pin (`model@version`, `modelVersions`) beside them. No pack is chosen for
 * a call that names none: that is a `ValidationError` here, and a runtime that runs the packs it mounts (a self-hosted
 * server, a browser pack) is asked with no list at all.
 */
export function normalizeModels(input: {
	model?: string;
	models?: string[];
	modelVersions?: Record<string, string>;
}): { models: string[]; modelVersions?: Record<string, string> } {
	if (input.model !== undefined && input.models !== undefined) {
		throw new ValidationError("Pass either 'model' or 'models', not both.", { code: 'invalid_request' });
	}
	let rawList: string[];
	if (input.models !== undefined) {
		rawList = [...input.models];
	} else if (input.model !== undefined) {
		rawList = [input.model];
	} else {
		throw new ValidationError(
			"Name the pack to run: model: 'doc-forensics', say, or models: [...] for several. No pack is chosen for a call that names none.",
			{ code: 'invalid_request' }
		);
	}

	if (rawList.length < 1 || rawList.length > 32) {
		throw new ValidationError('models must contain between 1 and 32 model IDs.', { code: 'invalid_request' });
	}

	const versions: Record<string, string> = { ...(input.modelVersions ?? {}) };
	const resolvedModels: string[] = [];
	const seen = new Set<string>();

	for (const entry of rawList) {
		if (typeof entry !== 'string' || entry.trim().length === 0) {
			throw new ValidationError('Each model entry must be a non-empty string.', { code: 'invalid_request' });
		}
		const trimmed = entry.trim();
		const atIndex = trimmed.indexOf('@');
		const modelId = atIndex === -1 ? trimmed : trimmed.slice(0, atIndex);
		const inlineVersion = atIndex === -1 ? undefined : trimmed.slice(atIndex + 1);

		if (!MODEL_ID_RE.test(modelId) || modelId.length > 40) {
			throw new ValidationError(
				`Invalid model ID ${JSON.stringify(modelId)}: expected kebab-case lowercase letters and digits.`,
				{ code: 'invalid_request' }
			);
		}
		if (seen.has(modelId)) {
			throw new ValidationError(`Duplicate model ID ${JSON.stringify(modelId)} in models.`, {
				code: 'invalid_request'
			});
		}
		seen.add(modelId);
		resolvedModels.push(modelId);

		if (inlineVersion !== undefined) {
			if (!VERSION_RE.test(inlineVersion)) {
				throw new ValidationError(
					`Invalid version pin ${JSON.stringify(inlineVersion)} for model ${JSON.stringify(modelId)}.`,
					{ code: 'invalid_request' }
				);
			}
			if (versions[modelId] !== undefined && versions[modelId] !== inlineVersion) {
				throw new ValidationError(
					`Conflicting version pins for ${JSON.stringify(modelId)}: ${inlineVersion} vs ${versions[modelId]}.`,
					{ code: 'invalid_request' }
				);
			}
			versions[modelId] = inlineVersion;
		}
	}

	for (const [key, value] of Object.entries(versions)) {
		if (!seen.has(key)) {
			throw new ValidationError(`modelVersions references ${JSON.stringify(key)}, which is not in models.`, {
				code: 'invalid_request'
			});
		}
		if (!VERSION_RE.test(value)) {
			throw new ValidationError(
				`Invalid version pin ${JSON.stringify(value)} for model ${JSON.stringify(key)}.`,
				{ code: 'invalid_request' }
			);
		}
	}

	return {
		models: resolvedModels,
		modelVersions: Object.keys(versions).length > 0 ? versions : undefined
	};
}

export function validateMode(mode: AnalysisMode): AnalysisMode {
	if (!VALID_MODES.includes(mode)) {
		throw new ValidationError(`mode must be 'enforce' or 'shadow', got ${JSON.stringify(mode)}.`, {
			code: 'invalid_request'
		});
	}
	return mode;
}

export function validateOutput(output: OutputMode): OutputMode {
	if (!VALID_OUTPUTS.includes(output)) {
		throw new ValidationError(`output must be 'media', 'json', or 'both', got ${JSON.stringify(output)}.`, {
			code: 'invalid_request'
		});
	}
	return output;
}

export function validateMediaKind(mediaKind: MediaKind): MediaKind {
	if (!VALID_MEDIA_KINDS.includes(mediaKind)) {
		throw new ValidationError(
			`mediaKind must be one of ${VALID_MEDIA_KINDS.join(', ')}, got ${JSON.stringify(mediaKind)}.`,
			{ code: 'invalid_request' }
		);
	}
	return mediaKind;
}
