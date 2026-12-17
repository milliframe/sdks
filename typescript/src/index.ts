/**
 * Official Apache-2.0 JavaScript and TypeScript client for Milliframe.
 *
 * Supports hosted Cloud API batch workflows, self-hosted `--network=none`
 * container servers, client-side WebAssembly packs, webhook HMAC verification,
 * and offline chain-of-custody SHA-256 verification with zero runtime dependencies.
 */

export { BASE_URL, LOCAL_SERVER_URL, VERSION } from './version.js';

export {
	ApiError,
	AuthenticationError,
	ConflictError,
	JobFailedError,
	JobTimeoutError,
	LocalRuntimeError,
	MilliframeError,
	NotFoundError,
	PaymentRequiredError,
	PermissionDeniedError,
	RateLimitError,
	ServiceUnavailableError,
	ValidationError,
	VerificationError,
	type ApiErrorOptions
} from './errors.js';

export {
	MAX_MEDIA_DURATION_SEC,
	type Analysis,
	type AnalysisMode,
	type AnalyzeOptions,
	type AgentPayloadCdrOptions,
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
	type CustodyVerification,
	type DeliveryMode,
	type DocForensicsOptions,
	type DocRedactOptions,
	type DownloadOutputOptions,
	type DownloadToFileOptions,
	type EventArtifacts,
	type Funding,
	type InferenceEvent,
	type JobArtifacts,
	type JobBilling,
	type JobError,
	type JobStatus,
	type LocalAnalyzeAdapter,
	type LocalPayloadAnswer,
	type LocalRunOptions,
	type MediaKind,
	type ModelOptionsMap,
	type NormalizedBBox,
	type OfficeForensicsOptions,
	type OutputMode,
	type Payload,
	type PayloadOption,
	type PiiVideoOptions,
	type ReasonCode,
	type ReasonLayer,
	type ReasonSeverity,
	type RedactPdfOptions,
	type RedactRegion,
	type Reserved,
	type SanitizePayloadOptions,
	type SpanFlag,
	type Status,
	type StatusOptions,
	type StatusResult,
	type Unit,
	type UploadBytesOptions,
	type UploadTarget,
	type UsableSpan,
	type Verdict,
	type WaitForJobOptions
} from './types.js';

export { MilliframeClient, status } from './client.js';

export {
	CLOUD_SIGNER_PREFIX,
	CUSTOMER_SIGNER_PREFIX,
	OFFLINE_DELIVERY_MODES,
	ProblemCode,
	eventProblems,
	isReleaseAction,
	jobProblems,
	semanticProblems,
	type Problem
} from './semantics.js';

export { MAX_JSON_DEPTH, parseJson } from './json.js';

export {
	CUSTODY_SCHEMA,
	DIGEST_MEMBERS,
	RESERVED_KEY_PREFIXES,
	canonicalJson,
	computeCustodyDigest,
	computeEventResultSha256,
	computeParamsSha256,
	sha256Bytes,
	verifyCustodyDigest,
	verifyWebhookHeaders,
	verifyWebhookSignature,
	type ParamsRequest,
	type VerifyCustodyOptions,
	type VerifyWebhookOptions
} from './verification.js';

export * as browser from './browser/index.js';
