/** Browser and Edge WebAssembly, OPFS cache, and Web Worker adapters for Milliframe. */

export {
	MountedPack,
	WasmRuntime,
	type LicenseVerificationResult,
	type MountPackOptions,
	type PackVerificationResult,
	type WasmAnalyzeOptions,
	type WasmCoreBindings,
	type WasmMountedInstance,
	type WasmRuntimeInitOptions
} from './wasm.js';

export {
	OpfsModelCache,
	type FetchAndCacheResult,
	type OpfsCacheOptions,
	type StorageDirectoryLike,
	type StorageFileHandleLike,
	type StorageWritableLike
} from './opfs.js';

export {
	BROWSER_MODEL_PROFILES,
	BrowserRedactorWorker,
	attachRedactorWorkerHost,
	detectBrowserCapabilities,
	type BrowserCapabilities,
	type BrowserExecutionBackend,
	type BrowserExecutionProvider,
	type BrowserModelProfile,
	type DetectionBox,
	type FrameInput,
	type FrameResult,
	type RedactorWorkerHostHandlers,
	type WorkerInitPayload,
	type WorkerMessagePortLike,
	type WorkerRequest,
	type WorkerResponse,
	type WorkerStatusPayload
} from './worker.js';
