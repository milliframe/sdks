/**
 * SHA-256 verified Origin Private File System (OPFS) cache for browser model packs and weights.
 *
 * Uses native `navigator.storage.getDirectory()` and `SubtleCrypto` with zero dependencies.
 * Never returns cached bytes without verifying their SHA-256 digest first.
 */

import { LocalRuntimeError, ValidationError } from '../errors.js';
import { sha256Bytes, toArrayBuffer, toUint8Array } from '../verification.js';

export interface StorageWritableLike {
	write(data: ArrayBuffer | Uint8Array): Promise<void>;
	close(): Promise<void>;
}

export interface StorageFileHandleLike {
	getFile(): Promise<{ arrayBuffer(): Promise<ArrayBuffer> }>;
	createWritable(): Promise<StorageWritableLike>;
}

export interface StorageDirectoryLike {
	getDirectoryHandle(name: string, options?: { create?: boolean }): Promise<StorageDirectoryLike>;
	getFileHandle(name: string, options?: { create?: boolean }): Promise<StorageFileHandleLike>;
	removeEntry(name: string): Promise<void>;
	keys?: () => AsyncIterable<string>;
}

export interface OpfsCacheOptions {
	/** Subdirectory name inside OPFS root (default `"milliframe-models-v1"`). */
	directoryName?: string;
	/** Explicit root directory handle (useful for custom storage or unit tests). */
	rootDirectory?: StorageDirectoryLike;
	/** Custom `fetch` implementation used by `fetchAndCache()`. */
	fetch?: typeof fetch;
}

export interface FetchAndCacheResult {
	bytes: Uint8Array;
	sha256: string;
	fromCache: boolean;
}

const SHA256_RE = /^sha256:[a-f0-9]{64}$/;
const SAFE_KEY_RE = /^[a-zA-Z0-9._-]{1,128}$/;

function normalizeExpectedSha256(expected: string): string {
	const trimmed = expected.trim().toLowerCase();
	const prefixed = trimmed.startsWith('sha256:') ? trimmed : `sha256:${trimmed}`;
	if (!SHA256_RE.test(prefixed)) {
		throw new ValidationError(`Invalid expected SHA-256 digest ${JSON.stringify(expected)}.`, {
			code: 'invalid_digest'
		});
	}
	return prefixed;
}

function validateCacheKey(key: string): string {
	if (!SAFE_KEY_RE.test(key) || key === '.' || key === '..') {
		throw new ValidationError(
			`Invalid cache key ${JSON.stringify(key)}: use 1-128 characters from [a-zA-Z0-9._-].`,
			{ code: 'invalid_cache_key' }
		);
	}
	return key;
}

/** SHA-256 verified OPFS cache for client-side packs and edge model weights. */
export class OpfsModelCache {
	private readonly directoryName: string;
	private readonly rootOverride?: StorageDirectoryLike;
	private readonly fetchImpl: typeof fetch;
	private dirPromise: Promise<StorageDirectoryLike> | null = null;

	constructor(options: OpfsCacheOptions = {}) {
		this.directoryName = options.directoryName ?? 'milliframe-models-v1';
		this.rootOverride = options.rootDirectory;
		this.fetchImpl = options.fetch ?? globalThis.fetch;
	}

	/** True when browser OPFS (`navigator.storage.getDirectory`) is available or a root was injected. */
	static isSupported(): boolean {
		const nav = (globalThis as { navigator?: { storage?: { getDirectory?: unknown } } }).navigator;
		return typeof nav?.storage?.getDirectory === 'function';
	}

	private async directory(): Promise<StorageDirectoryLike> {
		if (!this.dirPromise) {
			this.dirPromise = (async () => {
				let root = this.rootOverride;
				if (!root) {
					const nav = (
						globalThis as { navigator?: { storage?: { getDirectory?: () => Promise<StorageDirectoryLike> } } }
					).navigator;
					if (typeof nav?.storage?.getDirectory !== 'function') {
						throw new LocalRuntimeError(
							'Origin Private File System (OPFS) is unavailable in this runtime. ' +
								'Run in a modern browser context or supply a custom rootDirectory.'
						);
					}
					root = await nav.storage.getDirectory();
				}
				return root.getDirectoryHandle(this.directoryName, { create: true });
			})();
		}
		return this.dirPromise;
	}

	/** Read cached bytes and verify their SHA-256 digest; returns `null` on miss or corrupt entry. */
	async get(key: string, expectedSha256: string): Promise<Uint8Array | null> {
		const safeKey = validateCacheKey(key);
		const expected = normalizeExpectedSha256(expectedSha256);
		const dir = await this.directory();

		let handle: StorageFileHandleLike;
		try {
			handle = await dir.getFileHandle(safeKey, { create: false });
		} catch {
			return null;
		}

		const file = await handle.getFile();
		const bytes = new Uint8Array(await file.arrayBuffer());
		const actual = await sha256Bytes(bytes);
		if (actual !== expected) {
			// Evict corrupted entry automatically so callers never consume unverified bytes.
			try {
				await dir.removeEntry(safeKey);
			} catch {
				// Best-effort cleanup.
			}
			return null;
		}
		return bytes;
	}

	/** Check whether a verified entry matching `expectedSha256` is cached. */
	async has(key: string, expectedSha256: string): Promise<boolean> {
		return (await this.get(key, expectedSha256)) !== null;
	}

	/** Write bytes to OPFS, optionally enforcing an expected SHA-256 digest before persisting. */
	async put(key: string, data: Uint8Array | ArrayBuffer, expectedSha256?: string): Promise<string> {
		const safeKey = validateCacheKey(key);
		const bytes = toUint8Array(data);
		const actual = await sha256Bytes(bytes);
		if (expectedSha256 !== undefined) {
			const expected = normalizeExpectedSha256(expectedSha256);
			if (actual !== expected) {
				throw new LocalRuntimeError(
					`Refusing to cache ${safeKey}: SHA-256 mismatch (expected ${expected}, got ${actual}).`
				);
			}
		}

		const dir = await this.directory();
		const handle = await dir.getFileHandle(safeKey, { create: true });
		const writable = await handle.createWritable();
		await writable.write(toArrayBuffer(bytes));
		await writable.close();
		return actual;
	}

	/**
	 * Load a pack or model artifact from OPFS if cached and verified; otherwise fetch from `url`,
	 * verify its SHA-256 digest, cache it in OPFS, and return the verified bytes.
	 */
	async fetchAndCache(
		key: string,
		url: string,
		expectedSha256: string,
		options: { timeoutMs?: number; headers?: Record<string, string> } = {}
	): Promise<FetchAndCacheResult> {
		const expected = normalizeExpectedSha256(expectedSha256);
		const cached = await this.get(key, expected);
		if (cached !== null) {
			return { bytes: cached, sha256: expected, fromCache: true };
		}

		if (!/^https?:\/\//.test(url)) {
			throw new ValidationError(`${JSON.stringify(url)} is not an http or https URL.`, {
				code: 'invalid_url'
			});
		}
		let response: Response;
		try {
			response = await this.fetchImpl(url, {
				headers: options.headers,
				signal: AbortSignal.timeout(options.timeoutMs ?? 60_000)
			});
		} catch (cause) {
			const reason = cause instanceof Error ? cause.message : String(cause);
			throw new LocalRuntimeError(`Failed to fetch artifact ${url}: ${reason}`, { cause });
		}
		if (!response.ok) {
			throw new LocalRuntimeError(`Artifact fetch ${url} answered with HTTP ${response.status}.`);
		}

		const bytes = new Uint8Array(await response.arrayBuffer());
		const sha256 = await this.put(key, bytes, expected);
		return { bytes, sha256, fromCache: false };
	}

	/** Remove a cached entry if present. */
	async delete(key: string): Promise<void> {
		const safeKey = validateCacheKey(key);
		const dir = await this.directory();
		try {
			await dir.removeEntry(safeKey);
		} catch {
			// Missing entry is a no-op.
		}
	}

	/** List cached entry keys when directory iteration is supported. */
	async list(): Promise<string[]> {
		const dir = await this.directory();
		if (typeof dir.keys !== 'function') return [];
		const out: string[] = [];
		for await (const key of dir.keys()) {
			out.push(key);
		}
		return out.sort();
	}
}
