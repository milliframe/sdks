/**
 * Files hashed and written a piece at a time, so a model file or a clip of many gigabytes is never held whole.
 *
 * A `Blob` (a `File` in a page, or `fs.openAsBlob(path)` in Node.js, read from disk as it is needed) is hashed as a
 * stream where the runtime hashes in pieces (Node.js: its own `crypto`); WebCrypto hashes whole buffers only, so
 * elsewhere it is read whole to be hashed, as before. A download written to a file (Node.js) goes into a file of its own
 * beside the one it is for, hashed as it comes, and takes that name only once it is whole and its digest holds.
 *
 * Node's own modules are loaded the first time they are needed, so the package keeps zero dependencies and a browser
 * bundle never reaches for them.
 */

import { MilliframeError, ValidationError } from './errors.js';
import { sha256Bytes } from './verification.js';

/** The few members of Node's `crypto`, `fs/promises` and `path` this file uses (the package carries no Node type definitions). */
interface NodeHash {
	update(data: Uint8Array): NodeHash;
	digest(encoding: 'hex'): string;
}

interface NodeCrypto {
	createHash(algorithm: 'sha256'): NodeHash;
}

interface NodeFileHandle {
	write(buffer: Uint8Array, offset: number, length: number): Promise<{ bytesWritten: number }>;
	sync(): Promise<void>;
	close(): Promise<void>;
}

interface NodeFs {
	open(path: string, flags: string, mode?: number): Promise<NodeFileHandle>;
	rename(from: string, to: string): Promise<void>;
	rm(path: string, options: { force: boolean }): Promise<void>;
	mkdir(path: string, options: { recursive: true }): Promise<string | undefined>;
	readFile(path: string): Promise<Uint8Array>;
}

interface NodePath {
	dirname(path: string): string;
	basename(path: string): string;
	join(...parts: string[]): string;
}

/** Held in variables so that no bundler tries to resolve them for a browser. */
const NODE_CRYPTO = 'node:crypto';
const NODE_FS = 'node:fs/promises';
const NODE_PATH = 'node:path';

function load<T>(specifier: string): Promise<T | null> {
	return import(/* webpackIgnore: true */ /* @vite-ignore */ specifier).then(
		(module) => module as T,
		() => null
	);
}

let crypto: Promise<NodeCrypto | null> | undefined;
let files: Promise<{ fs: NodeFs; path: NodePath; crypto: NodeCrypto } | null> | undefined;

function nodeCrypto(): Promise<NodeCrypto | null> {
	crypto ??= load<NodeCrypto>(NODE_CRYPTO).then((module) => (module !== null && typeof module.createHash === 'function' ? module : null));
	return crypto;
}

/** Node's file system, paths and hashing, or `null` where there is none (a page, a worker). */
export function nodeFiles(): Promise<{ fs: NodeFs; path: NodePath; crypto: NodeCrypto } | null> {
	files ??= Promise.all([load<NodeFs>(NODE_FS), load<NodePath>(NODE_PATH), nodeCrypto()]).then(([fs, path, hashing]) =>
		fs !== null && path !== null && hashing !== null && typeof fs.open === 'function' ? { fs, path, crypto: hashing } : null
	);
	return files;
}

/** Whether `value` is a `Blob` (a `File`, or a file `fs.openAsBlob` opened): read as it is needed, never held whole here. */
export function isBlob(value: unknown): value is Blob {
	return typeof Blob !== 'undefined' && value instanceof Blob;
}

/**
 * `sha256:<64 hex>` of a `Blob`, read as a stream and hashed a piece at a time where the runtime hashes in pieces
 * (Node.js). Elsewhere WebCrypto hashes whole buffers only, and the `Blob` is read whole to be hashed.
 */
export async function sha256Blob(blob: Blob): Promise<string> {
	const hashing = await nodeCrypto();
	if (hashing === null) return sha256Bytes(new Uint8Array(await blob.arrayBuffer()));
	const hash = hashing.createHash('sha256');
	const reader = blob.stream().getReader();
	for (;;) {
		const { done, value } = await reader.read();
		if (done) break;
		hash.update(value);
	}
	return `sha256:${hash.digest('hex')}`;
}

function randomHex(bytes: number): string {
	return Array.from(globalThis.crypto.getRandomValues(new Uint8Array(bytes)), (byte) => byte.toString(16).padStart(2, '0')).join('');
}

async function writeAll(handle: NodeFileHandle, bytes: Uint8Array): Promise<void> {
	for (let at = 0; at < bytes.byteLength; ) {
		const { bytesWritten } = await handle.write(bytes, at, bytes.byteLength - at);
		at += bytesWritten;
	}
}

/**
 * An answer's body written to `destination` once it holds. It is written a piece at a time, each hashed as it comes,
 * into a file of its own beside `destination` (made as any new file is: the umask applies), synced to disk, and handed
 * to `check` with its digest. Only once `check` returns does it take the name `destination`, in one step, replacing what
 * was there. A body that stops half way, a write that fails or a `check` that throws leaves nothing behind, and a file
 * already at `destination` is left as it was.
 */
export async function receiveToFile(
	response: Response,
	destination: string,
	source: string,
	check: (sha256: string, written: string) => Promise<void>
): Promise<string> {
	const node = await nodeFiles();
	if (node === null) {
		throw new ValidationError('destination names a file to write, which a client does in Node.js only: leave it out to have the bytes.', {
			code: 'invalid_request'
		});
	}
	const { fs, path } = node;
	const folder = path.dirname(destination);
	await fs.mkdir(folder, { recursive: true });
	const temporary = path.join(folder, `.${path.basename(destination).slice(0, 96)}.${randomHex(8)}.part`);
	let handle: NodeFileHandle;
	try {
		handle = await fs.open(temporary, 'wx', 0o666);
	} catch (cause) {
		throw new MilliframeError(`${temporary} could not be written: ${cause instanceof Error ? cause.message : String(cause)}`, { cause });
	}
	try {
		const hash = node.crypto.createHash('sha256');
		try {
			const reader = response.body?.getReader();
			for (;;) {
				let chunk: ReadableStreamReadResult<Uint8Array> | undefined;
				try {
					chunk = await reader?.read();
				} catch (cause) {
					const reason = cause instanceof Error ? cause.message : String(cause);
					throw new MilliframeError(`${source} could not be read to its end: ${reason}`, { cause });
				}
				if (chunk === undefined || chunk.done) break;
				hash.update(chunk.value);
				try {
					await writeAll(handle, chunk.value);
				} catch (cause) {
					throw new MilliframeError(`${temporary} could not be written: ${cause instanceof Error ? cause.message : String(cause)}`, { cause });
				}
			}
			await handle.sync();
		} finally {
			await handle.close();
		}
		await check(`sha256:${hash.digest('hex')}`, temporary);
		await fs.rename(temporary, destination);
		return destination;
	} catch (error) {
		await fs.rm(temporary, { force: true });
		throw error;
	}
}

/** A file written by `receiveToFile`, read back whole (an audit certificate: a small file). */
export async function readBack(written: string): Promise<Uint8Array> {
	const node = await nodeFiles();
	if (node === null) throw new MilliframeError(`${written} cannot be read here.`);
	return new Uint8Array(await node.fs.readFile(written));
}
