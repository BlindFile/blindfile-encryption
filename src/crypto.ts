// ============================================
// ZERO-KNOWLEDGE ENCRYPTION UTILITIES
// All encryption happens client-side only
// ============================================

const ALGORITHM = 'AES-GCM';
const KEY_LENGTH = 256;
const IV_LENGTH = 12;

/**
 * Generate a cryptographically secure AES-256-GCM key
 * This key ONLY exists in the browser and is shared via URL hash
 */
/**
 * Where this code was loaded from. On the live site this is the separate
 * encryption file (/assets/crypto-<hash>.js) that /security fingerprints and
 * compares with the public copy on GitHub.
 */
export const CRYPTO_MODULE_URL: string = import.meta.url;

export async function generateEncryptionKey(): Promise<CryptoKey> {
    return await globalThis.crypto.subtle.generateKey(
        {
            name: ALGORITHM,
            length: KEY_LENGTH,
        },
        true, // extractable
        ['encrypt', 'decrypt']
    );
}

/**
 * Export key to base64url format for URL hash
 */
export async function exportKey(key: CryptoKey): Promise<string> {
    const exported = await globalThis.crypto.subtle.exportKey('raw', key);
    return arrayBufferToBase64Url(exported);
}

/**
 * Import key from base64url format (from URL hash)
 */
export async function importKey(keyString: string): Promise<CryptoKey> {
    const keyBuffer = base64UrlToArrayBuffer(keyString);
    return await globalThis.crypto.subtle.importKey(
        'raw',
        keyBuffer,
        { name: ALGORITHM },
        true,
        ['encrypt', 'decrypt']
    );
}

/**
 * Generate a random IV for AES-GCM
 */
export function generateIV(): Uint8Array {
    return globalThis.crypto.getRandomValues(new Uint8Array(IV_LENGTH));
}

/**
 * Encrypt a chunk of data using AES-GCM
 * Returns: [IV (12 bytes)] + [encrypted data + auth tag]
 */
export async function encryptChunk(
    key: CryptoKey,
    data: ArrayBuffer
): Promise<ArrayBuffer> {
    const iv = generateIV();

    // Cast IV to satisfy TypeScript strict mode (ArrayBuffer vs SharedArrayBuffer)
    const encrypted = await globalThis.crypto.subtle.encrypt(
        {
            name: ALGORITHM,
            iv: new Uint8Array(iv) as unknown as Uint8Array<ArrayBuffer>,
        },
        key,
        data
    );

    // Prepend IV to encrypted data
    const result = new Uint8Array(IV_LENGTH + encrypted.byteLength);
    result.set(iv, 0);
    result.set(new Uint8Array(encrypted), IV_LENGTH);

    // Cast to ArrayBuffer to satisfy TypeScript strict mode
    return result.buffer as ArrayBuffer;
}

/**
 * Encrypt a chunk INTO a caller-owned, REUSED output buffer. Identical wire
 * format to encryptChunk ([IV (12)] + [ciphertext + GCM tag]); returns a view
 * of `out` spanning the written bytes. `out` must be >= plain.byteLength + 28.
 *
 * MEMORY-CRITICAL — measured on a 60×56MB-part harness (2026-07-18):
 *  - Allocating three fresh ~56MB buffers per part (plaintext + WebCrypto
 *    output + IV-prepend copy) plateaus the tab at GBs, height scaling with
 *    throughput: backing stores are only reclaimed at major-GC pace, so fast
 *    uploads (~100MB/s) outrun GC and OOM-crash the renderer.
 *  - "Deterministically freeing" them via ArrayBuffer.prototype.transfer(0)
 *    is far WORSE (12.9GB peak vs 2.5GB doing nothing): detaching removes the
 *    buffer from V8's external-memory pressure accounting, so GC stops being
 *    triggered — and the actual backing-store frees are deferred to GC
 *    safepoints that then never come. NEVER use transfer() to "free" memory.
 *  - Reusing caller-owned slot buffers (this function + BYOB reads) bounds
 *    the tab at ~1.5GB indefinitely. The only remaining per-part allocation
 *    is WebCrypto's own output, which normal GC pressure keeps up with.
 */
// NOTE (memory saga, 2026-07-19): a "GC pressure pacemaker" (allocate + drop a
// part-sized JS ArrayBuffer per part to trip V8's external-memory GC trigger)
// was tried here and FAILED in production — 12GB piled up straight through it.
// Modern Chrome does not reliably GC on that signal. The shipped solution is
// encryption containment in a disposable, periodically-recycled worker
// (cryptoWorker.ts / RecyclingCryptoWorker), whose termination frees memory
// without any GC involvement. Do not reintroduce allocation-pressure tricks.

// ============================================
// CHUNK FORMAT v2 — position-bound chunks
// ============================================
// Each chunk is sealed with AES-GCM "additional authenticated data" naming its
// position: chunk index AND total chunk count. The AAD isn't stored anywhere —
// the decryptor recomputes it from where it expects the chunk to be, so a
// chunk that was swapped, repeated, or moved (or a file cut short) fails its
// GCM tag check instead of silently producing a scrambled file.
//
// v1 (no AAD) files are still readable: the uploader records `v: 2` inside the
// ENCRYPTED metadata, and downloaders only apply AAD when they see it. An
// attacker can't strip that flag to force v1 decoding — the metadata is sealed
// with the file key, and v2 chunks don't decrypt without their AAD anyway.
export const CHUNK_FORMAT_V2 = 2;

/** AAD for chunk `index` (0-based) of `total`. Must match on both ends. */
export function chunkAad(index: number, total: number): Uint8Array<ArrayBuffer> {
    return new TextEncoder().encode(`blindfile/chunk/v2|${index}|${total}`) as Uint8Array<ArrayBuffer>;
}

/** AAD a downloader should use for this chunk, or undefined for v1 files. */
export function aadForFormat(format: number | undefined, index: number, total: number): Uint8Array<ArrayBuffer> | undefined {
    return format === CHUNK_FORMAT_V2 ? chunkAad(index, total) : undefined;
}

export async function encryptChunkInto(
    key: CryptoKey,
    plain: Uint8Array,
    out: ArrayBuffer,
    aad?: Uint8Array<ArrayBuffer>
): Promise<Uint8Array<ArrayBuffer>> {
    const iv = generateIV();
    const encrypted = await globalThis.crypto.subtle.encrypt(
        {
            name: ALGORITHM,
            iv: new Uint8Array(iv) as unknown as Uint8Array<ArrayBuffer>,
            ...(aad ? { additionalData: aad } : {}),
        },
        key,
        plain as unknown as BufferSource
    );
    const result = new Uint8Array(out, 0, IV_LENGTH + encrypted.byteLength);
    result.set(iv, 0);
    result.set(new Uint8Array(encrypted), IV_LENGTH);
    return result;
}

/**
 * Decrypt a chunk of data using AES-GCM
 * Expects: [IV (12 bytes)] + [encrypted data + auth tag]
 */
export async function decryptChunk(
    key: CryptoKey,
    data: ArrayBuffer,
    aad?: Uint8Array<ArrayBuffer>
): Promise<ArrayBuffer> {
    const dataArray = new Uint8Array(data);
    const iv = dataArray.slice(0, IV_LENGTH);
    const encrypted = dataArray.slice(IV_LENGTH);

    return await globalThis.crypto.subtle.decrypt(
        {
            name: ALGORITHM,
            iv: new Uint8Array(iv) as unknown as Uint8Array<ArrayBuffer>,
            ...(aad ? { additionalData: aad } : {}),
        },
        key,
        encrypted
    );
}

/**
 * Encrypt metadata (JSON) into a Base64URL string using the same key
 */
export async function encryptMetadata(metadata: object, key: CryptoKey): Promise<string> {
    const json = JSON.stringify(metadata);
    const encoder = new TextEncoder();
    const data = encoder.encode(json);
    const encrypted = await encryptChunk(key, data.buffer as ArrayBuffer);
    return arrayBufferToBase64Url(encrypted);
}

/**
 * Decrypt metadata string back into an object
 */
export async function decryptMetadata(encryptedMetadata: string, key: CryptoKey): Promise<any> {
    const buffer = base64UrlToArrayBuffer(encryptedMetadata);
    const decrypted = await decryptChunk(key, buffer);
    const decoder = new TextDecoder();
    const json = decoder.decode(decrypted);
    return JSON.parse(json);
}

/**
 * Create an encryption transform stream
 * Encrypts data as it passes through - never loads full file into memory
 */
export function createEncryptStream(
    key: CryptoKey
): TransformStream<Uint8Array, Uint8Array> {
    return new TransformStream({
        async transform(chunk, controller) {
            // Create a proper ArrayBuffer copy
            const buffer = new Uint8Array(chunk).buffer as ArrayBuffer;
            const encrypted = await encryptChunk(key, buffer);
            controller.enqueue(new Uint8Array(encrypted));
        },
    });
}

/**
 * Create a decryption transform stream
 */
export function createDecryptStream(
    key: CryptoKey
): TransformStream<Uint8Array, Uint8Array> {
    return new TransformStream({
        async transform(chunk, controller) {
            try {
                // Create a proper ArrayBuffer copy
                const buffer = new Uint8Array(chunk).buffer as ArrayBuffer;
                const decrypted = await decryptChunk(key, buffer);
                controller.enqueue(new Uint8Array(decrypted));
            } catch {
                controller.error(
                    new Error('Decryption failed. Invalid key or corrupted data.')
                );
            }
        },
    });
}

// ============================================
// HELPER FUNCTIONS
// ============================================

function arrayBufferToBase64Url(buffer: ArrayBuffer): string {
    const bytes = new Uint8Array(buffer);
    let binary = '';
    for (let i = 0; i < bytes.byteLength; i++) {
        binary += String.fromCharCode(bytes[i]);
    }
    return btoa(binary)
        .replace(/\+/g, '-')
        .replace(/\//g, '_')
        .replace(/=+$/, '');
}

function base64UrlToArrayBuffer(base64url: string): ArrayBuffer {
    const base64 = base64url.replace(/-/g, '+').replace(/_/g, '/');

    const padding = base64.length % 4;
    const padded = padding ? base64 + '='.repeat(4 - padding) : base64;

    const binary = atob(padded);
    const bytes = new Uint8Array(binary.length);
    for (let i = 0; i < binary.length; i++) {
        bytes[i] = binary.charCodeAt(i);
    }
    return bytes.buffer as ArrayBuffer;
}

/**
 * Format bytes to human readable string
 */
export function formatBytes(bytes: number): string {
    if (bytes === 0) return '0 B';
    const k = 1024;
    const sizes = ['B', 'KB', 'MB', 'GB', 'TB'];
    const i = Math.floor(Math.log(bytes) / Math.log(k));
    return parseFloat((bytes / Math.pow(k, i)).toFixed(2)) + ' ' + sizes[i];
}

/**
 * Format speed to human readable string
 */
export function formatSpeed(bytesPerSecond: number): string {
    return formatBytes(bytesPerSecond) + '/s';
}

/**
 * Format time remaining
 */
export function formatTimeRemaining(seconds: number | undefined): string {
    if (!seconds || !Number.isFinite(seconds)) return '...';
    if (seconds < 60) return `${Math.ceil(seconds)}s`;
    if (seconds < 3600) return `${Math.ceil(seconds / 60)}m`;
    return `${Math.floor(seconds / 3600)}h ${Math.ceil((seconds % 3600) / 60)}m`;
}
