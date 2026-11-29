import { describe, it, expect } from 'vitest';
import {
    generateEncryptionKey,
    exportKey,
    importKey,
    encryptChunk,
    decryptChunk,
    formatBytes,
    encryptChunkInto,
    chunkAad,
    aadForFormat,
    CHUNK_FORMAT_V2,
} from './crypto';

// The property that has to hold for the whole product: whatever we encrypt in
// the browser must come back byte-identical after a round trip through an
// exported/re-imported key — and must NOT come back under any other key.
describe('chunk encryption round trip', () => {
    it('recovers the exact plaintext', async () => {
        const key = await generateEncryptionKey();
        const plaintext = crypto.getRandomValues(new Uint8Array(64 * 1024));

        const ciphertext = await encryptChunk(key, plaintext.buffer as ArrayBuffer);
        const recovered = new Uint8Array(await decryptChunk(key, ciphertext));

        expect(recovered).toEqual(plaintext);
    });

    it('survives export → base64url → import, which is what the share link does', async () => {
        const key = await generateEncryptionKey();
        const exported = await exportKey(key);
        const reimported = await importKey(exported);

        const plaintext = new TextEncoder().encode('the recipient must read exactly this');
        const ciphertext = await encryptChunk(key, plaintext.buffer as ArrayBuffer);
        const recovered = new Uint8Array(await decryptChunk(reimported, ciphertext));

        expect(new TextDecoder().decode(recovered)).toBe('the recipient must read exactly this');
    });

    it('is url-safe when exported (it travels in a URL fragment)', async () => {
        for (let i = 0; i < 20; i++) {
            const exported = await exportKey(await generateEncryptionKey());
            expect(exported).toMatch(/^[A-Za-z0-9_-]+$/);
        }
    });

    it('refuses to decrypt under a different key', async () => {
        const key = await generateEncryptionKey();
        const wrong = await generateEncryptionKey();
        const ciphertext = await encryptChunk(
            key,
            new TextEncoder().encode('secret').buffer as ArrayBuffer
        );
        await expect(decryptChunk(wrong, ciphertext)).rejects.toThrow();
    });

    // GCM is authenticated: a flipped bit anywhere must fail, not silently
    // return corrupt plaintext.
    it('rejects tampered ciphertext', async () => {
        const key = await generateEncryptionKey();
        const ciphertext = await encryptChunk(
            key,
            new TextEncoder().encode('secret payload').buffer as ArrayBuffer
        );
        const tampered = new Uint8Array(ciphertext);
        tampered[tampered.length - 1] ^= 0xff; // flip a bit in the auth tag
        await expect(decryptChunk(key, tampered.buffer as ArrayBuffer)).rejects.toThrow();
    });

    // Nonce reuse is the classic catastrophic AES-GCM failure. Encrypting the
    // same plaintext twice must not produce the same bytes.
    it('never reuses an IV', async () => {
        const key = await generateEncryptionKey();
        const plaintext = new TextEncoder().encode('identical input').buffer as ArrayBuffer;

        const ivs = new Set<string>();
        for (let i = 0; i < 200; i++) {
            const ct = new Uint8Array(await encryptChunk(key, plaintext));
            ivs.add(Array.from(ct.slice(0, 12)).join(','));
        }
        expect(ivs.size).toBe(200);
    });
});

describe('formatBytes', () => {
    it('formats the sizes the UI actually shows', () => {
        expect(formatBytes(0)).toBe('0 B');
        expect(formatBytes(1024)).toBe('1 KB');
        expect(formatBytes(1024 ** 3)).toBe('1 GB');
        expect(formatBytes(2.5 * 1024 ** 3)).toBe('2.5 GB');
        expect(formatBytes(500 * 1024 ** 3)).toBe('500 GB');
    });
});

describe('chunk format v2: chunks are bound to their position', () => {
    // Encrypt a 3-chunk "file" exactly the way UploadZone does.
    async function sealFile(key: CryptoKey, chunks: string[], format?: number) {
        const total = chunks.length;
        const out: ArrayBuffer[] = [];
        for (let i = 0; i < total; i++) {
            const plain = new TextEncoder().encode(chunks[i]);
            const sealed = await encryptChunkInto(key, plain, new ArrayBuffer(plain.length + 28), aadForFormat(format, i, total));
            out.push(sealed.slice().buffer);
        }
        return out;
    }
    const decode = (b: ArrayBuffer) => new TextDecoder().decode(b);

    it('decrypts in order', async () => {
        const key = await generateEncryptionKey();
        const sealed = await sealFile(key, ['alpha', 'bravo', 'charlie'], CHUNK_FORMAT_V2);
        const back = await Promise.all(sealed.map((c, i) => decryptChunk(key, c, chunkAad(i, 3))));
        expect(back.map(decode)).toEqual(['alpha', 'bravo', 'charlie']);
    });

    it('rejects a SWAPPED chunk (the attack v1 could not detect)', async () => {
        const key = await generateEncryptionKey();
        const [a, b] = await sealFile(key, ['alpha', 'bravo', 'charlie'], CHUNK_FORMAT_V2);
        // Chunk 1 served where chunk 0 belongs:
        await expect(decryptChunk(key, b, chunkAad(0, 3))).rejects.toThrow();
        await expect(decryptChunk(key, a, chunkAad(1, 3))).rejects.toThrow();
    });

    it('rejects a chunk from a file cut short (total is part of the binding)', async () => {
        const key = await generateEncryptionKey();
        const sealed = await sealFile(key, ['alpha', 'bravo', 'charlie'], CHUNK_FORMAT_V2);
        // Downloader told the file has 2 chunks, not 3:
        await expect(decryptChunk(key, sealed[1], chunkAad(1, 2))).rejects.toThrow();
    });

    it('cannot be downgraded: a v2 chunk will not decrypt without its AAD', async () => {
        const key = await generateEncryptionKey();
        const [first] = await sealFile(key, ['alpha'], CHUNK_FORMAT_V2);
        await expect(decryptChunk(key, first)).rejects.toThrow();
    });

    it('still opens legacy v1 files (no format flag → no AAD)', async () => {
        const key = await generateEncryptionKey();
        const sealed = await sealFile(key, ['old', 'file'], undefined);
        const back = await Promise.all(sealed.map((c, i) => decryptChunk(key, c, aadForFormat(undefined, i, 2))));
        expect(back.map(decode)).toEqual(['old', 'file']);
    });

    it('the service worker builds the identical AAD string', () => {
        // public/sw.js can't import crypto.ts; it inlines this template.
        const swAad = (i: number, total: number) => new TextEncoder().encode(`blindfile/chunk/v2|${i}|${total}`);
        expect(Array.from(swAad(4, 9))).toEqual(Array.from(chunkAad(4, 9)));
    });
});
