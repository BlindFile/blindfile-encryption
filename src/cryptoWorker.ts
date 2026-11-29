// ============================================
// DISPOSABLE ENCRYPTION WORKER (ping-pong slot protocol)
//
// WHY THIS EXISTS (the week-long memory saga, condensed):
// crypto.subtle.encrypt() unavoidably allocates a fresh ~partSize output buffer
// per part. On an allocation-quiet page, V8 simply never runs the major GC that
// would sweep those — a production 499GB upload piled 12GB of *collectable*
// garbage (DevTools' "Collect garbage" button freed it instantly, proving no
// reference leak). Every attempt to trigger GC indirectly (nulling refs,
// ArrayBuffer.transfer, allocation "pressure" pacemakers) failed in some
// throughput regime because they all depend on V8 heuristics.
//
// A worker's death is the ONE guaranteed, GC-independent release primitive in
// the browser: terminating it tears down its whole isolate and frees every
// buffer inside, synchronously. So encryption runs HERE, the WebCrypto output
// garbage accumulates HERE, and the main thread recycles this worker every few
// parts (see RecyclingCryptoWorker) — demolition instead of garbage collection.
//
// PROTOCOL (all big buffers are TRANSFERRED, never copied):
//   -> { type: 'init', keyString }                       => { type: 'ready' }
//   -> { type: 'encrypt', reqId, plain, out, len }       (transfer: plain, out)
//   <- { type: 'encrypted', reqId, plain, out, cipherLen } (transfer: plain, out)
// The SAME plain/out backing stores round-trip back to the main thread (new
// ArrayBuffer identities, same memory), so the main thread's reused slots keep
// working and nothing unbounded ever lands on the main isolate.
//
// ZERO-KNOWLEDGE: the key arrives via postMessage and lives only inside this
// in-browser worker; it is never sent anywhere. Same guarantee as always.
// ============================================

// Typed loosely to avoid needing the "webworker" TS lib.
const ctx: any = self;

const IV_LENGTH = 12;
let key: CryptoKey | null = null;

function base64UrlToBytes(base64url: string): Uint8Array {
    const base64 = base64url.replace(/-/g, '+').replace(/_/g, '/');
    const pad = base64.length % 4;
    const padded = pad ? base64 + '='.repeat(4 - pad) : base64;
    const binary = atob(padded);
    const bytes = new Uint8Array(binary.length);
    for (let i = 0; i < binary.length; i++) bytes[i] = binary.charCodeAt(i);
    return bytes;
}

ctx.onmessage = async (e: MessageEvent) => {
    const msg = e.data;
    try {
        if (msg.type === 'init') {
            const raw = base64UrlToBytes(msg.keyString);
            key = await crypto.subtle.importKey('raw', raw as unknown as BufferSource, { name: 'AES-GCM' }, false, ['encrypt']);
            ctx.postMessage({ type: 'ready' });
            return;
        }

        if (msg.type === 'encrypt') {
            if (!key) throw new Error('worker key not initialized');
            const plain: ArrayBuffer = msg.plain;
            const out: ArrayBuffer = msg.out;
            const len: number = msg.len;
            // Optional presigned URL: when present, the direct-to-R2 PUT happens
            // HERE too, so the request-body native copy the network stack makes
            // is charged to THIS demolishable isolate — not the long-lived main
            // thread, where its release would rest on unverifiable GC behavior.
            const putUrl: string | undefined = msg.putUrl;
            // Chunk-format v2: position-binding AAD (see chunkAad in crypto.ts).
            const aad: Uint8Array | undefined = msg.aad;

            const iv = crypto.getRandomValues(new Uint8Array(IV_LENGTH));
            // WebCrypto's output allocation happens HERE, in this disposable
            // isolate — the whole point. It becomes garbage right after the
            // copy below and is freed when this worker is recycled.
            const encrypted = await crypto.subtle.encrypt(
                {
                    name: 'AES-GCM',
                    iv: iv as unknown as Uint8Array<ArrayBuffer>,
                    ...(aad ? { additionalData: aad as unknown as Uint8Array<ArrayBuffer> } : {}),
                },
                key,
                new Uint8Array(plain, 0, len)
            );

            // Same wire format as crypto.ts encryptChunk: [IV (12)] + [cipher+tag]
            const outView = new Uint8Array(out, 0, IV_LENGTH + encrypted.byteLength);
            outView.set(iv, 0);
            outView.set(new Uint8Array(encrypted), IV_LENGTH);

            let etag: string | null = null;
            if (putUrl) {
                const response = await fetch(putUrl, { method: 'PUT', body: outView });
                if (!response.ok) {
                    throw new Error(`R2 upload failed: HTTP ${response.status}`);
                }
                etag = response.headers.get('ETag');
                if (response.body) await response.body.cancel().catch(() => { });
                if (!etag) {
                    throw new Error('R2 did not return an ETag — check the bucket CORS ExposeHeaders config.');
                }
            }

            // Ping-pong both slot buffers back (transfer — zero copy).
            ctx.postMessage(
                { type: 'encrypted', reqId: msg.reqId, plain, out, cipherLen: outView.byteLength, etag },
                [plain, out]
            );
        }
    } catch (err) {
        // Return the slot buffers with the error whenever they are still ours
        // (e.g. the PUT failed AFTER encryption) so the main-thread retry can
        // re-encrypt from the same plaintext without re-reading the file.
        const message = err instanceof Error ? err.message : String(err);
        try {
            ctx.postMessage(
                { type: 'error', reqId: msg?.reqId, message, plain: msg?.plain, out: msg?.out },
                [msg.plain, msg.out]
            );
        } catch {
            // Buffers were already transferred/detached — send the error alone.
            ctx.postMessage({ type: 'error', reqId: msg?.reqId, message });
        }
    }
};
