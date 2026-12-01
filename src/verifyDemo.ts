// ============================================
// "TEST IT YOURSELF" — a real, end-to-end encryption check for /security
// ============================================
// This is NOT a simulation. It runs the same pipeline as a normal upload —
// same encryption code, same API, same storage — on a small file the visitor
// chooses, and records evidence at every step so a non-expert can see:
//
//   1. their file's fingerprint (SHA-256),
//   2. the scrambled version their browser produced (different fingerprint),
//   3. what our server actually stored, fetched back WITHOUT the key
//      (fingerprint matches #2, not #1 — we only ever had scrambled data),
//   4. that only the key in their browser turns it back (fingerprint == #1),
//   5. that the key never appeared in any web address the browser contacted.
//
// The test creates a real one-download guest transfer. Reading it back in
// step 3 uses that download, so the server deletes it within a few hours.

import { api } from './api';
import { getDownloadTicket } from './downloadTicket';
import {
    generateEncryptionKey, exportKey, encryptChunkInto, decryptChunk,
    encryptMetadata, chunkAad, CHUNK_FORMAT_V2, CRYPTO_MODULE_URL,
} from './crypto';

/** Keep the demo light: one encrypted piece, a few seconds even on mobile. */
export const VERIFY_MAX_BYTES = 5 * 1024 * 1024;

export type StepId = 'original' | 'encrypted' | 'stored' | 'decrypted' | 'keycheck';
export type StepStatus = 'pending' | 'running' | 'done' | 'failed';

export interface StepEvidence {
    fingerprint?: string;
    preview?: string;
    previewKind?: 'text' | 'hex';
    /** The throwaway key made for this test, shown so people can see what a key is. */
    key?: string;
    note?: string;
    /** Step-specific pass/fail comparison shown to the user. */
    check?: { label: string; ok: boolean };
}

export interface StepUpdate {
    id: StepId;
    status: StepStatus;
    evidence?: StepEvidence;
    error?: string;
}

export async function sha256Hex(data: ArrayBuffer | Uint8Array): Promise<string> {
    const buf = data instanceof Uint8Array ? data : new Uint8Array(data);
    const digest = await crypto.subtle.digest('SHA-256', buf as unknown as BufferSource);
    return Array.from(new Uint8Array(digest), (b) => b.toString(16).padStart(2, '0')).join('');
}

function hexPreview(bytes: Uint8Array, n = 48): string {
    return Array.from(bytes.slice(0, n), (b) => b.toString(16).padStart(2, '0')).join(' ')
        + (bytes.length > n ? ' …' : '');
}

/** Show readable text when the file is text; otherwise raw bytes. */
function originalPreview(bytes: Uint8Array): { preview: string; kind: 'text' | 'hex' } {
    const head = bytes.slice(0, 160);
    try {
        const text = new TextDecoder('utf-8', { fatal: true }).decode(head);
        // Mostly printable? Treat as text.
        const printable = text.replace(/[\x20-\x7e\s -￿]/g, '').length === 0;
        if (printable && text.trim().length > 0) {
            return { preview: text + (bytes.length > 160 ? '…' : ''), kind: 'text' };
        }
    } catch { /* not UTF-8 */ }
    return { preview: hexPreview(bytes), kind: 'hex' };
}

/** Turn raw network/API failures into something a non-expert can act on. */
function friendlyNetworkError(e: unknown): string {
    const msg = e instanceof Error ? e.message : '';
    if (/rate|too many|429/i.test(msg)) {
        return 'You’ve run the test a lot in a short time. Please wait a few minutes and try again.';
    }
    if (/smaller file|5MB/i.test(msg)) return msg;
    return 'We couldn’t reach our servers to finish the test. Check your internet connection and try again in a moment.';
}

/** A friendly sample for people who don't want to pick a file. */
export function makeSampleFile(): File {
    const text = `Hello from Blind File!\n\nThis is a test message created on ${new Date().toLocaleString()}.\nIf you can read this sentence on the server, our encryption is broken.\n`;
    return new File([text], 'blindfile-test.txt', { type: 'text/plain' });
}

/**
 * Run the full check. Calls `onStep` as each step starts and finishes.
 * Resolves true when every check passed.
 */
export async function runVerification(file: File, onStep: (u: StepUpdate) => void): Promise<boolean> {
    if (file.size === 0) throw new Error('That file is empty — pick a file with something in it.');
    if (file.size > VERIFY_MAX_BYTES) throw new Error('Please use a file under 5MB for the test.');

    // Everything the browser fetches from here on is checked for the key in step 5.
    const startMark = performance.now();

    // ---- 1. Your file -----------------------------------------------------
    onStep({ id: 'original', status: 'running' });
    const plain = new Uint8Array(await file.arrayBuffer());
    const originalHash = await sha256Hex(plain);
    const op = originalPreview(plain);
    onStep({ id: 'original', status: 'done', evidence: { fingerprint: originalHash, preview: op.preview, previewKind: op.kind } });

    // ---- 2. Scrambled on your device ---------------------------------------
    onStep({ id: 'encrypted', status: 'running' });
    const key = await generateEncryptionKey();
    const keyString = await exportKey(key);
    // Exactly the production format: one piece, sealed to its position (v2).
    const aad = chunkAad(0, 1);
    const sealed = await encryptChunkInto(key, plain, new ArrayBuffer(plain.length + 28), aad);
    const cipher = sealed.slice();
    const cipherHash = await sha256Hex(cipher);
    onStep({
        id: 'encrypted', status: 'done',
        evidence: {
            fingerprint: cipherHash,
            preview: hexPreview(cipher),
            previewKind: 'hex',
            key: keyString,
            check: { label: 'Looks nothing like your file', ok: cipherHash !== originalHash },
        },
    });

    // ---- 3. Sent to us, then read back WITHOUT the key ----------------------
    onStep({ id: 'stored', status: 'running' });
    let init: Awaited<ReturnType<typeof api.initUpload>>;
    let stored: Uint8Array;
    try {
        const encryptedMetadata = await encryptMetadata({ name: file.name, type: file.type, v: CHUNK_FORMAT_V2 }, key);
        init = await api.initUpload('encrypted-payload.bin', plain.length, 'application/octet-stream', encryptedMetadata, 10 * 1024 * 1024);
        if (init.totalParts !== 1) throw new Error('Unexpected upload layout — please try a smaller file.');
        const signed = await api.signParts(init.id, [1], init.ownerToken);
        const etag = await api.putPart(signed.parts[0].uploadUrl, cipher);
        await api.completeUpload(init.id, [{ partNumber: 1, etag }], init.ownerToken);

        // Fetch our stored copy exactly as anyone could — no key involved.
        const ticket = await getDownloadTicket(init.id);
        const res = await fetch(api.getDownloadUrl(init.id, ticket.token));
        if (!res.ok) throw new Error(`HTTP ${res.status}`);
        stored = new Uint8Array(await res.arrayBuffer());
    } catch (e) {
        throw new Error(friendlyNetworkError(e));
    }
    const storedHash = await sha256Hex(stored);
    onStep({
        id: 'stored', status: 'done',
        evidence: {
            fingerprint: storedHash,
            preview: hexPreview(stored),
            previewKind: 'hex',
            check: { label: 'Still scrambled — we can’t read it', ok: storedHash === cipherHash && storedHash !== originalHash },
        },
    });

    // ---- 4. Only your key turns it back --------------------------------------
    onStep({ id: 'decrypted', status: 'running' });
    const decrypted = new Uint8Array(await decryptChunk(key, stored.slice().buffer, aad));
    const decryptedHash = await sha256Hex(decrypted);
    const dp = originalPreview(decrypted);
    onStep({
        id: 'decrypted', status: 'done',
        evidence: {
            fingerprint: decryptedHash,
            preview: dp.preview,
            previewKind: dp.kind,
            check: { label: 'Exactly the same as your original', ok: decryptedHash === originalHash },
        },
    });

    // ---- 5. The key never left your browser ---------------------------------
    onStep({ id: 'keycheck', status: 'running' });
    const contacted = performance.getEntriesByType('resource')
        .filter((e) => e.startTime >= startMark)
        .map((e) => e.name);
    const leaks = contacted.filter((u) => u.includes(keyString));
    const hosts = Array.from(new Set(contacted.map((u) => { try { return new URL(u).host; } catch { return u; } })));
    onStep({
        id: 'keycheck', status: 'done',
        evidence: {
            note: `We checked all ${contacted.length} messages your browser sent during the test (to ${hosts.join(' and ')}).`,
            check: { label: leaks.length === 0 ? `Your key was sent 0 times` : `Your key was found in ${leaks.length} request${leaks.length === 1 ? '' : 's'}`, ok: leaks.length === 0 && contacted.length > 0 },
        },
    });

    return cipherHash !== originalHash
        && storedHash === cipherHash
        && storedHash !== originalHash
        && decryptedHash === originalHash
        && leaks.length === 0;
}

// ============================================
// "IS IT THE SAME CODE?" — compare what this browser loaded with GitHub
// ============================================
// The encryption code is built into its own files (/assets/crypto-<hash>.js
// and /assets/cryptoWorker-<hash>.js). A robot builds the site from the same
// commit and publishes those exact files and their fingerprints to the public
// repo. Here we fingerprint the files THIS browser actually loaded and check
// them against that public list.

export const PUBLIC_CODE_REPO = 'https://github.com/kindleinthefire/blindfile-encryption';
export const PUBLISHED_FINGERPRINTS_PAGE = `${PUBLIC_CODE_REPO}/blob/main/built/fingerprints.json`;
const PUBLISHED_FINGERPRINTS_RAW = 'https://raw.githubusercontent.com/kindleinthefire/blindfile-encryption/main/built/fingerprints.json';

export interface LoadedCodeFile {
    label: string;
    /** e.g. "assets/crypto-CROj3Vj2.js" — the key used in fingerprints.json */
    path: string;
    url: string;
    fingerprint: string;
    /** What GitHub lists for this exact file name, if anything. */
    published: string | null;
}

export type CodeMatchStatus = 'match' | 'mismatch' | 'pending' | 'unavailable' | 'dev';

export interface CodeMatch {
    status: CodeMatchStatus;
    files: LoadedCodeFile[];
}

async function fingerprintUrl(url: string): Promise<string> {
    const res = await fetch(url, { cache: 'force-cache' });
    if (!res.ok) throw new Error(`HTTP ${res.status}`);
    return sha256Hex(await res.arrayBuffer());
}

/** Find the encryption files this page is really using. */
async function findLoadedEncryptionFiles(): Promise<{ label: string; url: string }[] | null> {
    const cryptoUrl = new URL(CRYPTO_MODULE_URL, location.href);
    if (!/\/assets\/crypto-[\w-]+\.js$/.test(cryptoUrl.pathname)) return null; // dev server
    const found = [{ label: 'Locking code', url: cryptoUrl.href }];

    // The background encryption worker's file name is written into whichever
    // app file starts it. Look in the main app file first, then in every other
    // code file this page has loaded (pages are split into their own files).
    const candidates = new Set<string>();
    const main = Array.from(document.scripts).find((s) => /\/assets\/index-[^/]+\.js$/.test(s.src));
    if (main) candidates.add(main.src);
    for (const e of performance.getEntriesByType('resource')) {
        if (/\/assets\/[^/]+\.js$/.test(e.name) && !/\/assets\/(crypto|cryptoWorker)-/.test(e.name)) candidates.add(e.name);
    }
    for (const src of candidates) {
        try {
            const text = await (await fetch(src, { cache: 'force-cache' })).text();
            const m = text.match(/cryptoWorker-[\w-]+\.js/);
            if (m) {
                found.push({ label: 'Background helper', url: new URL(`/assets/${m[0]}`, location.origin).href });
                break;
            }
        } catch { /* try the next file */ }
    }
    return found;
}

export async function compareWithPublishedCode(): Promise<CodeMatch> {
    const loaded = await findLoadedEncryptionFiles();
    if (!loaded) return { status: 'dev', files: [] };

    const files: LoadedCodeFile[] = await Promise.all(loaded.map(async (f) => ({
        label: f.label,
        path: new URL(f.url).pathname.replace(/^\//, ''),
        url: f.url,
        fingerprint: await fingerprintUrl(f.url),
        published: null,
    })));

    let published: Record<string, string>;
    try {
        const res = await fetch(PUBLISHED_FINGERPRINTS_RAW, { cache: 'no-store' });
        if (res.status === 404) {
            published = {}; // list not published yet → "catching up", not an error
        } else {
            if (!res.ok) throw new Error(`HTTP ${res.status}`);
            published = ((await res.json()) as { files?: Record<string, string> }).files ?? {};
        }
    } catch {
        return { status: 'unavailable', files };
    }

    for (const f of files) f.published = published[f.path] ?? null;
    if (files.some((f) => f.published !== null && f.published !== f.fingerprint)) return { status: 'mismatch', files };
    if (files.some((f) => f.published === null)) return { status: 'pending', files };
    return { status: 'match', files };
}
