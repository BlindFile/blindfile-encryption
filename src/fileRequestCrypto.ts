// ============================================================
// FILE REQUEST CRYPTO — zero-knowledge sealed-box for Pro "File Requests"
//
// Model: a Pro user publishes a PUBLIC key (in the request link). Any guest can
// encrypt a file + contact details TO that public key; only the Pro user's
// PRIVATE key can decrypt. The server only ever stores ciphertext and public
// keys — true zero-knowledge, end to end.
//
// Primitives (all native WebCrypto, no dependencies):
//   - Recipient identity keypair: ECDH P-256.
//   - Sealed box: ephemeral ECDH keypair + ECDH→AES-GCM key derivation, i.e.
//     ECIES / libsodium crypto_box_seal. `seal()` needs only the recipient's
//     public key; `open()` needs the recipient's private key.
//   - Private-key-at-rest: exported as JWK, encrypted with an AES-GCM key
//     derived from the user's SEPARATE encryption passphrase via PBKDF2. The
//     wrapped blob is what the server stores; the passphrase never leaves the
//     device, so the server can't decrypt it. Forget the passphrase = the
//     private key (and every pending file) is unrecoverable, by design.
//
// The FILE itself is still AES-256-GCM chunk-encrypted by the existing upload
// engine (crypto.ts). Only KEY DELIVERY changes: instead of the AES file key
// living in a URL hash, it's sealed to the recipient's public key.
// ============================================================

const PBKDF2_ITERATIONS = 310_000; // OWASP-tier for PBKDF2-HMAC-SHA256
const AES_IV_BYTES = 12;
const PBKDF2_SALT_BYTES = 16;

// ---- base64url helpers -------------------------------------------------------
function bytesToB64url(bytes: Uint8Array): string {
    let bin = '';
    for (let i = 0; i < bytes.length; i++) bin += String.fromCharCode(bytes[i]);
    return btoa(bin).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
}
function b64urlToBytes(s: string): Uint8Array {
    s = s.replace(/-/g, '+').replace(/_/g, '/');
    const pad = s.length % 4 ? 4 - (s.length % 4) : 0;
    s += '='.repeat(pad);
    const bin = atob(s);
    const out = new Uint8Array(bin.length);
    for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
    return out;
}

// ---- recipient identity keypair (ECDH P-256) --------------------------------
export interface RecipientKeypair {
    /** Compact raw public key (base64url) — safe to publish in the request link. */
    publicKeyB64: string;
    /** Private key (extractable so it can be passphrase-wrapped before storage). */
    privateKey: CryptoKey;
}

export async function generateRecipientKeypair(): Promise<RecipientKeypair> {
    const kp = await crypto.subtle.generateKey(
        { name: 'ECDH', namedCurve: 'P-256' },
        true, // extractable — needed to wrap the private key with the passphrase
        ['deriveKey']
    );
    const rawPub = new Uint8Array(await crypto.subtle.exportKey('raw', kp.publicKey));
    return { publicKeyB64: bytesToB64url(rawPub), privateKey: kp.privateKey };
}

async function importPublic(publicKeyB64: string): Promise<CryptoKey> {
    return crypto.subtle.importKey(
        'raw',
        b64urlToBytes(publicKeyB64) as BufferSource,
        { name: 'ECDH', namedCurve: 'P-256' },
        true,
        [] // a public key needs no usages; it's only passed as `public` to deriveKey
    );
}

// ---- passphrase wrapping of the private key ---------------------------------
export interface WrappedPrivateKey {
    salt: string; // base64url
    iv: string;   // base64url
    ct: string;   // base64url — AES-GCM(JWK(privateKey))
}

async function keyFromPassphrase(passphrase: string, salt: Uint8Array): Promise<CryptoKey> {
    const base = await crypto.subtle.importKey(
        'raw',
        new TextEncoder().encode(passphrase) as BufferSource,
        'PBKDF2',
        false,
        ['deriveKey']
    );
    return crypto.subtle.deriveKey(
        { name: 'PBKDF2', salt: salt as BufferSource, iterations: PBKDF2_ITERATIONS, hash: 'SHA-256' },
        base,
        { name: 'AES-GCM', length: 256 },
        false,
        ['encrypt', 'decrypt']
    );
}

export async function wrapPrivateKey(privateKey: CryptoKey, passphrase: string): Promise<WrappedPrivateKey> {
    const jwk = await crypto.subtle.exportKey('jwk', privateKey);
    const jwkBytes = new TextEncoder().encode(JSON.stringify(jwk));
    const salt = crypto.getRandomValues(new Uint8Array(PBKDF2_SALT_BYTES));
    const iv = crypto.getRandomValues(new Uint8Array(AES_IV_BYTES));
    const passKey = await keyFromPassphrase(passphrase, salt);
    const ct = new Uint8Array(
        await crypto.subtle.encrypt({ name: 'AES-GCM', iv: iv as BufferSource }, passKey, jwkBytes as BufferSource)
    );
    return { salt: bytesToB64url(salt), iv: bytesToB64url(iv), ct: bytesToB64url(ct) };
}

/** Throws if the passphrase is wrong or the blob was tampered with (GCM auth fail). */
export async function unwrapPrivateKey(wrapped: WrappedPrivateKey, passphrase: string): Promise<CryptoKey> {
    const passKey = await keyFromPassphrase(passphrase, b64urlToBytes(wrapped.salt));
    const jwkBytes = new Uint8Array(
        await crypto.subtle.decrypt(
            { name: 'AES-GCM', iv: b64urlToBytes(wrapped.iv) as BufferSource },
            passKey,
            b64urlToBytes(wrapped.ct) as BufferSource
        )
    );
    const jwk = JSON.parse(new TextDecoder().decode(jwkBytes)) as JsonWebKey;
    // Extractable so the unlocked key can be RE-wrapped when the user changes
    // their passphrase (e.g. after recovering with a recovery code). The key
    // still lives only in session memory, exactly as the setup keypair does.
    return crypto.subtle.importKey('jwk', jwk, { name: 'ECDH', namedCurve: 'P-256' }, true, ['deriveKey']);
}

// ---- recovery code (a second, high-entropy "passphrase") --------------------
// A ZK-preserving backup: at setup the SAME private key is wrapped a second time
// with this random code, so forgetting the passphrase doesn't strand old files —
// the user enters the code, regains the key, and sets a new passphrase. The code
// never touches the server (only its wrapped-key ciphertext does).
// Crockford base32 alphabet — no I/L/O/U, so it reads cleanly on paper.
const RECOVERY_ALPHABET = '0123456789ABCDEFGHJKMNPQRSTVWXYZ';

/** 160-bit recovery code, grouped for readability: `A1B2-C3D4-…` (8 groups of 4). */
export function generateRecoveryCode(): string {
    const rnd = crypto.getRandomValues(new Uint8Array(32)); // 32 chars × 5 bits = 160 bits
    let out = '';
    for (let i = 0; i < 32; i++) out += RECOVERY_ALPHABET[rnd[i] % 32]; // 256 % 32 === 0 → unbiased
    return (out.match(/.{1,4}/g) as string[]).join('-');
}

/** Canonicalize a typed code so dashes, spaces, case, and O↔0 / I,L↔1 slips don't matter. */
export function normalizeRecoveryCode(input: string): string {
    return input
        .toUpperCase()
        .replace(/O/g, '0')
        .replace(/[IL]/g, '1')
        .replace(new RegExp(`[^${RECOVERY_ALPHABET}]`, 'g'), '');
}

// ---- sealed box (encrypt to a public key, decrypt with the private key) -----
export interface Sealed {
    eph: string; // base64url raw ephemeral public key
    iv: string;  // base64url
    ct: string;  // base64url
}

/** Encrypt `plaintext` so only the holder of `publicKeyB64`'s private key can read it. */
export async function seal(plaintext: Uint8Array, publicKeyB64: string): Promise<Sealed> {
    const recipientPub = await importPublic(publicKeyB64);
    const eph = await crypto.subtle.generateKey({ name: 'ECDH', namedCurve: 'P-256' }, true, ['deriveKey']);
    const aesKey = await crypto.subtle.deriveKey(
        { name: 'ECDH', public: recipientPub },
        eph.privateKey,
        { name: 'AES-GCM', length: 256 },
        false,
        ['encrypt']
    );
    const iv = crypto.getRandomValues(new Uint8Array(AES_IV_BYTES));
    const ct = new Uint8Array(
        await crypto.subtle.encrypt({ name: 'AES-GCM', iv: iv as BufferSource }, aesKey, plaintext as BufferSource)
    );
    const ephRaw = new Uint8Array(await crypto.subtle.exportKey('raw', eph.publicKey));
    return { eph: bytesToB64url(ephRaw), iv: bytesToB64url(iv), ct: bytesToB64url(ct) };
}

/** Decrypt a Sealed produced by seal() using the recipient's private key. */
export async function open(sealed: Sealed, privateKey: CryptoKey): Promise<Uint8Array> {
    const ephPub = await importPublic(sealed.eph);
    const aesKey = await crypto.subtle.deriveKey(
        { name: 'ECDH', public: ephPub },
        privateKey,
        { name: 'AES-GCM', length: 256 },
        false,
        ['decrypt']
    );
    return new Uint8Array(
        await crypto.subtle.decrypt(
            { name: 'AES-GCM', iv: b64urlToBytes(sealed.iv) as BufferSource },
            aesKey,
            b64urlToBytes(sealed.ct) as BufferSource
        )
    );
}

// ---- convenience: seal/open a JSON payload (sender contact details) ---------
export async function sealJson(obj: unknown, publicKeyB64: string): Promise<Sealed> {
    return seal(new TextEncoder().encode(JSON.stringify(obj)), publicKeyB64);
}
export async function openJson<T>(sealed: Sealed, privateKey: CryptoKey): Promise<T> {
    return JSON.parse(new TextDecoder().decode(await open(sealed, privateKey))) as T;
}

// ---- convenience: raw file-key bytes (sealed to the recipient) --------------
// The file is chunk-encrypted with this AES-256 key by the existing engine; the
// key's raw bytes are what we seal. base64url in/out to match crypto.ts.
export function generateFileKeyBytes(): Uint8Array {
    return crypto.getRandomValues(new Uint8Array(32));
}
export { bytesToB64url, b64urlToBytes };
