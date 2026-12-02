import { describe, it, expect } from 'vitest';
import {
    encryptMessage,
    decryptMessage,
    deriveKeyFromPassword,
    generateSalt,
    saltToBase64,
    parseBlindTextHash,
    KDF_V1_ITERATIONS,
    CURRENT_KDF_VERSION,
} from './messageEncryption';

describe('BlindText message encryption', () => {
    it('round-trips with the current KDF version', async () => {
        const { encryptedBlob, salt, kdf } = await encryptMessage('the wifi code is 4471', 'correct horse battery');
        expect(kdf).toBe(CURRENT_KDF_VERSION);
        expect(kdf).toBe(2);
        await expect(decryptMessage(encryptedBlob, 'correct horse battery', salt, kdf)).resolves.toBe('the wifi code is 4471');
    });

    it('rejects a wrong password', async () => {
        const { encryptedBlob, salt, kdf } = await encryptMessage('secret', 'right password');
        await expect(decryptMessage(encryptedBlob, 'wrong password', salt, kdf)).rejects.toThrow();
    });

    it('a new message does not open with the old iteration count', async () => {
        const { encryptedBlob, salt } = await encryptMessage('secret', 'pw');
        await expect(decryptMessage(encryptedBlob, 'pw', salt, 1)).rejects.toThrow();
    });

    it('still opens messages made with the old 100,000-iteration key', async () => {
        // Build a v1 message exactly as the old code did.
        const saltBytes = generateSalt();
        const key = await deriveKeyFromPassword('old pw', saltBytes, KDF_V1_ITERATIONS);
        const iv = crypto.getRandomValues(new Uint8Array(12));
        const ct = new Uint8Array(await crypto.subtle.encrypt({ name: 'AES-GCM', iv }, key, new TextEncoder().encode('legacy note')));
        const combined = new Uint8Array(12 + ct.length);
        combined.set(iv, 0);
        combined.set(ct, 12);
        const blob = new Blob([combined]);
        // Old links carry no k= marker, which parses as version 1.
        const parsed = parseBlindTextHash(`salt=${saltToBase64(saltBytes)}&type=message`);
        expect(parsed.kdf).toBe(1);
        await expect(decryptMessage(blob, 'old pw', parsed.salt!, parsed.kdf)).resolves.toBe('legacy note');
    });

    it('reads the KDF version from new links', () => {
        expect(parseBlindTextHash('salt=abc&type=message&k=2').kdf).toBe(2);
        expect(parseBlindTextHash('salt=abc&type=message&k=9').kdf).toBe(1);
    });
});
