# Blind File — encryption code

This is the exact encryption code that runs in your browser on
[blindfile.io](https://blindfile.io). It is published automatically from our
main codebase every time it changes, so what you read here is what the site
uses.

**Want to test it without reading code?** Go to
[blindfile.io/security](https://blindfile.io/security) and press
**Run the test**. It encrypts a file, shows you what our servers actually
store, and unlocks it again, with a fingerprint at every step.

## What's here

| File | What it does |
| --- | --- |
| `src/crypto.ts` | Encrypts and decrypts files with AES-256-GCM. Each file gets a fresh random key that lives only in the link (after the `#`), which browsers never send to servers. |
| `src/cryptoWorker.ts` | Runs the same encryption in a background thread so large files don't freeze the page. |
| `src/fileRequestCrypto.ts` | File Requests: anyone can encrypt a file *to* you with your public key; only your private key, unlocked by your passphrase, can open it. |
| `src/messageEncryption.ts` | Password-protected messages (PBKDF2 + AES-256-GCM). The password never leaves the browser. |
| `src/verifyDemo.ts` | The live test on blindfile.io/security. |
| `src/crypto.test.ts` | Automated tests for the encryption code. |
| `VERSION` | The site version in which this code last changed. The live site shows its version at the bottom of blindfile.io/security. |
| `FINGERPRINTS.txt` | SHA-256 fingerprint of each file above. |

## How it works, in plain English

1. Your browser creates a brand-new random key for every transfer.
2. Your file is split into pieces and each piece is locked (encrypted) with
   that key **before** it leaves your device. Each piece is also stamped
   with its position, so pieces can't be swapped or reordered unnoticed.
3. We only ever receive and store locked pieces.
4. The key is put in the part of the link after `#`. Browsers never send
   that part to any server, so we never see it.
5. Whoever opens the link gets the key from the link, and their browser
   unlocks the file.

## Found a problem?

Please email **hello@blindfile.io**, or see
[security.txt](https://blindfile.io/.well-known/security.txt). We reply to
every report.

## License

This code is published so that anyone can read, check and test it. It is
not open-source. See [LICENSE](LICENSE).
