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
| `built/assets/` | The **exact compiled encryption files** blindfile.io serves to your browser, byte for byte. |
| `built/fingerprints.json` | SHA-256 fingerprint of each compiled file. |
| `VERSION` | The site version these files were last published from. The live site shows its version on blindfile.io/security. |
| `FINGERPRINTS.txt` | SHA-256 fingerprint of each source file in `src/`. |

## Is the website running this exact code?

The website doesn't send your browser `crypto.ts` as written. It sends a
compiled, compressed version. We build the encryption code into its own file
(`crypto-<id>.js`, plus the background worker `cryptoWorker-<id>.js`), and
every time the site updates, a robot builds the site from the same version
and publishes those exact files here, in `built/`, with their fingerprints.

**The easy way:** open [blindfile.io/security](https://blindfile.io/security).
Your browser fingerprints the encryption files it actually loaded and checks
them against `built/fingerprints.json` here. Green means identical.

**Without trusting our page:** fingerprint the file the site serves and
compare it with `built/fingerprints.json`. Use the file name listed there:

```bash
# Mac / Linux
curl -s https://blindfile.io/assets/crypto-XXXXXXXX.js | shasum -a 256
```

```powershell
# Windows PowerShell
curl.exe -so crypto.js https://blindfile.io/assets/crypto-XXXXXXXX.js; certutil -hashfile crypto.js SHA256
```

The file names include a fingerprint of their own contents, so when the
encryption code changes the name changes too.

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
