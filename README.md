# GhostVault: Quantum-Resistant Key Envelope (HNDL Defense)

**GhostVault** is a free, single-file, zero-knowledge browser application designed to protect legacy cryptographic keys (RSA, ECC) and sensitive data against **Harvest Now, Decrypt Later (HNDL)** attacks. 

It uses **AES-256-GCM** to wrap your data and hides it inside standard PNG images using **LSB Steganography**. It runs 100% client-side via Rust/WebAssembly. No servers, no network requests, no tracking, no paywalls.

🔗 **[Try the Live Web App Here](https://newcastletek.com/ghostvault/app)**

## 🛡️ Why GhostVault? (The HNDL Threat)
Quantum computers will eventually break RSA and ECC. Adversaries are currently harvesting encrypted data and private keys, waiting for the day they can decrypt them. 

You cannot migrate a 20-year-old enterprise infrastructure overnight. GhostVault acts as a **Crypto-Agility Bridge**. It allows you to wrap your vulnerable legacy keys in a quantum-resistant AES-256 envelope *today*, hiding them in plain sight inside corporate logos, photos, or document images.

## ✨ Architecture & Features
*   **Zero-Knowledge & Air-Gap Capable:** The entire app (UI + WASM engine) is a single HTML file. You can download it and run it on an air-gapped machine with zero network dependencies.
*   **True Steganography:** Hides the encrypted payload in the Least Significant Bits (LSB) of PNG pixels. Output images contain only IHDR/IDAT/IEND (all EXIF/metadata is stripped).
*   **Crypto-Agility:** Encrypts passwords, text documents, financial records, or raw private keys.
*   **Integrity Verified:** Includes a built-in SHA-256 hash checker and a 10x re-encode byte-exact verification.

## 🔐 Cryptographic Specs
*   **Key Derivation:** Argon2id (64 MiB memory, 3 passes, 1 lane) over UTF-8(passphrase) + 16-byte salt.
*   **Key Expansion:** HKDF-SHA256 (Separate keys for encryption and permutation).
*   **Encryption:** AES-256-GCM (96-bit nonces, 128-bit tags).
*   **Position Permutation:** ChaCha20 keystream seeded from HKDF.
*   **Compression:** zlib/deflate (bounded to 64 MiB).
*   **Randomness:** OS `getrandom` (fresh 16-byte salt on every encode).

## ⚠️ Honest Limits (Read Before Use)
We believe in cryptographic honesty. GhostVault is designed for **High-Value Key Transport and Covert Storage**, not targeted forensic resistance.
*   **Survives:** Standard compression, email transport, and casual inspection.
*   **Destroys the payload:** Re-compression (e.g., sending as an inline photo via WhatsApp/iMessage), resizing, cropping, or converting to JPG. **Always share as a raw document/file.**
*   **Not Bulletproof:** LSB steganography is statistically detectable by a determined analyst or nation-state forensic lab. It is designed to bypass automated harvesting bots and DLP scanners, not targeted human analysis.
*   **No Recovery:** There is no passphrase reset. If you lose the passphrase, the data is gone forever.
*   **Endpoint Security:** A compromised machine, keylogger, or malicious browser extension defeats the app while it is unlocked.

## 🧪 Verify the Build
You can run the built-in self-test to verify the WASM engine is working perfectly on your machine:
👉 [Run Self-Test (?selftest=1)](https://newcastletek.com/ghostvault/app?selftest=1) 
*(Open your browser's Developer Tools Console to see the 12/12 passing tests).*

## 📦 Enterprise Deployment & Support
The core app is free and open-source. For enterprise deployments, we offer:
*   Native desktop app packaging (GPO/Intune).
*   The "Shamir's Secret Sharing" operational playbook for physical bank vault storage.
*   Custom white-labeling and compliance reporting.

Contact: `support@newcastletek.com`

---
**Disclaimer:** This software is provided "as-is", without warranty of any kind. Total liability is $0. Always keep independent backups of your cover images and your passphrase.
