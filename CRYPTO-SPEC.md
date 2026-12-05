# Photo Backup (GhostVault) — Cryptographic Specification Sheet

Source of truth: `src/lib.rs` (WASM engine shipped inside `ghostvault.html`).
Wire format is **frozen at `version = 1`**: a newer build must keep decoding
images written by older builds. Compatibility is asserted by *decoding
pre-existing images*, never by comparing output hashes (see §4).

---

## 1. Algorithm suite

| Layer | Primitive | Parameters |
|---|---|---|
| Key derivation | **Argon2id** (RFC 9106, v0x13) | m = 64 MiB (65536 KiB), t = 3 passes, p = 1 lane, output 32 B, over `UTF-8(passphrase) ‖ salt(16 B)` |
| Key expansion | **HKDF-SHA256** | salt = the image salt, IKM = Argon2 output, four labeled outputs (below) |
| Encryption | **AES-256-GCM** | separate 96-bit nonces for header and body, 128-bit tags |
| Compression | **zlib** (deflate, best) | decode bounded at **64 MiB** (zip-bomb guard) |
| Position PRNG | **ChaCha20** | seeded by the HKDF permutation key; rejection-sampled (no modulo bias) |
| Randomness | OS `getrandom` | fresh 16-byte salt on **every** encode; random ±1 LSB correction direction |

**HKDF labels** (each expand call gets its own output):

| Label | Size | Use |
|---|---|---|
| `ghostvault-aead-v1` | 32 B | AES-256-GCM key (header **and** body) |
| `ghostvault-perm-v1` | 32 B | position-permutation seed |
| `ghostvault-hnonce-v1` | 12 B | header nonce |
| `ghostvault-bnonce-v1` | 12 B | body nonce |

All derived material is `ZeroizeOnDrop`. The content key `ck` and the stored
cover `orig` (app layer, `ghostvault.html`) live only inside the
passphrase-encrypted payload / IndexedDB respectively and are **never**
exported (`vaultExportJson()` strips both).

## 2. Payload layout and AAD

- **Header plaintext (32 B):** `version(1) ‖ payload_len(4, big-endian) ‖ reserved(27 zero bytes)`
  → AES-GCM → **48 B header ciphertext** (32 + 16-byte tag).
- **Body:** `zlib(plaintext)` zero-padded up to a multiple of **256 B**
  → AES-GCM → `padded_len + 16 B` body ciphertext.
- **AAD for BOTH header and body:** `version(1) ‖ salt(16)` = 17 bytes.
  A header ciphertext therefore cannot be paired with a body derived from a
  different salt or a different version.
- Overhead constant: `48 + 16 = 64 B`; minimal payload `48 + 256 + 16 = 320 B`.
- `payload_len` is re-validated after decryption (version byte + length sanity,
  `≤ capacity`, total bits ≤ usable samples) before the body is read.

## 3. Image embedding

- Output PNG contains **only `IHDR` / `IDAT` / `IEND`** — every ancillary chunk
  (EXIF, text, ICC profiles, `tEXt`, …) is dropped on re-encode.
- Input formats: **8-bit RGB (colour type 2) or 8-bit RGBA (colour type 6)**,
  non-empty, each dimension ≤ 12 000 px. The colour/depth pair is
  pre-validated at the IHDR byte offsets so the error text is always ours.
- Pixel samples are addressed **R, G, B per pixel — alpha is never modified**;
  visible values move by at most ±1 per touched channel.

| Region (sample index) | Contents |
|---|---|
| `0 .. 128` | salt: 16 bytes, **MSB-first, sequential, in the clear** (it is the KDF input) |
| `128 .. 128 + 8n` | `header_ct ‖ body_ct`, MSB-first, one bit per sample, at **permuted** positions |

`capacity(w, h) = floor((w·h·3 − 128)/8) − 64` bytes, or `0` when the image
cannot hold the 320 B minimum (below ~320 total bytes the overhead is
unpayable). Position stream has the **prefix property**: decode regenerates the
header-length prefix first and the tail of the same call for the body, so both
halves always agree.

## 4. The byte-exact vs. ciphertext question — resolved

**Q:** *Is the saved picture byte-exact (stable across saves), or is it
ciphertext that differs every time?*

**A:** Both — at different layers. This is by design:

1. **File/ciphertext layer — NOT byte-exact.** Every `encode` draws a *fresh
   random 16-byte salt* (and a random ±1 correction direction for LSB
   mismatches). The salt feeds HKDF, seeds the position permutation, and is
   embedded in samples 0–128, so **two encodes of identical plaintext over the
   same cover always produce different PNG bytes** — asserted by
   `test_salt_randomized` (`a != b`) and stated in the module docs
   ("identical inputs never produce identical bytes").
   *Consequences:* never treat a picture's SHA-256 as a stable identity across
   saves or sessions; never expect a re-save to leave the file unchanged; the
   conflict check in `writePicture()` hashes the *current file bytes* against
   the snapshot taken at open time — both sides hash the same byte strings, so
   it is exact despite salt randomness.
2. **Plaintext layer — byte-exact.** `decode(pass, encode(pass, P, cover)) ≡ P`,
   bit-for-bit, for any number of cycles: zlib compression is lossless and
   AES-GCM is an exact bijection. Guarded by selftest check
   *“10x re-encode byte-exact”* and `test_roundtrip_*`.
3. **Compatibility layer — decode-stable.** The wire format (salt position,
   permutation, header layout, AAD, padding) is fixed, so old and new builds
   decode each other's images; determinism exists *within* an encode (the
   position stream is a pure function of `perm_seed`) but never *across* encodes.
4. **Read-back verification** (`writePicture`) compares `SHA-256(bytes just
   written)` against `SHA-256(bytes it meant to write)` **and** runs
   `decode(passphrase, read-back)` — a same-make comparison, unaffected by
   salt randomness; only a write that lands *and* decrypts counts as saved.

## 5. Error model (anti-oracle)

- `decode` collapses **every** failure — wrong passphrase, damaged/truncated
  image, foreign PNG, oversized declared length, GCM tag mismatch — into the
  single string `DECODE_ERR`: *"Decryption failed: wrong passphrase or damaged
  image"*. Callers cannot distinguish the causes.
- `encode` keeps user-actionable errors distinct (malformed cover, only 8-bit
  RGB/RGBA, `"Payload exceeds image capacity"`, `"Payload too large (max 64
  MiB)"`, `"Passphrase must be at least 12 characters"`) and one internal
  catch-all (`"Encoding failed: internal error"`), which never leaks detail.
- Minimum passphrase: **12 bytes** (engine-enforced; the UI enforces 12
  characters before it can reach the engine).

## 6. Test evidence

- Rust: `cargo tests` inside `lib.rs` (`test_roundtrip_rgb/rgba`,
  `test_salt_randomized`, `test_wrong_passphrase_single_error`,
  `test_bit_flip_fails` — header bit flip ⇒ GCM auth failure,
  `test_output_only_ihdr_idat_iend`, `test_capacity_edge_at_min_usable`,
  `test_padded_len_matches_pad_to_block`, `test_msb_bit_roundtrip`, bounds tests).
- Browser: `?selftest=1` ships 12 checks including the 10x byte-exact
  re-encode loop and export stripping of `ck`/`orig`.