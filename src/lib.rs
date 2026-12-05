//! GhostVault steganographic vault core — WebAssembly entry points.
//!
//! `encode` hides an AES-256-GCM encrypted, zlib compressed payload inside the
//! least-significant bits of a PNG's RGB samples; `decode` recovers it from a
//! passphrase alone. Visible pixels move by at most ±1 per channel.
//!
//! # Wire format
//!
//! Only `IHDR` / `IDAT` / `IEND` survive — every ancillary chunk (EXIF, text,
//! colour profiles) is dropped on re-encode. Within the pixel data, samples
//! are read R,G,B per pixel through a 3-channel view (alpha is never touched):
//!
//! | Region | Samples | Contents |
//! | --- | --- | --- |
//! | Salt | `0 .. 128` | 16 random bytes, MSB-first, sequential |
//! | Permuted payload | `128 .. 128 + 8n` | `header_ct || body_ct`, MSB-first, in permuted order |
//!
//! The salt sits in the clear (it is the KDF input) and is deliberately *not*
//! part of the permuted stream. The header is 48 bytes: GCM over
//! `version(1) || payload_len(4) || reserved(27)`. The body is the zlib
//! plaintext padded up to a 256-byte block, then encrypted. Both ciphertexts
//! authenticate the same AAD, `version || salt`, so a header cannot be paired
//! with a body derived from a different salt.
//!
//! # Key derivation
//!
//! Argon2id (64 MiB, 3 passes, 1 lane) turns `passphrase || salt` into a
//! 32-byte master secret; HKDF-SHA256 expands it into separate header/body
//! keys, header/body nonces, and the position-permutation seed. All derived
//! material is zeroized on drop.
//!
//! # Errors
//!
//! [`encode`] reports user-actionable failures (malformed cover, capacity
//! exceeded, short passphrase). [`decode`] collapses *every* failure into the
//! single string `DECODE_ERR`, so a caller cannot distinguish a wrong
//! passphrase from a corrupted image.
//!
//! # Compatibility
//!
//! The wire format is frozen: a newer build must keep decoding images written
//! by older builds. Because the salt is random, identical inputs never produce
//! identical bytes — compatibility is asserted by decoding pre-existing images,
//! not by comparing output hashes.

use wasm_bindgen::prelude::*;
use argon2::{Argon2, Algorithm, Version, Params};
use rand_chacha::{ChaCha20Rng, rand_core::SeedableRng};
use rand_core::RngCore;
use aes_gcm::{Aes256Gcm, KeyInit, aead::Aead};
use hkdf::Hkdf;
use sha2::Sha256;
use flate2::Compression;
use flate2::write::ZlibEncoder;
use flate2::read::ZlibDecoder;
use std::collections::HashSet;
use std::io::{Write, Read, Cursor};
use png::{Decoder, Encoder, ColorType, BitDepth};
use zeroize::{Zeroize, ZeroizeOnDrop};
use generic_array::GenericArray;

const VERSION: u8 = 1;
const SALT_BITS: usize = 128; // 16 bytes = 128 bits
const HEADER_PLAINTEXT_LEN: usize = 32; // version(1) + payload_len(4) + reserved(27)
const HEADER_CIPHERTEXT_LEN: usize = HEADER_PLAINTEXT_LEN + 16; // + tag
const BODY_BLOCK_SIZE: usize = 256;
const TAG_LEN: usize = 16;
const ARGON2_MEMORY_KIB: u32 = 64 * 1024; // 64 MiB
const ARGON2_PASSES: u32 = 3;
const ARGON2_LANES: u32 = 1;
const ARGON2_OUT_LEN: usize = 32; // master secret size fed into HKDF
const MIN_PASSPHRASE_LEN: usize = 12;
const MAX_DIMENSION: u32 = 12000;
// Zip-bomb guard for decompressed plaintext. Capacity bounds the ciphertext,
// not the zlib output — a compressible payload may legally be much larger
// than capacity_bytes, so decode must not reuse capacity as its bound.
const MAX_PLAINTEXT_LEN: usize = 64 * 1024 * 1024;

// Wire-format sizes derived from the pieces above (no bare literals):
// every permuted byte costs 8 samples, plus header/body GCM tags and the
// 256-byte body padding quantum.
const OVERHEAD_BYTES: usize = HEADER_CIPHERTEXT_LEN + TAG_LEN; // header ct + body tag = 64
const MIN_USABLE_BYTES: usize = HEADER_CIPHERTEXT_LEN + BODY_BLOCK_SIZE + TAG_LEN; // = 320

// PNG pre-validation: signature + IHDR field offsets (bytes 16..28 of a
// canonical PNG: len(4) type(4) width(4) height(4) depth(1) color(1)).
const PNG_SIG: [u8; 8] = [0x89, b'P', b'N', b'G', 0x0D, 0x0A, 0x1A, 0x0A];
const IHDR_DEPTH_OFFSET: usize = 24;
const IHDR_COLOR_OFFSET: usize = 25;

// Cap initial HashSet capacity in sparse_positions so a near-full-image
// payload does not over-allocate up front; it grows as needed.
const SPARSE_SEEN_CAP: usize = 1 << 20;

// Key derivation labels
const LABEL_AEAD: &[u8] = b"ghostvault-aead-v1";
const LABEL_PERM: &[u8] = b"ghostvault-perm-v1";
const LABEL_HNONCE: &[u8] = b"ghostvault-hnonce-v1";
const LABEL_BNONCE: &[u8] = b"ghostvault-bnonce-v1";

// Single user-facing decode error (wrong passphrase vs damaged image are
// intentionally indistinguishable to avoid an oracle).
const DECODE_ERR: &str = "Decryption failed: wrong passphrase or damaged image";
// Generic user-facing encode failure for internal errors (no detail leak).
const ENCODE_ERR: &str = "Encoding failed: internal error";

#[derive(Zeroize, ZeroizeOnDrop)]
struct DerivedKeys {
    aead_key: [u8; 32],
    perm_seed: [u8; 32],
    header_nonce: [u8; 12],
    body_nonce: [u8; 12],
}

impl DerivedKeys {
    fn from_passphrase(passphrase: &str, salt: &[u8; 16]) -> Result<Self, String> {
        // Argon2id
        let params = Params::new(ARGON2_MEMORY_KIB, ARGON2_PASSES, ARGON2_LANES, Some(ARGON2_OUT_LEN))
            .map_err(|e| e.to_string())?;
        let argon2 = Argon2::new(Algorithm::Argon2id, Version::V0x13, params);

        let mut argon2_out = [0u8; 32];
        argon2.hash_password_into(passphrase.as_bytes(), salt, &mut argon2_out)
            .map_err(|e| e.to_string())?;

        // HKDF-SHA256 split
        let hk = Hkdf::<Sha256>::new(Some(salt), &argon2_out);
        let mut aead_key = [0u8; 32];
        let mut perm_seed = [0u8; 32];
        let mut header_nonce = [0u8; 12];
        let mut body_nonce = [0u8; 12];

        hk.expand(LABEL_AEAD, &mut aead_key).map_err(|e| e.to_string())?;
        hk.expand(LABEL_PERM, &mut perm_seed).map_err(|e| e.to_string())?;
        hk.expand(LABEL_HNONCE, &mut header_nonce).map_err(|e| e.to_string())?;
        hk.expand(LABEL_BNONCE, &mut body_nonce).map_err(|e| e.to_string())?;

        argon2_out.zeroize();

        Ok(Self {
            aead_key,
            perm_seed,
            header_nonce,
            body_nonce,
        })
    }
}

#[derive(Zeroize, ZeroizeOnDrop)]
struct PixelData {
    samples: Vec<u8>,    // R, G, B, [A] interleaved
    width: u32,
    height: u32,
    has_alpha: bool,
}

impl PixelData {
    fn from_png(bytes: &[u8]) -> Result<Self, String> {
        // Pre-validate IHDR color/depth at the fixed PNG offsets so the error
        // text is always ours (the png crate rejects some combinations, e.g.
        // Rgb/One, inside read_info before our check would run).
        if bytes.len() >= 26 && bytes[..8] == PNG_SIG {
            let depth = bytes[IHDR_DEPTH_OFFSET];
            let color = bytes[IHDR_COLOR_OFFSET];
            let ok = matches!((color, depth), (2, 8) | (6, 8));
            if !ok {
                return Err("Only 8-bit RGB or RGBA PNG supported".to_string());
            }
        }

        let decoder = Decoder::new(Cursor::new(bytes));
        let mut reader = decoder.read_info().map_err(|e| e.to_string())?;

        let info = reader.info();
        let (width, height) = (info.width, info.height);

        if width == 0 || height == 0 {
            return Err("Empty image".to_string());
        }
        if width > MAX_DIMENSION || height > MAX_DIMENSION {
            return Err("Image dimensions exceed maximum".to_string());
        }

        let color_type = info.color_type;
        let bit_depth = info.bit_depth;

        // Only accept 8-bit RGB or RGBA
        let has_alpha = match (color_type, bit_depth) {
            (ColorType::Rgb, BitDepth::Eight) => false,
            (ColorType::Rgba, BitDepth::Eight) => true,
            _ => return Err("Only 8-bit RGB or RGBA PNG supported".to_string()),
        };

        let channels = if has_alpha { 4 } else { 3 };
        let mut samples = vec![0u8; (width as usize) * (height as usize) * channels];
        reader.next_frame(&mut samples).map_err(|e| e.to_string())?;

        Ok(Self {
            samples,
            width,
            height,
            has_alpha,
        })
    }

    fn rgb_sample_count(&self) -> usize {
        (self.width as usize) * (self.height as usize) * 3
    }

    fn to_png_bytes(&self) -> Result<Vec<u8>, String> {
        let color_type = if self.has_alpha { ColorType::Rgba } else { ColorType::Rgb };

        let mut output = Vec::new();
        let mut encoder = Encoder::new(&mut output, self.width, self.height);
        encoder.set_color(color_type);
        encoder.set_depth(BitDepth::Eight);
        encoder.set_compression(png::Compression::Best);
        encoder.set_filter(png::FilterType::NoFilter);

        let mut writer = encoder.write_header().map_err(|e| e.to_string())?;
        writer.write_image_data(&self.samples).map_err(|e| e.to_string())?;
        writer.finish().map_err(|e| e.to_string())?;

        Ok(output)
    }

    // Get mutable reference to RGB sample at index (0 = first R, 1 = first G, 2 = first B, 3 = second R, etc.)
    fn rgb_sample_mut(&mut self, idx: usize) -> Option<&mut u8> {
        if idx >= self.rgb_sample_count() {
            return None;
        }
        let pixel_idx = idx / 3;
        let channel = idx % 3;
        let byte_idx = pixel_idx * (if self.has_alpha { 4 } else { 3 }) + channel;
        Some(&mut self.samples[byte_idx])
    }

    fn rgb_sample(&self, idx: usize) -> Option<u8> {
        if idx >= self.rgb_sample_count() {
            return None;
        }
        let pixel_idx = idx / 3;
        let channel = idx % 3;
        let byte_idx = pixel_idx * (if self.has_alpha { 4 } else { 3 }) + channel;
        Some(self.samples[byte_idx])
    }
}

fn capacity_bytes(width: u32, height: u32) -> u64 {
    let total_rgb_samples = (width as u64) * (height as u64) * 3;
    if total_rgb_samples <= SALT_BITS as u64 {
        return 0;
    }
    let usable_samples = total_rgb_samples - SALT_BITS as u64;
    let total_bits = usable_samples;
    let total_bytes = total_bits / 8;
    // Subtract the per-image overhead (header ct + body tag = 64 bytes). The
    // body also pads UP to a 256-byte block, so a minimal payload (48 header
    // ct + 256 padded body + 16 tag = MIN_USABLE_BYTES) only fits when
    // total_bytes >= 320 (i.e. advertised capacity >= 256). Below that,
    // advertise 0 instead of a capacity that can never be used.
    if total_bytes >= MIN_USABLE_BYTES as u64 {
        total_bytes - OVERHEAD_BYTES as u64
    } else {
        0
    }
}

/// Draws `needed` **distinct** sample offsets in `[0, usable)` in draw order,
/// using a ChaCha20 keystream seeded by `seed`.
///
/// * Rejection sampling (`x < (u64::MAX / range) * range`) removes the modulo
///   bias that a plain `x % range` would introduce.
/// * Memory is O(`needed`) — the `HashSet` dedupe capacity is capped so a 4K
///   cover with a small payload stays far under 64 MB. No full permutation
///   vector is ever materialised.
/// * **Prefix property:** extending a stream from `N` to `M` keeps the first
///   `N` entries unchanged, because entries are drawn i.i.d. and the dedupe set
///   only ever grows. Decode relies on this: it regenerates the header-length
///   prefix first, then re-runs the same call for header+body and uses the tail,
///   which guarantees both halves agree on position indices.
fn sparse_positions(usable: usize, needed: usize, seed: &[u8; 32]) -> Vec<usize> {
    assert!(needed <= usable, "payload exceeds usable samples");
    let mut rng = ChaCha20Rng::from_seed(*seed);
    // Cap initial HashSet capacity so a near-full-image payload does not
    // over-allocate up front; it grows as needed.
    let mut seen: HashSet<usize> = HashSet::with_capacity(needed.min(SPARSE_SEEN_CAP));
    let mut out: Vec<usize> = Vec::with_capacity(needed);
    let range = usable as u64;
    // Rejection bound to avoid modulo bias.
    let bound = (u64::MAX / range) * range;
    while out.len() < needed {
        let v = loop {
            let x = rng.next_u64();
            if x < bound {
                break x % range;
            }
        } as usize;
        if seen.insert(v) {
            out.push(v);
        }
    }
    out
}

fn lsb_match(sample: u8, target_bit: u8, rng: &mut impl RngCore) -> u8 {
    let current_lsb = sample & 1;
    if current_lsb == target_bit {
        sample
    } else {
        // Randomly add or subtract 1
        if sample == 0 {
            1
        } else if sample == 255 {
            254
        } else {
            let flip: u8 = (rng.next_u32() & 1) as u8;
            if flip == 0 {
                sample + 1
            } else {
                sample - 1
            }
        }
    }
}

fn build_aad(version: u8, salt: &[u8; 16]) -> Vec<u8> {
    let mut aad = Vec::with_capacity(17);
    aad.push(version);
    aad.extend_from_slice(salt);
    aad
}

// MSB-first bit addressing shared by every embed/extract site: bit 0 of a
// byte sequence is the high bit of byte 0. Keeping the shift in one place
// prevents encode/decode from drifting apart on bit order.
#[inline]
fn msb_bit(byte: u8, bit_offset: usize) -> u8 {
    (byte >> (7 - (bit_offset % 8))) & 1
}

#[inline]
fn set_msb_bit(byte: &mut u8, bit_offset: usize, bit: u8) {
    *byte |= bit << (7 - (bit_offset % 8));
}

// --- Bit-level stego ------------------------------------------------------
// `encrypt_*` helpers are called only from encode and return ENCODE_ERR;
// `decrypt_*` are called only from decode and return DECODE_ERR (the single
// anti-oracle message). Baking the choice in keeps a call-site mix-up from
// turning one error into two.

/// Embed `bytes` MSB-first, one bit per entry of `positions`, at absolute
/// sample index `base + positions[n]`. Out-of-range samples are skipped while
/// the bit index still advances (matches the pre-refactor encode loops).
/// `positions.len()` must equal `bytes.len() * 8`.
fn embed_bits(
    pixels: &mut PixelData,
    positions: &[usize],
    base: usize,
    bytes: &[u8],
    rng: &mut impl RngCore,
) {
    for (bit_idx, &sample_offset) in positions.iter().enumerate() {
        if let Some(sample) = pixels.rgb_sample_mut(base + sample_offset) {
            let bit = msb_bit(bytes[bit_idx / 8], bit_idx);
            *sample = lsb_match(*sample, bit, rng);
        }
    }
}

/// Inverse of [`embed_bits`]: reconstruct `bytes.len()`-aligned output from
/// the LSBs at absolute sample `base + positions[n]`, MSB-first. An
/// out-of-range sample is a hard [`DECODE_ERR`] (same as the pre-refactor
/// decode loops) — positions are derived from an authenticated header, so
/// this only fires on a structurally impossible image.
fn extract_bits(pixels: &PixelData, positions: &[usize], base: usize) -> Result<Vec<u8>, String> {
    let mut out = vec![0u8; positions.len().div_ceil(8)];
    for (bit_idx, &sample_offset) in positions.iter().enumerate() {
        match pixels.rgb_sample(base + sample_offset) {
            Some(sample) => set_msb_bit(&mut out[bit_idx / 8], bit_idx, sample & 1),
            None => return Err(DECODE_ERR.to_string()),
        }
    }
    Ok(out)
}

/// Decode step 2: the salt occupies the first [`SALT_BITS`] samples
/// sequentially — before any permutation — so it must be readable without
/// knowing the passphrase (it seeds the KDF and the position stream).
fn extract_salt(pixels: &PixelData) -> Result<[u8; 16], String> {
    let mut salt = [0u8; 16];
    for i in 0..SALT_BITS {
        match pixels.rgb_sample(i) {
            Some(sample) => set_msb_bit(&mut salt[i / 8], i, sample & 1),
            None => return Err(DECODE_ERR.to_string()),
        }
    }
    Ok(salt)
}

// --- Header ---------------------------------------------------------------

/// version(1) + payload_len(4, big-endian) + reserved(27 zeros).
fn build_header_plain(compressed_len: usize) -> [u8; HEADER_PLAINTEXT_LEN] {
    let mut header_plain = [0u8; HEADER_PLAINTEXT_LEN];
    header_plain[0] = VERSION;
    header_plain[1..5].copy_from_slice(&(compressed_len as u32).to_be_bytes());
    // header_plain[5..32] = reserved zeros
    header_plain
}

/// Inverse of [`build_header_plain`]; returns the compressed payload length.
/// Version and length are already authenticated by the GCM tag, but we
/// re-validate so a structurally odd header cannot mis-size the body read.
/// Every branch yields [`DECODE_ERR`].
fn parse_header_plain(header_plain: &[u8]) -> Result<usize, String> {
    if header_plain.len() != HEADER_PLAINTEXT_LEN || header_plain[0] != VERSION {
        return Err(DECODE_ERR.to_string());
    }
    let compressed_len = u32::from_be_bytes(
        header_plain[1..5].try_into().map_err(|_| DECODE_ERR.to_string())?,
    ) as usize;
    Ok(compressed_len)
}

/// Encode steps 4–5: header plaintext -> ciphertext (AAD = version||salt).
fn encrypt_header(
    keys: &DerivedKeys,
    salt: &[u8; 16],
    header_plain: &[u8; HEADER_PLAINTEXT_LEN],
) -> Result<Vec<u8>, String> {
    let aad = build_aad(VERSION, salt);
    let aead = Aes256Gcm::new(GenericArray::from_slice(&keys.aead_key));
    aead.encrypt(
        GenericArray::from_slice(&keys.header_nonce),
        aes_gcm::aead::Payload { msg: header_plain, aad: &aad },
    )
    .map_err(|_| ENCODE_ERR.to_string())
}

/// Decode step 6: header ciphertext -> plaintext. A GCM tag failure here is
/// indistinguishable from a wrong passphrase, so it maps to [`DECODE_ERR`].
fn decrypt_header(keys: &DerivedKeys, salt: &[u8; 16], header_cipher: &[u8]) -> Result<Vec<u8>, String> {
    let aad = build_aad(VERSION, salt);
    let aead = Aes256Gcm::new(GenericArray::from_slice(&keys.aead_key));
    aead.decrypt(
        GenericArray::from_slice(&keys.header_nonce),
        aes_gcm::aead::Payload { msg: header_cipher, aad: &aad },
    )
    .map_err(|_| DECODE_ERR.to_string())
}

/// Encode step 6: padded body plaintext -> ciphertext.
fn encrypt_body(keys: &DerivedKeys, salt: &[u8; 16], body_padded: &[u8]) -> Result<Vec<u8>, String> {
    let aad = build_aad(VERSION, salt);
    let aead = Aes256Gcm::new(GenericArray::from_slice(&keys.aead_key));
    aead.encrypt(
        GenericArray::from_slice(&keys.body_nonce),
        aes_gcm::aead::Payload { msg: body_padded, aad: &aad },
    )
    .map_err(|_| ENCODE_ERR.to_string())
}

/// Decode step 9: body ciphertext -> padded plaintext.
fn decrypt_body(keys: &DerivedKeys, salt: &[u8; 16], body_cipher: &[u8]) -> Result<Vec<u8>, String> {
    let aad = build_aad(VERSION, salt);
    let aead = Aes256Gcm::new(GenericArray::from_slice(&keys.aead_key));
    aead.decrypt(
        GenericArray::from_slice(&keys.body_nonce),
        aes_gcm::aead::Payload { msg: body_cipher, aad: &aad },
    )
    .map_err(|_| DECODE_ERR.to_string())
}

fn compress_zlib(data: &[u8]) -> Result<Vec<u8>, String> {
    let mut encoder = ZlibEncoder::new(Vec::new(), Compression::best());
    encoder.write_all(data).map_err(|e| e.to_string())?;
    encoder.finish().map_err(|e| e.to_string())
}

fn decompress_zlib_bounded(data: &[u8], max_bytes: usize) -> Result<Vec<u8>, String> {
    let decoder = ZlibDecoder::new(data);
    let mut decompressed = Vec::new();
    // Use take to bound decompression
    let mut limited = decoder.take(max_bytes as u64 + 1);
    limited.read_to_end(&mut decompressed).map_err(|e| e.to_string())?;
    if decompressed.len() > max_bytes {
        return Err("decompressed size exceeds bound".to_string());
    }
    Ok(decompressed)
}

/// Length `pad_to_block` would produce for `len` bytes, computed without
/// allocating. Used by decode to size the body region from the header's
/// length field alone (previously it built a throwaway `len`-byte buffer).
fn padded_len(len: usize, block_size: usize) -> usize {
    let remainder = len % block_size;
    if remainder == 0 {
        len
    } else {
        len + block_size - remainder
    }
}

fn pad_to_block(data: &[u8], block_size: usize) -> Vec<u8> {
    let target = padded_len(data.len(), block_size);
    let mut padded = Vec::with_capacity(target);
    padded.extend_from_slice(data);
    padded.resize(target, 0);
    padded
}

/// Largest payload in bytes that [`encode`] will accept for a cover of
/// `width` x `height`, or 0 when the image is too small to hold even a minimal
/// payload.
///
/// The figure is net of the fixed overhead (48-byte encrypted header, 16-byte
/// body tag, and up to 255 bytes of body block padding), so a plaintext of
/// exactly this size always fits. It bounds the *compressed* size only — a
/// compressible plaintext may legitimately be much larger than the returned
/// capacity.
#[wasm_bindgen]
pub fn capacity(width: u32, height: u32) -> u64 {
    capacity_bytes(width, height)
}

/// Hides `plaintext` inside `cover_bytes` (a PNG) and returns a new PNG of the
/// same pixel dimensions.
///
/// `passphrase` must be at least 12 bytes. Output contains only IHDR/IDAT/IEND,
/// so ancillary metadata is dropped. The result is safe to hand to [`decode`]
/// with the same passphrase; decoding with anything else fails.
///
/// Errors (surfaced as thrown strings): a short passphrase, a malformed cover,
/// a payload exceeding [`capacity`], or an internal encoding failure.
#[wasm_bindgen]
pub fn encode(passphrase: &str, plaintext: &[u8], cover_bytes: &[u8]) -> Result<Vec<u8>, JsValue> {
    encode_inner(passphrase, plaintext, cover_bytes).map_err(|e| JsValue::from_str(&e))
}

/// Recovers the payload hidden in `stego_bytes` using `passphrase`.
///
/// Every failure — wrong passphrase, damaged or truncated image, foreign PNG —
/// reports the identical error string, so callers cannot probe which check
/// failed.
#[wasm_bindgen]
pub fn decode(passphrase: &str, stego_bytes: &[u8]) -> Result<Vec<u8>, JsValue> {
    decode_inner(passphrase, stego_bytes).map_err(|e| JsValue::from_str(&e))
}

pub fn encode_inner(passphrase: &str, plaintext: &[u8], cover_bytes: &[u8]) -> Result<Vec<u8>, String> {
    // Enforce passphrase minimum (user-actionable, stays distinct)
    if passphrase.len() < MIN_PASSPHRASE_LEN {
        return Err("Passphrase must be at least 12 characters".to_string());
    }

    // 1. Load and validate cover image (user-actionable errors stay distinct)
    let mut pixels = PixelData::from_png(cover_bytes)?;
    let rgb_samples = pixels.rgb_sample_count();

    // Mirror the decode-side decompress bound so encode never produces an
    // image its own decoder would refuse. Checked BEFORE compression so we
    // never deflate a payload we already know we must reject. (A payload
    // that is both oversized and over-capacity now reports "Payload too
    // large" rather than "Payload exceeds image capacity".)
    if plaintext.len() > MAX_PLAINTEXT_LEN {
        return Err("Payload too large (max 64 MiB)".to_string());
    }

    // Check capacity (user-actionable, stays distinct)
    let compressed = compress_zlib(plaintext).map_err(|_| ENCODE_ERR.to_string())?;
    let compressed_len = compressed.len();
    let body_padded = pad_to_block(&compressed, BODY_BLOCK_SIZE);
    let body_ciphertext_len = body_padded.len() + TAG_LEN;
    let total_payload_bytes = HEADER_CIPHERTEXT_LEN + body_ciphertext_len;
    let total_payload_bits = total_payload_bytes * 8;

    let usable_samples = rgb_samples.saturating_sub(SALT_BITS);
    if total_payload_bits > usable_samples {
        return Err("Payload exceeds image capacity".to_string());
    }

    // 2. Generate salt
    let mut salt = [0u8; 16];
    getrandom::getrandom(&mut salt).map_err(|_| ENCODE_ERR.to_string())?;

    // 3. Derive keys (internal — generic error)
    let keys = DerivedKeys::from_passphrase(passphrase, &salt).map_err(|_| ENCODE_ERR.to_string())?;

    // 4. Build header plaintext: version(1) + payload_len(4) + reserved(27)
    let header_plain = build_header_plain(compressed_len);

    // 5. Encrypt header
    let header_cipher = encrypt_header(&keys, &salt, &header_plain)?;

    // 6. Encrypt body
    let body_cipher = encrypt_body(&keys, &salt, &body_padded)?;

    // 7. Payload for the permuted region: header_cipher + body_cipher ONLY.
    // The salt lives in the first 128 samples sequentially (step 9) and is
    // NOT repeated in the permuted stream.
    let mut payload = Vec::with_capacity(header_cipher.len() + body_cipher.len());
    payload.extend_from_slice(&header_cipher);
    payload.extend_from_slice(&body_cipher);
    let payload_bits = payload.len() * 8;

    // 8. Sparse positions for samples AFTER the salt (fresh O(k), no full perm)
    let positions = sparse_positions(usable_samples, payload_bits, &keys.perm_seed);

    // 9. Embed salt in first 128 samples (sequential LSB matching)
    {
        let mut salt_rng = rand::thread_rng();
        let salt_positions: Vec<usize> = (0..SALT_BITS).collect();
        embed_bits(&mut pixels, &salt_positions, 0, &salt, &mut salt_rng);
    }

    // 10. Embed payload in sparse permuted order
    {
        let mut payload_rng = rand::thread_rng();
        embed_bits(&mut pixels, &positions, SALT_BITS, &payload, &mut payload_rng);
    }

    // 11. Encode PNG (drops all ancillary chunks)
    let png_bytes = pixels.to_png_bytes().map_err(|_| ENCODE_ERR.to_string())?;

    Ok(png_bytes)
}

pub fn decode_inner(passphrase: &str, stego_bytes: &[u8]) -> Result<Vec<u8>, String> {
    // Every failure below maps to the single error string: callers must not
    // be able to distinguish wrong-passphrase from damaged-image.

    // 1. Load and validate stego image
    let pixels = PixelData::from_png(stego_bytes).map_err(|_| DECODE_ERR.to_string())?;
    let rgb_samples = pixels.rgb_sample_count();
    let usable_samples = rgb_samples.saturating_sub(SALT_BITS);
    if usable_samples < HEADER_CIPHERTEXT_LEN * 8 {
        return Err(DECODE_ERR.to_string());
    }

    // 2. Extract salt from first 128 samples
    let salt = extract_salt(&pixels)?;

    // 3. Derive keys
    let keys = DerivedKeys::from_passphrase(passphrase, &salt).map_err(|_| DECODE_ERR.to_string())?;

    // 4. Header positions (sparse, same stream as encode)
    let header_cipher_bits = HEADER_CIPHERTEXT_LEN * 8;
    let header_positions = sparse_positions(usable_samples, header_cipher_bits, &keys.perm_seed);

    // 5. Extract header from sparse positions
    let header_cipher = extract_bits(&pixels, &header_positions, SALT_BITS)?;
    debug_assert_eq!(header_cipher.len(), HEADER_CIPHERTEXT_LEN);

    // 6. Decrypt header
    let header_plain = decrypt_header(&keys, &salt, &header_cipher)?;

    // 7. Validate header and calculate exact body length
    let compressed_len = parse_header_plain(&header_plain)?;

    // Sanity check payload length
    let max_compressed = capacity_bytes(pixels.width, pixels.height) as usize;
    if compressed_len > max_compressed {
        return Err(DECODE_ERR.to_string());
    }

    let body_padded_len = padded_len(compressed_len, BODY_BLOCK_SIZE);
    let body_cipher_len = body_padded_len + TAG_LEN;
    let body_cipher_bits = body_cipher_len * 8;
    let total_bits = header_cipher_bits + body_cipher_bits;

    // Check we have enough samples
    if total_bits > usable_samples {
        return Err(DECODE_ERR.to_string());
    }

    // 8. Regenerate the full position stream (prefix == header positions by
    // construction) and extract the body from the tail.
    let total_positions = sparse_positions(usable_samples, total_bits, &keys.perm_seed);
    let body_cipher = extract_bits(&pixels, &total_positions[header_cipher_bits..], SALT_BITS)?;
    debug_assert_eq!(body_cipher.len(), body_cipher_len);

    // 9. Decrypt body
    let body_padded = decrypt_body(&keys, &salt, &body_cipher)?;

    // 10. Unpad and decompress
    if body_padded.len() < compressed_len {
        return Err(DECODE_ERR.to_string());
    }
    let compressed = &body_padded[..compressed_len];
    let plaintext = decompress_zlib_bounded(compressed, MAX_PLAINTEXT_LEN).map_err(|_| DECODE_ERR.to_string())?;

    Ok(plaintext)
}

// For testing: expose internal functions
#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_capacity() {
        // 1920x1080: (1920*1080*3 - 128)/8 - 64 = 777520 bytes
        assert_eq!(capacity(1920, 1080), 777520);
        // 3840x2160: (3840*2160*3 - 128)/8 - 64 = 3110320 bytes
        assert_eq!(capacity(3840, 2160), 3110320);
        // Degenerate: no usable samples
        assert_eq!(capacity(1, 1), 0);
        assert_eq!(capacity(0, 0), 0);
    }

    #[test]
    fn test_sparse_positions_distinct_and_bounded() {
        let seed = [7u8; 32];
        let usable = 50_000;
        let needed = 5_000;
        let pos = sparse_positions(usable, needed, &seed);
        assert_eq!(pos.len(), needed);
        let set: HashSet<usize> = pos.iter().cloned().collect();
        assert_eq!(set.len(), needed, "positions must be distinct");
        assert!(pos.iter().all(|&p| p < usable));
        // Deterministic: same seed -> same stream
        let pos2 = sparse_positions(usable, needed, &seed);
        assert_eq!(pos, pos2);
        // Prefix property: extending keeps the prefix stable
        let longer = sparse_positions(usable, needed + 100, &seed);
        assert_eq!(&longer[..needed], &pos[..]);
    }

    #[test]
    fn test_roundtrip_rgb() {
        let cover = create_test_png(100, 100, false);
        let plaintext = b"Hello, GhostVault! This is a test message.";
        let passphrase = "correct-horse-battery-staple-1234";

        let stego = encode_inner(passphrase, plaintext, &cover).unwrap();
        let decoded = decode_inner(passphrase, &stego).unwrap();
        assert_eq!(decoded, plaintext);
    }

    #[test]
    fn test_roundtrip_rgba() {
        let cover = create_test_png(100, 100, true);
        let plaintext = b"RGBA test with alpha channel preserved";
        let passphrase = "six-words-make-strong-passphrases";

        let stego = encode_inner(passphrase, plaintext, &cover).unwrap();
        let decoded = decode_inner(passphrase, &stego).unwrap();
        assert_eq!(decoded, plaintext);

        // Verify alpha preserved
        let pixels = PixelData::from_png(&stego).unwrap();
        assert!(pixels.has_alpha);
    }

    #[test]
    fn test_roundtrip_empty_and_reencode_inner() {
        let cover = create_test_png(64, 64, false);
        let passphrase = "correct-horse-battery-staple-1234";
        // Empty plaintext round-trips
        let stego = encode_inner(passphrase, b"", &cover).unwrap();
        let decoded = decode_inner(passphrase, &stego).unwrap();
        assert!(decoded.is_empty());
        // Change-passphrase flow: same bytes re-encoded under a new passphrase
        let new_pass = "brand-new-passphrase-for-vault-99";
        let stego2 = encode_inner(new_pass, &decoded, &stego).unwrap();
        assert!(decode_inner(passphrase, &stego2).is_err());
        let decoded2 = decode_inner(new_pass, &stego2).unwrap();
        assert!(decoded2.is_empty());
    }

    #[test]
    fn test_salt_randomized() {
        // Same plaintext + passphrase must give different stego bytes (random salt)
        let cover = create_test_png(64, 64, false);
        let plaintext = b"same message twice";
        let passphrase = "correct-horse-battery-staple-1234";
        let a = encode_inner(passphrase, plaintext, &cover).unwrap();
        let b = encode_inner(passphrase, plaintext, &cover).unwrap();
        assert_ne!(a, b);
        assert_eq!(decode_inner(passphrase, &a).unwrap(), plaintext);
        assert_eq!(decode_inner(passphrase, &b).unwrap(), plaintext);
    }

    #[test]
    fn test_wrong_passphrase_single_error() {
        let cover = create_test_png(100, 100, false);
        let plaintext = b"Test";
        let stego = encode_inner("correct-passphrase-12345", plaintext, &cover).unwrap();

        let result = decode_inner("wrong-passphrase-12345", &stego);
        assert!(result.is_err());
        let msg = result.unwrap_err();
        assert!(msg.contains(DECODE_ERR), "unexpected error: {}", msg);
    }

    #[test]
    fn test_bit_flip_fails() {
        let cover = create_test_png(100, 100, false);
        let plaintext = b"Test flip detection message here";
        let passphrase = "correct-horse-battery-staple-99";
        let stego = encode_inner(passphrase, plaintext, &cover).unwrap();

        // Flip the LSB of a sample that is ACTUALLY part of the header
        // payload: recompute the header position stream exactly as decode
        // does, flip the first header bit's sample, and re-encode the PNG
        // so the file stays well-formed. Header GCM auth must then fail.
        let probe = PixelData::from_png(&stego).unwrap();
        let mut salt_probe = [0u8; 16];
        for i in 0..SALT_BITS {
            let bit = probe.rgb_sample(i).unwrap() & 1;
            salt_probe[i / 8] |= bit << (7 - (i % 8));
        }
        let probe_keys = DerivedKeys::from_passphrase(passphrase, &salt_probe).unwrap();
        let usable_probe = probe.rgb_sample_count() - SALT_BITS;
        let header_pos =
            sparse_positions(usable_probe, HEADER_CIPHERTEXT_LEN * 8, &probe_keys.perm_seed);
        let victim = SALT_BITS + header_pos[0];
        let mut pixels = PixelData::from_png(&stego).unwrap();
        let orig = pixels.rgb_sample(victim).unwrap();
        *pixels.rgb_sample_mut(victim).unwrap() = orig ^ 1;
        let damaged = pixels.to_png_bytes().unwrap();

        let result = decode_inner(passphrase, &damaged);
        assert!(result.is_err());
        let msg = result.unwrap_err();
        assert!(msg.contains(DECODE_ERR), "unexpected error: {}", msg);
    }

    #[test]
    fn test_output_only_ihdr_idat_iend() {
        let cover = create_test_png(100, 100, false);
        let plaintext = b"Test";
        let passphrase = "correct-horse-battery-staple-99";
        let stego = encode_inner(passphrase, plaintext, &cover).unwrap();

        // Minimal PNG chunk walk: 8-byte signature, then
        // [u32 len BE][4-byte type][len bytes data][u32 crc] per chunk.
        assert_eq!(&stego[0..8], &[137, 80, 78, 71, 13, 10, 26, 10]);
        let mut off = 8usize;
        let mut types: Vec<[u8; 4]> = Vec::new();
        while off + 8 <= stego.len() {
            let len = u32::from_be_bytes(stego[off..off + 4].try_into().unwrap()) as usize;
            let typ: [u8; 4] = stego[off + 4..off + 8].try_into().unwrap();
            types.push(typ);
            off += 8 + len + 4;
            if &typ == b"IEND" {
                break;
            }
        }
        assert!(!types.is_empty());
        assert_eq!(&types[0], b"IHDR");
        assert_eq!(types.last().unwrap(), b"IEND");
        for t in &types {
            assert!(
                t == b"IHDR" || t == b"IDAT" || t == b"IEND",
                "unexpected ancillary chunk: {:?}",
                std::str::from_utf8(t)
            );
        }
    }

    #[test]
    fn test_short_passphrase_rejected() {
        let cover = create_test_png(32, 32, false);
        let r = encode_inner("short", b"hi", &cover);
        assert!(r.is_err());
    }

    #[test]
    fn test_oversize_payload_rejected() {
        let cover = create_test_png(32, 32, false); // capacity ~314 bytes
        // Incompressible random bytes so deflate cannot shrink the payload
        // under the image capacity.
        let mut rng_data = vec![0u8; 4000];
        getrandom::getrandom(&mut rng_data).unwrap();
        let r = encode_inner("correct-horse-battery-staple-99", &rng_data, &cover);
        assert!(r.is_err());
    }

    #[test]
    fn test_compressible_plaintext_exceeding_capacity_roundtrips() {
        // Regression: decode used capacity_bytes as the zlib decompress bound.
        // Capacity bounds the ciphertext; compressible plaintext may legally be
        // larger (here 32 KiB >> 3670-byte capacity, compressed fits easily).
        let cover = create_test_png(100, 100, false); // capacity 3670 bytes
        let passphrase = "correct-horse-battery-staple-99";
        let plaintext: Vec<u8> = "ghostvault-decompress-bound-regression-"
            .repeat(1000)
            .into_bytes(); // 39 KB
        assert!(plaintext.len() > capacity(100, 100) as usize);

        let stego = encode_inner(passphrase, &plaintext, &cover).unwrap();
        let decoded = decode_inner(passphrase, &stego).unwrap();
        assert_eq!(decoded, plaintext);
    }

    #[test]
    fn test_plaintext_above_64mib_rejected_at_encode() {
        // Encode and decode share MAX_PLAINTEXT_LEN, so encode must refuse
        // payloads its own decoder would reject as a zip bomb.
        let cover = create_test_png(1600, 1200, false);
        let plaintext = vec![0u8; MAX_PLAINTEXT_LEN + 1];
        let r = encode_inner("correct-horse-battery-staple-99", &plaintext, &cover);
        assert!(r.is_err());
        assert!(r.unwrap_err().contains("Payload too large"));
    }

    /// encode sizes the body with `pad_to_block` while decode sizes it with
    /// `padded_len`; if the two ever disagree the body region is read at the
    /// wrong length and nothing decodes.
    #[test]
    fn test_padded_len_matches_pad_to_block() {
        for &n in &[0usize, 1, 7, 8, 255, 256, 257, 511, 512, 513, 4096, 100_000] {
            for &block_size in &[1usize, 8, 256, 4096] {
                let data = vec![0u8; n];
                assert_eq!(
                    padded_len(n, block_size),
                    pad_to_block(&data, block_size).len(),
                    "disagreement at n={n} block_size={block_size}"
                );
            }
        }
    }

    /// The threshold where capacity flips from "advertise net bytes" to 0:
    /// below MIN_USABLE_BYTES the overhead alone cannot be paid for.
    #[test]
    fn test_capacity_edge_at_min_usable() {
        // 32x28 = 896 px * 3 = 2688 samples; -128 salt = 2560 usable;
        // 2560 / 8 = 320 total bytes == MIN_USABLE_BYTES -> 320 - 64 = 256.
        assert_eq!(capacity(32, 28), 256);
        // 24x37 = 888 px * 3 = 2664 samples; -128 = 2536 usable;
        // 2536 / 8 = 317 < 320 -> a minimal payload can never fit -> 0.
        assert_eq!(capacity(24, 37), 0);
        // A pixel-count that is not a multiple of 3 samples still floors down.
        assert_eq!(capacity(1, 1), 0);
    }

    /// Guards the MSB-first convention shared by every embed/extract site: bit
    /// `i` of a byte sequence is the high bit of byte `i / 8`, scanning down
    /// from bit 7 to bit 0.
    #[test]
    fn test_msb_bit_roundtrip() {
        for byte in 0..=255u8 {
            for bit_offset in 0..8 {
                let bit = msb_bit(byte, bit_offset);
                let mut acc = 0u8;
                set_msb_bit(&mut acc, bit_offset, bit);
                // The set bit must land exactly in position 7 - bit_offset.
                assert_eq!(
                    acc,
                    bit << (7 - bit_offset),
                    "byte={byte:#010b} bit_offset={bit_offset}"
                );
                assert_eq!(msb_bit(acc, bit_offset), bit);
            }
        }
        // Stream index 0 is the top bit of byte 0.
        let mut acc = 0u8;
        set_msb_bit(&mut acc, 0, 1);
        assert_eq!(acc, 0x80);
        // Replaying all 8 bits of a byte reconstructs it exactly.
        let src = 0b1011_0101u8;
        let mut out = 0u8;
        for i in 0..8 {
            set_msb_bit(&mut out, i, msb_bit(src, i));
        }
        assert_eq!(out, src);
        // Index 8 addresses byte 1, still MSB-first.
        let mut two = [0u8; 2];
        set_msb_bit(&mut two[1], 8, 1);
        assert_eq!(two, [0x00, 0x80]);
        assert_eq!(msb_bit(two[1], 8), 1);
    }

    fn create_test_png(width: u32, height: u32, has_alpha: bool) -> Vec<u8> {
        let color_type = if has_alpha { ColorType::Rgba } else { ColorType::Rgb };
        let channels = if has_alpha { 4 } else { 3 };
        let mut samples = vec![0u8; (width * height * channels) as usize];

        // Fill with some pattern
        for y in 0..height {
            for x in 0..width {
                let idx = ((y * width + x) * channels) as usize;
                samples[idx] = (x * 256 / width) as u8;
                samples[idx + 1] = (y * 256 / height) as u8;
                samples[idx + 2] = ((x + y) * 128 / (width + height)) as u8;
                if has_alpha {
                    samples[idx + 3] = 255;
                }
            }
        }

        let mut output = Vec::new();
        let mut encoder = Encoder::new(&mut output, width, height);
        encoder.set_color(color_type);
        encoder.set_depth(BitDepth::Eight);
        let mut writer = encoder.write_header().unwrap();
        writer.write_image_data(&samples).unwrap();
        writer.finish().unwrap();

        output
    }
}
