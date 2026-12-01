//! Pure-`std` integrity hashing (`SHA-256`, `CRC32`, `FNV-1a`), deterministic PRNG (`XorShift64`),
//! and 64-entry `CycleDetector`.

const CRC32_POLY: u32 = 0xEDB8_8320;
const FNV1A_64_OFFSET_BASIS: u64 = 0xCBF2_9CE4_8422_2325;
const FNV1A_64_PRIME: u64 = 0x0100_0000_01B3;

const SHA256_H0: [u32; 8] = [
    0x6a09_e667,
    0xbb67_ae85,
    0x3c6e_f372,
    0xa54f_f53a,
    0x510e_527f,
    0x9b05_688c,
    0x1f83_d9ab,
    0x5be0_cd19,
];

const SHA256_K: [u32; 64] = [
    0x428a_2f98,
    0x7137_4491,
    0xb5c0_fbcf,
    0xe9b5_dba5,
    0x3956_c25b,
    0x59f1_11f1,
    0x923f_82a4,
    0xab1c_5ed5,
    0xd807_aa98,
    0x1283_5b01,
    0x2431_85be,
    0x550c_7dc3,
    0x72be_5d74,
    0x80de_b1fe,
    0x9bdc_06a7,
    0xc19b_f174,
    0xe49b_69c1,
    0xefbe_4786,
    0x0fc1_9dc6,
    0x240c_a1cc,
    0x2de9_2c6f,
    0x4a74_84aa,
    0x5cb0_a9dc,
    0x76f9_88da,
    0x983e_5152,
    0xa831_c66d,
    0xb003_27c8,
    0xbf59_7fc7,
    0xc6e0_0bf3,
    0xd5a7_9147,
    0x06ca_6351,
    0x1429_2967,
    0x27b7_0a85,
    0x2e1b_2138,
    0x4d2c_6dfc,
    0x5338_0d13,
    0x650a_7354,
    0x766a_0abb,
    0x81c2_c92e,
    0x9272_2c85,
    0xa2bf_e8a1,
    0xa81a_664b,
    0xc24b_8b70,
    0xc76c_51a3,
    0xd192_e819,
    0xd699_0624,
    0xf40e_3585,
    0x106a_a070,
    0x19a4_c116,
    0x1e37_6c08,
    0x2748_774c,
    0x34b0_bcb5,
    0x391c_0cb3,
    0x4ed8_aa4a,
    0x5b9c_ca4f,
    0x682e_6ff3,
    0x748f_82ee,
    0x78a5_636f,
    0x84c8_7814,
    0x8cc7_0208,
    0x90be_fffa,
    0xa450_6ceb,
    0xbef9_a3f7,
    0xc671_78f2,
];

/// Computes standard FIPS 180-4 SHA-256 digest over `data` in pure safe `std` Rust.
pub fn sha256(data: &[u8]) -> [u8; 32] {
    let mut state = SHA256_H0;
    let bit_len = (data.len() as u64).wrapping_mul(8);

    // Pad message: append 0x80, then 0x00 bytes until length ≡ 56 (mod 64), then 8-byte big-endian bit length
    let rem = (data.len() + 1) % 64;
    let zero_pad = if rem <= 56 { 56 - rem } else { 64 + 56 - rem };
    let total_len = data.len() + 1 + zero_pad + 8;
    let mut padded = Vec::with_capacity(total_len);
    padded.extend_from_slice(data);
    padded.push(0x80);
    padded.resize(data.len() + 1 + zero_pad, 0x00);
    padded.extend_from_slice(&bit_len.to_be_bytes());

    for chunk in padded.as_chunks::<64>().0 {
        let mut w = [0u32; 64];
        for (i, word_bytes) in chunk.as_chunks::<4>().0.iter().enumerate() {
            w[i] = u32::from_be_bytes(*word_bytes);
        }
        for i in 16..64 {
            let s0 = w[i - 15].rotate_right(7) ^ w[i - 15].rotate_right(18) ^ (w[i - 15] >> 3);
            let s1 = w[i - 2].rotate_right(17) ^ w[i - 2].rotate_right(19) ^ (w[i - 2] >> 10);
            w[i] = w[i - 16]
                .wrapping_add(s0)
                .wrapping_add(w[i - 7])
                .wrapping_add(s1);
        }

        let mut a = state[0];
        let mut b = state[1];
        let mut c = state[2];
        let mut d = state[3];
        let mut e = state[4];
        let mut f = state[5];
        let mut g = state[6];
        let mut h = state[7];

        for i in 0..64 {
            let s1 = e.rotate_right(6) ^ e.rotate_right(11) ^ e.rotate_right(25);
            let ch = (e & f) ^ ((!e) & g);
            let temp1 = h
                .wrapping_add(s1)
                .wrapping_add(ch)
                .wrapping_add(SHA256_K[i])
                .wrapping_add(w[i]);
            let s0 = a.rotate_right(2) ^ a.rotate_right(13) ^ a.rotate_right(22);
            let maj = (a & b) ^ (a & c) ^ (b & c);
            let temp2 = s0.wrapping_add(maj);

            h = g;
            g = f;
            f = e;
            e = d.wrapping_add(temp1);
            d = c;
            c = b;
            b = a;
            a = temp1.wrapping_add(temp2);
        }

        state[0] = state[0].wrapping_add(a);
        state[1] = state[1].wrapping_add(b);
        state[2] = state[2].wrapping_add(c);
        state[3] = state[3].wrapping_add(d);
        state[4] = state[4].wrapping_add(e);
        state[5] = state[5].wrapping_add(f);
        state[6] = state[6].wrapping_add(g);
        state[7] = state[7].wrapping_add(h);
    }

    let mut out = [0u8; 32];
    for (i, word) in state.iter().enumerate() {
        let bytes = word.to_be_bytes();
        out[i * 4..i * 4 + 4].copy_from_slice(&bytes);
    }
    out
}

/// Formats the FIPS 180-4 SHA-256 digest of `data` as a 64-character lowercase hex string.
pub fn sha256_hex(data: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let digest = sha256(data);
    let mut out = String::with_capacity(64);
    for &b in &digest {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0F) as usize] as char);
    }
    out
}

/// Cryptographically chains `prev_hash` with `payload` using SHA-256 and returns a 64-character hex digest.
pub fn sha256_chain(prev_hash: &str, payload: &[u8]) -> String {
    let mut combined = Vec::with_capacity(prev_hash.len() + 1 + payload.len());
    combined.extend_from_slice(prev_hash.as_bytes());
    combined.push(b'|');
    combined.extend_from_slice(payload);
    sha256_hex(&combined)
}

/// Constant-time byte-slice comparison (`XOR` fold + length check) for API keys and tokens.
#[inline(never)]
pub fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    let len_diff = a.len() ^ b.len();
    let max_len = if a.len() > b.len() { a.len() } else { b.len() };
    let mut diff: u8 = if len_diff == 0 { 0 } else { 1 };
    let mut i = 0usize;
    while i < max_len {
        let ba = if i < a.len() { a[i] } else { 0 };
        let bb = if i < b.len() { b[i] } else { 0 };
        diff |= ba ^ bb;
        i += 1;
    }
    std::hint::black_box(diff) == 0 && std::hint::black_box(len_diff) == 0
}

fn is_token_char(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b == b'_' || b == b'-' || b == b'.'
}

/// Pure-`std` DLP secret redaction masking the active API key, Bearer tokens, and
/// common credential prefixes (`sk-`, `sk_live_`, `sk_test_`, `pk_live_`, `ghp_`, `gho_`,
/// `github_pat_`, `AIza`, `AKIA`, `xoxb-`, `xoxp-`) with `[REDACTED]`.
pub fn redact_secrets(text: &str, active_api_key: Option<&str>) -> String {
    let mut masked = text.to_string();
    if let Some(key) = active_api_key {
        let trimmed = key.trim();
        if !trimmed.is_empty() {
            masked = masked.replace(trimmed, "[REDACTED]");
        }
    }

    const PREFIXES: &[(&str, usize)] = &[
        ("github_pat_", 6),
        ("sk_live_", 6),
        ("sk_test_", 6),
        ("pk_live_", 6),
        ("sk-proj-", 6),
        ("xoxb-", 6),
        ("xoxp-", 6),
        ("ghp_", 6),
        ("gho_", 6),
        ("AIza", 6),
        ("AKIA", 6),
        ("sk-", 6),
    ];

    let bytes = masked.as_bytes();
    let mut out = String::with_capacity(masked.len());
    let mut i = 0usize;
    while i < bytes.len() {
        // Mask `Bearer <token>`
        if bytes.len().saturating_sub(i) >= 7
            && masked[i..]
                .get(..7)
                .is_some_and(|p| p.eq_ignore_ascii_case("bearer "))
        {
            let mut j = i + 7;
            while j < bytes.len()
                && !bytes[j].is_ascii_whitespace()
                && bytes[j] != b'"'
                && bytes[j] != b'\''
            {
                j += 1;
            }
            if j.saturating_sub(i + 7) >= 8 {
                out.push_str(&masked[i..i + 7]);
                out.push_str("[REDACTED]");
                i = j;
                continue;
            }
        }

        let mut matched_len = None;
        for &(prefix, min_suffix) in PREFIXES {
            if masked[i..].starts_with(prefix) {
                let mut j = i + prefix.len();
                while j < bytes.len() && is_token_char(bytes[j]) {
                    j += 1;
                }
                if j.saturating_sub(i + prefix.len()) >= min_suffix {
                    matched_len = Some(j - i);
                    break;
                }
            }
        }

        if let Some(span) = matched_len {
            out.push_str("[REDACTED]");
            i += span;
            continue;
        }

        if let Some(ch) = masked[i..].chars().next() {
            out.push(ch);
            i += ch.len_utf8();
        } else {
            break;
        }
    }
    out
}

const fn build_crc32_table() -> [u32; 256] {
    let mut table = [0u32; 256];
    let mut i = 0;
    while i < 256 {
        let mut crc = i as u32;
        let mut j = 0;
        while j < 8 {
            if (crc & 1) != 0 {
                crc = (crc >> 1) ^ CRC32_POLY;
            } else {
                crc >>= 1;
            }
            j += 1;
        }
        table[i] = crc;
        i += 1;
    }
    table
}

const CRC32_TABLE: [u32; 256] = build_crc32_table();

/// Computes standard IEEE 802.3 CRC-32 checksum over `data`.
#[inline]
pub fn crc32(data: &[u8]) -> u32 {
    let mut crc = 0xFFFF_FFFFu32;
    for &byte in data {
        let idx = ((crc ^ (byte as u32)) & 0xFF) as usize;
        crc = (crc >> 8) ^ CRC32_TABLE[idx];
    }
    !crc
}

/// Computes standard 64-bit FNV-1a hash over `data`.
#[inline]
pub fn fnv1a64(data: &[u8]) -> u64 {
    let mut hash = FNV1A_64_OFFSET_BASIS;
    for &byte in data {
        hash ^= byte as u64;
        hash = hash.wrapping_mul(FNV1A_64_PRIME);
    }
    hash
}

/// Chains a previous 64-bit hash with new `data` using FNV-1a 64-bit mixing.
#[inline]
pub fn fnv1a64_chain(prev_hash: u64, data: &[u8]) -> u64 {
    let mut hash = FNV1A_64_OFFSET_BASIS;
    for &byte in &prev_hash.to_le_bytes() {
        hash ^= byte as u64;
        hash = hash.wrapping_mul(FNV1A_64_PRIME);
    }
    for &byte in data {
        hash ^= byte as u64;
        hash = hash.wrapping_mul(FNV1A_64_PRIME);
    }
    hash
}

/// Deterministic 64-bit XorShift PRNG for controlled perturbation and tie-breaking.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct XorShift64 {
    state: u64,
}

impl XorShift64 {
    /// Creates a new `XorShift64` instance, substituting a non-zero default seed if `0` is passed.
    #[inline]
    pub const fn new(seed: u64) -> Self {
        let s = if seed == 0 {
            0x9E37_79B9_7F4A_7C15
        } else {
            seed
        };
        Self { state: s }
    }

    /// Returns the internal PRNG state.
    #[inline]
    pub const fn state(&self) -> u64 {
        self.state
    }

    /// Restores PRNG from an exact state word.
    #[inline]
    pub const fn from_state(state: u64) -> Self {
        Self::new(state)
    }

    /// Generates the next pseudo-random `u64`.
    #[inline]
    pub fn next_u64(&mut self) -> u64 {
        let mut x = self.state;
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        self.state = x;
        x
    }

    /// Generates a uniform float in `[0.0, 1.0)`.
    #[inline]
    pub fn next_f32(&mut self) -> f32 {
        let bits = (self.next_u64() >> 40) as u32;
        (bits as f32) / ((1u32 << 24) as f32)
    }

    /// Generates a signed perturbation in `[-amplitude, +amplitude]`.
    #[inline]
    pub fn next_signed_f32(&mut self, amplitude: f32) -> f32 {
        (self.next_f32() * 2.0 - 1.0) * amplitude
    }
}

/// Fixed 64-entry ring buffer for continuous cycle detection across execution ticks.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CycleDetector {
    history: [u64; 64],
    write_idx: usize,
    len: usize,
    detected_cycles: u64,
}

impl Default for CycleDetector {
    fn default() -> Self {
        Self::new()
    }
}

impl CycleDetector {
    pub const CAPACITY: usize = 64;

    /// Creates an empty 64-entry `CycleDetector`.
    pub const fn new() -> Self {
        Self {
            history: [0u64; Self::CAPACITY],
            write_idx: 0,
            len: 0,
            detected_cycles: 0,
        }
    }

    /// Records a state fingerprint and returns `Some(period)` if the fingerprint
    /// matches any of the recent 64 entries.
    pub fn observe(&mut self, state_hash: u64) -> Option<usize> {
        let mut found_period = None;
        for distance in 1..=self.len {
            let idx = (self.write_idx + Self::CAPACITY - distance) % Self::CAPACITY;
            if self.history[idx] == state_hash {
                found_period = Some(distance);
                break;
            }
        }
        self.history[self.write_idx] = state_hash;
        self.write_idx = (self.write_idx + 1) % Self::CAPACITY;
        if self.len < Self::CAPACITY {
            self.len += 1;
        }
        if found_period.is_some() {
            self.detected_cycles = self.detected_cycles.saturating_add(1);
        }
        found_period
    }

    /// Returns the number of entries currently recorded (up to 64).
    pub const fn len(&self) -> usize {
        self.len
    }

    /// Returns true if no state hashes have been observed yet.
    pub const fn is_empty(&self) -> bool {
        self.len == 0
    }

    /// Returns total cycles detected since initialization or last reset.
    pub const fn detected_cycles(&self) -> u64 {
        self.detected_cycles
    }

    /// Clears the history buffer.
    pub fn reset(&mut self) {
        self.history = [0u64; Self::CAPACITY];
        self.write_idx = 0;
        self.len = 0;
        self.detected_cycles = 0;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_sha256_nist_vectors() {
        assert_eq!(
            sha256_hex(b""),
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
        );
        assert_eq!(
            sha256_hex(b"abc"),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
        let c1 = sha256_chain(
            "0000000000000000000000000000000000000000000000000000000000000000",
            b"entry_1",
        );
        let c2 = sha256_chain(&c1, b"entry_2");
        let c2_tampered = sha256_chain(&c1, b"entry_3");
        assert_eq!(c1.len(), 64);
        assert_eq!(c2.len(), 64);
        assert_ne!(c2, c2_tampered);
    }

    #[test]
    fn test_crc32_standard_check_value() {
        assert_eq!(crc32(b"123456789"), 0xCBF4_3926);
        assert_ne!(crc32(b"alpha"), crc32(b"beta"));
    }

    #[test]
    fn test_fnv1a64_and_chain() {
        let h1 = fnv1a64(b"state_a");
        let h2 = fnv1a64(b"state_b");
        assert_ne!(h1, h2);

        let c1 = fnv1a64_chain(0, b"entry_1");
        let c2 = fnv1a64_chain(c1, b"entry_2");
        let c2_tampered = fnv1a64_chain(c1, b"entry_3");
        assert_ne!(c2, c2_tampered);
    }

    #[test]
    fn test_xorshift64_determinism() {
        let mut rng_a = XorShift64::new(42);
        let mut rng_b = XorShift64::new(42);
        for _ in 0..32 {
            assert_eq!(rng_a.next_u64(), rng_b.next_u64());
        }
        let f = rng_a.next_f32();
        assert!((0.0..1.0).contains(&f));
    }

    #[test]
    fn test_cycle_detector_64_entries() {
        let mut detector = CycleDetector::new();
        assert!(detector.is_empty());
        for i in 1..=64u64 {
            assert_eq!(detector.observe(i), None);
        }
        assert_eq!(detector.len(), 64);
        // Observing 64 again immediately has period 1
        assert_eq!(detector.observe(64), Some(1));
        assert_eq!(detector.detected_cycles(), 1);
    }

    #[test]
    fn test_constant_time_eq() {
        assert!(constant_time_eq(b"", b""));
        assert!(constant_time_eq(b"lak_secret_key_01", b"lak_secret_key_01"));
        assert!(!constant_time_eq(
            b"lak_secret_key_01",
            b"lak_secret_key_02"
        ));
        assert!(!constant_time_eq(b"lak_secret_key_01", b"lak_secret"));
        assert!(!constant_time_eq(b"lak_secret", b"lak_secret_key_01"));
        assert!(!constant_time_eq(b"", b"a"));
    }

    #[test]
    fn test_redact_secrets_dlp() {
        let raw = "key=my_lak_tok_99 Authorization: Bearer secret_bearer_12345 sk-proj-abcdefghijklmnop12345 ghp_1234567890abcdef1234 stripe=sk_live_99999999 ok";
        let redacted = redact_secrets(raw, Some("my_lak_tok_99"));
        assert!(!redacted.contains("my_lak_tok_99"));
        assert!(!redacted.contains("secret_bearer_12345"));
        assert!(!redacted.contains("sk-proj-abcdefghijklmnop12345"));
        assert!(!redacted.contains("ghp_1234567890abcdef1234"));
        assert!(!redacted.contains("sk_live_99999999"));
        assert!(redacted.contains("[REDACTED]"));
        assert!(redacted.contains("ok"));
    }
}
