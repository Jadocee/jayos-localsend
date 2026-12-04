//! SHA-256, FIPS 180-4.
//!
//! WHY THIS IS HERE AND NOT `sha2`
//!
//! The workspace declares `sha2`, but only for the crates that listed it --
//! jayos-net does not, and its manifest is not this file's to change while other
//! ports are being written into the same crate. The algorithm is a page of
//! arithmetic with published test vectors, so writing it costs less than the
//! coordination does.
//!
//! LocalSend needs it twice: for the device fingerprint, which the protocol
//! wants stable across restarts, and for the optional per-file checksum a
//! sender can offer so the receiver can reject a corrupted transfer with 422.
//! Neither is a secret -- this hashes public bytes -- so the only property
//! that matters is that it agrees with every other implementation, which the
//! vectors below check.

/// The first thirty-two bits of the fractional parts of the cube roots of the
/// first sixty-four primes (FIPS 180-4 §4.2.2).
const K: [u32; 64] = [
    0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
    0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
    0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
    0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
    0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
    0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
    0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
    0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
];

/// The fractional parts of the square roots of the first eight primes.
const H0: [u32; 8] = [
    0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19,
];

/// An incremental SHA-256.
///
/// Incremental rather than one-shot because the thing being hashed is a file
/// arriving over a socket: it is fed a chunk at a time, and a multi-gigabyte
/// transfer must never be held in memory just to be hashed.
#[derive(Debug, Clone)]
pub struct Sha256 {
    state: [u32; 8],
    /// Bytes not yet part of a full 64-byte block.
    block: [u8; 64],
    used: usize,
    /// Total message length in BITS, which is what the padding encodes.
    bits: u64,
}

impl Default for Sha256 {
    fn default() -> Self {
        Self::new()
    }
}

impl Sha256 {
    pub fn new() -> Self {
        Sha256 { state: H0, block: [0; 64], used: 0, bits: 0 }
    }

    /// Hash more of the message.
    pub fn update(&mut self, mut data: &[u8]) {
        self.bits = self.bits.wrapping_add((data.len() as u64).wrapping_mul(8));

        // Finish the partial block first, if there is one.
        if self.used > 0 {
            let want = (64 - self.used).min(data.len());
            self.block[self.used..self.used + want].copy_from_slice(&data[..want]);
            self.used += want;
            data = &data[want..];
            if self.used == 64 {
                let block = self.block;
                self.compress(&block);
                self.used = 0;
            }
        }

        // Whole blocks straight out of the caller's buffer, without copying.
        while data.len() >= 64 {
            let (head, tail) = data.split_at(64);
            let mut block = [0u8; 64];
            block.copy_from_slice(head);
            self.compress(&block);
            data = tail;
        }

        if !data.is_empty() {
            self.block[..data.len()].copy_from_slice(data);
            self.used = data.len();
        }
    }

    /// The digest, as raw bytes.
    pub fn finish(mut self) -> [u8; 32] {
        // §5.1.1: a 0x80 byte, zeroes, then the length in bits as big-endian
        // u64, padded so the total is a multiple of 64 bytes.
        let bits = self.bits;
        self.update_raw(&[0x80]);
        while self.used != 56 {
            self.update_raw(&[0x00]);
        }
        self.update_raw(&bits.to_be_bytes());

        let mut out = [0u8; 32];
        for (chunk, word) in out.as_chunks_mut::<4>().0.iter_mut().zip(self.state.iter()) {
            chunk.copy_from_slice(&word.to_be_bytes());
        }
        out
    }

    /// The digest as lowercase hex, which is the form the protocol carries.
    pub fn hex(self) -> String {
        let mut text = String::with_capacity(64);
        for byte in self.finish() {
            // Two hex digits, no allocation per byte.
            text.push(char::from_digit((byte >> 4) as u32, 16).unwrap_or('0'));
            text.push(char::from_digit((byte & 0x0f) as u32, 16).unwrap_or('0'));
        }
        text
    }

    /// One-shot: the hex digest of a complete message.
    pub fn hex_of(data: &[u8]) -> String {
        let mut hasher = Sha256::new();
        hasher.update(data);
        hasher.hex()
    }

    /// Feed padding bytes without counting them into the length.
    fn update_raw(&mut self, data: &[u8]) {
        let saved = self.bits;
        self.update(data);
        self.bits = saved;
    }

    fn compress(&mut self, block: &[u8; 64]) {
        let mut w = [0u32; 64];
        for (i, word) in w.iter_mut().take(16).enumerate() {
            let b = &block[i * 4..i * 4 + 4];
            *word = u32::from_be_bytes([b[0], b[1], b[2], b[3]]);
        }
        for i in 16..64 {
            let s0 = w[i - 15].rotate_right(7) ^ w[i - 15].rotate_right(18) ^ (w[i - 15] >> 3);
            let s1 = w[i - 2].rotate_right(17) ^ w[i - 2].rotate_right(19) ^ (w[i - 2] >> 10);
            w[i] = w[i - 16].wrapping_add(s0).wrapping_add(w[i - 7]).wrapping_add(s1);
        }

        let [mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut h] = self.state;

        for i in 0..64 {
            let s1 = e.rotate_right(6) ^ e.rotate_right(11) ^ e.rotate_right(25);
            let ch = (e & f) ^ ((!e) & g);
            let t1 = h.wrapping_add(s1).wrapping_add(ch).wrapping_add(K[i]).wrapping_add(w[i]);
            let s0 = a.rotate_right(2) ^ a.rotate_right(13) ^ a.rotate_right(22);
            let maj = (a & b) ^ (a & c) ^ (b & c);
            let t2 = s0.wrapping_add(maj);

            h = g;
            g = f;
            f = e;
            e = d.wrapping_add(t1);
            d = c;
            c = b;
            b = a;
            a = t1.wrapping_add(t2);
        }

        for (slot, value) in self.state.iter_mut().zip([a, b, c, d, e, f, g, h]) {
            *slot = slot.wrapping_add(value);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    // The vectors from FIPS 180-4 B.1 and B.2, plus the empty message, which
    // is the one an implementation with an off-by-one in the padding gets
    // wrong.
    #[test]
    fn matches_the_published_vectors() {
        assert_eq!(
            Sha256::hex_of(b""),
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
        );
        assert_eq!(
            Sha256::hex_of(b"abc"),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
        assert_eq!(
            Sha256::hex_of(b"abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq"),
            "248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1"
        );
    }

    /// A message that straddles the 55/56/64-byte boundaries, where the length
    /// field forces an extra block.
    #[test]
    fn padding_boundaries() {
        for len in [54usize, 55, 56, 63, 64, 65, 119, 120, 128] {
            let data = vec![b'a'; len];
            let one_shot = Sha256::hex_of(&data);

            let mut split = Sha256::new();
            split.update(&data[..len / 2]);
            split.update(&data[len / 2..]);
            assert_eq!(one_shot, split.hex(), "length {len} hashed differently in two writes");
        }
        assert_eq!(
            Sha256::hex_of(&[b'a'; 64]),
            "ffe054fe7ae0cb6dc65c3af9b61d5209f439851db43d0ba5997337df154668eb"
        );
    }

    /// Fed the way the transfer feeds it: many writes of unequal size.
    #[test]
    fn chunked_updates_match_one_shot() {
        let data: Vec<u8> = (0..5000u32).map(|i| (i % 251) as u8).collect();
        let expected = Sha256::hex_of(&data);

        let mut hasher = Sha256::new();
        let mut offset = 0;
        for step in [1usize, 63, 64, 65, 200, 1, 4096, 0] {
            let end = (offset + step).min(data.len());
            hasher.update(&data[offset..end]);
            offset = end;
        }
        hasher.update(&data[offset..]);
        assert_eq!(hasher.hex(), expected);
    }

    #[test]
    fn a_million_a_s() {
        let mut hasher = Sha256::new();
        for _ in 0..1000 {
            hasher.update(&[b'a'; 1000]);
        }
        assert_eq!(
            hasher.hex(),
            "cdc76e5c9914fb9281a1c7e284d73e67f1809a48a497200e046d39ccc7112cd0"
        );
    }
}
