//! Adler-32 (the DEX header checksum) and CRC-32 (ZIP entries).
//!
//! Adler-32 is RFC 1950, section 8.2; CRC-32 is the reflected polynomial
//! `0xEDB88320` of ZIP (APPNOTE.TXT 4.4.7) and zlib. Both work incrementally
//! so a caller can hash a range that arrives in pieces (inflate output). The
//! sums are zlib-rs's (`adler32`, `crc32`), the implementation the inflater
//! already links, with its vectorised paths chosen at run time.

/// Incremental Adler-32.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Adler32 {
    /// The checksum of what was added.
    value: u32,
}

impl Default for Adler32 {
    /// Returns the state of an empty input.
    fn default() -> Self {
        Adler32 { value: 1 }
    }
}

impl Adler32 {
    /// Adds `data` to the checksum.
    pub fn update(&mut self, data: &[u8]) {
        self.value = zlib_rs::adler32::adler32(self.value, data);
    }

    /// Returns the checksum of everything added.
    pub fn finish(&self) -> u32 {
        self.value
    }
}

/// Returns the Adler-32 checksum of `data`.
pub fn adler32(data: &[u8]) -> u32 {
    let mut h = Adler32::default();
    h.update(data);
    h.finish()
}

/// Incremental CRC-32.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct Crc32 {
    /// The checksum of what was added (0 for nothing).
    value: u32,
}

impl Crc32 {
    /// Adds `data` to the checksum.
    pub fn update(&mut self, data: &[u8]) {
        self.value = zlib_rs::crc32::crc32(self.value, data);
    }

    /// Returns the checksum of everything added.
    pub fn finish(&self) -> u32 {
        self.value
    }
}

/// Returns the CRC-32 of `data` (for tests; readers hash in pieces with [`Crc32`]).
#[cfg(test)]
pub fn crc32(data: &[u8]) -> u32 {
    let mut h = Crc32::default();
    h.update(data);
    h.finish()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn adler32_known_vectors() {
        // RFC 1950 defines the empty value as 1; "Wikipedia" is the example of
        // the Adler-32 article, 0x11E60398.
        assert_eq!(adler32(b""), 1);
        assert_eq!(adler32(b"a"), 0x0062_0062);
        assert_eq!(adler32(b"abc"), 0x024d_0127);
        assert_eq!(adler32(b"Wikipedia"), 0x11e6_0398);
    }

    #[test]
    fn adler32_long_input_reduces_correctly() {
        // All 0xff bytes is the worst case for the deferred reduction. The
        // oracle reduces after every byte.
        let data = vec![0xff_u8; 5_552 * 3 + 17];
        let (mut a, mut b) = (1_u64, 0_u64);
        for &x in &data {
            a = (a + u64::from(x)) % 65_521;
            b = (b + a) % 65_521;
        }
        assert_eq!(adler32(&data), ((b << 16) | a) as u32);
    }

    #[test]
    fn adler32_incremental_equals_one_shot() {
        let data: Vec<u8> = (0..20_000_u32).map(|i| (i * 7 + 3) as u8).collect();
        let mut h = Adler32::default();
        for part in data.chunks(777) {
            h.update(part);
        }
        assert_eq!(h.finish(), adler32(&data));
    }

    #[test]
    fn crc32_known_vectors() {
        // The CRC-32 check value of "123456789" is 0xCBF43926 (the standard
        // catalogue value of CRC-32/ISO-HDLC, the variant of ZIP and zlib).
        assert_eq!(crc32(b""), 0);
        assert_eq!(crc32(b"123456789"), 0xcbf4_3926);
        assert_eq!(
            crc32(b"The quick brown fox jumps over the lazy dog"),
            0x414f_a339
        );
    }

    #[test]
    fn crc32_equals_the_bitwise_definition() {
        // The oracle: the reflected polynomial applied bit by bit, on inputs
        // long enough for the vectorised paths (and their tails).
        let reference = |data: &[u8]| {
            let mut c = !0_u32;
            for &b in data {
                c ^= u32::from(b);
                for _ in 0..8 {
                    c = if c & 1 != 0 {
                        (c >> 1) ^ 0xedb8_8320
                    } else {
                        c >> 1
                    };
                }
            }
            !c
        };
        for len in [0, 1, 15, 16, 63, 64, 65, 255, 4096, 100_003] {
            let data: Vec<u8> = (0..len as u32)
                .map(|i| (i.wrapping_mul(2_654_435_761) >> 13) as u8)
                .collect();
            assert_eq!(crc32(&data), reference(&data), "{len}");
        }
    }

    #[test]
    fn crc32_incremental_equals_one_shot() {
        let data: Vec<u8> = (0..5000_u32).map(|i| (i ^ (i >> 3)) as u8).collect();
        let mut h = Crc32::default();
        for part in data.chunks(333) {
            h.update(part);
        }
        assert_eq!(h.finish(), crc32(&data));
    }

    #[test]
    fn adler32_of_the_hello_dex_equals_its_header() {
        // The DEX checksum covers everything after the checksum field. The
        // stored value (0x6f39b496) is the one dexdump prints in
        // tests/samples/hello/classes.dex.dexdump.txt.
        let dex = std::fs::read(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/tests/samples/hello/classes.dex"
        ))
        .unwrap();
        assert_eq!(adler32(&dex[12..]), 0x6f39_b496);
    }
}
