//! DEFLATE decompression into a caller buffer, bounded.
//!
//! ZIP entries of method 8 hold a raw DEFLATE stream (RFC 1951, no zlib
//! header); ART profiles hold zlib streams (RFC 1950). The output goes into
//! a `Vec<u8>` the caller owns, bounded by the smaller of
//! [`Limits::inflate_bytes`](crate::limits::Limits::inflate_bytes) and
//! [`Limits::inflate_ratio`](crate::limits::Limits::inflate_ratio) times the
//! compressed size, so a decompression bomb ends in an error rather than in
//! memory exhaustion. The decoder is `flate2` over `zlib-rs`.

use flate2::{Decompress, FlushDecompress, Status};

use crate::{
    error::{Error, Result},
    limits::Limits,
};

/// The most bytes added to the output per decoder call.
const CHUNK: usize = 64 * 1024;

/// Returns the most bytes `limits` allow from `compressed` input bytes.
pub fn output_bound(compressed: usize, limits: &Limits) -> usize {
    let by_ratio = (compressed as u64).saturating_mul(u64::from(limits.inflate_ratio));
    usize::try_from(limits.inflate_bytes.min(by_ratio)).unwrap_or(usize::MAX)
}

/// Inflates the raw DEFLATE stream `input` into `out` (cleared first), at
/// most `max_out` bytes, and returns how much of `input` the stream used.
///
/// # Errors
///
/// [`Error::Decompress`] naming `what` at `offset` if the stream is invalid
/// or ends before its final block; [`Error::LimitExceeded`] if the output
/// passes `max_out`.
pub fn inflate(
    input: &[u8],
    out: &mut Vec<u8>,
    max_out: usize,
    what: &'static str,
    offset: usize,
) -> Result<usize> {
    out.clear();
    run(input, out, max_out, false, what, offset)
}

/// Inflates the zlib stream `input` (RFC 1950: a DEFLATE stream with a
/// two-byte header and an Adler-32 trailer) onto the end of `out`, at most
/// `max_out` bytes more, and returns how much of `input` the stream used.
///
/// # Errors
///
/// As [`inflate`].
pub fn inflate_zlib_onto(
    input: &[u8],
    out: &mut Vec<u8>,
    max_out: usize,
    what: &'static str,
    offset: usize,
) -> Result<usize> {
    run(input, out, max_out, true, what, offset)
}

/// Inflates `input` onto the end of `out`, at most `max_out` bytes more.
fn run(
    input: &[u8],
    out: &mut Vec<u8>,
    max_out: usize,
    zlib: bool,
    what: &'static str,
    offset: usize,
) -> Result<usize> {
    let base = out.len();
    let mut z = Decompress::new(zlib);
    let bad = Error::Decompress { what, offset };
    loop {
        let consumed = usize::try_from(z.total_in()).map_err(|_| bad)?;
        let rest = input.get(consumed..).ok_or(bad)?;
        if out.len().saturating_sub(base) >= max_out {
            // Full: only the end of the stream may follow.
            let mut probe = [0_u8; 1];
            let before = z.total_out();
            // More output past the bound is the limit; a stream that ends
            // without its final block, or does not decode, is bad input.
            return match z.decompress(rest, &mut probe, FlushDecompress::Finish) {
                Ok(Status::StreamEnd) if z.total_out() == before => {
                    usize::try_from(z.total_in()).map_err(|_| bad)
                }
                Ok(_) if z.total_out() > before => Err(Error::LimitExceeded {
                    what: "inflate_bytes",
                    limit: max_out as u64,
                }),
                _ => Err(bad),
            };
        }
        let room = CHUNK.min(max_out.saturating_sub(out.len().saturating_sub(base)));
        // Exactly `room` bytes of output: a vector's spare capacity can be
        // larger, and filling it would pass the bound.
        let start = out.len();
        out.resize(start.saturating_add(room), 0);
        let before_out = z.total_out();
        let before_in = z.total_in();
        let decoded = z.decompress(
            rest,
            out.get_mut(start..).unwrap_or(&mut []),
            FlushDecompress::None,
        );
        let produced = usize::try_from(z.total_out().saturating_sub(before_out)).unwrap_or(0);
        out.truncate(start.saturating_add(produced));
        let status = decoded.map_err(|_| bad)?;
        match status {
            Status::StreamEnd => return usize::try_from(z.total_in()).map_err(|_| bad),
            Status::Ok | Status::BufError => {
                if z.total_out() == before_out && z.total_in() == before_in {
                    // No progress: the input ended inside the stream.
                    return Err(bad);
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use std::io::Write;

    use flate2::{Compression, write::DeflateEncoder};

    use super::*;

    fn deflate(data: &[u8]) -> Vec<u8> {
        let mut e = DeflateEncoder::new(Vec::new(), Compression::default());
        e.write_all(data).unwrap();
        e.finish().unwrap()
    }

    #[test]
    fn round_trips_and_reports_used_input() {
        let data: Vec<u8> = (0..200_000_u32).map(|i| (i % 251) as u8).collect();
        let mut z = deflate(&data);
        let len = z.len();
        z.extend_from_slice(b"trailing");
        let mut out = Vec::new();
        let used = inflate(&z, &mut out, usize::MAX, "t", 0).unwrap();
        assert_eq!(out, data);
        assert_eq!(used, len);
    }

    #[test]
    fn bounds_and_errors() {
        let data = vec![0_u8; 100_000];
        let z = deflate(&data);
        let mut out = Vec::new();
        assert_eq!(
            inflate(&z, &mut out, 1000, "t", 0).unwrap_err(),
            Error::LimitExceeded {
                what: "inflate_bytes",
                limit: 1000
            }
        );
        // Exactly the size fits.
        assert!(inflate(&z, &mut out, 100_000, "t", 0).is_ok());
        assert_eq!(out.len(), 100_000);
        // Truncated and invalid streams.
        assert!(matches!(
            inflate(&z[..z.len() / 2], &mut out, usize::MAX, "t", 5),
            Err(Error::Decompress { offset: 5, .. })
        ));
        assert!(inflate(&[0xff, 0xff, 0xff], &mut out, usize::MAX, "t", 0).is_err());
        assert!(inflate(&[], &mut out, usize::MAX, "t", 0).is_err());
        let limits = Limits::NONE.with_inflate_ratio(10).with_inflate_bytes(500);
        assert_eq!(output_bound(1000, &limits), 500);
        assert_eq!(output_bound(20, &limits), 200);
    }

    #[test]
    fn zlib_streams_append_with_their_own_bound() {
        let zlib = |data: &[u8]| {
            let mut e = flate2::write::ZlibEncoder::new(Vec::new(), Compression::default());
            e.write_all(data).unwrap();
            e.finish().unwrap()
        };
        let first = vec![1_u8; 1000];
        let second = vec![2_u8; 10];
        let mut out = Vec::new();
        inflate_zlib_onto(&zlib(&first), &mut out, 1000, "t", 0).unwrap();
        // The second stream's bound counts its own bytes only.
        inflate_zlib_onto(&zlib(&second), &mut out, 10, "t", 0).unwrap();
        assert_eq!(out.len(), 1010);
        assert_eq!(&out[1000..], &second[..]);
        assert!(inflate_zlib_onto(&zlib(&second), &mut out, 9, "t", 0).is_err());
    }

    #[test]
    fn a_reused_buffer_does_not_widen_the_bound() {
        let data = vec![7_u8; 5000];
        let z = deflate(&data);
        let mut out = Vec::with_capacity(1 << 20);
        assert!(inflate(&z, &mut out, 4096, "t", 0).is_err());
        assert!(out.len() <= 4096);
    }

    #[test]
    fn input_that_ends_is_bad_input_not_the_limit() {
        // No input at all, with a bound of zero.
        let mut out = Vec::new();
        assert!(matches!(
            inflate(&[], &mut out, 0, "t", 7),
            Err(Error::Decompress { offset: 7, .. })
        ));
        // A stream cut short exactly at the bound.
        let data = vec![9_u8; 3000];
        let z = deflate(&data);
        let mut out = Vec::new();
        let cut = &z[..z.len() - 3];
        let produced = inflate(cut, &mut out, 1 << 20, "t", 0);
        assert!(matches!(produced, Err(Error::Decompress { .. })));
        // Output past the bound is the limit.
        let mut out = Vec::new();
        assert!(matches!(
            inflate(&z, &mut out, 100, "t", 0),
            Err(Error::LimitExceeded { .. })
        ));
    }
}
