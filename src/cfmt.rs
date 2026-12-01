//! Floating-point text as C's `printf` writes it (`%f`, `%e`, `%g`,
//! `%.0f`), for output that matches tools written in C and C++.
//!
//! Every value is formatted from its exact binary value and rounded to
//! nearest with ties to even, as glibc does; Rust's formatting rounds the
//! same way, so only the layout differs and is rewritten here: the exponent
//! is signed with at least two digits, `%g` drops trailing zeros, and
//! infinities and NaN are `inf`, `-inf`, `nan` and `-nan`. Nothing is
//! allocated: Rust's text goes through a fixed buffer on the stack.

use core::{
    fmt::{self, Write},
    str::from_utf8,
};

/// Text written into a fixed buffer; a write past its end fails.
pub struct Stack {
    /// The bytes.
    buf: [u8; 64],
    /// Bytes used.
    len: usize,
}

impl Stack {
    /// Returns an empty buffer.
    pub fn new() -> Self {
        Stack {
            buf: [0; 64],
            len: 0,
        }
    }

    /// Returns the text written.
    pub fn as_str(&self) -> &str {
        self.buf
            .get(..self.len)
            .and_then(|b| from_utf8(b).ok())
            .unwrap_or("")
    }
}

impl Stack {
    /// Returns whether nothing was written.
    pub fn is_empty(&self) -> bool {
        self.len == 0
    }
}

impl Default for Stack {
    fn default() -> Self {
        Self::new()
    }
}

impl Write for Stack {
    fn write_str(&mut self, s: &str) -> fmt::Result {
        let end = self.len.checked_add(s.len()).ok_or(fmt::Error)?;
        let slot = self.buf.get_mut(self.len..end).ok_or(fmt::Error)?;
        slot.copy_from_slice(s.as_bytes());
        self.len = end;
        Ok(())
    }
}

/// Writes `inf`, `-inf`, `nan` or `-nan` for a value that is not finite and
/// returns whether it did.
fn special(out: &mut impl Write, v: f64) -> Result<bool, fmt::Error> {
    if v.is_finite() {
        return Ok(false);
    }
    let sign = if v.is_sign_negative() { "-" } else { "" };
    let word = if v.is_nan() { "nan" } else { "inf" };
    write!(out, "{sign}{word}")?;
    Ok(true)
}

/// Writes `v` as `%.{prec}f`.
///
/// # Errors
///
/// The errors of `out`.
pub fn write_f(out: &mut impl Write, v: f64, prec: usize) -> fmt::Result {
    if special(out, v)? {
        return Ok(());
    }
    write!(out, "{v:.prec$}")
}

/// Writes `v` in Rust's `{:.prec$e}` form into a stack buffer: the
/// mantissa, `e`, and the exponent unpadded.
///
/// # Errors
///
/// [`fmt::Error`] past 64 bytes (a precision above 40).
fn exp_text(v: f64, prec: usize) -> Result<Stack, fmt::Error> {
    let mut text = Stack::new();
    write!(text, "{v:.prec$e}")?;
    Ok(text)
}

/// Splits Rust's exponent form into its mantissa and its exponent.
fn exp_parts(text: &str) -> (&str, i32) {
    match text.split_once('e') {
        Some((mantissa, exp)) => (mantissa, exp.parse().unwrap_or(0)),
        None => (text, 0),
    }
}

/// Writes a mantissa and an exponent as C does: `e`, a sign, at least two
/// digits.
fn write_exp(out: &mut impl Write, mantissa: &str, exp: i32) -> fmt::Result {
    let sign = if exp < 0 { '-' } else { '+' };
    write!(out, "{mantissa}e{sign}{:02}", exp.unsigned_abs())
}

/// Writes `v` as `%.{prec}e`.
///
/// # Errors
///
/// The errors of `out`.
pub fn write_e(out: &mut impl Write, v: f64, prec: usize) -> fmt::Result {
    if special(out, v)? {
        return Ok(());
    }
    let text = exp_text(v, prec)?;
    let (mantissa, exp) = exp_parts(text.as_str());
    write_exp(out, mantissa, exp)
}

/// Removes trailing zeros after a decimal point, and the point if nothing
/// follows it.
fn trim_zeros(s: &str) -> &str {
    if s.contains('.') {
        s.trim_end_matches('0').trim_end_matches('.')
    } else {
        s
    }
}

/// Writes `v` as `%.{prec}g`: `%e` style when the exponent after rounding to
/// `prec` significant digits is below -4 or not below `prec`, else `%f`
/// style; trailing zeros removed.
///
/// # Errors
///
/// The errors of `out`.
pub fn write_g(out: &mut impl Write, v: f64, prec: usize) -> fmt::Result {
    if special(out, v)? {
        return Ok(());
    }
    let p = prec.max(1);
    let text = exp_text(v, p.saturating_sub(1))?;
    let (mantissa, exp) = if v == 0.0 {
        ("", 0)
    } else {
        exp_parts(text.as_str())
    };
    let p_i = i32::try_from(p).unwrap_or(i32::MAX);
    if exp < -4 || exp >= p_i {
        return write_exp(out, trim_zeros(mantissa), exp);
    }
    // Below 10^p the fixed form is at most p digits, a sign and a point.
    let decimals = usize::try_from(p_i.saturating_sub(1).saturating_sub(exp)).unwrap_or(0);
    let mut fixed = Stack::new();
    write!(fixed, "{v:.decimals$}")?;
    out.write_str(trim_zeros(fixed.as_str()))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn f(v: f64, p: usize) -> String {
        let mut s = String::new();
        write_f(&mut s, v, p).unwrap();
        s
    }

    fn e(v: f64, p: usize) -> String {
        let mut s = String::new();
        write_e(&mut s, v, p).unwrap();
        s
    }

    fn g(v: f64) -> String {
        let mut s = String::new();
        write_g(&mut s, v, 6).unwrap();
        s
    }

    // Expected strings are glibc's `printf` output for the same values.
    #[test]
    fn fixed() {
        assert_eq!(f(16.0, 6), "16.000000");
        assert_eq!(f(-0.0, 6), "-0.000000");
        assert_eq!(f(0.5, 0), "0");
        assert_eq!(f(1.5, 0), "2");
        assert_eq!(f(2.5, 0), "2");
        assert_eq!(f(0.125, 2), "0.12");
        assert_eq!(f(1099511627776.0, 0), "1099511627776");
        assert_eq!(f(f64::from(0.1_f32), 6), "0.100000");
        assert_eq!(f(f64::INFINITY, 6), "inf");
        assert_eq!(f(f64::NAN, 6), "nan");
        assert_eq!(f(-f64::NAN, 6), "-nan");
    }

    #[test]
    fn exponent() {
        assert_eq!(e(1.0995116e22, 6), "1.099512e+22");
        assert_eq!(e(1e-11, 6), "1.000000e-11");
        assert_eq!(e(0.0, 6), "0.000000e+00");
        assert_eq!(e(-0.0, 6), "-0.000000e+00");
        assert_eq!(e(1e100, 6), "1.000000e+100");
        assert_eq!(e(f64::NEG_INFINITY, 6), "-inf");
    }

    #[test]
    fn general() {
        assert_eq!(g(0.0), "0");
        assert_eq!(g(-0.0), "-0");
        assert_eq!(g(1.5), "1.5");
        assert_eq!(g(100000.0), "100000");
        assert_eq!(g(1000000.0), "1e+06");
        assert_eq!(g(999999.5), "1e+06");
        assert_eq!(g(0.0001), "0.0001");
        assert_eq!(g(0.00001), "1e-05");
        assert_eq!(g(123.456789), "123.457");
        assert_eq!(g(f64::from(0.1_f32)), "0.1");
        assert_eq!(g(f64::from(3.4028235e38_f32)), "3.40282e+38");
        assert_eq!(g(-2.5e-7), "-2.5e-07");
        assert_eq!(g(f64::NAN), "nan");
    }
}
