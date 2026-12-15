//! Integer micro-USD (`docs/cost-ledger.md` §3.1): `$1.00` is `1_000_000`.
//!
//! Every monetary value is an `i64` count of microdollars, so sums and
//! limit comparisons never drift the way binary floating point does. Human
//! input (a decimal string such as `"0.0125"`, or a finite JSON number) is
//! parsed exactly. NaN, infinity, a negative value, a malformed string and a
//! value that does not fit an `i64` of microdollars are refused. Precision
//! beyond six decimal places is rounded **up** for spend (a cost is never
//! under-reported) and **down** for limits (a cap is never raised).

use ua_core::{UaError, UaResult};

/// Microdollars in one US dollar.
pub const MICROUSD_PER_USD: i64 = 1_000_000;

/// The longest decimal string accepted. Longer input is refused before it
/// is read, whatever its value.
const MAX_DECIMAL_CHARS: usize = 64;

/// How to round a value with more than six decimal places.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Rounding {
    /// Toward the next microdollar: spend.
    Up,
    /// Toward the previous microdollar: limits and reserves.
    Down,
}

fn refuse(what: &str, input: &str, why: &str) -> UaError {
    let shown: String = input.chars().take(40).collect();
    UaError::invalid(format!("{what} {shown:?} is not a valid non-negative USD amount: {why}"))
}

/// Parse a plain decimal USD amount (`"12"`, `"0.0125"`, `"3.50"`) into
/// microdollars. No sign, exponent, separators or whitespace inside; at
/// least one digit before the point, and at least one after it when a point
/// is present.
pub fn parse_usd(input: &str, rounding: Rounding) -> UaResult<i64> {
    let what = "amount";
    let s = input.trim();
    if s.is_empty() {
        return Err(refuse(what, input, "empty"));
    }
    if s.len() > MAX_DECIMAL_CHARS {
        return Err(refuse(what, input, "too long"));
    }
    if s.starts_with('-') {
        return Err(refuse(what, input, "negative amounts are refused"));
    }
    let (whole, frac) = match s.split_once('.') {
        Some((w, f)) => (w, Some(f)),
        None => (s, None),
    };
    if whole.is_empty() || !whole.bytes().all(|b| b.is_ascii_digit()) {
        return Err(refuse(what, input, "expected digits before the decimal point"));
    }
    if let Some(f) = frac
        && (f.is_empty() || !f.bytes().all(|b| b.is_ascii_digit()))
    {
        return Err(refuse(what, input, "expected digits after the decimal point"));
    }
    let overflow = || refuse(what, input, "too large for integer microdollars");
    let mut micro: i64 = 0;
    for b in whole.bytes() {
        micro =
            micro.checked_mul(10).and_then(|m| m.checked_add(i64::from(b - b'0'))).ok_or_else(overflow)?;
    }
    micro = micro.checked_mul(MICROUSD_PER_USD).ok_or_else(overflow)?;
    let frac = frac.unwrap_or("");
    let mut place = MICROUSD_PER_USD / 10;
    for b in frac.bytes().take(6) {
        micro = micro.checked_add(i64::from(b - b'0') * place).ok_or_else(overflow)?;
        place /= 10;
    }
    let beyond = frac.bytes().skip(6).any(|b| b != b'0');
    if beyond && rounding == Rounding::Up {
        micro = micro.checked_add(1).ok_or_else(overflow)?;
    }
    Ok(micro)
}

/// [`parse_usd`] for a JSON number. The number's shortest round-trip decimal
/// form is parsed, so `0.1` is exactly `100_000`; a float artifact such as
/// `0.30000000000000004` is rounded per `rounding`. Send a decimal string for
/// an exact figure.
pub fn parse_usd_f64(v: f64, rounding: Rounding) -> UaResult<i64> {
    if !v.is_finite() {
        return Err(UaError::invalid("a USD amount must be a finite number"));
    }
    if v < 0.0 {
        return Err(UaError::invalid(format!("a USD amount must not be negative; got {v}")));
    }
    if v == 0.0 {
        return Ok(0);
    }
    parse_usd(&format!("{v}"), rounding)
}

/// `a + b`, refused instead of wrapping when the sum does not fit.
pub fn checked_sum(a: i64, b: i64) -> UaResult<i64> {
    a.checked_add(b).ok_or_else(|| {
        UaError::conflict_code("cost_overflow", "a cost or token total does not fit a 64-bit integer")
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn exact_decimals_parse_to_microdollars() {
        for (s, want) in [
            ("0", 0),
            ("1", 1_000_000),
            ("1.5", 1_500_000),
            ("0.000001", 1),
            ("12.345678", 12_345_678),
            ("0.0125", 12_500),
            ("3.50", 3_500_000),
            ("007.10", 7_100_000),
            (" 2.25 ", 2_250_000),
            ("0.0000010", 1),
        ] {
            assert_eq!(parse_usd(s, Rounding::Up).unwrap(), want, "{s}");
            assert_eq!(parse_usd(s, Rounding::Down).unwrap(), want, "{s}");
        }
    }

    #[test]
    fn more_than_six_decimals_round_up_on_spend_and_down_on_limits() {
        assert_eq!(parse_usd("0.0000001", Rounding::Up).unwrap(), 1);
        assert_eq!(parse_usd("0.0000001", Rounding::Down).unwrap(), 0);
        assert_eq!(parse_usd("1.2345671", Rounding::Up).unwrap(), 1_234_568);
        assert_eq!(parse_usd("1.2345679", Rounding::Down).unwrap(), 1_234_567);
        // Trailing zeros past the sixth place are not precision.
        assert_eq!(parse_usd("1.234567000", Rounding::Up).unwrap(), 1_234_567);
    }

    #[test]
    fn malformed_negative_and_overflowing_amounts_are_refused() {
        for s in [
            "", " ", "-1", "-0.5", "+1", "1e3", "1E-7", "1,000", "1.", ".5", "1.2.3", "NaN", "inf", "0x10",
            "1 000", "$1",
        ] {
            assert!(parse_usd(s, Rounding::Up).is_err(), "{s:?} should be refused");
        }
        // i64::MAX microdollars is 9_223_372_036_854.775807 USD.
        assert_eq!(parse_usd("9223372036854.775807", Rounding::Up).unwrap(), i64::MAX);
        assert!(parse_usd("9223372036854.775808", Rounding::Up).is_err());
        assert!(parse_usd("9223372036854.7758071", Rounding::Up).is_err(), "rounding up overflows");
        assert_eq!(parse_usd("9223372036854.7758071", Rounding::Down).unwrap(), i64::MAX);
        assert!(parse_usd("10000000000000", Rounding::Up).is_err());
        assert!(parse_usd(&"9".repeat(65), Rounding::Up).is_err());
    }

    #[test]
    fn json_numbers_parse_by_their_shortest_decimal_form() {
        assert_eq!(parse_usd_f64(0.1, Rounding::Up).unwrap(), 100_000);
        assert_eq!(parse_usd_f64(2.0, Rounding::Up).unwrap(), 2_000_000);
        assert_eq!(parse_usd_f64(0.0, Rounding::Up).unwrap(), 0);
        assert_eq!(parse_usd_f64(-0.0, Rounding::Up).unwrap(), 0);
        assert_eq!(parse_usd_f64(1e-7, Rounding::Up).unwrap(), 1);
        // 0.1 + 0.2 is 0.30000000000000004 in binary floating point.
        assert_eq!(parse_usd_f64(0.1 + 0.2, Rounding::Up).unwrap(), 300_001);
        assert_eq!(parse_usd_f64(0.1 + 0.2, Rounding::Down).unwrap(), 300_000);
        for bad in [f64::NAN, f64::INFINITY, f64::NEG_INFINITY, -0.01, 1e13, f64::MAX] {
            assert!(parse_usd_f64(bad, Rounding::Up).is_err(), "{bad}");
        }
    }

    #[test]
    fn sums_are_checked() {
        assert_eq!(checked_sum(1, 2).unwrap(), 3);
        let e = checked_sum(i64::MAX, 1).unwrap_err();
        assert_eq!(e.reason_code(), Some("cost_overflow"));
    }
}
