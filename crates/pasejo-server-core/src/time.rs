// SPDX-FileCopyrightText: The pasejo Authors
// SPDX-License-Identifier: AGPL-3.0-or-later

use pasejo_protocol::Millis;

/// Formats a Unix time in milliseconds as an RFC 3339 UTC timestamp.
#[must_use]
pub fn rfc3339(millis: Millis) -> String {
    let seconds = millis / 1_000;
    let days = i64::try_from(seconds / 86_400).unwrap_or(0);
    let remainder = seconds % 86_400;
    let (year, month, day) = civil_from_days(days);
    format!(
        "{year:04}-{month:02}-{day:02}T{:02}:{:02}:{:02}.{:03}Z",
        remainder / 3_600,
        remainder % 3_600 / 60,
        remainder % 60,
        millis % 1_000
    )
}

/// Parses an RFC 3339 timestamp into microseconds since the Unix epoch.
///
/// Fractions finer than a microsecond are cut off, as in
/// `2024-04-12T10:18:49.621022999Z`; times before the epoch and malformed
/// text answer `None`.
#[must_use]
pub fn parse_rfc3339_micros(text: &str) -> Option<u64> {
    let bytes = text.as_bytes();
    if bytes.len() < 20
        || bytes[4] != b'-'
        || bytes[7] != b'-'
        || !matches!(bytes[10], b'T' | b't')
        || bytes[13] != b':'
        || bytes[16] != b':'
    {
        return None;
    }
    let year = digits(text.get(0..4)?)?;
    let month = digits(text.get(5..7)?)?;
    let day = digits(text.get(8..10)?)?;
    let hour = digits(text.get(11..13)?)?;
    let minute = digits(text.get(14..16)?)?;
    let second = digits(text.get(17..19)?)?;
    if !(1..=12).contains(&month)
        || day < 1
        || day > days_in_month(year, month)
        || hour > 23
        || minute > 59
        || second > 60
    {
        return None;
    }
    let mut rest = text.get(19..)?;
    let mut micros = 0;
    if let Some(fraction) = rest.strip_prefix('.') {
        let length = fraction.bytes().take_while(u8::is_ascii_digit).count();
        if length == 0 {
            return None;
        }
        let kept = &fraction[..length.min(6)];
        micros = digits(kept)? * 10_i64.pow(u32::try_from(6 - kept.len()).ok()?);
        rest = &fraction[length..];
    }
    let offset = match rest {
        "Z" | "z" => 0,
        _ => {
            let sign = match rest.as_bytes().first()? {
                b'+' => 1,
                b'-' => -1,
                _ => return None,
            };
            if rest.len() != 6 || rest.as_bytes()[3] != b':' {
                return None;
            }
            let hours = digits(&rest[1..3])?;
            let minutes = digits(&rest[4..6])?;
            if hours > 23 || minutes > 59 {
                return None;
            }
            sign * (hours * 3_600 + minutes * 60)
        }
    };
    let seconds =
        days_from_civil(year, month, day) * 86_400 + hour * 3_600 + minute * 60 + second - offset;
    u64::try_from(seconds.checked_mul(1_000_000)?.checked_add(micros)?).ok()
}

/// Unsigned decimal digits, and nothing else.
fn digits(text: &str) -> Option<i64> {
    if text.is_empty() || !text.bytes().all(|byte| byte.is_ascii_digit()) {
        return None;
    }
    text.parse().ok()
}

const fn days_in_month(year: i64, month: i64) -> i64 {
    match month {
        2 if year % 4 == 0 && (year % 100 != 0 || year % 400 == 0) => 29,
        2 => 28,
        4 | 6 | 9 | 11 => 30,
        _ => 31,
    }
}

/// Howard Hinnant's days-from-civil algorithm, the inverse of
/// [`civil_from_days`].
const fn days_from_civil(year: i64, month: i64, day: i64) -> i64 {
    let year = if month <= 2 { year - 1 } else { year };
    let era = year.div_euclid(400);
    let yoe = year.rem_euclid(400);
    let mp = if month > 2 { month - 3 } else { month + 9 };
    let doy = (153 * mp + 2) / 5 + day - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146_097 + doe - 719_468
}

/// Howard Hinnant's days-to-civil algorithm for the proleptic Gregorian
/// calendar.
const fn civil_from_days(days: i64) -> (i64, i64, i64) {
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = doy - (153 * mp + 2) / 5 + 1;
    let month = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = yoe + era * 400 + if month <= 2 { 1 } else { 0 };
    (year, month, day)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn timestamps_format_as_rfc_3339() {
        assert_eq!(rfc3339(0), "1970-01-01T00:00:00.000Z");
        assert_eq!(rfc3339(951_782_400_123), "2000-02-29T00:00:00.123Z");
        assert_eq!(rfc3339(1_763_251_200_000), "2025-11-16T00:00:00.000Z");
        assert_eq!(rfc3339(4_102_444_799_999), "2099-12-31T23:59:59.999Z");
    }

    #[test]
    fn rfc_3339_timestamps_parse_to_microseconds() {
        assert_eq!(parse_rfc3339_micros("1970-01-01T00:00:00Z"), Some(0));
        assert_eq!(
            parse_rfc3339_micros("2024-04-12T10:18:49.621022Z"),
            Some(1_712_917_129_621_022)
        );
        assert_eq!(
            parse_rfc3339_micros("2000-02-29T00:00:00.123Z"),
            Some(951_782_400_123_000)
        );
        assert_eq!(
            parse_rfc3339_micros("2024-04-12T12:18:49.621022999+02:00"),
            parse_rfc3339_micros("2024-04-12T10:18:49.621022Z")
        );
        assert_eq!(
            parse_rfc3339_micros("2024-04-12T05:18:49.5-05:00"),
            Some(1_712_917_129_500_000)
        );
        for millis in [0, 951_782_400_123, 1_763_251_200_000, 4_102_444_799_999] {
            assert_eq!(parse_rfc3339_micros(&rfc3339(millis)), Some(millis * 1_000));
        }
    }

    #[test]
    fn malformed_rfc_3339_timestamps_are_refused() {
        for text in [
            "",
            "2024-04-12",
            "2024-04-12T10:18:49",
            "2024-04-12 10:18:49Z",
            "2024-13-12T10:18:49Z",
            "2023-02-29T10:18:49Z",
            "2024-04-12T24:18:49Z",
            "2024-04-12T10:18:49.Z",
            "2024-04-12T10:18:49+0200",
            "2024-04-12T10:18:49Zjunk",
            "+024-04-12T10:18:49Z",
            "1969-12-31T23:59:59Z",
        ] {
            assert_eq!(parse_rfc3339_micros(text), None, "{text}");
        }
    }
}
