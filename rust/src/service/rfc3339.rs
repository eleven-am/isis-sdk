//! Parsing of RFC 3339 timestamps into [`SystemTime`].

use std::time::{Duration, SystemTime, UNIX_EPOCH};

const SECONDS_PER_DAY: i64 = 86_400;
const DAYS_FROM_YEAR_ZERO_TO_EPOCH: i64 = 719_468;
const DAYS_PER_ERA: i64 = 146_097;

/// Parses `text` as an RFC 3339 date-time with an uppercase `T` and `Z` or a numeric offset.
/// Returns `None` for anything else, including a leap second or a day the month does not have.
pub(super) fn parse_rfc3339(text: &str) -> Option<SystemTime> {
    let bytes = text.as_bytes();
    if bytes.len() < 20 || !text.is_ascii() || bytes[10] != b'T' {
        return None;
    }
    let (year, month, day) = (
        number(&text[0..4])?,
        number(&text[5..7])?,
        number(&text[8..10])?,
    );
    let (hour, minute, second) = (
        number(&text[11..13])?,
        number(&text[14..16])?,
        number(&text[17..19])?,
    );
    if [bytes[4], bytes[7], bytes[13], bytes[16]] != *b"--::" {
        return None;
    }
    if !(1..=12).contains(&month)
        || !(1..=days_in_month(year, month)).contains(&day)
        || hour > 23
        || minute > 59
        || second > 59
    {
        return None;
    }
    let (fraction, zone) = split_fraction(&text[19..])?;
    let offset = zone_offset(zone)?;
    let seconds =
        days_from_civil(year, month, day) * SECONDS_PER_DAY + hour * 3_600 + minute * 60 + second
            - offset;
    if seconds >= 0 {
        UNIX_EPOCH.checked_add(Duration::new(seconds.unsigned_abs(), fraction))
    } else {
        UNIX_EPOCH
            .checked_sub(Duration::from_secs(seconds.unsigned_abs()))?
            .checked_add(Duration::from_nanos(fraction.into()))
    }
}

fn number(digits: &str) -> Option<i64> {
    if digits.is_empty() || !digits.bytes().all(|byte| byte.is_ascii_digit()) {
        return None;
    }
    digits.parse().ok()
}

fn split_fraction(rest: &str) -> Option<(u32, &str)> {
    let Some(after_point) = rest.strip_prefix('.') else {
        return Some((0, rest));
    };
    let digits = after_point.bytes().take_while(u8::is_ascii_digit).count();
    if digits == 0 {
        return None;
    }
    let mut nanoseconds = after_point[..digits.min(9)].to_owned();
    while nanoseconds.len() < 9 {
        nanoseconds.push('0');
    }
    Some((nanoseconds.parse().ok()?, &after_point[digits..]))
}

fn zone_offset(zone: &str) -> Option<i64> {
    if zone == "Z" {
        return Some(0);
    }
    let sign = match zone.as_bytes().first()? {
        b'+' => 1,
        b'-' => -1,
        _ => return None,
    };
    if zone.len() != 6 || zone.as_bytes()[3] != b':' {
        return None;
    }
    let (hours, minutes) = (number(&zone[1..3])?, number(&zone[4..6])?);
    (hours <= 23 && minutes <= 59).then_some(sign * (hours * 3_600 + minutes * 60))
}

fn days_in_month(year: i64, month: i64) -> i64 {
    let leap = year % 4 == 0 && (year % 100 != 0 || year % 400 == 0);
    match month {
        2 if leap => 29,
        2 => 28,
        4 | 6 | 9 | 11 => 30,
        _ => 31,
    }
}

/// The number of days from 1970-01-01 to the given proleptic Gregorian date.
fn days_from_civil(year: i64, month: i64, day: i64) -> i64 {
    let year = if month <= 2 { year - 1 } else { year };
    let era = year.div_euclid(400);
    let year_of_era = year - era * 400;
    let month_of_year = (month + 9) % 12;
    let day_of_year = (153 * month_of_year + 2) / 5 + day - 1;
    let day_of_era = year_of_era * 365 + year_of_era / 4 - year_of_era / 100 + day_of_year;
    era * DAYS_PER_ERA + day_of_era - DAYS_FROM_YEAR_ZERO_TO_EPOCH
}

#[cfg(test)]
mod tests {
    use super::*;

    fn seconds(text: &str) -> Option<u64> {
        parse_rfc3339(text).map(|instant| {
            instant
                .duration_since(UNIX_EPOCH)
                .expect("after 1970")
                .as_secs()
        })
    }

    #[test]
    fn reads_utc_and_offsets_and_fractions() {
        assert_eq!(seconds("1970-01-01T00:00:00Z"), Some(0));
        assert_eq!(seconds("2026-12-01T10:00:00Z"), Some(1_796_119_200));
        assert_eq!(seconds("2026-12-01T12:00:00+02:00"), Some(1_796_119_200));
        assert_eq!(seconds("2026-12-01T10:00:00.5Z"), Some(1_796_119_200));
        let fractional = parse_rfc3339("2026-12-02T08:30:00.123456Z").expect("a time");
        assert_eq!(
            fractional
                .duration_since(UNIX_EPOCH)
                .expect("after 1970")
                .subsec_nanos(),
            123_456_000
        );
    }

    #[test]
    fn counts_a_fraction_forward_before_1970() {
        let instant = parse_rfc3339("1969-12-31T23:59:58.25Z").expect("a time");
        let before = UNIX_EPOCH.duration_since(instant).expect("before 1970");
        assert_eq!(before, Duration::new(1, 750_000_000));
    }

    #[test]
    fn refuses_what_is_not_rfc3339() {
        for text in [
            "",
            "2026-12-01",
            "2026-12-01 10:00:00Z",
            "2026-12-01t10:00:00z",
            "2026-12-01T10:00:00",
            "2026-12-01T10:00:00.Z",
            "2026-02-30T10:00:00Z",
            "2026-13-01T10:00:00Z",
            "2026-12-01T24:00:00Z",
            "2026-12-01T10:00:60Z",
            "2026-12-01T10:00:00+0200",
            "2026-12-01T10:00:00+24:00",
            "２026-12-01T10:00:00Z",
        ] {
            assert!(parse_rfc3339(text).is_none(), "{text}");
        }
    }
}
