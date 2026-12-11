//! Oracle wire value encoders for backend implementors.
//!
//! A [`crate::backend::OracleCursor`] hands rows to the wire server already
//! encoded in Oracle's TTC representation, so a backend driver needs these
//! byte-level encoders. NUMBER encoding lives in [`crate::wire`] next to the
//! row builders ([`crate::wire::encode_oracle_number_i64`],
//! [`crate::wire::encode_oracle_number_decimal`]); the temporal, interval and
//! binary floating-point encoders are here.

use chrono::{Datelike, NaiveDateTime, Timelike};

/// Oracle DATE wire form (7 bytes): century and year each biased by 100, then
/// month/day, then hour/minute/second each biased by 1.
pub fn encode_oracle_date(value: NaiveDateTime) -> Vec<u8> {
    vec![
        (value.year() / 100 + 100) as u8,
        (value.year() % 100 + 100) as u8,
        value.month() as u8,
        value.day() as u8,
        (value.hour() + 1) as u8,
        (value.minute() + 1) as u8,
        (value.second() + 1) as u8,
    ]
}

/// Oracle TIMESTAMP wire form: the 7-byte DATE followed by 4 big-endian bytes
/// of sub-second nanoseconds. When `tz` is `Some((hour, minute))` the two
/// timezone bytes of the classic thin-driver TIMESTAMP WITH TIME ZONE form are
/// appended — prefer [`encode_oracle_timestamp_tz`], which handles the OCI
/// dialect bit.
pub fn encode_oracle_timestamp(value: NaiveDateTime, tz: Option<(i8, i8)>) -> Vec<u8> {
    let mut out = encode_oracle_date(value);
    // `nanosecond()` folds a leap second into 1_000_000_000..2e9; clamp so the
    // wire value never exceeds a second's worth of nanoseconds.
    let nanos = value.nanosecond().min(999_999_999);
    out.extend_from_slice(&nanos.to_be_bytes());
    if let Some((tz_hour, tz_minute)) = tz {
        out.push((tz_hour + 20) as u8);
        out.push((tz_minute + 60) as u8);
    }
    out
}

/// Oracle TIMESTAMP WITH TIME ZONE wire form: the 11-byte TIMESTAMP plus two
/// tz bytes. The tz-hour byte is `offset_hours + 20`; the thick (OCI) client
/// also needs bit `0x40` set to mark an explicit UTC offset (bit clear = named
/// region id) — verified against a live 21c capture (`-03:00` -> `0x51`,
/// `-05:00` -> `0x4f`). The thin drivers decode the classic form without it.
pub fn encode_oracle_timestamp_tz(
    value: NaiveDateTime,
    (tz_hour, tz_minute): (i8, i8),
    oci: bool,
) -> Vec<u8> {
    let mut out = encode_oracle_timestamp(value, None);
    let hour_byte = (tz_hour + 20) as u8;
    out.push(if oci { hour_byte | 0x40 } else { hour_byte });
    out.push((tz_minute + 60) as u8);
    out
}

/// Oracle BINARY_FLOAT wire form: IEEE-754 big-endian with the sign bit
/// manipulated so the byte order sorts numerically — positive values get the
/// high bit set, negative values are bitwise-inverted.
pub fn encode_binary_float(value: f32) -> [u8; 4] {
    let mut b = value.to_bits().to_be_bytes();
    if b[0] & 0x80 == 0 {
        b[0] |= 0x80;
    } else {
        for byte in &mut b {
            *byte = !*byte;
        }
    }
    b
}

/// Oracle BINARY_DOUBLE wire form (same sign-adjusted big-endian scheme).
pub fn encode_binary_double(value: f64) -> [u8; 8] {
    let mut b = value.to_bits().to_be_bytes();
    if b[0] & 0x80 == 0 {
        b[0] |= 0x80;
    } else {
        for byte in &mut b {
            *byte = !*byte;
        }
    }
    b
}

/// Oracle INTERVAL YEAR TO MONTH wire form (5 bytes): `u32` years and a `u8`
/// month, each biased (years by 2^31, month by 60). `total_months` is the
/// signed interval length in months.
pub fn encode_interval_year_to_month(total_months: i32) -> Vec<u8> {
    let years = total_months / 12;
    let rem_months = total_months % 12;
    let mut out = Vec::with_capacity(5);
    out.extend_from_slice(&((years as i64 + 0x8000_0000) as u32).to_be_bytes());
    out.push((rem_months + 60) as u8);
    out
}

/// Oracle INTERVAL DAY TO SECOND wire form (11 bytes): `u32` days (bias
/// 2^31), `u8` hours/minutes/seconds (bias 60), `u32` fractional-second
/// nanoseconds (bias 2^31). `months`, if any, are folded in as 30-day units;
/// `micros` is the sub-day time in microseconds (may exceed one day — whole
/// days are carried out of it).
pub fn encode_interval_day_to_second(months: i32, days: i32, micros: i64) -> Vec<u8> {
    let total_days = days as i64 + months as i64 * 30;
    let mut secs = micros / 1_000_000;
    let nanos = (micros % 1_000_000) * 1000;
    // Carry whole days out of the sub-day component. Each Oracle field is
    // stored signed via its own bias, so a negative interval yields
    // negative hours/minutes/seconds — consistent with how the client
    // recombines them.
    let days = total_days + secs / 86_400;
    secs %= 86_400;
    let hours = secs / 3600;
    let minutes = (secs % 3600) / 60;
    let seconds = secs % 60;
    let mut out = Vec::with_capacity(11);
    out.extend_from_slice(&((days + 0x8000_0000) as u32).to_be_bytes());
    out.push((hours + 60) as u8);
    out.push((minutes + 60) as u8);
    out.push((seconds + 60) as u8);
    out.extend_from_slice(&((nanos + 0x8000_0000) as u32).to_be_bytes());
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use chrono::NaiveDate;

    #[test]
    fn encodes_oracle_date() {
        // 2024-03-05 14:30:22 — canonical Oracle example layout.
        let dt = NaiveDate::from_ymd_opt(2024, 3, 5)
            .unwrap()
            .and_hms_opt(14, 30, 22)
            .unwrap();
        assert_eq!(
            encode_oracle_date(dt),
            vec![120, 124, 3, 5, 15, 31, 23] // century+100, year+100, m, d, h+1, m+1, s+1
        );
    }

    #[test]
    fn encodes_timestamp_nanos_big_endian() {
        let dt = NaiveDate::from_ymd_opt(2024, 1, 1)
            .unwrap()
            .and_hms_nano_opt(0, 0, 0, 500_000_000)
            .unwrap();
        let out = encode_oracle_timestamp(dt, None);
        assert_eq!(out.len(), 11);
        assert_eq!(&out[7..], &500_000_000u32.to_be_bytes());
    }

    #[test]
    fn tstz_oci_sets_explicit_offset_bit() {
        let dt = NaiveDate::from_ymd_opt(2024, 1, 1)
            .unwrap()
            .and_hms_opt(0, 0, 0)
            .unwrap();
        let thin = encode_oracle_timestamp_tz(dt, (-3, 0), false);
        let oci = encode_oracle_timestamp_tz(dt, (-3, 0), true);
        assert_eq!(thin[11], 17); // -3 + 20
        assert_eq!(oci[11], 17 | 0x40);
        assert_eq!(thin[12], 60); // 0 + 60
    }

    #[test]
    fn binary_float_sort_encoding() {
        assert_eq!(encode_binary_float(0.0), [0x80, 0, 0, 0]);
        assert_eq!(encode_binary_double(0.0), [0x80, 0, 0, 0, 0, 0, 0, 0]);
        // Negative values are bitwise inverted.
        assert_eq!(encode_binary_float(-1.0), [0x40, 0x7f, 0xff, 0xff]);
    }

    #[test]
    fn interval_encodings_are_biased() {
        // 1 year 2 months.
        let ym = encode_interval_year_to_month(14);
        assert_eq!(ym.len(), 5);
        assert_eq!(
            u32::from_be_bytes(ym[0..4].try_into().unwrap()),
            1 + 0x8000_0000
        );
        assert_eq!(ym[4], 2 + 60);
        // 2 days 03:04:05.0
        let ds = encode_interval_day_to_second(0, 2, (3 * 3600 + 4 * 60 + 5) * 1_000_000);
        assert_eq!(ds.len(), 11);
        assert_eq!(
            u32::from_be_bytes(ds[0..4].try_into().unwrap()),
            2 + 0x8000_0000
        );
        assert_eq!(ds[4], 3 + 60);
        assert_eq!(ds[5], 4 + 60);
        assert_eq!(ds[6], 5 + 60);
    }
}
