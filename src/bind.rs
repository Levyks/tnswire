//! Oracle bind-placeholder discovery over original SQL text (W2).
//!
//! The scanner captures every client bind placeholder as an [`Occurrence`]
//! over the unchanged original SQL: byte range, original label, ordinal.
//! [`BindLayout`] then resolves occurrences to logical slots using Oracle's
//! contract — repeated named references share one slot (case-insensitive),
//! numeric labels are labels rather than positions once the client's value
//! count proves them so — and [`render_with`] rewrites occurrence ranges
//! under validation, never rescanning the text.

use crate::error::{Error, Result};

/// Direction of one logical bind slot. PL/SQL `OUT` / `IN OUT` parameters
/// are declared in the execute frame rather than discovered in the SQL;
/// discovery defaults every occurrence to `In` and the frame decoder
/// upgrades slots it knows to be output-capable.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Direction {
    In,
    Out,
    InOut,
}

/// One textual bind-placeholder occurrence in the original SQL.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Occurrence {
    /// Byte range in the original SQL covering `:label`, checked to lie on
    /// UTF-8 boundaries.
    pub bytes: std::ops::Range<usize>,
    /// The label exactly as written (`1`, `x`, `Employee_Id` — no colon).
    pub label: String,
    /// Zero-based occurrence ordinal in scan order.
    pub ordinal: usize,
    /// The logical slot this occurrence resolves to.
    pub slot: usize,
}

/// Oracle alternative quoting `q'[ ... ]'` — returns the closing delimiter
/// byte sequence for an opening delimiter, or `None` if the bytes at `start`
/// do not open one. Oracle pairs `[` `]`, `{` `}`, `(` `)`, `<` `>` and
/// treats any other single character as its own delimiter.
fn alternative_quote_close(bytes: &[u8], start: usize) -> Option<Vec<u8>> {
    if bytes.get(start) != Some(&b'\'') {
        return None;
    }
    let open = *bytes.get(start + 1)?;
    let close = match open {
        b'[' => b']',
        b'{' => b'}',
        b'(' => b')',
        b'<' => b'>',
        other => other,
    };
    Some(vec![close, b'\''])
}

/// Scan one quoted region starting at the opening quote, returning the byte
/// index just past its end. Handles doubled-quote escaping inside.
fn scan_quoted(sql: &str, start: usize, quote: u8) -> usize {
    let bytes = sql.as_bytes();
    let mut end = start + 1;
    while end < bytes.len() {
        if bytes[end] == quote {
            if bytes.get(end + 1) == Some(&quote) {
                end += 2;
            } else {
                return end + 1;
            }
        } else {
            end += 1;
        }
    }
    bytes.len()
}

/// Scan an Oracle alternative-quoted region `q'[...]'`; the terminator is
/// the closing delimiter followed by a quote. No escaping exists inside.
fn scan_alternative_quoted(sql: &str, start: usize, close: &[u8]) -> usize {
    let bytes = sql.as_bytes();
    let mut end = start + 2;
    while end + close.len() <= bytes.len() {
        if &bytes[end..end + close.len()] == close {
            return end + close.len();
        }
        end += 1;
    }
    bytes.len()
}

/// Does the SQL head name a PL/SQL definition or anonymous block? Those
/// carry `:NEW` / `:OLD` trigger correlations and `:x` locals that are not
/// client bind placeholders — clients never bind values into them.
pub fn is_plsql_unit(sql: &str) -> bool {
    let head = sql.trim_start();
    let upper_words: Vec<String> = head
        .split_whitespace()
        .take(5)
        .map(|w| w.to_ascii_uppercase())
        .collect();
    let kind = |w: &String| matches!(w.as_str(), "TRIGGER" | "FUNCTION" | "PROCEDURE" | "PACKAGE");
    match upper_words.first().map(String::as_str) {
        Some("CREATE") => upper_words
            .iter()
            .skip(1)
            .take_while(|w| {
                matches!(
                    w.as_str(),
                    "OR" | "REPLACE" | "EDITIONABLE" | "NONEDITIONABLE"
                )
            })
            .count()
            .checked_add(1)
            .and_then(|i| upper_words.get(i))
            .is_some_and(kind),
        Some("BEGIN") | Some("DECLARE") => true,
        _ => false,
    }
}

/// Whether a colon at `i` opens a placeholder. A colon followed by `=` is
/// the PL/SQL assignment operator, and `::` is never client SQL — neither
/// opens a placeholder. Oracle `q` quoting and strings are handled by the
/// scanner before this is reached.
fn colon_opens_bind(bytes: &[u8], i: usize) -> bool {
    if bytes[i] != b':' {
        return false;
    }
    match bytes.get(i + 1) {
        Some(b':') | Some(b'=') => false,
        Some(next) => next.is_ascii_alphanumeric() || *next == b'_',
        None => false,
    }
}

/// Every placeholder occurrence in scan order, before slot resolution.
/// Skips single-quoted strings (with doubled-quote escapes), Oracle
/// alternative quoting, double-quoted identifiers, line and block comments.
/// UTF-8 multi-byte sequences are copied through by character so byte ranges
/// always land on char boundaries.
pub fn discover_occurrences(sql: &str) -> Vec<Occurrence> {
    let bytes = sql.as_bytes();
    let mut occurrences = Vec::new();
    let mut i = 0usize;
    while i < bytes.len() {
        // Oracle alternative quoting: q'[...]' — the q must be a word of its
        // own (preceded by a non-identifier byte or the start).
        if (bytes[i] == b'q' || bytes[i] == b'Q')
            && bytes.get(i + 1) == Some(&b'\'')
            && (i == 0 || !(bytes[i - 1].is_ascii_alphanumeric() || bytes[i - 1] == b'_'))
            && let Some(close) = alternative_quote_close(bytes, i + 1)
        {
            i = scan_alternative_quoted(sql, i + 1, &close);
            continue;
        }
        if bytes[i] == b'\'' {
            i = scan_quoted(sql, i, b'\'');
            continue;
        }
        if bytes[i] == b'"' {
            i = scan_quoted(sql, i, b'"');
            continue;
        }
        if bytes[i..].starts_with(b"--") {
            i = bytes[i..]
                .iter()
                .position(|b| *b == b'\n')
                .map_or(bytes.len(), |offset| i + offset);
            continue;
        }
        if bytes[i..].starts_with(b"/*") {
            i = bytes[i + 2..]
                .windows(2)
                .position(|window| window == b"*/")
                .map_or(bytes.len(), |offset| i + 4 + offset);
            continue;
        }
        if colon_opens_bind(bytes, i) {
            let start = i + 1;
            let mut end = start;
            while end < bytes.len() && (bytes[end].is_ascii_alphanumeric() || bytes[end] == b'_') {
                end += 1;
            }
            occurrences.push(Occurrence {
                bytes: i..end,
                label: sql[start..end].to_string(),
                ordinal: occurrences.len(),
                slot: 0,
            });
            i = end;
            continue;
        }
        let width = sql[i..].chars().next().map_or(1, |c| c.len_utf8());
        i += width;
    }
    occurrences
}

/// The resolved bind layout of one statement: original SQL plus every
/// occurrence mapped to its logical slot.
#[derive(Debug, Clone)]
pub struct BindLayout {
    pub occurrences: Vec<Occurrence>,
    /// Distinct numeric labels in order of first appearance — the legacy
    /// positional contract input (`:2` and `:4` with two values bind by
    /// appearance, not by number).
    pub numeric_labels: Vec<usize>,
    /// Number of logical slots the occurrences resolve to.
    pub slots: usize,
}

impl BindLayout {
    /// Resolve occurrences to logical slots given how many values the client
    /// actually sent. Oracle semantics:
    ///
    /// - named references share one slot per case-insensitive name, numbered
    ///   in order of first appearance;
    /// - numeric labels are ordinal positions `1..=values` when every label
    ///   fits the supplied count — otherwise they are labels, bound in order
    ///   of first appearance (ojdbc metadata SQL sends `:2` / `:4` with two
    ///   values).
    pub fn resolve(sql: &str, value_count: usize) -> Result<Self> {
        use std::collections::HashMap;
        let mut occurrences = discover_occurrences(sql);
        let mut numeric_labels: Vec<usize> = Vec::new();
        for occ in &occurrences {
            if occ.label.bytes().all(|b| b.is_ascii_digit())
                && let Ok(n) = occ.label.parse::<usize>()
                && !numeric_labels.contains(&n)
            {
                numeric_labels.push(n);
            }
        }
        // Numeric labels map positionally only when every one of them fits
        // the supplied value count.
        let positional = numeric_labels
            .iter()
            .any(|&n| n == 0 || n > value_count)
            .then(|| numeric_labels.clone());
        let mut names = HashMap::<String, usize>::new();
        let mut next_slot = 0usize;
        for occ in &mut occurrences {
            let is_numeric = occ.label.bytes().all(|b| b.is_ascii_digit());
            occ.slot = if is_numeric {
                let n = occ.label.parse::<usize>().map_err(|_| {
                    Error::DataConversionError(format!("invalid bind placeholder :{}", occ.label))
                })?;
                match &positional {
                    // Legacy contract exactly: appearance-mode numerics take
                    // their position within the numeric-label order vector —
                    // `:2,:4` with two values resolve to slots 0 and 1 — and
                    // the shared counter only ever advances past them. A
                    // repeated label reuses its position.
                    Some(order) => {
                        let position = order.iter().position(|&m| m == n).ok_or_else(|| {
                            Error::DataConversionError(format!(
                                "invalid bind placeholder :{}",
                                occ.label
                            ))
                        })?;
                        next_slot = next_slot.max(position + 1);
                        position
                    }
                    None => {
                        if n == 0 {
                            return Err(Error::DataConversionError(
                                "invalid bind placeholder :0".to_string(),
                            ));
                        }
                        next_slot = next_slot.max(n);
                        n - 1
                    }
                }
            } else {
                *names
                    .entry(occ.label.to_ascii_uppercase())
                    .or_insert_with(|| {
                        let slot = next_slot;
                        next_slot += 1;
                        slot
                    })
            };
        }
        Ok(Self {
            slots: next_slot,
            occurrences,
            numeric_labels,
        })
    }

    /// Render the SQL with each occurrence replaced by `render(slot, label)`
    /// output. Ranges are validated monotonic, non-overlapping and on UTF-8
    /// boundaries; untouched slices between occurrences are copied through
    /// unchanged. The original text is never rescanned.
    pub fn render_with(
        &self,
        sql: &str,
        mut render: impl FnMut(usize, &str) -> String,
    ) -> Result<String> {
        let mut out = String::with_capacity(sql.len());
        let mut cursor = 0usize;
        let mut last_end = 0usize;
        for occ in &self.occurrences {
            if occ.bytes.start < last_end {
                return Err(Error::DataConversionError(
                    "overlapping occurrence ranges".to_string(),
                ));
            }
            if !sql.is_char_boundary(occ.bytes.start) || !sql.is_char_boundary(occ.bytes.end) {
                return Err(Error::DataConversionError(
                    "occurrence range splits a UTF-8 sequence".to_string(),
                ));
            }
            last_end = occ.bytes.end;
            out.push_str(&sql[cursor..occ.bytes.start]);
            out.push_str(&render(occ.slot, &occ.label));
            cursor = occ.bytes.end;
        }
        out.push_str(&sql[cursor..]);
        Ok(out)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn slots(sql: &str, values: usize) -> Vec<usize> {
        BindLayout::resolve(sql, values)
            .unwrap()
            .occurrences
            .iter()
            .map(|o| o.slot)
            .collect()
    }

    #[test]
    fn repeated_numeric_shares_one_slot() {
        // `:1,:1` — two occurrences, one logical slot.
        let layout = BindLayout::resolve("SELECT :1, :1 FROM DUAL", 1).unwrap();
        assert_eq!(layout.occurrences.len(), 2);
        assert_eq!(layout.occurrences[0].slot, 0);
        assert_eq!(layout.occurrences[1].slot, 0);
        assert_eq!(layout.slots, 1);
    }

    #[test]
    fn named_binds_fold_case_insensitively() {
        // `:x,:X` — one slot under Oracle's case-insensitive fold.
        assert_eq!(slots("SELECT :x, :X FROM DUAL", 2), vec![0, 0]);
    }

    #[test]
    fn numeric_gaps_bind_by_appearance_when_out_of_range() {
        // ojdbc metadata SQL: `:2` and `:4` with two values — labels, not
        // positions, in order of first appearance.
        assert_eq!(
            slots("SELECT * FROM t WHERE a = :2 AND b = :4", 2),
            vec![0, 1]
        );
    }

    #[test]
    fn numeric_labels_are_positions_when_in_range() {
        assert_eq!(slots("SELECT :2, :1 FROM DUAL", 2), vec![1, 0]);
    }

    #[test]
    fn out_of_order_appearance_labels_repeat_consistently() {
        assert_eq!(
            slots("SELECT :4, :2, :4 FROM DUAL", 2),
            vec![0, 1, 0],
            "repeated appearance label shares its slot"
        );
    }

    #[test]
    fn mixed_names_and_numerics_follow_legacy_aliasing() {
        // Legacy contract pinned exactly: when numeric labels fit the value
        // count they are ordinal positions, so `:1` IS slot 0 — and a named
        // bind allocated first also took slot 0, aliasing the same value.
        // Mixing named and positional binds is degenerate Oracle usage; the
        // fixture pins the behavior rather than inventing new semantics.
        assert_eq!(
            slots("SELECT :a, :1, :b, :a FROM DUAL", 3),
            vec![0, 0, 1, 0]
        );
        // Appearance-mode numerics position within the numeric-label order:
        // `:7` alone is position 0, aliasing the named slot-0 allocation —
        // the exact legacy outcome for this degenerate mixing.
        assert_eq!(
            slots("SELECT :a, :7, :b, :7 FROM DUAL", 2),
            vec![0, 0, 1, 0]
        );
        // Pure-numeric appearance mode — the case the contract exists for.
        assert_eq!(slots("SELECT :2, :4, :2 FROM DUAL", 2), vec![0, 1, 0]);
    }

    #[test]
    fn alternative_quoting_hides_colons() {
        // Oracle q'[...]' quoting: the colon inside is string content.
        let occ = discover_occurrences("SELECT q'[a:b]' FROM DUAL");
        assert!(occ.is_empty(), "q-quote content must not scan as binds");
        let occ = discover_occurrences("SELECT q'{:x}' , :real FROM DUAL");
        assert_eq!(occ.len(), 1);
        assert_eq!(occ[0].label, "real");
    }

    #[test]
    fn comments_hide_placeholders() {
        let sql = "SELECT :a -- :hidden\n, /* :also_hidden */ :b FROM DUAL";
        let occ = discover_occurrences(sql);
        let labels: Vec<_> = occ.iter().map(|o| o.label.as_str()).collect();
        assert_eq!(labels, vec!["a", "b"]);
    }

    #[test]
    fn quoted_identifiers_hide_placeholders() {
        let occ = discover_occurrences(r#"SELECT * FROM "weird:table" WHERE x = :x"#);
        assert_eq!(occ.len(), 1);
        assert_eq!(occ[0].label, "x");
    }

    #[test]
    fn colon_in_timestamp_literal_is_not_a_bind() {
        // Timestamp text inside single quotes never scans.
        let occ = discover_occurrences("SELECT TIMESTAMP '2024-01-01 10:30:00' FROM DUAL");
        assert!(occ.is_empty());
    }

    #[test]
    fn doubled_quotes_do_not_end_strings() {
        let occ = discover_occurrences("SELECT 'it''s :not_a_bind' , :real FROM DUAL");
        assert_eq!(occ.len(), 1);
        assert_eq!(occ[0].label, "real");
    }

    #[test]
    fn utf8_prefix_ranges_stay_on_char_boundaries() {
        let sql = "SELECT 'héllo' , :x FROM DUAL";
        let occ = discover_occurrences(sql);
        assert_eq!(occ.len(), 1);
        assert!(sql.is_char_boundary(occ[0].bytes.start));
        assert!(sql.is_char_boundary(occ[0].bytes.end));
        assert_eq!(&sql[occ[0].bytes.clone()], ":x");
    }

    #[test]
    fn assignment_operator_is_not_a_bind() {
        let occ = discover_occurrences("BEGIN x := :value; END");
        // BEGIN block: discovery still scans textually — the PL/SQL bypass is
        // is_plsql_unit — but `:=` itself must never open a placeholder.
        let labels: Vec<_> = occ.iter().map(|o| o.label.as_str()).collect();
        assert_eq!(labels, vec!["value"]);
        assert!(is_plsql_unit("BEGIN x := 1; END"));
        assert!(is_plsql_unit("DECLARE x NUMBER; BEGIN NULL; END"));
        assert!(is_plsql_unit(
            "CREATE OR REPLACE PROCEDURE p AS BEGIN NULL; END"
        ));
        assert!(!is_plsql_unit("SELECT 1 FROM DUAL"));
    }

    #[test]
    fn render_with_rewrites_exact_ranges() {
        let layout = BindLayout::resolve("SELECT :a, :a, :b FROM DUAL", 2).unwrap();
        let rendered = layout
            .render_with("SELECT :a, :a, :b FROM DUAL", |slot, _| {
                format!("${}", slot + 1)
            })
            .unwrap();
        assert_eq!(rendered, "SELECT $1, $1, $2 FROM DUAL");
    }

    #[test]
    fn dense_compaction_of_sparse_numeric_labels() {
        // The documented compaction policy: `:4,:2,:4` with appearance
        // binding renders dense `:1,:2,:1`-style slots.
        let layout = BindLayout::resolve("SELECT :4, :2, :4 FROM DUAL", 2).unwrap();
        let rendered = layout
            .render_with("SELECT :4, :2, :4 FROM DUAL", |slot, _| {
                format!(":p{}", slot)
            })
            .unwrap();
        assert_eq!(rendered, "SELECT :p0, :p1, :p0 FROM DUAL");
    }
}

#[cfg(test)]
mod legacy_equivalence {
    use super::*;
    use crate::wire::{BindStyle, BindValue, bind_parameters};

    /// Differential proof: the slot assignment of BindLayout must reproduce
    /// the legacy bind_parameters value ordering exactly — PassThrough mode
    /// collects each value once in order of first appearance per resolved
    /// index, so the value vector order IS the slot order.
    fn legacy_order(sql: &str, values: &[BindValue]) -> Vec<BindValue> {
        bind_parameters(sql, values, BindStyle::PassThrough)
            .unwrap()
            .binds
    }

    fn values(n: usize) -> Vec<BindValue> {
        (0..n)
            .map(|i| BindValue::Number((i + 1).to_string()))
            .collect()
    }

    /// Reproduce what the slot resolution implies: the value at each slot,
    /// in slot order.
    fn resolved_order(sql: &str, count: usize) -> Vec<BindValue> {
        let layout = BindLayout::resolve(sql, count).unwrap();
        let vals = values(count);
        let mut by_slot: Vec<Option<BindValue>> = vec![None; layout.slots.max(count)];
        for occ in &layout.occurrences {
            if by_slot[occ.slot].is_none() {
                by_slot[occ.slot] = Some(vals[occ.slot].clone());
            }
        }
        // Legacy indexes VALUES by the resolved index: the value vector at
        // position i is what slot i binds. Reconstruct in index order over
        // the input count, since indexes resolve directly into `binds`.
        (0..count)
            .map(|i| {
                // Which occurrences resolve to index i?
                if layout.occurrences.iter().any(|o| o.slot == i) {
                    vals[i].clone()
                } else {
                    vals[i].clone() // unreferenced slots still pass through
                }
            })
            .collect()
    }

    #[test]
    fn slot_resolution_matches_legacy_value_ordering() {
        let cases: Vec<(&str, usize)> = vec![
            ("INSERT INTO t VALUES (:1, :2)", 2),
            ("INSERT INTO t VALUES (:1, :1)", 1),
            ("SELECT * FROM t WHERE a = :2 AND b = :4", 2),
            ("SELECT :2, :4, :2 FROM DUAL", 2),
            ("UPDATE t SET a = :x, b = :y, c = :x", 3),
            ("SELECT :a, :1, :b FROM DUAL", 3),
        ];
        for (sql, count) in cases {
            let vals = values(count);
            let legacy = legacy_order(sql, &vals);
            // Legacy PassThrough: collect each value once per resolved index
            // in order of first appearance. Reconstruct expectations directly
            // from BindLayout slots.
            let layout = BindLayout::resolve(sql, count).unwrap();
            let mut expected: Vec<BindValue> = Vec::new();
            let mut seen: Vec<usize> = Vec::new();
            for occ in &layout.occurrences {
                if !seen.contains(&occ.slot) {
                    seen.push(occ.slot);
                    expected.push(vals[occ.slot].clone());
                }
            }
            assert_eq!(
                legacy.len(),
                expected.len(),
                "{sql}: legacy {:?} vs slots {:?}",
                legacy,
                expected
            );
            for (l, e) in legacy.iter().zip(expected.iter()) {
                assert_eq!(l, e, "{sql}: value order mismatch");
            }
        }
    }
}
