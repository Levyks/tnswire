//! Real-capture regression: ojdbc8 21.1 `getColumns` execute frame.
//!
//! The driver wraps metadata queries in an anonymous PL/SQL block
//! (`declare … xyzzy SYS_REFCURSOR; begin … open xyzzy for SELECT …`) and
//! binds three VARCHAR inputs plus one REFCURSOR (type 102) output. Two
//! wire bugs hid behind each other here: the layout-tolerant scan parser
//! decoded the frame correctly but rejected the REFCURSOR bind type, and the
//! fallback then surfaced the strict parser's incidental desync ("SQL length
//! does not match header") — an error that points at the wrong layer
//! entirely. Captured bytes live in `ojdbc-plsql-execute-frame.hex`
//! (tnsdump proxy capture, loopback, no credentials in the frame).

use tnswire::wire::{self, BindValue};

fn captured_frame() -> Vec<u8> {
    let hexdata = include_str!("ojdbc-plsql-execute-frame.hex").trim().to_string();
    let full: Vec<u8> = (0..hexdata.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&hexdata[i..i + 2], 16).unwrap())
        .collect();
    // The capture is the raw TCP payload including the 8-byte TNS packet
    // header; parse input starts after it.
    full[8..].to_vec()
}

#[test]
fn plsql_refcursor_frame_parses_with_sql_and_binds() {
    let payload = captured_frame();
    assert_eq!(payload[2], 0x11, "capture carries a piggyback prefix");
    let inner = wire::strip_piggyback(&payload).expect("piggyback strip");
    let mut framed = vec![0u8, 0];
    framed.extend_from_slice(inner);

    let declared = wire::execute_declared_sql_len(&framed).expect("declared sql len");
    let request = wire::parse_execute_request(&framed).expect("frame must parse");
    assert_eq!(request.sql.len(), declared, "extracted sql matches declared length");
    assert!(request.sql.starts_with("declare"), "pl/sql block extracted intact");
    assert!(request.sql.contains("open xyzzy for"), "cursor idiom present in sql");
    assert_eq!(request.binds.len(), 4);
    assert!(
        matches!(request.binds[0], BindValue::String(ref s) if s == "SCOTT"),
        "first bind is the schema pattern, got {:?}",
        request.binds[0]
    );
    assert!(
        matches!(request.binds[3], BindValue::RefCursor),
        "fourth bind is the refcursor output channel, got {:?}",
        request.binds[3]
    );
    assert_eq!(request.bind_types.len(), 4);
    assert_eq!(request.bind_types[3], 102);
}
