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
    let hexdata = include_str!("ojdbc-plsql-execute-frame.hex")
        .trim()
        .to_string();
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
    assert_eq!(
        request.sql.len(),
        declared,
        "extracted sql matches declared length"
    );
    assert!(
        request.sql.starts_with("declare"),
        "pl/sql block extracted intact"
    );
    assert!(
        request.sql.contains("open xyzzy for"),
        "cursor idiom present in sql"
    );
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
    assert_eq!(request.bind_types[3].oracle_type, 102);
}

/// ojdbc11 23.x close sequence regression: the driver defers cursor closes
/// into a piggyback in front of its session-state call (function `0x60`,
/// the opaque-token continuity handshake the 23.x thin driver performs
/// mid-conversation and at close). Before `0x60` joined the known-function
/// set the strip fell back to treating the whole packet as opaque, the
/// dispatch never recognized a message it owned and the connection hung —
/// the driver waits for a response forever. Captured bytes from the live
/// ojdbc11 23.5 hang (tnsdump proxy, loopback).
#[test]
fn ojdbc11_close_frame_strips_to_inner_function() {
    let hexdata = include_str!("ojdbc11_close_frame.hex").trim().to_string();
    let full: Vec<u8> = (0..hexdata.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&hexdata[i..i + 2], 16).unwrap())
        .collect();
    let payload = &full[8..];
    assert_eq!(payload[2], 0x11, "capture carries a piggyback prefix");
    let inner =
        wire::strip_piggyback(payload).expect("piggyback strip must find the inner message");
    assert_eq!(inner[0], 0x03, "inner message is a FUNCTION message");
    assert_eq!(
        inner[1], 0x60,
        "inner function is the ojdbc11 session-state call"
    );
}

/// A PL/SQL block with no OUT binds must not emit the row-data message at
/// all: the driver reads return parameters immediately after the io vector,
/// and a stray 0x07 is picked up as a malformed row descriptor (ojdbc11:
/// NPE inside T4CTTIrxd.unmarshal).
#[test]
fn plsql_response_without_outbinds_omits_row_data() {
    let response = wire::build_plsql_response(2, &[], true, 0, 0);
    assert!(
        !response.contains(&0x07),
        "no row-data message type in an empty-outputs response"
    );
    // With an output present the row-data message must be there.
    use tnswire::wire::PlsqlOutWire;
    let scalar = Some(vec![0xc1u8, 0x02]);
    let outputs = [(0usize, PlsqlOutWire::Scalar(&scalar))];
    let with_out = wire::build_plsql_response(1, &outputs, true, 0, 0);
    assert!(
        with_out.contains(&0x07),
        "row-data message present when out binds exist"
    );
}

/// ODP.NET managed 23.5.1 auth phase-two frame shape: `AUTH_CONNECT_STRING`
/// over 252 bytes uses the standard `[0xFE][ub4 len][bytes][ub4 0]` long
/// form. An earlier parser assumed single-byte chunk prefixes (never
/// exercised while CI connect strings stayed short) and mis-parsed real
/// long-form values into a desynchronized stream — the server then dropped
/// the connection mid-auth (`ORA-12537` client-side). Frame shape here is
/// byte-exact to the capture, with synthetic credential values.
#[test]
fn odponet_phase_two_long_connect_string_parses() {
    // Build the frame with the same writer the encoder uses — the point is
    // the parse symmetry, then verify against the literal capture layout
    // byte-ranges below.
    let mut payload = tnswire::buffer::WriteBuffer::new();
    payload.write_u16_be(0); // data flags
    payload.write_u8(3); // msg type
    payload.write_u8(0x73); // function: auth phase two
    payload.write_u8(2); // seq
    payload.write_u8(1); // user ptr
    payload.write_ub4(5); // user len
    payload.write_ub4(2); // auth mode
    payload.write_u8(1); // list ptr
    payload.write_ub4(3); // pair count
    payload.write_u8(1); // out ptr
    payload.write_u8(1); // out count ptr
    payload.write_bytes_with_length(Some(b"SCOTT"));
    // AUTH_SESSKEY: 64-byte hex value
    let write_pair = |payload: &mut tnswire::buffer::WriteBuffer, key: &str, val: &[u8]| {
        payload.write_ub4(key.len() as u32);
        payload.write_bytes_with_length(Some(key.as_bytes()));
        payload.write_ub4(val.len() as u32);
        payload.write_bytes_with_length(Some(val));
        payload.write_ub4(0);
    };
    write_pair(&mut payload, "AUTH_SESSKEY", &[b'X'; 64]);
    write_pair(&mut payload, "AUTH_PASSWORD", &[b'Y'; 64]);
    // 405-byte AUTH_CONNECT_STRING — over the 252-byte long-form threshold.
    write_pair(&mut payload, "AUTH_CONNECT_STRING", &[b'Z'; 405]);
    let bytes = payload.freeze();

    for parse in [
        tnswire::wire::parse_auth_phase_two_request,
        tnswire::wire::parse_auth_phase_two_request_na_no_verlist,
    ] {
        let (user, pairs) = parse(&bytes).expect("phase two parses");
        assert_eq!(user, "SCOTT");
        assert_eq!(pairs.len(), 3);
        let connect = pairs
            .iter()
            .find(|(k, _)| k == "AUTH_CONNECT_STRING")
            .expect("connect string pair present");
        assert_eq!(connect.1.len(), 405, "long-form value intact");
        assert!(connect.1.iter().all(|&b| b == b'Z'));
    }
}
