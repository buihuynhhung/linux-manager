#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

//! Định dạng token đăng ký, tên máy và việc không lộ bí mật qua `Debug`.

use fm_proto::*;

const SECRET: &str = "00112233445566778899aabbccddeeff";
const FP: &str = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";

#[test]
fn token_parses_and_prints_back() {
    let text = format!("{SECRET}.{FP}");
    let token: EnrollToken = text.parse().unwrap();
    assert_eq!(token.to_string(), text);
    assert_eq!(token.ca_fingerprint.to_string(), FP);

    // Chữ hoa và khoảng trắng thừa khi copy vẫn được chấp nhận.
    let upper: EnrollToken = format!("  {}.{}\n", SECRET.to_uppercase(), FP.to_uppercase())
        .parse()
        .unwrap();
    assert_eq!(upper, token);
}

#[test]
fn malformed_tokens_are_rejected() {
    for bad in [
        String::new(),
        SECRET.to_owned(),
        format!("{SECRET}{FP}"),
        format!("{SECRET}.{}", &FP[1..]),
        format!("{}.{FP}", &SECRET[1..]),
        format!("{SECRET}.{FP}.x"),
        format!("{}g.{FP}", &SECRET[1..]),
    ] {
        assert!(bad.parse::<EnrollToken>().is_err(), "{bad:?}");
    }
}

#[test]
fn debug_output_never_contains_the_secret() {
    let token: EnrollToken = format!("{SECRET}.{FP}").parse().unwrap();
    let req = EnrollRequest {
        token: token.secret.clone(),
        hostname: Hostname::new("ws1".into()).unwrap(),
        csr_pem: "-----BEGIN CERTIFICATE REQUEST-----".into(),
    };
    for dbg in [
        format!("{token:?}"),
        format!("{:?}", token.secret),
        format!("{req:?}"),
    ] {
        assert!(!dbg.contains(SECRET), "{dbg}");
        assert!(dbg.contains("redacted"), "{dbg}");
    }
}

#[test]
fn enroll_messages_round_trip() {
    let req = EnrollRequest {
        token: TokenSecret::from_bytes([0x11; 16]),
        hostname: Hostname::new("ws-ketoan-01".into()).unwrap(),
        csr_pem: "csr".into(),
    };
    let json = serde_json::to_value(&req).unwrap();
    assert_eq!(json["token"], "11".repeat(16));
    assert_eq!(serde_json::from_value::<EnrollRequest>(json).unwrap(), req);

    let resp = EnrollResponse {
        machine_id: 7,
        cert_pem: "cert".into(),
        ca_pem: "ca".into(),
    };
    let text = serde_json::to_string(&resp).unwrap();
    assert_eq!(serde_json::from_str::<EnrollResponse>(&text).unwrap(), resp);
}

#[test]
fn enroll_request_rejects_bad_fields() {
    let ok_token = "11".repeat(16);
    let json = |token: &str, host: &str| {
        format!(r#"{{"token":"{token}","hostname":"{host}","csr_pem":"x"}}"#)
    };
    assert!(serde_json::from_str::<EnrollRequest>(&json(&ok_token, "ws1")).is_ok());
    for (token, host) in [
        ("short", "ws1"),
        (ok_token.as_str(), ""),
        (ok_token.as_str(), "ws 1"),
        (ok_token.as_str(), "ws1;rm"),
        (ok_token.as_str(), "ws\u{00e9}"),
    ] {
        assert!(
            serde_json::from_str::<EnrollRequest>(&json(token, host)).is_err(),
            "{token} {host}"
        );
    }
    assert!(Hostname::new("a".repeat(253)).is_ok());
    assert!(Hostname::new("a".repeat(254)).is_err());
}
