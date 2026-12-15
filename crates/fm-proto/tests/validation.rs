#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

//! Tham số sai kiểu hoặc ngoài phạm vi phải bị từ chối ngay khi deserialize.

use fm_proto::bounded::{LOG_MAX_BYTES, NOTIFY_MESSAGE_MAX_BYTES};
use fm_proto::*;

const CMD_ID: &str = "4f1c2a8e-9b7d-4e3a-8c51-0d2f6e7a9b10";

fn parse_server(json: &str) -> Result<ServerFrame, serde_json::Error> {
    serde_json::from_str(json)
}

fn parse_agent(json: &str) -> Result<AgentFrame, serde_json::Error> {
    serde_json::from_str(json)
}

/// Khung `command` với `action` và phần `params` (JSON thô, có thể rỗng).
fn command_json(action: &str, params: Option<&str>) -> String {
    let params = params
        .map(|p| format!(r#","params":{p}"#))
        .unwrap_or_default();
    format!(
        r#"{{"type":"command","v":1,"cmd_id":"{CMD_ID}","expires_at":1765790000,"action":"{action}"{params}}}"#
    )
}

fn reboot_json(delay_min: &str, message: &str) -> String {
    command_json(
        "reboot",
        Some(&format!(
            r#"{{"delay_min":{delay_min},"message":{message}}}"#
        )),
    )
}

fn assert_rejected(json: &str) {
    assert!(parse_server(json).is_err(), "should be rejected: {json}");
}

// ---------- delay_min ----------

#[test]
fn delay_min_out_of_range_is_rejected() {
    for bad in ["31", "255", "256", "-1", "1000", "1.5", r#""5""#, "null"] {
        for action in ["reboot", "shutdown"] {
            let json = command_json(
                action,
                Some(&format!(r#"{{"delay_min":{bad},"message":"x"}}"#)),
            );
            assert_rejected(&json);
        }
    }
}

#[test]
fn delay_min_bounds_are_accepted() {
    for ok in [0u8, 30] {
        let frame = parse_server(&reboot_json(&ok.to_string(), r#""x""#)).unwrap();
        let ServerMessage::Command(Command {
            action: Action::Reboot(p),
            ..
        }) = frame.msg
        else {
            panic!("expected reboot");
        };
        assert_eq!(p.delay_min.get(), ok);
    }
}

#[test]
fn delay_min_constructor_rejects_out_of_range() {
    assert_eq!(DelayMin::new(31), Err(ProtoError::DelayOutOfRange(31)));
    assert_eq!(DelayMin::new(30).map(DelayMin::get), Ok(30));
}

#[test]
fn power_params_are_required() {
    assert_rejected(&command_json("reboot", None));
    assert_rejected(&command_json("shutdown", Some(r#"{"message":"x"}"#)));
    assert_rejected(&command_json("shutdown", Some(r#"{"delay_min":1}"#)));
}

// ---------- update mode ----------

#[test]
fn invalid_update_mode_is_rejected() {
    for bad in [
        r#"{"mode":"everything"}"#,
        r#"{"mode":"SECURITY"}"#,
        r#"{"mode":"Security"}"#,
        r#"{"mode":""}"#,
        r#"{"mode":1}"#,
        r#"{"mode":null}"#,
        r#"{}"#,
    ] {
        assert_rejected(&command_json("update", Some(bad)));
    }
    assert_rejected(&command_json("update", None));
}

#[test]
fn valid_update_modes_are_accepted() {
    for mode in ["security", "all"] {
        let json = command_json("update", Some(&format!(r#"{{"mode":"{mode}"}}"#)));
        assert!(parse_server(&json).is_ok(), "{json}");
    }
}

// ---------- action / type / cmd_id ----------

#[test]
fn unknown_action_is_rejected() {
    for bad in ["exec", "shell", "run", "Reboot", "REFRESH", ""] {
        assert_rejected(&command_json(bad, Some(r#"{"cmd":"rm -rf /"}"#)));
        assert_rejected(&command_json(bad, None));
    }
}

#[test]
fn missing_action_is_rejected() {
    assert_rejected(&format!(
        r#"{{"type":"command","v":1,"cmd_id":"{CMD_ID}","expires_at":0}}"#
    ));
}

#[test]
fn unknown_type_is_rejected() {
    assert_rejected(r#"{"type":"exec","v":1,"cmd":"id"}"#);
    assert!(parse_agent(r#"{"type":"exec","v":1,"cmd":"id"}"#).is_err());
    assert!(parse_agent(r#"{"v":1,"hostname":"x"}"#).is_err());
}

#[test]
fn missing_version_is_rejected() {
    assert!(
        parse_agent(r#"{"type":"cmd_ack","cmd_id":"4f1c2a8e-9b7d-4e3a-8c51-0d2f6e7a9b10"}"#)
            .is_err()
    );
}

#[test]
fn invalid_cmd_id_is_rejected() {
    for bad in [
        "",
        "123",
        "not-a-uuid",
        "4f1c2a8e-9b7d-4e3a-8c51-0d2f6e7a9b1",
    ] {
        let json = format!(
            r#"{{"type":"command","v":1,"cmd_id":"{bad}","expires_at":0,"action":"refresh"}}"#
        );
        assert_rejected(&json);
        assert!(parse_agent(&format!(r#"{{"type":"cmd_ack","v":1,"cmd_id":"{bad}"}}"#)).is_err());
    }
}

#[test]
fn messages_from_the_wrong_direction_are_rejected() {
    let hello =
        r#"{"type":"hello","v":1,"agent_version":"0.1.0","hostname":"ws1","inventory_hash":null}"#;
    assert!(parse_agent(hello).is_ok());
    assert!(parse_server(hello).is_err());

    let refresh = command_json("refresh", None);
    assert!(parse_server(&refresh).is_ok());
    assert!(parse_agent(&refresh).is_err());
}

// ---------- message ----------

#[test]
fn notify_message_limits() {
    let max = "a".repeat(NOTIFY_MESSAGE_MAX_BYTES);
    assert!(parse_server(&reboot_json("1", &format!(r#""{max}""#))).is_ok());

    let too_long = "a".repeat(NOTIFY_MESSAGE_MAX_BYTES + 1);
    assert_rejected(&reboot_json("1", &format!(r#""{too_long}""#)));

    // Ký tự điều khiển (escape terminal, BEL, NUL, tab) bị từ chối.
    for bad in [r#""\u001b[31m""#, r#""\u0007""#, r#""\u0000""#, r#""a\tb""#] {
        assert_rejected(&reboot_json("1", bad));
    }
    assert_rejected(&reboot_json("1", "null"));
    assert_rejected(&reboot_json("1", "42"));

    // Xuống dòng và tiếng Việt có dấu thì được.
    assert!(parse_server(&reboot_json("1", r#""Dòng 1\nDòng 2""#)).is_ok());
    assert_eq!(
        NotifyMessage::new("a".repeat(501)),
        Err(ProtoError::MessageTooLong(501))
    );
}

// ---------- welcome ----------

#[test]
fn heartbeat_interval_out_of_range_is_rejected() {
    let welcome = |s: &str| {
        format!(r#"{{"type":"welcome","v":1,"server_time":0,"heartbeat_interval_s":{s}}}"#)
    };
    for bad in ["0", "4", "301", "86400", "-30", "30.5"] {
        assert_rejected(&welcome(bad));
    }
    for ok in ["5", "30", "300"] {
        assert!(parse_server(&welcome(ok)).is_ok(), "{ok}");
    }
}

// ---------- heartbeat ----------

#[test]
fn cpu_pct_out_of_range_is_rejected() {
    let heartbeat = |cpu: &str| {
        format!(
            r#"{{"type":"heartbeat","v":1,"cpu_pct":{cpu},"mem_used":1,"mem_total":2,
                "disks":[],"uptime_s":3,"ips":["10.0.0.1"],"logged_users":[]}}"#
        )
    };
    for bad in ["101", "-0.1", "1e9", r#""50""#] {
        assert!(parse_agent(&heartbeat(bad)).is_err(), "{bad}");
    }
    for ok in ["0", "55.5", "100"] {
        assert!(parse_agent(&heartbeat(ok)).is_ok(), "{ok}");
    }
    assert!(CpuPct::new(f32::NAN).is_err());
    assert!(CpuPct::new(f32::INFINITY).is_err());
}

#[test]
fn invalid_ip_is_rejected() {
    let json = r#"{"type":"heartbeat","v":1,"cpu_pct":1,"mem_used":1,"mem_total":2,
        "disks":[],"uptime_s":3,"ips":["10.0.0.256"],"logged_users":[]}"#;
    assert!(parse_agent(json).is_err());
}

// ---------- cmd_result ----------

fn cmd_result_json(status: &str, log: &str) -> String {
    format!(
        r#"{{"type":"cmd_result","v":1,"cmd_id":"{CMD_ID}","status":"{status}","exit_code":0,"log":"{log}"}}"#
    )
}

#[test]
fn log_over_64k_is_rejected() {
    assert!(parse_agent(&cmd_result_json("done", &"a".repeat(LOG_MAX_BYTES))).is_ok());
    assert!(parse_agent(&cmd_result_json("done", &"a".repeat(LOG_MAX_BYTES + 1))).is_err());
}

#[test]
fn invalid_result_status_is_rejected() {
    for bad in ["ok", "DONE", "running", "pending"] {
        assert!(parse_agent(&cmd_result_json(bad, "")).is_err(), "{bad}");
    }
}

#[test]
fn keep_tail_respects_limit_and_char_boundaries() {
    // "é" là 2 byte; thêm "a" ở cuối để điểm cắt rơi vào giữa một ký tự.
    let long = format!("{}a", "é".repeat(40_000));
    assert_eq!(long.len(), 80_001);

    let log = LogText::keep_tail(long);
    let s = log.as_str();
    assert!(s.len() <= LOG_MAX_BYTES);
    assert_eq!(s.len(), LOG_MAX_BYTES - 1);
    assert!(s.ends_with("éa"));
    assert!(s.starts_with('é'));
    assert!(LogText::new(s.to_owned()).is_ok());

    // Log ngắn giữ nguyên.
    assert_eq!(LogText::keep_tail("ok".into()).as_str(), "ok");
}

#[test]
fn inventory_hash_must_be_64_hex_characters() {
    for bad in [
        r#""sha256:abcd""#,
        r#""""#,
        // 63 ký tự.
        r#""9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a0""#,
        // Ký tự không phải hex.
        r#""zf86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08""#,
    ] {
        let json = format!(
            r#"{{"type":"hello","v":1,"agent_version":"0.1.0","hostname":"ws1","inventory_hash":{bad}}}"#
        );
        assert!(
            serde_json::from_str::<AgentFrame>(&json).is_err(),
            "accepted {bad}"
        );
    }
}

#[test]
fn hello_with_invalid_hostname_is_rejected() {
    for bad in [r#""""#, r#""ws 1""#, r#""ws1;reboot""#] {
        let json = format!(
            r#"{{"type":"hello","v":1,"agent_version":"0.1.0","hostname":{bad},"inventory_hash":null}}"#
        );
        assert!(
            serde_json::from_str::<AgentFrame>(&json).is_err(),
            "accepted {bad}"
        );
    }
}

#[test]
fn cpu_pct_clamped_never_fails() {
    assert_eq!(CpuPct::clamped(f32::NAN).get(), 0.0);
    assert_eq!(CpuPct::clamped(-3.0).get(), 0.0);
    assert_eq!(CpuPct::clamped(150.0).get(), 100.0);
    assert_eq!(CpuPct::clamped(42.5).get(), 42.5);
}
