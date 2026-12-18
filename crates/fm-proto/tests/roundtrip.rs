#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::fmt::Debug;
use std::net::IpAddr;

use fm_proto::*;
use serde::Serialize;
use serde::de::DeserializeOwned;
use serde_json::{Value, json};

const CMD_ID: &str = "4f1c2a8e-9b7d-4e3a-8c51-0d2f6e7a9b10";

fn cmd_id() -> Uuid {
    Uuid::parse_str(CMD_ID).unwrap()
}

fn ip(s: &str) -> IpAddr {
    s.parse().unwrap()
}

const HASH: &str = "9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08";

fn hash() -> InventoryHash {
    HASH.parse().unwrap()
}

/// Serialize → deserialize, so sánh bằng, rồi trả về JSON để kiểm tra hình dạng.
fn roundtrip<T>(value: &T) -> Value
where
    T: Serialize + DeserializeOwned + PartialEq + Debug,
{
    let text = serde_json::to_string(value).unwrap();
    let back: T = serde_json::from_str(&text).unwrap();
    assert_eq!(&back, value, "round-trip mismatch, json: {text}");
    serde_json::from_str(&text).unwrap()
}

fn agent(msg: AgentMessage) -> Value {
    let json = roundtrip(&AgentFrame::new(msg));
    assert_eq!(json["v"], json!(PROTO_VERSION));
    json
}

fn server(msg: ServerMessage) -> Value {
    let json = roundtrip(&ServerFrame::new(msg));
    assert_eq!(json["v"], json!(PROTO_VERSION));
    json
}

fn command(action: Action) -> Value {
    let json = server(ServerMessage::Command(Command {
        cmd_id: cmd_id(),
        expires_at: 1_765_790_000,
        action,
    }));
    assert_eq!(json["type"], "command");
    assert_eq!(json["cmd_id"], CMD_ID);
    assert_eq!(json["expires_at"], 1_765_790_000);
    json
}

fn power(delay: u8, message: &str) -> PowerParams {
    PowerParams {
        delay_min: DelayMin::new(delay).unwrap(),
        message: NotifyMessage::new(message.to_owned()).unwrap(),
    }
}

#[test]
fn hello() {
    let json = agent(AgentMessage::Hello(Hello {
        agent_version: "0.1.0".into(),
        hostname: Hostname::new("ws-ketoan-01".into()).unwrap(),
        inventory_hash: Some(hash()),
    }));
    assert_eq!(json["type"], "hello");
    assert_eq!(json["hostname"], "ws-ketoan-01");
    assert_eq!(json["inventory_hash"], HASH);

    // Lần đầu chưa có inventory.
    agent(AgentMessage::Hello(Hello {
        agent_version: "0.1.0".into(),
        hostname: Hostname::new("ws-new".into()).unwrap(),
        inventory_hash: None,
    }));
}

#[test]
fn heartbeat() {
    let json = agent(AgentMessage::Heartbeat(Heartbeat {
        cpu_pct: CpuPct::new(12.5).unwrap(),
        mem_used: 3_221_225_472,
        mem_total: 8_589_934_592,
        disks: vec![DiskUsage {
            mount: "/".into(),
            total: 256_000_000_000,
            used: 98_000_000_000,
        }],
        uptime_s: 86_400,
        ips: vec![ip("10.8.0.12"), ip("fe80::1")],
        logged_users: vec!["hung".into()],
        user_activity: None,
        top_procs: None,
    }));
    assert_eq!(json["type"], "heartbeat");
    assert_eq!(json["cpu_pct"], 12.5);
    assert_eq!(json["ips"][0], "10.8.0.12");
    // Không có thông tin hoạt động thì không gửi trường này (agent cũ cũng thế).
    assert!(json.get("user_activity").is_none());
}

#[test]
fn heartbeat_user_activity() {
    let mut hb = Heartbeat {
        cpu_pct: CpuPct::new(3.0).unwrap(),
        mem_used: 1,
        mem_total: 2,
        disks: vec![],
        uptime_s: 60,
        ips: vec![],
        logged_users: vec!["hung".into()],
        user_activity: Some(UserActivity::Idle { idle_s: 900 }),
        top_procs: None,
    };
    let json = agent(AgentMessage::Heartbeat(hb.clone()));
    assert_eq!(
        json["user_activity"],
        serde_json::json!({"state": "idle", "idle_s": 900})
    );
    hb.user_activity = Some(UserActivity::NoSession);
    let json = agent(AgentMessage::Heartbeat(hb.clone()));
    assert_eq!(json["user_activity"]["state"], "no_session");
    hb.user_activity = Some(UserActivity::Active);
    let json = agent(AgentMessage::Heartbeat(hb));
    assert_eq!(json["user_activity"]["state"], "active");
    // Trạng thái lạ bị từ chối.
    let bad = r#"{"type":"heartbeat","v":1,"cpu_pct":1,"mem_used":1,"mem_total":2,"disks":[],"uptime_s":1,"ips":[],"logged_users":[],"user_activity":{"state":"away"}}"#;
    assert!(serde_json::from_str::<AgentFrame>(bad).is_err());
}

#[test]
fn inventory() {
    let json = agent(AgentMessage::Inventory(Box::new(Inventory {
        hash: hash(),
        hardware: Hardware {
            vendor: Some("Dell Inc.".into()),
            model: Some("OptiPlex 7090".into()),
            serial: Some("ABC1234".into()),
            bios_version: Some("1.20.0".into()),
            bios_date: Some("2024-05-01".into()),
            cpu_model: "Intel(R) Core(TM) i5-10500".into(),
            cpu_cores: 12,
            mem_total: 17_179_869_184,
        },
        os: OsInfo {
            id: "ubuntu".into(),
            version_id: "24.04".into(),
            pretty_name: "Ubuntu 24.04.1 LTS".into(),
            kernel: "6.8.0-45-generic".into(),
        },
        network: vec![NetIface {
            name: "enp3s0".into(),
            mac: Some("aa:bb:cc:dd:ee:ff".into()),
            ips: vec![ip("192.168.1.20")],
        }],
        packages: vec![
            Package {
                name: "openssh-server".into(),
                version: "1:9.6p1-3ubuntu13".into(),
                source: PackageSource::Deb,
            },
            Package {
                name: "firefox".into(),
                version: "133.0".into(),
                source: PackageSource::Snap,
            },
        ],
        updates: vec![PendingUpdate {
            name: "openssl".into(),
            version: "3.0.13-0ubuntu3.4".into(),
            security: true,
        }],
        reboot_required: true,
        auto_upgrades: None,
    })));
    assert_eq!(json["type"], "inventory");
    assert_eq!(json["packages"][1]["source"], "snap");
    assert_eq!(json["reboot_required"], true);
}

#[test]
fn inventory_virtual_machine_without_dmi() {
    agent(AgentMessage::Inventory(Box::new(Inventory {
        hash: hash(),
        hardware: Hardware {
            vendor: None,
            model: None,
            serial: None,
            bios_version: None,
            bios_date: None,
            cpu_model: "QEMU Virtual CPU".into(),
            cpu_cores: 2,
            mem_total: 2_147_483_648,
        },
        os: OsInfo {
            id: "ubuntu".into(),
            version_id: "22.04".into(),
            pretty_name: "Ubuntu 22.04.5 LTS".into(),
            kernel: "5.15.0-1-generic".into(),
        },
        network: vec![],
        packages: vec![],
        updates: vec![],
        reboot_required: false,
        auto_upgrades: None,
    })));
}

#[test]
fn cmd_ack() {
    let json = agent(AgentMessage::CmdAck(CmdAck { cmd_id: cmd_id() }));
    assert_eq!(json["type"], "cmd_ack");
    assert_eq!(json["cmd_id"], CMD_ID);
}

#[test]
fn cmd_result() {
    for (status, exit_code, name) in [
        (ResultStatus::Done, Some(0), "done"),
        (ResultStatus::Failed, Some(100), "failed"),
        (ResultStatus::Expired, None, "expired"),
    ] {
        let json = agent(AgentMessage::CmdResult(CmdResult {
            cmd_id: cmd_id(),
            status,
            exit_code,
            log: LogText::new("Reading package lists...\nDone\n".into()).unwrap(),
        }));
        assert_eq!(json["type"], "cmd_result");
        assert_eq!(json["status"], name);
    }
}

#[test]
fn welcome() {
    let json = server(ServerMessage::Welcome(Welcome {
        server_time: 1_765_789_000,
        heartbeat_interval_s: HeartbeatInterval::new(30).unwrap(),
        want_inventory: true,
        agent_update: None,
    }));
    assert_eq!(json["type"], "welcome");
    assert_eq!(json["heartbeat_interval_s"], 30);
    assert_eq!(json["want_inventory"], true);

    // Server cũ không gửi want_inventory: coi là false.
    let old: ServerFrame = serde_json::from_str(
        r#"{"type":"welcome","v":1,"server_time":1,"heartbeat_interval_s":30}"#,
    )
    .unwrap();
    let ServerMessage::Welcome(w) = old.msg else {
        panic!("expected welcome");
    };
    assert!(!w.want_inventory);
    assert!(w.agent_update.is_none());
    assert!(
        json.get("agent_update").is_none(),
        "omitted when there is no update"
    );

    // Có gói agent đã ký.
    let json = server(ServerMessage::Welcome(Welcome {
        server_time: 1,
        heartbeat_interval_s: HeartbeatInterval::new(30).unwrap(),
        want_inventory: false,
        agent_update: Some(fm_proto::AgentUpdate {
            version: fm_proto::AgentVersion::new(0, 2, 0),
            sha256: fm_proto::PackageHash([0xcd; 32]),
        }),
    }));
    assert_eq!(json["agent_update"]["version"], "0.2.0");
    assert_eq!(json["agent_update"]["sha256"], "cd".repeat(32));
}

#[test]
fn command_refresh() {
    let json = command(Action::Refresh);
    assert_eq!(json["action"], "refresh");
    assert!(json.get("params").is_none());
}

#[test]
fn command_update() {
    for (mode, name) in [(UpdateMode::Security, "security"), (UpdateMode::All, "all")] {
        let json = command(Action::Update(UpdateParams {
            mode,
            low_priority: false,
        }));
        assert_eq!(json["action"], "update");
        assert_eq!(json["params"]["mode"], name);
        assert!(json["params"].get("low_priority").is_none());
    }
    let json = command(Action::Update(UpdateParams {
        mode: UpdateMode::Security,
        low_priority: true,
    }));
    assert_eq!(json["params"]["low_priority"], true);
    // Server cũ không gửi trường này: mặc định false.
    let old = r#"{"type":"command","v":1,"cmd_id":"6f1c2a4e-1b2c-4d3e-8f00-112233445566","expires_at":1,"action":"update","params":{"mode":"all"}}"#;
    let ServerFrame {
        msg: ServerMessage::Command(cmd),
        ..
    } = serde_json::from_str(old).unwrap()
    else {
        panic!("expected a command")
    };
    assert_eq!(
        cmd.action,
        Action::Update(UpdateParams {
            mode: UpdateMode::All,
            low_priority: false,
        })
    );
}

#[test]
fn command_reboot() {
    let json = command(Action::Reboot(power(5, "Máy sẽ khởi động lại để bảo trì")));
    assert_eq!(json["action"], "reboot");
    assert_eq!(json["params"]["delay_min"], 5);
    assert_eq!(json["params"]["message"], "Máy sẽ khởi động lại để bảo trì");
}

#[test]
fn command_shutdown() {
    let json = command(Action::Shutdown(power(0, "")));
    assert_eq!(json["action"], "shutdown");
    assert_eq!(json["params"]["delay_min"], 0);
}

/// JSON viết tay đúng định dạng ngoài dây phải parse được, không chỉ đối xứng.
#[test]
fn parses_hand_written_wire_format() {
    let frame: ServerFrame = serde_json::from_str(&format!(
        r#"{{"type":"command","v":1,"cmd_id":"{CMD_ID}","expires_at":1765790000,
            "action":"reboot","params":{{"delay_min":30,"message":"Bảo trì"}}}}"#
    ))
    .unwrap();
    assert_eq!(frame.v, 1);
    let ServerMessage::Command(cmd) = frame.msg else {
        panic!("expected command, got {:?}", frame.msg);
    };
    assert_eq!(cmd.cmd_id, cmd_id());
    assert_eq!(cmd.action, Action::Reboot(power(30, "Bảo trì")));

    let frame: ServerFrame = serde_json::from_str(&format!(
        r#"{{"type":"command","v":1,"cmd_id":"{CMD_ID}","expires_at":0,"action":"refresh"}}"#
    ))
    .unwrap();
    assert!(matches!(
        frame.msg,
        ServerMessage::Command(Command {
            action: Action::Refresh,
            ..
        })
    ));

    let frame: AgentFrame = serde_json::from_str(
        r#"{"type":"hello","v":1,"agent_version":"0.1.0","hostname":"ws1","inventory_hash":null}"#,
    )
    .unwrap();
    assert_eq!(
        frame.msg,
        AgentMessage::Hello(Hello {
            agent_version: "0.1.0".into(),
            hostname: Hostname::new("ws1".into()).unwrap(),
            inventory_hash: None,
        })
    );
}

#[test]
fn heartbeat_top_procs() {
    let p = |pid, name: &str, exe: Option<&str>, pct| {
        TopProc::new(
            pid,
            name.into(),
            exe.map(Into::into),
            Some("hung".into()),
            CpuPct::new(pct).unwrap(),
        )
        .unwrap()
    };
    let hb = Heartbeat {
        cpu_pct: CpuPct::new(97.0).unwrap(),
        mem_used: 1,
        mem_total: 2,
        disks: vec![],
        uptime_s: 60,
        ips: vec![],
        logged_users: vec![],
        user_activity: None,
        top_procs: Some(
            TopProcs::new(vec![
                p(4242, "xmrig", Some("/tmp/.x/xmrig (deleted)"), 95.5),
                p(1, "systemd", None, 1.0),
            ])
            .unwrap(),
        ),
    };
    let json = agent(AgentMessage::Heartbeat(hb));
    assert_eq!(json["top_procs"][0]["name"], "xmrig");
    assert_eq!(json["top_procs"][0]["pid"], 4242);
    assert_eq!(json["top_procs"][0]["exe"], "/tmp/.x/xmrig (deleted)");
    // exe trống thì không gửi.
    assert!(json["top_procs"][1].get("exe").is_none());

    let base = r#"{"type":"heartbeat","v":1,"cpu_pct":1,"mem_used":1,"mem_total":2,"disks":[],"uptime_s":1,"ips":[],"logged_users":[],"top_procs":"#;
    let parse = |procs: &str| serde_json::from_str::<AgentFrame>(&format!("{base}{procs}}}"));
    assert!(parse(r#"[{"pid":1,"name":"a","cpu_pct":5}]"#).is_ok());
    // Quá 5 tiến trình, tên rỗng, ký tự điều khiển, %CPU ngoài phạm vi: từ chối.
    let one = r#"{"pid":1,"name":"a","cpu_pct":5}"#;
    assert!(parse(&format!("[{}]", [one; 6].join(","))).is_err());
    assert!(parse(r#"[{"pid":1,"name":"","cpu_pct":5}]"#).is_err());
    assert!(parse(r#"[{"pid":1,"name":"a\u0007","cpu_pct":5}]"#).is_err());
    assert!(parse(r#"[{"pid":1,"name":"a","cpu_pct":150}]"#).is_err());
    let long = "x".repeat(600);
    assert!(
        parse(&format!(
            r#"[{{"pid":1,"name":"a","exe":"{long}","cpu_pct":5}}]"#
        ))
        .is_err()
    );
}
