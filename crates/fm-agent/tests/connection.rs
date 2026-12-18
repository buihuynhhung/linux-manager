#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

//! Phiên WebSocket phía agent: phát hiện server im lặng (kết nối chết mà TCP
//! chưa báo lỗi, ví dụ VPN rớt) nhờ ping kèm mỗi heartbeat.

use std::time::Duration;

use fm_agent::commands::{CommandGate, DoneLog};
use fm_agent::connection::{AgentIdentity, Commands, session};
use fm_agent::executor::Executor;
use fm_agent::inventory::{Collect, spawn_collector};
use fm_agent::metrics::Metrics;
use fm_agent::system::HostSystem;
use fm_agent::update::UpdateHandle;
use fm_proto::{
    CpuPct, Heartbeat, HeartbeatInterval, Hostname, Inventory, ServerFrame, ServerMessage, Welcome,
};
use futures_util::{SinkExt, StreamExt};
use tokio_tungstenite::WebSocketStream;
use tokio_tungstenite::tungstenite::Message;
use tokio_tungstenite::tungstenite::protocol::Role;

struct FakeMetrics;

impl Metrics for FakeMetrics {
    fn heartbeat(&mut self) -> Heartbeat {
        Heartbeat {
            cpu_pct: CpuPct::new(1.0).unwrap(),
            mem_used: 1,
            mem_total: 2,
            disks: vec![],
            uptime_s: 1,
            ips: vec![],
            logged_users: vec![],
            user_activity: None,
            top_procs: None,
        }
    }
}

struct NoInventory;

impl Collect for NoInventory {
    async fn collect(&self) -> anyhow::Result<Inventory> {
        anyhow::bail!("not used")
    }
}

fn welcome(interval_s: u32) -> Message {
    let frame = ServerFrame::new(ServerMessage::Welcome(Welcome {
        server_time: 0,
        heartbeat_interval_s: HeartbeatInterval::new(interval_s).unwrap(),
        want_inventory: false,
        agent_update: None,
    }));
    Message::Text(serde_json::to_string(&frame).unwrap().into())
}

/// Server giả: đáp `welcome`; nếu `answer_pings` thì đọc tiếp (tungstenite tự
/// đáp pong khi đọc), không thì im lặng hẳn.
async fn run(answer_pings: bool, for_how_long: Duration) -> Option<anyhow::Result<()>> {
    let (agent_io, server_io) = tokio::io::duplex(1 << 20);
    let server = tokio::spawn(async move {
        let mut ws = WebSocketStream::from_raw_socket(server_io, Role::Server, None).await;
        let _hello = ws.next().await;
        ws.send(welcome(5)).await.unwrap();
        if answer_pings {
            while let Some(Ok(_)) = ws.next().await {}
        } else {
            std::future::pending::<()>().await;
        }
    });

    let dir = std::env::temp_dir().join(format!(
        "fm-agent-conn-{}-{answer_pings}",
        std::process::id()
    ));
    std::fs::create_dir_all(&dir).unwrap();
    let gate = CommandGate::new(DoneLog::open(&dir.join("done.log")).unwrap());
    let (inventory, _task) = spawn_collector(NoInventory);
    let (executor, mut outbox) = Executor::new(gate, HostSystem, inventory.clone());
    let updates = UpdateHandle::disabled();
    let ws = WebSocketStream::from_raw_socket(agent_io, Role::Client, None).await;
    let identity = AgentIdentity {
        agent_version: "0.0.0-test".into(),
        hostname: Hostname::new("ws-test".into()).unwrap(),
    };
    let mut welcomed = false;
    let cmds = Commands {
        executor: &executor,
        outbox: &mut outbox,
        updates: &updates,
    };
    let result = tokio::time::timeout(
        for_how_long,
        session(
            ws,
            &identity,
            &mut FakeMetrics,
            &inventory,
            cmds,
            &mut welcomed,
        ),
    )
    .await
    .ok();
    assert!(welcomed);
    server.abort();
    let _ = std::fs::remove_dir_all(&dir);
    result
}

#[tokio::test(start_paused = true)]
async fn silent_server_ends_the_session_after_three_heartbeats() {
    let result = run(false, Duration::from_secs(60)).await;
    let err = result.expect("session should end on its own").unwrap_err();
    assert!(err.to_string().contains("no data from server"), "{err:#}");
}

#[tokio::test(start_paused = true)]
async fn pongs_keep_the_session_alive() {
    assert!(run(true, Duration::from_secs(120)).await.is_none());
}
