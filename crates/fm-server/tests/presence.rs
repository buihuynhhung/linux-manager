#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

//! Logic presence với thời gian giả (`start_paused` = `tokio::time::pause`):
//! đồng hồ tokio chỉ chạy khi mọi task đều đang chờ, nên 90 giây trôi qua tức thì
//! và chính xác.

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use fm_proto::{
    AgentFrame, AgentMessage, CmdAck, CpuPct, Hardware, Heartbeat, Hello, Hostname, Inventory,
    InventoryHash, OsInfo, PROTO_VERSION, ServerFrame, ServerMessage, Uuid,
};
use fm_server::presence::{
    PRESENCE_TIMEOUT, PresenceConfig, Registry, SessionEnd, StateStore, Transport, run_session,
    version_supported,
};
use tokio::sync::mpsc;
use tokio::task::JoinHandle;
use tokio::time::{Instant, sleep};

#[derive(Debug, Clone, PartialEq, Eq)]
enum Event {
    Online(i64),
    Heartbeat(i64),
    Offline(i64),
    Inventory(i64),
}

#[derive(Default)]
struct FakeStore {
    events: Mutex<Vec<Event>>,
    stored_hash: Mutex<Option<InventoryHash>>,
}

impl FakeStore {
    fn events(&self) -> Vec<Event> {
        self.events.lock().unwrap().clone()
    }

    fn push(&self, e: Event) {
        self.events.lock().unwrap().push(e);
    }
}

impl StateStore for FakeStore {
    async fn online(&self, machine_id: i64, _hello: &Hello) -> anyhow::Result<()> {
        self.push(Event::Online(machine_id));
        Ok(())
    }
    async fn heartbeat(&self, machine_id: i64, _hb: &Heartbeat) -> anyhow::Result<()> {
        self.push(Event::Heartbeat(machine_id));
        Ok(())
    }
    async fn offline(&self, machine_id: i64) -> anyhow::Result<()> {
        self.push(Event::Offline(machine_id));
        Ok(())
    }
    async fn inventory_hash(&self, _machine_id: i64) -> anyhow::Result<Option<InventoryHash>> {
        Ok(*self.stored_hash.lock().unwrap())
    }
    async fn inventory(&self, machine_id: i64, inv: &Inventory) -> anyhow::Result<()> {
        *self.stored_hash.lock().unwrap() = Some(inv.hash);
        self.push(Event::Inventory(machine_id));
        Ok(())
    }
}

struct FakeTransport {
    incoming: mpsc::UnboundedReceiver<AgentFrame>,
    outgoing: mpsc::UnboundedSender<ServerFrame>,
    closed: Arc<AtomicBool>,
}

impl Transport for FakeTransport {
    async fn recv(&mut self) -> Option<anyhow::Result<AgentFrame>> {
        self.incoming.recv().await.map(Ok)
    }
    async fn send(&mut self, frame: &ServerFrame) -> anyhow::Result<()> {
        self.outgoing.send(frame.clone())?;
        Ok(())
    }
    async fn close(&mut self) {
        self.closed.store(true, Ordering::SeqCst);
    }
}

/// Phía agent của một phiên giả.
struct Agent {
    tx: Option<mpsc::UnboundedSender<AgentFrame>>,
    rx: mpsc::UnboundedReceiver<ServerFrame>,
    closed: Arc<AtomicBool>,
    session: JoinHandle<SessionEnd>,
}

impl Agent {
    fn send(&self, msg: AgentMessage) {
        self.send_frame(AgentFrame::new(msg));
    }

    fn send_frame(&self, frame: AgentFrame) {
        self.tx.as_ref().unwrap().send(frame).unwrap();
    }

    /// Gửi hello không kèm hash; trả `want_inventory` trong welcome.
    async fn hello(&mut self) -> bool {
        self.hello_with(None).await
    }

    async fn hello_with(&mut self, hash: Option<InventoryHash>) -> bool {
        let AgentMessage::Hello(mut h) = hello() else {
            unreachable!()
        };
        h.inventory_hash = hash;
        self.send(AgentMessage::Hello(h));
        let welcome = self.rx.recv().await.unwrap();
        let ServerMessage::Welcome(w) = welcome.msg else {
            panic!("expected welcome, got {welcome:?}");
        };
        assert_eq!(w.heartbeat_interval_s.get(), 30);
        w.want_inventory
    }

    /// Ngắt kết nối từ phía agent.
    fn hang_up(&mut self) {
        self.tx = None;
    }

    async fn end(self) -> SessionEnd {
        self.session.await.unwrap()
    }
}

fn hello() -> AgentMessage {
    AgentMessage::Hello(Hello {
        agent_version: "0.1.0".into(),
        hostname: Hostname::new("ws1".into()).unwrap(),
        inventory_hash: None,
    })
}

fn heartbeat() -> AgentMessage {
    AgentMessage::Heartbeat(Heartbeat {
        cpu_pct: CpuPct::new(5.0).unwrap(),
        mem_used: 1,
        mem_total: 2,
        disks: vec![],
        uptime_s: 3,
        ips: vec![],
        logged_users: vec![],
    })
}

fn connect(machine_id: i64, store: &Arc<FakeStore>, registry: &Registry) -> Agent {
    let (agent_tx, incoming) = mpsc::unbounded_channel();
    let (outgoing, agent_rx) = mpsc::unbounded_channel();
    let closed = Arc::new(AtomicBool::new(false));
    let transport = FakeTransport {
        incoming,
        outgoing,
        closed: closed.clone(),
    };
    let store = store.clone();
    let registry = registry.clone();
    let session = tokio::spawn(async move {
        run_session(
            machine_id,
            transport,
            store.as_ref(),
            &registry,
            &PresenceConfig::default(),
        )
        .await
    });
    Agent {
        tx: Some(agent_tx),
        rx: agent_rx,
        closed,
        session,
    }
}

/// Nhường CPU cho tới khi store có đủ `n` sự kiện (không làm trôi đồng hồ).
async fn wait_events(store: &FakeStore, n: usize) {
    for _ in 0..1000 {
        if store.events().len() >= n {
            return;
        }
        tokio::task::yield_now().await;
    }
    panic!("expected {n} events, got {:?}", store.events());
}

#[tokio::test(start_paused = true)]
async fn offline_90_seconds_after_last_heartbeat() {
    let store = Arc::new(FakeStore::default());
    let registry = Registry::default();
    let mut agent = connect(1, &store, &registry);
    agent.hello().await;
    agent.send(heartbeat());
    wait_events(&store, 2).await;
    let last_heartbeat = Instant::now();

    sleep(Duration::from_secs(89)).await;
    assert!(!agent.session.is_finished(), "still online at 89 s");
    assert!(registry.is_online(1));

    let closed = agent.closed.clone();
    assert_eq!(agent.end().await, SessionEnd::TimedOut);
    assert_eq!(last_heartbeat.elapsed(), PRESENCE_TIMEOUT);
    assert!(
        closed.load(Ordering::SeqCst),
        "server closes the connection"
    );
    assert!(!registry.is_online(1));
    assert_eq!(
        store.events(),
        [Event::Online(1), Event::Heartbeat(1), Event::Offline(1)]
    );
}

#[tokio::test(start_paused = true)]
async fn each_heartbeat_restarts_the_timer() {
    let store = Arc::new(FakeStore::default());
    let registry = Registry::default();
    let mut agent = connect(1, &store, &registry);
    agent.hello().await;
    let start = Instant::now();

    // Heartbeat mỗi 60 giây trong 5 phút: không bao giờ quá 90 giây.
    for i in 1..=5 {
        sleep(Duration::from_secs(60)).await;
        agent.send(heartbeat());
        wait_events(&store, 1 + i).await;
        assert!(!agent.session.is_finished());
    }
    assert_eq!(start.elapsed(), Duration::from_secs(300));

    assert_eq!(agent.end().await, SessionEnd::TimedOut);
    assert_eq!(start.elapsed(), Duration::from_secs(300 + 90));
}

#[tokio::test(start_paused = true)]
async fn no_heartbeat_at_all_times_out_after_hello() {
    let store = Arc::new(FakeStore::default());
    let registry = Registry::default();
    let mut agent = connect(1, &store, &registry);
    agent.hello().await;
    let start = Instant::now();
    assert_eq!(agent.end().await, SessionEnd::TimedOut);
    assert_eq!(start.elapsed(), PRESENCE_TIMEOUT);
    assert_eq!(store.events(), [Event::Online(1), Event::Offline(1)]);
}

#[tokio::test(start_paused = true)]
async fn other_messages_do_not_count_as_heartbeat() {
    let store = Arc::new(FakeStore::default());
    let registry = Registry::default();
    let mut agent = connect(1, &store, &registry);
    agent.hello().await;
    let start = Instant::now();
    sleep(Duration::from_secs(60)).await;
    agent.send(AgentMessage::CmdAck(CmdAck {
        cmd_id: Uuid::nil(),
    }));
    assert_eq!(agent.end().await, SessionEnd::TimedOut);
    assert_eq!(start.elapsed(), PRESENCE_TIMEOUT);
}

#[tokio::test(start_paused = true)]
async fn missing_hello_closes_after_10_seconds() {
    let store = Arc::new(FakeStore::default());
    let registry = Registry::default();
    let agent = connect(1, &store, &registry);
    let start = Instant::now();
    let closed = agent.closed.clone();
    assert!(matches!(agent.end().await, SessionEnd::Protocol(_)));
    assert_eq!(start.elapsed(), Duration::from_secs(10));
    assert!(closed.load(Ordering::SeqCst));
    assert!(store.events().is_empty(), "never marked online");
}

#[tokio::test(start_paused = true)]
async fn first_message_must_be_hello() {
    let store = Arc::new(FakeStore::default());
    let registry = Registry::default();
    let agent = connect(1, &store, &registry);
    agent.send(heartbeat());
    assert!(matches!(agent.end().await, SessionEnd::Protocol(_)));
    assert!(store.events().is_empty());
}

#[tokio::test(start_paused = true)]
async fn unsupported_protocol_version_is_rejected() {
    assert!(version_supported(PROTO_VERSION));
    assert!(
        version_supported(PROTO_VERSION - 1),
        "one version older is fine"
    );
    assert!(!version_supported(PROTO_VERSION + 1));

    let store = Arc::new(FakeStore::default());
    let registry = Registry::default();
    let agent = connect(1, &store, &registry);
    let mut frame = AgentFrame::new(hello());
    frame.v = PROTO_VERSION + 1;
    agent.send_frame(frame);
    let end = agent.end().await;
    assert!(
        matches!(&end, SessionEnd::Protocol(m) if m.contains("version")),
        "{end:?}"
    );
    assert!(store.events().is_empty());
}

#[tokio::test(start_paused = true)]
async fn agent_disconnect_marks_offline_immediately() {
    let store = Arc::new(FakeStore::default());
    let registry = Registry::default();
    let mut agent = connect(1, &store, &registry);
    agent.hello().await;
    let start = Instant::now();
    agent.hang_up();
    assert_eq!(agent.end().await, SessionEnd::Closed);
    assert_eq!(start.elapsed(), Duration::ZERO);
    assert_eq!(store.events(), [Event::Online(1), Event::Offline(1)]);
    assert!(!registry.is_online(1));
}

#[tokio::test(start_paused = true)]
async fn new_connection_replaces_the_old_one() {
    let store = Arc::new(FakeStore::default());
    let registry = Registry::default();
    let mut old = connect(1, &store, &registry);
    old.hello().await;

    // Máy nối lại (ví dụ sau khi rớt VPN) trước khi kết nối cũ hết hạn.
    let mut new = connect(1, &store, &registry);
    new.hello().await;
    let old_closed = old.closed.clone();
    assert_eq!(old.end().await, SessionEnd::Replaced);
    assert!(old_closed.load(Ordering::SeqCst));

    // Kết nối cũ không được đánh dấu offline: máy vẫn online qua kết nối mới.
    assert_eq!(store.events(), [Event::Online(1), Event::Online(1)]);
    assert!(registry.is_online(1));

    new.hang_up();
    assert_eq!(new.end().await, SessionEnd::Closed);
    assert_eq!(
        store.events(),
        [Event::Online(1), Event::Online(1), Event::Offline(1)]
    );
}

#[tokio::test(start_paused = true)]
async fn registry_disconnect_closes_and_marks_offline() {
    let store = Arc::new(FakeStore::default());
    let registry = Registry::default();
    let mut agent = connect(1, &store, &registry);
    agent.hello().await;
    registry.disconnect(1);
    assert_eq!(agent.end().await, SessionEnd::Replaced);
    assert_eq!(store.events(), [Event::Online(1), Event::Offline(1)]);
    assert!(!registry.is_online(1));
}

#[tokio::test(start_paused = true)]
async fn machines_are_independent() {
    let store = Arc::new(FakeStore::default());
    let registry = Registry::default();
    let mut a = connect(1, &store, &registry);
    let mut b = connect(2, &store, &registry);
    a.hello().await;
    b.hello().await;
    b.hang_up();
    assert_eq!(b.end().await, SessionEnd::Closed);
    assert!(registry.is_online(1));
    assert!(!registry.is_online(2));
    a.hang_up();
    a.end().await;
}

fn inventory(seed: u8) -> Inventory {
    Inventory {
        hash: InventoryHash::from_bytes([seed; 32]),
        hardware: Hardware {
            vendor: None,
            model: None,
            serial: None,
            bios_version: None,
            bios_date: None,
            cpu_model: "cpu".into(),
            cpu_cores: 1,
            mem_total: 1,
        },
        os: OsInfo {
            id: "ubuntu".into(),
            version_id: "24.04".into(),
            pretty_name: String::new(),
            kernel: String::new(),
        },
        network: vec![],
        packages: vec![],
        updates: vec![],
        reboot_required: false,
    }
}

#[tokio::test(start_paused = true)]
async fn server_asks_for_inventory_only_when_hash_differs() {
    let store = Arc::new(FakeStore::default());
    let registry = Registry::default();

    // Server chưa có gì, agent chưa có gì.
    let mut a = connect(1, &store, &registry);
    assert!(a.hello().await);
    a.hang_up();
    a.end().await;

    // Server chưa có gì, agent có hash.
    let mut a = connect(1, &store, &registry);
    assert!(a.hello_with(Some(inventory(1).hash)).await);
    a.hang_up();
    a.end().await;

    *store.stored_hash.lock().unwrap() = Some(inventory(1).hash);

    // Trùng hash: không xin.
    let mut a = connect(1, &store, &registry);
    assert!(!a.hello_with(Some(inventory(1).hash)).await);
    a.hang_up();
    a.end().await;

    // Khác hash (ví dụ DB vừa khôi phục từ backup): xin.
    let mut a = connect(1, &store, &registry);
    assert!(a.hello_with(Some(inventory(2).hash)).await);
    a.hang_up();
    a.end().await;

    // Agent vừa khởi động, chưa thu xong: xin, để agent gửi ngay khi có.
    let mut a = connect(1, &store, &registry);
    assert!(a.hello_with(None).await);
    a.hang_up();
    a.end().await;
}

#[tokio::test(start_paused = true)]
async fn inventory_is_saved_but_does_not_count_as_heartbeat() {
    let store = Arc::new(FakeStore::default());
    let registry = Registry::default();
    let mut agent = connect(1, &store, &registry);
    agent.hello().await;
    let start = Instant::now();
    sleep(Duration::from_secs(60)).await;
    agent.send(AgentMessage::Inventory(Box::new(inventory(7))));
    wait_events(&store, 2).await;
    assert_eq!(*store.stored_hash.lock().unwrap(), Some(inventory(7).hash));
    assert_eq!(agent.end().await, SessionEnd::TimedOut);
    assert_eq!(start.elapsed(), PRESENCE_TIMEOUT);
    assert_eq!(
        store.events(),
        [Event::Online(1), Event::Inventory(1), Event::Offline(1)]
    );
}
