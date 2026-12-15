//! Giữ WebSocket tới server: mTLS bằng chứng chỉ đã enroll, gửi `hello`, chờ
//! `welcome`, rồi gửi heartbeat theo chu kỳ server yêu cầu. Mất kết nối thì
//! thử lại sau 1, 2, 4… giây, tối đa 60 giây.

use std::sync::Arc;
use std::time::Duration;

use anyhow::{Context, bail};
use fm_proto::{AgentFrame, AgentMessage, Hello, Hostname, ServerFrame, ServerMessage};
use futures_util::{SinkExt, StreamExt};
use rustls::RootCertStore;
use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, PrivateKeyDer, ServerName};
use tokio::io::{AsyncRead, AsyncWrite};
use tokio::net::TcpStream;
use tokio::time::{MissedTickBehavior, interval, sleep, timeout};
use tokio_rustls::TlsConnector;
use tokio_tungstenite::WebSocketStream;
use tokio_tungstenite::tungstenite::Message;

use crate::config::AgentConfig;
use crate::crypto_provider;
use crate::enroll::split_host_port;
use crate::metrics::Metrics;

const CONNECT_TIMEOUT: Duration = Duration::from_secs(15);
const WELCOME_TIMEOUT: Duration = Duration::from_secs(30);

/// Thời gian chờ trước lần kết nối lại: 1, 2, 4, … giây, tối đa 60 giây.
#[derive(Debug, Clone)]
pub struct Backoff {
    current: Duration,
}

impl Backoff {
    pub const MIN: Duration = Duration::from_secs(1);
    pub const MAX: Duration = Duration::from_secs(60);

    pub fn new() -> Self {
        Self { current: Self::MIN }
    }

    pub fn next_delay(&mut self) -> Duration {
        let delay = self.current;
        self.current = (self.current * 2).min(Self::MAX);
        delay
    }

    /// Gọi sau khi một phiên đã được server chấp nhận.
    pub fn reset(&mut self) {
        self.current = Self::MIN;
    }
}

impl Default for Backoff {
    fn default() -> Self {
        Self::new()
    }
}

/// Thông tin kết nối dựng từ `config.toml`.
pub struct Connector {
    server: String,
    host: String,
    port: u16,
    server_name: ServerName<'static>,
    tls: Arc<rustls::ClientConfig>,
}

impl Connector {
    pub fn from_config(cfg: &AgentConfig) -> anyhow::Result<Self> {
        let (host, port) = split_host_port(&cfg.server)?;
        let server_name = ServerName::try_from(host.to_owned())
            .with_context(|| format!("invalid server name {host:?}"))?;

        // Chỉ tin CA đã ghim lúc enroll, không tin CA của hệ thống.
        let mut roots = RootCertStore::empty();
        roots.add(
            CertificateDer::from_pem_file(&cfg.ca_file)
                .with_context(|| format!("read {}", cfg.ca_file.display()))?,
        )?;
        let cert = CertificateDer::from_pem_file(&cfg.cert_file)
            .with_context(|| format!("read {}", cfg.cert_file.display()))?;
        let key = PrivateKeyDer::from_pem_file(&cfg.key_file)
            .with_context(|| format!("read {}", cfg.key_file.display()))?;
        let tls = rustls::ClientConfig::builder_with_provider(crypto_provider())
            .with_protocol_versions(&[&rustls::version::TLS13])?
            .with_root_certificates(roots)
            .with_client_auth_cert(vec![cert], key)?;

        Ok(Self {
            server: cfg.server.clone(),
            host: host.to_owned(),
            port,
            server_name,
            tls: Arc::new(tls),
        })
    }

    pub async fn connect(
        &self,
    ) -> anyhow::Result<WebSocketStream<impl AsyncRead + AsyncWrite + Unpin + use<>>> {
        let tcp = TcpStream::connect((self.host.as_str(), self.port))
            .await
            .with_context(|| format!("connect to {}", self.server))?;
        let tls = TlsConnector::from(self.tls.clone())
            .connect(self.server_name.clone(), tcp)
            .await
            .context("TLS handshake failed")?;
        let url = format!("wss://{}/agent", self.server);
        let (ws, _) = tokio_tungstenite::client_async(url, tls)
            .await
            .context("WebSocket handshake failed")?;
        Ok(ws)
    }
}

/// Thông tin cố định gửi trong `hello`.
#[derive(Debug, Clone)]
pub struct AgentIdentity {
    pub agent_version: String,
    pub hostname: Hostname,
}

/// Chạy mãi: kết nối, giữ phiên, mất thì chờ backoff rồi kết nối lại.
pub async fn run_forever<M: Metrics>(
    connector: &Connector,
    identity: &AgentIdentity,
    metrics: &mut M,
) {
    let mut backoff = Backoff::new();
    loop {
        let mut welcomed = false;
        let result = match timeout(CONNECT_TIMEOUT, connector.connect()).await {
            Err(_) => Err(anyhow::anyhow!("connect timed out")),
            Ok(Err(err)) => Err(err),
            Ok(Ok(ws)) => session(ws, identity, metrics, &mut welcomed).await,
        };
        if welcomed {
            backoff.reset();
        }
        let delay = backoff.next_delay();
        match result {
            Ok(()) => tracing::info!(retry_in = ?delay, "server closed the connection"),
            Err(err) => {
                tracing::warn!(retry_in = ?delay, error = %format!("{err:#}"), "disconnected")
            }
        }
        sleep(delay).await;
    }
}

/// Một phiên trên WebSocket đã mở. Trả `Ok(())` khi server đóng kết nối.
pub async fn session<S, M>(
    mut ws: WebSocketStream<S>,
    identity: &AgentIdentity,
    metrics: &mut M,
    welcomed: &mut bool,
) -> anyhow::Result<()>
where
    S: AsyncRead + AsyncWrite + Unpin,
    M: Metrics,
{
    send(
        &mut ws,
        AgentMessage::Hello(Hello {
            agent_version: identity.agent_version.clone(),
            hostname: identity.hostname.clone(),
            inventory_hash: None,
        }),
    )
    .await?;

    let welcome = match timeout(WELCOME_TIMEOUT, recv(&mut ws)).await {
        Err(_) => bail!("no welcome from server"),
        Ok(Err(err)) => return Err(err),
        Ok(Ok(None)) => bail!("server closed the connection before welcome"),
        Ok(Ok(Some(ServerMessage::Welcome(w)))) => w,
        Ok(Ok(Some(_))) => bail!("expected welcome"),
    };
    *welcomed = true;
    let period = Duration::from_secs(u64::from(welcome.heartbeat_interval_s.get()));
    tracing::info!(?period, "connected");

    let mut ticker = interval(period);
    ticker.set_missed_tick_behavior(MissedTickBehavior::Delay);
    loop {
        tokio::select! {
            _ = ticker.tick() => {
                send(&mut ws, AgentMessage::Heartbeat(metrics.heartbeat())).await?;
            }
            msg = recv(&mut ws) => match msg? {
                None => return Ok(()),
                Some(ServerMessage::Welcome(_)) => tracing::debug!("ignoring extra welcome"),
                // Thực thi lệnh làm ở giai đoạn 2; giờ chỉ ghi log, không chạy gì.
                Some(ServerMessage::Command(cmd)) => {
                    tracing::warn!(cmd_id = %cmd.cmd_id, "commands are not supported yet; ignored");
                }
            },
        }
    }
}

async fn send<S>(ws: &mut WebSocketStream<S>, msg: AgentMessage) -> anyhow::Result<()>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let text = serde_json::to_string(&AgentFrame::new(msg))?;
    ws.send(Message::Text(text.into())).await?;
    Ok(())
}

/// Tin nhắn tiếp theo từ server; `None` khi server đóng kết nối.
async fn recv<S>(ws: &mut WebSocketStream<S>) -> anyhow::Result<Option<ServerMessage>>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    loop {
        let msg = match ws.next().await {
            None => return Ok(None),
            Some(msg) => msg?,
        };
        match msg {
            Message::Text(text) => {
                let frame: ServerFrame =
                    serde_json::from_str(text.as_str()).context("invalid message from server")?;
                return Ok(Some(frame.msg));
            }
            Message::Close(_) => return Ok(None),
            Message::Binary(_) => bail!("unexpected binary message from server"),
            // tungstenite tự trả lời ping.
            Message::Ping(_) | Message::Pong(_) | Message::Frame(_) => {}
        }
    }
}

#[cfg(test)]
mod tests {
    use super::Backoff;
    use std::time::Duration;

    #[test]
    fn backoff_doubles_up_to_sixty_seconds_and_resets() {
        let mut b = Backoff::new();
        let delays: Vec<u64> = (0..9).map(|_| b.next_delay().as_secs()).collect();
        assert_eq!(delays, [1, 2, 4, 8, 16, 32, 60, 60, 60]);
        b.reset();
        assert_eq!(b.next_delay(), Duration::from_secs(1));
        assert_eq!(b.next_delay(), Duration::from_secs(2));
    }
}
