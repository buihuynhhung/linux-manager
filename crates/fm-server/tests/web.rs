#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

//! Trang quản lý đầu-cuối qua HTTP thật: đăng nhập, TOTP, thiết lập lần đầu,
//! cookie, chống CSRF, trang máy, tìm phần mềm, SSE; và TLS với CA web P-256.

mod common;

use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use common::TempDir;
use fm_proto::{
    CpuPct, DiskUsage, Hardware, Heartbeat, Hello, Hostname, Inventory, InventoryHash, NetIface,
    OsInfo, Package, PackageSource, PendingUpdate,
};
use fm_server::auth::{self, LoginLimiter, PasswordHashing};
use fm_server::pki::Ca;
use fm_server::presence::{Registry, StateStore};
use fm_server::state::SqliteStore;
use fm_server::web::{self, WebState};
use fm_server::{db, unix_now};
use http_body_util::{BodyExt, Full};
use hyper::body::{Bytes, Incoming};
use hyper::{Request, Response, StatusCode};
use hyper_util::rt::TokioIo;
use rustls::RootCertStore;
use rustls::pki_types::ServerName;
use sqlx::SqlitePool;
use tokio::net::{TcpListener, TcpStream};

struct Web {
    addr: SocketAddr,
    pool: SqlitePool,
    store: SqliteStore,
    temp_password: String,
}

async fn start_with(limiter: LoginLimiter) -> Web {
    let pool = db::open_in_memory().await.unwrap();
    let store = SqliteStore::new(pool.clone());
    let mut state = WebState::new(pool.clone(), store.clone(), Registry::default());
    state.hashing = PasswordHashing::insecure_fast_for_tests().unwrap();
    state.limiter = limiter;
    let temp_password = auth::ensure_first_admin(&pool, &state.hashing, unix_now())
        .await
        .unwrap()
        .unwrap();
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(web::serve(listener, None, web::router(state)));
    Web {
        addr,
        pool,
        store,
        temp_password,
    }
}

async fn start() -> Web {
    start_with(LoginLimiter::default()).await
}

struct Resp {
    status: StatusCode,
    headers: hyper::HeaderMap,
    body: String,
}

impl Resp {
    fn header(&self, name: &str) -> &str {
        self.headers
            .get(name)
            .and_then(|v| v.to_str().ok())
            .unwrap_or("")
    }

    fn location(&self) -> &str {
        self.header("location")
    }

    /// Token session trong `Set-Cookie` (chuỗi rỗng nếu cookie bị xóa).
    fn session(&self) -> Option<String> {
        let cookie = self.header("set-cookie");
        let rest = cookie.strip_prefix(&format!("{}=", web::SESSION_COOKIE))?;
        Some(rest.split(';').next().unwrap_or("").to_owned())
    }
}

fn form(fields: &[(&str, &str)]) -> String {
    let enc = |s: &str| {
        let mut out = String::new();
        for b in s.bytes() {
            if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'.' | b'_' | b'~') {
                out.push(char::from(b));
            } else {
                out.push_str(&format!("%{b:02X}"));
            }
        }
        out
    };
    fields
        .iter()
        .map(|(k, v)| format!("{}={}", enc(k), enc(v)))
        .collect::<Vec<_>>()
        .join("&")
}

async fn send_raw(
    addr: SocketAddr,
    method: &str,
    path: &str,
    cookie: Option<&str>,
    extra: &[(&str, &str)],
    body: Option<String>,
) -> Response<Incoming> {
    let tcp = TcpStream::connect(addr).await.unwrap();
    let (mut sender, conn) = hyper::client::conn::http1::handshake(TokioIo::new(tcp))
        .await
        .unwrap();
    tokio::spawn(conn);
    let mut req = Request::builder()
        .method(method)
        .uri(path)
        .header("host", addr.to_string());
    if let Some(token) = cookie {
        req = req.header("cookie", format!("{}={token}", web::SESSION_COOKIE));
    }
    if body.is_some() {
        req = req.header("content-type", "application/x-www-form-urlencoded");
    }
    for (k, v) in extra {
        req = req.header(*k, *v);
    }
    let req = req
        .body(Full::new(Bytes::from(body.unwrap_or_default())))
        .unwrap();
    sender.send_request(req).await.unwrap()
}

async fn send(
    web: &Web,
    method: &str,
    path: &str,
    cookie: Option<&str>,
    extra: &[(&str, &str)],
    body: Option<String>,
) -> Resp {
    let resp = send_raw(web.addr, method, path, cookie, extra, body).await;
    let status = resp.status();
    let headers = resp.headers().clone();
    let bytes = resp.into_body().collect().await.unwrap().to_bytes();
    Resp {
        status,
        headers,
        body: String::from_utf8_lossy(&bytes).into_owned(),
    }
}

async fn get(web: &Web, path: &str, cookie: Option<&str>) -> Resp {
    send(web, "GET", path, cookie, &[], None).await
}

async fn post(web: &Web, path: &str, cookie: Option<&str>, fields: &[(&str, &str)]) -> Resp {
    send(web, "POST", path, cookie, &[], Some(form(fields))).await
}

fn secret_from_setup_page(body: &str) -> String {
    let start = body.find(r#"<code class="secret">"#).unwrap() + r#"<code class="secret">"#.len();
    let end = start + body[start..].find("</code>").unwrap();
    body[start..end].to_owned()
}

const NEW_PASSWORD: &str = "a long new password";

/// Đăng nhập lần đầu bằng mật khẩu tạm, đặt mật khẩu mới và TOTP.
/// Trả (cookie session đầy đủ, TOTP secret).
async fn first_login(web: &Web) -> (String, String) {
    let r = post(
        web,
        "/login",
        None,
        &[("username", "admin"), ("password", &web.temp_password)],
    )
    .await;
    assert_eq!(r.status, StatusCode::SEE_OTHER);
    assert_eq!(r.location(), "/setup");
    let pending = r.session().unwrap();

    let page = get(web, "/setup", Some(&pending)).await;
    assert_eq!(page.status, StatusCode::OK);
    assert!(page.body.contains("<svg"), "QR code shown");
    let secret = secret_from_setup_page(&page.body);
    let code = auth::current_totp(&secret, unix_now()).unwrap();

    let r = post(
        web,
        "/setup",
        Some(&pending),
        &[
            ("password", NEW_PASSWORD),
            ("confirm", NEW_PASSWORD),
            ("code", &code),
        ],
    )
    .await;
    assert_eq!(r.status, StatusCode::SEE_OTHER, "{}", r.body);
    assert_eq!(r.location(), "/");
    let full = r.session().unwrap();
    assert_ne!(full, pending, "session token rotates after login");
    (full, secret)
}

/// Cho phép dùng lại mã TOTP hiện tại (test không chờ được 30 giây).
async fn forget_last_totp_step(web: &Web) {
    sqlx::query!("UPDATE users SET totp_last_step = 0")
        .execute(&web.pool)
        .await
        .unwrap();
}

#[tokio::test]
async fn first_admin_is_created_once() {
    let web = start().await;
    let again = auth::ensure_first_admin(&web.pool, &PasswordHashing::default(), unix_now())
        .await
        .unwrap();
    assert!(again.is_none());
    let row = sqlx::query!("SELECT username, role, totp_secret FROM users")
        .fetch_one(&web.pool)
        .await
        .unwrap();
    assert_eq!(
        (row.username.as_str(), row.role.as_str()),
        ("admin", "admin")
    );
    assert!(row.totp_secret.is_none(), "TOTP set up on first login");
    let audits = sqlx::query_scalar!("SELECT COUNT(*) FROM audit_log WHERE action = 'user.create'")
        .fetch_one(&web.pool)
        .await
        .unwrap();
    assert_eq!(audits, 1);
    // DB chỉ có chuỗi argon2id, không có mật khẩu.
    let hash = sqlx::query_scalar!("SELECT password_hash FROM users")
        .fetch_one(&web.pool)
        .await
        .unwrap();
    assert!(hash.starts_with("$argon2id$"));
    assert!(!hash.contains(&web.temp_password));
}

#[tokio::test]
async fn pages_require_login() {
    let web = start().await;
    let r = get(&web, "/", None).await;
    assert_eq!(r.status, StatusCode::SEE_OTHER);
    assert_eq!(r.location(), "/login");

    // htmx nhận 401 + HX-Redirect thay vì trang đăng nhập chèn vào giữa bảng.
    let r = send(
        &web,
        "GET",
        "/machines/1/row",
        None,
        &[("HX-Request", "true")],
        None,
    )
    .await;
    assert_eq!(r.status, StatusCode::UNAUTHORIZED);
    assert_eq!(r.header("hx-redirect"), "/login");

    // Cookie rác hoặc token không tồn tại.
    let r = get(&web, "/", Some("not-a-token")).await;
    assert_eq!(r.location(), "/login");
    let r = get(&web, "/", Some(&"ab".repeat(32))).await;
    assert_eq!(r.location(), "/login");

    assert_eq!(get(&web, "/healthz", None).await.body, "ok");
}

#[tokio::test]
async fn first_login_forces_password_change_and_totp_setup() {
    let web = start().await;

    // Mật khẩu sai.
    let r = post(
        &web,
        "/login",
        None,
        &[("username", "admin"), ("password", "nope")],
    )
    .await;
    assert_eq!(r.status, StatusCode::UNAUTHORIZED);
    assert!(r.body.contains("Sai tài khoản hoặc mật khẩu"));
    assert!(r.session().is_none());

    // Mật khẩu tạm đúng nhưng chưa có TOTP: session chờ chỉ mở được /setup.
    let r = post(
        &web,
        "/login",
        None,
        &[("username", "admin"), ("password", &web.temp_password)],
    )
    .await;
    let pending = r.session().unwrap();
    assert_eq!(get(&web, "/", Some(&pending)).await.location(), "/login");
    let page = get(&web, "/setup", Some(&pending)).await;
    let secret = secret_from_setup_page(&page.body);
    // Tải lại trang setup giữ cùng secret.
    assert_eq!(
        secret_from_setup_page(&get(&web, "/setup", Some(&pending)).await.body),
        secret
    );
    let code = auth::current_totp(&secret, unix_now()).unwrap();

    // Mật khẩu ngắn, không khớp, trùng mật khẩu tạm, mã sai: đều bị từ chối.
    for (pw, confirm, code, why) in [
        ("short", "short", code.as_str(), "ít nhất"),
        (
            NEW_PASSWORD,
            "something else!!",
            code.as_str(),
            "không khớp",
        ),
        (
            web.temp_password.as_str(),
            web.temp_password.as_str(),
            code.as_str(),
            "khác mật khẩu hiện tại",
        ),
        (
            NEW_PASSWORD,
            NEW_PASSWORD,
            "000000",
            "Mã xác thực không đúng",
        ),
    ] {
        let r = post(
            &web,
            "/setup",
            Some(&pending),
            &[("password", pw), ("confirm", confirm), ("code", code)],
        )
        .await;
        assert_eq!(r.status, StatusCode::BAD_REQUEST);
        assert!(r.body.contains(why), "expected {why:?}");
    }

    let r = post(
        &web,
        "/setup",
        Some(&pending),
        &[
            ("password", NEW_PASSWORD),
            ("confirm", NEW_PASSWORD),
            ("code", &code),
        ],
    )
    .await;
    assert_eq!(r.location(), "/");
    let full = r.session().unwrap();

    // Session chờ cũ không còn dùng được.
    assert_eq!(
        get(&web, "/setup", Some(&pending)).await.location(),
        "/login"
    );
    let home = get(&web, "/", Some(&full)).await;
    assert_eq!(home.status, StatusCode::OK);
    assert!(home.body.contains("Chưa có máy nào"));

    // Mật khẩu tạm hết tác dụng.
    let r = post(
        &web,
        "/login",
        None,
        &[("username", "admin"), ("password", &web.temp_password)],
    )
    .await;
    assert_eq!(r.status, StatusCode::UNAUTHORIZED);

    let actions = sqlx::query_scalar!("SELECT action FROM audit_log ORDER BY id")
        .fetch_all(&web.pool)
        .await
        .unwrap();
    assert_eq!(
        actions,
        [
            "user.create",
            "login.fail",
            "user.setup",
            "login",
            "login.fail"
        ]
    );
}

#[tokio::test]
async fn login_with_totp_and_logout() {
    let web = start().await;
    let (full, secret) = first_login(&web).await;

    // Đăng xuất: cookie bị xóa, session mất hiệu lực.
    let r = post(&web, "/logout", Some(&full), &[]).await;
    assert_eq!(r.location(), "/login");
    assert_eq!(r.session().as_deref(), Some(""));
    assert_eq!(get(&web, "/", Some(&full)).await.location(), "/login");

    // Đăng nhập lại: mật khẩu rồi mã TOTP. Tên tài khoản không phân biệt hoa thường.
    let r = post(
        &web,
        "/login",
        None,
        &[("username", "Admin"), ("password", NEW_PASSWORD)],
    )
    .await;
    assert_eq!(r.location(), "/login/totp");
    let pending = r.session().unwrap();
    assert_eq!(get(&web, "/", Some(&pending)).await.location(), "/login");

    // Mã vừa dùng lúc setup không dùng lại được.
    let code = auth::current_totp(&secret, unix_now()).unwrap();
    let r = post(&web, "/login/totp", Some(&pending), &[("code", &code)]).await;
    assert_eq!(r.status, StatusCode::UNAUTHORIZED);
    assert!(r.body.contains("đã dùng"));

    forget_last_totp_step(&web).await;
    let r = post(&web, "/login/totp", Some(&pending), &[("code", &code)]).await;
    assert_eq!(r.location(), "/");
    let full = r.session().unwrap();
    assert_eq!(get(&web, "/", Some(&full)).await.status, StatusCode::OK);
    // Đã đăng nhập thì /login chuyển về trang chính.
    assert_eq!(get(&web, "/login", Some(&full)).await.location(), "/");
}

#[tokio::test]
async fn session_cookie_has_strict_flags_and_eight_hour_lifetime() {
    let web = start().await;
    let r = post(
        &web,
        "/login",
        None,
        &[("username", "admin"), ("password", &web.temp_password)],
    )
    .await;
    let cookie = r.header("set-cookie").to_owned();
    for flag in [
        "Path=/",
        "Secure",
        "HttpOnly",
        "SameSite=Strict",
        "Max-Age=600",
    ] {
        assert!(cookie.contains(flag), "{cookie}");
    }
    assert!(!cookie.contains("Domain"), "__Host- cookies have no Domain");

    let (_, _) = {
        let pending = r.session().unwrap();
        let secret = secret_from_setup_page(&get(&web, "/setup", Some(&pending)).await.body);
        let code = auth::current_totp(&secret, unix_now()).unwrap();
        let r = post(
            &web,
            "/setup",
            Some(&pending),
            &[
                ("password", NEW_PASSWORD),
                ("confirm", NEW_PASSWORD),
                ("code", &code),
            ],
        )
        .await;
        let cookie = r.header("set-cookie");
        assert!(cookie.contains("Max-Age=28800"), "{cookie}");
        (pending, secret)
    };

    // Hạn lưu trong DB: 8 giờ.
    let ttl =
        sqlx::query_scalar!("SELECT expires_at - created_at FROM sessions WHERE stage = 'full'")
            .fetch_one(&web.pool)
            .await
            .unwrap();
    assert_eq!(ttl, 8 * 3600);
    // DB chỉ có hash của token.
    let stored = sqlx::query_scalar!("SELECT token_hash FROM sessions")
        .fetch_all(&web.pool)
        .await
        .unwrap();
    let token = r.session().unwrap();
    assert!(!stored.contains(&Some(token)));
}

#[tokio::test]
async fn expired_session_is_rejected() {
    let web = start().await;
    let (full, _) = first_login(&web).await;
    sqlx::query!("UPDATE sessions SET expires_at = 0")
        .execute(&web.pool)
        .await
        .unwrap();
    assert_eq!(get(&web, "/", Some(&full)).await.location(), "/login");
}

#[tokio::test]
async fn too_many_wrong_totp_codes_end_the_pending_session() {
    let web = start().await;
    let (full, _) = first_login(&web).await;
    post(&web, "/logout", Some(&full), &[]).await;
    let r = post(
        &web,
        "/login",
        None,
        &[("username", "admin"), ("password", NEW_PASSWORD)],
    )
    .await;
    let pending = r.session().unwrap();
    for i in 1..=auth::MAX_TOTP_ATTEMPTS {
        let r = post(&web, "/login/totp", Some(&pending), &[("code", "000000")]).await;
        assert_eq!(r.status, StatusCode::UNAUTHORIZED);
        if i == auth::MAX_TOTP_ATTEMPTS {
            assert!(r.body.contains("Đăng nhập lại"));
        }
    }
    assert_eq!(
        get(&web, "/login/totp", Some(&pending)).await.location(),
        "/login"
    );
}

#[tokio::test]
async fn repeated_failures_block_the_ip() {
    let web = start_with(LoginLimiter::new(3, 900)).await;
    for _ in 0..3 {
        let r = post(
            &web,
            "/login",
            None,
            &[("username", "admin"), ("password", "x")],
        )
        .await;
        assert_eq!(r.status, StatusCode::UNAUTHORIZED);
    }
    // Kể cả mật khẩu đúng cũng bị chặn tới hết cửa sổ.
    let r = post(
        &web,
        "/login",
        None,
        &[("username", "admin"), ("password", &web.temp_password)],
    )
    .await;
    assert_eq!(r.status, StatusCode::TOO_MANY_REQUESTS);
    assert!(r.session().is_none());
}

#[tokio::test]
async fn cross_origin_posts_are_refused() {
    let web = start().await;
    let body = form(&[("username", "admin"), ("password", &web.temp_password)]);
    let r = send(
        &web,
        "POST",
        "/login",
        None,
        &[("origin", "https://evil.example")],
        Some(body.clone()),
    )
    .await;
    assert_eq!(r.status, StatusCode::FORBIDDEN);
    let same = format!("http://{}", web.addr);
    let r = send(
        &web,
        "POST",
        "/login",
        None,
        &[("origin", &same)],
        Some(body),
    )
    .await;
    assert_eq!(r.status, StatusCode::SEE_OTHER);
}

#[tokio::test]
async fn security_headers_and_static_files() {
    let web = start().await;
    let r = get(&web, "/login", None).await;
    assert!(
        r.header("content-security-policy")
            .contains("script-src 'self'")
    );
    assert!(
        r.header("content-security-policy")
            .contains("frame-ancestors 'none'")
    );
    assert_eq!(r.header("x-content-type-options"), "nosniff");
    // Trình duyệt chỉ gửi `Origin` thật khi chính sách không phải `no-referrer`;
    // với `no-referrer` form gửi `Origin: null` và bị chặn (403).
    assert_eq!(r.header("referrer-policy"), "same-origin");
    assert_eq!(r.header("cache-control"), "no-store");

    let js = get(&web, "/static/htmx.min.js", None).await;
    assert_eq!(js.status, StatusCode::OK);
    assert!(js.header("content-type").starts_with("text/javascript"));
    assert!(js.body.contains("htmx"));
    assert_eq!(
        get(&web, "/static/app.css", None).await.status,
        StatusCode::OK
    );
    assert_eq!(
        get(&web, "/static/nope.js", None).await.status,
        StatusCode::NOT_FOUND
    );
    assert_eq!(
        get(&web, "/static/../Cargo.toml", None).await.status,
        StatusCode::NOT_FOUND
    );
}

async fn add_machine(web: &Web, hostname: &str) -> i64 {
    let fp = fm_proto::hex::encode(&fm_server::pki::random_bytes::<32>().unwrap());
    sqlx::query_scalar!(
        r#"INSERT INTO machines (hostname, cert_fingerprint, enrolled_at)
           VALUES (?, ?, ?) RETURNING id AS "id!""#,
        hostname,
        fp,
        1_765_000_000_i64
    )
    .fetch_one(&web.pool)
    .await
    .unwrap()
}

fn sample_inventory() -> Inventory {
    Inventory {
        hash: InventoryHash::from_bytes([3; 32]),
        hardware: Hardware {
            vendor: Some("Dell Inc.".into()),
            model: Some("OptiPlex 7090".into()),
            serial: Some("ABC1234".into()),
            bios_version: Some("1.20.0".into()),
            bios_date: Some("05/01/2024".into()),
            cpu_model: "Intel(R) Core(TM) i5-10500".into(),
            cpu_cores: 12,
            mem_total: 16 * 1024 * 1024 * 1024,
        },
        os: OsInfo {
            id: "ubuntu".into(),
            version_id: "24.04".into(),
            pretty_name: "Ubuntu 24.04.1 LTS".into(),
            kernel: "6.8.0-49-generic".into(),
        },
        network: vec![NetIface {
            name: "enp1s0".into(),
            mac: Some("aa:bb:cc:00:11:22".into()),
            ips: vec!["192.168.1.20".parse().unwrap()],
        }],
        packages: vec![
            Package {
                name: "bash".into(),
                version: "5.2".into(),
                source: PackageSource::Deb,
            },
            Package {
                name: "libreoffice-calc".into(),
                version: "24.2".into(),
                source: PackageSource::Deb,
            },
            Package {
                name: "lib_under%score".into(),
                version: "1".into(),
                source: PackageSource::Deb,
            },
            Package {
                name: "firefox".into(),
                version: "133.0".into(),
                source: PackageSource::Snap,
            },
        ],
        updates: vec![
            PendingUpdate {
                name: "bash".into(),
                version: "5.3".into(),
                security: true,
            },
            PendingUpdate {
                name: "vim".into(),
                version: "9.2".into(),
                security: false,
            },
        ],
        reboot_required: true,
        auto_upgrades: None,
    }
}

fn hello(hostname: &str) -> Hello {
    Hello {
        agent_version: "0.1.0".into(),
        hostname: Hostname::new(hostname.into()).unwrap(),
        inventory_hash: None,
    }
}

#[tokio::test]
async fn machine_list_and_detail_show_state_and_inventory() {
    let web = start().await;
    let (full, _) = first_login(&web).await;

    let ws1 = add_machine(&web, "ws-ketoan-01").await;
    let ws2 = add_machine(&web, "<b>bad</b>").await;
    let revoked = add_machine(&web, "ws-revoked").await;
    sqlx::query!(
        "UPDATE machines SET cert_fingerprint = NULL WHERE id = ?",
        revoked
    )
    .execute(&web.pool)
    .await
    .unwrap();
    web.store.online(ws1, &hello("ws-ketoan-01")).await.unwrap();
    web.store
        .heartbeat(
            ws1,
            &Heartbeat {
                cpu_pct: CpuPct::new(37.0).unwrap(),
                mem_used: 4 * 1024 * 1024 * 1024,
                mem_total: 16 * 1024 * 1024 * 1024,
                disks: vec![DiskUsage {
                    mount: "/".into(),
                    total: 200,
                    used: 50,
                }],
                uptime_s: 2 * 86_400 + 3600,
                ips: vec!["10.8.0.12".parse().unwrap()],
                logged_users: vec!["hung".into()],
                user_activity: None,
                top_procs: None,
            },
        )
        .await
        .unwrap();
    web.store.inventory(ws1, &sample_inventory()).await.unwrap();

    let list = get(&web, "/", Some(&full)).await;
    assert_eq!(list.status, StatusCode::OK);
    let b = &list.body;
    assert!(b.contains("1/2 online"), "revoked machine is hidden");
    assert!(b.contains("ws-ketoan-01"));
    assert!(b.contains("Ubuntu 24.04.1 LTS"));
    assert!(b.contains("1 bảo mật"));
    assert!(b.contains("Cần khởi động lại"));
    assert!(!b.contains("ws-revoked"));
    // Dữ liệu từ máy được escape.
    assert!(b.contains("&#60;b&#62;bad&#60;/b&#62;") || b.contains("&lt;b&gt;bad&lt;/b&gt;"));
    assert!(!b.contains("<b>bad</b>"));
    assert!(b.contains(&format!(r#"data-machine="{ws2}""#)));

    let d = get(&web, &format!("/machines/{ws1}"), Some(&full)).await;
    assert_eq!(d.status, StatusCode::OK);
    for text in [
        "OptiPlex 7090",
        "ABC1234",
        "12 luồng",
        "16.0 GiB",
        "6.8.0-49-generic",
        "aa:bb:cc:00:11:22",
        "37%",
        "4.0 GiB / 16.0 GiB",
        "2 ngày 1 giờ",
        "hung",
        "(25%)",
        "4 gói",
        "libreoffice-calc",
        "firefox",
    ] {
        assert!(d.body.contains(text), "detail page lacks {text:?}");
    }

    // Tìm phần mềm (htmx partial). `%` và `_` là ký tự thường, không phải wildcard.
    let p = get(
        &web,
        &format!("/machines/{ws1}/packages?q=libre"),
        Some(&full),
    )
    .await;
    assert!(p.body.contains("libreoffice-calc"));
    assert!(!p.body.contains("bash"));
    assert!(p.body.contains("1 / 4 gói"));
    let p = get(&web, &format!("/machines/{ws1}/packages?q=_"), Some(&full)).await;
    assert!(p.body.contains("lib_under%score"));
    assert!(!p.body.contains("firefox"));
    let p = get(
        &web,
        &format!("/machines/{ws1}/packages?q=%25"),
        Some(&full),
    )
    .await;
    assert!(p.body.contains("1 / 4 gói"), "{}", p.body);

    // Máy chưa có heartbeat/inventory vẫn mở được trang.
    let d2 = get(&web, &format!("/machines/{ws2}"), Some(&full)).await;
    assert!(d2.body.contains("Chưa có inventory"));
    assert!(d2.body.contains("Chưa có heartbeat"));
    // Máy đã thu hồi hoặc không tồn tại.
    assert_eq!(
        get(&web, &format!("/machines/{revoked}"), Some(&full))
            .await
            .status,
        StatusCode::NOT_FOUND
    );
    assert_eq!(
        get(&web, "/machines/9999", Some(&full)).await.status,
        StatusCode::NOT_FOUND
    );
    for path in ["packages", "commands"] {
        assert_eq!(
            get(&web, &format!("/machines/{revoked}/{path}"), Some(&full))
                .await
                .status,
            StatusCode::NOT_FOUND,
            "{path} of a revoked machine"
        );
    }
    // Admin thấy mục Người dùng trên menu.
    assert!(d2.body.contains(r#"href="/users""#));

    // Partial dùng khi có sự kiện SSE.
    let row = get(&web, &format!("/machines/{ws1}/row"), Some(&full)).await;
    assert!(row.body.trim_start().starts_with("<tr"));
    assert!(row.body.contains("Online"));
    web.store.offline(ws1).await.unwrap();
    let status = get(&web, &format!("/machines/{ws1}/status"), Some(&full)).await;
    assert!(status.body.contains("Offline"));
    assert!(status.body.contains("liên lạc lần cuối"));
}

#[tokio::test]
async fn sse_reports_machines_going_online_and_offline() {
    let web = start().await;
    let (full, _) = first_login(&web).await;
    let id = add_machine(&web, "ws1").await;

    let resp = send_raw(web.addr, "GET", "/events", Some(&full), &[], None).await;
    assert_eq!(resp.status(), StatusCode::OK);
    assert!(
        resp.headers()["content-type"]
            .to_str()
            .unwrap()
            .starts_with("text/event-stream")
    );
    let mut body = resp.into_body();

    // Chờ handler đăng ký nghe rồi mới phát sự kiện.
    tokio::time::sleep(Duration::from_millis(100)).await;
    web.store.online(id, &hello("ws1")).await.unwrap();
    web.store.offline(id).await.unwrap();

    let mut text = String::new();
    let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
    while text.matches("event: machine").count() < 2 {
        let frame = tokio::time::timeout_at(deadline, body.frame())
            .await
            .expect("SSE events within 5 s")
            .unwrap()
            .unwrap();
        if let Ok(data) = frame.into_data() {
            text.push_str(&String::from_utf8_lossy(&data));
        }
    }
    assert!(text.contains(&format!("data: {id}")), "{text}");

    // Không đăng nhập thì không nghe được.
    let r = get(&web, "/events", None).await;
    assert_eq!(r.location(), "/login");
}

#[tokio::test]
async fn https_with_the_web_ca_works_for_browsers() {
    let dir = TempDir::new("web-tls");
    let now = time::OffsetDateTime::now_utc();
    let web_ca = Ca::load_or_create_web(&dir.0, now).unwrap();
    // Đọc lại từ file cho cùng kết quả.
    let again = Ca::load_or_create_web(&dir.0, now).unwrap();
    assert_eq!(web_ca.fingerprint(), again.fingerprint());
    // Hai CA khác nhau, không dùng chung file.
    let agent_ca = Ca::load_or_create(&dir.0, now).unwrap();
    assert_ne!(agent_ca.fingerprint(), web_ca.fingerprint());
    assert!(web_ca.cert_pem().contains("BEGIN CERTIFICATE"));

    let tls = web::tls_config(&web_ca, &["127.0.0.1".to_owned()], None).unwrap();
    let pool = db::open_in_memory().await.unwrap();
    let state = WebState::new(pool.clone(), SqliteStore::new(pool), Registry::default());
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(web::serve(listener, Some(tls), web::router(state)));

    // Client tin web-ca.crt, TLS 1.2 hoặc 1.3 như trình duyệt.
    let mut roots = RootCertStore::empty();
    roots.add(web_ca.cert_der().clone()).unwrap();
    let client = rustls::ClientConfig::builder_with_provider(fm_server::crypto_provider())
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_root_certificates(roots)
        .with_no_client_auth();
    let tcp = TcpStream::connect(addr).await.unwrap();
    let stream = tokio_rustls::TlsConnector::from(Arc::new(client))
        .connect(ServerName::try_from("127.0.0.1").unwrap(), tcp)
        .await
        .expect("TLS handshake");
    // Trình duyệt không nhận ed25519: cả chứng chỉ lá lẫn CA phải là ECDSA P-256.
    const ED25519_OID: &[u8] = &[0x06, 0x03, 0x2b, 0x65, 0x70];
    const ECDSA_SHA256_OID: &[u8] = &[0x06, 0x08, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x04, 0x03, 0x02];
    const P256_OID: &[u8] = &[0x06, 0x08, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07];
    let chain = stream.get_ref().1.peer_certificates().unwrap();
    assert_eq!(chain.len(), 2, "leaf + web CA");
    let has = |der: &[u8], oid: &[u8]| der.windows(oid.len()).any(|w| w == oid);
    for cert in chain {
        assert!(has(cert, ECDSA_SHA256_OID) && has(cert, P256_OID));
        assert!(!has(cert, ED25519_OID));
    }
    let (mut sender, conn) = hyper::client::conn::http1::handshake(TokioIo::new(stream))
        .await
        .unwrap();
    tokio::spawn(conn);
    let resp = sender
        .send_request(
            Request::get("/healthz")
                .header("host", "127.0.0.1")
                .body(Full::new(Bytes::new()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
}

async fn commands_of(
    web: &Web,
    machine: i64,
) -> Vec<(String, String, Option<String>, Option<i64>)> {
    sqlx::query!(
        "SELECT action, status, params_json, created_by FROM commands
         WHERE machine_id = ? ORDER BY created_at, rowid",
        machine
    )
    .fetch_all(&web.pool)
    .await
    .unwrap()
    .into_iter()
    .map(|r| (r.action, r.status, r.params_json, r.created_by))
    .collect()
}

async fn admin_id(web: &Web) -> i64 {
    sqlx::query_scalar!(r#"SELECT id AS "id!" FROM users WHERE username = 'admin'"#)
        .fetch_one(&web.pool)
        .await
        .unwrap()
}

#[tokio::test]
async fn refresh_and_update_buttons_queue_commands_with_audit() {
    let web = start().await;
    let (full, _) = first_login(&web).await;
    let ws = add_machine(&web, "ws-01").await;
    let path = format!("/machines/{ws}/commands");

    let page = get(&web, &format!("/machines/{ws}"), Some(&full)).await;
    assert!(page.body.contains("Điều khiển"));
    assert!(page.body.contains("Chưa có lệnh nào."));

    let r = post(&web, &path, Some(&full), &[("action", "refresh")]).await;
    assert_eq!(r.status, StatusCode::SEE_OTHER, "{}", r.body);
    assert_eq!(r.location(), format!("/machines/{ws}"));
    let r = post(
        &web,
        &path,
        Some(&full),
        &[("action", "update"), ("mode", "security")],
    )
    .await;
    assert_eq!(r.status, StatusCode::SEE_OTHER);

    let admin = admin_id(&web).await;
    assert_eq!(
        commands_of(&web, ws).await,
        [
            ("refresh".into(), "pending".into(), None, Some(admin)),
            (
                "update".into(),
                "pending".into(),
                Some(r#"{"mode":"security"}"#.into()),
                Some(admin)
            ),
        ]
    );
    let audits = sqlx::query!(
        "SELECT user_id, target FROM audit_log WHERE action = 'command.create' ORDER BY id"
    )
    .fetch_all(&web.pool)
    .await
    .unwrap();
    assert_eq!(audits.len(), 2);
    assert_eq!(audits[0].user_id, Some(admin));
    assert_eq!(
        audits[0].target.as_deref(),
        Some(format!("machine:{ws}").as_str())
    );

    let page = get(&web, &format!("/machines/{ws}"), Some(&full)).await;
    assert!(page.body.contains("Làm mới inventory"));
    assert!(page.body.contains("Cập nhật bản vá bảo mật"));
    assert!(page.body.contains("Đang chờ"));

    // Lệnh không có trong danh sách cố định bị từ chối.
    let r = post(&web, &path, Some(&full), &[("action", "shell")]).await;
    assert_eq!(r.status, StatusCode::BAD_REQUEST);
    let r = post(
        &web,
        &path,
        Some(&full),
        &[("action", "update"), ("mode", "x")],
    )
    .await;
    assert_eq!(r.status, StatusCode::BAD_REQUEST);
    assert_eq!(commands_of(&web, ws).await.len(), 2);
}

#[tokio::test]
async fn restart_and_shutdown_need_a_second_confirmation() {
    let web = start().await;
    let (full, _) = first_login(&web).await;
    let ws = add_machine(&web, "ws-02").await;
    let path = format!("/machines/{ws}/commands");
    let fields = [
        ("action", "reboot"),
        ("delay_min", "5"),
        ("message", "Lưu bài \"gấp\"\r\n<b>nhé</b>"),
    ];

    // Bước 1: chỉ hiện trang xác nhận, chưa tạo lệnh.
    let r = post(&web, &path, Some(&full), &fields).await;
    assert_eq!(r.status, StatusCode::OK);
    assert!(r.body.contains("Khởi động lại máy ws-02?"));
    assert!(r.body.contains(r#"name="confirm" value="1""#));
    assert!(r.body.contains("Máy đang offline"));
    assert!(!r.body.contains("<b>nhé"), "message is escaped");
    assert!(commands_of(&web, ws).await.is_empty());

    // Bước 2: xác nhận.
    let mut confirmed = fields.to_vec();
    confirmed.push(("confirm", "1"));
    let r = post(&web, &path, Some(&full), &confirmed).await;
    assert_eq!(r.status, StatusCode::SEE_OTHER, "{}", r.body);
    let cmds = commands_of(&web, ws).await;
    assert_eq!(cmds.len(), 1);
    assert_eq!(cmds[0].0, "reboot");
    let params: serde_json::Value = serde_json::from_str(cmds[0].2.as_deref().unwrap()).unwrap();
    assert_eq!(params["delay_min"], 5);
    assert_eq!(params["message"], "Lưu bài \"gấp\"\n<b>nhé</b>");

    // Ngoài phạm vi 0–30 phút: từ chối, kể cả ở bước xác nhận.
    for delay in ["31", "-1", "abc"] {
        let r = post(
            &web,
            &path,
            Some(&full),
            &[
                ("action", "shutdown"),
                ("delay_min", delay),
                ("confirm", "1"),
            ],
        )
        .await;
        assert_eq!(r.status, StatusCode::BAD_REQUEST, "delay {delay}");
    }
    let long = "x".repeat(501);
    let r = post(
        &web,
        &path,
        Some(&full),
        &[
            ("action", "shutdown"),
            ("delay_min", "0"),
            ("message", &long),
            ("confirm", "1"),
        ],
    )
    .await;
    assert_eq!(r.status, StatusCode::BAD_REQUEST);
    assert_eq!(commands_of(&web, ws).await.len(), 1);
}

#[tokio::test]
async fn commands_need_admin_login_and_a_live_machine() {
    let web = start().await;
    let (full, _) = first_login(&web).await;
    let ws = add_machine(&web, "ws-03").await;
    let path = format!("/machines/{ws}/commands");

    let r = post(&web, &path, None, &[("action", "refresh")]).await;
    assert_eq!(r.status, StatusCode::SEE_OTHER);
    assert_eq!(r.location(), "/login");

    sqlx::query!("UPDATE users SET role = 'viewer'")
        .execute(&web.pool)
        .await
        .unwrap();
    let r = post(&web, &path, Some(&full), &[("action", "refresh")]).await;
    assert_eq!(r.status, StatusCode::FORBIDDEN);
    sqlx::query!("UPDATE users SET role = 'admin'")
        .execute(&web.pool)
        .await
        .unwrap();

    let r = post(
        &web,
        "/machines/9999/commands",
        Some(&full),
        &[("action", "refresh")],
    )
    .await;
    assert_eq!(r.status, StatusCode::NOT_FOUND);
    sqlx::query!(
        "UPDATE machines SET cert_fingerprint = NULL WHERE id = ?",
        ws
    )
    .execute(&web.pool)
    .await
    .unwrap();
    let r = post(&web, &path, Some(&full), &[("action", "refresh")]).await;
    assert_eq!(r.status, StatusCode::NOT_FOUND, "revoked machine");
    assert!(commands_of(&web, ws).await.is_empty());
}

#[tokio::test]
async fn history_shows_who_what_where_when_result_and_log() {
    let web = start().await;
    let (full, _) = first_login(&web).await;
    let ws = add_machine(&web, "ws-<04>").await;
    let other = add_machine(&web, "ws-05").await;
    let path = format!("/machines/{ws}/commands");
    post(
        &web,
        &path,
        Some(&full),
        &[("action", "update"), ("mode", "all")],
    )
    .await;
    post(
        &web,
        &format!("/machines/{other}/commands"),
        Some(&full),
        &[("action", "refresh")],
    )
    .await;
    let id = sqlx::query_scalar!(
        r#"SELECT id AS "id!" FROM commands WHERE machine_id = ?"#,
        ws
    )
    .fetch_one(&web.pool)
    .await
    .unwrap();
    sqlx::query!(
        "UPDATE commands SET status = 'failed', finished_at = ?, exit_code = 100,
                log = '$ apt-get update\nE: <oops>' WHERE id = ?",
        1_765_800_000_i64,
        id
    )
    .execute(&web.pool)
    .await
    .unwrap();

    let page = get(&web, "/history", Some(&full)).await;
    assert_eq!(page.status, StatusCode::OK);
    assert!(page.body.contains("admin"));
    assert!(page.body.contains("ws-&#60;04&#62;") || page.body.contains("ws-&lt;04&gt;"));
    assert!(!page.body.contains("ws-<04>"));
    assert!(page.body.contains("Cập nhật tất cả"));
    assert!(page.body.contains("Lỗi"));
    assert!(page.body.contains(">100<"));
    assert!(page.body.contains("Làm mới inventory"));
    assert!(page.body.contains(&format!("/history/{id}")));

    // Lọc theo máy.
    let page = get(&web, &format!("/history?machine={other}"), Some(&full)).await;
    assert!(page.body.contains("Làm mới inventory"));
    assert!(!page.body.contains("Cập nhật tất cả"));

    let detail = get(&web, &format!("/history/{id}"), Some(&full)).await;
    assert_eq!(detail.status, StatusCode::OK);
    assert!(
        detail.body.contains("$ apt-get update\nE: &#60;oops&#62;")
            || detail.body.contains("$ apt-get update\nE: &lt;oops&gt;"),
        "{}",
        detail.body
    );
    assert_eq!(
        get(&web, "/history/not-a-uuid", Some(&full)).await.status,
        StatusCode::NOT_FOUND
    );
    assert_eq!(
        get(&web, "/history", None).await.status,
        StatusCode::SEE_OTHER
    );

    let audit = get(&web, "/audit", Some(&full)).await;
    assert_eq!(audit.status, StatusCode::OK);
    assert!(audit.body.contains("command.create"));
    assert!(audit.body.contains("user.setup"));
}

#[tokio::test]
async fn install_page_shows_download_commands_and_checksum() {
    let pool = db::open_in_memory().await.unwrap();
    let store = SqliteStore::new(pool.clone());
    let mut state = WebState::new(pool.clone(), store.clone(), Registry::default());
    state.hashing = PasswordHashing::insecure_fast_for_tests().unwrap();
    let pkg = Arc::new(fm_server::agent_package::AgentPackage::new(
        b"!<arch>\nx".to_vec(),
    ));
    state.package = Some(pkg.clone());
    state.agent_address = "fm.cba-ops:8443".into();
    let ca_fp = fm_proto::Fingerprint::from_bytes([7; 32]);
    state.agent_ca = Some(ca_fp);
    let temp_password = auth::ensure_first_admin(&pool, &state.hashing, unix_now())
        .await
        .unwrap()
        .unwrap();
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(web::serve(listener, None, web::router(state)));
    let web = Web {
        addr,
        pool,
        store,
        temp_password,
    };
    let (full, _) = first_login(&web).await;

    let page = get(&web, "/install", Some(&full)).await;
    assert_eq!(page.status, StatusCode::OK);
    assert!(page.body.contains(pkg.sha256()));
    assert!(
        page.body
            .contains("curl -fk -o fm-agent.deb https://fm.cba-ops:8443/download/fm-agent.deb")
    );
    assert!(page.body.contains("sha256sum -c"));
    assert!(page.body.contains("--server fm.cba-ops:8443"));
    assert!(page.body.contains("--cacert /etc/fm-agent/ca.crt"));

    // Tạo token trên web: hiện một lần trong lệnh enroll, chỉ lưu hash, có audit.
    assert!(page.body.contains(r#"action="/install/token""#));
    let r = post(&web, "/install/token", Some(&full), &[]).await;
    assert_eq!(r.status, StatusCode::OK);
    let token_line = r
        .body
        .lines()
        .find(|l| l.contains("fm-agent enroll"))
        .unwrap()
        .to_owned();
    let token: fm_proto::EnrollToken = token_line
        .rsplit("--token ")
        .next()
        .unwrap()
        .trim()
        .parse()
        .unwrap();
    assert_eq!(token.ca_fingerprint, ca_fp);
    let stored = sqlx::query_scalar!("SELECT COUNT(*) FROM enroll_tokens WHERE used_by IS NULL")
        .fetch_one(&web.pool)
        .await
        .unwrap();
    assert_eq!(stored, 1);
    let secret_hex = token.to_string();
    let secret_hex = secret_hex.split('.').next().unwrap();
    let hashes = sqlx::query_scalar!(r#"SELECT token_hash AS "h!" FROM enroll_tokens"#)
        .fetch_all(&web.pool)
        .await
        .unwrap();
    assert!(
        !hashes.iter().any(|h| h == secret_hex),
        "only the hash is stored"
    );
    let audit = sqlx::query_scalar!(
        "SELECT COUNT(*) FROM audit_log WHERE action = 'enroll_token.create' AND user_id IS NOT NULL"
    )
    .fetch_one(&web.pool)
    .await
    .unwrap();
    assert_eq!(audit, 1);
    let page = get(&web, "/install", Some(&full)).await;
    assert!(!page.body.contains(secret_hex), "token is shown only once");

    // Viewer không tạo được token và không thấy nút.
    sqlx::query!("UPDATE users SET role = 'viewer'")
        .execute(&web.pool)
        .await
        .unwrap();
    let page = get(&web, "/install", Some(&full)).await;
    assert!(!page.body.contains(r#"action="/install/token""#));
    let r = post(&web, "/install/token", Some(&full), &[]).await;
    assert_eq!(r.status, StatusCode::FORBIDDEN);

    // Server không có gói: trang báo, không có lệnh tải.
    let web2 = start().await;
    let (full2, _) = first_login(&web2).await;
    let page = get(&web2, "/install", Some(&full2)).await;
    assert!(page.body.contains("Server không có gói agent"));
    assert!(!page.body.contains("curl"));
}

async fn tags_of(web: &Web, id: i64) -> String {
    sqlx::query_scalar!("SELECT tags FROM machines WHERE id = ?", id)
        .fetch_one(&web.pool)
        .await
        .unwrap()
}

#[tokio::test]
async fn tags_are_saved_with_audit_and_filter_the_list() {
    let web = start().await;
    let (full, _) = first_login(&web).await;
    let a = add_machine(&web, "ws-ketoan-01").await;
    let b = add_machine(&web, "ws-kho-01").await;
    let c = add_machine(&web, "ws-ketoan-02").await;
    web.store.online(a, &hello("ws-ketoan-01")).await.unwrap();

    let r = post(
        &web,
        &format!("/machines/{a}/tags"),
        Some(&full),
        &[("tags", " Kế toán ,Tầng 3, kế toán")],
    )
    .await;
    assert_eq!(r.status, StatusCode::SEE_OTHER, "{}", r.body);
    assert_eq!(r.location(), format!("/machines/{a}"));
    assert_eq!(tags_of(&web, a).await, r#"["Kế toán","Tầng 3"]"#);
    for (id, tags) in [(b, "Kho, Tầng 1"), (c, "Kế toán")] {
        let r = post(
            &web,
            &format!("/machines/{id}/tags"),
            Some(&full),
            &[("tags", tags)],
        )
        .await;
        assert_eq!(r.status, StatusCode::SEE_OTHER);
    }
    let audit = sqlx::query!(
        "SELECT user_id, target, detail FROM audit_log WHERE action = 'machine.tags' ORDER BY id"
    )
    .fetch_all(&web.pool)
    .await
    .unwrap();
    assert_eq!(audit.len(), 3);
    assert_eq!(audit[0].user_id, Some(admin_id(&web).await));
    assert_eq!(
        audit[0].target.as_deref(),
        Some(format!("machine:{a}").as_str())
    );
    let detail: serde_json::Value =
        serde_json::from_str(audit[0].detail.as_deref().unwrap()).unwrap();
    assert_eq!(detail["old"], serde_json::json!([]));
    assert_eq!(detail["new"], serde_json::json!(["Kế toán", "Tầng 3"]));

    // Tag hiện ở trang máy và danh sách.
    let d = get(&web, &format!("/machines/{a}"), Some(&full)).await;
    assert!(d.body.contains(r#"value="Kế toán, Tầng 3""#));
    let list = get(&web, "/", Some(&full)).await;
    assert!(list.body.contains("/?tag=K%E1%BA%BF%20to%C3%A1n"));
    assert!(list.body.contains(r#"<option value="Kho">"#));

    // Lọc theo tag.
    let r = get(&web, "/?tag=K%E1%BA%BF%20to%C3%A1n", Some(&full)).await;
    assert!(r.body.contains("ws-ketoan-01") && r.body.contains("ws-ketoan-02"));
    assert!(!r.body.contains("ws-kho-01"));
    assert!(r.body.contains("2/3 máy khớp bộ lọc"));
    // Lọc theo trạng thái, và kết hợp.
    let r = get(&web, "/?status=online", Some(&full)).await;
    assert!(r.body.contains("ws-ketoan-01") && !r.body.contains("ws-ketoan-02"));
    let r = get(&web, "/?status=offline&tag=Kho", Some(&full)).await;
    assert!(r.body.contains("ws-kho-01") && !r.body.contains("ws-ketoan"));
    // Giá trị lạ: bỏ qua bộ lọc.
    let r = get(&web, "/?status=weird", Some(&full)).await;
    assert_eq!(r.status, StatusCode::OK);
    assert!(r.body.contains("ws-kho-01") && r.body.contains("ws-ketoan-02"));

    // Dòng tải lại qua SSE giữ bộ lọc: không còn khớp thì trả rỗng.
    let r = get(&web, &format!("/machines/{b}/row?tag=Kho"), Some(&full)).await;
    assert!(r.body.contains("ws-kho-01"));
    assert!(r.body.contains(&format!("/machines/{b}/row?tag=Kho")));
    let r = get(&web, &format!("/machines/{a}/row?tag=Kho"), Some(&full)).await;
    assert_eq!(r.status, StatusCode::OK);
    assert!(r.body.trim().is_empty());

    // Xóa hết tag.
    let r = post(
        &web,
        &format!("/machines/{c}/tags"),
        Some(&full),
        &[("tags", "")],
    )
    .await;
    assert_eq!(r.status, StatusCode::SEE_OTHER);
    assert_eq!(tags_of(&web, c).await, "[]");

    // Tag sai, máy không có, viewer: từ chối, không đổi gì.
    let long = "x".repeat(41);
    let r = post(
        &web,
        &format!("/machines/{a}/tags"),
        Some(&full),
        &[("tags", &long)],
    )
    .await;
    assert_eq!(r.status, StatusCode::BAD_REQUEST);
    let r = post(&web, "/machines/9999/tags", Some(&full), &[("tags", "x")]).await;
    assert_eq!(r.status, StatusCode::NOT_FOUND);
    sqlx::query!("UPDATE users SET role = 'viewer'")
        .execute(&web.pool)
        .await
        .unwrap();
    let r = post(
        &web,
        &format!("/machines/{a}/tags"),
        Some(&full),
        &[("tags", "x")],
    )
    .await;
    assert_eq!(r.status, StatusCode::FORBIDDEN);
    assert_eq!(tags_of(&web, a).await, r#"["Kế toán","Tầng 3"]"#);
}

#[tokio::test]
async fn bulk_commands_need_confirmation_and_are_audited() {
    let web = start().await;
    let (full, _) = first_login(&web).await;
    let a = add_machine(&web, "ws-a").await;
    let b = add_machine(&web, "ws-b").await;
    let c = add_machine(&web, "ws-c").await;
    web.store.online(a, &hello("ws-a")).await.unwrap();
    let a_s = a.to_string();
    let b_s = b.to_string();

    // Bước 1: trang xác nhận, chưa tạo lệnh (kể cả Cập nhật).
    let fields = [
        ("machine", a_s.as_str()),
        ("machine", b_s.as_str()),
        ("action", "update"),
        ("mode", "all"),
        ("delay_min", "5"),
        ("message", ""),
    ];
    let r = post(&web, "/bulk", Some(&full), &fields).await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.body);
    assert!(r.body.contains("Cập nhật tất cả trên 2 máy?"));
    assert!(r.body.contains("ws-a") && r.body.contains("ws-b") && !r.body.contains("ws-c"));
    assert!(r.body.contains("1 máy đang offline"));
    assert!(r.body.contains("24 giờ"));
    assert!(r.body.contains(r#"name="confirm" value="1""#));
    assert!(r.body.contains(r#"name="mode" value="all""#));
    assert!(commands_of(&web, a).await.is_empty());

    // Bước 2: xác nhận.
    let mut confirmed = fields.to_vec();
    confirmed.push(("confirm", "1"));
    let r = post(&web, "/bulk", Some(&full), &confirmed).await;
    assert_eq!(r.status, StatusCode::SEE_OTHER, "{}", r.body);
    assert_eq!(r.location(), "/history");
    let admin = admin_id(&web).await;
    for id in [a, b] {
        assert_eq!(
            commands_of(&web, id).await,
            [(
                "update".into(),
                "pending".into(),
                Some(r#"{"mode":"all"}"#.into()),
                Some(admin)
            )]
        );
    }
    assert!(commands_of(&web, c).await.is_empty());
    let creates =
        sqlx::query_scalar!("SELECT COUNT(*) FROM audit_log WHERE action = 'command.create'")
            .fetch_one(&web.pool)
            .await
            .unwrap();
    assert_eq!(creates, 2);
    let bulk = sqlx::query!("SELECT user_id, detail FROM audit_log WHERE action = 'command.bulk'")
        .fetch_all(&web.pool)
        .await
        .unwrap();
    assert_eq!(bulk.len(), 1);
    assert_eq!(bulk[0].user_id, Some(admin));
    let detail: serde_json::Value =
        serde_json::from_str(bulk[0].detail.as_deref().unwrap()).unwrap();
    assert_eq!(detail["machines"], serde_json::json!([a, b]));
    assert_eq!(detail["action"], "update");
    assert_eq!(detail["cmd_ids"].as_array().unwrap().len(), 2);

    // Restart hàng loạt: lời nhắn được escape ở trang xác nhận, tham số kiểm tra lại.
    let reboot = [
        ("machine", a_s.as_str()),
        ("machine", b_s.as_str()),
        ("action", "reboot"),
        ("delay_min", "10"),
        ("message", "<b>Bảo trì</b>"),
    ];
    let r = post(&web, "/bulk", Some(&full), &reboot).await;
    assert_eq!(r.status, StatusCode::OK);
    assert!(r.body.contains("Khởi động lại · chờ 10 phút trên 2 máy?"));
    assert!(!r.body.contains("<b>Bảo trì"));
    let mut bad = reboot.to_vec();
    bad[3] = ("delay_min", "31");
    bad.push(("confirm", "1"));
    let r = post(&web, "/bulk", Some(&full), &bad).await;
    assert_eq!(r.status, StatusCode::BAD_REQUEST);
    assert_eq!(commands_of(&web, a).await.len(), 1);

    // Không chọn máy, máy đã thu hồi, lệnh lạ, viewer: từ chối, không tạo gì.
    let r = post(
        &web,
        "/bulk",
        Some(&full),
        &[("action", "refresh"), ("confirm", "1")],
    )
    .await;
    assert_eq!(r.status, StatusCode::BAD_REQUEST);
    assert!(r.body.contains("Chọn ít nhất một máy."));
    sqlx::query!(
        "UPDATE machines SET cert_fingerprint = NULL WHERE id = ?",
        c
    )
    .execute(&web.pool)
    .await
    .unwrap();
    let c_s = c.to_string();
    let r = post(
        &web,
        "/bulk",
        Some(&full),
        &[
            ("machine", a_s.as_str()),
            ("machine", c_s.as_str()),
            ("action", "refresh"),
            ("confirm", "1"),
        ],
    )
    .await;
    assert_eq!(r.status, StatusCode::BAD_REQUEST);
    let r = post(
        &web,
        "/bulk",
        Some(&full),
        &[
            ("machine", a_s.as_str()),
            ("action", "shell"),
            ("confirm", "1"),
        ],
    )
    .await;
    assert_eq!(r.status, StatusCode::BAD_REQUEST);
    sqlx::query!("UPDATE users SET role = 'viewer'")
        .execute(&web.pool)
        .await
        .unwrap();
    let r = post(
        &web,
        "/bulk",
        Some(&full),
        &[
            ("machine", a_s.as_str()),
            ("action", "refresh"),
            ("confirm", "1"),
        ],
    )
    .await;
    assert_eq!(r.status, StatusCode::FORBIDDEN);
    assert_eq!(commands_of(&web, a).await.len(), 1);
    assert!(commands_of(&web, c).await.is_empty());
}

#[tokio::test]
async fn software_search_finds_machines_by_package_name_using_the_index() {
    let web = start().await;
    let (full, _) = first_login(&web).await;
    let a = add_machine(&web, "ws-a").await;
    let b = add_machine(&web, "ws-b").await;
    let revoked = add_machine(&web, "ws-revoked").await;
    web.store.inventory(a, &sample_inventory()).await.unwrap();
    let mut inv = sample_inventory();
    inv.hash = InventoryHash::from_bytes([4; 32]);
    inv.packages.retain(|p| p.name != "firefox");
    web.store.inventory(b, &inv).await.unwrap();
    web.store
        .inventory(revoked, &sample_inventory())
        .await
        .unwrap();
    sqlx::query!(
        "UPDATE machines SET cert_fingerprint = NULL WHERE id = ?",
        revoked
    )
    .execute(&web.pool)
    .await
    .unwrap();

    let r = get(&web, "/software", Some(&full)).await;
    assert_eq!(r.status, StatusCode::OK);
    assert!(r.body.contains("Tìm máy theo phần mềm"));

    let r = get(&web, "/software?q=FireFox", Some(&full)).await;
    assert!(r.body.contains("1 máy có gói"), "{}", r.body);
    assert!(r.body.contains(&format!(r#"href="/machines/{a}""#)));
    assert!(!r.body.contains("ws-b") && !r.body.contains("ws-revoked"));

    // Tiền tố: "lib" khớp cả hai gói lib* trên hai máy; "%" và "_" không phải ký tự đại diện.
    let r = get(&web, "/software?q=lib", Some(&full)).await;
    assert!(r.body.contains("2 máy có gói"));
    assert!(r.body.contains("libreoffice-calc") && r.body.contains("lib_under%score"));
    let r = get(&web, "/software?q=lib_", Some(&full)).await;
    assert!(r.body.contains("lib_under%score") && !r.body.contains("libreoffice-calc"));
    let r = get(&web, "/software?q=%25", Some(&full)).await;
    assert!(r.body.contains("Không máy nào"));

    // Đúng tên.
    let r = get(&web, "/software?q=libreoffice&exact=1", Some(&full)).await;
    assert!(r.body.contains("Không máy nào"));
    let r = get(&web, "/software?q=libreoffice-calc&exact=1", Some(&full)).await;
    assert!(r.body.contains("2 máy có gói tên"));

    // Truy vấn dùng index packages(name). EXPLAIN không qua được macro
    // `query!`, nên dùng `query_as` thường (chỉ trong test).
    let detail: Vec<(i64, i64, i64, String)> = sqlx::query_as(
        "EXPLAIN QUERY PLAN
         SELECT p.name FROM packages p JOIN machines m ON m.id = p.machine_id
         WHERE p.name >= ? AND p.name < ? AND m.cert_fingerprint IS NOT NULL",
    )
    .bind("lib")
    .bind("lib\u{10FFFF}")
    .fetch_all(&web.pool)
    .await
    .unwrap();
    assert!(
        detail
            .iter()
            .any(|(_, _, _, d)| d.contains("packages_name")),
        "{detail:?}"
    );
}

fn temp_password_from(body: &str) -> String {
    secret_from_setup_page(body)
}

#[tokio::test]
async fn admin_manages_users_and_viewers_only_see() {
    let web = start().await;
    let (full, _) = first_login(&web).await;
    let admin = admin_id(&web).await;
    let ws = add_machine(&web, "ws-01").await;

    let page = get(&web, "/users", Some(&full)).await;
    assert_eq!(page.status, StatusCode::OK);
    assert!(page.body.contains("Thêm người dùng"));

    // Tạo viewer: mật khẩu tạm hiện một lần, đăng nhập lần đầu phải thiết lập.
    let r = post(
        &web,
        "/users",
        Some(&full),
        &[("username", " lan.nguyen "), ("role", "viewer")],
    )
    .await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.body);
    assert!(r.body.contains("Đã tạo tài khoản"));
    let temp = temp_password_from(&r.body);
    assert_eq!(temp.len(), 20);
    let lan = sqlx::query!(
        r#"SELECT id AS "id!", role, totp_secret FROM users WHERE username = 'lan.nguyen'"#
    )
    .fetch_one(&web.pool)
    .await
    .unwrap();
    assert_eq!(lan.role, "viewer");
    assert!(lan.totp_secret.is_none());
    let r = post(
        &web,
        "/login",
        None,
        &[("username", "lan.nguyen"), ("password", &temp)],
    )
    .await;
    assert_eq!(r.location(), "/setup");

    // Trùng tên (không phân biệt hoa thường), tên sai, vai trò lạ.
    for (name, role) in [
        ("LAN.NGUYEN", "viewer"),
        ("bad name", "viewer"),
        ("x", "root"),
    ] {
        let r = post(
            &web,
            "/users",
            Some(&full),
            &[("username", name), ("role", role)],
        )
        .await;
        assert_eq!(r.status, StatusCode::BAD_REQUEST, "{name} {role}");
    }

    // Đổi vai trò, có audit; không tự đổi của mình; không hạ admin cuối cùng.
    let r = post(
        &web,
        &format!("/users/{}/role", lan.id),
        Some(&full),
        &[("role", "admin")],
    )
    .await;
    assert_eq!(r.status, StatusCode::SEE_OTHER);
    let r = post(
        &web,
        &format!("/users/{admin}/role"),
        Some(&full),
        &[("role", "viewer")],
    )
    .await;
    assert_eq!(r.status, StatusCode::BAD_REQUEST);
    let r = post(
        &web,
        &format!("/users/{}/role", lan.id),
        Some(&full),
        &[("role", "viewer")],
    )
    .await;
    assert_eq!(r.status, StatusCode::SEE_OTHER);
    let r = post(&web, "/users/9999/role", Some(&full), &[("role", "viewer")]).await;
    assert_eq!(r.status, StatusCode::NOT_FOUND);
    assert!(
        users_last_admin_guard(&web.pool, admin).await,
        "last admin cannot be demoted"
    );

    // Đặt lại mật khẩu: cần xác nhận; xóa TOTP và session.
    sqlx::query!(
        "INSERT INTO sessions (token_hash, user_id, stage, created_at, expires_at)
         VALUES ('x', ?, 'full', 0, 9999999999)",
        lan.id
    )
    .execute(&web.pool)
    .await
    .unwrap();
    let path = format!("/users/{}/reset", lan.id);
    let r = post(&web, &path, Some(&full), &[]).await;
    assert_eq!(r.status, StatusCode::OK);
    assert!(r.body.contains("Đặt lại mật khẩu của lan.nguyen?"));
    let r = post(&web, &path, Some(&full), &[("confirm", "1")]).await;
    assert_eq!(r.status, StatusCode::OK);
    let temp2 = temp_password_from(&r.body);
    assert_ne!(temp2, temp);
    let sessions = sqlx::query_scalar!("SELECT COUNT(*) FROM sessions WHERE user_id = ?", lan.id)
        .fetch_one(&web.pool)
        .await
        .unwrap();
    assert_eq!(sessions, 0);
    let r = post(
        &web,
        &format!("/users/{admin}/reset"),
        Some(&full),
        &[("confirm", "1")],
    )
    .await;
    assert_eq!(r.status, StatusCode::BAD_REQUEST, "cannot reset yourself");

    let actions: Vec<String> = sqlx::query_scalar!(
        "SELECT action FROM audit_log WHERE action LIKE 'user.%' AND user_id = ? ORDER BY id",
        admin
    )
    .fetch_all(&web.pool)
    .await
    .unwrap();
    assert_eq!(
        actions,
        [
            "user.setup",
            "user.create",
            "user.role",
            "user.role",
            "user.reset"
        ]
    );
    let all_audit = sqlx::query_scalar!("SELECT group_concat(detail, ' ') FROM audit_log")
        .fetch_one(&web.pool)
        .await
        .unwrap()
        .unwrap_or_default();
    assert!(!all_audit.contains(&temp) && !all_audit.contains(&temp2));

    // Viewer: thấy trang nhưng không có nút ra lệnh, sửa tag, hàng loạt; /users 403.
    sqlx::query!("UPDATE users SET role = 'viewer' WHERE id = ?", admin)
        .execute(&web.pool)
        .await
        .unwrap();
    let list = get(&web, "/", Some(&full)).await;
    assert_eq!(list.status, StatusCode::OK);
    assert!(list.body.contains("ws-01"));
    assert!(!list.body.contains(r#"href="/users""#), "menu hides /users");
    assert!(!list.body.contains("Thao tác hàng loạt"));
    assert!(!list.body.contains(r#"name="machine""#));
    let row = get(&web, &format!("/machines/{ws}/row"), Some(&full)).await;
    assert!(!row.body.contains(r#"name="machine""#));
    let d = get(&web, &format!("/machines/{ws}"), Some(&full)).await;
    assert_eq!(d.status, StatusCode::OK);
    assert!(!d.body.contains("Điều khiển"));
    assert!(!d.body.contains("Lưu tag"));
    assert!(d.body.contains("Lệnh gần đây"));
    for path in ["/history", "/audit", "/software?q=bash", "/install"] {
        assert_eq!(
            get(&web, path, Some(&full)).await.status,
            StatusCode::OK,
            "{path}"
        );
    }
    assert_eq!(
        get(&web, "/users", Some(&full)).await.status,
        StatusCode::FORBIDDEN
    );
    let r = post(
        &web,
        "/users",
        Some(&full),
        &[("username", "eve"), ("role", "admin")],
    )
    .await;
    assert_eq!(r.status, StatusCode::FORBIDDEN);
}

/// Hạ admin cuối cùng bị từ chối ở tầng thư viện.
async fn users_last_admin_guard(pool: &SqlitePool, admin: i64) -> bool {
    let other = sqlx::query_scalar!(
        r#"SELECT id AS "id!" FROM users WHERE id <> ? LIMIT 1"#,
        admin
    )
    .fetch_one(pool)
    .await
    .unwrap();
    matches!(
        fm_server::users::set_role(pool, admin, fm_server::users::Role::Viewer, other, 0).await,
        Err(fm_server::users::UserError::LastAdmin)
    )
}

#[tokio::test]
async fn admin_revokes_a_machine_after_confirmation() {
    let web = start().await;
    let (full, _) = first_login(&web).await;
    let ws = add_machine(&web, "ws-old").await;
    let keep = add_machine(&web, "ws-keep").await;
    let admin = admin_id(&web).await;
    fm_server::commands::create(
        &web.pool,
        &Registry::default(),
        ws,
        &fm_proto::Action::Refresh,
        fm_server::audit::Actor::User(admin),
        unix_now(),
    )
    .await
    .unwrap();

    let d = get(&web, &format!("/machines/{ws}"), Some(&full)).await;
    assert!(
        d.body
            .contains(&format!(r#"action="/machines/{ws}/revoke""#))
    );

    // Lần đầu chỉ là trang xác nhận.
    let r = post(&web, &format!("/machines/{ws}/revoke"), Some(&full), &[]).await;
    assert_eq!(r.status, StatusCode::OK);
    assert!(r.body.contains("Thu hồi máy ws-old?"));
    let fp = sqlx::query_scalar!("SELECT cert_fingerprint FROM machines WHERE id = ?", ws)
        .fetch_one(&web.pool)
        .await
        .unwrap();
    assert!(fp.is_some());

    let r = post(
        &web,
        &format!("/machines/{ws}/revoke"),
        Some(&full),
        &[("confirm", "1")],
    )
    .await;
    assert_eq!(r.status, StatusCode::SEE_OTHER);
    let fp = sqlx::query_scalar!("SELECT cert_fingerprint FROM machines WHERE id = ?", ws)
        .fetch_one(&web.pool)
        .await
        .unwrap();
    assert!(fp.is_none());
    let pending = sqlx::query_scalar!(
        "SELECT COUNT(*) FROM commands WHERE machine_id = ? AND status = 'pending'",
        ws
    )
    .fetch_one(&web.pool)
    .await
    .unwrap();
    assert_eq!(pending, 0, "queued commands are expired");
    let audit = sqlx::query_scalar!(
        "SELECT COUNT(*) FROM audit_log WHERE action = 'machine.revoke' AND user_id = ?",
        admin
    )
    .fetch_one(&web.pool)
    .await
    .unwrap();
    assert_eq!(audit, 1);
    let list = get(&web, "/", Some(&full)).await;
    assert!(!list.body.contains("ws-old") && list.body.contains("ws-keep"));
    // Thu hồi lần nữa: không có máy.
    let r = post(
        &web,
        &format!("/machines/{ws}/revoke"),
        Some(&full),
        &[("confirm", "1")],
    )
    .await;
    assert_eq!(r.status, StatusCode::NOT_FOUND);

    // Viewer bị từ chối.
    sqlx::query!("UPDATE users SET role = 'viewer'")
        .execute(&web.pool)
        .await
        .unwrap();
    let r = post(
        &web,
        &format!("/machines/{keep}/revoke"),
        Some(&full),
        &[("confirm", "1")],
    )
    .await;
    assert_eq!(r.status, StatusCode::FORBIDDEN);
}

/// Hàng `<tr data-machine=…>` của máy `id` có trong trang không.
fn has_row(body: &str, id: i64) -> bool {
    body.contains(&format!(r#"<tr data-machine="{id}""#))
}

fn heartbeat_with(disk_used: u64, ip: &str) -> Heartbeat {
    Heartbeat {
        cpu_pct: CpuPct::new(5.0).unwrap(),
        mem_used: 1,
        mem_total: 2,
        disks: vec![DiskUsage {
            mount: "/".into(),
            total: 100,
            used: disk_used,
        }],
        uptime_s: 60,
        ips: vec![ip.parse().unwrap()],
        logged_users: vec![],
        user_activity: None,
        top_procs: None,
    }
}

#[tokio::test]
async fn summary_cards_search_sort_and_attention_filter() {
    let web = start().await;
    let (full, _) = first_login(&web).await;

    // a: online, đĩa 95%, có bản vá bảo mật và cần khởi động lại.
    let a = add_machine(&web, "ws-a").await;
    web.store.online(a, &hello("ws-a")).await.unwrap();
    web.store
        .heartbeat(a, &heartbeat_with(95, "10.8.0.21"))
        .await
        .unwrap();
    web.store.inventory(a, &sample_inventory()).await.unwrap();
    // b: online, không có gì cần làm.
    let b = add_machine(&web, "ws-b").await;
    web.store.online(b, &hello("ws-b")).await.unwrap();
    web.store
        .heartbeat(b, &heartbeat_with(10, "192.168.5.7"))
        .await
        .unwrap();
    // c: offline đã 10 ngày.
    let c = add_machine(&web, "ws-c").await;
    let old = unix_now() - 10 * 86_400;
    sqlx::query!("UPDATE machines SET last_seen = ? WHERE id = ?", old, c)
        .execute(&web.pool)
        .await
        .unwrap();

    let list = get(&web, "/", Some(&full)).await;
    assert_eq!(list.status, StatusCode::OK);
    let body = &list.body;
    assert!(body.contains(r#"<span class="num">3</span><span class="lbl">máy</span>"#));
    assert!(body.contains(r#"<span class="num">2</span><span class="lbl">online</span>"#));
    assert!(
        body.contains(r#"<span class="num">1</span><span class="lbl">có bản vá bảo mật</span>"#)
    );
    assert!(body.contains(r#"<span class="num">2</span><span class="lbl">cần chú ý</span>"#));
    assert!(body.contains("Đĩa 95%"));
    assert!(body.contains("Offline lâu"));
    assert!(body.contains("10.8.0.21"));

    let att = get(&web, "/?need=attention", Some(&full)).await;
    assert!(has_row(&att.body, a) && has_row(&att.body, c) && !has_row(&att.body, b));
    let sec = get(&web, "/?need=security", Some(&full)).await;
    assert!(has_row(&sec.body, a) && !has_row(&sec.body, b) && !has_row(&sec.body, c));
    // Thẻ tóm tắt luôn đếm trên mọi máy, không theo bộ lọc.
    assert!(
        sec.body
            .contains(r#"<span class="num">3</span><span class="lbl">máy</span>"#)
    );

    // Tìm theo tên (không phân biệt hoa thường) và theo IP.
    let q = get(&web, "/?q=WS-B", Some(&full)).await;
    assert!(has_row(&q.body, b) && !has_row(&q.body, a));
    let q = get(&web, "/?q=10.8.0", Some(&full)).await;
    assert!(has_row(&q.body, a) && !has_row(&q.body, b));
    // Dòng tải lại qua SSE mang theo bộ lọc mới.
    let row = get(
        &web,
        &format!("/machines/{b}/row?need=security"),
        Some(&full),
    )
    .await;
    assert_eq!(row.body.trim(), "");

    // Sắp theo bản cập nhật: a (có bản vá) đứng đầu; liên kết sắp giữ bộ lọc.
    let sorted = get(&web, "/?status=online&sort=updates", Some(&full)).await;
    let pa = sorted
        .body
        .find(&format!(r#"<tr data-machine="{a}""#))
        .unwrap();
    let pb = sorted
        .body
        .find(&format!(r#"<tr data-machine="{b}""#))
        .unwrap();
    assert!(pa < pb);
    // askama escape `&` trong thuộc tính; trình duyệt giải mã lại.
    assert!(["&", "&amp;", "&#38;"].iter().any(|amp| {
        sorted
            .body
            .contains(&format!(r#"href="/?status=online{amp}sort=seen""#))
    }));
    // Giá trị lạ bị bỏ qua.
    let odd = get(&web, "/?need=everything&sort=random", Some(&full)).await;
    assert_eq!(odd.status, StatusCode::OK);
    assert!(has_row(&odd.body, a) && has_row(&odd.body, b) && has_row(&odd.body, c));
}

#[tokio::test]
async fn pending_updates_are_listed_and_pending_commands_can_be_cancelled() {
    let web = start().await;
    let (full, _) = first_login(&web).await;
    let ws = add_machine(&web, "ws-upd").await;
    web.store.inventory(ws, &sample_inventory()).await.unwrap();

    // Danh sách bản cập nhật: bản vá bảo mật trước.
    let d = get(&web, &format!("/machines/{ws}"), Some(&full)).await;
    assert!(d.body.contains("Bản cập nhật đang chờ"));
    let bash = d.body.find("<td>bash</td><td>5.3</td>").unwrap();
    let vim = d.body.find("<td>vim</td><td>9.2</td>").unwrap();
    assert!(bash < vim);

    // Lệnh tạo lúc máy offline: còn pending, có nút hủy.
    let r = post(
        &web,
        &format!("/machines/{ws}/commands"),
        Some(&full),
        &[("action", "update"), ("mode", "all")],
    )
    .await;
    assert_eq!(r.status, StatusCode::SEE_OTHER);
    let id: String = sqlx::query_scalar!(r#"SELECT id AS "id!" FROM commands"#)
        .fetch_one(&web.pool)
        .await
        .unwrap();
    let recent = get(&web, &format!("/machines/{ws}/commands"), Some(&full)).await;
    assert!(
        recent
            .body
            .contains(&format!(r#"action="/history/{id}/cancel""#))
    );
    let detail = get(&web, &format!("/history/{id}"), Some(&full)).await;
    assert!(detail.body.contains("Hủy lệnh"));

    let r = post(
        &web,
        &format!("/history/{id}/cancel"),
        Some(&full),
        &[("next", "machine")],
    )
    .await;
    assert_eq!(r.status, StatusCode::SEE_OTHER);
    let status: String = sqlx::query_scalar!("SELECT status FROM commands WHERE id = ?", id)
        .fetch_one(&web.pool)
        .await
        .unwrap();
    assert_eq!(status, "cancelled");
    let recent = get(&web, &format!("/machines/{ws}/commands"), Some(&full)).await;
    assert!(recent.body.contains("Đã hủy"));
    assert!(!recent.body.contains("/cancel"));
    // Hủy lần nữa: 409.
    let r = post(&web, &format!("/history/{id}/cancel"), Some(&full), &[]).await;
    assert_eq!(r.status, StatusCode::CONFLICT);
    let r = post(
        &web,
        "/history/00000000-0000-4000-8000-000000000000/cancel",
        Some(&full),
        &[],
    )
    .await;
    assert_eq!(r.status, StatusCode::NOT_FOUND);

    // Viewer: không có nút, POST bị 403.
    let r = post(
        &web,
        &format!("/machines/{ws}/commands"),
        Some(&full),
        &[("action", "refresh")],
    )
    .await;
    assert_eq!(r.status, StatusCode::SEE_OTHER);
    sqlx::query!("UPDATE users SET role = 'viewer'")
        .execute(&web.pool)
        .await
        .unwrap();
    let recent = get(&web, &format!("/machines/{ws}/commands"), Some(&full)).await;
    assert!(!recent.body.contains("/cancel"));
    let pending: String =
        sqlx::query_scalar!(r#"SELECT id AS "id!" FROM commands WHERE status = 'pending'"#)
            .fetch_one(&web.pool)
            .await
            .unwrap();
    let r = post(
        &web,
        &format!("/history/{pending}/cancel"),
        Some(&full),
        &[],
    )
    .await;
    assert_eq!(r.status, StatusCode::FORBIDDEN);
}

#[tokio::test]
async fn csv_exports_follow_the_filters() {
    let web = start().await;
    let (full, _) = first_login(&web).await;
    let a = add_machine(&web, "=evil,host").await;
    web.store.online(a, &hello("ws-a")).await.unwrap();
    // Hostname lạ (hello không cho, nhưng dữ liệu cũ hay sửa tay có thể có).
    sqlx::query!(
        "UPDATE machines SET hostname = '=evil,host' WHERE id = ?",
        a
    )
    .execute(&web.pool)
    .await
    .unwrap();
    web.store.inventory(a, &sample_inventory()).await.unwrap();
    let b = add_machine(&web, "ws-b").await;
    web.store.inventory(b, &sample_inventory()).await.unwrap();

    let list = get(&web, "/", Some(&full)).await;
    assert!(list.body.contains(r#"href="/machines.csv?sort=name""#));
    let r = get(&web, "/machines.csv?status=online", Some(&full)).await;
    assert_eq!(r.status, StatusCode::OK);
    assert!(r.header("content-type").starts_with("text/csv"));
    assert!(r.header("content-disposition").contains("attachment"));
    assert!(r.body.starts_with('\u{feff}'));
    let lines: Vec<&str> = r.body.trim_end().split("\r\n").collect();
    assert_eq!(lines.len(), 2, "header + one online machine");
    // Công thức bị vô hiệu, dấu phẩy được bọc ngoặc kép.
    assert!(lines[1].starts_with("\"'=evil,host\",online,"));

    let r = get(&web, "/software.csv?q=lib", Some(&full)).await;
    assert_eq!(r.status, StatusCode::OK);
    // 2 gói bắt đầu bằng "lib" × 2 máy + dòng tiêu đề.
    assert_eq!(r.body.trim_end().split("\r\n").count(), 5);
    let r = get(&web, "/software.csv?q=", Some(&full)).await;
    assert_eq!(r.status, StatusCode::BAD_REQUEST);
    assert_eq!(
        get(&web, "/machines.csv", None).await.status,
        StatusCode::SEE_OTHER
    );
}

#[tokio::test]
async fn history_and_audit_filter_and_paginate() {
    let web = start().await;
    let (full, _) = first_login(&web).await;
    let ws = add_machine(&web, "ws-h").await;
    let other = add_machine(&web, "ws-other").await;
    let admin = admin_id(&web).await;
    let reg = Registry::default();
    let now = unix_now();
    // 105 lệnh refresh cho ws (hệ thống), 1 lệnh update của admin cho ws-other.
    for i in 0..105 {
        fm_server::commands::create(
            &web.pool,
            &reg,
            ws,
            &fm_proto::Action::Refresh,
            fm_server::audit::Actor::System,
            now - 1000 + i,
        )
        .await
        .unwrap();
    }
    let upd = fm_server::commands::create(
        &web.pool,
        &reg,
        other,
        &fm_proto::Action::Update(fm_proto::UpdateParams {
            mode: fm_proto::UpdateMode::All,
            low_priority: false,
        }),
        fm_server::audit::Actor::User(admin),
        now,
    )
    .await
    .unwrap();
    let old = fm_server::commands::create(
        &web.pool,
        &reg,
        other,
        &fm_proto::Action::Refresh,
        fm_server::audit::Actor::System,
        now - 40 * 86_400,
    )
    .await
    .unwrap();

    let count_rows = |body: &str| body.matches(r#"<a href="/history/"#).count();
    let p1 = get(&web, "/history", Some(&full)).await;
    assert_eq!(count_rows(&p1.body), 100);
    assert!(p1.body.contains(r#"href="/history?page=2""#));
    let p2 = get(&web, "/history?page=2", Some(&full)).await;
    assert_eq!(count_rows(&p2.body), 7);
    assert!(!p2.body.contains("page=3"));

    let by_user = get(&web, &format!("/history?user={admin}"), Some(&full)).await;
    assert_eq!(count_rows(&by_user.body), 1);
    assert!(by_user.body.contains(&upd.to_string()));
    let by_action = get(&web, "/history?action=update", Some(&full)).await;
    assert_eq!(count_rows(&by_action.body), 1);
    let by_machine = get(&web, &format!("/history?machine={other}"), Some(&full)).await;
    assert_eq!(count_rows(&by_machine.body), 2);
    let by_status = get(&web, "/history?status=done", Some(&full)).await;
    assert_eq!(count_rows(&by_status.body), 0);
    assert!(by_status.body.contains("Không có lệnh nào khớp"));

    // Khoảng ngày (UTC, tz=0): lệnh cũ 40 ngày bị loại khi lọc từ 7 ngày trước.
    let from = time::OffsetDateTime::from_unix_timestamp(now - 7 * 86_400)
        .unwrap()
        .date();
    let from = format!(
        "{:04}-{:02}-{:02}",
        from.year(),
        u8::from(from.month()),
        from.day()
    );
    let recent = get(
        &web,
        &format!("/history?machine={other}&from={from}&tz=0"),
        Some(&full),
    )
    .await;
    assert_eq!(count_rows(&recent.body), 1);
    assert!(!recent.body.contains(&old.to_string()));
    // Giá trị lạ bị bỏ qua thay vì lỗi 400.
    let odd = get(
        &web,
        "/history?machine=&user=x&action=shell&status=zzz&from=bad&page=-3",
        Some(&full),
    )
    .await;
    assert_eq!(odd.status, StatusCode::OK);
    assert_eq!(count_rows(&odd.body), 100);

    // Audit: lọc theo action và theo "hệ thống".
    let a = get(
        &web,
        "/audit?action=command.create&user=system",
        Some(&full),
    )
    .await;
    assert_eq!(a.status, StatusCode::OK);
    assert_eq!(a.body.matches("<td>command.create</td>").count(), 100);
    assert!(a.body.contains("page=2"));
    let a = get(
        &web,
        &format!("/audit?user={admin}&action=command.create"),
        Some(&full),
    )
    .await;
    assert_eq!(a.body.matches("<td>command.create</td>").count(), 1);
    let a = get(&web, "/audit?action=user.setup", Some(&full)).await;
    assert_eq!(a.body.matches("<td>user.setup</td>").count(), 1);
}

#[tokio::test]
async fn schedules_need_confirmation_and_are_audited() {
    let web = start().await;
    let (full, _) = first_login(&web).await;
    let a = add_machine(&web, "ws-ketoan-01").await;
    let kho = add_machine(&web, "ws-kho-01").await;
    sqlx::query!(
        r#"UPDATE machines SET tags = '["Kế toán"]' WHERE id = ?"#,
        a
    )
    .execute(&web.pool)
    .await
    .unwrap();

    let page = get(&web, "/schedules", Some(&full)).await;
    assert_eq!(page.status, StatusCode::OK);
    assert!(page.body.contains("Chưa có lịch nào."));
    assert!(page.body.contains(r#"<option value="tag:Kế toán">"#));
    assert!(page.body.contains(&format!(
        r#"<option value="machine:{kho}">ws-kho-01</option>"#
    )));

    let fields = [
        ("tz", "420"),
        ("name", "Restart tối thứ Sáu"),
        ("action", "reboot"),
        ("mode", "security"),
        ("delay_min", "10"),
        ("message", "Lưu bài nhé"),
        ("target", "tag:Kế toán"),
        ("day", "4"),
        ("day", "5"),
        ("time", "22:30"),
    ];
    // Bước một chỉ hiện trang xác nhận.
    let r = post(&web, "/schedules", Some(&full), &fields).await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.body);
    assert!(r.body.contains("Tạo lịch “Restart tối thứ Sáu”?"));
    assert!(r.body.contains("Các máy có tag Kế toán (hiện có 1 máy)"));
    assert!(r.body.contains("T6, T7"));
    assert!(r.body.contains("22:30 (UTC+07:00)"));
    assert!(r.body.contains(r#"name="confirm" value="1""#));
    let count = sqlx::query_scalar!("SELECT COUNT(*) FROM schedules")
        .fetch_one(&web.pool)
        .await
        .unwrap();
    assert_eq!(count, 0);

    // Tham số sai bị từ chối ở cả bước xác nhận.
    let mut bad = fields.to_vec();
    bad.push(("confirm", "1"));
    bad[4] = ("delay_min", "45");
    let r = post(&web, "/schedules", Some(&full), &bad).await;
    assert_eq!(r.status, StatusCode::BAD_REQUEST);

    let mut ok = fields.to_vec();
    ok.push(("confirm", "1"));
    let r = post(&web, "/schedules", Some(&full), &ok).await;
    assert_eq!(r.status, StatusCode::SEE_OTHER, "{}", r.body);
    assert_eq!(r.location(), "/schedules");
    let s = sqlx::query!(
        r#"SELECT id AS "id!", action, params_json, tag, weekdays, time_min, tz_offset_min,
                  enabled, created_by FROM schedules"#
    )
    .fetch_one(&web.pool)
    .await
    .unwrap();
    assert_eq!(s.action, "reboot");
    assert_eq!(
        s.params_json.as_deref(),
        Some(r#"{"delay_min":10,"message":"Lưu bài nhé"}"#)
    );
    assert_eq!(s.tag.as_deref(), Some("Kế toán"));
    assert_eq!((s.weekdays, s.time_min, s.tz_offset_min), (48, 1350, 420));
    assert_eq!(s.enabled, 1);
    assert_eq!(s.created_by, admin_id(&web).await);

    let page = get(&web, "/schedules", Some(&full)).await;
    assert!(page.body.contains("Restart tối thứ Sáu"));
    assert!(page.body.contains("Khởi động lại · chờ 10 phút"));
    assert!(page.body.contains("Đang bật"));

    // Lịch cho đúng một máy; máy đã thu hồi thì bị từ chối.
    let target = format!("machine:{kho}");
    let mut one = fields.to_vec();
    one[6] = ("target", &target);
    let r = post(&web, "/schedules", Some(&full), &one).await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.body);
    assert!(r.body.contains("Chỉ máy ws-kho-01"));
    assert!(
        r.body
            .contains(&format!(r#"name="target" value="{target}""#))
    );
    one.push(("confirm", "1"));
    let r = post(&web, "/schedules", Some(&full), &one).await;
    assert_eq!(r.status, StatusCode::SEE_OTHER, "{}", r.body);
    let (tag, machine) =
        sqlx::query!("SELECT tag, machine_id FROM schedules ORDER BY id DESC LIMIT 1")
            .fetch_one(&web.pool)
            .await
            .map(|r| (r.tag, r.machine_id))
            .unwrap();
    assert_eq!((tag, machine), (None, Some(kho)));
    let page = get(&web, "/schedules", Some(&full)).await;
    assert!(page.body.contains("Máy ws-kho-01"));
    sqlx::query!("DELETE FROM schedules WHERE machine_id IS NOT NULL")
        .execute(&web.pool)
        .await
        .unwrap();
    sqlx::query!(
        "UPDATE machines SET cert_fingerprint = NULL WHERE id = ?",
        kho
    )
    .execute(&web.pool)
    .await
    .unwrap();
    let r = post(&web, "/schedules", Some(&full), &one).await;
    assert_eq!(r.status, StatusCode::BAD_REQUEST);

    let path = format!("/schedules/{}/toggle", s.id);
    let r = post(&web, &path, Some(&full), &[("enabled", "0")]).await;
    assert_eq!(r.status, StatusCode::SEE_OTHER);
    let enabled = sqlx::query_scalar!("SELECT enabled FROM schedules WHERE id = ?", s.id)
        .fetch_one(&web.pool)
        .await
        .unwrap();
    assert_eq!(enabled, 0);
    let r = post(
        &web,
        "/schedules/999/toggle",
        Some(&full),
        &[("enabled", "1")],
    )
    .await;
    assert_eq!(r.status, StatusCode::NOT_FOUND);

    // Viewer chỉ xem.
    sqlx::query!("UPDATE users SET role = 'viewer'")
        .execute(&web.pool)
        .await
        .unwrap();
    let page = get(&web, "/schedules", Some(&full)).await;
    assert_eq!(page.status, StatusCode::OK);
    assert!(page.body.contains("Restart tối thứ Sáu"));
    assert!(!page.body.contains("Thêm lịch"));
    assert!(!page.body.contains("/toggle"));
    assert_eq!(
        post(&web, "/schedules", Some(&full), &ok).await.status,
        StatusCode::FORBIDDEN
    );
    assert_eq!(
        post(&web, &path, Some(&full), &[("enabled", "1")])
            .await
            .status,
        StatusCode::FORBIDDEN
    );
    let del = format!("/schedules/{}/delete", s.id);
    assert_eq!(
        post(&web, &del, Some(&full), &[]).await.status,
        StatusCode::FORBIDDEN
    );
    sqlx::query!("UPDATE users SET role = 'admin'")
        .execute(&web.pool)
        .await
        .unwrap();

    let r = post(&web, &del, Some(&full), &[]).await;
    assert_eq!(r.status, StatusCode::SEE_OTHER);
    let count = sqlx::query_scalar!("SELECT COUNT(*) FROM schedules")
        .fetch_one(&web.pool)
        .await
        .unwrap();
    assert_eq!(count, 0);

    let audit: Vec<String> = sqlx::query_scalar!(
        "SELECT action FROM audit_log WHERE action LIKE 'schedule.%' ORDER BY id"
    )
    .fetch_all(&web.pool)
    .await
    .unwrap();
    assert_eq!(
        audit,
        [
            "schedule.create",
            "schedule.create",
            "schedule.toggle",
            "schedule.delete"
        ]
    );
}

#[tokio::test]
async fn auto_update_policies_need_confirmation_and_show_machines() {
    let web = start().await;
    let (full, _) = first_login(&web).await;
    let a = add_machine(&web, "ws-ketoan-01").await;
    sqlx::query!(
        r#"UPDATE machines SET tags = '["Kế toán"]' WHERE id = ?"#,
        a
    )
    .execute(&web.pool)
    .await
    .unwrap();
    sqlx::query!(
        "INSERT INTO inventory (machine_id, hash, hw_json, os_json, net_json, updates_count,
                                security_updates, reboot_required, auto_upgrades, collected_at)
         VALUES (?, 'h', '{}', '{}', '[]', 4, 4, 0, 1, 0)",
        a
    )
    .execute(&web.pool)
    .await
    .unwrap();
    sqlx::query!(
        r#"INSERT INTO machine_state (machine_id, cpu_pct, mem_used, mem_total, disk_json, uptime,
                                     ips_json, logged_users_json, user_activity_json, updated_at)
           VALUES (?, 3, 1, 2, '[]', 60, '[]', '["hung"]', '{"state":"idle","idle_s":1260}', 0)"#,
        a
    )
    .execute(&web.pool)
    .await
    .unwrap();

    let page = get(&web, "/auto-update", Some(&full)).await;
    assert_eq!(page.status, StatusCode::OK);
    assert!(page.body.contains("Chưa có chính sách nào."));
    assert!(page.body.contains(r#"<option value="tag:Kế toán">"#));

    let fields = [
        ("tz", "420"),
        ("name", "Vá khi rảnh"),
        ("target", "tag:Kế toán"),
        ("idle_min", "20"),
        ("cpu_max", "25"),
        ("from", "18:00"),
        ("to", "07:00"),
    ];
    let r = post(&web, "/auto-update", Some(&full), &fields).await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.body);
    assert!(r.body.contains("Tạo chính sách “Vá khi rảnh”?"));
    assert!(r.body.contains("Các máy có tag Kế toán (hiện có 1 máy)"));
    assert!(r.body.contains("Không ai thao tác ≥ 20 phút, CPU "));
    assert!(r.body.contains(" 25%"));
    assert!(r.body.contains("18:00–07:00 (UTC+07:00)"));
    let count = sqlx::query_scalar!("SELECT COUNT(*) FROM auto_update_policies")
        .fetch_one(&web.pool)
        .await
        .unwrap();
    assert_eq!(count, 0);

    let mut bad = fields.to_vec();
    bad[3] = ("idle_min", "2");
    bad.push(("confirm", "1"));
    assert_eq!(
        post(&web, "/auto-update", Some(&full), &bad).await.status,
        StatusCode::BAD_REQUEST
    );

    let mut ok = fields.to_vec();
    ok.push(("confirm", "1"));
    let r = post(&web, "/auto-update", Some(&full), &ok).await;
    assert_eq!(r.status, StatusCode::SEE_OTHER, "{}", r.body);
    assert_eq!(r.location(), "/auto-update");
    let p = sqlx::query!(
        r#"SELECT id AS "id!", tag, idle_min, cpu_max, window_start_min, window_end_min,
                  tz_offset_min, created_by FROM auto_update_policies"#
    )
    .fetch_one(&web.pool)
    .await
    .unwrap();
    assert_eq!(p.tag.as_deref(), Some("Kế toán"));
    assert_eq!((p.idle_min, p.cpu_max), (20, 25));
    assert_eq!(
        (p.window_start_min, p.window_end_min, p.tz_offset_min),
        (Some(1080), Some(420), 420)
    );
    assert_eq!(p.created_by, admin_id(&web).await);

    let page = get(&web, "/auto-update", Some(&full)).await;
    assert!(page.body.contains("Vá khi rảnh"));
    assert!(page.body.contains("Máy trong phạm vi"));
    assert!(page.body.contains("ws-ketoan-01"));
    assert!(page.body.contains("Không thao tác 21 phút"));
    assert!(page.body.contains("1 máy đang bật unattended-upgrades"));

    // Trang máy hiện mức hoạt động.
    let detail = get(&web, &format!("/machines/{a}"), Some(&full)).await;
    assert!(detail.body.contains("Không thao tác 21 phút"));

    // Viewer chỉ xem.
    sqlx::query!("UPDATE users SET role = 'viewer'")
        .execute(&web.pool)
        .await
        .unwrap();
    let page = get(&web, "/auto-update", Some(&full)).await;
    assert_eq!(page.status, StatusCode::OK);
    assert!(!page.body.contains("Thêm chính sách"));
    assert!(page.body.contains("không còn là admin"));
    assert_eq!(
        post(&web, "/auto-update", Some(&full), &ok).await.status,
        StatusCode::FORBIDDEN
    );
    let toggle = format!("/auto-update/{}/toggle", p.id);
    let del = format!("/auto-update/{}/delete", p.id);
    assert_eq!(
        post(&web, &toggle, Some(&full), &[("enabled", "0")])
            .await
            .status,
        StatusCode::FORBIDDEN
    );
    sqlx::query!("UPDATE users SET role = 'admin'")
        .execute(&web.pool)
        .await
        .unwrap();
    let r = post(&web, &toggle, Some(&full), &[("enabled", "0")]).await;
    assert_eq!(r.status, StatusCode::SEE_OTHER);
    let page = get(&web, "/auto-update", Some(&full)).await;
    assert!(page.body.contains("Tắt</span>"));
    assert!(!page.body.contains("Máy trong phạm vi"));
    assert_eq!(
        post(&web, &del, Some(&full), &[]).await.status,
        StatusCode::SEE_OTHER
    );
    assert_eq!(
        post(&web, &del, Some(&full), &[]).await.status,
        StatusCode::NOT_FOUND
    );
    let audit: Vec<String> = sqlx::query_scalar!(
        "SELECT action FROM audit_log WHERE action LIKE 'autoupdate.%' ORDER BY id"
    )
    .fetch_all(&web.pool)
    .await
    .unwrap();
    assert_eq!(
        audit,
        [
            "autoupdate.create",
            "autoupdate.toggle",
            "autoupdate.delete"
        ]
    );
}

fn top(procs: &[(u32, &str, &str, f32)]) -> fm_proto::TopProcs {
    fm_proto::TopProcs::new(
        procs
            .iter()
            .map(|&(pid, name, exe, pct)| {
                fm_proto::TopProc::new(
                    pid,
                    name.into(),
                    Some(exe.into()),
                    Some("hung".into()),
                    CpuPct::new(pct).unwrap(),
                )
                .unwrap()
            })
            .collect(),
    )
    .unwrap()
}

/// Gửi heartbeat giả mỗi 30 giây từ `from` tới `to` qua bộ theo dõi CPU; trả
/// lần `sync` cuối có mở hoặc đóng cảnh báo không.
async fn cpu_feed(
    web: &Web,
    t: &mut fm_server::cpualert::Tracker,
    id: i64,
    (from, to): (i64, i64),
    total: f32,
    procs: &fm_proto::TopProcs,
    away: bool,
) -> bool {
    let mut changed = false;
    for at in (from..=to).step_by(30) {
        let obs = t.observe(at, total, Some(procs), away);
        changed = fm_server::cpualert::sync(&web.pool, id, &obs)
            .await
            .unwrap();
    }
    changed
}

#[tokio::test]
async fn sustained_high_cpu_raises_an_alert_until_acknowledged() {
    let web = start().await;
    let (full, _) = first_login(&web).await;
    let a = add_machine(&web, "ws-miner").await;
    let b = add_machine(&web, "ws-dev").await;
    sqlx::query!(r#"UPDATE machines SET tags = '["dev"]' WHERE id = ?"#, b)
        .execute(&web.pool)
        .await
        .unwrap();
    let t0 = unix_now() - 3600;

    // a: tiến trình chạy từ thư mục ẩn trong /tmp, 97% suốt 5 phút, người
    // dùng đang làm việc: vẫn đáng ngờ.
    let miner = top(&[(4242, "kswapd0", "/tmp/.x/kswapd0", 97.0)]);
    let mut ta = fm_server::cpualert::Tracker::default();
    assert!(!cpu_feed(&web, &mut ta, a, (t0, t0 + 270), 99.0, &miner, false).await);
    assert!(cpu_feed(&web, &mut ta, a, (t0 + 300, t0 + 300), 99.0, &miner, false).await);
    // Vẫn cao thêm 15 phút: không mở thêm (kể cả cảnh báo toàn máy).
    cpu_feed(&web, &mut ta, a, (t0 + 330, t0 + 1200), 99.0, &miner, false).await;
    let rows = sqlx::query!(
        "SELECT kind, level, proc_name, suspicious, samples, ended_at FROM cpu_alerts WHERE machine_id = ?",
        a
    )
    .fetch_all(&web.pool)
    .await
    .unwrap();
    assert_eq!(rows.len(), 1);
    assert_eq!(rows[0].kind, "process");
    assert_eq!(rows[0].level, "suspicious");
    assert_eq!(rows[0].proc_name.as_deref(), Some("kswapd0"));
    assert!(rows[0].suspicious.is_some());
    assert_eq!(rows[0].samples, 41);
    assert!(rows[0].ended_at.is_none());

    // b: make được phép trên máy tag dev: không cảnh báo dù 95% suốt 20 phút.
    let r = post(
        &web,
        "/alerts/ignores",
        Some(&full),
        &[("name", " make "), ("target", "tag:dev")],
    )
    .await;
    assert_eq!(r.status, StatusCode::SEE_OTHER);
    let build = top(&[(77, "make", "/usr/bin/make", 95.0)]);
    let mut tb = fm_server::cpualert::Tracker::default();
    assert!(!cpu_feed(&web, &mut tb, b, (t0, t0 + 1200), 98.0, &build, true).await);
    let n = sqlx::query_scalar!("SELECT COUNT(*) FROM cpu_alerts WHERE machine_id = ?", b)
        .fetch_one(&web.pool)
        .await
        .unwrap();
    assert_eq!(n, 0);

    // c: chương trình của lập trình viên 80% suốt 20 phút lúc họ đang làm
    // việc: chỉ ghi nhận, không cần chú ý.
    let c = add_machine(&web, "ws-coder").await;
    let app = top(&[(55, "myapp", "/home/hung/proj/target/debug/myapp", 80.0)]);
    let mut tc = fm_server::cpualert::Tracker::default();
    cpu_feed(&web, &mut tc, c, (t0, t0 + 1200), 85.0, &app, false).await;
    let level = sqlx::query_scalar!("SELECT level FROM cpu_alerts WHERE machine_id = ?", c)
        .fetch_one(&web.pool)
        .await
        .unwrap();
    assert_eq!(level, "info");

    // Danh sách máy: a cần chú ý, có huy hiệu CPU; b, c thì không.
    let list = get(&web, "/?need=attention", Some(&full)).await;
    assert!(has_row(&list.body, a) && !has_row(&list.body, b) && !has_row(&list.body, c));
    assert!(list.body.contains("CPU cao: kswapd0 97%"));
    let page = get(&web, "/alerts", Some(&full)).await;
    assert_eq!(page.status, StatusCode::OK);
    assert!(page.body.contains("kswapd0 (pid 4242)"));
    assert!(page.body.contains("Đáng ngờ: chạy từ thư mục tạm"));
    assert!(page.body.contains("Đang diễn ra"));
    assert!(page.body.contains("<code>make</code>"));
    let detail = get(&web, &format!("/machines/{a}"), Some(&full)).await;
    assert!(detail.body.contains("Cảnh báo CPU"));
    assert!(detail.body.contains("kswapd0 (pid 4242)"));

    assert!(page.body.contains("Ghi nhận"));

    // c: người dùng rời máy mà chương trình vẫn chạy: nâng lên cần chú ý.
    assert!(cpu_feed(&web, &mut tc, c, (t0 + 1230, t0 + 1230), 85.0, &app, true).await);
    let list = get(&web, "/?need=attention", Some(&full)).await;
    assert!(has_row(&list.body, c));
    // Cho phép tiến trình: thêm vào danh sách và đánh dấu đã xem.
    let cid = sqlx::query_scalar!(
        r#"SELECT id AS "id!" FROM cpu_alerts WHERE machine_id = ?"#,
        c
    )
    .fetch_one(&web.pool)
    .await
    .unwrap();
    let r = post(&web, &format!("/alerts/{cid}/allow"), Some(&full), &[]).await;
    assert_eq!(r.status, StatusCode::SEE_OTHER);
    let list = get(&web, "/?need=attention", Some(&full)).await;
    assert!(!has_row(&list.body, c));
    sqlx::query!("DELETE FROM cpu_alert_ignores WHERE proc_name = 'myapp'")
        .execute(&web.pool)
        .await
        .unwrap();

    // Tiến trình bị diệt: 5 phút sau cảnh báo tự đóng.
    let quiet = top(&[]);
    assert!(!cpu_feed(&web, &mut ta, a, (t0 + 1230, t0 + 1470), 3.0, &quiet, false).await);
    assert!(cpu_feed(&web, &mut ta, a, (t0 + 1500, t0 + 1500), 3.0, &quiet, false).await);
    let alert = sqlx::query!(
        r#"SELECT id AS "id!", ended_at FROM cpu_alerts WHERE machine_id = ?"#,
        a
    )
    .fetch_one(&web.pool)
    .await
    .unwrap();
    assert_eq!(alert.ended_at, Some(t0 + 1500));
    // Đã hết nhưng chưa ai xem: vẫn cần chú ý.
    let list = get(&web, "/?need=attention", Some(&full)).await;
    assert!(has_row(&list.body, a));

    // Viewer không bấm được Đã xem.
    sqlx::query!("UPDATE users SET role = 'viewer'")
        .execute(&web.pool)
        .await
        .unwrap();
    let r = post(&web, &format!("/alerts/{}/ack", alert.id), Some(&full), &[]).await;
    assert_eq!(r.status, StatusCode::FORBIDDEN);
    sqlx::query!("UPDATE users SET role = 'admin'")
        .execute(&web.pool)
        .await
        .unwrap();

    let r = post(
        &web,
        &format!("/alerts/{}/allow", alert.id),
        Some(&full),
        &[],
    )
    .await;
    assert_eq!(r.status, StatusCode::BAD_REQUEST);
    let r = post(
        &web,
        &format!("/alerts/{}/ack", alert.id),
        Some(&full),
        &[("next", "machine")],
    )
    .await;
    assert_eq!(r.status, StatusCode::SEE_OTHER);
    assert_eq!(r.location(), format!("/machines/{a}"));
    let list = get(&web, "/?need=attention", Some(&full)).await;
    assert!(!has_row(&list.body, a));
    let audit: Vec<String> = sqlx::query_scalar!(
        "SELECT action FROM audit_log WHERE action LIKE 'cpu_alert.%' ORDER BY id"
    )
    .fetch_all(&web.pool)
    .await
    .unwrap();
    assert_eq!(
        audit,
        [
            "cpu_alert.ignore_add",
            "cpu_alert.ignore_add",
            "cpu_alert.ack",
            "cpu_alert.ack"
        ]
    );

    // Thêm trùng thì bỏ qua; tên sai bị từ chối; xóa ghi audit.
    post(
        &web,
        "/alerts/ignores",
        Some(&full),
        &[("name", "MAKE"), ("target", "tag:dev")],
    )
    .await;
    let r = post(
        &web,
        "/alerts/ignores",
        Some(&full),
        &[("name", "/usr/bin/x"), ("target", "")],
    )
    .await;
    assert_eq!(r.status, StatusCode::BAD_REQUEST);
    let ids: Vec<i64> = sqlx::query_scalar!(r#"SELECT id AS "id!" FROM cpu_alert_ignores"#)
        .fetch_all(&web.pool)
        .await
        .unwrap();
    assert_eq!(ids.len(), 1);
    let r = post(
        &web,
        &format!("/alerts/ignores/{}/delete", ids[0]),
        Some(&full),
        &[],
    )
    .await;
    assert_eq!(r.status, StatusCode::SEE_OTHER);
    let last = sqlx::query_scalar!("SELECT action FROM audit_log ORDER BY id DESC LIMIT 1")
        .fetch_one(&web.pool)
        .await
        .unwrap();
    assert_eq!(last, "cpu_alert.ignore_delete");
}

#[tokio::test]
async fn heartbeat_top_procs_are_shown_on_the_machine_page() {
    let web = start().await;
    let (full, _) = first_login(&web).await;
    let a = add_machine(&web, "ws-a").await;
    web.store.online(a, &hello("ws-a")).await.unwrap();
    let mut hb = heartbeat_with(10, "10.8.0.5");
    hb.top_procs = Some(top(&[
        (99, "xmrig", "/opt/xmrig/xmrig", 88.0),
        (12, "firefox", "/usr/lib/firefox/firefox", 6.0),
    ]));
    web.store.heartbeat(a, &hb).await.unwrap();
    let detail = get(&web, &format!("/machines/{a}"), Some(&full)).await;
    assert!(detail.body.contains("Tiến trình ngốn CPU"));
    assert!(
        detail
            .body
            .contains("xmrig <span class=\"muted small\">pid 99</span>")
    );
    assert!(detail.body.contains("đáng ngờ"));
    assert!(detail.body.contains("firefox"));
    // Một heartbeat không đủ để mở cảnh báo.
    let n = sqlx::query_scalar!("SELECT COUNT(*) FROM cpu_alerts")
        .fetch_one(&web.pool)
        .await
        .unwrap();
    assert_eq!(n, 0);
    let frag = get(&web, &format!("/machines/{a}/cpu-alerts"), Some(&full)).await;
    assert!(frag.body.contains("Chưa có cảnh báo nào."));
}
