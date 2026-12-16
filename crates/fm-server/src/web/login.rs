//! Đăng nhập: mật khẩu → mã TOTP (hoặc thiết lập lần đầu) → session đầy đủ.

use askama::Template;
use axum::extract::State;
use axum::http::{HeaderMap, StatusCode, header};
use axum::response::{Html, IntoResponse, Redirect, Response};
use axum::{Extension, Form};
use serde::Deserialize;

use super::session::{SessionRow, Stage, clear_cookie, load_session, set_cookie};
use super::{ClientIp, WebState, internal_error};
use crate::audit::{self, Actor};
use crate::auth::{self, MAX_TOTP_ATTEMPTS, MIN_PASSWORD_LEN, PENDING_TTL_SECS, SESSION_TTL_SECS};
use crate::unix_now;

#[derive(Template)]
#[template(path = "login.html")]
struct LoginTpl {
    user: super::session::Nav,
    error: Option<String>,
    username: String,
}

#[derive(Template)]
#[template(path = "totp.html")]
struct TotpTpl {
    user: super::session::Nav,
    error: Option<String>,
}

#[derive(Template)]
#[template(path = "setup.html")]
struct SetupTpl {
    user: super::session::Nav,
    username: String,
    error: Option<String>,
    qr_svg: String,
    secret: String,
    min_len: usize,
}

fn render(tpl: impl Template, status: StatusCode) -> Response {
    match tpl.render() {
        Ok(html) => (status, Html(html)).into_response(),
        Err(err) => internal_error(err),
    }
}

fn login_form(error: Option<&str>, username: &str, status: StatusCode) -> Response {
    render(
        LoginTpl {
            user: super::session::Nav::default(),
            error: error.map(str::to_owned),
            username: username.to_owned(),
        },
        status,
    )
}

/// Chuyển hướng kèm cookie session mới.
fn redirect_with_cookie(to: &str, token: &str, max_age: i64) -> Response {
    let mut resp = Redirect::to(to).into_response();
    resp.headers_mut()
        .insert(header::SET_COOKIE, set_cookie(token, max_age));
    resp
}

async fn audit(state: &WebState, actor: Actor, action: &str, detail: serde_json::Value) {
    let result = async {
        let mut conn = state.pool.acquire().await?;
        audit::record(&mut conn, unix_now(), actor, action, None, &detail).await
    }
    .await;
    if let Err(err) = result {
        tracing::error!(error = %err, action, "cannot write audit log");
    }
}

/// Tạo session mới ở giai đoạn `stage`; trả token cho cookie.
async fn create_session(
    state: &WebState,
    user_id: i64,
    stage: Stage,
    ttl: i64,
) -> anyhow::Result<String> {
    let (token, hash) = auth::new_session_token()?;
    let now = unix_now();
    let expires = now + ttl;
    let stage = stage.as_str();
    let mut tx = state.pool.begin().await?;
    // Dọn session hết hạn của mọi người.
    sqlx::query!("DELETE FROM sessions WHERE expires_at <= ?", now)
        .execute(&mut *tx)
        .await?;
    sqlx::query!(
        "INSERT INTO sessions (token_hash, user_id, stage, created_at, expires_at)
         VALUES (?, ?, ?, ?, ?)",
        hash,
        user_id,
        stage,
        now,
        expires
    )
    .execute(&mut *tx)
    .await?;
    tx.commit().await?;
    Ok(token)
}

async fn delete_session(state: &WebState, token_hash: &str) -> sqlx::Result<()> {
    sqlx::query!("DELETE FROM sessions WHERE token_hash = ?", token_hash)
        .execute(&state.pool)
        .await?;
    Ok(())
}

pub async fn login_page(State(state): State<WebState>, headers: HeaderMap) -> Response {
    match load_session(&state, &headers).await {
        Ok(Some(s)) if s.stage == Stage::Full => Redirect::to("/").into_response(),
        Ok(_) => login_form(None, "", StatusCode::OK),
        Err(err) => internal_error(err),
    }
}

#[derive(Deserialize)]
pub struct LoginForm {
    username: String,
    password: String,
}

pub async fn login_submit(
    State(state): State<WebState>,
    Extension(ClientIp(ip)): Extension<ClientIp>,
    Form(form): Form<LoginForm>,
) -> Response {
    let now = unix_now();
    let username = form.username.trim();
    if state.limiter.is_blocked(ip, now) {
        tracing::warn!(%ip, "login blocked: too many failures");
        return login_form(
            Some("Sai quá nhiều lần. Thử lại sau 15 phút."),
            username,
            StatusCode::TOO_MANY_REQUESTS,
        );
    }
    if !auth::valid_username(username) || form.password.len() > 1024 {
        state.limiter.fail(ip, now);
        return login_form(
            Some("Sai tài khoản hoặc mật khẩu."),
            username,
            StatusCode::UNAUTHORIZED,
        );
    }

    let user = match sqlx::query!(
        r#"SELECT id AS "id!", password_hash, totp_secret FROM users WHERE username = ?"#,
        username
    )
    .fetch_optional(&state.pool)
    .await
    {
        Ok(u) => u,
        Err(err) => return internal_error(err),
    };
    let ok = state
        .hashing
        .verify_async(
            form.password,
            user.as_ref().map(|u| u.password_hash.clone()),
        )
        .await;
    let user = match (ok, user) {
        (true, Some(user)) => user,
        (_, user) => {
            state.limiter.fail(ip, now);
            let actor = user.map_or(Actor::System, |u| Actor::User(u.id));
            audit(
                &state,
                actor,
                "login.fail",
                serde_json::json!({"username": username, "ip": ip.to_string(), "step": "password"}),
            )
            .await;
            return login_form(
                Some("Sai tài khoản hoặc mật khẩu."),
                username,
                StatusCode::UNAUTHORIZED,
            );
        }
    };

    let (stage, next) = if user.totp_secret.is_some() {
        (Stage::Totp, "/login/totp")
    } else {
        (Stage::Setup, "/setup")
    };
    match create_session(&state, user.id, stage, PENDING_TTL_SECS).await {
        Ok(token) => redirect_with_cookie(next, &token, PENDING_TTL_SECS),
        Err(err) => internal_error(err),
    }
}

/// Session đang chờ ở giai đoạn `stage`; không có thì về trang đăng nhập.
async fn pending(
    state: &WebState,
    headers: &HeaderMap,
    stage: Stage,
) -> Result<SessionRow, Response> {
    match load_session(state, headers).await {
        Ok(Some(s)) if s.stage == stage => Ok(s),
        Ok(Some(s)) if s.stage == Stage::Full => Err(Redirect::to("/").into_response()),
        Ok(_) => Err(Redirect::to("/login").into_response()),
        Err(err) => Err(internal_error(err)),
    }
}

pub async fn totp_page(State(state): State<WebState>, headers: HeaderMap) -> Response {
    match pending(&state, &headers, Stage::Totp).await {
        Ok(_) => render(
            TotpTpl {
                user: super::session::Nav::default(),
                error: None,
            },
            StatusCode::OK,
        ),
        Err(resp) => resp,
    }
}

#[derive(Deserialize)]
pub struct CodeForm {
    code: String,
}

pub async fn totp_submit(
    State(state): State<WebState>,
    Extension(ClientIp(ip)): Extension<ClientIp>,
    headers: HeaderMap,
    Form(form): Form<CodeForm>,
) -> Response {
    let s = match pending(&state, &headers, Stage::Totp).await {
        Ok(s) => s,
        Err(resp) => return resp,
    };
    let now = unix_now();
    let step = s
        .totp_secret
        .as_deref()
        .and_then(|secret| auth::verify_totp(secret, &form.code, now, s.totp_last_step));
    let Some(step) = step else {
        state.limiter.fail(ip, now);
        audit(
            &state,
            Actor::User(s.user_id),
            "login.fail",
            serde_json::json!({"username": s.username, "ip": ip.to_string(), "step": "totp"}),
        )
        .await;
        let attempts = s.failed_attempts + 1;
        let result = if attempts >= MAX_TOTP_ATTEMPTS {
            delete_session(&state, &s.token_hash).await
        } else {
            sqlx::query!(
                "UPDATE sessions SET failed_attempts = ? WHERE token_hash = ?",
                attempts,
                s.token_hash
            )
            .execute(&state.pool)
            .await
            .map(|_| ())
        };
        if let Err(err) = result {
            return internal_error(err);
        }
        if attempts >= MAX_TOTP_ATTEMPTS {
            let mut resp = login_form(
                Some("Sai mã quá nhiều lần. Đăng nhập lại."),
                &s.username,
                StatusCode::UNAUTHORIZED,
            );
            resp.headers_mut()
                .insert(header::SET_COOKIE, clear_cookie());
            return resp;
        }
        return render(
            TotpTpl {
                user: super::session::Nav::default(),
                error: Some("Mã không đúng hoặc đã dùng.".into()),
            },
            StatusCode::UNAUTHORIZED,
        );
    };

    // Ghi bước đã dùng có điều kiện: hai yêu cầu song song cùng mã chỉ một cái qua.
    let used = sqlx::query!(
        "UPDATE users SET totp_last_step = ? WHERE id = ? AND totp_last_step < ?",
        step,
        s.user_id,
        step
    )
    .execute(&state.pool)
    .await;
    match used {
        Ok(r) if r.rows_affected() == 1 => {}
        Ok(_) => {
            return render(
                TotpTpl {
                    user: super::session::Nav::default(),
                    error: Some("Mã không đúng hoặc đã dùng.".into()),
                },
                StatusCode::UNAUTHORIZED,
            );
        }
        Err(err) => return internal_error(err),
    }
    finish_login(&state, &s, ip, "login").await
}

/// Đổi session chờ thành session đầy đủ với token mới.
async fn finish_login(
    state: &WebState,
    s: &SessionRow,
    ip: std::net::IpAddr,
    action: &str,
) -> Response {
    if let Err(err) = delete_session(state, &s.token_hash).await {
        return internal_error(err);
    }
    let token = match create_session(state, s.user_id, Stage::Full, SESSION_TTL_SECS).await {
        Ok(t) => t,
        Err(err) => return internal_error(err),
    };
    state.limiter.succeed(ip);
    audit(
        state,
        Actor::User(s.user_id),
        action,
        serde_json::json!({"username": s.username, "ip": ip.to_string()}),
    )
    .await;
    tracing::info!(user = s.username, %ip, "user logged in");
    redirect_with_cookie("/", &token, SESSION_TTL_SECS)
}

/// Secret đang chờ của session setup; tạo mới nếu chưa có.
async fn setup_secret(state: &WebState, s: &SessionRow) -> anyhow::Result<String> {
    if let Some(secret) = &s.setup_secret {
        return Ok(secret.clone());
    }
    let secret = auth::new_totp_secret()?;
    sqlx::query!(
        "UPDATE sessions SET setup_secret = ? WHERE token_hash = ?",
        secret,
        s.token_hash
    )
    .execute(&state.pool)
    .await?;
    Ok(secret)
}

fn setup_form(s: &SessionRow, secret: &str, error: Option<&str>, status: StatusCode) -> Response {
    let qr_svg = match auth::qr_svg(&auth::otpauth_uri(&s.username, secret)) {
        Ok(svg) => svg,
        Err(err) => return internal_error(err),
    };
    render(
        SetupTpl {
            user: super::session::Nav::default(),
            username: s.username.clone(),
            error: error.map(str::to_owned),
            qr_svg,
            secret: secret.to_owned(),
            min_len: MIN_PASSWORD_LEN,
        },
        status,
    )
}

pub async fn setup_page(State(state): State<WebState>, headers: HeaderMap) -> Response {
    let s = match pending(&state, &headers, Stage::Setup).await {
        Ok(s) => s,
        Err(resp) => return resp,
    };
    match setup_secret(&state, &s).await {
        Ok(secret) => setup_form(&s, &secret, None, StatusCode::OK),
        Err(err) => internal_error(err),
    }
}

#[derive(Deserialize)]
pub struct SetupForm {
    password: String,
    confirm: String,
    code: String,
}

pub async fn setup_submit(
    State(state): State<WebState>,
    Extension(ClientIp(ip)): Extension<ClientIp>,
    headers: HeaderMap,
    Form(form): Form<SetupForm>,
) -> Response {
    let s = match pending(&state, &headers, Stage::Setup).await {
        Ok(s) => s,
        Err(resp) => return resp,
    };
    let Some(secret) = s.setup_secret.clone() else {
        // Chưa mở trang setup (chưa có secret): mở lại.
        return Redirect::to("/setup").into_response();
    };
    let bad = |msg: &str| setup_form(&s, &secret, Some(msg), StatusCode::BAD_REQUEST);

    if form.password.chars().count() < MIN_PASSWORD_LEN || form.password.len() > 1024 {
        return bad(&format!(
            "Mật khẩu mới phải có ít nhất {MIN_PASSWORD_LEN} ký tự."
        ));
    }
    if form.password != form.confirm {
        return bad("Hai lần nhập mật khẩu không khớp.");
    }
    if state
        .hashing
        .verify_async(form.password.clone(), Some(s.password_hash.clone()))
        .await
    {
        return bad("Mật khẩu mới phải khác mật khẩu hiện tại.");
    }
    let now = unix_now();
    let Some(step) = auth::verify_totp(&secret, &form.code, now, 0) else {
        return bad("Mã xác thực không đúng. Kiểm tra giờ trên điện thoại rồi thử lại.");
    };
    let hash = match state.hashing.hash_async(form.password).await {
        Ok(h) => h,
        Err(err) => return internal_error(err),
    };

    let result = async {
        let mut tx = state.pool.begin().await?;
        sqlx::query!(
            "UPDATE users SET password_hash = ?, totp_secret = ?, totp_last_step = ? WHERE id = ?",
            hash,
            secret,
            step,
            s.user_id
        )
        .execute(&mut *tx)
        .await?;
        // Đổi mật khẩu thì mọi session cũ của tài khoản đều mất hiệu lực.
        sqlx::query!(
            "DELETE FROM sessions WHERE user_id = ? AND token_hash <> ?",
            s.user_id,
            s.token_hash
        )
        .execute(&mut *tx)
        .await?;
        let target = format!("user:{}", s.user_id);
        audit::record(
            &mut tx,
            now,
            Actor::User(s.user_id),
            "user.setup",
            Some(&target),
            &serde_json::json!({"username": s.username, "ip": ip.to_string()}),
        )
        .await?;
        tx.commit().await?;
        anyhow::Ok(())
    }
    .await;
    if let Err(err) = result {
        return internal_error(err);
    }
    finish_login(&state, &s, ip, "login").await
}

pub async fn logout(
    State(state): State<WebState>,
    Extension(ClientIp(ip)): Extension<ClientIp>,
    headers: HeaderMap,
) -> Response {
    match load_session(&state, &headers).await {
        Ok(Some(s)) => {
            if let Err(err) = delete_session(&state, &s.token_hash).await {
                return internal_error(err);
            }
            if s.stage == Stage::Full {
                audit(
                    &state,
                    Actor::User(s.user_id),
                    "logout",
                    serde_json::json!({"username": s.username, "ip": ip.to_string()}),
                )
                .await;
            }
        }
        Ok(None) => {}
        Err(err) => return internal_error(err),
    }
    let mut resp = Redirect::to("/login").into_response();
    resp.headers_mut()
        .insert(header::SET_COOKIE, clear_cookie());
    resp
}
