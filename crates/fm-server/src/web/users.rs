//! Trang quản lý người dùng (chỉ admin): danh sách, tạo tài khoản, đổi vai
//! trò, đặt lại mật khẩu (có bước xác nhận).

use askama::Template;
use axum::Form;
use axum::extract::{Path, State};
use axum::http::StatusCode;
use axum::response::{IntoResponse, Redirect, Response};
use serde::Deserialize;

use super::commands::error_page;
use super::machines::{TimeView, render, time_view};
use super::session::AuthUser;
use super::{WebState, internal_error};
use crate::audit::Actor;
use crate::unix_now;
use crate::users::{self, Role, UserError};

#[derive(Debug, Clone)]
pub struct UserView {
    pub id: i64,
    pub username: String,
    pub role: String,
    pub totp: bool,
    pub created_at: Option<TimeView>,
    pub is_me: bool,
}

#[derive(Template)]
#[template(path = "users.html")]
struct UsersTpl {
    user: super::session::Nav,
    users: Vec<UserView>,
}

#[derive(Template)]
#[template(path = "user_password.html")]
struct PasswordTpl {
    user: super::session::Nav,
    title: String,
    username: String,
    password: String,
}

#[derive(Template)]
#[template(path = "user_reset.html")]
struct ResetConfirmTpl {
    user: super::session::Nav,
    id: i64,
    username: String,
}

fn forbidden(user: &AuthUser) -> Option<Response> {
    (!user.is_admin()).then(|| {
        error_page(
            StatusCode::FORBIDDEN,
            user,
            "Không có quyền",
            "Chỉ admin được quản lý người dùng.",
            "/".into(),
        )
    })
}

fn user_error(user: &AuthUser, err: UserError) -> Response {
    let status = match err {
        UserError::Db(_) | UserError::Other(_) => return internal_error(err),
        UserError::NotFound => StatusCode::NOT_FOUND,
        _ => StatusCode::BAD_REQUEST,
    };
    let mut text = err.to_string();
    if let Some(first) = text.get(..1) {
        text = first.to_uppercase() + &text[1..];
    }
    error_page(
        status,
        user,
        "Không thực hiện được",
        &format!("{text}."),
        "/users".into(),
    )
}

pub async fn list(user: AuthUser, State(state): State<WebState>) -> Response {
    if let Some(resp) = forbidden(&user) {
        return resp;
    }
    let rows = match sqlx::query!(
        r#"SELECT id AS "id!", username, role, totp_secret IS NOT NULL AS "totp!: bool", created_at
           FROM users ORDER BY username"#
    )
    .fetch_all(&state.pool)
    .await
    {
        Ok(r) => r,
        Err(err) => return internal_error(err),
    };
    render(UsersTpl {
        users: rows
            .into_iter()
            .map(|r| UserView {
                is_me: r.id == user.id,
                id: r.id,
                username: r.username,
                role: r.role,
                totp: r.totp,
                created_at: time_view(r.created_at),
            })
            .collect(),
        user: user.nav(),
    })
}

#[derive(Deserialize)]
pub struct CreateForm {
    #[serde(default)]
    username: String,
    #[serde(default)]
    role: String,
}

pub async fn create(
    user: AuthUser,
    State(state): State<WebState>,
    Form(form): Form<CreateForm>,
) -> Response {
    if let Some(resp) = forbidden(&user) {
        return resp;
    }
    let Some(role) = Role::parse(&form.role) else {
        return error_page(
            StatusCode::BAD_REQUEST,
            &user,
            "Không thực hiện được",
            "Vai trò không hợp lệ.",
            "/users".into(),
        );
    };
    let username = form.username.trim();
    match users::create(
        &state.pool,
        &state.hashing,
        username,
        role,
        Actor::User(user.id),
        unix_now(),
    )
    .await
    {
        Ok((_, password)) => render(PasswordTpl {
            user: user.nav(),
            title: "Đã tạo tài khoản".into(),
            username: username.to_owned(),
            password,
        }),
        Err(err) => user_error(&user, err),
    }
}

#[derive(Deserialize)]
pub struct RoleForm {
    #[serde(default)]
    role: String,
}

pub async fn set_role(
    user: AuthUser,
    State(state): State<WebState>,
    Path(id): Path<i64>,
    Form(form): Form<RoleForm>,
) -> Response {
    if let Some(resp) = forbidden(&user) {
        return resp;
    }
    let Some(role) = Role::parse(&form.role) else {
        return user_error(&user, UserError::NotFound);
    };
    match users::set_role(&state.pool, id, role, user.id, unix_now()).await {
        Ok(()) => Redirect::to("/users").into_response(),
        Err(err) => user_error(&user, err),
    }
}

#[derive(Deserialize)]
pub struct ResetForm {
    #[serde(default)]
    confirm: String,
}

pub async fn reset(
    user: AuthUser,
    State(state): State<WebState>,
    Path(id): Path<i64>,
    Form(form): Form<ResetForm>,
) -> Response {
    if let Some(resp) = forbidden(&user) {
        return resp;
    }
    if id == user.id {
        return user_error(&user, UserError::OwnAccount);
    }
    if form.confirm != "1" {
        return match sqlx::query_scalar!("SELECT username FROM users WHERE id = ?", id)
            .fetch_optional(&state.pool)
            .await
        {
            Ok(Some(username)) => render(ResetConfirmTpl {
                user: user.nav(),
                id,
                username,
            }),
            Ok(None) => user_error(&user, UserError::NotFound),
            Err(err) => internal_error(err),
        };
    }
    match users::reset(&state.pool, &state.hashing, id, user.id, unix_now()).await {
        Ok((username, password)) => render(PasswordTpl {
            user: user.nav(),
            title: "Đã đặt lại mật khẩu".into(),
            username,
            password,
        }),
        Err(err) => user_error(&user, err),
    }
}
