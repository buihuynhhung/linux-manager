#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

//! Token đăng ký và ký CSR, trên DB trong RAM.

mod common;

use common::{NOW, TempDir, ed25519_csr, now_dt, request};
use fm_server::audit::Actor;
use fm_server::db;
use fm_server::enroll::{EnrollError, TOKEN_TTL_SECS, create_token, enroll};
use fm_server::pki::{Ca, CsrError};
use std::sync::Arc;
use std::time::Duration;

use rcgen::{
    BasicConstraints, CertificateParams, ExtendedKeyUsagePurpose, IsCa, Issuer, KeyPair,
    PKCS_ECDSA_P256_SHA256,
};
use rustls::RootCertStore;
use rustls::client::WebPkiServerVerifier;
use rustls::client::danger::ServerCertVerifier;
use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
use rustls::server::WebPkiClientVerifier;
use sqlx::SqlitePool;

const DAY: i64 = 24 * 3600;

async fn setup() -> (SqlitePool, Ca, TempDir) {
    let dir = TempDir::new("enroll");
    let ca = Ca::load_or_create(&dir.0.join("ca"), now_dt()).unwrap();
    let pool = db::open_in_memory().await.unwrap();
    (pool, ca, dir)
}

#[tokio::test]
async fn token_used_twice_is_rejected() {
    let (pool, ca, _dir) = setup().await;
    let (token, _) = create_token(&pool, &ca, Actor::System, NOW).await.unwrap();

    let first = enroll(
        &pool,
        &ca,
        &request(&token.secret, ed25519_csr(Default::default())),
        NOW + 10,
    )
    .await
    .unwrap();
    assert!(first.machine_id > 0);

    let second = enroll(
        &pool,
        &ca,
        &request(&token.secret, ed25519_csr(Default::default())),
        NOW + 20,
    )
    .await;
    assert!(matches!(second, Err(EnrollError::TokenUsed)), "{second:?}");

    let machines = sqlx::query_scalar!("SELECT COUNT(*) FROM machines")
        .fetch_one(&pool)
        .await
        .unwrap();
    assert_eq!(
        machines, 1,
        "the rejected attempt must not create a machine"
    );
}

#[tokio::test]
async fn expired_token_is_rejected() {
    let (pool, ca, _dir) = setup().await;
    let (token, expires_at) = create_token(&pool, &ca, Actor::System, NOW).await.unwrap();
    assert_eq!(expires_at, NOW + TOKEN_TTL_SECS);
    assert_eq!(TOKEN_TTL_SECS, 24 * 3600);

    let at_expiry = enroll(
        &pool,
        &ca,
        &request(&token.secret, ed25519_csr(Default::default())),
        expires_at,
    )
    .await;
    assert!(
        matches!(at_expiry, Err(EnrollError::TokenExpired)),
        "{at_expiry:?}"
    );

    let later = enroll(
        &pool,
        &ca,
        &request(&token.secret, ed25519_csr(Default::default())),
        expires_at + 3600,
    )
    .await;
    assert!(matches!(later, Err(EnrollError::TokenExpired)), "{later:?}");

    // Một giây trước hạn vẫn dùng được.
    let (token, expires_at) = create_token(&pool, &ca, Actor::System, NOW).await.unwrap();
    enroll(
        &pool,
        &ca,
        &request(&token.secret, ed25519_csr(Default::default())),
        expires_at - 1,
    )
    .await
    .unwrap();
}

#[tokio::test]
async fn unknown_token_is_rejected() {
    let (pool, ca, _dir) = setup().await;
    let (_token, _) = create_token(&pool, &ca, Actor::System, NOW).await.unwrap();
    let other = fm_proto::TokenSecret::from_bytes([7; 16]);
    let res = enroll(
        &pool,
        &ca,
        &request(&other, ed25519_csr(Default::default())),
        NOW,
    )
    .await;
    assert!(matches!(res, Err(EnrollError::UnknownToken)), "{res:?}");
}

#[tokio::test]
async fn only_the_hash_of_the_token_is_stored() {
    let (pool, ca, _dir) = setup().await;
    let (token, _) = create_token(&pool, &ca, Actor::System, NOW).await.unwrap();
    let secret_hex: String = token.secret.clone().into();
    let stored = sqlx::query_scalar!("SELECT token_hash FROM enroll_tokens")
        .fetch_one(&pool)
        .await
        .unwrap();
    assert_eq!(stored.len(), 64);
    assert_ne!(stored, secret_hex);
    assert!(!stored.contains(&secret_hex));
}

#[tokio::test]
async fn bad_csr_leaves_token_unused() {
    let (pool, ca, _dir) = setup().await;
    let (token, _) = create_token(&pool, &ca, Actor::System, NOW).await.unwrap();

    let garbage = enroll(&pool, &ca, &request(&token.secret, "not a csr".into()), NOW).await;
    assert!(
        matches!(garbage, Err(EnrollError::Csr(CsrError::Parse(_)))),
        "{garbage:?}"
    );

    // Khóa ECDSA thay vì ed25519.
    let ecdsa = KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256).unwrap();
    let ecdsa_csr = CertificateParams::default()
        .serialize_request(&ecdsa)
        .unwrap()
        .pem()
        .unwrap();
    let wrong_key = enroll(&pool, &ca, &request(&token.secret, ecdsa_csr), NOW).await;
    assert!(
        matches!(wrong_key, Err(EnrollError::Csr(CsrError::KeyAlgorithm))),
        "{wrong_key:?}"
    );

    // Transaction đã rollback: token vẫn dùng được, không có máy rác.
    enroll(
        &pool,
        &ca,
        &request(&token.secret, ed25519_csr(Default::default())),
        NOW,
    )
    .await
    .unwrap();
    let machines = sqlx::query_scalar!("SELECT COUNT(*) FROM machines")
        .fetch_one(&pool)
        .await
        .unwrap();
    assert_eq!(machines, 1);
}

#[tokio::test]
async fn issued_certificate_ignores_requested_ca_and_server_flags() {
    let (pool, ca, _dir) = setup().await;
    let (token, _) = create_token(&pool, &ca, Actor::System, NOW).await.unwrap();

    // CSR xin làm CA và xin quyền server: server phải bỏ qua.
    let machine_key = KeyPair::generate_for(&rcgen::PKCS_ED25519).unwrap();
    let mut params = CertificateParams::new(vec!["evil.example".to_owned()]).unwrap();
    params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ServerAuth];
    let csr = params
        .serialize_request(&machine_key)
        .unwrap()
        .pem()
        .unwrap();
    let resp = enroll(&pool, &ca, &request(&token.secret, csr), NOW)
        .await
        .unwrap();
    assert_eq!(resp.ca_pem, ca.cert_pem());

    let der = CertificateDer::from(pem_der(&resp.cert_pem));
    let at = |secs: i64| UnixTime::since_unix_epoch(Duration::from_secs((NOW + secs) as u64));
    let provider = fm_server::crypto_provider();
    let mut roots = RootCertStore::empty();
    roots.add(ca.cert_der().clone()).unwrap();
    let roots = Arc::new(roots);
    let client_verifier =
        WebPkiClientVerifier::builder_with_provider(roots.clone(), provider.clone())
            .build()
            .unwrap();
    let server_verifier = WebPkiServerVerifier::builder_with_provider(roots, provider)
        .build()
        .unwrap();

    // Dùng được làm chứng chỉ client trong suốt 365 ngày, hết hạn sau đó.
    client_verifier
        .verify_client_cert(&der, &[], at(60))
        .unwrap();
    client_verifier
        .verify_client_cert(&der, &[], at(364 * DAY))
        .unwrap();
    assert!(
        client_verifier
            .verify_client_cert(&der, &[], at(366 * DAY))
            .is_err()
    );

    // Không dùng được làm chứng chỉ server, dù CSR xin SAN và ServerAuth.
    let evil = ServerName::try_from("evil.example").unwrap();
    assert!(
        server_verifier
            .verify_server_cert(&der, &[], &evil, &[], at(60))
            .is_err()
    );

    // Không phải CA: chứng chỉ con ký bằng khóa máy phải bị từ chối.
    let issuer = Issuer::from_ca_cert_der(&der, machine_key).unwrap();
    let child_key = KeyPair::generate_for(&rcgen::PKCS_ED25519).unwrap();
    let mut child = CertificateParams::default();
    child.extended_key_usages = vec![ExtendedKeyUsagePurpose::ClientAuth];
    child.not_before = now_dt();
    child.not_after = now_dt() + time::Duration::days(30);
    let child = child.signed_by(&child_key, &issuer).unwrap();
    assert!(
        client_verifier
            .verify_client_cert(child.der(), std::slice::from_ref(&der), at(60))
            .is_err()
    );

    let stored = sqlx::query_scalar!("SELECT cert_fingerprint FROM machines")
        .fetch_one(&pool)
        .await
        .unwrap();
    assert_eq!(stored, Some(fm_server::pki::fingerprint(&der).to_string()));
}

fn pem_der(pem: &str) -> Vec<u8> {
    use rustls::pki_types::pem::PemObject;
    rustls::pki_types::CertificateDer::from_pem_slice(pem.as_bytes())
        .unwrap()
        .to_vec()
}

#[tokio::test]
async fn audit_log_records_actions_and_is_append_only() {
    let (pool, ca, _dir) = setup().await;
    let (token, _) = create_token(&pool, &ca, Actor::System, NOW).await.unwrap();
    enroll(
        &pool,
        &ca,
        &request(&token.secret, ed25519_csr(Default::default())),
        NOW,
    )
    .await
    .unwrap();

    let actions: Vec<String> = sqlx::query_scalar!("SELECT action FROM audit_log ORDER BY id")
        .fetch_all(&pool)
        .await
        .unwrap();
    assert_eq!(actions, ["enroll_token.create", "machine.enroll"]);

    let secret_hex: String = token.secret.into();
    let details: Vec<Option<String>> = sqlx::query_scalar!("SELECT detail FROM audit_log")
        .fetch_all(&pool)
        .await
        .unwrap();
    assert!(details.iter().flatten().all(|d| !d.contains(&secret_hex)));

    assert!(
        sqlx::query("UPDATE audit_log SET action = 'x'")
            .execute(&pool)
            .await
            .is_err()
    );
    assert!(
        sqlx::query("DELETE FROM audit_log")
            .execute(&pool)
            .await
            .is_err()
    );
}

#[tokio::test]
async fn ca_is_created_once_and_reloaded() {
    let dir = TempDir::new("ca");
    let ca_dir = dir.0.join("ca");
    let first = Ca::load_or_create(&ca_dir, now_dt()).unwrap();
    let second = Ca::load_or_create(&ca_dir, now_dt()).unwrap();
    assert_eq!(first.fingerprint(), second.fingerprint());

    // Mất một nửa (chỉ còn cert) thì báo lỗi, không tự tạo CA mới.
    std::fs::remove_file(ca_dir.join("ca.key")).unwrap();
    assert!(Ca::load_or_create(&ca_dir, now_dt()).is_err());
}
