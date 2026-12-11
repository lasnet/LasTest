mod support;

use axum::http::{Method, StatusCode};
use lastest::db::proxies::{AliveProxyResult, ProxyCheckConfig};
use lastest::db::Db;
use lastest::net::socks::SocksProtocol;
use rusqlite::{params, Connection};
use serde_json::json;
use support::{call, save_combined_proxies, scope_rules, TestEnv};

const CATALOG: &str = "/api/admin/proxies/lists";
const UPLOAD: &str = "/api/admin/proxies/upload";
const EXPORT: &str = "/api/admin/proxies/export/txt";

fn alive(port: u16) -> AliveProxyResult {
    AliveProxyResult {
        id: format!("fixture-{port}"),
        proxy_type: SocksProtocol::Socks5,
        host: "127.0.0.1".to_string(),
        port,
        latency_ms: 2,
        negative_check_enabled: false,
        negative_check_note: String::new(),
        checked_at: "2026-12-10T12:00:00Z".to_string(),
    }
}

#[tokio::test]
async fn combined_socks_results_are_available_to_scan_submission_without_exposing_addresses() {
    let env = TestEnv::new();
    let cookie = env.login_web().await;
    let headers = [
        ("Host", "localhost"),
        ("Origin", "http://localhost"),
        ("Cookie", &cookie),
    ];
    let (project, _) = env.project_with_scope(
        "combined-scan",
        scope_rules(&[("ip", "203.0.113.10")]),
        true,
    );
    let jobs = format!("/api/projects/{}/jobs", project.id);
    let body = json!({
        "task_type": "tcp.connect",
        "params": {"ips": ["203.0.113.10"], "ports": [443], "use_combined_proxies": true}
    });
    let missing = call(&env.app, Method::POST, &jobs, Some(body.clone()), &headers).await;
    assert_eq!(missing.status, StatusCode::BAD_REQUEST, "{}", missing.text);
    assert_eq!(missing.body["error"]["code"], "invalid_params");

    save_combined_proxies(
        &env,
        &[(SocksProtocol::Socks5, 1080), (SocksProtocol::Socks5, 1081)],
    );
    let availability = call(
        &env.app,
        Method::GET,
        "/api/proxies/availability",
        None,
        &headers,
    )
    .await;
    assert_eq!(availability.status, StatusCode::OK, "{}", availability.text);
    assert_eq!(availability.body["working_count"], 2);
    assert_eq!(availability.body["proxy_attempts"], 3);
    assert_eq!(availability.body["proxy_confirmations"], 2);
    assert_eq!(availability.body["proxy_attempts_max"], 10);
    assert_eq!(availability.body["proxychains_configured"], false);
    assert_eq!(availability.body["lists"].as_array().unwrap().len(), 1);
    assert_eq!(availability.body["lists"][0]["working_count"], 2);
    assert_eq!(
        availability.body["lists"][0]["negative_check_enabled"],
        true
    );
    assert_eq!(availability.body["unverified_count"], 0);
    assert!(!availability.text.contains("127.0.0.1"));
    assert!(!availability.text.contains("1080"));

    let accepted = call(&env.app, Method::POST, &jobs, Some(body), &headers).await;
    assert_eq!(accepted.status, StatusCode::ACCEPTED, "{}", accepted.text);

    let missing_list = call(
        &env.app,
        Method::POST,
        &jobs,
        Some(json!({
            "task_type": "tcp.connect",
            "params": {
                "ips": ["203.0.113.10"],
                "ports": [443],
                "proxy_list_id": "pxl_missing"
            }
        })),
        &headers,
    )
    .await;
    assert_eq!(
        missing_list.status,
        StatusCode::BAD_REQUEST,
        "{}",
        missing_list.text
    );

    let bad_confirmations = call(
        &env.app,
        Method::POST,
        &jobs,
        Some(json!({
            "task_type": "tcp.connect",
            "params": {
                "ips": ["203.0.113.10"],
                "ports": [443],
                "use_combined_proxies": true,
                "proxy_attempts": 2,
                "proxy_confirmations": 3
            }
        })),
        &headers,
    )
    .await;
    assert_eq!(
        bad_confirmations.status,
        StatusCode::BAD_REQUEST,
        "{}",
        bad_confirmations.text
    );

    let mixed = call(
        &env.app,
        Method::POST,
        &jobs,
        Some(json!({
            "task_type": "tcp.connect",
            "params": {
                "ips": ["203.0.113.10"],
                "ports": [443],
                "use_combined_proxies": true,
                "proxy_profile": "legacy"
            }
        })),
        &headers,
    )
    .await;
    assert_eq!(mixed.status, StatusCode::BAD_REQUEST, "{}", mixed.text);
}

#[tokio::test]
async fn combined_socks_results_follow_each_saved_lists_latest_completed_check() {
    let env = TestEnv::new();
    let cookie = env.login_web().await;
    let headers = [
        ("Host", "localhost"),
        ("Origin", "http://localhost"),
        ("Cookie", &cookie),
    ];
    let config = ProxyCheckConfig::default();
    let a = call(
        &env.app,
        Method::POST,
        UPLOAD,
        Some(json!({"filename": "first.txt", "contents": "127.0.0.1:1080\n127.0.0.1:1081\n"})),
        &headers,
    )
    .await;
    assert_eq!(a.status, StatusCode::CREATED, "{}", a.text);
    let a = a.body["list"]["id"].as_str().unwrap();
    let (_, first) = env.db.start_proxy_check("admin", Some(a), &config).unwrap();
    env.db
        .finish_proxy_check(
            &first.id,
            "completed",
            2,
            &[alive(1080), alive(1081)],
            &[],
            None,
        )
        .unwrap();

    let b = call(
        &env.app,
        Method::POST,
        UPLOAD,
        Some(json!({"contents": "127.0.0.1:1081\n127.0.0.1:1082\n"})),
        &headers,
    )
    .await;
    assert_eq!(b.status, StatusCode::CREATED, "{}", b.text);
    let b = b.body["list"]["id"].as_str().unwrap();
    let pending = call(&env.app, Method::GET, CATALOG, None, &headers).await;
    assert_eq!(pending.status, StatusCode::OK, "{}", pending.text);
    assert_eq!(pending.body["lists"].as_array().unwrap().len(), 2);
    assert_eq!(pending.body["working_count"], 2);
    assert!(pending.body["lists"][0]["check"].is_null());

    let (_, second) = env.db.start_proxy_check("admin", Some(b), &config).unwrap();
    env.db
        .finish_proxy_check(
            &second.id,
            "completed",
            2,
            &[alive(1081), alive(1082)],
            &[],
            None,
        )
        .unwrap();
    let combined = call(&env.app, Method::GET, CATALOG, None, &headers).await;
    assert_eq!(combined.body["working_count"], 3);
    let second_checked_at = combined.body["lists"][0]["last_checked_at"].clone();
    let export = call(&env.app, Method::GET, EXPORT, None, &headers).await;
    assert_eq!(
        export.text,
        "127.0.0.1:1080\n127.0.0.1:1081\n127.0.0.1:1082\n"
    );

    let (_, cancelled) = env.db.start_proxy_check("admin", Some(a), &config).unwrap();
    assert_eq!(env.db.proxy_catalog().unwrap().working_count, 3);
    env.db
        .finish_proxy_check(&cancelled.id, "cancelled", 0, &[], &[], None)
        .unwrap();
    assert_eq!(env.db.proxy_catalog().unwrap().working_count, 3);

    let (_, recheck) = env.db.start_proxy_check("admin", Some(a), &config).unwrap();
    assert_eq!(recheck.total, 2);
    env.db
        .finish_proxy_check(&recheck.id, "completed", 2, &[], &[], None)
        .unwrap();
    let combined = call(&env.app, Method::GET, CATALOG, None, &headers).await;
    assert_eq!(combined.body["working_count"], 2);
    assert_eq!(
        combined.body["lists"][0]["last_checked_at"],
        second_checked_at
    );
    assert_eq!(combined.body["lists"][1]["working_count"], 0);
    let export = call(&env.app, Method::GET, EXPORT, None, &headers).await;
    assert_eq!(export.text, "127.0.0.1:1081\n127.0.0.1:1082\n");

    let path = format!("{CATALOG}/{b}");
    let forbidden = [
        ("Host", "localhost"),
        ("Origin", "http://other.test"),
        ("Cookie", &cookie),
    ];
    let rejected = call(&env.app, Method::DELETE, &path, None, &forbidden).await;
    assert_eq!(rejected.status, StatusCode::FORBIDDEN);
    let deleted = call(&env.app, Method::DELETE, &path, None, &headers).await;
    assert_eq!(deleted.status, StatusCode::NO_CONTENT);
    assert_eq!(env.db.proxy_catalog().unwrap().working_count, 0);
    assert!(env.db.latest_proxy_check_for_list(b).unwrap().is_none());
    let missing = call(
        &env.app,
        Method::POST,
        "/api/admin/proxies/check",
        Some(json!({"list_id": b, "target_host": "127.0.0.1", "negative_check_enabled": false})),
        &headers,
    )
    .await;
    assert_eq!(missing.status, StatusCode::NOT_FOUND);
}

#[tokio::test]
async fn saving_at_the_socks_list_limit_preserves_existing_lists() {
    let env = TestEnv::new();
    let cookie = env.login_web().await;
    let headers = [
        ("Host", "localhost"),
        ("Origin", "http://localhost"),
        ("Cookie", &cookie),
    ];
    let body = json!({"contents": "127.0.0.1:1080"});
    for _ in 0..10 {
        let response = call(&env.app, Method::POST, UPLOAD, Some(body.clone()), &headers).await;
        assert_eq!(response.status, StatusCode::CREATED, "{}", response.text);
    }
    let rejected = call(&env.app, Method::POST, UPLOAD, Some(body.clone()), &headers).await;
    assert_eq!(rejected.status, StatusCode::CONFLICT);
    assert_eq!(rejected.body["error"]["code"], "proxy_list_limit");
    let catalog = env.db.proxy_catalog().unwrap();
    assert_eq!(catalog.lists.len(), 10);
    let path = format!("{CATALOG}/{}", catalog.lists[9].id);
    assert_eq!(
        call(&env.app, Method::DELETE, &path, None, &headers)
            .await
            .status,
        StatusCode::NO_CONTENT
    );
    assert_eq!(
        call(&env.app, Method::POST, UPLOAD, Some(body), &headers)
            .await
            .status,
        StatusCode::CREATED
    );
    assert_eq!(env.db.proxy_catalog().unwrap().lists.len(), 10);
}

#[test]
fn version_five_keeps_the_current_list_and_last_completed_results() {
    let temp = tempfile::tempdir().unwrap();
    let db_path = temp.path().join("data.sqlite");
    {
        let conn = Connection::open(&db_path).unwrap();
        conn.execute_batch(include_str!("../migrations/0005_proxies.sql"))
            .unwrap();
        conn.execute_batch(
            "CREATE TABLE schema_migrations(version INTEGER PRIMARY KEY, applied_at TEXT NOT NULL);
             INSERT INTO schema_migrations VALUES (1, ''), (2, ''), (3, ''), (4, ''), (5, '');
             INSERT INTO socks_proxy_list(id, list_id, filename, uploaded_by, uploaded_at,
                 total_lines, valid_count, invalid_count, entries)
             VALUES (1, 'current', 'existing.txt', 'admin', '2026-12-10T12:00:00Z', 1, 1, 0,
                 '[{\"id\": \"pivot1\", \"type\": \"socks5\", \"host\": \"127.0.0.1\", \"port\": 1080}]');
             INSERT INTO socks_proxy_checks(id, list_id, status, started_by, started_at, updated_at)
             VALUES ('cancelled', 'current', 'cancelled', 'admin', '2026-12-11T12:00:00Z', '2026-12-11T12:00:00Z');",
        ).unwrap();
        for list in ["current", "replaced"] {
            conn.execute(
                "INSERT INTO socks_proxy_checks(id, list_id, status, started_by, started_at,
                    finished_at, updated_at, alive_count, alive)
                 VALUES (?1, ?1, 'completed', 'admin', '2026-12-10T12:00:00Z',
                    '2026-12-10T12:00:00Z', '2026-12-10T12:00:00Z', 1, ?2)",
                params![list, serde_json::to_string(&[alive(1080)]).unwrap()],
            )
            .unwrap();
        }
    }
    let db = Db::new(db_path).unwrap();
    let catalog = db.proxy_catalog().unwrap();
    assert_eq!(catalog.lists.len(), 1);
    assert_eq!(catalog.lists[0].filename, "existing.txt");
    assert_eq!(catalog.lists[0].check.as_ref().unwrap().status, "cancelled");
    assert_eq!(catalog.working_count, 1);
    assert_eq!(db.get_proxy_list().unwrap().unwrap().entries[0].port, 1080);
    assert_eq!(db.combined_proxy_results().unwrap().unwrap()[0].port, 1080);
}
