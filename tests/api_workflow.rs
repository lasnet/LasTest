mod support;

use axum::http::{Method, StatusCode};
use lastest::domain::JobStatus;
use lastest::worker::Worker;
use serde_json::json;
use std::sync::atomic::AtomicBool;
use std::sync::Arc;
use support::{call, spawn_http_server, HttpResponse, TestEnv};

#[tokio::test]
async fn pasted_mixed_socks_list_limits_input_before_deduplication() {
    let env = TestEnv::new();
    let cookie = env.login_web().await;
    let headers = [
        ("Host", "localhost"),
        ("Origin", "http://localhost"),
        ("Cookie", &cookie),
    ];
    let upload = "/api/admin/proxies/upload";
    let contents = format!(
        "# local fixture\r\n\r\nSOCKS4://127.0.0.1:1080\r\nsocks5://127.0.0.1:1080\r\n{}",
        "127.0.0.1:1080\r\n".repeat(4998)
    );
    let saved = call(
        &env.app,
        Method::POST,
        upload,
        Some(json!({"contents": contents})),
        &headers,
    )
    .await;
    assert_eq!(saved.status, StatusCode::CREATED, "{}", saved.text);
    assert_eq!(saved.body["list"]["filename"], "Pasted list");
    assert_eq!(saved.body["list"]["valid_count"], 2);
    assert_eq!(saved.body["list"]["preview"][0]["type"], "socks4");
    assert_eq!(saved.body["list"]["preview"][1]["type"], "socks5");

    let oversized = contents + "127.0.0.1:1080\r\n";
    let rejected = call(
        &env.app,
        Method::POST,
        upload,
        Some(json!({"contents": oversized})),
        &headers,
    )
    .await;
    assert_eq!(rejected.status, StatusCode::BAD_REQUEST);
    assert_eq!(rejected.body["error"]["code"], "invalid_proxy_list");
    let status = call(&env.app, Method::GET, "/api/admin/proxies", None, &headers).await;
    assert_eq!(status.body["list"]["id"], saved.body["list"]["id"]);

    let file = call(
        &env.app,
        Method::POST,
        upload,
        Some(json!({"filename": "fixture.txt", "contents": oversized})),
        &headers,
    )
    .await;
    assert_eq!(file.status, StatusCode::CREATED, "{}", file.text);
    assert_eq!(file.body["list"]["valid_count"], 2);
}

#[tokio::test]
async fn socks_list_validation_reports_rejected_entries_without_network_access() {
    let env = TestEnv::new();
    let cookie = env.login_web().await;
    let headers = [
        ("Host", "localhost"),
        ("Origin", "http://localhost"),
        ("Cookie", &cookie),
    ];
    let base = "/api/admin/proxies";
    let unauthed = call(&env.app, Method::GET, base, None, &[]).await;
    assert_eq!(unauthed.status, StatusCode::UNAUTHORIZED);
    let uploaded = call(
        &env.app,
        Method::POST,
        &format!("{base}/upload"),
        Some(json!({"filename": "socks.txt", "contents": "# input\nsocks4://169.254.169.254:1080\nhttp://127.0.0.1:1080\n"})),
        &headers,
    )
    .await;
    assert_eq!(uploaded.status, StatusCode::CREATED, "{}", uploaded.text);
    assert_eq!(uploaded.body["list"]["valid_count"], 1);
    assert_eq!(uploaded.body["list"]["invalid_count"], 1);
    let started = call(
        &env.app,
        Method::POST,
        &format!("{base}/check"),
        Some(json!({})),
        &headers,
    )
    .await;
    assert_eq!(started.status, StatusCode::ACCEPTED, "{}", started.text);
    let result = tokio::time::timeout(std::time::Duration::from_secs(3), async {
        loop {
            let response = call(&env.app, Method::GET, base, None, &headers).await;
            assert_eq!(response.status, StatusCode::OK);
            if response.body["check"]["status"] != "running" {
                break response.body;
            }
            tokio::time::sleep(std::time::Duration::from_millis(10)).await;
        }
    })
    .await
    .unwrap();
    assert_eq!(result["check"]["status"], "completed");
    assert_eq!(result["check"]["checked"], 2);
    assert_eq!(result["check"]["failed_count"], 2);
    assert_eq!(
        result["check"]["failed"][0]["source_line"],
        "http://127.0.0.1:1080"
    );
    assert_eq!(result["check"]["failed"][1]["type"], "socks4");
    assert_eq!(result["check"]["failed"][1]["host"], "169.254.169.254");
}

#[tokio::test]
async fn admin_uploads_checks_and_exports_a_mixed_socks_list_without_a_project() {
    use std::time::Duration;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;
    use tokio::sync::Semaphore;

    let env = TestEnv::new();
    let cookie = env.login_web().await;
    let headers = [
        ("Host", "localhost"),
        ("Origin", "http://localhost"),
        ("Cookie", &cookie),
    ];
    let status = "/api/admin/proxies";
    let upload = "/api/admin/proxies/upload";
    let check = "/api/admin/proxies/check";
    let unauthenticated = call(&env.app, Method::GET, status, None, &[]).await;
    assert_eq!(unauthenticated.status, StatusCode::UNAUTHORIZED);
    let before_upload = call(&env.app, Method::POST, check, Some(json!({})), &headers).await;
    assert_eq!(before_upload.body["error"]["code"], "no_proxy_list");

    let release = Arc::new(Semaphore::new(0));
    let mut proxies = Vec::new();
    let mut fixtures = Vec::new();
    for (protocol, rejects_closed_port) in [(5, true), (5, false), (4, true), (4, false)] {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        proxies.push(listener.local_addr().unwrap());
        let release = release.clone();
        fixtures.push(tokio::spawn(async move {
            for port in [8443u16, 8444] {
                let (mut stream, _) = listener.accept().await.unwrap();
                if port == 8443 {
                    release.acquire().await.unwrap().forget();
                }
                let reject = port == 8444 && rejects_closed_port;
                if protocol == 5 {
                    let mut greeting = [0; 3];
                    stream.read_exact(&mut greeting).await.unwrap();
                    assert_eq!(greeting, [5, 1, 0]);
                    stream.write_all(&[5, 0]).await.unwrap();
                    let mut request = [0; 10];
                    stream.read_exact(&mut request).await.unwrap();
                    assert_eq!(&request[..8], &[5, 1, 0, 1, 127, 0, 0, 1]);
                    assert_eq!(&request[8..], &port.to_be_bytes());
                    let reply = if reject { 5 } else { 0 };
                    stream
                        .write_all(&[5, reply, 0, 1, 127, 0, 0, 1, 0, 0])
                        .await
                        .unwrap();
                } else {
                    let mut request = [0; 9];
                    stream.read_exact(&mut request).await.unwrap();
                    assert_eq!(&request[..2], &[4, 1]);
                    assert_eq!(&request[2..4], &port.to_be_bytes());
                    assert_eq!(&request[4..], &[127, 0, 0, 1, 0]);
                    let reply = if reject { 0x5b } else { 0x5a };
                    stream
                        .write_all(&[0, reply, 0, 0, 0, 0, 0, 0])
                        .await
                        .unwrap();
                }
            }
        }));
    }

    let list = json!({"filename": "socks.txt", "contents": format!(
        "\u{feff}# SOCKS fixtures\r\n{}\r\nsocks5://{}\r\nsocks5://{}\r\nsocks4://{}\r\nsocks4://{}\r\ninvalid\r\n",
        proxies[0], proxies[0], proxies[1], proxies[2], proxies[3]
    )});
    let uploaded = call(&env.app, Method::POST, upload, Some(list.clone()), &headers).await;
    assert_eq!(uploaded.status, StatusCode::CREATED, "{}", uploaded.text);
    assert_eq!(uploaded.body["list"]["valid_count"], 4);
    assert_eq!(uploaded.body["list"]["invalid_count"], 1);

    let params = json!({"target_host": "127.0.0.1", "target_port": 8443,
        "closed_target_host": "127.0.0.1", "closed_target_port": 8444});
    let (first, second) = tokio::join!(
        call(
            &env.app,
            Method::POST,
            check,
            Some(params.clone()),
            &headers
        ),
        call(&env.app, Method::POST, check, Some(params), &headers),
    );
    let (started, conflict) = if first.status == StatusCode::ACCEPTED {
        (first, second)
    } else {
        (second, first)
    };
    assert_eq!(started.status, StatusCode::ACCEPTED, "{}", started.text);
    assert_eq!(conflict.status, StatusCode::CONFLICT, "{}", conflict.text);
    let replacement = call(&env.app, Method::POST, upload, Some(list), &headers).await;
    assert_eq!(replacement.status, StatusCode::CONFLICT);
    let running = call(&env.app, Method::GET, status, None, &headers).await;
    assert_eq!(running.body["check"]["id"], started.body["check"]["id"]);
    assert_eq!(running.body["check"]["status"], "running");

    // Let the local fixture servers answer their positive and negative probes.
    release.add_permits(fixtures.len());
    let result = tokio::time::timeout(Duration::from_secs(5), async {
        for task in fixtures {
            task.await.unwrap();
        }
        loop {
            let response = call(&env.app, Method::GET, status, None, &headers).await;
            assert_eq!(response.status, StatusCode::OK);
            if response.body["check"]["status"] != "running" {
                break response.body;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .unwrap();
    assert_eq!(result["check"]["status"], "completed");
    assert_eq!(result["check"]["checked"], 5);
    assert_eq!(result["check"]["alive_count"], 2);
    assert_eq!(result["check"]["failed_count"], 3);
    let alive = result["check"]["alive"].as_array().unwrap();
    assert!(alive
        .iter()
        .any(|item| item["type"] == "socks5" && item["port"] == proxies[0].port()));
    assert!(alive
        .iter()
        .any(|item| item["type"] == "socks4" && item["port"] == proxies[2].port()));
    assert_eq!(result["check"]["failed"][0]["source_line"], "invalid");
    for item in &result["check"]["failed"].as_array().unwrap()[1..] {
        assert!(item["error"]
            .as_str()
            .unwrap()
            .contains("negative check unexpectedly succeeded"));
    }
    let export = call(
        &env.app,
        Method::GET,
        "/api/admin/proxies/export/txt",
        None,
        &headers,
    )
    .await;
    assert_eq!(export.status, StatusCode::OK);
    let mut exported: Vec<_> = export.text.lines().map(str::to_owned).collect();
    exported.sort_unstable();
    assert_eq!(
        exported,
        [proxies[0].to_string(), format!("socks4://{}", proxies[2])]
    );
}

#[tokio::test]
async fn scope_approval_idempotency_dashboard_evidence_and_reports() {
    let env = TestEnv::new();
    let cookie = env.login_web().await;
    let project = call(
        &env.app,
        Method::POST,
        "/api/projects",
        Some(json!({"name": "api-flow", "client": "ACME"})),
        &[
            ("Host", "localhost"),
            ("Origin", "http://localhost"),
            ("Cookie", &cookie),
        ],
    )
    .await;
    assert_eq!(project.status, StatusCode::CREATED, "{}", project.text);
    let project_id = project.body["project"]["id"].as_str().unwrap().to_string();
    let blocked = call(
        &env.app,
        Method::POST,
        &format!("/api/projects/{project_id}/jobs"),
        Some(json!({"task_type": "dns.records", "params": {}})),
        &[
            ("Host", "localhost"),
            ("Origin", "http://localhost"),
            ("Cookie", &cookie),
        ],
    )
    .await;
    assert_eq!(blocked.status, StatusCode::CONFLICT);
    assert_eq!(blocked.body["error"]["code"], "scope_not_approved");

    let draft = call(
        &env.app,
        Method::PUT,
        &format!("/api/projects/{project_id}/scope"),
        Some(json!({
            "rules": [{"kind": "exact_domain", "value": "localhost"}],
            "expected_version": 1,
            "note": "draft"
        })),
        &[
            ("Host", "localhost"),
            ("Origin", "http://localhost"),
            ("Cookie", &cookie),
        ],
    )
    .await;
    assert_eq!(draft.status, StatusCode::OK, "{}", draft.text);
    assert_eq!(draft.body["scope"]["version"], 2);
    assert_eq!(draft.body["scope"]["status"], "draft");
    let stale = call(
        &env.app,
        Method::PUT,
        &format!("/api/projects/{project_id}/scope"),
        Some(json!({
            "rules": [{"kind": "exact_domain", "value": "localhost"}],
            "expected_version": 1
        })),
        &[
            ("Host", "localhost"),
            ("Origin", "http://localhost"),
            ("Cookie", &cookie),
        ],
    )
    .await;
    assert_eq!(stale.status, StatusCode::CONFLICT);
    assert_eq!(stale.body["error"]["code"], "scope_version_conflict");

    let approved = call(
        &env.app,
        Method::POST,
        &format!("/api/projects/{project_id}/scope/2/approve"),
        Some(json!({})),
        &[
            ("Host", "localhost"),
            ("Origin", "http://localhost"),
            ("Cookie", &cookie),
        ],
    )
    .await;
    assert_eq!(approved.status, StatusCode::OK, "{}", approved.text);
    let scope = call(
        &env.app,
        Method::GET,
        &format!("/api/projects/{project_id}/scope?version=1"),
        None,
        &[("Host", "localhost"), ("Cookie", &cookie)],
    )
    .await;
    assert_eq!(scope.status, StatusCode::OK);
    assert_eq!(scope.body["scope"]["rules"].as_array().unwrap().len(), 0);

    let server = spawn_http_server(|_| {
        HttpResponse::new(200, "<html><title>API Flow</title><body>ok</body></html>")
            .header("Server", "nginx/1.24.0")
    })
    .await;
    let target = format!("http://localhost:{}/", server.addr.port());
    let body = json!({
        "task_type": "http.probe",
        "params": {"targets": [target], "mode": "url"},
        "idempotency_key": "flow-http"
    });
    let first = call(
        &env.app,
        Method::POST,
        &format!("/api/projects/{project_id}/jobs"),
        Some(body.clone()),
        &[
            ("Host", "localhost"),
            ("Origin", "http://localhost"),
            ("Cookie", &cookie),
        ],
    )
    .await;
    assert_eq!(first.status, StatusCode::ACCEPTED, "{}", first.text);
    let job_id = first.body["job"]["id"].as_str().unwrap().to_string();
    let replay = call(
        &env.app,
        Method::POST,
        &format!("/api/projects/{project_id}/jobs"),
        Some(body),
        &[
            ("Host", "localhost"),
            ("Origin", "http://localhost"),
            ("Cookie", &cookie),
        ],
    )
    .await;
    assert_eq!(replay.body["job"]["id"], job_id);
    let conflict = call(
        &env.app,
        Method::POST,
        &format!("/api/projects/{project_id}/jobs"),
        Some(json!({
            "task_type": "http.probe",
            "params": {"targets": [format!("http://localhost:{}/other", server.addr.port())], "mode": "url"},
            "idempotency_key": "flow-http"
        })),
        &[
            ("Host", "localhost"),
            ("Origin", "http://localhost"),
            ("Cookie", &cookie),
        ],
    )
    .await;
    assert_eq!(conflict.status, StatusCode::CONFLICT);
    assert_eq!(conflict.body["error"]["code"], "idempotency_conflict");

    let claim = env.db.claim_next_job("test-worker", 30).unwrap().unwrap();
    Worker::new(env.config.clone(), env.db.clone())
        .run_claimed(
            claim.job,
            claim.attempt_id,
            Arc::new(AtomicBool::new(false)),
        )
        .await
        .unwrap();
    assert_eq!(
        env.db.job_by_id(&job_id).unwrap().unwrap().status,
        JobStatus::Succeeded
    );

    let dashboard = call(
        &env.app,
        Method::GET,
        &format!("/api/projects/{project_id}/dashboard"),
        None,
        &[("Host", "localhost"), ("Cookie", &cookie)],
    )
    .await;
    assert_eq!(dashboard.status, StatusCode::OK);
    assert_eq!(dashboard.body["data_status"], "ready");
    assert!(dashboard.body["metrics"]["observations"].as_u64().unwrap() >= 1);
    assert_eq!(dashboard.body["metrics"]["hosts"], 1);

    let job = call(
        &env.app,
        Method::GET,
        &format!("/api/jobs/{job_id}"),
        None,
        &[("Host", "localhost"), ("Cookie", &cookie)],
    )
    .await;
    let artifact_id = job.body["job"]["artifacts"][0]["id"]
        .as_str()
        .unwrap()
        .to_string();
    let evidence = call(
        &env.app,
        Method::GET,
        &format!("/api/evidence/{artifact_id}"),
        None,
        &[("Host", "localhost"), ("Cookie", &cookie)],
    )
    .await;
    assert_eq!(evidence.status, StatusCode::OK);
    assert!(evidence.text.contains("format_version"));

    let report = call(
        &env.app,
        Method::GET,
        &format!("/api/projects/{project_id}/reports/json"),
        None,
        &[("Host", "localhost"), ("Cookie", &cookie)],
    )
    .await;
    assert_eq!(report.status, StatusCode::OK);
    assert_eq!(report.body["project"]["name"], "api-flow");
    assert!(!report.body["http"].as_array().unwrap().is_empty());
    let csv = call(
        &env.app,
        Method::GET,
        &format!("/api/projects/{project_id}/reports/csv"),
        None,
        &[("Host", "localhost"), ("Cookie", &cookie)],
    )
    .await;
    assert_eq!(csv.status, StatusCode::OK);
    assert!(csv.text.starts_with("section,record_type"));

    let pending = call(
        &env.app,
        Method::POST,
        &format!("/api/projects/{project_id}/jobs"),
        Some(json!({"task_type": "dns.records", "params": {"targets": ["localhost"]}})),
        &[
            ("Host", "localhost"),
            ("Origin", "http://localhost"),
            ("Cookie", &cookie),
        ],
    )
    .await;
    let pending_id = pending.body["job"]["id"].as_str().unwrap().to_string();
    let cancelled = call(
        &env.app,
        Method::POST,
        &format!("/api/jobs/{pending_id}/cancel"),
        Some(json!({})),
        &[
            ("Host", "localhost"),
            ("Origin", "http://localhost"),
            ("Cookie", &cookie),
        ],
    )
    .await;
    assert_eq!(cancelled.body["job"]["status"], "cancelled");
}
