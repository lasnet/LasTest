mod support;

use axum::http::{Method, StatusCode};
use lastest::db::import::ImportedObservation;
use lastest::scope::Scope;
use lastest::tasks::{self, asset_input};
use lastest::worker::Worker;
use serde_json::{json, Value};
use std::sync::{
    atomic::{AtomicBool, Ordering},
    Arc,
};
use support::{
    as_pairs, call, cookie_headers, make_job, scope_rules, spawn_dns_response_server,
    spawn_http_server, task_context, HttpResponse, TestEnv,
};

fn observe(env: &TestEnv, project: &str, kind: &str, value: &str, data: Value) {
    env.db
        .insert_import_observation(
            project,
            None,
            &ImportedObservation {
                source: "fixture".into(),
                kind: kind.into(),
                asset_kind: kind.into(),
                asset: value.into(),
                canonical: value.into(),
                data,
                scope_status: "allowed".into(),
                observed_at: "2026-11-22T00:00:00Z".into(),
            },
        )
        .unwrap();
}

#[tokio::test]
async fn empty_assets_require_dns_enumeration_or_confirmed_scope_import() {
    let env = TestEnv::new();
    let cookie = env.login_web().await;
    let headers = cookie_headers(&cookie);
    let empty = env
        .db
        .create_project("empty-assets", "", "", None, None, "admin")
        .unwrap();
    let get = |project: &str| format!("/api/projects/{project}/assets/targets");
    let response = call(
        &env.app,
        Method::GET,
        &get(&empty.id),
        None,
        &as_pairs(&headers),
    )
    .await;
    assert_eq!(response.body["next"], "scope_empty");
    let (dns, revision) = env.project_with_scope(
        "dns-first",
        scope_rules(&[("exact", "example.test"), ("ip", "203.0.113.1")]),
        true,
    );
    let response = call(
        &env.app,
        Method::GET,
        &get(&dns.id),
        None,
        &as_pairs(&headers),
    )
    .await;
    assert_eq!(response.body["next"], "enumerate_subdomains");
    let import = call(
        &env.app,
        Method::POST,
        &format!("/api/projects/{}/assets/import-scope", dns.id),
        Some(json!({"scope_version":revision.version})),
        &as_pairs(&headers),
    )
    .await;
    assert_eq!(import.status, StatusCode::BAD_REQUEST);
    let (project, revision) = env.project_with_scope(
        "import-network",
        scope_rules(&[("cidr", "203.0.113.0/29"), ("ip", "203.0.113.2")])
            .into_iter()
            .chain([lastest::scope::ScopeRule::new(
                lastest::scope::RuleKind::Ip,
                "203.0.113.3",
                true,
            )
            .unwrap()])
            .collect(),
        true,
    );
    let response = call(
        &env.app,
        Method::GET,
        &get(&project.id),
        None,
        &as_pairs(&headers),
    )
    .await;
    assert_eq!(response.body["next"], "import_scope");
    assert_eq!(response.body["import_count"], 5);
    assert!(env.db.inventory_rows(&project.id, "").unwrap().is_empty());
    for (version, status) in [
        (revision.version - 1, StatusCode::BAD_REQUEST),
        (revision.version, StatusCode::OK),
        (revision.version, StatusCode::OK),
    ] {
        let response = call(
            &env.app,
            Method::POST,
            &format!("/api/projects/{}/assets/import-scope", project.id),
            Some(json!({"scope_version":version})),
            &as_pairs(&headers),
        )
        .await;
        assert_eq!(response.status, status, "{}", response.text);
    }
    let rows = env.db.inventory_rows(&project.id, "").unwrap();
    assert_eq!(rows.len(), 5);
    assert!(!rows
        .iter()
        .any(|row| row.ips.contains(&"203.0.113.3".into())));
    assert_eq!(
        env.db.current_scope(&project.id).unwrap().unwrap().version,
        revision.version
    );
    let response = call(
        &env.app,
        Method::GET,
        &get(&project.id),
        None,
        &as_pairs(&headers),
    )
    .await;
    assert_eq!(response.body["next"], "ready");
}

#[test]
fn oversized_or_blocked_scope_import_is_atomic() {
    let env = TestEnv::new();
    for (name, rules) in [
        (
            "huge-v4",
            scope_rules(&[("ip", "203.0.113.5"), ("cidr", "203.0.113.0/24")]),
        ),
        ("huge-v6", scope_rules(&[("cidr", "2001:db8::/32")])),
        (
            "blocked",
            scope_rules(&[("ip", "203.0.113.5"), ("ip", "169.254.169.254")]),
        ),
    ] {
        let (project, revision) = env.project_with_scope(name, rules, true);
        assert!(env
            .db
            .import_scope_assets(
                &project.id,
                revision.version,
                &env.config.network_policy(),
                100,
                "admin"
            )
            .is_err());
        assert!(env.db.inventory_rows(&project.id, "").unwrap().is_empty());
    }
}

#[tokio::test]
async fn selection_api_uses_only_project_assets_and_stored_urls() {
    let env = TestEnv::new();
    let (project, _) = env.project_with_scope(
        "selected-inputs",
        scope_rules(&[("exact", "example.test")]),
        true,
    );
    observe(
        &env,
        &project.id,
        "host",
        "web.example.test",
        json!({"addresses":["203.0.113.5"]}),
    );
    for path in ["one", "two"] {
        observe(
            &env,
            &project.id,
            "url",
            &format!("https://web.example.test/{path}"),
            json!({}),
        );
    }
    observe(
        &env,
        &project.id,
        "host",
        "other.example.test",
        json!({"addresses":["203.0.113.6"]}),
    );
    observe(
        &env,
        &project.id,
        "url",
        "https://other.example.test/private",
        json!({}),
    );
    let rows = env.db.asset_input_catalog(&project.id).unwrap();
    let id = rows
        .iter()
        .find(|row| row["host"] == "web.example.test")
        .unwrap()["id"]
        .as_str()
        .unwrap();
    let other = rows
        .iter()
        .find(|row| row["host"] == "other.example.test")
        .unwrap()["id"]
        .as_str()
        .unwrap();
    let cookie = env.login_web().await;
    let headers = cookie_headers(&cookie);
    let base = format!("/api/projects/{}/jobs", project.id);
    let (other_project, _) = env.project_with_scope("other-urls", vec![], false);
    observe(
        &env,
        &other_project.id,
        "url",
        "https://elsewhere.example.test/other-project",
        json!({}),
    );
    let urls = call(
        &env.app,
        Method::GET,
        &format!("/api/projects/{}/assets/urls", project.id),
        None,
        &as_pairs(&headers),
    )
    .await;
    assert_eq!(urls.status, StatusCode::OK, "{}", urls.text);
    assert_eq!(
        urls.body["items"],
        json!([
            {"value":"https://other.example.test/private","last_seen":"2026-11-22T00:00:00Z"},
            {"value":"https://web.example.test/one","last_seen":"2026-11-22T00:00:00Z"},
            {"value":"https://web.example.test/two","last_seen":"2026-11-22T00:00:00Z"}
        ])
    );
    let response = call(
        &env.app,
        Method::POST,
        &base,
        Some(json!({"task_type":"http.probe","params":{},"asset_ids":[id]})),
        &as_pairs(&headers),
    )
    .await;
    assert_eq!(response.status, StatusCode::ACCEPTED, "{}", response.text);
    assert_eq!(
        response.body["job"]["params"]["targets"],
        json!([
            "https://web.example.test/one",
            "https://web.example.test/two"
        ])
    );
    assert_eq!(response.body["job"]["params"]["mode"], "url");
    for body in [
        json!({"task_type":"http.crawl","asset_ids":[],"params":{}}),
        json!({"task_type":"http.crawl","asset_ids":["missing"],"params":{}}),
        json!({"task_type":"http.crawl","asset_ids":[id],"params":{"seeds":["https://other.example.test/"]}}),
        json!({"task_type":"http.crawl","params":{"_asset_input":[{"id":other}]}}),
    ] {
        assert_eq!(
            call(
                &env.app,
                Method::POST,
                &base,
                Some(body),
                &as_pairs(&headers)
            )
            .await
            .status,
            StatusCode::BAD_REQUEST
        );
    }
    let (foreign, _) = env.project_with_scope(
        "foreign-selection",
        scope_rules(&[("exact", "example.test")]),
        true,
    );
    let response = call(
        &env.app,
        Method::POST,
        &format!("/api/projects/{}/jobs", foreign.id),
        Some(json!({"task_type":"http.crawl","asset_ids":[id]})),
        &as_pairs(&headers),
    )
    .await;
    assert_eq!(response.status, StatusCode::BAD_REQUEST);
    // Legacy explicit-IP authorization is unchanged.
    let raw = call(
        &env.app,
        Method::POST,
        &base,
        Some(json!({"task_type":"tcp.connect","params":{"ips":["203.0.113.5"],"ports":[80]}})),
        &as_pairs(&headers),
    )
    .await;
    assert_eq!(raw.status, StatusCode::BAD_REQUEST);
}

#[tokio::test]
async fn selected_dns_ips_are_fresh_and_scope_narrowing_revokes_the_grant() {
    let env = TestEnv::new();
    let scope = Scope::new(scope_rules(&[("exact", "example.test")])).unwrap();
    let mut ctx = task_context(&env, scope, "asset-dns-grants");
    observe(
        &env,
        &ctx.project_id,
        "host",
        "chosen.example.test",
        json!({"addresses":["127.0.0.1","203.0.113.9"]}),
    );
    let inputs = env.db.asset_input_catalog(&ctx.project_id).unwrap();
    let metadata = json!([inputs[0].clone()]);
    let dns = spawn_dns_response_server(|_, kind| {
        if kind == 1 {
            (0, vec![vec![127, 0, 0, 1]])
        } else {
            (3, Vec::new())
        }
    })
    .await;
    ctx.config.dns_server = Some(dns.addr.to_string());
    let job = make_job(
        "tcp.connect",
        json!({"ips":["127.0.0.1","203.0.113.9"],"ports":[80]}),
    );
    let granted = asset_input::prepare(&job, &ctx, &metadata).await.unwrap();
    assert!(granted.allows_ip_now("127.0.0.1".parse().unwrap()));
    assert!(!granted.allows_ip_now("203.0.113.9".parse().unwrap()));
    assert!(granted.allows_host_now("chosen.example.test"));
    assert!(!granted.allows_host_now("unselected.example.test"));
    let listener = spawn_http_server(|_| HttpResponse::new(200, "fixture")).await;
    let probe = make_job(
        "tcp.connect",
        json!({"ips":["127.0.0.1","203.0.113.9"],"ports":[listener.addr.port()],"_asset_input":metadata}),
    );
    let outcome = tasks::execute(&probe, &ctx).await.unwrap();
    assert_eq!(outcome.result["confirmed_ports"][0]["ip"], "127.0.0.1");
    assert_eq!(outcome.counters.targets, 1, "stale IP must not be scanned");
    let revision = env.db.current_scope(&ctx.project_id).unwrap().unwrap();
    env.db
        .replace_scope(
            &ctx.project_id,
            Some(revision.version),
            &Scope::default(),
            "narrowed",
            "admin",
            true,
        )
        .unwrap();
    assert!(!granted.allows_ip_now("127.0.0.1".parse().unwrap()));
    assert!(!granted.allows_host_now("chosen.example.test"));
    assert!(asset_input::prepare(&job, &ctx, &metadata).await.is_err());
}

#[tokio::test]
async fn scope_import_requires_analyst_and_same_origin() {
    use lastest::domain::Role;
    let env = TestEnv::new();
    let (project, revision) = env.project_with_scope(
        "import-permissions",
        scope_rules(&[("ip", "203.0.113.5")]),
        true,
    );
    let route = format!("/api/projects/{}/assets/import-scope", project.id);
    let body = json!({"scope_version":revision.version});
    assert_eq!(
        call(&env.app, Method::POST, &route, Some(body.clone()), &[])
            .await
            .status,
        StatusCode::UNAUTHORIZED
    );
    let cookie = env.login_web().await;
    assert_eq!(
        call(
            &env.app,
            Method::POST,
            &route,
            Some(body.clone()),
            &[("Host", "localhost"), ("Cookie", &cookie)]
        )
        .await
        .status,
        StatusCode::FORBIDDEN
    );
    env.auth
        .create_user(
            "admin",
            "viewer",
            "ViewerPassword!123",
            Role::Viewer,
            false,
            None,
        )
        .unwrap();
    let viewer = env
        .auth
        .login("viewer", "ViewerPassword!123", "cli")
        .unwrap();
    let bearer = format!("Bearer {}", viewer.token);
    assert_eq!(
        call(
            &env.app,
            Method::POST,
            &route,
            Some(body),
            &[("Authorization", &bearer)]
        )
        .await
        .status,
        StatusCode::FORBIDDEN
    );
    assert!(env.db.inventory_rows(&project.id, "").unwrap().is_empty());
}

#[tokio::test]
async fn ip_only_discovery_enriches_and_classifies_original_assets_without_candidates() {
    let env = TestEnv::new();
    let (project, revision) =
        env.project_with_scope("ip-discovery", scope_rules(&[("ip", "203.0.113.5")]), true);
    env.db
        .import_scope_assets(
            &project.id,
            revision.version,
            &env.config.network_policy(),
            100,
            "admin",
        )
        .unwrap();
    let id = env.db.inventory_rows(&project.id, "").unwrap()[0]
        .id
        .clone();
    let cookie = env.login_web().await;
    let response = call(
        &env.app,
        Method::POST,
        &format!("/api/projects/{}/chains", project.id),
        Some(json!({"preset":"asset_discovery","asset_ids":[id],"sources":["ptr"]})),
        &as_pairs(&cookie_headers(&cookie)),
    )
    .await;
    assert_eq!(response.status, StatusCode::ACCEPTED, "{}", response.text);
    let run = response.body["chain"]["id"].as_str().unwrap();
    let dns = spawn_dns_response_server(|_, _| (3, Vec::new())).await;
    let mut config = env.config.clone();
    config.dns_server = Some(dns.addr.to_string());
    let worker = Worker::new(config, env.db.clone());
    for _ in 0..3 {
        let claim = env
            .db
            .claim_next_job(&worker.worker_id, 30)
            .unwrap()
            .unwrap();
        worker
            .run_claimed(
                claim.job,
                claim.attempt_id,
                Arc::new(AtomicBool::new(false)),
            )
            .await
            .unwrap();
    }
    let chain = env.db.chain_run_json(run).unwrap().unwrap();
    assert_eq!(
        chain["status"], "succeeded",
        "absent PTR is not an error: {chain}"
    );
    let detail = env.db.asset_detail(&project.id, &id).unwrap().unwrap();
    assert_eq!(
        detail["enrichment"]["data"]["dns"]["status"],
        "not_applicable"
    );
    assert!(detail["classification"].is_object(), "{detail}");
    assert_eq!(env.db.inventory_rows(&project.id, "").unwrap().len(), 1);
}

#[tokio::test]
async fn discovery_starts_from_dns_assets_without_explicit_ip_scope_records() {
    let env = TestEnv::new();
    let (project, revision) = env.project_with_scope(
        "dns-asset-chain",
        scope_rules(&[("exact", "example.test")]),
        true,
    );
    observe(
        &env,
        &project.id,
        "host",
        "www.example.test",
        json!({"addresses":["127.0.0.1"]}),
    );
    let id = env.db.inventory_rows(&project.id, "").unwrap()[0]
        .id
        .clone();
    let cookie = env.login_web().await;
    let response = call(
        &env.app,
        Method::POST,
        &format!("/api/projects/{}/chains", project.id),
        Some(json!({"preset":"asset_discovery","asset_ids":[id],"sources":["ptr"]})),
        &as_pairs(&cookie_headers(&cookie)),
    )
    .await;
    assert_eq!(response.status, StatusCode::ACCEPTED, "{}", response.text);
    let dns = spawn_dns_response_server(|_, kind| {
        if kind == 1 {
            (0, vec![vec![127, 0, 0, 1]])
        } else {
            (3, Vec::new())
        }
    })
    .await;
    let mut config = env.config.clone();
    config.dns_server = Some(dns.addr.to_string());
    let worker = Worker::new(config, env.db.clone());
    for _ in 0..3 {
        let claim = env
            .db
            .claim_next_job(&worker.worker_id, 30)
            .unwrap()
            .unwrap();
        worker
            .run_claimed(
                claim.job,
                claim.attempt_id,
                Arc::new(AtomicBool::new(false)),
            )
            .await
            .unwrap();
    }
    let jobs = env
        .db
        .chain_jobs(response.body["chain"]["id"].as_str().unwrap())
        .unwrap();
    assert!(
        jobs.iter().all(|job| matches!(
            job.status,
            lastest::domain::JobStatus::Succeeded | lastest::domain::JobStatus::Partial
        )),
        "{jobs:?}"
    );
    let detail = env.db.asset_detail(&project.id, &id).unwrap().unwrap();
    assert_eq!(
        detail["enrichment"]["data"]["dns"]["addresses"],
        json!(["127.0.0.1"])
    );
    assert!(detail["classification"].is_object(), "{detail}");
    assert_eq!(env.db.inventory_rows(&project.id, "").unwrap().len(), 1);
    let scope = env.db.current_scope(&project.id).unwrap().unwrap();
    assert_eq!(scope.version, revision.version);
    assert_eq!(
        scope.scope.rules.len(),
        1,
        "derived IP permissions never modify Scope"
    );
}

#[tokio::test]
async fn crawl_selected_ip_stays_on_selected_host() {
    let env = TestEnv::new();
    let target = spawn_http_server(|_| HttpResponse::new(200, "must not crawl this host")).await;
    let redirect = format!("http://localhost:{}/outside", target.addr.port());
    let source = spawn_http_server(move |_| {
        HttpResponse::new(200, format!("<a href='{redirect}'>external</a>"))
            .header("Content-Type", "text/html")
    })
    .await;
    let mut ctx = task_context(
        &env,
        Scope::new(scope_rules(&[("ip", "127.0.0.1"), ("exact", "localhost")])).unwrap(),
        "crawl-ip",
    );
    observe(&env, &ctx.project_id, "ip", "127.0.0.1", json!({}));
    let metadata = json!(env.db.asset_input_catalog(&ctx.project_id).unwrap());
    ctx.asset_inputs = None;
    let job = make_job(
        "http.crawl",
        json!({"seeds":[format!("http://{}/",source.addr)],"_asset_input":metadata,"max_pages":2}),
    );
    let outcome = tasks::execute(&job, &ctx).await.unwrap();
    assert_eq!(outcome.counters.processed, 1);
    assert_eq!(source.hits.load(Ordering::SeqCst), 1);
    assert_eq!(target.hits.load(Ordering::SeqCst), 0);
}

#[tokio::test]
async fn external_archive_sources_publish_only_selected_host_urls() {
    use std::os::unix::fs::PermissionsExt;

    let mut env = TestEnv::new();
    let executable = |name, script| {
        let path = env.temp.path().join(name);
        std::fs::write(&path, script).unwrap();
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o755)).unwrap();
        path
    };
    env.config.gau_path = Some(executable(
        "gau",
        r#"#!/bin/sh
set -eu
test "$#" = 5
test "$1" = --config
test -f "$2"
test "$3" = --providers
test "$4" = wayback,commoncrawl,otx
test "$5" = chosen.example.test
printf '%s\n' https://other.example.test/other https://sub.chosen.example.test/child \
  ftp://chosen.example.test/file https://user@chosen.example.test/private \
  'https://chosen.example.test/styles.CSS?v=1' \
  'https://chosen.example.test/gau?utm_source=archive&name=value#top' \
  'https://chosen.example.test/gau?name=value#repeat' \
  https://chosen.example.test/beyond-limit
"#,
    ));
    env.config.waybackurls_path = Some(executable(
        "waybackurls",
        r#"#!/bin/sh
set -eu
test "$#" = 2
test "$1" = -no-subs
test "$2" = chosen.example.test
printf '%s\n' 'https://chosen.example.test/app.js?v=1' https://chosen.example.test/wayback
exit 7
"#,
    ));
    let dns = spawn_dns_response_server(|host, kind| {
        if host == "chosen.example.test" && kind == 1 {
            (0, vec![vec![203, 0, 113, 6]])
        } else {
            (0, Vec::new())
        }
    })
    .await;
    env.config.dns_server = Some(dns.addr.to_string());
    env.app = lastest::api::router(Arc::new(lastest::api::AppState::new(
        env.config.clone(),
        env.db.clone(),
    )));

    let urlscan = spawn_http_server(|request| {
        assert!(request.starts_with("GET /search?"));
        assert!(!request.to_ascii_lowercase().contains("api-key:"));
        HttpResponse::new(200, r#"{"results":[]}"#)
    })
    .await;
    env.config.urlscan_search_url = format!("http://{}/search", urlscan.addr);

    let (project, _) = env.project_with_scope(
        "archive-tools",
        scope_rules(&[("tree", "example.test")]),
        true,
    );
    for host in ["chosen.example.test", "other.example.test"] {
        observe(
            &env,
            &project.id,
            "host",
            host,
            json!({"addresses":["203.0.113.6"]}),
        );
    }
    let rows = env.db.asset_input_catalog(&project.id).unwrap();
    let asset_id = rows
        .iter()
        .find(|row| row["host"] == "chosen.example.test")
        .unwrap()["id"]
        .as_str()
        .unwrap();
    let cookie = env.login_web().await;
    let headers = cookie_headers(&cookie);
    let headers = as_pairs(&headers);

    let catalog = call(&env.app, Method::GET, "/api/task-types", None, &headers).await;
    let task = catalog.body["task_types"]
        .as_array()
        .unwrap()
        .iter()
        .find(|task| task["name"] == "urls.passive")
        .unwrap();
    let sources = &task["params_schema"]["properties"]["sources"];
    assert_eq!(
        sources["items"]["enum"],
        json!([
            "wayback",
            "commoncrawl",
            "urlscan",
            "virustotal",
            "gau",
            "waybackurls"
        ])
    );
    assert_eq!(sources["default"], json!(["wayback", "commoncrawl"]));

    let queued = call(
        &env.app,
        Method::POST,
        &format!("/api/projects/{}/jobs", project.id),
        Some(json!({
            "task_type":"urls.passive",
            "asset_ids":[asset_id],
            "params":{"sources":["gau","waybackurls"],"limit":1}
        })),
        &headers,
    )
    .await;
    assert_eq!(queued.status, StatusCode::ACCEPTED, "{}", queued.text);
    let job_id = queued.body["job"]["id"].as_str().unwrap();
    let claim = env
        .db
        .claim_next_job("archive fixture", 30)
        .unwrap()
        .unwrap();
    Worker::new(env.config.clone(), env.db.clone())
        .run_claimed(
            claim.job,
            claim.attempt_id,
            Arc::new(AtomicBool::new(false)),
        )
        .await
        .unwrap();

    let job = call(
        &env.app,
        Method::GET,
        &format!("/api/jobs/{job_id}"),
        None,
        &headers,
    )
    .await;
    assert_eq!(job.body["job"]["status"], "partial", "{}", job.text);
    assert_eq!(job.body["job"]["result"]["urls"], 2);
    let artifact = call(
        &env.app,
        Method::GET,
        job.body["job"]["artifacts"][0]["href"].as_str().unwrap(),
        None,
        &headers,
    )
    .await;
    assert_eq!(artifact.status, StatusCode::OK);
    let artifact: Value = serde_json::from_str(&artifact.text).unwrap();
    assert_eq!(artifact["sources"][0]["source"], "gau");
    assert_eq!(artifact["sources"][0]["status"], "ok");
    assert_eq!(artifact["sources"][1]["source"], "waybackurls");
    assert_eq!(artifact["sources"][1]["status"], "partial");
    assert_eq!(artifact["sources"][1]["urls"], 1);
    assert_eq!(artifact["sources"][2]["source"], "urlscan");
    assert_eq!(artifact["sources"][2]["status"], "ok");
    assert_eq!(urlscan.hits.load(Ordering::SeqCst), 1);
    assert!(artifact["sources"][1]["reason"]
        .as_str()
        .unwrap()
        .contains("7"));

    let urls = call(
        &env.app,
        Method::GET,
        &format!("/api/projects/{}/assets/urls", project.id),
        None,
        &headers,
    )
    .await;
    let values: Vec<_> = urls.body["items"]
        .as_array()
        .unwrap()
        .iter()
        .map(|url| url["value"].as_str().unwrap())
        .collect();
    assert_eq!(
        values,
        [
            "https://chosen.example.test/gau?name=value",
            "https://chosen.example.test/wayback"
        ]
    );
}

#[tokio::test]
async fn passive_api_sources_use_saved_keys_and_bound_pagination_to_the_provider() {
    let mut env = TestEnv::new();
    let host = "chosen.example.test";
    let scan_key = "fixture-urlscan-0001";
    let vt_key = "fixture-virustotal-0002";
    let unexpected = spawn_http_server(|_| HttpResponse::new(200, "{}")).await;
    let other_origin = format!("http://{}", unexpected.addr);
    let archive = spawn_http_server(move |request| {
        let mut line = request.lines().next().unwrap().split_whitespace();
        assert_eq!(line.next(), Some("GET"));
        let path = url::Url::parse(&format!("http://fixture{}", line.next().unwrap())).unwrap();
        let params: std::collections::HashMap<_, _> = path.query_pairs().collect();
        let headers = request.to_ascii_lowercase();
        let body = match path.path() {
            "/search" => {
                assert!(headers.contains(&format!("api-key: {scan_key}")));
                assert_eq!(
                    params.get("q").unwrap(),
                    &format!("page.domain.keyword:\"{host}\" AND task.visibility:public")
                );
                match params.get("search_after").map(|v| v.as_ref()) {
                    None => json!({
                        "results":[
                            {"page":{"url":format!("https://{host}/scan-one")},"task":{"visibility":"public"}},
                            {"page":{"url":format!("https://{host}/private")},"task":{"visibility":"private"},"sort":[1234,"result-2"]}
                        ],
                        "has_more":false
                    }),
                    Some("1234,result-2") => json!({
                        "results":[
                            {"page":{"url":format!("https://{host}/style.css?v=1")},"task":{"visibility":"public"}},
                            {"page":{"url":format!("https://{host}/scan-two?fbclid=tracking#top")},"task":{"visibility":"public"},"sort":[5678,"result-4"]}
                        ],
                        "has_more":false
                    }),
                    _ => panic!("unexpected urlscan cursor"),
                }
            }
            "/api/v3/domains/chosen.example.test/urls" => {
                assert!(headers.contains(&format!("x-apikey: {vt_key}")));
                match params.get("cursor").map(|v| v.as_ref()) {
                    None => json!({
                        "data":[
                            {"attributes":{"url":format!("https://{host}/vt-one")}},
                            {"attributes":{"url":"https://other.example.test/other"}},
                            {"attributes":{"url":format!("https://{host}/static.js?v=1")}}
                        ],
                        "links":{"next":"?cursor=next-vt"}
                    }),
                    Some("next-vt") => json!({
                        "data":[],
                        "links":{"next":format!("{other_origin}/api/v3/domains/{host}/urls?cursor=external")}
                    }),
                    _ => panic!("unexpected VirusTotal cursor"),
                }
            }
            _ => panic!("unexpected provider endpoint"),
        };
        HttpResponse::new(200, body.to_string())
    })
    .await;
    env.config.urlscan_search_url = format!("http://{}/search", archive.addr);
    env.config.virustotal_api_url = format!("http://{}/api/v3/", archive.addr);
    env.app = lastest::api::router(Arc::new(lastest::api::AppState::new(
        env.config.clone(),
        env.db.clone(),
    )));
    let (project, _) = env.project_with_scope(
        "passive-api-sources",
        scope_rules(&[("tree", "example.test")]),
        true,
    );
    let cookie = env.login_web().await;
    let headers = cookie_headers(&cookie);
    let headers = as_pairs(&headers);
    let jobs_uri = format!("/api/projects/{}/jobs", project.id);
    let submission = json!({
        "task_type":"urls.passive",
        "params":{"domains":[host],"sources":["urlscan","virustotal"],"limit":2}
    });
    let rejected = call(
        &env.app,
        Method::POST,
        &jobs_uri,
        Some(submission.clone()),
        &headers,
    )
    .await;
    assert_eq!(rejected.status, StatusCode::BAD_REQUEST);
    assert!(rejected.text.contains("VirusTotal Premium API key"));
    assert_eq!(archive.hits.load(Ordering::SeqCst), 0);

    for (id, key) in [("urlscan", scan_key), ("virustotal", vt_key)] {
        let saved = call(
            &env.app,
            Method::PUT,
            &format!("/api/settings/providers/{id}"),
            Some(json!({"key":key})),
            &headers,
        )
        .await;
        assert_eq!(saved.status, StatusCode::NO_CONTENT, "{}", saved.text);
    }
    let queued = call(
        &env.app,
        Method::POST,
        &jobs_uri,
        Some(submission),
        &headers,
    )
    .await;
    assert_eq!(queued.status, StatusCode::ACCEPTED, "{}", queued.text);
    let job_id = queued.body["job"]["id"].as_str().unwrap();

    let claim = env
        .db
        .claim_next_job("provider fixture", 30)
        .unwrap()
        .unwrap();
    Worker::new(env.config.clone(), env.db.clone())
        .run_claimed(
            claim.job,
            claim.attempt_id,
            Arc::new(AtomicBool::new(false)),
        )
        .await
        .unwrap();
    assert_eq!(archive.hits.load(Ordering::SeqCst), 4);
    assert_eq!(unexpected.hits.load(Ordering::SeqCst), 0);

    let job = call(
        &env.app,
        Method::GET,
        &format!("/api/jobs/{job_id}"),
        None,
        &headers,
    )
    .await;
    assert_eq!(job.body["job"]["status"], "partial", "{}", job.text);
    let sources = &job.body["job"]["result"]["sources"];
    assert_eq!(sources[0]["source"], "urlscan");
    assert_eq!(sources[0]["urls"], 2);
    assert_eq!(sources[1]["source"], "virustotal");
    assert_eq!(sources[1]["urls"], 1);
    assert_eq!(sources[1]["status"], "partial");
    assert!(sources[1]["reason"]
        .as_str()
        .unwrap()
        .contains("unexpected endpoint"));

    let artifact = call(
        &env.app,
        Method::GET,
        job.body["job"]["artifacts"][0]["href"].as_str().unwrap(),
        None,
        &headers,
    )
    .await;
    assert_eq!(artifact.status, StatusCode::OK);
    for key in [scan_key, vt_key] {
        assert!(!job.text.contains(key));
        assert!(!artifact.text.contains(key));
    }

    let urls = call(
        &env.app,
        Method::GET,
        &format!("/api/projects/{}/assets/urls", project.id),
        None,
        &headers,
    )
    .await;
    let values: Vec<_> = urls.body["items"]
        .as_array()
        .unwrap()
        .iter()
        .map(|url| url["value"].as_str().unwrap())
        .collect();
    assert_eq!(
        values,
        [
            "https://chosen.example.test/scan-one",
            "https://chosen.example.test/scan-two",
            "https://chosen.example.test/vt-one",
        ]
    );
}

#[tokio::test]
async fn port_inventory_filters_latest_results_and_keeps_project_history() {
    let env = TestEnv::new();
    let (project, _) = env.project_with_scope("port-history", vec![], false);
    let (other, _) = env.project_with_scope("other-ports", vec![], false);
    let ip = "2001:db8::1";
    let record = |project: &str, time: &str, data: Value| {
        let service = data.get("service").is_some();
        env.db
            .insert_import_observation(
                project,
                None,
                &ImportedObservation {
                    source: if service {
                        "nmap.profile"
                    } else {
                        "tcp.connect"
                    }
                    .into(),
                    kind: if service { "service" } else { "port" }.into(),
                    asset_kind: "ip".into(),
                    asset: ip.into(),
                    canonical: ip.into(),
                    data,
                    scope_status: "allowed".into(),
                    observed_at: format!("2026-12-01T00:00:{time}Z"),
                },
            )
            .unwrap();
    };
    let cookie = env.login_web().await;
    let headers = cookie_headers(&cookie);
    let base = format!("/api/projects/{}", project.id);
    let get =
        async |path: String| call(&env.app, Method::GET, &path, None, &as_pairs(&headers)).await;
    let ports = format!("{base}/assets/ports");
    let history = format!("{ports}/history?ip=2001%3Adb8%3A%3A1&port=443");
    record(&other.id, "05", json!({"port":443,"state":"open"}));
    assert_eq!(get(ports.clone()).await.body["total"], 0);
    assert_eq!(get(history.clone()).await.status, StatusCode::NOT_FOUND);
    for time in ["01", "02"] {
        record(
            &project.id,
            time,
            json!({"port":443,"state":"open","duration_ms":0}),
        );
    }
    record(
        &project.id,
        "02",
        json!({"port":443,"state":"closed","closed_basis":"refused"}),
    );
    record(&project.id, "01", json!({"port":80,"state":"open"}));
    record(
        &project.id,
        "03",
        json!({"port":80,"state":"candidate","open_votes":1,"attempts":[{"stage":1,"outcome":"open"}]}),
    );
    record(&project.id, "04", json!({"port":81,"state":"timeout"}));
    record(&project.id, "04", json!({"port":82,"state":"error"}));
    record(
        &project.id,
        "04",
        json!({"port":83,"state":"open","service":"http","protocol":"tcp"}),
    );
    record(
        &project.id,
        "05",
        json!({"port":83,"state":"closed","service":"other","protocol":"udp"}),
    );
    for _ in 0..12 {
        record(&project.id, "04", json!({"port":84,"state":"open"}));
    }
    let all = get(ports.clone()).await;
    assert_eq!(all.status, StatusCode::OK, "{}", all.text);
    assert_eq!(all.body["total"], 6);
    let closed = get(format!("{ports}?status=closed")).await.body;
    assert_eq!(closed["total"], 1);
    assert_eq!(closed["items"][0]["scans"], 3);
    assert_eq!(closed["items"][0]["open_count"], 2);
    let candidates = get(format!("{ports}?status=candidate")).await.body;
    assert_eq!(candidates["total"], 3);
    assert_eq!(candidates["items"][2]["data"]["open_votes"], 1);
    assert_eq!(
        get(format!("{ports}?status=unknown")).await.status,
        StatusCode::BAD_REQUEST
    );
    let detail = get(history).await.body;
    assert_eq!(detail["total"], 3);
    assert_eq!(detail["open_count"], 2);
    assert_eq!(detail["items"][0]["data"]["closed_basis"], "refused");
    assert_eq!(detail["items"][1]["data"]["duration_ms"], 0);
    assert_eq!(detail["items"][2]["observed_at"], "2026-12-01T00:00:01Z");
    let page = get(format!("{ports}/history?ip={ip}&port=84&offset=10"))
        .await
        .body;
    assert_eq!(page["items"].as_array().unwrap().len(), 2);
    assert_eq!(page["open_count"], 12);
    for port in 100..111 {
        record(&project.id, "06", json!({"port":port,"state":"closed"}));
    }
    let page = get(format!("{ports}?status=closed&offset=10")).await.body;
    assert_eq!(page["total"], 12);
    assert_eq!(page["items"].as_array().unwrap().len(), 2);
    let open = get(format!("{ports}?status=open")).await.body;
    let dashboard = get(format!("{base}/dashboard")).await.body;
    assert_eq!(dashboard["metrics"]["open_ports"], 2);
    assert_eq!(dashboard["recent_ports"], open["items"]);
    assert_eq!(dashboard["recent_ports"][0]["data"]["port"], 83);
    assert_eq!(dashboard["recent_ports"][1]["data"]["port"], 84);
}
