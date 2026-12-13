mod support;

use axum::http::{Method, StatusCode};
use lastest::domain::Role;
use serde_json::json;
use support::{call, TestEnv};

#[tokio::test]
async fn project_lifecycle_preserves_data_until_confirmed_admin_delete() {
    let env = TestEnv::new();
    let admin = env.login_web().await;
    let cookie = |username: &str, role| {
        env.auth
            .create_user("admin", username, "TestUserPassword!23", role, false, None)
            .unwrap();
        format!(
            "lastest_session={}",
            env.auth
                .login(username, "TestUserPassword!23", "web")
                .unwrap()
                .token
        )
    };
    let analyst = cookie("analyst", Role::Analyst);
    let viewer = cookie("viewer", Role::Viewer);
    let (project, scope) = env.project_with_scope("first", vec![], false);
    let (other, _) = env.project_with_scope("second", vec![], false);
    let id = &project.id;
    let path = format!("/api/projects/{id}");
    let archive = format!("{path}/archive");
    let restore = format!("{path}/restore");
    let summary = format!("{path}/deletion-summary");
    let edit = json!({"name":"renamed","client":"ACME","description":"Line one\nLine two"});
    let confirm = json!({"confirmation":"renamed"});
    macro_rules! request {
        ($user:expr, $method:ident, $uri:expr, $body:expr, $status:ident) => {{
            let response = call(
                &env.app,
                Method::$method,
                $uri,
                $body,
                &[
                    ("Host", "localhost"),
                    ("Origin", "http://localhost"),
                    ("Cookie", &$user),
                ],
            )
            .await;
            assert_eq!(
                response.status,
                StatusCode::$status,
                "{} {} {}",
                stringify!($method),
                $uri,
                response.text
            );
            response.body
        }};
    }
    let csrf = call(
        &env.app,
        Method::POST,
        &archive,
        None,
        &[("Host", "localhost"), ("Cookie", &admin)],
    )
    .await;
    assert_eq!(csrf.status, StatusCode::FORBIDDEN);
    request!(viewer, PUT, &path, Some(edit.clone()), FORBIDDEN);
    request!(
        analyst,
        PUT,
        &path,
        Some(json!({"name":"bad..name"})),
        BAD_REQUEST
    );
    request!(
        analyst,
        PUT,
        &path,
        Some(json!({"name":"second"})),
        CONFLICT
    );
    request!(analyst, PUT, &path, Some(edit.clone()), OK);
    let item = request!(viewer, GET, "/api/projects/renamed", None, OK);
    assert_eq!(item["project"]["id"], *id);
    assert_eq!(item["project"]["description"], edit["description"]);
    assert_eq!(item["scope"]["id"], scope.id);
    request!(viewer, GET, "/api/projects/first", None, NOT_FOUND);
    let page = request!(viewer, GET, "/api/projects?q=acme&limit=1", None, OK);
    assert_eq!(page["total"], 1);
    assert_eq!(page["items"][0]["project"]["id"], *id);
    request!(admin, DELETE, &path, Some(confirm.clone()), CONFLICT);
    request!(viewer, POST, &archive, None, FORBIDDEN);
    let enqueue = || {
        env.db.enqueue_job(
            id,
            "test",
            &json!({}),
            &scope.id,
            scope.version,
            None,
            "admin",
            None,
            None,
        )
    };
    let job = enqueue().unwrap();
    request!(analyst, POST, &archive, None, CONFLICT);
    let db = env.db.connect().unwrap();
    db.execute("UPDATE jobs SET status='running' WHERE id=?1", [&job.id])
        .unwrap();
    request!(analyst, POST, &archive, None, CONFLICT);
    db.execute("UPDATE jobs SET status='succeeded' WHERE id=?1", [&job.id])
        .unwrap();
    for folder in ["projects", "imports"] {
        for project_id in [id, &other.id] {
            let dir = env.config.evidence_dir().join(folder).join(project_id);
            std::fs::create_dir_all(&dir).unwrap();
            std::fs::write(dir.join("fixture"), "saved").unwrap();
        }
    }
    request!(analyst, POST, &archive, None, OK);
    assert!(enqueue().is_err());
    request!(viewer, GET, &path, None, NOT_FOUND);
    request!(viewer, GET, "/api/projects/renamed/scope", None, NOT_FOUND);
    request!(admin, PUT, &path, Some(edit), CONFLICT);
    request!(
        admin,
        POST,
        "/api/projects",
        Some(json!({"name":"renamed"})),
        CONFLICT
    );
    let active = request!(viewer, GET, "/api/projects", None, OK);
    assert_eq!(active["total"], 1);
    assert_eq!(active["items"][0]["project"]["id"], other.id);
    let archived = request!(viewer, GET, "/api/projects?archived=true", None, OK);
    assert_eq!(archived["archived_count"], 1);
    assert_eq!(archived["items"][0]["project"]["id"], *id);
    request!(viewer, POST, &restore, None, FORBIDDEN);
    request!(analyst, POST, &restore, None, OK);
    assert_eq!(
        request!(viewer, GET, &path, None, OK)["scope"]["id"],
        scope.id
    );
    request!(analyst, POST, &archive, None, OK);
    assert_eq!(request!(admin, GET, &summary, None, OK)["jobs"], 1);
    request!(analyst, DELETE, &path, Some(confirm.clone()), FORBIDDEN);
    request!(
        admin,
        DELETE,
        &path,
        Some(json!({"confirmation":"RENAMED"})),
        BAD_REQUEST
    );
    assert!(env
        .config
        .evidence_dir()
        .join("projects")
        .join(id)
        .join("fixture")
        .exists());
    request!(admin, DELETE, &path, Some(confirm), OK);
    assert!(env.db.project_by_id(id).unwrap().is_none());
    assert!(env.db.current_scope(id).unwrap().is_none());
    assert!(env.db.job_by_id(&job.id).unwrap().is_none());
    for folder in ["projects", "imports"] {
        let root = env.config.evidence_dir().join(folder);
        assert!(!root.join(id).exists());
        assert!(root.join(&other.id).join("fixture").exists());
    }
    let audited:i64=db.query_row("SELECT COUNT(*) FROM audit_events WHERE entity_id=?1 AND action IN ('project.update','project.archive','project.restore','project.delete')",[id],|row|row.get(0)).unwrap();
    assert_eq!(audited, 5);
}
