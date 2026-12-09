use axum::body::Body;
use axum::http::{Request, StatusCode};
use http_body_util::BodyExt;
use serde_json::Value;
use stalwart_server::routes::build_router;
use stalwart_server::state::{AppState, ServerConfig};
use std::fs;
use std::path::PathBuf;
use std::time::{SystemTime, UNIX_EPOCH};
use tower::ServiceExt;

fn temp_test_dir(tag: &str) -> PathBuf {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let dir = std::env::temp_dir().join(format!("stalwart_server_test_{tag}_{nanos}"));
    fs::create_dir_all(dir.join("ui")).unwrap();
    fs::create_dir_all(dir.join("state")).unwrap();
    fs::write(
        dir.join("ui").join("index.html"),
        "<!doctype html><html><link rel=\"stylesheet\" href=\"styles.css\"><script src=\"app.js\"></script></html>",
    )
    .unwrap();
    fs::write(dir.join("ui").join("styles.css"), "body{}").unwrap();
    fs::write(dir.join("ui").join("app.js"), "console.log('ok');").unwrap();
    fs::write(dir.join("README.md"), "# Test Workspace\n").unwrap();
    dir
}

fn test_router(dir: &PathBuf) -> axum::Router {
    let cfg = ServerConfig {
        host: "127.0.0.1".into(),
        port: 4174,
        ui_dir: dir.join("ui"),
        workspace: dir.clone(),
        repo_dir: dir.clone(),
        ollama_url: "http://127.0.0.1:19999".into(),
        launch_window: false,
    };
    let state = AppState::new(cfg).expect("AppState");
    build_router(state)
}

async fn json_response(app: axum::Router, req: Request<Body>) -> (StatusCode, Value) {
    let resp = app.oneshot(req).await.unwrap();
    let status = resp.status();
    let bytes = resp.into_body().collect().await.unwrap().to_bytes();
    let val: Value = serde_json::from_slice(&bytes).expect("valid json body");
    (status, val)
}

#[tokio::test]
async fn test_static_index_no_store_and_cache_bust() {
    let dir = temp_test_dir("static");
    let app = test_router(&dir);

    let resp = app
        .oneshot(Request::builder().uri("/").body(Body::empty()).unwrap())
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    let cc = resp
        .headers()
        .get("cache-control")
        .unwrap()
        .to_str()
        .unwrap();
    assert!(cc.contains("no-store"));

    let body_bytes = resp.into_body().collect().await.unwrap().to_bytes();
    let html = String::from_utf8_lossy(&body_bytes);
    assert!(html.contains("styles.css?v="));
    assert!(html.contains("app.js?v="));

    let _ = fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn test_bootstrap_endpoint() {
    let dir = temp_test_dir("bootstrap");
    let app = test_router(&dir);

    let (status, val) = json_response(
        app,
        Request::builder()
            .uri("/api/corset/bootstrap")
            .body(Body::empty())
            .unwrap(),
    )
    .await;

    assert_eq!(status, StatusCode::OK);
    assert_eq!(val["ok"], true);
    assert_eq!(val["connected"], true);
    assert!(val["models"].is_array());
    assert!(val["telemetry"]["gpu"].is_object());
    assert!(val["telemetry"]["cpu"].is_object());

    let _ = fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn test_telemetry_endpoint() {
    let dir = temp_test_dir("telemetry");
    let app = test_router(&dir);

    let (status, val) = json_response(
        app,
        Request::builder()
            .uri("/api/corset/telemetry")
            .body(Body::empty())
            .unwrap(),
    )
    .await;

    assert_eq!(status, StatusCode::OK);
    assert_eq!(val["ok"], true);
    assert!(val["telemetry"]["cpu"]["num_cpu"].as_u64().unwrap() >= 1);
    assert!(val["telemetry"]["gpu"]["name"].is_string());

    let _ = fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn test_gamemode_get_and_toggle() {
    let dir = temp_test_dir("gamemode");
    let app = test_router(&dir);

    let (s1, v1) = json_response(
        app.clone(),
        Request::builder()
            .uri("/api/corset/gamemode")
            .body(Body::empty())
            .unwrap(),
    )
    .await;
    assert_eq!(s1, StatusCode::OK);
    assert_eq!(v1["gaming_mode"], false);

    let (s2, v2) = json_response(
        app.clone(),
        Request::builder()
            .method("POST")
            .uri("/api/corset/gamemode")
            .header("content-type", "application/json")
            .body(Body::from(r#"{"action":"enable"}"#))
            .unwrap(),
    )
    .await;
    assert_eq!(s2, StatusCode::OK);
    assert_eq!(v2["gaming_mode"], true);
    assert_eq!(v2["paused_daemons"], true);

    let (s3, v3) = json_response(
        app,
        Request::builder()
            .method("POST")
            .uri("/api/corset/gamemode")
            .header("content-type", "application/json")
            .body(Body::from(r#"{"action":"disable"}"#))
            .unwrap(),
    )
    .await;
    assert_eq!(s3, StatusCode::OK);
    assert_eq!(v3["gaming_mode"], false);

    let _ = fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn test_gguf_audit_endpoint() {
    let dir = temp_test_dir("gguf");
    let app = test_router(&dir);

    let (status, val) = json_response(
        app,
        Request::builder()
            .uri("/api/corset/gguf-audit")
            .body(Body::empty())
            .unwrap(),
    )
    .await;

    assert_eq!(status, StatusCode::OK);
    assert_eq!(val["ok"], true);
    assert!(val["report"]["summary"].is_object());
    assert!(val["report"]["models"].is_array());

    let _ = fs::remove_dir_all(&dir);
}
