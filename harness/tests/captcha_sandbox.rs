//! moni-captcha 沙箱 E2E：用 RustMoni 宿主的公开测试设施跑真实动作包。
//!
//! 原位于 RustMoni `crates/moni-actions/src/runtime.rs`，动作独立成仓时随迁至此；
//! 断言语义不变（成功 / 低置信度 / 求解被拒 / 求解不可达四条链路）。

use moni_actions::artifact_store::ArtifactStore;
use moni_actions::audit::MemoryAudit;
use moni_actions::capabilities::mock::MockHost;
use moni_actions::permissions::PermissionGate;
use moni_actions::registry::InstalledAction;
use moni_actions::runtime::ActionRuntime;
use moni_core::action::manifest::ActionManifest;
use moni_core::action::request::{ActionRequest, ActionTrigger};
use serde_json::json;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::Arc;

/// 动作包源目录（仓库根：`action.json` + `main.lua`）。
fn action_pkg() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("..")
}

fn temp_dir(name: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!(
        "moni-captcha-harness-{}-{name}",
        std::process::id()
    ));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).expect("mkdir");
    dir
}

fn install(dir: &Path, manifest_json: &str, entry: &str) -> InstalledAction {
    let manifest: ActionManifest = serde_json::from_str(manifest_json).expect("manifest");
    fs::write(dir.join("main.lua"), entry).expect("write main.lua");
    InstalledAction::new(manifest, dir)
}

fn full_gate(action: &InstalledAction) -> PermissionGate {
    let mut gate = PermissionGate::new(action.manifest.id.clone(), action.manifest.major());
    for permission in action.manifest.permission_set() {
        gate.set(permission, true);
    }
    gate
}

/// 统一测试请求：选项默认值不再内置求解地址（0.2.0 走票据），测试显式给一个
/// 白名单内的 gateway 地址；`capture` 用旧版绝对坐标路径（0.1.x 调用形态）。
fn library_request(run_id: &str) -> ActionRequest {
    let mut request = ActionRequest::new(
        run_id,
        "7c2a9e41b6d34f08a5e1c97d3b0f4a26",
        ActionTrigger::Grid,
    );
    request.options = serde_json::from_value(json!({
        "solver_base": "https://solver.example.test",
        "submit_mode": "auto"
    }))
    .expect("options");
    request.params = Some(json!({
        "capture": { "x": 10, "y": 20, "crop": { "w": 360, "h": 200 } }
    }));
    request
}

#[test]
fn captcha_action_runs_end_to_end() {
    let pkg = action_pkg();
    let manifest_json = fs::read_to_string(pkg.join("action.json")).expect("action.json");
    let main_lua = fs::read_to_string(pkg.join("main.lua")).expect("main.lua");

    let dir = temp_dir("moni-captcha");
    let action = install(&dir, &manifest_json, &main_lua);

    // 求解器 mock：回一个 click_text 计划（省略 request_id 以跳过陈旧校验分支）。
    let solver_body = json!({
        "answer": { "type": "click_text", "text": "abcd" },
        "plan": [
            { "op": "click", "x": 30, "y": 40 },
            { "op": "click", "x": 90, "y": 40 },
            { "op": "submit", "x": 180, "y": 180, "label": "ok" }
        ],
        "confidence": 0.95
    })
    .to_string();

    let host = Arc::new(
        MockHost::new(Arc::new(ArtifactStore::new(dir.join("assets")))).with_http_body(solver_body),
    );
    let audit = Arc::new(MemoryAudit::new(16));
    let runtime = ActionRuntime::new(host.clone(), audit.clone());
    let gate = full_gate(&action);
    let request = library_request("run-1");

    let outcome = runtime.run(&action, &gate, &request);
    assert!(outcome.ok, "{outcome:?}");
    // `ok` 被运行时折算进 outcome.ok 并从 data 剥离，data 保留业务字段。
    assert_eq!(
        outcome.data.get("steps_done"),
        Some(&json!(3)),
        "{outcome:?}"
    );
    assert_eq!(
        outcome.data.get("submitted"),
        Some(&json!(true)),
        "{outcome:?}"
    );
    // C1：必须回传屏幕坐标 plan，供调用者复核。
    assert_eq!(
        outcome.data["plan"].as_array().map(|plan| plan.len()),
        Some(3),
        "{outcome:?}"
    );
    assert_eq!(outcome.data["plan"][0]["x"], 40, "{outcome:?}");

    let records = host.records();
    assert_eq!(records.rpa_requests.len(), 1, "{records:?}");
    assert_eq!(records.captcha_verifies.len(), 1, "{records:?}");
    // 代截一次 + 执行后校验再截一次。
    assert!(records.region_captures.len() >= 2, "{records:?}");
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn captcha_action_rejects_low_confidence() {
    let pkg = action_pkg();
    let manifest_json = fs::read_to_string(pkg.join("action.json")).expect("action.json");
    let main_lua = fs::read_to_string(pkg.join("main.lua")).expect("main.lua");

    let dir = temp_dir("moni-captcha-lowconf");
    let action = install(&dir, &manifest_json, &main_lua);

    // 求解器回一个置信度低于 0.80 的计划：动作必须拒绝执行并报低置信度（铁律 6）。
    let solver_body = json!({
        "answer": { "type": "click_text", "text": "abcd" },
        "plan": [{ "op": "click", "x": 30, "y": 40 }],
        "confidence": 0.42
    })
    .to_string();

    let host = Arc::new(
        MockHost::new(Arc::new(ArtifactStore::new(dir.join("assets")))).with_http_body(solver_body),
    );
    let runtime = ActionRuntime::new(host.clone(), Arc::new(MemoryAudit::new(16)));
    let gate = full_gate(&action);
    let request = library_request("run-2");

    let outcome = runtime.run(&action, &gate, &request);
    assert!(!outcome.ok, "{outcome:?}");
    assert_eq!(
        outcome.code.map(|code| code.as_str()),
        Some("A421_CAPTCHA_LOW_CONFIDENCE"),
        "{outcome:?}"
    );
    // 置信度不足：不得注入任何输入。
    assert!(host.records().rpa_requests.is_empty(), "{outcome:?}");
    let _ = fs::remove_dir_all(&dir);
}

/// 4xx（如 422 无文字）是「求解被拒」，必须报 A419 并透传原因，
/// 不得误报 A413「求解服务不可达」诱导重试。
#[test]
fn captcha_action_reports_solver_rejection_semantics() {
    let pkg = action_pkg();
    let manifest_json = fs::read_to_string(pkg.join("action.json")).expect("action.json");
    let main_lua = fs::read_to_string(pkg.join("main.lua")).expect("main.lua");

    let dir = temp_dir("moni-captcha-reject");
    let action = install(&dir, &manifest_json, &main_lua);

    let host = Arc::new(
        MockHost::new(Arc::new(ArtifactStore::new(dir.join("assets"))))
            .with_http_status(422)
            .with_http_body(r#"{"code":101,"message":"no text found"}"#),
    );
    let runtime = ActionRuntime::new(host.clone(), Arc::new(MemoryAudit::new(16)));
    let gate = full_gate(&action);
    let request = library_request("run-reject");

    let outcome = runtime.run(&action, &gate, &request);
    assert!(!outcome.ok, "{outcome:?}");
    assert_eq!(
        outcome.code.map(|code| code.as_str()),
        Some("A419_CAPTCHA_SOLVE_FAILED"),
        "{outcome:?}"
    );
    assert!(
        outcome
            .message
            .as_deref()
            .unwrap_or_default()
            .contains("no text"),
        "{outcome:?}"
    );
    // 被拒 ≠ 不可达：不得注入任何输入。
    assert!(host.records().rpa_requests.is_empty(), "{outcome:?}");
    let _ = fs::remove_dir_all(&dir);
}

/// 5xx / 网络失败才是「不可达」（A413）。
#[test]
fn captcha_action_reports_solver_unreachable_semantics() {
    let pkg = action_pkg();
    let manifest_json = fs::read_to_string(pkg.join("action.json")).expect("action.json");
    let main_lua = fs::read_to_string(pkg.join("main.lua")).expect("main.lua");

    let dir = temp_dir("moni-captcha-unreachable");
    let action = install(&dir, &manifest_json, &main_lua);

    let host = Arc::new(
        MockHost::new(Arc::new(ArtifactStore::new(dir.join("assets"))))
            .with_http_status(503)
            .with_http_body(r#"{"code":503,"message":"solver down"}"#),
    );
    let runtime = ActionRuntime::new(host.clone(), Arc::new(MemoryAudit::new(16)));
    let gate = full_gate(&action);
    let request = library_request("run-unreachable");

    let outcome = runtime.run(&action, &gate, &request);
    assert!(!outcome.ok, "{outcome:?}");
    assert_eq!(
        outcome.code.map(|code| code.as_str()),
        Some("A413_HTTP_FAILED"),
        "{outcome:?}"
    );
    assert!(host.records().rpa_requests.is_empty(), "{outcome:?}");
    let _ = fs::remove_dir_all(&dir);
}

/// D-1/D-2：`anchor` + `window` → `ctx.capture.anchored` 定位 → 代截 → 求解 → rpa.act，
/// 返回值必须带屏幕坐标的 `plan`（C1 要求调用者可复核）。
#[test]
fn captcha_action_anchors_window_before_solving() {
    let pkg = action_pkg();
    let manifest_json = fs::read_to_string(pkg.join("action.json")).expect("action.json");
    let main_lua = fs::read_to_string(pkg.join("main.lua")).expect("main.lua");

    let dir = temp_dir("moni-captcha-anchor");
    let action = install(&dir, &manifest_json, &main_lua);

    let solver_body = json!({
        "answer": { "type": "text", "text": "1234" },
        "plan": [{ "op": "type", "text": "1234" }],
        "confidence": 0.93
    })
    .to_string();

    let host = Arc::new(
        MockHost::new(Arc::new(ArtifactStore::new(dir.join("assets")))).with_http_body(solver_body),
    );
    let runtime = ActionRuntime::new(host.clone(), Arc::new(MemoryAudit::new(16)));
    let gate = full_gate(&action);
    let mut request = ActionRequest::new(
        "run-anchor",
        "7c2a9e41b6d34f08a5e1c97d3b0f4a26",
        ActionTrigger::Api,
    );
    request.options = serde_json::from_value(json!({
        "type_hint": "text",
        "solver_base": "https://solver.example.test",
        "submit_mode": "none"
    }))
    .expect("options");
    request.params = Some(json!({
        "anchor": { "kind": "outline", "color": "#FF00FF" },
        "window": { "title": "Mock" },
        "rect_css": { "x": 10.0, "y": 20.0, "w": 160.0, "h": 56.0 },
        "dpr": 1.0
    }));

    let outcome = runtime.run(&action, &gate, &request);
    assert!(outcome.ok, "{outcome:?}");
    assert_eq!(outcome.data.get("steps_done"), Some(&json!(1)), "{outcome:?}");
    // 内框在 (120,140)：plan 必须换算成屏幕坐标，调用者才能复核。
    assert_eq!(outcome.data["plan"][0]["text"], "1234");
    assert_eq!(outcome.data["origin"]["x"], 120);
    let records = host.records();
    assert_eq!(records.anchored_captures.len(), 1, "{records:?}");
    assert_eq!(records.rpa_requests.len(), 1, "{records:?}");
    // 锚点定位本身不按坐标重截；唯一一次 region 截屏来自执行后复核。
    assert_eq!(records.region_captures.len(), 1, "{records:?}");
    let _ = fs::remove_dir_all(&dir);
}

/// D-1 反向：marker 未命中必须 A446，不得退化为「窗口 + CSS 推算」。
#[test]
fn captcha_action_reports_a446_when_marker_is_missing() {
    let pkg = action_pkg();
    let manifest_json = fs::read_to_string(pkg.join("action.json")).expect("action.json");
    let main_lua = fs::read_to_string(pkg.join("main.lua")).expect("main.lua");

    let dir = temp_dir("moni-captcha-anchor-miss");
    let action = install(&dir, &manifest_json, &main_lua);

    let host = Arc::new(
        MockHost::new(Arc::new(ArtifactStore::new(dir.join("assets")))).with_marker_hit(false),
    );
    let runtime = ActionRuntime::new(host.clone(), Arc::new(MemoryAudit::new(16)));
    let gate = full_gate(&action);
    let mut request = ActionRequest::new(
        "run-anchor-miss",
        "7c2a9e41b6d34f08a5e1c97d3b0f4a26",
        ActionTrigger::Api,
    );
    request.options = serde_json::from_value(json!({
        "solver_base": "https://solver.example.test"
    }))
    .expect("options");
    request.params = Some(json!({
        "anchor": { "kind": "outline", "color": "#FF00FF" },
        "window": { "title": "Mock" }
    }));

    let outcome = runtime.run(&action, &gate, &request);
    assert!(!outcome.ok, "{outcome:?}");
    assert_eq!(
        outcome.code.map(|code| code.as_str()),
        Some("A446_CAPTCHA_ANCHOR_FAILED"),
        "{outcome:?}"
    );
    let records = host.records();
    assert!(records.http_requests.is_empty(), "定位失败不得调用求解器");
    assert!(records.rpa_requests.is_empty(), "定位失败不得注入键鼠");
    let _ = fs::remove_dir_all(&dir);
}
