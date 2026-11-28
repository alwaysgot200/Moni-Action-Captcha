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
    let request = ActionRequest::new(
        "run-1",
        "7c2a9e41b6d34f08a5e1c97d3b0f4a26",
        ActionTrigger::Grid,
    );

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

    let records = host.records();
    assert_eq!(records.input_plans.len(), 1, "{records:?}");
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
    let request = ActionRequest::new(
        "run-2",
        "7c2a9e41b6d34f08a5e1c97d3b0f4a26",
        ActionTrigger::Grid,
    );

    let outcome = runtime.run(&action, &gate, &request);
    assert!(!outcome.ok, "{outcome:?}");
    assert_eq!(
        outcome.code.map(|code| code.as_str()),
        Some("A421_CAPTCHA_LOW_CONFIDENCE"),
        "{outcome:?}"
    );
    // 置信度不足：不得注入任何输入。
    assert!(host.records().input_plans.is_empty(), "{outcome:?}");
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
    let request = ActionRequest::new(
        "run-reject",
        "7c2a9e41b6d34f08a5e1c97d3b0f4a26",
        ActionTrigger::Grid,
    );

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
    assert!(host.records().input_plans.is_empty(), "{outcome:?}");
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
    let request = ActionRequest::new(
        "run-unreachable",
        "7c2a9e41b6d34f08a5e1c97d3b0f4a26",
        ActionTrigger::Grid,
    );

    let outcome = runtime.run(&action, &gate, &request);
    assert!(!outcome.ok, "{outcome:?}");
    assert_eq!(
        outcome.code.map(|code| code.as_str()),
        Some("A413_HTTP_FAILED"),
        "{outcome:?}"
    );
    assert!(host.records().input_plans.is_empty(), "{outcome:?}");
    let _ = fs::remove_dir_all(&dir);
}
