//! moni-captcha 沙箱 E2E：用 RustMoni 宿主的公开测试设施跑真实动作包。
//!
//! 前六条原位于 RustMoni `crates/moni-actions/src/runtime.rs`，动作独立成仓时随迁至此；
//! 断言语义不变（成功 / 低置信度 / 求解被拒 / 求解不可达四条链路）。
//! 其后覆盖 caller 直传的原点与尺寸门禁、`submitted` 语义、求解器 4xx 分流。

use moni_actions::artifact_store::ArtifactStore;
use moni_actions::audit::MemoryAudit;
use moni_actions::capabilities::mock::{MockConfig, MockHost};
use moni_actions::capabilities::CapabilityHost;
use moni_actions::permissions::PermissionGate;
use moni_actions::registry::InstalledAction;
use moni_actions::runtime::{ActionRuntime, RunCtx};
use moni_core::action::error::ActionError;
use moni_core::action::manifest::{ActionManifest, NetSpec};
use moni_core::action::request::{ActionOutcome, ActionRequest, ActionTrigger};
use serde_json::{json, Value};
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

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

/// 已登录宿主：0.3.0 起「取不到票且没有 API Key」会在发请求前回「请先登录 Moni」，
/// 这些用例验证的是求解链路，统一给一个票据。
fn signed_in_host(store: Arc<ArtifactStore>) -> MockHost {
    MockHost::new(store).with_config(MockConfig {
        captcha_ticket: Some("test-ticket".to_string()),
        ..Default::default()
    })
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
        signed_in_host(Arc::new(ArtifactStore::new(dir.join("assets"))))
            .with_http_body(solver_body),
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
        signed_in_host(Arc::new(ArtifactStore::new(dir.join("assets"))))
            .with_http_body(solver_body),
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
        signed_in_host(Arc::new(ArtifactStore::new(dir.join("assets"))))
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

/// 网关业务拒绝同样回 HTTP 200（实测积分不足 8007：`{code,msg}` 且无 `data`）：
/// 必须报 A419 并透传真实原因，不能落到置信度校验折成 A421「未能识别验证码」。
#[test]
fn captcha_action_reports_gateway_business_error_semantics() {
    let pkg = action_pkg();
    let manifest_json = fs::read_to_string(pkg.join("action.json")).expect("action.json");
    let main_lua = fs::read_to_string(pkg.join("main.lua")).expect("main.lua");

    let dir = temp_dir("moni-captcha-business");
    let action = install(&dir, &manifest_json, &main_lua);

    let host = Arc::new(
        signed_in_host(Arc::new(ArtifactStore::new(dir.join("assets"))))
            .with_http_body(r#"{"code":8007,"msg":"积分不足，请换卡或充值"}"#),
    );
    let runtime = ActionRuntime::new(host.clone(), Arc::new(MemoryAudit::new(16)));
    let gate = full_gate(&action);
    let request = library_request("run-business");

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
            .contains("积分不足"),
        "{outcome:?}"
    );
    // 被拒不等于识别失败：不得注入任何输入。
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
        signed_in_host(Arc::new(ArtifactStore::new(dir.join("assets"))))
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
        signed_in_host(Arc::new(ArtifactStore::new(dir.join("assets"))))
            .with_http_body(solver_body),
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
    assert_eq!(
        outcome.data.get("steps_done"),
        Some(&json!(1)),
        "{outcome:?}"
    );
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
        signed_in_host(Arc::new(ArtifactStore::new(dir.join("assets")))).with_marker_hit(false),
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

// ---- 以下为 caller 直传 / submitted / 求解器 4xx 分流的夹具与用例 ----

/// 一次性的动作安装 + 工件库（caller 直传用例要把图片放进工件库）。
struct Fixture {
    dir: PathBuf,
    store: Arc<ArtifactStore>,
    action: InstalledAction,
}

impl Drop for Fixture {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.dir);
    }
}

fn fixture(name: &str) -> Fixture {
    let pkg = action_pkg();
    let manifest_json = fs::read_to_string(pkg.join("action.json")).expect("action.json");
    let main_lua = fs::read_to_string(pkg.join("main.lua")).expect("main.lua");
    let dir = temp_dir(name);
    let action = install(&dir, &manifest_json, &main_lua);
    let store = Arc::new(ArtifactStore::new(dir.join("assets")));
    Fixture { dir, store, action }
}

fn run_with(host: Arc<dyn CapabilityHost>, fx: &Fixture, request: &ActionRequest) -> ActionOutcome {
    let runtime = ActionRuntime::new(host, Arc::new(MemoryAudit::new(16)));
    let gate = full_gate(&fx.action);
    runtime.run(&fx.action, &gate, request)
}

/// caller 直传参数：`extra` 并入 `capture`（原点 x/y、声明的 image_w/h 等）。
fn caller_params(asset: &str, extra: Value) -> Value {
    let mut capture = match extra {
        Value::Object(_) => extra,
        _ => panic!("caller capture extra must be an object"),
    };
    capture["source"] = json!("caller");
    capture["asset"] = json!(asset);
    json!({ "capture": capture })
}

fn api_request(run_id: &str, options: Value, params: Value) -> ActionRequest {
    let mut request = ActionRequest::new(
        run_id,
        "7c2a9e41b6d34f08a5e1c97d3b0f4a26",
        ActionTrigger::Api,
    );
    request.options = serde_json::from_value(options).expect("options");
    request.params = Some(params);
    request
}

fn solver_options(submit_mode: &str) -> Value {
    json!({
        "solver_base": "https://solver.example.test",
        "submit_mode": submit_mode
    })
}

fn text_answer_body() -> String {
    json!({
        "answer": { "type": "text", "text": "1234" },
        "plan": [],
        "confidence": 0.93
    })
    .to_string()
}

fn mock_host(fx: &Fixture, body: impl Into<String>) -> Arc<MockHost> {
    Arc::new(signed_in_host(fx.store.clone()).with_http_body(body))
}

/// 动作 `fail(code, message, detail)` 里剩下的字段进 `outcome.data`，这里取 `detail`。
fn failure_detail(outcome: &ActionOutcome) -> &Value {
    &outcome.data["detail"]
}

/// 在 `MockHost` 之上给每个 HTTP 响应补 `Retry-After` 头：
/// `MockConfig` 只能定制状态码与响应体，定不了响应头。
struct HeaderHost {
    inner: Arc<MockHost>,
    retry_after: Option<&'static str>,
}

impl CapabilityHost for HeaderHost {
    fn http_request(
        &self,
        ctx: &RunCtx,
        net: &NetSpec,
        opts: &Value,
    ) -> Result<Value, ActionError> {
        let mut response = self.inner.http_request(ctx, net, opts)?;
        if let Some(retry_after) = self.retry_after {
            if let Some(headers) = response.get_mut("headers").and_then(Value::as_object_mut) {
                headers.insert(
                    "retry-after".to_string(),
                    Value::String(retry_after.to_string()),
                );
            }
        }
        Ok(response)
    }
    fn capture_region(&self, ctx: &RunCtx, rect: &Value) -> Result<Value, ActionError> {
        self.inner.capture_region(ctx, rect)
    }
    fn capture_anchored(&self, ctx: &RunCtx, opts: &Value) -> Result<Value, ActionError> {
        self.inner.capture_anchored(ctx, opts)
    }
    fn cloud_captcha_ticket(&self, ctx: &RunCtx, opts: &Value) -> Result<Value, ActionError> {
        self.inner.cloud_captcha_ticket(ctx, opts)
    }
    fn secret_get(&self, ctx: &RunCtx, name: &str) -> Result<Value, ActionError> {
        self.inner.secret_get(ctx, name)
    }
    fn asset_base64(&self, ctx: &RunCtx, asset: &str) -> Result<Value, ActionError> {
        self.inner.asset_base64(ctx, asset)
    }
    fn rpa_act(&self, ctx: &RunCtx, request: &Value) -> Result<Value, ActionError> {
        self.inner.rpa_act(ctx, request)
    }
    fn captcha_verify(&self, ctx: &RunCtx, opts: &Value) -> Result<Value, ActionError> {
        self.inner.captcha_verify(ctx, opts)
    }
    fn log(&self, ctx: &RunCtx, level: &str, message: &str, fields: Option<&Value>) {
        self.inner.log(ctx, level, message, fields)
    }
    fn progress(&self, ctx: &RunCtx, pct: f64, stage: Option<&str>) {
        self.inner.progress(ctx, pct, stage)
    }
}

// ---- 图像文件头夹具（只求文件头正确，供动作读像素尺寸） ----

fn crc32(bytes: &[u8]) -> u32 {
    let mut crc = 0xFFFF_FFFFu32;
    for &byte in bytes {
        crc ^= u32::from(byte);
        for _ in 0..8 {
            crc = if crc & 1 == 1 {
                (crc >> 1) ^ 0xEDB8_8320
            } else {
                crc >> 1
            };
        }
    }
    !crc
}

fn adler32(bytes: &[u8]) -> u32 {
    let mut a: u32 = 1;
    let mut b: u32 = 0;
    for &byte in bytes {
        a = (a + u32::from(byte)) % 65521;
        b = (b + a) % 65521;
    }
    (b << 16) | a
}

fn png_chunk(kind: &[u8; 4], data: &[u8]) -> Vec<u8> {
    let mut chunk = (data.len() as u32).to_be_bytes().to_vec();
    chunk.extend_from_slice(kind);
    chunk.extend_from_slice(data);
    let mut crc_input = Vec::with_capacity(4 + data.len());
    crc_input.extend_from_slice(kind);
    crc_input.extend_from_slice(data);
    chunk.extend_from_slice(&crc32(&crc_input).to_be_bytes());
    chunk
}

/// w×h 的 8 位灰度 PNG（zlib 存储块，零压缩）。
fn gray_png(width: u32, height: u32) -> Vec<u8> {
    let mut ihdr = Vec::new();
    ihdr.extend_from_slice(&width.to_be_bytes());
    ihdr.extend_from_slice(&height.to_be_bytes());
    ihdr.extend_from_slice(&[8, 0, 0, 0, 0]);
    let raw = vec![0u8; (1 + width as usize) * height as usize];
    let mut zlib = vec![0x78, 0x01, 0x01];
    zlib.extend_from_slice(&(raw.len() as u16).to_le_bytes());
    zlib.extend_from_slice(&(!(raw.len() as u16)).to_le_bytes());
    zlib.extend_from_slice(&raw);
    zlib.extend_from_slice(&adler32(&raw).to_be_bytes());
    let mut png = b"\x89PNG\r\n\x1a\n".to_vec();
    png.extend_from_slice(&png_chunk(b"IHDR", &ihdr));
    png.extend_from_slice(&png_chunk(b"IDAT", &zlib));
    png.extend_from_slice(&png_chunk(b"IEND", &[]));
    png
}

/// 带 APP0/JFIF 与 SOF0 的 JPEG 文件头（到 SOF 结束即止）。
fn jpeg_header(width: u16, height: u16) -> Vec<u8> {
    let mut jpeg = vec![
        0xFF, 0xD8, 0xFF, 0xE0, 0x00, 0x10, 0x4A, 0x46, 0x49, 0x46, 0x00, 0x01, 0x01, 0x00, 0x00,
        0x01, 0x00, 0x01, 0x00, 0x00,
    ];
    jpeg.extend_from_slice(&[0xFF, 0xC0, 0x00, 0x11, 0x08]);
    jpeg.extend_from_slice(&height.to_be_bytes());
    jpeg.extend_from_slice(&width.to_be_bytes());
    jpeg.extend_from_slice(&[0x03]);
    jpeg.extend_from_slice(&[0; 9]);
    jpeg
}

fn push_le16(out: &mut Vec<u8>, value: u16) {
    out.extend_from_slice(&value.to_le_bytes());
}

fn push_le24(out: &mut Vec<u8>, value: u32) {
    out.extend_from_slice(&value.to_le_bytes()[..3]);
}

fn push_le32(out: &mut Vec<u8>, value: u32) {
    out.extend_from_slice(&value.to_le_bytes());
}

/// 动作的尺寸探针要求文件头至少 24 字节：不足的补零，够长的原样保留。
fn pad_to_24(mut bytes: Vec<u8>) -> Vec<u8> {
    if bytes.len() < 24 {
        bytes.resize(24, 0);
    }
    bytes
}

// ---- F-10：caller 直传的原点与尺寸门禁 ----

/// caller 直传且没给原点：任何带坐标的步骤（click / submit / drag / slider / move）
/// 都必须回 `A425` + `detail.reason=origin_required`，且不得注入键鼠。
#[test]
fn caller_without_origin_rejects_coordinate_steps() {
    let plans = [
        json!([{ "op": "click", "x": 30, "y": 40 }]),
        json!([{ "op": "submit", "x": 180, "y": 180 }]),
        json!([{ "op": "drag", "from_x": 10, "from_y": 20, "to_x": 90, "to_y": 20 }]),
        json!([{ "op": "slider", "start_x": 10, "dx": 80 }]),
        json!([{ "op": "move", "x": 30, "y": 40 }]),
    ];
    for (index, plan) in plans.iter().enumerate() {
        let fx = fixture("moni-captcha-caller-origin");
        let host = mock_host(
            &fx,
            json!({ "answer": { "type": "click_text", "text": "abcd" }, "plan": plan, "confidence": 0.95 })
                .to_string(),
        );
        let asset = fx.store.put(&gray_png(360, 200)).expect("asset").as_uri();
        let outcome = run_with(
            host.clone(),
            &fx,
            &api_request(
                &format!("run-caller-origin-{index}"),
                solver_options("auto"),
                caller_params(&asset, json!({})),
            ),
        );
        assert!(!outcome.ok, "plan #{index} 必须被拒绝: {outcome:?}");
        assert_eq!(
            outcome.code.map(|code| code.as_str()),
            Some("A425_ACTION_INPUT_INVALID"),
            "plan #{index}: {outcome:?}"
        );
        assert_eq!(
            failure_detail(&outcome)["reason"],
            "origin_required",
            "{outcome:?}"
        );
        assert!(
            host.records().rpa_requests.is_empty(),
            "plan #{index} 不得注入键鼠"
        );
    }
}

/// caller 直传没给原点：纯 `type` 计划照常执行（文本题不依赖位置）。
#[test]
fn caller_without_origin_runs_type_only_plan() {
    let fx = fixture("moni-captcha-caller-type");
    let host = mock_host(&fx, text_answer_body());
    let asset = fx.store.put(&gray_png(360, 200)).expect("asset").as_uri();

    let outcome = run_with(
        host.clone(),
        &fx,
        &api_request(
            "run-caller-type",
            solver_options("auto"),
            caller_params(&asset, json!({})),
        ),
    );
    assert!(outcome.ok, "{outcome:?}");
    assert_eq!(outcome.data["steps_done"], 1, "{outcome:?}");
    // auto 且计划里没有 submit 步：submitted 必须是 false（F-12）。
    assert_eq!(outcome.data["submitted"], false, "{outcome:?}");
    let records = host.records();
    assert_eq!(records.rpa_requests.len(), 1, "{records:?}");
    assert_eq!(
        records.rpa_requests[0]["steps"][0]["op"], "type",
        "{records:?}"
    );
    // caller 直传没有可复核的屏幕区域。
    assert!(records.captcha_verifies.is_empty(), "{records:?}");
}

/// caller 直传没给原点 + `submit_mode=enter`：追加的回车不依赖位置，照常执行。
#[test]
fn caller_without_origin_allows_enter_submit() {
    let fx = fixture("moni-captcha-caller-enter");
    let host = mock_host(&fx, text_answer_body());
    let asset = fx.store.put(&gray_png(360, 200)).expect("asset").as_uri();

    let outcome = run_with(
        host.clone(),
        &fx,
        &api_request(
            "run-caller-enter",
            solver_options("enter"),
            caller_params(&asset, json!({})),
        ),
    );
    assert!(outcome.ok, "{outcome:?}");
    assert_eq!(outcome.data["submitted"], true, "{outcome:?}");
    let records = host.records();
    let steps = records.rpa_requests[0]["steps"].as_array().expect("steps");
    assert_eq!(steps.len(), 2, "{records:?}");
    assert_eq!(steps[0]["op"], "type", "{records:?}");
    assert_eq!(steps[1]["key"], "enter", "{records:?}");
}

/// caller 直传给了原点 `capture.x/y`：图内坐标按原点换算成屏幕坐标后执行。
#[test]
fn caller_with_origin_offsets_plan_to_screen() {
    let fx = fixture("moni-captcha-caller-offset");
    let host = mock_host(
        &fx,
        json!({
            "answer": { "type": "click_text", "text": "abcd" },
            "plan": [
                { "op": "click", "x": 30, "y": 40 },
                { "op": "submit", "x": 180, "y": 180 }
            ],
            "confidence": 0.95
        })
        .to_string(),
    );
    let asset = fx.store.put(&gray_png(360, 200)).expect("asset").as_uri();

    let outcome = run_with(
        host.clone(),
        &fx,
        &api_request(
            "run-caller-offset",
            solver_options("auto"),
            caller_params(&asset, json!({ "x": 100, "y": 200 })),
        ),
    );
    assert!(outcome.ok, "{outcome:?}");
    assert_eq!(outcome.data["submitted"], true, "{outcome:?}");
    let records = host.records();
    assert_eq!(records.rpa_requests[0]["steps"][0]["x"], 130, "{records:?}");
    assert_eq!(records.rpa_requests[0]["steps"][0]["y"], 240, "{records:?}");
    assert_eq!(records.rpa_requests[0]["steps"][1]["x"], 280, "{records:?}");
}

/// 调用者声明了 `image_w/h` 而与文件头不符：回 `A425`，且在调用求解服务之前就拒绝。
#[test]
fn caller_declared_size_mismatch_is_rejected_before_solving() {
    let fx = fixture("moni-captcha-caller-size");
    let host = mock_host(&fx, text_answer_body());
    let asset = fx.store.put(&gray_png(4, 3)).expect("asset").as_uri();

    let outcome = run_with(
        host.clone(),
        &fx,
        &api_request(
            "run-caller-size",
            solver_options("auto"),
            caller_params(&asset, json!({ "image_w": 4, "image_h": 5 })),
        ),
    );
    assert!(!outcome.ok, "{outcome:?}");
    assert_eq!(
        outcome.code.map(|code| code.as_str()),
        Some("A425_ACTION_INPUT_INVALID"),
        "{outcome:?}"
    );
    let detail = failure_detail(&outcome);
    assert_eq!(detail["reason"], "image_size_mismatch", "{outcome:?}");
    assert_eq!(detail["declared_w"], 4, "{outcome:?}");
    assert_eq!(detail["declared_h"], 5, "{outcome:?}");
    assert_eq!(detail["actual_w"], 4, "{outcome:?}");
    assert_eq!(detail["actual_h"], 3, "{outcome:?}");
    assert!(
        host.records().http_requests.is_empty(),
        "尺寸不符不得调用求解服务"
    );
}

/// 求解服务接受的全部图片格式都能从文件头读出尺寸：声明一致即放行，
/// 且发给求解器的 `image_w/h` 是文件头里的真实像素尺寸。
#[test]
fn caller_declared_size_matches_image_header_for_every_format() {
    let mut gif = b"GIF89a".to_vec();
    push_le16(&mut gif, 20);
    push_le16(&mut gif, 10);

    let mut bmp = b"BM".to_vec();
    push_le32(&mut bmp, 70);
    bmp.extend_from_slice(&[0; 4]);
    push_le32(&mut bmp, 54);
    push_le32(&mut bmp, 40);
    push_le32(&mut bmp, 320);
    push_le32(&mut bmp, 200);

    let mut vp8x = b"RIFF".to_vec();
    push_le32(&mut vp8x, 18);
    vp8x.extend_from_slice(b"WEBP");
    vp8x.extend_from_slice(b"VP8X");
    push_le32(&mut vp8x, 10);
    vp8x.extend_from_slice(&[0; 4]);
    push_le24(&mut vp8x, 639);
    push_le24(&mut vp8x, 359);

    // VP8L：宽-1 = 99 → 0x63；高-1 = 49 → b1 高 2 位 = 1、b2 = 49>>2、b3 低 4 位 = 0。
    let mut vp8l = b"RIFF".to_vec();
    push_le32(&mut vp8l, 5);
    vp8l.extend_from_slice(b"WEBP");
    vp8l.extend_from_slice(b"VP8L");
    push_le32(&mut vp8l, 5);
    vp8l.push(0x2F);
    vp8l.extend_from_slice(&[0x63, 0x40, 0x0C, 0x00]);

    let mut vp8 = b"RIFF".to_vec();
    push_le32(&mut vp8, 10);
    vp8.extend_from_slice(b"WEBP");
    vp8.extend_from_slice(b"VP8 ");
    push_le32(&mut vp8, 10);
    vp8.extend_from_slice(&[0x10, 0x02, 0x00, 0x9D, 0x01, 0x2A]);
    push_le16(&mut vp8, 640);
    push_le16(&mut vp8, 360);

    let cases: [(&str, Vec<u8>, u32, u32); 7] = [
        ("png", gray_png(4, 3), 4, 3),
        ("jpeg", jpeg_header(80, 60), 80, 60),
        ("gif", pad_to_24(gif), 20, 10),
        ("bmp", pad_to_24(bmp), 320, 200),
        ("webp-vp8x", vp8x, 640, 360),
        ("webp-vp8l", pad_to_24(vp8l), 100, 50),
        ("webp-vp8", vp8, 640, 360),
    ];
    for (name, bytes, width, height) in cases {
        let fx = fixture("moni-captcha-caller-header");
        let host = mock_host(&fx, text_answer_body());
        let asset = fx.store.put(&bytes).expect("asset").as_uri();

        let outcome = run_with(
            host.clone(),
            &fx,
            &api_request(
                "run-caller-header",
                solver_options("auto"),
                caller_params(&asset, json!({ "image_w": width, "image_h": height })),
            ),
        );
        assert!(outcome.ok, "{name}: {outcome:?}");
        let records = host.records();
        let request = &records.http_requests[0]["json"];
        assert_eq!(request["image_w"], width, "{name}: {records:?}");
        assert_eq!(request["image_h"], height, "{records:?}");
    }
}

/// 声明了尺寸却读不出文件头（不是图片）：同样回 `A425`，不带着对不上的坐标去求解；
/// 没声明尺寸则不新增拦截，仍按旧的裁剪兜底值发求解器。
#[test]
fn caller_declared_size_with_unknown_header_is_rejected() {
    let bytes = pad_to_24(b"not an image header".to_vec());
    let fx = fixture("moni-captcha-caller-unknown");
    let host = mock_host(&fx, text_answer_body());
    let asset = fx.store.put(&bytes).expect("asset").as_uri();

    let declared = run_with(
        host.clone(),
        &fx,
        &api_request(
            "run-caller-unknown",
            solver_options("auto"),
            caller_params(&asset, json!({ "image_w": 360, "image_h": 200 })),
        ),
    );
    assert!(!declared.ok, "{declared:?}");
    assert_eq!(
        declared.code.map(|code| code.as_str()),
        Some("A425_ACTION_INPUT_INVALID"),
        "{declared:?}"
    );
    assert_eq!(
        failure_detail(&declared)["reason"],
        "image_size_unknown",
        "{declared:?}"
    );
    assert!(
        host.records().http_requests.is_empty(),
        "读不出尺寸不得调用求解服务"
    );

    let host = mock_host(&fx, text_answer_body());
    let undeclared = run_with(
        host.clone(),
        &fx,
        &api_request(
            "run-caller-plain",
            solver_options("auto"),
            caller_params(&asset, json!({})),
        ),
    );
    assert!(undeclared.ok, "{undeclared:?}");
    let request = &host.records().http_requests[0]["json"];
    assert_eq!(request["image_w"], 360, "未声明尺寸时沿用 crop 兜底值");
    assert_eq!(request["image_h"], 200);
}

// ---- F-12：submitted 按最终执行的计划算 ----

/// `submitted` 不再由 submit_mode 直接推出：auto 看 plan 里有没有 submit 步，
/// none 剔除后恒为 false，enter 追加回车后恒为 true。
#[test]
fn submitted_follows_the_executed_plan() {
    // auto + 纯输入计划 → false
    let fx = fixture("moni-captcha-submitted-auto");
    let host = mock_host(
        &fx,
        json!({ "answer": { "type": "text", "text": "1234" }, "plan": [{ "op": "type", "text": "1234" }], "confidence": 0.93 })
            .to_string(),
    );
    let outcome = run_with(host, &fx, &library_request("run-submitted-auto"));
    assert!(outcome.ok, "{outcome:?}");
    assert_eq!(
        outcome.data["submitted"], false,
        "auto 无 submit 步: {outcome:?}"
    );

    // none + 带 submit 的计划 → 剔除后 false
    let fx = fixture("moni-captcha-submitted-none");
    let host = mock_host(
        &fx,
        json!({
            "answer": { "type": "click_text", "text": "abcd" },
            "plan": [
                { "op": "click", "x": 30, "y": 40 },
                { "op": "submit", "x": 180, "y": 180 }
            ],
            "confidence": 0.95
        })
        .to_string(),
    );
    let request = api_request(
        "run-submitted-none",
        solver_options("none"),
        json!({ "capture": { "x": 10, "y": 20, "crop": { "w": 360, "h": 200 } } }),
    );
    let outcome = run_with(host.clone(), &fx, &request);
    assert!(outcome.ok, "{outcome:?}");
    assert_eq!(outcome.data["submitted"], false, "none: {outcome:?}");
    assert_eq!(
        outcome.data["plan"].as_array().map(Vec::len),
        Some(1),
        "{outcome:?}"
    );

    // enter + 纯输入计划 → 追加回车后 true
    let fx = fixture("moni-captcha-submitted-enter");
    let host = mock_host(
        &fx,
        json!({ "answer": { "type": "text", "text": "1234" }, "plan": [{ "op": "type", "text": "1234" }], "confidence": 0.93 })
            .to_string(),
    );
    let request = api_request(
        "run-submitted-enter",
        solver_options("enter"),
        json!({ "capture": { "x": 10, "y": 20, "crop": { "w": 360, "h": 200 } } }),
    );
    let outcome = run_with(host.clone(), &fx, &request);
    assert!(outcome.ok, "{outcome:?}");
    assert_eq!(outcome.data["submitted"], true, "enter: {outcome:?}");
    let records = host.records();
    let steps = records.rpa_requests[0]["steps"].as_array().expect("steps");
    assert_eq!(steps.len(), 2, "{outcome:?}");
    assert_eq!(steps[1]["key"], "enter", "{outcome:?}");
}

// ---- F-14：求解器 4xx 分流 ----

/// 420（题型未启用）按 `A420` 上报并带 `solver_code=420`，不换端点、不注入：
/// 网关回裸 `{code,message}`，直连求解器（FastAPI）把它包在 `detail` 里，两种都要认。
#[test]
fn solver_code_420_is_reported_as_a420() {
    let bodies = [
        r#"{"code":420,"message":"click_text is disabled on this gateway"}"#,
        r#"{"detail":{"code":420,"message":"click_text is disabled (ENABLE_CLICK_TEXT=0)"}}"#,
    ];
    for body in bodies {
        let fx = fixture("moni-captcha-420");
        let host = Arc::new(
            signed_in_host(fx.store.clone())
                .with_http_status(422)
                .with_http_body(body),
        );
        // 固定题型：本用例验证「题型被拒」的分流，不叠加 auto 的题型试探。
        let mut request = library_request("run-420");
        if let Some(params) = request
            .params
            .as_mut()
            .and_then(|value| value.as_object_mut())
        {
            params.insert("type_hint".to_string(), json!("click_text"));
        }
        let outcome = run_with(host.clone(), &fx, &request);
        assert!(!outcome.ok, "{outcome:?}");
        assert_eq!(
            outcome.code.map(|code| code.as_str()),
            Some("A420_CAPTCHA_TYPE_UNSUPPORTED"),
            "{outcome:?}"
        );
        assert_eq!(failure_detail(&outcome)["solver_code"], 420, "{outcome:?}");
        assert!(
            outcome
                .message
                .as_deref()
                .unwrap_or_default()
                .contains("disabled"),
            "{outcome:?}"
        );
        let records = host.records();
        assert_eq!(records.http_requests.len(), 1, "被拒不换端点: {records:?}");
        assert!(records.rpa_requests.is_empty(), "{records:?}");
    }
}

/// 429（限流）按 `A413` 上报以沿用「换下一候选端点」，且不做 sleep 退避；
/// 宿主没下发 `Retry-After` 时不带 `retry_after_ms`。
#[test]
fn rate_limited_429_switches_to_the_next_endpoint() {
    let fx = fixture("moni-captcha-429");
    let host = Arc::new(signed_in_host(fx.store.clone()).with_http_status(429));
    let request = api_request(
        "run-429",
        json!({
            "solver_base": "https://solver.example.test",
            "solver_endpoints": [{ "url": "https://192.168.1.27.sslip.io", "mode": "gateway" }],
            "submit_mode": "auto"
        }),
        json!({
            "capture": { "x": 10, "y": 20, "crop": { "w": 360, "h": 200 } },
            // 显式票据：避免宿主票据的 base_url 混进候选端点（本用例只验证两个配置端点）。
            "solver": { "ticket": "test-ticket" }
        }),
    );

    let started = std::time::Instant::now();
    let outcome = run_with(host.clone(), &fx, &request);
    // 只验证「没有 sleep 退避」：并行跑整套用例时 Lua 沙箱/PNG 解码会互相抢 CPU，
    // 2s 阈值会误报（实测满载 2.9s）；真正的退避是秒级 multiply，5s 仍能拦住。
    assert!(
        started.elapsed() < Duration::from_secs(5),
        "429 分支不得 sleep 退避（耗时 {:?}）",
        started.elapsed()
    );
    assert!(!outcome.ok, "{outcome:?}");
    assert_eq!(
        outcome.code.map(|code| code.as_str()),
        Some("A413_HTTP_FAILED"),
        "{outcome:?}"
    );
    let detail = failure_detail(&outcome);
    assert_eq!(detail["reason"], "rate_limited", "{outcome:?}");
    assert_eq!(detail["status"], 429, "{outcome:?}");
    assert!(
        detail.get("retry_after_ms").is_none(),
        "无 Retry-After 头: {outcome:?}"
    );
    let records = host.records();
    assert_eq!(
        records.http_requests.len(),
        2,
        "必须换下一个候选端点: {records:?}"
    );
    assert!(records.rpa_requests.is_empty(), "{records:?}");
}

/// `Retry-After` 统一成毫秒：延迟秒数与 HTTP 日期两种写法都要认。
#[test]
fn rate_limited_429_carries_retry_after_ms() {
    let fx = fixture("moni-captcha-retry-after");

    let host = Arc::new(HeaderHost {
        inner: Arc::new(signed_in_host(fx.store.clone()).with_http_status(429)),
        retry_after: Some("7"),
    });
    // 显式票据：只保留配置的端点，避免宿主票据的 base_url 混进候选。
    let mut request = library_request("run-retry-seconds");
    if let Some(params) = request
        .params
        .as_mut()
        .and_then(|value| value.as_object_mut())
    {
        params.insert("solver".to_string(), json!({ "ticket": "test-ticket" }));
    }
    let outcome = run_with(host, &fx, &request);
    assert_eq!(
        outcome.code.map(|code| code.as_str()),
        Some("A413_HTTP_FAILED"),
        "{outcome:?}"
    );
    assert_eq!(
        failure_detail(&outcome)["retry_after_ms"],
        7000,
        "{outcome:?}"
    );

    // IMF-fixdate：2099-11-03T08:49:37Z = 4097378977（与动作里的 days_from_civil 独立算出）。
    let host = Arc::new(HeaderHost {
        inner: Arc::new(signed_in_host(fx.store.clone()).with_http_status(429)),
        retry_after: Some("Tue, 03 Nov 2099 08:49:37 GMT"),
    });
    let before = unix_ms();
    let mut request = library_request("run-retry-date");
    if let Some(params) = request
        .params
        .as_mut()
        .and_then(|value| value.as_object_mut())
    {
        params.insert("solver".to_string(), json!({ "ticket": "test-ticket" }));
    }
    let outcome = run_with(host, &fx, &request);
    let after = unix_ms();
    let target = 4_097_378_977_000_i64;
    let retry = failure_detail(&outcome)["retry_after_ms"]
        .as_i64()
        .expect("retry_after_ms");
    assert!(
        (target - after) <= retry && retry <= (target - before),
        "retry_after_ms={retry} 应落在 {}..={} 之间",
        target - after,
        target - before
    );
}

// ---- 0.3.0：challenge / submit offset / plan 范围 / 复核模式 / 未登录 ----

/// A4/A3：题面写入 `options.challenge`；`auto` 且给了题面时先试探 `click_text`。
#[test]
fn challenge_is_forwarded_and_auto_tries_click_text_first() {
    let fx = fixture("moni-captcha-challenge");
    let host = mock_host(&fx, text_answer_body());
    let request = api_request(
        "run-challenge",
        json!({ "solver_base": "https://solver.example.test", "submit_mode": "auto" }),
        json!({
            "capture": { "x": 10, "y": 20, "crop": { "w": 360, "h": 200 } },
            "challenge": "仁光方麾",
            "type_hint": "auto"
        }),
    );
    let outcome = run_with(host.clone(), &fx, &request);
    assert!(outcome.ok, "{outcome:?}");
    let records = host.records();
    let body = &records.http_requests[0]["json"];
    assert_eq!(body["type_hint"], "click_text_glyph", "{body}");
    assert_eq!(body["options"]["challenge"], "仁光方麾", "{body}");
}

/// A7：`submit={kind:"offset",x,y}` 相对内框左上角（CSS 像素），按 dpr 换算后追加 submit 步。
#[test]
fn submit_offset_appends_a_submit_step() {
    let fx = fixture("moni-captcha-submit-offset");
    let body = json!({
        "answer": { "type": "click_text", "text": "abcd" },
        "plan": [{ "op": "click", "x": 30, "y": 40 }],
        "confidence": 0.95
    })
    .to_string();
    let host = mock_host(&fx, body);
    let request = api_request(
        "run-submit-offset",
        solver_options("auto"),
        json!({
            "capture": { "x": 10, "y": 20, "crop": { "w": 360, "h": 200 } },
            "submit": { "kind": "offset", "x": 300, "y": 260 },
            "dpr": 1.25
        }),
    );
    let outcome = run_with(host.clone(), &fx, &request);
    assert!(outcome.ok, "{outcome:?}");
    assert_eq!(outcome.data["submitted"], true, "{outcome:?}");
    let records = host.records();
    let steps = records.rpa_requests[0]["steps"].as_array().expect("steps");
    let last = steps.last().expect("submit step");
    assert_eq!(last["op"], "submit", "{last}");
    // 10 + 300*1.25 = 385；20 + 260*1.25 = 345。
    assert_eq!(last["x"], 385, "{last}");
    assert_eq!(last["y"], 345, "{last}");
}

/// A5：求解器返回的坐标超出截图范围 → A419（reason=bad_plan），不执行任何注入。
#[test]
fn plan_outside_capture_is_rejected() {
    let fx = fixture("moni-captcha-plan-range");
    let body = json!({
        "answer": { "type": "click_text", "text": "abcd" },
        "plan": [{ "op": "click", "x": 999, "y": 40 }],
        "confidence": 0.95
    })
    .to_string();
    let host = mock_host(&fx, body);
    let request = api_request(
        "run-plan-range",
        solver_options("auto"),
        json!({ "capture": { "x": 10, "y": 20, "crop": { "w": 360, "h": 200 } } }),
    );
    let outcome = run_with(host.clone(), &fx, &request);
    assert!(!outcome.ok, "{outcome:?}");
    assert_eq!(
        outcome.code.map(|code| code.as_str()),
        Some("A419_CAPTCHA_SOLVE_FAILED"),
        "{outcome:?}"
    );
    assert_eq!(
        failure_detail(&outcome)["reason"],
        "bad_plan",
        "{outcome:?}"
    );
    assert!(host.records().rpa_requests.is_empty(), "越界不得注入");
}

/// A8：report（默认）未通过也返回成功并带 `verified:false`；strict 才回 A419。
#[test]
fn verify_report_mode_keeps_success_but_strict_fails() {
    let fx = fixture("moni-captcha-verify-report");
    let host = Arc::new(
        MockHost::new(fx.store.clone())
            .with_config(MockConfig {
                captcha_ticket: Some("test-ticket".to_string()),
                verify_matched: false,
                ..Default::default()
            })
            .with_http_body(text_answer_body()),
    );
    let request = api_request(
        "run-verify-report",
        solver_options("auto"),
        json!({ "capture": { "x": 10, "y": 20, "crop": { "w": 360, "h": 200 } } }),
    );
    let outcome = run_with(host.clone(), &fx, &request);
    assert!(outcome.ok, "{outcome:?}");
    assert_eq!(outcome.data["verified"], false, "{outcome:?}");
    assert_eq!(outcome.data["verify_mode"], "report", "{outcome:?}");

    let request = api_request(
        "run-verify-strict",
        json!({
            "solver_base": "https://solver.example.test",
            "submit_mode": "auto",
            "verify_mode": "strict",
            "max_retries": 0
        }),
        json!({ "capture": { "x": 10, "y": 20, "crop": { "w": 360, "h": 200 } } }),
    );
    let outcome = run_with(host, &fx, &request);
    assert!(!outcome.ok, "{outcome:?}");
    assert_eq!(
        outcome.code.map(|code| code.as_str()),
        Some("A419_CAPTCHA_SOLVE_FAILED"),
        "{outcome:?}"
    );
    assert_eq!(
        failure_detail(&outcome)["reason"],
        "verify_mismatch",
        "{outcome:?}"
    );
}

/// A11：取不到票且没有 API Key → 发请求前回 A413（reason=not_signed_in）。
#[test]
fn missing_ticket_and_api_key_fails_before_http() {
    let fx = fixture("moni-captcha-not-signed-in");
    let host = Arc::new(MockHost::new(fx.store.clone()).with_http_body(text_answer_body()));
    let request = library_request("run-not-signed-in");
    let outcome = run_with(host.clone(), &fx, &request);
    assert!(!outcome.ok, "{outcome:?}");
    assert_eq!(
        outcome.code.map(|code| code.as_str()),
        Some("A413_HTTP_FAILED"),
        "{outcome:?}"
    );
    assert_eq!(
        failure_detail(&outcome)["reason"],
        "not_signed_in",
        "{outcome:?}"
    );
    assert!(host.records().http_requests.is_empty(), "未登录不得发请求");
}

#[test]
fn explicit_api_key_beats_host_ticket_and_is_sent_verbatim() {
    // 统一凭据：宿主配对时把服务器 API Key 注入 solver.api_key；有 key 就不再发登录票据。
    let fx = fixture("moni-captcha-api-key");
    let host = Arc::new(signed_in_host(fx.store.clone()).with_http_body(text_answer_body()));
    let mut request = library_request("run-api-key");
    request.params = Some(json!({
        "capture": { "x": 10, "y": 20, "crop": { "w": 360, "h": 200 } },
        "solver": { "api_key": "mk_live_test_abc" }
    }));
    let outcome = run_with(host.clone(), &fx, &request);
    assert!(outcome.ok, "{outcome:?}");
    let records = host.records();
    let headers = &records.http_requests[0]["headers"];
    assert_eq!(headers["x-api-key"], "mk_live_test_abc", "{records:?}");
    assert!(
        headers.get("authorization").is_none(),
        "有 API Key 时不得再发票据: {records:?}"
    );
}

// ---- 健壮性：窗口候选 / 前台回退 / 缩放口径 / 不可信 plan ----

/// 锚定类用例的统一请求：求解端点固定、复核关闭（只验证定位与坐标换算）。
fn anchor_request(run_id: &str, params: Value) -> ActionRequest {
    api_request(
        run_id,
        json!({
            "solver_base": "https://solver.example.test",
            "submit_mode": "auto",
            "verify_mode": "off"
        }),
        params,
    )
}

fn click_plan_body() -> String {
    json!({
        "answer": { "type": "click_text", "text": "abcd" },
        "plan": [
            { "op": "click", "x": 30, "y": 40 },
            { "op": "submit", "x": 120, "y": 50 }
        ],
        "confidence": 0.95
    })
    .to_string()
}

/// A14：调用者给多个浏览器候选时，动作必须逐个尝试，命中哪个由宿主说了算；
/// 命中的窗口要进入 `ctx.rpa.act` 的守卫（而不是用调用者猜的 hint）。
#[test]
fn window_candidates_are_tried_until_one_matches() {
    let fx = fixture("moni-captcha-window-candidates");
    let host = Arc::new(
        signed_in_host(fx.store.clone())
            .with_http_body(click_plan_body())
            .with_anchored_window_filter(),
    );
    let request = anchor_request(
        "run-window-candidates",
        json!({
            "anchor": { "kind": "outline", "color": "#FF00FF" },
            "window": { "candidates": [
                { "process": "chrome" },
                { "process": "msedge" },
                { "title": "Mock" }
            ] },
            "rect_css": { "x": 0, "y": 0, "w": 160, "h": 56 },
            "dpr": 1.0
        }),
    );

    let outcome = run_with(host.clone(), &fx, &request);
    assert!(outcome.ok, "{outcome:?}");
    let records = host.records();
    let captured = records.anchored_captures;
    assert_eq!(
        captured.len(),
        3,
        "前两个候选不匹配才轮到第三个: {captured:?}"
    );
    assert_eq!(captured[0]["window"]["process"], "chrome", "{captured:?}");
    assert_eq!(captured[1]["window"]["process"], "msedge", "{captured:?}");
    assert_eq!(captured[2]["window"]["title"], "Mock", "{captured:?}");
    // 守卫取宿主回报的窗口进程（页面标题会变，进程名稳定）。
    assert_eq!(
        records.rpa_requests[0]["opts"]["guard"]["process"], "mock.exe",
        "{}",
        records.rpa_requests[0]
    );
}

/// A14 反向：候选全部不匹配时用前台窗口兜底（最后一次请求不带 window），而不是直接 A446。
#[test]
fn every_candidate_failing_falls_back_to_the_foreground_window() {
    let fx = fixture("moni-captcha-window-fallback");
    let host = Arc::new(
        signed_in_host(fx.store.clone())
            .with_http_body(click_plan_body())
            .with_anchored_window_filter(),
    );
    let request = anchor_request(
        "run-window-fallback",
        json!({
            "anchor": { "kind": "outline", "color": "#FF00FF" },
            "window": { "candidates": [{ "process": "chrome" }, { "process": "firefox" }] }
        }),
    );

    let outcome = run_with(host.clone(), &fx, &request);
    assert!(outcome.ok, "{outcome:?}");
    let captured = host.records().anchored_captures;
    assert_eq!(captured.len(), 3, "{captured:?}");
    assert!(
        captured[2].get("window").is_none(),
        "最后一次必须不带 window（截前台窗口）: {captured:?}"
    );
}

/// 宿主上报 `scale != 1` 时必须乘倍率再偏移原点：直接把图内像素当屏幕像素会在
/// 缩放截图/异形缩放的宿主上整体错位。
#[test]
fn capture_scale_reprojects_plan_coordinates() {
    let fx = fixture("moni-captcha-capture-scale");
    let host = Arc::new(
        signed_in_host(fx.store.clone())
            .with_http_body(click_plan_body())
            .with_anchored_scale(0.5),
    );
    let request = anchor_request(
        "run-capture-scale",
        json!({ "anchor": { "kind": "outline", "color": "#FF00FF" } }),
    );

    let outcome = run_with(host.clone(), &fx, &request);
    assert!(outcome.ok, "{outcome:?}");
    let steps = host.records().rpa_requests[0]["steps"].clone();
    // 原点 (120,140) + 图内 (30,40) × 0.5。
    assert_eq!(steps[0]["x"], 135, "{steps}");
    assert_eq!(steps[0]["y"], 160, "{steps}");
    assert_eq!(steps[1]["x"], 180, "{steps}");
    assert_eq!(steps[1]["y"], 165, "{steps}");
}

/// 键鼠注入只吃整数：求解器返回小数坐标时必须四舍五入，不能原样丢给宿主（会 A425）。
#[test]
fn fractional_plan_coordinates_are_rounded_to_pixels() {
    let fx = fixture("moni-captcha-fractional");
    let host = mock_host(
        &fx,
        json!({
            "answer": { "type": "click_text", "text": "abcd" },
            "plan": [{ "op": "click", "x": 30.4, "y": 40.6 }],
            "confidence": 0.95
        })
        .to_string(),
    );
    let request = library_request("run-fractional");

    let outcome = run_with(host.clone(), &fx, &request);
    assert!(outcome.ok, "{outcome:?}");
    let steps = host.records().rpa_requests[0]["steps"].clone();
    // capture 原点 (10,20)：30.4 → 40，40.6 → 61。
    assert_eq!(steps[0]["x"], 40, "{steps}");
    assert_eq!(steps[0]["y"], 61, "{steps}");
    assert!(steps[0]["x"].is_i64() && steps[0]["y"].is_i64(), "{steps}");
}

/// A5：滑块计划必须校验「起点 + 位移」的终点；只查起点会让拖到图外的计划通过。
#[test]
fn slider_plan_must_end_inside_the_capture() {
    let fx = fixture("moni-captcha-slider-range");
    let host = mock_host(
        &fx,
        json!({
            "answer": { "type": "slider", "dx": 900 },
            "plan": [{ "op": "slider", "start_x": 10, "dx": 900 }],
            "confidence": 0.95
        })
        .to_string(),
    );
    let request = api_request(
        "run-slider-range",
        solver_options("auto"),
        json!({ "capture": { "x": 10, "y": 20, "crop": { "w": 360, "h": 200 } } }),
    );

    let outcome = run_with(host.clone(), &fx, &request);
    assert!(!outcome.ok, "{outcome:?}");
    assert_eq!(
        outcome.code.map(|code| code.as_str()),
        Some("A419_CAPTCHA_SOLVE_FAILED"),
        "{outcome:?}"
    );
    assert_eq!(
        failure_detail(&outcome)["reason"],
        "bad_plan",
        "{outcome:?}"
    );
    assert!(host.records().rpa_requests.is_empty(), "越界不得注入");
}

/// 合法的滑块计划照常换算成 drag：起点在图内、终点 = 起点 + dx。
#[test]
fn slider_plan_is_converted_to_a_drag() {
    let fx = fixture("moni-captcha-slider-drag");
    let host = mock_host(
        &fx,
        json!({
            "answer": { "type": "slider", "dx": 80 },
            "plan": [{ "op": "slider", "start_x": 10, "dx": 80, "y": 64 }],
            "confidence": 0.95
        })
        .to_string(),
    );
    let request = api_request(
        "run-slider-drag",
        solver_options("none"),
        json!({ "capture": { "x": 10, "y": 20, "crop": { "w": 360, "h": 200 } } }),
    );

    let outcome = run_with(host.clone(), &fx, &request);
    assert!(outcome.ok, "{outcome:?}");
    let steps = host.records().rpa_requests[0]["steps"].clone();
    assert_eq!(steps[0]["op"], "drag", "{steps}");
    assert_eq!(steps[0]["from_x"], 20, "{steps}");
    assert_eq!(steps[0]["from_y"], 84, "{steps}");
    assert_eq!(steps[0]["to_x"], 100, "{steps}");
}

/// `anchor.inset` 由调用者决定是否内缩：缺省不传（宿主默认 1px），显式 0 关闭。
#[test]
fn anchor_inset_is_forwarded_only_when_given() {
    let fx = fixture("moni-captcha-anchor-inset");
    let host = mock_host(&fx, click_plan_body());
    let request = anchor_request(
        "run-anchor-inset-default",
        json!({ "anchor": { "kind": "outline", "color": "#FF00FF" } }),
    );
    let outcome = run_with(host.clone(), &fx, &request);
    assert!(outcome.ok, "{outcome:?}");
    let captured = host.records().anchored_captures;
    assert!(captured[0].get("inset").is_none(), "{captured:?}");

    let fx = fixture("moni-captcha-anchor-inset-zero");
    let host = mock_host(&fx, click_plan_body());
    let request = anchor_request(
        "run-anchor-inset-zero",
        json!({ "anchor": { "kind": "outline", "color": "#FF00FF", "inset": 0 } }),
    );
    let outcome = run_with(host.clone(), &fx, &request);
    assert!(outcome.ok, "{outcome:?}");
    let captured = host.records().anchored_captures;
    assert_eq!(captured[0]["inset"], 0, "{captured:?}");
}

/// 入参级的脏数据不能变成注入：dpr 离谱时只让宿主按宽高比校验（不参与坐标换算），
/// 非法的 window 候选被丢弃后仍能走前台兜底。
#[test]
fn junk_dpr_and_window_hints_are_ignored() {
    let fx = fixture("moni-captcha-junk-hints");
    let host = Arc::new(
        signed_in_host(fx.store.clone())
            .with_http_body(click_plan_body())
            .with_anchored_window_filter(),
    );
    let request = anchor_request(
        "run-junk-hints",
        json!({
            "anchor": { "kind": "outline", "color": "#FF00FF" },
            "window": { "candidates": [{ "process": "" }, { "title": "   " }, { "process": "mock.exe" }] },
            "rect_css": { "x": 0, "y": 0, "w": 160, "h": 56 },
            "dpr": 0
        }),
    );

    let outcome = run_with(host.clone(), &fx, &request);
    assert!(outcome.ok, "{outcome:?}");
    let captured = host.records().anchored_captures;
    // 空字符串候选被丢弃，只剩 mock.exe 一个；dpr=0 视为脏数据，不下发给宿主。
    assert_eq!(captured.len(), 1, "{captured:?}");
    assert_eq!(captured[0]["window"]["process"], "mock.exe", "{captured:?}");
    assert!(captured[0].get("dpr").is_none(), "{captured:?}");
}

fn unix_ms() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|elapsed| elapsed.as_millis() as i64)
        .unwrap_or(0)
}
