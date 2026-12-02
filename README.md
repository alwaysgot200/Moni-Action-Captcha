# Moni-Action-Captcha（自动打码）

Moni 的验证码处理动作：**取验证码区域 → 交给求解服务识别 → 自动填写或按点击计划操作 → 复核结果**。

它和其它动作不一样：**装好后单击图标不会执行**，因为打码必须先知道"打哪块区域、什么类型"。
本动作由 **RPA 流程** 或 **外部程序** 调用，属于被动型动作（`ui.click = info`）。

## 这个动作做什么

1. **定位**：按调用者给的窗口 + marker（3px 品红描边）找真实验证码框；找不到直接回 `A446`，绝不猜坐标。
2. **代截**：Moni 截窗口并裁出内框（或直接用调用方传入的图片）。
3. **求解**：把截图、题型与票据发给求解服务，拿回答案或点击计划，并逐字段校验。
4. **执行**：按计划调宿主 RPA（`ctx.rpa.act`）做真实键鼠注入——填写文字、拖滑块、点选坐标、确认提交。
5. **复核**：比对区域像素变化，把成功或失败码（`A4xx`）与**屏幕坐标 plan** 一起返回给调用方复核。

支持的类型：文字、滑块、按文字点选（字体模板）、按序点击汉字（题面模板）。`rotate` / `click_semantic` 求解器尚未实现，按 `A420` 明确拒绝（不做分类器假装能解）。
`type_hint=auto` 时：有题面先 `click_text_glyph` → `click_text` → `text` → `slider`；无题面 `text` → `slider` → `click_text_glyph` → `click_text`（glyph 无题面时按题面行字形个数自动切分，不做 OCR）。只有求解器回「题型不支持」才换下一个，停用题型自动跳过。

## 怎么用（三步）

**第 1 步：配置求解通道。** 右键动作图标 →「动作设置」：

- `solver_mode = gateway`（默认）：用当前账号登录票据换一次性 ticket，**无需填地址**；
- `solver_mode = direct`：调试直连，需在「求解端点」里加一条 `mode=direct` 的地址（`net.allow` 只接受域名，不接受 IP 字面量）；
- 无票场景可在 `api_key` 里存服务端 API Key（走 `X-Api-Key`）。

**第 2 步：让调用方发起。** 两种方式，二选一：

- **RPA 流程**（推荐）：RPA 设计器 →「打码」分类 →「自动打码」步骤 → 框选验证码区域、选类型与提交方式。
- **外部程序**：先在「动作设置」勾选「允许本机 API 调用」（默认关闭，关闭时返回 `A424`），
  再经本机 API `captcha.solve` 或导出函数 `7c2a9e41b6d34f08a5e1c97d3b0f4a26.solve` 调用。

**第 3 步：看结果。** 成功返回 `ok = true`、`submitted`（最终执行的计划里是否含提交动作）、
`plan`（屏幕绝对坐标）、`steps_done`、`stage`；失败返回 `ok = false` + 错误码与 `detail`，
完整对照见下方「错误码与重试」。

## 调用参数

RPA 的「自动打码」步骤与外部调用共用同一套参数（设计器按 schema 生成表单，无需手写 JSON）：

| 参数 | 说明 |
|---|---|
| `window` | 目标窗口：`{title, process, handle?}`，或**候选列表** `{candidates=[{process="chrome"}, {process="msedge"}, …]}`（逐个尝试，全不中再截前台窗口；浏览器进程名各不相同，推荐用列表） |
| `anchor` / `marker` | marker 约定 `{kind="outline", color="#FF00FF", tolerance?, inset?}`；**定位只认它**。`inset` 为描边抗锯齿内缩的物理像素（0–4，缺省由宿主裁 1px） |
| `rect_css` + `dpr` | 调用者页面的 CSS 矩形与缩放：用于尺寸交叉校验（±10% 或 ±8px）；提交点换算优先用「截图宽高 / CSS 宽高」实测倍率 |
| `capture.source` | `moni` = Moni 代截（默认）；`caller` = 直接用调用方传入的图片（约束见下） |
| `capture.asset` | `caller` 模式必填：调用方上传得到的图片资产（`asset://`） |
| `capture.image_w` / `capture.image_h` | `caller` 模式下声明的图片像素尺寸：**声明了就必须与图片一致**，否则 `A425` |
| `capture.x` / `capture.y` | 图片左上角的屏幕物理坐标。`caller` 模式下它是点击计划的原点，**不给就只执行纯输入**；`moni` 模式下是旧版绝对坐标路径（0.1.x 兼容，无 marker 时最后兜底） |
| `capture.crop` | 裁剪尺寸 `{w,h}`：旧版坐标路径使用；`caller` 模式既没声明、也读不出图片尺寸时作为兜底 |
| `solver.base_url` | 求解服务地址（不填则用设置里的值 / 票据返回的地址） |
| `solver.type_hint` | 验证码类型：`auto` / `text` / `slider` / `click_text` / `click_text_glyph` |
| `solver.model_code` | 模型编号（如 `CT-0004`）：仅随请求上报并写日志，便于按模型核对扣费；不参与路由 |
| `challenge` | 题面文字（如「仁光方麾」），写入求解 `options[challenge_option_key]`（默认 `challenge`） |
| `submit` | 提交方式：`auto` / `enter` / `none`，或 `{kind="offset", x, y}`（相对内框左上角的 CSS 像素，按截图实测倍率换算后追加提交点） |
| `step_interval_ms` | 步间间隔（0–2000，默认 0） |
| `verify` | 复核方式：`report`（默认，未通过也成功并带 `verified=false`）/ `strict`（未通过即 `A419`）/ `off` |
| `on_busy` | 已有打码任务在跑时：`queue`（默认，排队到 deadline）/ `fail`（立即 `A434`） |
| `auto_activate` | 目标窗口被盖住/未聚焦时先抬到最上层再截图，并在每步 RPA 注入前复检、必要时再抬一次（默认 `true`，显式 `false` 可关闭）。抬不动回 `A446`/`A408`，`detail` 带 blocker |
| `deadline_ms` | 端到端预算（1000–120000，默认 15000），超时回 `A502` |
| `input_rect` | 输入框矩形（屏幕物理坐标）：给了就先点它再输入 |
| `guard` | 目标应用守卫（默认取宿主回报的命中窗口进程名；进程名缺失才退回 title） |
| `confidence_min` | 置信度下限，低于它按失败处理（默认 0.80，不可调低） |

外部调用写法：

```lua
local result = ctx.actions.call("7c2a9e41b6d34f08a5e1c97d3b0f4a26.solve", params)
```

**调用方自己截图（`capture.source = caller`）的硬约束**

- 图片须是原生像素、未缩放；`capture.asset` 必填。
- 动作会读图片文件头（PNG / JPEG / GIF / BMP / WebP）取真实像素尺寸：声明了 `capture.image_w/h`
  却与文件头不符 → `A425`（`detail.reason=image_size_mismatch`）；声明了却读不出尺寸 →
  `A425`（`detail.reason=image_size_unknown`）。两种都在调用求解服务**之前**拒绝，不计费。
  不声明尺寸则不拦截，并把文件头里的真实尺寸发给求解服务。
- **要执行点击 / 拖动 / 提交等带坐标的步骤，必须给 `capture.x / capture.y`**；否则只执行不依赖位置的
  `type` / `key`（例如 `submit_mode=enter` 追加的回车），带坐标的计划回 `A425`（`detail.reason=origin_required`）。
- caller 模式不做执行后的像素复核（没有可重截的屏幕区域），结果里 `verified=false`，请调用方自行用 DOM 判断。

## 动作设置里的选项

| 选项 | 说明 |
|---|---|
| `solver_mode` | `gateway`（登录票据）/ `direct`（直连调试） |
| `solver_base` | 求解地址（gateway 模式可留空，用票据返回的地址） |
| `solver_endpoints` | 求解端点列表（`url` + `mode`，最多 8 条；同时作为 `net.allow` 的用户可配白名单） |
| `api_key` | 服务端 API Key（无票时的 `X-Api-Key`） |
| `type_hint` | 默认验证码类型 |
| `crop_w` / `crop_h` | 旧版坐标路径的默认裁剪尺寸（8–4096，默认 360×200） |
| `challenge_option_key` | 题面写入求解 `options` 的键名（默认 `challenge`） |
| `humanize` | 反机器人拟人注入：`off` / `low` / `normal` / `high`，**默认 `normal`**。宿主负责 Fitts 轨迹、贝塞尔路径、钟形速度、±1px 手抖、过冲回拉、点击悬停/按下保持、拖拽 Y 抖动/微停顿、多击间隔与逐字 dwell；`off` 退化为瞬时注入 |
| `max_retries` | 无票模式下「像素复核未通过」的重试次数（0–3，默认 1；实际封顶 1 次，有票不重试，票是一次性的） |
| `typing_mode` | 输入方式：`type` 逐字输入 / `paste` 粘贴 |
| `submit_mode` | `auto`（默认）：保留计划里的 submit 步，`submitted` 当且仅当计划里有 submit 步才为 `true`；`enter`：追加回车，`submitted=true`；`none`：剔除 submit 步，`submitted=false`。自定义提交点由调用参数 `submit={kind="offset",x,y}` 给出 |
| `step_interval_ms` | 步间间隔默认值（0–2000，调用参数可覆盖） |
| `verify_mode` | 复核方式默认值：`report` / `strict` / `off` |
| `verify_wait_ms` | 提交后等待多久再截屏复核（0–2000，默认 300） |
| `on_busy` | 打码任务忙时默认行为：`queue` / `fail` |

## 错误码与重试

| 错误码 | 场景 | `detail` 关键字段 | 动作内的后续动作 |
|---|---|---|---|
| `A413_HTTP_FAILED` | 求解服务不可达（断网 / 5xx），或**限流（HTTP 429）** | `status`；限流时 `reason=rate_limited`，服务端带了 `Retry-After` 才有 `retry_after_ms`（秒数或 HTTP 日期都已统一为毫秒） | 换下一个候选端点；**不 sleep 退避**，全部端点失败才返回 |
| `A413_HTTP_FAILED`（续） | 取不到票据且没有 API Key | `reason=not_signed_in` | 发请求前返回「请先登录 Moni」 |
| `A413_HTTP_FAILED`（续） | 既没配端点，API Key 凭据也拿不到网关地址 | `reason=no_endpoint` | 0.5.1 起会先借一次登录票据补 `base_url`，仍取不到才返回 |
| `A419_CAPTCHA_SOLVE_FAILED` | 求解器拒绝（票失效 401 / 积分不足 402 或业务码 8007 / 无文字 422 等）、响应畸形、plan 坐标越界 | `reason=solver_rejected`、`status`、`solver_code`；越界 `reason=bad_plan`；像素复核未通过 `reason=verify_mismatch` | 立即返回，不换端点；仅「无票 + strict 复核未通过」重试 1 次 |
| `A420_CAPTCHA_TYPE_UNSUPPORTED` | 题型未启用（求解器回 HTTP 422 + `code=420`），或 `type_hint` 不在支持列表 | `solver_code=420`（求解器拒绝时） | `auto` 换下一个题型；显式题型立即返回 |
| `A421_CAPTCHA_LOW_CONFIDENCE` | 置信度 < 0.80 | `reason=low_confidence` | 不注入、不返回坐标 |
| `A422_STALE_CAPTURE` | 求解器回显的 `request_id` 与本次请求不符（防陈旧截图） | `stage=solve` | 立即返回 |
| `A425_ACTION_INPUT_INVALID` | 调用参数非法：caller 直传缺图片资产；**没给原点却要执行带坐标的计划**；**声明的宽高与图片不符或读不出尺寸**；`submit` / `verify` 取值非法 | `reason`（`origin_required` / `image_size_mismatch` / `image_size_unknown` / `bad_submit` / `bad_verify`）、`declared_w/h`、`actual_w/h` | 在调用求解服务之前拒绝 |
| `A446_CAPTCHA_ANCHOR_FAILED` | marker 未命中 / 尺寸偏差超限 / 既无 marker 也无显式区域 | — | 不调求解、不注入 |
| `A502_CANCELLED` | 超过 `deadline_ms` 或宿主取消 | `reason=deadline` | 立即返回 |

**重试的真实语义**：

| 触发原因 | 有票据（gateway） | 无票（direct / API Key） |
|---|---|---|
| 端点不可达 / 5xx / 限流 429（`A413`） | 换下一候选端点；全部失败即返回，**不重试、不退避** | 同左 |
| 求解器其余 4xx / 题型未启用 420 / 低置信度 / 畸形 plan | 立即返回，不重试 | 同左 |
| 执行后像素复核未通过 | `A419`（`reason=verify_mismatch`） | 重试 1 次（固定 `sleep 200ms`，`request_id` 的 attempt 段 +1 后重新求解），仍失败 `A419` |

`max_retries` 只影响最后一行，且实际封顶 1 次。调用方拿到 `A413` + `retry_after_ms` 时应自行等待后再发，
动作不会替你 sleep。

## 权限

| 权限 | 用途 |
|---|---|
| `screen.capture` | 代截窗口 / 验证码区域 |
| `window.read` | 按标题/进程定位窗口（`ctx.capture.window` / `ctx.capture.anchored`） |
| `input.inject` | 键鼠注入（输入 / 粘贴 / 点击 / 拖动 / 提交） |
| `asset` | 裁剪图存取 |
| `net.fetch` | 调用求解服务、取一次性票据（`ctx.cloud.captcha_ticket`） |
| `notify` | 结果通知 |
| `store` | 会话与重试状态 |
| `secret` | 求解服务凭据（`api_key`） |

---

## 开发说明

- 动作 id：`7c2a9e41b6d34f08a5e1c97d3b0f4a26`；协议：`moni-action-v2`；导出：`solve`
- 求解请求：`moni-captcha-v1`（`{schema, request_id, type_hint, image_b64, image_w, image_h, ticket?, options?}`）；
  求解响应：`{request_id, answer{type,text}, plan[], confidence}`——网关带全局信封 `{code,msg,data}` 时取 `data`，
  直连无信封；`plan` 内坐标是图片像素坐标，动作换算成屏幕坐标后回传。
  见 `RustMoni/docs/products/2026-11-29-打码动作方案.md`
- 调用者协议（`captcha.solve`）与 marker 约定见 `RustMoni/docs/products/2026-11-29-打码调用契约.md` §10.1/§10.5
- 内部链路：

```
调用者（RPA 流程 captcha.auto / 本机 API captcha.solve / 动作导出 solve）传入参数
  └─ 定位：ctx.capture.anchored(window + marker) → 内框 + 屏幕原点（未命中 A446）
       └─ 取票：ctx.cloud.captcha_ticket()（仅内置服务地址）→ 无票用 secret 里的 API Key
            └─ POST 求解服务（image_b64 + type_hint + ticket，空票不发 Authorization）
                 ├─ 429 → A413（detail.retry_after_ms；换下一个候选端点，不退避）
                 ├─ 420（HTTP 422 + code=420）→ A420（题型未启用，不换端点）
                 ├─ 其余 4xx → A419（detail.solver_code 保留求解器原因，不换端点）
                 ├─ 5xx / 网络失败 → A413（换下一个候选端点）
                 └─ 200 → 业务码（如 8007 积分不足）→ A419 透传原因；否则校验应答（plan 逐 op 校验 / confidence < 0.80 → A421）
                      └─ plan 图内坐标 → 屏幕坐标（slider 换算成 drag）→ ctx.rpa.act
                           └─ ctx.captcha.verify 复核区域变化 → 回 plan + submitted + stage
```

### 安装（开发）

登录后动作按账号隔离，目录为
`<数据目录>/accounts/acct-u<userId>-<hash>/actions/installed/<id>/<version>/`
（全局 `actions/installed` 目录在登录态下不生效）。把本仓库目录作为动作包导入 Moni
（`action.json` 在仓库根目录），或把 `action.json` / `main.lua` / `locales/` 按上述路径放好后重启扫描。

### 测试

- 动作包校验：`node --test`（14 条：清单、导出、文案、端点白名单、锚点定位、错误码、票据鉴权、
  被动动作声明、caller 门禁、`submitted`、4xx 分流、README 一致性）
- 沙箱 E2E：`cargo test --manifest-path harness/Cargo.toml`

沙箱 E2E 经 RustMoni 宿主的公开测试设施（`moni-actions` 的 `MockHost` / `ActionRuntime`）跑真实
`main.lua`，覆盖十七个用例：端到端成功、锚点定位→求解→注入（含 plan 屏幕坐标）、marker 未命中（A446）、
低置信度拒绝（A421）、求解被拒（A419）、求解不可达（A413）；caller 直传无原点拒绝五种带坐标步骤、
纯 type 计划放行、`enter` 提交放行、给定原点后按原点换算、声明宽高不符在求解前拒绝、各图片格式文件头
尺寸核对、读不出尺寸时的两种处理；`submitted` 三态；420→A420、429→A413 换端点且不退避、
`Retry-After` 秒数与 HTTP 日期两种写法。
harness 以相对路径依赖 RustMoni，约定本仓与 RustMoni **同级检出**（`../RustMoni`）。

### 目录

- `action.json` / `main.lua` / `locales/` — 动作包本体（打包分享即以此为准）
- `tests/` — `node --test` 清单测试
- `harness/` — Rust 沙箱 E2E 测试夹具（仅开发用；`target/` 打包时自动排除）

## License

MIT
