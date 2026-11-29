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

支持的类型：文字、滑块、按文字点选、按语义点选。`rotate` 求解器尚未支持，按 `A420` 明确拒绝（不做分类器假装能解）。

## 怎么用（三步）

**第 1 步：配置求解通道。** 右键动作图标 →「动作设置」：

- `solver_mode = gateway`（默认）：用当前账号登录票据换一次性 ticket，**无需填地址**；
- `solver_mode = direct`：调试直连，需在「求解端点」里加一条 `mode=direct` 的地址（`net.allow` 只接受域名，不接受 IP 字面量）；
- 无票场景可在 `api_key` 里存服务端 API Key（走 `X-Api-Key`）。

**第 2 步：让调用方发起。** 两种方式，二选一：

- **RPA 流程**（推荐）：RPA 设计器 →「打码」分类 →「自动打码」步骤 → 框选验证码区域、选类型与提交方式。
- **外部程序**：先在「动作设置」勾选「允许本机 API 调用」（默认关闭，关闭时返回 `A424`），
  再经本机 API `captcha.solve` 或导出函数 `7c2a9e41b6d34f08a5e1c97d3b0f4a26.solve` 调用。

**第 3 步：看结果。** 成功返回 `ok = true`、`plan`（屏幕绝对坐标）、`steps_done`、`stage`；
失败返回 `ok = false` + 错误码：`A413` 求解不可达 / `A419` 求解被拒（`detail.solver_code` 保留求解器码）/
`A421` 置信度 < 0.80 / `A422` 截图已过期 / `A446` 定位失败 / `A502` 超时取消。

## 调用参数

RPA 的「自动打码」步骤与外部调用共用同一套参数（设计器按 schema 生成表单，无需手写 JSON）：

| 参数 | 说明 |
|---|---|
| `window` | 目标窗口 `{title, process, handle?}`（打码定位的起点） |
| `anchor` / `marker` | marker 约定 `{kind="outline", color="#FF00FF", tolerance?}`；**定位只认它** |
| `rect_css` + `dpr` | 调用者页面的 CSS 矩形与缩放：仅用于尺寸交叉校验（±10% 或 ±8px），不参与原点 |
| `capture.source` | `moni` = Moni 代截（默认）；`caller` = 直接用调用方传入的图片 |
| `capture.x` / `capture.y` / `capture.crop` | 旧版绝对坐标路径（0.1.x 兼容；无 marker 时最后兜底） |
| `solver.base_url` | 求解服务地址（不填则用设置里的值 / 票据返回的地址） |
| `solver.type_hint` | 验证码类型：`auto` / `text` / `slider` / `click_text` / `click_semantic` |
| `submit` | 提交方式：`auto` / `enter` / `none`（也接受 `{kind=...}`） |
| `deadline_ms` | 端到端预算（1000–120000，默认 15000），超时回 `A502` |
| `input_rect` | 输入框矩形：给了就先点它再输入 |
| `guard` | 目标应用守卫（默认取 `window` 的 title/process） |
| `confidence_min` | 置信度下限，低于它按失败处理（默认 0.80，不可调低） |

外部调用写法：

```lua
local result = ctx.actions.call("7c2a9e41b6d34f08a5e1c97d3b0f4a26.solve", params)
```

## 动作设置里的选项

| 选项 | 说明 |
|---|---|
| `solver_mode` | `gateway`（登录票据）/ `direct`（直连调试） |
| `solver_base` | 求解地址（gateway 模式可留空，用票据返回的地址） |
| `solver_endpoints` | 求解端点列表（`url` + `mode`，最多 8 条；同时作为 `net.allow` 的用户可配白名单） |
| `api_key` | 服务端 API Key（无票时的 `X-Api-Key`） |
| `type_hint` | 默认验证码类型 |
| `crop_w` / `crop_h` | 旧版坐标路径的默认裁剪尺寸（8–4096，默认 360×200） |
| `humanize` | 拟人化输入程度：`off` / `low` / `normal` / `high` |
| `max_retries` | 无票模式下的重试次数（0–3，默认 1；有票不重试，票是一次性的） |
| `typing_mode` | 输入方式：`type` 逐字输入 / `paste` 粘贴 |
| `submit_mode` | 提交方式：`auto` / `enter` / `none` |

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
- 求解协议：`moni-captcha-v1`（请求）/ `moni-captcha-answer-v1`（应答），
  见 `RustMoni/docs/CAPTCHA_ACTION_PLAN_2026-11-26.md`
- 调用者协议（`captcha.solve`）与 marker 约定见 `RustMoni/docs/CAPTCHA_CALLER_DRIVEN_PLAN_2026-11-28.md` §10.1/§10.5
- 内部链路：

```
调用者（RPA 流程 captcha.auto / 本机 API captcha.solve / 动作导出 solve）传入参数
  └─ 定位：ctx.capture.anchored(window + marker) → 内框 + 屏幕原点（未命中 A446）
       └─ 取票：ctx.cloud.captcha_ticket()（仅内置服务地址）→ 无票用 secret 里的 API Key
            └─ POST 求解服务（image_b64 + type_hint + ticket，空票不发 Authorization）
                 ├─ 4xx → A419（detail.solver_code 保留求解器原因，不误报不可达）
                 ├─ 5xx / 网络失败 → A413（换下一个候选端点）
                 └─ 200 → 校验应答（schema / plan 逐 op 校验 / confidence < 0.80 → A421）
                      └─ plan 图内坐标 → 屏幕坐标（slider 换算成 drag）→ ctx.rpa.act
                           └─ ctx.captcha.verify 复核区域变化 → 回 plan + stage
```

### 安装（开发）

把本仓库目录作为动作包导入 Moni（`action.json` 在仓库根目录），或把 `action.json` / `main.lua` /
`locales/` 放进数据目录 `actions/installed/7c2a9e41b6d34f08a5e1c97d3b0f4a26/<版本>/` 后重启扫描。

### 测试

- 动作包校验：`node --test`（9 条：清单、导出、文案、端点白名单、锚点定位、错误码、票据鉴权）
- 沙箱 E2E：`cargo test --manifest-path harness/Cargo.toml`

沙箱 E2E 经 RustMoni 宿主的公开测试设施（`moni-actions` 的 `MockHost` / `ActionRuntime`）跑真实
`main.lua`，覆盖六条链路：端到端成功、锚点定位→求解→注入（含 plan 屏幕坐标）、marker 未命中（A446）、
低置信度拒绝（A421）、求解被拒（A419）、求解不可达（A413）。
harness 以相对路径依赖 RustMoni，约定本仓与 RustMoni **同级检出**（`../RustMoni`）。

### 目录

- `action.json` / `main.lua` / `locales/` — 动作包本体（打包分享即以此为准）
- `tests/` — `node --test` 清单测试
- `harness/` — Rust 沙箱 E2E 测试夹具（仅开发用；`target/` 打包时自动排除）

## License

MIT
