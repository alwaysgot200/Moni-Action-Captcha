# Moni-Action-Captcha（自动打码）

Moni 的验证码处理动作：**取验证码区域 → 交给求解服务识别 → 自动填写或按点击计划操作 → 复核结果**。

它和其它动作不一样：**装好后单击图标不会执行**，因为打码必须先知道"打哪块区域、什么类型"。
本动作由 **RPA 流程** 或 **外部程序** 调用，属于被动型动作（`ui.click = info`）。

## 这个动作做什么

1. 拿到验证码区域的截图（Moni 代截，或直接使用调用方传入的图片）。
2. 把截图和类型提示发给求解服务，拿回答案或点击计划。
3. 按计划执行：填写文字、拖滑块、点选文字坐标、点确认，全部走真实键鼠输入。
4. 复核结果，把成功或失败码（`A4xx`）返回给调用方。

支持的类型：文字验证码、滑块、按文字点选、按语义点选、旋转验证码（`type_hint`）。

## 怎么用（三步）

**第 1 步：填求解服务地址。** 右键动作图标 →「动作设置」→ 把 `solver_base` 改成你自己的求解服务地址。
默认值是占位域名 `https://solver.example.test`，**不改就永远跑不通**（会返回 `A413` 求解服务不可达）。

**第 2 步：让调用方发起。** 两种方式，二选一：

- **RPA 流程**（推荐）：打开 RPA 设计器，左侧步骤库选「打码」分类 → 添加「自动打码」步骤 → 在右侧属性里框选验证码区域、选类型与提交方式 → 保存成动作。之后单击这个动作即可整条流程跑完。
- **外部程序**：先在「动作设置」勾选「允许本机 API 调用」（默认关闭，关闭时调用返回 `A424`），
  再调用本动作的导出函数，参数见下方「调用参数」。

**第 3 步：看结果。** 成功返回 `ok = true` 与识别文本；失败返回 `ok = false` + 错误码（`A413` 求解服务不可达 / `A419` 求解被拒 / `A421` 置信度过低 / `A422` 复核未通过），错误码文案已内置中英文。

## 调用参数

RPA 的「自动打码」步骤与外部调用共用同一套参数（RPA 设计器会按 schema 生成表单，无需手写 JSON）：

| 参数 | 说明 |
|---|---|
| `capture.source` | `moni` = Moni 代截区域（默认）；`caller` = 直接用调用方传入的图片 |
| `capture.crop` | 代截区域 `{x, y, w, h}`（w/h 限制 8–4096） |
| `solver.base_url` | 求解服务地址（不填则用「动作设置」里的值） |
| `solver.type_hint` | 验证码类型：`auto` / `text` / `slider` / `click_text` / `click_semantic` / `rotate` |
| `submit.kind` | 提交方式：`auto` / `enter` / `none` |
| `confidence_min` | 置信度下限，低于它按失败处理（默认 0.80，不可调低） |

外部调用写法：

```lua
local result = ctx.actions.call("7c2a9e41b6d34f08a5e1c97d3b0f4a26.solve", params)
```

## 动作设置里的选项

| 选项 | 说明 |
|---|---|
| `solver_base` | 求解服务地址（**必填**） |
| `type_hint` | 默认验证码类型 |
| `crop_w` / `crop_h` | 代截默认裁剪尺寸（8–4096，默认 360×200） |
| `humanize` | 拟人化输入程度：`low` / `normal` / `high` |
| `max_retries` | 求解重试次数（0–3，默认 2） |
| `typing_mode` | 输入方式：`type` 逐字输入 / `paste` 粘贴 |
| `submit_mode` | 提交方式：`auto` / `enter` / `none` |

## 权限

| 权限 | 用途 |
|---|---|
| `screen.capture` | 代截验证码区域 |
| `window.read` | 读取目标窗口做坐标换算 |
| `input.inject` | 键鼠注入（输入 / 粘贴 / 点击 / 提交） |
| `asset` | 裁剪图存取 |
| `net.fetch` | 调用求解服务 |
| `notify` | 结果通知 |
| `store` | 会话与重试状态 |
| `secret` | 求解服务凭据 |

---

## 开发说明

- 动作 id：`7c2a9e41b6d34f08a5e1c97d3b0f4a26`；协议：`moni-action-v2`；导出：`solve`
- 求解协议：`moni-captcha-v1`（请求）/ `moni-captcha-answer-v1`（应答），
  见 `RustMoni/docs/CAPTCHA_ACTION_PLAN_2026-11-26.md`
- 内部链路：

```
调用者（RPA 流程 captcha.auto / 外部程序）传入参数
  └─ 代截：capture.source=moni 时由 Moni 截取 crop 区域（caller 则用调用方资产）
       └─ POST 求解服务（image_b64 + type_hint + ticket）
            ├─ 4xx → A419（透传原因，不误报不可达）
            ├─ 5xx / 网络失败 → A413（按 max_retries 重试）
            └─ 200 → 校验应答（schema / 坐标 / 置信度 < 0.80 → A421）
                 └─ 解析 plan（click / type / submit…，≤ 32 步）→ ctx.input.execute
                      └─ ctx.captcha.verify 复核（humanize 拟人化输入）
```

### 安装（开发）

把本仓库目录作为动作包导入 Moni（`action.json` 在仓库根目录），或把 `action.json` / `main.lua` /
`locales/` 放进数据目录 `actions/installed/7c2a9e41b6d34f08a5e1c97d3b0f4a26/<版本>/` 后重启扫描。

### 测试

- 动作包校验：`node --test`
- 沙箱 E2E：`cargo test --manifest-path harness/Cargo.toml`

沙箱 E2E 经 RustMoni 宿主的公开测试设施（`moni-actions` 的 `MockHost` / `ActionRuntime`）跑真实
`main.lua`，覆盖四条链路：端到端成功、低置信度拒绝（A421）、求解被拒（A419）、求解不可达（A413）。
harness 以相对路径依赖 RustMoni，约定本仓与 RustMoni **同级检出**（`../RustMoni`）。

### 目录

- `action.json` / `main.lua` / `locales/` — 动作包本体（打包分享即以此为准）
- `tests/` — `node --test` 清单测试
- `harness/` — Rust 沙箱 E2E 测试夹具（仅开发用；`target/` 打包时自动排除）

## License

MIT
