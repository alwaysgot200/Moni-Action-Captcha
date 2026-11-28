# Moni-Action-Captcha

Moni 的打码（Captcha）动作：**框选验证码区域 → 本地求解器求解 → 注入答案 / 执行点击计划 → 复核**。
独立维护的动作包（`moni-action-v2`），从市场安装或把本仓库目录导入 Moni 即可用；
RPA 流程的 `captcha.auto` 步骤就是调用本动作的 `solve` 导出，动作是打码能力的唯一实现。

- 动作 id：`7c2a9e41b6d34f08a5e1c97d3b0f4a26`
- 导出：`solve` —— `ctx.actions.call("7c2a9e41b6d34f08a5e1c97d3b0f4a26.solve", params)`
- 求解协议：`moni-captcha-v1`（请求）/ `moni-captcha-answer-v1`（应答），见
  `RustMoni/docs/CAPTCHA_ACTION_PLAN_2026-11-26.md`

## 工作流程

```
调用者（RPA 流程 captcha.auto / 手动运行）传入 CaptchaSolveParams
  └─ 代截：capture.source=moni 时由 Moni 截取 crop 区域（caller 则直接用调用者资产）
       └─ POST 求解器（moni-captcha-v1：image_b64 + type_hint + ticket）
            ├─ 4xx → A419_CAPTCHA_SOLVE_FAILED（透传原因，不误报不可达）
            ├─ 5xx / 网络失败 → A413_HTTP_FAILED（按 max_retries 重试）
            └─ 200 → 校验应答（schema / 坐标 / 置信度，置信度 < 0.80 → A421）
                 └─ 解析 plan（click / type / submit…，≤ 32 步）→ ctx.input.execute 执行
                      └─ ctx.captcha.verify 复核（humanize 拟人化输入）
```

## 安装动作

把本仓库目录作为动作包导入 Moni（`action.json` 在仓库根目录），或把 `action.json`/`main.lua`/
`locales/` 放进数据目录 `actions/installed/7c2a9e41b6d34f08a5e1c97d3b0f4a26/<版本>/` 后重启扫描。

## 权限

| 权限 | 用途 |
|---|---|
| `screen.capture` | 代截验证码区域 |
| `window.read` | 读取目标窗口做坐标换算 |
| `input.inject` | 键鼠注入（type / paste / click / submit） |
| `asset` | 裁剪图工件存取 |
| `net.fetch` | 调用本地求解器 |
| `notify` | 结果通知 |
| `store` | 会话 / 重试状态 |
| `secret` | 求解器凭据 |

## 选项

| 选项 | 说明 |
|---|---|
| `type_hint` | 验证码类型提示：auto / text / slider / click_text / click_semantic / rotate |
| `solver_base` | 求解器基址 |
| `crop_w` / `crop_h` | 代截裁剪尺寸（8–4096，默认 360×200） |
| `humanize` | 拟人化输入程度：low / normal / high |
| `max_retries` | 求解重试次数（0–3，默认 2） |
| `typing_mode` | 输入方式：type / paste |
| `submit_mode` | 提交方式：auto / enter / none |

## 测试

- 动作包校验：`node --test`
- 沙箱 E2E：`cargo test --manifest-path harness/Cargo.toml`

沙箱 E2E 经 RustMoni 宿主的公开测试设施（`moni-actions` 的 `MockHost` / `ActionRuntime`）跑真实
`main.lua`，覆盖四条链路：端到端成功、低置信度拒绝（A421）、求解被拒（A419）、求解不可达（A413）。
harness 以相对路径依赖 RustMoni，约定本仓与 RustMoni **同级检出**（`../RustMoni`）。

## 目录

- `action.json` / `main.lua` / `locales/` — 动作包本体（打包分享即以此为准）
- `tests/` — `node --test` 清单测试
- `harness/` — Rust 沙箱 E2E 测试夹具（仅开发用；`target/` 打包时自动排除）

## License

MIT
