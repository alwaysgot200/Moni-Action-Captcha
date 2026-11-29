-- moni-captcha / main.lua（0.2.0）
-- 调用者驱动三段式（CAPTCHA_CALLER_DRIVEN_PLAN §10.1 C1 / §10.5 WP-D）：
-- 定位（marker 优先）→ 代截 → 代调求解服务 → 按 plan 交宿主 RPA 执行 → 复核。
-- 铁律 6/15.4：外部数据（求解响应、plan、params）一律校验后使用，禁止盲信、禁止猜坐标。

local SCHEMA = "moni-captcha-v1"
local CONFIDENCE_THRESHOLD = 0.80
local MAX_PLAN_STEPS = 32
local DEFAULT_DEADLINE_MS = 15000
-- 单次注入预算上限（宿主 `ctx.rpa.act` opts.timeout_ms 的硬上限）。
local STEP_BUDGET_MAX_MS = 15000
local DEFAULT_MARKER_COLOR = "#FF00FF"

-- 求解器支持的题型（rotate 求解器尚未支持，按 A420 明确拒绝，不假装能解）。
local SUPPORTED_TYPES = {
  auto = true,
  text = true,
  slider = true,
  click_text = true,
  click_semantic = true,
}

-- 结构化失败：返回 { ok=false, code, message, detail } 供调用方读取。
local function fail(code, message, detail)
  return { ok = false, code = code, message = message, detail = detail }
end

-- 整数夹取：外部 params 可绕过 options schema（manifest 的 min/max 只约束 options）。
local function clamp_int(value, lo, hi, default)
  local n = tonumber(value)
  if n == nil then
    return default
  end
  n = math.floor(n)
  if n < lo then
    return lo
  end
  if n > hi then
    return hi
  end
  return n
end

-- 数值夹取（confidence_min 下限不可降：<0.80 按 0.80，上限 1.0）。
local function clamp_number(value, lo, hi, default)
  local n = tonumber(value)
  if n == nil then
    return default
  end
  if n < lo then
    return lo
  end
  if n > hi then
    return hi
  end
  return n
end

-- 安全解析网关错误体（ctx.json.decode 失败会抛结构化错误，必须 pcall 兜住）。
local function try_decode(ctx, body)
  if type(body) ~= "string" or body == "" then
    return nil
  end
  local ok, value = pcall(ctx.json.decode, body)
  if ok then
    return value
  end
  return nil
end

local function is_number(value)
  return type(value) == "number" and value == value and value ~= math.huge and value ~= -math.huge
end

-- 端到端预算：`ctx.cancelled()`（宿主取消）与 `deadline_ms`（调用者预算）任一命中即取消。
local function expired(ctx, deadline_at)
  if ctx.cancelled() then
    return true
  end
  local now = ctx.time.now_ms()
  return type(now) == "number" and now >= deadline_at
end

-- `submit` 允许字符串（C1）与 `{kind=...}`（设计器 codegen）两种写法。
local function submit_kind_of(value)
  if type(value) == "string" then
    return value
  end
  if type(value) == "table" then
    return value.kind
  end
  return nil
end

-- 从 params（CaptchaSolveParams）与 options 合成运行配置；params 优先，options 兜底。
local function resolve_config(ctx, p)
  p = p or {}
  local o = ctx.options or {}
  local solver = p.solver or {}
  local capture = p.capture or {}
  local crop = capture.crop or {}
  local anchor = p.anchor or p.marker
  return {
    session_id = p.session_id or ctx.run_id,
    deadline_ms = clamp_int(
      p.deadline_ms or o.deadline_ms,
      1000,
      120000,
      DEFAULT_DEADLINE_MS
    ),
    solver_mode = solver.mode or o.solver_mode or "gateway",
    solver_base = solver.base_url or o.solver_base,
    solver_ticket = solver.ticket,
    type_hint = solver.type_hint or p.type_hint or o.type_hint or "auto",
    solver_options = solver.options or p.solver_options or {},
    source = capture.source or "moni",
    caller_asset = capture.asset,
    image_w = capture.image_w,
    image_h = capture.image_h,
    crop_w = clamp_int(crop.w or o.crop_w, 8, 4096, 360),
    crop_h = clamp_int(crop.h or o.crop_h, 8, 4096, 200),
    origin_x = tonumber(capture.x),
    origin_y = tonumber(capture.y),
    anchor = type(anchor) == "table" and anchor or nil,
    window = type(p.window) == "table" and p.window or nil,
    rect_css = p.rect_css,
    dpr = tonumber(p.dpr) or 1.0,
    input_rect = type(p.input_rect) == "table" and p.input_rect or nil,
    guard = type(p.guard) == "table" and p.guard or nil,
    humanize = (o.humanize ~= "off"),
    typing_mode = (o.typing_mode == "paste") and "paste" or "keys",
    max_retries = clamp_int(o.max_retries, 0, 3, 2),
    submit_kind = submit_kind_of(p.submit) or o.submit_mode or "auto",
    confidence_min = clamp_number(p.confidence_min, CONFIDENCE_THRESHOLD, 1.0, CONFIDENCE_THRESHOLD),
  }
end

local function join_url(base, path)
  if type(base) ~= "string" then
    return nil
  end
  local trimmed = base:gsub("%s", ""):gsub("/+$", "")
  if trimmed == "" then
    return nil
  end
  if trimmed:sub(-#path) == path then
    return trimmed
  end
  return trimmed .. path
end

-- 求解端点候选（D-4）：显式 base_url → 用户配置的 solver_endpoints（按模式）→ options.solver_base。
local function endpoint_candidates(ctx, cfg)
  local out, seen = {}, {}
  local function push(base, mode)
    local path = (mode == "direct") and "/v1/captcha/solve" or "/captcha/solve"
    local url = join_url(base, path)
    if url and not seen[url] then
      seen[url] = true
      out[#out + 1] = url
    end
  end
  push(cfg.solver_base, cfg.solver_mode)
  local rows = ctx.options and ctx.options.solver_endpoints
  if type(rows) == "table" then
    for _, row in ipairs(rows) do
      if type(row) == "table" then
        local mode = row.mode or "gateway"
        if mode == cfg.solver_mode then
          push(row.url, mode)
        end
      end
    end
  end
  return out
end

-- 取票（D-3）：显式 ticket → 宿主登录票据（只认内置服务地址）→ secret 里的 API Key。
local function acquire_credentials(ctx, cfg)
  if type(cfg.solver_ticket) == "string" and cfg.solver_ticket ~= "" then
    return { ticket = cfg.solver_ticket, base_url = nil }
  end
  local ok, value = pcall(ctx.cloud.captcha_ticket, {})
  if ok and type(value) == "table"
      and type(value.ticket) == "string" and value.ticket ~= "" then
    return { ticket = value.ticket, base_url = value.base_url }
  end
  ctx.log("warn", "captcha.ticket.unavailable")
  local ok_key, key = pcall(ctx.secret.get, "api_key")
  if ok_key and type(key) == "string" and key ~= "" then
    return { ticket = "", api_key = key }
  end
  return { ticket = "" }
end

-- 定位 + 代截（D-1/D-2）：
-- ① caller 直传资产 → ② marker 锚定（唯一可信原点）→ ③ 显式绝对坐标（旧调用）→ 否则 A446。
local function acquire_capture(ctx, cfg)
  if cfg.source == "caller" then
    if type(cfg.caller_asset) ~= "string" or cfg.caller_asset == "" then
      return nil, fail("A425_ACTION_INPUT_INVALID", ctx.t("error.caller_asset"))
    end
    local w = tonumber(cfg.image_w) or cfg.crop_w
    local h = tonumber(cfg.image_h) or cfg.crop_h
    return {
      asset = cfg.caller_asset,
      w = w,
      h = h,
      rect = { x = cfg.origin_x or 0, y = cfg.origin_y or 0, w = w, h = h },
      stage = "capture",
    }
  end
  if cfg.anchor then
    local request = {
      marker = {
        kind = cfg.anchor.kind or "outline",
        color = cfg.anchor.color or DEFAULT_MARKER_COLOR,
        tolerance = cfg.anchor.tolerance,
      },
    }
    if cfg.window then
      request.window = {
        title = cfg.window.title,
        process = cfg.window.process,
        handle = cfg.window.handle,
      }
    end
    if cfg.anchor.rect then
      request.rect = cfg.anchor.rect
    elseif not cfg.window then
      return nil, fail("A446_CAPTCHA_ANCHOR_FAILED", ctx.t("error.anchor_required"))
    end
    if cfg.rect_css then
      request.rect_css = cfg.rect_css
      request.dpr = cfg.dpr
    end
    local ok, grab = pcall(ctx.capture.anchored, request)
    if not ok then
      -- 宿主错误是 `{code,message,hint,detail}` 表；必须包成 fail 再返回，
      -- 否则运行时会把错误表当成成功返回值（ok 缺失 = 成功）。
      local code = type(grab) == "table" and grab.code or "A446_CAPTCHA_ANCHOR_FAILED"
      local message = type(grab) == "table" and grab.message or tostring(grab)
      return nil, fail(code, message, { stage = "capture" })
    end
    return {
      asset = grab.asset,
      w = grab.rect.w,
      h = grab.rect.h,
      rect = grab.rect,
      origin = grab.origin,
      marker = grab.marker,
      window = grab.window,
      stage = "capture",
    }
  end
  if is_number(cfg.origin_x) and is_number(cfg.origin_y) then
    local grab = ctx.capture.region({
      x = cfg.origin_x,
      y = cfg.origin_y,
      w = cfg.crop_w,
      h = cfg.crop_h,
    })
    local rect = grab.rect or {
      x = cfg.origin_x,
      y = cfg.origin_y,
      w = cfg.crop_w,
      h = cfg.crop_h,
    }
    return { asset = grab.asset, w = rect.w, h = rect.h, rect = rect, stage = "capture" }
  end
  return nil, fail("A446_CAPTCHA_ANCHOR_FAILED", ctx.t("error.anchor_required"))
end

-- plan 坐标（裁剪图）→ 屏幕物理坐标（D-10：slider 同步换算成 drag）。
local function to_screen(step, capture)
  local s = {}
  for k, v in pairs(step) do
    s[k] = v
  end
  local ox = tonumber(capture.rect.x) or 0
  local oy = tonumber(capture.rect.y) or 0
  if s.op == "click" or s.op == "submit" then
    s.x = (tonumber(s.x) or 0) + ox
    s.y = (tonumber(s.y) or 0) + oy
  elseif s.op == "drag" then
    s.from_x = (tonumber(s.from_x) or 0) + ox
    s.from_y = (tonumber(s.from_y) or 0) + oy
    s.to_x = (tonumber(s.to_x) or 0) + ox
    s.to_y = (tonumber(s.to_y) or 0) + oy
  elseif s.op == "slider" then
    local start_x = tonumber(s.start_x) or 0
    local dx = tonumber(s.dx) or 0
    local y = tonumber(s.y) or math.floor((tonumber(capture.h) or 0) / 2)
    s = {
      op = "drag",
      from_x = start_x + ox,
      from_y = y + oy,
      to_x = start_x + dx + ox,
      to_y = y + oy,
      duration_ms = clamp_int(s.duration_ms, 100, 3000, 600),
    }
  end
  return s
end

-- 按 op 校验必填字段与类型（D-19）；畸形 plan 一律 A419 detail.reason=bad_plan。
local function validate_step(step)
  if type(step) ~= "table" then
    return "bad_plan"
  end
  local op = step.op
  if op == "click" or op == "submit" then
    if not is_number(step.x) or not is_number(step.y) then
      return "bad_plan"
    end
  elseif op == "drag" then
    if not is_number(step.from_x) or not is_number(step.from_y)
        or not is_number(step.to_x) or not is_number(step.to_y) then
      return "bad_plan"
    end
  elseif op == "slider" then
    if not is_number(step.start_x) or not is_number(step.dx) then
      return "bad_plan"
    end
  elseif op == "type" then
    if type(step.text) ~= "string" or step.text == "" then
      return "bad_plan"
    end
  elseif op == "key" then
    if type(step.key) ~= "string" or step.key == "" then
      return "bad_plan"
    end
  elseif op == "move" then
    if not is_number(step.x) or not is_number(step.y) then
      return "bad_plan"
    end
  else
    return "bad_plan"
  end
  return nil
end

-- 校验求解器响应（镜像 moni-core captcha.rs::validate_response）。
-- 文本型答案允许空 plan：由动作合成「输入文本」步骤。
local function validate(resp, min_confidence)
  if type(resp) ~= "table" then
    return "bad_response"
  end
  local confidence = tonumber(resp.confidence) or 0
  if confidence < (min_confidence or CONFIDENCE_THRESHOLD) then
    return "low_confidence"
  end
  if type(resp.plan) ~= "table" or #resp.plan == 0 then
    local answer = resp.answer
    if type(answer) == "table" and type(answer.text) == "string" and answer.text ~= "" then
      return nil
    end
    return "empty_plan"
  end
  if #resp.plan > MAX_PLAN_STEPS then
    return "too_many_steps"
  end
  for _, step in ipairs(resp.plan) do
    local reason = validate_step(step)
    if reason then
      return reason
    end
  end
  return nil
end

-- 调一次求解端点；返回 (body, nil) 或 (nil, fail_table)。
local function call_solver(ctx, cfg, creds, url, request, deadline_at)
  if expired(ctx, deadline_at) then
    return nil, fail("A502_CANCELLED", ctx.t("error.cancelled"), { reason = "deadline" })
  end
  local headers = { ["content-type"] = "application/json" }
  -- D-17：只有真有票据才加 Authorization，禁止发 `Bearer `（空票会被网关判为无效 key）。
  if type(creds.ticket) == "string" and creds.ticket ~= "" then
    headers["authorization"] = "Bearer " .. creds.ticket
  elseif type(creds.api_key) == "string" and creds.api_key ~= "" then
    headers["x-api-key"] = creds.api_key
  end
  local ok, res = pcall(ctx.http.request, {
    method = "POST",
    url = url,
    headers = headers,
    json = request,
    timeout_ms = 8000,
    max_bytes = 1048576,
  })
  if not ok then
    return nil, fail("A413_HTTP_FAILED", ctx.t("error.solver"), { url = url })
  end
  if type(res) ~= "table" or type(res.status) ~= "number" then
    return nil, fail("A413_HTTP_FAILED", ctx.t("error.solver"), { url = url })
  end
  if res.status >= 500 then
    return nil, fail("A413_HTTP_FAILED", ctx.t("error.solver"), { url = url, status = res.status })
  end
  if res.status >= 400 then
    -- 4xx = 请求被拒（票失效 401 / 积分不足 402 / 无文字 422）：透传网关原因，按求解失败返回。
    local message = ctx.t("error.unsolved")
    local solver_code = nil
    local body4 = try_decode(ctx, res.body)
    if type(body4) == "table" then
      local text = body4.message or body4.msg
      if type(text) == "string" and text ~= "" then
        message = text
      end
      if is_number(body4.code) then
        solver_code = body4.code
      end
    end
    return nil, fail("A419_CAPTCHA_SOLVE_FAILED", message, {
      reason = "solver_rejected",
      status = res.status,
      solver_code = solver_code,
    })
  end
  local body = try_decode(ctx, res.body)
  if type(body) ~= "table" then
    return nil, fail("A419_CAPTCHA_SOLVE_FAILED", ctx.t("error.unsolved"), { reason = "bad_response" })
  end
  -- SaaS 网关有全局响应信封 {code,msg,data}，求解响应在 data 里；直连无信封。
  if body.plan == nil and type(body.data) == "table" then
    body = body.data
  end
  return body, nil
end

-- plan → 宿主 RPA 步骤：保持 op 名（宿主同时认 op/type），slider 已换算。
local function to_rpa_steps(steps)
  local out = {}
  for index, step in ipairs(steps) do
    out[index] = step
  end
  return out
end

-- 执行计划（D-5/D-6）：人化与目标守卫都由宿主 `ctx.rpa.act` 负责。
local function execute_steps(ctx, steps, cfg, deadline_at)
  if expired(ctx, deadline_at) then
    return nil, fail("A502_CANCELLED", ctx.t("error.cancelled"), { reason = "deadline" })
  end
  local plan = steps
  -- D-9：给了输入框矩形就先点它，否则由调用者保证输入框已聚焦。
  if cfg.input_rect then
    local rect = cfg.input_rect
    local click = {
      op = "click",
      x = (tonumber(rect.x) or 0) + math.floor((tonumber(rect.w) or 0) / 2),
      y = (tonumber(rect.y) or 0) + math.floor((tonumber(rect.h) or 0) / 2),
    }
    plan = { click }
    for _, step in ipairs(steps) do
      plan[#plan + 1] = step
    end
  end
  local rpa_steps = to_rpa_steps(plan)
  local opts = {
    humanize = cfg.humanize == true,
    typing_mode = cfg.typing_mode,
    timeout_ms = clamp_int(deadline_at - ctx.time.now_ms(), 1, STEP_BUDGET_MAX_MS, 1),
  }
  -- D-6：守卫默认取锚定窗口的 title/process——截图后到注入前换窗就是漂移（A422），
  -- 不能让点击落到别的窗口上。
  if cfg.guard then
    opts.guard = cfg.guard
  elseif cfg.window and (cfg.window.title or cfg.window.process) then
    opts.guard = { title = cfg.window.title, process = cfg.window.process }
  end
  local ok, result
  -- C5：`ctx.rpa.act` 是键鼠注入的唯一归属；旧宿主（0.1.x）退回兼容别名。
  if type(ctx.rpa) == "table" and ctx.rpa.act then
    ok, result = pcall(ctx.rpa.act, { steps = rpa_steps, opts = opts })
  else
    ok, result = pcall(ctx.input.execute, {
      steps = rpa_steps,
      humanize = opts.humanize,
      typing_mode = opts.typing_mode,
    })
  end
  if not ok then
    local code = type(result) == "table" and result.code or "A433_STEP_FAILED"
    local message = type(result) == "table" and result.message or tostring(result)
    return nil, fail(code, message, { stage = "execute" })
  end
  return (result and result.done) or #rpa_steps
end

-- 复核（D-20）：只比像素差（区域是否变化），不承诺语义成功；语义复核由调用者做 DOM 回执。
local function verify_after(ctx, capture, before_asset, only_type, deadline_at)
  if expired(ctx, deadline_at) then
    return false
  end
  ctx.sleep(300)
  local after = ctx.capture.region({
    x = capture.rect.x or 0,
    y = capture.rect.y or 0,
    w = capture.w,
    h = capture.h,
  })
  local threshold = only_type and 0.08 or 0.15
  local verify = ctx.captcha.verify({
    before = before_asset,
    after = after.asset,
    threshold = threshold,
  })
  return verify and verify.matched or false
end

-- 公共核心：p 为 CaptchaSolveParams（run 走 ctx.params，导出走调用方 params）。
local function solve_with(ctx, p)
  local cfg = resolve_config(ctx, p)
  local deadline_at = ctx.time.now_ms() + cfg.deadline_ms

  if not SUPPORTED_TYPES[cfg.type_hint] then
    -- D-8/D-11：不做分类器，失败显式回 A420。
    return fail("A420_CAPTCHA_TYPE_UNSUPPORTED", ctx.t("error.type_unsupported"), {
      type_hint = cfg.type_hint,
      stage = "prepare",
    })
  end

  local creds = acquire_credentials(ctx, cfg)
  local endpoints = endpoint_candidates(ctx, cfg)
  -- 票据带来的 base_url 作为最后一个候选（D-3）：用户没配地址时也能跑通。
  if type(creds.base_url) == "string" and creds.base_url ~= "" then
    local wanted = (cfg.solver_mode == "direct") and "/v1/captcha/solve" or "/captcha/solve"
    local url = join_url(creds.base_url, wanted)
    local seen = false
    for _, existing in ipairs(endpoints) do
      if existing == url then
        seen = true
      end
    end
    if url and not seen then
      endpoints[#endpoints + 1] = url
    end
  end
  if #endpoints == 0 then
    return fail("A413_HTTP_FAILED", ctx.t("error.solver"), { reason = "no_endpoint", stage = "solve" })
  end

  -- 代截只做一次：定位失配重截会让 plan 与图不一致。
  local capture, capture_error = acquire_capture(ctx, cfg)
  if not capture then
    return capture_error
  end
  ctx.progress(0.2, "capture")

  local attempt = 0
  while true do
    if expired(ctx, deadline_at) then
      return fail("A502_CANCELLED", ctx.t("error.cancelled"), { reason = "deadline", stage = "solve" })
    end

    local request_id = ctx.run_id .. "-" .. tostring(attempt)
    local image = ctx.asset.base64(capture.asset)
    local request = {
      schema = SCHEMA,
      request_id = request_id,
      type_hint = cfg.type_hint,
      image_b64 = image.base64,
      image_w = capture.w,
      image_h = capture.h,
    }
    if type(creds.ticket) == "string" and creds.ticket ~= "" then
      request.ticket = creds.ticket
    end
    -- 题型特定参数（slider 起点等）透传求解器；空表不发，避免编码成数组。
    if type(cfg.solver_options) == "table" and next(cfg.solver_options) ~= nil then
      request.options = cfg.solver_options
    end

    -- 依次尝试候选端点：只有「不可达/5xx」才换下一个，4xx 是明确拒绝（不换）。
    local body, solver_error = nil, nil
    for _, url in ipairs(endpoints) do
      body, solver_error = call_solver(ctx, cfg, creds, url, request, deadline_at)
      if body then
        break
      end
      if solver_error and solver_error.code ~= "A413_HTTP_FAILED" then
        return solver_error
      end
    end
    if not body then
      return solver_error or fail("A413_HTTP_FAILED", ctx.t("error.solver"), { stage = "solve" })
    end
    ctx.progress(0.5, "solve")

    -- 防陈旧：求解器必须回显 capture/request 绑定（有则校验）。
    if body.request_id and body.request_id ~= request_id then
      return fail("A422_STALE_CAPTURE", ctx.t("error.stale_capture"), { stage = "solve" })
    end

    local reason = validate(body, cfg.confidence_min)
    if reason == "low_confidence" then
      return fail("A421_CAPTCHA_LOW_CONFIDENCE", ctx.t("error.unsolved"), {
        reason = reason,
        stage = "solve",
      })
    elseif reason == "bad_plan" then
      return fail("A419_CAPTCHA_SOLVE_FAILED", ctx.t("error.bad_plan"), {
        reason = reason,
        stage = "solve",
      })
    elseif reason then
      return fail("A419_CAPTCHA_SOLVE_FAILED", ctx.t("error.unsolved"), {
        reason = reason,
        stage = "solve",
      })
    end

    -- plan 坐标（裁剪图）→ 屏幕物理坐标。
    local steps = {}
    for index = 1, #(body.plan or {}) do
      steps[index] = to_screen(body.plan[index], capture)
    end

    -- 文本型答案：求解器按设计返回空 plan，由动作合成「输入文本」步骤。
    if #steps == 0 and type(body.answer) == "table"
        and type(body.answer.text) == "string" and body.answer.text ~= "" then
      steps[1] = { op = "type", text = body.answer.text }
    end

    -- 提交策略：none 剔除 submit 步；enter 追加回车；auto 保留 plan 自带 submit。
    if cfg.submit_kind == "none" then
      local filtered = {}
      for index = 1, #steps do
        if steps[index].op ~= "submit" then
          filtered[#filtered + 1] = steps[index]
        end
      end
      steps = filtered
    elseif cfg.submit_kind == "enter" then
      steps[#steps + 1] = { op = "key", key = "enter" }
    end

    -- 执行（人化 OS 输入 + 目标守卫由宿主负责）。
    local steps_done, execute_error = execute_steps(ctx, steps, cfg, deadline_at)
    if not steps_done then
      return execute_error
    end
    ctx.progress(0.8, "execute")

    -- 复核：纯输入类改动面积小，用更低阈值；caller 直传图没有可复核的屏幕区域。
    local only_type = true
    for _, step in ipairs(steps) do
      if step.op ~= "type" then
        only_type = false
      end
    end
    local verified = false
    if cfg.source ~= "caller" then
      verified = verify_after(ctx, capture, capture.asset, only_type, deadline_at)
    end
    ctx.progress(1.0, "verify")

    if verified or cfg.source == "caller" then
      return {
        ok = true,
        submitted = cfg.submit_kind ~= "none",
        steps_done = steps_done,
        solver_request_id = request_id,
        answer = body.answer,
        confidence = body.confidence,
        plan = steps,
        origin = capture.origin,
        marker = capture.marker,
        verified = verified,
        stage = "done",
      }
    end

    -- 未通过：一次性 ticket 只够一次求解，再试只会撞「票已消费」的 401；
    -- 无票（direct/API Key）按 D-14 最多重试 1 次。
    if type(creds.ticket) == "string" and creds.ticket ~= "" then
      return fail("A419_CAPTCHA_SOLVE_FAILED", ctx.t("error.verify"), {
        reason = "verify_mismatch",
        stage = "verify",
      })
    end
    attempt = attempt + 1
    if attempt > math.min(cfg.max_retries, 1) then
      return fail("A419_CAPTCHA_SOLVE_FAILED", ctx.t("error.verify"), {
        reason = "verify_mismatch",
        stage = "verify",
      })
    end
    ctx.log("warn", "captcha.verify.retry", { attempt = attempt })
    ctx.sleep(200)
  end
end

function run(ctx)
  return solve_with(ctx, ctx.params or {})
end

-- manifest exports.solve：跨动作导出入口，签名为 fn(ctx, params)。
function solve(ctx, params)
  return solve_with(ctx, params or {})
end
