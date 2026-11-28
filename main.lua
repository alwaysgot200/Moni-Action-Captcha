-- moni-captcha / main.lua
-- 打码动作主流程（CAPTCHA_ACTION_PLAN §8.3）：代截 → 代调求解器 → 解析 plan → 逐执行 → 校验。
-- 调用者只传参数并观察 DOM；Moni 负责截图、求解、坐标换算与 OS 级输入。
-- 铁律 6：外部数据（求解器响应）一律校验后使用，禁止盲目信任。

local SCHEMA = "moni-captcha-v1"
local CONFIDENCE_THRESHOLD = 0.80
local MAX_PLAN_STEPS = 32

-- 结构化失败：返回 { ok=false, code, message } 供调用方读取（与 ps 系动作一致）。
local function fail(code, message)
  return { ok = false, code = code, message = message }
end

-- 整数夹取：外部 params 可绕过 options schema（manifest 的 min/max 只约束 options），
-- 截图尺寸在入口统一钳制，防超大裁剪请求。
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

-- 从 params（CaptchaSolveParams）与 options 合成运行配置；params 优先，options 兜底。
local function resolve_config(ctx, p)
  p = p or {}
  local o = ctx.options or {}
  local solver = p.solver or {}
  local capture = p.capture or {}
  local crop = capture.crop or {}
  local submit = p.submit or {}
  return {
    session_id = p.session_id or ctx.run_id,
    base_url = solver.base_url or o.solver_base or "https://solver.example.test",
    ticket = solver.ticket or "",
    type_hint = solver.type_hint or o.type_hint or "auto",
    solver_options = solver.options or {},
    source = capture.source or "moni",
    caller_asset = capture.asset,
    image_w = capture.image_w,
    image_h = capture.image_h,
    crop_w = clamp_int(crop.w or o.crop_w or 360, 8, 4096, 360),
    crop_h = clamp_int(crop.h or o.crop_h or 200, 8, 4096, 200),
    origin_x = capture.x or 0,
    origin_y = capture.y or 0,
    humanize = o.humanize or "normal",
    typing_mode = o.typing_mode or "type",
    max_retries = o.max_retries or 2,
    submit_mode = submit.kind or o.submit_mode or "auto",
    confidence_min = clamp_number(p.confidence_min, CONFIDENCE_THRESHOLD, 1.0, CONFIDENCE_THRESHOLD),
  }
end

-- 6.3 代截：capture.source=moni 时由 Moni 截取裁剪图；caller 时直接用调用者上传的资产。
local function acquire_capture(ctx, cfg)
  if cfg.source == "caller" and cfg.caller_asset then
    return {
      asset = cfg.caller_asset,
      w = cfg.image_w or cfg.crop_w,
      h = cfg.image_h or cfg.crop_h,
      rect = { x = cfg.origin_x, y = cfg.origin_y, w = cfg.image_w or cfg.crop_w, h = cfg.image_h or cfg.crop_h },
    }
  end
  local grab = ctx.capture.region({
    x = cfg.origin_x,
    y = cfg.origin_y,
    w = cfg.crop_w,
    h = cfg.crop_h,
  })
  local rect = grab.rect or { x = cfg.origin_x, y = cfg.origin_y, w = cfg.crop_w, h = cfg.crop_h }
  return { asset = grab.asset, w = rect.w, h = rect.h, rect = rect }
end

-- 把求解器返回的 plan（裁剪图坐标）换算成屏幕物理坐标：加上裁剪图原点。
local function to_screen(step, ox, oy)
  local s = {}
  for k, v in pairs(step) do
    s[k] = v
  end
  if s.op == "click" or s.op == "submit" then
    s.x = (s.x or 0) + ox
    s.y = (s.y or 0) + oy
  elseif s.op == "drag" then
    s.from_x = (s.from_x or 0) + ox
    s.from_y = (s.from_y or 0) + oy
    s.to_x = (s.to_x or 0) + ox
    s.to_y = (s.to_y or 0) + oy
  end
  return s
end

-- 校验求解器响应（镜像 moni-core captcha.rs::validate_response）。
-- 文本型答案允许空 plan：由动作合成「输入文本」步骤（6.5）。
-- min_confidence 为调用方置信度下限（已夹取 ≥ CONFIDENCE_THRESHOLD）。
local function validate(resp, min_confidence)
  if type(resp) ~= "table" then
    return "bad_response"
  end
  local confidence = resp.confidence or 0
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
  return nil
end

-- 公共核心：p 为 CaptchaSolveParams（run 走 ctx.params，导出走调用方 params）。
local function solve_with(ctx, p)
  local cfg = resolve_config(ctx, p)
  local attempt = 0

  while true do
    if ctx.cancelled() then
      return fail("A502_CANCELLED", ctx.t("error.cancelled"))
    end

    -- 6.3 代截。
    local capture = acquire_capture(ctx, cfg)

    -- 6.4 代调求解器（ticket 鉴权，唯一求解路径）。
    local image = ctx.asset.base64(capture.asset)
    local request_id = ctx.run_id .. "-" .. tostring(attempt)
    local req = {
      schema = SCHEMA,
      request_id = request_id,
      ticket = cfg.ticket,
      type_hint = cfg.type_hint,
      image_b64 = image.base64,
      image_w = capture.w,
      image_h = capture.h,
    }
    -- 题型特定参数（slider 起点等）透传求解器；空表不发，避免编码成数组。
    if next(cfg.solver_options) ~= nil then
      req.options = cfg.solver_options
    end
    local res = ctx.http.request({
      method = "POST",
      url = cfg.base_url .. "/v1/captcha/solve",
      headers = {
        ["content-type"] = "application/json",
        ["authorization"] = "Bearer " .. cfg.ticket,
      },
      json = req,
      timeout_ms = 8000,
      max_bytes = 1048576,
    })

    -- 错误分流（不能把「被拒绝」冒充「不可达」，否则积分不足/票失效/无文字
    -- 都会被误报成"求解服务不可达，请重试"并诱导无效重试）。
    if type(res) ~= "table" or type(res.status) ~= "number" then
      return fail("A413_HTTP_FAILED", ctx.t("error.solver"))
    end
    if res.status >= 500 then
      -- 网关/求解器不可用或内部错：可重试
      return fail("A413_HTTP_FAILED", ctx.t("error.solver"))
    end
    if res.status >= 400 then
      -- 4xx = 请求被拒（票失效 401 / 积分不足 402 / 无文字 422 等）：
      -- 透传网关给出的具体原因，按求解失败返回。
      local msg = ctx.t("error.unsolved")
      local body4 = try_decode(ctx, res.body)
      if type(body4) == "table" then
        local m = body4.message or body4.msg
        if type(m) == "string" and m ~= "" then
          msg = m
        end
      end
      return fail("A419_CAPTCHA_SOLVE_FAILED", msg)
    end

    local body = try_decode(ctx, res.body)
    if type(body) ~= "table" then
      return fail("A419_CAPTCHA_SOLVE_FAILED", ctx.t("error.unsolved"))
    end
    -- SaaS 网关有全局响应信封 {code,msg,data}，求解响应在 data 里；
    -- 直连求解器（moni-captcha-v1）无信封。两种形态都接受。
    if body.plan == nil and type(body.data) == "table" then
      body = body.data
    end

    -- 防陈旧：求解器必须回显 capture/request 绑定（有则校验）。
    if body.request_id and body.request_id ~= request_id then
      return fail("A422_STALE_CAPTURE", ctx.t("error.stale_capture"))
    end

    local reason = validate(body, cfg.confidence_min)
    if reason == "low_confidence" then
      return fail("A421_CAPTCHA_LOW_CONFIDENCE", ctx.t("error.unsolved"))
    elseif reason then
      return fail("A419_CAPTCHA_SOLVE_FAILED", ctx.t("error.unsolved"))
    end

    -- plan 坐标（裁剪图）→ 屏幕物理坐标。
    local ox, oy = capture.rect.x or 0, capture.rect.y or 0
    local steps = {}
    for i = 1, #body.plan do
      steps[i] = to_screen(body.plan[i], ox, oy)
    end

    -- 文本型答案：求解器按设计返回空 plan，由动作合成「输入文本」步骤。
    if #steps == 0 and type(body.answer) == "table"
        and type(body.answer.text) == "string" and body.answer.text ~= "" then
      steps[1] = { op = "type", text = body.answer.text }
    end

    -- 提交策略：none 剔除 submit 步；enter 追加回车；auto 保留 plan 自带 submit。
    if cfg.submit_mode == "none" then
      local filtered = {}
      for i = 1, #steps do
        if steps[i].op ~= "submit" then
          filtered[#filtered + 1] = steps[i]
        end
      end
      steps = filtered
    elseif cfg.submit_mode == "enter" then
      steps[#steps + 1] = { op = "key", key = "enter" }
    end

    -- 6.5 按 plan 执行（人化 OS 输入 + 目标守卫由宿主负责）。
    local executed = ctx.input.execute({
      steps = steps,
      humanize = cfg.humanize,
      typing_mode = cfg.typing_mode,
    })
    local steps_done = (executed and executed.done) or #steps

    -- UI 过渡（滑块回弹、成功横幅展开等）结束后再取样，
    -- 否则差分被动画截在半途、低于阈值（实测横幅展开中只差 14.4%）。
    ctx.sleep(300)

    -- 6.6 执行后校验（像素差/SSIM，只校验不求解）。
    -- 纯输入类计划只改变少量像素（几个字形），沿用 0.15 会把真实成功判失败，
    -- 用更低阈值；拖动/点击类改动面积大，保持 0.15。
    local vthreshold = 0.15
    if #steps == 1 and steps[1].op == "type" then
      vthreshold = 0.08
    end
    local after = ctx.capture.region({
      x = capture.rect.x or 0,
      y = capture.rect.y or 0,
      w = capture.w,
      h = capture.h,
    })
    local verify = ctx.captcha.verify({
      before = capture.asset,
      after = after.asset,
      threshold = vthreshold,
    })
    local matched = verify and verify.matched

    if matched then
      return {
        ok = true,
        submitted = cfg.submit_mode ~= "none",
        steps_done = steps_done,
        solver_request_id = request_id,
        answer = body.answer,
        confidence = body.confidence,
      }
    end

    -- 未通过：重试（可能已刷新），超限失败。
    -- 一次性 ticket 只够一次 solve，再试只会撞「票已消费」的 401，
    -- 直接按校验失败返回；无票（直连求解器）保留重试。
    if cfg.ticket ~= "" then
      return fail("A419_CAPTCHA_SOLVE_FAILED", ctx.t("error.verify"))
    end
    attempt = attempt + 1
    if attempt > cfg.max_retries then
      return fail("A419_CAPTCHA_SOLVE_FAILED", ctx.t("error.verify"))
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
