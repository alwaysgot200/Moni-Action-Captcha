-- moni-captcha / main.lua（0.5.1）
-- 调用者驱动三段式（CAPTCHA_CALLER_DRIVEN_PLAN §10.1 C1 / §10.5 WP-D）：
-- 定位（marker 优先）→ 代截 → 代调求解服务 → 按 plan 交宿主 RPA 执行 → 复核。
-- 铁律 6/15.4：外部数据（求解响应、plan、params）一律校验后使用，禁止盲信、禁止猜坐标。

-- 求解服务接口参数（A13）：路径、请求头、响应信封、状态码/错误码映射集中在这张表。
-- 换服务器只改动作设置（solver_base / solver_endpoints），换协议实现才改这里。
local SOLVER_API = {
  schema = "moni-captcha-v1",
  paths = { gateway = "/captcha/solve", direct = "/v1/captcha/solve" },
  -- SaaS 网关把求解响应包在 data 里；直连（FastAPI）没有信封。
  envelope = { gateway = "data" },
  auth = {
    ticket_header = "authorization",
    ticket_prefix = "Bearer ",
    api_key_header = "x-api-key",
  },
  status = {
    unauthorized = 401,
    rate_limited = 429,
    type_disabled = 420,
    unprocessable = 422,
  },
  code = {
    missing = 101,
    params_invalid = 201,
    type_disabled = 420,
    -- 网关业务码：积分不足（HTTP 200 + {code,msg}，无 data）
    points_insufficient = 8007,
  },
}

local SCHEMA = SOLVER_API.schema
local CONFIDENCE_THRESHOLD = 0.80
local MAX_PLAN_STEPS = 32
local DEFAULT_DEADLINE_MS = 15000
-- 单次注入预算上限（宿主 `ctx.rpa.act` opts.timeout_ms 的硬上限）。
local STEP_BUDGET_MAX_MS = 15000
local DEFAULT_MARKER_COLOR = "#FF00FF"
-- 步间间隔 / 复核等待的上限（与宿主 opts.step_interval_ms 一致）。
local MAX_STEP_INTERVAL_MS = 2000
local MAX_VERIFY_WAIT_MS = 2000
-- 窗口候选上限：外部 params 可绕过 options schema，列表过长会反复截屏拖死 deadline。
local MAX_WINDOW_CANDIDATES = 8
-- 单个窗口提示字段的长度上限（标题/进程名）。
local WINDOW_HINT_MAX = 96
-- 定位重试：marker 未命中多半是窗口还没合成完或页面正在滚动，短暂等待后整链重试一次。
local ANCHOR_RETRIES = 1
local ANCHOR_RETRY_DELAY_MS = 120
-- dpr 合理区间：超出范围按脏数据处理（只让宿主做宽高比校验，不拿它换算坐标）。
local DPR_MIN = 0.25
local DPR_MAX = 8
-- 图内像素 → 屏幕物理像素倍率的合理区间（宿主当前恒为 1.0，缩放截图后仍成立）。
local CAPTURE_SCALE_MIN = 0.1
local CAPTURE_SCALE_MAX = 8
-- caller 直传图只解码文件头来读像素尺寸（3 字节一组 → 4 个 base64 字符）：按组对齐截断
-- 不改变前缀字节，且解码输入必须低于宿主 `ctx.crypto.unbase64` 的 1MiB 单次上限。
local IMAGE_PROBE_GROUPS = 131072

-- 求解器实际支持的题型（rotate / click_semantic 尚未实现，按 A420 明确拒绝，不假装能解）。
local SUPPORTED_TYPES = {
  auto = true,
  text = true,
  slider = true,
  click_text = true,
  click_text_glyph = true,
}

-- `auto` 的试探顺序（A3）：有题面时优先 click_text_glyph（题面字形当模板，不依赖字体库），
-- 无题面时 glyph 也能按题面行字形个数自动切字（不做 OCR），排在文本/滑块之后；
-- 若该题型在网关目录里停用会回 A420，再自动落到 click_text（字体模板）。
local function trial_order(challenge)
  if type(challenge) == "string" and challenge ~= "" then
    return { "click_text_glyph", "click_text", "text", "slider" }
  end
  return { "text", "slider", "click_text_glyph", "click_text" }
end

-- 结构化失败：返回 { ok=false, code, message, detail } 供调用方读取。
local function fail(code, message, detail)
  return { ok = false, code = code, message = message, detail = detail }
end

-- click_text_glyph 的本地置信度下限：与 CT-0004 种子阈值（千分制 450）对齐。
-- 网关已按模型目录阈值判定扣/退（低于阈值退款并回 Charged: 0）；动作这里只做
-- 「别点明显不确定的结果」兜底，不能沿用文本/滑块题的 0.80，否则 0.64 的正解会被误拒。
local GLYPH_CONFIDENCE_MIN = 0.45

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

local function is_size(width, height)
  return is_number(width) and is_number(height) and width > 0 and height > 0
end

-- 窗口提示字段：去空白、限长、拒绝控制字符（宿主按子串匹配，脏字符只会白截一次屏）。
local function clean_hint(value)
  if type(value) ~= "string" then
    return nil
  end
  local text = value:match("^%s*(.-)%s*$")
  if text == "" or #text > WINDOW_HINT_MAX or text:find("%c") then
    return nil
  end
  return text
end

-- 单个窗口候选 → 宿主窗口选择器；三个字段全非法返回 nil。
local function clean_window(value)
  if type(value) ~= "table" then
    return nil
  end
  local handle = tonumber(value.handle)
  local target = {
    title = clean_hint(value.title),
    process = clean_hint(value.process),
    handle = is_number(handle) and math.floor(handle) or nil,
  }
  if not target.title and not target.process and not target.handle then
    return nil
  end
  return target
end

-- 窗口候选（A14）：兼容单对象 `{title,process}` 与 `{candidates:[{title,process},…]}`。
-- 去重后最多 MAX_WINDOW_CANDIDATES 个；空列表 = 只用前台窗口（浏览器差异的兜底）。
local function window_candidates(window)
  if type(window) ~= "table" then
    return {}
  end
  local out, seen = {}, {}
  local function push(item)
    local clean = clean_window(item)
    if not clean or #out >= MAX_WINDOW_CANDIDATES then
      return
    end
    local key = table.concat({
      tostring(clean.title), tostring(clean.process), tostring(clean.handle),
    }, "\0")
    if seen[key] then
      return
    end
    seen[key] = true
    out[#out + 1] = clean
  end
  if type(window.candidates) == "table" then
    for _, item in ipairs(window.candidates) do
      push(item)
    end
  end
  push(window)
  return out
end

-- dpr 只做尺寸交叉校验：NaN / 0 / 离谱值一律丢弃，避免拿脏数据换算坐标。
local function sane_dpr(value)
  local n = tonumber(value)
  if not is_number(n) or n < DPR_MIN or n > DPR_MAX then
    return nil
  end
  return n
end

-- 调用者 CSS 矩形：宽高必须为正；坐标缺失按 0（宿主只用宽高与 dpr 做交叉校验）。
local function clean_rect_css(value)
  if type(value) ~= "table" then
    return nil
  end
  local w, h = tonumber(value.w), tonumber(value.h)
  if not is_size(w, h) then
    return nil
  end
  return { x = tonumber(value.x) or 0, y = tonumber(value.y) or 0, w = w, h = h }
end

-- marker 锚点参数：只保留宿主认识的字段；`inset` 限 0–4（0 = 不内缩，缺省交给宿主）。
local function clean_anchor(value)
  if type(value) ~= "table" then
    return nil
  end
  return {
    kind = type(value.kind) == "string" and value.kind or nil,
    color = value.color,
    tolerance = tonumber(value.tolerance),
    width = tonumber(value.width),
    inset = clamp_int(value.inset, 0, 4, nil),
    rect = type(value.rect) == "table" and value.rect or nil,
  }
end

-- 大端 / 小端定长整数读取（Lua 字符串下标从 1 起）；越界返回 nil。
local function be16(s, i)
  local a, b = s:byte(i, i + 1)
  if not b then
    return nil
  end
  return a * 256 + b
end

local function be32(s, i)
  local a, b, c, d = s:byte(i, i + 3)
  if not d then
    return nil
  end
  return ((a * 256 + b) * 256 + c) * 256 + d
end

local function le16(s, i)
  local a, b = s:byte(i, i + 1)
  if not b then
    return nil
  end
  return a + b * 256
end

local function le24(s, i)
  local a, b, c = s:byte(i, i + 2)
  if not c then
    return nil
  end
  return a + b * 256 + c * 65536
end

local function le32(s, i)
  local high = s:byte(i + 3)
  if not high then
    return nil
  end
  return le24(s, i) + high * 16777216
end

-- JPEG 的 SOF0..SOF15（DHT=C4、JPG=C8、DAC=CC 除外）带尺寸。
local JPEG_SOF = {
  [0xC0] = true, [0xC1] = true, [0xC2] = true, [0xC3] = true,
  [0xC5] = true, [0xC6] = true, [0xC7] = true,
  [0xC9] = true, [0xCA] = true, [0xCB] = true,
  [0xCD] = true, [0xCE] = true, [0xCF] = true,
}

-- 读图像头取像素尺寸（PNG / JPEG / GIF / BMP / WebP，即求解服务接受的全部格式）；认不出返回 nil。
local function probe_image_size(data)
  if type(data) ~= "string" or #data < 24 then
    return nil
  end
  if data:sub(1, 8) == "\137PNG\r\n\26\n" then
    return be32(data, 17), be32(data, 21)
  end
  if data:sub(1, 6) == "GIF87a" or data:sub(1, 6) == "GIF89a" then
    return le16(data, 7), le16(data, 9)
  end
  if data:sub(1, 2) == "BM" then
    if le32(data, 15) == 12 then
      return le16(data, 19), le16(data, 21)
    end
    local height = le32(data, 23)
    if height and height >= 2147483648 then
      height = height - 4294967296
    end
    return le32(data, 19), height and math.abs(height) or nil
  end
  if data:sub(1, 4) == "RIFF" and data:sub(9, 12) == "WEBP" then
    local chunk = data:sub(13, 16)
    if chunk == "VP8X" then
      local width, height = le24(data, 25), le24(data, 28)
      if width and height then
        return width + 1, height + 1
      end
    elseif chunk == "VP8L" then
      local b0, b1, b2, b3 = data:byte(22, 25)
      if b3 then
        return (b0 | ((b1 & 0x3F) << 8)) + 1, ((b1 >> 6) | (b2 << 2) | ((b3 & 0x0F) << 10)) + 1
      end
    elseif chunk == "VP8 " then
      local width, height = le16(data, 27), le16(data, 29)
      if width and height then
        return width % 16384, height % 16384
      end
    end
    return nil
  end
  if data:byte(1) == 0xFF and data:byte(2) == 0xD8 then
    -- 逐段跳过 APPn / COM，SOS 之前必有一段 SOF；走到 SOS 仍没见到就当认不出。
    local pos = 3
    while pos + 1 <= #data do
      if data:byte(pos) ~= 0xFF then
        return nil
      end
      local marker = data:byte(pos + 1)
      if marker == 0xFF then
        pos = pos + 1
      elseif marker == 0x01 or (marker >= 0xD0 and marker <= 0xD8) then
        pos = pos + 2
      elseif marker == 0xD9 then
        return nil
      else
        local length = be16(data, pos + 2)
        if not length or length < 2 then
          return nil
        end
        if JPEG_SOF[marker] then
          local height, width = be16(data, pos + 5), be16(data, pos + 7)
          if is_size(width, height) then
            return width, height
          end
          return nil
        end
        if marker == 0xDA then
          return nil
        end
        pos = pos + 2 + length
      end
    end
  end
  return nil
end

-- caller 直传图没有截屏矩形可对账：只解码文件头取真实像素尺寸；拿不到返回 nil。
local function probe_asset_size(ctx, image)
  if type(image) ~= "table" or type(image.base64) ~= "string" then
    return nil
  end
  if type(ctx.crypto) ~= "table" or not ctx.crypto.unbase64 then
    return nil
  end
  local ok, data = pcall(ctx.crypto.unbase64, image.base64:sub(1, IMAGE_PROBE_GROUPS * 4))
  if not ok or type(data) ~= "string" then
    return nil
  end
  local width, height = probe_image_size(data)
  if not is_size(width, height) then
    return nil
  end
  return width, height
end

local HTTP_DATE_MONTHS = {
  Jan = 1, Feb = 2, Mar = 3, Apr = 4, May = 5, Jun = 6,
  Jul = 7, Aug = 8, Sep = 9, Oct = 10, Nov = 11, Dec = 12,
}

-- 公历日期 → 自 1970-01-01 起的天数（Howard Hinnant `days_from_civil`，沙箱没有 os.time）。
local function days_from_civil(year, month, day)
  local y = year - ((month <= 2) and 1 or 0)
  local era = y // 400
  local yoe = y - era * 400
  local doy = (153 * (month + ((month > 2) and -3 or 9)) + 2) // 5 + day - 1
  local doe = yoe * 365 + yoe // 4 - yoe // 100 + doy
  return era * 146097 + doe - 719468
end

-- `Retry-After` 统一成毫秒：延迟秒数或 IMF-fixdate（`Sun, 06 Nov 1994 08:49:37 GMT`）；
-- 缺失 / 非法 / 已过期分别返回 nil、nil、0。
local function retry_after_ms(headers, now_ms)
  if type(headers) ~= "table" then
    return nil
  end
  local value = headers["retry-after"]
  if type(value) ~= "string" then
    -- 宿主下发的是小写头名；这里兜住大小写混写的宿主。
    for name, raw in pairs(headers) do
      if type(name) == "string" and name:lower() == "retry-after" and type(raw) == "string" then
        value = raw
        break
      end
    end
  end
  if type(value) ~= "string" then
    return nil
  end
  value = value:match("^%s*(.-)%s*$")
  local seconds = tonumber(value)
  if is_number(seconds) and seconds >= 0 then
    return math.floor(seconds * 1000)
  end
  local day, month_name, year, hour, minute, second =
    value:match("^[A-Za-z]+,%s*(%d%d)%s+([A-Za-z]+)%s+(%d%d%d%d)%s+(%d%d):(%d%d):(%d%d)%s+GMT$")
  local month = HTTP_DATE_MONTHS[month_name]
  if day and month and is_number(now_ms) then
    local at_ms = (days_from_civil(tonumber(year), month, tonumber(day)) * 86400
      + tonumber(hour) * 3600 + tonumber(minute) * 60 + tonumber(second)) * 1000
    return math.max(0, at_ms - math.floor(now_ms))
  end
  return nil
end

-- 端到端预算：`ctx.cancelled()`（宿主取消）与 `deadline_ms`（调用者预算）任一命中即取消。
local function expired(ctx, deadline_at)
  if ctx.cancelled() then
    return true
  end
  local now = ctx.time.now_ms()
  return type(now) == "number" and now >= deadline_at
end

-- `submit` 允许字符串（C1）与 `{kind=...}`（设计器 codegen / 调用者 offset）两种写法。
-- 返回 (kind, offset)；`offset` 的 x/y 相对验证码内框左上角（CSS 像素）。非法返回 nil + "bad_offset"。
local function parse_submit(value)
  if type(value) == "string" then
    return value, nil
  end
  if type(value) == "table" then
    if value.kind == "offset" then
      local x, y = tonumber(value.x), tonumber(value.y)
      if not is_number(x) or not is_number(y) or x < 0 or y < 0 then
        return nil, "bad_offset"
      end
      return "offset", { x = x, y = y }
    end
    return value.kind, nil
  end
  return nil, nil
end

-- 人化档位：兼容旧的布尔设置（true→normal、false→off）。
local function humanize_tier(value)
  if value == false then
    return "off"
  end
  if value == "off" or value == "low" or value == "high" then
    return value
  end
  return "normal"
end

-- 从 params（CaptchaSolveParams）与 options 合成运行配置；params 优先，options 兜底。
local function resolve_config(ctx, p)
  p = p or {}
  local o = ctx.options or {}
  local solver = p.solver or {}
  local capture = p.capture or {}
  local crop = capture.crop or {}
  local anchor = p.anchor or p.marker
  local submit_kind, submit_offset = parse_submit(p.submit)
  local challenge_key = o.challenge_option_key
  if type(challenge_key) ~= "string" or challenge_key == "" then
    challenge_key = "challenge"
  end
  local candidates = window_candidates(p.window)
  -- captcha 必须可见才能截图/回点：默认前置；调用者显式 false 可关闭。
  local auto_activate = p.auto_activate
  if type(auto_activate) ~= "boolean" then
    auto_activate = true
  end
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
    -- 服务器颁发的 API Key（宿主配对时存进钥匙串后由宿主注入；服务端按 key 归属账号扣积分）。
    solver_api_key = solver.api_key,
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
    anchor = clean_anchor(anchor),
    window = type(p.window) == "table" and p.window or nil,
    -- A14：浏览器差异由候选列表吸收（Chrome/Edge/Firefox/… 逐个试），空列表回退前台窗口。
    window_candidates = candidates,
    rect_css = clean_rect_css(p.rect_css),
    -- H5：只有调用者给了 dpr 才做物理尺寸校验，否则宿主只比宽高比。
    dpr = sane_dpr(p.dpr),
    input_rect = type(p.input_rect) == "table" and p.input_rect or nil,
    guard = type(p.guard) == "table" and p.guard or nil,
    humanize = humanize_tier(o.humanize),
    typing_mode = (o.typing_mode == "paste") and "paste" or "keys",
    max_retries = clamp_int(o.max_retries, 0, 3, 2),
    submit_kind = submit_kind or o.submit_mode or "auto",
    submit_offset = submit_offset,
    challenge = type(p.challenge) == "string" and p.challenge or nil,
    challenge_option_key = challenge_key,
    -- 模型编号（CT-0004）：仅上报/日志，便于按模型核对扣费与排障；不参与路由
    model_code = (type(solver.model_code) == "string" and solver.model_code)
      or (type(p.model_code) == "string" and p.model_code)
      or (type(o.model_code) == "string" and o.model_code) or nil,
    step_interval_ms = clamp_int(p.step_interval_ms or o.step_interval_ms, 0, MAX_STEP_INTERVAL_MS, 0),
    verify_mode = p.verify or o.verify_mode or "report",
    verify_wait_ms = clamp_int(o.verify_wait_ms, 0, MAX_VERIFY_WAIT_MS, 300),
    auto_activate = auto_activate,
    stop_on_user_input = type(p.stop_on_user_input) == "boolean" and p.stop_on_user_input or nil,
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
    local path = SOLVER_API.paths[mode] or SOLVER_API.paths.gateway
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

-- 取凭据（D-3）：显式 API Key → 显式 ticket → 宿主登录票据（只认内置服务地址）
-- → secret 里的 API Key。
-- 统一口径：服务器 API Key 是唯一长期凭据（按 key 归属账号扣积分）；ticket 只是
-- 宿主登录态换来的 5 分钟备用通道。都没有时直接回「请先登录 Moni」，不等 401。
local function acquire_credentials(ctx, cfg)
  if type(cfg.solver_api_key) == "string" and cfg.solver_api_key ~= "" then
    return { ticket = "", api_key = cfg.solver_api_key }
  end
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
  return nil, fail("A413_HTTP_FAILED", ctx.t("error.not_signed_in"), {
    reason = "not_signed_in",
    stage = "credentials",
  })
end

-- 宿主上报的「图内像素 → 屏幕物理像素」倍率：缺失/离谱按 1:1（当前宿主恒为 1.0，
-- 将来对大图做等比缩放时坐标仍能正确落点）。
local function capture_scale(value)
  local n = tonumber(value)
  if not is_number(n) or n < CAPTURE_SCALE_MIN or n > CAPTURE_SCALE_MAX then
    return 1.0
  end
  return n
end

-- CSS 像素 → 这一张截图里物理像素的实际倍率。
--
-- 页面缩放（Ctrl+±）、系统缩放、浏览器差异都会让「页面算出的 dpr」与截图时刻不完全一致；
-- 现成的对账数据是「截图宽高 / 调用者 CSS 宽高」——它必然等于这张图的真实倍率。
-- 两轴比值差异过大（>10%）说明矩形与图片不配对，退回 dpr，绝不拿可疑比值换算提交点。
local function css_scale(cfg, capture)
  local css = cfg.rect_css
  if css and is_size(css.w, css.h) then
    local sx = capture.w / css.w
    local sy = capture.h / css.h
    if is_number(sx) and is_number(sy) and sx > 0 and sy > 0 then
      local ratio = math.abs(sx - sy) / math.max(sx, sy)
      if ratio <= 0.10 then
        return (sx + sy) / 2
      end
    end
  end
  return cfg.dpr or 1.0
end

-- 定位 + 代截（D-1/D-2）：
-- ① caller 直传资产 → ② marker 锚定（唯一可信原点）→ ③ 显式绝对坐标（旧调用）→ 否则 A446。
local function acquire_capture(ctx, cfg)
  if cfg.source == "caller" then
    if type(cfg.caller_asset) ~= "string" or cfg.caller_asset == "" then
      return nil, fail("A425_ACTION_INPUT_INVALID", ctx.t("error.caller_asset"))
    end
    -- 直传图没有截屏矩形可对账：调用者声明了 image_w/h 就必须与文件头一致，
    -- 否则 plan 的图内坐标与实际像素网格对不上。
    local image = ctx.asset.base64(cfg.caller_asset)
    local real_w, real_h = probe_asset_size(ctx, image)
    local declared_w = tonumber(cfg.image_w)
    local declared_h = tonumber(cfg.image_h)
    if declared_w or declared_h then
      local reason = nil
      if not real_w then
        reason = "image_size_unknown"
      elseif (declared_w and declared_w ~= real_w) or (declared_h and declared_h ~= real_h) then
        reason = "image_size_mismatch"
      end
      if reason then
        return nil, fail("A425_ACTION_INPUT_INVALID", ctx.t("error.image_size"), {
          reason = reason,
          stage = "capture",
          declared_w = declared_w,
          declared_h = declared_h,
          actual_w = real_w,
          actual_h = real_h,
        })
      end
    end
    local w = real_w or cfg.crop_w
    local h = real_h or cfg.crop_h
    return {
      asset = cfg.caller_asset,
      image = image,
      w = w,
      h = h,
      rect = { x = cfg.origin_x or 0, y = cfg.origin_y or 0, w = w, h = h },
      -- 原点沿用 capture.x / capture.y；缺了它图内坐标换算不出屏幕坐标。
      has_origin = is_number(cfg.origin_x) and is_number(cfg.origin_y),
      stage = "capture",
    }
  end
  if cfg.anchor then
    local marker = {
      kind = cfg.anchor.kind or "outline",
      color = cfg.anchor.color or DEFAULT_MARKER_COLOR,
      tolerance = cfg.anchor.tolerance,
      width = cfg.anchor.width,
    }
    -- H6：没有显式区域时必须能定位（有候选窗口或走前台兜底），否则直接拒绝。
    -- 候选为空时下面的 `total = 1` 就是「截前台窗口」，用于浏览器 hint 完全对不上的场景。
    local function build_request(candidate)
      local request = {
        marker = marker,
        -- 描边抗锯齿会在内框边缘留 1~2px 半透明品红，宿主默认再内收 1px（可显式覆盖）。
        inset = cfg.anchor.inset,
      }
      if cfg.anchor.rect then
        request.rect = cfg.anchor.rect
      end
      if candidate then
        request.window = candidate
      end
      if cfg.rect_css then
        request.rect_css = cfg.rect_css
        -- 只有调用者声明了 dpr 才做物理尺寸比对；否则宿主按宽高比校验（H5）。
        if cfg.dpr then
          request.dpr = cfg.dpr
        end
      end
      -- H4：目标窗口不在前台时的行为由调用者决定。
      if cfg.auto_activate then
        request.auto_activate = true
      end
      return request
    end
    -- A14：候选逐个试（浏览器不同的进程名/标题），最后无条件用前台窗口兜底；
    -- marker 未命中多数是窗口还没合成完或页面正在滚动，整链再重试一轮。
    local last_error = nil
    local total = #cfg.window_candidates + 1
    for round = 0, ANCHOR_RETRIES do
      if round > 0 then
        ctx.sleep(ANCHOR_RETRY_DELAY_MS)
      end
      for index = 1, total do
        local candidate = cfg.window_candidates[index]
        local ok, grab = pcall(ctx.capture.anchored, build_request(candidate))
        local usable = ok
          and type(grab) == "table"
          and type(grab.rect) == "table"
          and is_number(tonumber(grab.rect.x))
          and is_number(tonumber(grab.rect.y))
          and is_size(tonumber(grab.rect.w), tonumber(grab.rect.h))
        if usable then
          local capture = {
            asset = grab.asset,
            w = tonumber(grab.rect.w),
            h = tonumber(grab.rect.h),
            rect = grab.rect,
            origin = grab.origin,
            marker = grab.marker,
            window = grab.window,
            scale = capture_scale(grab.scale),
            stage = "capture",
          }
          capture.css_scale = css_scale(cfg, capture)
          ctx.log("info", "captcha.anchor", {
            candidate = index,
            round = round,
            process = type(grab.window) == "table" and grab.window.process or nil,
            scale = capture.scale,
            css_scale = capture.css_scale,
            w = capture.w,
            h = capture.h,
          })
          return capture
        end
        -- 宿主错误是 `{code,message,hint,detail}` 表；必须包成 fail 再返回，
        -- 否则运行时会把错误表当成成功返回值（ok 缺失 = 成功）。
        local code = type(grab) == "table" and grab.code or "A446_CAPTCHA_ANCHOR_FAILED"
        local message = type(grab) == "table" and grab.message or tostring(grab)
        if ok and not usable then
          code = "A446_CAPTCHA_ANCHOR_FAILED"
          message = ctx.t("error.anchor_invalid")
        end
        last_error = fail(code, message, { stage = "capture", candidate = index, round = round })
        -- 逐候选留痕：只看最终 A446 无法判断「哪个窗口没命中」，排障时按 candidate 对齐层叠变化。
        ctx.log("warn", "captcha.anchor.miss", {
          candidate = index,
          round = round,
          process = candidate and candidate.process or nil,
          title = candidate and candidate.title or nil,
          code = code,
        })
        -- 只有「定位失败」才换候选/重试；入参非法（A425）等立即返回。
        if code ~= "A446_CAPTCHA_ANCHOR_FAILED" then
          return nil, last_error
        end
      end
    end
    return nil, last_error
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

-- plan 坐标（裁剪图像素）→ 屏幕物理坐标（D-10：slider 同步换算成 drag）。
--
-- 坐标系契约（与宿主一致）：窗口矩形、截屏、键鼠注入全部是**屏幕物理像素**；
-- 图内像素乘 `capture.scale` 才是屏幕像素。宿主/页面/系统缩放三者不同时，唯一可信的
-- 换算依据是这张图的 rect 与 scale，禁止用 dpr 反推（dpr 只用于 CSS 尺寸对账）。
-- 键鼠注入吃整数，这里统一四舍五入，避免求解器返回小数被宿主判成非法入参。
local function to_screen(step, capture)
  local s = {}
  for k, v in pairs(step) do
    s[k] = v
  end
  local scale = capture.scale or 1.0
  local ox = tonumber(capture.rect.x) or 0
  local oy = tonumber(capture.rect.y) or 0
  local function map_x(value)
    return math.floor(ox + (tonumber(value) or 0) * scale + 0.5)
  end
  local function map_y(value)
    return math.floor(oy + (tonumber(value) or 0) * scale + 0.5)
  end
  if s.op == "click" or s.op == "submit" then
    s.x = map_x(s.x)
    s.y = map_y(s.y)
  elseif s.op == "drag" then
    s.from_x = map_x(s.from_x)
    s.from_y = map_y(s.from_y)
    s.to_x = map_x(s.to_x)
    s.to_y = map_y(s.to_y)
    if s.duration_ms ~= nil then
      s.duration_ms = clamp_int(s.duration_ms, 100, 3000, 600)
    end
  elseif s.op == "move" then
    s.x = map_x(s.x)
    s.y = map_y(s.y)
  elseif s.op == "slider" then
    local start_x = tonumber(s.start_x) or 0
    local dx = tonumber(s.dx) or 0
    local y = tonumber(s.y) or math.floor((tonumber(capture.h) or 0) / 2)
    s = {
      op = "drag",
      from_x = map_x(start_x),
      from_y = map_y(y),
      to_x = map_x(start_x + dx),
      to_y = map_y(y),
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
  elseif op == "wait" then
    -- A6：放行求解器的 wait，但单步停顿不得超过 2s（更长的等待应由调用者调度）。
    local ms = tonumber(step.ms)
    if not is_number(ms) or ms < 0 or ms > MAX_STEP_INTERVAL_MS then
      return "bad_plan"
    end
  else
    return "bad_plan"
  end
  return nil
end

-- A5：plan 坐标必须落在截图范围内（图内坐标，0 ≤ x < w、0 ≤ y < h）。
-- 滑块额外校验「起点 + 位移」的终点：只查起点会让拖到图外的计划通过（实测图宽 850
-- 也能收到 dx=847，落点已贴到描边）。
local function plan_out_of_bounds(step, w, h)
  local function outside(x, y)
    return not is_number(x) or not is_number(y) or x < 0 or y < 0 or x >= w or y >= h
  end
  local op = step.op
  if op == "click" or op == "submit" or op == "move" then
    return outside(tonumber(step.x), tonumber(step.y))
  elseif op == "drag" then
    return outside(tonumber(step.from_x), tonumber(step.from_y))
      or outside(tonumber(step.to_x), tonumber(step.to_y))
  elseif op == "slider" then
    local y = tonumber(step.y) or h / 2
    local start_x = tonumber(step.start_x)
    local dx = tonumber(step.dx)
    -- 滑块只能向右拖：dx ≤ 0 视为求解失败（不是「原地不动」的正常计划）。
    if not is_number(dx) or dx <= 0 then
      return true
    end
    return outside(start_x, y) or outside(start_x + dx, y)
  end
  return false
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

-- 网关业务拒绝对用户可见的文案：已知码用本地化文案（随界面语言），其余透传网关 msg。
local function business_message(ctx, body)
  local code = math.floor(tonumber(body.code) or 0)
  if code == SOLVER_API.code.points_insufficient then
    local text = body.msg
    if type(text) == "string" and text ~= "" then
      return text
    end
    return ctx.t("error.points_insufficient")
  end
  local text = body.msg or body.message
  if type(text) == "string" and text ~= "" then
    return text
  end
  return ctx.t("error.unsolved")
end

-- 调一次求解端点；返回 (body, nil) 或 (nil, fail_table)。
local function call_solver(ctx, cfg, creds, url, request, deadline_at)
  if expired(ctx, deadline_at) then
    return nil, fail("A502_CANCELLED", ctx.t("error.cancelled"), { reason = "deadline" })
  end
  local headers = { ["content-type"] = "application/json" }
  -- D-17：只有真有票据才加 Authorization，禁止发空 Bearer（空票会被网关判为无效 key）。
  local auth = SOLVER_API.auth
  if type(creds.ticket) == "string" and creds.ticket ~= "" then
    headers[auth.ticket_header] = auth.ticket_prefix .. creds.ticket
  elseif type(creds.api_key) == "string" and creds.api_key ~= "" then
    headers[auth.api_key_header] = creds.api_key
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
    -- 4xx = 请求被拒（票失效 401 / 积分不足 402 / 无文字 422）：透传求解器原因。
    local message = nil
    local solver_code = nil
    local body4 = try_decode(ctx, res.body)
    -- 网关回裸 `{code,message}`；直连求解器（FastAPI）把同样的结构包在 `detail` 里。
    if type(body4) == "table" and body4.code == nil and type(body4.detail) == "table" then
      body4 = body4.detail
    end
    if type(body4) == "table" then
      local text = body4.message or body4.msg
      if type(text) == "string" and text ~= "" then
        message = text
      end
      if is_number(body4.code) then
        solver_code = body4.code
      end
    end
    -- 429 = 限流：归入 A413 以沿用「换下一候选端点」，但不做 sleep 退避。
    if res.status == SOLVER_API.status.rate_limited then
      local detail = { url = url, status = res.status, reason = "rate_limited" }
      local retry_ms = retry_after_ms(res.headers, ctx.time.now_ms())
      if retry_ms then
        detail.retry_after_ms = retry_ms
      end
      return nil, fail("A413_HTTP_FAILED", ctx.t("error.solver_rate_limited"), detail)
    end
    -- 题型未启用：求解器与网关都回 HTTP 422 + body.code=420，直连也可能回 HTTP 420。
    if res.status == SOLVER_API.status.type_disabled
        or solver_code == SOLVER_API.code.type_disabled then
      return nil, fail("A420_CAPTCHA_TYPE_UNSUPPORTED", message or ctx.t("error.type_disabled"), {
        reason = "solver_rejected",
        status = res.status,
        solver_code = SOLVER_API.code.type_disabled,
      })
    end
    return nil, fail("A419_CAPTCHA_SOLVE_FAILED", message or ctx.t("error.unsolved"), {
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
  local envelope_key = SOLVER_API.envelope.gateway
  local payload = body
  if body.plan == nil and envelope_key and type(body[envelope_key]) == "table" then
    payload = body[envelope_key]
  end
  -- 网关的业务拒绝同样回 HTTP 200（实测积分不足 8007：{code,msg} 且无 data）。
  -- 这里必须按业务码报「求解被拒」并透传原因，否则空壳会落到置信度校验，
  -- 统一折成 A421「未能识别验证码」——真正原因（积分不足/票失效/风控）被吞掉。
  if payload.plan == nil and type(payload.answer) ~= "table" and is_number(body.code) then
    local business = math.floor(body.code)
    if business ~= 0 and business ~= 200 then
      return nil, fail("A419_CAPTCHA_SOLVE_FAILED", business_message(ctx, body), {
        reason = "solver_rejected",
        status = res.status,
        solver_code = business,
      })
    end
  end
  return payload, nil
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
  -- H6：给宿主一份坐标范围（截屏内框 ∪ 实际步骤坐标），越界即拒绝且不动鼠标。
  local bounds = {
    x = tonumber(cfg.bounds_x) or 0,
    y = tonumber(cfg.bounds_y) or 0,
    w = tonumber(cfg.bounds_w) or 1,
    h = tonumber(cfg.bounds_h) or 1,
  }
  local function expand(x, y)
    if not is_number(x) or not is_number(y) then
      return
    end
    local max_x = bounds.x + bounds.w - 1
    local max_y = bounds.y + bounds.h - 1
    bounds.x = math.min(bounds.x, math.floor(x))
    bounds.y = math.min(bounds.y, math.floor(y))
    bounds.w = math.max(max_x, math.floor(x)) - bounds.x + 1
    bounds.h = math.max(max_y, math.floor(y)) - bounds.y + 1
  end
  for _, step in ipairs(rpa_steps) do
    if step.op == "click" or step.op == "submit" or step.op == "move" then
      expand(step.x, step.y)
    elseif step.op == "drag" then
      expand(step.from_x, step.from_y)
      expand(step.to_x, step.to_y)
    end
  end
  local opts = {
    humanize = cfg.humanize,
    typing_mode = cfg.typing_mode,
    timeout_ms = clamp_int(deadline_at - ctx.time.now_ms(), 1, STEP_BUDGET_MAX_MS, 1),
    step_interval_ms = cfg.step_interval_ms,
    bounds = bounds,
  }
  if cfg.stop_on_user_input ~= nil then
    opts.stop_on_user_input = cfg.stop_on_user_input
  end
  -- D-6：守卫默认取「宿主实际截到的窗口」——调用者的 window hint 可能只是候选之一，
  -- 甚至完全对不上（Edge/Firefox 与 Chrome 的进程名不同）；用真实命中窗口才挡得住
  -- 截图后切窗（A408）。进程名比标题稳：页面 title 会随脚本/验证码刷新变化。
  if cfg.guard then
    opts.guard = {}
    for key, value in pairs(cfg.guard) do
      opts.guard[key] = value
    end
  elseif type(cfg.captured_window) == "table"
      and (cfg.captured_window.process or cfg.captured_window.title) then
    -- 只带进程名：标题会随页面 title（含验证码刷新/报错改写）变化，带上反而会误报 A408。
    if cfg.captured_window.process then
      opts.guard = { process = cfg.captured_window.process }
    else
      opts.guard = { title = cfg.captured_window.title }
    end
  elseif cfg.window and (cfg.window.title or cfg.window.process) then
    opts.guard = { title = cfg.window.title, process = cfg.window.process }
  end
  -- 调用者要求前置时，宿主在每一步注入前都重新确认最上层并抬窗（被挡时先自救一次）。
  if opts.guard and cfg.auto_activate then
    opts.guard.auto_activate = true
  end
  local ok, result
  -- C5：`ctx.rpa.act` 是键鼠注入的唯一归属；旧宿主（0.1.x）退回兼容别名。
  if type(ctx.rpa) == "table" and ctx.rpa.act then
    ok, result = pcall(ctx.rpa.act, { steps = rpa_steps, opts = opts })
  else
    ok, result = pcall(ctx.input.execute, {
      steps = rpa_steps,
      humanize = (cfg.humanize ~= "off"),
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
local function verify_after(ctx, capture, before_asset, only_type, deadline_at, wait_ms)
  if expired(ctx, deadline_at) then
    return false, nil
  end
  if wait_ms and wait_ms > 0 then
    ctx.sleep(wait_ms)
  end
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
  local score = type(verify) == "table" and tonumber(verify.score) or nil
  return (verify and verify.matched) or false, score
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
  if cfg.submit_kind ~= "auto" and cfg.submit_kind ~= "enter"
      and cfg.submit_kind ~= "none" and cfg.submit_kind ~= "offset" then
    return fail("A425_ACTION_INPUT_INVALID", ctx.t("error.bad_submit"), {
      reason = "bad_submit",
      stage = "prepare",
      submit = cfg.submit_kind,
    })
  end
  if cfg.submit_kind == "offset" and not cfg.submit_offset then
    return fail("A425_ACTION_INPUT_INVALID", ctx.t("error.bad_submit"), {
      reason = "bad_submit",
      stage = "prepare",
    })
  end
  if cfg.verify_mode ~= "report" and cfg.verify_mode ~= "strict" and cfg.verify_mode ~= "off" then
    return fail("A425_ACTION_INPUT_INVALID", ctx.t("error.bad_verify"), {
      reason = "bad_verify",
      stage = "prepare",
      verify = cfg.verify_mode,
    })
  end

  local creds, cred_error = acquire_credentials(ctx, cfg)
  if not creds then
    return cred_error
  end
  local endpoints = endpoint_candidates(ctx, cfg)
  -- 票据带来的 base_url 作为最后一个候选（D-3）：用户没配地址时也能跑通。
  -- API Key 凭据本身不带地址（老宿主只注入 key），这里再借一次登录票据拿 base_url：
  -- 票据不用来求解（求解仍走 key，按 key 归属账号扣积分），只补动作拼路径所需的地址。
  if type(creds.base_url) ~= "string" and type(creds.api_key) == "string" and creds.api_key ~= "" then
    local ok_ticket, value = pcall(ctx.cloud.captcha_ticket, {})
    if ok_ticket and type(value) == "table" then
      creds.base_url = value.base_url
    end
  end
  if type(creds.base_url) == "string" and creds.base_url ~= "" then
    local wanted = SOLVER_API.paths[cfg.solver_mode] or SOLVER_API.paths.gateway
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
  -- caller 直传且无原点：点选/滑块题的 plan 必然带坐标，先于求解拒绝，
  -- 别让调用方白付一次积分（文本题与 auto 留到执行前再判）。
  if capture and cfg.source == "caller" and not capture.has_origin
      and cfg.type_hint ~= "text" and cfg.type_hint ~= "auto" then
    return fail("A425_ACTION_INPUT_INVALID", ctx.t("error.origin_required"), {
      reason = "origin_required",
      stage = "capture",
    })
  end
  if not capture then
    return capture_error
  end
  ctx.progress(0.2, "capture")

  -- H6：宿主坐标兜底以截屏内框为基线（提交点可能在内框外，execute_steps 会扩张）。
  cfg.bounds_x = tonumber(capture.rect.x) or 0
  cfg.bounds_y = tonumber(capture.rect.y) or 0
  cfg.bounds_w = tonumber(capture.w) or 1
  cfg.bounds_h = tonumber(capture.h) or 1
  -- 注入守卫用宿主回报的窗口（A14：候选命中哪个由宿主说了算）。
  cfg.captured_window = capture.window

  -- 题面透传（A4）：`challenge` 写入 `options[challenge_option_key]`。
  local options = {}
  if type(cfg.solver_options) == "table" then
    for key, value in pairs(cfg.solver_options) do
      options[key] = value
    end
  end
  if type(cfg.challenge) == "string" and cfg.challenge ~= "" then
    options[cfg.challenge_option_key] = cfg.challenge
  end
  local has_options = next(options) ~= nil
  local types = (cfg.type_hint == "auto") and trial_order(cfg.challenge) or { cfg.type_hint }

  -- A3：按题型顺序试探；只有「题型不支持」（A420）才换下一个，其它拒绝立即返回。
  local function call_any_type(attempt)
    -- caller 直传图在定位阶段已读过一次，这里复用，避免每个 attempt 重新编 base64。
    local image = capture.image or ctx.asset.base64(capture.asset)
    local last_error = nil
    for _, hint in ipairs(types) do
      local request_id = ctx.run_id .. "-" .. hint .. "-" .. tostring(attempt)
      local request = {
        schema = SCHEMA,
        request_id = request_id,
        type_hint = hint,
        image_b64 = image.base64,
        image_w = capture.w,
        image_h = capture.h,
      }
      if type(creds.ticket) == "string" and creds.ticket ~= "" then
        request.ticket = creds.ticket
      end
      if has_options then
        request.options = options
      end
      if type(cfg.model_code) == "string" and cfg.model_code ~= "" then
        request.model_code = cfg.model_code
      end
      -- 依次尝试候选端点：只有「不可达/5xx」才换下一个，4xx 是明确拒绝（不换）。
      local body, solver_error = nil, nil
      for _, url in ipairs(endpoints) do
        body, solver_error = call_solver(ctx, cfg, creds, url, request, deadline_at)
        if body then
          break
        end
        if solver_error and solver_error.code ~= "A413_HTTP_FAILED" then
          break
        end
      end
      if body then
        -- 防陈旧：求解器必须回显 capture/request 绑定（有则校验）。
        if body.request_id and body.request_id ~= request_id then
          return nil, nil, nil, fail("A422_STALE_CAPTURE", ctx.t("error.stale_capture"), {
            stage = "solve",
          })
        end
        local min_confidence = (hint == "click_text_glyph") and GLYPH_CONFIDENCE_MIN or cfg.confidence_min
        local reason = validate(body, min_confidence)
        if not reason then
          return body, hint, request_id, nil
        end
        if reason == "low_confidence" then
          return nil, nil, nil, fail("A421_CAPTCHA_LOW_CONFIDENCE", ctx.t("error.unsolved"), {
            reason = reason,
            stage = "solve",
            type = hint,
          })
        end
        if reason == "bad_plan" then
          return nil, nil, nil, fail("A419_CAPTCHA_SOLVE_FAILED", ctx.t("error.bad_plan"), {
            reason = reason,
            stage = "solve",
            type = hint,
          })
        end
        return nil, nil, nil, fail("A419_CAPTCHA_SOLVE_FAILED", ctx.t("error.unsolved"), {
          reason = reason,
          stage = "solve",
          type = hint,
        })
      end
      local error = solver_error
        or fail("A413_HTTP_FAILED", ctx.t("error.solver"), { stage = "solve" })
      if error.code ~= "A420_CAPTCHA_TYPE_UNSUPPORTED" then
        return nil, nil, nil, error
      end
      last_error = error
    end
    return nil, nil, nil, last_error or fail(
      "A420_CAPTCHA_TYPE_UNSUPPORTED",
      ctx.t("error.type_unsupported"),
      { stage = "solve", tried = types }
    )
  end

  local attempt = 0
  while true do
    if expired(ctx, deadline_at) then
      return fail("A502_CANCELLED", ctx.t("error.cancelled"), { reason = "deadline", stage = "solve" })
    end

    local body, solver_type, request_id, solve_error = call_any_type(attempt)
    if not body then
      return solve_error
    end
    ctx.progress(0.5, "solve")
    if type(cfg.model_code) == "string" and cfg.model_code ~= "" then
      ctx.log("info", "captcha.model", { model_code = cfg.model_code, type = solver_type })
    end

    -- A5：plan 坐标必须落在截图内（图内坐标），越界回 A419 且不动鼠标。
    for _, step in ipairs(body.plan or {}) do
      if plan_out_of_bounds(step, capture.w, capture.h) then
        return fail("A419_CAPTCHA_SOLVE_FAILED", ctx.t("error.plan_range"), {
          reason = "bad_plan",
          stage = "solve",
          type = solver_type,
        })
      end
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

    -- 提交策略（A7）：none 剔除 submit；enter 追加回车；offset 用调用者给的点
    -- （相对内框左上角的 CSS 像素，按这张图的实测倍率换算）；auto 保留 plan 自带 submit。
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
    elseif cfg.submit_kind == "offset" then
      local filtered = {}
      for index = 1, #steps do
        if steps[index].op ~= "submit" then
          filtered[#filtered + 1] = steps[index]
        end
      end
      -- 用截图实测倍率（capture.css_scale）而不是调用者 dpr：页面缩放/浏览器差异下，
      -- 只有「截图宽高 / CSS 宽高」代表这张图的真实比例。
      local ratio = capture.css_scale or cfg.dpr or 1.0
      steps = filtered
      steps[#steps + 1] = to_screen({
        op = "submit",
        x = math.floor(cfg.submit_offset.x * ratio + 0.5),
        y = math.floor(cfg.submit_offset.y * ratio + 0.5),
      }, capture)
    end

    -- caller 直传且调用者没给原点：图内坐标换算不出屏幕坐标，带坐标的步骤一律拒绝（F-10），
    -- 只放行不依赖位置的 type / key（如 submit_mode=enter 追加的回车）。
    if cfg.source == "caller" and not capture.has_origin then
      for _, step in ipairs(steps) do
        if step.op ~= "type" and step.op ~= "key" then
          return fail("A425_ACTION_INPUT_INVALID", ctx.t("error.origin_required"), {
            reason = "origin_required",
            stage = "execute",
          })
        end
      end
    end

    -- submitted 按最终要执行的计划算（C1）：auto 有 submit 步才为 true；
    -- none 剔除后必为 false；enter 追加了回车恒为 true。
    local submitted = cfg.submit_kind == "enter"
    if not submitted then
      for _, step in ipairs(steps) do
        if step.op == "submit" then
          submitted = true
        end
      end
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
    local verified, verify_score = false, nil
    if cfg.verify_mode ~= "off" and cfg.source ~= "caller" then
      verified, verify_score = verify_after(
        ctx, capture, capture.asset, only_type, deadline_at, cfg.verify_wait_ms
      )
    end
    ctx.progress(1.0, "verify")

    -- A8：report（默认）只报告，未通过也返回成功并带 verified:false；
    -- strict 保留旧语义（未变化即失败，可重试）；off 不复核。
    if cfg.verify_mode ~= "strict" or cfg.source == "caller" or verified then
      return {
        ok = true,
        submitted = submitted,
        steps_done = steps_done,
        solver_request_id = request_id,
        solver_type = solver_type,
        answer = body.answer,
        confidence = body.confidence,
        plan = steps,
        origin = capture.origin,
        marker = capture.marker,
        verified = verified,
        verify_score = verify_score,
        verify_mode = cfg.verify_mode,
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
