// 清单 / 语言包一致性检查：node --test tests/*.test.mjs
import { readFileSync } from 'node:fs';
import { join, dirname } from 'node:path';
import { fileURLToPath } from 'node:url';
import test from 'node:test';
import assert from 'node:assert/strict';

const root = join(dirname(fileURLToPath(import.meta.url)), '..');
const manifest = JSON.parse(readFileSync(join(root, 'action.json'), 'utf8'));
const lua = readFileSync(join(root, 'main.lua'), 'utf8');
const locales = Object.fromEntries(
  ['zh-CN', 'en'].map((lang) => [
    lang,
    JSON.parse(readFileSync(join(root, 'locales', `${lang}.json`), 'utf8')),
  ]),
);

test('manifest 是 v2、ID/版本合法', () => {
  assert.equal(manifest.schema, 'moni-action-v2');
  assert.equal(manifest.id, '7c2a9e41b6d34f08a5e1c97d3b0f4a26');
  assert.match(manifest.version, /^\d+\.\d+\.\d+$/);
  assert.equal(manifest.type, 'script');
  assert.equal(manifest.entry, 'main.lua');
});

test('ui.click 声明为 info：被动动作，单击只弹说明不运行', () => {
  assert.equal(manifest.ui?.click, 'info');
});

test('exports.solve 声明与 main.lua 导出函数同名', () => {
  assert.deepEqual(Object.keys(manifest.exports ?? {}), ['solve']);
  // 导出值为空 = 使用同名 Lua 全局函数 solve(ctx, params)（runtime 约定）
  assert.ok(lua.includes('function solve(ctx, params)'), 'main.lua 缺 solve(ctx, params)');
  assert.ok(lua.includes('function run(ctx)'), 'main.lua 缺 run(ctx)');
});

test('清单与脚本引用的文案在两种语言里都存在', () => {
  const keys = new Set([manifest.display?.key]);
  for (const match of lua.matchAll(/ctx\.t\(\s*["']([^"']+)["']/g)) keys.add(match[1]);
  for (const key of keys) {
    if (!key) continue;
    for (const lang of ['zh-CN', 'en']) {
      assert.ok(key in locales[lang], `${lang} 缺少文案：${key}`);
    }
  }
});

test('两种语言的键集合一致', () => {
  const zh = Object.keys(locales['zh-CN']).sort();
  const en = Object.keys(locales.en).sort();
  assert.deepEqual(zh, en);
});

test('选项默认值落在声明范围内', () => {
  for (const [name, spec] of Object.entries(manifest.options ?? {})) {
    if (spec.type === 'integer' || spec.type === 'number') {
      assert.ok(spec.default >= spec.min && spec.default <= spec.max, `${name} 默认值越界`);
    }
    if (spec.type === 'enum') {
      assert.ok(spec.values.includes(spec.default), `${name} 默认值不在枚举内`);
    }
  }
});

test('求解端点：net.allow_option 指向带 url 的 records，且两种模式都声明', () => {
  const rows = manifest.options?.solver_endpoints;
  assert.equal(rows?.type, 'records', 'solver_endpoints 必须是 records');
  assert.equal(rows.fields?.url?.type, 'string', 'records 必须有字符串 url 字段');
  assert.deepEqual(
    manifest.options?.solver_mode?.values,
    ['gateway', 'direct'],
    'solver_mode 必须是 gateway/direct',
  );
  assert.equal(manifest.net?.allow_option, 'solver_endpoints', 'allow_option 必须指向 solver_endpoints');
  // 宿主注入的节点地址就是内置服务域名：不在 net.allow 里会被 SSRF 规则拦成 A413。
  assert.ok(
    (manifest.net?.allow || []).includes('autojs6.80fafa.com'),
    'net.allow 必须含内置服务域名',
  );
});

test('0.5.1：API Key 通道缺地址时借登录票据补 base_url', () => {
  assert.match(
    lua,
    /type\(creds\.base_url\) ~= "string"[\s\S]*?pcall\(ctx\.cloud\.captcha_ticket/,
    '没有 base_url 时必须再取一次票据补地址',
  );
});

test('main.lua 走 anchor 定位，禁止只靠窗口推算坐标', () => {
  assert.ok(lua.includes('ctx.capture.anchored'), '缺少 ctx.capture.anchored 调用');
  assert.ok(/p\.anchor\s+or\s+p\.marker/.test(lua), '必须同时接受 anchor 与 marker 两种字段');
  assert.ok(lua.includes('A446_CAPTCHA_ANCHOR_FAILED'), '定位失败必须回 A446');
  // 无 marker 且无显式坐标时必须显式失败，不能退化。
  assert.ok(/origin_x\)\s+and\s+is_number\(cfg\.origin_y\)/.test(lua), '显式坐标是最后兜底');
});

test('错误码与协议一致，且不再使用 A1xx', () => {
  for (const code of [
    'A419_CAPTCHA_SOLVE_FAILED',
    'A420_CAPTCHA_TYPE_UNSUPPORTED',
    'A421_CAPTCHA_LOW_CONFIDENCE',
    'A422_STALE_CAPTURE',
    'A413_HTTP_FAILED',
    'A425_ACTION_INPUT_INVALID',
    'A446_CAPTCHA_ANCHOR_FAILED',
    'A502_CANCELLED',
  ]) {
    assert.ok(lua.includes(code), `缺少错误码：${code}`);
  }
  assert.ok(!/"A1[0-9][0-9]_/.test(lua), '不得再使用 A1xx 错误码');
});

test('caller 直传：无原点拒绝带坐标步骤，声明宽高须与文件头一致（F-10）', () => {
  // 原点沿用既有参数名 capture.x / capture.y。
  assert.match(lua, /origin_x = tonumber\(capture\.x\)/);
  assert.match(lua, /origin_y = tonumber\(capture\.y\)/);
  assert.match(lua, /if cfg\.source == "caller" and not capture\.has_origin then/);
  for (const reason of ['origin_required', 'image_size_mismatch', 'image_size_unknown']) {
    assert.ok(lua.includes(`reason = "${reason}"`), `缺少 A425 reason：${reason}`);
  }
  // (0,0) 只是占位：没有原点时带坐标的步骤不得放行到宿主。
  assert.match(
    lua,
    /if step\.op ~= "type" and step\.op ~= "key" then\s+return fail\("A425_ACTION_INPUT_INVALID"/,
  );
  // 尺寸门禁必须发生在调用求解服务之前。
  assert.ok(
    lua.indexOf('reason = "image_size_mismatch"') < lua.indexOf('local function call_solver'),
    '尺寸不符应在求解前拒绝',
  );
});

test('submitted 按最终执行的计划是否含 submit 步计算（F-12）', () => {
  assert.ok(
    !/submitted\s*=\s*cfg\.submit_kind\s*~=\s*"none"/.test(lua),
    'submitted 不得再由 submit_mode 直接推出',
  );
  assert.match(
    lua,
    /local submitted = cfg\.submit_kind == "enter"\s+if not submitted then\s+for _, step in ipairs\(steps\) do\s+if step\.op == "submit" then\s+submitted = true/,
  );
});

test('求解器 4xx 分流：420 → A420，429 → A413 带 retry_after_ms 且不退避（F-14）', () => {
  const start = lua.indexOf('local function call_solver');
  const end = lua.indexOf('local function to_rpa_steps');
  assert.ok(start > 0 && end > start, '找不到 call_solver');
  const callSolver = lua.slice(start, end);
  assert.match(
    callSolver,
    /if res\.status == SOLVER_API\.status\.rate_limited then\s+[\s\S]*?fail\("A413_HTTP_FAILED"/,
  );
  assert.match(
    callSolver,
    /if res\.status == SOLVER_API\.status\.type_disabled\s+or solver_code == SOLVER_API\.code\.type_disabled then\s+return nil, fail\("A420_CAPTCHA_TYPE_UNSUPPORTED"/,
  );
  assert.ok(callSolver.includes('detail.retry_after_ms = retry_ms'), '429 必须带 retry_after_ms');
  assert.ok(!callSolver.includes('ctx.sleep'), '限流分支不得 sleep 退避');
  // Retry-After 的「延迟秒数」与「HTTP 日期」两种写法都换算成毫秒。
  assert.match(lua, /math\.floor\(seconds \* 1000\)/);
  assert.ok(lua.includes('local function days_from_civil'), 'HTTP 日期须换算成毫秒');
});

test('README 与代码事实一致：安装目录、求解响应、错误码 / 重试 / 选项（F-16）', () => {
  const readme = readFileSync(join(root, 'README.md'), 'utf8');
  assert.ok(!readme.includes('moni-captcha-answer-v1'), 'README 仍写已废弃的 moni-captcha-answer-v1');
  assert.ok(!/数据目录 `actions\/installed\//.test(readme), 'README 仍写全局 actions/installed 目录');
  assert.ok(
    readme.includes('<数据目录>/accounts/acct-u<userId>-<hash>/actions/installed/<id>/<version>/'),
    'README 须写登录后按账号隔离的安装目录',
  );
  assert.ok(
    readme.includes('{request_id, answer{type,text}, plan[], confidence}'),
    'README 须写明求解响应形如 {request_id, answer{type,text}, plan[], confidence}',
  );
  for (const expected of [
    '`A420_CAPTCHA_TYPE_UNSUPPORTED`',
    '`A425_ACTION_INPUT_INVALID`',
    '`retry_after_ms`',
    '`origin_required`',
  ]) {
    assert.ok(readme.includes(expected), `README 缺少：${expected}`);
  }
});

test('0.5.x：题型收敛、题面透传、复核/忙时参数与接口参数表', () => {
  // 版本随每次打包递增，这里只锁主次版本，避免每发一版都要改断言
  assert.match(manifest.version, /^0\.5\.\d+$/);
  assert.deepEqual(manifest.options?.type_hint?.values, [
    'auto',
    'text',
    'slider',
    'click_text',
    'click_text_glyph',
  ]);
  for (const name of ['challenge', 'challenge_option_key', 'step_interval_ms', 'verify_mode', 'verify_wait_ms', 'on_busy', 'model_code']) {
    assert.ok(manifest.options?.[name], `缺少选项：${name}`);
  }
  assert.ok(lua.includes('local SOLVER_API = {'), '求解接口参数必须集中成一张表');
  assert.match(lua, /options\[cfg\.challenge_option_key\] = cfg\.challenge/);
  for (const reason of ['plan_range', 'bad_submit', 'bad_verify', 'not_signed_in']) {
    assert.ok(lua.includes(`error.${reason}`), `缺少文案：error.${reason}`);
  }
  assert.ok(lua.includes('trial_order(cfg.challenge)'), 'auto 必须按题面决定试探顺序');
  assert.ok(lua.includes('click_text_glyph = true'), '脚本必须支持 click_text_glyph');
  assert.match(
    lua,
    /return \{ "text", "slider", "click_text_glyph", "click_text" \}/,
    'glyph 无题面时按题面行字形个数自动切字，应保留在 auto 试探顺序里',
  );
  assert.match(lua, /request\.model_code = cfg\.model_code/, 'model_code 必须随请求上报（仅日志用途）');
  assert.ok(lua.includes('plan_out_of_bounds'), 'plan 坐标必须做范围校验');
});

test('0.5.x 健壮性：窗口候选、前台回退、scale 换算与严格越界', () => {
  assert.ok(lua.includes('local function window_candidates(window)'), '必须支持窗口候选列表');
  assert.ok(lua.includes('cfg.window_candidates[index]'), '候选必须逐个尝试');
  assert.ok(lua.includes('local total = #cfg.window_candidates + 1'), '候选全失败必须用前台窗口兜底');
  assert.ok(lua.includes('capture_scale(grab.scale)'), '图内像素 → 屏幕像素必须乘宿主上报的 scale');
  assert.ok(lua.includes('css_scale(cfg, capture)'), '提交点必须按截图实测倍率换算');
  assert.ok(lua.includes('inset = cfg.anchor.inset'), 'inset 必须透传给宿主');
  assert.match(lua, /if not is_number\(dx\) or dx <= 0 then/, '滑块位移必须为正，终点越界要拒绝');
  assert.ok(lua.includes('error.anchor_invalid'), '截图结果不完整要有独立文案');
});

test('票据鉴权：空票不发 Authorization，无票走 X-Api-Key', () => {
  assert.ok(/if\s+type\(creds\.ticket\)\s*==\s*"string"\s*and\s+creds\.ticket\s*~=\s*""\s+then/.test(lua), '票据为空时不得发 Bearer');
  assert.ok(lua.includes('"x-api-key"'), '无票时必须回退 X-Api-Key');
  assert.ok(lua.includes('ctx.cloud.captcha_ticket'), '必须优先向宿主取一次性票据');
  assert.ok(lua.includes('"deadline_ms"') || lua.includes('deadline_ms'), '必须读取调用者预算');
  assert.ok(lua.includes('ctx.rpa.act'), '执行必须走宿主 RPA 层');
});
