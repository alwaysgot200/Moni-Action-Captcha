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
    'A446_CAPTCHA_ANCHOR_FAILED',
    'A502_CANCELLED',
  ]) {
    assert.ok(lua.includes(code), `缺少错误码：${code}`);
  }
  assert.ok(!/"A1[0-9][0-9]_/.test(lua), '不得再使用 A1xx 错误码');
});

test('票据鉴权：空票不发 Authorization，无票走 X-Api-Key', () => {
  assert.ok(/if\s+type\(creds\.ticket\)\s*==\s*"string"\s*and\s+creds\.ticket\s*~=\s*""\s+then/.test(lua), '票据为空时不得发 Bearer');
  assert.ok(lua.includes('"x-api-key"'), '无票时必须回退 X-Api-Key');
  assert.ok(lua.includes('ctx.cloud.captcha_ticket'), '必须优先向宿主取一次性票据');
  assert.ok(lua.includes('"deadline_ms"') || lua.includes('deadline_ms'), '必须读取调用者预算');
  assert.ok(lua.includes('ctx.rpa.act'), '执行必须走宿主 RPA 层');
});
