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
