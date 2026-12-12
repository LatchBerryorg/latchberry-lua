// Builds the single-file SDKs from src/:
//   ../lua/latchberry.lua   (core + Lua platform layer)
//   ../luau/Latchberry.luau (core with bit32 + Roblox platform layer)
// and copies them to ../../app/sdk/{lua,luau}/.
//   node build.mjs
import { readFileSync, writeFileSync, mkdirSync } from 'node:fs';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';

const here = dirname(fileURLToPath(import.meta.url));
const src = (f) => readFileSync(join(here, 'src', f), 'utf8').replace(/\r\n/g, '\n');
const consts = src('consts.lua').trimEnd();
const core = src('core.lua').replace('--@@CONSTS', consts);
const luauBits = 'local band, bor, bxor, bnot, rshift, lshift = bit32.band, bit32.bor, bit32.bxor, bit32.bnot, bit32.rshift, bit32.lshift';
const coreLuau = core.replace(/--@@BIT_BEGIN[\s\S]*?--@@BIT_END/, luauBits);
const coreLua = core.replace('--@@BIT_BEGIN\n', '').replace('--@@BIT_END\n', '');

const banner = (name, extra) => `--[[
  ${name} v1.0.1 - Latchberry software licensing SDK
  https://latchberry.vercel.app/docs
${extra}
  MIT License. Copyright (c) 2026 Latchberry.
  Permission is hereby granted, free of charge, to any person obtaining a copy of this
  software and associated documentation files (the "Software"), to deal in the Software
  without restriction, including without limitation the rights to use, copy, modify, merge,
  publish, distribute, sublicense, and/or sell copies of the Software, and to permit persons
  to whom the Software is furnished to do so, subject to the following conditions: the above
  copyright notice and this permission notice shall be included in all copies or substantial
  portions of the Software. THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND.
]]
`;

const lua = banner('latchberry.lua', `  Pure Lua (5.1, 5.2, 5.3, 5.4, LuaJIT, LOVE). Single file, no C modules.
  local Latchberry = require("latchberry")`) + coreLua + '\n' + src('wrapper.lua');
const luau = '--!nocheck\n' + banner('Latchberry.luau', `  Roblox ModuleScript. SERVER ONLY (ServerScriptService / ServerStorage).
  Needs Game Settings > Security > Allow HTTP Requests.
  local Latchberry = require(game.ServerStorage.Latchberry)`) + coreLuau + '\n' + src('wrapper_luau.lua');

const out = [
  [join(here, 'latchberry.lua'), lua],
  [join(here, '..', 'luau', 'Latchberry.luau'), luau],
  [join(here, '..', '..', 'app', 'sdk', 'lua', 'latchberry.lua'), lua],
  [join(here, '..', '..', 'app', 'sdk', 'luau', 'Latchberry.luau'), luau],
];
for (const [p, text] of out) { mkdirSync(dirname(p), { recursive: true }); writeFileSync(p, text); console.log('wrote', p, text.length); }
