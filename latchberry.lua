--[[
  latchberry.lua v1.0.1 - Latchberry software licensing SDK
  https://latchberry.vercel.app/docs
  Pure Lua (5.1, 5.2, 5.3, 5.4, LuaJIT, LOVE). Single file, no C modules.
  local Latchberry = require("latchberry")
  MIT License. Copyright (c) 2026 Latchberry.
  Permission is hereby granted, free of charge, to any person obtaining a copy of this
  software and associated documentation files (the "Software"), to deal in the Software
  without restriction, including without limitation the rights to use, copy, modify, merge,
  publish, distribute, sublicense, and/or sell copies of the Software, and to permit persons
  to whom the Software is furnished to do so, subject to the following conditions: the above
  copyright notice and this permission notice shall be included in all copies or substantial
  portions of the Software. THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND.
]]
-- ===========================================================================
-- Latchberry core: pure Lua, shared by latchberry.lua (Lua 5.1-5.4, LuaJIT,
-- LÖVE) and Latchberry.luau (Roblox). No C modules, no native 64-bit ints.
--   base64, SHA-256, SHA-512, JSON, Ed25519 verify (TweetNaCl-style field
--   arithmetic, 16 x 16-bit limbs in doubles), ISO-8601 time, the signed
--   envelope checks, the lease cache and the client/admin classes.
-- Verification only works on public data, so it does not need to be
-- constant-time.
-- ===========================================================================
local floor, huge = math.floor, math.huge
local schar, sbyte, ssub, sfmt, srep = string.char, string.byte, string.sub, string.format, string.rep
local concat, tsort = table.concat, table.sort

local band, bor, bxor, bnot, rshift, lshift
do
  local B32 = 4294967296
  local native
  local okLoad, chunk = pcall(load or function() end, [[
    return {
      band = function(a, b) return a & b end,
      bor = function(a, b) return a | b end,
      bxor = function(a, b) return a ~ b end,
      bnot = function(a) return (~a) & 0xffffffff end,
      rshift = function(a, n) return a >> n end,
      lshift = function(a, n) return (a << n) & 0xffffffff end,
    }]])
  if okLoad and type(chunk) == "function" then
    local okRun, t = pcall(chunk)
    if okRun and type(t) == "table" then native = t end
  end
  if native then
    band, bor, bxor, bnot, rshift, lshift = native.band, native.bor, native.bxor, native.bnot, native.rshift, native.lshift
  elseif bit32 then
    band, bor, bxor, bnot, rshift, lshift = bit32.band, bit32.bor, bit32.bxor, bit32.bnot, bit32.rshift, bit32.lshift
  else
    local okBit, bit = pcall(require, "bit") -- LuaJIT
    if okBit and type(bit) == "table" and bit.band then
      local b_and, b_or, b_xor, b_not, b_shr, b_shl = bit.band, bit.bor, bit.bxor, bit.bnot, bit.rshift, bit.lshift
      band = function(a, b) return b_and(a, b) % B32 end
      bor = function(a, b) return b_or(a, b) % B32 end
      bxor = function(a, b) return b_xor(a, b) % B32 end
      bnot = function(a) return b_not(a) % B32 end
      rshift = function(a, n) return b_shr(a, n) % B32 end
      lshift = function(a, n) return b_shl(a, n) % B32 end
    else -- plain Lua 5.1: arithmetic fallback (slow but correct)
      local function op(a, b, f)
        local r, m = 0, 1
        a, b = a % B32, b % B32
        for _ = 1, 32 do
          local x, y = a % 2, b % 2
          r = r + f(x, y) * m
          a, b, m = (a - x) / 2, (b - y) / 2, m * 2
        end
        return r
      end
      band = function(a, b) return op(a, b, function(x, y) return x * y end) end
      bor = function(a, b) return op(a, b, function(x, y) return (x + y > 0) and 1 or 0 end) end
      bxor = function(a, b) return op(a, b, function(x, y) return (x + y) % 2 end) end
      bnot = function(a) return B32 - 1 - a % B32 end
      rshift = function(a, n) return floor((a % B32) / 2 ^ n) end
      lshift = function(a, n) return (a * 2 ^ n) % B32 end
    end
  end
end

-- SHA-2 constants (FIPS 180-4), split into 32-bit halves for portability.
local K512H={0x428a2f98,0x71374491,0xb5c0fbcf,0xe9b5dba5,0x3956c25b,0x59f111f1,0x923f82a4,0xab1c5ed5,0xd807aa98,0x12835b01,0x243185be,0x550c7dc3,0x72be5d74,0x80deb1fe,0x9bdc06a7,0xc19bf174,0xe49b69c1,0xefbe4786,0x0fc19dc6,0x240ca1cc,0x2de92c6f,0x4a7484aa,0x5cb0a9dc,0x76f988da,0x983e5152,0xa831c66d,0xb00327c8,0xbf597fc7,0xc6e00bf3,0xd5a79147,0x06ca6351,0x14292967,0x27b70a85,0x2e1b2138,0x4d2c6dfc,0x53380d13,0x650a7354,0x766a0abb,0x81c2c92e,0x92722c85,0xa2bfe8a1,0xa81a664b,0xc24b8b70,0xc76c51a3,0xd192e819,0xd6990624,0xf40e3585,0x106aa070,0x19a4c116,0x1e376c08,0x2748774c,0x34b0bcb5,0x391c0cb3,0x4ed8aa4a,0x5b9cca4f,0x682e6ff3,0x748f82ee,0x78a5636f,0x84c87814,0x8cc70208,0x90befffa,0xa4506ceb,0xbef9a3f7,0xc67178f2,0xca273ece,0xd186b8c7,0xeada7dd6,0xf57d4f7f,0x06f067aa,0x0a637dc5,0x113f9804,0x1b710b35,0x28db77f5,0x32caab7b,0x3c9ebe0a,0x431d67c4,0x4cc5d4be,0x597f299c,0x5fcb6fab,0x6c44198c}
local K512L={0xd728ae22,0x23ef65cd,0xec4d3b2f,0x8189dbbc,0xf348b538,0xb605d019,0xaf194f9b,0xda6d8118,0xa3030242,0x45706fbe,0x4ee4b28c,0xd5ffb4e2,0xf27b896f,0x3b1696b1,0x25c71235,0xcf692694,0x9ef14ad2,0x384f25e3,0x8b8cd5b5,0x77ac9c65,0x592b0275,0x6ea6e483,0xbd41fbd4,0x831153b5,0xee66dfab,0x2db43210,0x98fb213f,0xbeef0ee4,0x3da88fc2,0x930aa725,0xe003826f,0x0a0e6e70,0x46d22ffc,0x5c26c926,0x5ac42aed,0x9d95b3df,0x8baf63de,0x3c77b2a8,0x47edaee6,0x1482353b,0x4cf10364,0xbc423001,0xd0f89791,0x0654be30,0xd6ef5218,0x5565a910,0x5771202a,0x32bbd1b8,0xb8d2d0c8,0x5141ab53,0xdf8eeb99,0xe19b48a8,0xc5c95a63,0xe3418acb,0x7763e373,0xd6b2b8a3,0x5defb2fc,0x43172f60,0xa1f0ab72,0x1a6439ec,0x23631e28,0xde82bde9,0xb2c67915,0xe372532b,0xea26619c,0x21c0c207,0xcde0eb1e,0xee6ed178,0x72176fba,0xa2c898a6,0xbef90dae,0x131c471b,0x23047d84,0x40c72493,0x15c9bebc,0x9c100d4c,0xcb3e42b6,0xfc657e2a,0x3ad6faec,0x4a475817}
local H512H={0x6a09e667,0xbb67ae85,0x3c6ef372,0xa54ff53a,0x510e527f,0x9b05688c,0x1f83d9ab,0x5be0cd19}
local H512L={0xf3bcc908,0x84caa73b,0xfe94f82b,0x5f1d36f1,0xade682d1,0x2b3e6c1f,0xfb41bd6b,0x137e2179}
local K256={0x428a2f98,0x71374491,0xb5c0fbcf,0xe9b5dba5,0x3956c25b,0x59f111f1,0x923f82a4,0xab1c5ed5,0xd807aa98,0x12835b01,0x243185be,0x550c7dc3,0x72be5d74,0x80deb1fe,0x9bdc06a7,0xc19bf174,0xe49b69c1,0xefbe4786,0x0fc19dc6,0x240ca1cc,0x2de92c6f,0x4a7484aa,0x5cb0a9dc,0x76f988da,0x983e5152,0xa831c66d,0xb00327c8,0xbf597fc7,0xc6e00bf3,0xd5a79147,0x06ca6351,0x14292967,0x27b70a85,0x2e1b2138,0x4d2c6dfc,0x53380d13,0x650a7354,0x766a0abb,0x81c2c92e,0x92722c85,0xa2bfe8a1,0xa81a664b,0xc24b8b70,0xc76c51a3,0xd192e819,0xd6990624,0xf40e3585,0x106aa070,0x19a4c116,0x1e376c08,0x2748774c,0x34b0bcb5,0x391c0cb3,0x4ed8aa4a,0x5b9cca4f,0x682e6ff3,0x748f82ee,0x78a5636f,0x84c87814,0x8cc70208,0x90befffa,0xa4506ceb,0xbef9a3f7,0xc67178f2}
local H256={0x6a09e667,0xbb67ae85,0x3c6ef372,0xa54ff53a,0x510e527f,0x9b05688c,0x1f83d9ab,0x5be0cd19}

local B32 = 4294967296

-- ---------------------------------------------------------------- bytes/hex
local function toHex(s)
  return (s:gsub(".", function(c) return sfmt("%02x", sbyte(c)) end))
end

local function fromHex(h)
  return (h:gsub("%x%x", function(x) return schar(tonumber(x, 16)) end))
end

local function u32be(n)
  return schar(floor(n / 16777216) % 256, floor(n / 65536) % 256, floor(n / 256) % 256, n % 256)
end

-- ------------------------------------------------------------------- base64
local B64 = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/"
local B64INV = {}
for i = 1, 64 do B64INV[sbyte(B64, i)] = i - 1 end

local function b64encode(s)
  local out = {}
  for i = 1, #s, 3 do
    local a, b, c = sbyte(s, i, i + 2)
    local n = a * 65536 + (b or 0) * 256 + (c or 0)
    local c1, c2 = floor(n / 262144) % 64, floor(n / 4096) % 64
    local c3, c4 = floor(n / 64) % 64, n % 64
    out[#out + 1] = ssub(B64, c1 + 1, c1 + 1) .. ssub(B64, c2 + 1, c2 + 1)
      .. (b and ssub(B64, c3 + 1, c3 + 1) or "=") .. (c and ssub(B64, c4 + 1, c4 + 1) or "=")
  end
  return concat(out)
end

-- Strict standard base64 (padding required), like Python's b64decode(validate=True).
-- Returns nil on malformed input.
local function b64decode(s)
  if type(s) ~= "string" or #s % 4 ~= 0 then return nil end
  local out, n = {}, #s
  for i = 1, n, 4 do
    local a, b, c, d = sbyte(s, i, i + 3)
    local va, vb = B64INV[a], B64INV[b]
    if va == nil or vb == nil then return nil end
    local last = (i + 3 == n)
    if c == 61 then -- "=="
      if not last or d ~= 61 then return nil end
      local v = va * 262144 + vb * 4096
      out[#out + 1] = schar(floor(v / 65536) % 256)
    elseif d == 61 then -- "="
      local vc = B64INV[c]
      if not last or vc == nil then return nil end
      local v = va * 262144 + vb * 4096 + vc * 64
      out[#out + 1] = schar(floor(v / 65536) % 256, floor(v / 256) % 256)
    else
      local vc, vd = B64INV[c], B64INV[d]
      if vc == nil or vd == nil then return nil end
      local v = va * 262144 + vb * 4096 + vc * 64 + vd
      out[#out + 1] = schar(floor(v / 65536) % 256, floor(v / 256) % 256, v % 256)
    end
  end
  return concat(out)
end

-- ------------------------------------------------------------------ SHA-256
local function sha256(msg)
  local len = #msg
  local pad = (64 - (len + 9) % 64) % 64
  local bits = len * 8
  msg = msg .. "\128" .. srep("\0", pad) .. u32be(floor(bits / B32)) .. u32be(bits % B32)
  local h = { H256[1], H256[2], H256[3], H256[4], H256[5], H256[6], H256[7], H256[8] }
  local w = {}
  for blk = 1, #msg, 64 do
    for t = 1, 16 do
      local p = blk + (t - 1) * 4
      local a, b, c, d = sbyte(msg, p, p + 3)
      w[t] = a * 16777216 + b * 65536 + c * 256 + d
    end
    for t = 17, 64 do
      local x, y = w[t - 15], w[t - 2]
      local s0 = bxor(bxor(bor(rshift(x, 7), lshift(x, 25)), bor(rshift(x, 18), lshift(x, 14))), rshift(x, 3))
      local s1 = bxor(bxor(bor(rshift(y, 17), lshift(y, 15)), bor(rshift(y, 19), lshift(y, 13))), rshift(y, 10))
      w[t] = (w[t - 16] + s0 + w[t - 7] + s1) % B32
    end
    local a, b, c, d, e, f, g, hh = h[1], h[2], h[3], h[4], h[5], h[6], h[7], h[8]
    for t = 1, 64 do
      local S1 = bxor(bxor(bor(rshift(e, 6), lshift(e, 26)), bor(rshift(e, 11), lshift(e, 21))), bor(rshift(e, 25), lshift(e, 7)))
      local ch = bxor(band(e, f), band(bnot(e), g))
      local t1 = hh + S1 + ch + K256[t] + w[t]
      local S0 = bxor(bxor(bor(rshift(a, 2), lshift(a, 30)), bor(rshift(a, 13), lshift(a, 19))), bor(rshift(a, 22), lshift(a, 10)))
      local maj = bxor(bxor(band(a, b), band(a, c)), band(b, c))
      hh, g, f = g, f, e
      e = (d + t1) % B32
      d, c, b = c, b, a
      a = (t1 + S0 + maj) % B32
    end
    h[1], h[2], h[3], h[4] = (h[1] + a) % B32, (h[2] + b) % B32, (h[3] + c) % B32, (h[4] + d) % B32
    h[5], h[6], h[7], h[8] = (h[5] + e) % B32, (h[6] + f) % B32, (h[7] + g) % B32, (h[8] + hh) % B32
  end
  local out = {}
  for i = 1, 8 do out[i] = u32be(h[i]) end
  return concat(out)
end

-- ------------------------------------------------------------------ SHA-512
-- 64-bit words as (hi, lo) pairs of unsigned 32-bit numbers.
local function rotr64(h, l, n)
  if n < 32 then
    return bor(rshift(h, n), lshift(l, 32 - n)), bor(rshift(l, n), lshift(h, 32 - n))
  end
  n = n - 32
  if n == 0 then return l, h end
  return bor(rshift(l, n), lshift(h, 32 - n)), bor(rshift(h, n), lshift(l, 32 - n))
end

local function sha512(msg)
  local len = #msg
  local pad = (128 - (len + 17) % 128) % 128
  local bits = len * 8
  msg = msg .. "\128" .. srep("\0", pad + 8) .. u32be(floor(bits / B32)) .. u32be(bits % B32)
  local hH = { H512H[1], H512H[2], H512H[3], H512H[4], H512H[5], H512H[6], H512H[7], H512H[8] }
  local hL = { H512L[1], H512L[2], H512L[3], H512L[4], H512L[5], H512L[6], H512L[7], H512L[8] }
  local wH, wL = {}, {}
  for blk = 1, #msg, 128 do
    for t = 1, 16 do
      local p = blk + (t - 1) * 8
      local a, b, c, d, e, f, g, hh = sbyte(msg, p, p + 7)
      wH[t] = a * 16777216 + b * 65536 + c * 256 + d
      wL[t] = e * 16777216 + f * 65536 + g * 256 + hh
    end
    for t = 17, 80 do
      local xh, xl = wH[t - 15], wL[t - 15]
      local r1h, r1l = rotr64(xh, xl, 1)
      local r8h, r8l = rotr64(xh, xl, 8)
      local s0h = bxor(bxor(r1h, r8h), rshift(xh, 7))
      local s0l = bxor(bxor(r1l, r8l), bor(rshift(xl, 7), lshift(xh, 25)))
      local yh, yl = wH[t - 2], wL[t - 2]
      local r19h, r19l = rotr64(yh, yl, 19)
      local r61h, r61l = rotr64(yh, yl, 61)
      local s1h = bxor(bxor(r19h, r61h), rshift(yh, 6))
      local s1l = bxor(bxor(r19l, r61l), bor(rshift(yl, 6), lshift(yh, 26)))
      local lo = wL[t - 16] + s0l + wL[t - 7] + s1l
      wL[t] = lo % B32
      wH[t] = (wH[t - 16] + s0h + wH[t - 7] + s1h + floor(lo / B32)) % B32
    end
    local ah, al, bh, bl, ch_, cl = hH[1], hL[1], hH[2], hL[2], hH[3], hL[3]
    local dh, dl, eh, el, fh, fl = hH[4], hL[4], hH[5], hL[5], hH[6], hL[6]
    local gh, gl, hh, hl = hH[7], hL[7], hH[8], hL[8]
    for t = 1, 80 do
      local r14h, r14l = rotr64(eh, el, 14)
      local r18h, r18l = rotr64(eh, el, 18)
      local r41h, r41l = rotr64(eh, el, 41)
      local S1h, S1l = bxor(bxor(r14h, r18h), r41h), bxor(bxor(r14l, r18l), r41l)
      local chh = bxor(band(eh, fh), band(bnot(eh), gh))
      local chl = bxor(band(el, fl), band(bnot(el), gl))
      local t1l = hl + S1l + chl + K512L[t] + wL[t]
      local t1h = hh + S1h + chh + K512H[t] + wH[t] + floor(t1l / B32)
      t1l = t1l % B32
      local r28h, r28l = rotr64(ah, al, 28)
      local r34h, r34l = rotr64(ah, al, 34)
      local r39h, r39l = rotr64(ah, al, 39)
      local S0h, S0l = bxor(bxor(r28h, r34h), r39h), bxor(bxor(r28l, r34l), r39l)
      local mjh = bxor(bxor(band(ah, bh), band(ah, ch_)), band(bh, ch_))
      local mjl = bxor(bxor(band(al, bl), band(al, cl)), band(bl, cl))
      hh, hl, gh, gl, fh, fl = gh, gl, fh, fl, eh, el
      local el2 = dl + t1l
      eh, el = (dh + t1h + floor(el2 / B32)) % B32, el2 % B32
      dh, dl, ch_, cl, bh, bl = ch_, cl, bh, bl, ah, al
      local al2 = t1l + S0l + mjl
      ah, al = (t1h + S0h + mjh + floor(al2 / B32)) % B32, al2 % B32
    end
    local add = { { ah, al }, { bh, bl }, { ch_, cl }, { dh, dl }, { eh, el }, { fh, fl }, { gh, gl }, { hh, hl } }
    for i = 1, 8 do
      local lo = hL[i] + add[i][2]
      hL[i] = lo % B32
      hH[i] = (hH[i] + add[i][1] + floor(lo / B32)) % B32
    end
  end
  local out = {}
  for i = 1, 8 do out[#out + 1] = u32be(hH[i]); out[#out + 1] = u32be(hL[i]) end
  return concat(out)
end

-- ------------------------------------------------------------------ Ed25519
-- Field elements: 16 limbs of 16 bits (little endian), held in doubles.
local Ed = {}
do
  local function gf(t)
    local r = { 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0 }
    if t then for i = 1, #t do r[i] = t[i] end end
    return r
  end

  local function car(o)
    for i = 1, 16 do
      local v = o[i]
      local c = floor(v / 65536)
      o[i] = v - c * 65536
      if i < 16 then o[i + 1] = o[i + 1] + c else o[1] = o[1] + 38 * c end
    end
  end

  local function A(a, b)
    local o = {}
    for i = 1, 16 do o[i] = a[i] + b[i] end
    return o
  end

  local function Z(a, b)
    local o = {}
    for i = 1, 16 do o[i] = a[i] - b[i] end
    return o
  end

  local T = {}
  local function M(a, b)
    for i = 1, 31 do T[i] = 0 end
    for i = 1, 16 do
      local ai = a[i]
      if ai ~= 0 then
        for j = 1, 16 do
          local k = i + j - 1
          T[k] = T[k] + ai * b[j]
        end
      end
    end
    local o = {}
    for i = 1, 15 do o[i] = T[i] + 38 * T[i + 16] end
    o[16] = T[16]
    car(o); car(o)
    return o
  end

  local function S(a) return M(a, a) end

  local function pack(n) -- -> 32-byte string (canonical)
    local t = gf(n)
    car(t); car(t); car(t)
    local m = {}
    for _ = 1, 2 do
      m[1] = t[1] - 0xffed
      for i = 2, 15 do
        local borrow = (m[i - 1] < 0) and 1 or 0
        m[i] = t[i] - 0xffff - borrow
        m[i - 1] = m[i - 1] % 65536
      end
      local borrow = (m[15] < 0) and 1 or 0
      m[16] = t[16] - 0x7fff - borrow
      local b = (m[16] < 0) and 1 or 0
      m[15] = m[15] % 65536
      if b == 0 then for i = 1, 16 do t[i] = m[i] end end
    end
    local out = {}
    for i = 1, 16 do out[i] = schar(t[i] % 256, floor(t[i] / 256) % 256) end
    return concat(out)
  end

  local function unpack(s)
    local o = {}
    for i = 1, 16 do
      local lo, hi = sbyte(s, 2 * i - 1, 2 * i)
      o[i] = lo + 256 * hi
    end
    o[16] = o[16] % 32768
    return o
  end

  local function par(a) return sbyte(pack(a), 1) % 2 end
  local function neq(a, b) return pack(a) ~= pack(b) end

  local function inv(i)
    local c = gf(i)
    for a = 253, 0, -1 do
      c = S(c)
      if a ~= 2 and a ~= 4 then c = M(c, i) end
    end
    return c
  end

  local function pow2523(i)
    local c = gf(i)
    for a = 250, 0, -1 do
      c = S(c)
      if a ~= 1 then c = M(c, i) end
    end
    return c
  end

  local gf0, gf1 = gf(), gf({ 1 })
  -- d = -121665/121666, d2 = 2d, I = sqrt(-1) = 2^((p-1)/4); computed once.
  local D = M(Z(gf0, gf({ 0xDB41, 1 })), inv(gf({ 0xDB42, 1 })))
  local D2 = A(D, D)
  local I
  do
    local two = gf({ 2 })
    local c = gf(two)
    for b = 251, 0, -1 do
      c = S(c)
      if b ~= 2 then c = M(c, two) end
    end
    I = c
  end

  local function add(p, q)
    local a = M(Z(p[2], p[1]), Z(q[2], q[1]))
    local b = M(A(p[1], p[2]), A(q[1], q[2]))
    local c = M(M(p[4], q[4]), D2)
    local d = M(p[3], q[3]); d = A(d, d)
    local e, f, g, h = Z(b, a), Z(d, c), A(d, c), A(b, a)
    return { M(e, f), M(h, g), M(g, f), M(e, h) }
  end

  -- Decode a point and negate it (TweetNaCl unpackneg). nil if invalid.
  local function unpackneg(s)
    -- reject non-canonical y (y >= p)
    local top = sbyte(s, 32) % 128
    if top == 127 then
      local allff = true
      for i = 2, 31 do if sbyte(s, i) ~= 255 then allff = false break end end
      if allff and sbyte(s, 1) >= 0xed then return nil end
    end
    local Y = unpack(s)
    local Zc = gf1
    local num = S(Y)
    local den = M(num, D)
    num = Z(num, Zc)
    den = A(Zc, den)
    local den2 = S(den)
    local den4 = S(den2)
    local den6 = M(den4, den2)
    local t = M(M(den6, num), den)
    t = pow2523(t)
    t = M(M(M(t, num), den), den)
    local X = M(t, den)
    local chk = M(S(X), den)
    if neq(chk, num) then X = M(X, I) end
    chk = M(S(X), den)
    if neq(chk, num) then return nil end
    local sign = floor(sbyte(s, 32) / 128)
    local xs = pack(X)
    if sign == 1 and xs == srep("\0", 32) then return nil end
    if (sbyte(xs, 1) % 2) == sign then X = Z(gf0, X) end
    return { X, Y, gf(gf1), M(X, Y) }
  end

  -- Base point B (from its standard encoding), negated back.
  local Bneg = unpackneg(schar(0x58) .. srep(schar(0x66), 31))
  local BX = Z(gf0, Bneg[1])
  local BASE = { BX, Bneg[2], gf(gf1), M(BX, Bneg[2]) }

  local Lc = { 0xed, 0xd3, 0xf5, 0x5c, 0x1a, 0x63, 0x12, 0x58, 0xd6, 0x9c, 0xf7, 0xa2, 0xde, 0xf9, 0xde, 0x14,
    0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x10 }

  -- Reduce a 64-byte little-endian number mod L (TweetNaCl modL). -> 32 numbers
  local function modL(x)
    for i = 63, 32, -1 do
      local carry = 0
      local xi = x[i + 1]
      local j = i - 32
      while j < i - 12 do
        local v = x[j + 1] + carry - 16 * xi * Lc[j - (i - 32) + 1]
        carry = floor((v + 128) / 256)
        x[j + 1] = v - carry * 256
        j = j + 1
      end
      x[j + 1] = x[j + 1] + carry
      x[i + 1] = 0
    end
    local carry = 0
    local x31 = floor(x[32] / 16)
    for j = 1, 32 do
      local v = x[j] + carry - x31 * Lc[j]
      carry = floor(v / 256)
      x[j] = v - carry * 256
    end
    for j = 1, 32 do x[j] = x[j] - carry * Lc[j] end
    local r = {}
    for i = 1, 32 do
      x[i + 1] = x[i + 1] + floor(x[i] / 256)
      r[i] = x[i] % 256
    end
    return r
  end

  local function scalarLtL(s) -- s: 32-byte string; true when s < L
    for i = 32, 1, -1 do
      local a, b = sbyte(s, i), Lc[i]
      if a < b then return true end
      if a > b then return false end
    end
    return false
  end

  local function bitAt(t, i) -- t: 32 numbers (LE bytes), i: 0..255
    return floor(t[floor(i / 8) + 1] / 2 ^ (i % 8)) % 2
  end

  --- Verify an Ed25519 signature. pk (32 bytes), msg, sig (64 bytes) are strings.
  function Ed.verify(pk, msg, sig)
    if type(pk) ~= "string" or type(sig) ~= "string" or #pk ~= 32 or #sig ~= 64 then return false end
    local negA = unpackneg(pk)
    if not negA then return false end
    local Sb = ssub(sig, 33, 64)
    if not scalarLtL(Sb) then return false end
    local hd = sha512(ssub(sig, 1, 32) .. pk .. msg)
    local hx = {}
    for i = 1, 64 do hx[i] = sbyte(hd, i) end
    local h = modL(hx)
    local s = {}
    for i = 1, 32 do s[i] = sbyte(Sb, i) end
    -- R' = s*B + h*(-A), Shamir's trick.
    local BA = add(BASE, negA)
    local P = { gf(), gf(gf1), gf(gf1), gf() }
    local started = false
    for i = 255, 0, -1 do
      if started then P = add(P, P) end
      local sb, hb = bitAt(s, i), bitAt(h, i)
      if sb == 1 and hb == 1 then P = add(P, BA); started = true
      elseif sb == 1 then P = add(P, BASE); started = true
      elseif hb == 1 then P = add(P, negA); started = true end
    end
    local zi = inv(P[3])
    local x, y = M(P[1], zi), M(P[2], zi)
    local enc = pack(y)
    local last = sbyte(enc, 32) + 128 * par(x)
    enc = ssub(enc, 1, 31) .. schar(last)
    return enc == ssub(sig, 1, 32)
  end

  Ed._selfcheck = function() -- I^2 == -1
    return pack(S(I)) == pack(Z(gf0, gf1))
  end
end

-- --------------------------------------------------------------------- JSON
local Json = {}
do
  local escapes = { ['"'] = '\\"', ["\\"] = "\\\\", ["\b"] = "\\b", ["\f"] = "\\f", ["\n"] = "\\n", ["\r"] = "\\r", ["\t"] = "\\t" }
  local function encStr(s)
    return '"' .. s:gsub('[%c"\\]', function(c)
      return escapes[c] or sfmt("\\u%04x", sbyte(c))
    end) .. '"'
  end

  local function isArray(t)
    local n = 0
    for k in pairs(t) do
      if type(k) ~= "number" then return false end
      n = n + 1
    end
    if n == 0 then return false end
    for i = 1, n do if t[i] == nil then return false end end
    return true, n
  end

  local function enc(v, out)
    local tv = type(v)
    if v == nil or v == Json.null then out[#out + 1] = "null"
    elseif tv == "boolean" then out[#out + 1] = v and "true" or "false"
    elseif tv == "number" then
      if v ~= v or v == huge or v == -huge then out[#out + 1] = "null"
      elseif v == floor(v) and v > -2 ^ 53 and v < 2 ^ 53 then out[#out + 1] = sfmt("%.0f", v)
      else out[#out + 1] = sfmt("%.17g", v) end
    elseif tv == "string" then out[#out + 1] = encStr(v)
    elseif tv == "table" then
      local arr, n = isArray(v)
      if arr then
        out[#out + 1] = "["
        for i = 1, n do
          if i > 1 then out[#out + 1] = "," end
          enc(v[i], out)
        end
        out[#out + 1] = "]"
      else
        local keys = {}
        for k in pairs(v) do keys[#keys + 1] = tostring(k) end
        tsort(keys)
        out[#out + 1] = "{"
        for i, k in ipairs(keys) do
          if i > 1 then out[#out + 1] = "," end
          out[#out + 1] = encStr(k) .. ":"
          local val = v[k]
          if val == nil then val = v[tonumber(k)] end
          enc(val, out)
        end
        out[#out + 1] = "}"
      end
    else
      error("cannot encode " .. tv .. " as JSON")
    end
  end

  Json.null = setmetatable({}, { __tostring = function() return "null" end })

  function Json.encode(v)
    local out = {}
    enc(v, out)
    return concat(out)
  end

  local function utf8char(cp)
    if cp < 0x80 then return schar(cp)
    elseif cp < 0x800 then return schar(0xC0 + floor(cp / 64), 0x80 + cp % 64)
    elseif cp < 0x10000 then return schar(0xE0 + floor(cp / 4096), 0x80 + floor(cp / 64) % 64, 0x80 + cp % 64)
    else return schar(0xF0 + floor(cp / 262144), 0x80 + floor(cp / 4096) % 64, 0x80 + floor(cp / 64) % 64, 0x80 + cp % 64) end
  end

  local function perr(pos, msg) error({ json = true, msg = "JSON error at " .. pos .. ": " .. msg }, 0) end

  local decodeValue
  local function skip(s, i)
    local _, e = s:find("^[ \t\r\n]*", i)
    return e + 1
  end

  local function decodeString(s, i) -- s[i] == '"'
    local out, j = {}, i + 1
    while true do
      local a, b = s:find('["\\]', j)
      if not a then perr(i, "unterminated string") end
      out[#out + 1] = ssub(s, j, a - 1)
      if ssub(s, a, a) == '"' then return concat(out), a + 1 end
      local c = ssub(s, a + 1, a + 1)
      if c == "u" then
        local hex = ssub(s, a + 2, a + 5)
        if not hex:match("^%x%x%x%x$") then perr(a, "bad \\u escape") end
        local cp = tonumber(hex, 16)
        local nxt = a + 6
        if cp >= 0xD800 and cp <= 0xDBFF and ssub(s, nxt, nxt + 1) == "\\u" then
          local lo = tonumber(ssub(s, nxt + 2, nxt + 5), 16)
          if lo and lo >= 0xDC00 and lo <= 0xDFFF then
            cp = 0x10000 + (cp - 0xD800) * 1024 + (lo - 0xDC00)
            nxt = nxt + 6
          end
        end
        out[#out + 1] = utf8char(cp)
        j = nxt
      else
        local map = { ['"'] = '"', ["\\"] = "\\", ["/"] = "/", b = "\b", f = "\f", n = "\n", r = "\r", t = "\t" }
        local r = map[c]
        if not r then perr(a, "bad escape") end
        out[#out + 1] = r
        j = a + 2
      end
    end
  end

  decodeValue = function(s, i)
    i = skip(s, i)
    local c = ssub(s, i, i)
    if c == "{" then
      local obj = {}
      i = skip(s, i + 1)
      if ssub(s, i, i) == "}" then return obj, i + 1 end
      while true do
        if ssub(s, i, i) ~= '"' then perr(i, "expected key") end
        local k
        k, i = decodeString(s, i)
        i = skip(s, i)
        if ssub(s, i, i) ~= ":" then perr(i, "expected ':'") end
        local v
        v, i = decodeValue(s, i + 1)
        obj[k] = v
        i = skip(s, i)
        local d = ssub(s, i, i)
        if d == "}" then return obj, i + 1 end
        if d ~= "," then perr(i, "expected ',' or '}'") end
        i = skip(s, i + 1)
      end
    elseif c == "[" then
      local arr, n = {}, 0
      i = skip(s, i + 1)
      if ssub(s, i, i) == "]" then return arr, i + 1 end
      while true do
        local v
        v, i = decodeValue(s, i)
        n = n + 1
        arr[n] = v
        i = skip(s, i)
        local d = ssub(s, i, i)
        if d == "]" then return arr, i + 1 end
        if d ~= "," then perr(i, "expected ',' or ']'") end
        i = i + 1
      end
    elseif c == '"' then
      return decodeString(s, i)
    elseif ssub(s, i, i + 3) == "true" then return true, i + 4
    elseif ssub(s, i, i + 4) == "false" then return false, i + 5
    elseif ssub(s, i, i + 3) == "null" then return nil, i + 4
    else
      local num = s:match("^-?%d+%.?%d*[eE]?[-+]?%d*", i)
      if not num or num == "" then perr(i, "unexpected character") end
      local n = tonumber(num)
      if not n then perr(i, "bad number") end
      return n, i + #num
    end
  end

  --- Decode JSON text. JSON null becomes nil. Raises {json=true,msg=...} on error.
  function Json.decode(s)
    if type(s) ~= "string" then perr(0, "expected a string") end
    local v, i = decodeValue(s, 1)
    i = skip(s, i)
    if i <= #s then perr(i, "trailing characters") end
    return v
  end

  function Json.tryDecode(s)
    local ok, v = pcall(Json.decode, s)
    if ok then return true, v end
    if type(v) == "table" and v.json then return false, v.msg end
    error(v, 0)
  end
end

-- --------------------------------------------------------------------- time
local function daysFromCivil(y, m, d)
  if m <= 2 then y = y - 1 end
  local era = floor(y / 400)
  local yoe = y - era * 400
  local mp = (m + 9) % 12
  local doy = floor((153 * mp + 2) / 5) + d - 1
  local doe = yoe * 365 + floor(yoe / 4) - floor(yoe / 100) + doy
  return era * 146097 + doe - 719468
end

--- ISO-8601 -> unix seconds (UTC, fractional). nil/"" -> nil, malformed -> nil.
local function parseTime(v)
  if v == nil or v == "" or type(v) ~= "string" then return nil end
  local y, mo, d, h, mi, s, frac, tz = v:match("^%s*(%d%d%d%d)%-(%d%d)%-(%d%d)[T ](%d%d):(%d%d):(%d%d)(%.?%d*)(.-)%s*$")
  if not y then return nil end
  local t = daysFromCivil(tonumber(y), tonumber(mo), tonumber(d)) * 86400 + tonumber(h) * 3600 + tonumber(mi) * 60 + tonumber(s)
  if frac ~= "" and frac ~= "." then t = t + tonumber("0" .. frac) end
  if tz ~= "" and tz ~= "Z" and tz ~= "z" then
    local sign, th, tm = tz:match("^([+-])(%d%d):?(%d%d)$")
    if not sign then return nil end
    local off = tonumber(th) * 3600 + tonumber(tm) * 60
    t = (sign == "+") and (t - off) or (t + off)
  end
  return t
end

local function formatTime(t)
  local days = floor(t / 86400)
  local secs = t - days * 86400
  -- civil_from_days
  local z = days + 719468
  local era = floor(z / 146097)
  local doe = z - era * 146097
  local yoe = floor((doe - floor(doe / 1460) + floor(doe / 36524) - floor(doe / 146096)) / 365)
  local y = yoe + era * 400
  local doy = doe - (365 * yoe + floor(yoe / 4) - floor(yoe / 100))
  local mp = floor((5 * doy + 2) / 153)
  local d = doy - floor((153 * mp + 2) / 5) + 1
  local m = mp < 10 and mp + 3 or mp - 9
  if m <= 2 then y = y + 1 end
  return sfmt("%04d-%02d-%02dT%02d:%02d:%02dZ", y, m, d, floor(secs / 3600), floor(secs / 60) % 60, floor(secs) % 60)
end

-- ------------------------------------------------------------------- errors
local LatchberryError = {}
LatchberryError.__index = LatchberryError
LatchberryError.__tostring = function(e) return "[" .. tostring(e.code) .. "] " .. tostring(e.message) end

local SIGNATURE_CODES = { BAD_SIGNATURE = true, NONCE_MISMATCH = true, PRODUCT_MISMATCH = true, FINGERPRINT_MISMATCH = true, CLOCK_SKEW = true }

local function newError(code, message, status, field, body)
  local e = setmetatable({ code = code, message = message or code, status = status, field = field, body = body }, LatchberryError)
  e.isNetwork = (code == "NETWORK_ERROR") or status == 429 or (status or 0) >= 500
  e.isSignature = SIGNATURE_CODES[code] == true
  return e
end

local function raise(code, message, status, field, body)
  error(newError(code, message, status, field, body), 0)
end

local function isLbError(e) return type(e) == "table" and getmetatable(e) == LatchberryError end

-- ------------------------------------------------------------ the envelope
local CLOCK_SKEW = 300

local function decodePublicKey(pk)
  if type(pk) ~= "string" then error("publicKey must be the 44-character base64 key from the dashboard", 3) end
  if #pk == 32 and not pk:match("^[%w%+/=]+$") then return pk end
  local raw = b64decode(pk)
  if not raw then error("publicKey must be the 44-character base64 key from the dashboard", 3) end
  if #raw ~= 32 then error("publicKey must decode to exactly 32 bytes", 3) end
  return raw
end

--- Run the contract's verification steps; returns the trusted payload table.
-- Raises LatchberryError BAD_SIGNATURE / NONCE_MISMATCH / PRODUCT_MISMATCH /
-- FINGERPRINT_MISMATCH / CLOCK_SKEW. The envelope's `data` copy is ignored.
local function verifyEnvelope(envelope, pk, product, nonce, fingerprint, now, checkClock)
  if type(envelope) == "string" then
    local ok, v = Json.tryDecode(envelope)
    if not ok then raise("BAD_SIGNATURE", "Envelope is not valid JSON.") end
    envelope = v
  end
  if type(envelope) ~= "table" then raise("BAD_SIGNATURE", "Envelope must be a JSON object.") end
  local alg = envelope.alg
  if alg ~= nil and tostring(alg):lower() ~= "ed25519" then raise("BAD_SIGNATURE", "Unsupported algorithm " .. tostring(alg) .. ".") end
  if type(envelope.payload) ~= "string" then raise("BAD_SIGNATURE", "Envelope payload is missing.") end
  if type(envelope.signature) ~= "string" then raise("BAD_SIGNATURE", "Envelope signature is missing.") end
  local bytes = b64decode(envelope.payload)
  if not bytes then raise("BAD_SIGNATURE", "Envelope payload is not valid base64.") end
  local sig = b64decode(envelope.signature)
  if not sig then raise("BAD_SIGNATURE", "Envelope signature is not valid base64.") end
  if not Ed.verify(pk, bytes, sig) then raise("BAD_SIGNATURE", "Signature does not match the product public key.") end
  local ok, p = Json.tryDecode(bytes)
  if not ok then raise("BAD_SIGNATURE", "Signed payload is not valid JSON.") end
  if type(p) ~= "table" then raise("BAD_SIGNATURE", "Signed payload must be a JSON object.") end
  if nonce ~= nil and p.nonce ~= nonce then raise("NONCE_MISMATCH", "Response nonce does not match the request (possible replay).") end
  if p.product ~= product then raise("PRODUCT_MISMATCH", "Response is for product " .. tostring(p.product) .. ", not " .. tostring(product) .. ".") end
  if fingerprint ~= nil and p.fingerprint ~= nil and p.fingerprint ~= fingerprint then
    raise("FINGERPRINT_MISMATCH", "Response is bound to a different device.")
  end
  if checkClock then
    local issued = parseTime(p.issued_at)
    if issued ~= nil and now ~= nil and issued > now + CLOCK_SKEW then
      raise("CLOCK_SKEW", "Response was issued in the future; check the system clock.")
    end
  end
  return p
end

local function stripData(text)
  local ok, env = Json.tryDecode(text)
  if not ok or type(env) ~= "table" then return text end
  local parts = {}
  for _, k in ipairs({ "alg", "kid", "payload", "signature" }) do
    if env[k] ~= nil then parts[#parts + 1] = Json.encode(k) .. ":" .. Json.encode(env[k]) end
  end
  return "{" .. concat(parts, ",") .. "}"
end

-- ------------------------------------------------------------------- Result
local Result = {}
Result.__index = Result
Result.__tostring = function(r)
  return sfmt("Result(valid=%s, code=%s, offline=%s, cached=%s)", tostring(r.valid), tostring(r.code), tostring(r.offline), tostring(r.cached))
end

local function newResult(p, envelope, offline, cached, valid, code, detail)
  local r = setmetatable({}, Result)
  r.payload = p
  if valid == nil then r.valid = (p.valid ~= nil and p.valid ~= false) else r.valid = valid end
  r.code = tostring(code or p.code or (r.valid and "VALID" or "UNKNOWN"))
  if detail ~= nil then r.detail = detail else r.detail = p.detail end
  r.license = p.license
  r.machine = p.machine
  r.offline = offline == true
  r.cached = cached == true
  r.envelope = envelope
  r.type = p.type
  r.leaseExpiresAt = parseTime(p.lease_expires_at)
  r.recheckAfter = parseTime(p.recheck_after)
  r.expiresAt = type(p.license) == "table" and parseTime(p.license.expires_at) or nil
  r.entitlements = (type(p.license) == "table" and type(p.license.entitlements) == "table") and p.license.entitlements or {}
  return r
end

--- True if the license grants `entitlement`.
function Result:has(entitlement)
  for _, e in ipairs(self.entitlements) do if e == entitlement then return true end end
  return false
end

-- --------------------------------------------------------------------- HTTP
-- Default client endpoint: the Cloudflare edge. The origin (Vercel) is the client's
-- fallback and the admin client's default.
local DEFAULT_API_BASE = "https://latchberry-edge.latchberry.workers.dev/v1"
local ORIGIN_API_BASE = "https://latchberry.vercel.app/v1"
local VERSION = "1.0.1"

local function urlEncode(s)
  return (tostring(s):gsub("[^%w%-%._~]", function(c) return sfmt("%%%02X", sbyte(c)) end))
end

local function buildUrl(base, path, query)
  local url = base:gsub("/+$", "") .. "/" .. path:gsub("^/+", "")
  if query then
    local keys = {}
    for k, v in pairs(query) do if v ~= nil then keys[#keys + 1] = k end end
    tsort(keys)
    local parts = {}
    for _, k in ipairs(keys) do
      local v = query[k]
      if v == true then v = "true" elseif v == false then v = "false" end
      parts[#parts + 1] = urlEncode(k) .. "=" .. urlEncode(v)
    end
    if #parts > 0 then url = url .. (url:find("?", 1, true) and "&" or "?") .. concat(parts, "&") end
  end
  return url
end

local DEFAULT_ERR = { [400] = "invalid_request", [401] = "unauthorized", [402] = "plan_limit", [403] = "forbidden", [404] = "not_found", [409] = "conflict", [429] = "rate_limited" }

local function raiseForStatus(status, text)
  local parsed
  if text ~= nil and text ~= "" then
    local ok, v = Json.tryDecode(text)
    if ok then parsed = v end
  end
  if status >= 200 and status < 300 then
    if parsed == nil and text ~= nil and text ~= "" then raise("BAD_RESPONSE", "The API returned non-JSON content.", status) end
    return parsed
  end
  local err = type(parsed) == "table" and parsed.error or nil
  if type(err) == "table" then
    raise(tostring(err.code or "server_error"), tostring(err.message or ""), status, err.field, parsed)
  end
  raise(DEFAULT_ERR[status] or "server_error", "HTTP " .. tostring(status), status, nil, parsed or text)
end

-- transport(method, url, bodyText|nil, headers, timeout) -> status, text
-- (return nil, message or raise for a network failure)
local function doRequest(transport, method, url, body, headers, timeout)
  local ok, status, text = pcall(transport, method, url, body, headers, timeout)
  if not ok then
    if isLbError(status) then error(status, 0) end
    raise("NETWORK_ERROR", "Could not reach " .. url:gsub("%?.*$", "") .. ": " .. tostring(status))
  end
  if type(status) ~= "number" or status == 0 then
    raise("NETWORK_ERROR", "Could not reach " .. url:gsub("%?.*$", "") .. ": " .. tostring(text or "no response"))
  end
  return status, text or ""
end

-- Send to `primary`; on a network error, timeout, HTTP 429 or 5xx repeat the same request
-- once against `fallback` (if any). Every other status is final.
local function sendWithFallback(transport, method, primary, fallback, path, body, headers, timeout)
  local ok, status, text = pcall(doRequest, transport, method, primary .. path, body, headers, timeout)
  if not ok then
    local e = status
    if fallback == nil or not (isLbError(e) and e.code == "NETWORK_ERROR") then error(e, 0) end
    return doRequest(transport, method, fallback .. path, body, headers, timeout)
  end
  if fallback ~= nil and (status == 429 or status >= 500) then
    local ok2, s2, t2 = pcall(doRequest, transport, method, fallback .. path, body, headers, timeout)
    if ok2 then return s2, t2 end
    if isLbError(s2) and s2.code == "NETWORK_ERROR" then return status, text end -- keep the primary's 429/5xx
    error(s2, 0)
  end
  return status, text
end

-- Resolve (primary, fallback) from apiBase / fallbackApiBase options.
-- apiBase unset: edge + origin fallback. apiBase set: no fallback unless fallbackApiBase is set.
-- fallbackApiBase = false or "" turns the fallback off.
local function resolveBases(apiBase, fallbackApiBase)
  if apiBase == "" or apiBase == false then apiBase = nil end
  local primary = (apiBase or DEFAULT_API_BASE):gsub("/+$", "")
  local fb = fallbackApiBase
  if fb == nil and apiBase == nil then fb = ORIGIN_API_BASE end
  if fb == false or fb == "" then fb = nil end
  if fb ~= nil then fb = (tostring(fb):gsub("/+$", "")) end
  return primary, fb
end

-- ------------------------------------------------------------------- Client
local Client = {}
Client.__index = Client

--- opts: product, publicKey, apiBase, fallbackApiBase, timeout, publishableKey, version, platform,
-- autoFingerprint, clock (-> unix seconds), plus platform hooks set by the wrapper:
-- transport, store {read(name)->text|nil, write(name, text|nil)}, fingerprintFn, nonceFn, hostname.
function Client.new(opts)
  assert(type(opts) == "table", "Latchberry.new expects an options table")
  if type(opts.product) ~= "string" or opts.product == "" then error("product is required", 2) end
  local self = setmetatable({}, Client)
  self.product = opts.product
  self.publicKey = decodePublicKey(opts.publicKey or opts.public_key)
  local fb = opts.fallbackApiBase
  if fb == nil then fb = opts.fallback_api_base end
  self.apiBase, self.fallbackApiBase = resolveBases(opts.apiBase or opts.api_base, fb)
  self.timeout = opts.timeout or 10
  self.publishableKey = opts.publishableKey
  self.version = opts.version
  self.platform = opts.platform
  self.autoFingerprint = opts.autoFingerprint
  self._clock = opts.clock
  self._transport = opts.transport
  self._store = opts.store
  self._fingerprintFn = opts.fingerprintFn
  self._nonceFn = opts.nonceFn
  self._hostname = opts.hostname
  self._memory = {}
  return self
end

function Client:now()
  if self._clock then return self._clock() end
  return os.time()
end

function Client:fingerprint()
  if not self._fingerprintFn then error("fingerprint() is not available on this platform; pass a fingerprint", 2) end
  return self._fingerprintFn(self.product)
end

function Client:_resolveFp(fp)
  if fp == nil then
    if self.autoFingerprint then return self:fingerprint() end
    return nil
  end
  if fp == "" or fp == false then return nil end
  return fp
end

function Client:_headers()
  local h = { ["Content-Type"] = "application/json", ["Accept"] = "application/json" }
  if self.publishableKey then h["Authorization"] = "Bearer " .. self.publishableKey end
  return h
end

function Client:_nonce()
  if self._nonceFn then return self._nonceFn() end
  local t = {}
  for i = 1, 16 do t[i] = sfmt("%02x", math.random(0, 255)) end
  return concat(t)
end

function Client:_call(action, body, fp)
  local nonce = self:_nonce()
  local payload = { product = self.product, nonce = nonce }
  for k, v in pairs(body) do if v ~= nil then payload[k] = v end end
  if fp then payload.fingerprint = fp end
  local status, text = sendWithFallback(self._transport, "POST", self.apiBase, self.fallbackApiBase, "/client/" .. action, Json.encode(payload), self:_headers(), self.timeout)
  if status ~= 200 then
    raiseForStatus(status, text)
    raise("BAD_RESPONSE", "Unexpected HTTP " .. status .. ".", status)
  end
  local p = verifyEnvelope(text, self.publicKey, self.product, nonce, fp, self:now(), true)
  return newResult(p, stripData(text))
end

-- cache --------------------------------------------------------------------
function Client:_cacheName(key)
  return "lb_" .. ssub(toHex(sha256(self.product .. "|" .. key)), 1, 40) .. ".json"
end

local function copySlots(t)
  local r = {}
  if t then for k, v in pairs(t) do r[k] = v end end
  return r
end

function Client:_readSlots(key)
  local name = self:_cacheName(key)
  if not self._store then return copySlots(self._memory[name]) end
  local ok, text = pcall(self._store.read, name)
  if ok and type(text) == "string" then
    local ok2, data = Json.tryDecode(text)
    if ok2 and type(data) == "table" and type(data.slots) == "table" then
      local out = {}
      for k, v in pairs(data.slots) do if type(v) == "string" then out[k] = v end end
      return out
    end
  end
  return copySlots(self._memory[name])
end

function Client:_writeSlots(key, slots)
  local name = self:_cacheName(key)
  self._memory[name] = copySlots(slots)
  if not self._store then return end
  if next(slots) == nil then
    pcall(self._store.write, name, nil)
  else
    pcall(self._store.write, name, Json.encode({ v = 1, slots = slots }))
  end
end

function Client:_store_(key, result)
  if result.envelope == nil then return end
  if result.valid then
    local slots = self:_readSlots(key)
    slots[result.type == "lease" and "lease" or "last"] = result.envelope
    self:_writeSlots(key, slots)
  else
    self:clearCache(key)
  end
end

--- Forget every cached lease for `key`.
function Client:clearCache(key)
  self:_writeSlots(key, {})
end

--- Cached results for `key` that still verify, newest lease expiry first.
function Client:cached(key, fingerprint)
  local fp = self:_resolveFp(fingerprint)
  local list = {}
  for _, text in pairs(self:_readSlots(key)) do
    local ok, p = pcall(verifyEnvelope, text, self.publicKey, self.product, nil, fp, nil, false)
    if ok then
      local lk = type(p.license) == "table" and p.license.key or nil
      if lk == nil or lk == key then list[#list + 1] = newResult(p, text, false, true) end
    elseif not isLbError(p) then
      error(p, 0)
    end
  end
  tsort(list, function(a, b) return (a.leaseExpiresAt or huge) > (b.leaseExpiresAt or huge) end)
  return list
end

function Client:_offline(key, fp, err)
  local now = self:now()
  local good = {}
  for _, r in ipairs(self:cached(key, fp)) do if r.valid then good[#good + 1] = r end end
  for _, r in ipairs(good) do
    local exp = r.leaseExpiresAt
    if exp == nil or now < exp then
      r.offline = true
      return r
    end
  end
  if good[1] then
    local r = good[1]
    return newResult(r.payload, r.envelope, true, true, false, "LEASE_EXPIRED",
      "The server could not be reached and the offline lease has expired.")
  end
  error(err, 0)
end

local function needFp(fp, what)
  if not fp then error(what .. " needs a fingerprint", 3) end
end

-- public --------------------------------------------------------------------
--- Check a license. opts: fingerprint, version, force.
function Client:validate(key, opts)
  opts = opts or {}
  local fp = self:_resolveFp(opts.fingerprint)
  if not opts.force then
    local now = self:now()
    for _, r in ipairs(self:cached(key, fp)) do
      local ra, exp = r.recheckAfter, r.leaseExpiresAt
      if r.valid and ra ~= nil and now < ra and (exp == nil or now < exp) then return r end
    end
  end
  local ok, res = pcall(self._call, self, "validate", { key = key, version = opts.version or self.version, platform = self.platform }, fp)
  if not ok then
    if isLbError(res) and res.isNetwork then return self:_offline(key, fp, res) end
    error(res, 0)
  end
  self:_store_(key, res)
  return res
end

--- Bind this device to the license (idempotent). opts: fingerprint, name, version, meta.
function Client:activate(key, opts)
  opts = opts or {}
  local fp = self:_resolveFp(opts.fingerprint)
  needFp(fp, "activate")
  local name = opts.name
  if name == nil and self._hostname then name = self._hostname() end
  local res = self:_call("activate", { key = key, name = name, platform = self.platform, version = opts.version or self.version, meta = opts.meta }, fp)
  self:_store_(key, res)
  return res
end

--- Free this device's seat and forget the cached lease. opts: fingerprint.
function Client:deactivate(key, opts)
  opts = opts or {}
  local fp = self:_resolveFp(opts.fingerprint)
  needFp(fp, "deactivate")
  local res = self:_call("deactivate", { key = key }, fp)
  self:clearCache(key)
  return res
end

--- Keep a floating lease alive. opts: fingerprint.
function Client:heartbeat(key, opts)
  opts = opts or {}
  local fp = self:_resolveFp(opts.fingerprint)
  needFp(fp, "heartbeat")
  local res = self:_call("heartbeat", { key = key }, fp)
  self:_store_(key, res)
  return res
end

--- Check out an offline lease. opts: ttl (seconds), fingerprint.
function Client:checkout(key, opts)
  opts = opts or {}
  local fp = self:_resolveFp(opts.fingerprint)
  needFp(fp, "checkout")
  local res = self:_call("checkout", { key = key, ttl = opts.ttl }, fp)
  self:_store_(key, res)
  return res
end

--- Verify an offline license file (no network).
function Client:verifyOffline(fileText, fingerprint)
  if fingerprint == "" or fingerprint == false then fingerprint = nil end
  local p = verifyEnvelope(fileText, self.publicKey, self.product, nil, fingerprint, nil, false)
  local text = type(fileText) == "string" and fileText or nil
  local r = newResult(p, text)
  if r.valid then
    local exp = r.leaseExpiresAt
    if exp ~= nil and self:now() >= exp then
      return newResult(p, text, false, false, false, "LEASE_EXPIRED", "This offline license file has expired.")
    end
  end
  return r
end

--- Low-level: verify any signed envelope (string or table) against the pinned key.
function Client:verifyEnvelope(envelope, nonce, fingerprint)
  local p = verifyEnvelope(envelope, self.publicKey, self.product, nonce, fingerprint, self:now(), true)
  return newResult(p, type(envelope) == "string" and envelope or nil)
end

--- GET /client/ping -> { ok = true, time = ... }
function Client:ping()
  local status, text = sendWithFallback(self._transport, "GET", self.apiBase, self.fallbackApiBase, "/client/ping", nil, self:_headers(), self.timeout)
  return raiseForStatus(status, text)
end

-- snake_case aliases (match the contract's names)
Client.verify_offline = Client.verifyOffline
Client.verify_envelope = Client.verifyEnvelope
Client.clear_cache = Client.clearCache

-- -------------------------------------------------------------------- Admin
-- Server-side REST client (secret key). Never ship a secret key to players / customers.
local Admin = {}
Admin.__index = Admin

local function clean(t)
  local r = {}
  for k, v in pairs(t) do if v ~= nil then r[k] = v end end
  return r
end

function Admin.new(opts)
  assert(type(opts) == "table", "LatchberryAdmin.new expects an options table")
  local sk = opts.secretKey or opts.secret_key
  if type(sk) ~= "string" or sk == "" or sk:find("_pk_", 1, true) then
    error("LatchberryAdmin needs a secret key (lb_live_sk_... or lb_test_sk_...)", 2)
  end
  local self = setmetatable({}, Admin)
  self.secretKey = sk
  self.apiBase = (opts.apiBase or opts.api_base or ORIGIN_API_BASE):gsub("/+$", "")
  self.timeout = opts.timeout or 30
  self._transport = opts.transport
  self.testMode = ssub(sk, 1, 8) == "lb_test_"
  local a = self
  local q = urlEncode
  self.licenses = {
    create = function(o) o = o or {}; local b = clean(o); b.send_email = o.send_email == true or o.sendEmail == true; b.sendEmail = nil; return a:request("POST", "/licenses", b) end,
    get = function(idOrKey) return a:request("GET", "/licenses/" .. q(idOrKey)) end,
    list = function(o) o = o or {}; return a:requestList("/licenses", { product = o.product, status = o.status, email = o.email, q = o.q, limit = o.limit or 50, cursor = o.cursor }) end,
    update = function(id, fields) return a:request("PATCH", "/licenses/" .. q(id), fields or {}) end,
    suspend = function(id) return a:request("POST", "/licenses/" .. q(id) .. "/suspend", {}) end,
    reinstate = function(id) return a:request("POST", "/licenses/" .. q(id) .. "/reinstate", {}) end,
    revoke = function(id) return a:request("POST", "/licenses/" .. q(id) .. "/revoke", {}) end,
    renew = function(id, days) return a:request("POST", "/licenses/" .. q(id) .. "/renew", clean({ days = days })) end,
    resetMachines = function(id) return a:request("POST", "/licenses/" .. q(id) .. "/reset-machines", {}) end,
    offline = function(id, o) o = o or {}; return a:request("POST", "/licenses/" .. q(id) .. "/offline", clean({ fingerprint = o.fingerprint, expires_at = o.expires_at })) end,
    send = function(id) return a:request("POST", "/licenses/" .. q(id) .. "/send", {}) end,
  }
  self.products = {
    list = function(o) o = o or {}; return a:requestList("/products", { limit = o.limit, cursor = o.cursor }) end,
    create = function(o) return a:request("POST", "/products", clean(o or {})) end,
    get = function(id) return a:request("GET", "/products/" .. q(id)) end,
  }
  self.policies = {
    list = function(o) o = o or {}; return a:requestList("/policies", { product = o.product, limit = o.limit, cursor = o.cursor }) end,
    create = function(o) return a:request("POST", "/policies", clean(o or {})) end,
  }
  self.machines = {
    list = function(license) return a:requestList("/machines", { license = license }) end,
    delete = function(id) return a:request("DELETE", "/machines/" .. q(id)) end,
  }
  return self
end

function Admin:_raw(method, path, body, query)
  local headers = { ["Authorization"] = "Bearer " .. self.secretKey, ["Accept"] = "application/json" }
  local text
  if body ~= nil then headers["Content-Type"] = "application/json"; text = Json.encode(body) end
  local status, resp = doRequest(self._transport, method, buildUrl(self.apiBase, path, query), text, headers, self.timeout)
  return raiseForStatus(status, resp)
end

--- Call any endpoint; returns its `data` field.
function Admin:request(method, path, body, query)
  local res = self:_raw(method, path, body, query)
  if type(res) == "table" and res.data ~= nil then return res.data end
  return res
end

--- GET a list endpoint; returns items, nextCursor.
function Admin:requestList(path, query)
  local res = self:_raw("GET", path, nil, query)
  if type(res) == "table" then return res.data or {}, res.next_cursor end
  return {}, nil
end

function Admin:me() return self:request("GET", "/me") end

-- shared internals exposed for tests / advanced use
local Core = {
  VERSION = VERSION, DEFAULT_API_BASE = DEFAULT_API_BASE, ORIGIN_API_BASE = ORIGIN_API_BASE,
  sendWithFallback = sendWithFallback, resolveBases = resolveBases,
  Client = Client, Admin = Admin, Result = Result, Json = Json, Ed25519 = Ed,
  sha256 = sha256, sha512 = sha512, b64encode = b64encode, b64decode = b64decode,
  toHex = toHex, fromHex = fromHex, parseTime = parseTime, formatTime = formatTime,
  verifyEnvelope = verifyEnvelope, newError = newError, isError = isLbError,
}

-- ===========================================================================
-- Lua platform layer: HTTP (your function, LuaSocket+LuaSec, or curl), file
-- cache, machine fingerprint, nonce.
-- ===========================================================================
local IS_WINDOWS = package and package.config and ssub(package.config, 1, 1) == "\\"

local function shellQuote(s)
  s = tostring(s)
  if IS_WINDOWS then return '"' .. s:gsub('"', '\\"') .. '"' end
  return "'" .. s:gsub("'", "'\\''") .. "'"
end

local function readFile(path, mode)
  local f = io.open(path, mode or "rb")
  if not f then return nil end
  local d = f:read("*a")
  f:close()
  return d
end

local function popenRead(cmd)
  if not io.popen then return nil end
  local ok, f = pcall(io.popen, cmd)
  if not ok or not f then return nil end
  local out = f:read("*a")
  f:close()
  return out
end

-- HTTP via LuaSocket + LuaSec (if installed) ---------------------------------
local function luasocketTransport()
  local okH, https = pcall(require, "ssl.https")
  local okL, ltn12 = pcall(require, "ltn12")
  if not (okH and okL) then return nil end
  local okS, http = pcall(require, "socket.http")
  return function(method, url, body, headers, timeout)
    local sink = {}
    local hdrs = {}
    for k, v in pairs(headers or {}) do hdrs[k] = v end
    hdrs["User-Agent"] = "latchberry-lua/" .. VERSION
    if body then hdrs["Content-Length"] = tostring(#body) end
    local mod = (url:sub(1, 5) == "https") and https or (okS and http or https)
    if mod.TIMEOUT ~= nil then mod.TIMEOUT = timeout end
    local ok, code = mod.request({
      url = url, method = method, headers = hdrs,
      source = body and ltn12.source.string(body) or nil,
      sink = ltn12.sink.table(sink),
    })
    if not ok or type(code) ~= "number" then return nil, tostring(code) end
    return code, table.concat(sink)
  end
end

-- HTTP via the curl command line (Windows 10+, macOS, most Linux) ------------
local function curlTransport(method, url, body, headers, timeout)
  if not io.popen then return nil, "io.popen is not available" end
  local args = { "curl", "-sS", "-X", method, "-m", tostring(math.ceil(timeout or 10)), "-w", shellQuote("\n%{http_code}"),
    "-A", shellQuote("latchberry-lua/" .. VERSION) }
  local keys = {}
  for k in pairs(headers or {}) do keys[#keys + 1] = k end
  tsort(keys)
  for _, k in ipairs(keys) do
    args[#args + 1] = "-H"
    args[#args + 1] = shellQuote(k .. ": " .. headers[k])
  end
  local tmp
  if body then
    tmp = os.tmpname()
    local f = io.open(tmp, "wb")
    if not f then return nil, "cannot write temp file" end
    f:write(body)
    f:close()
    args[#args + 1] = "--data-binary"
    args[#args + 1] = shellQuote("@" .. tmp)
  end
  args[#args + 1] = shellQuote(url)
  local out = popenRead(concat(args, " ") .. (IS_WINDOWS and " 2>NUL" or " 2>/dev/null"))
  if tmp then os.remove(tmp) end
  if not out then return nil, "curl failed" end
  local text, code = out:match("^(.*)\n(%d%d%d)%s*$")
  code = tonumber(code)
  if not code or code == 0 then return nil, "curl could not connect" end
  return code, text
end

-- File cache ----------------------------------------------------------------
local function fileStore(dir)
  local sep = IS_WINDOWS and "\\" or "/"
  dir = dir:gsub("[/\\]+$", "")
  local made = false
  return {
    read = function(name) return readFile(dir .. sep .. name) end,
    write = function(name, text)
      local path = dir .. sep .. name
      if text == nil then os.remove(path) return end
      if not made then
        local probe = io.open(dir .. sep .. ".lb_probe", "wb")
        if probe then probe:close(); os.remove(dir .. sep .. ".lb_probe")
        else os.execute(IS_WINDOWS and ('mkdir ' .. shellQuote(dir) .. ' >NUL 2>NUL') or ('mkdir -p ' .. shellQuote(dir) .. ' 2>/dev/null')) end
        made = true
      end
      local tmp = path .. ".tmp"
      local f = io.open(tmp, "wb")
      if not f then return end
      f:write(text)
      f:close()
      os.remove(path)
      os.rename(tmp, path)
    end,
  }
end

local function defaultCacheDir()
  if IS_WINDOWS then
    local root = os.getenv("LOCALAPPDATA") or ((os.getenv("USERPROFILE") or ".") .. "\\AppData\\Local")
    return root .. "\\Latchberry\\cache"
  end
  local home = os.getenv("HOME") or "."
  if readFile("/System/Library/CoreServices/SystemVersion.plist") then return home .. "/Library/Caches/Latchberry" end
  return (os.getenv("XDG_CACHE_HOME") or (home .. "/.cache")) .. "/latchberry"
end

-- Machine id / fingerprint ------------------------------------------------------
local cachedMachineId
local function machineId()
  if cachedMachineId then return cachedMachineId end
  local v
  if IS_WINDOWS then
    local out = popenRead('reg query "HKLM\\SOFTWARE\\Microsoft\\Cryptography" /v MachineGuid /reg:64 2>NUL')
      or popenRead('reg query "HKLM\\SOFTWARE\\Microsoft\\Cryptography" /v MachineGuid 2>NUL')
    v = out and out:match("MachineGuid%s+REG_SZ%s+([%w%-]+)")
  else
    if readFile("/System/Library/CoreServices/SystemVersion.plist") then
      local out = popenRead("ioreg -rd1 -c IOPlatformExpertDevice 2>/dev/null")
      v = out and out:match('"IOPlatformUUID"%s*=%s*"([^"]+)"')
    end
    if not v then
      for _, p in ipairs({ "/etc/machine-id", "/var/lib/dbus/machine-id", "/etc/hostid" }) do
        local d = readFile(p, "r")
        d = d and d:match("^%s*(.-)%s*$")
        if d and d ~= "" then v = d break end
      end
    end
  end
  if not v or v == "" then
    local host = os.getenv("COMPUTERNAME") or os.getenv("HOSTNAME") or (popenRead("hostname") or ""):match("^%s*(.-)%s*$")
    v = (host ~= "" and host or "unknown-host")
  end
  cachedMachineId = v:match("^%s*(.-)%s*$"):lower()
  return cachedMachineId
end

local function fingerprintFor(product)
  return toHex(sha256(product .. ":" .. machineId()))
end

local function randomNonce()
  local f = io.open("/dev/urandom", "rb")
  if f then
    local b = f:read(16)
    f:close()
    if b and #b == 16 then return toHex(b) end
  end
  local t = {}
  for i = 1, 16 do t[i] = sfmt("%02x", math.random(0, 255)) end
  return concat(t)
end

local function hostname()
  local h = os.getenv("COMPUTERNAME") or os.getenv("HOSTNAME")
  if h and h ~= "" then return h end
  local out = popenRead(IS_WINDOWS and "hostname 2>NUL" or "hostname 2>/dev/null")
  out = out and out:match("^%s*(.-)%s*$")
  return (out ~= "" and out) or nil
end

local seeded = false
local function pickTransport(opts)
  if not seeded then math.randomseed(os.time() + floor((os.clock() * 1e6) % 1e6)); seeded = true end
  if opts.http then
    return function(method, url, body, headers, timeout) return opts.http(method, url, body, headers, timeout) end
  end
  return luasocketTransport() or curlTransport
end

-- Public API ------------------------------------------------------------------
local Latchberry = {}
Latchberry.__index = function(t, k) return Latchberry[k] or Client[k] end

--- Latchberry.new{ product, publicKey, apiBase?, fallbackApiBase?, timeout?, cacheDir?, store?, http?,
--   publishableKey?, version?, platform?, autoFingerprint? (default true), clock? }
-- cacheDir: folder for the signed lease cache (true = per-user default folder,
--   nil/false = memory only). store: custom {read(name), write(name, text|nil)},
--   e.g. backed by love.filesystem.
-- http: function(method, url, body, headers, timeout) -> status, text
--   (return nil, err on network failure). Default: LuaSocket+LuaSec, else curl.
-- apiBase: default the edge (DEFAULT_API_BASE) with the origin (ORIGIN_API_BASE) as a
--   one-retry fallback on network error / timeout / 429 / 5xx. Setting apiBase turns the
--   fallback off unless fallbackApiBase is also set; fallbackApiBase = false or "" = off.
function Latchberry.new(opts)
  assert(type(opts) == "table", "Latchberry.new expects an options table")
  local o = {}
  for k, v in pairs(opts) do o[k] = v end
  o.transport = pickTransport(opts)
  if opts.store then
    o.store = opts.store
  elseif opts.cacheDir == true then
    o.store = fileStore(defaultCacheDir())
  elseif type(opts.cacheDir) == "string" then
    o.store = fileStore(opts.cacheDir)
  end
  if o.autoFingerprint == nil then o.autoFingerprint = true end
  o.platform = opts.platform or (IS_WINDOWS and "windows" or "lua")
  o.fingerprintFn = opts.fingerprintFn or fingerprintFor
  o.nonceFn = opts.nonceFn or randomNonce
  o.hostname = hostname
  local c = Client.new(o)
  return setmetatable(c, Latchberry)
end

--- Fetch a product's public key (tooling helper; pin the key in your app instead).
function Latchberry.fetchPublicKey(product, apiBase, http)
  local transport = pickTransport({ http = http })
  local base, fb = resolveBases(apiBase, nil)
  local status, text = sendWithFallback(transport, "GET", base, fb, "/client/products/" .. urlEncode(product) .. "/public-key", nil, { Accept = "application/json" }, 10)
  local data = raiseForStatus(status, text) or {}
  return data.public_key
end

--- Server-side admin client: LatchberryAdmin{ secretKey, apiBase?, timeout?, http? }
function Latchberry.Admin(opts)
  local o = {}
  for k, v in pairs(opts or {}) do o[k] = v end
  o.transport = pickTransport(opts or {})
  return Admin.new(o)
end

Latchberry.VERSION = VERSION
Latchberry.DEFAULT_API_BASE = DEFAULT_API_BASE
Latchberry.ORIGIN_API_BASE = ORIGIN_API_BASE
Latchberry.machineId = machineId
Latchberry.fingerprintFor = fingerprintFor
Latchberry.isError = isLbError
Latchberry.Error = LatchberryError
Latchberry.core = Core

return Latchberry
