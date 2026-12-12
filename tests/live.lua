-- Live check against the deployed API with default settings (edge first, origin fallback).
-- Single calls only; no device is activated. Needs network + curl or LuaSec.
--   lua tests/live.lua <already activated test fingerprint>
local dir = (arg and arg[0] or ""):match("^(.*)[/\\][^/\\]*$") or "."
package.path = dir .. "/../?.lua;" .. package.path
local Latchberry = require("latchberry")
local PRODUCT, PK, KEY = "prod_zN5WnJXf94", "0sYNXlXaHI4h++GEGLJauvOsMMCWCPLVTpxOm+PMOlA=", "EMHL-U5XW-S62X-TP3M"
local FP = arg[1] or os.getenv("LB_LIVE_FP")
local lb = Latchberry.new({ product = PRODUCT, publicKey = PK, autoFingerprint = false })
local failed = 0
local function report(name, ok, extra)
  if not ok then failed = failed + 1 end
  print((ok and "PASS " or "FAIL ") .. name .. (ok and "" or (": " .. tostring(extra))))
end
report("live: defaults are edge + origin fallback", lb.apiBase == Latchberry.DEFAULT_API_BASE and lb.fallbackApiBase == Latchberry.ORIGIN_API_BASE, lb.apiBase)
local ok, r = pcall(lb.validate, lb, KEY, { fingerprint = FP, force = true })
report("live: validate test fingerprint -> VALID", ok and r.valid and not r.offline, ok and (r.code .. " " .. tostring(r.detail)) or r)
ok, r = pcall(lb.validate, lb, KEY, { fingerprint = "", force = true })
report("live: validate without fingerprint -> signed NOT_ACTIVATED", ok and not r.valid and r.code == "NOT_ACTIVATED" and r.envelope ~= nil, ok and r.code or r)
print(string.format("\n%d/3 passed (live API, %s)", 3 - failed, _VERSION))
os.exit(failed == 0 and 0 or 1)
