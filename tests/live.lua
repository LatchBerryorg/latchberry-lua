-- Live check against the real API (needs network + curl or LuaSec).
--   lua tests/live.lua [--activate]
local dir = (arg and arg[0] or ""):match("^(.*)[/\\][^/\\]*$") or "."
package.path = dir .. "/../?.lua;" .. package.path
local Latchberry = require("latchberry")
local PRODUCT, PK, KEY = "prod_zN5WnJXf94", "0sYNXlXaHI4h++GEGLJauvOsMMCWCPLVTpxOm+PMOlA=", "EMHL-U5XW-S62X-TP3M"
local SHARED_FP = "d3058c2ad26b99b0718648003cec1a7330d59ac1d64af232b4173a7c46d967ec" -- the one test device
local lb = Latchberry.new({ product = PRODUCT, publicKey = PK, autoFingerprint = false })
local ping = lb:ping()
print("ping", ping.ok, ping.time)
local okK, k = pcall(Latchberry.fetchPublicKey, PRODUCT)
print("public key endpoint:", okK and (k == PK and "matches pinned key" or "MISMATCH") or ("error " .. tostring(k)))
local r = lb:validate(KEY, { force = true })
print("validate (no fingerprint):", r.valid, r.code, "signed+verified, license", r.license and r.license.id)
if arg[1] == "--activate" then
  r = lb:activate(KEY, { fingerprint = SHARED_FP, name = "sdk-matrix-test (lua)" })
  print("activate:", r.valid, r.code, r.machine and r.machine.id)
  r = lb:validate(KEY, { fingerprint = SHARED_FP, force = true })
  print("validate (activated fp):", r.valid, r.code, "recheck_after", r.recheckAfter and Latchberry.core.formatTime(r.recheckAfter))
  r = lb:validate(KEY, { fingerprint = SHARED_FP })
  print("validate again (cache):", r.valid, r.code, "cached", r.cached)
end
local bad = Latchberry.new({ product = PRODUCT, publicKey = "ebVWLo/mVPlAeLES6KmLp5AfhTrmlb7X4OORC60ElmQ=", autoFingerprint = false })
local ok, e = pcall(bad.validate, bad, KEY, { force = true })
print("wrong pinned key rejected:", (not ok) and e.code)
