-- Runs the built Roblox module (../luau/Latchberry.luau) under plain Lua 5.3/5.4 with
-- shims for bit32, game:GetService, DateTime. Checks the Luau build's logic, not Roblox itself.
--   lua5.4 tests/test_luau_shim.lua
local dir = (arg and arg[0] or ""):match("^(.*)[/\\][^/\\]*$") or "."
bit32 = load([[return {
  band = function(a, b) return (a & b) & 0xffffffff end, bor = function(a, b) return (a | b) & 0xffffffff end,
  bxor = function(a, b) return (a ~ b) & 0xffffffff end, bnot = function(a) return (~a) & 0xffffffff end,
  rshift = function(a, n) return (a & 0xffffffff) >> n end, lshift = function(a, n) return (a << n) & 0xffffffff end }]])()
local services = {
  HttpService = { GenerateGUID = function() return "0123ABCD-4567-89AB-CDEF-0123456789AB" end,
    RequestAsync = function() error("HttpService is not enabled") end },
  RunService = { IsClient = function() return false end },
}
game = { GameId = 12345, PlaceId = 678, GetService = function(_, n) return services[n] end }
DateTime = { now = function() return { UnixTimestampMillis = os.time() * 1000 } end }
local load_ = load
load = nil -- Luau has no load(); make sure the build does not need it
local chunk = assert(loadfile(dir .. "/../../luau/Latchberry.luau"))
local Latchberry = chunk()
load = load_
local f = assert(io.open(dir .. "/vectors.json", "rb"))
local text = f:read("*a"); f:close()
local failed = dofile(dir .. "/suite.lua")(Latchberry, text, { label = "Luau build via " .. _VERSION .. " + bit32 shim" })
-- Roblox-specific bits
local lb = Latchberry.new({ product = "prod_X", publicKey = "ebVWLo/mVPlAeLES6KmLp5AfhTrmlb7X4OORC60ElmQ=" })
local fp = lb:fingerprint()
local want = Latchberry.sha256Hex("prod_X:12345")
print((fp == want and "PASS" or "FAIL") .. " roblox fingerprint = sha256(product:GameId)")
local ok, e = pcall(lb.validate, lb, "KEY")
print(((not ok and Latchberry.isError(e) and e.code == "NETWORK_ERROR") and "PASS" or "FAIL") .. " HttpService failure -> NETWORK_ERROR")
-- Fallback cases with HttpService:RequestAsync emulated by curl (still Lua 5.4, not Roblox).
if not (arg and arg[1] == "--no-mock") then
  local function sh(s) return "'" .. tostring(s):gsub("'", "'\\''") .. "'" end
  services.HttpService.RequestAsync = function(_, req)
    local cmd = { "curl -sS -m 5 -X", req.Method, "-w", sh("\n%{http_code}") }
    for k, v in pairs(req.Headers or {}) do cmd[#cmd + 1] = "-H " .. sh(k .. ": " .. v) end
    if req.Body then cmd[#cmd + 1] = "--data-binary " .. sh(req.Body) end
    cmd[#cmd + 1] = sh(req.Url) .. " 2>/dev/null"
    local p = io.popen(table.concat(cmd, " ")); local out = p:read("*a"); p:close()
    local body, code = out:match("^(.*)\n(%d%d%d)%s*$")
    if not code or code == "000" then error("HttpError: ConnectFail") end
    return { Success = tonumber(code) < 400, StatusCode = tonumber(code), Body = body }
  end
  failed = failed + dofile(dir .. "/fallback_suite.lua")(Latchberry, { label = "Luau build via " .. _VERSION .. ", HttpService emulated with curl" })
end
services.RunService.IsClient = function() return true end
print((not pcall(Latchberry.new, { product = "p", publicKey = "ebVWLo/mVPlAeLES6KmLp5AfhTrmlb7X4OORC60ElmQ=" }) and "PASS" or "FAIL") .. " refuses to run on the client")
os.exit(failed == 0 and 0 or 1)
