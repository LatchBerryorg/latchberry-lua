-- Run: lua tests/test_vectors.lua   (from the sdks/lua folder; Lua 5.1-5.4 / LuaJIT)
local dir = (arg and arg[0] or ""):match("^(.*)[/\\][^/\\]*$") or "."
package.path = dir .. "/../?.lua;" .. dir .. "/?.lua;" .. package.path
local Latchberry = require("latchberry")
local f = assert(io.open(dir .. "/vectors.json", "rb"))
local text = f:read("*a"); f:close()
local label = _VERSION .. (jit and (" / " .. jit.version) or "")
local failed = dofile(dir .. "/suite.lua")(Latchberry, text, { label = label })
if not (arg and arg[1] == "--no-mock") then
  failed = failed + dofile(dir .. "/fallback_suite.lua")(Latchberry, { label = label .. ", default HTTP transport" })
end
os.exit(failed == 0 and 0 or 1)
