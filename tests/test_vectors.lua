-- Run: lua tests/test_vectors.lua   (from the sdks/lua folder; Lua 5.1-5.4 / LuaJIT)
local dir = (arg and arg[0] or ""):match("^(.*)[/\\][^/\\]*$") or "."
package.path = dir .. "/../?.lua;" .. dir .. "/?.lua;" .. package.path
local Latchberry = require("latchberry")
local f = assert(io.open(dir .. "/vectors.json", "rb"))
local text = f:read("*a"); f:close()
local failed = dofile(dir .. "/suite.lua")(Latchberry, text, { label = _VERSION .. (jit and (" / " .. jit.version) or "") })
os.exit(failed == 0 and 0 or 1)
