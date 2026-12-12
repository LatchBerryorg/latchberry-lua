-- Forces the pure-arithmetic bit fallback (what plain Lua 5.1 uses) and reruns the suite.
local dir = (arg and arg[0] or ""):match("^(.*)[/\\][^/\\]*$") or "."
local f = assert(io.open(dir .. "/../latchberry.lua", "rb")); local src = f:read("*a"); f:close()
local env = setmetatable({ require = function() error("no") end }, { __index = function(_, k) if k == "load" or k == "bit32" then return nil end return _G[k] end })
local Latchberry = assert(load(src, "=latchberry.lua", "t", env))()
local g = assert(io.open(dir .. "/vectors.json", "rb")); local text = g:read("*a"); g:close()
local failed = dofile(dir .. "/suite.lua")(Latchberry, text, { label = "Lua 5.1-style arithmetic bit fallback", timingRuns = 1 })
os.exit(failed == 0 and 0 or 1)
