-- ===========================================================================
-- Roblox platform layer. SERVER ONLY: HttpService cannot be used from the
-- client, and a LocalScript could be edited by exploiters anyway.
-- ===========================================================================
local HttpService = game:GetService("HttpService")
local RunService = game:GetService("RunService")

local ALLOWED_HEADERS = { ["Content-Type"] = true, ["Authorization"] = true }

local function robloxTransport(method, url, body, headers, _timeout)
  local h = {}
  for k, v in pairs(headers or {}) do
    if ALLOWED_HEADERS[k] then h[k] = v end
  end
  h["X-Latchberry-Sdk"] = "luau/" .. VERSION
  local req = { Url = url, Method = method, Headers = h }
  if body then req.Body = body end
  local ok, res = pcall(function() return HttpService:RequestAsync(req) end)
  if not ok then return nil, tostring(res) end
  return res.StatusCode, res.Body or ""
end

local function nowSeconds()
  local ok, dt = pcall(function() return DateTime.now().UnixTimestampMillis end)
  if ok and type(dt) == "number" then return dt / 1000 end
  return os.time()
end

local function guidNonce()
  return (HttpService:GenerateGUID(false):gsub("-", ""):lower())
end

--- sha256 hex of product .. ":" .. id  (id = game.GameId by default, or e.g. a player's UserId)
local function fingerprintFor(product, id)
  return toHex(sha256(product .. ":" .. string.lower(tostring(id))))
end

local Latchberry = {}
Latchberry.__index = function(_, k) return Latchberry[k] or Client[k] end

--- Latchberry.new({ product, publicKey, apiBase?, fallbackApiBase?, timeout?, publishableKey?, version?,
--   autoFingerprint? (default false), store? {read(name)->text|nil, write(name, text|nil)}, clock? })
function Latchberry.new(opts)
  assert(type(opts) == "table", "Latchberry.new expects an options table")
  if RunService:IsClient() then
    error("Latchberry must run on the server (Script / ServerScriptService), never in a LocalScript", 2)
  end
  local o = {}
  for k, v in pairs(opts) do o[k] = v end
  o.transport = opts.transport or robloxTransport
  o.platform = opts.platform or "roblox"
  if o.autoFingerprint == nil then o.autoFingerprint = false end
  o.clock = opts.clock or nowSeconds
  o.nonceFn = opts.nonceFn or guidNonce
  o.fingerprintFn = opts.fingerprintFn or function(product) return fingerprintFor(product, game.GameId) end
  o.hostname = function() return "Roblox place " .. tostring(game.PlaceId) end
  local c = Client.new(o)
  return setmetatable(c, Latchberry)
end

--- Fingerprint from any stable id, e.g. client:fingerprintFor(player.UserId).
function Latchberry:fingerprintFor(id)
  return fingerprintFor(self.product, id)
end

--- Server-side admin client (secret key). Only from a server Script; never put
-- a secret key anywhere a client can read it (ReplicatedStorage, LocalScripts).
function Latchberry.Admin(opts)
  if RunService:IsClient() then error("LatchberryAdmin must run on the server", 2) end
  local o = {}
  for k, v in pairs(opts or {}) do o[k] = v end
  o.transport = o.transport or robloxTransport
  return Admin.new(o)
end

Latchberry.VERSION = VERSION
Latchberry.DEFAULT_API_BASE = DEFAULT_API_BASE
Latchberry.ORIGIN_API_BASE = ORIGIN_API_BASE
Latchberry.sha256Hex = function(s) return toHex(sha256(s)) end
Latchberry.isError = isLbError
Latchberry.Error = LatchberryError
Latchberry.core = Core

return Latchberry
