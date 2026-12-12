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
