-- 1.0.1 fallback cases (edge default + one-retry origin fallback) against two real mock servers:
-- sdks/js/test/mock-server.mjs (Node 18+; path override: LB_MOCK_SERVER). Needs io.popen + curl.
-- Used by test_vectors.lua (Lua build) and test_luau_shim.lua (Luau build, with opts.transport).
--   return function(Latchberry, opts) -> failures
return function(Latchberry, opts)
  opts = opts or {}
  local PK = "ebVWLo/mVPlAeLES6KmLp5AfhTrmlb7X4OORC60ElmQ=" -- the shared vector key (seed bytes 1..32)
  local results = {}
  local function check(name, fn)
    local ok, err = pcall(fn)
    if not ok then err = "exception " .. tostring(err) end
    results[#results + 1] = { name, err }
  end
  local function report()
    local failed = 0
    for _, r in ipairs(results) do
      if r[2] then failed = failed + 1 end
      print((r[2] and "FAIL " or "PASS ") .. r[1] .. (r[2] and (": " .. r[2]) or ""))
    end
    print(string.format("\n%d/%d passed (fallback cases, %s)", #results - failed, #results, opts.label or _VERSION))
    return failed
  end

  check("fallback defaults: edge primary, origin fallback (no network)", function()
    local function mk(o) o.product = "prod_TEST01"; o.publicKey = PK; o.transport = opts.transport; return Latchberry.new(o) end
    local d = mk({})
    local c = mk({ apiBase = "https://x.example/v1" })
    local off = mk({ fallbackApiBase = "" })
    local offFalse = mk({ fallbackApiBase = false })
    local both = mk({ apiBase = "https://x.example/v1", fallbackApiBase = "https://y.example/v1/" })
    local admin = Latchberry.Admin({ secretKey = "lb_test_sk_x", transport = opts.transport })
    local ok = d.apiBase == "https://latchberry-edge.latchberry.workers.dev/v1" and d.fallbackApiBase == "https://latchberry.vercel.app/v1"
      and Latchberry.DEFAULT_API_BASE == d.apiBase and Latchberry.ORIGIN_API_BASE == d.fallbackApiBase
      and c.fallbackApiBase == nil and c.apiBase == "https://x.example/v1" and off.fallbackApiBase == nil
      and offFalse.fallbackApiBase == nil and off.apiBase == Latchberry.DEFAULT_API_BASE
      and both.fallbackApiBase == "https://y.example/v1" and admin.apiBase == Latchberry.ORIGIN_API_BASE
      and Latchberry.VERSION == "1.0.1"
    if ok then return nil end
    return table.concat({ tostring(d.apiBase), tostring(d.fallbackApiBase), tostring(c.fallbackApiBase), tostring(off.fallbackApiBase), tostring(admin.apiBase) }, " ")
  end)

  local here = (arg and arg[0] or ""):match("^(.*)[/\\][^/\\]*$") or "."
  local mockPath = os.getenv("LB_MOCK_SERVER") or (here .. "/../../js/test/mock-server.mjs")
  local f = io.open(mockPath, "rb")
  if not f or not io.popen then
    check("fallback: mock servers available", function() return "mock server not found at " .. mockPath .. " (set LB_MOCK_SERVER)" end)
    return report()
  end
  f:close()

  local function sh(s) return "'" .. tostring(s):gsub("'", "'\\''") .. "'" end
  local function curl(method, url, body)
    local cmd = "curl -sS -m 5 -X " .. method .. " -H 'Content-Type: application/json'"
    if body then cmd = cmd .. " --data-binary " .. sh(body) end
    local p = io.popen(cmd .. " " .. sh(url) .. " 2>/dev/null")
    local out = p:read("*a"); p:close()
    return out
  end
  local function start()
    local p = io.popen("node " .. sh(mockPath) .. " 2>/dev/null & echo PID $!")
    local pid, port
    for _ = 1, 2 do
      local line = p:read("*l") or ""
      pid = pid or line:match("^PID (%d+)")
      port = port or line:match("^LISTENING (%d+)")
    end
    assert(pid and port, "mock server did not start")
    return { pipe = p, pid = pid, url = "http://127.0.0.1:" .. port .. "/v1" }
  end
  local A, B = start(), start()
  local good, bad = A.url, B.url
  local function control(base, mode) curl("POST", base:gsub("/v1$", "/__control"), '{"mode":"' .. mode .. '"}') end
  local function hits(base) return tonumber(curl("GET", base:gsub("/v1$", "/__state")):match('"hits":(%d+)')) end
  local function delta(fn)
    local b0, g0 = hits(bad), hits(good)
    local r = fn()
    return r, hits(bad) - b0, hits(good) - g0
  end
  local KEY, FP = "FBCK-0000-0000-0001", "fb-device-lua-1"
  local function client(primary, fallback)
    return Latchberry.new({ product = "prod_TEST01", publicKey = PK, apiBase = primary, fallbackApiBase = fallback,
      timeout = 3, autoFingerprint = false, transport = opts.transport })
  end
  local function fbClient(primary) return client(primary, good) end
  local function code(fn)
    local ok, e = pcall(fn)
    if ok then return "no error" end
    return Latchberry.isError(e) and e.code or tostring(e)
  end

  check("fallback: setup (license + device on the fallback server)", function()
    Latchberry.Admin({ secretKey = "lb_test_sk_mock", apiBase = good, transport = opts.transport }).licenses.create({ product = "prod_TEST01", key = KEY })
    local r = client(good, nil):activate(KEY, { fingerprint = FP })
    return (not r.valid) and "activate failed" or nil
  end)
  for _, c in ipairs({ { "ratelimit", "fallback_on_429" }, { "down", "fallback_on_503" } }) do
    check(c[2], function()
      control(bad, c[1])
      local r, db, dg = delta(function() return fbClient(bad):validate(KEY, { fingerprint = FP, force = true }) end)
      if r.valid and not r.offline and db == 1 and dg == 1 then return nil end
      return r.code .. " hits " .. db .. "/" .. dg
    end)
  end
  check("fallback_on_refused", function()
    local g0 = hits(good)
    local r = fbClient("http://127.0.0.1:9/v1"):validate(KEY, { fingerprint = FP, force = true })
    local dg = hits(good) - g0
    if r.valid and not r.offline and dg == 1 then return nil end
    return r.code .. " fallback hits " .. dg
  end)
  check("fallback: activate/heartbeat/checkout/ping also fall back", function()
    control(bad, "down")
    local c = fbClient(bad)
    local ok, db, dg = delta(function()
      return c:activate(KEY, { fingerprint = FP }).valid and c:heartbeat(KEY, { fingerprint = FP }).type == "heartbeat"
        and c:checkout(KEY, { ttl = 3600, fingerprint = FP }).valid and c:ping().ok == true
    end)
    if ok and db == 4 and dg == 4 then return nil end
    return "ok=" .. tostring(ok) .. " hits " .. db .. "/" .. dg
  end)
  for _, c in ipairs({ { "notfound", "not_found" }, { "badreq", "invalid_request" } }) do
    check("no_fallback_on_4xx (" .. c[1] .. ")", function()
      control(bad, c[1])
      local g0 = hits(good)
      local got = code(function() fbClient(bad):validate(KEY, { fingerprint = FP, force = true }) end)
      local dg = hits(good) - g0
      if got == c[2] and dg == 0 then return nil end
      return got .. " fallback hits " .. dg
    end)
  end
  check("no_fallback_when_api_base_set", function()
    control(bad, "down")
    local c = client(bad, nil)
    if c.fallbackApiBase ~= nil then return "fallback configured" end
    local g0 = hits(good)
    local ok, e = pcall(c.validate, c, KEY, { fingerprint = FP, force = true })
    local dg = hits(good) - g0
    if not ok and Latchberry.isError(e) and e.isNetwork and dg == 0 then return nil end
    return tostring(e) .. " fallback hits " .. dg
  end)
  check("both_down_uses_lease", function()
    control(bad, "down")
    local c = fbClient(bad)
    local first = c:validate(KEY, { fingerprint = FP, force = true })
    control(good, "down")
    local ok, r = pcall(c.validate, c, KEY, { fingerprint = FP, force = true })
    control(good, "normal")
    if not ok then return "raised " .. tostring(r) end
    if first.valid and not first.offline and r.valid and r.offline then return nil end
    return first.code .. " / " .. r.code
  end)

  for _, m in ipairs({ A, B }) do
    os.execute("kill " .. m.pid .. " 2>/dev/null")
    m.pipe:close()
  end
  return report()
end
