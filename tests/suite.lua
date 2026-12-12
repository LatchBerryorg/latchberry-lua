-- Shared Latchberry test suite (vectors + RFC 8032 + hashes + lease cache).
-- Used by test_vectors.lua (Lua) and test_luau_shim.lua (the Luau build).
--   return function(Latchberry, vectorsText, opts) -> failures
return function(Latchberry, vectorsText, opts)
  opts = opts or {}
  local core = Latchberry.core
  local Json = core.Json
  local v = Json.decode(vectorsText)
  local results = {}
  local function pass(cond, msg) if cond then return nil end return msg end
  local function check(name, fn)
    local ok, err = pcall(fn)
    if not ok then err = "exception " .. tostring(err) end
    results[#results + 1] = { name, err }
  end

  local now = core.parseTime(v.now)
  local lb = Latchberry.new({ product = v.product, publicKey = v.public_key, clock = function() return now end,
    autoFingerprint = false, transport = opts.transport, http = opts.http })

  for _, case in ipairs(v.cases) do
    check("vector " .. case.name, function()
      local exp = case.expect
      local ok, r = pcall(function()
        if case.offline then return lb:verifyOffline(case.offline, case.fingerprint) end
        return lb:verifyEnvelope(case.envelope, case.nonce, case.fingerprint)
      end)
      if not ok then
        if Latchberry.isError(r) and exp.verified == false and r.code == exp.error then return nil end
        return "raised " .. tostring(r) .. ", expected " .. tostring(exp.error or exp.code)
      end
      if exp.verified == false then return "verified, expected error " .. tostring(exp.error) end
      if r.valid ~= exp.valid or r.code ~= exp.code then return "got valid=" .. tostring(r.valid) .. " code=" .. r.code end
      if exp.detail and r.detail ~= exp.detail then return "detail mismatch: " .. tostring(r.detail) end
      return nil
    end)
  end

  local hex, unhex = core.toHex, core.fromHex
  local Ed = core.Ed25519
  check("ed25519 constants (I^2 = -1)", function() return pass(Ed._selfcheck(), "bad constants") end)
  local PK = unhex("d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a")
  local SIG = unhex("e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e065224901555fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b")
  check("rfc8032 test 1", function() return pass(Ed.verify(PK, "", SIG), "rejected") end)
  check("rfc8032 test 1, other message", function() return pass((not Ed.verify(PK, "x", SIG)), "accepted") end)
  -- RFC 8032 test 2 (one-byte message 0x72)
  local PK2 = unhex("3d4017c3e843895a92b70aa74d1b7ebc9c982ccf2ec4968cc0cd55f12af4660c")
  local SIG2 = unhex("92a009a9f0d4cab8720e820b5f642540a2b27b5416503f8fb3762223ebdb69da085ac1e43e15996e458f3613d0f11d8c387b2eaeb4302aeeb00d291612bb0c00")
  check("rfc8032 test 2", function() return pass(Ed.verify(PK2, "\114", SIG2), "rejected") end)
  check("sha256('abc')", function()
    return pass(hex(core.sha256("abc")) == "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad", hex(core.sha256("abc")))
  end)
  check("sha512('abc')", function()
    local want = "ddaf35a193617abacc417349ae20413112e6fa4e89a97ea20a9eeee64b55d39a2192992a274fc1a836ba3c23a3feebbd454d4423643ce80e2a9ac94fa54ca49f"
    return pass(hex(core.sha512("abc")) == want, hex(core.sha512("abc")))
  end)
  check("sha512 two blocks (112 bytes)", function()
    local m = "abcdefghbcdefghicdefghijdefghijkefghijklfghijklmghijklmnhijklmnoijklmnopjklmnopqklmnopqrlmnopqrsmnopqrstnopqrstu"
    local want = "8e959b75dae313da8cf4f72814fc143f8f7779c6eb9f7fa17299aeadb6889018501d289e4900f7e4331b99dec4b5433ac7d329eeb6dd26545e96e55b874be909"
    return pass(hex(core.sha512(m)) == want, hex(core.sha512(m)))
  end)
  check("fingerprint formula", function()
    local want = "d3058c2ad26b99b0718648003cec1a7330d59ac1d64af232b4173a7c46d967ec"
    return pass(hex(core.sha256("latchberry-sdk-matrix-test")) == want, "sha256 mismatch")
  end)
  check("json unicode escapes", function()
    local t = Json.decode('{"a":"caf\\u00e9 \\ud83d\\ude00","b":[1,2.5,-3e2],"c":null}')
    if t.a ~= "café 😀" then return "bad string " .. t.a end
    if t.b[2] ~= 2.5 or t.b[3] ~= -300 or t.c ~= nil then return "bad values" end
    return nil
  end)
  check("time parse", function()
    local a = core.parseTime("2026-12-11T12:01:00.000Z")
    local b = core.parseTime("2026-12-11T14:01:00+02:00")
    if a ~= 1796990460 or b ~= a then return "got " .. tostring(a) .. " / " .. tostring(b) end
    return pass(core.formatTime(a) == "2026-12-11T12:01:00Z", core.formatTime(a))
  end)

  -- Lease cache semantics (vectors' lease_cache note), server simulated unreachable.
  local clock = { now = core.parseTime("2026-12-11T12:01:00Z") }
  local function down() return nil, "simulated: server unreachable" end
  local lc = Latchberry.new({ product = v.product, publicKey = v.public_key, apiBase = "http://127.0.0.1:9/v1",
    clock = function() return clock.now end, autoFingerprint = false, transport = down, http = down })
  local key = "ABCD-EFGH-JKLM-NPQR"
  lc:_writeSlots(key, { last = Json.encode(v.cases[1].envelope) })
  check("lease: cached before recheck_after", function()
    local r = lc:validate(key, { fingerprint = "a3f1c2" })
    return pass((r.valid and r.cached and not r.offline), tostring(r))
  end)
  check("lease: offline fallback within lease", function()
    clock.now = core.parseTime("2026-12-13T00:00:00Z")
    local r = lc:validate(key, { fingerprint = "a3f1c2" })
    return pass((r.valid and r.offline), tostring(r))
  end)
  check("lease: LEASE_EXPIRED after lease", function()
    clock.now = core.parseTime("2026-12-15T00:00:00Z")
    local r = lc:validate(key, { fingerprint = "a3f1c2" })
    return pass(((not r.valid) and r.code == "LEASE_EXPIRED" and r.offline), tostring(r))
  end)
  check("lease: other fingerprint ignored", function()
    clock.now = core.parseTime("2026-12-13T00:00:00Z")
    local ok, e = pcall(lc.validate, lc, key, { fingerprint = "other-device" })
    if ok then return "a lease bound to another device was accepted" end
    return pass((Latchberry.isError(e) and e.code == "NETWORK_ERROR"), tostring(e))
  end)
  check("lease: tampered cache ignored", function()
    lc:_writeSlots(key, { last = Json.encode(v.cases[2].envelope) })
    local ok, e = pcall(lc.validate, lc, key, { fingerprint = "a3f1c2" })
    if ok then return "a tampered cache entry was accepted" end
    return pass((Latchberry.isError(e) and e.code == "NETWORK_ERROR"), tostring(e))
  end)

  -- timing
  local env = v.cases[1].envelope
  local t0 = os.clock()
  local N = opts.timingRuns or 3
  for _ = 1, N do lb:verifyEnvelope(env, env and v.cases[1].nonce, "a3f1c2") end
  local per = (os.clock() - t0) / N

  local failed = 0
  for _, r in ipairs(results) do
    if r[2] then failed = failed + 1 end
    print((r[2] and "FAIL " or "PASS ") .. r[1] .. (r[2] and (": " .. r[2]) or ""))
  end
  print(string.format("\n%d/%d passed (%s); one envelope verify = %.0f ms", #results - failed, #results, opts.label or _VERSION, per * 1000))
  return failed
end
