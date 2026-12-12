# Latchberry for Lua

Official Lua SDK for [Latchberry](https://latchberry.vercel.app) software licensing: activate and
validate license keys, cache Ed25519-signed leases for offline use, verify offline license files,
and issue licenses from a Lua backend.

- **One file, pure Lua.** Lua 5.1, 5.2, 5.3, 5.4, LuaJIT and LÖVE. No C modules.
- Ed25519, SHA-512 and SHA-256 are implemented in the file itself (RFC 8032 verify; about 0.14 s
  per check on Lua 5.4, done once per `recheck_after` window, not every frame).
- HTTP through your own function, LuaSocket + LuaSec when installed, or the `curl` command line.
- MIT licensed. Status: **Stable** (shared test vectors, RFC 8032 and live API tested).

## Install

Today, download the file from our site and put it next to your code:

```bash
curl -O https://latchberry.vercel.app/sdk/lua/latchberry.lua
```

Or with [LuaRocks](https://luarocks.org/modules/latchberry/latchberry):

```bash
luarocks install latchberry
```

```lua
local Latchberry = require("latchberry")
```

## Quickstart

Get your **product id** and **public key** from the dashboard (Product → Signing key). The key is
pinned in your app: answers signed by any other key are rejected.

```lua
local Latchberry = require("latchberry")

local lb = Latchberry.new({
  product   = "prod_8Kx2mQ",
  publicKey = "<44-char base64 key from the dashboard>",
  version   = "2.1.0",      -- optional: your app version (for version rules)
  cacheDir  = true,         -- keep signed leases on disk (per-user folder); default: memory only
})

local key = "ABCD-EFGH-JKLM-NPQR"

local ok, result = pcall(lb.activate, lb, key)   -- binds this machine (idempotent)
if not ok then error("Licensing problem: " .. tostring(result)) end   -- network / signature error
if not result.valid then print(result.code, result.detail) return end

-- every later start:
local r = lb:validate(key)
if r.valid then
  if r:has("pro") then enablePro() end
else
  print(r.code, r.detail)   -- EXPIRED, SUSPENDED, REVOKED, NOT_ACTIVATED, LEASE_EXPIRED ...
end
```

`Result` fields: `valid`, `code`, `detail`, `license` (table), `machine`, `payload` (full verified
payload), `offline`, `cached`, `envelope` (raw signed JSON), `type`, `entitlements`,
`leaseExpiresAt` / `recheckAfter` / `expiresAt` (unix seconds or nil), and `r:has(entitlement)`.

### Options for `Latchberry.new{...}`

| option | default | |
|---|---|---|
| `product`, `publicKey` | required | from the dashboard |
| `apiBase` | `https://latchberry-edge.latchberry.workers.dev/v1` (edge) | setting it turns the automatic fallback off |
| `fallbackApiBase` | `https://latchberry.vercel.app/v1` (origin) when `apiBase` is not set | tried once on network error, timeout, HTTP 429 or 5xx; `false` or `""` = off |
| `timeout` | `10` | seconds |
| `cacheDir` | `nil` (memory) | `true` = `%LOCALAPPDATA%\Latchberry\cache`, `~/Library/Caches/Latchberry` or `~/.cache/latchberry` (same files as the Python/JS SDKs); or a folder path |
| `store` | | custom cache `{ read = function(name) -> text or nil, write = function(name, text_or_nil) }` |
| `http` | auto | `function(method, url, body, headers, timeout) -> status, text` (return `nil, err` when the network fails) |
| `autoFingerprint` | `true` | calls that take a fingerprint use `lb:fingerprint()` when you pass none; pass `fingerprint = ""` to send none |
| `publishableKey`, `version`, `platform`, `clock` | | `clock` returns unix seconds (tests) |

### Methods

| Method | What it does |
|---|---|
| `lb:fingerprint()` | `sha256_hex(product .. ":" .. lower(machine id))`: Windows `MachineGuid`, macOS `IOPlatformUUID`, Linux `/etc/machine-id` (same value as the Python / JS SDKs) |
| `lb:activate(key, {fingerprint, name, version, meta})` | bind this device |
| `lb:validate(key, {fingerprint, version, force})` | check the license (cache-aware) |
| `lb:deactivate(key, {fingerprint})` | free the seat, forget the cached lease |
| `lb:heartbeat(key, {fingerprint})` | keep a floating seat alive |
| `lb:checkout(key, {ttl, fingerprint})` | take an offline lease of `ttl` seconds |
| `lb:verifyOffline(fileText, fingerprint)` | verify an offline license file, no network |
| `lb:verifyEnvelope(envelope, nonce, fingerprint)` | low-level check of any signed answer |
| `lb:cached(key)`, `lb:clearCache(key)`, `lb:ping()` | helpers |
| `Latchberry.fetchPublicKey(product)` | tooling helper (pin the key instead of fetching at runtime) |

## Leases and offline use

Each answer is signed and carries two times:

- `recheck_after` (default +6 h): until then `validate()` answers from the cache with no network
  call (`r.cached == true`). `validate(key, {force = true})` skips the cache.
- `lease_expires_at` (default +72 h): if the server cannot be reached (no network, timeout, HTTP
  429/5xx), `validate()` returns the cached lease with `r.offline == true` until then, and after
  it `valid = false, code = "LEASE_EXPIRED"`.

Client calls go to the Cloudflare edge (`Latchberry.DEFAULT_API_BASE`) first. If that attempt
fails with a network error, a timeout, HTTP 429 or any 5xx, the same request (same body and nonce)
is sent once to the origin (`Latchberry.ORIGIN_API_BASE`); any other status is final. Only when
both fail does the lease logic above run, so the worst case is twice the timeout before the cached
lease is used. Answers from either base are verified with the same pinned key. The admin client
keeps using the origin with no fallback.

Cached entries are re-verified (signature, product, device) every time they are read, so editing
the cache cannot unlock anything. A definitive "no" from the server clears the cache.

## LÖVE

LÖVE 11 has no HTTPS client built in. Pass `http` (for example backed by `lua-https` in LÖVE 12,
or a thread running LuaSec) and store leases with `love.filesystem`:

```lua
local https = require("https") -- LÖVE 12
local lb = Latchberry.new({
  product = "prod_8Kx2mQ", publicKey = "...",
  http = function(method, url, body, headers)
    local code, text = https.request(url, { method = method, data = body, headers = headers })
    if code == 0 then return nil, "offline" end
    return code, text
  end,
  store = {
    read = function(name) return love.filesystem.read(name) end,
    write = function(name, text) if text then love.filesystem.write(name, text) else love.filesystem.remove(name) end end,
  },
})
```

All calls are synchronous: run them in a `love.thread` or at load time, not inside `love.update`.

## Errors

Network and signature problems raise an error **table** (`Latchberry.isError(e)`), with
`e.code`, `e.message`, `e.status`, `e.isNetwork`, `e.isSignature`:
`BAD_SIGNATURE`, `NONCE_MISMATCH`, `PRODUCT_MISMATCH`, `FINGERPRINT_MISMATCH`, `CLOCK_SKEW`,
`NETWORK_ERROR`, `BAD_RESPONSE`, and the API's lower-case codes (`unauthorized`, `not_found`,
`invalid_request`, `rate_limited`, ...). Use `pcall`. License states are **not** errors: they come
back as `r.valid == false` with `r.code`.

## Server side

```lua
local admin = Latchberry.Admin({ secretKey = os.getenv("LATCHBERRY_SECRET_KEY") })
local lic = admin.licenses.create({ product = "prod_8Kx2mQ", customer_email = "buyer@example.com", send_email = true })
print(lic.key)
admin.licenses.suspend(lic.id); admin.licenses.reinstate(lic.id); admin.licenses.renew(lic.id, 365)
local items, nextCursor = admin.licenses.list({ product = "prod_8Kx2mQ", status = "active" })
```

`licenses` (create get list update suspend reinstate revoke renew resetMachines offline send),
`products` (list create get), `policies` (list create), `machines` (list delete), `admin:me()`,
and `admin:request(method, path, body, query)` for everything else. Never ship a secret key.

## Testing

```bash
lua tests/test_vectors.lua        # shared cross-SDK vectors, RFC 8032, SHA-2, lease cache (26 checks)
                                  # + 10 edge/origin fallback checks against two local mock servers
lua5.4 tests/test_fallback.lua    # same 26 checks on the pure-arithmetic bit path used by plain Lua 5.1
lua5.4 tests/test_luau_shim.lua   # the Roblox build (../luau/Latchberry.luau) under shims (26 + 10)
lua tests/live.lua <fp>           # live API, default settings: VALID with an activated test fingerprint, NOT_ACTIVATED without
```

The fallback checks start `sdks/js/test/mock-server.mjs` twice (Node 18+, `curl` and `io.popen`
needed; override the path with `LB_MOCK_SERVER`, skip them with `--no-mock`).

The single file is generated: edit `src/core.lua` (shared with the Roblox SDK) or
`src/wrapper.lua`, then run `node build.mjs`.

## Changelog

- **1.0.1**: Default endpoint is the Cloudflare edge; on 429/5xx/timeout/network error the SDK retries once against the origin before using the cached lease.
- **1.0.0**: First release.

MIT License.

## Source

https://github.com/LatchBerryorg/latchberry-lua
