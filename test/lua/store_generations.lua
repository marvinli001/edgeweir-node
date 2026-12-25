-- Run with resty -I lua --shdict 'edgeweir_sites 4m'
--   --shdict 'edgeweir_meta 1m' test/lua/store_generations.lua
package.loaded["edgeweir.store"] = nil
local store = require("edgeweir.store")
local cjson = require("cjson.safe")
local cc = require("edgeweir.cc")
local ipaddr = require("edgeweir.ipaddr")
local meta, shared = ngx.shared.edgeweir_meta, ngx.shared.edgeweir_sites
store.SITE_CACHE_SIZE = 16

local passed, failed = 0, 0
local function test(name, fn)
  local ok, err = pcall(fn)
  if ok then
    passed = passed + 1
    print("ok   " .. name)
  else
    failed = failed + 1
    print("FAIL " .. name .. ": " .. tostring(err))
  end
end
local function eq(actual, expected)
  assert(actual == expected, tostring(actual) .. " ~= " .. tostring(expected))
end
local function document(n, rotate, count)
  local doc = {
    revision = tostring(n), content_hash = "hash-" .. n, cdn_id = "generation-" .. n,
    origin_allowed_cidrs = { n % 2 == 0 and "10.0.0.0/8" or "192.168.0.0/16" },
    ai_crawlers = { { id = "synthetic", tokens = { "synthetic" }, cidrs = { "192.0.2.0/24" } } },
    sites = {},
  }
  for i = 1, count or 3 do
    doc.sites[i] = {
      id = "s" .. i .. (rotate and ("g" .. n) or ""),
      cache_zone = "edgeweir_default",
      domains = { { name = "s" .. i .. ".test" } },
      origins = { { id = "o", scheme = "http", address = "origin-" .. n .. ".test", port = 80 } },
      cache_generation = tostring(n),
      protection = i <= 3 and { cc = { site_qps = n } } or nil,
      certificate = { cert_file = "cert-" .. n, key_file = "key-" .. n },
    }
  end
  return doc
end
local function replace(n, rotate, count)
  return assert(store.replace(document(n, rotate, count))).version
end
local function check(s, n)
  assert(s)
  eq(s.cache_generation, tostring(n))
  eq(s.origins[1].address, "origin-" .. n .. ".test")
  eq(s.certificate.cert_file, "cert-" .. n)
  eq(s._config.cdn_id, "generation-" .. n)
  eq(ipaddr.forbidden("10.1.2.3", s._config.allowed), n % 2 ~= 0)
  eq(ipaddr.forbidden("192.168.1.2", s._config.allowed), n % 2 == 0)
end
local function weak()
  return setmetatable({}, { __mode = "v" })
end

test("1000 fixed/rotating generations release configs and sites together", function()
  local refs = weak()
  replace(1)
  local held = store.lookup_host("s1.test")
  for n = 2, 1000 do
    replace(n, n % 2 == 0)
    local s, ver = store.lookup_host("s1.test")
    check(s, n)
    eq(store.config(ver), s._config)
    refs[n] = s
    refs[-n] = s._config
    for _, site in ipairs(cc.sites()) do check(site, n) end
    if n % 50 == 0 then
      collectgarbage("collect")
      for old = 2, n - 2 do
        eq(refs[old], nil)
        eq(refs[-old], nil)
      end
    end
  end
  check(held, 1)
end)

test("failed publications can skip versions of the same parity", function()
  local before = replace(1001)
  local old = store.lookup_host("s1.test")
  for _ = 1, 3 do
    local doc = document(1002)
    doc.sites[#doc.sites + 1] = { id = "invalid" }
    eq(store.replace(doc), nil)
    eq(meta:get("version"), before)
    eq(store.lookup_host("s1.test"), old)
  end
  local after = replace(1003, true)
  eq(after, before + 4)
  eq(meta:get("prev_version"), before)
  eq(store.site(before, "s1"), old)
  check(store.site_current("s1"), 1001)
  replace(1004, true)
  eq(store.site_current("s1"), nil)
end)

test("old explicit reads cannot displace the published generations", function()
  local old = replace(1005)
  local cfg = assert(shared:get("v" .. old .. ":cfg"))
  local site = assert(shared:get("v" .. old .. ":site:s1"))
  replace(1006)
  local previous = store.lookup_host("s1.test")
  replace(1007)
  local current = store.lookup_host("s1.test")
  -- A delayed reader can still have shared bytes before table cleanup.
  shared:set("v" .. old .. ":cfg", cfg)
  shared:set("v" .. old .. ":site:s1", site)
  local refs = weak()
  refs[1] = store.site(old, "s1")
  refs[2] = store.config(old)
  local latest, previous_version = meta:get("version"), meta:get("prev_version")
  meta:set("version", old)
  meta:set("prev_version", old - 1)
  refs[3] = store.site(old, "s1")
  meta:set("prev_version", previous_version)
  meta:set("version", latest)
  collectgarbage("collect")
  eq(refs[1], nil)
  eq(refs[2], nil)
  eq(refs[3], nil)
  eq(store.lookup_host("s1.test"), current)
  eq(store.site(meta:get("prev_version"), "s1"), previous)
end)

test("interrupted metadata publication preserves both cached generations", function()
  local prev = replace(1008)
  local previous = store.lookup_host("s1.test")
  local ver = replace(1009)
  local current = store.lookup_host("s1.test")
  meta:set("prev_version", ver)
  eq(store.config(), current._config)
  eq(store.site(prev, "s1"), previous)
  meta:set("prev_version", prev)
  eq(store.lookup_host("s1.test"), current)
end)

test("a missing config cannot prepare a site with an empty ACL", function()
  replace(1010)
  local previous = store.lookup_host("s1.test")
  local ver = replace(1011)
  local key = "v" .. ver .. ":cfg"
  local raw = assert(shared:get(key))
  shared:delete(key)
  eq(store.site(ver, "s1"), nil)
  eq(store.config(ver).cdn_id, "")
  eq(store.site_current("s1"), previous)
  shared:set(key, raw)
  check(store.site(ver, "s1"), 1011)
end)

test("CC uses one version when publication races the first site read", function()
  replace(1012)
  local original = store.site
  local flipped = false
  store.site = function(ver, id)
    if not flipped then flipped = true; replace(1013) end
    return original(ver, id)
  end
  local ok, list = pcall(cc.sites)
  store.site = original
  assert(ok, list)
  eq(#list, 3)
  for _, site in ipairs(list) do check(site, 1012) end
end)

test("an idle worker releases skipped generations even on a host miss", function()
  replace(1014)
  local first = store
  package.loaded["edgeweir.store"] = nil
  local other = require("edgeweir.store")
  other.SITE_CACHE_SIZE = 16
  local refs = weak()
  refs[1] = other.lookup_host("s1.test")
  refs[2] = other.config()
  replace(1015, true)
  replace(1016, true)
  replace(1017, true)
  eq(other.lookup_host("missing.test"), nil)
  collectgarbage("collect")
  eq(refs[1], nil)
  eq(refs[2], nil)
  check(other.lookup_host("s1.test"), 1017)
  package.loaded["edgeweir.store"] = first
end)

test("total decoded cache capacity is shared by both generations", function()
  local refs = weak()
  for n = 1018, 1019 do
    local ver = replace(n, false, 60)
    for i = 1, 60 do refs[(n - 1018) * 60 + i] = store.site(ver, "s" .. i) end
  end
  collectgarbage("collect")
  local count = 0
  for _ in pairs(refs) do count = count + 1 end
  assert(count <= store.SITE_CACHE_SIZE, "unbounded strong site references: " .. count)
end)

local function proxy(dict, overrides)
  return setmetatable(overrides, { __index = function(_, name)
    return function(_, ...) return dict[name](dict, ...) end
  end })
end

-- Inject failures around real shared-dict writes while keeping the rest of
-- the OpenResty runtime and the other reader's cached objects unchanged.
local function observer(overrides)
  local runtime = ngx
  _G.ngx = setmetatable({
    shared = setmetatable(overrides, { __index = runtime.shared }),
  }, { __index = runtime })
  package.loaded["edgeweir.store"] = nil
  local ok, other = pcall(require, "edgeweir.store")
  _G.ngx = runtime
  package.loaded["edgeweir.store"] = store
  assert(ok, other)
  other.SITE_CACHE_SIZE = 16
  return other
end

local function in_sync(status, doc)
  return status.version > 0 and status.revision == doc.revision
    and status.content_hash == doc.content_hash and status.cdn_id == doc.cdn_id
end

test("status and tier client revocation become visible only at the version flip", function()
  local old = document(1020)
  old.tier_clients = { "synthetic-client" }
  assert(store.replace(old))
  local candidate = document(1021)
  candidate.tier_clients = {}
  local status_written, flipped = false, false
  local other = observer({
    edgeweir_sites = proxy(shared, {
      safe_set = function(_, key, value)
        local ok, err = shared:safe_set(key, value)
        if key:match(":status$") then
          status_written = true
          assert(in_sync(store.status(), old))
          eq(in_sync(store.status(), candidate), false)
          eq(store.config().tier_clients[1], "synthetic-client")
        end
        return ok, err
      end,
    }),
    edgeweir_meta = proxy(meta, {
      safe_set = function(_, key, value)
        if key == "version" then
          assert(status_written)
          assert(in_sync(store.status(), old))
          local ok, err = meta:safe_set(key, value)
          assert(in_sync(store.status(), candidate))
          eq(store.config().tier_clients, nil)
          flipped = true
          return ok, err
        end
        return meta:safe_set(key, value)
      end,
    }),
  })
  assert(other.replace(candidate))
  assert(status_written and flipped)
end)

test("interruption after writing candidate status cannot acknowledge it", function()
  local old = document(1022)
  assert(store.replace(old))
  local old_version = meta:get("version")
  local candidate = document(1023)
  local other = observer({
    edgeweir_sites = proxy(shared, {
      safe_set = function(_, key, value)
        local ok, err = shared:safe_set(key, value)
        if key:match(":status$") then error("synthetic publication interruption") end
        return ok, err
      end,
    }),
  })
  eq(pcall(other.replace, candidate), false)
  local interrupted = meta:get("version_seq")
  assert(shared:get("v" .. interrupted .. ":status"))
  eq(meta:get("version"), old_version)
  assert(in_sync(store.status(), old))
  eq(in_sync(store.status(), candidate), false)
  -- A restarted worker must observe the same active publication.
  assert(in_sync(observer({}).status(), old))
  meta:delete("lock")
  assert(store.replace(document(1024)))
  eq(shared:get("v" .. interrupted .. ":status"), nil)
  assert(shared:get("v" .. old_version .. ":status"))
end)

test("failed metadata writes keep the active and previous generations", function()
  for _, failure_key in ipairs({ "prev_version", "version" }) do
    local old = document(1025)
    assert(store.replace(old))
    local old_version, previous = meta:get("version"), meta:get("prev_version")
    local held = store.lookup_host("s1.test")
    local candidate = document(1026)
    local other = observer({
      edgeweir_meta = proxy(meta, {
        safe_set = function(_, key, value)
          if key == failure_key then return nil, "no memory" end
          return meta:safe_set(key, value)
        end,
      }),
    })
    local result, err, code = other.replace(candidate)
    eq(result, nil)
    eq(code, 507)
    assert(err:find("no memory", 1, true))
    eq(meta:get("version"), old_version)
    eq(meta:get("prev_version"), previous)
    eq(meta:get("lock"), nil)
    eq(store.lookup_host("s1.test"), held)
    assert(in_sync(store.status(), old))
    eq(in_sync(store.status(), candidate), false)
    local prefix = "v" .. meta:get("version_seq") .. ":"
    for _, key in ipairs(shared:get_keys(0)) do
      assert(key:sub(1, #prefix) ~= prefix, "candidate survived failed flip")
    end
  end
end)

test("failed shared-dict writes clear candidate status, config and sites", function()
  for _, suffix in ipairs({ "cfg", "site:s2", "status" }) do
    local old = document(1027)
    assert(store.replace(old))
    local other = observer({
      edgeweir_sites = proxy(shared, {
        safe_set = function(_, key, value)
          if key:sub(-#suffix - 1) == ":" .. suffix then return nil, "no memory" end
          return shared:safe_set(key, value)
        end,
      }),
    })
    local result, err, code = other.replace(document(1028))
    eq(result, nil)
    eq(code, 507)
    assert(err:find("no memory", 1, true))
    assert(in_sync(store.status(), old))
    local prefix = "v" .. meta:get("version_seq") .. ":"
    for _, key in ipairs(shared:get_keys(0)) do
      assert(key:sub(1, #prefix) ~= prefix, "partial candidate survived")
    end
    eq(meta:get("lock"), nil)
  end
end)

test("missing, stale and legacy status bytes cannot report in sync", function()
  local old_version = replace(1029)
  local old_status = assert(shared:get("v" .. old_version .. ":status"))
  local doc = document(1030)
  local version = assert(store.replace(doc)).version
  local key, cfg_key = "v" .. version .. ":status", "v" .. version .. ":cfg"
  local status, cfg = assert(shared:get(key)), assert(shared:get(cfg_key))
  meta:set("status", status)
  for _, raw in ipairs({ old_status, "{", "null" }) do
    shared:set(key, raw)
    eq(store.status().version, 0)
    eq(in_sync(store.status(), doc), false)
  end
  shared:delete(key)
  eq(store.status().version, 0)
  eq(in_sync(observer({}).status(), doc), false)
  shared:set(key, status)
  shared:delete(cfg_key)
  eq(store.status().version, 0)
  shared:set(cfg_key, cfg)
  assert(in_sync(store.status(), doc))
  meta:delete("status")
  assert(store.replace(document(1031)))
  eq(shared:get("v" .. old_version .. ":status"), nil)
  assert(shared:get(key), "previous status was removed")
end)

test("real shared-dict exhaustion publishing status preserves the old table", function()
  local old = document(1034)
  assert(store.replace(old))
  local version, previous = meta:get("version"), meta:get("prev_version")
  local candidate = document(1035)
  candidate.content_hash = string.rep("x", 5 * 1024 * 1024)
  local result, err, code = store.replace(candidate)
  eq(result, nil)
  eq(code, 507)
  assert(err:find("no memory", 1, true))
  eq(meta:get("version"), version)
  eq(meta:get("prev_version"), previous)
  eq(meta:get("lock"), nil)
  assert(in_sync(store.status(), old))
  check(store.lookup_host("s1.test"), 1034)
  local prefix = "v" .. meta:get("version_seq") .. ":"
  for _, key in ipairs(shared:get_keys(0)) do
    assert(key:sub(1, #prefix) ~= prefix, "candidate survived actual no-memory")
  end
  assert(in_sync(observer({}).status(), old))
end)

test("a version flip during a status read reports unknown instead of old success", function()
  replace(1032)
  local switched = false
  local other = observer({
    edgeweir_sites = proxy(shared, {
      get = function(_, key)
        local raw = shared:get(key)
        if key:match(":status$") and not switched then
          switched = true
          replace(1033)
        end
        return raw
      end,
    }),
  })
  eq(other.status().version, 0)
  assert(switched)
  assert(in_sync(other.status(), document(1033)))
end)

print(string.format("\n%d passed, %d failed", passed, failed))
if failed > 0 then os.exit(1) end
