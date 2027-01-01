-- edgeweir.defense
-- Independent, non-evicting five second counters. A failed allocation poisons
-- the bucket instead of silently evicting another worker's evidence.
local cjson = require("cjson.safe")
local ipaddr = require("edgeweir.ipaddr")
local dict = ngx.shared.edgeweir_defense
local M = {}
local version, rules
local function current()
  if not dict then return {} end
  local v = dict:get("#version")
  if not v then return {} end
  if v ~= version then
    rules = cjson.decode(dict:get("#" .. v) or "") or {}
    version = v
  end
  return rules
end

function M.ja4(id)
  local r = current()[id]
  return r and r.dimension == "ja4"
end

function M.replace(doc, now)
  local old = dict:get("#version")
  if old and doc.generation <= old then return nil end
  local prior = current()
  for id, rule in pairs(doc.rules) do
    local prev = prior[id]
    rule.since = prev and prev.revision == rule.revision and prev.epoch == rule.epoch
      and prev.boot == rule.boot and prev.since or now
  end
  local raw = cjson.encode(doc.rules)
  if not raw then return nil end
  dict:safe_add("#fault", 0)
  if not dict:safe_set("#" .. doc.generation, raw) then return nil end
  if not dict:safe_set("#version", doc.generation) then return nil end
  if old then dict:expire("#" .. old, 2) end
  return { generation = doc.generation }
end

local function key(rule, start)
  return rule.revision .. ":" .. rule.epoch .. ":" .. start .. ":"
end

local function add(k)
  local n = dict:incr(k, 1)
  if n then return n end
  local ok, err = dict:safe_add(k, 1, 20)
  if ok then return 1 end
  if err == "exists" then return dict:incr(k, 1) end
end

local function count(rule, start, value)
  local prefix = key(rule, start)
  if not value or value == "" then return add(prefix .. "missing") end
  if #value > 256 then return nil end
  local k = prefix .. "v" .. value
  if dict:incr(k, 1) then return true end
  if (dict:get(prefix .. "n") or 0) >= 4096 then return nil end
  local ok, err = dict:safe_add(k, 1, 20)
  if not ok then return err == "exists" and dict:incr(k, 1) end
  local i = add(prefix .. "n")
  if not i or i > 4096 then return nil end
  return dict:safe_set(prefix .. i, value, 20)
end

function M.bucket(id, start)
  local r = current()[id]
  if not r then return nil end
  local prefix = key(r, start)
  local n = dict:get(prefix .. "n") or 0
  local data = { counts = {}, revision = r.revision, epoch = r.epoch,
    complete = r.since <= start, overflow = n > 4096 or (dict:get("#fault") or 0) >= start,
    missing = dict:get(prefix .. "missing") or 0 }
  for i = 1, math.min(n, 4096) do
    local v = dict:get(prefix .. i)
    local c = v and dict:get(prefix .. "v" .. v)
    if not c or c > 100000000 then data.overflow = true break end
    data.counts[v] = c
  end
  if data.overflow then data.counts = {} end
  return data
end

function M.visit(id, host, path, method, addr, now)
  local r = current()[id]
  if not r or not r.methods[method] or (r.host ~= "" and host ~= r.host)
      or (r.prefix and path:sub(1, #r.path) ~= r.path) or (not r.prefix and path ~= r.path) then return end
  local value
  if r.dimension == "ip" then value = addr
  elseif r.dimension == "path" then value = path
  elseif r.dimension == "subnet" then
    local _, bytes, len = ipaddr.client_network(addr)
    if bytes then value = ipaddr.wide_network(bytes, len) end
  elseif r.dimension == "ja4" then value = require("edgeweir.ja4").value()
  elseif r.dimension == "asn" then
    local geo = require("edgeweir.geoip").lookup(addr, true)
    if geo and tonumber(geo.asnum) and tonumber(geo.asnum) > 0 then value = tostring(geo.asnum) end
  end
  local start = now - now % 5
  if not count(r, start, value) then dict:replace("#fault", start) end
  local expires = value and r.actions[value]
  return expires and expires > now and (method == "GET" or method == "HEAD")
end
return M
