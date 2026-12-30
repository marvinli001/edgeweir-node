-- edgeweir.l4: layer-4 (TCP / UDP) applications in the stream subsystem.
--
-- nginx.conf has one stream server per (port, protocol) (internal/render);
-- everything else about an application comes from the layer-4 table the
-- agent pushes through the control socket (edgeweir.l4control), so
-- changing origins, timeouts, IP lists or limits never reloads nginx:
--
--   preread  finds the application of $protocol:$server_port (a single
--            port, else the range that holds it, lookup()) and checks
--            the client address (from the PROXY protocol header when the
--            listener accepts one) against its allow lists (when set, only
--            their addresses pass) and block lists, then the new
--            connections per second and the concurrent connections on this
--            node; a refusal ends the session before anything is forwarded
--            (TCP: the connection is closed, UDP: the datagram dropped;
--            session status 403) and counts as refused. It then orders the
--            origins (order()) and resolves host names with the origin
--            address policy (edgeweir.dns).
--   balance  (balancer_by_lua) one origin per attempt; a failed connect is
--            a passive health failure and the next origin is tried
--            (set_more_tries, at most MAX_TRIES attempts); the connect
--            timeout and the idle timeout (proxy_timeout) of the
--            application are set per session.
--   relay    (content_by_lua, TCP applications that accept and send the
--            PROXY protocol) connects itself, writes the PROXY header with
--            the client's address and copies both directions with two
--            light threads until one side closes or neither moved data for
--            the idle timeout (nginx's proxy_timeout semantics).
--   log      passive health of the last attempt, statistics, the
--            connection count.
--   client_hello, certificate
--            (TCP applications that terminate TLS, l4-v2) the handshake:
--            an SNI the application's certificate does not name aborts
--            it, one without SNI gets the certificate; TLS 1.3 only when
--            the application's minimum version is 1.3.
--
-- Origins with port 0 take the port the connection or session arrived on
-- (port ranges, l4-v2).
--
-- Shared dicts (all workers, kept across reloads):
--
-- edgeweir_l4 (--l4-dict-mb): the table, written only with safe_set so
-- that nothing evicts it:
--
--   version, t:<N>          the current table (JSON, version N; N-1 is
--                           kept for workers that read the old version)
--   revision, content_hash, pushed_at, #lock
--
-- edgeweir_l4_state:
--
--   f|<app>|<origin>        consecutive failures; the counter expires
--                           fail_timeout after the first one
--   d|<app>|<origin>        down until (epoch s, expires then): reached
--                           max_fails within fail_timeout
--   c|<app>                 concurrent connections or UDP sessions
--   p|<pid>|<app>           ... of one worker process, and pid|<pid> (its
--                           start time): a worker that died without its log
--                           phases (crash) has its count taken back by the
--                           next sweep, so a limit never stays used up
--   n|<app>|<second>        new connections or sessions in that second
--   #sweep                  held by the worker that sweeps
--
-- lua_shared_dict edgeweir_l4_stats: "<minute>|<app>|<metric>" counters
-- (conn, refused, peak, rx, tx), drained by the agent per completed
-- minute (drain()). Bytes are counted while a connection runs: every
-- worker samples the byte counters of its open sessions every
-- SAMPLE_INTERVAL seconds and counts the growth in the current minute;
-- the log phase counts the rest. Old workers after a reload keep sampling
-- until their last session ends.
--
-- Selection (order()): weighted random among the healthy primaries; the
-- backups (weighted) only when every primary is down; when every origin
-- is down all of them, primaries first (fail open: a success ends the
-- down period early). Origins with special-purpose IP literals outside the
-- allow list (forbidden) are never used.
local cjson = require("cjson.safe")
local ipaddr = require("edgeweir.ipaddr")
local expressions = require("edgeweir.expressions")
local dns = require("edgeweir.dns")
local geoip = require("edgeweir.geoip")
local proxyproto = require("edgeweir.proxyproto")

local _M = {}

_M.MAX_TRIES = 3
_M.SAMPLE_INTERVAL = 10
-- Sweeps run every SWEEP_EVERY samples; registrations younger than
-- SWEEP_MIN_AGE seconds are left alone (a new worker may not be known to
-- the others yet).
_M.SWEEP_EVERY = 3
_M.SWEEP_MIN_AGE = 60
_M.STATS_TTL = 7200
_M.RELAY_BUFFER = 65536
_M.RELAY_TICK_MS = 10000

local floor, find, lower, sub = math.floor, string.find, string.lower, string.sub
local random = math.random
local tonumber, tostring, type = tonumber, tostring, type

local function dict()
  return ngx.shared.edgeweir_l4
end

local function state()
  return ngx.shared.edgeweir_l4_state
end

local function sdict()
  return ngx.shared.edgeweir_l4_stats
end

local function valid_id(s)
  return type(s) == "string" and #s > 0 and #s <= 128 and not find(s, "[^A-Za-z0-9_-]")
end

local function whole(v, min, max)
  return type(v) == "number" and v == floor(v) and v >= min and v <= max
end

------------------------------------------------------------------------
-- The table.

-- prepare checks a decoded table and indexes it for lookups (pure):
-- by_port["tcp:9000"] = application of a single port, ranges.tcp /
-- ranges.udp = applications with port ranges sorted by their first port
-- (lookup()); each application gets _allow and
-- _block (lists of address matchers) and the parsed origin allow list as
-- doc.allowed. Returns doc or nil and an error.
function _M.prepare(doc)
  if type(doc) ~= "table" or type(doc.apps) ~= "table" then
    return nil, "table must be an object with apps"
  end
  local lists = {}
  for i, l in ipairs(type(doc.ip_lists) == "table" and doc.ip_lists or {}) do
    if type(l) ~= "table" or not valid_id(l.id) or type(l.entries) ~= "table" then
      return nil, "invalid IP list #" .. i
    end
    for _, e in ipairs(l.entries) do
      if not ipaddr.parse_prefix(e) then
        return nil, "IP list " .. l.id .. ": invalid entry " .. tostring(e)
      end
    end
    lists[l.id] = expressions.ip_set(l.entries)
  end
  doc.by_port, doc.ranges = {}, { tcp = {}, udp = {} }
  for i, a in ipairs(doc.apps) do
    if type(a) ~= "table" or not valid_id(a.id) or (a.protocol ~= "tcp" and a.protocol ~= "udp") or not whole(a.port, 1, 65535) then
      return nil, "invalid application #" .. i
    end
    a.port_end = tonumber(a.port_end) or 0
    if a.port_end ~= 0 and not (whole(a.port_end, a.port + 1, 65535) and a.port_end - a.port < 1000) then
      return nil, "application " .. a.id .. ": invalid port range"
    end
    if a.certificate_id ~= nil and a.certificate_id ~= cjson.null and a.certificate_id ~= "" then
      local c = a.certificate
      -- The node could not load the certificate (certificate-isolation-v1):
      -- no material, so every handshake is refused (tls_app).
      local unavailable = a.certificate_unavailable == true
      if a.protocol ~= "tcp" or (a.tls_minimum_version ~= "1.2" and a.tls_minimum_version ~= "1.3")
          or (unavailable and c ~= nil and c ~= cjson.null) or (not unavailable and (type(c) ~= "table"
          or type(c.chain_pem) ~= "string" or type(c.private_key_pem) ~= "string" or type(c.fingerprint) ~= "string")) then
        return nil, "application " .. a.id .. ": invalid TLS settings"
      end
      if not unavailable then
        a._names = {}
        for _, name in ipairs(type(a.certificate_names) == "table" and a.certificate_names or {}) do
          if type(name) == "string" then a._names[lower(name)] = true end
        end
      end
    end
    if not whole(a.max_fails, 1, 100) or not whole(a.fail_timeout, 1, 3600) or not whole(a.connect_timeout_ms, 1, 60000)
        or not whole(a.idle_timeout, 1, 86400) then
      return nil, "application " .. a.id .. ": invalid health check or timeouts"
    end
    if a.access then
      local ac = a.access
      if ac.trusted_proxy_cidrs then a._trusted = expressions.ip_set(ac.trusted_proxy_cidrs) end
      if ac.geo_mode then
        a._no_country_db = doc.no_country_db
        a._countries = {}
        for _, country in ipairs(ac.countries) do a._countries[country] = true end
      end
    end
    a.max_connections = tonumber(a.max_connections) or 0
    a.new_connections_per_second = tonumber(a.new_connections_per_second) or 0
    a.proxy_protocol_version = tonumber(a.proxy_protocol_version) or 0
    if type(a.origins) ~= "table" or #a.origins == 0 then
      return nil, "application " .. a.id .. ": no origins"
    end
    for j, o in ipairs(a.origins) do
      if type(o) ~= "table" or not valid_id(o.id) or type(o.address) ~= "string" or o.address == "" or not whole(o.port, 0, 65535)
          or not whole(o.weight, 1, 100) then
        return nil, "application " .. a.id .. ": invalid origin #" .. j
      end
    end
    for _, kind in ipairs({ "allow", "block" }) do
      local ids = a[kind .. "_lists"]
      if ids ~= nil and ids ~= cjson.null then
        if type(ids) ~= "table" then
          return nil, "application " .. a.id .. ": invalid " .. kind .. " lists"
        end
        local matchers = {}
        for _, id in ipairs(ids) do
          if not lists[id] then
            return nil, "application " .. a.id .. ": unknown " .. kind .. " list " .. tostring(id)
          end
          matchers[#matchers + 1] = lists[id]
        end
        if #matchers > 0 then
          a["_" .. kind] = matchers
        end
      end
    end
    if a.port_end == 0 then
      local key = a.protocol .. ":" .. a.port
      if doc.by_port[key] then
        return nil, "two applications on " .. key
      end
      doc.by_port[key] = a
    else
      local list = doc.ranges[a.protocol]
      list[#list + 1] = a
    end
  end
  for protocol, list in pairs(doc.ranges) do
    table.sort(list, function(x, y) return x.port < y.port end)
    for i, a in ipairs(list) do
      local prev = list[i - 1]
      if (prev and prev.port_end >= a.port) or doc.by_port[protocol .. ":" .. a.port] then
        return nil, "two applications on " .. protocol .. ":" .. a.port
      end
    end
    for key, a in pairs(doc.by_port) do
      if a.protocol == protocol and _M.lookup(doc, protocol, a.port, true) then
        return nil, "two applications on " .. key
      end
    end
  end
  doc.allowed = ipaddr.prefixes(doc.origin_allowed_cidrs)
  return doc
end

-- lookup returns the application of protocol ("tcp" / "udp") on port:
-- the single-port one, else the range that holds the port (binary search;
-- ranges_only skips the single ports).
function _M.lookup(doc, protocol, port, ranges_only)
  port = tonumber(port)
  if not doc or not port then return nil end
  if not ranges_only then
    local app = doc.by_port[protocol .. ":" .. port]
    if app then return app end
  end
  local list = doc.ranges and doc.ranges[protocol]
  if not list then return nil end
  local lo, hi = 1, #list
  while lo <= hi do
    local mid = floor((lo + hi) / 2)
    local a = list[mid]
    if port < a.port then
      hi = mid - 1
    elseif port > a.port_end then
      lo = mid + 1
    else
      return a
    end
  end
  return nil
end

-- names_match tells whether host (lowercase) is one of a certificate's
-- names: exactly, or through a wildcard name of its parent (one label).
function _M.names_match(names, host)
  if not names or type(host) ~= "string" then return false end
  if names[host] then return true end
  local dot = find(host, ".", 1, true)
  return dot ~= nil and dot > 1 and names["*." .. sub(host, dot + 1)] == true
end

local cache = { version = nil, doc = nil }

-- current returns the prepared table this worker serves (nil before the
-- first push after nginx started).
function _M.current()
  local d = dict()
  local version = d:get("version")
  if not version then
    return nil
  end
  if cache.version == version then
    return cache.doc
  end
  local doc = _M.prepare(cjson.decode(d:get("t:" .. version) or ""))
  if not doc then
    ngx.log(ngx.ERR, "edgeweir: cannot read layer-4 table version ", version)
    return cache.doc
  end
  cache.version, cache.doc = version, doc
  return doc
end

-- replace installs a new table (the body of PUT /v1/l4). Returns the
-- status or nil, an error and an HTTP status.
function _M.replace(raw)
  local doc, derr = cjson.decode(raw or "")
  if type(doc) ~= "table" then
    return nil, "invalid JSON: " .. tostring(derr), 400
  end
  local ok, perr = _M.prepare(doc)
  if not ok then
    return nil, perr, 400
  end
  if type(doc.revision) ~= "string" or not find(doc.revision, "^%d+$") then
    return nil, "revision must be a decimal string", 400
  end
  local d = dict()
  local locked, lerr = d:safe_add("#lock", true, 30)
  if not locked then
    if lerr == "exists" then
      return nil, "another update is in progress", 409
    end
    return nil, "lock: " .. tostring(lerr), 500
  end
  local version = (d:get("version") or 0) + 1
  local function fail(err)
    d:delete("t:" .. version)
    d:delete("#lock")
    return nil, "shared dict edgeweir_l4: " .. tostring(err), err == "no memory" and 507 or 500
  end
  local sok, serr = d:safe_set("t:" .. version, raw)
  if not sok then
    return fail(serr)
  end
  for _, kv in ipairs({ { "revision", doc.revision }, { "content_hash", type(doc.content_hash) == "string" and doc.content_hash or "" },
    { "pushed_at", ngx.now() } }) do
    sok, serr = d:safe_set(kv[1], kv[2])
    if not sok then
      return fail(serr)
    end
  end
  -- The flip: workers read the new table from their next connection on.
  sok, serr = d:safe_set("version", version)
  if not sok then
    return fail(serr)
  end
  d:delete("t:" .. (version - 2))
  d:delete("#lock")
  return _M.status()
end

-- status describes the table and the origins the passive check holds
-- down.
function _M.status(now)
  now = now or ngx.now()
  local d = dict()
  local out = {
    version = d:get("version") or 0,
    revision = d:get("revision") or "0",
    content_hash = d:get("content_hash") or "",
    pushed_at = d:get("pushed_at") or 0,
    apps = 0,
  }
  local doc = _M.current()
  if doc then
    out.apps = #doc.apps
    local down = {}
    local st = state()
    for _, a in ipairs(doc.apps) do
      for _, o in ipairs(a.origins) do
        local untl = st:get("d|" .. a.id .. "|" .. o.id)
        if untl and untl > now then
          down[#down + 1] = { app_id = a.id, origin_id = o.id, down_until = untl }
        end
      end
    end
    if #down > 0 then
      out.down = down
    end
  end
  return out
end

------------------------------------------------------------------------
-- Passive health.

function _M.is_down(app_id, origin_id, now)
  local untl = state():get("d|" .. app_id .. "|" .. origin_id)
  return untl ~= nil and untl > (now or ngx.now())
end

-- failure records a failed attempt (connect error or timeout, DNS
-- failure, refused address); returns true when the origin goes down.
function _M.failure(app, origin_id, now, why)
  now = now or ngx.now()
  local d = state()
  local k = app.id .. "|" .. origin_id
  d:safe_add("f|" .. k, 0, app.fail_timeout)
  local n = d:incr("f|" .. k, 1)
  if n and n >= app.max_fails then
    d:safe_set("d|" .. k, now + app.fail_timeout, app.fail_timeout)
    d:delete("f|" .. k)
    ngx.log(ngx.WARN, "edgeweir: layer-4 application ", app.id, " origin ", origin_id, " down for ",
      app.fail_timeout, " s after ", n, " failure(s)", why and (": " .. why) or "")
    return true
  end
  return false
end

-- success ends an origin's failure count (and a down period: fail open).
function _M.success(app, origin_id)
  local d = state()
  local k = app.id .. "|" .. origin_id
  if d:get("f|" .. k) then
    d:delete("f|" .. k)
  end
  if d:get("d|" .. k) then
    d:delete("d|" .. k)
  end
end

------------------------------------------------------------------------
-- Selection.

-- weighted_order samples without replacement, proportionally to weight
-- (rand() in [0, 1), math.random by default).
function _M.weighted_order(list, rand)
  rand = rand or random
  local rest, out = {}, {}
  for i = 1, #list do
    rest[i] = list[i]
  end
  while #rest > 0 do
    local total = 0
    for i = 1, #rest do
      total = total + rest[i].weight
    end
    local r = rand() * total
    local idx = #rest
    for i = 1, #rest do
      r = r - rest[i].weight
      if r < 0 then
        idx = i
        break
      end
    end
    out[#out + 1] = table.remove(rest, idx)
  end
  return out
end

-- order returns the origins to try for a new connection, best first, at
-- most MAX_TRIES (see the module comment). is_down(app_id, origin_id, now)
-- defaults to the passive check.
function _M.order(app, now, is_down, rand)
  is_down = is_down or _M.is_down
  local prim, back, hp, hb = {}, {}, {}, {}
  for _, o in ipairs(app.origins) do
    if not o.forbidden then
      local up = not is_down(app.id, o.id, now)
      if o.backup then
        back[#back + 1] = o
        if up then
          hb[#hb + 1] = o
        end
      else
        prim[#prim + 1] = o
        if up then
          hp[#hp + 1] = o
        end
      end
    end
  end
  local out
  if #hp > 0 then
    out = _M.weighted_order(hp, rand)
  elseif #hb > 0 then
    out = _M.weighted_order(hb, rand)
  else
    out = _M.weighted_order(prim, rand)
    local rest = _M.weighted_order(back, rand)
    for i = 1, #rest do
      out[#out + 1] = rest[i]
    end
  end
  for i = #out, _M.MAX_TRIES + 1, -1 do
    out[i] = nil
  end
  return out
end

-- peers resolves the ordered origins: {origin, ip, port} each; an origin
-- whose name does not resolve (or only to refused addresses) is a
-- failure and is skipped.
function _M.peers(app, doc, now, port)
  local out = {}
  for _, o in ipairs(_M.order(app, now)) do
    local ip, err = dns.resolve(o.address, doc.allowed)
    if ip then
      out[#out + 1] = { origin = o, ip = ip, port = o.port ~= 0 and o.port or port }
    else
      _M.failure(app, o.id, now, err)
    end
  end
  return out
end

------------------------------------------------------------------------
-- Admission.

local function listed(matchers, addr)
  for i = 1, #matchers do
    if matchers[i](addr) then
      return true
    end
  end
  return false
end

local function normalize(addr)
  local a = ipaddr.parse(addr)
  if not a then return nil end
  if #a == 16 and a[11] == 255 and a[12] == 255 then
    local v4 = ipaddr.embedded_ipv4(a)
    if v4 then a = v4 end
  end
  return ipaddr.format(a)
end

-- Never let a counter allocation evict a live worker, rate window or bucket.
local function increment(d, key, ttl)
  local ok, err = d:safe_add(key, 0, ttl or 0)
  if not ok and err ~= "exists" then return nil end
  return d:incr(key, 1)
end

local function drop(d, key, pid)
  local pkey = "p|" .. pid .. "|" .. key
  local p = d:incr(pkey, -1)
  if not p then return end
  if p == 0 then d:delete(pkey) end
  local ckey = "c|" .. key
  local n = d:incr(ckey, -1)
  if n == 0 and find(key, "|", 1, true) and d:safe_add("lock|" .. key, true, 1) then
    if d:get(ckey) == 0 then d:delete(ckey) end
    d:delete("lock|" .. key)
  end
end

local function take(d, key, pid, limit, rate, now)
  local nkey = "n|" .. key .. "|" .. floor(now)
  if rate > 0 and (d:get(nkey) or 0) >= rate then return "rate" end
  if not increment(d, "p|" .. pid .. "|" .. key) then return "capacity" end
  local n = increment(d, "c|" .. key)
  if not n then
    local pk = "p|" .. pid .. "|" .. key
    if d:incr(pk, -1) == 0 then d:delete(pk) end
    return "capacity"
  end
  if limit > 0 and n > limit then
    drop(d, key, pid)
    return "limit"
  end
  if rate > 0 then
    local count = increment(d, nkey, 2)
    if not count or count > rate then
      drop(d, key, pid)
      return count and "rate" or "capacity"
    end
  end
  return nil, n
end

function _M.admit(app, addr, now, pid, peer)
  local ac = app.access
  if ac or app.hop or app.bandwidth then
    if app.accept_proxy_protocol and (not app._trusted or not peer or not app._trusted(normalize(peer))) then return "source" end
    addr = addr and normalize(addr)
    if not addr then return "source" end
  end
  if app._allow and not listed(app._allow, addr) then return "allow_list" end
  if app._block and listed(app._block, addr) then return "block_list" end
  if app._countries then
    local record = not app._no_country_db and geoip.lookup(addr)
    if not record then
      if not ac.allow_missing_database then return "geo" end
    elseif not record.country or record.country == "" then
      if not ac.allow_unknown then return "geo" end
    elseif (ac.geo_mode == "allow") ~= (app._countries[record.country] == true) then
      return "geo"
    end
  end
  local d = state()
  if not d:get("pid|" .. pid) and not d:safe_set("pid|" .. pid, now) then return "capacity" end
  local reason, n = take(d, app.id, pid, app.max_connections, app.new_connections_per_second, now)
  if reason then return reason end
  if ac and ((ac.max_connections or 0) > 0 or (ac.new_connections_per_second or 0) > 0) then
    local key = app.id .. "|" .. addr
    local lock = "lock|" .. key
    local locked, err = d:safe_add(lock, true, 1)
    for _ = 1, 20 do
      if locked or err ~= "exists" then break end
      ngx.sleep(0.001)
      locked, err = d:safe_add(lock, true, 1)
    end
    if locked then
      reason = take(d, key, pid, ac.max_connections or 0, ac.new_connections_per_second or 0, now)
      if d:get("c|" .. key) == 0 then d:delete("c|" .. key) end
      d:delete(lock)
    else
      reason = "capacity"
    end
    if reason then
      drop(d, app.id, pid)
      if app.new_connections_per_second > 0 then d:incr("n|" .. app.id .. "|" .. floor(now), -1) end
      return reason == "capacity" and reason or "ip"
    end
    return nil, n, addr, key
  end
  return nil, n, addr
end

function _M.release(app_id, pid, ip_key)
  local d = state()
  if ip_key then drop(d, ip_key, pid) end
  drop(d, app_id, pid)
end

-- sweep takes back the counts of worker processes that are gone (pids:
-- the live workers, old ones of a reload included); registrations
-- younger than SWEEP_MIN_AGE are skipped.
function _M.sweep(pids, now)
  local d = state()
  local alive = {}
  for _, pid in ipairs(pids) do
    alive[tostring(pid)] = true
  end
  local dead = {}
  for _, k in ipairs(d:get_keys(0)) do
    if sub(k, 1, 4) == "pid|" then
      local pid = sub(k, 5)
      local since = d:get(k)
      if not alive[pid] and since and now - since >= _M.SWEEP_MIN_AGE then
        dead[pid] = true
        d:delete(k)
      end
    end
  end
  if next(dead) == nil then
    return 0
  end
  local taken = 0
  for _, k in ipairs(d:get_keys(0)) do
    if sub(k, 1, 2) == "p|" then
      local pid, app = k:match("^p|(%d+)|(.+)$")
      if pid and dead[pid] then
        local n = d:get(k) or 0
        d:delete(k)
        if n > 0 then
          local c = d:incr("c|" .. app, -n)
          if c == 0 and find(app, "|", 1, true) and d:safe_add("lock|" .. app, true, 1) then
            if d:get("c|" .. app) == 0 then d:delete("c|" .. app) end
            d:delete("lock|" .. app)
          end
          if c and c < 0 then
            d:incr("c|" .. app, -c)
          end
          if not find(app, "|", 1, true) then taken = taken + n end
          ngx.log(ngx.WARN, "edgeweir: layer-4 application ", app, ": ", n,
            " connection(s) of worker ", pid, " that ended without logging them released")
        end
      end
    end
  end
  return taken
end

------------------------------------------------------------------------
-- Statistics.

local function minute(now)
  return floor(now / 60) * 60
end

-- count adds n to a metric of the application's current minute.
function _M.count(app_id, metric, n, now)
  if n and n > 0 then
    sdict():incr(minute(now) .. "|" .. app_id .. "|" .. metric, n, 0, _M.STATS_TTL)
  end
end

-- peak records a concurrent count seen in the current minute.
function _M.peak(app_id, value, now)
  local s = sdict()
  local k = minute(now) .. "|" .. app_id .. "|peak"
  local cur = s:get(k)
  if not cur or value > cur then
    s:set(k, value, _M.STATS_TTL)
  end
end

-- account counts the growth of a session's byte counters (rx: from the
-- client, tx: to the client) since the last call.
function _M.account(e, rx, tx, now)
  rx, tx = tonumber(rx), tonumber(tx)
  if rx and rx > e.rx then
    _M.count(e.app, "rx", rx - e.rx, now)
    e.rx = rx
  end
  if tx and tx > e.tx then
    _M.count(e.app, "tx", tx - e.tx, now)
    e.tx = tx
  end
end

local FIELDS = { source="source_refused", allow_list="list_refused", block_list="list_refused",geo="geo_refused", rate="node_refused",limit="node_refused",ip="ip_refused",capacity="capacity_refused",wait="wait_ms", conn = "connections", refused = "refused", peak = "peak_concurrent", rx = "bytes_received", tx = "bytes_sent" }

-- drain returns and deletes the counters of completed minutes (before the
-- minute of now): {minute, app_id, connections, refused, peak_concurrent,
-- bytes_received, bytes_sent} per application and minute.
function _M.drain(now)
  local s = sdict()
  local current = minute(now or ngx.time())
  local buckets, list = {}, {}
  for _, k in ipairs(s:get_keys(0)) do
    local m, app, metric = k:match("^(%d+)|(.+)|([%a_]+)$")
    local field = FIELDS[metric]
    m = tonumber(m)
    if m and field and m < current then
      local v = s:get(k)
      s:delete(k)
      local bk = m .. "|" .. app
      local b = buckets[bk]
      if not b then
        b = { minute = m, app_id = app, connections = 0, refused = 0, peak_concurrent = 0, bytes_received = 0, bytes_sent = 0 }
        buckets[bk] = b
        list[#list + 1] = b
      end
      b[field] = (b[field] or 0) + (v or 0)
    end
  end
  table.sort(list, function(a, b)
    return a.minute < b.minute or (a.minute == b.minute and a.app_id < b.app_id)
  end)
  if cjson.array_mt then
    setmetatable(list, cjson.array_mt)
  end
  return list
end

------------------------------------------------------------------------
-- Open sessions of this worker: [$connection] = {app, r (the session's
-- request, read with read_bytes) or relay (the relay's counters), rx, tx
-- (bytes counted so far)}.

local live = {}
_M.live = live

-- read_bytes(r) returns the byte counters of a running session from its
-- request object (set in the stream subsystem): nginx's $bytes_received
-- and $bytes_sent through the variable API that ngx.var uses. A session
-- is read only while it is in live: log() removes it before nginx frees
-- the request.
_M.read_bytes = nil
local get_request

if ngx.config.subsystem == "stream" then
  local ffi = require("ffi")
  local base = require("resty.core.base")
  require("resty.core.var") -- declares ngx_stream_lua_ffi_var_get
  local C = ffi.C
  local value_ptr = ffi.new("unsigned char *[1]")
  local errmsg = base.get_errmsg_ptr()
  get_request = base.get_request
  local function var(r, name)
    local len = base.get_size_ptr()
    local rc = C.ngx_stream_lua_ffi_var_get(r, name, #name, base.get_string_buf(#name), 0, value_ptr, len, errmsg)
    if rc ~= 0 then
      return nil
    end
    return tonumber(ffi.string(value_ptr[0], len[0]))
  end
  _M.read_bytes = function(r)
    return var(r, "bytes_received"), var(r, "bytes_sent")
  end
end

-- sample counts the bytes of this worker's open sessions and the
-- applications' concurrent counts.
function _M.sample(now)
  for _, e in pairs(live) do
    if e.relay then
      _M.account(e, e.relay.rx, e.relay.tx, now)
    elseif e.r and _M.read_bytes then
      local rx, tx = _M.read_bytes(e.r)
      _M.account(e, rx, tx, now)
    end
  end
  local doc = _M.current()
  if doc then
    local d = state()
    for _, a in ipairs(doc.apps) do
      local c = d:get("c|" .. a.id)
      if c and c > 0 then
        _M.peak(a.id, c, now)
      end
    end
  end
end

------------------------------------------------------------------------
-- nginx hooks.

function _M.init(opts)
  opts = opts or {}
  _M.conf_id = type(opts.conf_id) == "string" and opts.conf_id or ""
  geoip.socket = opts.geoip_socket or ""
  _M.gateway = opts.gateway
  dns.configure(opts.resolvers, opts.ipv6)
  require("edgeweir.l4control")
end

local function sampler(premature)
  if premature then
    return
  end
  local pid = ngx.worker.pid()
  local ticks = 0
  local deadline = ngx.now() + _M.SAMPLE_INTERVAL
  while true do
    if ngx.worker.exiting() and next(live) == nil then
      return
    end
    local now = ngx.now()
    if now < deadline then
      -- Sub-millisecond sleeps round down to zero in nginx. This callback
      -- can still sleep while shutdown rejects new nonzero-delay timers.
      ngx.sleep(math.min(0.25, math.max(0.001, deadline - now)))
    else
      local ok, err = pcall(_M.sample, now)
      if not ok then
        ngx.log(ngx.ERR, "edgeweir: layer-4 sampling failed: ", err)
      end
      ticks = ticks + 1
      if ticks % _M.SWEEP_EVERY == 0 then
        local pids = ngx.worker.pids and ngx.worker.pids()
        if pids and #pids > 0 and state():safe_add("#sweep", pid, _M.SAMPLE_INTERVAL * _M.SWEEP_EVERY - 1) then
          ok, err = pcall(_M.sweep, pids, now)
          if not ok then
            ngx.log(ngx.ERR, "edgeweir: layer-4 connection sweep failed: ", err)
          end
        end
      end
      -- Keep the original sampling phase without catching up missed ticks.
      deadline = deadline + (floor((ngx.now() - deadline) / _M.SAMPLE_INTERVAL) + 1) * _M.SAMPLE_INTERVAL
    end
  end
end

function _M.init_worker()
  math.randomseed(ngx.now() * 1000 + ngx.worker.pid())
  if not state():safe_set("pid|" .. ngx.worker.pid(), ngx.now()) then ngx.log(ngx.ERR, "edgeweir: layer-4 worker registration full") end
  local ok, err = ngx.timer.at(0, sampler)
  if not ok then
    ngx.log(ngx.ERR, "edgeweir: cannot start the layer-4 sampler: ", err)
  end
end

local warned = {}

local function warn_once(key, ...)
  local now = ngx.now()
  if (warned[key] or 0) + 60 <= now then
    warned[key] = now
    ngx.log(ngx.WARN, ...)
  end
end

-- client returns the client's address and port: the PROXY protocol
-- header's when the listener accepts one (and it carries addresses), the
-- TCP or UDP peer's otherwise.
local function client(var)
  local addr = var.proxy_protocol_addr
  if addr and addr ~= "" then
    return addr, var.proxy_protocol_port, var.proxy_protocol_server_addr, var.proxy_protocol_server_port
  end
  return var.remote_addr, var.remote_port, var.server_addr, var.server_port
end

local function gateway(ctx, peer, udp)
  local sock = ngx.socket.tcp()
  local timeout = ctx.app.connect_timeout_ms + 100
  sock:settimeout(timeout)
  local req = cjson.encode({app=ctx.app.id, origin=peer.origin.id, hash=ctx.hash,
    protocol=ctx.app.protocol, source=ctx.source, port=ctx.port, revision=ctx.revision})
  if not sock:connect(_M.gateway) or not sock:send(req .. "\n") then sock:close(); return nil end
  if udp then
    local port = tonumber((sock:receive("*l")))
    sock:close()
    return port
  end
  if sock:receive(1) ~= "+" then sock:close(); return nil end
  return sock
end

function _M.preread(relay_listener)
  local var = ngx.var
  local now = ngx.now()
  local doc = _M.current()
  local protocol = lower(var.protocol or "")
  local key = protocol .. ":" .. tostring(var.server_port)
  local app = _M.lookup(doc, protocol, var.server_port)
  if not app then
    warn_once(key, "edgeweir: no layer-4 application for ", key, " (yet); connection closed")
    return ngx.exit(ngx.ERROR)
  end
  -- During a reload an old native listener must not bypass a new policy.
  if protocol == "tcp" and not relay_listener and (app.bandwidth or app.hop) then return ngx.exit(ngx.ERROR) end
  local ctx = { app = app, try = 0 }
  ngx.ctx.edgeweir_l4 = ctx
  local addr = client(var)
  local pid = ngx.worker.pid()
  if app.accept_proxy_protocol and app.access then addr = var.proxy_protocol_addr end
  local refused, concurrent, source, ip_key = _M.admit(app, addr, now, pid, var.remote_addr)
  if refused then
    ctx.refused = true
    _M.count(app.id, refused, 1, now)
    if refused == "capacity" then warn_once("capacity", "edgeweir: layer-4 state full") end
    _M.count(app.id, "refused", 1, now)
    return ngx.exit(403)
  end
  ctx.pid, ctx.source, ctx.ip_key = pid, source, ip_key
  _M.count(app.id, "conn", 1, now)
  _M.peak(app.id, concurrent, now)
  live[var.connection] = { app = app.id, r = get_request and get_request(), rx = 0, tx = 0 }
  ctx.port, ctx.revision, ctx.hash = tonumber(var.server_port), doc.revision, doc.content_hash
  if app.hop or (protocol == "udp" and app.bandwidth) then
    ctx.peers = {}
    for _, o in ipairs(_M.order(app, now)) do
      local peer = {origin=o}
      if protocol == "udp" then
        local port = gateway(ctx, peer, true)
        if port then
          peer.ip, peer.port = "127.0.0.1", port
          ctx.peers[1] = peer
          break
        end
        _M.failure(app, o.id, ngx.now(), "association failed")
      else
        ctx.peers[#ctx.peers + 1] = peer
      end
    end
  else
    ctx.peers = _M.peers(app, doc, now, ctx.port)
  end
  if #ctx.peers == 0 then
    warn_once("none:" .. app.id, "edgeweir: layer-4 application ", app.id, ": no usable origin")
    return ngx.exit(502)
  end
end

------------------------------------------------------------------------
-- TLS termination (l4-v2).

local ssl, hello
local parsed = require("resty.lrucache").new(64)

-- tls_app is the TLS application of the handshake's port.
local function tls_app()
  ssl = ssl or require("ngx.ssl")
  local doc = _M.current()
  local app = _M.lookup(doc, "tcp", ssl.server_port())
  if app and app.certificate and app._names then return app end
end

function _M.client_hello()
  hello = hello or require("ngx.ssl.clienthello")
  local app = tls_app()
  if not app then return ngx.exit(ngx.ERROR) end
  local name = hello.get_client_hello_server_name()
  if name and not _M.names_match(app._names, lower(name)) then
    return ngx.exit(ngx.ERROR)
  end
  if app.tls_minimum_version == "1.3" and not hello.set_protocols({ "TLSv1.3" }) then
    return ngx.exit(ngx.ERROR)
  end
end

function _M.certificate()
  local app = tls_app()
  if not app then return ngx.exit(ngx.ERROR) end
  local c = app.certificate
  local pair = parsed:get(c.fingerprint)
  if not pair then
    local cert, key = ssl.parse_pem_cert(c.chain_pem), ssl.parse_pem_priv_key(c.private_key_pem)
    if not cert or not key then return ngx.exit(ngx.ERROR) end
    pair = { cert, key }
    parsed:set(c.fingerprint, pair)
  end
  if not ssl.clear_certs() or not ssl.set_cert(pair[1]) or not ssl.set_priv_key(pair[2]) then
    return ngx.exit(ngx.ERROR)
  end
end

local balancer

function _M.balance()
  local ctx = ngx.ctx.edgeweir_l4
  if not ctx or not ctx.peers then
    error("edgeweir: layer-4 session without origins")
  end
  balancer = balancer or require("ngx.balancer")
  local app, i = ctx.app, ctx.try + 1
  if i > 1 then
    -- nginx retries only when connecting failed.
    _M.failure(app, ctx.peers[i - 1].origin.id, ngx.now(), "connect failed")
  end
  local peer = ctx.peers[i]
  if not peer then
    error("edgeweir: layer-4 session out of origins")
  end
  ctx.try = i
  if i == 1 then
    if #ctx.peers > 1 then
      balancer.set_more_tries(#ctx.peers - 1)
    end
    local ok, err = balancer.set_timeouts(app.connect_timeout_ms / 1000, app.idle_timeout, app.idle_timeout)
    if not ok then
      ngx.log(ngx.ERR, "edgeweir: layer-4 timeouts: ", err)
    end
  end
  local ok, err = balancer.set_current_peer(peer.ip, peer.port)
  if not ok then
    error("edgeweir: layer-4 peer " .. peer.ip .. ":" .. peer.port .. ": " .. tostring(err))
  end
end

-- Virtual finish time of the bytes already admitted. No future reservations:
-- a cancelled connection never leaves another worker waiting for unsent data.
function _M.budget(key, now, rate, burst, want)
  if not rate or rate == 0 then return want end
  if not burst or burst == 0 then burst = rate end
  local d = state()
  local lock = "b|" .. key
  local ok, err = d:safe_add(lock, true, 1)
  if not ok then
    if err == "exists" then return 0, 0.002 end
    return nil
  end
  local base = math.max(d:get(key) or now, now)
  local n = math.min(want, burst, math.max(1, math.ceil(rate / 20)))
  local wait = base - now + (n - burst) / rate - 1e-9
  if wait <= 0 then
    ok = d:safe_set(key, base + n / rate, math.ceil(burst / rate) + 1)
  end
  d:delete(lock)
  if not ok then return nil end
  if wait > 0 then return 0, math.max(0.001, math.min(wait, 1)) end
  return n
end

-- pipe copies from one socket to the other until a side closes, a write
-- fails, or neither direction moved data for the idle timeout (state.last
-- is the last activity of either direction).
local function pipe(from, to, counters, field, state, idle, ctx)
  local key = field .. "|" .. ctx.app.id .. "|" .. ctx.source
  local dir = field == "rx" and "upload" or "download"
  while true do
    local data, err = from:receiveany(_M.RELAY_BUFFER)
    if data then
      local offset = 1
      while offset <= #data do
        local current = _M.lookup(_M.current(), "tcp", ctx.port)
        local bw = (current and current.id == ctx.app.id and current or ctx.app).bandwidth
        local n, wait = _M.budget(key, ngx.now(), bw and bw[dir .. "_bytes_per_second"],
          bw and bw[dir .. "_burst"], #data - offset + 1)
        if not n then
          _M.count(ctx.app.id, "capacity", 1, ngx.now())
          warn_once("budget", "edgeweir: shared bandwidth state full")
          return
        end
        if n == 0 then
          state.sleepers = state.sleepers + 1
          local start = ngx.now()
          ngx.sleep(wait)
          state.sleepers = state.sleepers - 1
          _M.count(ctx.app.id, "wait", floor((ngx.now() - start) * 1000 + 0.5), ngx.now())
        else
          if not to:send(sub(data, offset, offset + n - 1)) then return end
          counters[field] = counters[field] + n
          offset = offset + n
        end
        state.last = ngx.now()
      end
    elseif err == "timeout" then
      if state.sleepers == 0 and ngx.now() - state.last >= idle then
        return
      end
    else
      return
    end
  end
end

function _M.relay()
  local ctx = ngx.ctx.edgeweir_l4
  if not ctx or not ctx.peers then
    return ngx.exit(ngx.ERROR)
  end
  local app = ctx.app
  local idle_ms = app.idle_timeout * 1000
  local up, peer
  for i, p in ipairs(ctx.peers) do
    local sock, ok, err
    ctx.try = i
    if app.hop then
      sock = gateway(ctx, p, false)
      ok = sock ~= nil
    else
      sock = ngx.socket.tcp()
      sock:settimeout(app.connect_timeout_ms)
      ok, err = sock:connect(p.ip, p.port)
    end
    if ok then
      sock:settimeouts(app.connect_timeout_ms, idle_ms, math.min(idle_ms, _M.RELAY_TICK_MS))
      up, peer = sock, p
      break
    end
    _M.failure(app, p.origin.id, ngx.now(), "connect: " .. tostring(err))
  end
  ctx.relayed = true
  if not up then
    return ngx.exit(502)
  end
  _M.success(app, peer.origin.id)
  local var = ngx.var
  local src, sport, dst, dport = client(var)
  local header
  if app.proxy_protocol_version == 2 then
    header = proxyproto.v2(src, dst, sport, dport)
  elseif app.proxy_protocol_version == 1 then
    header = proxyproto.v1(src, dst, sport, dport)
  end
  local counters = { rx = 0, tx = 0 }
  local e = live[var.connection]
  if e then
    e.r, e.relay = nil, counters
  end
  ctx.counters = counters
  if header and not up:send(header) then
    up:close()
    return
  end
  local down = ngx.req.socket(true)
  down:settimeouts(app.connect_timeout_ms, idle_ms, math.min(idle_ms, _M.RELAY_TICK_MS))
  local state = { last = ngx.now(), sleepers = 0 }
  local idle = app.idle_timeout
  local t1 = ngx.thread.spawn(pipe, down, up, counters, "rx", state, idle, ctx)
  local t2 = ngx.thread.spawn(pipe, up, down, counters, "tx", state, idle, ctx)
  ngx.thread.wait(t1, t2)
  -- The other direction may still wait for data: stop it before closing.
  ngx.thread.kill(t1)
  ngx.thread.kill(t2)
  up:close()
end

function _M.log()
  local ctx = ngx.ctx.edgeweir_l4
  if not ctx or ctx.refused or not ctx.pid then
    return
  end
  local var = ngx.var
  local now = ngx.now()
  local app = ctx.app
  local e = live[var.connection]
  live[var.connection] = nil
  if e then
    if ctx.counters then
      _M.account(e, ctx.counters.rx, ctx.counters.tx, now)
    else
      _M.account(e, var.bytes_received, var.bytes_sent, now)
    end
  end
  _M.release(app.id, ctx.pid, ctx.ip_key)
  -- The relay recorded its own attempts; nginx's last attempt connected
  -- unless the session ended with 502 (no origin could be reached).
  if not ctx.relayed and ctx.try > 0 then
    local last = ctx.peers[ctx.try].origin.id
    if var.status == "502" then
      _M.failure(app, last, now, "connect failed")
    else
      _M.success(app, last)
    end
  end
end

return _M
