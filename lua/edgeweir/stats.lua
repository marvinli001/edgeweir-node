-- edgeweir.stats: per-site, per-minute traffic counters.
--
-- log() runs in the log phase of the edge layer and increments counters in
-- lua_shared_dict "edgeweir_stats" under "<minute>|<site id>|<metric>"
-- (not for the agent's prefetches on the local listeners), and counts the
-- request's URL, client address and dimensions in the worker's minute
-- summary (edgeweir.topstats): country and network from the access
-- phase's GeoIP record (or the worker's cache), referring host, user agent
-- classes (edgeweir.uaclass), HTTP and TLS versions and block reason
-- (edgeweir.reasons); the origin layer counts each fetch from an origin
-- (edgeweir.origin.log, origin-stats-v1). Requests refused with a reason before the site was
-- set (client certificates, bans, maintenance) count for that site;
-- requests of no site, SNI mismatches and PURGE requests count for none
-- (the live view still sees them, edgeweir.tap). logged() counts the
-- matches of rules with the log action (edgeweir.policy, access phase).
-- drain() returns and deletes all completed minutes; the agent calls it
-- through the control API every minute and uploads the buckets with
-- ReportStats. Undrained counters expire after two hours.
local cjson = require("cjson.safe")
local top = require("edgeweir.topstats")
local reasons = require("edgeweir.reasons")
local uaclass = require("edgeweir.uaclass")
local accesslogs = require("edgeweir.accesslogs")
local access = require("edgeweir.access")
local geoip = require("edgeweir.geoip")
local imageconv = require("edgeweir.imageconv")
local markdown = require("edgeweir.markdown")
local aicrawl = require("edgeweir.aicrawl")

local _M = {}

local floor, sub = math.floor, string.sub
local TTL = 7200

local HIT = { HIT = true, STALE = true, UPDATING = true, REVALIDATED = true }
local MISS = { MISS = true, EXPIRED = true }

-- MAX_WAF_RULES bounds the CRS rules of a site's minute (heaviest first).
_M.MAX_WAF_RULES = 20
-- MAX_LOGGED_RULES bounds the log rules of a site's minute (heaviest first).
_M.MAX_LOGGED_RULES = 20
-- Bounds of a site's minute dimensions (ADR-0041): countries by requests,
-- networks and referring hosts (heaviest first).
_M.MAX_COUNTRIES = 250
_M.MAX_TOP_DIMENSIONS = 50

local HTTP_KEYS, TLS_KEYS = accesslogs.HTTP_VERSIONS, accesslogs.TLS_VERSIONS

-- Known keys of the dimension maps (anything else is dropped by drain).
local function set(list)
  local out = {}
  for _, k in ipairs(list) do out[k] = true end
  return out
end
-- Challenge outcomes (challenge-v3): "<kind>:<outcome>".
local OUTCOME_KEYS = {}
for _, kind in ipairs({ "cookie302", "js", "pow", "managed", "captcha", "turnstile", "recaptcha_v2", "recaptcha_v3",
  "recaptcha_enterprise", "tencent", "aliyun", "geetest", "slider", "click", "rotate" }) do
  for _, outcome in ipairs({ "issued", "passed", "failed", "escalated", "fallback", "expired", "used", "unsupported", "overload", "error", "alternative", "solve_ms" }) do
    OUTCOME_KEYS[kind .. ":" .. outcome] = true
  end
end
local KEYS = {
  browsers = set(uaclass.BROWSERS), operating_systems = set(uaclass.OSES), devices = set(uaclass.DEVICES),
  http_versions = set({ "1.0", "1.1", "2", "3", "other" }), tls_versions = set({ "1.2", "1.3", "none", "other" }),
  block_reasons = reasons.REASONS, challenge_outcomes = OUTCOME_KEYS,
}
-- The worker summary's field of each map.
local SOURCES = { browsers = "browsers", operating_systems = "oses", devices = "devices", http_versions = "http",
  tls_versions = "tls", block_reasons = "reasons", challenge_outcomes = "ch_out" }

-- referer_host returns the Referer's host for the statistics: a host name
-- (labels of [a-z0-9_-]) or IPv4 address of at most 253 bytes, lowercase,
-- without the port, not the request's own host; nil otherwise (IPv6
-- literals included).
function _M.referer_host(value, own)
  if type(value) == "table" then value = value[1] end
  if type(value) ~= "string" or value == "" then return nil end
  local host = access.referer_host(value)
  if not host or host == own or host:find(":", 1, true) then return nil end
  return host
end

-- dimensions returns a request's dimensions for edgeweir.topstats: geo is
-- its GeoIP record (nil: unknown), bytes the bytes sent.
function _M.dimensions(var, geo, bytes)
  local country, asn, as_name = accesslogs.geo_fields(geo)
  local ua = uaclass.classify(var.http_user_agent)
  local tls = var.ssl_protocol
  return {
    country = country, bytes = bytes, asn = asn > 0 and tostring(asn) or nil, as_name = as_name,
    referer = _M.referer_host(var.http_referer, var.host),
    browser = ua.browser, os = ua.os, device = ua.device,
    http = HTTP_KEYS[var.server_protocol] or "other",
    tls = (tls == nil or tls == "") and "none" or TLS_KEYS[tls] or "other",
    reason = (reasons.get()),
  }
end

-- geo returns the client's GeoIP record of the request: the access phase's
-- (ngx.ctx.edgeweir_geo), else the worker's cache: that lookup failed or
-- was the rules' own, the request was refused before it (bans, client
-- certificates, maintenance), or the context is new (requests nginx
-- redirected to its error page).
function _M.geo(ctx, addr)
  local geo = ctx.edgeweir_geo
  return geo or geoip.peek(addr)
end

-- logged counts a match of a rule with the log action for the site's minute
-- (metric "l<rule id>", reported as MinuteStats.logged_rules). Requests on
-- the local listeners (the agent's prefetches) are not counted.
function _M.logged(site_id, rule_id)
  if ngx.var.edgeweir_local == "1" then
    return
  end
  local minute = floor(ngx.time() / 60) * 60
  ngx.shared.edgeweir_stats:incr(minute .. "|" .. site_id .. "|l" .. rule_id, 1, 0, TTL)
end

-- auth_failed counts a request access authentication refused for the
-- site's minute (metric "a", reported as MinuteStats.auth_failures).
-- Requests on the local listeners are never checked.
function _M.auth_failed(site_id)
  if ngx.var.edgeweir_local == "1" then
    return
  end
  local minute = floor(ngx.time() / 60) * 60
  ngx.shared.edgeweir_stats:incr(minute .. "|" .. site_id .. "|a", 1, 0, TTL)
end

-- log(waf_location): waf_location in the edge layer's CRS and gRPC
-- locations and in its error page location (a request may come there from
-- either), where the request context comes back first and matched CRS
-- rules are counted.
function _M.log(waf_location)
  local waf_ids, waf_blocked, categories
  if waf_location then
    local waf = require("edgeweir.waf")
    waf.restore()
    waf_ids, waf_blocked, categories = waf.result()
  end
  local var = ngx.var
  -- Prefetches (the local listeners) are not traffic of the site.
  if var.edgeweir_local == "1" then
    return
  end
  local ctx = ngx.ctx
  if waf_blocked then reasons.set("crs") end
  if ctx.stream_location then require("edgeweir.stream").log(ctx, var) end
  local ctx_site = ctx.edgeweir_site
  local site = var.edgeweir_site
  if not site or site == "" then
    -- Refused with a reason before $edgeweir_site was set: the site's.
    if ctx_site and ctx.edgeweir_reason then
      site = ctx_site.id
    else
      -- The live view sees every other request (but the probes'), with
      -- the site it found (SNI mismatches, PURGE) or none.
      if not ctx.edgeweir_probe then
        accesslogs.log(nil, nil, ctx_site and ctx_site.id or "", _M.geo(ctx, var.remote_addr), true)
      end
      return
    end
  end
  -- Node extensions' log hooks set their log fields and counters first
  -- (edgeweir.ext).
  if ctx_site and ctx_site.id == site then
    require("edgeweir.ext").log(ctx_site)
  end
  local geo = _M.geo(ctx, var.remote_addr)
  -- AI crawlers (ai-crawlers-v1): verified in the access phase, else only
  -- claimed here (requests refused before it).
  local crawler = ctx.edgeweir_crawler
  if crawler == nil and ctx_site then crawler = aicrawl.request(ctx_site, true) end
  accesslogs.log(waf_ids, waf_blocked, site, geo)
  if ctx_site and ctx_site._cc then require("edgeweir.cc").log(ctx_site) end
  local dict = ngx.shared.edgeweir_stats
  local minute = floor(ngx.time() / 60) * 60
  local p = minute .. "|" .. site .. "|"
  dict:incr(p .. "req", 1, 0, TTL)
  local out = tonumber(var.bytes_sent)
  local path = accesslogs.path(ctx, var)
  local dimensions = _M.dimensions(var, geo, out or 0)
  if ctx_site and ctx_site.id == site and ctx_site.aggregate_ja3 then
    local digest, state = require("edgeweir.ja3").value(ctx_site)
    dimensions.ja3 = digest
    dict:incr(p .. "j" .. state, 1, 0, TTL)
  end
  top.log(site, minute, path, var.remote_addr, dimensions)
  if crawler then
    local clean = path and path:match("^[^?#]*")
    top.crawler(site, minute, crawler.id, crawler.verification, ngx.status, out or 0,
      ctx.edgeweir_crawler_blocked == true, ctx.edgeweir_charged, clean == "/robots.txt", clean)
  end
  if out and out > 0 then
    dict:incr(p .. "out", out, 0, TTL)
  end
  local inb = tonumber(var.request_length)
  if inb and inb > 0 then
    dict:incr(p .. "in", inb, 0, TTL)
  end
  local cs = var.upstream_cache_status
  if cs then
    if HIT[cs] then
      dict:incr(p .. "hit", 1, 0, TTL)
    elseif MISS[cs] then
      dict:incr(p .. "miss", 1, 0, TTL)
    end
  end
  dict:incr(p .. "s" .. ngx.status, 1, 0, TTL)
  -- Bytes WebP / AVIF variants saved (edgeweir.imageconv; metric "is",
  -- MinuteStats.image_bytes_saved).
  local saved = imageconv.saved(var.upstream_http_x_edgeweir_image_saved, ngx.status, var.request_method)
  if saved > 0 then
    dict:incr(p .. "is", saved, 0, TTL)
  end
  -- Converted Markdown responses (edgeweir.markdown; metric "md",
  -- MinuteStats.markdown_responses).
  if markdown.converted(var.upstream_http_x_edgeweir_markdown_converted, ngx.status, var.request_method) > 0 then
    dict:incr(p .. "md", 1, 0, TTL)
  end
  if waf_blocked then dict:incr(p .. "blocked", 1, 0, TTL) end
  if categories then
    for name, hit in pairs(categories) do
      local key = p .. "c:" .. name .. ":"
      dict:incr(key .. "hits", 1, 0, TTL)
      dict:incr(key .. (hit.observe and "observed" or "scored"), 1, 0, TTL)
      dict:incr(key .. (hit.observe and "observed_score" or "blocking_score"), hit.score, 0, TTL)
    end
  end
  if waf_ids then
    for i = 1, #waf_ids do
      dict:incr(p .. "w" .. waf_ids[i], 1, 0, TTL)
    end
  end
  -- Node extensions' counters and faults (metric "x<id>.<name>", reported
  -- as MinuteStats.ext_counters "ext.<id>.<name>").
  local counts = ctx.edgeweir_ext_counts
  if counts then
    for name, n in pairs(counts) do
      dict:incr(p .. "x" .. name, n, 0, TTL)
    end
  end
end

local function count(v)
  v = tonumber(v)
  if not v or v < 0 or v ~= v or v == math.huge then return 0 end
  return floor(v)
end

-- Counters of an origin's minute in the worker summaries (edgeweir.topstats)
-- and their MinuteStats.origins names.
local ORIGIN_FIELDS = { "n", "cf", "to", "tls", "inv", "e5", "ms" }
local ORIGIN_NAMES = { n = "requests", cf = "connect_failures", to = "timeouts", tls = "tls_failures",
  inv = "invalid_responses", e5 = "server_errors", ms = "header_time_ms_sum" }
local HEADER_TIME_BUCKETS = #top.HEADER_TIME_BOUNDS + 1
-- Counters of a crawler pair in the worker summaries and their
-- MinuteStats.crawlers names.
local CRAWLER_FIELDS = { "n", "s2", "s3", "s4", "s5", "b", "by", "c", "cm", "r", "a" }
local CRAWLER_NAMES = { n = "requests", s2 = "status_2xx", s3 = "status_3xx", s4 = "status_4xx", s5 = "status_5xx",
  b = "blocked", by = "bytes", c = "charged", cm = "charged_micros", r = "robots", a = "allowed" }

-- merge_dimensions adds a worker's minute summary's dimensions to the
-- site's bucket (in the fields _countries, _asns, _asn_names, _referers).
local function merge_dimensions(bucket, record)
  if type(record.countries) == "table" then
    local countries = bucket._countries or {}
    bucket._countries = countries
    for country, c in pairs(record.countries) do
      if type(country) == "string" and (country == "" or country:match("^%u%u$")) and type(c) == "table" then
        local t = countries[country] or { 0, 0 }
        t[1], t[2] = t[1] + count(c[1]), t[2] + count(c[2])
        countries[country] = t
      end
    end
  end
  for field, target in pairs({ asns = "_asns", referers = "_referers" }) do
    if type(record[field]) == "table" then
      local into = bucket[target] or {}
      bucket[target] = into
      for k, v in pairs(record[field]) do
        if type(k) == "string" then into[k] = (into[k] or 0) + count(v) end
      end
    end
  end
  if type(record.asn_names) == "table" then
    local names = bucket._asn_names or {}
    bucket._asn_names = names
    for k, v in pairs(record.asn_names) do
      if type(k) == "string" and type(v) == "string" then names[k] = v end
    end
  end
  for field, source in pairs(SOURCES) do
    local m = record[source]
    if type(m) == "table" then
      local keys, into = KEYS[field], bucket[field] or {}
      for k, v in pairs(m) do
        if keys[k] then into[k] = (into[k] or 0) + count(v) end
      end
      if next(into) then bucket[field] = into end
    end
  end
  for field, source in pairs({ challenges_issued = "ch_issued", challenges_passed = "ch_passed" }) do
    local n = count(record[source])
    if n > 0 then bucket[field] = (bucket[field] or 0) + n end
  end
  if type(record.crawlers) == "table" then
    local into = bucket._crawlers or {}
    bucket._crawlers = into
    for key, c in pairs(record.crawlers) do
      if type(key) == "string" and type(c) == "table" then
        local t = into[key]
        if not t then
          t = {}
          for _, f in ipairs(CRAWLER_FIELDS) do t[f] = 0 end
          into[key] = t
        end
        for _, f in ipairs(CRAWLER_FIELDS) do t[f] = t[f] + count(c[f]) end
      end
    end
  end
  if type(record.crawler_paths) == "table" then
    local into = bucket._crawler_paths or {}
    bucket._crawler_paths = into
    for k, v in pairs(record.crawler_paths) do
      if type(k) == "string" then into[k] = (into[k] or 0) + count(v) end
    end
  end
  if type(record.origins) == "table" then
    local into = bucket._origins or {}
    bucket._origins = into
    for id, o in pairs(record.origins) do
      if type(id) == "string" and #id <= 128 and id:match("^[%w_-]+$") and type(o) == "table" then
        local t = into[id]
        if not t then
          t = { h = {} }
          for _, f in ipairs(ORIGIN_FIELDS) do t[f] = 0 end
          for i = 1, HEADER_TIME_BUCKETS do t.h[i] = 0 end
          into[id] = t
        end
        for _, f in ipairs(ORIGIN_FIELDS) do t[f] = t[f] + count(o[f]) end
        if type(o.h) == "table" then
          for i = 1, HEADER_TIME_BUCKETS do t.h[i] = t.h[i] + count(o.h[i]) end
        end
      end
    end
  end
end

-- heaviest returns the limit keys of counts with the most counts (ties:
-- the smaller key first), as a list.
local function heaviest(counts, limit, weight)
  local sorted = {}
  for k, v in pairs(counts) do sorted[#sorted + 1] = k end
  table.sort(sorted, function(a, b)
    local x, y = weight(counts[a]), weight(counts[b])
    return x > y or (x == y and a < b)
  end)
  local out = {}
  for i = 1, math.min(limit, #sorted) do out[i] = sorted[i] end
  return out
end

-- finish_dimensions bounds the merged dimensions of a bucket: countries
-- (at most MAX_COUNTRIES by requests) as {requests, bytes_sent}, networks
-- (the heaviest MAX_TOP_DIMENSIONS, with their names) as {requests, name},
-- referring hosts (the heaviest MAX_TOP_DIMENSIONS), origins (the MAX_ORIGINS
-- with the most fetches, by origin id).
local function finish_dimensions(bucket)
  local countries = bucket._countries
  if countries then
    local out = {}
    for _, k in ipairs(heaviest(countries, _M.MAX_COUNTRIES, function(c) return c[1] end)) do
      out[k] = { requests = countries[k][1], bytes_sent = countries[k][2] }
    end
    if next(out) then bucket.countries = out end
  end
  local asns = bucket._asns
  if asns then
    local names, out = bucket._asn_names or {}, {}
    for _, k in ipairs(heaviest(asns, _M.MAX_TOP_DIMENSIONS, function(n) return n end)) do
      out[k] = { requests = asns[k], name = names[k] or "" }
    end
    if next(out) then bucket.asns = out end
  end
  local referers = bucket._referers
  if referers then
    local out = {}
    for _, k in ipairs(heaviest(referers, _M.MAX_TOP_DIMENSIONS, function(n) return n end)) do
      out[k] = referers[k]
    end
    if next(out) then bucket.referers = out end
  end
  local origins = bucket._origins
  if origins then
    local out = {}
    for _, k in ipairs(heaviest(origins, top.MAX_ORIGINS, function(o) return o.n end)) do
      local o, entry = origins[k], {}
      for _, f in ipairs(ORIGIN_FIELDS) do entry[ORIGIN_NAMES[f]] = o[f] end
      entry.header_time_buckets = o.h
      if cjson.array_mt then setmetatable(o.h, cjson.array_mt) end
      out[k] = entry
    end
    if next(out) then bucket.origins = out end
  end
  local crawlers = bucket._crawlers
  if crawlers then
    local out = {}
    for _, k in ipairs(heaviest(crawlers, top.MAX_CRAWLERS, function(c) return c.n end)) do
      local id, verification = k:match("^([^|]+)|(.+)$")
      if id then
        local c, entry = crawlers[k], { crawler = id, verification = verification }
        for _, f in ipairs(CRAWLER_FIELDS) do entry[CRAWLER_NAMES[f]] = c[f] end
        out[#out + 1] = entry
      end
    end
    if #out > 0 then bucket.crawlers = out end
  end
  local paths = bucket._crawler_paths
  if paths then
    local out = {}
    for _, k in ipairs(heaviest(paths, top.CRAWLER_PATH_CAPACITY, function(n) return n end)) do
      local id, path = k:match("^([^|]+)|(.*)$")
      if id then out[#out + 1] = { crawler = id, path = path, requests = paths[k] } end
    end
    if #out > 0 then bucket.crawler_paths = out end
  end
  bucket._countries, bucket._asns, bucket._asn_names, bucket._referers = nil, nil, nil, nil
  bucket._origins, bucket._crawlers, bucket._crawler_paths = nil, nil, nil
end

-- drain collects completed minutes (strictly before the minute containing
-- now) into buckets and deletes their counters.
function _M.drain(now)
  local dict = ngx.shared.edgeweir_stats
  local current = floor((now or ngx.time()) / 60) * 60
  local keys = dict:get_keys(0)
  local buckets, list = {}, {}
  for i = 1, #keys do
    local k = keys[i]
    local m, rest = k:match("^(%d+)|(.+)$")
    local minute = tonumber(m)
    if minute and minute < current then
      local site, metric = rest:match("^(.*)|([^|]+)$")
      local v = dict:get(k)
      dict:delete(k)
      if site and v then
        local bk = m .. "|" .. site
        local b = buckets[bk]
        if not b then
          b = {
            minute = minute, site_id = site, requests = 0, bytes_sent = 0, bytes_received = 0,
            cache_hits = 0, cache_misses = 0, status_codes = {},
          }
          buckets[bk] = b
          list[#list + 1] = b
        end
        if metric == "req" then
          b.requests = b.requests + v
        elseif metric == "out" then
          b.bytes_sent = b.bytes_sent + v
        elseif metric == "in" then
          b.bytes_received = b.bytes_received + v
        elseif sub(metric, 1, 1) == "j" then
          local state = sub(metric, 2)
          b.ja3_states = b.ja3_states or {}
          b.ja3_states[state] = (b.ja3_states[state] or 0) + v
        elseif metric == "hit" then
          b.cache_hits = b.cache_hits + v
        elseif metric == "miss" then
          b.cache_misses = b.cache_misses + v
        elseif metric == "a" then
          b.auth_failures = (b.auth_failures or 0) + v
        elseif metric == "is" then
          b.image_bytes_saved = (b.image_bytes_saved or 0) + v
        elseif metric == "md" then
          b.markdown_responses = (b.markdown_responses or 0) + v
        elseif sub(metric, 1, 2) == "tf" or sub(metric, 1, 2) == "tv" then
          -- Tiered cache (edgeweir.tier): fetches from upper tiers and
          -- requests served to lower tiers, by cache status.
          local field = sub(metric, 2, 2) == "f" and "tier_fetches" or "tier_served"
          local status = sub(metric, 3)
          b[field] = b[field] or {}
          b[field][status] = (b[field][status] or 0) + v
        elseif sub(metric, 1, 1) == "s" then
          local code = sub(metric, 2)
          b.status_codes[code] = (b.status_codes[code] or 0) + v
        elseif metric == "blocked" then
          b.waf_blocked = v
        elseif sub(metric, 1, 2) == "c:" then
          local name, field = metric:match("^c:(%a+):([a-z_]+)$")
          b.waf_categories = b.waf_categories or {}
          local counts = b.waf_categories[name] or {}
          counts[field] = v
          b.waf_categories[name] = counts
        elseif sub(metric, 1, 1) == "w" then
          local id = sub(metric, 2)
          b.waf_rules = b.waf_rules or {}
          b.waf_rules[id] = (b.waf_rules[id] or 0) + v
        elseif sub(metric, 1, 1) == "l" then
          local id = sub(metric, 2)
          b.logged_rules = b.logged_rules or {}
          b.logged_rules[id] = (b.logged_rules[id] or 0) + v
        elseif sub(metric, 1, 1) == "x" then
          local name = "ext." .. sub(metric, 2)
          b.ext_counters = b.ext_counters or {}
          b.ext_counters[name] = (b.ext_counters[name] or 0) + v
        end
      end
    end
  end
  for _, record in ipairs(top.drain(now)) do
    local key = tostring(record.minute) .. "|" .. record.site_id
    local bucket = buckets[key]
    if not bucket then
      bucket = { minute=record.minute, site_id=record.site_id, requests=0, bytes_sent=0, bytes_received=0, cache_hits=0, cache_misses=0, status_codes={} }
      buckets[key] = bucket; list[#list+1] = bucket
    end
    bucket.top_urls = bucket.top_urls or {}; bucket.top_ips = bucket.top_ips or {}
    for value, count in pairs(record.urls or {}) do bucket.top_urls[value] = (bucket.top_urls[value] or 0) + count end
    for value, count in pairs(record.ips or {}) do bucket.top_ips[value] = (bucket.top_ips[value] or 0) + count end
    if record.ja3 then
      local into = bucket.top_ja3 or {}
      for digest, n in pairs(record.ja3) do
        if require("edgeweir.ja3").valid(digest) then into[digest] = (into[digest] or 0) + count(n) end
      end
      bucket.top_ja3 = into
    end
    merge_dimensions(bucket, record)
  end
  -- Rule counters only where a rule matched; the Top-K summaries always.
  local limits = { top_ja3 = _M.MAX_TOP_DIMENSIONS, waf_rules = _M.MAX_WAF_RULES, logged_rules = _M.MAX_LOGGED_RULES }
  for _, bucket in ipairs(list) do
    for _, field in ipairs({"top_urls", "top_ips", "top_ja3", "waf_rules", "logged_rules"}) do
      if not limits[field] or bucket[field] then
        local limit = limits[field] or 50
        local sorted = {}; for value,count in pairs(bucket[field] or {}) do sorted[#sorted+1] = {value=value,count=count} end
        table.sort(sorted,function(a,b) return a.count>b.count or (a.count==b.count and a.value<b.value) end)
        local selected = {}; for i=1,math.min(limit,#sorted) do selected[sorted[i].value] = sorted[i].count end
        bucket[field] = selected
      end
    end
  end
  for _, bucket in ipairs(list) do
    finish_dimensions(bucket)
  end
  if cjson.array_mt then
    setmetatable(list, cjson.array_mt)
  end
  return list
end

return _M
