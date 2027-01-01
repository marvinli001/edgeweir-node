-- edgeweir.challenge: challenges and passes.
--
-- Levels, in rising strength: cookie302 (1), js (2), pow (3), captcha (4);
-- a pass of level L satisfies every requirement up to L. The captcha
-- level can also be passed with the high-difficulty proof of work
-- ("pow_high" here), the accessible path next to the image.
--
-- Everything is stateless across nodes: challenge tokens and passes are
-- HMAC-SHA256 signed with the cluster's keys (the agent pushes them with
-- PUT /v1/challenge/keys: the current key signs, next, current and
-- previous verify).
--
--   pass cookie  __ew_pass=v1.<kid>.<b64url(site|level|prefix|ua|iat|exp)>.<b64url(sig)>
--                sig = HMAC(key, "v1.<kid>.<payload>")
--   token        <kid>.<b64url(site|type|level|prefix|ua|iat|exp|nonce|difficulty|answer)>.<b64url(sig)>
--                sig = HMAC(key, "c1.<kid>.<payload>"), valid 5 minutes
--
-- prefix is the client's /24 (IPv4) or /64 (IPv6) network ("4:a.b.c",
-- "6:<16 hex digits>"), ua the first 16 hex digits of sha256(User-Agent).
-- Image codes use HMAC(key, "a|<nonce>|<ANSWER>") in hex. Local puzzles
-- carry an authenticated ciphertext, with a two-minute lifetime:
-- any node holding the key can check it. Used nonces are kept in
-- lua_shared_dict edgeweir_challenge until the token expires, so a token
-- is redeemed once.
--
-- Since proto v0.29.0 (feature challenge-v2, ADR-0040): a site's own title
-- and hint per language (site.protection.challenge_text, HTML-escaped; an
-- empty one keeps the built-in text): the title in <title> and the page
-- heading, the hint a paragraph under it. Only confirmed wrong answers count
-- per site and client network (IPv4 address, IPv6 /64) in
-- edgeweir_challenge for 600 seconds from the first; at the site's
-- failure_threshold the network is banned at site scope for
-- failure_ban_seconds (edgeweir.bans, reason challenge_failures) and the
-- count starts over.
--
-- Since proto v0.30.0 (ADR-0041): every challenge sent (a page, a cookie302
-- redirect, the 403 for other methods) records the block reason challenge
-- (edgeweir.reasons, with the rule that asked for it); pages and cookie302
-- redirects count as challenges issued, passes signed after a verified
-- answer as challenges passed (edgeweir.topstats, per site and minute).
--
-- Since proto v1.9.0 (feature challenge-v3):
--   * "managed" asks for level 3 and is not a level of its own. The page is
--     a proof of work that also posts the browser's signals (s, a bitmask:
--     1 navigator.webdriver, 2 no languages, 4 a headless User-Agent, 8 an
--     empty screen). It escalates to the interactive challenge (a pass of
--     level 4) when the client looks automated: before the page, for a
--     User-Agent of an automation tool or none, a client network that
--     failed a challenge of the site in the last 600 seconds or was sent
--     MANAGED_LOOP managed pages there without passing; after the answer,
--     for any signal.
--   * The interactive challenge (captcha) uses the site's provider
--     (site.protection.interactive: Turnstile, reCAPTCHA v2 / v3 /
--     Enterprise, Tencent Cloud, Alibaba Cloud, GeeTest) when it has one.
--     The page loads the provider's widget under a nonce CSP that allows
--     only that provider's origins; the widget's answer (p_* fields) goes
--     to the agent over its socket (POST /v1/challenge/verify), which asks
--     the provider. When the agent reports the provider unavailable (or
--     does not answer), the provider is marked down for PROVIDER_DOWN
--     seconds on this node and the built-in image captcha stands in; the
--     page offers the built-in check (alt=builtin) when the widget does
--     not load within 10 seconds, without JavaScript, or on its error.
--   * Outcomes per kind (issued, passed, failed, escalated, fallback) are
--     counted for MinuteStats.challenge_outcomes (edgeweir.topstats).
--
-- Reserved prefix /.edgeweir/ (never proxied):
--   POST /.edgeweir/challenge/verify     t (token), a (answer), r (return
--        path), alt=pow (captcha token: switch to the proof of work),
--        alt=builtin (provider token: the built-in captcha), s (managed
--        signals), p_* (a provider's answer)
--   GET  /.edgeweir/challenge/worker.js  proof-of-work Web Worker
--   anything else                        404 not-found
local bit = require("bit")
local cjson = require("cjson.safe")
local b64 = require("ngx.base64")
local hmac = require("resty.openssl.hmac")
local rand = require("resty.openssl.rand")
local resty_sha256 = require("resty.sha256")
local str = require("resty.string")
local lrucache = require("resty.lrucache")
local errorpages = require("edgeweir.errorpages")
local ipaddr = require("edgeweir.ipaddr")
local puzzle = require("edgeweir.puzzle")
local reasons = require("edgeweir.reasons")
local topstats = require("edgeweir.topstats")

local _M = {}

local byte, sub, find, format, concat = string.byte, string.sub, string.find, string.format, table.concat
local floor, max = math.floor, math.max
local tonumber, tostring, type = tonumber, tostring, type

_M.TYPES = { "cookie302", "js", "pow", "captcha" }
-- managed asks for level 3 (challenge-v3); it is not a level of its own.
_M.LEVELS = { cookie302 = 1, js = 2, pow = 3, captcha = 4, managed = 3 }
_M.PROVIDERS = { turnstile = true, recaptcha_v2 = true, recaptcha_v3 = true, recaptcha_enterprise = true,
  tencent = true, aliyun = true, geetest = true }
-- Seconds a provider stays marked down after it was unavailable.
_M.PROVIDER_DOWN = 60
-- Managed pages a client network may be sent within FAILURE_WINDOW without
-- passing before it gets the interactive challenge.
_M.MANAGED_LOOP = 4
-- Milliseconds the data plane waits for the agent's verification (the
-- agent bounds each provider call to 3 seconds).
_M.VERIFY_TIMEOUT = 5000
-- The agent socket (init.lua: opts.agent_socket).
_M.agent_socket = ""
_M.COOKIE = "__ew_pass"
_M.PREFIX = "/.edgeweir/"
_M.VERIFY = "/.edgeweir/challenge/verify"
_M.WORKER = "/.edgeweir/challenge/worker.js"
_M.TOKEN_TTL = 300
_M.DEFAULT_PASS_TTL = 1800
_M.DEFAULT_POW = 16
_M.DEFAULT_POW_HIGH = 20
_M.CAPTCHA_ALPHABET = "ABCDEFGHJKMNPQRSTUVWXYZ23456789"

-- clock returns the current time in seconds (replaced in tests).
_M.clock = function()
  return ngx.time()
end

local function dict()
  return ngx.shared.edgeweir_challenge
end

local function valid_id(s)
  return type(s) == "string" and #s > 0 and #s <= 128 and not find(s, "[^A-Za-z0-9_-]")
end

-- ---------------------------------------------------------------------
-- Keys

-- validate_keys checks a PUT /v1/challenge/keys body:
-- {id, current, keys: [{id, secret (base64, at least 16 bytes)}]}.
function _M.validate_keys(doc)
  if type(doc) ~= "table" or type(doc.keys) ~= "table" then
    return nil, "keys must be an array"
  end
  local seen, list = {}, {}
  for _, k in ipairs(doc.keys) do
    if type(k) ~= "table" or not valid_id(k.id) or seen[k.id] or type(k.secret) ~= "string" then
      return nil, "invalid key"
    end
    local secret = ngx.decode_base64(k.secret)
    if not secret or #secret < 16 or #secret > 256 then
      return nil, "invalid key secret"
    end
    seen[k.id] = true
    list[#list + 1] = { id = k.id, secret = k.secret }
  end
  local current = doc.current
  if current == nil or current == cjson.null then current = "" end
  if type(current) ~= "string" or (current ~= "" and not seen[current]) then
    return nil, "current key missing"
  end
  local id = doc.id
  if id == nil or id == cjson.null then id = "" end
  if type(id) ~= "string" or #id > 128 then
    return nil, "invalid key set id"
  end
  return { id = id, current = current, keys = list }
end

-- replace_keys installs the keys (control API).
function _M.replace_keys(doc)
  local set, err = _M.validate_keys(doc)
  if not set then return nil, err, 400 end
  local d = dict()
  local ok, serr = d:safe_set("#keys", cjson.encode(set))
  if not ok then
    return nil, "shared dict edgeweir_challenge: " .. tostring(serr), serr == "no memory" and 507 or 500
  end
  d:incr("#kver", 1, 0)
  return _M.status()
end

local kcache = { ver = false }

-- keys returns {current = key or nil, by_id = {id = key}} with key =
-- {id, secret}, or nil when the node has none. Cached per worker.
function _M.keys()
  local d = dict()
  local ver = d:get("#kver")
  if not ver then return nil end
  if kcache.ver ~= ver then
    local set = cjson.decode(d:get("#keys") or "")
    local keys = { by_id = {} }
    if type(set) == "table" then
      for _, k in ipairs(set.keys or {}) do
        local key = { id = k.id, secret = ngx.decode_base64(k.secret) }
        keys.by_id[k.id] = key
        if k.id == set.current then keys.current = key end
      end
    end
    kcache = { ver = ver, keys = next(keys.by_id) and keys or nil }
  end
  return kcache.keys
end

-- ---------------------------------------------------------------------
-- Captcha pool

local ANSWER_LEN = 5

-- replace_captchas installs the agent's captcha pool:
-- {id, images: [{answer, png (base64)}]}.
function _M.replace_captchas(doc)
  if type(doc) ~= "table" or type(doc.images) ~= "table" or #doc.images > 1024 then
    return nil, "images must be an array of at most 1024", 400
  end
  if type(doc.id) ~= "string" or #doc.id > 128 then
    return nil, "invalid pool id", 400
  end
  for _, img in ipairs(doc.images) do
    if type(img) ~= "table" or type(img.answer) ~= "string" or #img.answer ~= ANSWER_LEN
      or find(img.answer, "[^" .. _M.CAPTCHA_ALPHABET .. "]") or type(img.png) ~= "string"
      or #img.png > 65536 or find(img.png, "[^A-Za-z0-9+/=]") then
      return nil, "invalid captcha image", 400
    end
  end
  local d = dict()
  local old = d:get("#cn") or 0
  d:set("#cid", "")
  for i, img in ipairs(doc.images) do
    local ok, err = d:safe_set("c|" .. i, img.answer .. img.png)
    if not ok then
      d:set("#cn", math.min(old, i - 1))
      return nil, "shared dict edgeweir_challenge: " .. tostring(err), err == "no memory" and 507 or 500
    end
  end
  d:set("#cn", #doc.images)
  for i = #doc.images + 1, old do d:delete("c|" .. i) end
  d:set("#cid", doc.id)
  return _M.status()
end

-- pick_captcha returns a random image of the pool: answer, base64 PNG.
function _M.pick_captcha()
  local d = dict()
  local n = d:get("#cn") or 0
  if n < 1 then return nil end
  local v = d:get("c|" .. math.random(n))
  if not v then return nil end
  return sub(v, 1, ANSWER_LEN), sub(v, ANSWER_LEN + 1)
end

-- status is GET /v1/challenge.
function _M.status()
  local d = dict()
  local set = cjson.decode(d:get("#keys") or "") or {}
  local ids = {}
  for _, k in ipairs(set.keys or {}) do ids[#ids + 1] = k.id end
  if cjson.empty_array_mt and #ids == 0 then setmetatable(ids, cjson.empty_array_mt) end
  return {
    keys_id = set.id or "", current = set.current or "", keys = ids,
    captchas = d:get("#cn") or 0, captchas_id = d:get("#cid") or "",
    nonce_overflow = d:get("#nonce_overflow") or 0,
  }
end

-- ---------------------------------------------------------------------
-- Primitives

local function mac(key, msg)
  local h = key.mac
  if h then
    assert(h:reset())
  else
    h = assert(hmac.new(key.secret, "sha256"))
    key.mac = h
  end
  return assert(h:final(msg))
end
-- mac is HMAC-SHA256 with a key of keys() (edgeweir.affinity signs with it).
_M.mac = mac

local function sha256(s)
  local h = resty_sha256:new()
  h:update(s)
  return h:final()
end
_M.sha256 = sha256

function _M.sha256_hex(s)
  return str.to_hex(sha256(s))
end

-- equal compares two strings without an early exit.
local function equal(a, b)
  if type(a) ~= "string" or type(b) ~= "string" or #a ~= #b then return false end
  local diff = 0
  for i = 1, #a do
    diff = bit.bor(diff, bit.bxor(byte(a, i), byte(b, i)))
  end
  return diff == 0
end
_M.equal = equal

local function split(s, n)
  local out, i = {}, 1
  for _ = 1, n - 1 do
    local j = find(s, "|", i, true)
    if not j then return nil end
    out[#out + 1] = sub(s, i, j - 1)
    i = j + 1
  end
  if find(s, "|", i, true) then return nil end
  out[#out + 1] = sub(s, i)
  return out
end

-- client_prefix returns the network of addr that passes are bound to:
-- "4:a.b.c" (/24; IPv4-mapped IPv6 counts as IPv4) or "6:<hex of /64>".
function _M.client_prefix(addr)
  local b = ipaddr.parse(addr)
  if not b then return nil end
  if #b == 16 then
    local mapped = b[11] == 255 and b[12] == 255
    for i = 1, 10 do
      if b[i] ~= 0 then mapped = false; break end
    end
    if mapped then b = { b[13], b[14], b[15], b[16] } end
  end
  if #b == 4 then
    return "4:" .. b[1] .. "." .. b[2] .. "." .. b[3]
  end
  return format("6:%02x%02x%02x%02x%02x%02x%02x%02x", b[1], b[2], b[3], b[4], b[5], b[6], b[7], b[8])
end

-- ua_hash returns the first 16 hex digits of sha256(User-Agent).
function _M.ua_hash(ua)
  if type(ua) == "table" then ua = ua[1] end
  return sub(_M.sha256_hex(type(ua) == "string" and ua or ""), 1, 16)
end

local caches = {}
local function cache(name, size)
  local c = caches[name]
  if not c then
    c = assert(lrucache.new(size))
    caches[name] = c
  end
  return c
end

-- forget drops the worker caches (tests).
function _M.forget()
  caches, kcache = {}, { ver = false }
end

local function prefix_of(addr)
  local c = cache("prefixes", 10000)
  local p = c:get(addr)
  if not p then
    p = _M.client_prefix(addr) or "-"
    c:set(addr, p)
  end
  return p
end

local function ua_of(ua)
  if type(ua) == "table" then ua = ua[1] end
  ua = ua or ""
  local c = cache("uas", 4000)
  local h = c:get(ua)
  if not h then
    h = _M.ua_hash(ua)
    c:set(ua, h)
  end
  return h
end

-- ---------------------------------------------------------------------
-- Passes

function _M.sign_pass(key, site_id, level, prefix, uah, iat, exp)
  local payload = b64.encode_base64url(concat({ site_id, level, prefix, uah, iat, exp }, "|"))
  local head = "v1." .. key.id .. "." .. payload
  return head .. "." .. b64.encode_base64url(mac(key, head))
end

-- parse_pass checks the signature of a pass and returns its fields, or
-- nil and a reason.
function _M.parse_pass(keys, value)
  if type(value) ~= "string" or #value > 1024 then return nil, "malformed" end
  local kid, payload, sig = value:match("^v1%.([A-Za-z0-9_-]+)%.([A-Za-z0-9_-]+)%.([A-Za-z0-9_-]+)$")
  if not kid then return nil, "malformed" end
  local key = keys and keys.by_id[kid]
  if not key then return nil, "unknown key" end
  if not equal(b64.encode_base64url(mac(key, "v1." .. kid .. "." .. payload)), sig) then
    return nil, "bad signature"
  end
  local f = split(b64.decode_base64url(payload) or "", 6)
  if not f then return nil, "malformed" end
  local level, iat, exp = tonumber(f[2]), tonumber(f[5]), tonumber(f[6])
  if not level or not iat or not exp then return nil, "malformed" end
  return { kid = kid, site = f[1], level = level, prefix = f[3], ua = f[4], iat = iat, exp = exp }
end

-- check_pass reports whether a parsed pass holds for site, client and time.
function _M.check_pass(p, site_id, prefix, uah, now)
  if p.site ~= site_id then return false, "site" end
  if p.exp <= now then return false, "expired" end
  if p.prefix ~= prefix then return false, "prefix" end
  if p.ua ~= uah then return false, "user agent" end
  return true
end

-- pass_level returns the level of the request's valid pass for site (0
-- without one). Verified passes are cached per worker for up to a minute;
-- the result is kept in ngx.ctx for the rest of the request.
function _M.pass_level(site)
  local ctx = ngx.ctx
  local level = rawget(ctx, "edgeweir_pass")
  if level then return level end
  level = 0
  local var = ngx.var
  local cookie = var["cookie_" .. _M.COOKIE]
  if cookie and #cookie <= 1024 then
    local passes = cache("passes", 10000)
    local now = _M.clock()
    local p = passes:get(cookie)
    if not p then
      p = _M.parse_pass(_M.keys(), cookie)
      if p and p.exp > now then
        passes:set(cookie, p, math.min(p.exp - now, 60))
      end
    end
    if p and _M.check_pass(p, site.id, prefix_of(var.remote_addr), ua_of(var.http_user_agent), now) then
      level = p.level
    end
  end
  ctx.edgeweir_pass = level
  return level
end

-- pass_ttl returns the lifetime of the site's passes.
local function pass_ttl(site)
  local p = site.protection
  return p and tonumber(p.pass_ttl) or _M.DEFAULT_PASS_TTL
end

-- pass_cookie returns the Set-Cookie value of a new pass.
function _M.pass_cookie(value, ttl, https)
  return _M.COOKIE .. "=" .. value .. "; Path=/; Max-Age=" .. ttl .. "; HttpOnly; SameSite=Lax" .. (https and "; Secure" or "")
end

-- ---------------------------------------------------------------------
-- Challenge tokens

-- sign_token signs f = {site, type, level, prefix, ua, iat, exp, nonce,
-- difficulty, answer}.
function _M.sign_token(key, f)
  local payload = b64.encode_base64url(concat({
    f.site, f.type, f.level, f.prefix, f.ua, f.iat, f.exp, f.nonce, f.difficulty or 0, f.answer or "",
  }, "|"))
  local head = key.id .. "." .. payload
  return head .. "." .. b64.encode_base64url(mac(key, "c1." .. head))
end

-- parse_token checks a token's signature and returns its fields.
function _M.parse_token(keys, token)
  if type(token) ~= "string" or #token > 2048 then return nil, "malformed" end
  local kid, payload, sig = token:match("^([A-Za-z0-9_-]+)%.([A-Za-z0-9_-]+)%.([A-Za-z0-9_-]+)$")
  if not kid then return nil, "malformed" end
  local key = keys and keys.by_id[kid]
  if not key then return nil, "unknown key" end
  if not equal(b64.encode_base64url(mac(key, "c1." .. kid .. "." .. payload)), sig) then
    return nil, "bad signature"
  end
  local f = split(b64.decode_base64url(payload) or "", 10)
  if not f then return nil, "malformed" end
  local out = {
    kid = kid, site = f[1], type = f[2], level = tonumber(f[3]), prefix = f[4], ua = f[5],
    iat = tonumber(f[6]), exp = tonumber(f[7]), nonce = f[8], difficulty = tonumber(f[9]), answer = f[10],
  }
  if not out.level or not out.iat or not out.exp or not out.difficulty or not _M.LEVELS[out.type] then
    return nil, "malformed"
  end
  return out
end

function _M.check_token(f, site_id, prefix, uah, now)
  if f.site ~= site_id then return false, "site" end
  if f.exp <= now then return false, "expired" end
  if f.prefix ~= prefix then return false, "prefix" end
  if f.ua ~= uah then return false, "user agent" end
  return true
end

-- consume records a token's nonce until the token expires; false when it
-- was used before. Fail closed on exhaustion without punishing the client.
function _M.consume(nonce, exp, now)
  local d = dict()
  local ttl = max(exp - now, 1)
  local ok, err = d:safe_add("n|" .. nonce, true, ttl)
  if ok then return true end
  if err == "exists" then return false end
  d:flush_expired(1000)
  ok, err = d:safe_add("n|" .. nonce, true, ttl)
  if ok then return true end
  if err == "exists" then return false end
  d:incr("#nonce_overflow", 1, 0)
  return false, "overload"
end

-- leading_zero_bits counts the leading zero bits of a byte string.
function _M.leading_zero_bits(s)
  local bits = 0
  for i = 1, #s do
    local b = byte(s, i)
    if b ~= 0 then
      while b < 128 do
        bits = bits + 1
        b = b * 2
      end
      return bits
    end
    bits = bits + 8
  end
  return bits
end

-- pow_ok checks a proof of work: sha256(token ":" n) has at least
-- difficulty leading zero bits (n: decimal, at most 16 digits).
function _M.pow_ok(token, n, difficulty)
  if type(n) ~= "string" or not n:match("^%d+$") or #n > 16 then return false end
  return _M.leading_zero_bits(sha256(token .. ":" .. n)) >= difficulty
end

-- captcha_answer is the signed form of a captcha answer.
function _M.captcha_answer(key, nonce, answer)
  return sub(str.to_hex(mac(key, "a|" .. nonce .. "|" .. answer)), 1, 32)
end

-- captcha_ok checks a submitted answer (case and surrounding blanks do
-- not matter).
function _M.captcha_ok(key, f, answer)
  if not key or type(answer) ~= "string" or #answer > 64 then return false end
  answer = answer:gsub("%s", ""):upper()
  if #answer ~= ANSWER_LEN then return false end
  return equal(_M.captcha_answer(key, f.nonce, answer), f.answer)
end

-- return_url accepts a path on this site: one leading "/" (not "//"), no
-- backslash, blanks or control characters, not under the reserved prefix.
function _M.return_url(r)
  if type(r) ~= "string" or #r == 0 or #r > 2048 then return nil end
  if byte(r, 1) ~= 47 or byte(r, 2) == 47 or byte(r, 2) == 92 then return nil end
  if find(r, "[%z\1-\32\127\\]") then return nil end
  if sub(r, 1, #_M.PREFIX) == _M.PREFIX then return nil end
  return r
end

-- language picks "zh" or "en" from Accept-Language (highest q wins, the
-- first on ties; English without a match).
function _M.language(header)
  if type(header) == "table" then header = concat(header, ",") end
  if type(header) ~= "string" then return "en" end
  local best, bestq = "en", 0
  for item in sub(header, 1, 512):gmatch("[^,]+") do
    local tag, params = item:match("^%s*([%a%-%*]+)%s*(.*)$")
    if tag then
      local q = 1
      local qs = params:match("[qQ]%s*=%s*([%d%.]+)")
      if qs then q = tonumber(qs) or 0 end
      local primary = tag:lower():match("^(%a+)")
      if (primary == "zh" or primary == "en") and q > bestq then
        best, bestq = primary, q
      end
    end
  end
  return best
end

-- ---------------------------------------------------------------------
-- Pages

local SHA = [[var K=[0x428a2f98,0x71374491,0xb5c0fbcf,0xe9b5dba5,0x3956c25b,0x59f111f1,0x923f82a4,0xab1c5ed5,0xd807aa98,0x12835b01,0x243185be,0x550c7dc3,0x72be5d74,0x80deb1fe,0x9bdc06a7,0xc19bf174,0xe49b69c1,0xefbe4786,0x0fc19dc6,0x240ca1cc,0x2de92c6f,0x4a7484aa,0x5cb0a9dc,0x76f988da,0x983e5152,0xa831c66d,0xb00327c8,0xbf597fc7,0xc6e00bf3,0xd5a79147,0x06ca6351,0x14292967,0x27b70a85,0x2e1b2138,0x4d2c6dfc,0x53380d13,0x650a7354,0x766a0abb,0x81c2c92e,0x92722c85,0xa2bfe8a1,0xa81a664b,0xc24b8b70,0xc76c51a3,0xd192e819,0xd6990624,0xf40e3585,0x106aa070,0x19a4c116,0x1e376c08,0x2748774c,0x34b0bcb5,0x391c0cb3,0x4ed8aa4a,0x5b9cca4f,0x682e6ff3,0x748f82ee,0x78a5636f,0x84c87814,0x8cc70208,0x90befffa,0xa4506ceb,0xbef9a3f7,0xc67178f2],IV=[0x6a09e667,0xbb67ae85,0x3c6ef372,0xa54ff53a,0x510e527f,0x9b05688c,0x1f83d9ab,0x5be0cd19],W=new Int32Array(64);
function blk(h,m,o){var i,x,y,a=h[0],b=h[1],c=h[2],d=h[3],e=h[4],f=h[5],g=h[6],k=h[7],t,u;for(i=0;i<16;i++)W[i]=m[o+4*i]<<24|m[o+4*i+1]<<16|m[o+4*i+2]<<8|m[o+4*i+3];for(i=16;i<64;i++){x=W[i-15];y=W[i-2];W[i]=((x>>>7|x<<25)^(x>>>18|x<<14)^x>>>3)+((y>>>17|y<<15)^(y>>>19|y<<13)^y>>>10)+W[i-7]+W[i-16]|0}for(i=0;i<64;i++){t=k+((e>>>6|e<<26)^(e>>>11|e<<21)^(e>>>25|e<<7))+(e&f^~e&g)+K[i]+W[i]|0;u=((a>>>2|a<<30)^(a>>>13|a<<19)^(a>>>22|a<<10))+(a&b^a&c^b&c)|0;k=g;g=f;f=e;e=d+t|0;d=c;c=b;b=a;a=t+u|0}h[0]=h[0]+a|0;h[1]=h[1]+b|0;h[2]=h[2]+c|0;h[3]=h[3]+d|0;h[4]=h[4]+e|0;h[5]=h[5]+f|0;h[6]=h[6]+g|0;h[7]=h[7]+k|0}
function fin(h,t,l,n){var e=l+9>64?128:64,i,b=n*8;t[l]=128;for(i=l+1;i<e;i++)t[i]=0;t[e-4]=b>>>24&255;t[e-3]=b>>>16&255;t[e-2]=b>>>8&255;t[e-1]=b&255;t[e-5]=b/4294967296&255;blk(h,t,0);if(e>64)blk(h,t,64)}
function bytes(s){var b=new Uint8Array(s.length),i;for(i=0;i<s.length;i++)b[i]=s.charCodeAt(i)&255;return b}
function sha256hex(s){var m=bytes(s),h=new Int32Array(IV),i=0,t=new Uint8Array(128),o='';for(;i+64<=m.length;i+=64)blk(h,m,i);t.set(m.subarray(i));fin(h,t,m.length-i,m.length);for(i=0;i<8;i++)o+=('0000000'+(h[i]>>>0).toString(16)).slice(-8);return o}
function solve(s,d,n,z){var m=bytes(s+':'),p=new Int32Array(IV),i=0,b,r,t=new Uint8Array(128),h=new Int32Array(8),q=32-d,x,j;for(;i+64<=m.length;i+=64)blk(p,m,i);b=m.subarray(i);r=b.length;for(;n<z;n++){x=''+n;t.set(b);for(j=0;j<x.length;j++)t[r+j]=x.charCodeAt(j);h.set(p);fin(h,t,r+x.length,m.length+x.length);if(h[0]>>>q===0)return n}return -1}
]]

-- The proof-of-work Web Worker: finds n for {t, d} and posts {n}.
_M.WORKER_JS = SHA .. [[onmessage=function(e){var t=e.data.t,d=e.data.d,n=0,r;for(;;){r=solve(t,d,n,n+262144);if(r>=0){postMessage({n:r});return}n+=262144}};
]]

-- JS: sha256 of the token, with WebCrypto where the page is a secure
-- context and the script's own SHA-256 otherwise (plain HTTP).
local JS_MAIN = [[(function(){var f=document.getElementById('f'),t=f.t.value;function go(h){f.a.value=h;f.submit()}
try{if(window.crypto&&crypto.subtle&&window.TextEncoder){crypto.subtle.digest('SHA-256',new TextEncoder().encode(t)).then(function(b){var a=new Uint8Array(b),s='',i;for(i=0;i<a.length;i++)s+=(a[i]<16?'0':'')+a[i].toString(16);go(s)},function(){go(sha256hex(t))});return}}catch(e){}
go(sha256hex(t))})();
]]

-- PoW: a Web Worker from the reserved prefix; in slices on the page when
-- workers are unavailable.
local POW_MAIN = [[(function(){var f=document.getElementById('f'),t=f.t.value,d=+f.getAttribute('data-d'),w,done=false;function go(n){if(done)return;done=true;f.a.value=n;f.submit()}
function slow(n){var r=solve(t,d,n,n+32768);if(r>=0)go(r);else setTimeout(function(){slow(n+32768)},0)}
try{w=new Worker(']] .. _M.WORKER .. [[')}catch(e){w=null}
if(w){w.onmessage=function(e){if(e.data&&typeof e.data.n==='number'){w.terminate();go(e.data.n)}};w.onerror=function(){w.terminate();slow(0)};w.postMessage({t:t,d:d})}else slow(0)})();
]]

-- STYLE: the card of the built-in error pages (edgeweir.errorpages) with
-- the challenge's own parts: the progress bar (it keeps moving while the
-- browser works, and stands still under prefers-reduced-motion), the
-- captcha image's well, the answer field and the details fold.
local STYLE = errorpages.STYLE .. errorpages.BUTTON
  .. [=[:root{--in:#dcdcdc}@media (prefers-color-scheme:dark){:root{--in:#4b4b4b}}]=]
  .. [=[.bar{position:relative;height:4px;margin-top:28px;overflow:hidden;border-radius:2px;background:var(--faint)}]=]
  .. [=[.bar i{position:absolute;inset:0 auto 0 0;width:35%;border-radius:2px;background:var(--brand);animation:run 1.2s cubic-bezier(.2,0,0,1) infinite}]=]
  .. [=[@keyframes run{from{transform:translateX(-100%)}to{transform:translateX(290%)}}.note{margin-top:8px;font-size:12px;line-height:20px;color:var(--mu)}]=]
  .. [=[.cap{display:flex;justify-content:center;margin-top:28px;padding:16px;border-radius:8px;background:var(--faint)}.cap img{display:block;max-width:100%;height:auto;border-radius:4px;background:#fff}]=]
  .. [=[label{display:block;margin:16px 0 8px;font-size:12px;line-height:20px;color:var(--mu)}.row{display:flex;gap:8px}]=]
  .. [=[input[type=text]{flex:1;min-width:0;height:32px;padding:0 8px;border:1px solid var(--in);border-radius:6px;background:var(--panel);color:inherit;font:14px/1 var(--mo);letter-spacing:.2em;text-transform:uppercase}]=]
  .. [=[input[type=text]:focus{outline:0;border-color:var(--ink);box-shadow:0 0 0 2px color-mix(in srgb,var(--ink) 20%,transparent)}]=]
  .. [=[.err{margin-top:8px;font-size:12px;line-height:20px;color:var(--err-ink)}]=]
  .. [=[.alt{display:block;margin-top:12px;padding:0;border:0;background:none;color:var(--ink);font:13px/20px var(--sa);cursor:pointer}.alt:hover{text-decoration:underline}]=]
  .. [=[.more{margin-top:24px}.more dl{margin-top:8px}@media (prefers-reduced-motion:reduce){.bar i{width:100%;opacity:.45}}]=]
  .. [=[[hidden]{display:none!important}#ld .bar{margin-top:16px}#w:empty{display:none}]=]

local TEXT = {
  zh = {
    lang = "zh-CN", title = "安全检查", verify = "正在验证浏览器", captcha = "输入图中字符", code = "验证码",
    submit = "验证", alt = "改用计算验证", image = "验证码图片；无法识别时可改用计算验证",
    noscript = "请启用 JavaScript 后刷新页面。", wrong = "验证码不正确，请重试。", failed = "验证未通过，请重试。",
    ok = "正常", checking = "验证中", needed = "需要验证", waiting = "等待中", seconds = "通常需要几秒",
    details = "详情", id = "请求 ID",
    interactive = "完成人机验证", builtin = "改用内置验证", loading = "正在加载验证组件",
    widget_failed = "验证组件未能加载。", provider_failed = "验证未通过，请重试。",
  },
  en = {
    lang = "en", title = "Security check", verify = "Verifying your browser", captcha = "Enter the characters shown",
    code = "Code", submit = "Verify", alt = "Use a computation instead",
    image = "Captcha image; use the computation option if you cannot read it",
    noscript = "Enable JavaScript and reload the page.", wrong = "That code was not right. Try again.",
    failed = "Verification failed. Try again.",
    ok = "Working", checking = "Verifying", needed = "Check needed", waiting = "Waiting", seconds = "Usually takes a few seconds",
    details = "Details", id = "Request ID",
    interactive = "Complete the check", builtin = "Use the built-in check", loading = "Loading the check",
    widget_failed = "The check could not load.", provider_failed = "The check did not pass. Try again.",
  },
}

local ESCAPES = { ["&"] = "&amp;", ["<"] = "&lt;", [">"] = "&gt;", ['"'] = "&quot;", ["'"] = "&#39;" }
local function esc(s)
  return (tostring(s or ""):gsub("[&<>\"']", ESCAPES))
end
_M.escape = esc

-- ORIGINS are the origins a provider's widget loads from (scripts, frames,
-- images, styles and its own requests): the vendors' documented hosts and,
-- where the documentation lists none, the hosts their loaders use.
_M.ORIGINS = {
  turnstile = "https://challenges.cloudflare.com",
  recaptcha = "https://www.recaptcha.net https://www.google.com https://www.gstatic.com https://recaptcha.google.com",
  tencent = "https://turing.captcha.qcloud.com https://*.captcha.qcloud.com https://*.gtimg.com https://*.qq.com",
  aliyun = "https://o.alicdn.com https://g.alicdn.com https://*.alicdn.com https://*.aliyuncs.com https://*.aliyun.com https://*.aliapp.org",
  geetest = "https://static.geetest.com https://*.geetest.com https://*.geevisit.com https://*.gsensebot.com",
}
local function origins_of(kind)
  if kind == "recaptcha_v2" or kind == "recaptcha_v3" or kind == "recaptcha_enterprise" then
    return _M.ORIGINS.recaptcha
  end
  return _M.ORIGINS[kind]
end

-- csp is the Content-Security-Policy of a challenge page. A provider's page
-- (provider: its kind) lets the nonce script load the widget
-- ('strict-dynamic', with the provider's origins for older browsers) and
-- allows the provider's origins for frames, requests, images, fonts and
-- the inline styles widgets set; nothing else.
function _M.csp(nonce, provider)
  local hosts = provider and origins_of(provider)
  if hosts then
    return "default-src 'none'; script-src 'nonce-" .. nonce .. "' 'strict-dynamic' " .. hosts
      .. "; style-src 'unsafe-inline' " .. hosts .. "; img-src data: blob: " .. hosts .. "; font-src " .. hosts
      .. "; frame-src " .. hosts .. "; connect-src 'self' " .. hosts .. "; worker-src 'self' blob:"
      .. "; form-action 'self'; base-uri 'none'; frame-ancestors 'none'"
  end
  return "default-src 'none'; script-src 'nonce-" .. nonce .. "'; style-src 'nonce-" .. nonce
    .. "'; img-src data:; connect-src 'self'; worker-src 'self'; form-action 'self'; base-uri 'none'; frame-ancestors 'none'"
end

local function hidden(name, value)
  return '<input type="hidden" name="' .. name .. '" value="' .. esc(value) .. '">'
end

-- SIGNALS sets the managed challenge's signals (the form's s) before the
-- proof of work starts: 1 navigator.webdriver, 2 no languages, 4 a
-- headless browser's User-Agent, 8 an empty screen.
local SIGNALS = [[(function(){var n=navigator,s=0;try{if(n.webdriver)s|=1;if(!n.languages||!n.languages.length)s|=2;if(/HeadlessChrome|PhantomJS/.test(n.userAgent))s|=4;if(!screen.width||!screen.height)s|=8}catch(e){}document.getElementById('f').s.value=s})();
]]

-- PROVIDER_JS is the start of a provider page's script: done() posts the
-- widget's answer as p_* fields, fail() offers the built-in check (also
-- when the widget has not shown within 10 seconds), shown() hides the
-- loading bar, load() adds the widget's script.
local PROVIDER_JS = [[(function(){var f=document.getElementById('f'),fb=document.getElementById('fb'),ld=document.getElementById('ld'),b=document.getElementById('b'),ok=false,sent=false;
function done(o){if(sent)return;sent=true;for(var k in o){var i=document.createElement('input');i.type='hidden';i.name='p_'+k;i.value=o[k]||'';f.appendChild(i)}f.submit()}
function fail(){if(sent)return;fb.hidden=false;if(ld)ld.hidden=true}
function shown(){ok=true;if(ld)ld.hidden=true;if(b)b.hidden=false}
setTimeout(function(){if(!ok)fail()},10000);
function load(u,cb){var s=document.createElement('script');s.src=u;s.async=true;if(cb)s.onload=cb;s.onerror=fail;document.head.appendChild(s)}
]]

-- WIDGETS start each provider's widget (K: the site key, L: the page
-- language, R and P: Alibaba Cloud's region and prefix).
local WIDGETS = {
  turnstile = [[window.ewLoad=function(){try{turnstile.render('#w',{sitekey:K,action:'edgeweir_challenge',language:L=='zh'?'zh-cn':'en',callback:function(t){done({token:t})},'error-callback':fail});shown()}catch(e){fail()}};load('https://challenges.cloudflare.com/turnstile/v0/api.js?render=explicit&onload=ewLoad');]],
  recaptcha_v2 = [[window.ewLoad=function(){try{grecaptcha.render('w',{sitekey:K,callback:function(t){done({token:t})},'error-callback':fail});shown()}catch(e){fail()}};load('https://www.recaptcha.net/recaptcha/api.js?render=explicit&onload=ewLoad&hl='+(L=='zh'?'zh-CN':'en'));]],
  recaptcha_v3 = [[window.ewLoad=function(){grecaptcha.ready(function(){grecaptcha.execute(K,{action:'edgeweir_challenge'}).then(function(t){shown();done({token:t})},fail)})};load('https://www.recaptcha.net/recaptcha/api.js?render='+encodeURIComponent(K)+'&onload=ewLoad');]],
  recaptcha_enterprise = [[window.ewLoad=function(){grecaptcha.enterprise.ready(function(){grecaptcha.enterprise.execute(K,{action:'edgeweir_challenge'}).then(function(t){shown();done({token:t})},fail)})};load('https://www.recaptcha.net/recaptcha/enterprise.js?render='+encodeURIComponent(K)+'&onload=ewLoad');]],
  tencent = [[load('https://turing.captcha.qcloud.com/TJCaptcha.js',function(){try{var c=new TencentCaptcha(K,function(r){if(r&&r.ret===0&&r.ticket&&r.ticket.indexOf('trerror_')!==0)done({ticket:r.ticket,randstr:r.randstr});else if(!r||r.ret!==2)fail()},{userLanguage:L=='zh'?'zh-cn':'en'});b.onclick=function(){c.show()};shown();c.show()}catch(e){fail()}});]],
  aliyun = [[window.AliyunCaptchaConfig={region:R,prefix:P};load('https://o.alicdn.com/captcha-frontend/aliyunCaptcha/AliyunCaptcha.js',function(){try{window.initAliyunCaptcha({SceneId:K,mode:'popup',element:'#w',button:'#b',language:L=='zh'?'cn':'en',success:function(p){done({param:p})},fail:function(){},getInstance:function(){shown()}})}catch(e){fail()}});]],
  geetest = [[load('https://static.geetest.com/v4/gt4.js',function(){try{initGeetest4({captchaId:K,product:'bind',language:L=='zh'?'zho':'eng'},function(c){shown();c.onReady(function(){c.showCaptcha()}).onSuccess(function(){var v=c.getValidate();if(v)done({lot_number:v.lot_number,captcha_output:v.captcha_output,pass_token:v.pass_token,gen_time:v.gen_time})}).onError(fail);b.onclick=function(){c.showCaptcha()}})}catch(e){fail()}});]],
}
-- Widgets that open on a button (the page shows "Verify" to reopen them).
local POPUP = { tencent = true, aliyun = true, geetest = true }

-- provider_script returns the script of a provider page.
function _M.provider_script(provider, lang)
  local js = WIDGETS[provider.kind]
  if not js then return nil end
  local vars = "var K=" .. cjson.encode(provider.site_key or "") .. ",L=" .. cjson.encode(lang)
    .. ",R=" .. cjson.encode(provider.region or "cn") .. ",P=" .. cjson.encode(provider.prefix or "") .. ";"
  return PROVIDER_JS .. vars .. js .. "})();"
end

-- custom_text returns the site's title and hint of lang ("zh", "en"):
-- strings, "" when the site has none.
function _M.custom_text(site, lang)
  local p = site and site.protection
  local t = p and type(p.challenge_text) == "table" and p.challenge_text or nil
  if not t then return "", "" end
  local suffix = lang == "zh" and "_zh" or "_en"
  local title, hint = t["title" .. suffix], t["hint" .. suffix]
  return type(title) == "string" and title or "", type(hint) == "string" and hint or ""
end

-- page renders a challenge page. o = {lang, kind (js, pow, captcha),
-- token, ret, difficulty, image (base64 PNG), nonce, error, id, title and
-- hint (the site's texts, "" or nil for the built-in ones)}. The visitor's
-- hop is held (orange) while it is checked, the edge node works and the
-- origin waits.
function _M.page(o)
  local lang = TEXT[o.lang] and o.lang or "en"
  local t = TEXT[lang]
  local custom = type(o.title) == "string" and o.title ~= "" and esc(o.title) or nil
  local hint = type(o.hint) == "string" and o.hint ~= "" and ('<p class="hint">' .. esc(o.hint) .. "</p>") or ""
  local out = {
    '<!doctype html><html lang="', t.lang, '"><head><meta charset="utf-8">',
    '<meta name="viewport" content="width=device-width,initial-scale=1"><meta name="robots" content="noindex,nofollow">',
    "<title>", custom or t.title, '</title><style nonce="', o.nonce, '">', STYLE, o.puzzle and puzzle.style or "", '</style></head><body class="w"><main>',
    errorpages.BRAND, '<div class="cd"><div class="st"><span class="pl">', t.title, "</span></div>",
    "<h1>", custom or (o.puzzle and t.interactive or o.kind == "captcha" and t.captcha or o.kind == "provider" and t.interactive or t.verify), "</h1>", hint,
    errorpages.hops(lang, { { "x", (o.kind == "captcha" or o.kind == "provider") and t.needed or t.checking, "held" }, { "", t.ok, "ok" },
      { "n", errorpages.pending(t.waiting) } }),
  }
  local function add(...)
    for _, s in ipairs({ ... }) do out[#out + 1] = s end
  end
  local script
  if o.puzzle then
    if o.error then add('<p class="err" role="alert">', t.failed, "</p>") end
    add('<form id="puzzle" method="post" action="', _M.VERIFY, '">', hidden("t", o.token), hidden("r", o.ret))
    script = puzzle.controls(o.puzzle, lang, add)
    add("</form>")
  elseif o.kind == "provider" then
    local popup = POPUP[o.provider.kind]
    add('<div class="cap" id="w">')
    if popup then add('<button class="btn" id="b" type="button" hidden>', t.submit, "</button>") end
    add("</div>")
    if o.error then add('<p class="err" role="alert">', t.provider_failed, "</p>") end
    add('<div id="ld"><div class="bar" role="progressbar" aria-label="', t.loading, '"><i></i></div><p class="note">',
      t.loading, "</p></div>",
      '<form id="f" method="post" action="', _M.VERIFY, '">', hidden("t", o.token), hidden("r", o.ret), "</form>",
      '<form id="fb" method="post" action="', _M.VERIFY, '" hidden><p class="note">', t.widget_failed, "</p>",
      hidden("t", o.token), hidden("r", o.ret), hidden("alt", "builtin"),
      '<button class="alt" type="submit">', t.builtin, "</button></form>",
      '<noscript><form method="post" action="', _M.VERIFY, '"><p class="err">', t.noscript, "</p>",
      hidden("t", o.token), hidden("r", o.ret), hidden("alt", "builtin"),
      '<button class="alt" type="submit">', t.builtin, "</button></form></noscript>")
    script = _M.provider_script(o.provider, lang)
  elseif o.kind == "captcha" then
    add('<form method="post" action="', _M.VERIFY, '"><div class="cap">',
      '<img src="data:image/png;base64,', o.image, '" alt="', esc(t.image), '" width="160" height="60"></div>',
      '<label for="a">', t.code, '</label><div class="row">',
      '<input type="text" id="a" name="a" required maxlength="8" autocomplete="off" autocapitalize="characters" spellcheck="false" autofocus>',
      '<button class="btn" type="submit">', t.submit, "</button></div>")
    if o.error then add('<p class="err" role="alert">', t.wrong, "</p>") end
    add(hidden("t", o.token), hidden("r", o.ret), "</form>",
      '<form method="post" action="', _M.VERIFY, '">', hidden("t", o.token), hidden("r", o.ret), hidden("alt", "pow"),
      '<button class="alt" type="submit">', t.alt, "</button></form>")
  else
    if o.error then add('<p class="err" role="alert">', t.failed, "</p>") end
    add('<div class="bar" role="progressbar" aria-label="', t.verify, '"><i></i></div><p class="note">', t.seconds, "</p>",
      '<form id="f" method="post" action="', _M.VERIFY, '"')
    local pow = o.kind == "pow" or o.kind == "managed"
    if pow then add(' data-d="', tostring(o.difficulty), '"') end
    add(">", hidden("t", o.token), hidden("r", o.ret), hidden("a", ""))
    if o.kind == "managed" then add(hidden("s", "")) end
    add("</form>", '<noscript><p class="err">', t.noscript, "</p></noscript>")
    script = SHA .. (o.kind == "managed" and SIGNALS or "") .. (pow and POW_MAIN or JS_MAIN)
  end
  if o.id and o.id ~= "" then
    add('<details class="more"><summary>', t.details, "</summary><dl><div><dt>", t.id, '</dt><dd class="rid">', esc(o.id),
      "</dd></div></dl></details>")
  end
  add("</div></main>")
  if script then add('<script nonce="', o.nonce, '">', script, "</script>") end
  add("</body></html>")
  return concat(out)
end

-- ---------------------------------------------------------------------
-- Responses

local function text(status, headers, body)
  ngx.status = status
  ngx.header["Content-Type"] = "text/plain; charset=utf-8"
  ngx.header["Cache-Control"] = "no-store, private"
  for k, v in pairs(headers) do ngx.header[k] = v end
  if ngx.req.get_method() ~= "HEAD" then ngx.print(body, "\n") end
  return ngx.exit(ngx.HTTP_OK)
end

-- unavailable answers without keys (503, the site's error page).
local function unavailable(site)
  return require("edgeweir.errorpages").respond(503, "challenge-unavailable", site)
end

-- location returns an absolute Location on the host the client asked
-- for (nginx would otherwise build one from the listening port).
local function location(path)
  local var = ngx.var
  local host = var.http_host
  if type(host) == "string" and #host <= 300 and not find(host, "[^%w%.%-:%[%]]") then
    return var.scheme .. "://" .. host .. path
  end
  return path
end

local function redirect(status, path, cookie)
  ngx.header["Cache-Control"] = "no-store, private"
  if cookie then ngx.header["Set-Cookie"] = cookie end
  return ngx.redirect(location(path), status)
end

-- difficulty returns the proof-of-work bits of site for kind.
local function difficulty(site, high)
  local p = site.protection
  if high then return p and tonumber(p.pow_high) or _M.DEFAULT_POW_HIGH end
  return p and tonumber(p.pow) or _M.DEFAULT_POW
end

-- provider_of returns the site's interactive provider (site.protection.
-- interactive), or nil for the built-in image captcha.
function _M.provider_of(site)
  local p = site.protection
  local provider = type(p) == "table" and p.interactive or nil
  if type(provider) ~= "table" or not _M.PROVIDERS[provider.kind] then return nil end
  return provider
end

local function provider_down(provider)
  return dict():get("pd|" .. tostring(provider.credential_id)) ~= nil
end

-- mark_down marks a provider down for PROVIDER_DOWN seconds.
function _M.mark_down(provider)
  dict():safe_set("pd|" .. tostring(provider.credential_id), true, _M.PROVIDER_DOWN)
end

local function outcome(site, kind, what)
  topstats.outcome(site.id, kind, what)
end

-- network_key returns the dict key of a counter of the client network of
-- addr on site.
local function network_key(prefix, site, addr)
  local network = ipaddr.client_network(addr)
  return network and (prefix .. "|" .. site.id .. "|" .. network) or nil
end

-- AUTOMATION are User-Agent fragments of automation tools and headless
-- browsers (lowercase): the managed challenge turns interactive for them.
_M.AUTOMATION = { "headlesschrome", "phantomjs", "selenium", "puppeteer", "playwright", "python-requests",
  "python-urllib", "aiohttp", "curl/", "wget/", "go-http-client", "okhttp", "java/", "libwww-perl", "scrapy",
  "httpclient", "node-fetch", "axios/" }

-- managed_escalate returns why the managed challenge of a client should be
-- interactive (nil: non-interactive): an automation User-Agent or none, a
-- failed challenge of the client network on the site in the last
-- FAILURE_WINDOW seconds, or MANAGED_LOOP managed pages sent to it there
-- without a pass.
function _M.managed_escalate(site, addr, ua)
  if type(ua) == "table" then ua = ua[1] end
  if type(ua) ~= "string" or ua == "" then return "user agent" end
  local lower = sub(ua, 1, 512):lower()
  for _, needle in ipairs(_M.AUTOMATION) do
    if find(lower, needle, 1, true) then return "user agent" end
  end
  local d = dict()
  local fkey = network_key("mf", site, addr)
  if fkey and d:get(fkey) then return "failures" end
  local ikey = network_key("mi", site, addr)
  if ikey and (d:get(ikey) or 0) >= _M.MANAGED_LOOP then return "loop" end
  return nil
end

local function native(site)
  local p = site.protection and site.protection.interactive
  return type(p) == "table" and p.kind == "builtin" and p or nil
end

-- Keep the host and policy binding on the fallback image and high PoW too.
local function policy(site)
  local p = native(site)
  if not p then return "" end
  return "." .. _M.sha256_hex(concat({"v1", ngx.var.host, p.builtin_kind, p.alternative, difficulty(site, true)}, "|"))
end

local function local_puzzle(f, kid, mode, sealed, answer)
  local binding = _M.sha256_hex(concat({kid, f.site, mode, f.level, f.prefix, f.ua, f.iat, f.exp, f.nonce}, "|"))
  return _M.ask_agent({kid = kid, kind = mode, binding = binding, sealed = sealed, answer = answer}, true)
end

-- render answers with a challenge page of kind (js, pow, pow_high, captcha,
-- managed) at level for the return path ret (rule_id: the rule that asked
-- for it). captcha uses the site's provider unless it is marked down or
-- builtin is set; managed pages count towards the client network's loop.
local function render(site, keys, kind, level, ret, failed, rule_id, builtin)
  reasons.set("challenge", rule_id)
  topstats.challenge(site.id, "issued")
  local var = ngx.var
  local now = _M.clock()
  local f = {
    site = site.id, type = kind, level = level, prefix = prefix_of(var.remote_addr),
    ua = ua_of(var.http_user_agent), iat = now, exp = now + _M.TOKEN_TTL,
    nonce = b64.encode_base64url(assert(rand.bytes(12))), difficulty = 0, answer = "",
  }
  local image, provider, task
  local local_mode = native(site)
  if level == 4 and local_mode then
    f.nonce = f.nonce .. policy(site)
    f.exp = now + 120
    if kind == "captcha" and not builtin then
      local mode = local_mode.builtin_kind
      local result, _, data = local_puzzle(f, keys.current.id, mode)
      if result == "issued" then
        task = data
        task.kind, task.alternative = mode, local_mode.alternative
        f.answer = "v4:" .. mode .. ":" .. data.sealed
      else
        outcome(site, mode, result == "overload" and "overload" or "error")
        outcome(site, mode, "fallback")
        if local_mode.alternative == "pow_high" then kind = "pow_high" end
      end
    end
  end
  local stat = kind == "pow_high" and "captcha" or kind
  if task then
    stat = task.kind
  elseif kind == "captcha" then
    provider = not builtin and _M.provider_of(site) or nil
    if provider and provider_down(provider) then
      outcome(site, provider.kind, "fallback")
      provider = nil
    end
    if provider then
      f.answer, stat = "p:" .. provider.kind, provider.kind
    else
      local answer
      answer, image = _M.pick_captcha()
      if answer then
        f.answer = _M.captcha_answer(keys.current, f.nonce, answer)
      else
        if local_mode then
          outcome(site, local_mode.builtin_kind, "error")
          ngx.header["Retry-After"] = "5"
          return unavailable(site)
        end
        kind = "pow_high" -- no pool yet: the accessible alternative
      end
    end
  end
  if kind == "pow_high" then
    f.type, f.difficulty = "pow", difficulty(site, true)
  elseif kind == "pow" or kind == "managed" then
    f.difficulty = difficulty(site, false)
  end
  if kind == "managed" then
    local key = network_key("mi", site, var.remote_addr)
    if key then dict():incr(key, 1, 0, _M.FAILURE_WINDOW) end
  end
  outcome(site, stat, "issued")
  local nonce = ngx.encode_base64(assert(rand.bytes(16)))
  local h = ngx.header
  ngx.status = 403
  h["Content-Type"] = "text/html; charset=utf-8"
  h["Cache-Control"] = "no-store, private"
  h["Content-Security-Policy"] = _M.csp(nonce, provider and provider.kind)
  h["X-Content-Type-Options"] = "nosniff"
  h["Referrer-Policy"] = "same-origin"
  h["X-Edgeweir-Challenge"] = f.type
  if task then h["X-Edgeweir-Challenge-Kind"] = task.kind end
  if provider then h["X-Edgeweir-Challenge-Provider"] = provider.kind end
  if ngx.req.get_method() ~= "HEAD" then
    local lang = _M.language(var.http_accept_language)
    local title, hint = _M.custom_text(site, lang)
    ngx.print(_M.page({
      lang = lang, kind = provider and "provider" or f.type, token = _M.sign_token(keys.current, f),
      ret = ret, difficulty = f.difficulty, image = image, puzzle = task, nonce = nonce, error = failed,
      id = var.edgeweir_request_id or var.request_id, title = title, hint = hint, provider = provider,
    }))
  end
  return ngx.exit(ngx.HTTP_OK)
end

-- kind_for returns the challenge of a level: its type, or pow_high for
-- the captcha level when high_pow is set.
function _M.kind_for(level, high_pow)
  if level >= 4 and high_pow then return "pow_high" end
  return _M.TYPES[level]
end

-- respond challenges the request at level with kind (cookie302, js, pow,
-- pow_high, managed or captcha). Requests other than GET and HEAD get a
-- plain-text 403 with X-Edgeweir-Challenge: required (no page: an API
-- client cannot solve one); without keys 503 (the site's error page).
-- rule_id: the rule that asked for the challenge. A managed challenge of a
-- client managed_escalate finds suspicious is interactive (level 4).
function _M.respond(site, kind, level, rule_id)
  local keys = _M.keys()
  if not keys or not keys.current then return unavailable(site) end
  local method = ngx.req.get_method()
  if method ~= "GET" and method ~= "HEAD" then
    reasons.set("challenge", rule_id)
    return text(403, { ["X-Edgeweir-Challenge"] = "required" }, "challenge required")
  end
  local var = ngx.var
  local ret = _M.return_url(var.request_uri) or "/"
  if kind == "cookie302" then
    local now = _M.clock()
    local ttl = pass_ttl(site)
    local value = _M.sign_pass(keys.current, site.id, max(level, 1), prefix_of(var.remote_addr),
      ua_of(var.http_user_agent), now, now + ttl)
    ngx.header["X-Edgeweir-Challenge"] = "cookie302"
    reasons.set("challenge", rule_id)
    topstats.challenge(site.id, "issued")
    outcome(site, "cookie302", "issued")
    return redirect(302, ret, _M.pass_cookie(value, ttl, var.scheme == "https"))
  end
  if kind == "managed" and _M.managed_escalate(site, var.remote_addr, var.http_user_agent) then
    outcome(site, "managed", "escalated")
    return render(site, keys, "captcha", max(level, 4), ret, false, rule_id)
  end
  return render(site, keys, kind, level, ret, false, rule_id)
end

local function field(args, name)
  local v = args[name]
  if type(v) == "table" then v = v[1] end
  if type(v) ~= "string" then return nil end
  return v
end

-- PROVIDER_FIELDS are the widget answers a provider page may post (p_<name>).
_M.PROVIDER_FIELDS = { "token", "ticket", "randstr", "param", "lot_number", "captcha_output", "pass_token", "gen_time" }

-- ask_agent sends a provider answer to the agent; returns its outcome
-- (pass, fail, unavailable) and reason, or nil when the agent does not
-- answer.
function _M.ask_agent(body, local_mode)
  if _M.agent_socket == "" then return nil end
  local payload = cjson.encode(body)
  local sock = ngx.socket.tcp()
  sock:settimeout(local_mode and 1000 or _M.VERIFY_TIMEOUT)
  local ok = sock:connect("unix:" .. _M.agent_socket)
  if not ok then
    sock:close()
    return nil
  end
  ok = sock:send("POST /v1/challenge/" .. (local_mode and "puzzle" or "verify") .. " HTTP/1.0\r\nHost: agent\r\nContent-Type: application/json\r\nContent-Length: "
    .. #payload .. "\r\nConnection: close\r\n\r\n" .. payload)
  if not ok then
    sock:close()
    return nil
  end
  local status_line = sock:receive("*l")
  if not (status_line and status_line:match("^HTTP/1%.[01] 200")) then
    sock:close()
    return nil
  end
  for _ = 1, 32 do
    local line = sock:receive("*l")
    if not line then
      sock:close()
      return nil
    end
    if line == "" then break end
  end
  local data = sock:receive("*a")
  sock:close()
  local decoded = data and cjson.decode(data)
  if type(decoded) ~= "table" or type(decoded.outcome) ~= "string" then return nil end
  return decoded.outcome, decoded.reason, decoded
end

_M.FAILURE_WINDOW = 600

-- failed counts a failed answer of the client addr on site: the managed
-- challenge escalates for the client network for FAILURE_WINDOW seconds,
-- and (challenge-v2) at the site's failure_threshold within FAILURE_WINDOW
-- seconds of the first failure, the client network is banned at site scope
-- and the count starts over. Returns the count (nil when the site does not
-- count).
function _M.failed(site, addr)
  local d = dict()
  local mkey = network_key("mf", site, addr)
  if mkey then d:safe_set(mkey, true, _M.FAILURE_WINDOW) end
  local p = site.protection
  local threshold = p and tonumber(p.failure_threshold) or 0
  local seconds = p and tonumber(p.failure_ban_seconds) or 0
  if threshold <= 0 or seconds <= 0 then return nil end
  local network = ipaddr.client_network(addr)
  if not network then return nil end
  local key = "f|" .. site.id .. "|" .. network
  local n = d:incr(key, 1, 0, _M.FAILURE_WINDOW)
  if n and n >= threshold then
    d:delete(key)
    local ok, err = require("edgeweir.bans").add_auto(site.id, addr, seconds, {
      reason = "challenge_failures", metric = "challenge_failures", observed = n, threshold = threshold,
      window_seconds = _M.FAILURE_WINDOW,
    })
    if not ok and d:safe_add("#fail_log|" .. site.id, true, 60) then
      ngx.log(ngx.NOTICE, "edgeweir: challenge failure ban not written site=", site.id, ": ", tostring(err))
    end
  end
  return n
end

-- stat_kind returns the outcome kind of a token: the provider of a
-- provider token, captcha for the built-in image and the high-difficulty
-- proof of work, else the type.
function _M.stat_kind(f)
  local mode = (f.answer or ""):match("^v4:(%a+):")
  if mode then return mode end
  if f.type == "captcha" and sub(f.answer or "", 1, 2) == "p:" then return sub(f.answer, 3) end
  if f.type == "pow" and f.level >= 4 then return "captcha" end
  return f.type
end

-- verify redeems a challenge token (POST /.edgeweir/challenge/verify);
-- uncounted: failures do not count towards the failure ban.
local function verify(site, uncounted)
  local var = ngx.var
  if ngx.req.get_method() ~= "POST" then
    return text(405, { Allow = "POST", ["X-Edgeweir-Error"] = "method-not-allowed" }, "method not allowed")
  end
  local length = tonumber(var.content_length)
  if length and length > 16384 then
    return text(413, { ["X-Edgeweir-Error"] = "too-large" }, "request too large")
  end
  ngx.req.read_body()
  local raw = ngx.req.get_body_data()
  if not raw or #raw > 16384 then return text(413, {}, "invalid request body") end
  local args, err = ngx.req.get_post_args(16)
  if not args or err then return text(400, {}, "invalid fields") end
  for _, value in pairs(args) do
    if type(value) ~= "string" then return text(400, {}, "invalid field") end
  end
  local token, answer = field(args, "t"), field(args, "a")
  local ret = _M.return_url(field(args, "r")) or "/"
  local keys = _M.keys()
  if not keys or not keys.current then return unavailable(site) end
  local now = _M.clock()
  local prefix, uah = prefix_of(var.remote_addr), ua_of(var.http_user_agent)
  local f, why = _M.parse_token(keys, token)
  local function retry(reason)
    if f and f.site == site.id then outcome(site, _M.stat_kind(f), reason) end
    if f and f.level < 4 and (reason == "used" or reason == "expired") then return redirect(303, ret) end
    ngx.status = 409
    ngx.header["Cache-Control"] = "no-store, private"
    ngx.header["Content-Type"] = "text/html; charset=utf-8"
    ngx.header["Content-Security-Policy"] = "default-src 'none'; base-uri 'none'; frame-ancestors 'none'"
    ngx.header["X-Edgeweir-Challenge-State"] = reason
    local zh = _M.language(var.http_accept_language) == "zh"
    local msg = reason == "expired" and (zh and "题目已过期" or "Challenge expired")
      or reason == "used" and (zh and "题目已使用" or "Challenge already used")
      or (zh and "暂时无法验证" or "Could not verify")
    ngx.print('<!doctype html><html lang="', zh and 'zh-CN' or 'en',
      '"><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>',
      msg, '</title><main><h1>', msg, '</h1><a href="', esc(ret), '">', zh and "重新验证" or "Try again", '</a></main></html>')
    return ngx.exit(ngx.HTTP_OK)
  end
  if not f then
    if why == "unknown key" then return retry("expired") end
    return redirect(303, ret)
  end
  local valid = _M.check_token(f, site.id, prefix, uah, now)
  if not valid then return retry("expired") end
  if f.level == 4 and sub(f.nonce, 17) ~= policy(site) then return retry("expired") end
  local origin = var.http_origin
  if (origin and (not var.http_host or origin ~= var.scheme .. "://" .. var.http_host)) or
    (var.http_sec_fetch_site and var.http_sec_fetch_site ~= "same-origin" and var.http_sec_fetch_site ~= "none") then
    return text(403, {}, "invalid origin")
  end
  local stat = _M.stat_kind(f)
  local kind = (f.type == "pow" and f.level >= 4) and "pow_high" or f.type
  local alt = field(args, "alt")
  local provider = f.type == "captcha" and sub(f.answer or "", 1, 2) == "p:"
  local mode, sealed = f.answer:match("^v4:(%a+):([%w_-]+)$")
  local consumed, failure = _M.consume(f.nonce, f.exp, now)
  if not consumed then return retry(failure or "used") end
  if mode and alt then
    if alt == "refresh" then return render(site, keys, "captcha", 4, ret, false) end
    if alt ~= "alternative" and alt ~= "unsupported" then return retry("unsupported") end
    outcome(site, stat, alt)
    outcome(site, stat, "fallback")
    return render(site, keys, _M.kind_for(4, native(site).alternative == "pow_high"), 4, ret, false, nil, true)
  elseif alt == "pow" and f.type == "captcha" then
    return render(site, keys, "pow_high", f.level, ret, false)
  elseif alt == "builtin" and provider then
    outcome(site, stat, "fallback")
    return render(site, keys, "captcha", f.level, ret, false, nil, true)
  end
  if mode and args.manual then
    outcome(site, stat, "unsupported")
    answer = puzzle.manual(mode, args.manual)
  end
  if not provider and (not answer or answer == "" or #answer > 64) then return retry("unsupported") end
  local ok
  if mode then
    local result = local_puzzle(f, f.kid, mode, sealed, answer)
    if result ~= "pass" and result ~= "wrong_answer" then
      return retry((result == "expired" or result == "unsupported" or result == "overload") and result or "error")
    end
    ok = result == "pass"
  elseif f.type == "js" then
    ok = equal(answer, _M.sha256_hex(token))
  elseif f.type == "pow" or f.type == "managed" then
    ok = _M.pow_ok(token, answer, f.difficulty)
  elseif provider then
    local current = _M.provider_of(site)
    local widget = {}
    for _, name in ipairs(_M.PROVIDER_FIELDS) do
      local v = field(args, "p_" .. name)
      if v and #v <= 8192 then widget[name] = v end
    end
    if not current or current.kind ~= stat then return retry("expired") end
    local result, detail = _M.ask_agent({ site_id = site.id, answer = widget, remote_ip = var.remote_addr,
        user_agent = type(var.http_user_agent) == "string" and sub(var.http_user_agent, 1, 512) or "", host = var.host })
    if result ~= "pass" and result ~= "fail" then
      _M.mark_down(current)
      outcome(site, stat, "fallback")
      return render(site, keys, "captcha", f.level, ret, false, nil, true)
    end
    -- Widget rejection codes include stale tickets, missing fields and
    -- provider-side errors. Only an explicit negative verdict is punitive.
    if result == "fail" and detail ~= "wrong_answer" and detail ~= "low-score" then
      return retry("expired")
    end
    ok = result == "pass"
  elseif f.type == "captcha" then
    ok = _M.captcha_ok(keys.by_id[f.kid], f, answer)
  end
  if not ok then
    outcome(site, stat, "failed")
    if not uncounted then _M.failed(site, var.remote_addr) end
    return render(site, keys, kind, f.level, ret, true, nil, not mode and native(site) ~= nil)
  end
  if f.type == "managed" then
    local signals = tonumber(field(args, "s") or "") or 0
    if signals ~= 0 then
      outcome(site, "managed", "escalated")
      return render(site, keys, "captcha", max(f.level, 4), ret, false)
    end
    local key = network_key("mi", site, var.remote_addr)
    if key then dict():delete(key) end
  end
  local level = max(f.level, _M.pass_level(site))
  local ttl = pass_ttl(site)
  local value = _M.sign_pass(keys.current, site.id, level, prefix, uah, now, now + ttl)
  topstats.challenge(site.id, "passed")
  outcome(site, stat, "passed")
  if mode then topstats.outcome(site.id, stat, "solve_ms", max(0, now - f.iat) * 1000) end
  return redirect(303, ret, _M.pass_cookie(value, ttl, var.scheme == "https"))
end

-- reserved handles a request under /.edgeweir/ (never proxied); uncounted:
-- the client's failed answers do not count towards the failure ban.
function _M.reserved(site, uncounted)
  local uri = ngx.var.uri
  if uri == _M.VERIFY then
    return verify(site, uncounted)
  end
  if uri == _M.WORKER then
    local method = ngx.req.get_method()
    if method ~= "GET" and method ~= "HEAD" then
      return text(405, { Allow = "GET, HEAD", ["X-Edgeweir-Error"] = "method-not-allowed" }, "method not allowed")
    end
    local h = ngx.header
    h["Content-Type"] = "application/javascript; charset=utf-8"
    h["Cache-Control"] = "public, max-age=3600"
    h["Content-Security-Policy"] = "default-src 'none'"
    h["X-Content-Type-Options"] = "nosniff"
    if method ~= "HEAD" then ngx.print(_M.WORKER_JS) end
    return ngx.exit(ngx.HTTP_OK)
  end
  return text(404, { ["X-Edgeweir-Error"] = "not-found" }, "not found")
end

-- required returns the level and challenge the site asks of requests
-- without a sufficient pass (platform and site Under Attack, CC levels
-- from cc_level(site)); 0 when none. under_attack, when not nil, turns the
-- site's Under Attack on or off for this request (config rules); the
-- platform's is not affected. Under Attack may ask for managed (level 3).
function _M.required(site, cc_level, under_attack, defend)
  local level, kind = 0, nil
  local cfg = site._config
  local pp = cfg and cfg.platform_protection
  if type(pp) == "table" and pp.under_attack == true then
    level, kind = _M.LEVELS[pp.challenge] or 2, _M.LEVELS[pp.challenge] and pp.challenge or "js"
  end
  local p = type(site.protection) == "table" and site.protection or nil
  local ua = p ~= nil and p.under_attack == true
  if under_attack ~= nil then ua = under_attack end
  if ua or defend then
    local k = p and p.under_attack_challenge
    local l = _M.LEVELS[k] or 2
    if l > level then level, kind = l, _M.LEVELS[k] and k or "js" end
  end
  if defend and level < _M.LEVELS.js then level, kind = _M.LEVELS.js, "js" end
  if p and p.cc and cc_level and cc_level > level then
    level, kind = cc_level, _M.kind_for(cc_level, p.cc.high_pow == true)
  end
  return level, kind
end

return _M
