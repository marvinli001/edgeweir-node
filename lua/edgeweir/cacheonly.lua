local ffi = require("ffi")
local base = require("resty.core.base")
ffi.cdef[[int ngx_http_ffi_cache_only(ngx_http_request_t *r, int discard);]]
local available, lock = pcall(function() return ffi.C.ngx_http_ffi_cache_only end)
local M = {}

-- A list of quoted strings and null tokens. Invalid lists fail closed.
function M.match(value, member)
  if type(value) == "table" then value = table.concat(value, ",") end
  if not value then return false end
  if #value > 4096 then return nil end
  local i, found = 1, false
  local function space()
    i = value:find("[^ \t]", i) or #value + 1
  end
  for _ = 1, 64 do
    space()
    if value:sub(i,i) == '"' then
      i = i + 1
      local word = {}
      while value:sub(i,i) ~= '"' do
        local ch = value:sub(i,i)
        if ch == "\\" then
          i = i + 1
          ch = value:sub(i,i)
          if ch ~= "\\" and ch ~= '"' then return nil end
        elseif ch == "" or ch:byte() < 32 or ch:byte() > 126 then return nil end
        word[#word + 1] = ch
        i = i + 1
      end
      i = i + 1
      if table.concat(word) == member then
        if found then return nil end
        found = true
      end
    elseif value:sub(i,i+3) == "null" then i = i + 4
    else return nil end
    space()
    if i > #value then return found end
    if value:sub(i,i) ~= "," then return nil end
    i = i + 1
  end
end

function M.public(h)
  local ct, cc, vary = h["Content-Type"], h["Cache-Control"], h["Vary"]
  if type(ct) ~= "string" or ct:lower():match("^%s*([^;%s]+)") ~= "text/html" or
    h["Content-Range"] or h["Content-Disposition"] or h["Set-Cookie"] or
    h["WWW-Authenticate"] or h["X-Edgeweir-Error"] or h["Pragma"] or
    (vary and (type(vary) ~= "string" or vary:lower() ~= "accept-encoding")) then return false end
  if type(cc) ~= "string" then return false end
  cc = cc:lower()
  for _, v in ipairs({"private","no-store","no-cache","no-transform","must-revalidate","proxy-revalidate"}) do
    if cc:find(v, 1, true) then return false end
  end
  local cacheable = false
  if cc:find('"', 1, true) then return false end
  for directive in cc:gmatch("[^,]+") do
    if directive:match("^%s*max%-age%s*=%s*0") or directive:match("^%s*s%-maxage%s*=%s*0") then return false end
    if directive:match("^%s*public%s*$") or directive:match("^%s*max%-age%s*=%s*[1-9]%d*%s*$") then
      cacheable = true
    end
  end
  return cacheable
end

local function anonymous(h)
  if ngx.is_subrequest or ngx.req.is_internal() or ngx.var.edgeweir_local == "1" or
    ngx.var.request_uri ~= ngx.var.uri or ngx.var.ssl_client_verify == "SUCCESS" then return false end
  for k in pairs(h) do
    if k == "cookie" or k == "authorization" or k == "proxy-authorization" or k == "upgrade" or
       k == "range" or k == "x-api-key" or k == "transfer-encoding" or k:sub(1,3) == "if-" then return false end
  end
  return h["content-length"] == nil or h["content-length"] == "0"
end

function M.refuse()
  ngx.status = 503
  ngx.header["Cache-Control"] = "no-store"
  ngx.header["Content-Length"] = 0
  ngx.send_headers()
  return ngx.exit(ngx.HTTP_OK)
end

function M.start(site, headers, handed, acme)
  local ctx, var = ngx.ctx, ngx.var
  local selected, invalid
  for _, g in ipairs(site._guards) do
    local match = M.match(headers[g.header:lower()], g.member)
    if match ~= false then
      if selected or not match then invalid = true end
      selected = g
    end
  end
  ctx.guard_anonymous = not handed and anonymous(headers)
  if not selected then return true end
  ctx.guard_id, ctx.guard_result = selected.id, "blocked"
  var.edgeweir_site = site.id
  if invalid or not available or ngx.is_subrequest or lock(base.get_request(),0) ~= 0 or
     not ctx.guard_anonymous or ngx.req.get_method() ~= "GET" or var.scheme ~= "https" or
     acme or var.ssl_server_name ~= var.host then return false end

  local ext = require("edgeweir.ext")
  local nonce = var.uri:match("^/%.edgeweir/cache%-check/([a-f0-9]+)$")
  if nonce and #nonce == 32 then
    local x = require("edgeweir.store").config().extensions
    if x and x.node and x.node.id then
      ctx.guard_proof = ngx.encode_base64(ext.hmac_sha256(selected.generation,
        table.concat({site.id,x.node.id,var.host,nonce},"/")))
    end
    return false
  end
  if not selected.ready or var.uri:sub(1,11) == "/.edgeweir/" or
     var.request_method ~= "GET" or headers["cache-control"] or headers.pragma then return false end
  return ext.cache_check(site, selected, headers)
end

function M.ready(site, e)
  local marker = e.manifest.cache_only
  if not available or not marker or not site or not site._guards or site._auth or site._api or site._ai
    or site._geo or site._bots or site._body or site._client_required or site._client_fields
    or site.image_convert or site.markdown or site.grpc or site.maintenance
    or site.waf or site._client or site._affinity_ttl or site.slice or site.cache_key.exclude_host
    or site.cache_key.query ~= "all" then return false end
  for _,g in ipairs(site._guards) do
    if g.id == e.id and g.header:lower() == marker.header:lower() and g.member == marker.member then
      return g.ready == true
    end
  end
  return false
end

function M.finish()
  local ctx, h = ngx.ctx, ngx.header
  if ctx.guard_lookup and ngx.var.upstream_cache_status == "HIT" and ctx.guard_public
    and ngx.status == 200 and M.public(h) then
    ctx.guard_result = "hit"
    return
  end
  if ctx.guard_lookup and ngx.var.upstream_cache_status ~= "HIT" then ctx.guard_result = "miss" end
  if available then lock(base.get_request(),1) end
  for k in pairs(ngx.resp.get_headers(0)) do h[k] = nil end
  ngx.status = 503
  h["Content-Type"], h["Content-Length"] = "text/plain", 0
  h["Cache-Control"] = "no-store"
  h["X-Cache-Proof"] = ctx.guard_proof
end

return M
