-- Salesforce JA3 (BSD-3-Clause). The stock extension list omits unknown
-- types. Only the private accessor sees the original extension order.
local ffi = require("ffi")
local ssl = require("ngx.ssl")
local grease = require("edgeweir.ja4").grease
local C, concat = ffi.C, table.concat
local M = {}

ffi.cdef[[
unsigned int SSL_client_hello_get0_legacy_version(void *);
size_t SSL_client_hello_get0_ciphers(void *, const unsigned char **);
int edgeweir_client_hello_extensions(void *, const unsigned char **, size_t *);
]]

function M.supported()
  local ok = pcall(function()
    assert(C.SSL_client_hello_get0_legacy_version)
    assert(C.SSL_client_hello_get0_ciphers)
    assert(C.edgeweir_client_hello_extensions)
  end)
  return ok
end
local available = M.supported()

local function u16(p, i)
  return p[i] * 256 + p[i + 1]
end

local function list(p, start, stop)
  local out = {}
  for i = start, stop - 1, 2 do
    local v = u16(p, i)
    if not grease(v) then out[#out + 1] = v end
  end
  return concat(out, "-")
end

-- Borrowed buffers never escape the callback. Only extension IDs, groups
-- and point formats contribute to the digest, never other payloads.
function M.fingerprint(version, ciphers, n, ext, len)
  if version == 0 or n == 0 or n % 2 ~= 0 then return end
  local ids, groups, formats, i = {}, nil, nil, 0
  while i < len do
    if i + 4 > len then return end
    local id, size = u16(ext, i), u16(ext, i + 2)
    i = i + 4
    local stop = i + size
    if stop > len then return end
    if not grease(id) then ids[#ids + 1] = id end
    if id == 10 then
      if groups or size < 4 or size % 2 ~= 0 or u16(ext, i) ~= size - 2 then return end
      groups = list(ext, i + 2, stop)
    elseif id == 11 then
      if formats or size < 2 or ext[i] ~= size - 1 then return end
      local points = {}
      for j = i + 1, stop - 1 do points[#points + 1] = ext[j] end
      formats = concat(points, "-")
    end
    i = stop
  end
  return ngx.md5(concat({ version, list(ciphers, 0, n), concat(ids, "-"), groups or "", formats or "" }, ","))
end

local function capture()
  local ptr = ssl.get_req_ssl_pointer()
  if not ptr then return end
  local ciphers, ext = ffi.new("const unsigned char *[1]"), ffi.new("const unsigned char *[1]")
  local len = ffi.new("size_t[1]")
  if C.edgeweir_client_hello_extensions(ptr, ext, len) ~= 1 then return end
  local n = tonumber(C.SSL_client_hello_get0_ciphers(ptr, ciphers))
  return M.fingerprint(C.SSL_client_hello_get0_legacy_version(ptr), ciphers[0], n, ext[0], tonumber(len[0]))
end

function M.client_hello(site)
  if not available then return end
  local ctx = ngx.ctx
  if ctx.edgeweir_ja3_site then return end
  ctx.edgeweir_ja3_site = site.id
  local ok, digest = pcall(capture)
  if ok then ctx.edgeweir_ja3 = digest end
end

function M.valid(value)
  return type(value) == "string" and #value == 32 and not value:find("[^0-9a-f]")
end

function M.value(site)
  if not site.collect_ja3 then return nil, "disabled" end
  if ngx.var.scheme == "http" then return nil, "notApplicable" end
  if not available or ngx.var.http3 == "h3" then return nil, "unsupported" end
  local ctx = ngx.ctx
  if ctx.edgeweir_ja3_site ~= site.id or not ctx.edgeweir_ja3 then return nil, "incomplete" end
  return ctx.edgeweir_ja3, "present"
end
return M
