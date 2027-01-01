-- Huawei OBS header authentication. Sign decoded object bytes and subresources,
-- then escape each component exactly once for the outgoing request.
local hmac = require("resty.openssl.hmac")
local M = {}
local allowed = {
  versionId = true, ["response-content-type"] = true, ["response-content-language"] = true,
  ["response-content-disposition"] = true, ["response-content-encoding"] = true,
  ["response-expires"] = true, ["response-cache-control"] = true,
}
local drop = { accesskeyid = true, awsaccesskeyid = true, signature = true, expires = true,
  authorization = true, securitytoken = true, obsaccesskeyid = true }

local function decode(s)
  if s:gsub("%%%x%x", ""):find("%%") then return nil end
  local v = s:gsub("%%(%x%x)", function(h) return string.char(tonumber(h, 16)) end)
  if v:find("%c") then return nil end
  return v
end

local function escape(c)
  return string.format("%%%02X", string.byte(c))
end

function M.query(raw)
  if not raw or raw == "" then return "", "" end
  local names, values = {}, {}
  for item in (raw .. "&"):gmatch("(.-)&") do
    local k, v = item:match("^([^=]+)=(.*)$")
    if not k or k:find("[^%w%-]") then return nil end
    local name = k:lower()
    if allowed[k] then
      v = decode(v)
      if not v or v == "" or v:find("&", 1, true) or values[k] then return nil end
      values[k] = v
      names[#names+1] = k
    elseif not (drop[name] or name:match("^x%-obs%-") or name:match("^x%-amz%-")) then
      return nil
    end
  end
  table.sort(names)
  local canonical, wire = {}, {}
  for i, name in ipairs(names) do
    canonical[i] = name .. "=" .. values[name]
    wire[i] = name .. "=" .. values[name]:gsub("[^a-zA-Z0-9%._~%-]", escape)
  end
  return table.concat(wire, "&"), table.concat(canonical, "&")
end

function M.sign(auth, method, uri, date)
  if method ~= "GET" and method ~= "HEAD" then return nil, "method" end
  local path, raw = uri:match("^/([^?]*)%??(.*)$")
  local key = path and decode(path)
  local query, canonical = M.query(raw)
  if not key or not query then return nil, "invalid-object" end
  if key == "" then key = auth.default_object or "" end
  if key == "" or key:sub(1,1) == "/" or key:find("//",1,true) or key:find("\\",1,true)
      or ("/"..key.."/"):find("/%.%.?/") then return nil, "invalid-object" end
  key = (auth.prefix or "") .. key
  if #key > 1024 then return nil, "invalid-object" end
  local token = auth.security_token or ""
  local headers = token ~= "" and ("x-obs-security-token:" .. token .. "\n") or ""
  local resource = "/" .. auth.bucket .. "/" .. key .. (query ~= "" and ("?" .. canonical) or "")
  local text = method .. "\n\n\n" .. date .. "\n" .. headers .. resource
  local mac = hmac.new(auth.secret_key, "sha1")
  local digest = mac and mac:final(text)
  if not digest then return nil, "signing-unavailable" end
  return {
    uri = "/" .. key:gsub("[^a-zA-Z0-9%._~%-%/]", escape) .. (query ~= "" and ("?" .. query) or ""),
    authorization = "OBS " .. auth.access_key .. ":" .. ngx.encode_base64(digest),
    date = date, token = token,
  }
end

function M.strip(headers)
  for name in pairs(headers) do
    local n = name:lower()
    if n == "authorization" or n == "proxy-authorization" or n == "date" or n == "content-md5"
      or n == "content-type" or n:match("^x%-obs%-") or n:match("^x%-amz%-") then
      ngx.req.clear_header(name)
    end
  end
end

return M
