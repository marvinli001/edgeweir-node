local obs = require("edgeweir.obs")
local key = { bucket="bucket", access_key="fixture", secret_key="secret" }
-- Huawei OBS Header authentication, table 4, GET object.txt.
local date = "Sat, 12 Oct 2015 08:12:38 GMT"
local function check(method, uri, resource, headers)
  local signed = assert(obs.sign(key, method, uri, date))
  local text = method .. "\n\n\n" .. date .. "\n" .. (headers or "") .. resource
  assert(signed.authorization == "OBS fixture:" .. ngx.encode_base64(ngx.hmac_sha1("secret", text)))
  return signed.uri
end
assert(check("GET", "/object.txt", "/bucket/object.txt") == "/object.txt")
assert(check("GET", "/object.txt?versionId=xxx&response-content-type=text%2Fplain",
  "/bucket/object.txt?response-content-type=text/plain&versionId=xxx") ==
  "/object.txt?response-content-type=text%2Fplain&versionId=xxx")
key.prefix, key.security_token = "a/", "token"
assert(check("HEAD", "/%E4%B8%AD%20+%25?Signature=drop&AccessKeyId=discard",
  "/bucket/a/中 +%", "x-obs-security-token:token\n") == "/a/%E4%B8%AD%20%2B%25")
for _, path in ipairs({"/", "/..", "/x/%2e%2e/y", "/x?acl", "/x?uploads=1", "/x?versionId=",
  "/x?versionId=a&versionId=b", "/%00", "/a%%", "//", "/x?response-content-type=x%0a"}) do
  assert(not obs.sign(key, "GET", path, date), path)
end
assert(not obs.sign(key, "PUT", "/x", date))
key.default_object = "index"
assert(check("GET", "/", "/bucket/a/index", "x-obs-security-token:token\n") == "/a/index")
print("OBS header authentication: ok")
