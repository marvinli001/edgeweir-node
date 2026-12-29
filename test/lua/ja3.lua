local ffi = require("ffi")
local ja3 = require("edgeweir.ja3")
local expressions = require("edgeweir.expressions")
local rate = require("edgeweir.ratelimit")

local function words(...)
  local bytes = {}
  for _, v in ipairs({...}) do bytes[#bytes+1] = string.char(math.floor(v/256), v%256) end
  return table.concat(bytes)
end

local function fingerprint(ciphers, extensions)
  return ja3.fingerprint(769, ffi.cast("const unsigned char *", ciphers), #ciphers,
    ffi.cast("const unsigned char *", extensions), #extensions)
end

-- Published examples: https://github.com/salesforce/ja3#how-it-works
local c = words(47,53,5,10,49161,49162,49171,49172,50,56,19,4)
local e = words(0,0,10,8,6,23,24,25,11,2,256)
local digest = "ada70206e40642a3e4461f35503241d5"
assert(fingerprint(c, e) == digest)
assert(fingerprint(words(4,5,10,9,100,98,3,6,19,18,99), "") == "de350869b8c85de67a350c8d186f11e6")
assert(fingerprint(words(0xaaaa)..c, words(0x0a0a,0,0,0,10,10,8,23,0x1a1a,24,25,11,2,256)) == digest)
assert(fingerprint(c, words(17513,0)..e) == ngx.md5("769,47-53-5-10-49161-49162-49171-49172-50-56-19-4,17513-0-10-11,23-24-25,0"))
assert(not fingerprint(c, e:sub(1,-2)) and not fingerprint(c, words(10,4,4,29)))
assert(not fingerprint(c, words(11,2,512)) and not fingerprint(c:sub(2), e))

local eq = {op="eq", field="tls.ja3", value_type="string", value=digest}
local yes = expressions.compile(eq)
local no = expressions.compile({op="not", children={eq}})
local header = expressions.compile_value({op="field", field="tls.ja3", value_type="string"}, true)
assert(yes({["tls.ja3"]=digest}) and not no({["tls.ja3"]=digest}))
for _, req in ipairs({{}, {["tls.ja3"]=""}, {["tls.ja3"]="invalid"}}) do
  assert(not yes(req) and not no(req) and not expressions.header_value(header, req))
  assert(not rate.check(nil, "s", "site", "r", {key="tls.ja3"}, req["tls.ja3"]))
end
print("JA3 Salesforce vectors, GREASE, unknown extensions, truncated fields and missing values passed")
