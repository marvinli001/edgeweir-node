local guard = require("edgeweir.cacheonly")
local member = "read-local-v1"
for _, v in ipairs({'"read-local-v1"', {'null, "other"', ' "read-local-v1"\t'}, '"a,\\"b", "read-local-v1"'}) do
  assert(guard.match(v,member) == true)
end
for _, v in ipairs({'null', '"other"', '"Read-local-v1"', '"read-local-v10"', '"x,read-local-v1"'}) do
  assert(guard.match(v,member) == false)
end
for _, v in ipairs({'', '"read-local-v1', '"read-local-v1",', '"read-local-v1", "read-local-v1"', string.rep("null,",65).."null"}) do
  assert(guard.match(v,member) == nil)
end
print("cache-only markers passed")
for _, cc in ipairs({"not-public", "x-max-age=90", 'private="public"', "public, no-store", "max-age=0", "private", "public, s-maxage=0"}) do
  assert(not guard.public({["Content-Type"]="text/html", ["Cache-Control"]=cc}), cc)
end
for _, cc in ipairs({"public", "public, max-age=600", "max-age=1"}) do
  assert(guard.public({["Content-Type"]="text/html; charset=utf-8", ["Cache-Control"]=cc}), cc)
end
local ext = require("edgeweir.ext")
local g = {id="read-local", header="Example-Load-Tags", member=member, generation=string.rep("0",32), ready=false}
local site = {extensions={{id="_cache_only",config={records={g}}}}}
ext.prepare(site)
assert(site._guards[1] == g and site._ext == nil)
assert(not ext.cache_check(site, g, {}))
site.extensions[1].config.records[2] = {generation=string.rep("1",32)}
ext.prepare(site)
assert(site._guard_generation == g.generation .. "." .. string.rep("1",32))
print("cache-only public responses and retained guards passed")
