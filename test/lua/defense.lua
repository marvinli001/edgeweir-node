local defense = require("edgeweir.defense")
local t = ngx.time()
t = t - t % 5
local rule = { revision = "r", epoch = "e", boot = "b", host = "one.test", path = "/", prefix = true,
  methods = {GET = true}, dimension = "path", actions = {["/hot"] = t + 4} }
assert(defense.replace({generation="101",rules={one=rule}},t))
local function visit(path, method, now)
  return defense.visit("one", "one.test", path, method or "GET", "192.0.2.1", now or t)
end
assert(not visit("/hot","POST"))
assert(not defense.visit("one", "two.test", "/hot", "GET", "192.0.2.1", t))
assert(visit("/hot"))
assert(not visit("/hot","GET",t+4))
assert(not visit("/else"))
assert(defense.bucket("one",t).counts["/hot"] == 2)
assert(not next(defense.bucket("one",t+5).counts))
for i = 1,4096 do visit("/"..i, "GET", t+5) end
assert(not defense.bucket("one",t+5).overflow)
visit("/4097", "GET", t+5)
assert(defense.bucket("one",t+5).overflow)
assert(defense.replace({generation="102",rules={}},t+6))
assert(not defense.replace({generation="101",rules={one=rule}},t+7))
assert(not visit("/hot"))
print("defense: exact counts, scope, TTL, overflow and withdrawal passed")
