-- resty -I lua --shdict 'edgeweir_topstats 1m' test/lua/ja3_cardinality.lua
local top = require("edgeweir.topstats")
local minute = 60
local d = {country="NZ", bytes=1, browser="chrome", os="linux", device="desktop", http="2", tls="1.3"}
local function memory()
  collectgarbage("collect")
  local f = assert(io.open("/proc/self/status"))
  local peak = f:read("*a"):match("VmHWM:%s*(%d+)")
  f:close()
  return math.floor(collectgarbage("count")), peak
end
local start = memory()
for i = 1, 1000000 do
  d.ja3 = string.format("%032x", i)
  top.log("site", minute, "/", "192.0.2.1", d)
  if i % 250000 == 0 then
    local heap, peak = memory()
    print(i, " samples, retained Lua KiB=", heap - start, " peak RSS KiB=", peak)
  end
end
top.flush(minute + 60)
local counts = assert(top.drain(minute + 60)[1]).ja3
local size, total = 0, 0
for _, n in pairs(counts) do size, total = size + 1, total + n end
assert(size == top.DIM_CAPACITY and total == 1000000)
print("JA3 candidates=", size, " total=", total)
