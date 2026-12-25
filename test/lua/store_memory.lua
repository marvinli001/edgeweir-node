local cjson = require("cjson.safe")
local store = require("edgeweir.store")
local cc = require("edgeweir.cc")
local ipaddr = require("edgeweir.ipaddr")
local M = { cc_ticks = 0, cc_revision = 0 }

local function verify(site, revision)
  assert(site.cache_generation == tostring(revision), "site revision")
  assert(site._config.cdn_id == "generation-" .. revision, "config revision")
  assert(site.origins[1].address == "origin-" .. revision .. ".test", "origin revision")
  assert(site.certificate.cert_file == "cert-" .. revision, "certificate revision")
  assert(ipaddr.forbidden("10.1.2.3", site._config.allowed) == (revision % 2 ~= 0), "10/8 ACL")
  assert(ipaddr.forbidden("192.168.1.2", site._config.allowed) == (revision % 2 == 0), "192.168/16 ACL")
end

function M.init()
  if os.getenv("STORE_MEMORY_MODE") ~= "timer" then return end
  local original = cc.sites
  cc.sites = function()
    local list = original()
    local revision
    for _, site in ipairs(list or {}) do
      local n = assert(tonumber(site.cache_generation))
      revision = revision or n
      verify(site, revision)
    end
    M.cc_ticks = M.cc_ticks + 1
    if revision then M.cc_revision = revision end
    return list
  end
  cc.init_worker()
end

local function read(path)
  local file = assert(io.open(path))
  local text = file:read("*a")
  file:close()
  return text
end

local function counters(path)
  local out = {}
  for key, value in read(path):gmatch("([%w_]+):?%s+(%d+)") do out[key] = tonumber(value) end
  return out
end

function M.handle()
  ngx.header.content_type = "application/json"
  local path = ngx.var.uri
  local args = ngx.req.get_uri_args()
  if path == "/v1/sites" then
    assert(ngx.req.get_method() == "PUT")
    ngx.req.read_body()
    local doc = assert(cjson.decode(assert(ngx.req.get_body_data())))
    local status, err = store.replace(doc)
    assert(status, err)
    ngx.say(cjson.encode({ revision = doc.revision, version = status.version, pid = ngx.worker.pid() }))
  elseif path == "/read" then
    local n = assert(tonumber(args.revision))
    if args.mode == "hosts" then
      for i = 1, 11 do
        local site, version = store.lookup_host("s" .. i .. ".test")
        verify(assert(site), n)
        assert(site._config == store.config(version), "snapshot")
        local id = "s" .. i .. (args.ids == "rotate" and ("g" .. n) or "")
        assert(site.id == id, "site ID")
      end
    elseif args.mode == "cc" then
      local list = assert(cc.sites())
      assert(#list == 3, "CC site count")
      for _, site in ipairs(list) do verify(site, n) end
    else
      error("unknown read mode")
    end
    ngx.say(cjson.encode({ pid = ngx.worker.pid(), revision = n }))
  elseif path == "/progress" then
    ngx.say(cjson.encode({ cc_revision = M.cc_revision, cc_ticks = M.cc_ticks, pid = ngx.worker.pid() }))
  elseif path == "/sample" then
    if args.gc == "diagnostic" then collectgarbage("collect") end
    local heap = collectgarbage("count")
    local master = assert(tonumber(read("/work/nginx.pid")))
    ngx.say(cjson.encode({
      lua_kib = heap, pid = ngx.worker.pid(), master_pid = master,
      worker = counters("/proc/self/smaps_rollup"),
      master = counters("/proc/" .. master .. "/smaps_rollup"),
      memory_current = tonumber(read("/sys/fs/cgroup/memory.current")),
      memory_peak = tonumber(read("/sys/fs/cgroup/memory.peak")),
      memory_max = read("/sys/fs/cgroup/memory.max"),
      memory_stat = counters("/sys/fs/cgroup/memory.stat"),
      memory_events = counters("/sys/fs/cgroup/memory.events"),
      memory_pressure = read("/sys/fs/cgroup/memory.pressure"),
      swap_current = tonumber(read("/sys/fs/cgroup/memory.swap.current")),
      swap_max = read("/sys/fs/cgroup/memory.swap.max"),
      cc_ticks = M.cc_ticks, cc_revision = M.cc_revision,
    }))
  else
    ngx.exit(404)
  end
end

return M
