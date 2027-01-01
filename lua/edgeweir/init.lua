-- edgeweir.init: nginx init hooks.
--
-- init() runs in the master at configuration load (also during `nginx -t`,
-- so Lua syntax errors fail the configuration test instead of the reload).
-- init_worker() runs once per worker process.
local _M = {}

-- init(opts): opts.resolvers are the nameservers of nginx's `resolver`
-- directive, opts.ipv6 whether AAAA records are used.
_M.conf_id = ""
_M.l4_socket = ""

function _M.init(opts)
  opts = opts or {}
  -- Id of the nginx.conf being loaded (reported by GET /v1/status; the
  -- agent checks it after a reload).
  _M.conf_id = type(opts.conf_id) == "string" and opts.conf_id or ""
  -- The stream subsystem's control relay ("unix:<path>"), when nginx.conf
  -- has layer-4 applications (edgeweir.control forwards /v1/l4 to it).
  _M.l4_socket = type(opts.l4_socket) == "string" and opts.l4_socket or ""
  -- Load every module eagerly: workers inherit them after fork.
  require("edgeweir.geoip").socket = opts.geoip_socket or ""
  require("edgeweir.purgemethod").socket = opts.agent_socket or ""
  require("edgeweir.apisecurity").socket = opts.agent_socket or ""
  require("edgeweir.challenge").agent_socket = opts.agent_socket or ""
  -- Request body limits of this nginx.conf's CRS locations, and its
  -- client_max_body_size and body limit locations.
  require("edgeweir.waf").init(opts.waf_body_limits)
  require("edgeweir.router").init_body(opts.body_max, opts.body_tiers)
  local capacity = tonumber(opts.ban_capacity)
  if capacity and capacity >= 1 then
    require("edgeweir.bans").capacity = capacity
  end
  require("edgeweir.ipaddr")
  require("edgeweir.store")
  require("edgeweir.rules")
  require("edgeweir.cachekey")
  require("edgeweir.purge")
  require("edgeweir.cachetags")
  require("edgeweir.errorpages")
  require("edgeweir.bans")
  require("edgeweir.health")
  require("edgeweir.lb")
  require("edgeweir.sigv4")
  require("edgeweir.dns").configure(opts.resolvers, opts.ipv6)
  require("edgeweir.upstreamerr")
  -- Capture only errors (lua_capture_error_log): enough to tell TLS
  -- failures of origin attempts apart (edgeweir.upstreamerr).
  local ok, errlog = pcall(require, "ngx.errlog")
  if ok then
    pcall(errlog.set_filter_level, ngx.ERR)
  end
  require("edgeweir.ja3")
  require("edgeweir.ja4")
  require("edgeweir.cc")
  require("edgeweir.challenge")
  require("edgeweir.affinity")
  require("edgeweir.compress")
  require("edgeweir.probehealth")
  require("edgeweir.router")
  require("edgeweir.origin")
  require("edgeweir.reasons")
  require("edgeweir.uaclass")
  require("edgeweir.tap")
  require("edgeweir.accesslogs")
  require("edgeweir.stats")
  require("edgeweir.control")
  -- Node extensions (extensions-v1): the packages each worker loads.
  require("edgeweir.ext").init(opts.extensions)
end

function _M.init_worker()
  -- Weighted origin selection uses math.random: seed per worker so that
  -- workers do not all pick the same sequence.
  require("edgeweir.topstats").init_worker()
  require("edgeweir.cc").init_worker()
  math.randomseed(ngx.now() * 1000 + ngx.worker.pid())
  local ext = require("edgeweir.ext")
  if ext.init_worker() then
    -- Config and secrets arrive over the control socket after workers start.
    local ok, err = ngx.timer.every(0.1, function(premature)
      if not premature then ext.node_init() end
    end)
    if not ok then ngx.log(ngx.ERR, "cannot start node extension init timer: ", err) end
  end
end

return _M
