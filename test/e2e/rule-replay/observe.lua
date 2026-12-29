-- Loaded only by the disposable worker. Record evaluations (including
-- false ones) so an unvisited group cannot masquerade as a failed match.
local init = dofile("/node/lua/edgeweir/init.lua")
local policy = require("edgeweir.policy")
local prepare = policy.prepare_rules
function policy.prepare_rules(...)
  local groups = prepare(...)
  for phase, group in pairs(groups) do
    for _, rule in ipairs(group) do
      local match = rule.match
      rule.match = function(values)
        local hit = match(values)
        local file = assert(io.open("/tmp/trace", "a"))
        file:write(phase, " ", rule.id, " ", rule.action.kind, " ", tostring(hit), "\n")
        file:close()
        return hit
      end
    end
  end
  return groups
end

local control = require("edgeweir.control")
local handle = control.handle
function control.handle()
  if ngx.var.uri == "/v1/status" then
    local site = require("edgeweir.store").site_current("s")
    if site then
      local file = assert(io.open("/tmp/buckets", "w"))
      file:write(#site._rate_limit_dict:get_keys(0))
      file:close()
    end
  end
  return handle()
end
return init
