-- Stream policies are evaluated on the effective (post-rewrite) URI.
local M = {}

local function prefix(p, path)
  return p == "/" or p == path or path:sub(1, #p + 1) == p .. "/"
end

function M.match(rows, host, path, method)
  if not rows or prefix("/.edgeweir", path) or prefix("/.well-known/acme-challenge", path) then return end
  local best, length = nil, 0
  for _, p in ipairs(rows) do
    if p.host == host then
      for _, verb in ipairs(p.methods) do
        if verb == method then
          if p.path == path then return p end
          local value = p.path_prefix
          if value and #value > length and prefix(value, path) then
            best, length = p, #value
          end
          break
        end
      end
    end
  end
  return best
end

function M.mode(p)
  if not p.bypass_cache then return "cache" end
  if p.request_buffering then return p.response_buffering and "buffered" or "response" end
  return p.response_buffering and "upload" or "duplex"
end

function M.enter()
  local ctx = ngx.ctx
  if not ctx.stream_location then return end
  ngx.var.edgeweir_ctx_ref = require("edgeweir.waf").stash_ctx(ctx)
  return ngx.exec(ctx.stream_location)
end

function M.log(ctx, var)
  local status = tonumber(var.status)
  local reason = (status == 499 or (status < 400 and var.request_completion ~= "OK")) and "cancelled" or status == 413 and "too_large"
    or (status == 408 or status == 504) and "timeout" or status >= 500 and "upstream_error"
    or status >= 400 and "rejected" or not ctx.stream_eof and "interrupted" or "complete"
  ngx.log(ngx.INFO, "stream mode=", M.mode(ctx.stream), " idle_s=", ctx.stream.idle_timeout_seconds, " header_s=", ctx.stream_header or "-",
    " body_s=", ctx.stream_first or "-", " duration_s=", var.request_time, " end=", reason,
    " sent=", var.bytes_sent, " request=", var.request_length, " attempts=", var.upstream_http_x_edgeweir_upstream and 1 or 0)
end

return M
