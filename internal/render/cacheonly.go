package render

import "fmt"

// CacheOnlyProbe resolves the private FFI symbol without opening a listener.
func CacheOnlyProbe(p Params) ([]byte, error) {
	p = p.WithDefaults()
	if !safePath.MatchString(p.Prefix) {
		return nil, fmt.Errorf("nginx prefix %q must be an absolute path without spaces or special characters", p.Prefix)
	}
	return []byte(fmt.Sprintf(`pid %s/logs/cache-only-probe.pid;
error_log stderr notice;
events { worker_connections 16; }
http {
    init_by_lua_block {
        local ffi = require("ffi")
        ffi.cdef[[int ngx_http_ffi_cache_only(void *r, int discard);]]
        assert(ffi.C.ngx_http_ffi_cache_only)
        io.stdout:write("edgeweir-ffi-ok\n")
        os.exit(0)
    }
}
`, p.Prefix)), nil
}
