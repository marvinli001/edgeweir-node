package render

import "fmt"

// JA3Probe loads the same Lua collector and resolves the native accessors
// in the configured nginx binary, without opening a listener.
func JA3Probe(p Params) ([]byte, error) {
	p = p.WithDefaults()
	if !safePath.MatchString(p.Prefix) || !safePath.MatchString(p.LuaDir) {
		return nil, fmt.Errorf("invalid JA3 probe path")
	}
	return []byte(fmt.Sprintf(`pid %s/logs/ja3-probe.pid;
error_log stderr notice;
events { worker_connections 16; }
http {
    lua_package_path "%s/?.lua;;";
    init_by_lua_block {
        assert(require("edgeweir.ja3").supported())
        io.stdout:write("edgeweir-ffi-ok\n")
        os.exit(0)
    }
}
`, p.Prefix, p.LuaDir)), nil
}
