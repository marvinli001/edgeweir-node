package agent

import (
	"bytes"
	"context"
	"crypto/sha256"
	"debug/elf"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"time"

	"connectrpc.com/connect"

	"github.com/marvinli001/edgeweir-node/internal/configir"
	"github.com/marvinli001/edgeweir-node/internal/dataplane"
	"github.com/marvinli001/edgeweir-node/internal/extension"
	"github.com/marvinli001/edgeweir-node/internal/fsutil"
	nodev1 "github.com/marvinli001/edgeweir-node/internal/gen/edgeweir/node/v1"
	"github.com/marvinli001/edgeweir-node/internal/version"
)

// ExtensionsConfig is the node's own say over node extensions
// (docs/reference/extensions.md in the console repository).
type ExtensionsConfig struct {
	// Disabled (--no-extensions): extensions-v1 is not announced and no
	// package is downloaded or loaded; the console cannot override it.
	Disabled bool
	// KeysFile (--extension-keys) lists the publisher keys (JWKs, one per
	// line, or a JSON array) this node accepts on top of the console's
	// trust store; empty: whatever key the console delivers.
	KeysFile string
	// SidecarMode (--sidecar-mode) is auto, user, isolated, per-site or off.
	// Isolated requires delegated cgroups and forbids child processes.
	SidecarMode string
	CgroupRoot  string
	// SidecarUser (--sidecar-user) is the user sidecars run as.
	SidecarUser string
	// SidecarDir (--sidecar-dir) holds the sidecars' copies of their
	// packages, state and data (default: the state directory + "-sidecar",
	// outside the state directory the sidecar user must not read).
	SidecarDir string
	// Only the named extension may read the operator's read-only mount.
	ProjectionID  string
	ProjectionDir string
}

// extensionsDir holds the packages (<sha256>.ewx) and their unpacked trees
// (<sha256>/), which nginx workers read.
func (a *Agent) extensionsDir() string { return filepath.Join(a.cfg.StateDir, "extensions") }

// localExtensionKeys reads --extension-keys; nil without one.
func (a *Agent) localExtensionKeys() ([]string, error) {
	if a.cfg.Extensions.KeysFile == "" {
		return nil, nil
	}
	data, err := os.ReadFile(a.cfg.Extensions.KeysFile)
	if err != nil {
		return nil, err
	}
	var keys []extension.JWK
	text := strings.TrimSpace(string(data))
	if strings.HasPrefix(text, "[") {
		if err := json.Unmarshal([]byte(text), &keys); err != nil {
			return nil, fmt.Errorf("%s: %w", a.cfg.Extensions.KeysFile, err)
		}
	} else {
		for _, line := range strings.Split(text, "\n") {
			if line = strings.TrimSpace(line); line == "" || strings.HasPrefix(line, "#") {
				continue
			}
			var k extension.JWK
			if err := json.Unmarshal([]byte(line), &k); err != nil {
				return nil, fmt.Errorf("%s: %w", a.cfg.Extensions.KeysFile, err)
			}
			keys = append(keys, k)
		}
	}
	xs := make([]string, 0, len(keys))
	for _, k := range keys {
		if _, err := k.PublicKey(); err != nil {
			return nil, fmt.Errorf("%s: %w", a.cfg.Extensions.KeysFile, err)
		}
		xs = append(xs, k.X)
	}
	return xs, nil
}

// errTransient marks a failure worth failing the apply for (it is retried).
type errTransient struct{ error }

// ensureExtensions makes each extension of the plan loadable: the package
// is fetched by digest (GetExtensionPackage), checked against size, digest,
// signature and key, unpacked and its manifest checked again; Dir is set
// for those that pass. A package that fails is reported and left out; the
// rest of the configuration applies. Unavailable downloads and unsafe
// native transitions fail an online apply. Offline LKG restore
// leaves a missing package failed without dropping the sites' settings.
func (a *Agent) ensureExtensions(ctx context.Context, plan *configir.Plan) error {
	if len(plan.Extensions) == 0 {
		return nil
	}
	local, keysErr := a.localExtensionKeys()
	activeSidecar := false
	for i := range plan.Extensions {
		e := &plan.Extensions[i]
		if a.cfg.Extensions.Disabled {
			e.State, e.Message = "disabled", "extensions are turned off on this node (--no-extensions)"
			continue
		}
		if keysErr != nil {
			e.State, e.Message = "failed", "cannot read --extension-keys: "+keysErr.Error()
			continue
		}
		dir, err := a.extensionTree(ctx, e, local, e.Enabled && !plan.ExtensionsDisabled)
		var transient errTransient
		switch {
		case errors.As(err, &transient) && a.channel != nil:
			return transient.error
		case err != nil:
			if e.State == "" {
				e.State = "failed"
			}
			e.Message = err.Error()
			a.log.Warn("extension not loaded", "extension", e.ID, "version", e.Version, "err", err)
		default:
			e.Dir, e.State = dir, "loaded"
			// nginx.conf names the sidecar's origin socket in its directory.
			if e.Sidecar != nil {
				if runnable(plan, *e) {
					if activeSidecar && a.cfg.Extensions.SidecarMode == "isolated" {
						return errors.New("isolated mode requires a single native sidecar per node")
					}
					activeSidecar = true
				}
				if err := a.prepareSidecarSockets(e.ID); err != nil {
					e.Dir, e.State, e.Message = "", "failed", "sidecar socket directory: "+err.Error()
				}
			}
		}
	}
	return nil
}

func (a *Agent) extensionTree(ctx context.Context, e *configir.Extension, localKeys []string, requireNative bool) (string, error) {
	root := a.extensionsDir()
	dir := filepath.Join(root, e.SHA256)
	archivePath := dir + ".ewx"
	if err := os.MkdirAll(root, 0o755); err != nil {
		return "", err
	}
	if err := chownToUser(a.cfg.Render.User, root); err != nil {
		return "", err
	}
	var key extension.JWK
	if err := json.Unmarshal([]byte(e.PublicKey), &key); err != nil {
		return "", fmt.Errorf("invalid signing key: %w", err)
	}
	if localKeys != nil && !slices.Contains(localKeys, key.X) {
		return "", fmt.Errorf("the signing key %s is not in --extension-keys", extension.Thumbprint(key.X))
	}
	archive, err := os.ReadFile(archivePath)
	if err != nil {
		if a.channel == nil {
			return "", errTransient{errors.New("extension package unavailable")}
		}
		archive, err = a.fetchChunked(ctx, e.Size, func(cctx context.Context, offset uint64) ([]byte, uint64, error) {
			res, err := a.channel.Client().GetExtensionPackage(cctx, connect.NewRequest(&nodev1.GetExtensionPackageRequest{Sha256: e.SHA256, Offset: offset}))
			if err != nil {
				return nil, 0, err
			}
			return res.Msg.GetPackage(), res.Msg.GetTotal(), nil
		})
		if err != nil {
			if code := connect.CodeOf(err); code == connect.CodeNotFound || code == connect.CodeUnimplemented {
				return "", fmt.Errorf("the console does not have the package: %w", err)
			}
			return "", errTransient{fmt.Errorf("fetch extension %s: %w", e.ID, err)}
		}
	}
	if len(archive) != e.Size {
		return "", fmt.Errorf("package size %d is not %d", len(archive), e.Size)
	}
	pkg, err := extension.Verify(archive, e.Signature, key, e.Publisher)
	if err != nil {
		return "", err
	}
	if pkg.SHA256 != e.SHA256 || pkg.Manifest.ID != e.ID || pkg.Manifest.Version != e.Version {
		return "", errors.New("the package is not the configured extension")
	}
	if err := e.CheckManifest(pkg.Manifest); err != nil {
		return "", err
	}
	if err := compatible(pkg.Manifest); err != nil {
		e.State = "incompatible"
		if requireNative && pkg.Manifest.Sidecar != nil {
			return "", errTransient{err}
		}
		return "", err
	}
	dicts := make([]configir.ExtensionSharedDict, 0, len(pkg.Manifest.SharedDicts))
	for _, d := range pkg.Manifest.SharedDicts {
		dicts = append(dicts, configir.ExtensionSharedDict{Name: d.Name, SizeKB: d.SizeKB})
	}
	if !slices.Equal(dicts, e.SharedDicts) {
		return "", errors.New("the configured shared dicts differ from the manifest's")
	}
	if s := pkg.Manifest.Sidecar; s != nil {
		s.Normalize()
		e.Sidecar = &configir.ExtensionSidecar{
			Binary: s.Binary, Args: s.Args, Env: s.Env, MemoryMB: s.MemoryMB, TasksMax: s.TasksMax, CPUPercent: s.CPUPercent,
			HealthPath: s.HealthPath, ConnectTimeoutMS: s.ConnectTimeoutMS, TimeoutS: s.TimeoutS, MaxBody: *s.MaxBody,
		}
		if requireNative {
			path := extension.SidecarBinary(pkg.Manifest, runtime.GOARCH)
			i := slices.IndexFunc(pkg.Files, func(f extension.File) bool { return f.Path == path })
			if i < 0 {
				return "", errTransient{fmt.Errorf("extension %s: no sidecar for linux-%s", e.ID, runtime.GOARCH)}
			}
			if err := checkSidecarELF(pkg.Files[i].Data, runtime.GOARCH); err != nil {
				return "", errTransient{err}
			}
			e.Sidecar.BinaryDigest = sha256.Sum256(pkg.Files[i].Data)
		}
	}
	if err := fsutil.WriteFileAtomic(archivePath, archive, 0o600); err != nil {
		return "", err
	}
	if _, err := os.Stat(filepath.Join(dir, ".verified")); err == nil {
		return dir, nil
	}
	if err := a.unpack(dir, pkg); err != nil {
		return "", fmt.Errorf("unpack: %w", err)
	}
	return dir, nil
}

func checkSidecarELF(data []byte, arch string) error {
	file, err := elf.NewFile(bytes.NewReader(data))
	if err != nil {
		return fmt.Errorf("sidecar ELF: %w", err)
	}
	machine := map[string]elf.Machine{"amd64": elf.EM_X86_64, "arm64": elf.EM_AARCH64}[arch]
	if machine != 0 && file.Machine == machine && file.Class == elf.ELFCLASS64 && file.Data == elf.ELFDATA2LSB &&
		(file.OSABI == elf.ELFOSABI_NONE || file.OSABI == elf.ELFOSABI_LINUX) &&
		(file.Type == elf.ET_EXEC || file.Type == elf.ET_DYN) && file.Entry != 0 {
		executable := false
		for _, p := range file.Progs {
			if p.Type == elf.PT_INTERP {
				if p.Off > uint64(len(data)) || p.Filesz < 2 || p.Filesz > uint64(len(data))-p.Off {
					return errors.New("invalid sidecar dynamic loader")
				}
				name := data[p.Off : p.Off+p.Filesz]
				path := string(name[:len(name)-1])
				if name[len(name)-1] != 0 || !filepath.IsAbs(path) {
					return errors.New("invalid sidecar dynamic loader")
				}
				loader, err := elf.Open(path)
				if err != nil {
					return errors.New("sidecar dynamic loader unavailable")
				}
				loader.Close()
				if loader.Machine != machine || loader.Type != elf.ET_DYN {
					return errors.New("incompatible sidecar dynamic loader")
				}
			}
			if p.Type == elf.PT_LOAD && p.Flags&elf.PF_X != 0 && file.Entry >= p.Vaddr && file.Entry-p.Vaddr < p.Filesz &&
				p.Off <= uint64(len(data)) && p.Filesz <= uint64(len(data))-p.Off {
				executable = true
			}
		}
		if executable {
			return nil
		}
	}
	return fmt.Errorf("sidecar is not an executable for linux-%s", arch)
}

// chunkFetch returns a part of a package or data item from offset and its
// whole size.
type chunkFetch func(ctx context.Context, offset uint64) ([]byte, uint64, error)

// fetchChunked reads an object of the expected size in parts (at most
// 4 MiB each; consoles before extension version 1.1 answer at once).
func (a *Agent) fetchChunked(ctx context.Context, size int, fetch chunkFetch) ([]byte, error) {
	out := make([]byte, 0, size)
	for len(out) < size {
		cctx, cancel := context.WithTimeout(ctx, a.cfg.RPCTimeout)
		part, total, err := fetch(cctx, uint64(len(out)))
		cancel()
		if err != nil {
			return nil, err
		}
		if total != 0 && total != uint64(size) {
			return nil, fmt.Errorf("size %d is not %d", total, size)
		}
		if len(part) == 0 || len(out)+len(part) > size {
			return nil, errors.New("unexpected part size")
		}
		out = append(out, part...)
	}
	return out, nil
}

// compatible checks the manifest's requirements against this node.
func compatible(m *extension.Manifest) error {
	if m.Requires.LuaAPI > extension.LuaAPI {
		return fmt.Errorf("needs Lua API %d, this node has %d", m.Requires.LuaAPI, extension.LuaAPI)
	}
	if m.Requires.Node == "" {
		return nil
	}
	r, err := extension.ParseRange(m.Requires.Node)
	if err != nil {
		return err
	}
	release, _, _ := strings.Cut(version.Version, "+")
	v, err := extension.ParseVersion(release)
	if err != nil {
		return fmt.Errorf("cannot verify node requirement %s: %w", m.Requires.Node, err)
	}
	if !r.Contains(v) {
		return fmt.Errorf("needs node %s, this is %s", m.Requires.Node, version.Version)
	}
	return nil
}

// unpack writes the package's files into dir (through a temporary
// directory), readable by the nginx workers, and marks it verified.
func (a *Agent) unpack(dir string, pkg *extension.Package) error {
	tmp := dir + ".tmp"
	if err := os.RemoveAll(tmp); err != nil {
		return err
	}
	for _, f := range pkg.Files {
		path := filepath.Join(tmp, filepath.FromSlash(f.Path))
		if !strings.HasPrefix(path, tmp+string(filepath.Separator)) {
			return fmt.Errorf("path escapes the package: %s", f.Path)
		}
		if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
			return err
		}
		mode := os.FileMode(0o644)
		if strings.HasPrefix(f.Path, "sidecar/") {
			mode = 0o755
		}
		if err := fsutil.WriteFileAtomic(path, f.Data, mode); err != nil {
			return err
		}
	}
	if err := fsutil.WriteFileAtomic(filepath.Join(tmp, ".verified"), []byte(pkg.SHA256+"\n"), 0o644); err != nil {
		return err
	}
	if err := os.Chmod(tmp, 0o755); err != nil {
		return err
	}
	if err := os.RemoveAll(dir); err != nil {
		return err
	}
	return fsutil.Rename(tmp, dir)
}

// removeStaleExtensions deletes packages and trees neither plan references.
func (a *Agent) removeStaleExtensions(plans ...*configir.Plan) {
	keep := map[string]bool{}
	for _, p := range plans {
		if p == nil {
			continue
		}
		for _, e := range p.Extensions {
			keep[e.SHA256] = true
		}
	}
	entries, err := os.ReadDir(a.extensionsDir())
	if err != nil {
		return
	}
	for _, entry := range entries {
		sha := strings.TrimSuffix(strings.TrimSuffix(entry.Name(), ".ewx"), ".tmp")
		if keep[sha] {
			continue
		}
		if err := os.RemoveAll(filepath.Join(a.extensionsDir(), entry.Name())); err != nil {
			a.log.Warn("cannot remove an unused extension package", "path", entry.Name(), "err", err)
		}
	}
}

// extensionDataPlane is the part of the control API with the extensions'
// load state and fault counters (GET /v1/extensions).
type extensionDataPlane interface {
	Extensions(ctx context.Context) (map[string]dataplane.ExtensionRuntime, error)
	PutExtensionNodeStatus(ctx context.Context, s *dataplane.ExtensionNodeStatus) error
}

// extensionNode is this node's identity for the extensions (ew.node).
func (a *Agent) extensionNode() *dataplane.ExtensionNode {
	n := &dataplane.ExtensionNode{ID: a.selfID(), Version: version.Version}
	if ch := a.connectedCh.Load(); ch != nil {
		if id := ch.Identity(); id != nil {
			n.ID, n.Name, n.ClusterID = id.NodeID, id.NodeName, id.ClusterID
		}
	}
	return n
}

// pushExtensionNodeStatus hands the heartbeat's host metrics to the
// extensions (ew.node.status) while the plan has any.
func (a *Agent) pushExtensionNodeStatus(ctx context.Context, m *nodev1.NodeMetrics) {
	a.mu.Lock()
	plan := a.plan
	a.mu.Unlock()
	dp, ok := a.dp.(extensionDataPlane)
	if m == nil || !ok || plan == nil || len(plan.Extensions) == 0 {
		return
	}
	s := &dataplane.ExtensionNodeStatus{
		At: time.Now().Unix(), CPUPercent: m.GetCpuPercent(), Load1: m.GetLoad1(), Load5: m.GetLoad5(), Load15: m.GetLoad15(),
		MemoryUsedBytes: m.GetMemoryUsedBytes(), MemoryTotalBytes: m.GetMemoryTotalBytes(), EgressBps: m.GetEgressBps(),
		ActiveConnections: m.GetActiveConnections(),
	}
	if err := dp.PutExtensionNodeStatus(ctx, s); err != nil {
		a.log.Debug("extension node status not stored", "err", err)
	}
}

// extensionReport is the state of each extension of the applied plan.
func (a *Agent) extensionReport(ctx context.Context, revision uint64) []*nodev1.ExtensionStatus {
	a.mu.Lock()
	plan := a.plan
	a.mu.Unlock()
	if plan == nil || plan.Revision != revision || len(plan.Extensions) == 0 {
		return nil
	}
	var runtime map[string]dataplane.ExtensionRuntime
	if dp, ok := a.dp.(extensionDataPlane); ok {
		runtime, _ = dp.Extensions(ctx)
	}
	out := make([]*nodev1.ExtensionStatus, 0, len(plan.Extensions))
	for _, e := range plan.Extensions {
		s := &nodev1.ExtensionStatus{Id: e.ID, Version: e.Version, Sha256: e.SHA256, State: e.State, Message: e.Message}
		if r, ok := runtime[e.ID]; ok && r.SHA256 == e.SHA256 {
			s.Faults, s.Trips = r.Faults, r.Trips
			if r.Error != "" {
				s.State, s.Message = "failed", r.Error
			}
		}
		switch {
		case s.State == "loaded" && plan.ExtensionsDisabled:
			s.State, s.Message = "disabled", "kill switch"
		case s.State == "loaded" && !e.Enabled:
			s.State = "disabled"
		}
		if len(s.Message) > 500 {
			s.Message = s.Message[:500]
		}
		if e.Sidecar != nil {
			r, ok := runtime[e.ID]
			s.DetailsJson = a.sidecarDetails(plan, e, s.State == "loaded" && ok && r.SHA256 == e.SHA256)
		}
		if e.Scope == extension.ScopeNode && len(e.Listeners) > 0 {
			listeners := map[string]any{}
			for _, listener := range e.Listeners {
				state, message := "listening", ""
				if !runnable(plan, e) || !a.engine.Running() {
					state, message = "failed", s.Message
				}
				listeners[listener.Name] = map[string]any{"port": listener.Port, "state": state, "message": message}
			}
			raw, _ := json.Marshal(map[string]any{"listeners": listeners})
			s.DetailsJson = string(raw)
		}
		out = append(out, s)
	}
	return out
}
