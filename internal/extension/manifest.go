// Package extension reads, verifies, packs and signs node extension packages
// (format edgeweir-node-extension-v1). The console checks the same rules
// before it installs a package (apps/console/src/server/lib/extension-package.ts
// and packages/contract/src/extensions.ts); the node repeats them before it
// unpacks anything, so that a package never runs on the console's word alone.
package extension

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"regexp"
	"slices"
	"strconv"
	"strings"
)

// Format is the only package format this node reads.
const Format = "edgeweir-node-extension-v1"

// LuaAPI is the Lua API version the node provides.
const LuaAPI = 2

// Limits of a package (docs/reference/extensions.md).
const (
	MaxArchiveBytes  = 4 << 20
	MaxUnpackedBytes = 16 << 20
	MaxEntries       = 512
	MaxFileBytes     = 4 << 20
	MaxManifestBytes = 64 << 10
	MaxPathBytes     = 200
	// Packages with a sidecar (extension version 1.1).
	MaxSidecarArchiveBytes  = 64 << 20
	MaxSidecarUnpackedBytes = 192 << 20
	MaxSidecarFileBytes     = 96 << 20
)

// SidecarArchs are the architectures a sidecar binary may be shipped for
// (sidecar/<arch>/<binary>).
var SidecarArchs = []string{"linux-amd64", "linux-arm64"}

var (
	idRE        = regexp.MustCompile(`^[a-z][a-z0-9-]{1,38}[a-z0-9]$`)
	publisherRE = regexp.MustCompile(`^[a-z0-9]([a-z0-9.-]{0,61}[a-z0-9])?$`)
	semverRE    = regexp.MustCompile(`^(0|[1-9]\d*)\.(0|[1-9]\d*)\.(0|[1-9]\d*)(?:-((?:0|[1-9]\d*|\d*[A-Za-z-][0-9A-Za-z-]*)(?:\.(?:0|[1-9]\d*|\d*[A-Za-z-][0-9A-Za-z-]*))*))?$`)
	nameRE      = regexp.MustCompile(`^[a-z][a-z0-9_]{0,31}$`)
	shortNameRE = regexp.MustCompile(`^[a-z][a-z0-9_]{0,15}$`)
	endpointRE  = regexp.MustCompile(`^[a-z0-9][a-z0-9._-]{0,63}$`)
	binaryRE    = regexp.MustCompile(`^[a-z0-9][a-z0-9._-]{0,63}$`)
	envNameRE   = regexp.MustCompile(`^[A-Z][A-Z0-9_]{0,63}$`)
)

var reservedIDs = []string{"edgeweir", "core", "challenge", "session", "health", "ext", "settings", "verify"}

// Hooks and capabilities (sidecar: Lua API 2).
var (
	Hooks        = []string{"init", "cache_check", "access", "access_late", "header_filter", "body_filter", "log", "endpoint", "listen"}
	Capabilities = []string{"verdicts", "request_headers", "request_body", "response_headers", "html_inject", "body_rewrite", "http_client", "timers", "sidecar", "early_hints", "cache_only"}
	methods      = []string{"GET", "HEAD", "POST", "PUT", "DELETE", "OPTIONS"}
	fieldTypes   = []string{"string", "number", "boolean"}
)

// Marker binds the signed extension to an exact structured list member.
type Marker struct {
	Header string `json:"header"`
	Member string `json:"member"`
}

func (m Marker) Valid() bool {
	return regexp.MustCompile("(?i)^(sec|example)-[a-z0-9-]{1,40}-tags$").MatchString(m.Header) &&
		regexp.MustCompile("^[A-Za-z0-9._~-]{1,64}$").MatchString(m.Member)
}

// Manifest is manifest.json. Config schemas stay raw: the console validates
// them; the node only passes configuration through.
type Manifest struct {
	CacheOnly    *Marker           `json:"cache_only,omitempty"`
	Format       string            `json:"format"`
	ID           string            `json:"id"`
	Version      string            `json:"version"`
	Publisher    string            `json:"publisher"`
	Name         map[string]string `json:"name"`
	Description  map[string]string `json:"description,omitempty"`
	License      string            `json:"license,omitempty"`
	Homepage     string            `json:"homepage,omitempty"`
	Requires     Requires          `json:"requires"`
	Scope        string            `json:"scope,omitempty"`
	Hooks        []string          `json:"hooks"`
	Capabilities []string          `json:"capabilities,omitempty"`
	Config       json.RawMessage   `json:"config,omitempty"`
	Fields       []Field           `json:"fields,omitempty"`
	LogFields    []string          `json:"log_fields,omitempty"`
	Counters     []string          `json:"counters,omitempty"`
	Endpoints    []Endpoint        `json:"endpoints,omitempty"`
	Listeners    []Listener        `json:"listeners,omitempty"`
	SharedDicts  []SharedDict      `json:"shared_dicts,omitempty"`
	// Extension version 1.1 (Lua API 2).
	Secret  bool        `json:"secret,omitempty"`
	Sidecar *Sidecar    `json:"sidecar,omitempty"`
	Data    *DataLimits `json:"data,omitempty"`
}

// Sidecar is a native helper process the agent runs for the extension.
type Sidecar struct {
	Binary           string            `json:"binary"`
	Args             []string          `json:"args,omitempty"`
	Env              map[string]string `json:"env,omitempty"`
	MemoryMB         int               `json:"memory_mb"`
	TasksMax         int               `json:"tasks_max,omitempty"`
	CPUPercent       int               `json:"cpu_percent,omitempty"`
	HealthPath       string            `json:"health_path,omitempty"`
	ConnectTimeoutMS int               `json:"connect_timeout_ms,omitempty"`
	TimeoutS         int               `json:"timeout_s,omitempty"`
	MaxBody          *int              `json:"max_body,omitempty"`
}

// Defaults of a sidecar's optional fields.
func (s *Sidecar) Normalize() {
	if s.TasksMax == 0 {
		s.TasksMax = 256
	}
	if s.HealthPath == "" {
		s.HealthPath = "/healthz"
	}
	if s.ConnectTimeoutMS == 0 {
		s.ConnectTimeoutMS = 1000
	}
	if s.TimeoutS == 0 {
		s.TimeoutS = 30
	}
	if s.MaxBody == nil {
		n := 10 << 20
		s.MaxBody = &n
	}
}

// DataLimits bounds an extension's per-site data items.
type DataLimits struct {
	MaxBytes      int64 `json:"max_bytes"`
	MaxItems      int   `json:"max_items"`
	MaxTotalBytes int64 `json:"max_total_bytes"`
}

// Requires names the Lua API and, optionally, a node version range.
type Requires struct {
	LuaAPI int    `json:"lua_api"`
	Node   string `json:"node,omitempty"`
}

// Field is a rule field ext.<id>.<name>.
type Field struct {
	Name        string          `json:"name"`
	Type        string          `json:"type"`
	Description json.RawMessage `json:"description,omitempty"`
}

// Endpoint is served at /.edgeweir/ext/<id>/<path>.
type Endpoint struct {
	Path    string   `json:"path"`
	Methods []string `json:"methods"`
	MaxBody *int     `json:"max_body,omitempty"`
}

// SharedDict is a lua_shared_dict of the extension.
type SharedDict struct {
	Name   string `json:"name"`
	SizeKB int    `json:"size_kb"`
}

// ParseManifest decodes and validates manifest.json strictly (unknown
// members are errors).
func ParseManifest(data []byte) (*Manifest, error) {
	if len(data) > MaxManifestBytes {
		return nil, errors.New("manifest larger than 64 KiB")
	}
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	m := Manifest{Scope: ScopeSite}
	if err := dec.Decode(&m); err != nil {
		return nil, fmt.Errorf("manifest: %w", err)
	}
	if err := dec.Decode(new(any)); err != io.EOF {
		return nil, errors.New("manifest: trailing data")
	}
	if err := m.validateScope(data); err != nil {
		return nil, fmt.Errorf("manifest: %w", err)
	}
	if err := m.validate(); err != nil {
		return nil, fmt.Errorf("manifest: %w", err)
	}
	return &m, nil
}

func unique[T comparable](list []T) bool {
	seen := make(map[T]bool, len(list))
	for _, v := range list {
		if seen[v] {
			return false
		}
		seen[v] = true
	}
	return true
}

func (m *Manifest) validate() error {
	switch {
	case m.Format != Format:
		return fmt.Errorf("format %q is not %s", m.Format, Format)
	case !idRE.MatchString(m.ID) || slices.Contains(reservedIDs, m.ID):
		return fmt.Errorf("invalid id %q", m.ID)
	case !semverRE.MatchString(m.Version):
		return fmt.Errorf("invalid version %q", m.Version)
	case !publisherRE.MatchString(m.Publisher):
		return fmt.Errorf("invalid publisher %q", m.Publisher)
	case m.Name["en"] == "":
		return errors.New("name.en is required")
	case m.Requires.LuaAPI != 1 && m.Requires.LuaAPI != 2:
		return errors.New("requires.lua_api must be 1 or 2")
	case len(m.Hooks) == 0 || !unique(m.Hooks):
		return errors.New("hooks must be a non-empty set")
	case !unique(m.Capabilities):
		return errors.New("duplicate capability")
	case len(m.Fields) > 16 || len(m.Endpoints) > 8 || len(m.SharedDicts) > 4:
		return errors.New("too many fields, endpoints or shared dicts")
	case m.Requires.LuaAPI == 1 && (len(m.LogFields) > 8 || len(m.Counters) > 8):
		return errors.New("too many log fields or counters")
	case len(m.LogFields) > 16 || len(m.Counters) > 32:
		return errors.New("too many log fields or counters")
	case m.Requires.LuaAPI < 2 && (m.Secret || m.Sidecar != nil || m.Data != nil || m.Has("sidecar")):
		return errors.New("secret, sidecar and data need lua_api 2")
	case (m.Sidecar != nil) != m.Has("sidecar"):
		return errors.New("sidecar and the sidecar capability go together")
	case m.Has("cache_only") != (m.CacheOnly != nil) || m.Has("cache_only") != slices.Contains(m.Hooks, "cache_check"):
		return errors.New("cache_only requires a signed marker and cache_check")
	case m.CacheOnly != nil && (m.Scope != ScopeSite || m.Requires.LuaAPI != 2 || !m.CacheOnly.Valid() ||
		slices.ContainsFunc(m.Capabilities, func(c string) bool { return c != "cache_only" && c != "response_headers" }) ||
		slices.ContainsFunc(m.Hooks, func(h string) bool {
			return !slices.Contains([]string{"cache_check", "endpoint", "log", "header_filter"}, h)
		})):
		return errors.New("invalid cache constraint")
	case m.Requires.LuaAPI < 2 && m.Has("early_hints"):
		return errors.New("early_hints needs lua_api 2")
	case m.Data != nil && m.Sidecar == nil:
		return errors.New("data needs a sidecar")
	}
	if m.Sidecar != nil {
		if err := m.Sidecar.validate(); err != nil {
			return fmt.Errorf("sidecar: %w", err)
		}
	}
	if d := m.Data; d != nil && (d.MaxBytes < 1 || d.MaxBytes > 24<<20 || d.MaxItems < 1 || d.MaxItems > 32 || d.MaxTotalBytes < 1 || d.MaxTotalBytes > 256<<20) {
		return errors.New("invalid data limits")
	}
	for k, v := range m.Name {
		if (k != "en" && k != "zh-CN") || len([]rune(v)) > 64 || v == "" {
			return fmt.Errorf("invalid name.%s", k)
		}
	}
	if m.Requires.Node != "" {
		if _, err := ParseRange(m.Requires.Node); err != nil {
			return fmt.Errorf("requires.node: %w", err)
		}
	}
	for _, h := range m.Hooks {
		if !slices.Contains(Hooks, h) {
			return fmt.Errorf("unknown hook %q", h)
		}
	}
	for _, c := range m.Capabilities {
		if !slices.Contains(Capabilities, c) {
			return fmt.Errorf("unknown capability %q", c)
		}
	}
	if slices.Contains(m.Hooks, "body_filter") && !m.Has("body_rewrite") {
		return errors.New("body_filter needs body_rewrite")
	}
	if slices.Contains(m.Hooks, "endpoint") != (len(m.Endpoints) > 0) {
		return errors.New("endpoint hook and endpoints go together")
	}
	names := map[string]bool{}
	for _, f := range m.Fields {
		if !nameRE.MatchString(f.Name) || !slices.Contains(fieldTypes, f.Type) || names[f.Name] {
			return fmt.Errorf("invalid field %q", f.Name)
		}
		names[f.Name] = true
	}
	if !unique(m.LogFields) || !unique(m.Counters) || slices.Contains(m.Counters, "faults") {
		return errors.New("duplicate or reserved log field or counter")
	}
	for _, n := range append(slices.Clone(m.LogFields), m.Counters...) {
		if !nameRE.MatchString(n) {
			return fmt.Errorf("invalid name %q", n)
		}
	}
	paths := map[string]bool{}
	for _, e := range m.Endpoints {
		if !endpointRE.MatchString(e.Path) || e.Path == "assets" || paths[e.Path] || len(e.Methods) == 0 || !unique(e.Methods) {
			return fmt.Errorf("invalid endpoint %q", e.Path)
		}
		for _, method := range e.Methods {
			if !slices.Contains(methods, method) {
				return fmt.Errorf("invalid endpoint method %q", method)
			}
		}
		if e.MaxBody != nil && (*e.MaxBody < 0 || *e.MaxBody > 65536) {
			return fmt.Errorf("invalid max_body of %q", e.Path)
		}
		paths[e.Path] = true
	}
	total := 0
	dicts := map[string]bool{}
	for _, d := range m.SharedDicts {
		if !shortNameRE.MatchString(d.Name) || d.SizeKB < 16 || d.SizeKB > 16384 || dicts[d.Name] {
			return fmt.Errorf("invalid shared dict %q", d.Name)
		}
		dicts[d.Name] = true
		total += d.SizeKB
	}
	if total > 32768 {
		return errors.New("shared dicts larger than 32 MiB")
	}
	return nil
}

func (s *Sidecar) validate() error {
	switch {
	case !binaryRE.MatchString(s.Binary):
		return errors.New("invalid binary name")
	case len(s.Args) > 16 || len(s.Env) > 16:
		return errors.New("too many args or env variables")
	case s.MemoryMB < 16 || s.MemoryMB > 8192:
		return errors.New("memory_mb must be 16-8192")
	case s.TasksMax != 0 && (s.TasksMax < 16 || s.TasksMax > 4096):
		return errors.New("tasks_max must be 16-4096")
	case s.CPUPercent != 0 && (s.CPUPercent < 10 || s.CPUPercent > 800):
		return errors.New("cpu_percent must be 10-800")
	case s.HealthPath != "" && (!strings.HasPrefix(s.HealthPath, "/") || len(s.HealthPath) > 256 || strings.ContainsAny(s.HealthPath, " \t\r\n")):
		return errors.New("invalid health_path")
	case s.ConnectTimeoutMS != 0 && (s.ConnectTimeoutMS < 100 || s.ConnectTimeoutMS > 10000):
		return errors.New("connect_timeout_ms must be 100-10000")
	case s.TimeoutS != 0 && (s.TimeoutS < 1 || s.TimeoutS > 60):
		return errors.New("timeout_s must be 1-60")
	case s.MaxBody != nil && (*s.MaxBody < 0 || *s.MaxBody > 100<<20):
		return errors.New("max_body must be 0-104857600")
	}
	for _, a := range s.Args {
		if len(a) > 256 || strings.ContainsRune(a, 0) {
			return errors.New("invalid arg")
		}
	}
	for k, v := range s.Env {
		if !envNameRE.MatchString(k) || strings.HasPrefix(k, "EDGEWEIR_") || len(v) > 1024 || strings.ContainsRune(v, 0) {
			return fmt.Errorf("invalid env variable %q", k)
		}
	}
	return nil
}

// Has reports whether the manifest declares a capability.
func (m *Manifest) Has(capability string) bool { return slices.Contains(m.Capabilities, capability) }

// Version is a parsed semantic version.
type Version struct {
	Major, Minor, Patch int
	Pre                 []string
}

// ParseVersion parses a semantic version ("v" prefix allowed).
func ParseVersion(s string) (Version, error) {
	m := semverRE.FindStringSubmatch(strings.TrimPrefix(s, "v"))
	if m == nil {
		return Version{}, fmt.Errorf("invalid version %q", s)
	}
	v := Version{}
	v.Major, _ = strconv.Atoi(m[1])
	v.Minor, _ = strconv.Atoi(m[2])
	v.Patch, _ = strconv.Atoi(m[3])
	if m[4] != "" {
		v.Pre = strings.Split(m[4], ".")
	}
	return v, nil
}

// Compare orders versions by Semantic Versioning 2.0.0 precedence.
func Compare(a, b Version) int {
	for _, d := range []int{a.Major - b.Major, a.Minor - b.Minor, a.Patch - b.Patch} {
		if d != 0 {
			return d
		}
	}
	if len(a.Pre) == 0 || len(b.Pre) == 0 {
		return len(b.Pre) - len(a.Pre)
	}
	for i := 0; i < min(len(a.Pre), len(b.Pre)); i++ {
		x, y := a.Pre[i], b.Pre[i]
		if x == y {
			continue
		}
		xn, xerr := strconv.Atoi(x)
		yn, yerr := strconv.Atoi(y)
		switch {
		case xerr == nil && yerr == nil:
			return xn - yn
		case xerr == nil:
			return -1
		case yerr == nil:
			return 1
		}
		return strings.Compare(x, y)
	}
	return len(a.Pre) - len(b.Pre)
}

type comparator struct {
	op string
	v  Version
}

// Range is a set of comparators that all have to hold.
type Range []comparator

var comparatorRE = regexp.MustCompile(`^(>=|<=|>|<|=)?(\S+)$`)

// ParseRange parses space-separated comparators (">=1.7.0 <2.0.0").
func ParseRange(s string) (Range, error) {
	parts := strings.Fields(s)
	if len(parts) == 0 || len(parts) > 4 {
		return nil, fmt.Errorf("invalid range %q", s)
	}
	r := Range{}
	for _, p := range parts {
		m := comparatorRE.FindStringSubmatch(p)
		if m == nil {
			return nil, fmt.Errorf("invalid range %q", s)
		}
		v, err := ParseVersion(m[2])
		if err != nil || strings.HasPrefix(m[2], "v") {
			return nil, fmt.Errorf("invalid range %q", s)
		}
		op := m[1]
		if op == "" {
			op = "="
		}
		r = append(r, comparator{op, v})
	}
	return r, nil
}

// Contains reports whether v satisfies every comparator.
func (r Range) Contains(v Version) bool {
	for _, c := range r {
		d := Compare(v, c.v)
		ok := map[string]bool{">=": d >= 0, "<=": d <= 0, ">": d > 0, "<": d < 0, "=": d == 0}[c.op]
		if !ok {
			return false
		}
	}
	return true
}
