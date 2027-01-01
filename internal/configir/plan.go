package configir

import (
	"errors"
	"fmt"
	"net/netip"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/marvinli001/edgeweir-node/internal/apisecurity"

	nodev1 "github.com/marvinli001/edgeweir-node/internal/gen/edgeweir/node/v1"
)

// DefaultCacheZone is created when a configuration defines no cache zone,
// so that every site always has somewhere to cache.
const DefaultCacheZone = "edgeweir_default"

// Default sizes for cache zones whose fields are zero.
const (
	defaultZoneMaxSizeMB  = 1024
	defaultZoneKeysZoneMB = 16
	defaultZoneInactive   = 3600
)

// The data plane's shared memory zones (lua_shared_dict). The Lua modules
// use them by name (ngx.shared.<name>). internal/render also declares
// one rate-limit partition per site under RateLimitDictPrefix.
const (
	DictSites      = "edgeweir_sites"
	DictMeta       = "edgeweir_meta"
	DictStats      = "edgeweir_stats"
	DictPurge      = "edgeweir_purge"
	DictHealth     = "edgeweir_health"
	DictLimits     = "edgeweir_limits" // Reserved legacy global counter dictionary.
	DictPolicyLogs = "edgeweir_policy_logs"
	DictTopStats   = "edgeweir_topstats"
	DictLogs       = "edgeweir_logs"
	DictBans       = "edgeweir_bans"
	// DictChallenge holds the challenge keys, the captcha pool and used
	// challenge nonces; DictCC the CC mitigation counters, levels and
	// events.
	DictChallenge = "edgeweir_challenge"
	DictCC        = "edgeweir_cc"
	DictDefense   = "edgeweir_defense"
	// DictTags is the Cache-Tag index (lua/edgeweir/cachetags.lua): the
	// tags and key epoch of cached objects, for purges by tag.
	DictTags = "edgeweir_tags"
	// DictPurgeRate counts PURGE requests per site, client network and
	// second (lua/edgeweir/purgemethod.lua). Its keys are chosen by clients,
	// so they live apart from the data plane's own state in DictMeta.
	DictPurgeRate = "edgeweir_purge_rate"
	// DictAuth holds access authentication state chosen by clients
	// (lua/edgeweir/auth.lua): failed Basic verifications per site and
	// client network, and cached forward authentication answers.
	DictAuth = "edgeweir_auth"
	// DictBots caches crawler verifications (lua/edgeweir/bots.lua) per
	// client address and crawler, and marks the lookups in flight.
	DictBots = "edgeweir_bots"
	// DictTap holds the live view's records while someone watches
	// (lua/edgeweir/tap.lua, `edgeweir-node accesslog`).
	DictTap = "edgeweir_tap"
	// ZoneTLSSessions is the TLS session cache of the HTTPS listeners
	// (ssl_session_cache shared:edgeweir_tls), not a lua_shared_dict.
	ZoneTLSSessions = "edgeweir_tls"
)

// SharedDicts lists the static lua_shared_dicts in declaration order.
// nginx keeps all shared memory zones in one
// namespace, so a cache zone (proxy_cache_path keys_zone) named like one
// of them would fail `nginx -t`: Build skips such zones.
var SharedDicts = []string{DictSites, DictMeta, DictStats, DictPurge, DictHealth, DictPolicyLogs, DictTopStats, DictLogs, DictBans, DictChallenge, DictCC, DictDefense, DictTags, DictPurgeRate, DictAuth, DictBots, DictTap}

// reservedZoneName reports whether a cache zone name collides with one of
// the data plane's shared dicts.
func reservedZoneName(name string) bool {
	return slices.Contains(SharedDicts, name) || name == DictLimits || name == ZoneTLSSessions || strings.HasPrefix(name, RateLimitDictPrefix)
}

var zoneNameRE = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_-]{0,63}$`)

var extensionRE = regexp.MustCompile(`^[a-z0-9]{1,16}$`)

// tokenRE matches RFC 7230 tokens (header and cookie names in cache keys).
var tokenRE = regexp.MustCompile("^[!#$%&'*+.^_`|~0-9A-Za-z-]{1,64}$")

var regionRE = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{0,63}$`)

// idRE matches site, origin and rule ids. The data plane joins them with
// "|", ":", "," and other separators (cache keys, purge and health keys,
// X-Edgeweir-Rules), so nothing else is accepted. The console uses UUIDs.
var idRE = regexp.MustCompile(`^[A-Za-z0-9_-]{1,128}$`)

// ValidID reports whether s is a valid id (see idRE).
func ValidID(s string) bool { return idRE.MatchString(s) }

var bucketRE = regexp.MustCompile(`^[a-z0-9][a-z0-9.-]{1,61}[a-z0-9]$`)

// Defaults for zero values in OriginPool.health_check and .connection.
const (
	DefaultMaxFails          = 3
	DefaultRecoverySeconds   = 30
	DefaultConnectTimeoutMS  = 10_000
	DefaultSendTimeoutMS     = 60_000
	DefaultReadTimeoutMS     = 60_000
	DefaultKeepaliveIdle     = 60
	DefaultKeepaliveRequests = 1000
)

// ErrRejected wraps validation failures that reject a whole configuration.
var ErrRejected = errors.New("configuration rejected")

// Plan is a validated, engine-agnostic view of a NodeConfig: everything
// the data plane needs, with defaults resolved and invalid parts removed.
// JSON tags define the site table pushed to the Lua data plane.
type Plan struct {
	Revision    uint64
	ContentHash string
	ClusterID   string
	Listeners   []Listener
	CacheZones  []CacheZone
	Sites       []Site
	// OriginAllowedCIDRs are the normalized entries of the platform's
	// origin allow list (special-purpose ranges origins may use anyway).
	OriginAllowedCIDRs []string
	// Warnings lists parts of the configuration that were skipped or
	// adjusted; they are reported to the console with the apply result.
	Warnings       []string
	Certificates   map[string]string
	HTTPChallenges []HTTPChallenge
	IPLists        []*nodev1.IpList
	PlatformRules  []*nodev1.EdgeRule
	// PlatformProtection is the platform-wide Under Attack (nil: off).
	PlatformProtection *PlatformProtection
	// ChallengeKeys name the cluster's challenge pass keys; the secrets
	// come from GetChallengeKeys.
	ChallengeKeys []ChallengeKeyRef
	// PlatformErrorPages are the platform's pages for unknown and offline
	// hosts (nil: built-in pages); OfflineHosts the domains of disabled
	// sites, answered with those pages.
	PlatformErrorPages *PlatformErrorPages
	OfflineHosts       []OfflineHost
	// L4Apps are the layer-4 (TCP / UDP) applications, sorted by id
	// (feature l4-v1).
	L4Apps []L4App
	// ClientAddress is how the HTTP(S) listeners find the client address
	// (nil: the TCP peer; feature client-ip-v1).
	ClientAddress *ClientAddress
	// UnknownHosts is the handling of unknown hosts and node IP access (nil:
	// the platform's page, no scan protection; feature unknown-host-v1).
	UnknownHosts *UnknownHosts
	// SessionTicketKeys name the cluster's TLS session ticket keys (proto
	// v0.26.0); the secrets come from GetSessionTicketKeys. Without them the
	// HTTPS listeners issue no tickets.
	SessionTicketKeys []SessionTicketKeyRef
	// TicketKeys are the ids of SessionTicketKeyIDs the node holds, in
	// nginx's order (current first): the agent fills it in and writes their
	// files before rendering (render.TicketKeyPath).
	TicketKeys []string
	// OriginClientCertificates are the fingerprints of the origin client
	// certificates the sites present, by id (feature origin-mtls-v1); the
	// material comes from GetCertificates.
	OriginClientCertificates map[string]string
	// OriginCA is the console's Origin CA when a site trusts it (feature
	// origin-ca-v1), during a rotation with the previous one (feature
	// origin-ca-rotation-v1): the agent writes their certificates and CRLs
	// before rendering (render.OriginCAPath, render.OriginCRLPath).
	OriginCA *OriginCA
	// ConnectionLimits are the per-client TCP connection limits the agent
	// writes into nftables (nil: none; proto v1.6.0).
	ConnectionLimits *ConnectionLimits
	// AICrawlers is the AI crawler catalogue (nil: none; proto v1.9.0,
	// ADR-0070): requests are tagged with the crawler they claim.
	AICrawlers []AICrawler
	// Tier is this node's part in the tiered cache (nil: none; feature
	// tiered-cache-v1).
	Tier *Tier
	// Extensions are the node extensions in hook order and
	// ExtensionsDisabled the kill switch (feature extensions-v1).
	Extensions         []Extension
	ExtensionsDisabled bool
}

// Listener is an HTTP or HTTPS port served by the edge layer.
type Listener struct {
	Port          uint32
	TLS           bool
	HTTP2         bool
	HTTP3         bool
	ProxyProtocol bool
}

// CacheZone is a cache storage zone with defaults applied.
type CacheZone struct {
	Name            string
	MaxSizeMB       uint64
	KeysZoneMB      uint32
	InactiveSeconds uint32
}

// Site is a routable site.
type Site struct {
	CollectJA3      bool        `json:"collect_ja3,omitempty"`
	LogJA3          bool        `json:"log_ja3,omitempty"`
	AggregateJA3    bool        `json:"aggregate_ja3,omitempty"`
	LogSampleRate   uint32      `json:"log_sample_rate"`
	ID              string      `json:"id"`
	Name            string      `json:"name,omitempty"`
	Domains         []Domain    `json:"domains"`
	CacheZone       string      `json:"cache_zone"`
	CacheGeneration uint64      `json:"cache_generation,string"`
	LoadBalance     string      `json:"load_balance"`
	Origins         []Origin    `json:"origins"`
	CacheRules      []CacheRule `json:"cache_rules,omitempty"`
	// TLSVerify verifies HTTPS origin certificates (default true).
	TLSVerify bool `json:"tls_verify"`
	// OriginTrust is TrustOriginCA when the pool verifies its HTTPS origins
	// against the Origin CA alone (feature origin-ca-v1), "" for the node's
	// trust store.
	OriginTrust string `json:"tls_trust,omitempty"`
	// OriginClientCertID names the origin client certificate the pool
	// presents (feature origin-mtls-v1); OriginClientCert is its files
	// (the agent fills it in).
	OriginClientCertID string            `json:"-"`
	OriginClientCert   *OriginClientCert `json:"origin_client_cert,omitempty"`
	// Health is the passive health check of the origin pool.
	Health HealthCheck `json:"health"`
	// Conn holds upstream connection settings.
	Conn Connection `json:"conn"`
	// CacheKey is the cache key policy of every request of the site.
	CacheKey CacheKey `json:"cache_key"`
	// Slice fetches and caches cacheable GET/HEAD requests in 1 MiB slices.
	Slice bool `json:"slice,omitempty"`
	// WebSocket proxies WebSocket upgrades (default true).
	WebSocket bool `json:"websocket"`
	// OriginHTTP2 sends the requests to the origins over HTTP/2 (feature
	// origin-http2-v1); WebSocket upgrades keep HTTP/1.1.
	OriginHTTP2 bool `json:"origin_http2,omitempty"`
	// GRPC proxies gRPC requests over HTTP/2 end to end, unbuffered and
	// never cached, without the CRS (requires OriginHTTP2).
	GRPC          bool        `json:"grpc,omitempty"`
	CertificateID string      `json:"certificate_id,omitempty"`
	TLS           *TLSOptions `json:"tls,omitempty"`
	// Certificate is the material of CertificateID (the agent fills it in).
	Certificate *Certificate `json:"certificate,omitempty"`
	// AdditionalCertificateIDs are the site's further certificates in the
	// site's order (feature multi-certificate-v1). Certificates is the
	// material of all of them, CertificateID first, for sites with more
	// than one (the agent fills it in; edgeweir.tls picks one per
	// handshake).
	AdditionalCertificateIDs []string      `json:"additional_certificate_ids,omitempty"`
	Certificates             []Certificate `json:"certificates,omitempty"`
	// ClientCertificate asks visitors for certificates (nil: off; feature
	// client-cert-v1).
	ClientCertificate *ClientCertificate `json:"client_certificate,omitempty"`
	// TLSSessionContext is the hex SHA-256 the handshake sets as the session
	// id context (edgeweir.tls, SSL_set_session_id_context): sessions resume
	// only for the same site, minimum version, client certificate setting
	// and certificates. The agent computes it for sites with a certificate.
	TLSSessionContext string             `json:"tls_session_context,omitempty"`
	Rules             []*nodev1.EdgeRule `json:"rules,omitempty"`
	// Protection holds Under Attack, challenge and CC settings.
	Protection *Protection `json:"protection,omitempty"`
	// WAF runs the OWASP CRS on the site's requests (nil: off).
	WAF *WAF `json:"waf,omitempty"`
	// KeepCacheTag forwards the origin's Cache-Tag header to clients.
	KeepCacheTag bool `json:"keep_cache_tag,omitempty"`
	// Tier are this node's upper tiers for the site (Site.tier_plan_id), in
	// the order it tries them; empty: it fetches from the origins.
	Tier []TierPeer `json:"tier,omitempty"`
	// ErrorPages replace the built-in error pages of the site (nil: none).
	ErrorPages *ErrorPages `json:"error_pages,omitempty"`
	// ActiveHealthCheck is the pool's active health check (nil: passive
	// checks only); the agent runs it. ActiveHealth tells the data plane
	// that the agent's marks count for the site.
	ActiveHealthCheck *ActiveHealthCheck `json:"-"`
	ActiveHealth      bool               `json:"active_health,omitempty"`
	// Affinity is the pool's cookie-based session affinity (nil: none).
	Affinity *Affinity `json:"affinity,omitempty"`
	// BulkRedirects is the site's exact-match redirect table, sorted by
	// source (feature rules-v2).
	BulkRedirects []BulkRedirect `json:"bulk_redirects,omitempty"`
	// Ports are the listener ports the site is served on (nil: every
	// listener; feature edge-ports-v1).
	Ports          []uint32               `json:"ports,omitempty"`
	StreamPolicies []*nodev1.StreamPolicy `json:"stream_policies,omitempty"`
	// Settings of proto v0.24.0 (feature site-content-v1). Tries is how
	// many origins a request tries (OriginPool.tries, default 3);
	// NoStatusRetry stops retrying after 502, 503 and 504 responses.
	Tries         uint32 `json:"tries"`
	NoStatusRetry bool   `json:"no_status_retry,omitempty"`
	// HideXCache sends no X-Cache header.
	HideXCache bool `json:"hide_x_cache,omitempty"`
	// Purge enables the PURGE method; PurgeKey names its key, which only
	// the agent holds.
	Purge    bool      `json:"purge,omitempty"`
	PurgeKey *PurgeRef `json:"-"`
	// AuthRules is the site's access authentication in order (feature
	// access-auth-v1, ADR-0038).
	AuthRules          []AuthRule            `json:"auth_rules,omitempty"`
	APISecurity        *apisecurity.Settings `json:"api_security,omitempty"`
	APISecurityVersion string                `json:"api_security_version,omitempty"`
	// AuthIdentityHeaders are the request headers removed from every
	// request of the site (feature auth-identity-headers-v1); edgeweir.auth
	// adds those of AuthRules.
	AuthIdentityHeaders []string `json:"auth_identity_headers,omitempty"`
	// EncodedPathExemptions are the raw path prefixes that may carry "%2F"
	// and / or ";" as they are (feature encoded-path-exemptions-v1,
	// edgeweir.uripath), sorted by prefix.
	EncodedPathExemptions []EncodedPathExemption `json:"encoded_path_exemptions,omitempty"`
	// DevelopmentModeUntil is the Unix second development mode ends (0:
	// off; feature development-mode-v1): until then edgeweir.router neither
	// looks up nor stores the site's requests in the cache.
	DevelopmentModeUntil int64 `json:"development_mode_until,omitempty"`
	// AccessControl is the site's access control (nil: none; feature
	// access-control-v1, ADR-0039).
	AccessControl *AccessControl `json:"access_control,omitempty"`
	// Maintenance is the site's maintenance mode (nil: off).
	Maintenance *Maintenance `json:"maintenance,omitempty"`
	// Charset adds a charset to text responses (nil: off).
	Charset *Charset `json:"charset,omitempty"`
	// BodyLimit is the largest request body by Content-Length in bytes
	// (0: no limit; default 100 MiB).
	BodyLimit uint64 `json:"body_limit"`
	// RulesBodyLimit is the largest request body by Content-Length the
	// rules read (0: 65536; feature rules-body-v1).
	RulesBodyLimit uint32 `json:"rules_body_limit,omitempty"`
	// Access log options (feature access-logs-v2, ADR-0041): LogBlocked
	// writes a line for every request with a block reason whatever the
	// sample rate; LogQuery, LogHeaders (lowercase names) and LogPeer add
	// the query string, those request headers and the connection's peer
	// address to the site's lines.
	LogBlocked bool     `json:"log_blocked,omitempty"`
	LogQuery   bool     `json:"log_query,omitempty"`
	LogHeaders []string `json:"log_headers,omitempty"`
	LogPeer    bool     `json:"log_peer,omitempty"`
	// ImageConvert is the site's WebP / AVIF conversion (nil: off; feature
	// image-convert-v1, ADR-0043).
	ImageConvert *ImageConvert `json:"image_convert,omitempty"`
	// Markdown is the site's Markdown for Agents (nil: off; feature
	// markdown-v1).
	Markdown *Markdown `json:"markdown,omitempty"`
	// AICrawl is the site's AI crawl control (nil: crawlers are only
	// tagged; feature ai-crawlers-v1, ADR-0070).
	AICrawl *AICrawl `json:"ai_crawl,omitempty"`
	// Extensions the site turns on, in hook order (feature extensions-v1).
	Extensions []SiteExtension `json:"extensions,omitempty"`
}

// BulkRedirect is an entry of a site's exact-match redirect table: Source
// is "/path" (every domain) or "host/path".
type BulkRedirect struct {
	Source        string `json:"source"`
	Target        string `json:"target"`
	Status        uint32 `json:"status"`
	PreserveQuery bool   `json:"preserve_query,omitempty"`
}

type TLSOptions struct {
	ForceHTTPS            bool     `json:"force_https"`
	HSTSMaxAge            uint32   `json:"hsts_max_age"`
	HSTSIncludeSubdomains bool     `json:"hsts_include_subdomains"`
	HSTSPreload           bool     `json:"hsts_preload"`
	MinimumVersion        string   `json:"minimum_version"`
	CipherProfile         string   `json:"cipher_profile"`
	HTTP2                 bool     `json:"http2"`
	HTTP3                 bool     `json:"http3"`
	Gzip                  bool     `json:"gzip"`
	GzipMinLength         uint32   `json:"gzip_min_length"`
	GzipTypes             []string `json:"gzip_types"`
	OCSPStapling          bool     `json:"ocsp_stapling"`
	// Brotli and Zstandard (features brotli-v1, zstd-v1): levels have their
	// defaults applied; unset while the algorithm is off.
	Brotli          bool     `json:"brotli,omitempty"`
	BrotliLevel     uint32   `json:"brotli_level,omitempty"`
	BrotliMinLength uint32   `json:"brotli_min_length,omitempty"`
	BrotliTypes     []string `json:"brotli_types,omitempty"`
	Zstd            bool     `json:"zstd,omitempty"`
	ZstdLevel       uint32   `json:"zstd_level,omitempty"`
	ZstdMinLength   uint32   `json:"zstd_min_length,omitempty"`
	ZstdTypes       []string `json:"zstd_types,omitempty"`
	// The HTTPS redirect (feature edge-ports-v1): status (0: 301), target
	// port (0: 443) and the domains force_https leaves alone ("*.suffix"
	// for wildcards).
	RedirectStatus   uint32   `json:"redirect_status,omitempty"`
	RedirectPort     uint32   `json:"redirect_port,omitempty"`
	RedirectExcluded []string `json:"redirect_excluded,omitempty"`
	// GzipLevel is gzip_comp_level of the site's server blocks (0: nginx's
	// default); CompressMaxLength the largest response of known length any
	// coding compresses (0: no limit). Feature site-content-v1.
	GzipLevel         uint32 `json:"gzip_level,omitempty"`
	CompressMaxLength uint64 `json:"compress_max_length,omitempty"`
}

type Certificate struct {
	ChainPEM      string `json:"chain_pem"`
	PrivateKeyPEM string `json:"private_key_pem"`
	Fingerprint   string `json:"fingerprint"`
	OCSP          string `json:"ocsp,omitempty"`
	OCSPUntil     int64  `json:"ocsp_until,omitempty"`
	// DNSNames of the leaf, lowercase, for sites with suffix or pattern
	// domains (FeatureDomainsV2), the default site and sites with more than
	// one certificate: edgeweir.tls completes a handshake for a host they
	// match only where these names cover it, and picks the certificates
	// that name the SNI.
	DNSNames []string `json:"dns_names,omitempty"`
	// KeyType of the leaf ("ec" or "rsa") and, for EC keys, the curve
	// ("P-256", "P-384", "P-521"): edgeweir.tls picks an EC certificate
	// only for clients that can use it. Set by the agent.
	KeyType string `json:"key_type,omitempty"`
	Curve   string `json:"curve,omitempty"`
}

type HTTPChallenge struct {
	Domain           string `json:"domain"`
	Token            string `json:"token"`
	KeyAuthorization string `json:"key_authorization"`
	ExpiresAt        int64  `json:"expires_at"`
}

// SupportedFeatures are the features of this agent version, announced in
// NodeInfo.supported_features (the node's files add Options.ExtraFeatures).
var SupportedFeatures = []string{"tls-v1", "http01-v1", "http3-v1", "rules-v1", "stats-sequence-v1", "stats-watermark-v1", "access-logs-v1", "bans-v1", "challenge-v1", "ja4-v1", FeatureErrorPages, FeatureSessionAffinity, FeatureActiveHealth, FeaturePurgeTag, FeaturePrefetch, FeatureRulesV2, FeatureProbeHealth, FeatureL4, FeatureL4Access, FeatureL4BandwidthTCP, FeatureL4BandwidthUDP, FeatureRuleLog, FeatureTLSPendingDomains, FeatureOriginHTTP2, FeatureRulesV3, FeatureEdgePorts, FeatureClientIP, FeatureL4V2, FeatureSiteContent, FeatureCacheZone, FeatureDomainsV2, FeatureUnknownHost, FeatureMultiCertificate, FeatureClientCert, FeatureCertificateIsolation, FeatureAccessAuth, FeatureAuthIdentityHeaders, FeatureEncodedPaths, FeatureAccessControl, FeatureWAFV2, FeatureRulesBody, FeatureChallengeV2, FeatureAccessLogsV2, FeatureStatsDims, FeatureOriginMTLS, FeatureOriginCA, FeatureOriginStats, FeatureOriginCARotation, FeatureActiveHealthGRPC, FeatureConnLimit, FeatureGreylist, FeatureDevelopmentMode, FeatureChallengeV3, FeatureAICrawlers, FeatureTieredCache, FeatureAPISecurity, FeatureStreamPolicies}

// FeatureActiveHealthGRPC (proto v1.6.0): ActiveHealthCheck.type GRPC,
// grpc.health.v1 probes. FeatureOriginProxyProtocol (proto v1.6.0):
// Origin.proxy_protocol_version; it needs edgeweir-openresty's
// proxy_protocol_header (patches/nginx-upstream-proxy-protocol.patch), so
// the agent announces it only when a configuration test with the
// directive passes (Options.ExtraFeatures).
const (
	FeatureActiveHealthGRPC    = "active-health-grpc-v1"
	FeatureOBS                 = "origin-obs-v1"
	FeatureOriginProxyProtocol = "origin-proxy-protocol-v1"
)

// Features of the proto v0.12.0 site settings: the console requires them
// (required_features) when a served site uses the setting.
const (
	FeatureErrorPages      = "error-pages-v1"
	FeatureSessionAffinity = "session-affinity-v1"
	FeatureActiveHealth    = "active-health-v1"
)

// Features of the proto v0.12.0 tasks: purges by Host and Cache-Tag
// (PURGE_TYPE_HOST, PURGE_TYPE_TAG), and prefetches of device variants,
// https URLs and sitemaps (PrefetchTarget.variant, SitemapPrefetchTask).
// The console sends such tasks only to nodes that announce them.
const (
	FeaturePurgeTag = "purge-tag-v1"
	FeaturePrefetch = "prefetch-v2"
)

// FeatureRulesV2 covers the rule engine extensions of proto v0.13.0:
// functions and the new fields in expressions, value expressions in
// redirects and rewrites, query edits, origin, compression and extended
// config actions, the compression phase, cache rule conditions and
// browser TTLs, bulk redirects and origin groups. The console requires it
// when a configuration uses any of them.
const FeatureRulesV2 = "rules-v2"

// Features of proto v0.14.0. FeatureProbeHealth: every edge listener
// answers GET /.edgeweir/health before any site logic, TLS listeners with
// the node's health certificate for SNI health.edgeweir.invalid (the
// console probes nodes over HTTP(S) only when all of a cluster's nodes
// have it, TCP otherwise). FeatureMetrics: ReportStatus carries host
// metrics (Linux builds; announced at runtime).
const (
	FeatureProbeHealth = "probe-health-v1"
	FeatureMetrics     = "metrics-v1"
)

// FeatureRuleLog (proto v0.18.0): the matches of rules with the log action
// are counted per rule and minute and reported in MinuteStats.logged_rules.
// The console only reads the counts; no configuration requires it.
const FeatureRuleLog = "rule-log-v1"

// FeatureTLSPendingDomains (proto v0.19.0): a domain with tls_pending is
// one the site's certificate does not cover yet. It is served over HTTP
// only: the TLS handshake for it is refused, and requests for it are
// neither redirected to HTTPS nor answered with HSTS. The console sends
// such domains (and requires the feature) only to clusters whose active
// nodes all announce it.
const FeatureTLSPendingDomains = "tls-pending-domains-v1"

// FeatureOriginHTTP2 (proto v0.21.0): OriginPool.protocol HTTP/2 towards
// the origins (h2 over TLS, h2c to HTTP origins) and OriginPool.grpc, gRPC
// requests proxied over HTTP/2 end to end; the active health checks of
// such pools probe over HTTP/2. The console requires it when a served site
// uses either.
const FeatureOriginHTTP2 = "origin-http2-v1"

// FeatureRulesV3 covers the rule engine additions of proto v0.22.0:
// cookies and query parameters by name, http.referer, http.user_agent,
// the request version, scheme, id and timestamp, edge.server_port,
// ip.geoip.as_name and http.response.cache_status; the functions
// url_encode, base64_encode, base64_decode, md5, sha1, sha256, substring
// and to_string; wildcard and strict_wildcard comparisons; value
// expressions for request and response header values and set query
// parameters; response header lines added with append; redirect status
// 303; the error page placeholders {{time}} and {{path}}. The console
// requires it when a configuration uses any of them.
const FeatureRulesV3 = "rules-v3"

// HealthCheck marks an origin down after MaxFails consecutive failures for
// RecoverySeconds.
type HealthCheck struct {
	MaxFails        uint32 `json:"max_fails"`
	RecoverySeconds uint32 `json:"recovery_seconds"`
}

// Connection holds timeouts (milliseconds) and keep-alive settings.
type Connection struct {
	ConnectTimeoutMS  uint32 `json:"connect_timeout_ms"`
	SendTimeoutMS     uint32 `json:"send_timeout_ms"`
	ReadTimeoutMS     uint32 `json:"read_timeout_ms"`
	Keepalive         bool   `json:"keepalive"`
	KeepaliveIdle     uint32 `json:"keepalive_idle"`
	KeepaliveRequests uint32 `json:"keepalive_requests"`
}

// CacheKey query modes.
const (
	QueryAll     = "all"
	QueryIgnore  = "ignore"
	QueryInclude = "include"
	// QueryExclude keys on every parameter but the listed ones, which may
	// end in "*" (a prefix). Feature site-content-v1.
	QueryExclude = "exclude"
)

// CacheKey is the site's cache key policy.
type CacheKey struct {
	Query       string   `json:"query"`
	QueryParams []string `json:"query_params,omitempty"`
	SortQuery   bool     `json:"sort_query,omitempty"`
	Headers     []string `json:"headers,omitempty"`
	Cookies     []string `json:"cookies,omitempty"`
	Device      bool     `json:"device,omitempty"`
	ExcludeHost bool     `json:"exclude_host,omitempty"`
}

// Domain is a host name (exact), a single-label wildcard suffix, a suffix
// for any depth (MatchSuffix) or a pattern for the whole host (MatchRegex).
type Domain struct {
	Name     string `json:"name"`
	Wildcard bool   `json:"wildcard,omitempty"`
	// TLSPending: not covered by the site's certificate yet, served over
	// HTTP only (FeatureTLSPendingDomains). Never set without a certificate.
	TLSPending bool `json:"tls_pending,omitempty"`
	// Match is MatchSuffix or MatchRegex (FeatureDomainsV2); empty: exact
	// or wildcard.
	Match string `json:"match,omitempty"`
	// Order ranks patterns across sites, lower first (MatchRegex only).
	Order uint64 `json:"order,omitempty"`
}

// Origin is an upstream server.
type Origin struct {
	ID         string `json:"id"`
	Scheme     string `json:"scheme"`
	Address    string `json:"address"`
	Port       uint32 `json:"port"`
	Weight     uint32 `json:"weight"`
	Backup     bool   `json:"backup,omitempty"`
	HostHeader string `json:"host_header,omitempty"`
	SNI        string `json:"sni,omitempty"`
	// S3 signs requests with AWS Signature V4; the keys are filled in by
	// the agent from GetOriginCredentials, never from the configuration.
	OBS *OBSAuth `json:"obs,omitempty"`
	S3  *S3Auth  `json:"s3,omitempty"`
	// Forbidden marks an origin whose IP literal is a special-purpose
	// address outside the origin allow list: the data plane never connects
	// to it (requests that only have such origins fail with 502).
	Forbidden bool `json:"forbidden,omitempty"`
	// Group is the origin group inside the site ("" is the default group);
	// origin rules send requests to the other groups (feature rules-v2).
	Group string `json:"group,omitempty"`
	// ProxyProtocol is the PROXY protocol version (1 or 2) written at the
	// start of every connection to the origin; 0 none (feature
	// origin-proxy-protocol-v1). Never set for S3 origins.
	ProxyProtocol uint32 `json:"proxy_protocol,omitempty"`
}

// S3Auth is the signing configuration of an S3-compatible origin.
type S3Auth struct {
	Region            string `json:"region"`
	Bucket            string `json:"bucket,omitempty"`
	CredentialID      string `json:"credential_id"`
	CredentialVersion uint64 `json:"-"`
	AccessKey         string `json:"access_key,omitempty"`
	SecretKey         string `json:"secret_key,omitempty"`
}

// CacheRule actions and origin cache-control modes as used in the site table.
const (
	ActionCache   = "cache"
	ActionBypass  = "bypass"
	ModeOverride  = "override"
	ModeRespect   = "respect"
	LBWeighted    = "weighted_random"
	LBRoundRobin  = "round_robin"
	LBConsistent  = "consistent_hash"
	SchemeHTTP    = "http"
	SchemeHTTPS   = "https"
	maxHostLength = 253
)

// CacheRule is an evaluated-in-order cache rule (first match wins).
// Paths, prefixes and extensions are checked on the request; status codes
// and size bounds on the response.
type CacheRule struct {
	ID           string   `json:"id"`
	Action       string   `json:"action"`
	TTL          uint32   `json:"ttl"`
	Mode         string   `json:"mode"`
	PathPrefixes []string `json:"path_prefixes,omitempty"`
	Paths        []string `json:"paths,omitempty"`
	Extensions   []string `json:"extensions,omitempty"`
	StatusCodes  []uint32 `json:"status_codes,omitempty"`
	MinSize      uint64   `json:"min_size,omitempty"`
	MaxSize      uint64   `json:"max_size,omitempty"`
	// StaleWhileRevalidate and StaleIfError are seconds (RFC 5861).
	StaleWhileRevalidate uint32 `json:"swr,omitempty"`
	StaleIfError         uint32 `json:"sie,omitempty"`
	// CacheAuthorized lets the rule cache requests that carry
	// Authorization; otherwise they bypass the cache (RFC 9111, 3.5).
	CacheAuthorized bool `json:"cache_authorized,omitempty"`
	// Condition is the request condition as a typed expression (phase
	// cache), evaluated on the client's original request; rules with a
	// condition have no path lists (feature rules-v2).
	Condition *nodev1.RuleExpression `json:"condition,omitempty"`
	// BrowserTTL replaces the client's Cache-Control with max-age=N on
	// responses the rule caches; 0 keeps the origin's (feature rules-v2).
	BrowserTTL uint32 `json:"browser_ttl,omitempty"`
	// CacheSetCookie caches responses with Set-Cookie that this rule
	// decides; only the response fetched for the request carries the
	// cookies (feature site-content-v1).
	CacheSetCookie bool `json:"set_cookie,omitempty"`
}

// CredentialRefs returns the S3 credentials the plan needs, id -> version.
func (p *Plan) CredentialRefs() map[string]uint64 {
	refs := map[string]uint64{}
	for _, s := range p.Sites {
		if s.PurgeKey != nil {
			refs[s.PurgeKey.CredentialID] = s.PurgeKey.CredentialVersion
		}
		for _, r := range s.AuthRules {
			if r.Credential != nil {
				refs[r.Credential.CredentialID] = r.Credential.CredentialVersion
			}
		}
		for _, o := range s.Origins {
			if o.OBS != nil {
				refs[o.OBS.CredentialID] = o.OBS.CredentialVersion
			}
			if o.S3 != nil {
				refs[o.S3.CredentialID] = o.S3.CredentialVersion
			}
		}
		if s.Protection != nil && s.Protection.Interactive != nil && s.Protection.Interactive.CredentialID != "" {
			refs[s.Protection.Interactive.CredentialID] = s.Protection.Interactive.CredentialVersion
		}
	}
	return refs
}

// Options control plan building.
type Options struct {
	// DefaultPort is served when the configuration has no usable listener.
	DefaultPort uint32
	// ClusterID, when set, must equal the config's cluster_id.
	ClusterID     string
	ExtraFeatures []string
	// NodeID selects the node's own cache zone sizes (CacheZone.node_sizes).
	NodeID string
}

// Bootstrap returns the plan used before any configuration exists: a
// single HTTP listener that answers 404 unknown-host for every request.
func Bootstrap(defaultPort uint32) *Plan {
	return &Plan{
		Listeners:  []Listener{{Port: defaultPort}},
		CacheZones: []CacheZone{defaultZone()},
	}
}

func defaultZone() CacheZone {
	return CacheZone{
		Name:            DefaultCacheZone,
		MaxSizeMB:       defaultZoneMaxSizeMB,
		KeysZoneMB:      defaultZoneKeysZoneMB,
		InactiveSeconds: defaultZoneInactive,
	}
}

// Build validates a canonical, hash-verified NodeConfig and produces a Plan.
//
// Whole-config rejections include unsupported capabilities/enums, invalid IDs,
// invalid typed rules/list references, missing certificate references, invalid
// TLS policy, invalid error pages, offline host reasons, active health checks
// or session affinity (also without challenge keys), invalid access
// authentication rules or access control (of any site), and the legacy
// CacheRuleMatch.expression placeholder. M4 rules
// use Site.rules instead. Invalid listeners/empty sites/cache conditions are
// handled conservatively without widening a condition to match everything.
// Special-purpose origins outside the platform allow list remain marked
// forbidden and return 502. Disabled sites are not served.
func Build(c *nodev1.NodeConfig, opts Options) (*Plan, error) {
	if c == nil {
		return nil, fmt.Errorf("%w: empty configuration", ErrRejected)
	}
	if len(c.GetSites()) > MaxPublishedSites {
		return nil, fmt.Errorf("%w: configuration exceeds %d published sites", ErrRejected, MaxPublishedSites)
	}
	if err := validateEnums(c.ProtoReflect()); err != nil {
		return nil, err
	}
	for _, feature := range c.GetRequiredFeatures() {
		if !slices.Contains(SupportedFeatures, feature) && !slices.Contains(opts.ExtraFeatures, feature) {
			return nil, fmt.Errorf("%w: unsupported required feature %q", ErrRejected, feature)
		}
	}
	if opts.ClusterID != "" && c.GetClusterId() != "" && c.GetClusterId() != opts.ClusterID {
		return nil, fmt.Errorf("%w: configuration is for cluster %q but this node belongs to %q",
			ErrRejected, c.GetClusterId(), opts.ClusterID)
	}
	if err := validateRules(c, opts.ExtraFeatures); err != nil {
		return nil, err
	}
	if err := validateIDs(c); err != nil {
		return nil, err
	}
	for _, s := range c.GetSites() {
		for _, r := range s.GetCacheRules() {
			if strings.TrimSpace(r.GetMatch().GetExpression()) != "" {
				return nil, fmt.Errorf("%w: site %q cache rule %q uses a rule expression, which this node version does not support",
					ErrRejected, s.GetId(), r.GetId())
			}
		}
	}
	defaultPort := opts.DefaultPort
	if defaultPort == 0 {
		defaultPort = 80
	}

	p := &Plan{Revision: c.GetRevision(), ContentHash: c.GetContentHash(), ClusterID: c.GetClusterId()}
	exts, err := buildExtensions(c)
	if err != nil {
		return nil, err
	}
	p.Extensions = exts
	p.ExtensionsDisabled = c.GetExtensionsDisabled()
	p.Certificates = map[string]string{}
	for _, cert := range c.GetCertificates() {
		if !idRE.MatchString(cert.GetId()) || !regexp.MustCompile(`^[0-9a-f]{64}$`).MatchString(cert.GetSha256Fingerprint()) {
			return nil, fmt.Errorf("%w: invalid certificate reference", ErrRejected)
		}
		p.Certificates[cert.GetId()] = cert.GetSha256Fingerprint()
	}
	p.IPLists = c.GetIpLists()
	p.PlatformRules = c.GetPlatformRules()
	if p.PlatformProtection, err = buildPlatformProtection(c.GetPlatformProtection()); err != nil {
		return nil, err
	}
	if p.ChallengeKeys, err = buildChallengeKeys(c.GetChallengeKeys()); err != nil {
		return nil, err
	}
	if p.SessionTicketKeys, err = buildSessionTicketKeys(c.GetSessionTicketKeys()); err != nil {
		return nil, err
	}
	if p.OriginClientCertificates, err = buildOriginClientCertificates(c); err != nil {
		return nil, err
	}
	if p.OriginCA, err = buildOriginCA(c, time.Now()); err != nil {
		return nil, err
	}
	if p.AICrawlers, err = buildAICrawlers(c.GetAiCrawlers()); err != nil {
		return nil, err
	}
	crawlerIDs := make(map[string]bool, len(p.AICrawlers))
	for _, cr := range p.AICrawlers {
		crawlerIDs[cr.ID] = true
	}
	// Every site's protection, CRS setting, error pages, active health
	// check, session affinity and origin protocol are checked, disabled
	// sites included: an unknown challenge type, CRS mode or error page
	// status, or gRPC without HTTP/2, rejects the whole configuration.
	protections := map[string]*Protection{}
	wafs := map[string]*WAF{}
	pages := map[string]*ErrorPages{}
	checks := map[string]*ActiveHealthCheck{}
	affinities := map[string]*Affinity{}
	protocols := map[string]originProtocol{}
	ports := map[string][]uint32{}
	listenerTLS := ListenerTLS(c)
	contents := map[string]content{}
	additional := map[string][]string{}
	clientCerts := map[string]*ClientCertificate{}
	access := map[string]*AccessControl{}
	bodyLimits := map[string]uint32{}
	logHeaders := map[string][]string{}
	images := map[string]*ImageConvert{}
	markdowns := map[string]*Markdown{}
	aiCrawls := map[string]*AICrawl{}
	trusts := map[string]string{}
	originClientCerts := map[string]string{}
	ipLists := map[string]bool{}
	for _, l := range c.GetIpLists() {
		ipLists[l.GetId()] = true
	}
	for _, s := range c.GetSites() {
		id := s.GetId()
		if additional[id], err = buildAdditionalCertificates(s, p.Certificates); err != nil {
			return nil, fmt.Errorf("site %q: %w", id, err)
		}
		if clientCerts[id], err = buildClientCertificate(s); err != nil {
			return nil, fmt.Errorf("site %q: %w", id, err)
		}
		if protections[id], err = buildProtection(s.GetProtection()); err != nil {
			return nil, fmt.Errorf("site %q: %w", id, err)
		}
		if p := protections[id]; p != nil && p.Interactive != nil && p.Interactive.Kind == "builtin" &&
			!slices.Contains(c.GetRequiredFeatures(), FeatureChallengeV4) {
			return nil, fmt.Errorf("%w: site %q needs %s", ErrRejected, id, FeatureChallengeV4)
		}
		if wafs[id], err = buildWAF(id, s.GetWaf(), c.GetRequiredFeatures()); err != nil {
			return nil, fmt.Errorf("site %q: %w", id, err)
		}
		if pages[id], err = buildErrorPages(s.GetErrorPages()); err != nil {
			return nil, fmt.Errorf("site %q: %w", id, err)
		}
		if checks[id], err = buildActiveHealthCheck(s.GetOriginPool().GetActiveHealthCheck()); err != nil {
			return nil, fmt.Errorf("site %q: %w", id, err)
		}
		if affinities[id], err = buildAffinity(s.GetOriginPool().GetSessionAffinity()); err != nil {
			return nil, fmt.Errorf("site %q: %w", id, err)
		}
		if protocols[id], err = buildOriginProtocol(s.GetOriginPool()); err != nil {
			return nil, fmt.Errorf("site %q: %w", id, err)
		}
		if contents[id], err = buildContent(s); err != nil {
			return nil, fmt.Errorf("site %q: %w", id, err)
		}
		// Checked here for every site; built again below with the address policy.
		if _, err = buildAuthRules(s, AddressPolicy{}); err != nil {
			return nil, fmt.Errorf("site %q: %w", id, err)
		}
		if _, err = buildAuthIdentityHeaders(s); err != nil {
			return nil, fmt.Errorf("site %q: %w", id, err)
		}
		if _, err = buildEncodedPathExemptions(s); err != nil {
			return nil, fmt.Errorf("site %q: %w", id, err)
		}
		if _, err = buildDevelopmentMode(s); err != nil {
			return nil, fmt.Errorf("site %q: %w", id, err)
		}
		if access[id], err = buildAccessControl(s, ipLists, opts.ExtraFeatures); err != nil {
			return nil, fmt.Errorf("site %q: %w", id, err)
		}
		if bodyLimits[id], err = buildRulesBodyLimit(s); err != nil {
			return nil, fmt.Errorf("site %q: %w", id, err)
		}
		if logHeaders[id], err = buildLogHeaders(s); err != nil {
			return nil, fmt.Errorf("site %q: %w", id, err)
		}
		if images[id], err = buildImageConvert(s, opts.ExtraFeatures); err != nil {
			return nil, fmt.Errorf("site %q: %w", id, err)
		}
		if markdowns[id], err = buildMarkdown(s, opts.ExtraFeatures); err != nil {
			return nil, fmt.Errorf("site %q: %w", id, err)
		}
		if aiCrawls[id], err = buildAICrawl(s, crawlerIDs); err != nil {
			return nil, fmt.Errorf("site %q: %w", id, err)
		}
		if trusts[id], originClientCerts[id], err = buildOriginTLS(s, p.OriginClientCertificates, p.OriginCA); err != nil {
			return nil, fmt.Errorf("site %q: %w", id, err)
		}
		if ports[id], err = buildSitePorts(s, listenerTLS); err != nil {
			return nil, err
		}
	}
	if p.PlatformErrorPages, err = buildPlatformErrorPages(c.GetPlatformErrorPages()); err != nil {
		return nil, err
	}
	var offlineWarnings []string
	if p.OfflineHosts, offlineWarnings, err = buildOfflineHosts(c.GetOfflineHosts()); err != nil {
		return nil, err
	}
	p.Warnings = append(p.Warnings, offlineWarnings...)
	for _, ch := range c.GetHttpChallenges() {
		if !idRE.MatchString(ch.GetToken()) || len(ch.GetKeyAuthorization()) > 512 || ch.GetExpiresAt() == nil {
			return nil, fmt.Errorf("%w: invalid HTTP challenge", ErrRejected)
		}
		p.HTTPChallenges = append(p.HTTPChallenges, HTTPChallenge{Domain: ch.GetDomain(), Token: ch.GetToken(), KeyAuthorization: ch.GetKeyAuthorization(), ExpiresAt: ch.GetExpiresAt().GetSeconds()})
	}
	warn := func(format string, args ...any) { p.Warnings = append(p.Warnings, fmt.Sprintf(format, args...)) }

	policy, allowed, policyWarnings := NewAddressPolicy(c.GetOriginAllowedCidrs())
	p.OriginAllowedCIDRs = allowed
	p.Warnings = append(p.Warnings, policyWarnings...)
	var l4Warnings []string
	if p.L4Apps, l4Warnings, err = buildL4Apps(c, policy); err != nil {
		return nil, err
	}
	p.Warnings = append(p.Warnings, l4Warnings...)

	// Listeners.
	seenPorts := map[uint32]bool{}
	for _, l := range c.GetListeners() {
		port := l.GetPort()
		switch {
		case port == 0 || port > 65535:
			warn("listener with invalid port %d skipped", port)
			continue
		case seenPorts[port]:
			warn("duplicate listener on port %d skipped", port)
			continue
		}
		if l.GetHttp3() && l.GetProtocol() != nodev1.ListenerProtocol_LISTENER_PROTOCOL_HTTPS {
			return nil, fmt.Errorf("%w: HTTP/3 requires TLS", ErrRejected)
		}
		seenPorts[port] = true
		p.Listeners = append(p.Listeners, Listener{Port: port, TLS: l.GetProtocol() == nodev1.ListenerProtocol_LISTENER_PROTOCOL_HTTPS, HTTP2: l.GetHttp2(), HTTP3: l.GetHttp3(), ProxyProtocol: l.GetProxyProtocol()})
	}
	if len(p.Listeners) == 0 {
		if len(c.GetListeners()) > 0 {
			warn("no usable listener; serving HTTP on default port %d", defaultPort)
		}
		p.Listeners = []Listener{{Port: defaultPort}}
	}
	listenerPorts := map[uint32]bool{}
	for _, l := range p.Listeners {
		listenerPorts[l.Port] = true
	}
	for _, e := range p.Extensions {
		for _, listener := range e.Listeners {
			if listenerPorts[listener.Port] {
				return nil, fmt.Errorf("%w: extension %q: listener port conflict", ErrRejected, e.ID)
			}
			listenerPorts[listener.Port] = true
		}
	}
	var tierPeers map[string][]TierPeer
	if p.Tier, tierPeers, err = buildTier(c, opts.NodeID, listenerPorts); err != nil {
		return nil, err
	}
	if p.ClientAddress, err = buildClientAddress(c); err != nil {
		return nil, err
	}

	// Cache zones.
	zones := map[string]bool{}
	for _, z := range c.GetCacheZones() {
		name := z.GetName()
		if !zoneNameRE.MatchString(name) || reservedZoneName(name) {
			warn("cache zone %q skipped: invalid or reserved name", name)
			continue
		}
		if zones[name] {
			warn("duplicate cache zone %q skipped", name)
			continue
		}
		zones[name] = true
		maxSize, keysZone, _, err := nodeZoneSize(z, opts.NodeID)
		if err != nil {
			return nil, err
		}
		cz := CacheZone{Name: name, MaxSizeMB: maxSize, KeysZoneMB: keysZone, InactiveSeconds: z.GetInactiveSeconds()}
		if cz.MaxSizeMB == 0 {
			cz.MaxSizeMB = defaultZoneMaxSizeMB
		}
		if cz.KeysZoneMB == 0 {
			cz.KeysZoneMB = defaultZoneKeysZoneMB
		}
		if cz.InactiveSeconds == 0 {
			cz.InactiveSeconds = defaultZoneInactive
		}
		p.CacheZones = append(p.CacheZones, cz)
	}
	if len(p.CacheZones) == 0 {
		p.CacheZones = []CacheZone{defaultZone()}
		zones[DefaultCacheZone] = true
	}
	fallbackZone := p.CacheZones[0].Name

	// Sites (already in id order).
	claimed := map[string]string{} // "exact:name" / "wild:name" -> site id
	for _, s := range c.GetSites() {
		if !s.GetEnabled() {
			continue
		}
		id := s.GetId()
		if id == "" {
			warn("site without id skipped")
			continue
		}
		if s.GetLogSampleRate() > 10000 {
			return nil, fmt.Errorf("%w: invalid log sample rate", ErrRejected)
		}
		pool := s.GetOriginPool()
		site := Site{
			CollectJA3:      s.GetCollectJa3(),
			LogJA3:          s.GetLogJa3(),
			AggregateJA3:    s.GetAggregateJa3(),
			LogSampleRate:   s.GetLogSampleRate(),
			ID:              id,
			Name:            s.GetName(),
			CacheGeneration: s.GetCacheGeneration(),
			CacheZone:       s.GetCacheZone(),
			LoadBalance:     loadBalance(pool.GetPolicy()),
			TLSVerify:       !pool.GetSkipTlsVerify(),
			Health:          buildHealth(pool.GetHealthCheck()),
			Conn:            buildConnection(pool.GetConnection()),
			Slice:           s.GetRangeSlice(),
			WebSocket:       !s.GetWebsocketDisabled(),
			CertificateID:   s.GetCertificateId(),
			Rules:           s.GetRules(),
		}
		site.Protection = protections[id]
		site.WAF = wafs[id]
		site.KeepCacheTag = s.GetKeepCacheTag()
		site.Tier = tierPeers[s.GetTierPlanId()]
		site.ErrorPages = pages[id]
		site.ActiveHealthCheck = checks[id]
		site.ActiveHealth = site.ActiveHealthCheck != nil
		site.Affinity = affinities[id]
		site.OriginHTTP2, site.GRPC = protocols[id].http2, protocols[id].grpc
		site.OriginTrust, site.OriginClientCertID = trusts[id], originClientCerts[id]
		contents[id].apply(&site)
		// Affinity cookies are signed with the cluster's challenge keys.
		if site.Affinity != nil && len(p.ChallengeKeys) == 0 {
			return nil, fmt.Errorf("%w: site %q uses session affinity, but the configuration carries no challenge keys to sign its cookies", ErrRejected, id)
		}
		if site.CertificateID != "" && p.Certificates[site.CertificateID] == "" {
			return nil, fmt.Errorf("%w: missing certificate reference", ErrRejected)
		}
		site.AdditionalCertificateIDs = additional[id]
		site.ClientCertificate = clientCerts[id]
		site.Ports = ports[id]
		if site.AuthRules, err = buildAuthRules(s, policy); err != nil {
			return nil, fmt.Errorf("site %q: %w", id, err)
		}
		if site.AuthIdentityHeaders, err = buildAuthIdentityHeaders(s); err != nil {
			return nil, fmt.Errorf("site %q: %w", id, err)
		}
		if site.EncodedPathExemptions, err = buildEncodedPathExemptions(s); err != nil {
			return nil, fmt.Errorf("site %q: %w", id, err)
		}
		if site.DevelopmentModeUntil, err = buildDevelopmentMode(s); err != nil {
			return nil, fmt.Errorf("site %q: %w", id, err)
		}
		site.AccessControl = access[id]
		site.RulesBodyLimit = bodyLimits[id]
		site.LogBlocked, site.LogQuery, site.LogPeer = s.GetLogBlocked(), s.GetLogQuery(), s.GetLogPeer()
		site.LogHeaders = logHeaders[id]
		site.ImageConvert = images[id]
		site.Markdown = markdowns[id]
		site.AICrawl = aiCrawls[id]
		if site.Extensions, err = buildSiteExtensions(s, p.Extensions); err != nil {
			return nil, fmt.Errorf("site %q: %w", id, err)
		}
		for _, x := range site.Extensions {
			if x.ID == "_cache_only" && !slices.Contains(c.GetRequiredFeatures(), FeatureExtensionsCacheOnly) {
				return nil, fmt.Errorf("%w: missing required feature %s", ErrRejected, FeatureExtensionsCacheOnly)
			}
		}
		if tls := s.GetTls(); tls != nil {
			if (tls.GetMinimumVersion() != "1.2" && tls.GetMinimumVersion() != "1.3") || (tls.GetCipherProfile() != "modern" && tls.GetCipherProfile() != "compatible") {
				return nil, fmt.Errorf("%w: unsupported TLS policy", ErrRejected)
			}
			if site.CertificateID == "" && (tls.GetForceHttps() || tls.GetHstsMaxAge() > 0) {
				return nil, fmt.Errorf("%w: HTTPS policy without a certificate", ErrRejected)
			}
			site.TLS = &TLSOptions{ForceHTTPS: tls.GetForceHttps(), HSTSMaxAge: tls.GetHstsMaxAge(), HSTSIncludeSubdomains: tls.GetHstsIncludeSubdomains(), HSTSPreload: tls.GetHstsPreload(), MinimumVersion: tls.GetMinimumVersion(), CipherProfile: tls.GetCipherProfile(), HTTP2: tls.GetHttp2(), HTTP3: tls.GetHttp3(), Gzip: tls.GetGzip(), GzipMinLength: tls.GetGzipMinLength(), GzipTypes: tls.GetGzipTypes(), OCSPStapling: tls.GetOcspStapling()}
			if err := buildCompression(tls, site.TLS); err != nil {
				return nil, err
			}
			site.TLS.GzipLevel, site.TLS.CompressMaxLength = tls.GetGzipLevel(), tls.GetCompressMaxLength()
			if err := buildRedirect(s, site.Ports, listenerTLS, site.TLS); err != nil {
				return nil, err
			}
		}
		key, keyWarnings := buildCacheKey(s.GetCacheKey())
		site.CacheKey = key
		for _, w := range keyWarnings {
			warn("site %s: %s", id, w)
		}
		if site.CacheZone == "" || !zones[site.CacheZone] {
			if site.CacheZone != "" {
				warn("site %s: unknown cache zone %q, using %q", id, site.CacheZone, fallbackZone)
			}
			site.CacheZone = fallbackZone
		}

		// Origins are checked before domains so that a site skipped for
		// lack of origins never claims domains.
		for _, o := range s.GetOriginPool().GetOrigins() {
			if o.GetObs() != nil && (!slices.Contains(c.GetRequiredFeatures(), FeatureOBS) || pool.GetSkipTlsVerify() || pool.GetClientCertificateId() != "" || pool.GetTlsTrust() == nodev1.OriginTlsTrust_ORIGIN_TLS_TRUST_ORIGIN_CA || pool.GetGrpc()) {
				return nil, fmt.Errorf("%w: unsafe OBS pool", ErrRejected)
			}
			origin, err := buildOrigin(o)
			if err != nil && o.GetObs() != nil {
				return nil, fmt.Errorf("%w: invalid OBS origin", ErrRejected)
			}
			if err != nil {
				warn("site %s: origin %q skipped: %v", id, o.GetId(), err)
				continue
			}
			if ip, err := netip.ParseAddr(origin.Address); err == nil && policy.Forbidden(ip) {
				origin.Forbidden = true
				warn("site %s: origin %q refused: %s is a special-purpose address outside the origin allow list", id, o.GetId(), origin.Address)
			}
			site.Origins = append(site.Origins, origin)
		}
		if len(site.Origins) == 0 {
			warn("site %s skipped: no valid origin", id)
			continue
		}

		for _, d := range s.GetDomains() {
			match, known := domainMatches[d.GetMatch()]
			name := d.GetName()
			if match != MatchRegex {
				name = strings.ToLower(name)
			}
			if !known {
				warn("site %s: domain %q of an unknown match skipped", id, d.GetName())
				continue
			}
			if match == "" && !ValidHostname(name) {
				warn("site %s: invalid domain %q skipped", id, d.GetName())
				continue
			}
			if match == "" && d.GetWildcard() && !strings.Contains(name, ".") {
				warn("site %s: wildcard over a top-level label %q skipped", id, name)
				continue
			}
			if why := domainProblem(name, d.GetWildcard(), match, known); match != "" && why != "" {
				warn("site %s: domain %q skipped: %s", id, displayMatch(name, false, match), why)
				continue
			}
			if match != "" && d.GetTlsPending() {
				warn("site %s: domain %q skipped: TLS-pending flag on a suffix or pattern", id, displayMatch(name, false, match))
				continue
			}
			key := "exact:" + name
			if d.GetWildcard() {
				key = "wild:" + name
			}
			if match != "" {
				key = match + ":" + name
			}
			if owner, dup := claimed[key]; dup {
				if owner != id {
					warn("site %s: domain %q already served by site %s, skipped", id, displayMatch(name, d.GetWildcard(), match), owner)
				}
				continue
			}
			claimed[key] = id
			domain := Domain{Name: name, Wildcard: d.GetWildcard(), TLSPending: d.GetTlsPending() && site.CertificateID != "", Match: match}
			if match == MatchRegex {
				domain.Order = d.GetOrder()
			}
			site.Domains = append(site.Domains, domain)
		}
		if len(site.Domains) == 0 {
			warn("site %s skipped: no valid domain", id)
			continue
		}

		for _, b := range s.GetBulkRedirects() {
			site.BulkRedirects = append(site.BulkRedirects, BulkRedirect{Source: b.GetSource(), Target: b.GetTarget(), Status: b.GetStatusCode(), PreserveQuery: b.GetPreserveQuery()})
		}
		for _, r := range s.GetCacheRules() {
			rule, ok, why := buildRule(r)
			if !ok {
				warn("site %s: cache rule %q skipped: %s", id, r.GetId(), why)
				continue
			}
			site.CacheRules = append(site.CacheRules, rule)
		}
		if err := requireModules(&site, opts.ExtraFeatures); err != nil {
			return nil, err
		}
		if len(pool.GetStreamPolicies()) > 0 {
			if !slices.Contains(c.GetRequiredFeatures(), FeatureStreamPolicies) || !validStreams(s, &site, p.PlatformRules) {
				return nil, fmt.Errorf("%w: site %q invalid %s", ErrRejected, id, FeatureStreamPolicies)
			}
			site.StreamPolicies = pool.GetStreamPolicies()
		}
		p.Sites = append(p.Sites, site)
	}
	var unknownWarnings []string
	if p.UnknownHosts, unknownWarnings, err = buildUnknownHosts(c.GetUnknownHosts(), p.Sites); err != nil {
		return nil, err
	}
	p.Warnings = append(p.Warnings, unknownWarnings...)
	if p.ConnectionLimits, err = ParseConnectionLimits(c.GetConnectionLimits()); err != nil {
		return nil, err
	}
	return p, nil
}

// validateIDs rejects configurations whose site, origin or rule ids
// contain anything but letters, digits, "_" and "-" (see idRE). Empty ids
// are handled per item by Build.
func validateIDs(c *nodev1.NodeConfig) error {
	check := func(kind, id, site string) error {
		if id == "" || idRE.MatchString(id) {
			return nil
		}
		where := ""
		if site != "" {
			where = fmt.Sprintf(" in site %q", site)
		}
		return fmt.Errorf("%w: %s id %q%s may only contain letters, digits, \"_\" and \"-\" (at most 128)", ErrRejected, kind, id, where)
	}
	for _, s := range c.GetSites() {
		if err := check("site", s.GetId(), ""); err != nil {
			return err
		}
		for _, o := range s.GetOriginPool().GetOrigins() {
			if err := check("origin", o.GetId(), s.GetId()); err != nil {
				return err
			}
		}
		for _, r := range s.GetCacheRules() {
			if err := check("cache rule", r.GetId(), s.GetId()); err != nil {
				return err
			}
		}
	}
	return nil
}

func displayDomain(name string, wildcard bool) string {
	if wildcard {
		return "*." + name
	}
	return name
}

// The domain matches of proto v0.25.0 (FeatureDomainsV2), as the site
// table names them.
const (
	MatchSuffix = "suffix"
	MatchRegex  = "regex"
)

var domainMatches = map[nodev1.DomainMatch]string{
	nodev1.DomainMatch_DOMAIN_MATCH_UNSPECIFIED: "",
	nodev1.DomainMatch_DOMAIN_MATCH_SUFFIX:      MatchSuffix,
	nodev1.DomainMatch_DOMAIN_MATCH_REGEX:       MatchRegex,
}

func displayMatch(name string, wildcard bool, match string) string {
	switch match {
	case MatchSuffix:
		return "." + name
	case MatchRegex:
		return "~" + name
	}
	return displayDomain(name, wildcard)
}

// domainProblem says why a domain (or offline host) cannot be served, ""
// when it can: a lowercase host name with a dot under a wildcard or suffix,
// or a pattern of the rule engine's subset with lowercase letters (escapes
// aside) and no quote, escaped backslash or whitespace (it is rendered into
// a quoted server_name). Suffix and regex domains never carry the wildcard
// flag.
func domainProblem(name string, wildcard bool, match string, known bool) string {
	switch {
	case !known:
		return "unknown match"
	case match != "" && wildcard:
		return "wildcard flag on a suffix or pattern"
	case match == MatchRegex:
		if !validPattern(name) {
			return "invalid pattern"
		}
		if strings.ContainsAny(name, "\" \t\r\n\f\v") || strings.Contains(name, `\\`) {
			return "pattern with a quote, whitespace or an escaped backslash"
		}
		if strings.ContainsFunc(stripEscapes(name), func(r rune) bool { return r >= 'A' && r <= 'Z' }) {
			return "pattern with uppercase letters"
		}
		return ""
	case name != strings.ToLower(name) || !ValidHostname(name):
		return "invalid host name"
	case (match == MatchSuffix || wildcard) && !strings.Contains(name, "."):
		return "wildcard or suffix over a top-level label"
	}
	return ""
}

// stripEscapes removes \xHH and backslash escapes from a pattern.
func stripEscapes(p string) string {
	var b strings.Builder
	for i := 0; i < len(p); i++ {
		if p[i] != '\\' {
			b.WriteByte(p[i])
			continue
		}
		if i+1 < len(p) && p[i+1] == 'x' {
			i += 3
		} else {
			i++
		}
	}
	return b.String()
}

func buildHealth(h *nodev1.PassiveHealthCheck) HealthCheck {
	out := HealthCheck{MaxFails: h.GetMaxFails(), RecoverySeconds: h.GetRecoverySeconds()}
	if out.MaxFails == 0 {
		out.MaxFails = DefaultMaxFails
	}
	if out.RecoverySeconds == 0 {
		out.RecoverySeconds = DefaultRecoverySeconds
	}
	return out
}

func orDefault(v, def uint32) uint32 {
	if v == 0 {
		return def
	}
	return v
}

func buildConnection(c *nodev1.OriginConnection) Connection {
	return Connection{
		ConnectTimeoutMS:  orDefault(c.GetConnectTimeoutMs(), DefaultConnectTimeoutMS),
		SendTimeoutMS:     orDefault(c.GetSendTimeoutMs(), DefaultSendTimeoutMS),
		ReadTimeoutMS:     orDefault(c.GetReadTimeoutMs(), DefaultReadTimeoutMS),
		Keepalive:         !c.GetKeepaliveDisabled(),
		KeepaliveIdle:     orDefault(c.GetKeepaliveIdleSeconds(), DefaultKeepaliveIdle),
		KeepaliveRequests: orDefault(c.GetKeepaliveMaxRequests(), DefaultKeepaliveRequests),
	}
}

// buildCacheKey validates a cache key policy. Invalid names are dropped
// with a warning; an INCLUDE policy that loses all its parameters keys on
// no parameter at all (never widened to the full query string).
func buildCacheKey(k *nodev1.CacheKeyPolicy) (CacheKey, []string) {
	var warnings []string
	out := CacheKey{Query: QueryAll, SortQuery: k.GetSortQuery(), Device: k.GetDeviceType(), ExcludeHost: k.GetExcludeHost()}
	switch k.GetQuery() {
	case nodev1.CacheKeyQuery_CACHE_KEY_QUERY_IGNORE:
		out.Query = QueryIgnore
	case nodev1.CacheKeyQuery_CACHE_KEY_QUERY_INCLUDE:
		out.Query = QueryInclude
	case nodev1.CacheKeyQuery_CACHE_KEY_QUERY_EXCLUDE:
		out.Query = QueryExclude
	}
	if out.Query == QueryInclude || out.Query == QueryExclude {
		for _, q := range k.GetQueryParams() {
			// "*" ends an excluded name only (a prefix pattern); an included
			// name keeps it as an ordinary character, as before proto v0.24.0.
			name, invalid := q, "&=# \t\r\n"
			if out.Query == QueryExclude {
				name, invalid = strings.TrimSuffix(q, "*"), "&=#* \t\r\n"
			}
			if name == "" || len(q) > 128 || strings.ContainsAny(name, invalid) {
				warnings = append(warnings, fmt.Sprintf("cache key query parameter %q ignored", q))
				continue
			}
			out.QueryParams = append(out.QueryParams, q)
		}
	}
	for _, h := range k.GetHeaders() {
		h = strings.ToLower(h)
		// Internal headers are stripped before the key is built.
		if !tokenRE.MatchString(h) || h == "cookie" || h == "host" || strings.HasPrefix(h, "x-edgeweir-") {
			warnings = append(warnings, fmt.Sprintf("cache key header %q ignored", h))
			continue
		}
		out.Headers = append(out.Headers, h)
	}
	for _, c := range k.GetCookies() {
		if !tokenRE.MatchString(c) {
			warnings = append(warnings, fmt.Sprintf("cache key cookie %q ignored", c))
			continue
		}
		out.Cookies = append(out.Cookies, c)
	}
	return out, warnings
}

func loadBalance(p nodev1.LoadBalancePolicy) string {
	switch p {
	case nodev1.LoadBalancePolicy_LOAD_BALANCE_POLICY_ROUND_ROBIN:
		return LBRoundRobin
	case nodev1.LoadBalancePolicy_LOAD_BALANCE_POLICY_CONSISTENT_HASH:
		return LBConsistent
	default:
		return LBWeighted
	}
}

func buildOrigin(o *nodev1.Origin) (Origin, error) {
	if o.GetId() == "" {
		return Origin{}, errors.New("origin without id")
	}
	addr := strings.ToLower(strings.TrimSpace(o.GetAddress()))
	if addr == "" {
		return Origin{}, errors.New("empty address")
	}
	if ip, err := netip.ParseAddr(addr); err == nil {
		if ip.Zone() != "" {
			return Origin{}, fmt.Errorf("address %q: zoned IPv6 addresses are not supported", addr)
		}
		addr = ip.String()
	} else if !ValidHostname(addr) {
		return Origin{}, fmt.Errorf("invalid address %q", o.GetAddress())
	}
	scheme := SchemeHTTP
	if o.GetScheme() == nodev1.OriginScheme_ORIGIN_SCHEME_HTTPS {
		scheme = SchemeHTTPS
	}
	port := o.GetPort()
	if port == 0 {
		port = 80
		if scheme == SchemeHTTPS {
			port = 443
		}
	}
	if port > 65535 {
		return Origin{}, fmt.Errorf("port %d out of range", port)
	}
	host := strings.TrimSpace(o.GetHostHeader())
	if host != "" && !validHostHeader(host) {
		return Origin{}, fmt.Errorf("invalid host_header %q", host)
	}
	sni := strings.ToLower(strings.TrimSpace(o.GetSni()))
	if sni != "" && !ValidHostname(sni) {
		return Origin{}, fmt.Errorf("invalid sni %q", sni)
	}
	weight := o.GetWeight()
	if weight == 0 {
		weight = 1
	}
	obs, err := buildOBS(o)
	if err != nil {
		return Origin{}, err
	}
	var s3 *S3Auth
	if a := o.GetS3(); a != nil {
		switch {
		case !regionRE.MatchString(a.GetRegion()):
			return Origin{}, fmt.Errorf("invalid S3 region %q", a.GetRegion())
		case a.GetBucket() != "" && !bucketRE.MatchString(a.GetBucket()):
			return Origin{}, fmt.Errorf("invalid S3 bucket %q", a.GetBucket())
		case a.GetCredentialId() == "":
			return Origin{}, errors.New("S3 origin without credential")
		}
		s3 = &S3Auth{Region: a.GetRegion(), Bucket: a.GetBucket(), CredentialID: a.GetCredentialId(), CredentialVersion: a.GetCredentialVersion()}
	}
	pp := o.GetProxyProtocolVersion()
	switch {
	case pp > 2:
		return Origin{}, fmt.Errorf("unsupported PROXY protocol version %d", pp)
	case pp != 0 && s3 != nil:
		return Origin{}, errors.New("PROXY protocol to an S3 origin")
	}
	return Origin{
		ID:            o.GetId(),
		Scheme:        scheme,
		Address:       addr,
		Port:          port,
		Weight:        weight,
		Backup:        o.GetBackup(),
		HostHeader:    host,
		SNI:           sni,
		OBS:           obs,
		S3:            s3,
		Group:         o.GetGroup(),
		ProxyProtocol: pp,
	}, nil
}

func buildRule(r *nodev1.CacheRule) (CacheRule, bool, string) {
	if r.GetId() == "" {
		return CacheRule{}, false, "rule without id"
	}
	rule := CacheRule{
		ID:                   r.GetId(),
		TTL:                  r.GetEdgeTtlSeconds(),
		StaleWhileRevalidate: r.GetStaleWhileRevalidateSeconds(),
		StaleIfError:         r.GetStaleIfErrorSeconds(),
		CacheAuthorized:      r.GetCacheAuthorized(),
		Condition:            r.GetMatch().GetCondition(),
		BrowserTTL:           r.GetBrowserTtlSeconds(),
		CacheSetCookie:       r.GetCacheSetCookie(),
	}
	switch r.GetAction() {
	case nodev1.CacheAction_CACHE_ACTION_CACHE:
		rule.Action = ActionCache
	case nodev1.CacheAction_CACHE_ACTION_BYPASS:
		rule.Action = ActionBypass
	default:
		return rule, false, "unspecified action"
	}
	switch r.GetOriginCacheControl() {
	case nodev1.OriginCacheControl_ORIGIN_CACHE_CONTROL_RESPECT:
		rule.Mode = ModeRespect
	default:
		rule.Mode = ModeOverride
	}
	m := r.GetMatch()
	for _, pfx := range m.GetPathPrefixes() {
		if pfx == "" || strings.ContainsAny(pfx, "\x00\r\n") {
			continue
		}
		if !strings.HasPrefix(pfx, "/") {
			pfx = "/" + pfx
		}
		rule.PathPrefixes = append(rule.PathPrefixes, pfx)
	}
	if len(m.GetPathPrefixes()) > 0 && len(rule.PathPrefixes) == 0 {
		return rule, false, "no valid path prefix"
	}
	for _, ext := range m.GetExtensions() {
		e := strings.ToLower(strings.TrimPrefix(strings.TrimSpace(ext), "."))
		if extensionRE.MatchString(e) {
			rule.Extensions = append(rule.Extensions, e)
		}
	}
	if len(m.GetExtensions()) > 0 && len(rule.Extensions) == 0 {
		return rule, false, "no valid extension"
	}
	for _, path := range m.GetPaths() {
		if strings.HasPrefix(path, "/") && !strings.ContainsAny(path, "\x00\r\n ") {
			rule.Paths = append(rule.Paths, path)
		}
	}
	if len(m.GetPaths()) > 0 && len(rule.Paths) == 0 {
		return rule, false, "no valid path"
	}
	for _, code := range m.GetStatusCodes() {
		if code >= 100 && code <= 599 {
			rule.StatusCodes = append(rule.StatusCodes, code)
		}
	}
	if len(m.GetStatusCodes()) > 0 && len(rule.StatusCodes) == 0 {
		return rule, false, "no valid status code"
	}
	rule.MinSize, rule.MaxSize = m.GetMinSizeBytes(), m.GetMaxSizeBytes()
	if rule.MaxSize != 0 && rule.MaxSize < rule.MinSize {
		return rule, false, "maximum size below minimum size"
	}
	return rule, true, ""
}

// ValidHostname reports whether name is a lowercase DNS host name made of
// LDH labels (letters, digits, hyphen; no leading/trailing hyphen), without
// a trailing dot. Internationalized names must be in punycode. Underscores
// are rejected, which also keeps origin addresses from ever matching the
// data plane's internal upstream names.
func ValidHostname(name string) bool {
	if name == "" || len(name) > maxHostLength {
		return false
	}
	for label := range strings.SplitSeq(name, ".") {
		if len(label) == 0 || len(label) > 63 {
			return false
		}
		if label[0] == '-' || label[len(label)-1] == '-' {
			return false
		}
		for i := 0; i < len(label); i++ {
			ch := label[i]
			if (ch < 'a' || ch > 'z') && (ch < '0' || ch > '9') && ch != '-' {
				return false
			}
		}
	}
	return true
}

// validHostHeader accepts a host name or IP literal with an optional port.
func validHostHeader(h string) bool {
	if len(h) > maxHostLength+6 || strings.ContainsAny(h, " \t\r\n\"'\\/") {
		return false
	}
	if ap, err := netip.ParseAddrPort(h); err == nil {
		return ap.Addr().Zone() == ""
	}
	if _, err := netip.ParseAddr(h); err == nil {
		return true
	}
	host := strings.ToLower(h)
	if i := strings.LastIndexByte(host, ':'); i > 0 {
		port := host[i+1:]
		if port == "" || len(port) > 5 || strings.Trim(port, "0123456789") != "" {
			return false
		}
		host = host[:i]
	}
	return ValidHostname(host)
}

// Credential is an S3 access key pair fetched from the console.
type Credential struct {
	Version       uint64
	AccessKey     string
	SecretKey     string
	SecurityToken string
	OBS           bool
}

// AttachCredentials fills the S3 keys of every S3 origin from creds (keyed
// by credential id). Origins whose credential is missing or older than the
// configuration asks for are dropped with a warning, and sites left without
// origins are skipped: an unsigned request would only collect 403s.
func (p *Plan) AttachCredentials(creds map[string]Credential) {
	sites := p.Sites[:0]
	for _, s := range p.Sites {
		origins := s.Origins[:0]
		for _, o := range s.Origins {
			if o.OBS != nil {
				c, ok := creds[o.OBS.CredentialID]
				if !ok || !c.validOBS(o.OBS.CredentialVersion) {
					p.Warnings = append(p.Warnings, fmt.Sprintf("site %s: OBS credential unavailable", s.ID))
					continue
				}
				auth := *o.OBS
				auth.AccessKey, auth.SecretKey, auth.SecurityToken = c.AccessKey, c.SecretKey, c.SecurityToken
				o.OBS = &auth
			}
			if o.S3 != nil {
				c, ok := creds[o.S3.CredentialID]
				if !ok || c.OBS || c.Version < o.S3.CredentialVersion || c.AccessKey == "" || c.SecretKey == "" {
					p.Warnings = append(p.Warnings, fmt.Sprintf("site %s: origin %q skipped: S3 credential %s (version %d) unavailable",
						s.ID, o.ID, o.S3.CredentialID, o.S3.CredentialVersion))
					continue
				}
				auth := *o.S3
				auth.AccessKey, auth.SecretKey = c.AccessKey, c.SecretKey
				o.S3 = &auth
			}
			origins = append(origins, o)
		}
		if len(origins) == 0 {
			p.Warnings = append(p.Warnings, fmt.Sprintf("site %s skipped: no origin with a usable credential", s.ID))
			continue
		}
		s.Origins = origins
		// Access authentication without its secret refuses its requests
		// (fail closed); the rule stays.
		if len(s.AuthRules) > 0 {
			rules := make([]AuthRule, len(s.AuthRules))
			copy(rules, s.AuthRules)
			for i := range rules {
				var c Credential
				var ok bool
				if rules[i].Credential != nil {
					c, ok = creds[rules[i].Credential.CredentialID]
				}
				if why := rules[i].attachAuthSecret(c, ok); why != "" {
					p.Warnings = append(p.Warnings, fmt.Sprintf("site %s: access authentication rule %s: %s; its requests are refused", s.ID, rules[i].ID, why))
				}
			}
			s.AuthRules = rules
		}
		sites = append(sites, s)
	}
	p.Sites = sites
}
