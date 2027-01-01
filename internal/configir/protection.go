package configir

import (
	"fmt"
	"regexp"
	"slices"
	"unicode/utf8"

	nodev1 "github.com/marvinli001/edgeweir-node/internal/gen/edgeweir/node/v1"
)

// Challenge types, in rising strength; the level of a type is its index + 1
// (lua/edgeweir/challenge.lua uses the same order).
var ChallengeTypes = []string{"cookie302", "js", "pow", "captcha"}

// ChallengeKinds are what Under Attack and challenge rules may ask for
// (feature challenge-v3): the types and "managed", which asks for the pow
// level and escalates to the interactive challenge (captcha) for clients
// the data plane judges suspicious. CC levels and bans keep the types.
var ChallengeKinds = append(slices.Clone(ChallengeTypes), "managed")

// FeatureChallengeV3: the managed challenge and third-party interactive
// providers (SiteProtection.interactive, proto v1.9.0).
const FeatureChallengeV3 = "challenge-v3"
const FeatureChallengeV4 = "challenge-v4"

// ProviderKinds are the third-party widgets of the interactive challenge.
var ProviderKinds = []string{"turnstile", "recaptcha_v2", "recaptcha_v3", "recaptcha_enterprise", "tencent", "aliyun", "geetest"}

// DefaultMinScore is the lowest passing reCAPTCHA v3 / Enterprise score in
// hundredths when the configuration sets none.
const DefaultMinScore = 50

// Defaults and bounds of SiteProtection and CcPolicy. A zero value takes the
// default; any other value outside its range rejects the configuration.
const (
	DefaultPassTTL         = 1800
	MinPassTTL             = 300
	MaxPassTTL             = 86400
	DefaultPoW             = 16
	MinPoW                 = 8
	MaxPoW                 = 24
	DefaultPoWHigh         = 20
	MaxPoWHigh             = 26
	DefaultCCWindow        = 10
	MinCCWindow            = 5
	MaxCCWindow            = 60
	DefaultIPBan           = 600
	MinIPBan               = 60
	MaxIPBan               = 86400
	DefaultEscalateSeconds = 10
	MaxEscalateSeconds     = 3600
	DefaultCooldownSeconds = 60
	MaxCooldownSeconds     = 86400
	// MaxCCRate bounds the request-per-second thresholds and the minimum
	// origin request count.
	MaxCCRate = 10_000_000
	// Challenge failure bans and page texts (proto v0.29.0, feature
	// challenge-v2): failures within FailureWindow seconds that ban a
	// client network (0 off), the ban, and the longest title or hint in
	// characters.
	MinFailureThreshold  = 3
	MaxFailureThreshold  = 100
	MinFailureBanSeconds = 60
	MaxFailureBanSeconds = 86400
	FailureWindow        = 600
	MaxChallengeText     = 200
)

// Challenge key roles: nodes sign with current and accept all three.
const (
	KeyRoleNext     = "next"
	KeyRoleCurrent  = "current"
	KeyRolePrevious = "previous"
)

// Protection is a site's challenge and CC mitigation settings with the
// defaults applied (site table field "protection").
type Protection struct {
	UnderAttack bool `json:"under_attack,omitempty"`
	// UnderAttackChallenge is the challenge type of Under Attack.
	UnderAttackChallenge string `json:"under_attack_challenge"`
	// PassTTL is the lifetime of a pass in seconds.
	PassTTL uint32 `json:"pass_ttl"`
	// PoW and PoWHigh are the leading zero bits of the proof of work and
	// of the high-difficulty proof of work (captcha alternative).
	PoW     uint32 `json:"pow"`
	PoWHigh uint32 `json:"pow_high"`
	LogJA4  bool   `json:"log_ja4,omitempty"`
	// CC is set only when the policy is enabled.
	CC *CCPolicy `json:"cc,omitempty"`
	// Feature challenge-v2: skip Under Attack and CC challenges for
	// verified search engine crawlers; the challenge pages' title and hint
	// (nil: the built-in texts); ban a client network for
	// FailureBanSeconds after FailureThreshold failed challenge answers
	// within FailureWindow seconds (0: off).
	AllowVerifiedBots bool           `json:"allow_verified_bots,omitempty"`
	ChallengeText     *ChallengeText `json:"challenge_text,omitempty"`
	FailureThreshold  uint32         `json:"failure_threshold,omitempty"`
	FailureBanSeconds uint32         `json:"failure_ban_seconds,omitempty"`
	// Feature challenge-v3: the third-party widget of the interactive
	// challenge (nil: the built-in image captcha).
	Interactive *ChallengeProvider `json:"interactive,omitempty"`
}

// ChallengeProvider is a site's interactive challenge widget. The secret is
// the origin credential CredentialID (a JSON document the agent holds);
// the data plane only knows the public fields.
type ChallengeProvider struct {
	Kind              string `json:"kind"`
	SiteKey           string `json:"site_key,omitempty"`
	CredentialID      string `json:"credential_id,omitempty"`
	BuiltinKind       string `json:"builtin_kind,omitempty"`
	Alternative       string `json:"alternative,omitempty"`
	CredentialVersion uint64 `json:"-"`
	// MinScore is in hundredths (recaptcha_v3, recaptcha_enterprise).
	MinScore  uint32 `json:"min_score,omitempty"`
	ProjectID string `json:"project_id,omitempty"`
	Region    string `json:"region,omitempty"`
	Prefix    string `json:"prefix,omitempty"`
}

var (
	providerKeyRE  = regexp.MustCompile(`^[A-Za-z0-9_.-]{1,128}$`)
	projectIDRE    = regexp.MustCompile(`^[a-z][a-z0-9-]{4,28}[a-z0-9]$`)
	aliyunPrefixRE = regexp.MustCompile(`^[A-Za-z0-9]{1,64}$`)
)

// buildChallengeProvider validates the interactive provider; nil stays nil.
func buildChallengeProvider(p *nodev1.ChallengeProvider) (*ChallengeProvider, error) {
	if p == nil {
		return nil, nil
	}
	out := &ChallengeProvider{Kind: p.GetKind(), SiteKey: p.GetSiteKey(), CredentialID: p.GetCredentialId(), CredentialVersion: p.GetCredentialVersion()}
	switch {
	case out.Kind == "builtin":
		out.BuiltinKind, out.Alternative = p.GetBuiltinKind(), p.GetAlternative()
		if !slices.Contains([]string{"slider", "click", "rotate"}, out.BuiltinKind) ||
			(out.Alternative != "image" && out.Alternative != "pow_high") ||
			out.SiteKey != "" || out.CredentialID != "" || out.CredentialVersion != 0 ||
			p.GetMinScore() != 0 || p.GetProjectId() != "" || p.GetRegion() != "" || p.GetPrefix() != "" {
			return nil, fmt.Errorf("%w: invalid builtin challenge", ErrRejected)
		}
		return out, nil
	case p.GetBuiltinKind() != "" || p.GetAlternative() != "":
		return nil, fmt.Errorf("%w: builtin settings on external provider", ErrRejected)
	case !slices.Contains(ProviderKinds, out.Kind):
		return nil, fmt.Errorf("%w: unsupported interactive provider %q", ErrRejected, out.Kind)
	case !providerKeyRE.MatchString(out.SiteKey):
		return nil, fmt.Errorf("%w: invalid %s site key", ErrRejected, out.Kind)
	case !idRE.MatchString(out.CredentialID) || out.CredentialVersion == 0:
		return nil, fmt.Errorf("%w: invalid %s credential reference", ErrRejected, out.Kind)
	}
	switch out.Kind {
	case "recaptcha_v3", "recaptcha_enterprise":
		var err error
		if out.MinScore, err = ranged(p.GetMinScore(), DefaultMinScore, 1, 100, "minimum score"); err != nil {
			return nil, err
		}
	}
	if out.Kind == "recaptcha_enterprise" {
		if out.ProjectID = p.GetProjectId(); !projectIDRE.MatchString(out.ProjectID) {
			return nil, fmt.Errorf("%w: invalid reCAPTCHA Enterprise project id", ErrRejected)
		}
	}
	if out.Kind == "aliyun" {
		out.Region, out.Prefix = p.GetRegion(), p.GetPrefix()
		if out.Region == "" {
			out.Region = "cn"
		}
		if (out.Region != "cn" && out.Region != "sgp") || !aliyunPrefixRE.MatchString(out.Prefix) {
			return nil, fmt.Errorf("%w: invalid Alibaba Cloud captcha region or prefix", ErrRejected)
		}
	}
	return out, nil
}

// ChallengeText is the title and hint of a site's challenge pages per
// language, plain text (the data plane escapes it); empty values keep the
// built-in text.
type ChallengeText struct {
	TitleZH string `json:"title_zh,omitempty"`
	HintZH  string `json:"hint_zh,omitempty"`
	TitleEN string `json:"title_en,omitempty"`
	HintEN  string `json:"hint_en,omitempty"`
}

// validChallengeText reports whether s is a challenge page text: at most
// 200 characters (code points) without control characters.
func validChallengeText(s string) bool {
	return utf8.ValidString(s) && utf8.RuneCountInString(s) <= MaxChallengeText && !hasControl(s)
}

// buildChallengeText validates the page texts; nil when all are empty.
func buildChallengeText(t *nodev1.ChallengeText) (*ChallengeText, error) {
	out := ChallengeText{TitleZH: t.GetTitleZh(), HintZH: t.GetHintZh(), TitleEN: t.GetTitleEn(), HintEN: t.GetHintEn()}
	for _, v := range []string{out.TitleZH, out.HintZH, out.TitleEN, out.HintEN} {
		if !validChallengeText(v) {
			return nil, fmt.Errorf("%w: challenge text of more than %d characters or with control characters", ErrRejected, MaxChallengeText)
		}
	}
	if out == (ChallengeText{}) {
		return nil, nil
	}
	return &out, nil
}

// buildFailureBan validates the challenge failure ban: threshold 0 (off)
// or 3-100; the ban 60-86400 seconds while the threshold is set, 0 or
// that range otherwise.
func buildFailureBan(p *nodev1.SiteProtection, out *Protection) error {
	threshold, seconds := p.GetFailureThreshold(), p.GetFailureBanSeconds()
	if threshold != 0 && (threshold < MinFailureThreshold || threshold > MaxFailureThreshold) {
		return fmt.Errorf("%w: challenge failure threshold %d out of range (%d-%d)", ErrRejected, threshold, MinFailureThreshold, MaxFailureThreshold)
	}
	if (threshold != 0 || seconds != 0) && (seconds < MinFailureBanSeconds || seconds > MaxFailureBanSeconds) {
		return fmt.Errorf("%w: challenge failure ban %d s out of range (%d-%d)", ErrRejected, seconds, MinFailureBanSeconds, MaxFailureBanSeconds)
	}
	if threshold != 0 {
		out.FailureThreshold, out.FailureBanSeconds = threshold, seconds
	}
	return nil
}

// CCPolicy is an enabled CC mitigation policy with the defaults applied.
// Thresholds of 0 disable their trigger.
type CCPolicy struct {
	MaxLevel               string `json:"max_level"`
	HighPoW                bool   `json:"high_pow,omitempty"`
	WindowSeconds          uint32 `json:"window"`
	SiteQPS                uint32 `json:"site_qps"`
	URLQPS                 uint32 `json:"url_qps"`
	IPQPS                  uint32 `json:"ip_qps"`
	IPBanSeconds           uint32 `json:"ip_ban"`
	OriginErrorPercent     uint32 `json:"error_percent"`
	OriginErrorMinRequests uint32 `json:"error_min_requests"`
	EscalateSeconds        uint32 `json:"escalate"`
	CooldownSeconds        uint32 `json:"cooldown"`
}

// PlatformProtection is the platform-wide Under Attack (site table field
// "platform_protection").
type PlatformProtection struct {
	UnderAttack bool   `json:"under_attack"`
	Challenge   string `json:"challenge"`
}

// ChallengeKeyRef names one challenge pass key of the cluster and its role.
type ChallengeKeyRef struct {
	ID   string
	Role string
}

// challengeType validates a challenge type; "" takes def.
func challengeType(v, def, what string) (string, error) {
	return challengeIn(ChallengeTypes, v, def, what)
}

// challengeKind validates a challenge type or "managed"; "" takes def.
func challengeKind(v, def, what string) (string, error) {
	return challengeIn(ChallengeKinds, v, def, what)
}

func challengeIn(list []string, v, def, what string) (string, error) {
	if v == "" {
		return def, nil
	}
	if !slices.Contains(list, v) {
		return "", fmt.Errorf("%w: unsupported %s %q", ErrRejected, what, v)
	}
	return v, nil
}

// ranged validates a number: 0 takes def, anything else must be in [lo, hi].
func ranged(v, def, lo, hi uint32, what string) (uint32, error) {
	if v == 0 {
		return def, nil
	}
	if v < lo || v > hi {
		return 0, fmt.Errorf("%w: %s %d out of range (%d-%d)", ErrRejected, what, v, lo, hi)
	}
	return v, nil
}

// buildProtection validates a site's protection; nil stays nil.
func buildProtection(p *nodev1.SiteProtection) (*Protection, error) {
	if p == nil {
		return nil, nil
	}
	out := &Protection{UnderAttack: p.GetUnderAttack(), LogJA4: p.GetLogJa4(), AllowVerifiedBots: p.GetAllowVerifiedBots()}
	var err error
	if out.ChallengeText, err = buildChallengeText(p.GetChallengeText()); err != nil {
		return nil, err
	}
	if err = buildFailureBan(p, out); err != nil {
		return nil, err
	}
	if out.UnderAttackChallenge, err = challengeKind(p.GetUnderAttackChallenge(), "js", "Under Attack challenge"); err != nil {
		return nil, err
	}
	if out.Interactive, err = buildChallengeProvider(p.GetInteractive()); err != nil {
		return nil, err
	}
	if out.PassTTL, err = ranged(p.GetPassTtlSeconds(), DefaultPassTTL, MinPassTTL, MaxPassTTL, "pass lifetime"); err != nil {
		return nil, err
	}
	if out.PoW, err = ranged(p.GetPowDifficulty(), DefaultPoW, MinPoW, MaxPoW, "proof-of-work difficulty"); err != nil {
		return nil, err
	}
	if out.PoWHigh, err = ranged(p.GetPowHighDifficulty(), max(DefaultPoWHigh, out.PoW), MinPoW, MaxPoWHigh, "high proof-of-work difficulty"); err != nil {
		return nil, err
	}
	if out.PoWHigh < out.PoW {
		return nil, fmt.Errorf("%w: high proof-of-work difficulty %d below the difficulty %d", ErrRejected, out.PoWHigh, out.PoW)
	}
	cc := p.GetCc()
	if cc == nil {
		return out, nil
	}
	policy := &CCPolicy{
		HighPoW:                cc.GetHighPowInsteadOfCaptcha(),
		SiteQPS:                cc.GetSiteQps(),
		URLQPS:                 cc.GetUrlQps(),
		IPQPS:                  cc.GetIpQps(),
		OriginErrorPercent:     cc.GetOriginErrorPercent(),
		OriginErrorMinRequests: cc.GetOriginErrorMinRequests(),
	}
	if policy.MaxLevel, err = challengeType(cc.GetMaxLevel(), "captcha", "CC maximum level"); err != nil {
		return nil, err
	}
	if policy.WindowSeconds, err = ranged(cc.GetWindowSeconds(), DefaultCCWindow, MinCCWindow, MaxCCWindow, "CC window"); err != nil {
		return nil, err
	}
	if policy.IPBanSeconds, err = ranged(cc.GetIpBanSeconds(), DefaultIPBan, MinIPBan, MaxIPBan, "CC ban duration"); err != nil {
		return nil, err
	}
	if policy.EscalateSeconds, err = ranged(cc.GetEscalateAfterSeconds(), DefaultEscalateSeconds, 1, MaxEscalateSeconds, "CC escalation time"); err != nil {
		return nil, err
	}
	if policy.CooldownSeconds, err = ranged(cc.GetCooldownSeconds(), DefaultCooldownSeconds, 1, MaxCooldownSeconds, "CC cooldown"); err != nil {
		return nil, err
	}
	if policy.OriginErrorPercent > 100 {
		return nil, fmt.Errorf("%w: CC origin error rate %d%% out of range (0-100)", ErrRejected, policy.OriginErrorPercent)
	}
	for what, v := range map[string]uint32{"site QPS": policy.SiteQPS, "URL QPS": policy.URLQPS, "IP QPS": policy.IPQPS, "origin error minimum requests": policy.OriginErrorMinRequests} {
		if v > MaxCCRate {
			return nil, fmt.Errorf("%w: CC %s %d out of range (0-%d)", ErrRejected, what, v, MaxCCRate)
		}
	}
	if cc.GetEnabled() {
		out.CC = policy
	}
	return out, nil
}

// buildPlatformProtection validates the platform-wide Under Attack.
func buildPlatformProtection(p *nodev1.PlatformProtection) (*PlatformProtection, error) {
	if p == nil {
		return nil, nil
	}
	challenge, err := challengeKind(p.GetUnderAttackChallenge(), "js", "platform Under Attack challenge")
	if err != nil {
		return nil, err
	}
	return &PlatformProtection{UnderAttack: p.GetUnderAttack(), Challenge: challenge}, nil
}

// buildChallengeKeys validates the key references: ids like other ids, at
// most one key per role and exactly one current key.
func buildChallengeKeys(keys []*nodev1.ChallengeKeyRef) ([]ChallengeKeyRef, error) {
	if len(keys) == 0 {
		return nil, nil
	}
	ids, roles := map[string]bool{}, map[string]bool{}
	out := make([]ChallengeKeyRef, 0, len(keys))
	for _, k := range keys {
		role := k.GetRole()
		switch {
		case !idRE.MatchString(k.GetId()) || ids[k.GetId()]:
			return nil, fmt.Errorf("%w: invalid or duplicate challenge key id %q", ErrRejected, k.GetId())
		case role != KeyRoleNext && role != KeyRoleCurrent && role != KeyRolePrevious:
			return nil, fmt.Errorf("%w: unsupported challenge key role %q", ErrRejected, role)
		case roles[role]:
			return nil, fmt.Errorf("%w: more than one %s challenge key", ErrRejected, role)
		}
		ids[k.GetId()], roles[role] = true, true
		out = append(out, ChallengeKeyRef{ID: k.GetId(), Role: role})
	}
	if !roles[KeyRoleCurrent] {
		return nil, fmt.Errorf("%w: challenge keys without a current key", ErrRejected)
	}
	return out, nil
}

// ChallengeKeyIDs returns the ids of the plan's challenge keys.
func (p *Plan) ChallengeKeyIDs() []string {
	out := make([]string, 0, len(p.ChallengeKeys))
	for _, k := range p.ChallengeKeys {
		out = append(out, k.ID)
	}
	return out
}

// CurrentChallengeKey returns the id of the signing key ("" without keys).
func (p *Plan) CurrentChallengeKey() string {
	for _, k := range p.ChallengeKeys {
		if k.Role == KeyRoleCurrent {
			return k.ID
		}
	}
	return ""
}
