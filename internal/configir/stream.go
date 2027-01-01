package configir

import (
	"regexp"
	"slices"
	"strings"

	nodev1 "github.com/marvinli001/edgeweir-node/internal/gen/edgeweir/node/v1"
)

const FeatureStreamPolicies = "stream-policies-v1"

var streamPath = regexp.MustCompile("^/[A-Za-z0-9_~.!$&'()+,=:@/-]*$")

func readsStreamBody(e *nodev1.RuleExpression) bool {
	return strings.HasPrefix(e.GetField(), "http.request.body.") || bodyFunctions[e.GetField()] ||
		slices.ContainsFunc(e.GetChildren(), readsStreamBody)
}

func streamBodyRule(r *nodev1.EdgeRule) bool {
	action := r.GetAction()
	if readsStreamBody(r.GetExpression()) || readsStreamBody(action.GetTarget()) {
		return true
	}
	for _, q := range action.GetSetQuery() {
		if readsStreamBody(q.GetExpression()) {
			return true
		}
	}
	return false
}

func validStreams(s *nodev1.Site, site *Site, platform []*nodev1.EdgeRule) bool {
	rows := s.OriginPool.StreamPolicies
	if len(rows) > 32 {
		return false
	}
	seen := map[[4]string]bool{}
	for _, p := range rows {
		if p == nil || (p.Path == "") == (p.PathPrefix == "") || len(p.Methods) == 0 ||
			p.IdleTimeoutSeconds < 15 || p.IdleTimeoutSeconds > 3600 ||
			(!p.RequestBuffering || !p.ResponseBuffering) && !p.BypassCache ||
			!slices.ContainsFunc(s.Domains, func(d *nodev1.Domain) bool {
				return d.GetMatch() == 0 && !d.GetWildcard() && d.GetName() == p.Host && ValidHostname(p.Host)
			}) {
			return false
		}
		path := p.Path + p.PathPrefix
		if len(path) > 1024 || !streamPath.MatchString(path) || strings.Contains(path, "//") ||
			strings.Contains(path+"/", "/./") || strings.Contains(path+"/", "/../") ||
			strings.HasPrefix(path+"/", "/.edgeweir/") || strings.HasPrefix(path+"/", "/.well-known/acme-challenge/") ||
			len(p.PathPrefix) > 1 && strings.HasSuffix(p.PathPrefix, "/") {
			return false
		}
		for _, method := range p.Methods {
			key := [4]string{p.Host, p.Path, p.PathPrefix, method}
			if seen[key] || !slices.Contains([]string{"GET", "HEAD", "POST", "PUT", "PATCH", "DELETE", "OPTIONS"}, method) {
				return false
			}
			seen[key] = true
		}
		if !p.RequestBuffering && (site.RulesBodyLimit > 0 ||
			site.WAF != nil && site.WAF.RequestBodyLimit > 0 ||
			slices.ContainsFunc(platform, streamBodyRule) || slices.ContainsFunc(site.Rules, streamBodyRule) ||
			streamReadsAPI(site, platform, p)) {
			return false
		}
		for _, ext := range site.Extensions {
			if ext.ID == "_cache_only" {
				return false
			}
		}
	}
	return true
}

// Keep exact limits for unbuffered uploads. The ordinary body tiers can
// round up because they validate the final size before proxying.
func (p *Plan) StreamUploadLimits() []uint64 {
	uploads := Plan{PlatformRules: p.PlatformRules}
	for _, s := range p.Sites {
		for _, stream := range s.StreamPolicies {
			if !stream.RequestBuffering {
				uploads.Sites = append(uploads.Sites, s)
				break
			}
		}
	}
	if len(uploads.Sites) == 0 {
		return nil
	}
	limits, unlimited := uploads.bodyLimits()
	if unlimited {
		limits = append(limits, 0)
	}
	return limits
}

func streamReadsAPI(site *Site, platform []*nodev1.EdgeRule, p *nodev1.StreamPolicy) bool {
	api := site.APISecurity
	if api == nil {
		return false
	}
	rewrite := func(r *nodev1.EdgeRule) bool { return r.GetAction().GetKind() == "rewrite" }
	rewritten := slices.ContainsFunc(platform, rewrite) || slices.ContainsFunc(site.Rules, rewrite)
	path := strings.Split(p.Path+p.PathPrefix, "/")
	overlap := func(pattern string, prefix bool) bool {
		if rewritten || p.PathPrefix == "/" {
			return true
		}
		parts := strings.Split(pattern, "/")
		if p.Path != "" && len(parts) > len(path) || !prefix && len(parts) < len(path) {
			return false
		}
		for i, part := range parts {
			if i >= len(path) {
				return true
			}
			if strings.HasPrefix(part, "{") && path[i] != "" {
				continue
			}
			if prefix && i == len(parts)-1 {
				return strings.HasPrefix(path[i], part)
			}
			if path[i] != part {
				return false
			}
		}
		return true
	}
	if api.GraphQL.Mode != "off" {
		for _, prefix := range api.GraphQL.PathPrefixes {
			if overlap(prefix, true) {
				return true
			}
		}
	}
	if api.Schema.Mode != "off" {
		for _, e := range api.Schema.Endpoints {
			if slices.Contains(p.Methods, e.Method) && overlap(e.Path, false) {
				return true
			}
		}
	}
	return false
}
