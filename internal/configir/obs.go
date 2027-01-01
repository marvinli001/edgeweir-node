package configir

import (
	"errors"
	"regexp"
	"strings"

	nodev1 "github.com/marvinli001/edgeweir-node/internal/gen/edgeweir/node/v1"
)

type OBSAuth struct {
	Bucket            string `json:"bucket"`
	Region            string `json:"region"`
	Prefix            string `json:"prefix"`
	DefaultObject     string `json:"default_object"`
	CredentialID      string `json:"credential_id"`
	CredentialVersion uint64 `json:"-"`
	AccessKey         string `json:"access_key,omitempty"`
	SecretKey         string `json:"secret_key,omitempty"`
	SecurityToken     string `json:"security_token,omitempty"`
}

var obsRegion = regexp.MustCompile("^(cn-north-4|cn-east-3|cn-south-1|cn-north-1|cn-east-2|cn-southwest-2|ap-southeast-1|ap-southeast-3)$")
var obsBucket = regexp.MustCompile("^[a-z0-9][a-z0-9-]{1,61}[a-z0-9]$")
var obsKey = regexp.MustCompile("^[a-zA-Z0-9_-]{1,128}$")

func validObject(key string) bool {
	if len(key) > 1024 || strings.HasPrefix(key, "/") || strings.Contains(key, "//") || strings.ContainsAny(key, "\\") || strings.IndexFunc(key, func(r rune) bool { return r < 32 || r == 127 }) >= 0 {
		return false
	}
	for _, part := range strings.Split(key, "/") {
		if part == "." || part == ".." {
			return false
		}
	}
	return true
}
func buildOBS(o *nodev1.Origin) (*OBSAuth, error) {
	a := o.GetObs()
	if a == nil {
		return nil, nil
	}
	b, r, p, d := a.GetBucket(), a.GetRegion(), a.GetPrefix(), a.GetDefaultObject()
	if !obsBucket.MatchString(b) || !obsRegion.MatchString(r) || o.GetAddress() != b+".obs."+r+".myhuaweicloud.com" || o.GetS3() != nil || o.GetHostHeader() != "" || o.GetSni() != "" || o.GetProxyProtocolVersion() != 0 || o.GetPort() != 443 || o.GetScheme() != nodev1.OriginScheme_ORIGIN_SCHEME_HTTPS || a.GetCredentialId() == "" || a.GetCredentialId() != o.GetId() || a.GetCredentialVersion() == 0 || !validObject(p) || !validObject(d) || len(p+d) > 1024 || (p != "" && !strings.HasSuffix(p, "/")) {
		return nil, errors.New("invalid OBS target")
	}
	return &OBSAuth{Bucket: b, Region: r, Prefix: p, DefaultObject: d, CredentialID: a.GetCredentialId(), CredentialVersion: a.GetCredentialVersion()}, nil
}
func (c Credential) validOBS(version uint64) bool {
	return c.OBS && c.Version == version && obsKey.MatchString(c.AccessKey) && c.SecretKey != "" && len(c.SecurityToken) <= 4096 && strings.IndexFunc(c.SecurityToken, func(r rune) bool { return r < 33 || r > 126 }) < 0
}
func (p *Plan) CheckOBS(creds map[string]Credential) error {
	for _, s := range p.Sites {
		for _, o := range s.Origins {
			if a := o.OBS; a != nil && !creds[a.CredentialID].validOBS(a.CredentialVersion) {
				return errors.New("OBS credential unavailable for requested version")
			}
		}
	}
	return nil
}
