package configir

import (
	"testing"

	nodev1 "github.com/marvinli001/edgeweir-node/internal/gen/edgeweir/node/v1"
)

func TestOBS(t *testing.T) {
	cfg := vectorConfig()
	pool := cfg.Sites[0].OriginPool
	o := pool.Origins[0]
	o.Scheme = nodev1.OriginScheme_ORIGIN_SCHEME_HTTPS
	o.Address = "assets.obs.cn-north-4.myhuaweicloud.com"
	o.Port = 443
	o.Obs = &nodev1.ObsAuth{Bucket: "assets", Region: "cn-north-4", CredentialId: o.Id, CredentialVersion: 2}
	opts := Options{ExtraFeatures: []string{FeatureOBS}}
	if _, err := Build(cfg, opts); err == nil {
		t.Fatal("missing requirement")
	}
	cfg.RequiredFeatures = append(cfg.RequiredFeatures, FeatureOBS)
	if _, err := Build(cfg, Options{}); err == nil {
		t.Fatal("old node")
	}
	p, err := Build(cfg, opts)
	if err != nil {
		t.Fatal(err)
	}
	if p.CredentialRefs()[o.Id] != 2 {
		t.Fatal("missing reference")
	}
	if p.CheckOBS(nil) == nil {
		t.Fatal("missing credential")
	}
	c := map[string]Credential{o.Id: {OBS: true, AccessKey: "fixture", SecretKey: "test", SecurityToken: "session", Version: 2}}
	if err := p.CheckOBS(c); err != nil {
		t.Fatal(err)
	}
	p.AttachCredentials(c)
	if p.Sites[0].Origins[0].OBS.SecurityToken != "session" {
		t.Fatal("missing token")
	}
	for _, change := range []func(){func() { o.Address = "other.test" }, func() { o.ProxyProtocolVersion = 1 }, func() { o.S3 = &nodev1.S3Auth{} }, func() { o.Obs.Prefix = "../" }, func() { pool.SkipTlsVerify = true }} {
		saved := o.Obs.Prefix
		change()
		if _, err := Build(cfg, opts); err == nil {
			t.Fatal("accepted unsafe pool")
		}
		o.Address = "assets.obs.cn-north-4.myhuaweicloud.com"
		o.S3 = nil
		o.ProxyProtocolVersion = 0
		o.Obs.Prefix = saved
	}
}
