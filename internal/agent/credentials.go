package agent

import (
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"

	"connectrpc.com/connect"

	"github.com/marvinli001/edgeweir-node/internal/configir"
	"github.com/marvinli001/edgeweir-node/internal/fsutil"
	nodev1 "github.com/marvinli001/edgeweir-node/internal/gen/edgeweir/node/v1"
)

// credentialsFile keeps the S3 credentials of the current configuration so
// that the node can serve S3 origins after a restart while the console is
// unreachable. Same protection as the node's private key: 0600 in the
// state directory (0700).
const credentialsFile = "credentials.json"

type storedCredential struct {
	Sealed    []byte `json:"sealed,omitempty"`
	ID        string `json:"id"`
	Version   uint64 `json:"version"`
	AccessKey string `json:"access_key"`
	SecretKey string `json:"secret_key"`
}

func (a *Agent) credentialsPath() string { return filepath.Join(a.cfg.StateDir, credentialsFile) }

// Keep OBS material out of JSON snapshots, including the optional session token.
func (a *Agent) obsCipher(create bool) (cipher.AEAD, error) {
	path := filepath.Join(a.cfg.StateDir, "obs.key")
	key, err := os.ReadFile(path)
	if create && errors.Is(err, os.ErrNotExist) {
		key = make([]byte, 32)
		rand.Read(key)
		err = fsutil.WriteFileAtomic(path, key, 0600)
	}
	if err != nil {
		return nil, err
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	return cipher.NewGCMWithRandomNonce(block)
}

// loadCredentials reads the persisted credentials (missing file: none).
func (a *Agent) loadCredentials() {
	raw, err := os.ReadFile(a.credentialsPath())
	if err != nil {
		if !errors.Is(err, os.ErrNotExist) {
			a.log.Warn("cannot read stored origin credentials", "err", err)
		}
		return
	}
	var list []storedCredential
	if err := json.Unmarshal(raw, &list); err != nil {
		a.log.Warn("ignoring unreadable origin credentials file", "err", err)
		return
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	for _, c := range list {
		if len(c.Sealed) > 0 {
			box, err := a.obsCipher(false)
			if err != nil {
				continue
			}
			raw, err := box.Open(nil, nil, c.Sealed, []byte(c.ID))
			var value configir.Credential
			if err != nil || json.Unmarshal(raw, &value) != nil || !value.OBS || value.Version != c.Version {
				continue
			}
			a.creds[c.ID] = value
			continue
		}
		a.creds[c.ID] = configir.Credential{Version: c.Version, AccessKey: c.AccessKey, SecretKey: c.SecretKey}
	}
}

// saveCredentialsLocked persists the credentials; a.mu must be held.
func (a *Agent) saveCredentialsLocked() error {
	list := make([]storedCredential, 0, len(a.creds))
	for id, c := range a.creds {
		if c.OBS {
			box, err := a.obsCipher(true)
			if err != nil {
				return err
			}
			raw, err := json.Marshal(c)
			if err != nil {
				return err
			}
			list = append(list, storedCredential{ID: id, Version: c.Version, Sealed: box.Seal(nil, nil, raw, []byte(id))})
			continue
		}
		list = append(list, storedCredential{ID: id, Version: c.Version, AccessKey: c.AccessKey, SecretKey: c.SecretKey})
	}
	sort.Slice(list, func(i, j int) bool { return list[i].ID < list[j].ID })
	raw, err := json.Marshal(list)
	if err != nil {
		return err
	}
	return fsutil.WriteFileAtomic(a.credentialsPath(), raw, 0o600)
}

// ensureCredentials fetches every credential the plan references that is
// missing or older than required, over the mTLS channel, and forgets the
// ones no longer referenced. Transport errors are returned (the apply is
// retried); credentials the console does not hand out are left missing and
// their origins are dropped by AttachCredentials.
func (a *Agent) ensureCredentials(ctx context.Context, plan *configir.Plan) error {
	obs := map[string]bool{}
	for _, site := range plan.Sites {
		for _, o := range site.Origins {
			if o.OBS != nil {
				obs[o.OBS.CredentialID] = true
			}
		}
	}
	refs := plan.CredentialRefs()
	a.mu.Lock()
	var missing []string
	for id, version := range refs {
		if c, ok := a.creds[id]; !ok || c.Version < version || obs[id] && (!c.OBS || c.Version != version) {
			missing = append(missing, id)
		}
	}
	a.mu.Unlock()
	sort.Strings(missing)

	if len(missing) > 0 && a.channel != nil {
		cctx, cancel := context.WithTimeout(ctx, a.cfg.RPCTimeout)
		resp, err := a.channel.Client().GetOriginCredentials(cctx, connect.NewRequest(&nodev1.GetOriginCredentialsRequest{Ids: missing}))
		cancel()
		if err != nil {
			return fmt.Errorf("fetch origin credentials: %w", err)
		}
		a.mu.Lock()
		for _, c := range resp.Msg.GetCredentials() {
			if v, ok := refs[c.GetId()]; !ok || obs[c.GetId()] && c.GetVersion() != v {
				continue
			}
			a.creds[c.GetId()] = configir.Credential{OBS: obs[c.GetId()], SecurityToken: c.GetSecurityToken(), Version: c.GetVersion(), AccessKey: c.GetAccessKeyId(), SecretKey: c.GetSecretAccessKey()}
		}
		a.mu.Unlock()
		a.log.Info("origin credentials fetched", "requested", len(missing), "received", len(resp.Msg.GetCredentials()))
	}

	a.mu.Lock()
	defer a.mu.Unlock()
	if err := plan.CheckOBS(a.creds); err != nil {
		return err
	}
	// Preserve prior credentials until both activation and LKG persistence
	// succeed. Retry persistence even if a previous fetch populated memory.
	if len(refs) > 0 {
		if err := a.saveCredentialsLocked(); err != nil {
			return fmt.Errorf("persist origin credentials: %w", err)
		}
	}
	return nil
}

// attachCredentials fills the plan's S3 origins from the stored credentials.
func (a *Agent) attachCredentials(plan *configir.Plan) {
	a.mu.Lock()
	creds := make(map[string]configir.Credential, len(a.creds))
	for id, c := range a.creds {
		creds[id] = c
	}
	a.mu.Unlock()
	plan.AttachCredentials(creds)
}
