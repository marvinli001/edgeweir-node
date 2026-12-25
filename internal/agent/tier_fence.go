package agent

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"

	"github.com/marvinli001/edgeweir-node/internal/configir"
	"github.com/marvinli001/edgeweir-node/internal/fsutil"
	nodev1 "github.com/marvinli001/edgeweir-node/internal/gen/edgeweir/node/v1"
)

// The allow list remains conservative for either LKG file. Only the exact
// successfully persisted configuration may bypass it after a confirmed grant.
type tierClientFence struct {
	NodeID           string   `json:"node_id"`
	Clients          []string `json:"clients"`
	Revision         uint64   `json:"revision"`
	AcceptedRevision uint64   `json:"accepted_revision"`
	AcceptedHash     string   `json:"accepted_hash"`
}

func (a *Agent) tierFencePath() string {
	return filepath.Join(a.cfg.StateDir, "tier-client-fence.json")
}

// These helpers run under activationMu, including loading during LKG restore.
func (a *Agent) loadTierFence() error {
	if a.tierFenceLoaded {
		return nil
	}
	raw, err := os.ReadFile(a.tierFencePath())
	if errors.Is(err, os.ErrNotExist) {
		a.tierFenceLoaded = true
		return nil
	}
	if err != nil {
		return fmt.Errorf("read tier revocation fence: %w", err)
	}
	var fence tierClientFence
	if json.Unmarshal(raw, &fence) != nil || fence.Clients == nil || fence.Revision == 0 {
		return errors.New("invalid tier revocation fence")
	}
	if fence.NodeID != a.selfID() {
		return errors.New("tier revocation fence belongs to a different node")
	}
	a.tierFence, a.tierFenceLoaded = &fence, true
	return nil
}

func (a *Agent) writeTierFence(fence *tierClientFence) error {
	raw, err := json.Marshal(fence)
	if err != nil {
		return err
	}
	if err := os.MkdirAll(a.cfg.StateDir, 0o700); err != nil {
		return fmt.Errorf("persist tier revocation fence: %w", err)
	}
	if err := fsutil.WriteFileAtomic(a.tierFencePath(), raw, 0o600); err != nil {
		return fmt.Errorf("persist tier revocation fence: %w", err)
	}
	return nil
}

func (a *Agent) persistTierFence() error {
	if !a.tierFenceDirty {
		return nil
	}
	if err := a.writeTierFence(a.tierFence); err != nil {
		return err
	}
	a.tierFenceDirty = false
	return nil
}

func (a *Agent) restoreTierClients(cfg *nodev1.NodeConfig, plan *configir.Plan) (*configir.Plan, bool, error) {
	a.activationMu.Lock()
	defer a.activationMu.Unlock()
	if err := a.loadTierFence(); err != nil {
		next, _ := restrictTierClients(plan, nil)
		return next, true, err
	}
	fence := a.tierFence
	if fence == nil || fence.AcceptedRevision >= fence.Revision && fence.AcceptedHash != "" &&
		fence.AcceptedHash == cfg.GetContentHash() && fence.AcceptedRevision == cfg.GetRevision() {
		return plan, false, nil
	}
	next, restricted := restrictTierClients(plan, fence.Clients)
	return next, restricted, nil
}

func (a *Agent) confirmTierFence(cfg *nodev1.NodeConfig) error {
	if err := a.loadTierFence(); err != nil {
		return err
	}
	if a.tierFence == nil {
		return nil
	}
	if cfg.GetRevision() < a.tierFence.Revision {
		return fmt.Errorf("configuration revision %d predates tier revocation revision %d",
			cfg.GetRevision(), a.tierFence.Revision)
	}
	next := *a.tierFence
	next.AcceptedRevision, next.AcceptedHash = cfg.GetRevision(), cfg.GetContentHash()
	if next.AcceptedRevision == a.tierFence.AcceptedRevision && next.AcceptedHash == a.tierFence.AcceptedHash {
		return nil
	}
	if err := a.writeTierFence(&next); err != nil {
		return err
	}
	a.tierFence = &next
	return nil
}
