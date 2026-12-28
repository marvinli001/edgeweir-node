package agent

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"regexp"
	"slices"
	"strconv"
	"time"

	"github.com/marvinli001/edgeweir-node/internal/configir"
)

var (
	receiptSite = regexp.MustCompile(`^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$`)
	receiptHash = regexp.MustCompile(`^[0-9a-f]{64}$`)
)

type sidecarReceipts struct {
	revision uint64
	sites    map[string]bool
	loaded   map[string]string
}

// A complete page set also covers failed and empty sites. A partial or
// stale set must not be attributed to the plan being reported.
func (r *sidecarReceipts) matches(plan *configir.Plan, id string) bool {
	if r.revision != plan.Revision {
		return false
	}
	count := 0
	for _, site := range plan.Sites {
		for _, x := range site.Extensions {
			if x.ID != id {
				continue
			}
			if !r.sites[site.ID] {
				return false
			}
			if hash, ok := r.loaded[site.ID]; ok && !slices.ContainsFunc(x.Data, func(d configir.ExtensionDataItem) bool { return d.SHA256 == hash }) {
				return false
			}
			count++
		}
	}
	return count == len(r.sites)
}

// Reject duplicate keys, including escaped spellings. Status can contain
// other fields, but page and item objects have exactly three fields.
func receiptObject(raw []byte) map[string]json.RawMessage {
	if !json.Valid(raw) {
		return nil
	}
	d := json.NewDecoder(bytes.NewReader(raw))
	if start, _ := d.Token(); start != json.Delim('{') {
		return nil
	}
	fields := map[string]json.RawMessage{}
	for d.More() {
		key, _ := d.Token()
		name := key.(string)
		var value json.RawMessage
		if fields[name] != nil || d.Decode(&value) != nil {
			return nil
		}
		fields[name] = value
	}
	return fields
}

// A strict sidecar can read operator-projected files. Never forward
// free-form diagnostics or object keys supplied by that process.
func numericStatus(body []byte) json.RawMessage {
	fields := receiptObject(body)
	out := map[string]uint64{}
	for _, name := range []string{"revision", "protocol", "receipts", "binding_lease", "sites", "failed_sites", "available"} {
		if n, err := strconv.ParseUint(string(fields[name]), 10, 64); err == nil {
			out[name] = n
		}
	}
	raw, _ := json.Marshal(out)
	return raw
}

func readSidecarReceipts(ctx context.Context, client *http.Client, status []byte) *sidecarReceipts {
	fields := receiptObject(status)
	revision, err := strconv.ParseUint(string(fields["revision"]), 10, 64)
	if string(fields["receipts"]) != "1" || err != nil || revision == 0 {
		return nil
	}
	ctx, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()
	r := &sidecarReceipts{revision, map[string]bool{}, map[string]string{}}
	total, last := -1, ""
	const pageLimit = 16 << 10
	for offset := 0; offset == 0 || offset < total; offset += 64 {
		path := fmt.Sprintf("/receipts?offset=%d&limit=64", offset)
		body := sidecarRead(ctx, client, path, pageLimit+1)
		if len(body) > pageLimit {
			return nil
		}
		page := receiptObject(body)
		n, err := strconv.ParseUint(string(page["total"]), 10, 16)
		if len(page) != 3 || !bytes.Equal(page["revision"], fields["revision"]) ||
			err != nil || n > 512 || offset > 0 && int(n) != total {
			return nil
		}
		total = int(n)
		var items []json.RawMessage
		if json.Unmarshal(page["items"], &items) != nil || items == nil || len(items) != min(64, total-offset) {
			return nil
		}
		for _, raw := range items {
			item := receiptObject(raw)
			var site, hash string
			failed := string(item["failed"])
			if len(item) != 3 || failed != "true" && failed != "false" ||
				json.Unmarshal(item["site"], &site) != nil || !receiptSite.MatchString(site) || site <= last {
				return nil
			}
			last, r.sites[site] = site, true
			if string(item["sha256"]) != "null" {
				if json.Unmarshal(item["sha256"], &hash) != nil || !receiptHash.MatchString(hash) {
					return nil
				}
				if failed == "false" {
					r.loaded[site] = hash
				}
			}
		}
	}
	return r
}
