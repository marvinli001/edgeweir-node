package dataplane

import (
	"context"
	"net/http"
)

type DefenseRule struct {
	Revision  string           `json:"revision"`
	Boot      string           `json:"boot"`
	Epoch     string           `json:"epoch"`
	Dimension string           `json:"dimension"`
	Host      string           `json:"host"`
	Path      string           `json:"path"`
	Prefix    bool             `json:"prefix"`
	Methods   map[string]bool  `json:"methods"`
	Actions   map[string]int64 `json:"actions"`
}
type DefenseBucket struct {
	Revision string            `json:"revision"`
	Epoch    string            `json:"epoch"`
	Counts   map[string]uint32 `json:"counts"`
	Missing  uint32            `json:"missing"`
	Complete bool              `json:"complete"`
	Overflow bool              `json:"overflow"`
}

func (c *Client) PutDefense(ctx context.Context, generation uint64, rules map[string]*DefenseRule) (uint64, error) {
	var ack struct {
		Generation uint64 `json:"generation,string"`
	}
	err := c.do(ctx, http.MethodPut, "/v1/defense", struct {
		Generation uint64                  `json:"generation,string"`
		Rules      map[string]*DefenseRule `json:"rules"`
	}{generation, rules}, &ack)
	return ack.Generation, err
}
func (c *Client) DefenseBucket(ctx context.Context, id string, start int64) (DefenseBucket, error) {
	var b DefenseBucket
	err := c.do(ctx, http.MethodPost, "/v1/defense", map[string]any{"site_id": id, "start": start}, &b)
	return b, err
}
