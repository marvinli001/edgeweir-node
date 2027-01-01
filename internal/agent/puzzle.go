package agent

import (
	"encoding/json"
	"net/http"

	"github.com/marvinli001/edgeweir-node/internal/captcha"
	"github.com/marvinli001/edgeweir-node/internal/challengeverify"
)

type puzzleRequest struct {
	KeyID   string `json:"kid"`
	Kind    string `json:"kind"`
	Binding string `json:"binding"`
	Sealed  string `json:"sealed"`
	Answer  string `json:"answer"`
}

type puzzleResponse struct {
	Outcome string `json:"outcome"`
	Sealed  string `json:"sealed,omitempty"`
	*captcha.Puzzle
}

// The local socket receives only a signed token's fields or an issue
// request from Lua. Neither browser requests nor images are decoded here.
func (a *Agent) servePuzzle(w http.ResponseWriter, r *http.Request) {
	var req puzzleRequest
	result := puzzleResponse{Outcome: "error"}
	if json.NewDecoder(http.MaxBytesReader(w, r.Body, 2048)).Decode(&req) == nil && len(req.Binding) == 64 {
		a.challengeMu.Lock()
		key := a.challengeKeys[req.KeyID]
		a.challengeMu.Unlock()
		if len(key) >= 16 {
			result = answerPuzzle(key, req)
		}
	}
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(result)
}

// Refuse excess generation immediately. Verification never queues behind PNG encoding.
var puzzleSlots = make(chan struct{}, 2)

func answerPuzzle(key []byte, req puzzleRequest) puzzleResponse {
	if req.Sealed != "" {
		return puzzleResponse{Outcome: challengeverify.VerifyPuzzle(key, req.Binding, req.Kind, req.Sealed, req.Answer)}
	}
	select {
	case puzzleSlots <- struct{}{}:
		defer func() { <-puzzleSlots }()
	default:
		return puzzleResponse{Outcome: "overload"}
	}
	p, solution, err := captcha.NewPuzzle(req.Kind)
	if err != nil {
		return puzzleResponse{Outcome: "unsupported"}
	}
	sealed, err := challengeverify.SealPuzzle(key, req.Binding, solution)
	if err != nil {
		return puzzleResponse{Outcome: "error"}
	}
	return puzzleResponse{Outcome: "issued", Puzzle: &p, Sealed: sealed}
}
