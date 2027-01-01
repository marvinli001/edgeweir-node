package challengeverify

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/hkdf"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"strconv"
	"strings"

	"github.com/marvinli001/edgeweir-node/internal/captcha"
)

// The outer signed challenge supplies the authenticated context. Fixed size
// prevents the number of digits of a coordinate leaking through the token.
func puzzleCipher(key []byte) (cipher.AEAD, error) {
	k, err := hkdf.Key(sha256.New, key, nil, "edgeweir/challenge/puzzle/v1", 32)
	if err != nil {
		return nil, err
	}
	b, err := aes.NewCipher(k)
	if err != nil {
		return nil, err
	}
	return cipher.NewGCMWithRandomNonce(b)
}

func SealPuzzle(key []byte, binding string, s captcha.Solution) (string, error) {
	a, err := puzzleCipher(key)
	if err != nil {
		return "", err
	}
	var raw [14]byte
	for i, n := range s.Target {
		binary.BigEndian.PutUint16(raw[i*2:], uint16(n))
	}
	binary.BigEndian.PutUint16(raw[12:], uint16(s.Tolerance))
	return base64.RawURLEncoding.EncodeToString(a.Seal(nil, nil, raw[:], []byte(binding))), nil
}

// Only a well-formed answer outside the authenticated tolerance is a failure.
func VerifyPuzzle(key []byte, binding, kind, sealed, answer string) string {
	a, err := puzzleCipher(key)
	if err != nil {
		return "error"
	}
	data, err := base64.RawURLEncoding.DecodeString(sealed)
	if err != nil {
		return "expired"
	}
	raw, err := a.Open(nil, nil, data, []byte(binding))
	if err != nil || len(raw) != 14 {
		return "expired"
	}
	count, limit := 1, 1000
	switch kind {
	case "click":
		count, limit = 6, 899
	case "rotate":
		limit = 359
	case "slider":
	default:
		return "unsupported"
	}
	if len(answer) > 32 {
		return "unsupported"
	}
	fields := strings.Split(answer, ",")
	if len(fields) != count {
		return "unsupported"
	}
	tolerance := int(binary.BigEndian.Uint16(raw[12:]))
	correct := true
	var cells [9]bool
	var col int
	for i, f := range fields {
		v, err := strconv.Atoi(f)
		if err != nil || v < 0 || v > limit || strconv.Itoa(v) != f {
			return "unsupported"
		}
		if kind == "click" {
			if i%2 == 0 {
				col = v / 300
			} else {
				cell := col + 3*(v/300)
				if cells[cell] {
					return "unsupported"
				}
				cells[cell] = true
			}
		}
		d := v - int(binary.BigEndian.Uint16(raw[i*2:]))
		if d < 0 {
			d = -d
		}
		if kind == "rotate" {
			d = min(d, 360-d)
		}
		if d > tolerance {
			correct = false
		}
	}
	if !correct {
		return "wrong_answer"
	}
	return Pass
}
