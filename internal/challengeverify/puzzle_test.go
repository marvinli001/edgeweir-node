package challengeverify

import (
	"bytes"
	"image/png"
	"strconv"
	"strings"
	"testing"

	"github.com/marvinli001/edgeweir-node/internal/captcha"
)

func TestNativeChallenges(t *testing.T) {
	key := bytes.Repeat([]byte{1}, 32)
	for _, mode := range []string{"slider", "rotate", "click"} {
		p, s, err := captcha.NewPuzzle(mode)
		if err != nil {
			t.Fatal(err)
		}
		pixels := 0
		for _, raw := range [][]byte{p.Image, p.Piece} {
			if len(raw) == 0 {
				continue
			}
			img, err := png.Decode(bytes.NewReader(raw))
			if err != nil {
				t.Fatal(err)
			}
			pixels += img.Bounds().Dx() * img.Bounds().Dy()
		}
		if pixels == 0 || pixels > 48384 {
			t.Fatal(pixels)
		}
		if mode == "rotate" {
			s.Target[0] = 358
		}
		if mode == "slider" {
			s.Target[0] = 500
		}
		sealed, err := SealPuzzle(key, mode, s)
		if err != nil {
			t.Fatal(err)
		}
		second, _ := SealPuzzle(key, mode, s)
		if sealed == second || VerifyPuzzle(key, "other", mode, sealed, "0") != "expired" || VerifyPuzzle(key, mode, mode, sealed+"A", "0") != "expired" {
			t.Fatal("binding or randomness")
		}
		check := func(a, want string) {
			t.Helper()
			if got := VerifyPuzzle(key, mode, mode, sealed, a); got != want {
				t.Fatalf("%s %s: got %s, want %s", mode, a, got, want)
			}
		}
		switch mode {
		case "rotate":
			check("4", Pass)
			check("5", "wrong_answer")
			check("360", "unsupported")
		case "slider":
			check("514", Pass)
			check("515", "wrong_answer")
			check("-1", "unsupported")
		case "click":
			var a []string
			for _, v := range s.Target {
				a = append(a, strconv.Itoa(v))
			}
			check(strings.Join(a, ","), Pass)
			a[0], a[1], a[2], a[3] = a[2], a[3], a[0], a[1]
			check(strings.Join(a, ","), "wrong_answer")
			check("150,150,150,150,450,450", "unsupported")
			check("1,2", "unsupported")
		}
	}
}
