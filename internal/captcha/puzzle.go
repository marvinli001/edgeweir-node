package captcha

import (
	"bytes"
	"crypto/rand"
	"errors"
	"image"
	"image/color"
	"image/png"
	"math"
	prng "math/rand/v2"
)

// Puzzle contains only the public raster and prompt. Never serialize its solution alongside it.
type Puzzle struct {
	Image  []byte `json:"image"`
	Piece  []byte `json:"piece,omitempty"`
	Prompt string `json:"prompt,omitempty"`
}

type Solution struct {
	Target    [6]int
	Tolerance int
}

var scene = color.Palette{
	color.Transparent, color.RGBA{238, 248, 250, 255}, color.RGBA{42, 72, 103, 255},
	color.RGBA{26, 140, 130, 255}, color.RGBA{246, 165, 58, 255}, color.RGBA{138, 204, 216, 255},
	color.RGBA{183, 68, 53, 255}, color.RGBA{251, 225, 172, 255},
}

func raster(w, h int, pixel func(int, int) uint8) []byte {
	img := image.NewPaletted(image.Rect(0, 0, w, h), scene)
	for y := range h {
		for x := range w {
			img.SetColorIndex(x, y, pixel(x, y))
		}
	}
	var buf bytes.Buffer
	// Fixed valid palette and dimensions, in-memory writer.
	if err := png.Encode(&buf, img); err != nil {
		panic(err)
	}
	return buf.Bytes()
}

func NewPuzzle(kind string) (Puzzle, Solution, error) {
	var seed [32]byte
	rand.Read(seed[:])
	r := prng.New(prng.NewChaCha8(seed))
	var p Puzzle
	var s Solution
	switch kind {
	case "click":
		tiles, order := r.Perm(len(Alphabet)), r.Perm(9)
		for i, cell := range order[:3] {
			p.Prompt += string(Alphabet[tiles[cell]])
			s.Target[i*2], s.Target[i*2+1] = 150+cell%3*300, 150+cell/3*300
		}
		s.Tolerance = 149
		p.Image = raster(216, 216, func(x, y int) uint8 {
			cell := x/72 + y/72*3
			col, row := x%72, y%72
			if col < 2 || row < 2 || col >= 70 || row >= 70 {
				return 5
			}
			if col >= 21 && col < 51 && row >= 15 && row < 57 &&
				glyphs[Alphabet[tiles[cell]]][(row-15)/6][(col-21)/6] == '#' {
				return 2
			}
			return 1
		})
	case "slider":
		left, top := 64+r.IntN(177), 12+r.IntN(84)
		s.Target[0], s.Tolerance = (left*1000+120)/240, 14
		// The movable strip and the hole share the same curved cut.
		cut := func(x, y int) bool {
			dx, dy := x-24, y-top-24
			return (abs(dx) < 16 && abs(dy) < 16 || dx*dx+(dy+16)*(dy+16) < 49) && (dx+16)*(dx+16)+dy*dy > 36
		}
		phase := r.Float64() * 6
		background := func(x, y int) uint8 {
			wave := float64(y) + 13*math.Sin(float64(x)/25+phase) + 6*math.Sin(float64(x+y)/13)
			return [...]uint8{5, 1, 4, 3, 2, 5, 3, 7}[int(wave+24)/24%8]
		}
		p.Image = raster(288, 144, func(x, y int) uint8 {
			if cut(x-left, y) {
				return 6
			}
			return background(x, y)
		})
		p.Piece = raster(48, 144, func(x, y int) uint8 {
			if !cut(x, y) {
				return 0
			}
			if !cut(x+1, y) || !cut(x-1, y) || !cut(x, y-1) || !cut(x, y+1) {
				return 2
			}
			return background(x+left, y)
		})
	case "rotate":
		s.Target[0], s.Tolerance = 30+r.IntN(301), 6
		sn, cs := math.Sincos(float64(s.Target[0]) * math.Pi / 180)
		roof := []uint8{6, 3, 2}[r.IntN(3)]
		p.Image = raster(192, 192, func(x, y int) uint8 {
			x, y = x-96, y-96
			if x*x+y*y > 94*94 {
				return 0
			}
			u := int(math.Round(cs*float64(x) - sn*float64(y)))
			v := int(math.Round(sn*float64(x) + cs*float64(y)))
			switch {
			case v >= abs(u)-74 && v <= -12:
				return roof
			case u >= 29 && u < 43 && v >= -56 && v <= -12:
				return 6
			case v >= 54:
				return 3
			case abs(u) <= 48 && v >= -12:
				if u >= 10 && u <= 34 && v >= 8 {
					return 2
				}
				if abs(u+21) < 15 && abs(v-14) < 15 {
					return 5
				}
				return 7
			default:
				return 1
			}
		})
	default:
		return p, s, errors.New("unknown puzzle")
	}
	return p, s, nil
}
