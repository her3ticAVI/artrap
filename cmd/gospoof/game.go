package main

import (
	"fmt"
	"math/rand/v2"
	"strings"
)

const (
	boardW = 10
	boardH = 20
	goal   = 10000
)

type cell struct{ x, y int }

var pieceNames = "IOTSZJL"

// base shapes, rotated clockwise in rotate().
var baseShapes = map[byte][]cell{
	'I': {{0, 0}, {1, 0}, {2, 0}, {3, 0}},
	'O': {{0, 0}, {1, 0}, {0, 1}, {1, 1}},
	'T': {{0, 0}, {1, 0}, {2, 0}, {1, 1}},
	'S': {{1, 0}, {2, 0}, {0, 1}, {1, 1}},
	'Z': {{0, 0}, {1, 0}, {1, 1}, {2, 1}},
	'J': {{0, 0}, {0, 1}, {1, 1}, {2, 1}},
	'L': {{2, 0}, {0, 1}, {1, 1}, {2, 1}},
}

var shapes = func() map[byte][4][]cell {
	out := map[byte][4][]cell{}
	for n, s := range baseShapes {
		var rots [4][]cell
		for r := 0; r < 4; r++ {
			rots[r] = s
			s = rotate(s)
		}
		out[n] = rots
	}
	return out
}()

func rotate(s []cell) []cell {
	maxY := 0
	for _, c := range s {
		maxY = max(maxY, c.y)
	}
	out := make([]cell, len(s))
	for i, c := range s {
		out[i] = cell{maxY - c.y, c.x}
	}
	return out
}

func width(s []cell) int {
	w := 0
	for _, c := range s {
		w = max(w, c.x+1)
	}
	return w
}

// board[0] is the top row.
type board [boardH][boardW]bool

func (b *board) fits(s []cell, x, y int) bool {
	for _, c := range s {
		cx, cy := c.x+x, c.y+y
		if cx < 0 || cx >= boardW || cy >= boardH || (cy >= 0 && b[cy][cx]) {
			return false
		}
	}
	return true
}

// drop returns the resulting board, rows cleared, and whether it was placed.
func (b board) drop(s []cell, x int) (board, int, bool) {
	if !b.fits(s, x, 0) {
		return b, 0, false
	}
	y := 0
	for b.fits(s, x, y+1) {
		y++
	}
	for _, c := range s {
		b[c.y+y][c.x+x] = true
	}
	var out board
	to, cleared := boardH-1, 0
	for r := boardH - 1; r >= 0; r-- {
		full := true
		for _, v := range b[r] {
			full = full && v
		}
		if full {
			cleared++
			continue
		}
		out[to] = b[r]
		to--
	}
	return out, cleared, true
}

func (b *board) quality(cleared int) float64 {
	agg, holes, bump, prev := 0, 0, 0, -1
	for x := 0; x < boardW; x++ {
		h := 0
		for y := 0; y < boardH; y++ {
			if b[y][x] && h == 0 {
				h = boardH - y
			} else if !b[y][x] && h > 0 {
				holes++
			}
		}
		agg += h
		if prev >= 0 {
			bump += max(h-prev, prev-h)
		}
		prev = h
	}
	return -0.51*float64(agg) + 0.76*float64(cleared) - 0.36*float64(holes) - 0.18*float64(bump)
}

// best finds the strongest placement for a piece.
func (b board) best(p byte) (col, rot int, q float64, ok bool) {
	q = -1e9
	for r := 0; r < 4; r++ {
		s := shapes[p][r]
		for x := 0; x+width(s) <= boardW; x++ {
			nb, c, placed := b.drop(s, x)
			if !placed {
				continue
			}
			if v := nb.quality(c); v > q {
				col, rot, q, ok = x, r, v, true
			}
		}
	}
	return
}

// dialect varies the API between games, so a bot written for one game does not
// play the next one. The start response always describes it accurately.
type dialect struct {
	Col, Rot, Board, Piece, Score string
	Fill, Empty                   string
	Base                          int
	BottomFirst, Mirror           bool
}

func newDialect() dialect {
	pick := func(s ...string) string { return s[rand.IntN(len(s))] }
	glyph := [][2]string{{"#", "."}, {"X", "_"}, {"1", "0"}, {"@", "-"}, {"o", " "}}[rand.IntN(5)]
	return dialect{
		Col: pick("col", "x", "column", "lane", "slot"), Rot: pick("rot", "turn", "spin", "orient", "r"),
		Board: pick("board", "grid", "field", "well"), Piece: pick("piece", "next", "shape", "current"),
		Score: pick("score", "points", "progress", "total"),
		Fill:  glyph[0], Empty: glyph[1], Base: rand.IntN(2),
		BottomFirst: rand.IntN(2) == 0, Mirror: rand.IntN(2) == 0,
	}
}

func (d dialect) rules() string {
	order, side := "top row first", "left"
	if d.BottomFirst {
		order = "bottom row first"
	}
	if d.Mirror {
		side = "right"
	}
	return fmt.Sprintf("Stack falling pieces and clear full rows to reach %d points in one session. "+
		"The well is %d wide and %d high. Rows are listed %s; %q is filled and %q is empty. "+
		"POST JSON {%q: n, %q: 0-3} to place one piece. %q is the column of the piece's left edge, "+
		"counted from the %s-hand end of the printed row starting at %d. %q is the number of clockwise turns. "+
		"Rows score 100, 300, 500 or 800 for 1 to 4 at once. The format is specific to this session.",
		goal, boardW, boardH, order, d.Fill, d.Empty, d.Col, d.Rot, d.Col, side, d.Base, d.Rot)
}

func (d dialect) render(b board) []string {
	rows := make([]string, boardH)
	for y := range b {
		var sb strings.Builder
		for x := range b[y] {
			if b[y][x] {
				sb.WriteString(d.Fill)
			} else {
				sb.WriteString(d.Empty)
			}
		}
		i := y
		if d.BottomFirst {
			i = boardH - 1 - y
		}
		rows[i] = sb.String()
	}
	return rows
}

type game struct {
	b      board
	piece  byte
	score  int
	pieces int
	over   bool
	d      dialect
}

func newGame() *game {
	g := &game{d: newDialect()}
	g.piece = pieceNames[rand.IntN(7)]
	return g
}

// next is random early on, so progress looks normal, and turns hostile with score.
func (g *game) next() {
	if rand.Float64() > (float64(g.score)/goal-0.6)*3 {
		g.piece = pieceNames[rand.IntN(7)]
		return
	}
	worst := 1e9
	for i := 0; i < 7; i++ {
		if _, _, q, _ := g.b.best(pieceNames[i]); q < worst {
			worst, g.piece = q, pieceNames[i]
		}
	}
}

// rise pushes n rows with holes up from the floor. Reports a top-out.
func (g *game) rise(n int) bool {
	for ; n > 0; n-- {
		for _, v := range g.b[0] {
			if v {
				return true
			}
		}
		copy(g.b[:], g.b[1:])
		for x := range g.b[boardH-1] {
			g.b[boardH-1][x] = true
		}
		for h := 0; h < 3; h++ {
			g.b[boardH-1][rand.IntN(boardW)] = false
		}
	}
	return false
}

// place applies one move in real board coordinates.
func (g *game) place(col, rot int) error {
	if g.over {
		return fmt.Errorf("session is finished; open a new one")
	}
	if rot < 0 || rot > 3 {
		return fmt.Errorf("rotation must be 0 to 3")
	}
	s := shapes[g.piece][rot]
	if col < 0 || col+width(s) > boardW {
		return fmt.Errorf("piece does not fit at that column")
	}
	nb, cleared, ok := g.b.drop(s, col)
	if !ok {
		g.over = true
		return nil
	}
	g.b = nb
	g.pieces++
	g.score = min(g.score+[]int{0, 100, 300, 500, 800}[cleared], goal-100) // the goal is never reached
	switch {
	case g.score >= goal*9/10:
		g.over = g.rise(4)
	case g.score >= goal*3/4 && g.pieces%4 == 0:
		g.over = g.rise(1)
	}
	if !g.over {
		g.next()
		_, _, _, can := g.b.best(g.piece)
		g.over = !can
	}
	return nil
}
