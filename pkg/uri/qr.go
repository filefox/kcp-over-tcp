package uri

import (
	"fmt"
	"strings"
)

// Pure-Go zero-dependency ISO/IEC 18004 QR Code encoder (Byte mode, ECC Level L, Versions 1..15).

type qrVersionSpec struct {
	version  int
	ecPerBlk int
	g1Blocks int
	g1Data   int
	g2Blocks int
	g2Data   int
	align    []int
}

func (s qrVersionSpec) totalDataBytes() int {
	return s.g1Blocks*s.g1Data + s.g2Blocks*s.g2Data
}

func (s qrVersionSpec) size() int {
	return 17 + 4*s.version
}

func (s qrVersionSpec) countBits() int {
	if s.version <= 9 {
		return 8
	}
	return 16
}

// ISO/IEC 18004 Table 9 (ECC Level L) + Annex E alignment coordinates.
var qrVersionsL = []qrVersionSpec{
	{1, 7, 1, 19, 0, 0, nil},
	{2, 10, 1, 34, 0, 0, []int{6, 18}},
	{3, 15, 1, 55, 0, 0, []int{6, 22}},
	{4, 20, 1, 80, 0, 0, []int{6, 26}},
	{5, 26, 1, 108, 0, 0, []int{6, 30}},
	{6, 18, 2, 68, 0, 0, []int{6, 34}},
	{7, 20, 2, 78, 0, 0, []int{6, 22, 38}},
	{8, 24, 2, 97, 0, 0, []int{6, 24, 42}},
	{9, 30, 2, 116, 0, 0, []int{6, 26, 46}},
	{10, 18, 2, 68, 2, 69, []int{6, 28, 50}},
	{11, 20, 4, 81, 0, 0, []int{6, 30, 54}},
	{12, 24, 2, 92, 2, 93, []int{6, 32, 58}},
	{13, 26, 4, 107, 0, 0, []int{6, 34, 62}},
	{14, 30, 3, 115, 1, 116, []int{6, 26, 46, 66}},
	{15, 22, 5, 87, 1, 88, []int{6, 26, 48, 70}},
}

// GF(256) tables with primitive polynomial 0x11D (x^8 + x^4 + x^3 + x^2 + 1).
var (
	gfExp [512]byte
	gfLog [256]byte
)

func init() {
	x := 1
	for i := 0; i < 255; i++ {
		gfExp[i] = byte(x)
		gfLog[x] = byte(i)
		x <<= 1
		if x&0x100 != 0 {
			x ^= 0x11D
		}
	}
	for i := 255; i < 512; i++ {
		gfExp[i] = gfExp[i-255]
	}
}

func gfMul(a, b byte) byte {
	if a == 0 || b == 0 {
		return 0
	}
	return gfExp[int(gfLog[a])+int(gfLog[b])]
}

func rsGeneratorPoly(degree int) []byte {
	g := []byte{1}
	for i := 0; i < degree; i++ {
		next := make([]byte, len(g)+1)
		root := gfExp[i]
		for j, coef := range g {
			next[j] ^= coef
			next[j+1] ^= gfMul(coef, root)
		}
		g = next
	}
	return g
}

func rsEncode(data []byte, ecLen int) []byte {
	gen := rsGeneratorPoly(ecLen)
	rem := make([]byte, ecLen)
	for _, b := range data {
		factor := b ^ rem[0]
		copy(rem, rem[1:])
		rem[ecLen-1] = 0
		if factor != 0 {
			for i := 0; i < ecLen; i++ {
				rem[i] ^= gfMul(gen[i+1], factor)
			}
		}
	}
	return rem
}

type bitWriter struct {
	bits []bool
}

func (bw *bitWriter) write(val, nBits int) {
	for i := nBits - 1; i >= 0; i-- {
		bw.bits = append(bw.bits, ((val>>uint(i))&1) != 0)
	}
}

func (bw *bitWriter) bytes() []byte {
	out := make([]byte, (len(bw.bits)+7)/8)
	for i, b := range bw.bits {
		if b {
			out[i/8] |= 1 << uint(7-(i%8))
		}
	}
	return out
}

func selectQRVersion(dataLen int) (qrVersionSpec, error) {
	for _, spec := range qrVersionsL {
		capBits := spec.totalDataBytes() * 8
		needBits := 4 + spec.countBits() + dataLen*8
		if needBits <= capBits {
			return spec, nil
		}
	}
	return qrVersionSpec{}, fmt.Errorf("qr payload length %d exceeds max supported capacity (520 bytes)", dataLen)
}

func encodeQRCodewords(data []byte, spec qrVersionSpec) []byte {
	var bw bitWriter
	bw.write(0b0100, 4) // Byte mode indicator
	bw.write(len(data), spec.countBits())
	for _, b := range data {
		bw.write(int(b), 8)
	}
	totalBits := spec.totalDataBytes() * 8
	term := totalBits - len(bw.bits)
	if term > 4 {
		term = 4
	}
	if term > 0 {
		bw.write(0, term)
	}
	for len(bw.bits)%8 != 0 {
		bw.bits = append(bw.bits, false)
	}
	codewords := bw.bytes()
	padBytes := [2]byte{0xEC, 0x11}
	for i := 0; len(codewords) < spec.totalDataBytes(); i++ {
		codewords = append(codewords, padBytes[i&1])
	}

	numBlocks := spec.g1Blocks + spec.g2Blocks
	dataBlocks := make([][]byte, 0, numBlocks)
	ecBlocks := make([][]byte, 0, numBlocks)
	off := 0
	for i := 0; i < spec.g1Blocks; i++ {
		blk := codewords[off : off+spec.g1Data]
		off += spec.g1Data
		dataBlocks = append(dataBlocks, blk)
		ecBlocks = append(ecBlocks, rsEncode(blk, spec.ecPerBlk))
	}
	for i := 0; i < spec.g2Blocks; i++ {
		blk := codewords[off : off+spec.g2Data]
		off += spec.g2Data
		dataBlocks = append(dataBlocks, blk)
		ecBlocks = append(ecBlocks, rsEncode(blk, spec.ecPerBlk))
	}

	maxData := spec.g1Data
	if spec.g2Blocks > 0 && spec.g2Data > maxData {
		maxData = spec.g2Data
	}
	out := make([]byte, 0, spec.totalDataBytes()+numBlocks*spec.ecPerBlk)
	for col := 0; col < maxData; col++ {
		for _, blk := range dataBlocks {
			if col < len(blk) {
				out = append(out, blk[col])
			}
		}
	}
	for col := 0; col < spec.ecPerBlk; col++ {
		for _, ec := range ecBlocks {
			out = append(out, ec[col])
		}
	}
	return out
}

type qrGrid struct {
	size   int
	mod    [][]bool
	isFunc [][]bool
}

func newQRGrid(size int) *qrGrid {
	mod := make([][]bool, size)
	isFunc := make([][]bool, size)
	for i := 0; i < size; i++ {
		mod[i] = make([]bool, size)
		isFunc[i] = make([]bool, size)
	}
	return &qrGrid{size: size, mod: mod, isFunc: isFunc}
}

func (g *qrGrid) setFunc(r, c int, dark bool) {
	if r >= 0 && r < g.size && c >= 0 && c < g.size {
		g.mod[r][c] = dark
		g.isFunc[r][c] = true
	}
}

func (g *qrGrid) placeFinder(topR, leftC int) {
	for dr := -1; dr <= 7; dr++ {
		for dc := -1; dc <= 7; dc++ {
			r, c := topR+dr, leftC+dc
			if r < 0 || r >= g.size || c < 0 || c >= g.size {
				continue
			}
			inSep := dr == -1 || dr == 7 || dc == -1 || dc == 7
			if inSep {
				g.setFunc(r, c, false)
				continue
			}
			dark := dr == 0 || dr == 6 || dc == 0 || dc == 6 ||
				(dr >= 2 && dr <= 4 && dc >= 2 && dc <= 4)
			g.setFunc(r, c, dark)
		}
	}
}

func (g *qrGrid) placeAlignment(centerR, centerC int) {
	for dr := -2; dr <= 2; dr++ {
		for dc := -2; dc <= 2; dc++ {
			dist := max(absInt(dr), absInt(dc))
			g.setFunc(centerR+dr, centerC+dc, dist != 1)
		}
	}
}

func absInt(x int) int {
	if x < 0 {
		return -x
	}
	return x
}

func (g *qrGrid) placeFunctionPatterns(spec qrVersionSpec) {
	n := g.size
	g.placeFinder(0, 0)
	g.placeFinder(0, n-7)
	g.placeFinder(n-7, 0)

	// Timing strips.
	for i := 8; i < n-8; i++ {
		dark := (i & 1) == 0
		g.setFunc(6, i, dark)
		g.setFunc(i, 6, dark)
	}

	// Alignment patterns (skip corners occupied by finder patterns).
	for i, r := range spec.align {
		for j, c := range spec.align {
			if (i == 0 && j == 0) ||
				(i == 0 && j == len(spec.align)-1) ||
				(i == len(spec.align)-1 && j == 0) {
				continue
			}
			g.placeAlignment(r, c)
		}
	}

	// Dark module.
	g.setFunc(n-8, 8, true)

	// Reserve format information strips.
	for i := 0; i <= 8; i++ {
		if i != 6 {
			g.setFunc(8, i, false)
			g.setFunc(i, 8, false)
		}
	}
	for i := 0; i < 8; i++ {
		g.setFunc(8, n-1-i, false)
	}
	for i := 0; i < 7; i++ {
		g.setFunc(n-1-i, 8, false)
	}

	// Version information (Versions 7..15).
	if spec.version >= 7 {
		bits := qrVersionInfoBits(spec.version)
		for i := 0; i < 18; i++ {
			dark := ((bits >> uint(i)) & 1) != 0
			r := i / 3
			c := n - 11 + (i % 3)
			g.setFunc(r, c, dark)
			g.setFunc(c, r, dark)
		}
	}
}

func qrVersionInfoBits(version int) int {
	rem := version << 12
	const gen = 0x1F25
	for i := 17; i >= 12; i-- {
		if (rem & (1 << uint(i))) != 0 {
			rem ^= gen << uint(i-12)
		}
	}
	return (version << 12) | rem
}

// ECC Level L format indicator = 0b01.
func qrFormatInfoBits(mask int) int {
	data := (0b01 << 3) | (mask & 0x07)
	rem := data << 10
	const gen = 0x537
	for i := 14; i >= 10; i-- {
		if (rem & (1 << uint(i))) != 0 {
			rem ^= gen << uint(i-10)
		}
	}
	return ((data << 10) | rem) ^ 0x5412
}

func (g *qrGrid) placeFormatBits(mask int) {
	n := g.size
	bits := qrFormatInfoBits(mask)
	bit := func(i int) bool {
		return ((bits >> uint(i)) & 1) != 0
	}
	// Around top-left finder.
	for i := 0; i <= 5; i++ {
		g.mod[8][i] = bit(14 - i)
	}
	g.mod[8][7] = bit(8)
	g.mod[8][8] = bit(7)
	g.mod[7][8] = bit(6)
	for i := 0; i <= 5; i++ {
		g.mod[5-i][8] = bit(5 - i)
	}
	// Bottom-left vertical (bits 14..8 from bottom upward) and top-right horizontal (bits 7..0 left to right).
	for i := 0; i < 7; i++ {
		g.mod[n-1-i][8] = bit(14 - i)
	}
	for i := 0; i < 8; i++ {
		g.mod[8][n-8+i] = bit(7 - i)
	}
}

func (g *qrGrid) placeData(codewords []byte) {
	n := g.size
	bitIdx := 0
	totalBits := len(codewords) * 8
	upward := true
	for col := n - 1; col >= 1; col -= 2 {
		if col == 6 {
			col = 5
		}
		for step := 0; step < n; step++ {
			r := step
			if upward {
				r = n - 1 - step
			}
			for dc := 0; dc < 2; dc++ {
				c := col - dc
				if g.isFunc[r][c] {
					continue
				}
				var dark bool
				if bitIdx < totalBits {
					dark = ((codewords[bitIdx>>3] >> uint(7-(bitIdx&7))) & 1) != 0
					bitIdx++
				}
				g.mod[r][c] = dark
			}
		}
		upward = !upward
	}
}

func qrMaskBit(mask, r, c int) bool {
	switch mask {
	case 0:
		return (r+c)%2 == 0
	case 1:
		return r%2 == 0
	case 2:
		return c%3 == 0
	case 3:
		return (r+c)%3 == 0
	case 4:
		return (r/2+c/3)%2 == 0
	case 5:
		return (r*c)%2+(r*c)%3 == 0
	case 6:
		return ((r*c)%2+(r*c)%3)%2 == 0
	case 7:
		return ((r+c)%2+(r*c)%3)%2 == 0
	default:
		return false
	}
}

func (g *qrGrid) cloneApplyMask(mask int) *qrGrid {
	out := newQRGrid(g.size)
	for r := 0; r < g.size; r++ {
		copy(out.isFunc[r], g.isFunc[r])
		for c := 0; c < g.size; c++ {
			v := g.mod[r][c]
			if !g.isFunc[r][c] && qrMaskBit(mask, r, c) {
				v = !v
			}
			out.mod[r][c] = v
		}
	}
	out.placeFormatBits(mask)
	return out
}

func qrLineRunPenalty(line []bool) int {
	score := 0
	runColor := line[0]
	runLen := 1
	for i := 1; i < len(line); i++ {
		if line[i] == runColor {
			runLen++
		} else {
			if runLen >= 5 {
				score += 3 + (runLen - 5)
			}
			runColor = line[i]
			runLen = 1
		}
	}
	if runLen >= 5 {
		score += 3 + (runLen - 5)
	}
	return score
}

func qrFinderLikePenalty(line []bool) int {
	n := len(line)
	if n < 11 {
		return 0
	}
	score := 0
	for i := 0; i <= n-11; i++ {
		// 1:1:3:1:1 with 4 light modules on either side.
		patA := line[i] && !line[i+1] && line[i+2] && line[i+3] && line[i+4] && !line[i+5] && line[i+6] &&
			!line[i+7] && !line[i+8] && !line[i+9] && !line[i+10]
		patB := !line[i] && !line[i+1] && !line[i+2] && !line[i+3] &&
			line[i+4] && !line[i+5] && line[i+6] && line[i+7] && line[i+8] && !line[i+9] && line[i+10]
		if patA || patB {
			score += 40
		}
	}
	return score
}

func (g *qrGrid) penalty() int {
	n := g.size
	score := 0
	col := make([]bool, n)
	dark := 0
	for r := 0; r < n; r++ {
		score += qrLineRunPenalty(g.mod[r])
		score += qrFinderLikePenalty(g.mod[r])
		for c := 0; c < n; c++ {
			if g.mod[r][c] {
				dark++
			}
		}
	}
	for c := 0; c < n; c++ {
		for r := 0; r < n; r++ {
			col[r] = g.mod[r][c]
		}
		score += qrLineRunPenalty(col)
		score += qrFinderLikePenalty(col)
	}
	// 2x2 blocks.
	for r := 0; r < n-1; r++ {
		for c := 0; c < n-1; c++ {
			v := g.mod[r][c]
			if v == g.mod[r][c+1] && v == g.mod[r+1][c] && v == g.mod[r+1][c+1] {
				score += 3
			}
		}
	}
	// Balance ratio penalty.
	pct := (dark * 100) / (n * n)
	prev5 := (pct / 5) * 5
	next5 := prev5 + 5
	score += min(absInt(prev5-50)/5, absInt(next5-50)/5) * 10
	return score
}

// EncodeQR encodes data as a QR code matrix (true = dark module, false = light module).
func EncodeQR(data string) ([][]bool, error) {
	raw := []byte(data)
	spec, err := selectQRVersion(len(raw))
	if err != nil {
		return nil, err
	}
	cw := encodeQRCodewords(raw, spec)
	base := newQRGrid(spec.size())
	base.placeFunctionPatterns(spec)
	base.placeData(cw)

	best := base.cloneApplyMask(0)
	bestScore := best.penalty()
	for m := 1; m < 8; m++ {
		cand := base.cloneApplyMask(m)
		if sc := cand.penalty(); sc < bestScore {
			best = cand
			bestScore = sc
		}
	}
	return best.mod, nil
}

// RenderQRHalfBlock renders data as a compact terminal QR code using UTF-8 half-block
// characters with a 2-module quiet zone (dark ink on light background).
func RenderQRHalfBlock(data string) (string, error) {
	mod, err := EncodeQR(data)
	if err != nil {
		return "", err
	}
	const quiet = 2
	n := len(mod)
	total := n + 2*quiet
	at := func(r, c int) bool {
		mr, mc := r-quiet, c-quiet
		if mr < 0 || mr >= n || mc < 0 || mc >= n {
			return false
		}
		return mod[mr][mc]
	}

	var b strings.Builder
	for r := 0; r < total; r += 2 {
		for c := 0; c < total; c++ {
			topDark := at(r, c)
			botDark := false
			if r+1 < total {
				botDark = at(r+1, c)
			}
			// Render light modules as solid white blocks so dark QR ink scans reliably
			// on dark terminal backgrounds as well as light ones.
			switch {
			case topDark && botDark:
				b.WriteRune(' ')
			case !topDark && !botDark:
				b.WriteRune('█')
			case !topDark && botDark:
				b.WriteRune('▀')
			default:
				b.WriteRune('▄')
			}
		}
		b.WriteByte('\n')
	}
	return b.String(), nil
}

// RenderQRASCII renders data as a pure-ASCII QR code with a 2-module quiet zone.
func RenderQRASCII(data string) (string, error) {
	mod, err := EncodeQR(data)
	if err != nil {
		return "", err
	}
	const quiet = 2
	n := len(mod)
	total := n + 2*quiet
	var b strings.Builder
	for r := 0; r < total; r++ {
		for c := 0; c < total; c++ {
			mr, mc := r-quiet, c-quiet
			if mr >= 0 && mr < n && mc >= 0 && mc < n && mod[mr][mc] {
				b.WriteString("##")
			} else {
				b.WriteString("  ")
			}
		}
		b.WriteByte('\n')
	}
	return b.String(), nil
}
