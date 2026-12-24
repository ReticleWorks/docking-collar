// Package nfc normalizes filenames and folds case with Unicode data
// generated from CPython. See THIRD_PARTY_NOTICES.md in the repository root.
package nfc

import (
	"sort"
	"strings"
	"unicode/utf8"
)

type cccRange struct {
	lo, hi rune
	class  uint8
}

const (
	sBase, lBase, vBase, tBase = 0xAC00, 0x1100, 0x1161, 0x11A7
	lCount, vCount, tCount     = 19, 21, 28
	nCount                     = vCount * tCount
	sCount                     = lCount * nCount
)

func combiningClass(r rune) uint8 {
	if r < 0x300 {
		return 0
	}
	i := sort.Search(len(combiningClasses), func(i int) bool { return combiningClasses[i].hi >= r })
	if i < len(combiningClasses) && combiningClasses[i].lo <= r {
		return combiningClasses[i].class
	}
	return 0
}

func isASCII(s string) bool {
	for i := 0; i < len(s); i++ {
		if s[i] >= utf8.RuneSelf {
			return false
		}
	}
	return true
}

// String returns s in Unicode Normalization Form C. Invalid UTF-8 bytes are
// kept as U+FFFD, as range does; callers validate UTF-8 first.
func String(s string) string {
	if isASCII(s) {
		return s
	}
	rs := make([]rune, 0, len(s)+4)
	for _, r := range s {
		rs = appendDecomposed(rs, r)
	}
	reorder(rs)
	return string(compose(rs))
}

func appendDecomposed(rs []rune, r rune) []rune {
	if r >= sBase && r < sBase+sCount {
		i := r - sBase
		rs = append(rs, lBase+i/nCount, vBase+(i%nCount)/tCount)
		if t := i % tCount; t != 0 {
			rs = append(rs, tBase+t)
		}
		return rs
	}
	if d, ok := decompositions[r]; ok {
		for _, x := range d {
			rs = append(rs, x)
		}
		return rs
	}
	return append(rs, r)
}

// reorder is canonical ordering: each run of non-starters is stably sorted by combining class.
func reorder(rs []rune) {
	for i := 0; i < len(rs); {
		if combiningClass(rs[i]) == 0 {
			i++
			continue
		}
		j := i
		for j < len(rs) && combiningClass(rs[j]) != 0 {
			j++
		}
		sortRun(rs[i:j])
		i = j
	}
}

// maxInsertionRun is the longest run of non-starters sorted by insertion;
// longer runs (only an adversarial name has them) use the counting sort, so a
// name made of thousands of combining marks costs O(n), not O(n²).
const maxInsertionRun = 8

// sortRun stably sorts one run of non-starters by combining class.
func sortRun(run []rune) {
	if len(run) <= maxInsertionRun {
		for a := 1; a < len(run); a++ {
			r, c := run[a], combiningClass(run[a])
			b := a
			for b > 0 && combiningClass(run[b-1]) > c {
				run[b] = run[b-1]
				b--
			}
			run[b] = r
		}
		return
	}
	// Combining classes are 1..254 here (a run holds no starters): 255 buckets,
	// each emptied in input order, which keeps the sort stable.
	var next [256]int
	classes := make([]uint8, len(run))
	for i, r := range run {
		classes[i] = combiningClass(r)
		next[classes[i]]++
	}
	sum := 0
	for c := range next {
		next[c], sum = sum, sum+next[c]
	}
	sorted := make([]rune, len(run))
	for i, r := range run {
		sorted[next[classes[i]]] = r
		next[classes[i]]++
	}
	copy(run, sorted)
}

func composePair(a, b rune) (rune, bool) {
	if l, v := a-lBase, b-vBase; l >= 0 && l < lCount && v >= 0 && v < vCount {
		return sBase + (l*vCount+v)*tCount, true
	}
	if t := b - tBase; a >= sBase && a < sBase+sCount && (a-sBase)%tCount == 0 && t > 0 && t < tCount {
		return a + t, true
	}
	c, ok := compositions[[2]rune{a, b}]
	return c, ok
}

// compose is UAX #15's canonical composition over decomposed, canonically ordered text.
func compose(rs []rune) []rune {
	if len(rs) == 0 {
		return rs
	}
	starterPos, starter := 0, rs[0]
	last := combiningClass(starter)
	if last != 0 {
		last = 255 // a leading non-starter composes with nothing
	}
	out := 1
	for _, r := range rs[1:] {
		class := combiningClass(r)
		if c, ok := composePair(starter, r); ok && (last < class || last == 0) {
			rs[starterPos], starter = c, c
			continue
		}
		if class == 0 {
			starterPos, starter = out, r
		}
		last = class
		rs[out] = r
		out++
	}
	return rs[:out]
}

// Fold is Python's str.casefold: full Unicode case folding, character by character.
func Fold(s string) string {
	var b strings.Builder
	changed := false
	for i, r := range s {
		f, ok := foldings[r]
		if !ok {
			if changed {
				b.WriteRune(r)
			}
			continue
		}
		if !changed {
			b.Grow(len(s) + 4)
			b.WriteString(s[:i])
			changed = true
		}
		b.WriteString(f)
	}
	if !changed {
		return s
	}
	return b.String()
}

// Key is the comparison key of an upload name: NFC, then case-folded
// (Python: unicodedata.normalize("NFC", name).casefold()).
func Key(name string) string { return Fold(String(name)) }
