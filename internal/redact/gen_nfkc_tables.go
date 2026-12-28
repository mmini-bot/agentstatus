//go:build ignore

// gen_nfkc_tables generates nfkc_tables.go from Unicode 15.0 UCD files.
//
// Usage:
//
//	go run gen_nfkc_tables.go -unicode-data UnicodeData.txt \
//	    -composition-exclusions CompositionExclusions.txt -out nfkc_tables.go
//
// Source data provenance: Unicode Character Database 15.0.0
// (https://www.unicode.org/Public/15.0.0/ucd/), specifically UnicodeData.txt
// and CompositionExclusions.txt. Standard library only; no network access is
// required when local copies of the UCD files are supplied.
package main

import (
	"bufio"
	"flag"
	"fmt"
	"os"
	"sort"
	"strconv"
	"strings"
)

type ucdEntry struct {
	cp     rune
	cc     uint8
	decomp []rune
	canon  bool
}

func main() {
	unicodePath := flag.String("unicode-data", "UnicodeData.txt", "path to UnicodeData.txt")
	exclPath := flag.String("composition-exclusions", "CompositionExclusions.txt", "path to CompositionExclusions.txt")
	outPath := flag.String("out", "nfkc_tables.go", "output Go file")
	flag.Parse()

	entries, err := readUnicodeData(*unicodePath)
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	excl := map[rune]bool{}
	if err := readExclusions(*exclPath, excl); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}

	var nfkdKeys []rune
	for cp, e := range entries {
		if len(e.decomp) > 0 && !(cp >= 0xAC00 && cp <= 0xD7A3) {
			nfkdKeys = append(nfkdKeys, cp)
		}
	}
	sort.Slice(nfkdKeys, func(i, j int) bool { return nfkdKeys[i] < nfkdKeys[j] })

	var ccKeys []rune
	for cp, e := range entries {
		if e.cc != 0 {
			ccKeys = append(ccKeys, cp)
		}
	}
	sort.Slice(ccKeys, func(i, j int) bool { return ccKeys[i] < ccKeys[j] })

	type pair struct{ a, b, c rune }
	var pairs []pair
	for cp, e := range entries {
		if !e.canon || len(e.decomp) != 2 || excl[cp] {
			continue
		}
		a, b := e.decomp[0], e.decomp[1]
		if entries[a].cc != 0 || entries[b].cc == 0 {
			continue
		}
		pairs = append(pairs, pair{a, b, cp})
	}
	sort.Slice(pairs, func(i, j int) bool {
		if pairs[i].a != pairs[j].a {
			return pairs[i].a < pairs[j].a
		}
		return pairs[i].b < pairs[j].b
	})

	var b strings.Builder
	b.WriteString("// Code generated from Unicode 15.0 character data; DO NOT EDIT.\n")
	b.WriteString("// Source: Unicode Character Database 15.0.0 UnicodeData.txt and\n")
	b.WriteString("// CompositionExclusions.txt. Generator: gen_nfkc_tables.go.\n\n")
	b.WriteString("package redact\n\n")
	b.WriteString("// nfkdMap maps code points whose compatibility decomposition differs\n")
	b.WriteString("// from the code point itself. Hangul syllables are decomposed\n")
	b.WriteString("// algorithmically in decomposeRunes.\n")
	b.WriteString("var nfkdMap = map[rune]string{\n")
	for _, cp := range nfkdKeys {
		fmt.Fprintf(&b, "\t%#04x: %q,\n", cp, string(entries[cp].decomp))
	}
	b.WriteString("}\n\n")
	b.WriteString("// combiningClass maps code points that have a non-zero canonical\n")
	b.WriteString("// combining class.\n")
	b.WriteString("var combiningClass = map[rune]uint8{\n")
	for _, cp := range ccKeys {
		fmt.Fprintf(&b, "\t%#04x: %d,\n", cp, entries[cp].cc)
	}
	b.WriteString("}\n\n")
	b.WriteString("// composePairs maps canonical base+mark pairs to their composed code point.\n")
	b.WriteString("var composePairs = map[[2]rune]rune{\n")
	for _, p := range pairs {
		fmt.Fprintf(&b, "\t{%#04x, %#04x}: %#04x,\n", p.a, p.b, p.c)
	}
	b.WriteString("}\n")
	if err := os.WriteFile(*outPath, []byte(b.String()), 0o644); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}

func readUnicodeData(path string) (map[rune]ucdEntry, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	out := map[rune]ucdEntry{}
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		fields := strings.Split(sc.Text(), ";")
		if len(fields) < 6 {
			continue
		}
		cp64, err := strconv.ParseInt(fields[0], 16, 32)
		if err != nil {
			continue
		}
		cp := rune(cp64)
		cc64, _ := strconv.ParseUint(fields[3], 10, 8)
		e := ucdEntry{cp: cp, cc: uint8(cc64)}
		raw := strings.TrimSpace(fields[5])
		if raw != "" {
			canonical := !strings.HasPrefix(raw, "<")
			if !canonical {
				if idx := strings.IndexByte(raw, '>'); idx >= 0 {
					raw = strings.TrimSpace(raw[idx+1:])
				}
			}
			e.canon = canonical
			for _, part := range strings.Fields(raw) {
				v, err := strconv.ParseInt(part, 16, 32)
				if err == nil {
					e.decomp = append(e.decomp, rune(v))
				}
			}
		}
		out[cp] = e
	}
	return out, sc.Err()
}

func readExclusions(path string, out map[rune]bool) error {
	f, err := os.Open(path)
	if err != nil {
		return err
	}
	defer f.Close()
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		if idx := strings.IndexByte(line, '#'); idx >= 0 {
			line = strings.TrimSpace(line[:idx])
		}
		fields := strings.Fields(line)
		if len(fields) == 0 {
			continue
		}
		v, err := strconv.ParseInt(fields[0], 16, 32)
		if err != nil {
			continue
		}
		out[rune(v)] = true
	}
	return sc.Err()
}
