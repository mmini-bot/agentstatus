package redact

import (
	"strings"
	"testing"
)

func TestNFKCConformance(t *testing.T) {
	cases := []struct {
		name string
		in   string
		want string
	}{
		{"hangul compose", "\u1100\u1161", "\uac00"},
		{"hangul syllable", "\uac00", "\uac00"},
		{"combining reorder", "q\u0307\u0323", "q\u0323\u0307"},
		{"combining compose", "a\u0323\u0301", "\u1ea1\u0301"},
		{"ligature", "\ufb01", "fi"},
		{"angstrom sign", "\u212b", "\u00c5"},
		{"fullwidth", "\uff21\uff11", "A1"},
		{"enclosed digit", "\u2460", "1"},
	}
	for _, tc := range cases {
		got := NFKC(tc.in)
		if got != tc.want {
			t.Errorf("%s: NFKC(%q) = %q, want %q", tc.name, tc.in, got, tc.want)
		}
		if again := NFKC(got); again != got {
			t.Errorf("%s: NFKC not idempotent: %q -> %q", tc.name, got, again)
		}
	}
}

func BenchmarkNFKCAdversarialCombiningMarks(b *testing.B) {
	// A single starter followed by descending combining classes forces the
	// worst ordering case for an insertion sort while remaining valid input.
	var sb strings.Builder
	sb.Grow(1 + 2048*4)
	sb.WriteRune('q')
	for i := 0; i < 1024; i++ {
		sb.WriteRune(0x0301) // combining class 230
	}
	for i := 0; i < 1024; i++ {
		sb.WriteRune(0x0323) // combining class 220
	}
	input := sb.String()
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if got := NFKC(input); len(got) == 0 {
			b.Fatal("empty NFKC result")
		}
	}
}
