package hermes

import (
	"errors"
	"strings"
)

// WindowsSupervisorReader corroborates a candidate harness pid against an
// expected Windows executable image glob (case-insensitive). The optional
// function fields make the Windows-only pieces injectable in tests on every
// platform.
type WindowsSupervisorReader struct {
	// ImageGlob is the configured --harness-image pattern.
	ImageGlob string
	// ProcessImage returns the full image path for pid. Nil uses
	// QueryFullProcessImageNameW on Windows.
	ProcessImage func(pid int) (string, error)
	// CheckUser optionally verifies that pid belongs to the current user.
	// Nil defaults to a same-user SID check on Windows.
	CheckUser func(pid int) error
}

func (r *WindowsSupervisorReader) Corroborate(pid int, harnessRef string) (bool, error) {
	if pid <= 0 {
		return false, errors.New("invalid harness pid")
	}
	glob := strings.TrimSpace(r.ImageGlob)
	if glob == "" {
		return false, errors.New("windows corroboration requires --harness-image")
	}
	imageFn := r.ProcessImage
	if imageFn == nil {
		imageFn = windowsProcessImage
	}
	image, err := imageFn(pid)
	if err != nil {
		return false, err
	}
	if strings.TrimSpace(image) == "" {
		return false, errors.New("empty process image path")
	}
	userCheck := r.CheckUser
	if userCheck == nil {
		userCheck = windowsProcessUserCheck
	}
	if userCheck != nil {
		if err := userCheck(pid); err != nil {
			return false, err
		}
	}
	return windowsGlobMatch(glob, image), nil
}

// windowsGlobMatch matches a Windows image path against a case-insensitive
// glob supporting '*' (any sequence) and '?' (any single character).
func windowsGlobMatch(pattern, name string) bool {
	p := []rune(strings.ToLower(pattern))
	n := []rune(strings.ToLower(name))
	prev := make([]bool, len(n)+1)
	cur := make([]bool, len(n)+1)
	prev[0] = true
	for i := 0; i < len(p); i++ {
		for j := range cur {
			cur[j] = false
		}
		switch p[i] {
		case '*':
			cur[0] = prev[0]
			for j := 1; j <= len(n); j++ {
				cur[j] = prev[j] || cur[j-1]
			}
		case '?':
			for j := 1; j <= len(n); j++ {
				cur[j] = prev[j-1]
			}
		default:
			for j := 1; j <= len(n); j++ {
				cur[j] = prev[j-1] && p[i] == n[j-1]
			}
		}
		prev, cur = cur, prev
	}
	return prev[len(n)]
}
