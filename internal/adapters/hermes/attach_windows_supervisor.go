package hermes

import (
	"errors"
	"fmt"
	"strings"
)

// errWindowsOtherUser marks a process that is confirmed to belong to another
// user, so discovery can exclude it without treating the candidate as
// unresolved. Any other ownership-check error is indeterminate.
var errWindowsOtherUser = errors.New("process belongs to another user")

// errWindowsSystemProcess marks a process confirmed to be a Windows system
// process or service account (for example System PID 4, a session 0 service
// process, or a process owned by SYSTEM, LOCAL SERVICE or NETWORK SERVICE).
// Such a process cannot be a harness in an interactive user session, so
// discovery excludes it as a confirmed exclusion rather than an unreadable
// candidate. Any other error is indeterminate.
var errWindowsSystemProcess = errors.New("process cannot be a harness in a user session")

// windowsUnknownSessionID is returned by the non-Windows ProcessSession stub
// so injected test seams are not filtered by session id.
const windowsUnknownSessionID = ^uint32(0)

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
	// Nil defaults to a same-user SID check on Windows. A wrapped
	// errWindowsOtherUser confirms a different owner and excludes the
	// candidate; a wrapped errWindowsSystemProcess confirms a system account
	// and excludes it as well. Any other error leaves ownership indeterminate.
	CheckUser func(pid int) error
	// ProcessSession returns the Windows session id for pid. Nil uses
	// ProcessIdToSessionId on Windows. A process in session 0 is a confirmed
	// system exclusion; an error leaves the session indeterminate. Tests can
	// inject it on any platform.
	ProcessSession func(pid int) (uint32, error)
	// ListProcesses returns the candidate pids to inspect for supervisor-only
	// discovery. Nil uses CreateToolhelp32Snapshot on Windows. Tests inject it
	// on any platform.
	ListProcesses func() ([]int, error)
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

func windowsConfirmedOtherUser(err error) bool {
	return errors.Is(err, errWindowsOtherUser)
}

func windowsConfirmedSystemProcess(err error) bool {
	return errors.Is(err, errWindowsSystemProcess)
}

func windowsConfirmedExclusion(err error) bool {
	return windowsConfirmedOtherUser(err) || windowsConfirmedSystemProcess(err)
}

// ResolveHarnessPID scans running processes for exactly one process whose
// image matches --harness-image and whose owner is the current user. Zero or
// multiple matches fail closed because there is no unique supervisor
// identity. Ownership or image lookup failures leave a possible candidate
// unresolved; any unresolved candidate that could still match fails closed so
// discovery never binds on partial process information.
func (r *WindowsSupervisorReader) ResolveHarnessPID(string) (int, error) {
	glob := strings.TrimSpace(r.ImageGlob)
	if glob == "" {
		return 0, errors.New("windows supervisor discovery requires --harness-image")
	}
	listFn := r.ListProcesses
	if listFn == nil {
		listFn = windowsListProcessPIDs
	}
	pids, err := listFn()
	if err != nil {
		return 0, err
	}
	imageFn := r.ProcessImage
	if imageFn == nil {
		imageFn = windowsProcessImage
	}
	userCheck := r.CheckUser
	if userCheck == nil {
		userCheck = windowsProcessUserCheck
	}
	sessionFn := r.ProcessSession
	if sessionFn == nil {
		sessionFn = windowsProcessSessionID
	}
	var matches []int
	var unresolved []int
	for _, pid := range pids {
		if pid <= 0 || pid == 4 {
			// PID 0 is the idle process and PID 4 is the System process; neither
			// can be a harness in a user session.
			continue
		}
		sessionKnown := true
		if sessionFn != nil {
			session, err := sessionFn(pid)
			if err != nil {
				if windowsConfirmedExclusion(err) {
					continue
				}
				sessionKnown = false
			} else if session == 0 {
				// Session 0 hosts services and system processes, never an
				// interactive harness. Exclude it before touching an owner or
				// image that protected processes may deny.
				continue
			}
		}
		ownerKnown := true
		if userCheck != nil {
			if err := userCheck(pid); err != nil {
				if windowsConfirmedExclusion(err) {
					continue
				}
				ownerKnown = false
			}
		}
		image, err := imageFn(pid)
		imageKnown := err == nil && strings.TrimSpace(image) != ""
		if !imageKnown {
			unresolved = append(unresolved, pid)
			continue
		}
		if !windowsGlobMatch(glob, image) {
			// The readable image confirms this process is not the harness,
			// regardless of whether its owner or session could be determined.
			continue
		}
		if !ownerKnown || !sessionKnown {
			// The image matches, but the owner or session is unknown: this
			// may be the same-user harness and cannot be excluded safely.
			unresolved = append(unresolved, pid)
			continue
		}
		matches = append(matches, pid)
	}
	if len(unresolved) > 0 {
		if len(matches) > 0 {
			return 0, fmt.Errorf("windows supervisor discovery is ambiguous: %d matching processes and %d unresolved candidate(s)", len(matches), len(unresolved))
		}
		return 0, fmt.Errorf("windows supervisor discovery has %d unresolved candidate process(es)", len(unresolved))
	}
	if len(matches) == 0 {
		return 0, errors.New("windows supervisor discovery found no matching process")
	}
	if len(matches) > 1 {
		return 0, fmt.Errorf("windows supervisor discovery is ambiguous: %d matching processes", len(matches))
	}
	return matches[0], nil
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
