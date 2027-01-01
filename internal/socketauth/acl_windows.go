//go:build windows

package socketauth

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"syscall"
	"unsafe"
)

const (
	seFileObject            = 1
	daclSecurityInformation = 0x00000004
	inheritedAceFlag        = 0x10
	accessAllowedAceType    = 0
)

var (
	modAdvapi32                                              = syscall.NewLazyDLL("advapi32.dll")
	procGetNamedSecurityInfoW                                = modAdvapi32.NewProc("GetNamedSecurityInfoW")
	procGetAce                                               = modAdvapi32.NewProc("GetAce")
	procConvertStringSecurityDescriptorToSecurityDescriptorW = modAdvapi32.NewProc("ConvertStringSecurityDescriptorToSecurityDescriptorW")
	modKernel32                                              = syscall.NewLazyDLL("kernel32.dll")
	procCreateMutexW                                         = modKernel32.NewProc("CreateMutexW")
	procReleaseMutex                                         = modKernel32.NewProc("ReleaseMutex")
)

// winACL mirrors the fixed header of a Windows ACL structure.
type winACL struct {
	revision byte
	sbz1     byte
	aclSize  uint16
	aceCount uint16
	sbz2     uint16
}

// winACEHeader mirrors ACE_HEADER.
type winACEHeader struct {
	aceType  byte
	aceFlags byte
	aceSize  uint16
}

// winAccessAllowedACE mirrors the fixed part of ACCESS_ALLOWED_ACE. The SID
// starts at sidStart.
type winAccessAllowedACE struct {
	header   winACEHeader
	mask     uint32
	sidStart uint32
}

func currentProcessUserSID() (string, error) {
	tok, err := syscall.OpenCurrentProcessToken()
	if err != nil {
		return "", err
	}
	defer tok.Close()
	user, err := tok.GetTokenUser()
	if err != nil {
		return "", err
	}
	if user == nil || user.User.Sid == nil {
		return "", errors.New("empty current user SID")
	}
	sid, err := user.User.Sid.String()
	if err != nil {
		return "", err
	}
	if sid == "" {
		return "", errors.New("empty current user SID")
	}
	return sid, nil
}

func findICACLS() (string, error) {
	if root := os.Getenv("SystemRoot"); root != "" {
		p := filepath.Join(root, "System32", "icacls.exe")
		if info, err := os.Stat(p); err == nil && !info.IsDir() {
			return p, nil
		}
	}
	p, err := exec.LookPath("icacls")
	if err != nil {
		return "", errors.New("icacls not found")
	}
	return p, nil
}

// restrictACL replaces the object's inherited and explicit grants with a
// single protected full-control ACE for the current process user SID.
func restrictACL(path string, dir bool) error {
	sid, err := currentProcessUserSID()
	if err != nil {
		return fmt.Errorf("reading current user SID: %w", err)
	}
	tool, err := findICACLS()
	if err != nil {
		return err
	}
	grant := "*" + sid + ":F"
	if dir {
		grant = "*" + sid + ":(OI)(CI)F"
	}
	cmd := exec.Command(tool, path, "/inheritance:r", "/grant:r", grant)
	out, err := cmd.CombinedOutput()
	if err != nil {
		detail := strings.TrimSpace(string(out))
		if detail != "" {
			return fmt.Errorf("icacls failed: %w: %s", err, detail)
		}
		return fmt.Errorf("icacls failed: %w", err)
	}
	return nil
}

// verifyOwnerOnlyDACL fails closed unless path has a DACL with exactly one
// non-inherited access-allowed ACE for the current process user SID.
func verifyOwnerOnlyDACL(path string) error {
	wantSID, err := currentProcessUserSID()
	if err != nil {
		return fmt.Errorf("reading current user SID: %w", err)
	}
	pathPtr, err := syscall.UTF16PtrFromString(path)
	if err != nil {
		return err
	}
	var dacl *winACL
	var sd uintptr
	r1, _, _ := procGetNamedSecurityInfoW.Call(
		uintptr(unsafe.Pointer(pathPtr)),
		seFileObject,
		daclSecurityInformation,
		0,
		0,
		uintptr(unsafe.Pointer(&dacl)),
		0,
		uintptr(unsafe.Pointer(&sd)),
	)
	if r1 != 0 {
		return fmt.Errorf("GetNamedSecurityInfoW: %w", syscall.Errno(r1))
	}
	if sd != 0 {
		defer syscall.LocalFree(syscall.Handle(sd))
	}
	if dacl == nil {
		return errors.New("DACL is null")
	}
	if dacl.aceCount != 1 {
		return fmt.Errorf("DACL has %d ACEs, want 1", dacl.aceCount)
	}
	var ace *winAccessAllowedACE
	r1, _, _ = procGetAce.Call(uintptr(unsafe.Pointer(dacl)), 0, uintptr(unsafe.Pointer(&ace)))
	if r1 == 0 {
		return errors.New("GetAce failed")
	}
	if ace == nil {
		return errors.New("GetAce returned nil ACE")
	}
	if ace.header.aceType != accessAllowedAceType {
		return fmt.Errorf("ACE type %d is not access-allowed", ace.header.aceType)
	}
	if ace.header.aceFlags&inheritedAceFlag != 0 {
		return errors.New("DACL contains an inherited ACE")
	}
	aceSID := (*syscall.SID)(unsafe.Pointer(&ace.sidStart))
	gotSID, err := aceSID.String()
	if err != nil {
		return fmt.Errorf("reading ACE SID: %w", err)
	}
	if gotSID != wantSID {
		return fmt.Errorf("DACL grants %s, want current user %s", gotSID, wantSID)
	}
	return nil
}

func secureTokenFile(path string) error {
	if err := restrictACL(path, false); err != nil {
		return err
	}
	return verifyOwnerOnlyDACL(path)
}

func verifyTokenFile(path string) error {
	return verifyOwnerOnlyDACL(path)
}

func verifyPrivateDir(dir string) error {
	return verifyOwnerOnlyDACL(dir)
}

func securePrivateDir(dir string) error {
	if err := restrictACL(dir, true); err != nil {
		return err
	}
	return verifyOwnerOnlyDACL(dir)
}

// withOwnerOnlySecurityAttributes builds a self-relative security descriptor
// with a protected DACL containing exactly one full-control ACE for the
// current process user SID and calls fn with SECURITY_ATTRIBUTES referencing
// it. Creation calls using these attributes apply the restrictive DACL as the
// object is created, before another user can open a handle to it.
func withOwnerOnlySecurityAttributes(dir bool, fn func(*syscall.SecurityAttributes) error) error {
	sid, err := currentProcessUserSID()
	if err != nil {
		return fmt.Errorf("reading current user SID: %w", err)
	}
	sddl := "D:P(A;;FA;;;" + sid + ")"
	if dir {
		sddl = "D:P(A;OICI;FA;;;" + sid + ")"
	}
	sddlPtr, err := syscall.UTF16PtrFromString(sddl)
	if err != nil {
		return err
	}
	var sd uintptr
	r1, _, callErr := procConvertStringSecurityDescriptorToSecurityDescriptorW.Call(
		uintptr(unsafe.Pointer(sddlPtr)),
		1, // SDDL_REVISION_1
		uintptr(unsafe.Pointer(&sd)),
		0,
	)
	runtime.KeepAlive(sddlPtr)
	if r1 == 0 {
		if callErr != nil {
			return fmt.Errorf("ConvertStringSecurityDescriptorToSecurityDescriptorW: %w", callErr)
		}
		return errors.New("ConvertStringSecurityDescriptorToSecurityDescriptorW failed")
	}
	if sd == 0 {
		return errors.New("ConvertStringSecurityDescriptorToSecurityDescriptorW returned a null descriptor")
	}
	defer syscall.LocalFree(syscall.Handle(sd))
	sa := syscall.SecurityAttributes{
		Length:             uint32(unsafe.Sizeof(syscall.SecurityAttributes{})),
		SecurityDescriptor: sd,
	}
	return fn(&sa)
}

func newPrivateTempSuffix() (string, error) {
	var b [4]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "", err
	}
	return hex.EncodeToString(b[:]), nil
}

func applyTempPattern(pattern, suffix string) string {
	if i := strings.LastIndex(pattern, "*"); i >= 0 {
		return pattern[:i] + suffix + pattern[i+1:]
	}
	return pattern + suffix
}

// createPrivateTempFile creates a uniquely named file with its protected
// owner-only DACL applied in the creation call and verified before returning.
func createPrivateTempFile(dir, pattern string) (*os.File, error) {
	for attempt := 0; attempt < 10000; attempt++ {
		suffix, err := newPrivateTempSuffix()
		if err != nil {
			return nil, fmt.Errorf("generating temporary file name: %w", err)
		}
		name := filepath.Join(dir, applyTempPattern(pattern, suffix))
		namePtr, err := syscall.UTF16PtrFromString(name)
		if err != nil {
			return nil, err
		}
		var h syscall.Handle
		err = withOwnerOnlySecurityAttributes(false, func(sa *syscall.SecurityAttributes) error {
			var createErr error
			h, createErr = syscall.CreateFile(
				namePtr,
				syscall.GENERIC_READ|syscall.GENERIC_WRITE,
				syscall.FILE_SHARE_READ|syscall.FILE_SHARE_WRITE|syscall.FILE_SHARE_DELETE,
				sa,
				syscall.CREATE_NEW,
				syscall.FILE_ATTRIBUTE_NORMAL,
				0,
			)
			return createErr
		})
		if err != nil {
			if errors.Is(err, syscall.ERROR_FILE_EXISTS) || errors.Is(err, syscall.ERROR_ALREADY_EXISTS) {
				continue
			}
			return nil, err
		}
		f := os.NewFile(uintptr(h), name)
		if f == nil {
			_ = syscall.CloseHandle(h)
			_ = os.Remove(name)
			return nil, errors.New("wrapping token temp file handle")
		}
		if err := verifyOwnerOnlyDACL(name); err != nil {
			_ = f.Close()
			_ = os.Remove(name)
			return nil, fmt.Errorf("verifying private file DACL: %w", err)
		}
		return f, nil
	}
	return nil, errors.New("creating private temporary file: too many name collisions")
}

// mkdirTempPrivate creates a uniquely named directory with its protected
// owner-only DACL applied in the creation call and verified before returning.
func mkdirTempPrivate(base, pattern string) (string, error) {
	if base == "" {
		base = os.TempDir()
	}
	for attempt := 0; attempt < 10000; attempt++ {
		suffix, err := newPrivateTempSuffix()
		if err != nil {
			return "", fmt.Errorf("generating temporary directory name: %w", err)
		}
		dir := filepath.Join(base, applyTempPattern(pattern, suffix))
		dirPtr, err := syscall.UTF16PtrFromString(dir)
		if err != nil {
			return "", err
		}
		err = withOwnerOnlySecurityAttributes(true, func(sa *syscall.SecurityAttributes) error {
			return syscall.CreateDirectory(dirPtr, sa)
		})
		if err != nil {
			if errors.Is(err, syscall.ERROR_ALREADY_EXISTS) || errors.Is(err, syscall.ERROR_FILE_EXISTS) {
				continue
			}
			return "", err
		}
		if err := verifyOwnerOnlyDACL(dir); err != nil {
			_ = os.Remove(dir)
			return "", fmt.Errorf("verifying private directory DACL: %w", err)
		}
		return dir, nil
	}
	return "", errors.New("creating private temporary directory: too many name collisions")
}

// lockTokenPath serializes token replacement and cleanup across processes with
// a named Windows mutex derived from the cleaned absolute token path. The
// calling goroutine is locked to its OS thread for the lifetime of the mutex
// because Windows mutexes are owned by threads.
func lockTokenPath(path string) (func(), error) {
	abs, err := filepath.Abs(path)
	if err != nil {
		return nil, err
	}
	key := strings.ToLower(filepath.Clean(abs))
	sum := sha256.Sum256([]byte(key))
	name := `Global\agentstatus-token-` + hex.EncodeToString(sum[:16])
	namePtr, err := syscall.UTF16PtrFromString(name)
	if err != nil {
		return nil, err
	}
	runtime.LockOSThread()
	h, _, createErr := procCreateMutexW.Call(0, 0, uintptr(unsafe.Pointer(namePtr)))
	if h == 0 {
		runtime.UnlockOSThread()
		return nil, fmt.Errorf("CreateMutexW: %w", createErr)
	}
	handle := syscall.Handle(h)
	event, err := syscall.WaitForSingleObject(handle, syscall.INFINITE)
	if err != nil {
		_ = syscall.CloseHandle(handle)
		runtime.UnlockOSThread()
		return nil, fmt.Errorf("WaitForSingleObject: %w", err)
	}
	if event != syscall.WAIT_OBJECT_0 && event != syscall.WAIT_ABANDONED {
		_ = syscall.CloseHandle(handle)
		runtime.UnlockOSThread()
		return nil, fmt.Errorf("WaitForSingleObject returned %#x", event)
	}
	return func() {
		_, _, _ = procReleaseMutex.Call(h)
		_ = syscall.CloseHandle(handle)
		runtime.UnlockOSThread()
	}, nil
}
