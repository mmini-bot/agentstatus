package hermes

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"time"

	"github.com/mmini-bot/agentstatus/internal/socketauth"
)

const (
	// AttachRecordVersion is the discovery record and shim-hello schema version.
	AttachRecordVersion = 1
	// AttachServiceName is the per-user state/runtime directory name.
	AttachServiceName = "agentstatus"
)

// ObserverRecord is the discovery record published at
// <state>/agents/<agent-id>/observer.json.
type ObserverRecord struct {
	V                  int     `json:"v"`
	AgentID            string  `json:"agent_id"`
	Transport          string  `json:"transport"`
	Address            string  `json:"address"`
	TokenFile          *string `json:"token_file"`
	ObserverInstance   string  `json:"observer_instance"`
	ObserverPID        int     `json:"observer_pid"`
	ObserverStartToken string  `json:"observer_start_token"`
	WrittenAt          string  `json:"written_at"`
}

// PersistedIdentity is the last verified harness identity recorded in the
// owner-only observer state file.
type PersistedIdentity struct {
	PID        int    `json:"pid"`
	StartToken string `json:"start_token"`
	// StartedAt is the wall-clock start time already reported to the endpoint
	// for this identity in hello.agent_started_at (UTC RFC3339 seconds). It is
	// persisted so an observer restart rebinding the same PID and start token
	// sends the same timestamp instead of a new bind time.
	StartedAt string `json:"started_at,omitempty"`
}

// ObserverStateFile is stored at <state>/agents/<agent-id>/observer-state.json.
type ObserverStateFile struct {
	ObserverID   string             `json:"observer_id"`
	Generation   int64              `json:"generation"`
	LastIdentity *PersistedIdentity `json:"last_identity,omitempty"`
	// AcceptedDescendant is the pid and start token of the single descendant
	// shim accepted for the persisted supervisor-bound wrapper identity. It is
	// restored only together with a rebind of that same last identity and is
	// cleared when the binding exits or is replaced.
	AcceptedDescendant *PersistedIdentity `json:"accepted_descendant,omitempty"`
}

// DefaultAttachStateDir returns the platform default state root for observers.
func DefaultAttachStateDir() string {
	if runtime.GOOS == "windows" {
		if local := strings.TrimSpace(os.Getenv("LOCALAPPDATA")); local != "" {
			return filepath.Join(local, AttachServiceName)
		}
	}
	if home, err := os.UserHomeDir(); err == nil && home != "" {
		switch runtime.GOOS {
		case "darwin":
			return filepath.Join(home, "Library", "Application Support", AttachServiceName)
		default:
			if xdg := strings.TrimSpace(os.Getenv("XDG_STATE_HOME")); xdg != "" {
				return filepath.Join(xdg, AttachServiceName)
			}
			return filepath.Join(home, ".local", "state", AttachServiceName)
		}
	}
	if runtime.GOOS == "windows" {
		if home, err := os.UserHomeDir(); err == nil && home != "" {
			return filepath.Join(home, "AppData", "Local", AttachServiceName)
		}
		return filepath.Join(os.TempDir(), AttachServiceName+"-state")
	}
	if xdg := strings.TrimSpace(os.Getenv("XDG_STATE_HOME")); xdg != "" {
		return filepath.Join(xdg, AttachServiceName)
	}
	return filepath.Join(os.TempDir(), AttachServiceName+"-state-"+strconv.Itoa(os.Getuid()))
}

// DefaultAttachRuntimeDir returns the platform default observer runtime
// directory. Unix keeps the short /tmp path required by sun_path; Windows uses
// the per-user LOCALAPPDATA directory because the event listener is loopback
// TCP and needs no short path.
func DefaultAttachRuntimeDir() string {
	if runtime.GOOS == "windows" {
		if local := strings.TrimSpace(os.Getenv("LOCALAPPDATA")); local != "" {
			return filepath.Join(local, AttachServiceName, "runtime")
		}
		if home, err := os.UserHomeDir(); err == nil && home != "" {
			return filepath.Join(home, "AppData", "Local", AttachServiceName, "runtime")
		}
		return filepath.Join(os.TempDir(), AttachServiceName, "runtime")
	}
	return filepath.Join("/tmp", AttachServiceName+"-"+strconv.Itoa(os.Getuid()))
}

func attachAgentDir(stateDir, agentID string) string {
	return filepath.Join(stateDir, "agents", agentID)
}

func attachRecordPath(stateDir, agentID string) string {
	return filepath.Join(attachAgentDir(stateDir, agentID), "observer.json")
}

func attachStatePath(stateDir, agentID string) string {
	return filepath.Join(attachAgentDir(stateDir, agentID), "observer-state.json")
}

func attachLockPath(stateDir, agentID string) string {
	return filepath.Join(attachAgentDir(stateDir, agentID), "observer.lock")
}

func attachConfPath(stateDir, agentID string) string {
	return filepath.Join(attachAgentDir(stateDir, agentID), "observer.conf.json")
}

// ObserverConf is the observer configuration stored next to the discovery
// record at <state>/agents/<agent-id>/observer.conf.json.
type ObserverConf struct {
	V               int    `json:"v"`
	AgentID         string `json:"agent_id"`
	ServiceName     string `json:"service_name,omitempty"`
	AdapterSocket   string `json:"adapter_socket,omitempty"`
	RuntimeDir      string `json:"runtime_dir,omitempty"`
	StateDir        string `json:"state_dir,omitempty"`
	ShimTokenFile   string `json:"shim_token_file,omitempty"`
	HarnessRef      string `json:"harness_ref,omitempty"`
	HarnessImage    string `json:"harness_image,omitempty"`
	IdentitySource  string `json:"identity_source,omitempty"`
	Corroborate     string `json:"corroborate"`
	SupervisorScope string `json:"supervisor_scope,omitempty"`
}

func writeObserverConf(path string, conf ObserverConf) error {
	if conf.V == 0 {
		conf.V = AttachRecordVersion
	}
	if conf.Corroborate == "" {
		conf.Corroborate = DefaultCorroborateMode
	}
	return writeJSONAtomic(path, conf, 0o600)
}

// ReadObserverConf reads and permission-checks observer.conf.json.
func ReadObserverConf(path string) (ObserverConf, error) {
	var conf ObserverConf
	info, err := os.Lstat(path)
	if err != nil {
		return conf, err
	}
	if info.Mode()&os.ModeSymlink != 0 || !info.Mode().IsRegular() {
		return conf, fmt.Errorf("observer config %s is not a regular file", path)
	}
	if err := checkPrivateFile(path, info); err != nil {
		return conf, err
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return conf, err
	}
	if err := json.Unmarshal(data, &conf); err != nil {
		return conf, fmt.Errorf("observer config %s: %w", path, err)
	}
	if conf.V == 0 {
		// Tolerate configs written without an explicit version field.
		conf.V = AttachRecordVersion
	}
	if conf.V != AttachRecordVersion {
		return conf, fmt.Errorf("observer config %s has unsupported version %d", path, conf.V)
	}
	if conf.Corroborate == "" {
		conf.Corroborate = DefaultCorroborateMode
	}
	if _, err := ParseCorroborateMode(conf.Corroborate); err != nil {
		return conf, fmt.Errorf("observer config %s: %w", path, err)
	}
	return conf, nil
}

// AttachEventSocketPath returns the short per-agent event socket path.
func AttachEventSocketPath(runtimeDir, agentID string) string {
	if strings.TrimSpace(runtimeDir) == "" {
		runtimeDir = DefaultAttachRuntimeDir()
	}
	sum := sha256.Sum256([]byte(agentID))
	name := hex.EncodeToString(sum[:8]) + ".sock"
	return filepath.Join(runtimeDir, name)
}

func randomHexBytes(n int) (string, error) {
	b := make([]byte, n)
	if err := readCryptoRandom(b); err != nil {
		return "", err
	}
	return hex.EncodeToString(b), nil
}

func writeFileAtomic(path string, data []byte, mode os.FileMode) error {
	dir := filepath.Dir(path)
	tmp, err := socketauth.CreatePrivateTempFile(dir, "."+filepath.Base(path)+".tmp-*")
	if err != nil {
		return err
	}
	tmpName := tmp.Name()
	cleanup := func() { _ = os.Remove(tmpName) }
	if err := tmp.Chmod(mode); err != nil {
		_ = tmp.Close()
		cleanup()
		return err
	}
	if _, err := tmp.Write(data); err != nil {
		_ = tmp.Close()
		cleanup()
		return err
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		cleanup()
		return err
	}
	if err := tmp.Close(); err != nil {
		cleanup()
		return err
	}
	if err := os.Rename(tmpName, path); err != nil {
		cleanup()
		return err
	}
	if runtime.GOOS == "windows" {
		if err := socketauth.VerifyPrivateFile(path); err != nil {
			_ = os.Remove(path)
			return fmt.Errorf("verifying private file protection for %s: %w", path, err)
		}
	}
	if d, err := os.Open(dir); err == nil {
		_ = d.Sync()
		_ = d.Close()
	}
	return nil
}

func writeJSONAtomic(path string, v any, mode os.FileMode) error {
	data, err := json.Marshal(v)
	if err != nil {
		return err
	}
	data = append(data, '\n')
	return writeFileAtomic(path, data, mode)
}

func writeObserverRecord(path string, rec ObserverRecord) error {
	if rec.V == 0 {
		rec.V = AttachRecordVersion
	}
	return writeJSONAtomic(path, rec, 0o600)
}

// ReadObserverRecord reads and permission-checks a discovery record.
func ReadObserverRecord(path string) (ObserverRecord, error) {
	var rec ObserverRecord
	info, err := os.Lstat(path)
	if err != nil {
		return rec, err
	}
	if info.Mode()&os.ModeSymlink != 0 || !info.Mode().IsRegular() {
		return rec, fmt.Errorf("discovery record %s is not a regular file", path)
	}
	if err := checkPrivateFile(path, info); err != nil {
		return rec, err
	}
	dirInfo, err := os.Lstat(filepath.Dir(path))
	if err != nil {
		return rec, err
	}
	if dirInfo.Mode()&os.ModeSymlink != 0 || !dirInfo.IsDir() {
		return rec, fmt.Errorf("discovery directory for %s is not a real directory", path)
	}
	if err := checkPrivateDir(filepath.Dir(path), dirInfo); err != nil {
		return rec, err
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return rec, err
	}
	if err := json.Unmarshal(data, &rec); err != nil {
		return rec, fmt.Errorf("discovery record %s: %w", path, err)
	}
	if rec.V != AttachRecordVersion {
		return rec, fmt.Errorf("discovery record %s has unsupported version %d", path, rec.V)
	}
	if rec.AgentID == "" || rec.Address == "" {
		return rec, fmt.Errorf("discovery record %s is incomplete", path)
	}
	switch rec.Transport {
	case "unix":
		if rec.TokenFile != nil {
			return rec, fmt.Errorf("discovery record %s has unexpected token_file", path)
		}
	case "tcp":
		if err := validateAttachTCPAddress(rec.Address); err != nil {
			return rec, fmt.Errorf("discovery record %s: %w", path, err)
		}
		if rec.TokenFile == nil || strings.TrimSpace(*rec.TokenFile) == "" {
			return rec, fmt.Errorf("discovery record %s is missing token_file", path)
		}
	default:
		return rec, fmt.Errorf("discovery record %s has unsupported transport %q", path, rec.Transport)
	}
	return rec, nil
}

func validateAttachTCPAddress(address string) error {
	host, portText, err := net.SplitHostPort(address)
	if err != nil {
		return fmt.Errorf("invalid tcp address %q", address)
	}
	ip := net.ParseIP(host)
	ip4 := ip.To4()
	if ip == nil || ip4 == nil || !ip4.IsLoopback() || host != ip4.String() {
		return fmt.Errorf("tcp address %q is not a numeric IPv4 loopback address", address)
	}
	port, err := strconv.Atoi(portText)
	if err != nil || port <= 0 || port > 65535 {
		return fmt.Errorf("invalid tcp port in %q", address)
	}
	return nil
}

func writeObserverState(path string, st ObserverStateFile) error {
	return writeJSONAtomic(path, st, 0o600)
}

func readObserverState(path string) (ObserverStateFile, error) {
	var st ObserverStateFile
	info, err := os.Lstat(path)
	if err != nil {
		return st, err
	}
	if info.Mode()&os.ModeSymlink != 0 || !info.Mode().IsRegular() {
		return st, fmt.Errorf("observer state %s is not a regular file", path)
	}
	if err := checkPrivateFile(path, info); err != nil {
		return st, err
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return st, err
	}
	if err := json.Unmarshal(data, &st); err != nil {
		return st, fmt.Errorf("observer state %s: %w", path, err)
	}
	if st.ObserverID == "" {
		return st, fmt.Errorf("observer state %s has empty observer_id", path)
	}
	if st.Generation < 0 {
		return st, fmt.Errorf("observer state %s has negative generation", path)
	}
	if st.LastIdentity != nil && st.LastIdentity.StartedAt != "" {
		if _, err := parsePersistedStartedAt(st.LastIdentity.StartedAt); err != nil {
			return st, fmt.Errorf("observer state %s: invalid last_identity.started_at: %w", path, err)
		}
	}
	if st.AcceptedDescendant != nil {
		if st.AcceptedDescendant.PID <= 0 || st.AcceptedDescendant.StartToken == "" {
			return st, fmt.Errorf("observer state %s has an incomplete accepted_descendant", path)
		}
		if st.AcceptedDescendant.StartedAt != "" {
			if _, err := parsePersistedStartedAt(st.AcceptedDescendant.StartedAt); err != nil {
				return st, fmt.Errorf("observer state %s: invalid accepted_descendant.started_at: %w", path, err)
			}
		}
	}
	return st, nil
}

func readShimTokenFile(path string) (string, error) {
	if strings.TrimSpace(path) == "" {
		return "", errors.New("empty shim token file path")
	}
	info, err := os.Lstat(path)
	if err != nil {
		return "", err
	}
	if info.Mode()&os.ModeSymlink != 0 || !info.Mode().IsRegular() {
		return "", fmt.Errorf("shim token file %s is not a regular file", path)
	}
	if err := checkPrivateFile(path, info); err != nil {
		return "", err
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return "", err
	}
	token := strings.TrimSpace(string(data))
	if token == "" {
		return "", fmt.Errorf("shim token file %s is empty", path)
	}
	if !validShimToken(token) {
		return "", fmt.Errorf("shim token file %s must contain a 64-hex-character token", path)
	}
	return token, nil
}

func newObserverRecord(agentID, address, instance, startToken string, now time.Time) ObserverRecord {
	return ObserverRecord{
		V:                  AttachRecordVersion,
		AgentID:            agentID,
		Transport:          "unix",
		Address:            address,
		TokenFile:          nil,
		ObserverInstance:   instance,
		ObserverPID:        os.Getpid(),
		ObserverStartToken: startToken,
		WrittenAt:          now.UTC().Format(time.RFC3339),
	}
}

func newObserverRecordTCP(agentID, address, tokenFile, instance, startToken string, now time.Time) ObserverRecord {
	token := tokenFile
	return ObserverRecord{
		V:                  AttachRecordVersion,
		AgentID:            agentID,
		Transport:          "tcp",
		Address:            address,
		TokenFile:          &token,
		ObserverInstance:   instance,
		ObserverPID:        os.Getpid(),
		ObserverStartToken: startToken,
		WrittenAt:          now.UTC().Format(time.RFC3339),
	}
}
