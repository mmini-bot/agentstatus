package endpoint

import (
	"crypto/sha256"
	"encoding/json"
	"time"

	"github.com/mmini-bot/agentstatus/internal/policy"
)

// Heartbeat band values used only in notification change keys. They are never
// served in the snapshot.
const (
	HeartbeatBandFresh = "fresh"
	HeartbeatBandStale = "stale"
	HeartbeatBandLost  = "lost"
)

// HeartbeatBand maps a heartbeat age to its derived band. The strict
// comparison matches Evaluate: an age is stale only when it is older than
// staleAfter and lost only when it is older than lostAfter.
func HeartbeatBand(ageMS int64, staleAfter, lostAfter time.Duration) string {
	if staleAfter <= 0 {
		staleAfter = DefaultStaleAfter
	}
	if lostAfter <= 0 {
		lostAfter = DefaultLostAfter
	}
	if ageMS < 0 {
		ageMS = 0
	}
	age := time.Duration(ageMS) * time.Millisecond
	if age > lostAfter {
		return HeartbeatBandLost
	}
	if age > staleAfter {
		return HeartbeatBandStale
	}
	return HeartbeatBandFresh
}

// Stable returns the canonical change-detection projection of the snapshot at
// level. It starts from the exact read-path Filter projection, removes fields
// declared volatile in fields.go, and for level >= 2 adds the hidden
// heartbeat_band member derived from the heartbeat age and thresholds.
func (s Snapshot) Stable(level policy.Level, staleAfter, lostAfter time.Duration) map[string]any {
	out := s.Filter(level)
	for _, path := range volatileFieldPaths() {
		deleteAtPath(out, path)
	}
	if level >= policy.LevelProgress {
		out["heartbeat_band"] = HeartbeatBand(s.Availability.HeartbeatAgeMS, staleAfter, lostAfter)
	}
	return out
}

// StableJSON returns the canonical JSON encoding of Stable: sorted member
// names and no whitespace.
func (s Snapshot) StableJSON(level policy.Level, staleAfter, lostAfter time.Duration) ([]byte, error) {
	return json.Marshal(s.Stable(level, staleAfter, lostAfter))
}

// ChangeKey returns SHA-256 over the canonical stable projection at level.
func (s Snapshot) ChangeKey(level policy.Level, staleAfter, lostAfter time.Duration) [32]byte {
	data, err := s.StableJSON(level, staleAfter, lostAfter)
	if err != nil {
		// Snapshot values are JSON-marshallable; fail closed to a fixed digest
		// if that invariant is ever broken.
		return sha256.Sum256([]byte("agentstatus-stable-error"))
	}
	return sha256.Sum256(data)
}

// Keys returns the change keys for levels 1 through 4 at the current time.
// Index 0 is zero.
func (s *Store) Keys() [5][32]byte {
	_, keys := s.VersionAndKeys()
	return keys
}

// VersionAndKeys returns the snapshot version and the four change keys read
// under the same lock so watchers never pair keys with the wrong version.
func (s *Store) VersionAndKeys() (uint64, [5][32]byte) {
	s.mu.Lock()
	defer s.mu.Unlock()
	snap := s.snapshotLocked(s.now())
	if s.keysSet && s.keysVersion == s.version {
		return s.version, s.keys
	}
	var keys [5][32]byte
	for level := policy.LevelPresence; level <= policy.LevelHolder; level++ {
		keys[int(level)] = snap.ChangeKey(level, s.cfg.StaleAfter, s.cfg.LostAfter)
	}
	s.keys = keys
	s.keysVersion = s.version
	s.keysSet = true
	return s.version, keys
}

// Key returns the current change key for one level.
func (s *Store) Key(level policy.Level) [32]byte {
	if !level.Valid() || level == policy.LevelNone {
		return [32]byte{}
	}
	keys := s.Keys()
	return keys[int(level)]
}

// Thresholds returns the stale and lost heartbeat thresholds used for bands.
func (s *Store) Thresholds() (staleAfter, lostAfter time.Duration) {
	return s.cfg.StaleAfter, s.cfg.LostAfter
}
