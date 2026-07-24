// Package session manages active Xayah agent sessions in memory.
//
// The manager maintains a thread-safe map of AgentID -> Session.
// Sessions are created on check-in and removed explicitly or at handler shutdown.
package session

import (
	"fmt"
	"sync"
	"time"
)

// State represents the state of an agent session.
type State int

const (
	StateActive   State = iota
	StateInactive
)

// Session represents an active agent session.
type Session struct {
	NameID      string    // hex identifier (e.g. "aabbccdd")
	DisplayID   string    // display identifier (e.g. "XY-aabbccdd")
	MagicValue  int
	Hostname    string
	Username    string
	Domain      string
	IPAddr      string
	ProcPath    string
	PID         uint32
	ProcessArch string
	IsElevated  bool
	OSVersion   string
	FirstSeen   time.Time
	LastSeen    time.Time
	State       State
}

// Manager is a thread-safe session manager.
type Manager struct {
	mu       sync.RWMutex
	sessions map[string]*Session
}

// NewManager creates an empty session manager.
func NewManager() *Manager {
	return &Manager{
		sessions: make(map[string]*Session),
	}
}

// Add adds or replaces a session.
// Returns an error if the identifier is empty.
func (m *Manager) Add(sess *Session) error {
	if sess == nil || sess.NameID == "" {
		return fmt.Errorf("session.Add: nil session or empty NameID")
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	m.sessions[sess.NameID] = sess
	return nil
}

// Get returns a session by its NameID.
// Returns nil, false if the session does not exist.
func (m *Manager) Get(nameID string) (*Session, bool) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	sess, ok := m.sessions[nameID]
	return sess, ok
}

// Remove deletes a session.
func (m *Manager) Remove(nameID string) {
	m.mu.Lock()
	defer m.mu.Unlock()
	delete(m.sessions, nameID)
}

// UpdateLastSeen updates the last-contact timestamp.
func (m *Manager) UpdateLastSeen(nameID string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	sess, ok := m.sessions[nameID]
	if !ok {
		return fmt.Errorf("session.UpdateLastSeen: session %q not found", nameID)
	}
	sess.LastSeen = time.Now().UTC()
	return nil
}

// Exists reports whether a session exists.
func (m *Manager) Exists(nameID string) bool {
	m.mu.RLock()
	defer m.mu.RUnlock()
	_, ok := m.sessions[nameID]
	return ok
}

// Count returns the number of active sessions.
func (m *Manager) Count() int {
	m.mu.RLock()
	defer m.mu.RUnlock()
	return len(m.sessions)
}

// All returns a snapshot of all sessions (thread-safe).
func (m *Manager) All() []*Session {
	m.mu.RLock()
	defer m.mu.RUnlock()
	result := make([]*Session, 0, len(m.sessions))
	for _, s := range m.sessions {
		result = append(result, s)
	}
	return result
}
