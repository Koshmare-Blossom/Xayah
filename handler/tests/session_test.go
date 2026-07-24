// Tests for the session package: in-memory session management.
package tests

import (
	"testing"
	"time"

	"xayah-handler/internal/session"
)

func TestSessionAddAndGet(t *testing.T) {
	mgr := session.NewManager()
	sess := &session.Session{
		NameID:    "aabbccdd",
		DisplayID: "XY-aabbccdd",
		Hostname:  "testhost",
	}
	if err := mgr.Add(sess); err != nil {
		t.Fatalf("Add: %v", err)
	}
	got, ok := mgr.Get("aabbccdd")
	if !ok {
		t.Fatal("Get: session not found")
	}
	if got.Hostname != "testhost" {
		t.Errorf("Hostname: expected testhost, got %q", got.Hostname)
	}
}

func TestSessionAddInvalidRejected(t *testing.T) {
	mgr := session.NewManager()
	if err := mgr.Add(nil); err == nil {
		t.Error("Add(nil) should return an error")
	}
	if err := mgr.Add(&session.Session{NameID: ""}); err == nil {
		t.Error("Add with empty NameID should return an error")
	}
}

func TestSessionGetNotFound(t *testing.T) {
	mgr := session.NewManager()
	_, ok := mgr.Get("nonexistent")
	if ok {
		t.Error("Get should return false for an unknown ID")
	}
}

func TestSessionRemove(t *testing.T) {
	mgr := session.NewManager()
	_ = mgr.Add(&session.Session{NameID: "11223344"})
	if !mgr.Exists("11223344") {
		t.Fatal("session missing after Add")
	}
	mgr.Remove("11223344")
	if mgr.Exists("11223344") {
		t.Error("session still present after Remove")
	}
}

func TestSessionCount(t *testing.T) {
	mgr := session.NewManager()
	if mgr.Count() != 0 {
		t.Errorf("initial Count: expected 0, got %d", mgr.Count())
	}
	_ = mgr.Add(&session.Session{NameID: "aaaabbbb"})
	_ = mgr.Add(&session.Session{NameID: "ccccdddd"})
	if mgr.Count() != 2 {
		t.Errorf("Count: expected 2, got %d", mgr.Count())
	}
}

func TestSessionUpdateLastSeen(t *testing.T) {
	mgr := session.NewManager()
	_ = mgr.Add(&session.Session{NameID: "deadbeef"})

	before := time.Now().UTC()
	if err := mgr.UpdateLastSeen("deadbeef"); err != nil {
		t.Fatalf("UpdateLastSeen: %v", err)
	}
	sess, _ := mgr.Get("deadbeef")
	if sess.LastSeen.Before(before) {
		t.Error("LastSeen was not updated")
	}
}

func TestSessionUpdateLastSeenUnknown(t *testing.T) {
	mgr := session.NewManager()
	err := mgr.UpdateLastSeen("unknown")
	if err == nil {
		t.Error("UpdateLastSeen should return an error for an unknown session")
	}
}

func TestSessionAll(t *testing.T) {
	mgr := session.NewManager()
	_ = mgr.Add(&session.Session{NameID: "1111"})
	_ = mgr.Add(&session.Session{NameID: "2222"})
	_ = mgr.Add(&session.Session{NameID: "3333"})

	all := mgr.All()
	if len(all) != 3 {
		t.Errorf("All: expected 3 sessions, got %d", len(all))
	}
}

func TestSessionConcurrentAccess(t *testing.T) {
	mgr := session.NewManager()

	done := make(chan struct{})
	for i := 0; i < 50; i++ {
		go func(i int) {
			id := "session" + string(rune('0'+i%10))
			_ = mgr.Add(&session.Session{NameID: id})
			_, _ = mgr.Get(id)
			_ = mgr.UpdateLastSeen(id)
			done <- struct{}{}
		}(i)
	}
	for i := 0; i < 50; i++ {
		<-done
	}
	// No data race == success
}
