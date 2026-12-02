package sso

import "testing"

func TestStateStoreIsBounded(t *testing.T) {
	store := newStateStore()
	for i := 0; i < maxLoginStates+50; i++ {
		if _, err := store.save(1, "/", "n", "v", 0); err != nil {
			t.Fatal(err)
		}
	}
	store.mu.Lock()
	n := len(store.items)
	store.mu.Unlock()
	if n > maxLoginStates {
		t.Fatalf("stateStore grew to %d entries, want <= %d", n, maxLoginStates)
	}
}
