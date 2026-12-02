package auth

import (
	"errors"
	"log/slog"
	"os"
	"path/filepath"
	"testing"

	"golang.org/x/crypto/bcrypt"

	"github.com/peaceful/cloud-console/internal/config"
	"github.com/peaceful/cloud-console/internal/database"
)

func TestDummyPasswordHashIsValidBcrypt(t *testing.T) {
	if len(dummyPasswordHash) != 60 {
		t.Fatalf("dummyPasswordHash length = %d, want 60", len(dummyPasswordHash))
	}
	cost, err := bcrypt.Cost(dummyPasswordHash)
	if err != nil {
		t.Fatalf("bcrypt.Cost(dummyPasswordHash): %v", err)
	}
	if cost != bcrypt.DefaultCost {
		t.Fatalf("dummyPasswordHash cost = %d, want %d", cost, bcrypt.DefaultCost)
	}
	err = bcrypt.CompareHashAndPassword(dummyPasswordHash, []byte("wrong-password"))
	if !errors.Is(err, bcrypt.ErrMismatchedHashAndPassword) {
		t.Fatalf("CompareHashAndPassword returned %v, want ErrMismatchedHashAndPassword (not malformed hash error)", err)
	}
}

func TestChangePasswordIsThrottled(t *testing.T) {
	log := slog.New(slog.NewTextHandler(os.Stderr, nil))
	db, err := database.Open(filepath.Join(t.TempDir(), "console.db"), log)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()

	svc := New(db, &config.Config{SessionTTL: 24}, log)
	hash, err := HashPassword("correct-horse-battery")
	if err != nil {
		t.Fatal(err)
	}
	u, err := db.CreateUser("alice", hash, RoleOperator)
	if err != nil {
		t.Fatal(err)
	}

	var locked *LockoutError
	for i := 0; i < 10; i++ {
		err = svc.ChangePassword(u.ID, "wrong-guess", "new-password-123")
		if errors.As(err, &locked) {
			break
		}
	}
	if locked == nil {
		t.Fatalf("expected ChangePassword to trigger LockoutError after repeated wrong guesses, last err = %v", err)
	}
}

func TestTOTPChallengesMapIsBounded(t *testing.T) {
	totpChallenges.Lock()
	totpChallenges.items = map[string]totpChallenge{}
	totpChallenges.Unlock()

	for i := 0; i < 4150; i++ {
		if _, err := newTOTPChallenge(int64(i + 1)); err != nil {
			t.Fatal(err)
		}
	}
	totpChallenges.Lock()
	n := len(totpChallenges.items)
	totpChallenges.items = map[string]totpChallenge{}
	totpChallenges.Unlock()

	if n > 4096 {
		t.Fatalf("totpChallenges grew to %d entries, want <= 4096", n)
	}
}
