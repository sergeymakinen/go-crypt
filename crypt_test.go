package crypt

import (
	"testing"

	"github.com/sergeymakinen/go-crypt/internal/testutil"
)

func TestCheckNotMatchingHash(t *testing.T) {
	for _, hash := range []string{"foo", "$foo", "$$foo", "$bar$foo"} {
		t.Run(hash, func(t *testing.T) {
			if err := Check(hash, "bar"); !testutil.IsEqualError(err, ErrHash) {
				t.Errorf("Check() = %v; want %v", err, ErrHash)
			}
		})
	}
}

func TestCheckOverride(t *testing.T) {
	RegisterHash("$foo$", func(hash, password string) error {
		return ErrPasswordMismatch
	})
	if err := Check("$foo$", "bar"); !testutil.IsEqualError(err, ErrPasswordMismatch) {
		t.Errorf("Check() = %v; want %v", err, ErrPasswordMismatch)
	}
	RegisterHash("$foo$", func(hash, password string) error {
		return nil
	})
	if err := Check("$foo$", "bar"); err != nil {
		t.Errorf("Check() = %v; want nil", err)
	}
}
