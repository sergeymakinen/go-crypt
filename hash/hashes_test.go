package hash_test

import (
	"testing"

	"github.com/sergeymakinen/go-crypt"
	_ "github.com/sergeymakinen/go-crypt/argon2"
	_ "github.com/sergeymakinen/go-crypt/bcrypt"
	_ "github.com/sergeymakinen/go-crypt/des"
	_ "github.com/sergeymakinen/go-crypt/desext"
	_ "github.com/sergeymakinen/go-crypt/md5"
	_ "github.com/sergeymakinen/go-crypt/nthash"
	_ "github.com/sergeymakinen/go-crypt/sha1"
	_ "github.com/sergeymakinen/go-crypt/sha256"
	_ "github.com/sergeymakinen/go-crypt/sha512"
	_ "github.com/sergeymakinen/go-crypt/sunmd5"
)

func TestTrailingDelimiter(t *testing.T) {
	tests := []struct {
		name     string
		hash     string
		password string
	}{
		{
			name:     "argon2",
			hash:     "$argon2id$v=19$m=512,t=3,p=1$qXMlAYBABLl$/OuG+qcZ1ntdTRfhUGFVp2YMcTPJ7aH3e4j7KIEnRho",
			password: "password",
		},
		{
			name:     "bcrypt",
			hash:     "$2b$05$6bNw2HLQYeqHYyBfLMsv/OUcZd0LKP39b87nBw3.S2tVZSqiQX6eu",
			password: "\xD1\x91",
		},
		{
			name:     "des",
			hash:     "eNBO0nZMf3rWM",
			password: "password",
		},
		{
			name:     "desext",
			hash:     "_6C/.yaiu.qYIjNR7X.s",
			password: "password",
		},
		{
			name:     "md5",
			hash:     "$1$ip0xp41O$7DHwMihQRmDjn2tiJ17mw.",
			password: "password",
		},
		{
			name:     "nthash",
			hash:     "$3$$8846f7eaee8fb117ad06bdd830b7586c",
			password: "password",
		},
		{
			name:     "sha1",
			hash:     "$sha1$48000$mHh0IIOQ$YS/Lw0PKCThSEBBYqP37zXySQ3cC",
			password: "password",
		},
		{
			name:     "sha256",
			hash:     "$5$aaa$KzSJfmMb9SO88yzOh42fPm3ckBI944gGvTRvr.psx20",
			password: "password",
		},
		{
			name:     "sha512",
			hash:     "$6$aaa$I4qE52homEnm0Oc9OlL/XVQbfwhe2/m3vmS0y/a/hkTq01TU4NpqoPGWHKmDCHBpUO/htAXPrpsYE6v2zZon/.",
			password: "password",
		},
		{
			name:     "sunmd5",
			hash:     "$md5,rounds=5000$aaa$$abAU9NFKS6nog0MbB4WmM.",
			password: "password",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if err := crypt.Check(tt.hash, tt.password); err != nil {
				t.Fatalf("Check() = %v; want nil", err)
			}
			for _, suffix := range []string{"$", ",", "$,"} {
				if err := crypt.Check(tt.hash+suffix, tt.password); err == nil {
					t.Errorf("Check() with %q suffix = nil; want error", suffix)
				}
			}
		})
	}
}
