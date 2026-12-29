package controller

import (
	"context"
	"crypto/rand"

	"golang.org/x/crypto/bcrypt"
)

func cryptoRandRead(b []byte) (int, error) { return rand.Read(b) }

func contextWithValue(ctx context.Context, k ctxKey, v any) context.Context {
	return context.WithValue(ctx, k, v)
}

func hashPassword(pw string) (string, error) {
	b, err := bcrypt.GenerateFromPassword([]byte(pw), bcrypt.DefaultCost)
	return string(b), err
}

func checkPassword(hash, pw string) bool {
	return bcrypt.CompareHashAndPassword([]byte(hash), []byte(pw)) == nil
}

func HashPasswordForInit(pw string) (string, error) { return hashPassword(pw) }

const maxInt64Value int64 = 1<<63 - 1

func safeUsageInt64(v uint64) int64 {
	if v > uint64(maxInt64Value) {
		return maxInt64Value
	}
	return int64(v)
}

func safeAddInt64(a, b int64) int64 {
	if a < 0 {
		a = 0
	}
	if b < 0 {
		b = 0
	}
	if a > maxInt64Value-b {
		return maxInt64Value
	}
	return a + b
}
