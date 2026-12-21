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
