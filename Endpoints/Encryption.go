package main

//Imports
import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"os"
)

// Saved passwords have to be shown to the user again later, so they are encrypted (reversible) instead of hashed like login passwords.
// newVaultCipher builds an AES-256-GCM cipher from CREDENTIALS_KEY in .env (64 hex characters = 32 bytes).
// Generate a key once with: openssl rand -hex 32
func newVaultCipher() (cipher.AEAD, error) {
	key, err := hex.DecodeString(os.Getenv("CREDENTIALS_KEY"))
	if err != nil || len(key) != 32 {
		return nil, errors.New("CREDENTIALS_KEY must be set in .env as 64 hex characters (generate one with: openssl rand -hex 32)")
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	return cipher.NewGCM(block)
}

// encryptSecret encrypts a password and returns nonce + ciphertext in one slice, ready to store in a BYTEA column.
// The account ID is mixed in as "associated data": the result only decrypts for that same account, so a row copied to another user is useless.
func encryptSecret(aead cipher.AEAD, plaintext, accountID string) ([]byte, error) {
	nonce := make([]byte, aead.NonceSize()) //A fresh random nonce for every encryption, never reused with the same key.
	if _, err := rand.Read(nonce); err != nil {
		return nil, err
	}
	return aead.Seal(nonce, nonce, []byte(plaintext), []byte(accountID)), nil
}

// decryptSecret reverses encryptSecret. It fails if the data was changed or belongs to a different account.
func decryptSecret(aead cipher.AEAD, data []byte, accountID string) (string, error) {
	n := aead.NonceSize()
	if len(data) < n {
		return "", errors.New("encrypted data is too short")
	}
	plaintext, err := aead.Open(nil, data[:n], data[n:], []byte(accountID))
	if err != nil {
		return "", err
	}
	return string(plaintext), nil
}
