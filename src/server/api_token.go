package server

import (
	"crypto/rand"
	"math/big"
)

const apiTokenAlphabet = "0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz"

// GenerateAdminAPIToken returns an adm_ token with 32 cryptographically random
// base62 characters. The plaintext is returned only to the caller for one-time
// disclosure; persistence stores its SHA-256 digest.
func GenerateAdminAPIToken() (string, error) {
	token := make([]byte, 32)
	limit := big.NewInt(int64(len(apiTokenAlphabet)))
	for index := range token {
		value, err := rand.Int(rand.Reader, limit)
		if err != nil {
			return "", err
		}
		token[index] = apiTokenAlphabet[value.Int64()]
	}
	return "adm_" + string(token), nil
}
