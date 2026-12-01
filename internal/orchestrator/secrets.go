package orchestrator

import (
	"crypto/sha256"
	"encoding/hex"
)

func digestSecretString(secret string) string {
	if secret == "" {
		return ""
	}
	sum := sha256.Sum256([]byte(secret))
	return "sha256:" + hex.EncodeToString(sum[:])
}

func digestSecretBytes(secret []byte) []byte {
	if len(secret) == 0 {
		return nil
	}
	sum := sha256.Sum256(secret)
	return []byte("sha256:" + hex.EncodeToString(sum[:]))
}
