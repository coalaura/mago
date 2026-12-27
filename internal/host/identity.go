package host

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
)

func Digest(raw []byte) string {
	return fmt.Sprintf("%x", sha256.Sum256(raw))
}

func RandomHex(count int) string {
	raw := make([]byte, count)

	rand.Read(raw)

	return hex.EncodeToString(raw)
}

func UUID() string {
	var raw [16]byte

	rand.Read(raw[:])

	raw[6] = raw[6]&15 | 64
	raw[8] = raw[8]&63 | 128

	return UUIDText(raw[:])
}

func UUIDText(raw []byte) string {
	return fmt.Sprintf("%X-%X-%X-%X-%X", raw[:4], raw[4:6], raw[6:8], raw[8:10], raw[10:])
}
