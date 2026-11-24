package service

import (
	"crypto/tls"
	"strings"
	"testing"
)

// A key pair with no parsed leaf is refused, never used unchecked. (Go 1.27
// can't produce one: the x509keypairleaf GODEBUG is gone, and a binary
// started with it set exits. This pins the refusal for a later toolchain.)
func TestIdentityFromRefusesANilLeaf(t *testing.T) {
	if _, err := identityFrom(tls.Certificate{}, "cert.pem"); err == nil || !strings.Contains(err.Error(), "no parsed leaf") {
		t.Fatalf("identityFrom with no leaf: %v", err)
	}
}
