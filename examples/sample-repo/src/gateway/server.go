package gateway

import (
	"crypto/ecdh"
	"crypto/rand"
	"crypto/rsa"
	"crypto/tls"
)

func Config() *tls.Config {
	return &tls.Config{
		MinVersion:       tls.VersionTLS12,
		CurvePreferences: []tls.CurveID{tls.X25519, tls.CurveP256},
	}
}

func Keys() {
	_, _ = rsa.GenerateKey(rand.Reader, 2048)
	_, _ = ecdh.X25519().GenerateKey(rand.Reader)
}
