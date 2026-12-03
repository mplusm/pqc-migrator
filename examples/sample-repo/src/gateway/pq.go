package gateway

import "crypto/mlkem"

// Already migrated: ML-KEM-768 for the internal key-wrap channel
func NewKEM() (*mlkem.DecapsulationKey768, error) { return mlkem.GenerateKey768() }
