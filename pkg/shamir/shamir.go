package shamir

import (
	"crypto/rand"
	"encoding/hex"
	"fmt"
)

// Share represents a single Shamir share
type Share struct {
	Index int    `json:"index"`
	Value string `json:"value"` // Hex encoded
}

// ShamirService provides secret sharing operations
type ShamirService struct{}

// NewShamirService creates a new Shamir service
func NewShamirService() *ShamirService {
	return &ShamirService{}
}

// GenerateMasterKey generates a cryptographically secure random master key
func (s *ShamirService) GenerateMasterKey() ([]byte, error) {
	key := make([]byte, 32) // 256 bits
	if _, err := rand.Read(key); err != nil {
		return nil, fmt.Errorf("failed to generate master key: %w", err)
	}
	return key, nil
}

// SplitKey splits a master key into N shares with threshold M required to reconstruct
// Uses Shamir's Secret Sharing over GF(256)
func (s *ShamirService) SplitKey(masterKey []byte, shares, threshold int) ([]Share, error) {
	if threshold > shares {
		return nil, fmt.Errorf("threshold cannot be greater than total shares")
	}
	if threshold < 2 {
		return nil, fmt.Errorf("threshold must be at least 2")
	}
	if shares > 255 {
		return nil, fmt.Errorf("shares cannot exceed 255")
	}

	// Split using our implementation
	rawShares, err := split(masterKey, shares, threshold)
	if err != nil {
		return nil, fmt.Errorf("failed to split key: %w", err)
	}

	// Convert to our Share format with hex encoding
	result := make([]Share, len(rawShares))
	for i, raw := range rawShares {
		result[i] = Share{
			Index: i + 1,
			Value: hex.EncodeToString(raw),
		}
	}

	return result, nil
}

// CombineShares reconstructs the master key from M shares
func (s *ShamirService) CombineShares(shares []Share) ([]byte, error) {
	if len(shares) < 2 {
		return nil, fmt.Errorf("need at least 2 shares to reconstruct")
	}

	// Convert from our Share format
	rawShares := make([][]byte, len(shares))
	for i, share := range shares {
		decoded, err := hex.DecodeString(share.Value)
		if err != nil {
			return nil, fmt.Errorf("invalid share %d: %w", share.Index, err)
		}
		rawShares[i] = decoded
	}

	// Combine using our implementation
	masterKey, err := combine(rawShares)
	if err != nil {
		return nil, fmt.Errorf("failed to combine shares: %w", err)
	}

	return masterKey, nil
}

// FormatShareForDisplay formats a share for user-friendly display
func (s *ShamirService) FormatShareForDisplay(share Share) string {
	return fmt.Sprintf("SHARE-%d: %s", share.Index, share.Value)
}

// GF(256) operations with irreducible polynomial x^8 + x^4 + x^3 + x + 1 (0x11B)
// Using generator 3 which is primitive for this field
// Precomputed lookup tables for GF(256) arithmetic
var (
	expTable [512]byte // Double size to avoid modulo in multiplication
	logTable [256]byte
)

func init() {
	// Initialize GF(256) exp and log tables using generator 3
	// Generator 3 is primitive for the AES polynomial x^8 + x^4 + x^3 + x + 1
	x := byte(1)
	for i := 0; i < 255; i++ {
		expTable[i] = x
		expTable[i+255] = x // Duplicate for easy modular access
		logTable[x] = byte(i)

		// Multiply by 3 in GF(256): x * 3 = x * (2 + 1) = (x * 2) XOR x
		x2 := x << 1
		if x&0x80 != 0 {
			x2 ^= 0x1B // Reduce by polynomial
		}
		x = x2 ^ x // x * 3 = x * 2 + x
	}
	// logTable[0] is undefined (log of 0), leave as 0
}

// gfMul multiplies two elements in GF(256)
func gfMul(a, b byte) byte {
	if a == 0 || b == 0 {
		return 0
	}
	return expTable[int(logTable[a])+int(logTable[b])]
}

// gfDiv divides a by b in GF(256)
func gfDiv(a, b byte) byte {
	if b == 0 {
		panic("division by zero in GF(256)")
	}
	if a == 0 {
		return 0
	}
	// Use expTable with offset to handle negative results
	return expTable[int(logTable[a])+255-int(logTable[b])]
}

// split splits a secret into n shares with threshold t
func split(secret []byte, n, t int) ([][]byte, error) {
	if t > n {
		return nil, fmt.Errorf("threshold cannot exceed number of shares")
	}
	if t < 2 {
		return nil, fmt.Errorf("threshold must be at least 2")
	}
	if n > 255 {
		return nil, fmt.Errorf("cannot have more than 255 shares")
	}

	// Create shares - each share includes x-coordinate as first byte
	shares := make([][]byte, n)
	for i := range shares {
		shares[i] = make([]byte, len(secret)+1)
		shares[i][0] = byte(i + 1) // x-coordinate (1 to n)
	}

	// For each byte of the secret, create a random polynomial and evaluate at each x
	coefficients := make([]byte, t)
	for byteIdx, secretByte := range secret {
		// coefficient[0] is the secret byte
		coefficients[0] = secretByte

		// Generate random coefficients for higher terms
		if _, err := rand.Read(coefficients[1:]); err != nil {
			return nil, fmt.Errorf("failed to generate random coefficients: %w", err)
		}

		// Evaluate polynomial at each x-coordinate
		for i := 0; i < n; i++ {
			x := byte(i + 1)
			y := evalPolynomial(coefficients, x)
			shares[i][byteIdx+1] = y
		}
	}

	return shares, nil
}

// evalPolynomial evaluates a polynomial at x using Horner's method in GF(256)
func evalPolynomial(coefficients []byte, x byte) byte {
	result := byte(0)
	for i := len(coefficients) - 1; i >= 0; i-- {
		result = gfMul(result, x) ^ coefficients[i]
	}
	return result
}

// combine reconstructs the secret from shares using Lagrange interpolation
func combine(shares [][]byte) ([]byte, error) {
	if len(shares) < 2 {
		return nil, fmt.Errorf("need at least 2 shares")
	}

	// Verify all shares have the same length
	shareLen := len(shares[0])
	for _, s := range shares {
		if len(s) != shareLen {
			return nil, fmt.Errorf("shares have inconsistent lengths")
		}
	}

	// Extract x-coordinates
	xs := make([]byte, len(shares))
	for i, share := range shares {
		xs[i] = share[0]
	}

	// Reconstruct each byte of the secret
	secret := make([]byte, shareLen-1)
	for byteIdx := 0; byteIdx < shareLen-1; byteIdx++ {
		ys := make([]byte, len(shares))
		for i, share := range shares {
			ys[i] = share[byteIdx+1]
		}

		// Lagrange interpolation at x=0
		secret[byteIdx] = lagrangeInterpolate(xs, ys, 0)
	}

	return secret, nil
}

// lagrangeInterpolate computes f(0) given points (xs[i], ys[i])
func lagrangeInterpolate(xs, ys []byte, x byte) byte {
	result := byte(0)
	for i := range xs {
		// Compute Lagrange basis polynomial L_i(x)
		numerator := byte(1)
		denominator := byte(1)
		for j := range xs {
			if i != j {
				numerator = gfMul(numerator, x^xs[j])
				denominator = gfMul(denominator, xs[i]^xs[j])
			}
		}
		// Add contribution: y_i * L_i(x)
		basis := gfDiv(numerator, denominator)
		result ^= gfMul(ys[i], basis)
	}
	return result
}
