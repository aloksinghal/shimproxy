package integrity

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
)

var (
	ErrSignatureInvalid = errors.New("mcp-shield: cryptographic signature verification failed")
	ErrUnsupportedAlg   = errors.New("mcp-shield: unsupported cryptographic algorithm")
)

// Signer abstracts asymmetric signing for crypto-agile supply-chain pinning.
type Signer interface {
	Algorithm() string
	Sign(payload []byte) ([]byte, error)
}

// Verifier abstracts signature or digest verification for crypto-agile pinning.
type Verifier interface {
	Algorithm() string
	Verify(payload, signature []byte) error
}

// Ed25519Signer implements Signer using standard-library crypto/ed25519 over SHA-256 digests.
type Ed25519Signer struct {
	privateKey ed25519.PrivateKey
}

// NewEd25519Signer constructs a Signer from an Ed25519 private key.
func NewEd25519Signer(priv ed25519.PrivateKey) (*Ed25519Signer, error) {
	if len(priv) != ed25519.PrivateKeySize {
		return nil, fmt.Errorf("invalid ed25519 private key length: %d", len(priv))
	}
	cp := make(ed25519.PrivateKey, len(priv))
	copy(cp, priv)
	return &Ed25519Signer{privateKey: cp}, nil
}

// GenerateEd25519Keypair generates a fresh Ed25519 keypair for pinning workflows.
func GenerateEd25519Keypair() (ed25519.PublicKey, ed25519.PrivateKey, error) {
	return ed25519.GenerateKey(rand.Reader)
}

func (s *Ed25519Signer) Algorithm() string {
	return "ed25519-sha256"
}

func (s *Ed25519Signer) Sign(payload []byte) ([]byte, error) {
	digest := sha256.Sum256(payload)
	sig := ed25519.Sign(s.privateKey, digest[:])
	return sig, nil
}

// Ed25519Verifier implements Verifier using standard-library crypto/ed25519.
type Ed25519Verifier struct {
	publicKey ed25519.PublicKey
}

// NewEd25519Verifier constructs a Verifier from an Ed25519 public key.
func NewEd25519Verifier(pub ed25519.PublicKey) (*Ed25519Verifier, error) {
	if len(pub) != ed25519.PublicKeySize {
		return nil, fmt.Errorf("invalid ed25519 public key length: %d", len(pub))
	}
	cp := make(ed25519.PublicKey, len(pub))
	copy(cp, pub)
	return &Ed25519Verifier{publicKey: cp}, nil
}

func (v *Ed25519Verifier) Algorithm() string {
	return "ed25519-sha256"
}

func (v *Ed25519Verifier) Verify(payload, signature []byte) error {
	if len(signature) != ed25519.SignatureSize {
		return fmt.Errorf("%w: invalid signature length %d", ErrSignatureInvalid, len(signature))
	}
	digest := sha256.Sum256(payload)
	if !ed25519.Verify(v.publicKey, digest[:], signature) {
		return ErrSignatureInvalid
	}
	return nil
}

// VerifierRegistry dispatches verification across multiple algorithms for crypto agility.
type VerifierRegistry struct {
	verifiers map[string]Verifier
}

func NewVerifierRegistry(verifiers ...Verifier) *VerifierRegistry {
	r := &VerifierRegistry{
		verifiers: make(map[string]Verifier, len(verifiers)),
	}
	for _, v := range verifiers {
		if v != nil {
			r.verifiers[v.Algorithm()] = v
		}
	}
	return r
}

func (r *VerifierRegistry) Verify(algorithm string, payload, signature []byte) error {
	v, ok := r.verifiers[algorithm]
	if !ok {
		return fmt.Errorf("%w: %q", ErrUnsupportedAlg, algorithm)
	}
	return v.Verify(payload, signature)
}

// HashBytes returns the lowercase hex SHA-256 digest of data.
func HashBytes(data []byte) string {
	sum := sha256.Sum256(data)
	return hex.EncodeToString(sum[:])
}

// HashFile computes the SHA-256 hex digest of the file at path.
func HashFile(path string) (string, error) {
	f, err := os.Open(path)
	if err != nil {
		return "", err
	}
	defer f.Close()

	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		return "", err
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}

// ConstantTimeHashEqual compares two hex digests in constant time.
func ConstantTimeHashEqual(a, b string) bool {
	if len(a) == 0 || len(a) != len(b) {
		return false
	}
	return subtle.ConstantTimeCompare([]byte(a), []byte(b)) == 1
}
