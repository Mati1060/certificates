package provisioner

import (
	"crypto"
	"crypto/rsa"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"io"
	"net/http"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/pkg/errors"

	"go.step.sm/crypto/jose"
)

const (
	// pveKeySetMaxAge is how long a fetched key set is used before it is
	// fetched again.
	pveKeySetMaxAge = 10 * time.Minute
	// pveKeySetMinRefresh is the minimum time between two fetches triggered
	// by an unknown kid, so bogus tokens cannot make the CA hammer pve-imds.
	pveKeySetMinRefresh = 10 * time.Second
	// pveKeySetMaxBody caps the size of the key set response.
	pveKeySetMaxBody = 1 << 20
)

// pveNodeKey is a node signing key from the pve-imds key set, verified
// against the cluster root.
type pveNodeKey struct {
	Key  *rsa.PublicKey
	Cert *x509.Certificate
}

// Node returns the node's name as written in its certificate's common name,
// without the domain.
func (k *pveNodeKey) Node() string {
	cn, _, _ := strings.Cut(k.Cert.Subject.CommonName, ".")
	return cn
}

// NamesNode reports whether the node certificate is issued to node: node is
// one of its DNS names, or the first label of its common name. Proxmox
// issues pve-ssl.pem with CN=<fqdn> and the node name as a DNS SAN.
func (k *pveNodeKey) NamesNode(node string) bool {
	if node == "" {
		return false
	}
	if slices.Contains(k.Cert.DNSNames, node) {
		return true
	}
	return k.Node() == node
}

// pveKeySet fetches and caches the key set pve-imds publishes.
type pveKeySet struct {
	url    string
	roots  *x509.CertPool
	client *http.Client
	now    func() time.Time

	mu        sync.Mutex
	keys      map[string]*pveNodeKey
	fetchedAt time.Time
	triedAt   time.Time
}

func newPVEKeySet(u string, roots *x509.CertPool, client *http.Client) *pveKeySet {
	if client == nil {
		// The key set is served on a link-local address, so never use a
		// proxy from the environment.
		client = &http.Client{
			Timeout:   5 * time.Second,
			Transport: &http.Transport{Proxy: nil},
		}
	}
	return &pveKeySet{url: u, roots: roots, client: client, now: time.Now}
}

// Get returns the verified key with the given kid. It fetches the key set
// when the cache is stale or does not hold kid.
func (ks *pveKeySet) Get(kid string) (*pveNodeKey, error) {
	ks.mu.Lock()
	defer ks.mu.Unlock()

	now := ks.now()
	key, ok := ks.keys[kid]
	stale := now.Sub(ks.fetchedAt) > pveKeySetMaxAge
	if (!ok || stale) && now.Sub(ks.triedAt) >= pveKeySetMinRefresh {
		ks.triedAt = now
		keys, err := ks.fetch(now)
		switch {
		case err == nil:
			ks.keys, ks.fetchedAt = keys, now
			key, ok = keys[kid]
		case stale:
			// Never use keys that could not be refreshed in time.
			ks.keys = nil
			return nil, errors.Wrap(err, "error fetching pve-imds key set")
		}
	}
	if !ok {
		return nil, errors.Errorf("no valid key for kid %q in the pve-imds key set", kid)
	}
	// Check the certificate is still within its validity period.
	if now.Before(key.Cert.NotBefore) || now.After(key.Cert.NotAfter) {
		return nil, errors.Errorf("node certificate for kid %q is not valid now", kid)
	}
	return key, nil
}

func (ks *pveKeySet) fetch(now time.Time) (map[string]*pveNodeKey, error) {
	resp, err := ks.client.Get(ks.url)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, errors.Errorf("%s returned status %d", ks.url, resp.StatusCode)
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, pveKeySetMaxBody))
	if err != nil {
		return nil, err
	}
	var raw struct {
		Keys []json.RawMessage `json:"keys"`
	}
	if err := json.Unmarshal(body, &raw); err != nil {
		return nil, errors.Wrap(err, "error parsing key set")
	}

	keys := make(map[string]*pveNodeKey, len(raw.Keys))
	for _, r := range raw.Keys {
		// A key that fails verification is skipped, like pve-imds skips a
		// node whose certificate it cannot read. Tokens signed with it fail.
		if k, kid, err := ks.verifyKey(r, now); err == nil {
			keys[kid] = k
		}
	}
	return keys, nil
}

// verifyKey parses one JWK and checks that its x5c chains to the cluster
// root, that it carries the certificate's key, and that its kid is the
// RFC 7638 thumbprint of that key.
func (ks *pveKeySet) verifyKey(raw json.RawMessage, now time.Time) (*pveNodeKey, string, error) {
	var jwk jose.JSONWebKey
	if err := json.Unmarshal(raw, &jwk); err != nil {
		return nil, "", err
	}
	pub, ok := jwk.Key.(*rsa.PublicKey)
	if !ok {
		return nil, "", errors.New("key is not RSA")
	}
	if len(jwk.Certificates) == 0 {
		return nil, "", errors.New("key has no x5c")
	}
	leaf := jwk.Certificates[0]
	certPub, ok := leaf.PublicKey.(*rsa.PublicKey)
	if !ok || !certPub.Equal(pub) {
		return nil, "", errors.New("x5c certificate does not hold the key")
	}
	inter := x509.NewCertPool()
	for _, c := range jwk.Certificates[1:] {
		inter.AddCert(c)
	}
	if _, err := leaf.Verify(x509.VerifyOptions{
		Roots:         ks.roots,
		Intermediates: inter,
		CurrentTime:   now,
		KeyUsages:     []x509.ExtKeyUsage{x509.ExtKeyUsageAny},
	}); err != nil {
		return nil, "", errors.Wrap(err, "x5c does not chain to the cluster root")
	}
	thumb, err := jwk.Thumbprint(crypto.SHA256)
	if err != nil {
		return nil, "", err
	}
	kid := base64.RawURLEncoding.EncodeToString(thumb)
	if jwk.KeyID != kid {
		return nil, "", errors.Errorf("kid %q is not the key thumbprint %q", jwk.KeyID, kid)
	}
	return &pveNodeKey{Key: pub, Cert: leaf}, kid, nil
}
