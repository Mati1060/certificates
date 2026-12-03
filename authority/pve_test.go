package authority

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"math/big"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.step.sm/crypto/jose"

	"github.com/smallstep/certificates/authority/provisioner"
)

// TestPVEProvisioner_EndToEnd issues a certificate through the authority with
// a PVE provisioner loaded from configuration: provisioner lookup by token
// audience, token reuse protection, signing, and refused renewal.
func TestPVEProvisioner_EndToEnd(t *testing.T) {
	newCert := func(tmpl, parent *x509.Certificate, pub crypto.PublicKey, signer crypto.Signer) *x509.Certificate {
		der, err := x509.CreateCertificate(rand.Reader, tmpl, parent, pub, signer)
		require.NoError(t, err)
		c, err := x509.ParseCertificate(der)
		require.NoError(t, err)
		return c
	}

	// Proxmox cluster root and node px1.
	rootKey, err := rsa.GenerateKey(rand.Reader, 2048)
	require.NoError(t, err)
	rootTmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "Proxmox Virtual Environment"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour * 24 * 365),
		IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign,
	}
	root := newCert(rootTmpl, rootTmpl, &rootKey.PublicKey, rootKey)
	nodeKey, err := rsa.GenerateKey(rand.Reader, 2048)
	require.NoError(t, err)
	nodeCert := newCert(&x509.Certificate{
		SerialNumber: big.NewInt(2), Subject: pkix.Name{CommonName: "px1.example.internal"},
		DNSNames:  []string{"localhost", "px1", "px1.example.internal"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour * 24 * 365),
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}, root, &nodeKey.PublicKey, rootKey)

	thumb, err := (&jose.JSONWebKey{Key: &nodeKey.PublicKey}).Thumbprint(crypto.SHA256)
	require.NoError(t, err)
	kid := base64.RawURLEncoding.EncodeToString(thumb)

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]any{"keys": []jose.JSONWebKey{{
			Key: &nodeKey.PublicKey, KeyID: kid, Algorithm: "RS256", Use: "sig",
			Certificates: []*x509.Certificate{nodeCert},
		}}})
	}))
	defer srv.Close()

	// The provisioner comes from ca.json, so load it through the list decoder.
	provJSON, err := json.Marshal([]map[string]any{{
		"type":         "PVE",
		"name":         "px",
		"jwksURL":      srv.URL,
		"clusterRoots": pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: root.Raw}),
		"trustDomain":  "px.example",
		"allowedNodes": []string{"px1"},
		"rules": []map[string]any{{
			"match":         map[string]any{"pool": "relay"},
			"dnsNames":      []string{"{name}.example.internal"},
			"allowDeclared": []string{"relay.anycast"},
		}},
	}})
	require.NoError(t, err)
	var list provisioner.List
	require.NoError(t, json.Unmarshal(provJSON, &list))
	require.Len(t, list, 1)

	a, err := New(&Config{
		Address:          "127.0.0.1:443",
		Root:             []string{"testdata/certs/root_ca.crt"},
		IntermediateCert: "testdata/certs/intermediate_ca.crt",
		IntermediateKey:  "testdata/secrets/intermediate_ca_key",
		DNSNames:         []string{"example.com"},
		Password:         "pass",
		AuthorityConfig:  &AuthConfig{Provisioners: list},
	})
	require.NoError(t, err)
	a.startTime = a.startTime.Add(-time.Minute)

	csrKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	csrDER, err := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{
		Subject: pkix.Name{CommonName: "spiffe://px.example/101"},
	}, csrKey)
	require.NoError(t, err)
	csr, err := x509.ParseCertificateRequest(csrDER)
	require.NoError(t, err)
	sum := sha256.Sum256(csr.Raw)

	sig, err := jose.NewSigner(jose.SigningKey{Algorithm: jose.RS256, Key: nodeKey},
		new(jose.SignerOptions).WithType("JWT").WithHeader("kid", kid))
	require.NoError(t, err)
	now := time.Now()
	token, err := jose.Signed(sig).Claims(map[string]any{
		"sub":      "spiffe://px.example/101",
		"aud":      []string{"https://example.com/1.0/sign#pve/px"},
		"iat":      now.Unix(),
		"exp":      now.Add(5 * time.Minute).Unix(),
		"jti":      "e2e-1",
		"uuid":     "a5d2b9a4-1f3e-4c55-9c7e-0a1b2c3d4e5f",
		"name":     "relay01",
		"meta":     map[string]string{"pve:vmid": "101", "pve:node": "px1"},
		"pool":     "relay",
		"services": []string{"relay.anycast"},
		"cnf":      map[string]string{"x5rt#S256": base64.RawURLEncoding.EncodeToString(sum[:])},
	}).CompactSerialize()
	require.NoError(t, err)

	ctx := provisioner.NewContextWithMethod(context.Background(), provisioner.SignMethod)
	opts, err := a.Authorize(ctx, token)
	require.NoError(t, err)
	chain, err := a.SignWithContext(ctx, csr, provisioner.SignOptions{}, opts...)
	require.NoError(t, err)
	leaf := chain[0]
	assert.Equal(t, "relay01.example.internal", leaf.Subject.CommonName)
	assert.ElementsMatch(t, []string{"relay01.example.internal", "relay.anycast"}, leaf.DNSNames)
	require.Len(t, leaf.URIs, 1)
	assert.Equal(t, "spiffe://px.example/101", leaf.URIs[0].String())
	ext, ok := provisioner.GetProvisionerExtension(leaf)
	require.True(t, ok)
	assert.Equal(t, provisioner.TypePVE, ext.Type)

	// The same token cannot be used twice.
	_, err = a.Authorize(ctx, token)
	require.Error(t, err)
	assert.Contains(t, err.Error(), "token already used")

	// Renewal is off by default.
	_, err = a.RenewContext(context.Background(), leaf, nil)
	require.Error(t, err)
	assert.Contains(t, err.Error(), "renew")
}
