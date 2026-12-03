package provisioner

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
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"go.step.sm/crypto/jose"
	"go.step.sm/crypto/x509util"

	"github.com/smallstep/certificates/authority/policy"
)

const pveTestAud = "https://ca.smallstep.com/1.0/sign#pve/px"

// pveTestCluster is a fake Proxmox cluster: a cluster root CA, node keys with
// pve-ssl.pem style certificates, and a pve-imds key set server.
type pveTestCluster struct {
	t        *testing.T
	rootPEM  []byte
	rootCert *x509.Certificate
	rootKey  *rsa.PrivateKey
	nodes    map[string]*rsa.PrivateKey
	certs    map[string]*x509.Certificate
	jwks     []map[string]any
	srv      *httptest.Server
	fetches  atomic.Int32
}

func newPVETestCluster(t *testing.T, nodes ...string) *pveTestCluster {
	t.Helper()
	c := &pveTestCluster{t: t, nodes: map[string]*rsa.PrivateKey{}, certs: map[string]*x509.Certificate{}}
	c.rootKey, c.rootCert = pveTestCA(t, "Proxmox Virtual Environment")
	c.rootPEM = pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: c.rootCert.Raw})
	for _, n := range nodes {
		key := pveTestRSAKey(t)
		c.nodes[n] = key
		c.certs[n] = pveTestNodeCert(t, n, key, c.rootCert, c.rootKey)
		c.jwks = append(c.jwks, pveTestJWK(t, key, c.certs[n], ""))
	}
	c.srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		c.fetches.Add(1)
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{"keys": c.jwks})
	}))
	t.Cleanup(c.srv.Close)
	return c
}

func (c *pveTestCluster) url() string { return c.srv.URL + "/.well-known/jwks.json" }

func pveTestRSAKey(t *testing.T) *rsa.PrivateKey {
	t.Helper()
	k, err := rsa.GenerateKey(rand.Reader, 2048)
	require.NoError(t, err)
	return k
}

func pveTestCA(t *testing.T, cn string) (*rsa.PrivateKey, *x509.Certificate) {
	t.Helper()
	key := pveTestRSAKey(t)
	tmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: cn, Organization: []string{"PVE Cluster Manager CA"}},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(10 * 365 * 24 * time.Hour),
		IsCA:                  true,
		BasicConstraintsValid: true,
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	require.NoError(t, err)
	cert, err := x509.ParseCertificate(der)
	require.NoError(t, err)
	return key, cert
}

// pveTestNodeCert mirrors what Proxmox puts in pve-ssl.pem: CN=<fqdn>, the
// node name and fqdn as DNS SANs, and serverAuth only.
func pveTestNodeCert(t *testing.T, node string, key *rsa.PrivateKey, parent *x509.Certificate, parentKey *rsa.PrivateKey) *x509.Certificate {
	t.Helper()
	fqdn := node + ".example.internal"
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(time.Now().UnixNano()),
		Subject:      pkix.Name{CommonName: fqdn, OrganizationalUnit: []string{"PVE Cluster Node"}, Organization: []string{"Proxmox Virtual Environment"}},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(2 * 365 * 24 * time.Hour),
		DNSNames:     []string{"localhost", node, fqdn},
		IPAddresses:  []net.IP{net.ParseIP("127.0.0.1")},
		KeyUsage:     x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, parent, &key.PublicKey, parentKey)
	require.NoError(t, err)
	cert, err := x509.ParseCertificate(der)
	require.NoError(t, err)
	return cert
}

func pveTestKID(t *testing.T, pub *rsa.PublicKey) string {
	t.Helper()
	jwk := jose.JSONWebKey{Key: pub}
	thumb, err := jwk.Thumbprint(crypto.SHA256)
	require.NoError(t, err)
	return base64.RawURLEncoding.EncodeToString(thumb)
}

// pveTestJWK builds a key set entry the way pve-imds will publish it. An
// empty kid means the correct thumbprint.
func pveTestJWK(t *testing.T, key *rsa.PrivateKey, cert *x509.Certificate, kid string) map[string]any {
	t.Helper()
	if kid == "" {
		kid = pveTestKID(t, &key.PublicKey)
	}
	b, err := json.Marshal(jose.JSONWebKey{Key: &key.PublicKey, KeyID: kid, Algorithm: "RS256", Use: "sig", Certificates: []*x509.Certificate{cert}})
	require.NoError(t, err)
	var m map[string]any
	require.NoError(t, json.Unmarshal(b, &m))
	return m
}

type pveTestToken struct {
	alg      jose.SignatureAlgorithm
	key      any
	kid      string
	aud      string
	sub      string
	iat, exp time.Time
	jti      string
	uuid     string
	name     string
	node     string
	vmid     string
	pool     string
	tags     []string
	services []string
	cnf      string
}

func (c *pveTestCluster) token(node string, csr *x509.CertificateRequest, mod ...func(*pveTestToken)) string {
	t := c.t
	t.Helper()
	now := time.Now()
	tok := &pveTestToken{
		alg:  jose.RS256,
		key:  c.nodes[node],
		kid:  pveTestKID(t, &c.nodes[node].PublicKey),
		aud:  pveTestAud,
		sub:  "spiffe://px.example/101",
		iat:  now,
		exp:  now.Add(5 * time.Minute),
		jti:  "jti-" + base64.RawURLEncoding.EncodeToString([]byte(now.String())),
		uuid: "a5d2b9a4-1f3e-4c55-9c7e-0a1b2c3d4e5f",
		name: "relay01",
		node: node,
		vmid: "101",
		pool: "relay",
		tags: []string{"anycast"},
	}
	if csr != nil {
		sum := sha256.Sum256(csr.Raw)
		tok.cnf = base64.RawURLEncoding.EncodeToString(sum[:])
	}
	for _, m := range mod {
		m(tok)
	}
	so := new(jose.SignerOptions).WithType("JWT").WithHeader("kid", tok.kid)
	sig, err := jose.NewSigner(jose.SigningKey{Algorithm: tok.alg, Key: tok.key}, so)
	require.NoError(t, err)
	claims := map[string]any{
		"sub":  tok.sub,
		"aud":  []string{tok.aud},
		"iat":  tok.iat.Unix(),
		"exp":  tok.exp.Unix(),
		"uuid": tok.uuid,
		"name": tok.name,
		"meta": map[string]string{"pve:vmid": tok.vmid, "pve:node": tok.node},
		"pool": tok.pool,
	}
	if tok.jti != "" {
		claims["jti"] = tok.jti
	}
	if tok.uuid == "" {
		delete(claims, "uuid")
	}
	if len(tok.tags) > 0 {
		claims["registered_tags"] = tok.tags
	}
	if len(tok.services) > 0 {
		claims["services"] = tok.services
	}
	if tok.cnf != "" {
		claims["cnf"] = map[string]string{"x5rt#S256": tok.cnf}
	}
	raw, err := jose.Signed(sig).Claims(claims).CompactSerialize()
	require.NoError(t, err)
	return raw
}

func (c *pveTestCluster) provisioner(mod ...func(*PVE)) *PVE {
	t := c.t
	t.Helper()
	p := &PVE{
		Type:         "PVE",
		Name:         "px",
		JWKSURL:      c.url(),
		ClusterRoots: c.rootPEM,
		TrustDomain:  "px.example",
		AllowedNodes: []string{"px1", "px2"},
		Rules: []PVERule{
			{
				Match:         PVEMatch{Pool: "relay"},
				DNSNames:      []string{"{name}.example.internal"},
				AllowDeclared: []string{"relay.anycast", "*.svc.example.internal"},
			},
			{
				Match: PVEMatch{Tags: []string{"anycast"}},
				URIs:  []string{"spiffe://example/vm/{vmid}"},
			},
		},
	}
	for _, m := range mod {
		m(p)
	}
	require.NoError(t, p.Init(Config{Claims: globalProvisionerClaims, Audiences: testAudiences}))
	return p
}

func pveTestCSR(t *testing.T, key crypto.Signer, dnsNames []string, uris ...string) *x509.CertificateRequest {
	t.Helper()
	if key == nil {
		var err error
		key, err = ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		require.NoError(t, err)
	}
	tmpl := &x509.CertificateRequest{
		Subject:  pkix.Name{CommonName: "spiffe://px.example/101"},
		DNSNames: dnsNames,
	}
	for _, u := range uris {
		pu, err := url.Parse(u)
		require.NoError(t, err)
		tmpl.URIs = append(tmpl.URIs, pu)
	}
	der, err := x509.CreateCertificateRequest(rand.Reader, tmpl, key)
	require.NoError(t, err)
	csr, err := x509.ParseCertificateRequest(der)
	require.NoError(t, err)
	return csr
}

// pveTestSign runs the sign options the way the authority does and returns
// the certificate template that would be signed.
func pveTestSign(t *testing.T, opts []SignOption, csr *x509.CertificateRequest) (*x509.Certificate, error) {
	t.Helper()
	var certOpts []x509util.Option
	var modifiers []CertificateModifier
	var validators []CertificateValidator
	so := SignOptions{}
	for _, o := range opts {
		switch k := o.(type) {
		case Interface:
		case CertificateOptions:
			certOpts = append(certOpts, k.Options(so)...)
		case CertificateRequestValidator:
			if err := k.Valid(csr); err != nil {
				return nil, err
			}
		case CertificateModifier:
			modifiers = append(modifiers, k)
		case CertificateValidator:
			validators = append(validators, k)
		case CertificateEnforcer, *WebhookController:
		default:
			t.Fatalf("unexpected sign option %T", k)
		}
	}
	c, err := x509util.NewCertificate(csr, certOpts...)
	if err != nil {
		return nil, err
	}
	leaf := c.GetCertificate()
	for _, m := range modifiers {
		if err := m.Modify(leaf, so); err != nil {
			return nil, err
		}
	}
	for _, v := range validators {
		if err := v.Valid(leaf, so); err != nil {
			return nil, err
		}
	}
	return leaf, nil
}

func uriStrings(us []*url.URL) []string {
	var s []string
	for _, u := range us {
		s = append(s, u.String())
	}
	return s
}

func TestPVE_Init(t *testing.T) {
	c := newPVETestCluster(t, "px1")
	cfg := Config{Claims: globalProvisionerClaims, Audiences: testAudiences}
	valid := func() *PVE {
		return &PVE{
			Type: "PVE", Name: "px", JWKSURL: c.url(), ClusterRoots: c.rootPEM,
			TrustDomain: "px.example", AllowedNodes: []string{"px1"},
			Rules: []PVERule{{Match: PVEMatch{Pool: "relay"}, DNSNames: []string{"{name}.example"}}},
		}
	}
	tests := map[string]struct {
		mod     func(*PVE)
		wantErr string
	}{
		"ok":                {func(*PVE) {}, ""},
		"no name":           {func(p *PVE) { p.Name = "" }, "name cannot be empty"},
		"no jwksURL":        {func(p *PVE) { p.JWKSURL = "" }, "jwksURL cannot be empty"},
		"no trustDomain":    {func(p *PVE) { p.TrustDomain = "" }, "trustDomain cannot be empty"},
		"bad trustDomain":   {func(p *PVE) { p.TrustDomain = "spiffe://x" }, "bare trust domain"},
		"no nodes":          {func(p *PVE) { p.AllowedNodes = nil }, "allowedNodes cannot be empty"},
		"no rules":          {func(p *PVE) { p.Rules = nil }, "rules cannot be empty"},
		"no roots":          {func(p *PVE) { p.ClusterRoots = []byte("junk") }, "clusterRoots"},
		"empty match":       {func(p *PVE) { p.Rules[0].Match = PVEMatch{} }, "match needs"},
		"rule grants none":  {func(p *PVE) { p.Rules[0].DNSNames = nil }, "grants nothing"},
		"bad wildcard":      {func(p *PVE) { p.Rules[0].AllowDeclared = []string{"a.*.b"} }, "leading"},
		"bad key type":      {func(p *PVE) { p.KeyTypes = []string{"DSA"} }, "unsupported keyTypes"},
		"key types allowed": {func(p *PVE) { p.KeyTypes = []string{"RSA", "EC", "OKP"} }, ""},
	}
	for name, tc := range tests {
		t.Run(name, func(t *testing.T) {
			p := valid()
			tc.mod(p)
			err := p.Init(cfg)
			if tc.wantErr == "" {
				require.NoError(t, err)
				assert.Equal(t, "pve/px", p.GetIDForToken())
				assert.Equal(t, TypePVE, p.GetType())
				assert.Equal(t, "PVE", p.GetType().String())
				return
			}
			require.Error(t, err)
			assert.Contains(t, err.Error(), tc.wantErr)
		})
	}
}

func TestPVE_RenewalDisabledByDefault(t *testing.T) {
	c := newPVETestCluster(t, "px1")
	p := c.provisioner()
	err := p.AuthorizeRenew(context.Background(), &x509.Certificate{})
	require.Error(t, err)
	assert.Contains(t, err.Error(), "renew is disabled")

	enabled := false
	p = c.provisioner(func(p *PVE) { p.Claims = &Claims{DisableRenewal: &enabled} })
	require.NoError(t, p.AuthorizeRenew(context.Background(), &x509.Certificate{
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
	}))
}

func TestPVE_ListUnmarshal(t *testing.T) {
	var l List
	require.NoError(t, json.Unmarshal([]byte(`[{"type":"PVE","name":"px","trustDomain":"px.example"}]`), &l))
	require.Len(t, l, 1)
	p, ok := l[0].(*PVE)
	require.True(t, ok)
	assert.Equal(t, "px", p.Name)
	assert.Equal(t, "px.example", p.TrustDomain)
}

func TestPVE_GetTokenID(t *testing.T) {
	c := newPVETestCluster(t, "px1")
	p := c.provisioner()
	id, err := p.GetTokenID(c.token("px1", nil, func(tok *pveTestToken) { tok.jti = "abc" }))
	require.NoError(t, err)
	assert.Equal(t, "abc", id)

	_, err = p.GetTokenID(c.token("px1", nil, func(tok *pveTestToken) { tok.jti = "" }))
	require.Error(t, err)
	_, err = p.GetTokenID("not-a-token")
	require.Error(t, err)
}

func TestPVE_AuthorizeSign_Success(t *testing.T) {
	c := newPVETestCluster(t, "px1", "px2")
	p := c.provisioner()

	csr := pveTestCSR(t, nil, nil)
	token := c.token("px2", csr, func(tok *pveTestToken) {
		tok.services = []string{"relay.anycast", "dns.svc.example.internal"}
	})
	opts, err := p.AuthorizeSign(context.Background(), token)
	require.NoError(t, err)

	cert, err := pveTestSign(t, opts, csr)
	require.NoError(t, err)
	assert.Equal(t, "relay01.example.internal", cert.Subject.CommonName)
	assert.ElementsMatch(t, []string{"relay01.example.internal", "relay.anycast", "dns.svc.example.internal"}, cert.DNSNames)
	assert.ElementsMatch(t, []string{"spiffe://px.example/101", "spiffe://example/vm/101"}, uriStrings(cert.URIs))
	assert.Empty(t, cert.IPAddresses)
	assert.Equal(t, 24*time.Hour, cert.NotAfter.Sub(cert.NotBefore))

	// The template is unsigned, so the extension is still an extra one.
	ext, ok := GetProvisionerExtension(&x509.Certificate{Extensions: cert.ExtraExtensions})
	require.True(t, ok)
	assert.Equal(t, TypePVE, ext.Type)
	assert.Equal(t, "px", ext.Name)
	assert.Equal(t, "a5d2b9a4-1f3e-4c55-9c7e-0a1b2c3d4e5f", ext.CredentialID)
	assert.Equal(t, []string{"vmid", "101", "node", "px2"}, ext.KeyValuePairs)
}

func TestPVE_AuthorizeSign_CSRSubset(t *testing.T) {
	c := newPVETestCluster(t, "px1")
	p := c.provisioner()

	csr := pveTestCSR(t, nil, []string{"relay.anycast"}, "spiffe://px.example/101")
	token := c.token("px1", csr, func(tok *pveTestToken) { tok.services = []string{"relay.anycast"} })
	opts, err := p.AuthorizeSign(context.Background(), token)
	require.NoError(t, err)

	cert, err := pveTestSign(t, opts, csr)
	require.NoError(t, err)
	assert.Equal(t, "relay.anycast", cert.Subject.CommonName)
	assert.Equal(t, []string{"relay.anycast"}, cert.DNSNames)
	assert.Equal(t, []string{"spiffe://px.example/101"}, uriStrings(cert.URIs))
}

func TestPVE_AuthorizeSign_CSRRejected(t *testing.T) {
	c := newPVETestCluster(t, "px1")
	ecKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)

	tests := map[string]struct {
		csr     func() *x509.CertificateRequest
		token   func(csr *x509.CertificateRequest) string
		prov    func(*PVE)
		wantErr string
	}{
		"name not granted": {
			csr:     func() *x509.CertificateRequest { return pveTestCSR(t, nil, []string{"evil.example.internal"}) },
			wantErr: "not granted",
		},
		"uri not granted": {
			csr:     func() *x509.CertificateRequest { return pveTestCSR(t, nil, nil, "spiffe://px.example/999") },
			wantErr: "not granted",
		},
		"ip address": {
			csr: func() *x509.CertificateRequest {
				der, err := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{IPAddresses: []net.IP{net.ParseIP("10.0.0.1")}}, ecKey)
				require.NoError(t, err)
				csr, err := x509.ParseCertificateRequest(der)
				require.NoError(t, err)
				return csr
			},
			wantErr: "IP addresses are not allowed",
		},
		"fingerprint mismatch": {
			csr: func() *x509.CertificateRequest { return pveTestCSR(t, nil, nil) },
			token: func(*x509.CertificateRequest) string {
				return c.token("px1", pveTestCSR(t, nil, nil))
			},
			wantErr: "fingerprint does not match",
		},
		"key type not allowed": {
			csr:     func() *x509.CertificateRequest { return pveTestCSR(t, ecKey, nil) },
			prov:    func(p *PVE) { p.KeyTypes = []string{"RSA"} },
			wantErr: `key type "EC" is not allowed`,
		},
		"rsa key allowed": {
			csr:  func() *x509.CertificateRequest { return pveTestCSR(t, pveTestRSAKey(t), nil) },
			prov: func(p *PVE) { p.KeyTypes = []string{"RSA"} },
		},
		"name policy denies": {
			csr: func() *x509.CertificateRequest { return pveTestCSR(t, nil, nil) },
			prov: func(p *PVE) {
				p.Options = &Options{X509: &X509Options{AllowedNames: &policy.X509NameOptions{DNSDomains: []string{"*.other.internal"}}}}
			},
			wantErr: "not allowed",
		},
	}
	for name, tc := range tests {
		t.Run(name, func(t *testing.T) {
			var mods []func(*PVE)
			if tc.prov != nil {
				mods = append(mods, tc.prov)
			}
			p := c.provisioner(mods...)
			csr := tc.csr()
			token := c.token("px1", csr)
			if tc.token != nil {
				token = tc.token(csr)
			}
			opts, err := p.AuthorizeSign(context.Background(), token)
			require.NoError(t, err)
			_, err = pveTestSign(t, opts, csr)
			if tc.wantErr == "" {
				require.NoError(t, err)
				return
			}
			require.Error(t, err)
			assert.Contains(t, err.Error(), tc.wantErr)
		})
	}
}

func TestPVE_AuthorizeSign_TokenRejected(t *testing.T) {
	c := newPVETestCluster(t, "px1", "px2", "px9")
	ecKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	csr := pveTestCSR(t, nil, nil)
	now := time.Now()

	tests := map[string]struct {
		node    string
		mod     func(*pveTestToken)
		raw     string
		wantErr string
	}{
		"not a token":      {raw: "garbage", wantErr: "error parsing token"},
		"wrong algorithm":  {mod: func(tok *pveTestToken) { tok.alg, tok.key = jose.ES256, ecKey }, wantErr: "unsupported token algorithm"},
		"no kid":           {mod: func(tok *pveTestToken) { tok.kid = "" }, wantErr: "no kid"},
		"unknown kid":      {mod: func(tok *pveTestToken) { tok.kid = "nope" }, wantErr: "no valid key"},
		"bad signature":    {mod: func(tok *pveTestToken) { tok.key = pveTestRSAKey(t) }, wantErr: "signature"},
		"wrong audience":   {mod: func(tok *pveTestToken) { tok.aud = "https://ca.smallstep.com/1.0/sign#pve/other" }, wantErr: "audience"},
		"revoke audience":  {mod: func(tok *pveTestToken) { tok.aud = "https://ca.smallstep.com/1.0/revoke#pve/px" }, wantErr: "audience"},
		"expired":          {mod: func(tok *pveTestToken) { tok.iat, tok.exp = now.Add(-10*time.Minute), now.Add(-6*time.Minute) }, wantErr: "invalid token claims"},
		"not yet valid":    {mod: func(tok *pveTestToken) { tok.iat, tok.exp = now.Add(2*time.Minute), now.Add(6*time.Minute) }, wantErr: "invalid token claims"},
		"too long":         {mod: func(tok *pveTestToken) { tok.exp = now.Add(time.Hour) }, wantErr: "lifetime exceeds"},
		"no jti":           {mod: func(tok *pveTestToken) { tok.jti = "" }, wantErr: "jti"},
		"bad vmid":         {mod: func(tok *pveTestToken) { tok.vmid = "x" }, wantErr: "pve:vmid"},
		"subject mismatch": {mod: func(tok *pveTestToken) { tok.sub = "spiffe://px.example/102" }, wantErr: "does not match"},
		"other trust dom":  {mod: func(tok *pveTestToken) { tok.sub = "spiffe://evil/101" }, wantErr: "does not match"},
		"no uuid":          {mod: func(tok *pveTestToken) { tok.uuid = "" }, wantErr: "no uuid"},
		"no node":          {mod: func(tok *pveTestToken) { tok.node = "" }, wantErr: "pve:node"},
		"node not allowed": {node: "px9", wantErr: `node "px9" is not allowed`},
		"node claims other": {
			mod:     func(tok *pveTestToken) { tok.node = "px2" },
			wantErr: `signed with the key of node "px1"`,
		},
		"no cnf":          {mod: func(tok *pveTestToken) { tok.cnf = "" }, wantErr: "not bound"},
		"no rule matches": {mod: func(tok *pveTestToken) { tok.pool, tok.tags = "other", nil }, wantErr: "no rule matches"},
		"undeclared service": {
			mod:     func(tok *pveTestToken) { tok.services = []string{"ca.anycast"} },
			wantErr: `declares "ca.anycast"`,
		},
		"wildcard too deep": {
			mod:     func(tok *pveTestToken) { tok.services = []string{"a.b.svc.example.internal"} },
			wantErr: "which no rule allows",
		},
		"wildcard declared": {
			mod:     func(tok *pveTestToken) { tok.services = []string{"*.svc.example.internal"} },
			wantErr: "which no rule allows",
		},
		"name not a label": {
			mod:     func(tok *pveTestToken) { tok.name = "bad.name" },
			wantErr: "not a single DNS label",
		},
	}
	for name, tc := range tests {
		t.Run(name, func(t *testing.T) {
			p := c.provisioner()
			node := tc.node
			if node == "" {
				node = "px1"
			}
			token := tc.raw
			if token == "" {
				var mods []func(*pveTestToken)
				if tc.mod != nil {
					mods = append(mods, tc.mod)
				}
				token = c.token(node, csr, mods...)
			}
			_, err := p.AuthorizeSign(context.Background(), token)
			require.Error(t, err)
			assert.Contains(t, err.Error(), tc.wantErr)
		})
	}
}

func TestPVE_KeySetVerification(t *testing.T) {
	c := newPVETestCluster(t, "px1")
	otherKey, otherRoot := pveTestCA(t, "Other cluster")
	csr := pveTestCSR(t, nil, nil)

	tests := map[string]struct {
		entry   func() map[string]any
		wantErr string
	}{
		"cert from another cluster": {
			entry: func() map[string]any {
				return pveTestJWK(t, c.nodes["px1"], pveTestNodeCert(t, "px1", c.nodes["px1"], otherRoot, otherKey), "")
			},
		},
		"kid not thumbprint": {
			entry: func() map[string]any {
				m := pveTestJWK(t, c.nodes["px1"], c.certs["px1"], "")
				m["kid"] = "made-up"
				return m
			},
		},
		"no x5c": {
			entry: func() map[string]any {
				m := pveTestJWK(t, c.nodes["px1"], c.certs["px1"], "")
				delete(m, "x5c")
				return m
			},
		},
		"expired node cert": {
			entry: func() map[string]any {
				tmpl := &x509.Certificate{
					SerialNumber: big.NewInt(7), Subject: pkix.Name{CommonName: "px1.example.internal"},
					DNSNames: []string{"px1"}, NotBefore: time.Now().Add(-48 * time.Hour), NotAfter: time.Now().Add(-24 * time.Hour),
				}
				der, err := x509.CreateCertificate(rand.Reader, tmpl, c.rootCert, &c.nodes["px1"].PublicKey, c.rootKey)
				require.NoError(t, err)
				cert, err := x509.ParseCertificate(der)
				require.NoError(t, err)
				return pveTestJWK(t, c.nodes["px1"], cert, "")
			},
		},
	}
	for name, tc := range tests {
		t.Run(name, func(t *testing.T) {
			c.jwks = []map[string]any{tc.entry()}
			p := c.provisioner()
			_, err := p.AuthorizeSign(context.Background(), c.token("px1", csr))
			require.Error(t, err)
			assert.Contains(t, err.Error(), "no valid key")
		})
	}
}

func TestPVE_KeySetRefresh(t *testing.T) {
	c := newPVETestCluster(t, "px1", "px2")
	full := c.jwks
	c.jwks = full[:1]
	csr := pveTestCSR(t, nil, nil)
	p := c.provisioner()

	clock := time.Now()
	p.keySet.now = func() time.Time { return clock }

	// The first request fetches the key set.
	_, err := p.AuthorizeSign(context.Background(), c.token("px1", csr))
	require.NoError(t, err)
	assert.EqualValues(t, 1, c.fetches.Load())

	// Cached: no new fetch.
	_, err = p.AuthorizeSign(context.Background(), c.token("px1", csr))
	require.NoError(t, err)
	assert.EqualValues(t, 1, c.fetches.Load())

	// px2 joins the cluster. An unknown kid right after a fetch is refused
	// without fetching again.
	c.jwks = full
	_, err = p.AuthorizeSign(context.Background(), c.token("px2", csr))
	require.Error(t, err)
	assert.EqualValues(t, 1, c.fetches.Load())

	// After the minimum refresh interval the unknown kid triggers a fetch.
	clock = clock.Add(pveKeySetMinRefresh)
	_, err = p.AuthorizeSign(context.Background(), c.token("px2", csr))
	require.NoError(t, err)
	assert.EqualValues(t, 2, c.fetches.Load())

	// A stale cache that cannot be refreshed is not used.
	clock = clock.Add(pveKeySetMaxAge + time.Second)
	c.srv.Close()
	_, err = p.AuthorizeSign(context.Background(), c.token("px1", csr))
	require.Error(t, err)
	assert.Contains(t, err.Error(), "error fetching pve-imds key set")
}

func TestPVE_DeclaredAllowed(t *testing.T) {
	pats := []string{"relay.anycast", "*.svc.example.internal."}
	for name, want := range map[string]bool{
		"relay.anycast":            true,
		"dns.svc.example.internal": true,
		"svc.example.internal":     false,
		"a.b.svc.example.internal": false,
		"-x.svc.example.internal":  false,
		"other.anycast":            false,
		"":                         false,
		"*.svc.example.internal":   false,
	} {
		assert.Equal(t, want, pveDeclaredAllowed(name, pats), name)
	}
	assert.True(t, strings.HasPrefix(pveTestAud, "https://"))
}
