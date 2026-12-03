package provisioner

import (
	"context"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/rsa"
	"crypto/x509"
	"fmt"
	"net/http"
	"net/url"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/pkg/errors"

	"github.com/smallstep/linkedca"
	"go.step.sm/crypto/jose"
	"go.step.sm/crypto/x509util"

	"github.com/smallstep/certificates/errs"
)

// PVE provisioner (fork addition).
//
// The PVE provisioner issues X.509 certificates to QEMU virtual machines on a
// Proxmox VE cluster. A VM proves which VM it is with an identity token from
// pve-imds (https://github.com/Mati1060/pve-imds), signed by the private key
// of the Proxmox node it runs on. The CA verifies the token with the key set
// pve-imds publishes, whose node certificates must chain to a pinned Proxmox
// cluster root CA, and decides the certificate's names itself from the rules
// in its configuration. Names are never taken from the certificate request.

const (
	// pveMaxTokenLifetime is the longest token lifetime (exp - iat) accepted.
	pveMaxTokenLifetime = 5 * time.Minute
	// pveTokenLeeway is the clock skew allowed when validating iat and exp.
	pveTokenLeeway = 30 * time.Second
	// pveMetaVMID and pveMetaNode are the pve-imds meta keys for the VMID and
	// the node the VM runs on.
	pveMetaVMID = "pve:vmid"
	pveMetaNode = "pve:node"
)

// pveDNSLabel matches a single DNS label, the only form a VM name may take
// when it is substituted into a granted name.
var pveDNSLabel = regexp.MustCompile(`^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$`)

// pvePayload is the payload of a pve-imds identity token.
type pvePayload struct {
	jose.Claims
	UUID     string            `json:"uuid"`
	Name     string            `json:"name,omitempty"`
	Hostname string            `json:"hostname,omitempty"`
	Meta     map[string]string `json:"meta,omitempty"`
	// Pool is the VM's resource pool.
	Pool string `json:"pool,omitempty"`
	// Tags are the VM's tags that are registered tags in datacenter.cfg, so
	// only users with Sys.Modify can create them.
	Tags []string `json:"registered_tags,omitempty"`
	// Services are the names the VM declares in the services block of its
	// Notes.
	Services []string `json:"services,omitempty"`
	// Confirmation binds the token to one certificate request.
	Confirmation *cnfPayload `json:"cnf,omitempty"`
}

// pveIdentity is the verified identity of the VM that presented a token.
type pveIdentity struct {
	claims *pvePayload
	VMID   int
	Node   string
}

// PVEMatch selects the VMs a rule applies to. Every condition that is set
// must hold.
type PVEMatch struct {
	// Pool is the resource pool the VM must be in.
	Pool string `json:"pool,omitempty"`
	// Tags are registered tags the VM must all carry.
	Tags []string `json:"tags,omitempty"`
	// VMIDs lists VM IDs; the VM must be one of them.
	VMIDs []int `json:"vmids,omitempty"`
}

func (m PVEMatch) empty() bool {
	return m.Pool == "" && len(m.Tags) == 0 && len(m.VMIDs) == 0
}

func (m PVEMatch) matches(id *pveIdentity) bool {
	if m.Pool != "" && m.Pool != id.claims.Pool {
		return false
	}
	for _, t := range m.Tags {
		if !slices.Contains(id.claims.Tags, t) {
			return false
		}
	}
	if len(m.VMIDs) > 0 && !slices.Contains(m.VMIDs, id.VMID) {
		return false
	}
	return true
}

// PVERule grants names to the VMs it matches.
type PVERule struct {
	Match PVEMatch `json:"match"`
	// DNSNames are granted to every matching VM. They may contain the
	// placeholders {name} (the VM name, which must then be a single DNS
	// label) and {vmid}.
	DNSNames []string `json:"dnsNames,omitempty"`
	// URIs are granted to every matching VM, with the same placeholders as
	// DNSNames.
	URIs []string `json:"uris,omitempty"`
	// AllowDeclared lists the DNS names a matching VM may claim through the
	// services block in its Notes. An entry is an exact name, or "*.domain",
	// which allows any single label directly under domain.
	AllowDeclared []string `json:"allowDeclared,omitempty"`
}

// PVE is the provisioner for Proxmox VE virtual machines identified by
// pve-imds tokens.
type PVE struct {
	*base
	ID   string `json:"-"`
	Type string `json:"type"`
	Name string `json:"name"`
	// JWKSURL is where pve-imds publishes the node key set, normally
	// http://169.254.169.254/.well-known/jwks.json.
	JWKSURL string `json:"jwksURL"`
	// ClusterRoots are the PEM encoded Proxmox cluster root CAs
	// (/etc/pve/pve-root-ca.pem) the node certificates must chain to.
	ClusterRoots []byte `json:"clusterRoots"`
	// TrustDomain is the pve-imds SPIFFE trust domain; token subjects must be
	// spiffe://<trustDomain>/<vmid>.
	TrustDomain string `json:"trustDomain"`
	// AllowedNodes lists the Proxmox node names whose tokens are accepted.
	AllowedNodes []string `json:"allowedNodes"`
	// Rules grant names to VMs. A VM no rule matches gets no certificate.
	Rules []PVERule `json:"rules"`
	// KeyTypes optionally restricts the certificate request key type to the
	// listed ones: "RSA", "EC" or "OKP".
	KeyTypes []string `json:"keyTypes,omitempty"`
	Claims   *Claims  `json:"claims,omitempty"`
	Options  *Options `json:"options,omitempty"`

	keySet *pveKeySet
	ctl    *Controller
}

// GetID returns the provisioner unique identifier.
func (p *PVE) GetID() string {
	if p.ID != "" {
		return p.ID
	}
	return p.GetIDForToken()
}

// GetIDForToken returns the identifier used to load the provisioner from a
// token: the fragment of the token audience, "pve/<name>".
func (p *PVE) GetIDForToken() string {
	return "pve/" + p.Name
}

// GetTokenID returns the token's jti, which step-ca uses to refuse a second
// use of the same token.
func (p *PVE) GetTokenID(token string) (string, error) {
	jwt, err := jose.ParseSigned(token)
	if err != nil {
		return "", errors.Wrap(err, "error parsing token")
	}
	var claims jose.Claims
	if err := jwt.UnsafeClaimsWithoutVerification(&claims); err != nil {
		return "", errors.Wrap(err, "error parsing claims")
	}
	if claims.ID == "" {
		return "", errors.New("token has no jti")
	}
	return claims.ID, nil
}

// GetName returns the name of the provisioner.
func (p *PVE) GetName() string {
	return p.Name
}

// GetType returns the type of provisioner.
func (p *PVE) GetType() Type {
	return TypePVE
}

// GetEncryptedKey is not available in a PVE provisioner.
func (p *PVE) GetEncryptedKey() (kid, key string, ok bool) {
	return "", "", false
}

// Init validates and initializes the PVE provisioner.
func (p *PVE) Init(config Config) (err error) {
	switch {
	case p.Type == "":
		return errors.New("provisioner type cannot be empty")
	case p.Name == "":
		return errors.New("provisioner name cannot be empty")
	case p.JWKSURL == "":
		return errors.New("provisioner jwksURL cannot be empty")
	case p.TrustDomain == "":
		return errors.New("provisioner trustDomain cannot be empty")
	case len(p.AllowedNodes) == 0:
		return errors.New("provisioner allowedNodes cannot be empty")
	case len(p.Rules) == 0:
		return errors.New("provisioner rules cannot be empty")
	}
	if _, err := url.Parse(p.JWKSURL); err != nil {
		return errors.Wrap(err, "error parsing jwksURL")
	}
	if strings.ContainsAny(p.TrustDomain, "/:") {
		return errors.Errorf("trustDomain %q must be a bare trust domain name", p.TrustDomain)
	}

	roots := x509.NewCertPool()
	if !roots.AppendCertsFromPEM(p.ClusterRoots) {
		return errors.New("provisioner clusterRoots must contain at least one PEM certificate")
	}

	for i, r := range p.Rules {
		if r.Match.empty() {
			return errors.Errorf("rule %d: match needs at least one of pool, tags or vmids", i)
		}
		if len(r.DNSNames) == 0 && len(r.URIs) == 0 && len(r.AllowDeclared) == 0 {
			return errors.Errorf("rule %d grants nothing", i)
		}
		for _, d := range r.AllowDeclared {
			if strings.Count(d, "*") > 1 || (strings.Contains(d, "*") && !strings.HasPrefix(d, "*.")) {
				return errors.Errorf("rule %d: allowDeclared %q may only use a leading \"*.\"", i, d)
			}
		}
		for _, u := range r.URIs {
			if _, err := url.Parse(pveExpand(u, "name", 0)); err != nil {
				return errors.Wrapf(err, "rule %d: invalid uri %q", i, u)
			}
		}
	}
	for _, kt := range p.KeyTypes {
		switch kt {
		case "RSA", "EC", "OKP":
		default:
			return errors.Errorf("unsupported keyTypes entry %q; use RSA, EC or OKP", kt)
		}
	}

	// Renewal would copy the old certificate's names without consulting the
	// VM's current state, so it is off unless the configuration turns it on.
	if p.Claims == nil {
		p.Claims = &Claims{}
	}
	if p.Claims.DisableRenewal == nil {
		disable := true
		p.Claims.DisableRenewal = &disable
	}

	p.keySet = newPVEKeySet(p.JWKSURL, roots, nil)

	config.Audiences = config.Audiences.WithFragment(p.GetIDForToken())
	p.ctl, err = NewController(p, p.Claims, config, p.Options)
	return
}

// authorizeToken verifies a pve-imds token and returns the VM identity.
func (p *PVE) authorizeToken(token string, audiences []string) (*pveIdentity, error) {
	jwt, err := jose.ParseSigned(token)
	if err != nil {
		return nil, errs.Wrap(http.StatusUnauthorized, err, "pve.authorizeToken; error parsing token")
	}
	if len(jwt.Headers) != 1 {
		return nil, errs.Unauthorized("pve.authorizeToken; token must have exactly one signature")
	}
	hdr := jwt.Headers[0]
	if hdr.Algorithm != "RS256" {
		return nil, errs.Unauthorized("pve.authorizeToken; unsupported token algorithm %q", hdr.Algorithm)
	}
	if hdr.KeyID == "" {
		return nil, errs.Unauthorized("pve.authorizeToken; token has no kid")
	}

	key, err := p.keySet.Get(hdr.KeyID)
	if err != nil {
		return nil, errs.Wrap(http.StatusUnauthorized, err, "pve.authorizeToken")
	}

	var claims pvePayload
	if err := jwt.Claims(key.Key, &claims); err != nil {
		return nil, errs.Wrap(http.StatusUnauthorized, err, "pve.authorizeToken; error verifying token signature")
	}

	now := time.Now().UTC()
	switch {
	case claims.IssuedAt == nil || claims.Expiry == nil:
		return nil, errs.Unauthorized("pve.authorizeToken; token must have iat and exp")
	case claims.ID == "":
		return nil, errs.Unauthorized("pve.authorizeToken; token must have a jti")
	case claims.Expiry.Time().Sub(claims.IssuedAt.Time()) > pveMaxTokenLifetime:
		return nil, errs.Unauthorized("pve.authorizeToken; token lifetime exceeds %s", pveMaxTokenLifetime)
	}
	if err := claims.ValidateWithLeeway(jose.Expected{Time: now}, pveTokenLeeway); err != nil {
		return nil, errs.Wrap(http.StatusUnauthorized, err, "pve.authorizeToken; invalid token claims")
	}
	if !matchesAudience(claims.Audience, audiences) {
		return nil, errs.Unauthorized("pve.authorizeToken; invalid token audience %v", claims.Audience)
	}

	vmid, err := strconv.Atoi(claims.Meta[pveMetaVMID])
	if err != nil || vmid <= 0 {
		return nil, errs.Unauthorized("pve.authorizeToken; token has no valid %s", pveMetaVMID)
	}
	if want := fmt.Sprintf("spiffe://%s/%d", p.TrustDomain, vmid); claims.Subject != want {
		return nil, errs.Unauthorized("pve.authorizeToken; token subject %q does not match %q", claims.Subject, want)
	}
	if claims.UUID == "" {
		return nil, errs.Unauthorized("pve.authorizeToken; token has no uuid")
	}

	node := claims.Meta[pveMetaNode]
	if node == "" {
		return nil, errs.Unauthorized("pve.authorizeToken; token has no %s", pveMetaNode)
	}
	if !slices.Contains(p.AllowedNodes, node) {
		return nil, errs.Unauthorized("pve.authorizeToken; node %q is not allowed", node)
	}
	if !key.NamesNode(node) {
		return nil, errs.Unauthorized("pve.authorizeToken; token for node %q is signed with the key of node %q", node, key.Node())
	}

	return &pveIdentity{claims: &claims, VMID: vmid, Node: node}, nil
}

// grant returns the names the rules grant to the VM: DNS names and URIs. It
// fails if no rule matches or if the VM declares a name no rule allows.
func (p *PVE) grant(id *pveIdentity) (dnsNames []string, uris []*url.URL, err error) {
	matched := false
	var allowDeclared []string
	for _, r := range p.Rules {
		if !r.Match.matches(id) {
			continue
		}
		matched = true
		for _, tmpl := range r.DNSNames {
			name, err := p.expandName(tmpl, id)
			if err != nil {
				return nil, nil, err
			}
			dnsNames = appendUnique(dnsNames, name)
		}
		for _, tmpl := range r.URIs {
			s, err := p.expandName(tmpl, id)
			if err != nil {
				return nil, nil, err
			}
			u, err := url.Parse(s)
			if err != nil {
				return nil, nil, errors.Wrapf(err, "invalid granted uri %q", s)
			}
			uris = append(uris, u)
		}
		allowDeclared = append(allowDeclared, r.AllowDeclared...)
	}
	if !matched {
		return nil, nil, errors.Errorf("no rule matches VM %d (pool %q)", id.VMID, id.claims.Pool)
	}

	for _, svc := range id.claims.Services {
		name := strings.ToLower(strings.TrimSuffix(svc, "."))
		if !pveDeclaredAllowed(name, allowDeclared) {
			return nil, nil, errors.Errorf("VM %d declares %q, which no rule allows", id.VMID, svc)
		}
		dnsNames = appendUnique(dnsNames, name)
	}
	return dnsNames, uris, nil
}

func (p *PVE) expandName(tmpl string, id *pveIdentity) (string, error) {
	if strings.Contains(tmpl, "{name}") {
		name := strings.ToLower(id.claims.Name)
		if !pveDNSLabel.MatchString(name) {
			return "", errors.Errorf("VM %d name %q is not a single DNS label", id.VMID, id.claims.Name)
		}
		tmpl = strings.ReplaceAll(tmpl, "{name}", name)
	}
	return pveExpand(tmpl, "", id.VMID), nil
}

func pveExpand(tmpl, name string, vmid int) string {
	if name != "" {
		tmpl = strings.ReplaceAll(tmpl, "{name}", name)
	}
	return strings.ReplaceAll(tmpl, "{vmid}", strconv.Itoa(vmid))
}

// pveDeclaredAllowed reports whether a declared name is allowed by one of the
// patterns: an exact name, or "*.domain" for a single label under domain.
func pveDeclaredAllowed(name string, patterns []string) bool {
	if name == "" || strings.Contains(name, "*") {
		return false
	}
	for _, pat := range patterns {
		pat = strings.ToLower(strings.TrimSuffix(pat, "."))
		if suffix, ok := strings.CutPrefix(pat, "*."); ok {
			label, rest, found := strings.Cut(name, ".")
			if found && rest == suffix && pveDNSLabel.MatchString(label) {
				return true
			}
			continue
		}
		if name == pat {
			return true
		}
	}
	return false
}

func appendUnique(list []string, s string) []string {
	if slices.Contains(list, s) {
		return list
	}
	return append(list, s)
}

// AuthorizeSign validates a pve-imds token and returns the options used to
// sign the certificate.
func (p *PVE) AuthorizeSign(_ context.Context, token string) ([]SignOption, error) {
	id, err := p.authorizeToken(token, p.ctl.Audiences.Sign)
	if err != nil {
		return nil, errs.Wrap(http.StatusInternalServerError, err, "pve.AuthorizeSign")
	}

	dnsNames, uris, err := p.grant(id)
	if err != nil {
		return nil, errs.ForbiddenErr(err, "pve.AuthorizeSign; %s", err.Error())
	}
	spiffeID, err := url.Parse(id.claims.Subject)
	if err != nil {
		return nil, errs.Wrap(http.StatusUnauthorized, err, "pve.AuthorizeSign; invalid subject")
	}

	granted := &pveGrantedSANs{
		identity: spiffeID,
		dnsNames: dnsNames,
		uris:     uris,
	}

	commonName := id.claims.Name
	if len(dnsNames) > 0 {
		commonName = dnsNames[0]
	}
	data := x509util.CreateTemplateData(commonName, granted.all())
	data.Set("PVE", map[string]any{
		"VMID": id.VMID,
		"UUID": id.claims.UUID,
		"Name": id.claims.Name,
		"Node": id.Node,
		"Pool": id.claims.Pool,
		"Tags": id.claims.Tags,
	})
	if v, err := unsafeParseSigned(token); err == nil {
		data.SetToken(v)
	}
	granted.data = data

	templateOptions, err := TemplateOptions(p.Options, data)
	if err != nil {
		return nil, errs.Wrap(http.StatusInternalServerError, err, "pve.AuthorizeSign")
	}

	// The CSR must be bound to the token.
	if id.claims.Confirmation == nil || id.claims.Confirmation.Fingerprint == "" {
		return nil, errs.Unauthorized("pve.AuthorizeSign; token is not bound to a certificate request (cnf)")
	}

	return []SignOption{
		p,
		// The granted SANs validator narrows the template data to the subset
		// the request asks for; templates run after all request validators.
		csrFingerprintValidator(id.claims.Confirmation.Fingerprint),
		granted,
		pveKeyTypeValidator(p.KeyTypes),
		defaultPublicKeyValidator{},
		templateOptions,
		// modifiers / withOptions
		newProvisionerExtensionOption(TypePVE, p.Name, id.claims.UUID,
			"vmid", strconv.Itoa(id.VMID), "node", id.Node).WithControllerOptions(p.ctl),
		profileDefaultDuration(p.ctl.Claimer.DefaultTLSCertDuration()),
		// validators
		newValidityValidator(p.ctl.Claimer.MinTLSCertDuration(), p.ctl.Claimer.MaxTLSCertDuration()),
		newX509NamePolicyValidator(p.ctl.getPolicy().getX509()),
		p.ctl.newWebhookController(data, linkedca.Webhook_X509),
	}, nil
}

// AuthorizeRenew returns an error unless renewal was turned on in the
// provisioner claims.
func (p *PVE) AuthorizeRenew(ctx context.Context, cert *x509.Certificate) error {
	return p.ctl.AuthorizeRenew(ctx, cert)
}

// pveGrantedSANs validates that a certificate request asks only for granted
// names, and narrows the template's SANs to the ones it asks for. A request
// that asks for no names gets all of them. The VM's SPIFFE ID is always
// included.
type pveGrantedSANs struct {
	identity *url.URL
	dnsNames []string
	uris     []*url.URL
	data     x509util.TemplateData
}

func (g *pveGrantedSANs) all() []string {
	sans := slices.Clone(g.dnsNames)
	sans = append(sans, g.identity.String())
	for _, u := range g.uris {
		sans = append(sans, u.String())
	}
	return sans
}

// Valid implements CertificateRequestValidator.
func (g *pveGrantedSANs) Valid(cr *x509.CertificateRequest) error {
	if len(cr.IPAddresses) > 0 {
		return errs.Forbidden("certificate request IP addresses are not allowed: %v", cr.IPAddresses)
	}
	if len(cr.EmailAddresses) > 0 {
		return errs.Forbidden("certificate request email addresses are not allowed: %v", cr.EmailAddresses)
	}
	var requestedDNS, requestedURIs []string
	for _, d := range cr.DNSNames {
		d = strings.ToLower(d)
		if !slices.Contains(g.dnsNames, d) {
			return errs.Forbidden("certificate request asks for DNS name %q, which is not granted to this VM", d)
		}
		requestedDNS = appendUnique(requestedDNS, d)
	}
	for _, u := range cr.URIs {
		s := u.String()
		if s == g.identity.String() {
			continue
		}
		if !slices.ContainsFunc(g.uris, func(x *url.URL) bool { return x.String() == s }) {
			return errs.Forbidden("certificate request asks for URI %q, which is not granted to this VM", s)
		}
		requestedURIs = appendUnique(requestedURIs, s)
	}
	if len(requestedDNS) == 0 && len(requestedURIs) == 0 {
		return nil
	}
	// Narrow the SANs to the requested subset, keeping the identity.
	sans := slices.Concat(requestedDNS, []string{g.identity.String()}, requestedURIs)
	g.data.SetSANs(sans)
	if len(requestedDNS) > 0 {
		g.data.SetCommonName(requestedDNS[0])
	}
	return nil
}

// pveKeyTypeValidator restricts the certificate request key type.
type pveKeyTypeValidator []string

// Valid implements CertificateRequestValidator.
func (v pveKeyTypeValidator) Valid(cr *x509.CertificateRequest) error {
	if len(v) == 0 {
		return nil
	}
	var kt string
	switch cr.PublicKey.(type) {
	case *rsa.PublicKey:
		kt = "RSA"
	case *ecdsa.PublicKey:
		kt = "EC"
	case ed25519.PublicKey:
		kt = "OKP"
	}
	if !slices.Contains(v, kt) {
		return errs.Forbidden("certificate request key type %q is not allowed; allowed: %v", kt, []string(v))
	}
	return nil
}
