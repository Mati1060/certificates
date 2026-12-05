# Mati1060/certificates: step-ca with a PVE provisioner

This fork of [smallstep/certificates](https://github.com/smallstep/certificates) adds one
provisioner type, `PVE`. It issues X.509 server certificates to QEMU VMs on a Proxmox VE
cluster, which prove who they are with an identity token from our
[pve-imds fork](https://github.com/Mati1060/pve-imds). Everything else is upstream step-ca.

## What the fork changes

| File | Change |
| --- | --- |
| `authority/provisioner/pve.go` | New: config, token validation, name rules, sign options |
| `authority/provisioner/pve_keyset.go` | New: fetches, verifies and caches the pve-imds key set |
| `authority/provisioner/pve_test.go`, `authority/pve_test.go` | New: unit tests and an end-to-end issuance through the authority |
| `authority/provisioner/provisioner.go` | `TypePVE = 100`, its name, and the `"pve"` case in the list decoder |
| `FORK.md` | This file |
| `.github/workflows/mirror.yaml` | New: pushes every branch and tag to git.mati1060.com on each push |

The type number 100 is written into each certificate's step extension; it is far from
upstream's next values.

## How a VM gets a certificate

1. The VM makes a key and a CSR whose common name is its SPIFFE ID
   (`spiffe://<trustDomain>/<vmid>`), which is what `step ca sign --token` expects for a
   token type it doesn't know. SANs in the CSR are optional.
2. It asks pve-imds for a token with audience `https://<ca>/1.0/sign#pve/<provisioner name>`
   and the SHA-256 of the CSR.
3. It sends token and CSR to `/1.0/sign`. step-ca finds the provisioner through the
   audience fragment, verifies the token, works out the names the VM is granted, and signs.

### Token checks

A token is accepted only if all of these hold:

1. It has one signature, `alg` is `RS256`, and `kid` names a key in the key set.
2. That key's `x5c` chains to a pinned cluster root, the certificate holds the key, and `kid`
   is the key's RFC 7638 thumbprint. The node certificate must be within its validity period.
3. The signature verifies.
4. `iat`, `exp` and `jti` are present, `exp - iat` is at most 5 minutes, and the token is
   valid now with 30 seconds of leeway.
5. `aud` is this CA's sign URL for this provisioner.
6. `sub` is `spiffe://<trustDomain>/<meta.pve:vmid>`, and `uuid` is set.
7. `meta.pve:node` is in `allowedNodes`, and the signing key's certificate is issued to that
   node (a DNS SAN, or the first label of the CN).
8. `cnf` is present and matches the SHA-256 of the CSR.
9. `jti` has not been used before on this CA instance (step-ca's existing reuse check).

### The key set

The CA fetches the key set from `jwksURL`, normally pve-imds at
`http://169.254.169.254/.well-known/jwks.json`, without any proxy. It keeps it for 10
minutes, fetches again on an unknown `kid` at most every 10 seconds, and refuses tokens if a
stale key set can't be refreshed. A key that fails verification is dropped, so tokens signed
with it fail.

## Configuration

`ca.json` only. Remote provisioner management (`enableAdmin`, linkedca) can't hold this type.

```json
{
  "type": "PVE",
  "name": "px",
  "jwksURL": "http://169.254.169.254/.well-known/jwks.json",
  "clusterRoots": "<base64 of /etc/pve/pve-root-ca.pem>",
  "trustDomain": "px.mati1060.com",
  "allowedNodes": ["px1", "px2", "px3"],
  "rules": [
    {
      "match": { "pool": "relay" },
      "dnsNames": ["{name}.example.internal"],
      "allowDeclared": ["relay.anycast", "*.svc.example.internal"]
    },
    {
      "match": { "tags": ["netbird"] },
      "uris": ["spiffe://mati1060.com/vm/{vmid}"]
    }
  ],
  "keyTypes": ["RSA"],
  "claims": { "defaultTLSCertDuration": "24h", "maxTLSCertDuration": "24h" }
}
```

| Field | Meaning |
| --- | --- |
| `jwksURL` | Where to fetch the pve-imds key set |
| `clusterRoots` | PEM of the Proxmox cluster root CA(s), base64 encoded like other `[]byte` fields in `ca.json` |
| `trustDomain` | pve-imds trust domain. Set it to one value per cluster in pve-imds, or the SPIFFE ID changes on migration |
| `allowedNodes` | Node names whose tokens are accepted. Remove a node here when it leaves the cluster |
| `rules` | Required. A VM no rule matches gets no certificate |
| `keyTypes` | Optional. Restricts CSR keys to `RSA`, `EC` and/or `OKP`; use `["RSA"]` on the RSA CA |
| `claims.disableRenewal` | Defaults to `true` for `PVE`, so `step ca renew` is refused. VMs reissue with a fresh token instead, so the rules are evaluated every time |

### Rules

- `match` takes `pool`, `tags` (registered tags, all required) and `vmids` (any of). Every
  condition given must hold, and a rule with an empty `match` is refused at startup.
- `dnsNames` and `uris` are granted to every matching VM. `{name}` is the VM name, which must
  then be a single DNS label, and `{vmid}` is the VM ID.
- `allowDeclared` lists names a VM may claim in the services block of its Notes: exact names,
  or `*.domain` for one label directly under `domain`.
- The granted set is the union over all matching rules. If the VM declares a name no rule
  allows, the request fails and the error names it.
- The certificate always carries the VM's SPIFFE ID as a URI SAN.
- A CSR may ask for a subset of the granted names; the certificate then holds that subset
  plus the SPIFFE ID. A CSR that asks for anything else, or for any IP or email address, is
  refused. A CSR with no SANs gets every granted name.
- The CN is the first granted (or requested) DNS name, or the VM name if there are none.
- Templates see the names as `.SANs`, and the VM as `.PVE` (`VMID`, `UUID`, `Name`, `Node`,
  `Pool`, `Tags`). The `options.x509` name policy and webhooks still apply on top.

The step extension records the provisioner, the VM UUID as the credential ID, and the VMID and
node as key/value pairs.

## What pve-imds has to add

Today pve-imds signs `sub`, `aud`, `iat`, `exp`, `jti`, `uuid`, `name`, `hostname` and `meta`
(`pve:vmid`, `pve:node` and the tags). This provisioner also needs:

| Change | Claim / field |
| --- | --- |
| Node certificate on each key set entry | `x5c` (the node's `pve-ssl.pem`) |
| CSR hash accepted on the token request, returned in the token | `cnf: {"x5rt#S256": "<base64url SHA-256 of the DER CSR>"}` |
| Resource pool | `pool` |
| Tags that are registered tags in `datacenter.cfg` | `registered_tags` |
| Names from the `<!--#services` block in the VM Notes | `services` |

Until `x5c` and `cnf` exist, every token is refused.

## Carrying the fork

- Each fork branch is the patch on top of one upstream release tag, named `pve/<tag>`, for
  example `pve/v0.30.2`. Releases are tagged `<tag>-pve.<n>`, for example `v0.30.2-pve.1`.
- For a new upstream release: `git fetch upstream --tags`, branch `pve/<new tag>` from it,
  `git cherry-pick` the fork commits, and run `go test ./...`. Upstream security releases
  should be picked up the same day.
- Build with `CGO_ENABLED=0 go build -o step-ca ./cmd/step-ca`. That leaves out the YubiKey
  and PKCS #11 KMS, which need cgo; file-based keys work.

## Packaging and deployment

- **Source:** GitHub is the source of truth, so syncing with upstream stays easy. The
  `mirror` workflow pushes all branches and tags to `git.mati1060.com/Mati1060/certificates`
  on every push (deletions included), the same way pve-imds is mirrored, so builds don't
  depend on GitHub being up. It needs the `MIRROR_USERNAME` and `MIRROR_TOKEN` repository
  secrets, and the Forgejo repository must be a normal repository, not a pull mirror. GitHub
  only runs it for a push to a branch that holds the workflow, so keep the commit on each
  `pve/<tag>` branch; a manual run from `master` mirrors everything.
- **Package:** a `packaging/step-ca-deb` repository on the pattern of `pve-imds-deb` builds
  the tagged fork with `CGO_ENABLED=0` and publishes it to the Forgejo Debian registry.
  Version `0.30.2+pve1-1` sorts above upstream `0.30.2` and below `0.30.3`. The package should
  carry the name `step-ca` and conflict with/replace Smallstep's package, so the existing unit
  and paths keep working, and apt should pin it to the Forgejo repository.
- **step-ca as code:** the rebuild installs that package and renders `ca.json` with the `PVE`
  provisioners (one per CA: normal, RSA with `keyTypes: ["RSA"]`, and netbird), with
  `enableAdmin` off.
