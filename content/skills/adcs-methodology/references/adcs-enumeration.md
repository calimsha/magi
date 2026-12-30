# ADCS — Enumeration, Scope & ROE

Scope/ROE and severity caveats: see `adcs-methodology`. Cert
request/issuance is logged, attributable activity (CA issuance logs, Windows
Security 4886/4887/4888/4870). ESC6/ESC7 (`EDITF_ATTRIBUTESUBJECTALTNAME2`)
needs a disruptive `CertSvc` restart on the CA — flag first. Techniques that
rewrite an AD attribute (UPN, `altSecurityIdentities`, `dNSHostName`, template
config, CA officer list) need an explicit revert step — plan it up front.

Certipy commands are Certipy 5.1.0 (check `certipy -h` per subcommand):
named `-u user@domain`/`-p`/`-hashes`/`-target`/`-ca` options, no positional
`domain/user:pass@host` target, `-alt`, `-save-old`, `-configuration` or `--application-policies`;
run as `/opt/tools/Certipy/venv/bin/certipy`. Tools marked operator-provisioned are not in the image:
`command -v` first, hand back the prerequisite if absent. ntlmrelayx/certipy relay receivers:
`skill_ref('ad-methodology', 'relay-lateral-movement')` § Listener Ports.

## Scope

- **Template misconfigs (SAN/purpose)** — ESC1, ESC2, ESC3, ESC4, ESC13, ESC15/EKUwu, ESC17 (Server-Auth EKU + SAN → TLS MITM).
- **Cert-to-account binding / identity confusion** — ESC9 (no security extension), ESC10 (weak StrongCertificateBindingEnforcement/CertificateMappingMethods), ESC14 (altSecurityIdentities), ESC16 (security extension disabled CA-wide), Certifried CVE-2022-26923 (dNSHostName/SPN).
- **CA / PKI-object ACL abuse** — ESC5 (object ACLs), ESC6 (EDITF_ATTRIBUTESUBJECTALTNAME2), ESC7 (ManageCA/ManageCertificates), ESC12 (YubiHSM shell).
- **Relay** — ESC8 (web-enrollment), ESC11 (RPC).
- **Forgery + conversion** — golden-certificate from a stolen CA private key; Pass-the-Certificate + UnPAC-the-Hash (cert → TGT/NT hash). Tooling: Certify/Certipy/bloodyAD/PowerView.


## ADCS Enumeration

Confirm AD CS is present and map its enrollment services/templates before
targeting a specific ESC.

```bash
# Cert Publishers group membership usually = CA/PKI servers
net rpc group members "Cert Publishers" -U "DOMAIN"/"User"%"Password" -S "$DC_HOST"   # UNIX-like
net group "Cert Publishers" /domain                                                     # Windows

# NetExec adcs module
netexec ldap "$DC_HOST" -d "$DOMAIN" -u "$USER" -p "$PASSWORD" -M adcs

# Raw LDAP query for pKIEnrollmentService objects (CA name, dNSHostName)
ldapsearch -H ldap://$DC_HOST -x -LLL -D 'CN=<user>,OU=Users,DC=domain,DC=local' -w '<password>' \
  -b "CN=Enrollment Services,CN=Public Key Services,CN=Services,CN=CONFIGURATION,DC=domain,DC=local" dNSHostName

# Certipy 5 — full enumeration to text + JSON files, then the vulnerable-only view
/opt/tools/Certipy/venv/bin/certipy find -u "$USER@$DOMAIN" -p "$PASSWORD" -dc-ip "$DC_IP" -text -json -output "certipy_$DOMAIN"
/opt/tools/Certipy/venv/bin/certipy find -u "$USER@$DOMAIN" -p "$PASSWORD" -dc-ip "$DC_IP" -vulnerable -stdout

# Certify (Windows)
Certify.exe cas
Certify.exe find /vulnerable
Certify.exe find /vulnerable /currentuser   # includes groups the current token is a member of

# Relayed-LDAP ADCS dump (useful mid-relay, no creds needed if a session is already relayed)
ntlmrelayx.py -t "ldap://$DC_HOST" --dump-adcs <RECEIVER>
```

By default Certipy uses LDAPS (`-ldap-scheme ldap` to force LDAP). Certipy only
inspects the CA host itself — it does **not** enumerate Web Enrollment
hosted on a separate, delegated IIS server (ESC8: `references/adcs-relay-forgery.md`), and its
`Web Enrollment` lines for the CA host rest on an anonymous request: confirm
the endpoint with an authenticated one before anything is built on it (ESC8,
`references/adcs-relay-forgery.md`).

Certipy 5 has no BloodHound output (`find` writes text, JSON or CSV only). For AD CS nodes and
edges in BloodHound CE use a CE collector that gathers them — SharpHound v2, `rusthound-ce`, or
`certihound` (`/root/.local/share/pipx/venvs/netexec/bin/certihound -d "$DOMAIN" -u "$USER" -p
"$PASSWORD" --dc "$DC_IP" -o <OUTDIR>`); `bloodhound-ce-python` collects no AD CS objects
(`skill_ref('ad-methodology', 'recon-bloodhound')` § BloodHound Collection & Analysis).

**Enrollment prerequisites**: a template requiring
`CT_FLAG_SUBJECT_ALT_REQUIRE_DNS`/`_DOMAIN_DNS` needs the enrollee's
`dNSHostName` set — users don't have one, computers only get one once
domain-joined (not just created). A template requiring
`CT_FLAG_SUBJECT_ALT_REQUIRE_EMAIL` needs `mail` set —
rare by default, especially for computers.
