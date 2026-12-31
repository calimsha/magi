
# Cloud Azure Key Vault — Access Models, Secret Reads & Network Restrictions

Monitor, Sentinel, Defender & Monitor-Based Phishing → `references/security-monitoring-sentinel.md`.

**Operator-provisioned tools:** check `command -v azurehound`. These commands are absent from the
Exegol FULL image; if missing in the assigned pod, hand back the exact prerequisite. Workers never
install tools (core.md §5).

## Key Vault

App Service/Function/VM managed identities
are usually configured to pull runtime credentials from Key Vault. URLs
follow `https://<vault-name>.vault.azure.net/<object-type>/<object-name>/<object-version>`
where `object-type` is `keys`, `secrets`, or `certificates`; a separate
`https://<hsm-name>.managedhsm.azure.net/...` namespace exists for
Managed HSM pools. Vault and object names are globally unique:
enumerate/guess them during recon. What such a name gives away, and whose vault it is:
`references/databases-files.md` § Azure service hostnames.

### Two access-control models, two planes

Every vault picks one of two permission models at creation time, and
the choice changes what a role grant means:

- **Vault access policy** (legacy) — a list of principal-to-permission
  mappings stored directly on the vault resource itself
  (key/secret/certificate/storage permissions, independently granted).
- **Azure RBAC** (current default) — standard
  Azure role assignments scoped to the vault or a parent scope, using
  the built-in Key Vault roles (Reader, Secrets User, Secrets Officer,
  Crypto User, Crypto Officer, Certificates Officer, Administrator,
  etc.).

Access is additionally split across two **planes**:

- **Management plane** (`management.azure.com`) — manages the vault
  resource *and its access policies*. Only Azure RBAC governs this
  plane, regardless of which model the vault's data plane uses.
- **Data plane** (`<vault-name>.vault.azure.net`) — reads/writes the
  actual keys, secrets, and certificates. Governed by whichever model
  (access policy or RBAC) the vault was configured with.

A principal with a data-plane-agnostic management-plane
role like **Contributor** can write a new access policy for itself (or
its own object ID) on any access-policy-model vault, then use that
self-granted policy to read every secret inside — `Microsoft.KeyVault/
vaults/write` is functionally a path to full secret disclosure on any
vault still using access policies, independent of whatever data-plane
permissions that principal started with:

```bash
# If accessPolicies is present in the output, the vault is exploitable this way
az keyvault show --name <vault-name>
az ad signed-in-user show --query id --output tsv

az keyvault set-policy \
  --name <vault-name> \
  --object-id <your-object-id> \
  --key-permissions all \
  --secret-permissions all \
  --certificate-permissions all \
  --storage-permissions all
```

RBAC-model vaults close this specific escalation — access-policy writes
don't exist on them; data-plane access there requires an actual RBAC role
assignment scoped to the vault (or an inherited higher scope).

### What's readable/listable at different privilege levels

Reading a
secret's *value*, listing what secrets *exist*, and managing the vault's
*policy* are three separate grants; check each independently:

```bash
# Enumeration (any of these can be independently permitted or denied)
az keyvault list                                             # vaults in the subscription
az keyvault show --name <KeyVaultName>                        # config, incl. accessPolicies if present
az keyvault key list --vault-name <KeyVaultName>               # key names/metadata only
az keyvault secret list --vault-name <KeyVaultName>              # secret names/metadata only
az keyvault certificate list --vault-name <KeyVaultName>           # certificate names/metadata only
az keyvault secret list-versions --vault-name <KeyVaultName> --name <SecretName>
az keyvault list-deleted                                       # soft-deleted vaults
az role assignment list --include-inherited \
  --scope "/subscriptions/<sub>/resourceGroups/<rg>/providers/Microsoft.KeyVault/vaults/<vault-name>"

# Reading actual secret material — the privilege boundary that matters most
az keyvault secret show --vault-name <KeyVaultName> --name <SecretName>
az keyvault secret show --id https://<KeyVaultName>.vault.azure.net/secrets/<SecretName>/<idOldVersion>  # old versions too
```

Key `Microsoft.KeyVault/vaults/...` data-plane permissions to map
during privilege review:

- **`secrets/getSecret/action`** — read a secret's plaintext value
  (including old versions by ID).
- **`keys/encrypt/action` / `keys/decrypt/action`** — use a key without
  ever exporting it; `decrypt` in particular turns the vault into an
  oracle for anything encrypted with that key elsewhere.
- **`secrets/setSecret/action`** — write/overwrite a secret value,
  useful for backdooring an app that reads a known secret name at
  runtime.
- **`secrets/delete`, `keys/delete`, `certificates/delete`** — moves
  the object to a recoverable "soft-delete" state (not gone yet).
- **`secrets/purge/action`, `keys/purge/action`,
  `certificates/purge/action`** — permanently, unrecoverably destroys
  the object; only meaningful once soft-deleted, and only possible if
  purge protection is disabled on the vault (see below).
- **`secrets/restore/action`, `keys/recover/action`** — restore
  from a soft-deleted state / backup.

Vault secrets are frequently other systems' credentials (connection
strings, API keys, TLS certificate private keys, other services' client
secrets); a certificate object includes the private key, usable for
client-certificate authentication or TLS impersonation. After finding
data-plane read access, enumerate which identities/apps read from this
vault next.

### Network restrictions and deletion protection

Firewall rules can scope data-plane operations to specific virtual
networks or IPv4 ranges (`az keyvault show --name <vault> --query
networkAcls`); this restriction is enforced even through the Azure
portal, so a login outside the allowed range can't list vault contents
regardless of RBAC/policy grants — check before assuming a
network block is bypassable with the right role alone. A private
endpoint can also scope access to a private connection. Separately,
every vault has a minimum 7-day deletion delay, and **purge
protection** — which, once enabled, cannot be disabled — determines
whether a soft-deleted object/vault can be purged outright during that
retention window; a vault created with purge protection disabled
allows immediate, unrecoverable destruction of its contents by anyone
with purge rights.

If a principal has enough permission to read secret values but is
blocked by network ACLs, and also has permission to modify those ACLs,
adding an attacker-controlled IP to the allow-list resolves the
mismatch:

```bash
az keyvault network-rule list --name <vault-name>
az keyvault network-rule add --name <vault-name> --ip-address <your-ip>
```

Check for this combination (data read + network-rule
write).
