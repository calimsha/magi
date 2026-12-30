# Cloud GCP IAM Guardrails — Conditions, Tags, Deny Policies, PAB & VPC-SC

**Operator-provisioned tools:** check `command -v gcloud`. These commands are absent from the Exegol
FULL image; if missing in the assigned pod, hand back the exact prerequisite. Workers never install
tools (core.md §5).

Read before scoring a chain as blocked, or as live, past a guardrail; each is settled by one real
read-only call.

## IAM Conditions on role bindings

A binding with a `condition` is **conditional access, not an unconditional grant**: the
expression (CEL) is evaluated on every request, so a token minted earlier must still
satisfy it at use time. Common shapes: `request.time < timestamp("2026-12-31T23:59:59Z")`
(time-boxed access), `resource.name.startsWith("projects/my-project/")`,
`api.getAttribute(...)` attribute conditions.

- **Support limits decide reachability**: conditional bindings are rejected on the basic
  roles (Owner/Editor/Viewer) and are only allowed on the resource types/services that
  allow conditional role bindings;
  individual permissions may not support condition keys either. When mapping a chain, read
  each binding's `condition` — treat a conditional grant as scoped, not unconditional.
- Enumeration: `gcloud <level> get-iam-policy <id> --format=json` (bindings carry
  `condition`), or `gcloud asset search-all-iam-policies --scope organizations/<org>` for
  the org-wide view; conditions appear in the policy JSON.

### Tag conditions are satisfied by whoever can bind the tag

**Assumption:** a tag such as `env=dev` states a fact only administrators control. **Signal:**
`resource.matchTag`, `matchTagId` or `hasTagKey` in a binding's or a deny rule's condition, and
tag roles on your identity. **Where:** `gcloud resource-manager tags bindings list
--parent=<full-resource-name> --effective`; tags inherit from ancestors and a child can override
them. **Test:** `testIamPermissions` for `resourcemanager.tagValueBindings.create` on the tag
value and the resource type's `createTagBinding` on the resource (`roles/resourcemanager.tagUser`
on both). **Proof** (sign-off, a disposable resource: the tag also flips every other condition
and Org Policy rule keyed on it):

```bash
gcloud resource-manager tags bindings create --tag-value=tagValues/<ID> --location=<ZONE> \
  --parent=//compute.googleapis.com/projects/<PROJECT_NUMBER>/zones/<ZONE>/instances/<INSTANCE_ID>
# retry the denied read-only call after 2-7 minutes, then `bindings delete` with the same flags
```

The same call turns from denied to allowed. **Not it:** an unconditional binding already grants
the role; labels and network tags are not IAM tags. **Siblings:** escaping a tag-conditioned deny
rule by overriding the tag; Org Policy rules scoped by tag.

## Deny policies stop only the permissions they can name

**Assumption:** a deny rule forbids the action, so the chain is dead. **Signal:** a rule seems to
cover a step of your chain ("key creation is denied"). **Where:** for the project, each folder
and the organization:

```bash
gcloud iam policies list --kind=denypolicies \
  --attachment-point=cloudresourcemanager.googleapis.com/projects/<PROJECT_ID>
gcloud iam policies get <POLICY_ID> --kind=denypolicies --attachment-point=<same> --format=json
```

`folders/<FOLDER_ID>` and `organizations/<ORG_ID>` take the same form; only the REST API wants
the value URL-encoded (`%2F`).

Read `deniedPrincipals`, `deniedPermissions` (`iam.googleapis.com/serviceAccountKeys.create`
form), `exceptionPrincipals`, `exceptionPermissions` and `denialCondition`. **Gaps:** only
permissions on the supported list
can be denied; a sibling permission with the same effect may be left out of the rule (`signJwt`
beside `getAccessToken`); an excepted group you can join or manage; a condition can test only
resource tags (above). **Test:** read the rules (`iam.denypolicies.list`/`.get`), then make one
call with the permission the rule leaves out, read-only where one exists; a call that mints a
credential (`signJwt`) needs sign-off. **Proof:** the call succeeds
although the rule reads as covering it. **Not it:** a condition on an allow binding is not a deny
policy; a child's allow never overrides a parent's deny.

## Principal Access Boundaries block less than their resource list suggests

**Assumption:** a principal under a PAB reaches nothing outside its listed resources. **Signal:**
the organization has PABs and a chain leads out of them. **Where:** `gcloud iam
principal-access-boundary-policies list --organization=<ORG_ID> --location=global`, then
`describe` for rules and `details.enforcementVersion`; `gcloud iam policy-bindings list
--organization=<ORG_ID> --location=global` (also per folder and project) for each binding's
principal set and condition. **Gaps:**

- Only permissions on the version's blocked list
  are blocked; a policy pinned to an old version leaves later additions open.
- A project's principal set holds service accounts, workload identity pools and agent identities,
  not Google Accounts: a user granted a role outside the boundary keeps it.
- A binding conditioned on `principal.type` or `principal.subject` skips the rest. Agent
  identities are their own type (`iam.googleapis.com/AgentPoolIdentity`), so
  `== ServiceAccount` leaves them out.

**Test:** with a principal of the set that already holds a role outside the boundary, make one
read-only call whose permission is not on the list; nothing is created or changed. It needs read
on PABs and policy bindings plus that call's permission. **Proof:** the call succeeds; record the
version and permission. **Not it:** a permission no allow policy grants (a PAB grants nothing).
Several PABs on one principal add up, so a second one widens access.

## VPC Service Controls — perimeters and actual token reachability

VPC Service Controls (VPC-SC) is a guardrail **on top of IAM**: a service perimeter
denies API requests to protected services when they originate outside the perimeter —
**including requests carrying a fully valid, IAM-authorized token** (a stolen SA key or
OAuth token replayed from an attacker network is denied). Consequences for chain scoring:

- An IAM-reachable chain (impersonated SA, metadata-server token, cross-project pivot) can
  be **blocked in practice** by a perimeter covering the target service — and a perimeter in
  **dry-run mode only logs** violations, so the same chain is live there.

- **Perimeter bridges** and **ingress/egress rules** (with access levels) carve exceptions —
  a bridge between two perimeters permits exactly the cross-perimeter movement a naive
  "blocked" verdict would miss.

- Only supported products/services
  are enforced; anything else is not protected by the perimeter.

Enumerate, then **actually test token reachability**:

```bash
gcloud access-context-manager policies list
gcloud access-context-manager perimeters list --policy <policy-id>
gcloud access-context-manager perimeters describe <perimeter> --policy <policy-id>   # status = enforced; spec = proposed/dry-run (useDryRunSpec)

# IAM-only check — does NOT account for VPC-SC:
gcloud iam list-testable-permissions <resource>     # / testIamPermissions / Asset Inventory

# Actual reachability: make the real (read-only) API call and read the error — a VPC-SC
# denial returns PERMISSION_DENIED naming the violated perimeter:
gcloud storage ls gs://<protected-bucket>           # from outside the perimeter
# Dry-run violations are queryable in Cloud Logging (VPC_SERVICE_CONTROLS violation entries)
```

Rule: `testIamPermissions`, Asset Inventory and `analyzeIamPolicy` answer **IAM only**.
Before scoring a chain that touches a protected service as reachable — or blocked —
confirm with one real read-only call (or the dry-run violation log).

## Next steps

- The escalation a guardrail was meant to stop → `references/iam-privesc-orgpolicy.md`
- Which actions are logged before anything noisy → `references/security-detection-scc-logging.md`
