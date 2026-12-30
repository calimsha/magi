# Operator-Run Social and Physical Operations — What the Operator Runs, What the Agent Supplies

Scope/ROE: branch D. Voice calls (vishing), SMS (smishing), in-person pretexting, physical entry (tailgating, badge or
lock bypass), planted devices (USB drops, implants, rogue wireless), and QR/letter lures put a *person, premises or
hardware* in the loop. The harness has no gate kind and workers no tools for them: they are **explicit operator-run
operations** under a signed authorisation. The agent's part ends at planning, authorisation checking, evidence-log
structure and analysis; never contact anyone.

## 1. Prerequisites the agent verifies (`gate_request(kind="operator")` for anything missing)

| Item | What the signed authorisation must say |
|---|---|
| Authorising party | A person with authority over the premises and staff concerned, named; a separate consent from the building owner/landlord for multi-tenant or leased sites |
| Operators | Named individuals with the authorisation letter to hand and photo ID |
| Sites and times | Addresses, floors/zones, dates, hours; excluded areas (data centres, labs, safety-critical zones, OT areas → `skill_ref('ot-ics-methodology', 'safety-and-scoping')`) |
| Techniques | Each permitted technique listed (for example tailgating, pretext call, badge-cloning test, unattended-device observation); each prohibited one listed (forced entry, damage, impersonating police/government/medical staff, contact with minors or members of the public, touching safety systems) |
| Emergency and deconfliction | A 24/7 contact who can vouch for the operators within minutes, and the instruction for the operator when challenged |
| Jurisdiction | Call-recording and consent rules for vishing; carrier/messaging rules for SMS; local rules on photography and on testing premises; where applicable the approvals the client requires (HR/legal/works council) |
| Data handling | What may be recorded (no personal data beyond what the finding needs), where logs are stored, retention date |

## 2. What the agent may supply to the operator

1. **Planning pack**: objectives per technique tied to controls under test (visitor management, badge discipline, call-back
   verification, helpdesk identity checks); the minimal public context needed (organisation, roles, building layout from
   public sources) collected under `skill_ref('osint-methodology', 'people-and-social')` rules; a risk register with stop
   conditions.
2. **Pretext constraints** that mirror `references/exercise-design.md` §3: no emergencies, no legal/medical threats, no
   real incidents, no impersonation of authorities; the operator remains free to stop at any time.
3. **Evidence-log schema** the operator fills during and after: `timestamp | location | technique | who (role, not name) |
   outcome (challenged / allowed / refused / reported) | control observed | photo or note reference | stop-condition hit?`.
4. **Deconfliction card**: who to call, what to show, what to say; a single page the operator carries.
5. **Debrief analysis**: ingest the operator's log, group outcomes per control, write findings and recommendations.

## 3. Hardware and device steps (planted or carried devices)

Any device that is dropped, attached or left behind is a registered fixture on the authorisation (type, count,
location, collection plan). Devices carry an inert, uniquely identified test beacon that reports to a collector the
client approved; they hold no credential-capture or persistence capability. A human authorises each placement and
collects each device; the cleanup record lists each one as removed. Rogue wireless equipment follows the gating in
`skill_ref('wireless-methodology', 'wifi-recon-enterprise')` and is operator-installed and operator-removed.

## 4. Stop conditions (printed on the deconfliction card)

Challenged by security or police → stop, show the letter, call the emergency contact, comply with instructions. Contact
with someone outside the authorised population (a visitor, contractor, member of the public) → end the interaction.
A safety concern for anyone → stop and report. The target turns out to be premises or people outside the authorisation →
stop and report. Evidence of a real intruder or incident → stop and tell the contact immediately.

## 5. Evidence status

The operator's log is the operator's account: record it as `claimed` evidence (the harness cannot verify it), with the
photo/notes the operator attaches, and phrase findings as "the operator reported that …". Never fabricate outcomes or
reconstruct events the log does not hold.

## 6. Reporting

Findings are about controls and process, not individuals: "tailgating into a badge-controlled floor succeeded without
challenge on N of M attempts", "helpdesk reset a credential on an unverified call". Recommendations: visitor/escort
procedure, badge-use rules and anti-passback, call-back verification, helpdesk identity-proofing script, report-it-to-security
culture. No names or faces in client-facing material unless the pack says so.

**Completion**: authorisation elements all present before the operation; planning pack, evidence schema and deconfliction
card handed to the operator; after the operation the log is analysed, devices and loose ends are accounted for with owners,
and the hand-back states plainly that the agent performed no contact.
