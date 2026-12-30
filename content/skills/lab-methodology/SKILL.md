---
name: lab-methodology
description: "Boot-to-root and CTF-category workflow for authorised labs: recon to flag, crypto/stego/rev/forensics triage, toy-proofed solvers. Covers the complete-recon bar and ranked-hypothesis loop for lab boxes, flag and write-up handling, shared-lab conduct, RSA/PRNG/ECC/symmetric crypto challenge triage, stego carrier ladders, and category routes with runnable toy fixtures (crackme, pcap, planted deleted file). Use when the work is a flag hunt on a lab or a CTF (HTB, THM, VulnHub, local, own infrastructure) or the task is a challenge file or box with a flag; client engagements follow the surface skills and their gates, not this playbook."
cwe: []
---

# Lab Methodology — Boot-to-Root and CTF Categories

A lab is a disposable, sanctioned target where the objective is a flag and a write-up.

**Toy first**: plant the weakness yourself (a small-`e` RSA message, a hidden LSB payload, a one-line capture), run the exact solver on it, and require it to return the planted flag. Only then run it on the challenge.

## Client vs lab

| | Lab / CTF | Client engagement |
|---|---|---|
| Authority | The scope item the engagement lists (box, range, challenge), or your own infrastructure (`--own`) | ROE, named targets, windows, contacts |
| Gates | `ctf` mode approves and logs nearly every gate, `destructive` included, so prefer the non-destructive form (read over delete, copy over move); the `Gate policy:` line states exceptions | Gates wait for the operator; unknown destinations open `scope` gates |
| `crack` gate | The operator's alone in every mode, `ctf` included, but for a word list the rules of engagement name: free clues first, name them in `tried` | Same |
| Credentials and flags | Values in `evidence/` files; the secret gate is off on labs but the habit holds (`rules/core.md` §8) | Secret gate on: literal secrets are refused in text fields |
| Disruption | A crashed or reset disposable box costs you time | A crashed client system is an incident; destructive and `noise` steps are gated |
| Output | `analysis.md` + `writeup.md` for yourself | Findings, evidence and reports a client reads |
| Shared platforms | Other players share the infrastructure: touch only your instance | Not applicable |

Lab habits (public kernel exploits, spraying, creating accounts, resets, wholesale cracking) do not become client procedure: `references/boot-to-root.md` § Lab habits.

## Method

1. **Orient**: scope item, mode, deliverables, flag locations. Done when you can say what you own and what ends the task.
2. **Classify** the task: a box (network target) → `references/boot-to-root.md`; a file or service challenge → its category (table below).
3. **Run the category loop**: identify, hypothesise, toy-proof, run, verify (each reference ends with its completion criterion).
4. **Record as you go**: proof commands tee'd to `evidence/`, dead ends with the invariant that never changed (`rules/core.md` §9), flags in files.
5. **Write up**: chain from first observation to flag, informative dead ends, the lesson.

## Using the references

| Area | Reference |
|---|---|
| A box to root: complete recon, service-by-service enumeration, foothold, stabilise, privesc, flags, shared-lab conduct | `references/boot-to-root.md` |
| `n`/`e`/`c` values, PRNG outputs, ECDSA signatures or an unknown ciphertext: triage table, `crack` gate boundary, runnable known-positive toys | `references/crypto-triage.md` |
| An image, audio file or text that hides something: carrier ladder, tool-independent extraction proofs, negative control | `references/stego-triage.md` |
| A crackme, pwn service, capture, web, misc or OSINT challenge: routes with the crackme and pcap toys | `references/category-routes.md` |

## Category map

| Category | Go to |
|---|---|
| Web | `skill_load('web-methodology')` and the `web-*` skills |
| Network box, Linux/Windows host | `references/boot-to-root.md`, then `skill_load('internal-methodology')`, `skill_load('windows-host-methodology')` / `skill_load('linux-host-methodology')` |
| Active Directory box | `skill_load('ad-methodology')` |
| Reverse engineering, pwn, firmware | `skill_load('binary-methodology')` (`references/category-routes.md` for toy proofs) |
| Forensics (disk, memory, logs, pcap) | `skill_load('forensics-methodology')` |
| Crypto | `references/crypto-triage.md`; web TLS/padding oracle in a real app is `skill_load('web-crypto')` |
| Stego / media | `references/stego-triage.md` |
| OSINT | `skill_load('osint-methodology')` (passive only) |
| Known-CVE box | `skill_load('cve-research')` |
| Blockchain: a contract, an Anchor program or a Circom circuit | `skill_load('web3-methodology')` |
