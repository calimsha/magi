"""A ledger whose workers wrote down how they got in: hops, a finding's title, where a credential was found, a cleanup
item, a gate's step and a listener's purpose all carry technique. `NARRATIVE` is that wording, which a planner's view
of the ledger must not carry."""
from fixtures.ledger_seed import chainlink, cleaned, seed

NARRATIVE = ("gadget", "deserialization", "upload", "svcweb", "RCE", "shell", "sudoers", "pass-the-hash", "dropper",
             "rev.ps1", "weaponised", "config.php", "cmd=id", "arbitrary file read", "Sudo wildcard", "dumped")


def narrated(s):
    """Record it on the open store `s`, a lab's with no coverage yet; returns `s`."""
    seed(s, "10.0.0.5", "10.0.0.6")
    s.apply({"kind": "map.upsert_host", "host": "10.0.0.5", "hostnames": ["web.local"],
             "ports": ["22/tcp:ssh:OpenSSH:9.6", "80/tcp:http:nginx:1.24"], "facts": ["reach=direct|tcp connect 80"]})
    s.apply({"kind": "map.upsert_host", "host": "10.0.0.6", "ports": ["445/tcp:microsoft-ds"]})
    s.apply({"kind": "cred.set", "cred": "evidence/owen.pw", "type": "password", "username": "owen",
             "found_on": "10.0.0.5 /opt/app/config.php (read through the gadget-chain shell)", "valid_on": ["10.0.0.5"]})
    s.apply({"kind": "cred.set", "cred": "evidence/root.hash", "type": "hash", "username": "root",
             "found_on": "10.0.0.5 /etc/shadow (dumped through the sudo wildcard read)", "suspected_on": ["10.0.0.6"]})
    s.apply({"kind": "finding.add", "title": "Pre-auth RCE through gadget deserialization of the session parameter "
                                            "(CVE-2026-1111) running as svcweb", "severity": "critical",
             "artifact": "evidence/f1.md", "draft": "findings/10.0.0.5-rce.md", "scope_item": "10.0.0.5",
             "affected": "http://web.local:80/upload.php?cmd=id"})
    s.apply({"kind": "finding.add", "title": "Sudo wildcard lets owen read root's files", "severity": "high",
             "artifact": "evidence/f2.md", "draft": "findings/10.0.0.5-sudo.md", "scope_item": "10.0.0.5",
             "affected": "10.0.0.5:22"})
    s.apply({"kind": "finding.add", "title": "A reused key", "severity": "low", "artifact": "evidence/key.txt",
             "scope_item": "10.0.0.5"})
    s.apply({"kind": "finding.review", "id": "F-003", "verdict": "accept"})
    chainlink(s, {"kind": "chainlink", "from": "https://web.local/upload.php?cmd=id", "to": "10.0.0.5 (shell as svcweb)",
             "via": "serialized gadget chain through the upload form, command execution as svcweb",
             "credential": "evidence/payload-notes.md"})
    chainlink(s, {"kind": "chainlink", "from": "10.0.0.5 owen (SSH)", "to": "10.0.0.5 root (arbitrary file read)",
             "via": "sudoers wildcard override of the restricted path", "credential": "evidence/owen.pw"})
    chainlink(s, {"kind": "chainlink", "from": "10.0.0.5", "to": "10.0.0.6 Administrator",
             "via": "pass-the-hash over SMB with the dumped hash"})
    cleaned(s, "10.0.0.5", {"what": "reverse-shell dropper rev.ps1 left in C:\\Temp", "cleanup_kind": "artifact",
                            "where": "10.0.0.5 C:\\Temp\\rev.ps1", "removal": "delete the dropper through the shell"})
    s.apply({"kind": "gate.open", "scope_item": "10.0.0.5", "gate_kind": "state-change",
             "next_step": "run the weaponised exploit against the upload form"})
    s.apply({"kind": "gate.open", "scope_item": "coordinator", "gate_kind": "operator",
             "next_step": "Which VPN profile should the harness use?"})
    s.apply({"kind": "listener.alloc", "port": 4444, "handler": "10.0.0.5", "purpose": "shell"})
    return s
