# Printers and Multifunction Devices

Scope/ROE: one device at a time; anything sent to 9100 that is not a status query can print paper.

## Identify

```bash
nmap -sT -Pn -sV -p 80,443,515,631,9100 <ip>
nmap -sU -Pn -p161 --script snmp-sysdescr,snmp-info <ip>   # UDP only when the task names it
```

The web UI's status page and SNMP `sysDescr` give model and firmware; both go to the `cve` helper. Nmap leaves
9100 out of version probes on purpose, because probe bytes print. Default and vendor passwords:
`references/default-creds.md`.

## Stored credentials handed to another server

**Assumption:** the service account is safe because the UI never shows its password. The device sends
it to whatever server the profile names.

**Signal:** LDAP lookup, an address book, scan-to-folder or scan-to-mail configured, and admin access (often the
default; the address book sometimes opens to a user of the web remote panel).

**Where:** an admin UI that lets you change the LDAP, SMB or SMTP server of a saved profile and test it without
typing the password again: the device authenticates to you.

**Test:** note the current values; `record_fixture`; point the server field at a listener you booked
(`listener_request`, then `nc -lvnp <port>` for an LDAP simple bind; FTP and SMB need a listener that speaks the
protocol); press the test or lookup button once; restore and `record_cleanup`. Changing the field is
`state-change`; using what arrives is `cred-use`.

**Proof:** the bind or login with the account's name on your listener: the password itself over LDAP or FTP, a
NetNTLMv2 response over SMB (its cracking is the `crack` gate; relaying it is `skill_load('ad-methodology')`).
Then: what that account can reach is the finding, often a domain account (`skill_load('ad-methodology')`).

**Not it:** the UI demands the password again when the server changes; LDAPS with certificate validation; a
Kerberos bind.

**Siblings:** any appliance with a "test connection" button (NMS, NAC, backup, ticketing).

## Web UI file read

**Assumption:** help, manual and download pages serve only their own files. Printer firmware has
served arbitrary files, and listed directories, through a manual page's path parameter, without authentication:
configuration files and core dumps that hold the stored credentials.

**Signal:** pages that take a file name, reachable before login.

**Test:** ask for one harmless file with `../` in that parameter.

**Proof:** its content. Do not pull address books or stored jobs to prove it: they are personal data
(`references/data-impact.md`).

**Not it:** a parameter confined to a list.

## Print languages on 9100 (PJL, PostScript)

The port usually takes commands with no authentication. A status query is read-only:

```bash
printf '\033%%-12345X@PJL INFO ID\r\n\033%%-12345X' | nc -w3 <ip> 9100
```

`@PJL FSDIRLIST NAME="0:\" ENTRY=1 COUNT=1024`, sent the same way (`\\` inside `printf`), lists the device's
storage; many models do not support it, and answer nothing or an error. Proof: a
listing or a stored file's name. Writes, resets and NVRAM commands are destructive. PRET drives PJL and
PostScript file access; it is in neither the image nor the manifest (`gate_request(kind="operator")`).

## Drivers: code on the hosts that print

A printer driver parses the document inside the print path of the client or print server, and vendor drivers
have had memory corruption there, reached when a malicious application prints. On a
provided print server, `Get-PrinterDriver` lists drivers and versions for the `cve` helper. Do not submit crafted
jobs to a shared queue: a crashed spooler stops printing for everyone.
