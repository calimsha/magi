
# Internal Recon — Host & Network Discovery

Scope/ROE and severity caveats: see `internal-methodology`. File-specific:
full-range port sweeps, UDP/SCTP scans, and ARP/DHCP spoofing are target-visible/disruptive.

**Funnel**: on a large range the harness runs `int-sweep`, then `int-ports`, `int-ssh`, `int-smb` and `int-ldap` (these two
under `roe.depth: testing` alone), `ext-web`, `ext-tls`, `int-detect` and `ext-detect` where steps of the row name them; on a
row with no such step the scout starts them, in that order, with `pipeline_start(pipeline, seed)` and `job_wait` (see
`internal-methodology`, "The funnel"). Rates come from `roe.scan`. A host's first look records its ports, services and products on the map and lists the open ports in
`ports.tsv` (`artifact_query`). The commands below are for what it did not cover (a port whose product it did not name, a run
that did not end; UDP and the TCP ports past the 1,000 most common only where the task or a step names them), for
re-checks and for a foothold with no pipeline route.

**Family boundary**: *generic* internal network/host discovery. On a domain-joined
environment, AD-specific service discovery (DC-identifying sweeps, DNS SRV lookups,
NBT-NS/DHCP inspection, Responder analyze mode) is `ad-methodology` `references/recon.md`
— use this skill first for the raw inventory, then hand off once AD is confirmed.

## Host Discovery

**Sweep only what is authorized, written out literally.** The target of every sweep below is the
scope item's CIDR or an explicit list of authorized addresses, typed on the command line or set on the
same line (`RANGE=10.0.0.0/24; nmap -sn $RANGE`). The exec scope check reads a host variable as the values
it is traced to (an assignment on the line or earlier in the same session, a literal or brace-range loop
list, a file the line reads); write the range out rather than building it from a command substitution
such as `$(seq …)`, and never sweep a range you guessed: it is not authorized.

**ARP discovery** — local broadcast domain only; fast, and works without ICMP responses:

```bash
nmap -sn $RANGE                          # active ARP scan via nmap (on-link targets)
netdiscover -i $INTERFACE -r $RANGE      # active, the authorized range only
netdiscover -i $INTERFACE -p             # passive, no packets sent
ip neigh                                 # read the local ARP cache passively
```

`arp-scan` is not in the image (operator-provisioned: `command -v arp-scan` first); `nmap -sn` does the
same job. Never run a sweep without a range (`netdiscover` alone walks every private range).

**ICMP discovery** — routable beyond the local segment, but often
filtered:

```bash
ping -c 1 $HOST                          # UNIX single echo request
fping -g $RANGE                          # sweep a range
nmap -PE -PP -PM -sn $RANGE              # echo + timestamp + netmask probes
nmap -sn -n --disable-arp-ping $RANGE    # ping sweep, no ARP, no DNS resolution
```

From a **Windows foothold** the pod cannot route through (prefer a pivot and `nmap -sn` from the pod —
`references/pivot-ligolo-chisel.md`), ping a literal list of authorized addresses:

```powershell
$ping = New-Object System.Net.NetworkInformation.Ping
'10.0.0.5','10.0.0.6','10.0.0.7' | % { $ping.Send($_, 1000) } | ? Status -eq 'Success' | select Address
```

**No-tools fallback** — the same from a **Linux foothold** with no nmap/fping: loop over the literal
authorized addresses, never a generated sequence:

```bash
for h in 10.0.0.5 10.0.0.6 10.0.0.7; do ping -c 1 -W 1 "$h" >/dev/null 2>&1 && echo "$h up"; done
```

## Port Scanning

TCP-only by default — `nmap` is the primary tool; `masscan` trades
accuracy/script support for raw speed on large ranges. UDP/SCTP scans
are slow, noisy, and break through SOCKS proxies. They are **never part of a
default or scout sweep**: run them **only when the operator's task explicitly
names UDP (or SCTP)**.

**Three-phase approach** — each phase is a **separate command** with file output (`-oA`).
Never combine port discovery with service detection (`-sV`/`-sC`/`-A`) in one pass. **Every phase is a `job_start` job** (`rules/core.md` §4)
with output to a file; use `job_wait`/`job_tail` to check progress and read the results:

```bash
mkdir -p /workspace/recon
```
then per phase: `job_start("nmap <phase args> -oA /workspace/recon/<name>")`, and
`job_wait`/`job_tail` the returned job id — results land in `/workspace/recon/<name>.*`.

The three phases — each `<phase args>` above.
**All three take `$HOST`: exactly one IP.** Never a CIDR, a dash-range, a comma-list, or an
`-iL` file — resolving a range to hosts is what `## Host Discovery` above is for. Handed a
range, sweep it first (`nmap -sn $RANGE`), then run these three phases **once per live host**.
The exec scope check enforces this: an nmap port/service scan whose target isn't a single
host is refused at the tool boundary (the multi-host check is nmap-specific — other scanners
are held to the job rule only, so apply the same one-host discipline to them yourself).

```bash
HOST=10.0.0.5   # ONE ip. A range belongs to § Host Discovery, which produces the list you loop.

# Phase 1: top 1000 TCP ports, fast triage — discovery only, no service detection
nmap -sT -Pn --open -oA /workspace/recon/$HOST-nmap_quick $HOST        # (job_start)

# Phase 2: full TCP range — still no -sV/-sC
nmap -sT -Pn -p- -T4 --open -oA /workspace/recon/$HOST-nmap_full $HOST  # (job_start)

# Phase 3: service/version + default scripts, ONLY on discovered open ports
PORTS=$(grep -oP '\d+/open' /workspace/recon/$HOST-nmap_full.gnmap | cut -d/ -f1 | sort -un | tr '\n' ',' | sed 's/,$//')
nmap -sT -Pn -sC -sV -p "$PORTS" --open -oA /workspace/recon/$HOST-nmap_svc $HOST  # (job_start)
```

Summarize each phase's results before starting the next — Phase 3's output is what populates
the structured surface return (ports/services/versions for `map.json`).

**Fragile / already-mapped targets.** Do **not** re-scan
a host/port already in `map.json`, and against anything that looks fragile prefer **one
application-level check** over a scanner (a single `curl`, `redis-cli INFO`, `mssqlclient.py`
connect). Skip `-A` and
`--script` version-intensity there; one clean attempt per credential per service, no retry loops.

Targeted script scans against known open ports (a `job_start` job, per the wrapper above):

```bash
# known-CVE NSE scripts on discovered ports — loud; skip on fragile services
nmap -sT -Pn --script vuln -sV -p "$PORTS" --open -oA /workspace/recon/$HOST-nmap_vuln $HOST
```

**UDP/SCTP** — when the operator's task names the protocol, narrow the port list:

```bash
# UDP top 20 — requires root, no proxychains4; slow — run as a job_start job
nmap -sU -sV --top-ports 20 -oA /workspace/recon/$HOST-nmap_udp $HOST   # (job_start)

# SCTP — rare protocol, only if engagement specifically calls for it
nmap -sY -oA /workspace/recon/$HOST-nmap_sctp $HOST                     # (job_start)
```

Timing templates: `-T0`/`paranoid` through `-T5`/`insane` — drop to `-T1`/
`-T2` on IDS/IPS-sensitive engagements, note the tradeoff against scan time.

**Masscan** for full 65535-port sweeps at high rate across many hosts —
service/script detection still needs a nmap follow-up pass on whatever
masscan finds open:

```bash
# masscan is a long-runner — run it as a job_start job with output to a file:
masscan -e $INTERFACE -p0-65535 --max-rate 100000 $TARGETS -oL /workspace/recon/masscan.out

# follow-up (after masscan is DONE): feed discovered open ports back into nmap, also as a job
TCP_PORTS=$(grep open /workspace/recon/masscan.out | grep tcp | cut -d' ' -f3 | tr '\n' ',' | head -c -1)
nmap -sT -sC -sV -Pn -n -T4 -p$TCP_PORTS --open --reason -oA /workspace/recon/nmap_tcp $MACHINE_IP  # (job_start)
```

**No-tools fallback** — `nc`/PowerShell when nmap isn't available:

```bash
for p in 21 22 80 139 443 445 3306 3389 8080 8443; do
  nc -z -w 1 $HOST $p > /dev/null 2>&1 && echo "$HOST has port $p open"
done
```

```powershell
Test-NetConnection -ComputerName $HOST -Port 443
```

`--max-rate`/`-T4`+ scans are noisy and can trip IDS/IPS or overwhelm
fragile embedded/OT devices on the segment — throttle and flag before
running against anything sensitive.

## Service Fingerprinting & Vulnerability Correlation

Phase 3 (§ Port Scanning) already ran `-sV -sC` over the discovered ports — that's the
baseline fingerprint. All nmap here runs as a
`job_start` job per the wrapper in § Port Scanning, and takes a single `$HOST` with an
explicit `-p` (per § Port Scanning; a range is § Host Discovery's job):

```bash
# targeted NSE script against a specific service, e.g. HTTP enumeration
nmap --script http-enum -p80 -oA /workspace/recon/$HOST-http_enum $HOST # (job_start)

# deeper version probe on one service than Phase 3's default sweep gave you
nmap -sV --version-intensity 5 -p "$PORTS" -oA /workspace/recon/$HOST-svc_deep $HOST  # (job_start)

# cross-reference Phase 3's detected versions against known exploits — re-uses its output
# (run searchsploit AFTER the job reports DONE; you cannot && off a job):
searchsploit --nmap /workspace/recon/$HOST-nmap_svc.xml
```

List available NSE scripts locally with `ls /usr/share/nmap/scripts/`
(`http-*`, `smb-*`, `ssl-*`, `ftp-*` prefixes group by protocol). `--script
vuln` runs the vulnerability-category set in one pass but is slower and
noisier than a targeted script — prefer targeted scripts once a service is
already identified.

## Active Network Positioning (MITM)

Call them out before running, even within scope: ARP/DHCP poisoning can degrade connectivity for other hosts on the segment, not just the target.

**ARP spoofing** — redirect a target's traffic through the attacker host:

```bash
# Bettercap, with sniffing (installed; arpspoof is not in the image — operator-provisioned)
bettercap -iface $INTERFACE
> net.probe on
> set arp.spoof.targets $TARGET_IP
> arp.spoof on
> net.sniff on
```

**DHCP poisoning** — answer DHCP requests before the legitimate server,
handing out attacker-controlled DNS/gateway. Generic (non-AD-specific) use
case is intercepting a segment's general internet-bound traffic; the
AD-specific WPAD-injection variant is `ad-methodology` (`references/recon.md`)'s concern, not this
skill's.

**SSL/TLS MITM without a dedicated tool** — for traffic where the client
accepts a self-signed or attacker-supplied certificate (no cert pinning),
`openssl` alone can proxy and expose plaintext:

```bash
# on the MITM host: generate a cert for the domain being intercepted
openssl req -subj '/CN=target.domain' -batch -new -x509 -days 365 -nodes -out server.pem -keyout server.pem

# set up the relay (traffic visible via `tee`; pipe through `sed` to modify in-flight)
mkfifo response
openssl s_server -cert server.pem -accept $LISTEN_IFACE:$PORT -quiet < response \
  | tee | openssl s_client -quiet -servername target.domain -connect $REAL_SERVER_IP:$PORT \
  | tee | cat > response
```
Requires either DNS/ARP-level traffic redirection (see above) or a client
already pointed at the attacker host, and only works against clients that
don't validate the certificate chain or pin a specific cert/key.

## Next steps

Once hosts and open services are mapped: confirm whether AD is present and
hand off to `skill_ref('ad-methodology', 'recon')` if so; otherwise move to the internal service skills for
protocol-level enumeration and exploitation of what was found, or directly
to `skill_ref('windows-host-methodology', 'windows-privesc')`/`skill_ref('linux-host-methodology', 'linux-privesc')` if a foothold is
already established on a specific host. Engagement sequencing, blast-radius
asset awareness, and severity framing for the whole family →
`internal-methodology`.

## Cluster rows (handler)

A promoted row may stand for a cluster: its brief says how to record the siblings.
