# VoIP / SIP / PBX — Discovery, Read-Only Checks, Bounded Proof

Scope/ROE: voice systems have effects outside the network: phones ring, calls cost money (toll fraud), and PBX
defences ban the source address after a few bad registrations. Defaults: single-host, low-rate, provided test
extensions, no real calls except to an owner-named test destination under a call cap. Blocks (a ban, a 403 wall,
silence after answering earlier) are a stop: ask with `gate_request(kind="operator", …)` (`rules/core.md` §1). Never
change source address to continue.

## 1. Surface

| Component | Port | Notes |
|---|---|---|
| SIP | 5060 UDP/TCP, 5061 TLS | registrar/proxy/SBC; WebRTC/SIP over WSS on 443/8089/7443 by product |
| Media | RTP/SRTP UDP, commonly 10000–20000 | Asterisk default range is 10000–20000 in `rtp.conf` |
| IAX2 | 4569/udp | Asterisk trunking |
| Management | Asterisk AMI 5038/tcp; Asterisk HTTP/ARI 8088 (HTTPS 8089); FreeSWITCH event socket 8021/tcp (default listener is loopback; default password `ClueCon` in its shipped config) | should never face untrusted networks |
| Provisioning | TFTP 69/udp, HTTP(S) config directories | phone configs often carry SIP credentials and admin passwords |
| Admin GUI | FreePBX (`/admin/config.php`), 3CX, Cisco CUCM, Avaya | web skills once fingerprinted |
| Dialplan features | voicemail, IVR, conference, call-back | PIN defaults and toll-fraud routes |

## 2. Discovery and fingerprint (read-only)

```bash
nmap -Pn -sU -sT -p5060,5061,4569,5038,8021,8088,8089 --max-rate 20 -sV -oX recon/<host>-voip.xml <ip>
nmap -Pn -sU -p5060 --script sip-methods <ip>                 # OPTIONS: allowed methods, Server/User-Agent
sipvicious_svmap <ip> -p 5060                                 # SIP scanner (SIPVicious OSS); one host, not a range
tshark -r recon/<seg>-voice.pcap -Y sip -T fields -e sip.Method -e sip.Status-Code -e sip.User-Agent   # offline analysis of a capture
```

The `Server` header of an `OPTIONS` reply or the `User-Agent` of the PBX names product and version (for example
`Asterisk PBX 20.x`, FreeSWITCH, Kamailio, OpenSIPS, 3CX, vendor SBC). Record with `method` and `confidence`. Avoid
`sip-call-spoof` and any tool mode that places an `INVITE`: they make phones ring.

## 3. Read-only misconfiguration checks

| Check | How (bounded) | Finding |
|---|---|---|
| Open registrar / guest calls | `REGISTER` and `INVITE` of **nonexistent** identities answered `401`/`403` is the expected reply; a `200`/`180` to an unauthenticated request is the finding. Asterisk `allowguest` (chan_sip) or an anonymous endpoint (PJSIP) is the config cause | unauthenticated call path = toll-fraud exposure, critical when routes reach the PSTN |
| Extension enumeration | Differences between replies for existing and non-existing extensions on `REGISTER` (`401` vs `403`/`404`) let an attacker list extensions; `sipvicious_svwar -e 100-120 <ip>` (default `REGISTER` method) is the enumerator — a `noise` item against a test PBX/range the owner names; never `-m INVITE` | extensions disclosed; Asterisk `alwaysauthreject=yes` (chan_sip) equalises replies, and PJSIP has its own identical-response behaviour per the version's documentation |
| Digest strength | Online guessing (`sipvicious_svcrack`) is `noise` and bans; use it only to *validate* one provided credential with a one-line dictionary: `sipvicious_svcrack -u <ext> -d tmp/one-pass.txt <ip>` | weak extension secrets (defaults, ext = password) proven with the owner's test extension |
| Captured digests | Offline cracking of captured `REGISTER` digests (hashcat SIP digest mode 11400) is `crack`-gated | |
| Transport | `OPTIONS` over TLS (5061) answers? SIP/TCP/UDP cleartext only; media SRTP (RFC 3711) or DTLS-SRTP (RFC 5763) offered in SDP (`a=crypto`, `a=fingerprint`) on a call you place to the test destination | cleartext signalling/media across untrusted networks |
| Management interfaces | TCP connect + banner only: AMI answers `Asterisk Call Manager/x.y`; ESL answers `Content-Type: auth/request`. Reachability from an untrusted network is the finding; authenticating with defaults (`ClueCon`) is a `noise`+credential action under a gate | exposed AMI/ESL/ARI |
| Provisioning | Fetch the config file of **one known device** (a MAC from the client's asset list) over TFTP/HTTP; a successful anonymous fetch that shows credentials is the finding. Enumerating the MAC space is `noise` | credentials in provisioning files |
| RTP handling | Asterisk RTP Bleed (CVE-2017-14099): RTP proxy accepted media from any source; check version and `strictrtp` setting against the advisory | information disclosure/audio injection class |
| Admin exposure | PBX GUI/admin paths reachable from the Internet | finding by exposure |
| Legacy driver | `chan_sip` was deprecated in Asterisk 17 and removed in Asterisk 21; an Asterisk 21+ host cannot be running it | config advice must target PJSIP |

## 4. Vulnerability mapping (version → advisory)

Advisories: Asterisk security advisories, FreePBX
advisories, FreeSWITCH GitHub advisories, vendor
PSIRTs (Cisco CUCM, Avaya, Mitel, 3CX), NVD/KEV. Example: FreePBX CVE-2025-57819 — authentication
bypass leading to SQL injection and RCE through the commercial `endpoint` module, affected `< 15.0.66`, `< 16.0.89`,
`< 17.0.3` (advisory
GHSA-m42g-xg4c-5f3h). Owner-side check:
`fwconsole ma list | grep endpoint`; IOCs the advisory lists (owner-side): `/etc/freepbx.conf` recently modified or
missing, `/var/www/html/.clean.sh` present, `POST` requests to `modular.php`, calls to extension 9998, an unknown
`ampuser`. Remote reachability of the admin panel from the Internet is itself the finding and the vendor's mitigation
(restrict admin access by IP). A positive IOC means compromise: stop and escalate.

## 5. Bounded proof

| Proof | Shows | Allowed |
|---|---|---|
| `OPTIONS` reply, banner | `reached` | yes |
| `401` realm/nonce for a nonexistent identity | auth challenge present | yes |
| `REGISTER` of a provided test extension, then `Expires: 0` | `accepted` (credential valid) | `state-change` on the fixture (a registration binding); unregister and record cleanup |
| One call from the test extension to the owner's test destination (echo/IVR) | `effect` for toll-fraud-path questions | gated, ≤ 1 call, ≤ 30 s, destination from the ROE list; handset steps are operator-run |
| Cleartext RTP/SIP in a capture of your own test call | transport finding | capture on a position you hold |

Never place calls to PSTN, premium-rate, international or unknown destinations; never use a discovered open route
for anything but the named test number; never record or listen to third parties' calls.

## 6. False positives and controls

- SBCs and NATs answer for the PBX behind them: banner ≠ PBX product; confirm with a second signal.
- Rate-limited or fail2ban-protected PBXs return silence after a few requests: that is a block (stop), not a closed port.
- `200 OK` to `OPTIONS` is normal and says nothing about authentication.
- A `REGISTER` that succeeds with the test credentials proves the credential, not that guessing would succeed.

**Completion**: each PBX/SBC has product/version evidence, an auth/guest verdict from non-guessing checks, the
management-interface and provisioning reachability verdicts, the transport (TLS/SRTP) state, advisory verdicts, and
a statement of what was *not* tested (calls, enumeration) with the reason.
