# Packet-Capture Triage — tshark Ladder

A capture shows what crossed *one point on the wire*: conversations, names, transferred objects, beacon rhythm. Prerequisite: the file is hashed and its capture point, clock and snaplen are asked for (`references/evidence-intake.md`); `command -v tshark capinfos zeek`. Use display filters and tshark fields, not a custom scapy loop (`rules/core.md` §5).

## 1. Ladder

```bash
capinfos cap.pcapng                                           # first/last packet time (UTC epoch), packets, link type, drops
tshark -r cap.pcapng -q -z io,phs                             # protocol hierarchy: what is in here
tshark -r cap.pcapng -q -z conv,tcp                           # conversations with bytes and duration; sort by the bytes column to find the large ones
tshark -r cap.pcapng -q -z endpoints,ip
tshark -r cap.pcapng -Y dns -T fields -e dns.qry.name | sort | uniq -c | sort -rn | head -50   # names by frequency; add -e ip.src -e frame.time_epoch for who and when
tshark -r cap.pcapng -Y http.request -T fields -e frame.time_utc -e ip.src -e http.host -e http.request.method -e http.request.uri
tshark -r cap.pcapng -Y 'tls.handshake.type==1' -T fields -e frame.time_utc -e ip.src -e ip.dst -e tls.handshake.extensions_server_name
tshark -r cap.pcapng -q -z follow,tcp,ascii,0                 # stream 0 as text; iterate the stream index
tshark -r cap.pcapng --export-objects http,evidence/pcap/objects   # files transferred over HTTP (also smb, tftp, imf, dicom)
```

Each output goes to `evidence/pcap/` with `tee`. Exported objects are **samples**: hash, `chmod a-x`, `references/malware-isolated-lab.md`.

## 2. Questions and where to look

| Question | Approach |
|---|---|
| Who is the victim host and what did it talk to? | Conversations and endpoints, then DNS names: a host that resolves few names and connects to many bare IPs is unusual |
| Beaconing? | `-T fields -e frame.time_epoch -e ip.dst` for one destination, then inter-arrival deltas with `awk`; a near-constant period with small jitter and small constant sizes is a beacon candidate. Update checkers and telemetry agents look the same: identify the destination before concluding |
| Exfiltration? | Largest outbound conversations by bytes and by long duration; uploads (`http.request.method==POST`, large `tcp` flows to rare destinations), DNS with long or high-entropy labels (`dns.qry.name` length) |
| Lateral movement? | SMB/RPC/WinRM/RDP between internal hosts: `-Y 'smb2 || dcerpc || tcp.port==5985 || tcp.port==3389'` for the window around a logon from the EVTX |
| Credential exposure in cleartext? | `-Y 'http.authorization || ftp.request.command==PASS || pop.request.command==PASS'`: record that cleartext credentials crossed the wire, with the evidence file, not the value in prose (`rules/core.md` §8) |
| Encrypted traffic | Metadata only: SNI, certificate subject/issuer (`-Y tls.handshake.type==11 -T fields -e x509sat.printableString`), JA3 (`tls.handshake.ja3`), sizes and timing. Decrypt only with a key log the owner supplies: `tshark -o tls.keylog_file:keys.log -r cap.pcapng -Y http2` |

Zeek (not in the image: operator-provisioned; `zeek -r cap.pcapng`) turns the capture into `conn.log`, `dns.log`, `http.log`, `ssl.log`, `files.log` and is the quicker route for sorting and aggregating a long capture; read those logs with `zeek-cut`.

## 3. Known-positive and negatives

Before reading an empty result, prove the filter on a planted record. `skill_ref('lab-methodology', 'category-routes')` builds a short stdlib pcap holding one HTTP request/response with a canary: `tshark -r toy.pcap -Y http.request -T fields -e http.host -e http.request.uri` must print the planted host and URI, and `--export-objects http,out` must write the planted body. If it does not, the pipeline, not the traffic, is at fault.

## 4. Limits to state in the finding

- Capture point and snaplen decide what is missing: NAT hides the real client, a span port drops under load (`capinfos` drop count), a tunnel or TLS hides content, a capture started after the intrusion shows nothing earlier.
- The capture host's clock timestamps every packet (`references/evidence-intake.md` § Time provenance): anchor it before correlating with EVTX.
- Absence of a connection is only as strong as the capture's coverage window and interface list.

## Completion

`capinfos` output, the protocol hierarchy and each cited filter's command are in `evidence/pcap/`; every beacon/exfil claim names destination, period or byte count and UTC window; objects are hashed and non-executable; the capture point and clock caveat are stated.
