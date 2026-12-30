# Pivoting — SSH Tunneling & Built-in / Already-Present Forwarders

Fallbacks when Ligolo-ng/Chisel cannot be dropped: OpenSSH `-L`/`-R`/`-D` (Linux and Windows client), `netsh interface portproxy`, Plink, socat, SOCKS/proxychains — plus forward cleanup and reach proof. The default pivot tool is `references/pivot-ligolo-chisel.md`.

## SSH Tunneling (Linux and Windows built-in client)

OpenSSH forwarding needs only the client already on the pivot and an approved SSH account; it does not
require dropping a tunnel binary. Windows 10 1809 / Server 2019 and later offer the client as a feature
on demand, but it is not universally installed: check `where.exe ssh` rather than assuming it. Bind
pod-side listeners to loopback and use `-N -T -o ExitOnForwardFailure=yes` so a failed bind is visible.

```bash
# Run from the pod/attacker host: local listener; INTERNAL_HOST is reached FROM the pivot
ssh -N -T -o ExitOnForwardFailure=yes \
  -L 127.0.0.1:<BOOKED_PORT>:<INTERNAL_HOST>:<INTERNAL_PORT> user@pivot

# Dynamic SOCKS on the pod, also reaching destinations from the pivot
ssh -N -T -o ExitOnForwardFailure=yes -D 127.0.0.1:<BOOKED_SOCKS_PORT> user@pivot

# Multi-hop SSH login (not a general route for other tools)
ssh -J user@pivot1,user@pivot2 user@target
```

On a Windows pivot, the built-in `ssh.exe` supports the same `-L`/`-R`/`-D` flags. The most useful form
when only outbound SSH is available is a **remote** forward to an operator-controlled SSH server. When
that server is the pod, book the server-side listener with `listener_request("c2")`; on other operator
infrastructure use its allocation process. The destination is reached from the Windows pivot. The SSH
server must permit TCP forwarding; keep the remote bind on loopback.

```powershell
# Run on Windows; no tunnel executable upload
# -R: listener on the operator SSH server, destination reached from this Windows pivot
ssh.exe -N -T -o ExitOnForwardFailure=yes `
  -R 127.0.0.1:<BOOKED_PORT>:<INTERNAL_HOST>:<INTERNAL_PORT> <USER>@<ATTACKER_SSH>

# -L / -D: listeners on this Windows host; destinations reached from the SSH server/pivot
ssh.exe -N -T -o ExitOnForwardFailure=yes `
  -L 127.0.0.1:<PIVOT_BIND_PORT>:<INTERNAL_HOST>:<INTERNAL_PORT> <USER>@<SSH_PIVOT>
ssh.exe -N -T -o ExitOnForwardFailure=yes `
  -D 127.0.0.1:<PIVOT_BIND_PORT> <USER>@<SSH_PIVOT>
```


## Built-in / already-present pivots when Ligolo-ng and Chisel cannot be dropped

These are TCP point-to-point fallbacks, not transparent network routes. Prove one approved connection,
record the exact process/rule and destination, then remove it. A port allocated by `listener_request`
belongs to the **pod**; it does not reserve a port on a remote pivot. Check a pivot-side bind is unused
with `netstat -ano` or `ss -lnt`, and gate that listener/config change. Register every created rule or
process with `record_fixture` and its precise removal with `record_cleanup` before starting it.

### Windows `netsh interface portproxy`

Requires an elevated administrator shell and the running **IP Helper** (`iphlpsvc`) service. It forwards
TCP, not UDP, and the rule is persistent configuration rather than a process owned by your shell. Prefer
loopback. If the pod must connect to the pivot, use only the approved pivot interface address; any
firewall opening is a separate state change, and `0.0.0.0` is not a default.

```cmd
rem Baseline and prerequisites
netsh interface portproxy show all
sc.exe query iphlpsvc
netstat.exe -ano | findstr.exe ":<PIVOT_BIND_PORT> "

rem Exact approved rule; INTERNAL_HOST is resolved/reached from this Windows pivot
netsh interface portproxy add v4tov4 listenaddress=<PIVOT_IP_OR_127.0.0.1> listenport=<PIVOT_BIND_PORT> connectaddress=<INTERNAL_HOST> connectport=<INTERNAL_PORT>

rem Verify only your rule and an approved TCP connection, then clean up exactly that rule
netsh interface portproxy show all
netsh interface portproxy delete v4tov4 listenaddress=<PIVOT_IP_OR_127.0.0.1> listenport=<PIVOT_BIND_PORT>
netsh interface portproxy show all
```

If IP Helper was originally stopped, enabling it belongs to the same approved change and it is restored
to stopped afterwards; never stop a pre-existing running service as cleanup. Portproxy rules and service
changes are durable, visible configuration drift until the verified deletion/restoration.

### Plink, only if already installed

Plink is not built into Windows, but an existing copy provides OpenSSH-like `-L`, `-R` and dynamic
SOCKS `-D`. Check `where.exe plink`; use a verified host key and existing Pageant/key authentication,
not a password echoed onto a command line.

```powershell
plink.exe -ssh -N -T -batch -hostkey <VERIFIED_HOST_KEY_FINGERPRINT> `
  -R 127.0.0.1:<BOOKED_PORT>:<INTERNAL_HOST>:<INTERNAL_PORT> <USER>@<ATTACKER_SSH>

rem SOCKS listener on this Windows host for approved tools running here
plink.exe -ssh -N -T -batch -hostkey <VERIFIED_HOST_KEY_FINGERPRINT> `
  -D 127.0.0.1:<PIVOT_BIND_PORT> <USER>@<ATTACKER_SSH>
```

`-batch` makes a bad host key or authentication fail instead of waiting for a prompt; it is not a reason
to auto-accept a new key.

### Linux `socat`, only if already installed

Check `command -v socat`. A single forward on the Linux pivot is enough when SSH is unavailable:

```bash
# Loopback by default; change only to the exact approved interface if remote access is required
socat TCP4-LISTEN:<PIVOT_BIND_PORT>,bind=127.0.0.1,fork,reuseaddr \
  TCP4:<INTERNAL_HOST>:<INTERNAL_PORT>
```

Run it in the approved session/job, record its PID and test the destination through it. `fork` allows
repeated connections but does not make the process a persistent service.

### Forward cleanup and proof

Stop only the recorded SSH/Plink/socat PID (prefer its owning session's Ctrl-C; otherwise `kill <PID>`
or `taskkill /PID <PID> /T`), delete only the recorded portproxy rule, and release any booked pod port
through the harness. Verify the listener/rule is gone and a new connection no longer succeeds. Remove
only known_hosts entries or credential files that you created and registered; existing user entries are
not cleanup. As with every pivot, a listening socket is not proof of reach: make a fresh TCP connect to
the approved internal destination before recording `reach=via <forward>`.

## SOCKS Proxying / Proxychains

For Chisel or SSH-based pivots (unnecessary with Ligolo-ng — TUN routing handles it):

```bash
# proxychains.conf
socks5 127.0.0.1 1080
```
```bash
proxychains4 nmap -sT -Pn --open -p445,3389 $INTERNAL_TARGET
proxychains4 netexec smb $INTERNAL_TARGETS -u user -p pass
```

Requires `-sT` (TCP connect), TCP-only, `--open`.
