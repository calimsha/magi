
# Linux Host Gathering — Root-Stage Situational Awareness

Runs at root: gathers what the host is worth. Getting to root is `references/linux-privesc.md`; harvesting lives in `references/linux-cred-stores.md`; close-out in `references/linux-cleanup.md`.

**Family boundary**: `references/linux-privesc.md` covers getting to root —
this reference covers what you gather once you're there.
`references/linux-persistence.md` covers maintaining re-entry — this
reference does not plant persistence. Credential hunting in
`references/linux-privesc.md` is about finding creds to escalate with
(pre-elevation); credential harvesting in `references/linux-cred-stores.md`
is about dumping everything once elevated, for lateral movement and reporting.

## Contents

- **Host Gathering**

## Host Gathering

### System Identity

```bash
id
hostname
uname -a
cat /etc/os-release
uptime
```

### Network Position

```bash
ip a
ip route
ss -tlnp
ss -ulnp
arp -a
cat /etc/resolv.conf
cat /etc/hosts
```

### Users and Sessions

```bash
cat /etc/passwd | grep -v nologin | grep -v /bin/false
w
who
last -a | head -20
lastlog | grep -v "Never"
```

### Running Services and Processes

```bash
ps auxf
systemctl list-units --type=service --state=running
# Jobs and listeners
ss -tlnp     # what's listening: a 127.0.0.1 service owned by root is a target of its own
crontab -l   # root's cron
ls -la /etc/cron.d/ /etc/cron.daily/ /etc/cron.hourly/
```

A service on loopback that runs work for the host (n8n, Jenkins, Airflow, Rundeck, a CI runner, an
internal admin API) is an execution context, often root's. Match each recovered credential's `use`
against these listeners before hunting files: an automation API key that can create a job or a
workflow with a command step runs commands as that service.

### Installed Packages

```bash
# Debian/Ubuntu
dpkg -l | head -50

# RHEL/CentOS/Fedora
rpm -qa | head -50

# Check for specific tools of interest
which python3 gcc make docker kubectl ansible
```

### Mounted Filesystems and Shares

```bash
mount
df -h
cat /etc/fstab
showmount -e localhost 2>/dev/null
exportfs -v 2>/dev/null           # NFS exports from this host
smbstatus 2>/dev/null             # active SMB connections
```

### Container Detection

```bash
# Am I inside a container?
cat /proc/1/cgroup 2>/dev/null | grep -i docker
ls -la /.dockerenv 2>/dev/null
cat /proc/self/mountinfo | grep -i docker 2>/dev/null
cat /proc/self/mountinfo | grep -i kubepods 2>/dev/null
hostname     # container hostnames are often short random hex strings

# Is Docker/Podman running on this host?
docker ps 2>/dev/null
podman ps 2>/dev/null
ls -la /var/run/docker.sock 2>/dev/null
```

Any positive check above makes the container the first escalation surface: walk the escape checklist in
`skill_ref('containers-methodology', 'docker-fingerprint')` (mounts, socket, capabilities) before host privesc.

### AV / EDR Identification

```bash
ps aux | grep -iE 'falcon|sentinel|sophos|crowdstrike|carbon|cylance|defender|trend|eset|comodo|clam' | grep -v grep
systemctl list-units --type=service | grep -iE 'falcon|sentinel|sophos|crowdstrike|carbon|cylance'
ls /opt/CrowdStrike/ /opt/sentinelone/ /opt/sophos-av/ 2>/dev/null
```

### Environment Variables

```bash
env | sort
cat /proc/*/environ 2>/dev/null | tr '\0' '\n' | grep -iE 'pass|key|token|secret|api' | sort -u
```

### Firewall

```bash
iptables -L -n -v
iptables -t nat -L -n
ip6tables -L -n 2>/dev/null
nft list ruleset 2>/dev/null
```
