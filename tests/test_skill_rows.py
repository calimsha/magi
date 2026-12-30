"""A command that a skill's shell block runs, or that the tool manifest links into a pod, has a row
(`magi/exec/extract/specs`) or stands in `NO_ROW` with why the default reading is right for it, or why no row
can say it, so that a new skill cannot bring a tool that takes a host, a URL, a file of targets, a command or a
credential and that the scope check does not know."""

import re

import yaml
from fixtures.content import CONTENT

from magi.exec.extract.resolve import row
from magi.exec.extract.tables import BUILTINS, KEYWORDS
from magi.exec.extract.walk import walk

_FENCE = re.compile(r"\s*(`{3,}|~{3,})\s*([A-Za-z0-9_+-]*)")
_WINDOWS = ("powershell", "ps1", "cmd", "bat")
_SHELLS = ("bash", "sh", "shell", "console", "zsh", *_WINDOWS)
_NAME = re.compile(r"[a-z][a-z0-9_.+-]*")

NO_ROW = {
    # ---- the default reading is right: nothing here takes a destination that is not written as one
    "reads files of this machine: forensics, reverse engineering, secrets at rest": """
        aapt accesschk apktool asar b64u b64url binwalk capa capinfos chainsaw convertto-nthash crackme diec dive
        exiftool fdtdump floss fls fsstat get-authenticodesignature ghidriff gosecretsdump
        gpohound hayabusa icat istat jadx keytabextract kirbikator klist kwallet-query lazagne linpeas.sh
        linux-exploit-suggester.sh lse.sh mactime mdimport mmls msibuild msidump ntdsdotsqlite
        objdump otool pdfinfo plistutil plutil procdump pypykatz rabin2 readelf sccmdecryptpoc scomdecrypt
        secret-tool sss_deobfuscate systemdpapidump.py tickey unblob unshadow vol winpeasx64 yara
    """,
    "builds, tests or analyses code of this machine": """
        anchor bandit cloc codesign confused dotnet echidna
        fuzz_parse gitea gitleaks kubescape one_gadget picklescan pip-audit protoc ropper semgrep skillspector
        slither slither-check-erc slither-check-upgradeability solc spikee t_lf target_asan x86_64-w64-mingw32-gcc
    """,
    "installs: what it fetches is a registry's, or a URL written with its scheme": """
        apt apt-get dpkg import-module install-module msiexec rpm vboxmanage virtualbox-6.1.8-137981-win
    """,
    "files, users and the shell of this machine": """
        getcap groups last lastlog loginctl mkfifo namei oathtool split ssh-keygen stty tar userdel uuidgen vi w who zip
    """,
    "this machine's devices, disks and services (Linux, macOS, Android, radios)": """
        airmon-ng airodump-ng app-sso bagbak blockdev bluetoothctl btmgmt busctl candump chip-tool csrutil ddrescue
        defaults dscl exportfs fdesetup fdisk findmnt flashrom frida-server gatt.list-attributes gatttool
        getprop hackrf_transfer hcitool hcxpcapngtool i2cdetect i2cdump i2ctransfer idevicebackup2 ideviceinstaller
        iw journalctl keyctl launchctl log lsblk lsmod nfc-list nvidia-smi openocd pkaction pkcheck
        pm3 profiles rtl_433 rtl_test security settings sharing sigrok-cli smbstatus socketfilterfw spctl sw_vers
        sysadminctl sysctl system_profiler systemctl systemsetup wpa_cli
    """,
    "network state and discovery: what it takes is written as addresses": """
        arp get-netfirewallrule get-netneighbor get-netroute get-nettcpconnection get-netudpendpoint ip6tables
        ipconfig iptables nbtscan netdiscover new-netfirewallrule nft route
    """,
    "Windows and PowerShell acting on the machine it runs on": """
        add-addbsidhistory add-mppreference add-type appcmd asktgs backdoor backdoor.bat calc convert-nametosid
        convertto-securestring diskshadow djoin dsregcmd dumpguard fl fodhelper format-list get-adfsrelyingpartytrust
        get-adobjectacl get-applockerpolicy get-itemproperty get-mpcomputerstatus get-mppreference
        get-mssqlcredentialpasswords get-mssqllinkpasswords get-pxecreds get-smbconnection get-smbshare gpupdate iex
        invoke-aclscanner invoke-allchecks invoke-atomictest invoke-nightmare invoke-passthecert invoke-privesccheck
        new-itemproperty new-object new-service ntdsutil out-string powershell-import register-scheduledtask
        remove-adserviceaccount revshell rundll32 select-object set-mppreference shell.cmd sort-object swarmer
        systeminfo tscon vssadmin where-object wsl
    """,
    "a domain it names by `--domain`, which is written as a dotted name": "standin",
    "a provider's client with no destination on the line: the account is its configuration's": """
        add-sccmdevicetocollection aws_signing_helper cbt connect-azaccount connect-exchangeonline connect-mggraph
        dsnap gcp_delegation.py get-aadintptaspylog get-aadintsynccredentials
        get-applicationproxyassignedusersandgroups get-azaccesstoken get-azresourcegroupdeployment get-azuretoken
        get-mgapplication get-mgdevice get-mggroup get-mgserviceprincipal get-mguser get-mguserapproleassignment
        get-mgusermemberof get-mguserowneddevice get-sccmcomputer get-sccmsession gh install-aadintptaspy
        invoke-enumerateazureblobs invoke-enumerateazuresubdomains invoke-sccmdevicecheckin new-mggroupmember
        new-sccmapplication new-sccmapplicationdeployment new-sccmcollection nord-stream
        remove-aadintptaspy requestcert.py s3-account-search s3scanner salt-key
        save-azresourcegroupdeploymenttemplate
    """,
    "what it contacts is a URL written with its scheme": """
        anvil bitsadmin cast certutil forge open solana solana-test-validator trufflehog
    """,
    "listens or serves: the line names no destination": """
        farmer inveigh invoke-inveigh ligolo-ng sharpwebserver smbserver.py wtftp
    """,
    # ---- no row can say it
    "a console with a language of its own: the line says no command of it": """
        arp.spoof.targets bettercap creds getprivs getuid meterpreter mimikatz msf msf6 run session_open show sliver
        sliver-client use
    """,
    "its command is a program and its arguments apart (`-p`, `-a`), which no slot joins, and its server a CLSID's":
        "juicypotato",
    "`netsh`'s destination is the value of a `connectaddress=` word, which no slot reads": "netsh",
    "free text given by position, which a row can only read as a host": "phpggc recollapse searchsploit",
    # ---- not a command: a word of a block that is a listing, output, source or configuration
    "no command": """
        a alice catch cert.pem config consumer context cross-reference db. dbs evil foresttransitive incl. intptr ka
        kernel32 on output public same see sidfilteringquarantined socks5 startup sysinternals system system.core
        system.diagnostics.eventing.eventprovider system.management.automation.amsi+utils
        system.management.automation.tracing.psetwlogprovider target tool udevadm using veeamconfig volume wd woot
    """,
}
_EXCEPTED = {name for names in NO_ROW.values() for name in names.split()}


def _blocks():
    """(the file, the language, the lines) of each shell block of the content."""
    for path in sorted(CONTENT.rglob("*.md")):
        language, lines = None, []
        for line in path.read_text(encoding="utf-8").split("\n"):
            fence = _FENCE.match(line)
            if fence is None:
                lines.append(line)
            elif language is None:
                language, lines = fence.group(2).lower(), []
            else:
                if language in _SHELLS:
                    yield path, language, lines
                language = None


def _commands() -> dict[str, str]:
    """Each command word of the content's shell blocks and of the tool manifest, with one file that runs it. A line of
    a Windows block is read by itself, its `\\` a path's."""
    found: dict[str, str] = {}
    for path, language, lines in _blocks():
        texts = [line.strip().replace("\\", "/") for line in lines] if language in _WINDOWS else ["\n".join(lines)]
        for text in texts:
            if text.startswith(("#", "REM ", "rem ", "::", "//")) and language in _WINDOWS:
                continue
            for invocation in walk(text).invocations():
                name = invocation.invocation.name
                if _NAME.fullmatch(name):
                    found.setdefault(name, str(path.relative_to(CONTENT)))
    manifest = yaml.safe_load((CONTENT / "tools.yaml").read_text(encoding="utf-8"))
    for entry in manifest.values():
        if command := entry.get("command"):
            found.setdefault(command, "tools.yaml")
    return found


def test_every_command_of_the_content_has_a_row_or_says_why_not():
    missing = {name: where for name, where in _commands().items()
               if row(name) is None and name not in BUILTINS | KEYWORDS | _EXCEPTED}
    assert not missing, "give each a row in exec/extract/specs, or a reason in NO_ROW"


def test_no_command_is_both_rowed_and_excepted():
    assert not sorted(name for name in _EXCEPTED if row(name) is not None)
