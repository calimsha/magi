# Windows Subsystem for Linux — Visibility and Containment Boundary

WSL2 runs a Linux kernel in a utility VM. Root in the distro is not administrator on Windows: `/mnt/c` is read with the Windows user's rights. Windows privesc: `references/windows-privesc.md`; work inside the distro: `skill_load('linux-host-methodology')`.

## Secrets inside a user's distro

**Assumption:** a distro's `root` password or file modes protect what its user keeps there.
**Signal:** `wsl.exe -l -v` lists a distro. Without starting it: `Get-ChildItem HKCU:\Software\Microsoft\Windows\CurrentVersion\Lxss | Get-ItemProperty | Select-Object DistributionName,Version,DefaultUid,BasePath`.
**Where:** the distro's `ext4.vhdx` under `BasePath`; live at `\\wsl.localhost\<distro>\`.
**Test:** as the user who owns the distro, `wsl.exe -d <distro> -u root -e id`: it asks for no password. It starts the VM when the state was `Stopped`. Then read what the user keeps: `skill_ref('linux-host-methodology', 'linux-cred-stores')`.
**Proof:** `uid=0`, and one secret file named by path.
**Not it:** a distro of another Windows user: it is not listed in your session, and its disk needs that user's or an administrator's rights.

## WSL2 hides commands and traffic from host controls

**Assumption:** the Windows EDR and its network isolation cover processes and traffic inside WSL.
**Signal:** VERSION `2` in `wsl.exe -l -v`, and no sensor in the distro. A plug-in that extends the sensor to WSL is registered under `HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Lxss\Plugins`.
**Where:** Windows 10, 11 and Server with WSL2 installed. A standard user can start a distro they own; enabling WSL itself needs administrator rights.
**Test:** when evading or assessing the sensor is in scope, agree the time with whoever reads the console. Run one harmless marker three ways and note the time of each: `wsl.exe -e /bin/echo <marker-1>`; `'echo <marker-2>' | wsl.exe -e sh`; and a marker script started by `cron` or by `command=` under `[boot]` in `/etc/wsl.conf`, which runs as root when the distro starts (`state-change`: record and remove the line). For isolation, ask for the host to be isolated and run `curl` from the distro to a listener of yours.
**Proof:** the console shows `wsl.exe` without the marker, or the listener is reached while Windows itself is cut off.
**Not it:** `<marker-1>` in the log: the arguments of `wsl.exe` are an ordinary Windows command line; WSL1, whose processes run on the Windows kernel; a Windows program started from the distro, which the host sees. The result holds for the sensor and version tested only.
**Siblings:** test whether a user can add a distro where the Store is blocked (`wsl.exe --install <distro>`, `wsl.exe --import`, `winget`; `state-change`, removed with `wsl.exe --unregister`, which deletes the distro's disk); Hyper-V guests, Windows Sandbox and container VMs, which have the same gap.
