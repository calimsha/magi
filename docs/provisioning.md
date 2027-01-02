# Tool provisioning (operator manifest)

The skills and roles under `content/` name tools and Python libraries that the Exegol image does not hold. This manifest
lists them, says how each is installed and who may ask for it. Workers never install anything themselves (core rules
§5): the operator installs a tool on the host, or approves a worker's request for it.

A tool lands in one of two places. Most go into Exegol's My-Resources directory on the host. Every pod MAGI creates
mounts it at `/opt/my-resources`, unless its wrapper arguments leave it out, so all of them see a new tool at once,
running ones included. Debian packages go into the pod itself, and
My-Resources only holds the list of the ones a new pod installs.

`scripts/provision-tools.sh` does the installing. Without `--apply` it writes nothing:

```bash
scripts/provision-tools.sh                         # dry run: the state of every tool and what would happen
scripts/provision-tools.sh --list                  # the ids and their pins
scripts/provision-tools.sh --apply --only codeql,grpcurl,cloud-libs   # install or update these ids
scripts/provision-tools.sh --apply --force --only promptfoo   # reinstall a tool that already works, or take one over
scripts/provision-tools.sh --apply                 # everything that is absent, stale or broken
```

Name the ids with `--only`. A bare `--apply` takes every tool of the manifest that is absent, stale or broken, the
Debian packages of every language and of every single-purpose id included, and each new pod then installs all of those
at its first start.

`content/tools.yaml` is the same manifest for the machine and the only home of a pin. The script reads the pins from the
manifest of its own checkout, and the harness reads the same file.

The script looks for My-Resources in this order:

1. `--my-resources`;
2. `MAGI_EXEGOL_MY_RESOURCES` (environment, else the checkout's `.env`);
3. `my_resources_path` in `~/.exegol/config.yml`;
4. `~/.exegol/my-resources`.

The directory must exist. The Exegol wrapper creates it when you start a container with it by hand; a pod that MAGI creates does
not ([install.md](install.md#2-install-exegol)).

## Installs a worker asks for

A handler that misses a tool asks for it with `tool_request` and parks. The request opens an `operator` gate, a decision
that waits for the operator, whose step names what would be installed, where, from which hosts, and the worker's reason.
A worker can ask for three things:

| Request | What an approval installs | Where |
|---|---|---|
| an id of this manifest | the tool at its pin: by the script, or by `apt-get` for an id of Debian packages | My-Resources; the running pod for Debian packages |
| at most 20 Debian package names | those packages, by `apt-get` | the running pod |
| on a code audit, a requirement file of the repository | its Python dependencies, by pip | a venv in the running pod ([below](#a-code-audits-project-venv)) |

An install of Debian packages in a running pod reads Debian's own source alone,
`/etc/apt/sources.list.d/debian.sources`, and none of the image's other apt sources. A package that only one of those
carries, a third party's or Debian unstable's, is therefore not found, and an image without that file finds no package.

Debian packages installed in a running pod are also added to the list in My-Resources, so that new pods get them too.
The outcome of the gate says when that failed.

The operator decides with the Install or Refuse button of the web UI, with a typed `/approve`, or with `magi approve` on
the host. With `roe.installs: auto` in `engagement.yaml` nobody is asked: every request is approved and logged. The
default is `gate`, and no shipped owner changes it.

The host agent runs the install, one at a time on the host, and writes an `agent.tool.install` line to the audit trail.
An install by the script may take 30 minutes. The handler then resumes and is told where the tool is, or how the install
failed and what its output ended with. A failed install is not retried: the worker goes on without the tool or asks the
operator another way.

Who asks the host agent depends on where the approval was given. An approval in the web UI installs anything on the
list: magi-web asks the agent, and the gate stays pending until the install has ended. After `magi approve` on the host,
or an automatic approval, the run asks. A run started from the web lives in magi-core, whose token
(`MAGI_AGENT_INSTALL_TOKEN`) reaches the installs in the running pod alone. A tool for My-Resources approved that way is
not installed: the gate's outcome names the command to run by hand. So does any approval while the host agent cannot be
reached.

### A code audit's project venv

A Python repository often needs its own dependencies before its code runs. A handler on a code audit asks for them with
`tool_request(project="/workspace/<checkout>/<file>", reason)`. The file is a requirements file (`*.txt`, `*.in`) or the
`pyproject.toml` of the audited repository's checkout. The harness reads it as committed at the checkout's HEAD, so an
edit that is not committed is not seen.

Only packages of PyPI, asked for by name, can be installed this way. `-r` lines are followed inside the checkout, and a
line such as `-e .` brings the dependencies that directory's `pyproject.toml` declares. A file that names anything else,
such as another index, a URL, a Git reference or a constraints file, opens no gate: the worker is told which entries
were refused.

The gate names the requirement file, how many requirements it holds, as many of them as fit, and the venv,
`/workspace/venv-<checkout>`. Once approved, the agent creates the venv and runs its pip in the pod with PyPI as the
only index, for at most 20 minutes. The project itself is not installed, nor what it declares only in code (`setup.py`):
the worker runs it from its checkout with the venv's `python`.

## Installs a pod up makes

A kind of work declares the tools its pods need under `tools:` in `content/work/<kind>.yaml`. Pod up installs those that
My-Resources does not hold at the manifest's pin, before it creates the container, because a pod installs the listed
Debian packages only while it is set up.

A failed install refuses the pod up and shows the end of the script's output. The next pod up goes on with what is still
missing. The install needs what the script needs: Docker, the pod's image already on the host, and a My-Resources
directory.

The container is then created and Exegol's own setup runs in it once, which installs the listed Debian packages. A setup
that fails is reported in the output and leaves the pod usable without them. On a pod that already exists, Pod up still
installs the missing tools into My-Resources, but the setup does not run again: Debian packages listed since are not
installed. What the setup installs is in the pod alone, not in the
[side container](architecture/pods.md#the-side-container) beside it.

## Refreshed at a run's start

Exploit and template databases change daily, and the ProjectDiscovery tools of the Exegol image update themselves. At
each run's start the harness refreshes the pod's copies in the background, each at most once a UTC day per pod. The run
does not wait for it.

| Copy | How |
|---|---|
| Exploit-DB's database, which `searchsploit` reads | the database files are fetched from upstream with git; the `searchsploit` script is left as it is |
| `nuclei`, `httpx`, `katana`, `naabu`, `subfinder`, `dnsx`, `tlsx` | the tool's own `-up`, run on a copy beside it |
| nuclei's templates | `nuclei -ut`, then a count of the templates the engine cannot load |

An updated tool replaces the old one only when it runs and still has every flag the pipelines give it. Otherwise the old
one stays. A tool of the same name in My-Resources is the operator's pin and is left alone, and no tool of this manifest
is touched.

`coordinator.log` holds one `data refresh` line for each copy: refreshed, failed, already tried today, left alone or
skipped, and why. For a tool it also gives the version, before and after when it moved. The updates ask GitHub without a
token unless the pod's environment holds `GITHUB_TOKEN`; one that GitHub refuses is tried again the next day.

## What the script does and refuses

The script runs as the operator's own account and refuses to run as root or under sudo. On the host it only keeps its
records and starts Docker. Each tool is installed in a throwaway container that mounts My-Resources and the script and
nothing else, with ordinary internet access: the egress profiles of `harness.yaml` do not apply to it. An id of Debian
packages is only added to the list in My-Resources.

The container is made from an Exegol image that must already be on the host, since the script never pulls. It is the one
given with `--image`, else `MAGI_PROVISION_IMAGE`, else the image the pods use (`MAGI_EXEGOL_IMAGE`, `free` when unset).

A dry run gives each tool one of these states:

| State | Meaning | `--apply` |
|---|---|---|
| `absent` | nothing is there, or a venv whose install never finished | installs it |
| `current` | the script installed it at this pin | skips it |
| `stale` | the pin has changed since | reinstalls it |
| `broken` | its executable, or the interpreter that one names, is gone | reinstalls it |
| `present` | it works, but the script did not install it | leaves it alone |

`--force` reinstalls the `current` and `present` ones too. A tool can also be listed as `current` and fail when it runs:
a Python tool does when an image update brought another Python version, because the state only looks at the file. Run
`--apply --force --only <id>` for it.

A download is checked against the sha256 of its pin, and also against the release's checksum file where the tables say
"vendor". "GitHub asset digest" and the rubygems index gave the hash when the pin was made. "Recorded" means that
nothing but the first download vouches for the hash. A pip package is pinned by its version, without a hash. A tool is
never linked over a command the image already provides, nor over a file the script did not write; the output says so.

| Path in My-Resources | Holds |
|---|---|
| `bin/<cmd>` | links and wrappers, on the `PATH` of the workers' commands |
| `opt/<id>/<version>/`, with `opt/<id>/current` | release downloads; old versions stay until deleted by hand |
| `venvs/<id>/` | one venv per Python app, with the resolved packages in `freeze.txt` |
| `venvs/ai-redteam`, `venvs/cloud`, `venvs/grpc` | shared venvs of libraries |
| `npm/<id>/`, `gems/<id>/`, `sources/<id>/` | npm packages, gems, source checkouts |
| `setup/apt/packages.list` | the Debian packages a new pod installs |
| `.provisioned/<id>` | the pin the script installed |

### The browser of the image

The listing of a web port runs the image's own `chromium`; no entry here installs one, and nothing fetches one. An image without
it, or whose browser no longer starts, leaves the listing with what the plain crawl found. The run says so: the host's `scripts`
fact ends with `cut`, and `loads-pages.log` in the run's work directory gives the reason.

### A tool the image holds but a worker does not find

The image's tools are not listed here. Some of them exist only as an alias or a function of the interactive shell, which
a worker's commands do not load. The image keeps the whole command of each alias in `/opt/.exegol_aliases`, and a
session is told the command of the usual ones when it starts.

## Manifest

The pins were resolved against Exegol's `full` image. Whether each tool also installs and runs in the `free` image is
not established.

The tables name the install-time hosts in short:

- **GH** = `github.com` and `release-assets.githubusercontent.com`, where release downloads redirect; a source checkout
  needs `github.com` alone;
- **PyPI** = `pypi.org`, `files.pythonhosted.org`;
- **npm** = `registry.npmjs.org`;
- **Go** = `proxy.golang.org`, `sum.golang.org`.

The tables hold no pin: `--list` prints them, and `magi runtime tools` sets each beside the latest release. "Used by"
names the skills that rely on the tool most.

### Release binaries

| id | Provides | Used by | Checksum | Install-time hosts | Notes |
|---|---|---|---|---|---|
| `gcloud` | `gcloud`, `gsutil`, `bq` | cloud-gcp-methodology, cicd-methodology | recorded | `dl.google.com` | Its credentials live in the pod's home. Never copy them into My-Resources. |
| `azurehound` | `azurehound` | cloud-azure-methodology | vendor | GH | |
| `grpcurl` | `grpcurl` | web-api, code-audit-methodology | vendor | GH | Reads `.proto` files itself; no `protoc` needed. |
| `interactsh-client` | `interactsh-client` | web-injection-ssrf, web-injection-other, web-injection-ssti, llm-testing-agents | vendor | GH | Talks to a public callback server when it runs. |
| `ppfuzz` | `ppfuzz` | web-injection-prototype-pollution | recorded | GH | |
| `codeql` | `codeql` and its query packs | code-audit-methodology, code-audit-languages | vendor | GH | A large download. Check GitHub's CodeQL terms before use on client code. |
| `trivy` | `trivy` | code-audit-methodology, containers-methodology, mobile-methodology, cve-research | vendor | GH | Fetches its vulnerability database when it runs. |
| `oc` | `oc` | kubernetes-methodology | vendor | `mirror.openshift.com` | The archive's `kubectl` is left out: the image has one. |
| `kubeletctl` | `kubeletctl` | kubernetes-methodology | recorded | GH | |
| `peirates` | `peirates` | kubernetes-methodology | GitHub asset digest | GH | |
| `websocat` | `websocat` | web-api, kubernetes-methodology, thick-client-methodology | GitHub asset digest | GH | |
| `kubescape` | `kubescape` | kubernetes-methodology | vendor | GH | |
| `mongosh` | `mongosh` | internal-methodology, external-methodology, cloud-azure-methodology | GitHub asset digest | GH | |
| `beanshooter` | `beanshooter` (wrapper, `java -jar`) | internal-methodology | recorded | GH | |
| `rmg` | `rmg` (wrapper, `java -jar`) | internal-methodology | recorded | GH | remote-method-guesser. |

### Built or fetched from source

| id | Provides | Used by | Pinned to | Install-time hosts | Notes |
|---|---|---|---|---|---|
| `ppmap` | `ppmap` | web-injection-prototype-pollution | a release's commit, and a chromedp release | GH, Go | Built with the image's newest Go. |
| `adfsrelay` | `adfsrelay` | ad-methodology | a release's commit | GH, Go | Built with the image's newest Go. |
| `sstimap` | `sstimap` (wrapper over `venvs/sstimap`) | web-injection-ssti | a release's commit | GH, PyPI | |
| `one_gadget` | `one_gadget` (wrapper) | binary-methodology | a release, checked against its sha256 in the rubygems index | `rubygems.org` | The gems it depends on are not hash-checked. |
| `promptfoo` | `promptfoo` (wrapper over `npm/promptfoo`) | llm-testing-methodology, llm-testing-model-attacks | an npm release | npm | Runs with the image's newest node 22. Its install runs the package's own scripts. |
| `nord-stream` | `nord-stream` | cicd-methodology | an untagged commit | GH, PyPI | |
| `gpohound` | `gpohound` | ad-methodology | an untagged commit | GH, PyPI | |
| `wtftp` | `wtftp` (wrapper over `venvs/wtftp`) | sccm-methodology | an untagged commit, and four libraries | GH, PyPI | The wrapper refuses `exfil`, which would serve the caller's `loot/` on two fixed ports. |
| `ouned` | `ouned`, `ouned-addcomputer` (wrappers over `venvs/ouned`) | ad-methodology | an untagged commit, and its libraries | GH, PyPI | Leaves its `cleaning/` folder in the caller's directory. |
| `skillspector` | `skillspector` | llm-testing-methodology | a release's commit | GH, PyPI | Uses the image's newest pyenv Python 3.13. An image update that changes that version makes the tool `stale`. |

### pip apps (one venv each)

| id | Provides | Used by | Install-time hosts | Notes |
|---|---|---|---|---|
| `garak` | `garak` | llm-testing-methodology, -model-attacks | PyPI | |
| `picklescan` | `picklescan` | llm-testing-supply-chain, -methodology, web-injection-deserialization | PyPI | |
| `spikee` | `spikee` | llm-testing-methodology, -model-attacks | PyPI | |
| `bandit` | `bandit` | code-audit-languages, code-audit-methodology | PyPI | |
| `pip-audit` | `pip-audit` | code-audit-methodology, code-audit-languages | PyPI | Asks PyPI for advisories when it runs. |
| `recollapse` | `recollapse` | web-injection-ssrf | PyPI | |
| `sslyze` | `sslyze` | external-methodology, web-crypto | PyPI | |
| `ropper` | `ropper` | binary-methodology | PyPI | |
| `unblob` | `unblob` | binary-methodology, hardware-methodology | PyPI | The programs it calls to unpack a format are not provisioned. |
| `seamlesspass` | `seamlesspass` | cloud-azure-methodology | PyPI | |
| `s3-account-search` | `s3-account-search`, `s3-account-finder` | cloud-aws-methodology | PyPI | |
| `sigma-cli` | `sigma` | detection-engineering | PyPI | With the Splunk and SQLite backends. Another backend is added to the entry's `version`. |

### Shared venvs (libraries, not commands)

A script runs these through the venv's own interpreter, by its absolute path, for example
`/opt/my-resources/venvs/cloud/bin/python3`. A reinstall adds the pinned versions to the venv and makes a new one only
when its pip no longer runs.

| id | Path | Libraries | Used by | Install-time hosts |
|---|---|---|---|---|
| `ai-redteam` | `/opt/my-resources/venvs/ai-redteam` | `torch` and `torchvision` for the CPU, `transformers`, `safetensors`, `peft`, `tiktoken`, `pyyaml`, `pillow`, `python-docx`, `python-pptx`, `reportlab`, `cryptography`, `jsonschema`, `pydub`, `adversarial-robustness-toolbox`, `openai-whisper`, `librosa`, `scipy`, `pyrit`, `gtts` | llm-testing-methodology, -model-attacks, -model-integrity, -supply-chain | PyPI, `download.pytorch.org`, `download-r2.pytorch.org` |
| `cloud-libs` | `/opt/my-resources/venvs/cloud` | `boto3`, `msal`, `azure-servicebus`, `google-auth` | cloud-aws-methodology, cloud-azure-methodology, cloud-gcp-methodology | PyPI |
| `grpc-python` | `/opt/my-resources/venvs/grpc` | `grpcio`, `grpcio-tools` (with `protoc`), `grpcio-reflection` | code-audit-methodology, web-api | PyPI |

A library that every pod of a kind of work needs is added the same way: an entry of method `venv` in
`content/tools.yaml`, its registry line and `install_<id>` function in the script, and a row here.
`tests/test_content.py` fails while the three disagree.

### Language toolchains (ids `toolchain-*`)

A toolchain holds what one language's builds need: compilers, package managers, headers. On a code audit nobody has to
ask for one. Once the scout of a repository has recorded its map, and before the first handler stage, the coordinator
opens one request for each toolchain the map's languages call for and the pod does not hold. Each is decided like a
worker's request, but it holds the handler stages of that repository until it is answered and its install has ended.
Denied or failed, it leaves a journal entry and the stages start without it. A language the map gains later is asked for
before the next stage.

The names a map may give a language stand under `languages` in `content/tools.yaml`. A language no toolchain lists is
named in the journal and asks for nothing.

`toolchain-dotnet` and `toolchain-solidity` go into My-Resources. The others are Debian packages and follow the rules of
[the next section](#apt-packages-id-apt-packages-queued-installed-by-the-images-setup-not-by-the-script). The notes give
the versions of Debian 12 and Debian 13.

| id | Provides | Used by | Install-time hosts | Notes |
|---|---|---|---|---|
| `toolchain-c` | `gcc`, `g++`, `make`, autotools, `libtool`, `bison`, `flex`, `gperf`, `pkg-config`, `gawk`, `cmake`, `ninja`, `clang`, `lld`, `gdb`; headers of OpenSSL, zlib, readline, libxml2, PCRE2, libffi | code-audit-languages (lang-c-cpp) | `deb.debian.org` | CMake 3.25 / 3.31, Clang 14 / 19. |
| `toolchain-java` | `java`, `javac`, `mvn`, `gradle` | code-audit-languages (lang-java-jvm) | `deb.debian.org` | JDK 17 / 21, Maven 3.8 / 3.9. Gradle is 4.4 in both: a project that needs a newer one builds with its own wrapper. |
| `toolchain-node` | `node`, `npm` | code-audit-languages (lang-node-ts) | `deb.debian.org` | Node 18 / 20, npm 9.2. |
| `toolchain-python` | headers for building C extensions, `python3 -m venv`, `pip` | code-audit-languages (lang-python) | `deb.debian.org` | Python 3.11 / 3.13. |
| `toolchain-go` | `go`, `gofmt` | code-audit-languages (lang-go) | `deb.debian.org` | Go 1.19 / 1.24. |
| `toolchain-rust` | `rustc`, `cargo` | code-audit-languages (lang-rust) | `deb.debian.org` | Rust 1.63 / 1.85. |
| `toolchain-php` | `php`, `composer`, the `xml` and `mbstring` extensions | code-audit-languages (lang-php) | `deb.debian.org` | PHP 8.2 / 8.4, Composer 2.5 / 2.8. |
| `toolchain-ruby` | `ruby`, `gem`, `bundle` | code-audit-languages (lang-ruby) | `deb.debian.org` | Ruby 3.1 / 3.3, Bundler 2.3 / 2.6. |
| `cloc` | `cloc` | code-audit-methodology | `deb.debian.org` | 1.96 / 2.04. |
| `toolchain-dotnet` | `dotnet` (the SDK, wrapper) | code-audit-languages (lang-dotnet) | `builds.dotnet.microsoft.com` | Microsoft's own archive, its sha256 recorded: Debian ships no .NET SDK. |
| `toolchain-solidity` | `forge`, `cast`, `anvil` (Foundry); `slither` and its companions | web3-methodology | GH, PyPI | Foundry's sha256 is checked against the vendor's. No `solc`: `forge build` fetches the compiler a project names. |

### Single-purpose apt tools (ids `faketime`, `msitools`, `osslsigncode`, `mingw-w64`, `aflplusplus`, `forensics-tools`, `firmware-tools`, `foreign-arch`)

No kind of work declares these. They are installed when a worker's request is approved or when the operator asks for the
id by hand, and follow the rules of the next section: once listed, their packages are installed in every new pod of
every engagement. Take them out of `setup/apt/packages.list` when the work that needed them is over, `foreign-arch` and
`forensics-tools` first: they are the heavy ones.

| id | Provides | Used by | Install-time hosts | Notes |
|---|---|---|---|---|
| `faketime` | `faketime` | ad-methodology (kerberos) | `deb.debian.org` | Runs a Kerberos client at the domain controller's clock. |
| `msitools` | `msidump`, `msibuild`, `msiinfo` | windows-host-methodology (signed-deployment) | `deb.debian.org` | Reads and rebuilds an MSI. |
| `osslsigncode` | `osslsigncode` | windows-host-methodology (signed-deployment) | `deb.debian.org` | Signs an MSI or an executable. |
| `mingw-w64` | `x86_64-w64-mingw32-gcc`, `i686-w64-mingw32-gcc` | windows-host-methodology (signed-deployment) | `deb.debian.org` | Compiles C for Windows. |
| `aflplusplus` | `afl-fuzz`, `afl-clang-fast`, `afl-cmin`, `afl-tmin`, `afl-whatsup` | binary-methodology, code-audit-languages (lang-c-cpp) | `deb.debian.org` | Fuzzes what is built from source: Debian's package has no QEMU or FRIDA mode. |
| `forensics-tools` | Plaso (`plaso-log2timeline`, `plaso-psort`), `ewfmount`, `debugfs`, `yara`, `qemu-img`, `pngcheck`, `sox` | forensics-methodology, detection-engineering, lab-methodology, hardware-methodology | `deb.debian.org` | Debian 12 has no `plaso`, so the whole id fails to install there. |
| `firmware-tools` | `dumpimage`, `mkimage`; `fdtdump`, `fdtget`, `dtc` | hardware-methodology | `deb.debian.org` | |
| `foreign-arch` | `qemu-<arch>`; `gdb-multiarch` | binary-methodology | `deb.debian.org` | |

### apt packages (id `apt-packages`; queued, installed by the image's setup, not by the script)

The script does not install Debian packages. It adds their names to `<My-Resources>/setup/apt/packages.list`, and
Exegol's setup installs that list in each new container, MAGI's pods and the operator's own alike. A pod that was
running before gets them only through an approved request.

The list is installed from `deb.debian.org` while the pod is set up. A pod whose network does not reach it then goes
without. Approve a request once it can reach it, or build an image that holds the packages.

| Package | Provides | Used by |
|---|---|---|
| `hostapd` | `hostapd` | wireless-methodology |
| `bluez` | `bluetoothctl`, `btmgmt`, `hcitool`, `gatttool`, `btmon` | wireless-methodology |
| `arp-scan`, `dsniff` | `arp-scan`; `arpspoof` | internal-methodology |
| `oathtool` | `oathtool` | cloud-aws-methodology, web-auth |
| `poppler-utils` | `pdfinfo` | osint-methodology, web-recon, web-injection-other |
| `libplist-utils` | `plistutil` | macos-methodology, mobile-methodology |
| `gnutls-bin` | `gnutls-cli` | web-crypto |

A pod gets no wireless adapter, since `--device` is no wrapper flag MAGI allows. Wireless work runs from a shell of the
operator's outside MAGI.

### Deliberately not provisioned

| Tool | Named by | Why |
|---|---|---|
| `tplmap` | web-injection-ssti | Unmaintained. `sstimap` is its successor. |
| `mcp-scan`, now Snyk Agent Scan | llm-testing-mcp, -methodology | It sends MCP configurations, tool descriptions and skill files to Snyk: client data would leave. |
| `odat` | internal-methodology | Needs Oracle's client, a licensed download. |
| `jexboss`, `dnscat2` | internal-methodology | No pinned install path is known. The server of `dnscat2` belongs on the operator's own infrastructure. |
| `pwncat-cs` | internal-methodology | The skill names two tools of the image that do the same. |
| linPEAS, lse | linux-host-methodology, internal-methodology | They come with Exegol's own resources, which a pod mounts at `/opt/resources`. |
| `docker` | containers-methodology and others | A pod has no Docker socket. |

## Pods, trust and licensing

- **Trust.** Every pod of every engagement reads My-Resources and runs what is in it as root. Keep engagement data,
  credentials and tokens out of it. The pods MAGI creates mount it read-only, so a compromised one cannot rewrite it; an
  Exegol container of your own that mounts it writable can.
- **After a compromise.** `--apply --force` installs the script's tools again, but it does not clean the directory: a
  shared venv keeps its other files, the package list keeps its lines, and nothing the script did not write is touched.
  Move the directory away and provision a new one.
- **Scope.** Provisioning never widens scope. Every shipped owner's egress profile allows the usual package registries, so
  a build in a pod reaches them.
- **Licences.** They are not reviewed here. Beside CodeQL's, check the terms of garak, promptfoo and the Google Cloud CLI
  for your use.

## Maintaining the pins

`magi runtime tools` prints one line per pinned tool: its pin, the latest stable release upstream, and whether the pin
is `behind`, `current` or `unknown`. It writes nothing. An entry marked `upstream: none` follows no release line and is
moved by hand, as the versions of a venv's libraries are.

GitHub answers 60 requests an hour without a token, and one report makes one at least for each tool that comes from
GitHub. Set `GITHUB_TOKEN` (or `GH_TOKEN`) for more; a token without any scope is enough, and it is sent to
`api.github.com` alone.

To move a pin:

1. `magi runtime tools --bump <id>` writes the latest stable release into `content/tools.yaml`. `--to <version>` names
   another one, older ones included; a pre-release also takes `--force`.
2. Read what it prints: the download, the new sha256 and what vouches for it. Where the release publishes a checksum
   that the entry relies on, a download that does not match refuses the bump. A pin said to rest on the download alone
   has nothing else behind it. A pip, npm or venv pin has no hash.
3. Review the diff and commit it. The bump installs nothing and commits nothing.
4. `scripts/provision-tools.sh --apply --only <id>` installs the new pin.

One bump runs at a time, and it writes nothing while the harness installs a tool. Do not run the script by hand during a
bump: it takes no lock.

A new entry's first pin is written by hand. Its `provenance` says what vouches for the hash: `vendor` for a release that
publishes a checksum file, `GitHub asset digest` or `rubygems index` for one whose listing gives the digest, and
`recorded` where there is only the `sha256sum` of a download. A bump refuses a word it does not know.

After an Exegol image update, run the dry run and reinstall what it shows `broken` or `stale`, by id. Then try the
Python tools once, since a `current` one may have lost its libraries:

```bash
docker run --rm -v ~/.exegol/my-resources:/opt/my-resources:ro --entrypoint /bin/bash <the pods' image> \
  -c '/opt/my-resources/bin/garak --version'
```
