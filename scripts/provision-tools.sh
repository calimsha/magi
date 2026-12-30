#!/usr/bin/env bash
# Operator-run provisioning of the tools and libraries the MAGI skills name that the Exegol FULL image does not
# ship. Everything lands in the Exegol My-Resources directory, which every MAGI pod mounts at /opt/my-resources
# (src/magi/pods/manager.py); /opt/my-resources/bin is put on PATH by the image's shell rc, which exec and job
# commands inherit (src/magi/exec/service.py: shell_env_prelude). docs/provisioning.md is the manifest: what each tool is
# for, where it installs from, which hosts the install touches, and what is deliberately not provisioned;
# content/tools.yaml is its machine-readable form and holds each tool's pin and download digest, which this script reads
# from its own checkout; tests/test_content.py keeps the two in step. The host agent runs `--only <id> --apply` for an
# id a worker asked for, or the coordinator for a repository's toolchains, once it is approved (src/magi/agent.py:
# /tool/install); Pod up runs it for the ids its kind of work declares that My-Resources does not hold yet
# (src/magi/commands/pods.py).
#
#   scripts/provision-tools.sh                      dry run (the default): print what would happen, write nothing
#   scripts/provision-tools.sh --apply              perform it
#   scripts/provision-tools.sh --apply --only grpcurl,codeql
#   scripts/provision-tools.sh --list               tool ids and pins
#
# Options:
#   --dry-run | --apply     plan only (default) | install
#   --only ID[,ID...]       restrict to these tool ids (repeatable)
#   --force                 reinstall a tool whose pin is unchanged, and take over one that is present and working
#                           but was not installed by this script
#   --my-resources DIR      the My-Resources directory; default MAGI_EXEGOL_MY_RESOURCES (environment, else the
#                           checkout's .env), else my_resources_path in ~/.exegol/config.yml, else
#                           ~/.exegol/my-resources
#   --image IMAGE           the Exegol image the tools are installed in: an Exegol image name (free, full, ...), which is
#                           the local registry.exegol.com/exegol:NAME, else nwodtuhs/exegol:NAME, or a Docker reference;
#                           default MAGI_PROVISION_IMAGE, else the image pods are created from, as magi resolves it
#                           (src/magi/config/exegol.py::default_image, run by the checkout's .venv)
#   --list                  print the registry and exit
#
# How it works. Nothing runs on the host except this script's bookkeeping and `docker`. Each tool is installed by a
# throwaway container of the Exegol image (so interpreters, glibc and paths match the pods), started with
# --pull=never, only the capabilities CHOWN/DAC_OVERRIDE/DAC_READ_SEARCH/FOWNER, no-new-privileges, and exactly two
# mounts: My-Resources read-write and this script read-only; the tool's pin and digest reach it in the environment. The
# container needs ordinary internet access (the install-time hosts are listed per tool in docs/provisioning.md);
# engagement pods never run an install. Created paths are chown'ed to the invoking user, so the host account can remove
# or redo them. No sudo; refuses to run as root. Before planning or applying, one read-only container (no network,
# My-Resources mounted :ro) checks which already-present tools no longer run (typically a venv whose interpreter vanished
# in an image update).
#
# Idempotence. State lives in <My-Resources>/.provisioned/<id> (the pin that was installed). Same pin and still
# running: skipped. Changed pin, or no longer running: reinstalled. Present and working but not recorded there (set
# up by hand or by a load_user_setup.sh): left alone unless --force; a shared venv counts as present only once its
# install finished (<venv>/freeze.txt is written last), so a half-made one is installed again. Downloads are verified against a pinned sha256
# and, where the release publishes a checksum file, against that file as well. A tool is never linked into bin/ over
# a command the image already provides, nor over a file this script did not create. A killed run can leave
# <My-Resources>/.stage-<id>/ behind; it is safe to delete.
#
# Exit status: 0 all selected tools ok or skipped, 1 a tool failed, 2 usage or environment error.
set -euo pipefail

# ----------------------------------------------------------------------------------------------------------------
# The image. The tools' pins are in content/tools.yaml.
# ----------------------------------------------------------------------------------------------------------------
PINS_IMAGE="registry.exegol.com/exegol:full"            # the image the pins were resolved against
EXEGOL_REPOSITORIES=(registry.exegol.com/exegol nwodtuhs/exegol)   # where the wrapper keeps an image NAME, in that order
CT_MR=/opt/my-resources                                   # My-Resources inside the build container and every pod
PY_SYS=/usr/bin/python3        # Debian's python (3.13): the path survives Exegol image updates, unlike a pyenv patch directory
PIP_SPEC=pip==26.2.1                                     # every venv is upgraded from the system python's pip first
# PATH of a non-interactive shell in the image, asdf's shims last, so an install takes the same programs without them; used to
# detect a command the image already provides.
IMAGE_PATH=/root/.pyenv/shims:/root/.pyenv/bin:/root/.local/bin:/opt/tools/bin:/root/.cargo/bin:/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin:/root/.asdf/shims

# ----------------------------------------------------------------------------------------------------------------
# Registry: id, probe path (relative to My-Resources; "-" = none), one-line description.
# ----------------------------------------------------------------------------------------------------------------
TOOLS=()
declare -A PROBE DESC
reg() { TOOLS+=("$1"); PROBE[$1]=$2; DESC[$1]=$3; }

reg gcloud                bin/gcloud                   "Google Cloud CLI: gcloud, gsutil, bq (cloud-gcp-methodology)"
reg azurehound            bin/azurehound               "AzureHound collector (cloud-azure-methodology)"
reg garak                 bin/garak                    "garak LLM scanner (llm-testing-*)"
reg promptfoo             bin/promptfoo                "promptfoo eval/red-team CLI (llm-testing-*)"
reg picklescan            bin/picklescan               "pickle/PyTorch checkpoint scanner (llm-testing-supply-chain)"
reg spikee                bin/spikee                   "spikee prompt-injection toolkit (llm-testing-*)"
reg skillspector          bin/skillspector             "SkillSpector agent-skill scanner (llm-testing-agent-skills)"
reg ai-redteam            venvs/ai-redteam/bin/python3 "venvs/ai-redteam: torch, transformers, safetensors, ART, PyRIT, ... (llm-testing-*)"
reg cloud-libs            venvs/cloud/bin/python3      "venvs/cloud: boto3, msal, azure-servicebus, google-auth (cloud-aws/azure/gcp)"
reg grpcurl               bin/grpcurl                  "grpcurl (web-api, code-audit-methodology)"
reg grpc-python           venvs/grpc/bin/python        "venvs/grpc: grpcio, grpcio-tools, grpcio-reflection (web-api)"
reg interactsh-client     bin/interactsh-client        "OAST client (web-injection-ssrf, llm-testing-agents)"
reg sstimap               bin/sstimap                  "SSTImap (web-injection-ssti); tplmap is not provisioned"
reg ppmap                 bin/ppmap                    "ppmap, built with Go (web-injection-prototype-pollution)"
reg adfsrelay             bin/adfsrelay                "ADFSRelay NTLM relay to an ADFS server (ad-methodology)"
reg ppfuzz                bin/ppfuzz                   "ppfuzz (web-injection-prototype-pollution)"
reg recollapse            bin/recollapse               "recollapse (web-injection-ssrf)"
reg codeql                bin/codeql                   "CodeQL CLI + query packs (code-audit-methodology)"
reg bandit                bin/bandit                   "bandit (code-audit-methodology)"
reg pip-audit             bin/pip-audit                "pip-audit (code-audit-methodology)"
reg trivy                 bin/trivy                    "trivy (code-audit-methodology)"
reg oc                    bin/oc                       "OpenShift client, oc only (containers-methodology)"
reg kubeletctl            bin/kubeletctl               "kubeletctl (containers-methodology)"
reg peirates              bin/peirates                 "Peirates (containers-methodology)"
reg websocat              bin/websocat                 "websocat (containers-methodology)"
reg kubescape             bin/kubescape                "Kubescape posture scanner (kubernetes-methodology)"
reg mongosh               bin/mongosh                  "MongoDB shell (internal-methodology, cloud-azure-methodology)"
reg beanshooter           bin/beanshooter              "beanshooter JMX tool (internal-methodology)"
reg rmg                   bin/rmg                      "remote-method-guesser (internal-methodology)"
reg sslyze                bin/sslyze                   "sslyze (web-crypto)"
reg ropper                bin/ropper                   "ropper (binary-methodology)"
reg one_gadget            bin/one_gadget               "one_gadget (binary-methodology)"
reg unblob                bin/unblob                   "unblob (binary-methodology); its external extractors are not provisioned"
reg nord-stream           bin/nord-stream              "nord-stream (cicd-methodology)"
reg gpohound              bin/gpohound                 "GPOHound (ad-methodology)"
reg wtftp                 bin/wtftp                    "wtftp: WDS boot image and MDT monitoring service (ad-methodology)"
reg ouned                 bin/ouned                    "OUned gPLink spoofing, with ouned-addcomputer (ad-methodology)"
reg seamlesspass          bin/seamlesspass             "SeamlessPass (cloud-azure-methodology)"
reg s3-account-search     bin/s3-account-search        "s3-account-search (cloud-aws-methodology)"
reg sigma-cli             bin/sigma                    "sigma-cli with the Splunk and SQLite backends (detection-engineering)"
reg apt-packages          -                            "Debian packages queued in setup/apt/packages.list: hostapd, bluez, arp-scan, dsniff, ..."
reg toolchain-c           -                            "C/C++ build toolchain: compilers, autotools, cmake, ninja, clang, lld, gdb, dev headers (code-audit-languages/lang-c-cpp)"
reg toolchain-java        -                            "JDK, maven and gradle (code-audit-languages/lang-java-jvm)"
reg toolchain-node        -                            "node and npm (code-audit-languages/lang-node-ts)"
reg toolchain-python      -                            "python3 headers, venv and pip (code-audit-languages/lang-python)"
reg toolchain-go          -                            "Go toolchain (code-audit-languages/lang-go)"
reg toolchain-rust        -                            "rustc and cargo (code-audit-languages/lang-rust)"
reg toolchain-php         -                            "php-cli, composer and the xml and mbstring extensions (code-audit-languages/lang-php)"
reg toolchain-ruby        -                            "ruby and bundler (code-audit-languages/lang-ruby)"
reg cloc                  -                            "cloc, the line census (code-audit-methodology intake)"
reg faketime              -                            "faketime: Kerberos clients run at the DC's clock (ad-methodology/kerberos)"
reg msitools              -                            "msitools: msidump, msibuild, msiinfo (windows-host-methodology/signed-deployment)"
reg osslsigncode          -                            "osslsigncode, Authenticode and MSI signing (windows-host-methodology/signed-deployment)"
reg mingw-w64             -                            "mingw-w64 cross compilers: x86_64-w64-mingw32-gcc, i686-w64-mingw32-gcc (windows-host-methodology/signed-deployment)"
reg aflplusplus           -                            "AFL++: afl-fuzz, afl-clang-fast, afl-cmin, afl-tmin (binary-methodology/fuzzing-crash-triage)"
reg forensics-tools       -                            "Plaso, ewf-tools, e2fsprogs, YARA, qemu-img, pngcheck, sox (forensics-methodology, detection-engineering, lab-methodology)"
reg firmware-tools        -                            "dumpimage, fdtdump (hardware-methodology)"
reg foreign-arch          -                            "qemu-<arch>, gdb-multiarch (binary-methodology)"
reg toolchain-dotnet      bin/dotnet                   ".NET SDK, dotnet only (code-audit-languages/lang-dotnet)"
reg toolchain-solidity    bin/forge                    "Foundry (forge, cast, anvil) and Slither (web3-methodology)"

# ----------------------------------------------------------------------------------------------------------------
# Plumbing
# ----------------------------------------------------------------------------------------------------------------
SELF=$(readlink -f "${BASH_SOURCE[0]}")
REPO_ROOT=$(dirname "$(dirname "$SELF")")

MODE=plan INSIDE=0 FORCE="" LIST=0 MYRES_ARG="" IMAGE_ARG="" IMAGE=""
ONLY=()
STAGE="" OWNER="" MYRES=""
TOUCHED=()
declare -A BROKEN PIN SHA256        # PIN, SHA256: a tool's `version` and `sha256` in the manifest
pin="" words=() v="" sha=""         # the tool being installed: its pin, the pin's words, the first of them, its digest

die() { printf 'provision-tools: %s\n' "$*" >&2; exit 2; }
warn() { printf '    ! %s\n' "$*" >&2; }
act() { printf '    - %s\n' "$*"; }                    # a planned action (dry-run output)
plan() { [[ $MODE == plan ]]; }
usage() { sed -n '2,/^set -euo/p' "$SELF" | sed '$d; s/^# \{0,1\}//'; }

fn_name() { printf 'install_%s' "${1//-/_}"; }

# read_pins — PIN and SHA256 from the checkout's manifest, whose entries write them as `  version: "..."` and
# `  sha256: "..."`, one line each (the lines a bump rewrites: src/magi/pods/pins/bump.py)
read_pins() {
  local manifest="$REPO_ROOT/content/tools.yaml" id field value
  [[ -r $manifest ]] || die "cannot read $manifest, which holds the tools' pins"
  while IFS=$'\t' read -r id field value; do
    if [[ $field == version ]]; then PIN[$id]=$value; else SHA256[$id]=$value; fi
  done < <(awk '
    /^[^ #]/ { id = $0; sub(/:.*/, "", id) }
    /^  (version|sha256): ".+"$/ { i = index($0, ":"); print id "\t" substr($0, 3, i - 3) "\t" substr($0, i + 3, length($0) - i - 3) }
  ' "$manifest")
  for id in "${TOOLS[@]}"; do [[ -n ${PIN[$id]+x} ]] || die "$manifest gives $id no \`version: \"...\"\` line: no pin to install"; done
}

# ---- primitives: each prints its action in plan mode and performs it in apply mode ----------------------------

touched() { TOUCHED+=("$1"); }

# sums_lists NAME SHA FILE — FILE has a line whose hash is SHA (any case) and whose file name is NAME exactly:
# GNU "HASH  NAME" / "HASH *NAME", or BSD "SHA256 (NAME) = HASH"
sums_lists() {
  awk -v n="$1" -v h="$2" '
    { sub(/\r$/, ""); b = "SHA256 (" n ") = "
      if (substr($0, 1, length(b)) == b && tolower(substr($0, length(b) + 1)) == tolower(h)) { found = 1; next }
      i = index($0, " "); if (i < 2) next
      c = substr($0, i + 1, 1); if (c != " " && c != "*") next
      if (tolower(substr($0, 1, i - 1)) == tolower(h) && substr($0, i + 2) == n) found = 1 }
    END { exit !found }' "$3"
}

# fetch_verified URL SHA256 DEST [VENDOR_SUMS_URL]
fetch_verified() {
  local url=$1 sha=$2 dest=$3 sums=${4:-}
  if plan; then
    act "download $url"
    act "verify sha256 $sha${sums:+, and that $sums lists the same hash}"
    return 0
  fi
  mkdir -p "$(dirname "$dest")"
  curl -fsSL --proto '=https' --tlsv1.2 --retry 3 --retry-delay 2 -o "$dest" "$url"
  local got; got=$(sha256sum "$dest"); got=${got%% *}
  [[ $got == "$sha" ]] || die "sha256 mismatch for $url: pinned $sha, got $got"
  if [[ -n $sums ]]; then
    curl -fsSL --proto '=https' --tlsv1.2 --retry 3 -o "$dest.sums" "$sums"
    sums_lists "${url##*/}" "$sha" "$dest.sums" || die "$sums does not list $sha for ${url##*/}"
  fi
}

# unpack ARCHIVE DESTDIR [MEMBER...]   (.zip, .tar.gz/.tgz, .tar.xz)
unpack() {
  local archive=$1 dest=$2; shift 2
  if plan; then act "extract ${*:-all of ${archive##*/}} into $dest"; return 0; fi
  mkdir -p "$dest"
  case $archive in
    *.zip) unzip -q -o "$archive" "$@" -d "$dest" ;;
    *.tar.gz|*.tgz) tar -xzf "$archive" -C "$dest" --no-same-owner "$@" ;;
    *.tar.xz|*.txz) tar -xJf "$archive" -C "$dest" --no-same-owner "$@" ;;
    *) die "unpack: unsupported archive $archive" ;;
  esac
}

# place_version ID SRC VERSION — move SRC to opt/<id>/<version> and point opt/<id>/current at it
place_version() {
  local id=$1 src=$2 ver=$3 dest="$CT_MR/opt/$1/$3"
  if plan; then act "install into $dest and point $CT_MR/opt/$id/current at it"; return 0; fi
  mkdir -p "$CT_MR/opt/$id"
  rm -rf "$dest"; mv "$src" "$dest"
  ln -sfn "$ver" "$CT_MR/opt/$id/current"
  touched "$CT_MR/opt/$id"
}

# bin_ok CMD — refuse to shadow an image command or clobber a file this script did not write
bin_ok() {
  local cmd=$1 p
  [[ $cmd =~ ^[A-Za-z0-9._-]+$ ]] || die "bad command name: $cmd"
  if p=$(PATH=$IMAGE_PATH command -v "$cmd" 2>/dev/null); then
    warn "not linking $cmd: the image already provides it ($p) and a My-Resources shim would shadow it"
    return 1
  fi
  if [[ -e $CT_MR/bin/$cmd && ! -L $CT_MR/bin/$cmd ]] && ! grep -qs 'managed-by: provision-tools.sh' "$CT_MR/bin/$cmd"; then
    die "$CT_MR/bin/$cmd exists and was not created by this script; move it away first"
  fi
}

# link_bin CMD TARGET
link_bin() {
  local cmd=$1 target=$2
  if plan; then act "link $CT_MR/bin/$cmd -> $target"; return 0; fi
  bin_ok "$cmd" || return 0
  [[ -x $target ]] || die "link target is not executable: $target"
  mkdir -p "$CT_MR/bin"
  ln -sfn "$target" "$CT_MR/bin/$cmd"
  touched "$CT_MR/bin/$cmd"
}

# write_wrapper CMD BODY — a /bin/sh wrapper with absolute paths only
write_wrapper() {
  local cmd=$1 body=$2
  if plan; then act "write wrapper $CT_MR/bin/$cmd: $body"; return 0; fi
  bin_ok "$cmd" || return 0
  mkdir -p "$CT_MR/bin"
  printf '#!/bin/sh\n# managed-by: provision-tools.sh\n%s\n' "$body" > "$CT_MR/bin/$cmd.tmp"
  chmod 755 "$CT_MR/bin/$cmd.tmp"
  mv -f "$CT_MR/bin/$cmd.tmp" "$CT_MR/bin/$cmd"
  touched "$CT_MR/bin/$cmd"
}

# find_exec DIR NAME — the first executable regular file called NAME under DIR
find_exec() {
  local f; f=$(find "$1" -type f -name "$2" -perm -u+x | sort | sed -n '1p')
  [[ -n $f ]] || die "no executable $2 in the extracted archive"
  printf '%s' "$f"
}

require_exec() { plan || [[ -x $1 ]] || die "$1 is missing: this image differs from $PINS_IMAGE, which the pins were resolved against"; }

# venv_new DIR PY — recreate a tool-owned venv
venv_new() {
  local dir=$1 py=$2
  if plan; then act "create venv $dir ($py), replacing any previous one; upgrade to $PIP_SPEC"; return 0; fi
  require_exec "$py"
  case $dir in "$CT_MR"/venvs/?*) ;; *) die "refusing to remove $dir" ;; esac
  rm -rf "$dir"; mkdir -p "$(dirname "$dir")"
  "$py" -m venv "$dir"
  "$dir/bin/python" -m pip install --no-input --disable-pip-version-check -q "$PIP_SPEC"
  touched "$dir"
}
# venv_ensure DIR PY — a shared venv: kept when its pip runs, recreated when absent, its interpreter gone or of another version
venv_ensure() {
  local dir=$1 py=$2
  if plan; then act "use venv $dir if it runs, else create it ($py); upgrade to $PIP_SPEC"; return 0; fi
  require_exec "$py"
  if ! "$dir/bin/python" -m pip --version >/dev/null 2>&1; then
    case $dir in "$CT_MR"/venvs/?*) ;; *) die "refusing to remove $dir" ;; esac
    rm -rf "$dir"; mkdir -p "$(dirname "$dir")"
    "$py" -m venv "$dir"
    touched "$dir"
  fi
  "$dir/bin/python" -m pip install --no-input --disable-pip-version-check -q "$PIP_SPEC"
}
venv_pip() {                                          # venv_pip DIR PIP-ARGS...
  local dir=$1; shift
  if plan; then act "$dir/bin/python -m pip install $*"; return 0; fi
  "$dir/bin/python" -m pip install --no-input --disable-pip-version-check "$@"
}
venv_freeze() {
  if plan; then act "record the resolved set in $1/freeze.txt"; return 0; fi
  "$1/bin/python" -m pip freeze > "$1/freeze.txt"
}

# pip_app ID PY SPEC CMD... — own venv, one requirement, expose CMDs in bin/
pip_app() {
  local id=$1 py=$2 spec=$3; shift 3
  local dir="$CT_MR/venvs/$id" c
  venv_new "$dir" "$py"
  venv_pip "$dir" "$spec"
  venv_freeze "$dir"
  for c in "$@"; do link_bin "$c" "$dir/bin/$c"; done
}

# git_pin URL SHA DEST — shallow fetch of exactly SHA
git_pin() {
  local url=$1 sha=$2 dest=$3
  if plan; then act "git fetch $url at $sha into $dest"; return 0; fi
  rm -rf "$dest"; mkdir -p "$dest"
  git -C "$dest" init -q
  git -C "$dest" fetch -q --depth 1 "$url" "$sha"
  git -C "$dest" checkout -q FETCH_HEAD
  [[ $(git -C "$dest" rev-parse HEAD) == "$sha" ]] || die "$url did not resolve to $sha"
}

# queue_apt PACKAGE... — append them to <My-Resources>/setup/apt/packages.list, once each: Exegol installs that list with
# apt at the first start of each new container
queue_apt() {
  local list="$CT_MR/setup/apt/packages.list" p
  if plan; then
    act "append to $list (once per package): $*"
    act "Exegol installs them with apt at the first start of each new container, from deb.debian.org; a pod that cannot reach deb.debian.org then does not get them"
    return 0
  fi
  mkdir -p "$(dirname "$list")"; touch "$list"
  grep -qxF '# MAGI provisioning (scripts/provision-tools.sh)' "$list" || printf '# MAGI provisioning (scripts/provision-tools.sh)\n' >> "$list"
  for p in "$@"; do grep -qxF "$p" "$list" || printf '%s\n' "$p" >> "$list"; done
  touched "$list"
}

# ---- tool installers: one function per registry id -------------------------------------------------------------

install_gcloud() {
  local c
  fetch_verified "https://dl.google.com/dl/cloudsdk/channels/rapid/downloads/google-cloud-cli-$v-linux-x86_64.tar.gz" \
    "$sha" "$STAGE/gcloud.tgz"
  unpack "$STAGE/gcloud.tgz" "$STAGE/x"
  place_version gcloud "$STAGE/x/google-cloud-sdk" "$v"
  for c in gcloud gsutil bq; do link_bin "$c" "$CT_MR/opt/gcloud/current/bin/$c"; done
}

install_azurehound() {
  local base="https://github.com/SpecterOps/AzureHound/releases/download/v$v"
  fetch_verified "$base/AzureHound_v${v}_linux_amd64.zip" "$sha" "$STAGE/ah.zip" \
    "$base/AzureHound_v${v}_linux_amd64.zip.sha256"
  unpack "$STAGE/ah.zip" "$STAGE/v" azurehound
  place_version azurehound "$STAGE/v" "$v"
  link_bin azurehound "$CT_MR/opt/azurehound/current/azurehound"
}

install_garak() { pip_app garak "$PY_SYS" "$pin" garak; }
install_picklescan() { pip_app picklescan "$PY_SYS" "$pin" picklescan; }
install_spikee() { pip_app spikee "$PY_SYS" "$pin" spikee; }
install_bandit() { pip_app bandit "$PY_SYS" "$pin" bandit; }
install_pip_audit() { pip_app pip-audit "$PY_SYS" "$pin" pip-audit; }
install_recollapse() { pip_app recollapse "$PY_SYS" "$pin" recollapse; }
install_sslyze() { pip_app sslyze "$PY_SYS" "$pin" sslyze; }
install_ropper() { pip_app ropper "$PY_SYS" "$pin" ropper; }
install_unblob() { pip_app unblob "$PY_SYS" "$pin" unblob; }
install_seamlesspass() { pip_app seamlesspass "$PY_SYS" "$pin" seamlesspass; }
install_s3_account_search() { pip_app s3-account-search "$PY_SYS" "$pin" s3-account-search s3-account-finder; }
install_sigma_cli() {                                 # sigma finds its backends in its own venv
  local dir="$CT_MR/venvs/sigma-cli"
  venv_new "$dir" "$PY_SYS"
  venv_pip "$dir" "${words[@]}"
  venv_freeze "$dir"
  link_bin sigma "$dir/bin/sigma"
}
install_nord_stream() {
  pip_app nord-stream "$PY_SYS" "git+https://github.com/synacktiv/nord-stream@$v" nord-stream
}
install_gpohound() {
  pip_app gpohound "$PY_SYS" "git+https://github.com/cogiceo/GPOHound@$v" gpohound
}
# wtftp is one script with no entry point: its venv holds the four libraries its lock file names, and the wrapper
# refuses `exfil`, which serves the working directory's loot/ on the fixed ports 8000 and 9000.
install_wtftp() {
  local src="$CT_MR/sources/wtftp" dir="$CT_MR/venvs/wtftp"
  git_pin https://github.com/garrettfoster13/wtftp.git "$v" "$src"
  plan || touched "$src"
  venv_new "$dir" "$PY_SYS"
  venv_pip "$dir" "${words[@]:1}"
  venv_freeze "$dir"
  write_wrapper wtftp "[ \"\$1\" != exfil ] || { echo 'wtftp exfil serves ./loot on the fixed ports 8000 and 9000: use the steps of sccm-methodology (mdt, scom-wsus)' >&2; exit 2; }
exec \"$dir/bin/python\" \"$src/wtftp.py\" \"\$@\""
}
# OUned writes its cleaning/ folder where the caller stands; its helper needs Impacket's modules in the same venv.
# Impacket, the pin's last word, brings ldap3 and is installed first, so ldap3-bleeding-edge overwrites its module
# files. The three words before it are one requirement, `gpblib @ git+<url>`.
install_ouned() {
  local src="$CT_MR/sources/ouned" dir="$CT_MR/venvs/ouned"
  git_pin https://github.com/synacktiv/OUned.git "$v" "$src"
  plan || touched "$src"
  venv_new "$dir" "$PY_SYS"
  venv_pip "$dir" "${words[-1]}"
  venv_pip "$dir" "${words[@]:1:${#words[@]}-5}" "${words[*]: -4:3}" "${words[-1]}"
  venv_freeze "$dir"
  write_wrapper ouned "exec \"$dir/bin/python\" \"$src/OUned.py\" \"\$@\""
  write_wrapper ouned-addcomputer "exec \"$dir/bin/python\" \"$src/addcomputer_LDAP_spn.py\" \"\$@\""
}
# SkillSpector needs Python >=3.12. The operator pins its commit; the interpreter is the image's, its newest 3.13, which
# preflight writes over the manifest's `py=` (src/magi/pods/provisioning.py::_at_pin compares the rest)
install_skillspector() {
  pip_app skillspector "${words[1]#py=}" "git+https://github.com/NVIDIA/SkillSpector@$v" skillspector
}

install_promptfoo() {
  local prefix="$CT_MR/npm/promptfoo" node_dir
  if plan; then
    act "PATH=<newest /root/.nvm/versions/node/v22.*/bin>:\$PATH npm install --global --prefix $prefix $pin (runs the package's install scripts)"
  else
    node_dir=$(ls -d /root/.nvm/versions/node/v22.*/bin 2>/dev/null | sort -V | sed -n '$p')
    [[ -n $node_dir ]] || die "no node 22 under /root/.nvm in this image (promptfoo needs >=22.22)"
    case $prefix in "$CT_MR"/npm/?*) ;; *) die "refusing to remove $prefix" ;; esac
    rm -rf "$prefix"; mkdir -p "$prefix"
    PATH="$node_dir:$IMAGE_PATH" npm install --global --prefix "$prefix" --no-audit --no-fund "$pin"
    touched "$prefix"
  fi
  # the node directory is resolved on every run: image updates change its patch version
  write_wrapper promptfoo "d=\$(ls -d /root/.nvm/versions/node/v22.*/bin 2>/dev/null | sort -V | tail -n 1)
PATH=\"\$d:\$PATH\" exec \"$prefix/bin/promptfoo\" \"\$@\""
}

# The pin's first two words are the torch wheels, from the CPU index (the pods have no GPU passthrough) that resolves
# them to `+cpu`; its last is gtts, installed --no-deps: its click<8.2 pin conflicts with transformers 5.
install_ai_redteam() {
  local dir="$CT_MR/venvs/ai-redteam"
  venv_ensure "$dir" "$PY_SYS"
  venv_pip "$dir" --index-url https://download.pytorch.org/whl/cpu "${words[0]}" "${words[1]%+cpu}"
  venv_pip "$dir" "${words[@]:2:${#words[@]}-3}"
  venv_pip "$dir" --no-deps "${words[-1]}"
  venv_freeze "$dir"
}

install_cloud_libs() {
  local dir="$CT_MR/venvs/cloud"
  venv_ensure "$dir" "$PY_SYS"
  venv_pip "$dir" "${words[@]}"
  venv_freeze "$dir"
}

install_grpcurl() {
  local base="https://github.com/fullstorydev/grpcurl/releases/download/v$v"
  fetch_verified "$base/grpcurl_${v}_linux_x86_64.tar.gz" "$sha" "$STAGE/g.tgz" "$base/grpcurl_${v}_checksums.txt"
  unpack "$STAGE/g.tgz" "$STAGE/v" grpcurl
  place_version grpcurl "$STAGE/v" "$v"
  link_bin grpcurl "$CT_MR/opt/grpcurl/current/grpcurl"
}

install_grpc_python() {
  local dir="$CT_MR/venvs/grpc"
  venv_ensure "$dir" "$PY_SYS"
  venv_pip "$dir" "${words[@]}"
  venv_freeze "$dir"
}

install_interactsh_client() {
  local base="https://github.com/projectdiscovery/interactsh/releases/download/v$v"
  fetch_verified "$base/interactsh-client_${v}_linux_amd64.zip" "$sha" "$STAGE/i.zip" \
    "$base/interactsh_${v}_checksums.txt"
  unpack "$STAGE/i.zip" "$STAGE/v" interactsh-client
  place_version interactsh-client "$STAGE/v" "$v"
  link_bin interactsh-client "$CT_MR/opt/interactsh-client/current/interactsh-client"
}

install_sstimap() {
  local src="$CT_MR/sources/sstimap" dir="$CT_MR/venvs/sstimap"
  git_pin https://github.com/vladko312/SSTImap.git "$v" "$src"
  plan || touched "$src"
  venv_new "$dir" "$PY_SYS"
  venv_pip "$dir" -r "$src/requirements.txt"
  venv_freeze "$dir"
  write_wrapper sstimap "exec \"$dir/bin/python\" \"$src/sstimap.py\" \"\$@\""
}

# ppmap has no go.mod and predates chromedp's generic API: it builds with the chromedp its pin names, v0.14.1, and not
# with v0.21.0 (verified by sum.golang.org).
install_ppmap() {
  local go chromedp=${words[1]#chromedp=}
  git_pin https://github.com/kleiton0x00/ppmap.git "$v" "$STAGE/ppmap-src"
  if plan; then
    act "(cd ppmap-src; go mod init ppmap; go get github.com/chromedp/chromedp@$chromedp; go build -trimpath), go = newest in /root/.asdf/installs/golang"
  else
    go=$(ls -d /root/.asdf/installs/golang/*/go/bin/go 2>/dev/null | sort -V | sed -n '$p')
    [[ -n $go ]] || die "no go toolchain under /root/.asdf/installs/golang in this image"
    mkdir -p "$STAGE/v"
    (
      cd "$STAGE/ppmap-src"
      export GOPATH="$STAGE/gopath" GOCACHE="$STAGE/gocache" GOTOOLCHAIN=local GOFLAGS=-mod=mod
      "$go" mod init ppmap
      "$go" get "github.com/chromedp/chromedp@$chromedp"
      "$go" build -trimpath -o "$STAGE/v/ppmap" .
    )
  fi
  place_version ppmap "$STAGE/v" "$v"
  link_bin ppmap "$CT_MR/opt/ppmap/current/ppmap"
}

# ADFSRelay is a Go 1.17 module with go.mod and go.sum: no go mod init or go get, built with the image's newest Go.
install_adfsrelay() {
  local go
  git_pin https://github.com/praetorian-inc/ADFSRelay.git "$v" "$STAGE/adfsrelay-src"
  if plan; then
    act "(cd adfsrelay-src; go build -trimpath -o adfsrelay ./cmd/ADFSRelay), go = newest in /root/.asdf/installs/golang"
  else
    go=$(ls -d /root/.asdf/installs/golang/*/go/bin/go 2>/dev/null | sort -V | sed -n '$p')
    [[ -n $go ]] || die "no go toolchain under /root/.asdf/installs/golang in this image"
    mkdir -p "$STAGE/v"
    (
      cd "$STAGE/adfsrelay-src"
      export GOPATH="$STAGE/gopath" GOCACHE="$STAGE/gocache" GOTOOLCHAIN=local
      "$go" build -trimpath -o "$STAGE/v/adfsrelay" ./cmd/ADFSRelay
    )
  fi
  place_version adfsrelay "$STAGE/v" "$v"
  link_bin adfsrelay "$CT_MR/opt/adfsrelay/current/adfsrelay"
}

install_ppfuzz() {
  fetch_verified "https://github.com/dwisiswant0/ppfuzz/releases/download/v$v/ppfuzz-v$v-x86_64-unknown-linux-musl.tar.gz" \
    "$sha" "$STAGE/p.tgz"
  unpack "$STAGE/p.tgz" "$STAGE/v" ppfuzz
  place_version ppfuzz "$STAGE/v" "$v"
  link_bin ppfuzz "$CT_MR/opt/ppfuzz/current/ppfuzz"
}

install_codeql() {
  local base="https://github.com/github/codeql-action/releases/download/codeql-bundle-v$v"
  fetch_verified "$base/codeql-bundle-linux64.tar.gz" "$sha" "$STAGE/codeql.tgz" \
    "$base/codeql-bundle-linux64.tar.gz.checksum.txt"
  unpack "$STAGE/codeql.tgz" "$STAGE/x"
  place_version codeql "$STAGE/x/codeql" "$v"
  link_bin codeql "$CT_MR/opt/codeql/current/codeql"
}

install_trivy() {
  local base="https://github.com/aquasecurity/trivy/releases/download/v$v"
  fetch_verified "$base/trivy_${v}_Linux-64bit.tar.gz" "$sha" "$STAGE/t.tgz" "$base/trivy_${v}_checksums.txt"
  unpack "$STAGE/t.tgz" "$STAGE/v" trivy
  place_version trivy "$STAGE/v" "$v"
  link_bin trivy "$CT_MR/opt/trivy/current/trivy"
}

install_oc() {
  local base="https://mirror.openshift.com/pub/openshift-v4/clients/ocp/$v"
  fetch_verified "$base/openshift-client-linux-$v.tar.gz" "$sha" "$STAGE/oc.tgz" "$base/sha256sum.txt"
  unpack "$STAGE/oc.tgz" "$STAGE/v" oc                  # the archive also holds kubectl, which the image already has
  place_version oc "$STAGE/v" "$v"
  link_bin oc "$CT_MR/opt/oc/current/oc"
}

install_kubeletctl() {
  fetch_verified "https://github.com/cyberark/kubeletctl/releases/download/v$v/kubeletctl_linux_amd64" \
    "$sha" "$STAGE/v/kubeletctl"
  plan || chmod 755 "$STAGE/v/kubeletctl"
  place_version kubeletctl "$STAGE/v" "$v"
  link_bin kubeletctl "$CT_MR/opt/kubeletctl/current/kubeletctl"
}

install_peirates() {
  fetch_verified "https://github.com/inguardians/peirates/releases/download/v$v/peirates-linux-amd64.tar.xz" \
    "$sha" "$STAGE/p.txz"
  unpack "$STAGE/p.txz" "$STAGE/x"
  if ! plan; then mkdir -p "$STAGE/v"; install -m 755 "$(find_exec "$STAGE/x" peirates)" "$STAGE/v/peirates"; fi
  place_version peirates "$STAGE/v" "$v"
  link_bin peirates "$CT_MR/opt/peirates/current/peirates"
}

install_websocat() {
  fetch_verified "https://github.com/vi/websocat/releases/download/v$v/websocat.x86_64-unknown-linux-musl" \
    "$sha" "$STAGE/v/websocat"
  plan || chmod 755 "$STAGE/v/websocat"
  place_version websocat "$STAGE/v" "$v"
  link_bin websocat "$CT_MR/opt/websocat/current/websocat"
}

install_kubescape() {
  local base="https://github.com/kubescape/kubescape/releases/download/v$v"
  fetch_verified "$base/kubescape_${v}_linux_amd64" "$sha" "$STAGE/v/kubescape" "$base/checksums.sha256"
  plan || chmod 755 "$STAGE/v/kubescape"
  place_version kubescape "$STAGE/v" "$v"
  link_bin kubescape "$CT_MR/opt/kubescape/current/kubescape"
}

install_mongosh() {
  fetch_verified "https://github.com/mongodb-js/mongosh/releases/download/v$v/mongosh-$v-linux-x64.tgz" \
    "$sha" "$STAGE/m.tgz"
  unpack "$STAGE/m.tgz" "$STAGE/x"
  place_version mongosh "$STAGE/x/mongosh-$v-linux-x64" "$v"
  link_bin mongosh "$CT_MR/opt/mongosh/current/bin/mongosh"
}

install_beanshooter() {
  fetch_verified "https://github.com/qtc-de/beanshooter/releases/download/v$v/beanshooter-$v-jar-with-dependencies.jar" \
    "$sha" "$STAGE/v/beanshooter.jar"
  place_version beanshooter "$STAGE/v" "$v"
  write_wrapper beanshooter "exec java -jar \"$CT_MR/opt/beanshooter/current/beanshooter.jar\" \"\$@\""
}

install_rmg() {
  fetch_verified "https://github.com/qtc-de/remote-method-guesser/releases/download/v$v/rmg-$v-jar-with-dependencies.jar" \
    "$sha" "$STAGE/v/rmg.jar"
  place_version rmg "$STAGE/v" "$v"
  write_wrapper rmg "exec java -jar \"$CT_MR/opt/rmg/current/rmg.jar\" \"\$@\""
}

install_one_gadget() {
  local home="$CT_MR/gems/one_gadget" got
  if plan; then
    act "gem fetch one_gadget -v $v; verify sha256 $sha (the rubygems index value)"
    act "gem install --local --no-document --install-dir $home one_gadget-$v.gem (its dependencies resolve from rubygems.org)"
  else
    (cd "$STAGE" && gem fetch one_gadget -v "$v" >/dev/null)
    got=$(sha256sum "$STAGE/one_gadget-$v.gem"); got=${got%% *}
    [[ $got == "$sha" ]] || die "sha256 mismatch for one_gadget-$v.gem: pinned $sha, got $got"
    rm -rf "$home"; mkdir -p "$home"
    gem install --no-document --install-dir "$home" "$STAGE/one_gadget-$v.gem"
    touched "$home"
  fi
  write_wrapper one_gadget "GEM_HOME=\"$home\" GEM_PATH=\"$home\" exec \"$home/bin/one_gadget\" \"\$@\""
}

# An apt entry's pin is its packages.
install_apt_packages() { queue_apt "${words[@]}"; }
install_toolchain_c() { queue_apt "${words[@]}"; }
install_toolchain_java() { queue_apt "${words[@]}"; }
install_toolchain_node() { queue_apt "${words[@]}"; }
install_toolchain_python() { queue_apt "${words[@]}"; }
install_toolchain_go() { queue_apt "${words[@]}"; }
install_toolchain_rust() { queue_apt "${words[@]}"; }
install_toolchain_php() { queue_apt "${words[@]}"; }
install_toolchain_ruby() { queue_apt "${words[@]}"; }

install_cloc() { queue_apt "${words[@]}"; }
install_faketime() { queue_apt "${words[@]}"; }
install_msitools() { queue_apt "${words[@]}"; }
install_osslsigncode() { queue_apt "${words[@]}"; }
install_mingw_w64() { queue_apt "${words[@]}"; }
install_aflplusplus() { queue_apt "${words[@]}"; }
install_forensics_tools() { queue_apt "${words[@]}"; }
install_firmware_tools() { queue_apt "${words[@]}"; }
install_foreign_arch() { queue_apt "${words[@]}"; }
install_toolchain_dotnet() {
  fetch_verified "https://builds.dotnet.microsoft.com/dotnet/Sdk/$v/dotnet-sdk-$v-linux-x64.tar.gz" "$sha" \
    "$STAGE/dotnet.tgz"
  unpack "$STAGE/dotnet.tgz" "$STAGE/v"
  place_version toolchain-dotnet "$STAGE/v" "$v"
  write_wrapper dotnet "DOTNET_CLI_TELEMETRY_OPTOUT=1 DOTNET_NOLOGO=1 exec \"$CT_MR/opt/toolchain-dotnet/current/dotnet\" \"\$@\""
}

# Foundry's release binaries, and Slither in its own venv; Slither builds a Foundry project through `forge build`.
install_toolchain_solidity() {
  local c base="https://github.com/foundry-rs/foundry/releases/download/v$v"
  fetch_verified "$base/foundry_v${v}_linux_amd64.tar.gz" "$sha" "$STAGE/foundry.tgz" \
    "$base/foundry_v${v}_linux_amd64.sha256"
  unpack "$STAGE/foundry.tgz" "$STAGE/v" forge cast anvil
  place_version toolchain-solidity "$STAGE/v" "$v"
  for c in forge cast anvil; do link_bin "$c" "$CT_MR/opt/toolchain-solidity/current/$c"; done
  pip_app toolchain-solidity "$PY_SYS" "${words[1]}" slither slither-check-upgradeability slither-check-erc \
    slither-read-storage
}

# ---- orchestration ----------------------------------------------------------------------------------------------

dotenv_get() {                                        # KEY from the checkout's .env, the way src/magi/config/exegol.py reads it
  local key=$1 f="$REPO_ROOT/.env" line k v
  [[ -r $f ]] || return 1
  while IFS= read -r line || [[ -n $line ]]; do
    [[ $line == *=* ]] || continue
    k=${line%%=*}; k=${k//[[:space:]]/}
    [[ $k == "$key" ]] || continue
    v=${line#*=}; v=${v#"${v%%[![:space:]]*}"}; v=${v%"${v##*[![:space:]]}"}; v=${v#[\'\"]}; v=${v%[\'\"]}
    if [[ -n $v ]]; then printf '%s' "$v"; return 0; fi
  done < "$f"
  return 1
}

locate_my_resources() {
  local p cfg
  if [[ -n $MYRES_ARG ]]; then p=$MYRES_ARG
  elif [[ -n ${MAGI_EXEGOL_MY_RESOURCES:-} ]]; then p=$MAGI_EXEGOL_MY_RESOURCES
  elif p=$(dotenv_get MAGI_EXEGOL_MY_RESOURCES); then :
  else
    cfg="$HOME/.exegol/config.yml"; p=""
    if [[ -r $cfg ]]; then
      p=$(sed -n 's/^[[:space:]]*my_resources_path:[[:space:]]*//p' "$cfg" | sed -n '1p' | sed "s/^['\"]//; s/['\"]\$//")
    fi
    [[ -n $p ]] || p="$HOME/.exegol/my-resources"
  fi
  [[ -d $p ]] || die "My-Resources directory not found: $p (start an Exegol container once so the wrapper creates it, or pass --my-resources DIR)"
  p=$(readlink -f "$p")
  case $p in /|"$HOME"|/home|/root|/opt|/usr|/etc|/var) die "refusing to use $p as My-Resources" ;; esac
  printf '%s' "$p"
}

# locate_image — the Docker reference of the build image: --image, else MAGI_PROVISION_IMAGE, else the pods' image as
# magi resolves it (src/magi/config/exegol.py::default_image, the one home of that default). An Exegol image name is
# the first of EXEGOL_REPOSITORIES holding it locally; none does: the name itself, which --apply refuses.
locate_image() {
  local name repo py="$REPO_ROOT/.venv/bin/python"
  if [[ -n $IMAGE_ARG ]]; then name=$IMAGE_ARG
  elif [[ -n ${MAGI_PROVISION_IMAGE:-} ]]; then name=$MAGI_PROVISION_IMAGE
  elif [[ -x $py ]] && name=$("$py" -c 'from magi.config.exegol import default_image; print(default_image())'); then :
  else die "no build image: pass --image NAME (the Exegol image pods are created from) or set MAGI_PROVISION_IMAGE; $py, which tells the pods' image, does not run"
  fi
  if [[ $name != */* && $name != *:* ]] && command -v docker >/dev/null 2>&1; then
    for repo in "${EXEGOL_REPOSITORIES[@]}"; do
      if docker image inspect "$repo:$name" >/dev/null 2>&1; then printf '%s' "$repo:$name"; return 0; fi
    done
  fi
  printf '%s' "$name"
}

# One read-only container (no network): which present probes no longer run, and the image's newest python 3.13.
PREFLIGHT_NOTE=""
preflight() {
  local id out line probes=()
  for id in "$@"; do [[ ${PROBE[$id]} == - ]] || probes+=("${PROBE[$id]}"); done
  if ! command -v docker >/dev/null 2>&1 || ! docker image inspect "$IMAGE" >/dev/null 2>&1; then
    PREFLIGHT_NOTE="not checked whether present tools still run: docker or $IMAGE is not available here"
    return 0
  fi
  out=$(docker run --rm --pull=never --network none --cap-drop ALL --cap-add DAC_OVERRIDE --cap-add DAC_READ_SEARCH \
    --security-opt no-new-privileges -v "$MYRES:$CT_MR:ro" --entrypoint /bin/bash "$IMAGE" -c '
      for p in "$@"; do
        f="/opt/my-resources/$p"
        if [ -e "$f" ] || [ -L "$f" ]; then
          # a symlink whose target is gone, or a script whose #! interpreter is gone, is broken
          if [ ! -x "$f" ]; then echo "BROKEN $p"; continue; fi
          if [ "$(head -c 2 "$f" 2>/dev/null)" = "#!" ]; then
            read -r interp arg < "$f" || true
            interp=${interp#"#!"}
            if [ "$interp" = /usr/bin/env ]; then interp=$(command -v "$arg" 2>/dev/null || true); fi
            if [ -z "$interp" ] || [ ! -x "$interp" ]; then echo "BROKEN $p"; fi
          fi
        fi
      done
      py=$(ls -d /root/.pyenv/versions/3.13.*/bin/python3 2>/dev/null | sort -V | tail -n 1)
      [ -z "$py" ] || echo "PY313 $py"' _ "${probes[@]}") || { PREFLIGHT_NOTE="the read-only preflight container failed"; return 0; }
  while IFS= read -r line; do
    case $line in
      "BROKEN "*) BROKEN[${line#BROKEN }]=1 ;;
      # the image's interpreter, recorded beside the commit: an image update that moves it makes the next run rebuild the venv
      "PY313 "*) PIN[skillspector]="${PIN[skillspector]%% *} py=${line#PY313 }" ;;
    esac
  done <<< "$out"
}

state_of() {                                          # state_of ID — current | stale:<old> | broken | present | absent
  local id=$1 marker="$MYRES/.provisioned/$1" probe=${PROBE[$1]} have
  if [[ -f $marker ]]; then
    have=$(<"$marker")
    if [[ $have != "${PIN[$id]}" ]]; then echo "stale:$have"; return; fi
    if [[ $probe != - && -n ${BROKEN[$probe]+x} ]]; then echo broken; return; fi
    echo current; return
  fi
  if [[ $probe != - && ( -e $MYRES/$probe || -L $MYRES/$probe ) ]]; then
    if [[ -n ${BROKEN[$probe]+x} ]]; then echo broken; return; fi
    # a venv's probe is its interpreter, which exists from the moment the venv is made; its install is finished when
    # freeze.txt, the last thing the installer writes, is there
    if [[ $probe == venvs/*/bin/* && ! -f $MYRES/${probe%/bin/*}/freeze.txt ]]; then echo absent; return; fi
    echo present; return
  fi
  echo absent
}

run_installer() {                                     # in-process: plan, or apply (inside the container)
  STAGE="$CT_MR/.stage-$1" pin=${PIN[$1]} sha=${SHA256[$1]-}
  read -ra words <<< "$pin"
  v=${words[0]}
  if ! plan; then rm -rf "$STAGE"; mkdir -p "$STAGE"; fi
  "$(fn_name "$1")"
}

cleanup_stage() {
  if [[ -n $STAGE && -d $STAGE ]]; then chmod -R u+w "$STAGE" 2>/dev/null || true; rm -rf "$STAGE"; fi
}

inside_main() {                                       # runs as root in the build container
  local id=$1 p
  export PATH=$IMAGE_PATH HOME=/root PIP_DISABLE_PIP_VERSION_CHECK=1 GIT_TERMINAL_PROMPT=0
  PIN[$id]=${MAGI_PROVISION_PIN:?} SHA256[$id]=${MAGI_PROVISION_SHA256?}
  umask 022
  trap cleanup_stage EXIT
  run_installer "$id"
  mkdir -p "$CT_MR/.provisioned"
  printf '%s' "${PIN[$id]}" > "$CT_MR/.provisioned/$id"
  touched "$CT_MR/.provisioned"
  for p in "${TOUCHED[@]}"; do
    if [[ -e $p || -L $p ]]; then chown -h -R "$OWNER" "$p"; fi
  done
}

host_apply_one() {                                    # start the build container for one tool
  docker run --rm --pull=never --init \
    --cap-drop ALL --cap-add CHOWN --cap-add DAC_OVERRIDE --cap-add DAC_READ_SEARCH --cap-add FOWNER \
    --security-opt no-new-privileges \
    -v "$MYRES:$CT_MR" -v "$SELF:/provision-tools.sh:ro" \
    -e "MAGI_PROVISION_OWNER=$(id -u):$(id -g)" \
    -e "MAGI_PROVISION_PIN=${PIN[$1]}" -e "MAGI_PROVISION_SHA256=${SHA256[$1]-}" \
    --entrypoint /bin/bash "$IMAGE" /provision-tools.sh --inside --apply --only "$1" ${FORCE:+--force}
}

main() {
  local _o=()
  while (($#)); do
    case $1 in
      --dry-run) MODE=plan ;;
      --apply) MODE=apply ;;
      --only) shift; (($#)) || die "--only needs a value"; IFS=, read -ra _o <<< "$1"; ONLY+=("${_o[@]}") ;;
      --only=*) IFS=, read -ra _o <<< "${1#--only=}"; ONLY+=("${_o[@]}") ;;
      --force) FORCE=1 ;;
      --list) LIST=1 ;;
      --my-resources) shift; (($#)) || die "--my-resources needs a value"; MYRES_ARG=$1 ;;
      --image) shift; (($#)) || die "--image needs a value"; IMAGE_ARG=$1 ;;
      --inside) INSIDE=1 ;;
      -h|--help) usage; exit 0 ;;
      *) die "unknown argument: $1 (see --help)" ;;
    esac
    shift
  done

  local id
  if ((INSIDE)); then
    [[ -f /.dockerenv && $MODE == apply && ${#ONLY[@]} -eq 1 ]] || die "--inside is internal to --apply"
    OWNER=${MAGI_PROVISION_OWNER:?}
    inside_main "${ONLY[0]}"
    return
  fi

  read_pins
  if ((LIST)); then
    printf '%-24s %s\n' ID "PIN / DESCRIPTION"
    for id in "${TOOLS[@]}"; do printf '%-24s %s\n%-24s %s\n' "$id" "${PIN[$id]}" "" "${DESC[$id]}"; done
    exit 0
  fi

  ((EUID != 0)) || die "refusing to run as root: run it as the operator account that owns the Exegol wrapper install"
  [[ -z ${SUDO_USER:-} ]] || die "refusing to run under sudo"

  local selected=()
  if ((${#ONLY[@]})); then
    for id in "${ONLY[@]}"; do
      [[ -n ${PROBE[$id]+x} ]] || die "unknown tool id: $id (see --list)"
      selected+=("$id")
    done
  else
    selected=("${TOOLS[@]}")
  fi

  MYRES=$(locate_my_resources)
  IMAGE=$(locate_image)
  if [[ $MODE == apply ]]; then
    command -v docker >/dev/null || die "docker is required for --apply"
    docker image inspect "$IMAGE" >/dev/null 2>&1 || die "image $IMAGE is not present locally (an Exegol image name is looked up in ${EXEGOL_REPOSITORIES[*]}; pull it with the Exegol wrapper first; the script never pulls)"
  fi
  preflight "${selected[@]}"
  printf 'My-Resources: %s (mounted at %s in every pod)\nImage:        %s\nMode:         %s\n' \
    "$MYRES" "$CT_MR" "$IMAGE" "$([[ $MODE == plan ]] && echo 'dry run (nothing is written)' || echo apply)"
  [[ -z $PREFLIGHT_NOTE ]] || printf 'Note:         %s\n' "$PREFLIGHT_NOTE"
  printf '\n'

  local st action failed=() ok=0 skipped=0
  for id in "${selected[@]}"; do
    st=$(state_of "$id")
    action=install
    case $st in
      current|present) [[ -n $FORCE ]] || action=skip ;;
    esac
    printf '== %s  %s\n   %s\n   state: %s' "$id" "${PIN[$id]}" "${DESC[$id]}" "$st"
    case $st in
      present) printf ' (found at %s, working, not installed by this script)' "${PROBE[$id]}" ;;
      broken) printf ' (%s exists but does not run in the image: reinstall replaces it)' "${PROBE[$id]}" ;;
      stale:*) printf ' -> pin changed, reinstall' ;;
    esac
    printf '\n'
    if [[ $action == skip ]]; then
      printf '   skip%s\n\n' "$([[ $st == present ]] && echo ' (use --force to take it over)')"
      skipped=$((skipped + 1)); continue
    fi
    if plan; then
      run_installer "$id"
      printf '    - record the pin in %s/.provisioned/%s; chown created paths to the invoking user\n\n' "$CT_MR" "$id"
      ok=$((ok + 1))
    elif host_apply_one "$id"; then
      printf '   ok\n\n'; ok=$((ok + 1))
    else
      printf '   FAILED\n\n'; failed+=("$id")
    fi
  done

  if plan; then
    printf 'Dry run: %d tool(s) would be installed, %d skipped. Re-run with --apply to perform it.\n' "$ok" "$skipped"
  else
    printf 'Done: %d installed, %d skipped, %d failed.\n' "$ok" "$skipped" "${#failed[@]}"
    if ((${#failed[@]})); then printf 'Failed: %s\n' "${failed[*]}" >&2; exit 1; fi
  fi
}

main "$@"
