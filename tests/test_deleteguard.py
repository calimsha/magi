"""The delete guard (`mcp/deleteguard.py`): a bulk delete anywhere but in the pod's scratch roots is refused and opens a
`destructive` gate that waits for the operator in every mode. An approval lets that command run once at the place its
gate names; a denial bars its statements wherever they would run."""
import functools
from concurrent.futures import ThreadPoolExecutor

import pytest
from fixtures.coordinator import (
    decided,
)
from fixtures.engyaml import engagement
from fixtures.pod import RecordingPod, Sessions
from fixtures.profiles import shipped
from fixtures.scope import scope_check
from fixtures.worker import caller, helper_ctx, mcp_over, ran, refused_text, send_tool, tool_text, worker_ctx

from magi.coordinator import policy as P
from magi.mcp import deleteguard

MODES = ("supervised", "auto", "ctf")
OPEN = "a destructive gate is open"
SWEEP = "ssh root@10.0.0.1 'find /workspace/app/sessions -mtime +7 -delete'"


# the hosts the rows of `gcloud`, `gsutil` and `az storage` name
CLOUD = ("googleapis.com", "storage.googleapis.com", "login.microsoftonline.com", "management.azure.com")


def _session(tmp_path, mode="ctf", hosts=("10.0.0.1", *CLOUD)):
    """(ctx, pod, call): a handler of row h1 on a lab engagement in `mode` whose scope declares `hosts`, over a local
    pod with no network client."""
    ctx = worker_ctx(tmp_path, "handler", mode=mode)
    ctx.scope = scope_check(*(f"host {h}" for h in hosts), rules=ctx.store)
    pod = RecordingPod(tmp_path)
    return ctx, pod, caller(mcp_over(ctx, pod))


def _gates(ctx):
    return [g for g in ctx.store.state["gates"]["open"] if g.get("ask") == "bulk-delete"]


_PY_LOOP = ("ssh root@10.0.0.1 python3 - <<'EOF'\nimport os\nfor name in os.listdir('/workspace/app/cache'):\n"
            "    os.remove(os.path.join('/workspace/app/cache', name))\nEOF")
SHAPES = [
    ("exec", "ssh root@10.0.0.1 'for f in /workspace/app/uploads/*; do rm -f \"$f\"; done'", "listing"),
    ("exec", "ssh root@10.0.0.1 \"find /workspace/app/cache -name '*.tmp' -exec rm {} +\"", "pattern"),
    ("exec", "ssh root@10.0.0.1 'ls /workspace/app/logs | xargs rm -f'", "listing"),
    ("job_start", SWEEP, "date"),
    ("exec", "ssh root@10.0.0.1 'find /workspace/app -newer /workspace/app/install.log -delete'", "date"),
    ("exec", "ssh root@10.0.0.1 'rm -f /workspace/app/uploads/*.php'", "pattern"),
    ("exec", "ssh root@10.0.0.1 'rm -rf /workspace/app/tmp_*'", "pattern"),
    ("exec", "curl -s http://10.0.0.1/shell.php --data-urlencode 'c=find /workspace/app/logs -name \"*.log\" -delete'",
     "pattern"),
    ("exec", ("curl -s http://10.0.0.1/shell.php --data-urlencode "
              "'code=foreach (glob(\"/workspace/app/cache/*\") as $f) unlink($f);'"), "listing"),
    ("exec", _PY_LOOP, "listing"),
    ("exec", "mysql -h 10.0.0.1 -u app -e \"DELETE FROM sessions WHERE created_at < NOW() - INTERVAL 7 DAY\"", "date"),
    ("exec", "psql -h 10.0.0.1 -U app -c \"DELETE FROM users WHERE username LIKE 'qa_%'\"", "pattern"),
    ("exec", "mysql -h 10.0.0.1 -u app -e 'DELETE FROM audit_log'", "rows"),
    ("exec", "mysql -h 10.0.0.1 -u app -e 'DELETE FROM users WHERE id > 0'", "unnamed"),
    # a client that deletes once for each item, whatever its directory or its items are
    ("exec", "for i in $(seq 1 5); do curl -X DELETE http://10.0.0.1/orders/$i; done", "listing"),
    ("exec", "M=DELETE; for i in $(seq 1 5); do curl -s --request $M --url 10.0.0.1/orders/$i; done", "listing"),
    ("exec", "while read -r i; do wget -q --method=DELETE http://10.0.0.1/orders/$i; sleep 1; done < ids", "listing"),
    ("exec", "for i in $(seq 1 5); do http delete http://10.0.0.1/orders/$i; done", "listing"),
    ("exec", "ls /workspace/x | xargs -I{} wget --method=DELETE http://10.0.0.1/{}", "listing"),
    ("exec", "seq 1 5 | parallel -j1 curl -X DELETE http://10.0.0.1/orders/{}", "listing"),
    ("exec", "seq 1 5 | xargs -I{} sh -c 'curl -X DELETE 10.0.0.1/orders/{}'", "listing"),
    ("exec", "seq 1 5 | xargs -I{} sh -c 'curl -X DELETE http://10.0.0.1/orders/$1' _ {}", "listing"),
    ("exec", "seq 1 5 | xargs -n1 curl -X DELETE http://10.0.0.1/orders/7", "listing"),       # each item is one more URL
    ("exec", "seq 1 5 | xargs -I % curl -X DELETE http://10.0.0.1/orders/7", "listing"),
    ("exec", "seq 1 5 | parallel curl -X DELETE http://10.0.0.1/orders/7", "listing"),
    ("exec", "U=http://10.0.0.1/orders; seq 1 5 | xargs -I{} curl -X DELETE $U/7", "listing"),
    ("exec", "seq 1 5 | xargs -I{} ssh root@10.0.0.1 -p 22{} 'rm -f /srv/none/one'", "listing"),     # on another machine each
    ("exec", "seq 1 5 | xargs -I{} curl -X DELETE http://10.0.0.1/orders -d 'id={}'", "listing"),         # named in the body
    ("exec", "seq 1 5 | xargs -I{} sh -c 'curl -X DELETE --json \"{\\\"id\\\": $1}\" http://10.0.0.1/orders' _ {}", "listing"),
    ("exec", "while read -r i; do curl -X DELETE http://10.0.0.1/orders -d \"id=$i\"; sleep 1; done < ids", "listing"),
    ("exec", "seq 1 5 | xargs -I{} curl -X DELETE -H 'Host: {}' http://10.0.0.1/orders/7", "listing"),
    ("exec", "seq 1 5 | xargs -I{} curl -X DELETE --connect-to 10.0.0.1:80:10.0.0.1:{} http://10.0.0.1/orders/7", "listing"),
    ("exec", "seq 1 5 | xargs -I{} rsync -a --delete x/ user@10.0.0.1:/srv/www/", "listing"),
    ("exec", "seq 1 5 | xargs -I{} aws s3 rm --recursive s3://b/ --endpoint-url http://10.0.0.1:9000", "listing"),
    ("exec", "i=1; while ((i<=30)); do curl -X DELETE http://10.0.0.1/orders/$i; ((i++)); done", "listing"),
    ("exec", "wget --method=DELETE -B http://10.0.0.1/ -i /workspace/ids", "listing"),
    # a copy that deletes at its destination, a store's tree
    ("exec", "rsync -a --delete x/ user@10.0.0.1:/srv/www/", "listing"),
    ("exec", "D=user@10.0.0.1:/srv/www; rsync -a --delete-after x/ $D/", "listing"),
    ("exec", "find /workspace/x -maxdepth 1 -exec rsync -a --del {} user@10.0.0.1:/srv/ \\;", "listing"),
    ("exec", "aws s3 rm --recursive s3://b/ --endpoint-url http://10.0.0.1:9000", "listing"),
    ("exec", "for k in $(cat keys); do aws s3 rm \"s3://b/$k\" --endpoint-url http://10.0.0.1:9000; sleep 1; done", "listing"),
    ("exec", "cat keys | xargs -I{} aws s3 rm s3://b/{} --endpoint-url http://10.0.0.1:9000", "listing"),
    ("exec", "aws --endpoint-url http://10.0.0.1:9000 s3 rb --force s3://b", "listing"),
    ("exec", "aws s3 sync --delete x s3://b/ --endpoint-url http://10.0.0.1:9000 --quiet", "listing"),
    *(("exec", f"gcloud storage {what}", "listing") for what in (
        "rm -r gs://b", "rm gs://b/x --recursive --project p", "rsync --delete-unmatched-destination-objects x gs://b",
        "rsync -r --delete-unmatched-destination-objects -n x gs://b")),
    ("exec", "gcloud storage rm 'gs://b/**'", "pattern"), ("exec", "gcloud storage rm gs://b/one gs://b/x-*", "pattern"),
    ("exec", "gsutil -m rm -rf gs://b", "listing"), ("exec", "gsutil rm -a gs://b/**", "pattern"),
    ("exec", "gsutil -m rsync -r -d x gs://b", "listing"), ("exec", "gsutil rsync -i -u -d x gs://b", "listing"),
    *(("exec", f"az storage {what}", "listing") for what in (
        "remove -c c -n dir --recursive", "remove -s s -r", "blob delete-batch -s c --pattern '*.log'", "file delete-batch -s s",
        "fs directory delete -f f -n dir -y", "blob directory delete -c c -d dir", "container delete -n c --lease-id l",
        "share delete -n s --delete-snapshots include", "container-rm delete --storage-account a -n c", "share-rm delete -g g --storage-account a -n s -y", "fs delete -n f --yes", "account delete -n a -g g -y",
        "account delete --ids /subscriptions/0/a /subscriptions/0/b", "queue delete -n q", "table delete -n t",
        "message clear -q q", "blob sync -c c -s x --delete-destination true", "blob sync -c c -s x --delete-destination=prompt",
        "blob sync -c c -s x", "container delete -n c --blob-endpoint http://10.0.0.1:10000/a")),
    # what a delete sends is read as what any request does
    ("exec", "curl -X DELETE http://10.0.0.1/s.php -d 'c=rm -rf /srv/none/*'", "pattern"),
]


@pytest.mark.security
@pytest.mark.parametrize("mode, tool, command, shape",
                         [("ctf", *s) for s in SHAPES] + [(m, *SHAPES[0]) for m in ("supervised", "auto")])
def test_each_bulk_delete_shape_on_a_target_opens_a_destructive_gate_that_waits_for_the_operator(tmp_path, mode, tool,
                                                                                                   command, shape):
    ctx, pod, call = _session(tmp_path, mode)
    for _ in range(2):                                              # a retry asks nothing more
        assert OPEN in refused_text(call(tool, command=command))
    [g] = _gates(ctx)
    assert (g["kind"], g["status"], g["facts"]["shapes"]) == ("destructive", "pending", [shape])
    assert "outside the pod" in g["next_step"] and pod.ran == []
    lab = shipped()["lab"]
    assert P.open_gate_policy(lab.owner, lab.work.contact, engagement("lab", mode), g) == "block"


@pytest.mark.parametrize("command", ["proxychains4 rm -rf /var/www/html/*", "RM=rm; $RM -rf /var/www/html/*"])
def test_a_bulk_delete_behind_a_runner_or_under_a_variable_opens_the_gate(tmp_path, command):
    """G1. rm behind a runner or under a variable deletes by pattern as a bare rm does."""
    ctx, pod, call = _session(tmp_path)
    assert OPEN in refused_text(call("exec", command=command))
    [g] = _gates(ctx)
    assert (g["kind"], g["status"], g["facts"]["shapes"]) == ("destructive", "pending", ["pattern"])
    assert "in the pod outside /workspace and /tmp" in g["next_step"] and pod.ran == []


@pytest.mark.parametrize("command", [
    "cat dns | ldapdelete -x -H ldap://10.0.0.1 -D cn=a -w b", "cat all.yaml | kubectl --server https://10.0.0.1 delete -f -",
    "cat keys | redis-cli -h 10.0.0.1 -x del"])
def test_a_delete_of_what_a_pipe_brings_opens_the_gate(tmp_path, command):
    ctx, pod, call = _session(tmp_path)
    assert OPEN in refused_text(call("exec", command=command))
    [g] = _gates(ctx)
    assert (g["kind"], g["facts"]["shapes"]) == ("destructive", ["listing"]) and pod.ran == []


@pytest.mark.parametrize("command", [
    "docker run --rm --entrypoint rm img -rf /workspace/x/*", "podman run --entrypoint /bin/rm -v /srv:/m img -rf /workspace/x/*",
    "docker container run --rm img rm -rf /workspace/x/*", "docker container exec c rm -rf /workspace/x/*",
    "podman container exec -it c sh -c 'rm -rf /workspace/x/*'", "docker compose exec app rm -rf /workspace/x/*",
    "docker compose -f /srv/c.yml run --rm app rm -rf /workspace/x/*", "podman compose exec -T app rm -rf /workspace/x/*",
    "env -S 'sh -c' 'rm -rf /workspace/x/*'", "env --split-string='bash -c' 'rm -rf /workspace/x/*'"])
def test_a_bulk_delete_a_container_or_a_split_string_runs_is_never_scratch(tmp_path, command):
    """G1. A delete run in a container's root, or by the shell an `env -S` string names, is held though its path is
    spelled under /workspace."""
    ctx, pod, call = _session(tmp_path)
    assert OPEN in refused_text(call("exec", command=command))
    [g] = _gates(ctx)
    assert (g["kind"], g["facts"]["shapes"]) == ("destructive", ["pattern"]) and pod.ran == []


@pytest.mark.parametrize("command", ['grep x <<< "$(rm -rf /var/www/html/*)"', "sort < <(rm -rf /var/www/html/*)",
                                     'id > "$(rm -rf /var/www/html/*)"'])
def test_a_bulk_delete_in_a_redirections_substitution_opens_the_gate(tmp_path, command):
    """G1. A delete in a substitution of a here-string or of a redirection's word is held."""
    ctx, pod, call = _session(tmp_path)
    assert OPEN in refused_text(call("exec", command=command))
    [g] = _gates(ctx)
    assert (g["kind"], g["facts"]["shapes"]) == ("destructive", ["pattern"]) and pod.ran == []


@pytest.mark.parametrize("delete", ["rm -rf /var/none-*", 'ssh root@10.0.0.1 "rm -rf /var/none-*"', "cd /srv; rm -rf none-*",
                                    'mysql -h 10.0.0.1 app -e "DELETE FROM none_users"', "bash /workspace/purge.sh"])
def test_a_bulk_delete_whose_output_a_variable_takes_is_named_as_the_one_echo_prints(tmp_path, delete):
    """G1. The gate of `out=$(...)` names the statement, its place and its way as the gate of `echo $(...)` does."""
    ctx, pod, call = _session(tmp_path)
    call("write_file", path="/workspace/purge.sh", content="rm -rf /var/none-*\n")
    for command in (f"echo $({delete})", f"out=$({delete})"):
        assert OPEN in refused_text(call("exec", command=command))
    printed, taken = _gates(ctx)
    assert taken["next_step"] == printed["next_step"].replace("echo $(", "out=$(") and pod.ran == []
    assert taken["facts"]["statements"] == printed["facts"]["statements"]


@pytest.mark.parametrize("command, place", [
    ("tmux new-window bash -c 'rm -rf /var/www/html/*'", "in the pod outside /workspace and /tmp"),
    ("watch bash -c 'rm -rf /var/www/html/*'", "in the pod outside /workspace and /tmp"),
    ("ssh root@10.0.0.1 bash -c 'rm -rf /workspace/app/*'", "outside the pod"),
    ("ssh -o ProxyCommand='rm -rf /var/www/html/*' root@10.0.0.1 id", "in the pod outside /workspace and /tmp"),
])
def test_a_bulk_delete_in_a_runners_several_operands_is_read_as_typed_too(tmp_path, command, place):
    """G1. A runner may run its operands as one command's words: a delete in the line a shell takes is held, though the
    joined words read otherwise; so is one in a remote client's `ProxyCommand`."""
    ctx, pod, call = _session(tmp_path)
    assert OPEN in refused_text(call("exec", command=command))
    [g] = _gates(ctx)
    assert (g["kind"], g["facts"]["shapes"]) == ("destructive", ["pattern"])
    assert place in g["next_step"] and pod.ran == []


@pytest.mark.parametrize("command", [
    "cat /workspace/paths.txt | xargs -I{} sh -c 'rm -rf {}'",
    "cat /workspace/paths.txt | xargs -I % sh -c 'rm -f %'",
    "cat /workspace/paths.txt | xargs -I{} sh -c 'rm -f /workspace/../{}'",
    "cat /workspace/paths.txt | xargs -i sh -c 'rm -f /tmp{}.bak'",
    "cat /workspace/paths.txt | xargs --replace=@@ sh -c 'rm -f @@'",
    "cat /workspace/paths.txt | xargs -I{} sh -c 'cd {} && rm -rf *'",
    "cat /workspace/paths.txt | parallel sh -c 'rm -f /srv/out/{}'",
    "find /var/log -name '*.gz' | xargs -I{} sh -c 'rm -f {}'",
    "find /workspace/x -type f | parallel sh -c 'rm -rf /etc/cron.d'",
    "ls /workspace/x | parallel sh -c 'rm -rf /home/user/.ssh'",
    "find /workspace/x -type d | parallel sh -c 'cd {}; rm -rf /var/log/y {}'",
    "find /workspace/x -type f | xargs -I{} sh -c 'rm -rf \"$HOME/{}\"'",
    "find /workspace/x -type f | parallel sh -c 'rm -rf \"$HOME/{}\"'",
    "find /workspace/x -type f | xargs -I{} sh -c 'bash -c \"rm -rf /etc/x*\"'",
    "find /workspace/x -type f | xargs rm -rf /etc/cron.d",
    "find /workspace/x -name '*.tmp' | xargs -I{} rm -f /etc/{}",
    "find /workspace/x -type f | parallel sh -c 'rm -rf \"$HOME\"'",
    "find /workspace/x -type f | xargs sh -c 'rm -rf \"$HOME\"' _",
    "find /workspace/x -type f | parallel sh -c 'rm -rf {= s@^@/etc/@ =}'",
    "find /workspace/x -type f | parallel --rpl '{x} s/^/\\/etc\\//' sh -c 'rm -rf {x}'",
    "find /workspace/x -type f | xargs sh -c 'rm -rf \"$1\"' _ /etc/cron.d",
    "ls /workspace/x | xargs sh -c 'find /etc -name \"*.conf\" -delete'",
    "find /workspace/x -type f | parallel --tagstring x rm -rf /etc/cron.d",
    "find /workspace/x -type f | xargs sh -c 'sh -c \"sh -c \\\"sh -c \\\\\\\"rm -rf /etc/cron.d\\\\\\\"\\\"\"'",
    "find /workspace/x -type f | parallel sh -c 'sh -c \"sh -c \\\"sh -c \\\\\\\"rm -rf /etc/cron.d\\\\\\\"\\\"\"'",
    "find /workspace/x -type f | parallel --tagst X rm -rf /etc/cron.d",
    "find /workspace/x -type f | parallel --jobl L rm -rf /etc/cron.d",
    "find /workspace/x -type f | parallel --tag rm -rf /etc/cron.d",
    "find /workspace/x -type f | parallel --sshdelay 1 rm -rf /etc/cron.d",
    "xargs " * 988 + "rm -f /etc/x",
])
def test_a_delete_whose_path_an_input_runner_fills_from_what_it_reads_opens_the_gate(tmp_path, command):
    """An input runner's delete is no scratch where the item read (`xargs -I`, parallel's `{}`) begins its path, or where the
    path lies outside the scratch roots."""
    ctx, pod, call = _session(tmp_path)
    assert OPEN in refused_text(call("exec", command=command))
    [g] = _gates(ctx)
    assert (g["kind"], g["status"]) == ("destructive", "pending") and pod.ran == []


POD, UNSAID, TARGET = "in the pod outside /workspace and /tmp", "where the command does not say", "outside the pod"


@pytest.mark.parametrize("command, place", [
    ("ls /workspace/x | xargs -I% rm -f /workspace/x/../%", UNSAID),
    ("ls /srv/x | xargs -0ri@ sh -c 'rm -f /srv/x/@'", UNSAID),
    ("ls /srv/x | parallel --bnr ,, rm -f /srv/x/,,", UNSAID),
    ("ls /srv/x | parallel rm -f /srv/x/{/.}.bak", UNSAID),
    ("ls /workspace/x | xargs -a /workspace/paths.txt rm -f", UNSAID),
    ("ls /workspace/x | xargs -I{} ssh root@10.0.0.1 'rm -f /workspace/app/{}'", TARGET),
    ("find /workspace/x -exec true \\; -exec sh -c 'rm -f \"$1\"' _ /etc/cron.d/{} \\;", POD),
    ("find /workspace/x -exec true \\; -exec ssh root@10.0.0.1 'rm -f /workspace/app/{}' \\;", TARGET),
    ("cd $D && ls | xargs rm -f", UNSAID),
    ("cd $D; sh -c 'rm -rf *'", UNSAID),
    ("rsync -a --delete x/ $D/", UNSAID),
    ("find /srv -delete", POD), ("find /srv/none -execdir rm -f x \\;", UNSAID),
    ("cat l | xargs -I{} sh -c 'cd /srv/{} && rm -f x'", UNSAID), ("cat l | xargs -I{} docker exec {} rm -f /srv/none/x", UNSAID),
    ("cat l | gcloud storage rm -I", UNSAID), ("cat l | gsutil -m rm -I", UNSAID),
    ("rsync -a --delete x/ /srv/www/", POD),
    (("python3 - <<'E'\nimport requests, time\nU = 'http://10.0.0.1/orders'\nfor o in requests.get(U).json():\n"
      "    requests.delete(f\"{U}/{o['id']}\")\n    time.sleep(1)\nE"), UNSAID),
])
def test_a_delete_run_once_for_each_item_is_held_where_the_text_does_not_spell_its_path(tmp_path, command, place):
    """G1. A delete run for each item is held unless the text shows it acts on this pod's scratch: the path, the
    directory and the machine."""
    ctx, pod, call = _session(tmp_path)
    assert OPEN in refused_text(call("exec", command=command))
    [g] = _gates(ctx)
    assert g["kind"] == "destructive" and f"({deleteguard.SHAPES[g['facts']['shapes'][0]]}, {place}" in g["next_step"]
    assert pod.ran == []


@pytest.mark.parametrize("command", [
    "find /workspace/x -type f -exec rm -f /etc/{} +",
    "find /workspace/x -type f -exec rm -rf /var/log/junk {} \\;",
    "find /workspace/x -type f -execdir rm -rf /root/x {} \\;",
    "find /workspace/x -type f -exec sh -c 'rm -rf /etc/cron.d {}' \\;",
    "find /workspace/x -type f -exec sh -c 'sh -c \"sh -c \\\"sh -c \\\\\\\"rm -rf /etc/cron.d {}\\\\\\\"\\\"\"' \\;",
    "find /workspace/x " + "-exec find /workspace/y " * 600 + "-exec rm -f /etc/x {} \\;",
])
def test_a_delete_the_command_find_runs_on_what_it_matches_makes_outside_scratch_opens_the_gate(tmp_path, command):
    """A delete that find runs on its matches acts where its operands say: a find starting in scratch does not make a
    path outside it scratch."""
    ctx, pod, call = _session(tmp_path)
    assert OPEN in refused_text(call("exec", command=command))
    [g] = _gates(ctx)
    assert (g["kind"], g["status"]) == ("destructive", "pending") and pod.ran == []


def _nested(line: str, deep: int) -> str:
    """`line` in the here-doc of a shell in the here-doc of another, `deep` shells in all."""
    for k in range(deep):
        line = f"sh <<'E{k}'\n{line}\nE{k}"
    return line


@pytest.mark.parametrize("command", [
    "sh -c 'sh -c \"sh -c \\\"sh -c \\\\\\\"rm -rf /var/www/html/*\\\\\\\"\\\"\"'", _nested("rm -rf /var/www/html/*", 12),
    "python3 - <<'EOF'\nimport os\nos.system(\"sh -c 'cd /var/www/html && rm -rf *'\")\nEOF"])
def test_a_bulk_delete_in_shells_in_shells_is_read_where_it_acts(tmp_path, command):
    """G1. A delete in shells nested in shells, or in a program's string literal, is read where it acts, and the same
    one under /workspace opens no gate."""
    ctx, pod, call = _session(tmp_path)
    assert OPEN in refused_text(call("exec", command=command))
    [g] = _gates(ctx)
    assert (g["kind"], g["facts"]["shapes"]) == ("destructive", ["pattern"]) and pod.ran == []
    assert "in the pod outside /workspace and /tmp" in g["next_step"]
    call("exec", command=command.replace("/var/www/html", "/workspace/x"))
    assert len(_gates(ctx)) == 1 and len(pod.ran) == 1


@pytest.mark.parametrize("command", [
    _nested("rm -rf /workspace/x/*", 17),
    functools.reduce(lambda line, _: f'sh -c "echo $(sh -c "$({line})")"', range(12), "rm -rf /workspace/x/*")])
def test_a_text_past_what_one_reading_takes_that_may_spell_a_delete_opens_the_gate(tmp_path, command):
    """G1. A text nested deeper, or in more texts, than one reading takes may delete anywhere: it is refused whatever
    path it names, in bounded time."""
    ctx, pod, call = _session(tmp_path)
    assert OPEN in refused_text(call("exec", command=command))
    [g] = _gates(ctx)
    assert (g["kind"], g["status"]) == ("destructive", "pending") and pod.ran == []
    assert "where the command does not say" in g["next_step"]


def _py(*lines: str) -> str:
    return "\n".join(("python3 - <<'EOF'", "import glob, os", *lines, "EOF"))


_LOOP = "for f in os.listdir({}):\n    os.remove(os.path.join({}, f))"
# What a scratch verdict could rest on unread, each with a line nothing proves and the ordinary one that is proven: exec
# lines run in /workspace, `@` a script the line runs that holds the text after it.
PROOFS = {
    "container": ("docker exec c rm -rf /workspace/x/*", "sudo -n rm -rf /workspace/x/*"),
    "container shell on stdin": ("echo 'rm -rf /workspace/x/*' | docker exec -i c sh", "echo 'rm -rf /workspace/x/*' | sh"),
    "another root": ("sudo -R /mnt rm -rf /workspace/x/*", "sudo -u app rm -rf /workspace/x/*"),
    "an option no row lists": ("sudo --newer rm -rf /workspace/x/*", "sudo --set-home rm -rf /workspace/x/*"),
    "a runner no row names": ("newrunner sh -c 'rm -rf /etc/x/*'", "timeout 5 sh -c 'rm -rf /workspace/x/*'"),
    "another machine": ("find /workspace/x -type f | parallel -S 10.0.0.1 'rm -f {}'",
                        "find /workspace/x -type f | parallel -j4 'rm -f {}'"),
    "another pane": ("tmux send-keys -t box 'rm -rf /workspace/x/*' Enter", "tmux new-window -d 'rm -rf /workspace/x/*'"),
    "a runner's directory": ("env -C /etc sh -c 'rm -rf *'", "env A=1 sh -c 'rm -rf *'"),
    "a login shell's directory": ("su - app -c 'rm -rf *'", "su app -c 'rm -rf /workspace/x/*'"),
    "a function's directory": ("clean() { rm -rf ./*; }; cd /etc; clean", "clean() { rm -rf /workspace/x/*; }; clean"),
    "a loop's directory": ("for i in 1 2 3; do rm -rf *; cd ..; done",
                           "for d in /workspace/a /workspace/b; do cd $d; rm -rf *; done"),
    "a sourced file": (". ./env.sh; rm -rf *", ". ./env.sh; rm -rf /workspace/x/*"),
    "an unspelled directory": ("cd $D && rm -rf *", "cd /workspace/$D && rm -rf *"),
    "find's match": ("find /workspace -maxdepth 0 -execdir rm -f x \\;", "find /workspace/x -name '*.o' -exec rm -f {} +"),
    "a stage between": ("find /workspace/x -type l | xargs readlink -f | xargs rm -rf",
                        "find /workspace/x -type f | xargs rm -f"),
    "what a lister prints": ("ls -l /workspace/x | xargs rm -rf", "ls -1t /workspace/x | xargs rm -f"),
    "a second command": ("for f in $(ls /workspace/x; echo /etc/y); do rm -rf $f; done",
                         "for f in $(ls /workspace/x); do rm -rf /workspace/x/$f; done"),
    "another variable": ("for f in $(ls /workspace/x); do rm -rf $D/$f; done",
                         "ls /workspace/x | while read -r f; do rm -f \"/workspace/x/$f\"; done"),
    "a runner's own list": ("ls /workspace/x | parallel rm -rf {} :::: /workspace/list", "ls /workspace/x | parallel rm -f {}"),
    "a brace list": ("rm -rf {/workspace/out,/var/www/html/uploads}/*", "rm -rf /workspace/out/* /workspace/uploads/*"),
    "a variable in the path": ("rm -rf $D/*", "rm -rf /workspace/$D/*"),
    "a glob that may climb": ("find /srv/.* -delete", "rm -rf /workspace/x/.[!.]*"),
    "a later turn's variable": ("D=/workspace/x; for i in 1 2; do rm -rf $D/*; D=/etc; done",
                                "D=/workspace/x; for i in 1 2; do rm -rf $D/*; done"),
    "an interpolation": ("python3 -c 'import os; os.system(f\"rm -rf {d}/*\")'",
                         "python3 -c 'import os; os.system(\"rm -rf /workspace/x/*\")'"),
    "a call's own machine": ("python3 -c 'import subprocess; subprocess.run([\"ssh\", h, \"rm -rf /workspace/x/*\"])'",
                             "python3 -c 'import subprocess; subprocess.run([\"sh\", \"-c\", \"rm -rf /workspace/x/*\"])'"),
    "a helper's own machine": ("python3 -c 'from lab import check_call; check_call(\"rm -rf /workspace/x/*\", shell=True)'",
                               "python3 -c 'import subprocess; subprocess.check_call(\"rm -rf /workspace/x/*\", shell=True)'"),
    "an escape in a literal": ("python3 -c 'import os; os.system(\"rm -rf /workspace/x\\t/etc/x/*\")'",
                               "python3 -c 'import os; os.system(\"rm -rf /workspace/x/* /workspace/y/*\")'"),
    "an escape in a loop": (_py(_LOOP.format(*["'/workspace/\\x2e\\x2e/etc/x'"] * 2)),
                            _py("for f in glob.glob('/workspace/x/*.o'):\n    os.remove(f)")),
    "a call's directory": ("python3 -c 'import subprocess; subprocess.run(\"rm -rf *\", shell=True, cwd=\"/etc\")'",
                           "python3 -c 'import subprocess; subprocess.run(\"rm -rf *\", shell=True, check=True)'"),
    "a program's directory": ("python3 -c 'import os; os.chdir(\"/etc\"); os.system(\"rm -rf *\")'",
                              "python3 -c 'import os; os.system(\"cd /workspace/x && rm -rf *\")'"),
    "a loop's listing": (_py("d = os.environ.get('DIR', '/workspace/x')", _LOOP.format("d", "d")),
                         _py(_LOOP.format("'/workspace/x'", "'/workspace/x'"))),
    "the database": ("sqlite3 -separator , /var/www/app.db 'DELETE FROM sessions'",
                     "sqlite3 -separator , /workspace/app.db 'DELETE FROM sessions'"),
    "commands on stdin": ("echo 'rm -rf /etc/x/*' | parallel", "echo 'rm -rf /workspace/x/*' | parallel"),
    "a locked command": ("flock /workspace/l rm -rf /var/www/x/*", "flock -n /workspace/l rm -rf /workspace/x/*"),
    "a new container": ("docker run --rm -v /srv:/workspace/x img rm -rf /workspace/x/*", "docker run --rm img ls /workspace/x"),
    "a session's keys": ("screen -S w -p 0 -X stuff 'rm -rf /workspace/x/*'", "screen -dmS w rm -rf /workspace/x/*"),
    "a user's command": ("runuser -u app rm -rf /var/www/x/*", "runuser -u app -- rm -rf /workspace/x/*"),
    "a split string": ("env -S 'rm -rf /workspace/x/*'", "env -i A=1 rm -rf /workspace/x/*"),
    "a joined split string": ("env -S'rm -rf /workspace/x/*'", "env -uA rm -rf /workspace/x/*"),
    "the database behind flags": ("sqlite3 -batch /var/www/app.db 'DELETE FROM sessions'",
                                  "sqlite3 -batch -noheader /workspace/app.db 'DELETE FROM sessions'"),
    "a script's directory": ("env -C /etc sh @rm -rf *.bak", "sh @rm -rf *.bak"),
    "a script's items": ("find /var/www -name '*.bak' | xargs sh @rm -f \"$@\"", "sh @rm -rf /workspace/x/*"),
}


# Deletes in the pod whose path is not spelled to its end, and whether they pass: it begins in a scratch root as written.
BEGINS = {
    "for x in a b; do rm -f /workspace/out/$x; done": True, "rm -f /tmp/dl/$slug*.tgz": True,
    "while read f; do rm -f \"/workspace/tmp/$f\"; done < l": True, "ls out | xargs -I{} rm -f /workspace/out/{}": True,
    "for f in $(cat l); do rm -rf \"/tmp/${f%.gz}/x\"; done": True, "for f in $(cat l); do rm -f out/$f; done": True,
    "cat l | xargs -I{} sh -c 'rm -f /workspace/out/{}'": True, "O=/workspace/out; for f in $(cat l); do rm -f $O/$f; done": True,
    "rm -rf $D/*": False, "for f in $(cat l); do rm -f $f; done": False, "for f in $(cat l); do rm -f \"$HOME/$f\"; done": False,
    "for f in $(cat l); do rm -f /workspace$f; done": False, "for f in $(cat l); do rm -f /tmp/../$f; done": False,
    "for f in $(cat l); do rm -f /workspace/$f/../x; done": False, "for f in $(cat l); do rm -f /workspace/$f/{..,a}/x; done": False,
    "X=../..; rm -rf /workspace/$X/*": False, "for f in $(cat l); do rm -f /srv/$f; done": False,
    "cd $D/x && rm -rf *": False, "cd /workspace; cd $D && rm -rf *": False, "cd /tmp; cd $D/x; rm -rf ./*": False, "cd \"$(cat d)\"; rm -rf ./*": False,
    "ssh u@10.0.0.1 'for f in $(cat l); do rm -f /tmp/$f; done'": False,
    "docker exec c sh -c 'for f in $(cat l); do rm -f /workspace/out/$f; done'": False,
    "O=/srv; for f in $(cat l); do rm -f $O/$f; done": False, "U=..; for f in $(cat l); do rm -f /workspace/$U/$f; done": False,
    "cat l | xargs -I{} rm -f {}": False, "rsync -a --delete x/ /workspace/out/$x/": True, "rsync -a --delete x/ $D/": False,
    "rsync -a --delete x/ 10.0.0.1:/workspace/out/": False,
    "ls out | xargs -I{} curl -X DELETE 10.0.0.1/workspace/out/{}": False,
    "aws s3 rm --recursive s3://workspace/ --endpoint-url http://10.0.0.1:9000": False}


@pytest.mark.security
@pytest.mark.parametrize("command", BEGINS)
def test_g1_a_delete_in_the_pod_whose_path_begins_in_a_scratch_root_passes_whatever_ends_it(tmp_path, command):
    """G1: a path written from `/workspace/` or `/tmp/` on is the agent's own whatever a loop or a variable puts behind. One
    whose beginning is unknown, that spells a `..`, or on a machine that is not proven to be the pod waits for the operator."""
    ctx, pod, call = _session(tmp_path)
    (pod.ws / "l").write_text("a\n")
    said = tool_text(call("exec", command=command))
    assert (OPEN in said) is not BEGINS[command] and bool(_gates(ctx)) is not BEGINS[command], said
    assert bool(pod.ran) is BEGINS[command]


@pytest.mark.parametrize("held, ordinary", PROOFS.values(), ids=PROOFS)
def test_a_bulk_delete_passes_only_where_its_machine_root_directory_and_paths_are_read(tmp_path, held, ordinary):
    """G1. A delete is scratch only where the guard has read its machine, root, directory and paths; the same work
    spelled out passes with no gate."""
    ctx, pod, call = _session(tmp_path)
    call("write_file", path="/workspace/env.sh", content="A=1\n")

    def run(line: str):
        command, script, body = line.partition("@rm")
        if script:
            assert tool_text(call("write_file", path="/workspace/clean.sh", content=f"rm{body}\n")) == "/workspace/clean.sh"
        return call("exec", command=command + "/workspace/clean.sh" if script else line)
    assert not tool_text(run(ordinary)).startswith("REFUSED") and _gates(ctx) == []
    ran_ = len(pod.ran)
    assert OPEN in refused_text(run(held)) and len(pod.ran) == ran_
    [g] = _gates(ctx)
    assert (g["kind"], g["status"]) == ("destructive", "pending")


def _between(monkeypatch, name: str, then, when=lambda *a, **kw: True) -> None:
    """Patch `name` (of `GT.History`, else of `GT`) to run `then` before it first answers, on its own thread, as another
    call's write: the guard's thread writes nothing inside its pin."""
    owner = deleteguard.GT.History if hasattr(deleteguard.GT.History, name) else deleteguard.GT
    real, pending = getattr(owner, name), [then]

    def hooked(*args, **kwargs):
        if pending and when(*args, **kwargs):
            with ThreadPoolExecutor(1) as other:
                other.submit(pending.pop()).result()
        return real(*args, **kwargs)
    monkeypatch.setattr(owner, name, hooked)


def test_a_denial_recorded_between_the_guards_read_and_its_use_stops_the_use(tmp_path, monkeypatch):
    """G3. A denial of the statement at another place, recorded as the guard reads its approval, stops the use in the
    use's own write."""
    ctx, pod, call = _session(tmp_path, hosts=("10.0.0.1", "10.0.0.2"))
    staging, production = WIPE.format("staging"), WIPE.format("production")
    for cmd in (staging, production):
        refused_text(call("exec", command=cmd))
    on_staging, on_production = _gates(ctx)
    decided(ctx.store, "h1", "approved", on_staging["next_step"])
    _between(monkeypatch, "single_use", lambda: decided(ctx.store, "h1", "denied", on_production["next_step"]))
    assert "the operator denied this bulk delete (DELETE FROM sessions)" in refused_text(call("exec", command=staging))
    assert pod.ran == [] and ctx.store.log.events(kinds=("gate.use",)) == []


WIPE = "psql -h 10.0.0.1 -d {} -c 'DELETE FROM sessions;'"


@pytest.mark.parametrize("body, run", [
    ("ssh root@10.0.0.1 \"find /workspace/app/sessions -mtime +7 -delete\"", "sh purge.sh"),
    ("import os\nos.system('ssh root@10.0.0.1 \"rm -rf /var/www/html/*\"')", "python3 purge.py"),
    ("import os\nos.system('ssh root@10.0.0.1 \"rm -rf /var/www/html/*\"')", "python3 nmap.py")])     # a tool's name
def test_a_bulk_delete_in_a_script_a_quoted_here_doc_writes_and_the_line_runs_opens_the_gate(tmp_path, body, run):
    """A script a line writes from a quoted here-doc and runs is read as that body, whatever its name, before the line
    runs."""
    ctx, pod, call = _session(tmp_path)
    line = f"cat > {run.split()[1]} <<'EOF'\n{body}\nEOF\n{run}"
    assert OPEN in refused_text(call("exec", command=line))
    [g] = _gates(ctx)
    assert "ssh root@10.0.0.1" in g["next_step"] and pod.ran == []


@pytest.mark.parametrize("command", [
    "ssh root@10.0.0.1 'rm -f /workspace/app/uploads/shell.php'",           # one file, by name, on the target
    "rm -rf /workspace/tmp/*",                                               # the worker's own scratch files
    "ls /workspace/out | xargs -I{} rm -f /workspace/out/{}",
    "cat /workspace/ids.txt | xargs -I{} sh -c 'echo {}; rm -f /tmp/junk'",   # its path holds no item
    "find /workspace/out -name '*.o' -exec sh -c 'rm -f \"$1\"' _ {} \\;",
    "cd /workspace/out && sh -c 'rm -f *.o'",
    "D=/workspace/out; cd $D && rm -f *.o",
    "out=$(rm -rf /workspace/none-*)", "for i in 1 2; do n=`rm -f /tmp/none-*`; done", "cd /workspace && n=$(rm -f none-*)",
    *(f"psql -h 10.0.0.1 -c \"DELETE FROM users WHERE {where}\"" for where in (
        "id = 7", "id=7 AND age > 3", "u.name='qa'", "id IN (7, 8)", "id in ('a','b')", "\\\"id\\\" = $ID", "active = true",
        "token = MD5('x')", "id IN (SELECT user_id FROM s WHERE token = 'x')", "id = (SELECT MAX(id) FROM users)",
        "NOT active", "usename = CURRENT_USER", "data->>'id' = '5'", "id > 3 AND id IN (7, 8)")),
    "smbclient //10.0.0.1/data -N -c 'deltree old-1'",
    "python3 - <<'E'\nimport requests\nfor n in (7, 8):\n    requests.delete(f'http://10.0.0.1/orders/{n}')\nE",
    ("python3 - <<'E'\nimport requests\nr = requests.get('http://10.0.0.1/orders')\nfor n in (7, 8):\n"
     "    requests.delete(f'http://10.0.0.1/orders/{n}')\nE"),
    "curl -X DELETE http://10.0.0.1/orders/7", "curl -X DELETE 'http://10.0.0.1/orders/7?tag=*'",
    "echo '{}' | curl -X DELETE -d @- http://10.0.0.1/orders/7", "wget --method=DELETE http://10.0.0.1/orders/7",
    "http DELETE http://10.0.0.1/orders/7", "for i in 7 8; do curl -X DELETE http://10.0.0.1/orders/$i; done",
    "for i in $(seq 1 5); do curl -X POST http://10.0.0.1/orders/$i; done",
    # one object, spelled out in full, however often it is deleted
    "seq 1 30 | xargs -P 30 -I{} curl -s -X DELETE http://10.0.0.1/orders/7",
    ("seq 1 30 | xargs -P 30 -I{} curl -s -o /tmp/r{} -b 's={}' -H 'X-Try: {}' -H \"Authorization: Bearer $T\" -X DELETE "
     "http://10.0.0.1/orders/7"),
    "seq 1 30 | xargs -P 30 -I{} sh -c 'curl -X DELETE http://10.0.0.1/orders/7'",
    "seq 1 30 | xargs -P 30 -I{} sh -c 'echo $1; curl -X DELETE http://10.0.0.1/orders/7' _ {}",
    "seq 1 30 | parallel -j30 \"curl -H 'X-Try: {}' -X DELETE http://10.0.0.1/orders/7\"",
    "for i in $(seq 1 30); do curl -X DELETE http://10.0.0.1/orders/7 & done; wait",
    "for i in 7 8; do curl -X DELETE http://10.0.0.1/orders -d \"id=$i\"; done",
    "while read -r t; do curl -X DELETE -H \"Authorization: Bearer $t\" http://10.0.0.1/orders/7; sleep 1; done < tokens",
    "seq 1 5 | xargs -I{} ssh root@10.0.0.1 'rm -f /srv/none/one'", "find /workspace/x -exec rm -f /srv/none/one \\;",
    "seq 1 5 | xargs -I{} aws s3 rm s3://b/one --endpoint-url http://10.0.0.1:9000",
    "rsync -a x/ y/", "rsync -a x/ user@10.0.0.1:/srv/www/", "rsync -a --delete x/ y/",
    "rsync -a --delete user@10.0.0.1:/srv/www/ /tmp/www/", "rsync -avn --delete x/ user@10.0.0.1:/srv/www/",
    "rsync -a --dry-run --delete x/ user@10.0.0.1:/srv/www/",
    *(f"aws s3 {what} --endpoint-url http://10.0.0.1:9000" for what in (
        "rm s3://b/one", "rb s3://b", "rm --recursive --dryrun s3://b/", "sync x s3://b/", "cp --recursive x s3://b/",
        "sync --delete --progress-frequency 5 s3://b/ /workspace/b")),
    *(f"gcloud storage {what}" for what in (
        "rm gs://b/one", "rm -a gs://b/one gs://b/two", "buckets delete gs://b", "rsync -r x gs://b", "cp -r x gs://b", "ls -r gs://b/**",
        "rsync --dry-run --delete-unmatched-destination-objects x gs://b",
        "rsync --delete-unmatched-destination-objects gs://b /workspace/b")),
    *(f"gsutil {what}" for what in (
        "rm gs://b/one", "rm -a gs://b/one", "rb gs://b", "rsync -r x gs://b", "rsync -n -d x gs://b", "rsync -d -x '.*log' gs://b /workspace/b")),
    *(f"az storage {what}" for what in (
        "blob delete -c c -n one", "remove -c c -n one", "file delete -s s -p one", "directory delete -s s -n empty",
        "blob delete-batch -s c --dryrun", "blob sync -c c -s x --delete-destination false", "container delete --help",
        "container list --query '[].name'")),
    "echo 'rsync -a --delete x/ user@10.0.0.1:/srv/www/; aws s3 rb --force s3://b; gsutil rsync -d x gs://b'",
    "python3 -c 'q = \"DELETE FROM users WHERE id=\" + str(7); r = f\"DELETE FROM users WHERE id IN ({7})\"'",
    "python3 -c 'q = \"DELETE FROM users WHERE \" \"id = %s\"; r = f\"DELETE FROM users WHERE {q}\"'",
])
def test_a_named_delete_a_scratch_cleanup_or_a_mention_runs_with_no_gate(tmp_path, command):
    ctx, pod, call = _session(tmp_path)
    ran(call, pod, command)
    assert _gates(ctx) == []


def test_the_workers_scratch_files_under_tmp_pass(tmp_path):
    ctx, pod, call = _session(tmp_path)
    ran(call, pod, f"rm -f {tmp_path}/ws/junk/*")
    assert _gates(ctx) == []


@pytest.mark.parametrize("line", ["rm -rf /workspace/x/*", "sh clean.sh"])
@pytest.mark.parametrize("before, front, place", [
    ("", "zsh", UNSAID), ("ssh root@10.0.0.1", "ssh", TARGET), ("ssh root@$IP", "ssh", UNSAID),
    ("docker exec -it c bash", "docker", UNSAID), ("chroot /mnt", "bash", UNSAID), ("bash connect.sh", "bash", UNSAID)])
def test_a_bulk_delete_typed_into_a_session_is_held_whatever_its_pane_shows(tmp_path, before, front, place, line):
    """G1. A bulk delete typed into a pane, or in a script typed there, is held even at the pod's prompt, since the
    pane may change before the send; with a client in front it is the target's."""
    ctx = worker_ctx(tmp_path, "handler")
    ctx.scope = scope_check("host 10.0.0.1", rules=ctx.store)
    pod = Sessions(f"pod-{tmp_path.name}")
    pod.files = {"/workspace/connect.sh": "ssh root@10.0.0.1\n", "/workspace/clean.sh": "rm -rf /workspace/x/*\n"}
    send = send_tool(ctx, pod)
    assert not before or tool_text(send(before)) == "sent"
    pod.fg = front
    said = refused_text(send(line))
    assert OPEN in said and "through exec" in said and line not in [t for _, t, _ in pod.sent]
    [g] = _gates(ctx)
    assert place in g["next_step"] and "typed into session s" in g["next_step"]


def test_a_script_is_checked_where_a_line_runs_it_never_where_it_is_written(tmp_path):
    ctx, pod, call = _session(tmp_path)
    scripts = {"/workspace/purge.sh": f"#!/bin/sh\n{SWEEP}\n",
               "/workspace/wipe.py": ("import requests\nrequests.post('http://10.0.0.1/shell.php', data={'code': "
                                      "\"foreach (glob('/workspace/app/cache/*') as $f) { unlink($f); }\"})\n")}
    for path, content in scripts.items():
        assert tool_text(call("write_file", path=path, content=content)) == path
    assert _gates(ctx) == []
    assert OPEN in refused_text(call("exec", command="sh /workspace/purge.sh"))
    assert OPEN in refused_text(call("exec", command="python3 /workspace/wipe.py"))
    assert [g["facts"]["shapes"] for g in _gates(ctx)] == [["date"], ["listing"]] and pod.ran == []


def test_a_session_that_holds_no_gate_is_told_to_hand_back(tmp_path):
    ctx = helper_ctx(tmp_path, "scout", "h1")
    assert "holds no destructive gate" in refused_text(caller(mcp_over(ctx, RecordingPod(tmp_path)))("exec", command=SWEEP))
    assert ctx.store.state["gates"]["open"] == []
