#!/usr/bin/env bash
# Tries the gateway image (docker/gateway) with the machine's Docker: a stand-in pod behind it on an internal network,
# and two dummy targets on the outer one, `site` with an address for each kind of name and `other`, in no rule.
#
#   tests/integration/gateway/try.sh            every check, then the measurements; some fifteen minutes
#   tests/integration/gateway/try.sh --short    without the eleven minutes a name is left alone and the full scans
#   tests/integration/gateway/try.sh enforce    what `enforce` refuses and what goes on, alone; some four minutes
#
# Every container, network and image it makes is named `gwtry-*` and removed at the end. Exit status 1: a check failed.
set -uo pipefail
cd "$(dirname "$0")/../../.." || exit 2
short=0 enforce=0
case ${1:-} in --short) short=1 ;; enforce) enforce=1 ;; "") ;; *) echo "try.sh: $1?" >&2; exit 2 ;; esac

inner=10.213.77 outer=172.30.77
work=$(mktemp -d); mkdir "$work"/{in,out,vpn,lab}
failed=0 keeping=
ok() { printf '  ok    %s\n' "$1"; }
bad() { printf '  FAIL  %s\n' "$1"; failed=1; }
never() { local what=$1; shift; if "$@" >/dev/null 2>&1; then bad "$what"; else ok "$what"; fi; }
says() {
  local what=$1 want=$2 got; shift 2
  got=$("$@" 2>&1)
  if grep -qE -- "$want" <<<"$got"; then ok "$what"; else bad "$what: $(tail -n 3 <<<"$got")"; fi
}
section() { printf '\n== %s\n' "$1"; }

# what the targets run, and the pod's askers
cat > "$work/lab/site.py" <<'P'
import http.server, socketserver, ssl, sys, threading, time
class Echo(http.server.BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    def do_GET(self):
        body = f"{self.requestline}\n{self.headers}".encode()
        if self.path == "/slow":                             # a byte a second, for twelve seconds
            self.send_response(200); self.send_header("Content-Length", "12"); self.end_headers()
            for _ in range(12):
                self.wfile.write(b"."); self.wfile.flush(); time.sleep(1)
            return
        self.send_response(200); self.send_header("Content-Type", "text/plain")
        self.send_header("Content-Length", str(len(body))); self.end_headers(); self.wfile.write(body)
    def log_message(self, *_): pass
class Server(http.server.ThreadingHTTPServer):
    server_bind = socketserver.TCPServer.server_bind         # without the look-up of its address's name, seconds each
def serve(address, port, tls, mutual):
    server = Server((address, port), Echo)
    if tls:
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER); context.load_cert_chain("/lab/crt.pem", "/lab/key.pem")
        if mutual:
            context.verify_mode = ssl.CERT_REQUIRED; context.load_verify_locations("/lab/crt.pem")
        server.socket = context.wrap_socket(server.socket, server_side=True, do_handshake_on_connect=False)
    threading.Thread(target=server.serve_forever).start()
for address in sys.argv[1:]:                                 # one that ends in `!` asks for a client certificate
    for port, tls in ((80, False), (443, True), (8080, False)):
        serve(address.rstrip("!"), port, tls, address.endswith("!"))
P
cat > "$work/lab/grpc_site.py" <<'P'
import concurrent.futures, sys, grpc
class Echo(grpc.GenericRpcHandler):
    def service(self, _): return grpc.unary_unary_rpc_method_handler(lambda request, _: b"grpc says " + request)
server = grpc.server(concurrent.futures.ThreadPoolExecutor(2)); server.add_generic_rpc_handlers((Echo(),))
pair = open("/lab/key.pem", "rb").read(), open("/lab/crt.pem", "rb").read()
server.add_secure_port(f"{sys.argv[1]}:443", grpc.ssl_server_credentials([pair])); server.start(); server.wait_for_termination()
P
cat > "$work/lab/grpc_ask.py" <<'P'
import grpc
trust = grpc.ssl_channel_credentials(open("/lab/crt.pem", "rb").read())
print(grpc.secure_channel("grpc.gwtry.test:443", trust).unary_unary("/a.B/c")(b"hello", timeout=10).decode())
P
cat > "$work/lab/names.py" <<'P'
import asyncio, struct, sys, time
class Asker(asyncio.DatagramProtocol):
    def __init__(self): self.waiting = {}
    def datagram_received(self, data, _):
        if (f := self.waiting.pop(data[:2], None)) and not f.done(): f.set_result(1)
async def main(count, server):
    loop, window, lost, started = asyncio.get_running_loop(), asyncio.Semaphore(100), 0, time.time()
    ends = [await loop.create_datagram_endpoint(Asker, remote_addr=(server, 53)) for _ in range(4)]
    async def ask(i):
        nonlocal lost
        async with window:
            wire, asker = ends[i % 4]
            name = b"".join(bytes([len(p)]) + p for p in (b"h%d" % i, b"many", b"gwtry", b"test"))
            packet = struct.pack(">6H", i & 0xFFFF, 0x100, 1, 0, 0, 0) + name + b"\0\0\1\0\1"
            asker.waiting[packet[:2]] = f = loop.create_future(); wire.sendto(packet)
            try: await asyncio.wait_for(f, 5)
            except TimeoutError: lost += 1
    await asyncio.gather(*map(ask, range(count)))
    print(f"{count} names in {time.time() - started:.0f} s, {lost} without an answer")
asyncio.run(main(int(sys.argv[1]), sys.argv[2]))
P
openssl req -x509 -newkey rsa:2048 -nodes -days 30 -subj "/CN=gwtry self-signed" -addext "subjectAltName=DNS:*.gwtry.test" \
  -keyout "$work/lab/key.pem" -out "$work/lab/crt.pem" 2>/dev/null
printf 'nameserver %s.2\n' $inner > "$work/lab/resolv.conf"
# the number Squid gives a request before it answers, shown in a header beside the one in web.log
sed 's/^logformat gw/request_header_add X-Id "@START@-%master_xaction" all\n&/' docker/gateway/squid.conf > "$work/lab/squid.conf"
chmod -R a+rX "$work/lab"; chmod a+x "$work"

# rules FIELD=JSON...: writes the rules file; `age=N` makes it N seconds old
rules() {
  python3 - "$work/in" $outer "$@" <<'P'
import json, os, sys, time
where, outer, *changed = sys.argv[1:]
doc = {"v": 1, "time": time.time(), "position": time.time_ns() // 10**6, "mode": "enforce", "policy": "gate", "deny": [],
       "deny_names": ["pay.gwtry.test"], "whole": [f"{outer}.10"],
       "names": {"*.gwtry.test": "whole", "web.gwtry.test": "web", "h2.gwtry.test": "web", "grpc.gwtry.test": "web"},
       "shared": [], "paths": {"shop.gwtry.test": ["/checkout/*"]}, "bump": False, "unopened": [], "listeners": [],
       "ports": [[8443, 8443, "tcp"]], "vpn": None, "vpn_auth": None, "resolvers": [], "inside": [], "both": []}
for word in changed:
    key, value = word.split("=", 1)
    if key == "age":
        doc["time"] -= int(value)
    else:
        doc[key] = json.loads(value)
with open(f"{where}/.rules", "w") as f:
    json.dump(doc, f)
os.replace(f"{where}/.rules", f"{where}/rules.json")
P
  sleep 1.5
}
# the harness writes the file anew all the time, and so does this while a check needs `enforce` to stay open
steady() { while sleep 15; do rules "$@"; done & keeping=$!; }
unsteady() { [[ -z $keeping ]] || { kill "$keeping"; wait "$keeping"; keeping=; } 2>/dev/null; }
state() { python3 -c 'import json,sys; d=json.load(open(sys.argv[1])); print(eval(sys.argv[2]))' "$work/out/state.json" "$1"; }
contact() { sleep 3; grep "\"dst\":\"$1\"" "$work/out/contacts.jsonl" | tail -n 1; }
noted() { sleep 3; grep -c "\"dst\":\"$1\",\"proto\":\"tcp\",\"port\":$2," "$work/out/contacts.jsonl"; }
fetch() { pod curl -sk -m 8 "$@"; }

# --- the containers
gw() { docker exec gwtry-gw "$@"; }
pod() { docker exec gwtry-pod "$@"; }
site() { docker exec gwtry-site "$@"; }
direct() { docker exec gwtry-direct "$@"; }
later() { local name=$1; shift; docker exec -d "gwtry-$name" "$@"; }
gateway_log() { docker logs gwtry-gw 2>&1; }
stop_gateway() { docker stop -t 5 gwtry-gw >/dev/null; }
clean() {
  unsteady
  docker rm -f gwtry-{gw,pod,site,other,direct} >/dev/null 2>&1
  docker network rm gwtry-inner gwtry-outer >/dev/null 2>&1
  docker image rm gwtry-gateway gwtry-tools >/dev/null 2>&1
  rm -rf "$work"
}
trap clean EXIT
docker build -q -t gwtry-gateway docker/gateway || exit 1
docker build -q -t gwtry-tools - <<D || exit 1
$(grep ^FROM docker/gateway/Dockerfile)
RUN apt-get update && apt-get install -y --no-install-recommends curl nmap bind9-dnsutils iproute2 iputils-ping \
  python3 python3-grpcio nghttp2-server dnsmasq-base
CMD ["sleep", "infinity"]
D
docker network create -d macvlan --internal --subnet $inner.0/24 gwtry-inner >/dev/null || exit 1
docker network create --subnet $outer.0/24 gwtry-outer >/dev/null || exit 1
tools() {
  docker run -d --init --name "gwtry-$1" --cap-add NET_ADMIN -v "$work/lab:/lab:ro" "${@:2}" gwtry-tools >/dev/null || exit 1
}
# without its limit on ICMP errors: a thousand closed UDP ports would take a second each
tools site --network gwtry-outer --ip $outer.10 --sysctl net.ipv4.icmp_ratemask=6160
tools other --network gwtry-outer --ip $outer.20
tools direct --network gwtry-outer --ip $outer.30
rules mode='"record"'
docker create --name gwtry-gw --network gwtry-outer --ip $outer.2 --dns $outer.10 --device /dev/net/tun \
  --cap-drop ALL --cap-add NET_ADMIN --cap-add NET_RAW --cap-add NET_BIND_SERVICE --cap-add SETUID --cap-add SETGID \
  --cap-add CHOWN --cap-add KILL --sysctl net.ipv4.ip_forward=1 --sysctl net.ipv4.conf.all.src_valid_mark=1 \
  --sysctl net.ipv4.icmp_ratemask=6160 -e GW_INNER=$inner.2 -e GW_POD=$inner.3 -e GW_UID="$(id -u)" -e GW_GID="$(id -g)" \
  -v "$work/in:/gw/in:ro" -v "$work/out:/gw/out" -v "$work/vpn:/gw/vpn:ro" \
  -v "$work/lab/squid.conf:/opt/gw/squid.conf:ro" gwtry-gateway >/dev/null || exit 1
docker network connect --ip $inner.2 gwtry-inner gwtry-gw || exit 1
# Docker's own resolver answers nothing from outside on an internal network: the pod asks the gateway itself
tools pod --network gwtry-inner --ip $inner.3 -v "$work/lab/resolv.conf:/etc/resolv.conf:ro"
pod ip route replace default via $inner.2
docker start gwtry-gw >/dev/null || exit 1

# --- the targets
for n in 11 12 13 14 15 16 17; do site ip addr add $outer.$n/32 dev lo; done
later site python3 /lab/site.py $outer.{10,11,12,13,16!}
later other python3 /lab/site.py $outer.20
later site nghttpd -d /lab --address=$outer.14 443 /lab/key.pem /lab/crt.pem
later site python3 /lab/grpc_site.py $outer.15
later site dnsmasq -k -C /dev/null --user=root --pid-file= --no-resolv --no-hosts --listen-address=$outer.10 --bind-interfaces \
  --address=/open.gwtry.test/$outer.11 --address=/web.gwtry.test/$outer.12 --address=/shop.gwtry.test/$outer.13 \
  --address=/pay.gwtry.test/$outer.12 --address=/h2.gwtry.test/$outer.14 --address=/grpc.gwtry.test/$outer.15 \
  --address=/many.gwtry.test/$outer.11 --address=/mtls.gwtry.test/$outer.16 --address=/stray.test/$outer.20 --address=/local.gwtry.test/169.254.169.254
sleep 1
rules mode='"record"' listeners='[1]'        # a new file: the names' server is up only now, and they are asked again
for _ in $(seq 60); do [[ $(state 'd["ready"]' 2>/dev/null) == True ]] && break; sleep 0.5; done

if [[ $(state 'd["ready"]') == True ]]; then ok "ready"; else bad "not ready"; gateway_log | tail -n 30; fi
if ! ((enforce)); then
section "record: refuses nothing, lists"
says "an allowed target answers curl" 'GET / ' fetch http://open.gwtry.test:8080/
says "and nmap -sS" '8080/tcp +open' pod nmap -n -Pn -sS -p 8080 $outer.11
says "another target answers too" 'GET / ' fetch http://$outer.20:8080/
says "and is listed" 'would refuse.*not in scope.*8080' contact $outer.20
says "a name not admitted passes" 'GET /x ' fetch --resolve x.test:443:$outer.12 https://x.test/x
rules mode='"record"' age=61
says "rules 61 s old close nothing" 'GET / ' fetch http://open.gwtry.test:8080/
fi

section "enforce"
rules; steady
says "an allowed target answers curl" 'GET / ' fetch http://open.gwtry.test:8080/
says "and nmap -sS" '8080/tcp +open' pod nmap -n -Pn -sS -p 8080 $outer.11
says "a name asked for the first time is open to its first packet" 'GET / ' fetch http://first.many.gwtry.test:8080/
says "another target is filtered, by the gateway's address" "8080/tcp +filtered.*admin-prohibited from $inner.2" \
  pod nmap -n -Pn -sS --reason -p 8080 $outer.20
says "and is listed" '"refused".*not in scope' contact $outer.20
says "curl toward it ends 7" '^7$' pod sh -c "curl -s -m 8 http://$outer.20:8080/; echo \$?"
says "so it does under a name the rules say nothing of" '^7$' pod sh -c "curl -s -m 8 http://stray.test:8081/; echo \$?"
says "and the contact bears that name" '"port":8081,"names":\["stray.test"\]' contact $outer.20
never "which opened nothing" fetch http://stray.test:8080/
never "refused once" fetch http://$outer.20:8082/
says "it is noted" '^1$' noted $outer.20 8082
never "and again" fetch http://$outer.20:8082/
says "it is noted again" '^2$' noted $outer.20 8082
says "the record is dated by the second, with nothing new in it" '^[0-3]$' \
  bash -c "echo \$((\$(date +%s) - \$(stat -c %Y '$work/out/contacts.jsonl')))"
never "the gateway's own ports take nothing from the pod" pod curl -s -m 3 http://$inner.2:3129/
says "a web name is read, its session spliced" 'issuer: CN=gwtry self-signed' fetch -v https://web.gwtry.test/
says "a name not admitted is reset" 'reset by peer' pod curl -sSk -m 8 --resolve x.test:443:$outer.12 https://x.test/
says "an excluded name is reset" 'reset by peer' pod curl -sSk -m 8 https://pay.gwtry.test/
says "a hello without a name is reset" 'reset by peer' pod curl -sSk -m 8 https://$outer.12/
says "a target's page is asked under Squid's own names too" 'GET /squid-internal-mgr/menu' \
  fetch -H 'Host: gateway' http://$outer.10/squid-internal-mgr/menu
says "a free path of a path-bound host passes" 'GET /cart ' fetch https://shop.gwtry.test/cart
says "a forbidden path is reset" 'reset by peer' pod curl -sSk -m 8 https://shop.gwtry.test/checkout/1
says "under another name too" 'reset by peer' \
  pod curl -sSk -m 8 --resolve web.gwtry.test:443:$outer.13 https://web.gwtry.test/checkout/1
says "and in the clear" 'reset by peer' pod curl -sS -m 8 http://shop.gwtry.test/checkout/1
later pod python3 -m http.server 8443
sleep 1
says "a booked port arrives in the pod" 'Directory listing' direct curl -s -m 5 http://$outer.2:8443/
never "an unbooked one does not" direct curl -s -m 3 http://$outer.2:8080/
id=$(fetch https://shop.gwtry.test/numbered | tr -d '\r' | sed -n 's/^X-Id: //p'); sleep 1
says "the number Squid sent with a request ($id) stands on its line" "\"id\":\"${id:-none}\".*\"path\":\"/numbered\"" \
  grep numbered "$work/out/web.log"
for file in state.json names.json contacts.jsonl web.log ca.pem; do
  says "$file is the operator's" "^$(id -u):$(id -g)\$" stat -c '%u:%g' "$work/out/$file"
done
unsteady
rules bump=true unopened='["mtls.gwtry.test"]'
says "under bump a host of the unopened list takes the pod's client certificate" 'GET / ' \
  fetch --cert /lab/crt.pem --key /lab/key.pem https://mtls.gwtry.test/
rules bump=true whole="[\"$outer.17\"]"
never "an admitted name opens no address the rules do not" fetch --resolve web.gwtry.test:443:$outer.20 https://web.gwtry.test/
never "nor in the clear" fetch -H 'Host: web.gwtry.test' http://$outer.20/
says "a target where nothing listens is reset, in TLS" 'reset by peer|unexpected eof' pod curl -sSk -m 8 https://$outer.17/
says "and in the clear" 'reset by peer|Empty reply' pod curl -sS -m 8 http://$outer.17/
rules bump=true unopened='["mtls.gwtry.test"]'
fetch -o /dev/null https://web.gwtry.test/; sleep 1
says "and any other host is opened" '"how":"bump".*"name":"web.gwtry.test"' tail -n 1 "$work/out/web.log"
rules
later pod curl -s -m 30 -o /tmp/slow http://open.gwtry.test:8080/slow
sleep 3
rules names='{"web.gwtry.test": "web"}' whole='[]'
never "a host that left the rules takes no new connection" fetch http://open.gwtry.test:8080/
sleep 12
says "and the download that was open goes on to its end" '^12$' pod stat -c %s /tmp/slow

section "the recorder"
rules bump=true; steady bump=true; sleep 2           # the recorder looks twice a second, the state is written each second
exchange() { python3 - "$work/out" "$1" <<'P'
import json, sys
out, path = sys.argv[1:]
rows = [r for r in map(json.loads, open(f"{out}/web.log")) if r["path"] == path]
print(open(f"{out}/web/{rows[-1]['id'].replace('-', '/')}", errors="replace", newline="").read().replace("\r", ""))
P
}
recorder() { gw pkill "$@" -f 'python3 -I /opt/gw/recorder.py'; }
says "the state says since when the history is whole" "'missed': 0" state 'd["history"]'
fetch -o /dev/null -H 'Cookie: sid=whole' https://web.gwtry.test/kept; sleep 1
says "an exchange is kept under the id of its line, the cookie whole" 'Cookie: sid=whole' exchange /kept
says "with the answer" '^HTTP/1.1 200 OK' exchange /kept
says "each a file of the operator's alone" "^600 $(id -u):$(id -g)\$" sh -c "stat -c '%a %u:%g' $work/out/web/*/* | sort -u"
says "a target is asked for gzip at most" '^Accept-Encoding: gzip.?$' \
  fetch -H 'Accept-Encoding: gzip, deflate, br, zstd' https://web.gwtry.test/
crawl() {
  pod curl -sk -m 30 -Z --parallel-max 40 -o /dev/null -w '%{http_code}\n' "https://web.gwtry.test/crawl?[1-$1]" 2>/dev/null |
    sort | uniq -c
}
echo "-- a crawl of 2000 requests, 40 at once"; time crawl 2000
recorder -KILL
says "the recorder killed, the web goes on" '^ *200 200$' crawl 200
sleep 3; fetch -o /dev/null https://web.gwtry.test/again; sleep 1
says "and the next recorder keeps what follows" '^HTTP/1.1 200 OK' exchange /again
recorder -STOP
says "the recorder hung, the web waits some five seconds and goes on" '^ *200 200$' crawl 200
sleep 12
says "and the state counts what has no contents" "'missed': [1-9]" state 'd["history"]'
echo "-- on the disk"; du -sh "$work/out/web"
unsteady; rules; sleep 2
says "the switch off, no history is kept" '^None$' state 'd["history"]'
never "and no recorder runs" recorder -0
rules age=61
never "rules 61 s old close everything new" fetch http://open.gwtry.test:8080/
says "and the state says so" 'rules older than a minute' state 'd["closed"]'

if ! ((enforce)); then
section "what the design could only infer"
rules; steady
echo "-- a hundred thousand names"
pod python3 /lab/names.py 100000 $inner.2; sleep 6; state 'd["names"], d["resolver"]'
echo "-- an address its name does not resolve to"
fetch -w '%{http_code}\n' -o /dev/null --resolve web.gwtry.test:443:$outer.14 https://web.gwtry.test/crt.pem
echo "-- HTTP/2 through a splice"
fetch --http2 -w 'HTTP/%{http_version} %{http_code}\n' -o /dev/null https://h2.gwtry.test/crt.pem
echo "-- gRPC through a splice"
pod python3 /lab/grpc_ask.py 2>&1 | tail -n 1
echo "-- a self-signed host, opened: what a pod that trusts the gateway's CA is told"
cp "$work/out/ca.pem" "$work/lab/ca.pem"; chmod a+r "$work/lab/ca.pem"
pod curl -sSv -m 8 --cacert /lab/ca.pem https://shop.gwtry.test/ 2>&1 | grep -E 'subject:|issuer:|^curl' | head -n 3
if ! ((short)); then
  for who in pod direct; do
    echo "-- nmap from $who"
    $who nmap -n -Pn -sS -sU -O --top-ports 1000 $outer.10 | grep -vE '^(Starting|OS detection)'
    echo "   connections the gateway tracks: $(gw conntrack -C)"
  done
  echo "-- a name left alone for eleven minutes"
  fetch -o /dev/null http://second.many.gwtry.test:8080/; sleep 660
  says "a name resolved once stays open past 600 s" 'GET / ' \
    fetch --resolve second.many.gwtry.test:8080:$outer.11 http://second.many.gwtry.test:8080/
fi
fi

section "the gateway stopped"
unsteady; stop_gateway
never "nothing leaves" fetch http://$outer.10:8080/
never "nor to an address no rule names" fetch http://$outer.20:8080/
exit $failed
