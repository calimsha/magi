# What a crawl's replies and scripts name: the inputs of a web port (`app-inputs`, `app-inputs-as`) and the requests a
# host's scripts build (those and `ext-js`). Every value comes from the target: none is written with a byte that ends a
# line or a field. The passes, `--arg pass <name>`:
#
# `starts` (`jq -rn`, over httpx's lines): where the crawl of each endpoint starts, an address a line, each once: the one
# the redirects httpx followed ended on, without its userinfo and fragment, else the one httpx was given. An address on an
# origin that is none of those the lines were given is no start: the run's input is what the scope check passed, and what
# a target's redirect names adds nothing to it.
#
# `bytes` (`jq -rn`, over nothing): the most bytes katana is to keep of a reply, its `-mrs`.
#
# `kept` (`jq -rn`, over katana's lines): the replies a later step reads as a file, one a line: the directory it goes to,
# its name there, its status, its URL and its body in base64. A script is `scripts/<host>[_<port>]/<n>.js`; a reply that
# may be an API description is `described/c<n>`, its body `-` where katana cut it: a part of one is not read for a whole.
# A script katana cut is read as far as it goes, and has a line more, `cut/<host>[_<port>]/<n>`, its body `-`.
#
# `table` (`jq -rn --rawfile live LIVE --rawfile scripts INDEX`, over every tool's file): the lines of `inputs.tsv`.
# LIVE holds the origins that answered, a line each, INDEX the name, status and URL of each script kept. Every object of
# every file is one input or more, told by its fields: ffuf's results (`results`), a line of katana (`request`, the forms
# in `response.forms`), a request or a string of a script as jsluice lists it (`queryParams`), what a page asked in a browser
# (`loaded`, of `loads_pages.py`), a socket of a script or of a page (`socket`),
# curl's reply to its handshake (`response_code`) and httpx's reply to the path that does not exist (`url`, `status_code`).
#
# Columns: host, origin, method, path, query, params, data, seen, from, status, length, state (`src/magi/engagement/endpoints.py`).
# A name says where its parameter stands where that is not the path, the query or the body: `cookie:<name>`, on a line of its
# own of the first page that set the cookie, and `header:<name>`, on the line of the request a script sends the header with. A
# `:` of any other name is `%3A`. No value of either is written.
# `state` is `listed`, on the line of a cookie whose value reads as a signed token `token` and as an object a program built
# `object`, on the line of a form that holds a file field `upload`, of one that holds a password field `login`, of a
# socket `socket`, and on the line of a script katana cut why what it asks for is listed in part.
# `query` and the names of `params` are as a URL spells them (a form's field name and a script's through `@uri`, a `,` of a
# name as `%2C`). A brace in `path` is a parameter's, `{name=value}`: one a tool listed is percent-encoded. One line for each
# origin, method, path as sent and set of names less the path's and the headers': the first seen, one with a status before one
# without, with the first path that names a parameter, every header and way it was seen, and the first query, body and place
# any of them had.
#
# `scripts` (`jq -rn --rawfile scripts INDEX`, over the lines of `jsluice urls` and of `loads_pages.py`): what the scripts of INDEX ask for, a line
# for each host whose script it is, host it goes to, method, path and set of parameter names. Both hosts are names alone, at
# any port and on either scheme; a text no origin can be read from is none.
#
# `schemas` (`jq -Rrn --rawfile live LIVE --rawfile kept INDEX --arg by METHOD`, over the lines of `inputs.tsv`): a `curl`
# config that asks each GraphQL endpoint for its schema once, by a GET whose URL holds the question or by a POST whose body
# `question` is, less those a URL of INDEX names: the usual paths on each origin of LIVE, then the first twenty other lines
# of these origins whose path ends as one does or whose parameters are GraphQL's.
#
# `question` (`jq -rn`, over nothing): the body of that POST, a fixed query that reads the schema.
#
# `spells` (`jq -rn`, over nothing): the regular expression by which `grep -E` finds the WebSocket addresses of a script.
#
# `sockets` (`jq -Rrn --rawfile live LIVE --rawfile scripts INDEX`, over what `grep -ro` found of WebSocket addresses in the
# scripts of INDEX, `./<name>:<text>` a line, and the lines of `loads_pages.py`): each whole address on an origin that answered, as `http(s)`, once: `socket`,
# and `from`, the script that holds it. One a script joins of parts is none.
#
# `cut` (`jq -Rrn`, over `cut/index.tsv`): the requests for the scripts katana cut, in the columns of `scripts`, then `state`:
# a line for each host, path and set of parameter names, as there, so one path on two ports of a host is one line.
#
# `counts` (`jq -Rrn --rawfile scripts INDEX --rawfile stopped DIRS`, over the lines of `scripts` as `LC_ALL=C sort -u`
# orders them): a JSON object for each host of INDEX: how many methods and paths of its own name its scripts ask for
# (`endpoints`), how many of them with a parameter (`requests`), how many other hosts they name (`hosts`) and the first of
# those (`named`). `cut`: one of its directories, a line each of DIRS, was not read whole, and it counts what was read.
#
# `placed` (`jq -Rrn --rawfile index INDEX`, over trufflehog's results): each as it is, with the `url` its file was served at
# where INDEX, katana's `responses/index.txt` (`<file> <url> (<status>)`, a line each), says it.
#
# `secrets` (`jq -Rrn --rawfile found RESULTS --rawfile scripts INDEX`, over the lines of `jsluice secrets`): each without its
# value, less those whose value a result of trufflehog in RESULTS holds for the same host: one secret is one record of its
# host. It gains the `url` its script was served at, unless that holds a text of the secret, as it is or percent-encoded.

# the bytes katana keeps of a reply: a body as long may be cut
def crawled_bytes: 10485760;
# the state of a line of a table: any, that of a form with a password field, with a file field, that of a WebSocket, and that
# of a script as long
def listed: "listed";
def login: "login";
def upload: "upload";
def socket: "socket";
# what a cookie's value opens with, as it is or percent-encoded, or as base64: an object of PHP, Java, .NET, Python or Ruby
def built: "^\"?((a|O|C|s)(:|%3A)[0-9]+(:|%3A)|Tzo|YTo|rO0AB|aced0005|AAEAAAD|gA[JNS]|BAh)";
# a token its server signed: a JWT, the signed cookies of Express, of Flask and Django, and of Rails
def signed: "^\"?(eyJ[\\w-]+\\.[\\w-]*\\.|s(:|%3A).+\\.)|^\"?[\\w-]+([.:]|%3A)[\\w-]{4,8}([.:]|%3A)[\\w-]{27,}\"?$|--[0-9a-f]{40,64}$";
# the name of a header or a cookie; and of the headers that carry a request or sign it, which are no input
def token: "^[!#$%&'*+.^_`|~0-9A-Za-z-]{1,64}$";
def carries: "^(host|connection|upgrade|te|trailer|expect|keep-alive|transfer-encoding|user-agent|origin|referer|range|pragma|cache-control|x-requested-with|x-(http-)?method(-override)?|(content|accept|access-control|sec|proxy|if)(-.*)?)$|auth|token|cookie|csrf|xsrf|key|secret|passw|session|sign|nonce|jwt|hmac";
def in_part: "read in part: a script cut at the byte limit";
# a WebSocket address as a script spells it whole, up to the quote that ends it: jsluice lists none
def socket_spelled: "wss?://[^\"'`<>\\ ]+|new +WebSocket\\( *[\"'`]/[^\"'`<>\\ ]*";
# where a GraphQL endpoint usually stands, how the path of another ends, and the question that reads its schema
def graphql_paths: "/graphql", "/api/graphql", "/v1/graphql", "/graphql/v1", "/query";
def graphql_path: "/(graphql|gql)(/v[0-9]+)?/?$";
def schema_query: "query IntrospectionQuery{__schema{queryType{name}mutationType{name}types{kind name fields(includeDeprecated:true){name args{name type{...T}}type{...T}}inputFields{name type{...T}defaultValue}enumValues{name}}}}fragment T on __Type{kind name ofType{kind name ofType{kind name ofType{kind name ofType{kind name}}}}}";
# what jsluice writes where a script joins an expression into a URL (`-P`)
def expression: "MAGIEXPR";
# the other hosts `counts` names of a host
def named_max: 20;

# all that is not printable ASCII percent-encoded: no URL holds it
def enc: if test("[^\\x21-\\x7E]") then gsub("(?<c>[^\\x21-\\x7E])"; .c | @uri) else . end;

# the parts of an absolute http(s) URL whose host is a plain name or address; nothing for any other value
def url:
  tostring
  | capture("^(?<scheme>https?)://(?<authority>[^/?#]*)(?<path>[^?#]*)(\\?(?<query>[^#]*))?"; "i")
  | (.scheme | ascii_downcase) as $scheme
  | (.authority | sub("^.*@"; "")
     | capture("^(?<host>[A-Za-z0-9_][A-Za-z0-9._-]*|\\[[0-9A-Fa-f:.]+\\])(:(?<port>[0-9]*))?$")) as $at
  | ($at.host | ascii_downcase) as $host
  | ($at.port // "" | if . == {http: "80", https: "443"}[$scheme] then "" else . end) as $port
  | {host: ($host | ltrimstr("[") | rtrimstr("]")), port: $port,
     origin: "\($scheme)://\($host)\(if $port == "" then "" else ":\($port)" end)",
     path: (.path | if . == "" then "/" else enc | gsub("\\{"; "%7B") | gsub("\\}"; "%7D") end), query: (.query // "" | enc)};

# the names of a page's own host: the crawl stays on it, so an endpoint on another than the page that named it is dropped
def stays($q): select(.host == (($q.source | url | .host) // .host));

# ---------------------------------------------------------------------------------------------------- pass `starts`

def starts:
  [inputs] as $replies
  | (reduce ($replies[].url | url) as $given ({}; .[$given.origin] = true)) as $answered
  | [$replies[] | first(((.final_url // empty), .url) | url | select($answered[.origin]))
     | .origin + (if .path == "/" and .query == "" then "" else .path end) + if .query == "" then "" else "?" + .query end]
  | unique[];

# ---------------------------------------------------------------------------------------------------- pass `kept`

def content_type: [.headers | objects | to_entries[] | select(.key | ascii_downcase == "content-type") | .value | tostring]
  | .[0] // "" | ascii_downcase;

# a reply to the URL `$u`: whether it is a script, and whether katana may have cut it
def leaf($u): $u.path | split("/")[-1] | ascii_downcase;
def is_script($u): (.body | type == "string") and ((content_type | contains("javascript")) or (leaf($u) | test("\\.m?js$")));
def is_cut: .body | utf8bytelength >= crawled_bytes;

def kept:
  .request as $q | .response as $p
  | select($p.body | type == "string")
  | ($q.endpoint | url | stays($q)) as $u
  | ($u.origin + $u.path + if $u.query == "" then "" else "?" + $u.query end) as $url
  | if $p | is_script($u) then
      {dir: "\($u.host)\(if $u.port == "" then "" else "_" + $u.port end)/"}
      | . + {to: "scripts", ext: ".js", body: ($p.body | @base64)}, (select($p | is_cut) | . + {to: "cut", ext: "", body: "-"})
    elif $p.status_code == 200 and (leaf($u) | test("^(swagger|openapi|api-docs)") and (test("\\.(html?|css)$") | not)) then
      {to: "described", dir: "c", ext: "", body: (if $p | is_cut then "-" else $p.body | @base64 end)}
    else empty end
  | . + {url: $url, status: $p.status_code};

# ---------------------------------------------------------------------------------------------------- pass `table`

def verb: (. // "" | tostring | ascii_upcase) | if test("^[A-Z]+$") then . else "GET" end;

def query_names: split("&") | map(select(. != "") | split("=")[0] | select(. != "") | gsub(","; "%2C") | gsub(":"; "%3A"));

def is_header: startswith("header:");

# the parameters a path names, and the path as it is sent
def named: [scan("\\{([A-Za-z0-9_.-]{1,64})=")[0]];
def sent: if contains("{") then gsub("\\{[A-Za-z0-9_.-]{1,64}=(?<v>[^{}/]*)\\}"; .v) else . end;

def entry($method; $names; $seen; $status; $length):
  {data: "", from: ""} + .
  + {method: ($method | verb), names: ($names | unique), seen: $seen,
     status: ($status // "" | tostring), length: ($length // -1 | if . < 0 then "" else tostring end)};

def discovered:
  .results[] | . as $r | .url | url | entry("GET"; .query | query_names; "discovery"; $r.status; $r.length);

# the names of a page's fields of type `$type`. katana gives a form's fields by name alone. The page is split, not matched whole:
# a target's page of open tags costs its length once
def attribute($name): [capture("[\\s\"'/]" + $name + "\\s*=\\s*(\"(?<a>[^\"]*)\"|'(?<b>[^']*)'|(?<c>[^\\s\"'>]+))"; "i") | .a // .b // .c][0] // "";
def fields($type): [(.body | strings | split("<")[]) | split(">")[0] // "" | select(.[:6] | test("^input[\\s/]"; "i"))
  | select(attribute("type") | ascii_downcase == $type) | attribute("name") | select(. != "")];

# the cookies a reply sets, by name and value. katana joins its `Set-Cookie` lines by `;` alone, and a server opens an
# attribute with a space
def cookies: .headers | objects | to_entries[] | select(.key | ascii_downcase == "set-cookie") | .value | strings
  | split(";") | to_entries[] | select(.key == 0 or (.value | startswith(" ") | not)) | .value
  | capture("^(?<name>[^=]+)=(?<value>.*)$")
  | select(.name | test(token) and (test("^(path|domain|expires|max-age|samesite|priority)$"; "i") | not));

# the endpoint the line names, the cookies its reply set, then the forms of the page it fetched
def crawled:
  .request as $q | .response as $p
  | ($q.endpoint | url) as $u
  | ( $u
      | stays($q)
      | entry($q.method; .query | query_names;
              if $q.tag == "js" or ($q.tag == "script" and $q.attribute != "src") then "script" else "link" end;
              $p.status_code; $p.content_length)
      | if $p | is_script($u) and is_cut then .state = in_part else . end
    ), (
      ($p | cookies) as $c
      | $u
      | stays($q)
      | entry($q.method; ["cookie:" + ($c.name | @uri)]; "cookie"; $p.status_code; $p.content_length)
      | if $c.value | test(built) then .state = "object" elif $c.value | test(signed) then .state = "token" else . end
    ), (
      (if $p.forms then $p | [fields("file"), fields("password")] else [] end) as [$files, $secret]
      | $p.forms[]? as $f
      | ($f.action // "" | if . == "" then $q.endpoint else . end | url)
      | select(.host == $u.host)
      | .query = ""
      | entry($f.method; [$f.parameters[]? | @uri | select(. != "")]; "form"; null; null)
      | if any($f.parameters[]?; IN($files[])) then .state = upload
        elif any($f.parameters[]?; IN($secret[])) then .state = login else . end
    );

# a JSON object in ASCII, on one line
def ascii:
  def hex: [range(4) as $i | "0123456789abcdef"[(. / pow(16; 3 - $i) | floor) % 16:][:1]] | join("");
  tojson | [explode[] | if . >= 32 and . < 127 then [.] | implode
            elif . < 65536 then "\\u" + hex
            else (. - 65536) as $c | "\\u" + ((55296 + ($c / 1024 | floor)) | hex) + "\\u" + ((56320 + $c % 1024) | hex) end] | join("");

# the body a request is listed with: of each name a script gave it, and no value
def body_of($names; $json): if $json then $names | map({key: ., value: "1"}) | from_entries | ascii else $names | map(@uri + "=1") | join("&") end;

# what a page asked in a browser: sent, where it has a status. A host the run does not reach is named by the pass `counts` alone
def loaded:
  . as $l | select(.elsewhere | not) | ($l.page | url) as $page
  | .loaded | url | (if $l.state then {state: $l.state} else {} end) + {from: "\($page.origin)\($page.path)"} + .
  | .data = (if ($l.method | IN("GET", "HEAD")) or $l.form then "" else body_of($l.fields; $l.json) end)
  | entry($l.method; (.query | query_names) + ($l.fields | map(@uri)); "browser"; $l.status; $l.length);

def opened:
  . as $s | .socket // .url | url
  | {from: ($s.from // ""), state: socket} + .
  | entry("GET"; .query | query_names; "socket"; if $s.response_code == 0 then null else $s.response_code end; null);

def baseline:
  select(.failed != true) | . as $r | .url | url
  | entry("GET"; .query | query_names; "baseline"; $r.status_code; $r.content_length);

# what jsluice read of a script at one place: a call (a request, or a function given a URL) or a text the script only holds.
# Of its headers the names are read, and no value of anything: a script may hold a secret there. The method is the call's own, else the one
# its function is named for (`axios.post`)
def spelled:
  def names: map(tostring | gsub(expression; "1") | select(. != "")) | unique;
  {file: (.filename | tostring | split("/")[-2:] | join("/")), text: (.url | tostring), type: (.type | tostring),
   method: (.method // "" | if . != "" then . else null end), of: ((.type | tostring | capture("(^|\\.)(?<v>get|post|put|patch|delete)$"; "i") | .v) // null),
   headers: [.headers | objects | keys[] | select(test(token) and (contains(expression) or test(carries; "i") | not)) | "header:" + @uri],
   query: (.queryParams | names), fields: ((.bodyParams // []) | names), json: (.contentType // "" | ascii_downcase | contains("json"))};

# `text` as an absolute URL: as it stands, on its page's scheme, or on its page's origin where it opens with `/` or with an
# expression in the origin's place; nothing for any other text
def absolute($page):
  if test("^https?://"; "i") then .
  elif startswith("//") then ($page.origin | split("/")[0]) + .
  elif startswith("/") then $page.origin + .
  elif startswith(expression + "/") then $page.origin + ltrimstr(expression)
  else empty end;

# each expression in a path as the parameter its place names
def parameters: split(expression) as $part | reduce range(1; $part | length) as $n ($part[0]; . + "{p\($n)=1}" + $part[$n]);

# the lines of the scripts, from everything jsluice read of them, on whichever origin each names. Two of its objects are no
# line: a call it lists a second time, with no method, beside the one that has it; and a text that is a piece of the URL a
# call of the same script joins. A host an expression stands in is not known
def scripted($page):
  def call: .type != "stringLiteral";
  def place: "\(.type)\n\(.text)";
  group_by(.file)[]
  | ($page[.[0].file] // "" | url) as $page
  | (map(select(call) | .text) | join("\n")) as $joined
  | (reduce (.[] | select(.method)) as $s ({}; .[$s | place] = true)) as $told
  | .[] | . as $s
  | select(if call then .method != null or $told[place] == null else .text as $t | $joined | contains($t) | not end)
  | ($s.text | absolute($page) | url | select(.host | contains(expression | ascii_downcase) | not))
  | .path |= parameters
  | (.path | named) as $own
  | ($s.method // $s.of | verb) as $method
  | .query = ($s.query | map(@uri + "=1") | join("&"))
  | .from = $page.origin + $page.path + (if $page.query == "" then "" else "?" + $page.query end)
  | .data = (if $method == "GET" then "" else body_of($s.fields; $s.json) end)
  | entry($method; $own + (($s.query + $s.fields) | map(@uri)) + $s.headers; if $s | call then "script" else "string" end; null; null);

def table($live; $pages):
  [ inputs
    | if has("results") then discovered elif has("loaded") then loaded elif has("request") then crawled elif has("queryParams") then spelled
      elif has("socket") or has("response_code") then opened else baseline end ]
  | [ (.[] | select(has("origin"))), (map(select(has("origin") | not)) | scripted($pages) | select($live[.origin])) ]
  | to_entries
  | map(.value + {seq: .key})
  | map(select(.seen != "cookie"))
    + (map(select(.seen == "cookie")) | group_by([.origin, .names]) | map(.[0] + {state: (map(.state // empty)[0])}))
  | group_by([.origin, .method, (.path | sent), (.names - (.path | named) | map(select(is_header | not)))])
  | map(sort_by([.status == "", .seq])
        | def first_of(f): [.[] | f | select(. != "")][0] // "";
          (map(.names[] | select(is_header))) as $headers |
          .[0] + (map(select(.path | named != []))[0] // .[0] | {path, names})
          + {query: first_of(.query), data: first_of(.data), from: first_of(.from), seen: (map(.seen) | unique | join(",")),
             state: (map(.state // empty)[0] // listed)}
          | .names = (.names + $headers | unique))
  | "host\torigin\tmethod\tpath\tquery\tparams\tdata\tseen\tfrom\tstatus\tlength\tstate",
    (.[] | [.host, .origin, .method, .path, .query, (.names | join(",")), .data, .seen, .from, .status, .length, .state] | join("\t"));

# ---------------------------------------------------------------- passes `scripts`, `cut`, `counts`, `placed`, `secrets`

def asked($pages):
  [inputs] as $all
  | [ ($all | map(select(has("queryParams")) | spelled) | scripted($pages)), ($all[] | select(has("loaded")) | del(.elsewhere) | loaded)
    | [(.from | url | .host), .host, .method, .path, (.names | map(select(is_header | not)) | join(","))] | join("\t") ] | unique[];

def sockets($live; $pages):
  [ inputs | capture("^\\./(?<file>.*?\\.js):(new +WebSocket\\( *.)?(?<text>.*)$") // (fromjson? | objects | select(.socket) | {text: .socket, page: .from})
    | (.page // $pages[.file // ""] // "" | url) as $page
    | (.text | sub("^ws"; "http"; "i") | absolute($page) | url | select($live[.origin])) as $u
    | {socket: "\($u.origin)\($u.path)\(if $u.query == "" then "" else "?" + $u.query end)", from: "\($page.origin)\($page.path)"} ]
  | unique_by(.socket)[] | tojson;

def schemas($live; $kept; $by):
  [$live | keys[] + graphql_paths] as $usual
  | [ inputs | split("\t") | select(length == 12 and $live[.[1]])
      | select((.[3] | test(graphql_path; "i")) or (.[5] | split(",") | index("query") and (index("variables") or index("operationName"))))
      | .[1] + (.[3] | sent) ] as $found
  | [ (($usual + (reduce ($found - $usual)[] as $at ([]; if index($at) then . else . + [$at] end) | .[:20])) - $kept)[] ]
  | to_entries[]
  | "url = \(.value + (if $by == "GET" then "?query=" + (schema_query | @uri) else "" end) | @json)", "output = \"\($by)\(.key)\"";

def cut:
  [inputs | split("\t")[2] | url | [.host, .host, "GET", .path, (.query | query_names | unique | join(",")), in_part] | join("\t")]
  | unique[];

# the host of a directory of replies or scripts, `<host>[_<port>]`
def host_of_dir: sub("_[0-9]+$"; "");

def counts($pages; $stopped):
  reduce ($pages | to_entries[]) as $script ({};
    ($script.value | url | .host) as $host
    | .[$host] |= (. // {requests: 0, endpoints: 0, hosts: 0, named: []})
    | if $stopped[$script.key | split("/")[0]] then .[$host].cut = true else . end)
  | reduce (inputs | split("\t")) as [$host, $to, $method, $path, $names] ({of: ., at: [], asked: false};
      (.at != [$host, $to, $method, $path]) as $new
      | if $new and $to != $host and .at[:2] != [$host, $to] then
          .of[$host].hosts += 1 | if .of[$host].named | length < named_max then .of[$host].named += [$to] else . end
        else . end
      | if $new and $to == $host then .of[$host].endpoints += 1 else . end
      | .asked = (.asked and ($new | not))
      | if $to == $host and $names != "" and (.asked | not) then .of[$host].requests += 1 | .asked = true else . end
      | .at = [$host, $to, $method, $path])
  | .of | to_entries[] | {scripts_of: .key} + .value | tojson;

def lines_of($text): $text | split("\n")[] | select(. != "");

def placed($index):
  (reduce ($index | lines_of(.) | split(" ")) as $line ({}; .[$line[0]] = $line[1])) as $at
  | inputs
  | (fromjson | $at[.SourceMetadata.Data[].file] as $url | select($url) | . + {url: $url} | tojson) // .;

def secrets($found; $pages):
  (reduce ($found | lines_of(.) | fromjson? | objects) as $r ({};
     ([$r.SourceMetadata.Data[]? | .file? | strings][0] // "" | split("/")[-2] // "" | host_of_dir) as $host
     | reduce ($r.Raw | strings | select(. != "")) as $value (.; .[$host] += [$value]))) as $held
  | inputs | fromjson? | objects
  | (.filename | tostring | split("/")[-2] // "" | host_of_dir) as $host
  | [.data | .. | strings] as $texts
  | select(any($held[$host][]?; . as $value | any($texts[]; contains($value))) | not)
  | ($pages[.filename | tostring | split("/")[-2:] | join("/")] // "") as $url
  | del(.data, .context)
  | if $url == "" or any($texts[] | select(. != "") | ., @uri; . as $text | $url | contains($text)) then . else .url = $url end
  | tojson;

def pages: $ARGS.named.scripts | split("\n") | map(split("\t") | select(length == 3) | {key: .[0], value: .[2]}) | from_entries;

def live: $ARGS.named.live | split("\n") | map({key: (url | .origin), value: true}) | from_entries;

$ARGS.named.pass as $pass
| if $pass == "kept" then
    foreach (inputs | kept) as $k (0; . + 1; "\($k.to)\t\($k.dir)\(.)\($k.ext)\t\($k.status)\t\($k.url)\t\($k.body)")
  elif $pass == "starts" then starts
  elif $pass == "bytes" then crawled_bytes
  elif $pass == "spells" then socket_spelled
  elif $pass == "question" then {query: schema_query} | tojson
  elif $pass == "schemas" then
    schemas(live; $ARGS.named.kept | split("\n") | map(split("\t")[2] // empty | split("?")[0]); $ARGS.named.by)
  elif $pass == "scripts" then asked(pages)
  elif $pass == "sockets" then sockets(live; pages)
  elif $pass == "cut" then cut
  elif $pass == "counts" then counts(pages; reduce lines_of($ARGS.named.stopped) as $dir ({}; .[$dir] = true))
  elif $pass == "secrets" then secrets($ARGS.named.found; pages)
  elif $pass == "placed" then placed($ARGS.named.index)
  else table(live; pages) end
