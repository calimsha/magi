# What the inputs of a web port answered to each value (`app-react`, `app-react-as`): the lines of `reactions.tsv`.
# Run with `jq -rRn --rawfile order ORDER -f THIS REPLIES`. ORDER has a line an input: its number, host, origin, method,
# path (with `#` and the name of a GraphQL operation), parameter names, why it was not sent ("" for one that was) and how it was seen. REPLIES has a line a request, in
# the order sent: the input's number, the class, the parameter's place from 1 (0 for none), the status, the length, the
# time, curl's exit code and the length of the value sent (0 for none).
#
# An input that was sent has a line of its own (class `base`, state `read`: its first reply under `base_status` and
# `base_length`, its second beside it) and one for each value sent. A value `differs` when its status is none of the two
# the input answered as it stands, its length lies outside theirs or its time is three times theirs, and it differs so from
# the reply to another value of the parameter too, where one was sent; else it is `same`. Where every value is answered
# alike and with a server error, which the input as it stands is not, the first of them `differs`: one line says that the
# parameter breaks the page. An input that gives a server error as it stands says nothing by one.
# The value `mixed` is `echoed` when the reply gives it back as sent, markup and quotes whole: two other values of the
# parameter with the same status show how much a reply grows with its value, and `mixed` grows it by exactly that.

def refused: . == "403" or . == "429";

[inputs | split("\t") | select(length == 8)
 | {n: .[0], class: .[1], at: (.[2] | tonumber), status: .[3], length: .[4], time: .[5], size: (.[7] | tonumber)}]
| to_entries | map(.value + {seq: .key})
| . as $replies
| (reduce .[] as $r ({}; if $r.class != "canary" then .[$r.n] += [$r] else . end)) as $of
| ($of | map_values(map(select(.class == "base")))) as $base

# where the target stopped answering, and the word for every line after it: the tenth refusal in a row of inputs that
# were not refused as they stand, or the first repeat of the input that answered 200 (class `canary`) that does not
| ([first(foreach $replies[] as $r (0;
        if ($r.status | refused) and all($base[$r.n][]?; .status != $r.status) then . + 1 else 0 end;
        select(. == 10) | {seq: $r.seq, state: "blocked"})),
    first($replies[] | select(.class == "canary" and .status != "200")
      | {seq, state: (if .status | refused then "blocked" else "logged out" end)})]
   | min_by(.seq)) as $end

| def state($r; own): if $end != null and $r.seq > $end.seq then $end.state else own end;
  def differs($r; $b):
    if all($b[]; .status != $r.status) then true
    elif $r.status == "000" then false
    else ($r.length | tonumber) as $length | ($b | map(.length | tonumber)) as $lengths
      | $length < ($lengths | min) or $length > ($lengths | max)
        or ($r.time | tonumber) >= 3 * ($b | map(.time | tonumber) | max)
    end;

  def reacts($r; $b):
    [$of[$r.n][] | select(.at == $r.at and .class != $r.class)] as $others
    | differs($r; $b) and ($others == [] or any($others[]; . as $o | differs($r; [$o]))
        or ($r.status >= "500" and all($b[]; .status < "500") and all($others[]; .seq > $r.seq)));

  def echoed($r):
    $r.class == "mixed" and $r.status != "000"
    and ([$of[$r.n][] | select(.at == $r.at and .status == $r.status and .class != "mixed") | {size, length: (.length | tonumber)}]
         | any(.[] as $a | .[] as $b | select($b.size > $a.size) | [$a, ($b.length - $a.length) / ($b.size - $a.size)];
               .[0] as $a | .[1] as $times
               | $times >= 1 and $times == ($times | floor)
                 and ($r.length | tonumber) - $a.length == $times * ($r.size - $a.size)));

  "host\torigin\tmethod\tpath\tparam\tclass\tstate\tbase_status\tbase_length\tstatus\tlength\ttime\tseen",
  ( $order | split("\n")[] | select(. != "") | split("\t") as [$n, $host, $origin, $method, $path, $params, $skip, $seen]
    | [$host, $origin, $method, $path] as $input
    | ["", ($params | split(",")[] | select(. != ""))] as $names
    | ($base[$n] // []) as $b
    | if $skip != "" then $input + ["", "", "not probed: \($skip)", "", "", "", "", ""]
      elif $b == [] then $input + ["", "", "not probed: no reply", "", "", "", "", ""]
      else $of[$n][]
        | select(.class != "base" or .seq == $b[-1].seq)
        | . as $r
        | $input + [$names[.at] // "", .class,
                    state($r; if .class == "base" then "read" elif echoed($r) then "echoed" elif reacts($r; $b) then "differs" else "same" end),
                    $b[0].status, $b[0].length, .status, .length, .time]
      end
    | . + [$seen] | join("\t") )
