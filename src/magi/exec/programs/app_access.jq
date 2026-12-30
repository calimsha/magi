# What each account and nobody got of the requests another account's pages listed (`app-access`): the lines of `access.tsv`.
# Run with `curl … | tr -s '\0\t\r ' ' ' | jq -rRn --rawfile order ORDER -f THIS`: the replies come through the pipe and are
# written nowhere, any run of blanks as one space.
#
# The input is each reply's body, then a line of its own that opens with the mark the first line of ORDER holds, which no
# target is sent: the mark, the class, a number, who asked (0: nobody), the status, the length and curl's exit code, a space
# between two. The classes: `gone`, the path that does not exist on the origin of that number; `own`, request N as its owner, the second
# time after every first; `asked`, request N as another, nobody first; `check`, a page nobody reads, asked by an account
# along the way and once at its end. ORDER then has a line for each request and asker: the request's number, its origin's,
# the owner's, the asker's, why it was not sent ("" for one that was), host, origin, method, path, query, place, owner, asker.
#
# A body is cut into pieces at each tag, line end and comma. A request's record is the pieces that both readings of its owner
# hold and the owner's reply to the path that does not exist does not: what changes at each reading and what every page
# shows are none of it. An asker's reply that holds the whole record, whatever its status, is `anybody's` where nobody's
# does too, else `owner's`; else it is `refused` with another status than the owner's, or where it holds nothing but what
# that asker gets for the path that does not exist; else it `differs`, which is not judged.
#
# A request with no owner stands below a path that refused its asker: `below a refusal` where the asker gets a page and
# nobody gets none, `anybody's` where nobody gets one too, else `refused`.
#
# A `check` without a whole reply of status 200 ends its account's session at the last one that had it: what the account asked
# after that says nothing of what it may read, but for a record it got. An account no check answered had none.

# a text that stood after a `<`: whether it opens as a tag does
def is_tag: .[:1] | (. >= "A" and . <= "z") or . == "/" or . == "!" or . == "?";
def pieces:
  join("\n") | split("<")
  | (.[0] // "", (.[1:][] | . as $text | split(">")
                  | if length < 2 or ($text | is_tag | not) then $text elif length == 2 then .[1] else .[1:] | join(">") end))
  | split(",")[] | split("\n")[] | ltrimstr(" ") | rtrimstr(" ") | select(. != "");

def answered: .exit == "0" and .status != "000";
def unread: if .exit == "63" then "not probed: over the bound" else "not probed: no reply" end;
def within($held): all(keys_unsorted[]; $held[.]);

($order | split("\n") | map(select(. != ""))) as $lines
| ($lines[0] // "") as $mark
| [$lines[1:][] | split("\t")] as $asked
| (reduce $asked[] as $line ({}; .[$line[0]] = {at: $line[1], owner: $line[2]})) as $of

# each reply, read one at a time: its last line, and the pieces of the lines before it
| def reply: [label $whole | inputs | if startswith($mark + " ") then ., break $whole else . end];
  def replies: reply | select(length > 0) | ., replies;
  def read:
    (.[-1] | split(" ")) as $said | select($said | length == 7)
    | {class: $said[1], n: $said[2], who: $said[3], status: $said[4], length: $said[5], exit: $said[6]}
      + {held: (reduce (.[:-1] | pieces) as $piece ({}; .[$piece] = true))};

  # what the owner's two readings say: the record, or why there is none to look for
  def owned($a; $b; $gone):
    {status: $b.status, length: $b.length,
     record: (reduce ($a.held | keys_unsorted[]) as $piece ({}; if $b.held[$piece] and ($gone.held[$piece] | not) then .[$piece] = true else . end))}
    | .why = (if [$a, $b] | all(answered) | not then [$a, $b] | map(select(answered | not))[0] | unread
              elif $a.status != $b.status or ($b.status | startswith("2") | not) or ($gone.status == $b.status and .record == {})
              then "not probed: owner refused" else null end);

  def nothing($r; $gone): $gone.status == $r.status and ($r.held | within($gone.held));

  def judged($r; $own; $gone; $public):
    if $own == null then
      if $r | answered | not then $r | unread
      elif $r.status == "429" then "blocked"
      elif ($r.status | startswith("2") | not) or nothing($r; $gone) then "refused"
      elif $r.who == "0" or $public then "anybody's"
      else "below a refusal" end
    elif $own.why then $own.why
    elif $r | answered | not then $r | unread
    elif $own.record != {} and ($own.record | within($r.held)) then if $r.who == "0" or $public then "anybody's" else "owner's" end
    elif $r.status == "429" then "blocked"
    elif $r.status != $own.status or nothing($r; $gone) then "refused"
    else "differs" end;

  (reduce (replies | read) as $r ({seq: 0, gone: {}, first: {}, own: {}, got: {}, checks: {}};
    .seq += 1 | .seq as $seq
    | if $r.class == "gone" then .gone["\($r.n) \($r.who)"] = $r
      elif $r.class == "check" then .checks[$r.who] += [{seq: $seq, status: $r.status, held: ($r.status == "200" and ($r | answered))}]
      elif $r.class == "own" and .first[$r.n] == null then .first[$r.n] = $r + {seq: $seq}
      elif $r.class == "own" then
        .own[$r.n] = owned(.first[$r.n]; $r; .gone["\($of[$r.n].at) \($r.who)"]) + {seq: $seq} | .first[$r.n] = {}
      else
        judged($r; .own[$r.n]; .gone["\($of[$r.n].at) \($r.who)"]; .got["\($r.n) 0"].state == "anybody's") as $state
        | .got["\($r.n) \($r.who)"] = {state: $state, seq: $seq, status: $r.status, length: $r.length}
      end)) as $all

# where each account's session ended, and the word for what it asked after that
| ($all.checks | map_values(
    (map(.held) | index(false)) as $failed
    | if $failed == null then {after: $all.seq}
      else {after: (.[:$failed] | .[-1].seq // 0),
            state: (if .[$failed].status | . == "403" or . == "429" then "blocked" else "logged out" end)} end)) as $ended
| def ended($who; $seq):
    select($who != "0" and $who != "") | $ended[$who] // {after: 0, state: "logged out"} | select($seq > .after) | .state;

  "host\torigin\tmethod\tpath\tquery\tplace\towner\tasker\tstate\towner_status\towner_length\tstatus\tlength",
  ( $asked[] | . as [$n, $at, $owner, $asker, $why]
    | $all.own[$n] as $own | $all.got["\($n) \($asker)"] as $got
    | .[5:] + (if $why != "" then ["not probed: \($why)", $own.status // "", $own.length // "", "", ""]
               elif $got == null then ["not probed: no reply", $own.status // "", $own.length // "", "", ""]
               else [first(ended($owner; $own.seq), ($got.state | select(. == "owner's" or . == "below a refusal")), ended($asker; $got.seq), $got.state),
                     $own.status // "", $own.length // "", $got.status, $got.length] end)
    | join("\t") )
