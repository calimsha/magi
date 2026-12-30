# One line a domain of what was answered of it, read by the parser `tenant-answers` and by the run's table. Each request speaks
# for itself: the id is the discovery document's, the sign-in the realm's. A domain has no tenant where the document's error
# says so, never by a status, and whatever the realm says: of a sub-domain with no tenant of its own that is its parent's.
# $dns: the lines dnsx printed; $own: the names the tenant may have, each with its domain and the part it is of; $log: dnsx's own,
# whose warning alone tells that a name with no line is one nobody answered for.
. as $x | INDEX($dns[]; .host) as $at
| [$own / "\n" | .[] / "\t" | select(.[0] == $x.domain)] as $names
| def part($of; has): [$names[] | select(.[1] == $of)[2] | select($at[.] | has)];
{Managed: "managed", Federated: "federated"}[.realm.NameSpaceType // ""] as $sign
| (.openid.issuer // "" | [capture("^https://[^/]+/(?<id>[0-9a-f]{8}(-[0-9a-f]{4}){3}-[0-9a-f]{12})/").id][0]) as $id
| (if .openid.error == "invalid_tenant" then "no tenant" elif $id or $sign then "tenant" elif .asked then "no answer" else "not asked" end) as $state
| ("autodiscover." + .domain) as $auto
| {
    "tenant-of": .domain, state: $state, id: $id, sign_in: $sign, auth_url: .realm.AuthURL,
    cloud: .openid.cloud_instance_name, region: .openid.tenant_region_scope,
    name: part("name"; true), sharepoint: part("sharepoint"; .a), mail: part("mail"; any(.mx[]?; . != "")),
    autodiscover: ($at[$auto] | .cname[0]? // (select(.a) | $auto) // null),
    answered: (if $state | . == "tenant" or . == "no tenant" then "microsoft" else "" end),
    unanswered: ([
      (if $state == "no tenant" or ($id and $sign) then empty else "microsoft" + (
        if .why != "" then " (\(.why))" elif $state != "tenant" then "" elif $id then " (sign-in not told)" else " (id not told)" end) end),
      (if $state == "tenant" and ($log | contains("failed to resolve"))
          and any($auto, ("selector1._domainkey.", "selector2._domainkey.") + $x.domain, $names[][2]; $at[.] == null) then "resolvers" else empty end)
    ] | join(","))
  }
