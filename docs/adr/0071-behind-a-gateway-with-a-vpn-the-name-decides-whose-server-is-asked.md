---
status: accepted
---

# Behind a gateway with a VPN the name decides whose server is asked

A VPN brings the DNS server of the client's inside. It knows the names of the inside and often refuses all others, so a
combined test cannot send it every question: the client's public hosts, the package mirrors and GitHub would not resolve. The
public resolvers know those and none of the inside, and what they are asked describes the client to them.

## Decision

**A name is asked outside unless its domain is known to be the client's inside.** Cloudflare and Google come first, and the
client's server after them, where they say "no such name", refuse, fail or stay silent. That an inside name nobody knows yet
reaches them is accepted.

**A name of the inside goes to the client's server alone.** It is one under a known domain, one under a suffix that no public
name has, a name of one label or the reverse of a private address. A domain is known when the scope gives it as `ad_domain`,
when a directory record or a host's `domain` fact names it, and, with `scope.names` set to `internal` by hand, when it is a name
or a wildcard of the scope. Unset or `public`, that setting changes nothing about DNS.

**A known domain that is itself a registered one is asked at the client's server first, and outside after its "no such
name".** Many companies named their Windows domain like their site, and an inside zone seldom lists the public hosts. A name
the client's own server does not have is no machine of theirs, so asking for it outside tells nothing of the inside. A refusal,
a failure and silence are no such word. Of two rules the narrower one holds, so `corp.acme.com` stays inside under `acme.com`.

**One place decides, and it is told the domains.** The harness writes them into the gateway's rules. The gateway reads the name of
each question and puts it to one of two resolvers, one with the public servers and one with the VPN's. Neither resolver's
configuration names a domain, and the gateway keeps no proof of its own.

**The public servers' silence is no "no such name".** Where they gave no answer and the client's server has no such name, the pod
gets none: the word is final for a tool, and a name that is slow to be found would be lost.

## Considered options

- The client's server first for every name, or for those of the scope: every public question is told to the client's network
  and waits for a refusal there.
- A host at a private address as proof of its name or of the domain over it: a split zone answers privately for names the
  world has, and the gain is the time until the domain is found.
- Known domains kept from the scans that ask third parties under `scope.names: public` too: with a Windows domain named like the
  site it would end the outside half of a combined test.
- The inside's domains in the public resolver's configuration: a second place that decides, and each found domain would
  empty its cache.
- One resolver with both servers, asked in order: "no such name" never moves on to the second, and with one server left a
  refusal becomes silence.
- A repeated question joined to the one at work: a table of questions for a gain nobody sees.

## Consequences

A name that exists outside and inside, under a domain that is not known, is tested at its public address where the public
resolvers answer for it. A name search puts each missing guess to the client's server as well, at the same rate. A lookup that
neither server answers takes three seconds. A target can move names to the client's server by the domain it announces, and none
away from it.

`docs/security.md` S7 states the property and its limits, `docs/architecture/pods.md` how the gateway answers.
