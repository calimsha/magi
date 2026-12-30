# The records of the first look that stand for a name. $kept: the names `dnsx -wd` printed, the only word on one with an IPv4
# address. $any: the IPv6 addresses a made-up name of the seed got; one without an IPv4 address needs another than these
INDEX($kept / "\n" | .[]; .) as $names | ($any / "\n") as $wild
| inputs | select(if .a then $names[.host] else (.aaaa // []) - $wild != [] end)
