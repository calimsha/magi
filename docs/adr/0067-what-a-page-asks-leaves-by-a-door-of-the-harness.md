---
status: accepted
---

# What a page asks leaves by a door of the harness

An application built in the browser names its requests nowhere: its scripts join them of values they only have when they run.
The plain crawl then lists its start page and little else, and the probe and the comparison of accounts have nothing to send. To
list such an application its pages have to run, and what they offer has to be pressed. A press on Delete deletes.

## Decision

**The harness loads the pages itself**, in the pod's own Chromium, by a program it hands to the pod
(`exec/programs/loads_pages.py`).

**The browser has one way out, and the program writes what goes through it.** Every connection of the browser goes to a proxy on
loopback that is part of the program. It opens the TLS, reads the request and decides it: a read goes, to a host the scope admits,
and anything else is listed and answered with an empty success. Nothing depends on what in the browser asked.

**So everything may be pressed.** No list of dangerous words decides, and what a press would send is the line the table lacked.

**The other hosts are the scope check's to say**, at each start. The session goes to the origin whose pages are loaded.

**The pod is the sandbox.** The browser runs as root without its own.

## Considered options

- katana's `-headless` and `-hybrid`: ten lines, but the first deleted an order, paid for one and sent an invitation on a test
  application, and the second presses links that hold a script. Neither keeps to one host or counts its requests.
- Chromium's own interception of requests, over its debugging protocol: no TLS to open. On Chromium 156 a worker thread's `POST`
  and its WebSocket went past it to the server, since each new worker and window has to be found and held before it asks.
- `mitmproxy` between the pod and a crawler: a second tool to pin, and what the crawler presses changes with its releases.
- The gateway's web history: it holds no query and no body unless it keeps everything, and there is none without a gateway.
- A browser in a container of its own: a page that breaks out would find no file of the engagement. It costs a leg of the gateway
  and the session file handed over, for a flaw of the browser alone.

## Consequences

A server sees the harness's TLS and HTTP/1.1 under a browser's name, not the browser's own. A page is told that its change was made:
it may draw what follows, and nothing of it is true. A `GET` that changes something is sent. A step that needs a change to have
gone through is not reached.

`docs/architecture/scope.md` tells what the listing sends.
