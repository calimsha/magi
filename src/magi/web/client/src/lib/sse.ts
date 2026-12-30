// Every server-sent stream has to be opened here, so that all are closed when the page is left. A browser allows few
// connections to an origin, and a page kept in its back-forward cache would hold them and stall the next page. A page
// brought back from that cache reloads.

const open = new Set<EventSource>()

export function eventSource(url: string): EventSource {
  for (const es of open) if (es.readyState === EventSource.CLOSED) open.delete(es)
  const es = new EventSource(url)
  open.add(es)
  return es
}

addEventListener('pagehide', () => {
  for (const es of open) es.close()
  open.clear()
})

addEventListener('pageshow', (ev) => {
  if ((ev as PageTransitionEvent).persisted) location.reload()
})
