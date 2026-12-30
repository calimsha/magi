// The client's requests to the API (ADR-0018). One that the server answers with 401 sends the browser to the sign-in
// page, which leads back here.
//
// On a 304 a read hands out the same object as before, so that a view which shows it redraws nothing.

export interface EngRef {
  type: string
  slug: string
}

export class ApiError extends Error {
  readonly status: number
  constructor(status: number, message: string) {
    super(message)
    this.status = status
  }
}

export const engPath = (e: EngRef) => `/api/e/${encodeURIComponent(e.type)}/${encodeURIComponent(e.slug)}`

export function toLogin(): never {
  location.assign(`/login?next=${encodeURIComponent(location.pathname + location.search)}`)
  throw new ApiError(401, 'login required')
}

async function failure(r: Response): Promise<ApiError> {
  let text = r.statusText
  try {
    const body = await r.json()
    text = body.error ?? body.detail ?? text
  } catch {
    /* a body that is not JSON keeps the status text */
  }
  return new ApiError(r.status, String(text))
}

interface Kept {
  etag: string
  body: unknown
}

/** The answers that carried an ETag, by URL, the least recently read first: a Map keeps the order of insertion. */
const kept = new Map<string, Kept>()
const KEPT_MAX = 48

function keep(url: string, held: Kept) {
  kept.delete(url)
  kept.set(url, held)
  if (kept.size > KEPT_MAX) kept.delete(kept.keys().next().value as string)
}

async function read<T>(url: string): Promise<T> {
  const held = kept.get(url)
  const headers: Record<string, string> = { Accept: 'application/json' }
  if (held) headers['If-None-Match'] = held.etag
  const r = await fetch(url, { headers })
  if (r.status === 401) toLogin()
  if (r.status === 304 && held) {
    keep(url, held)
    return held.body as T
  }
  if (r.status === 204) return null as T
  if (!r.ok) throw await failure(r)
  const body = await r.json()
  const etag = r.headers.get('ETag')
  if (etag) keep(url, { etag, body })
  else kept.delete(url)
  return body as T
}

interface Flight {
  active: Promise<unknown>
  next: Promise<unknown> | null
}

const flights = new Map<string, Flight>()

/** Runs `run` once at a time for each `url`. The calls that come during a run share the next one, since the run under
 * way may have read the resource before the change they ask about. */
function single<T>(url: string, run: () => Promise<T>): Promise<T> {
  const flight = flights.get(url)
  if (flight) {
    flight.next ??= flight.active.then(
      () => single(url, run),
      () => single(url, run),
    )
    return flight.next as Promise<T>
  }
  const entry: Flight = { active: Promise.resolve(), next: null }
  entry.active = run().finally(() => {
    if (flights.get(url) === entry) flights.delete(url)
  })
  flights.set(url, entry)
  return entry.active as Promise<T>
}

export function get<T>(path: string, params?: Record<string, string | number | undefined | null>): Promise<T> {
  const q = new URLSearchParams()
  for (const [k, v] of Object.entries(params ?? {})) if (v !== undefined && v !== null && v !== '') q.set(k, String(v))
  const url = q.size ? `${path}?${q}` : path
  return single(url, () => read<T>(url))
}

export interface Redirect {
  engagement?: EngRef
  tab?: string
  page?: string
}

export interface CommandResult {
  ok: boolean
  message: string
  incomplete?: boolean
  redirect?: Redirect | null
  status?: number // of a refusal, 428 when it lacks a confirmation
}

/** Runs the registry command `slug`, of the engagement `eng` or of none. A refusal resolves with `ok: false` and its
 * reason, and does not throw. */
export async function command(
  eng: EngRef | null,
  slug: string,
  args: Record<string, unknown> | FormData = {},
  confirm?: string,
): Promise<CommandResult> {
  const url = `${eng ? engPath(eng) : '/api'}/commands/${encodeURIComponent(slug)}`
  let body: FormData | string
  if (args instanceof FormData) {
    if (confirm) args.set('confirm', confirm)
    body = args
  } else {
    body = JSON.stringify(confirm ? { ...args, confirm } : args)
  }
  const r = await fetch(url, {
    method: 'POST',
    headers: typeof body === 'string' ? { 'Content-Type': 'application/json', Accept: 'application/json' } : { Accept: 'application/json' },
    body,
  })
  if (r.status === 401) toLogin()
  const data = await r.json().catch(() => ({ ok: false, error: r.statusText }))
  return data.ok ? data : { ok: false, message: String(data.error ?? r.statusText), status: r.status }
}

/** Posts JSON to a route that is no registry command. A refusal throws an `ApiError` with the server's reason. */
export async function post<T>(path: string, body?: unknown): Promise<T> {
  const r = await fetch(path, {
    method: 'POST',
    headers: { Accept: 'application/json', ...(body === undefined ? {} : { 'Content-Type': 'application/json' }) },
    body: body === undefined ? undefined : JSON.stringify(body),
  })
  if (r.status === 401) toLogin()
  if (!r.ok) throw await failure(r)
  return (await r.json()) as T
}
