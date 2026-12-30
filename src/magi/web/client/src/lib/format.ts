// How the client writes figures and times.

export const money = (n: number | null | undefined) => (n === null || n === undefined ? '' : `$${n.toFixed(2)}`)

export const num = (n: number | null | undefined) => (n === null || n === undefined ? '-' : n.toLocaleString('en-US'))

/** `2026-11-02T23:06:35Z` as `2026-11-02 23:06:35`. */
export const stamp = (ts: string) => (ts.length >= 19 ? `${ts.slice(0, 10)} ${ts.slice(11, 19)}` : ts)

/** `2026-11-02T23:06:35Z` as `23:06:35`. */
export const clock = (ts: string) => (ts.length >= 19 ? ts.slice(11, 19) : ts)

export const capital = (s: string) => s.charAt(0).toUpperCase() + s.slice(1)

export const plural = (n: number, one: string, many = `${one}s`) => `${n} ${n === 1 ? one : many}`
