// An action as the pages draw it, from the registry's record of the command alone.
import { ref } from 'vue'
import { engPath, get, type EngRef } from './api'
import type { ArgSpec, Availability, Control, Json } from './types'

/** Something an argument may name. */
export interface Candidate {
  value: string
  label: string
  hint: string
  why: string // why it cannot be taken now, '' when it can
}

/** The arguments that the page knows already, which its form does not ask for. */
export type Given = Record<string, string>
export type Value = Json | File

/** The form that is open in the page, by its action and what it is about. Only one is open at a time. */
export const openForm = ref('')

/** Why an action is not possible now on `value`, a thing of the kind `of`, '' when it is possible. */
export function notNow(c: Availability, of: string, value: string): string {
  const takes = c.choices[c.on[of]!]
  if (c.available && (!takes || takes.includes(value))) return ''
  return c.why_not || (c.available ? '' : c.reason) || 'it does not apply now'
}

export const consequence = (c: Pick<Availability, 'after' | 'undo'>): string =>
  `Takes effect ${c.after}.${c.undo === null ? ' Cannot be undone.' : c.undo ? ` To take it back: ${c.undo}.` : ''}`

/** The fields the form of `c` asks for, the positional ones first. Once `given` names a thing the action is about, the
 * other kinds of thing it could be about are not asked for. */
export function fieldsOf(c: Availability, given: Given): ArgSpec[] {
  const about = Object.values(c.on)
  const known = about.some((name) => name in given) ? [...about, ...Object.keys(given)] : Object.keys(given)
  return c.args.filter((x) => ['', 'form'].includes(x.by) && !known.includes(x.name)).sort((x, y) => Number(y.positional) - Number(x.positional))
}

export const blank = (x: ArgSpec): Value =>
  x.kind === 'bool' ? !!x.default : x.kind === 'list' ? [] : ((x.default as Json) ?? (['str', 'choice'].includes(x.kind) ? '' : null))

/** What is wrong with the value `v` of the field `x`, '' when it can be sent. */
export function wrong(x: Control, v: Value | undefined): string {
  const empty = v === null || v === undefined || v === '' || (Array.isArray(v) && !v.length)
  if (empty) return x.required ? 'needed' : ''
  const n = typeof v === 'number' ? v : typeof v === 'string' ? v.trim().length : Array.isArray(v) ? v.length : null
  if (n === null) return ''
  return (x.min !== null && n < x.min) || (x.max !== null && n > x.max) || (x.above !== null && n <= x.above) ? boundsOf(x) : ''
}

/** The bounds of a field in words, '' when it has none worth saying. */
export function boundsOf(x: Control): string {
  const unit = x.kind === 'int' || x.kind === 'float' ? '' : x.kind === 'list' ? ' of them' : ' characters'
  if (x.above !== null) return `more than ${x.above}`
  if (x.min !== null && (x.min > 1 || !unit) && x.max !== null) return `${x.min} to ${x.max}${unit}`
  if (x.max !== null) return `at most ${x.max}${unit}`
  return x.min !== null && (x.min > 1 || !unit) ? `at least ${x.min}${unit}` : ''
}

/** What a field holds, without its empty parts. Null when nothing is left. */
export function clean(v: Json): Json {
  if (typeof v === 'string') return v.trim() || null
  if (Array.isArray(v)) return v.map(clean).filter((x) => x !== null)
  if (v === null || typeof v !== 'object') return v
  const held = Object.entries(v).map(([k, x]) => [k, clean(x)] as const)
  return held.some(([, x]) => x !== null) ? Object.fromEntries(held.filter(([, x]) => x !== null)) : null
}

/** The arguments to send: those given and those the operator touched, an emptied one as empty. The result is a form
 * when one of them is a file. */
export function argsOf(c: Availability, given: Given, values: Record<string, Value>): Record<string, unknown> | FormData {
  const out: Record<string, unknown> = {}
  for (const x of c.args) {
    if (x.name in given) out[x.name] = x.kind === 'list' ? [given[x.name]] : given[x.name]
    else if (x.name in values) out[x.name] = sent(values[x.name] ?? '')
  }
  if (!Object.values(out).some((v) => v instanceof File)) return out
  const form = new FormData()
  for (const [k, v] of Object.entries(out)) form.set(k, v instanceof File ? v : Array.isArray(v) ? v.join('\n') : String(v))
  return form
}

const sent = (v: Value): Value => (Array.isArray(v) ? v.map((x) => (x && typeof x === 'object' ? JSON.stringify(x) : x)) : v)

/** The candidates of the arguments of `c`, under those known so far. `eng` is null for a host command. */
export const candidatesOf = (eng: EngRef | null, c: Pick<Availability, 'slug'>, given: Given) =>
  get<Record<string, Candidate[]>>(`${eng ? engPath(eng) : '/api/system'}/actions/${encodeURIComponent(c.slug)}`, given)
