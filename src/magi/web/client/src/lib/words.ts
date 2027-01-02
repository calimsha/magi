// The operator's words for the ledger's values, which `web/words.json` holds and the client's code never does. The
// Activity tab and the CLI keep the ledger's terms.
import table from '../../../words.json'
import type { Candidate } from './actions'
import type { EngagementGoal, Gate, Json } from './types'

export type Vocabulary = keyof typeof table

/** The page's word for `value`. A value without a word reads as itself. */
export const word = (vocabulary: Vocabulary, value: string): string =>
  (table[vocabulary] as Record<string, string> | undefined)?.[value] ?? value

/** The value `v` of the control `name` as a form shows it. A colon in its word parts the label from a line that says
 * more. */
export function choice(name: string, v: string): { label: string; line: string } {
  const [label = v, ...line] = word(name as Vocabulary, v).split(': ')
  return { label, line: line.join(': ') }
}

/** The value `v` of the argument `name` in words. `names`: what each argument may name, which gives an id its name. */
export function valueWords(name: string, v: Json, names: Record<string, Candidate[]> = {}): string {
  if (typeof v === 'boolean') return v ? 'yes' : 'no'
  if (v && typeof v === 'object') return Object.entries(v).flatMap(([k, x]) => (x ? [`${k}: ${valueWords(k, x, names)}`] : [])).join(' · ')
  const id = String(v ?? '')
  const known = names[name]?.find((c) => c.value === id)?.label
  // only a value the page has a word for is replaced by it: any other text stands whole
  return known && known !== id ? `${known} (${id})` : word(name as Vocabulary, id) === id ? id : choice(name, id).label
}

const askOf = (g: Pick<Gate, 'kind' | 'ask'>) => g.ask ?? g.kind

export const gateTitle = (g: Pick<Gate, 'kind' | 'ask'>): string => word('ask', askOf(g))

/** Whether a gate waits for the operator: the gate policy does not decide it, and he has not answered it yet. */
export const isYours = (g: Gate) => g.waits !== false && !g.answered

/** What an answer names, so that it decides no other opening of the gate than the one that was shown. */
export const boundTo = (g: Gate) => ({ target: g.handler, step: g.next_step, opening: g.opening, ledger: g.ledger })

export function goalWords(g: EngagementGoal): string {
  const what = `${g.kind === 'coverage' ? 'Coverage of every target' : 'A result'}${g.rows.length ? ` on ${g.rows.join(', ')}` : ''}, ${word('goal-by', g.by)}${g.record ? `, from ${g.record}` : ''}`
  if (g.standing === 'proposed') return `${what}: proposed, waits for your confirmation`
  if (g.standing === 'withdrawn') return `${what}: the run works toward it no more`
  if (g.standing === 'unmet') return `${what}: not met yet`
  const m = g.met
  if (!m) return `${what}: met`
  const by = m.by === 'operator' ? 'you' : `the ${m.by ?? 'operator'}`
  const named = m.results.map((r) => `${r.facet} on ${r.row}`).join(', ')
  return `${what}: met, declared by ${by}${named && ` citing ${named}`}${m.note ? ` (${m.note})` : ''}`
}
