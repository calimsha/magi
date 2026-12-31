// The planner's thread, the typed line with its completion, and the pod's terminal and desktop entries.
import type { Candidate, Given } from './actions'
import { engPath, get, post, type EngRef, type Redirect } from './api'
import { capital, plural } from './format'
import { eventSource } from './sse'
import type { ArgSpec, Availability, Covered, Gate, Json } from './types'
import { word } from './words'

// ---------------------------------------------------------------- threads

export type Level = 'none' | 'confirm' | 'typed'
export type CardState = 'open' | 'running' | 'approved' | 'dismissed' | 'refused'

export interface Named {
  name: string
  label?: string // its name on the command's form
  value: Json
}

/** A command the planner proposed to the operator. Approving it sends its id, never its arguments. */
export interface Proposal extends Pick<Availability, 'label' | 'summary' | 'after' | 'undo'> {
  id: string
  line: string
  says: Named[] // the arguments that `line` shows
  slug: string
  level: Level
  state: CardState
  why: string
  subject: string // the step of the gate the card decides, '' for a card that decides none
  covers: Covered[] // what that decision covers, as it stood when the card was made
  result: string
  notice: string // why the last decision on the card changed nothing
}

/** A directive a planner's turn named. */
export interface Directive {
  line: string
  name: string // '' for one that took effect or became a card, which `did` and `line` tell
  did: string // what such a one did
  refused: boolean
  trial: boolean // the settings only journal it
  says: Named[]
}

/** What a planner's turn wrote and looked at between two messages of the operator's that it took on its way. */
export interface Part {
  said: string[] // the messages it answers, none for what the turn did before the first
  text: string
  html?: string // `text` as markup that the server sanitised, missing while it streams
  tools: string[]
}

/** A record of the thread, whole. */
export interface Message {
  id: string
  role: 'operator' | 'command' | 'result' | 'planner' | 'gate' | 'change'
  ts: string | null
  text: string
  html?: string // `text` as markup that the server sanitised
  state?: 'pending' | 'done' | 'error'
  binding?: string | null
  tools?: string[]
  proposals?: Proposal[]
  error?: string | null
  note?: string | null // of a planner's turn
  ok?: boolean
  cause?: string | null // what woke the turn, `said` for the operator's messages
  read?: string[] // the ledger's records that the turn read, a line each
  asked?: string[] // the bindings it asked
  directives?: Directive[] // without the journaled ones where the planner directs
  questions?: string[] // the handlers' questions it read, each as `<row>: <question>`
  outside?: boolean // it ran outside a run
  said?: string[] // the operator's messages that the turn holds
  parts?: Part[] // a turn that took messages on its way, cut at each, oldest first; none for any other
  target?: string | null
  kind?: string | null
  ask?: string | null
  covers?: Covered[]
  gate?: Gate | null // while a posting waits for a decision, the pending gate it posted
  decided?: string | null
}

/** A record of the thread in a few words, a run of the turns that said nothing to the operator (`worked`), all that
 * stands between two messages and waits for nobody (`fold`), or a part of a turn that a message of his followed (`part`,
 * from `inParts`). What was said to him or by him, and what is `whole`, holds the whole record too. The fields that
 * follow `asks` are each of a single role. */
export interface ThreadLine extends Partial<Omit<Message, 'id' | 'role' | 'ts'>> {
  id: string
  role: Message['role'] | 'worked' | 'fold' | 'part'
  ts: string | null
  since?: string | null // when a line of several records began
  name: string
  whole: boolean // it waits for the operator, it read an ask that does, or it is still being written
  asks: boolean // it waits for the operator
  // a message of the operator's
  standing?: 'sent' | 'seen' | 'answering' | 'answered' | 'unanswered'
  turn?: string // the turn that holds it, '' for none
  why?: string // why it is unanswered
  // a typed command, whose `ok` says that it did all it was asked
  result?: string
  from_card?: boolean // a card's approval ran it
  // a planner's turn
  reads?: number // the records it read
  did?: Record<string, number> // its directives that took effect or became a card, by what they did
  aside?: number // its directives that were refused or only journaled
  picture?: boolean // it rewrote the planner's picture
  failed?: boolean
  // a run of turns that said nothing to the operator
  count?: number
  failures?: number // how many of them gave no answer
  turns?: ThreadLine[] // the newest of them, oldest first
  lines?: ThreadLine[] // what a fold holds, oldest first
  // an ask
  answer?: string // his text, or the label of the option by which he decided it
  repeats?: ThreadLine[] // the asks of the same step that were decided before it
  read_by?: string[] // while it is pending, the ids of the turns that read it
  // an order recorded or withdrawn, or the picture reset
  change?: string | null
}

/** The thread from one of its lines on, oldest first. */
export interface Thread {
  takes: boolean // it takes a message now
  why: string // why it takes none, '' while it takes one
  messages: ThreadLine[]
  earlier: number // the lines before these
  earlier_asks: number // how many of those wait for the operator
  planner_asks: number // how many questions of the planner wait for him, in the whole thread
  owed: boolean // a message waits for a turn, and no turn is live
}

export interface Mention {
  kind: string
  value: string
  label: string
}

export interface TypedAnswer {
  ok: boolean
  message: string
  messages: Message[]
  redirect: Redirect | null
}

export interface Decision {
  proposal: Proposal
  messages: Message[]
  claimed: boolean
}

const PLANNER = 'planner' // the engagement's only thread
const threadPath = (eng: EngRef) => `${engPath(eng)}/threads/${PLANNER}`

/** The thread from line `before` on, with the `limit` lines before it; its newest without one. */
export const loadThread = (eng: EngRef, before = '', limit = 0) => get<Thread>(threadPath(eng), before ? { before, limit } : {})

/** One record whole, a command's followed by its result. */
export const loadRecord = async (eng: EngRef, id: string) =>
  (await get<{ messages: Message[] }>(`${threadPath(eng)}/${encodeURIComponent(id)}`)).messages

export interface Sent {
  by: 'outside' | 'run' // who answers: a process outside a run, or the live run
  messages: Message[] // the message sent, or the record of the turn that took those waiting
}

/** The operator's message to the planner, which the turn at work or the next one reads. */
export const sendMessage = (eng: EngRef, text: string) => post<Sent>(`${threadPath(eng)}/messages`, { text })

/** Has the waiting messages answered. Without a live run that answers, the request returns once a turn has taken them,
 * or without a record after a time. */
export const answerWaiting = (eng: EngRef) => post<Sent>(`${threadPath(eng)}/answer`)

/** What the directives of a turn did, such as `Changed 2 plans`. Two of one wording are counted together. */
export function didWords(did: Record<string, number> = {}): string[] {
  const by = new Map<string, { n: number; one: string }>()
  for (const [k, n] of Object.entries(did)) {
    const many = word('did-many', k)
    by.set(many, { n: (by.get(many)?.n ?? 0) + n, one: word('did', k) })
  }
  return [...by].map(([many, { n, one }]) => (n === 1 ? one : many.replace('{n}', `${n}`)))
}

/** What a turn did and read, in a few words. */
export const turnWords = (l: ThreadLine): string[] => [
  ...didWords(l.did),
  ...(l.aside ? [`${l.aside} not applied`] : []),
  ...(l.reads ? [`Read ${plural(l.reads, 'record')}`] : []),
  ...(l.picture ? ['Updated its notes'] : []),
]

/** Whether a turn answers the operator: his messages opened it, or it took one on its way. */
export const answers = (l: Pick<ThreadLine, 'cause' | 'said'>) => l.cause === 'said' || !!l.said?.length

/** Whether a turn is a message of the conversation: it answers the operator or puts a card to him. */
export const spoken = (l: ThreadLine) => answers(l) || !!l.proposals?.length

const workWord = (k: string, n: number) => (n === 1 ? word('turn-work', k) : word('turn-work-many', k).replace('{n}', `${n}`))

/** What a turn that a record woke is at, such as `Going through what 2 workers reported`. Its cause is the first word of
 * each record of that kind that it read. */
export const workWords = ({ cause, read }: Pick<Message, 'cause' | 'read'>) =>
  workWord(cause ?? '', read?.filter((l) => l.split(/[ :]+/)[1] === cause).length || 1)

/** How much a part of an answer looked at, in no words when it was nothing. */
export const lookedWords = (tools: string[] = []) => (tools.length ? [workWord('looked', tools.length)] : [])

/** The lines, with each part of a turn but its last before the message that the next part answers. */
export function inParts(lines: ThreadLine[]): ThreadLine[] {
  const before = new Map<string, ThreadLine>()
  for (const { id, ts, cause, read, parts = [] } of lines)
    parts.slice(1).forEach((next, i) =>
      before.set(next.said[0]!, { ...parts[i]!, id: `${id}.${i}`, role: 'part', ts, cause, read, name: '', whole: true, asks: false }),
    )
  return lines.flatMap((l) => [before.get(l.id) ?? [], l].flat())
}

/** Whether a turn that is a message has a quiet line under it, for what it did. */
export const told = (l: ThreadLine) => turnWords(l).length > 0 || !!l.tools?.length

/** Whether a line is drawn as a quiet one. */
export const isQuiet = (l: ThreadLine) =>
  ['worked', 'fold', 'change'].includes(l.role) ||
  (l.role === 'planner' && !spoken(l)) ||
  (l.role === 'part' && !answers(l)) ||
  (l.role === 'gate' && !l.whole) ||
  !!l.from_card

/** Whether a line is record `id` or holds it. */
export const holds = (l: ThreadLine, id: string): boolean =>
  l.id === id || [l.lines, l.turns, l.repeats].some((held) => held?.some((x) => holds(x, id)))

const times = (n: number) => (n === 1 ? 'once' : `${n} times`)

/** What the lines of a fold tell, counted, such as `The planner worked 29 times, you decided 4 questions`. */
export function foldWords(lines: ThreadLine[] = []): string {
  const sum = (of: (l: ThreadLine) => number) => lines.reduce((n, l) => n + of(l), 0)
  const worked = sum((l) => l.count ?? Number(l.role === 'planner'))
  const failures = sum((l) => l.failures ?? Number(!!l.failed))
  const asks = lines.filter((l) => l.role === 'gate').flatMap((l) => [l, ...(l.repeats ?? [])])
  const yours = asks.filter((l) => l.decided === 'approved' || l.decided === 'denied').length
  const ran = lines.filter((l) => l.role === 'command')
  const undone = ran.filter((l) => !l.ok).length
  const resets = lines.filter((l) => l.change === 'reset').length
  const orders = lines.filter((l) => l.role === 'change').length - resets
  return capital(
    [
      worked && `the planner worked ${times(worked)}${failures ? ` (${failures} without an answer)` : ''}`,
      yours && `you decided ${plural(yours, 'question')}`,
      asks.length > yours && `${plural(asks.length - yours, 'question')} closed without you`,
      ran.length && `you ran ${plural(ran.length, 'command')} from cards${undone ? ` (${undone} not done)` : ''}`,
      orders && `${plural(orders, 'order')} changed`,
      resets && `you reset its notes ${times(resets)}`,
    ]
      .filter(Boolean)
      .join(', '),
  )
}

/** What the planner last told of the run: where it is, what comes next, why, and what holds it up. */
export interface PlannerStatus {
  where: string
  next: string
  why?: string
  holds?: string
  ts: string
}

/** The moment of a record as the conversation says it, such as `Today 18:05`. */
export function moment(ts: string, now = new Date().toISOString()): string {
  const day = ts.slice(0, 10)
  if (day === now.slice(0, 10)) return `Today ${ts.slice(11, 16)}`
  return `${Number(day.slice(8))} ${new Date(`${day}T00:00:00Z`).toLocaleString('en-GB', { month: 'short', timeZone: 'UTC' })} ${ts.slice(11, 16)}`
}

/** The time of a line, such as `18:05`, or from when to when it goes, such as `18:00–18:33`. */
export function span(ts: string, since = ts): string {
  if (since.slice(0, 10) !== ts.slice(0, 10)) return `${moment(since)} – ${moment(ts)}`
  return [...new Set([since.slice(11, 16), ts.slice(11, 16)])].join('–')
}

export function turnCause(m: Pick<Message, 'cause' | 'outside'>): string {
  const why = word('turn-cause', m.cause ?? '')
  return m.outside ? `${why}, outside the run` : why
}

export const answerUrl = (eng: EngRef, mid: string) => `${threadPath(eng)}/stream?m=${encodeURIComponent(mid)}`

/** Runs a typed `/` line, which the thread records with its result. */
export const runTyped = (eng: EngRef, text: string) =>
  post<TypedAnswer>(`${engPath(eng)}/console`, { text, thread: PLANNER })

/** Approves a card. The server runs the arguments it stored, so none is sent. */
export const approveCard = (eng: EngRef, pid: string, confirm?: string) =>
  post<Decision>(`${threadPath(eng)}/proposals/${encodeURIComponent(pid)}/approve`, confirm ? { confirm } : {})

export const dismissCard = (eng: EngRef, pid: string) =>
  post<{ proposal: Proposal }>(`${threadPath(eng)}/proposals/${encodeURIComponent(pid)}/dismiss`)

export async function mentionsOf(eng: EngRef, q: string): Promise<Mention[]> {
  return (await get<{ mentions: Mention[] }>(`${engPath(eng)}/mentions`, { q })).mentions
}

export const reason = (e: unknown) => (e instanceof Error ? e.message : String(e))

// ---------------------------------------------------------------- a record's stream

export interface AnswerHandlers {
  /** The stream (re)starts from the record's start: forget what it showed. */
  open: () => void
  /** The text so far, whenever it changed. */
  text: (text: string) => void
  tool: (label: string) => void
  /** All parts of a turn that took a message on its way, whenever one changed. */
  parts: (parts: Part[]) => void
  proposal: (card: Proposal) => void
  directive: (d: Directive) => void
  done: (message: Message) => void
  failed: (why: string) => void
}

const json = <T>(ev: Event) => JSON.parse((ev as MessageEvent<string>).data) as T

/** Follows a planner's turn in flight, which the server replays from its start on every connection. Returns what closes
 * the stream. */
export function followAnswer(url: string, h: AnswerHandlers): () => void {
  const es = eventSource(url)
  let drops = 0
  let ended = false
  const end = () => {
    ended = true
    es.close()
  }
  es.addEventListener('open', () => {
    drops = 0
    h.open()
  })
  es.addEventListener('text', (ev) => h.text(json<{ text: string }>(ev).text))
  es.addEventListener('tool', (ev) => h.tool(String(json<{ label?: string }>(ev).label ?? '')))
  es.addEventListener('parts', (ev) => h.parts(json<{ parts: Part[] }>(ev).parts))
  es.addEventListener('proposal', (ev) => h.proposal(json<Proposal>(ev)))
  es.addEventListener('directive', (ev) => h.directive(json<Directive>(ev)))
  es.addEventListener('done', (ev) => {
    end()
    h.done(json<Message>(ev))
  })
  es.addEventListener('error', (ev) => {
    if (ended) return
    if (ev instanceof MessageEvent) {
      // the server's own `error` event carries the reason; the transport's carries none
      end()
      h.failed(String(json<{ error?: string }>(ev).error || 'the record is gone'))
      return
    }
    drops += 1
    if (es.readyState === EventSource.CLOSED || drops > 8) {
      end()
      h.failed('the stream is not available: reload the conversation to try again')
    }
  })
  return end
}

// ---------------------------------------------------------------- the input's completion

export interface ActionRecord extends Availability {
  usage: string
  root: boolean // it acts on the engagements root, not on one engagement
  host: boolean // it acts on the stack itself
}

export interface Actions {
  commands: ActionRecord[]
  console: { name: string; summary: string }[]
}

export interface PaletteCommand {
  head: string
  slug: string // '' for a command whose arguments have no candidates to read
  usage: string
  hint: string
  off: boolean
  args: ArgSpec[]
  choices: Record<string, string[]>
}

export interface Suggestion {
  fill: string | null
  label: string
  hint: string
  off?: boolean
  caret?: number
}

/** The commands the `/` palette offers: those that act on the engagement or on the stack, then the console's own. */
export function paletteOf(a: Actions): PaletteCommand[] {
  return [
    ...a.commands.filter((c) => !c.root || c.host).map((c) => ({
      head: `/${c.name}`,
      slug: !c.root && c.args.some((x) => x.of.length) ? c.slug : '',
      usage: c.usage,
      hint: c.available ? c.summary : `${c.summary} Not possible now: ${c.reason}`,
      off: !c.available,
      args: c.args,
      choices: c.choices,
    })),
    ...a.console.map((b) => ({ head: `/${b.name}`, slug: '', usage: `/${b.name}`, hint: b.summary, off: false, args: [], choices: {} })),
  ]
}

/** The words of a typed line, as `LINE_WORD` of `state/text.py` cuts them: an option's JSON value may hold spaces. */
const WORDS = /--[\w-]+=(?:"(?:[^"\\]|\\.)*"|\{(?:[^{}"]|"(?:[^"\\]|\\.)*")*\})(?!\S)|\S+/g
const quoted = (v: string) => (/^"|\s/.test(v) ? JSON.stringify(v).replaceAll('  ', ' \\u0020') : v)
function unquoted(v: string): string {
  try {
    return v.startsWith('"') ? String(JSON.parse(v)) : v
  } catch {
    return v
  }
}

/** A line that types a command. */
export interface TypedLine {
  cmd: PaletteCommand
  head: string // the line before `tail`
  tail: string // the word being typed
  at: ArgSpec | undefined // the positional argument that word is
  text: boolean // the free text has begun
  given: Given // the arguments typed before it
  used: Set<string> // the options among them
}

export function typedLine(v: string, cmds: PaletteCommand[]): TypedLine | null {
  const low = v.toLowerCase()
  const cmd = cmds.filter((c) => low.startsWith(`${c.head} `)).sort((a, b) => b.head.length - a.head.length)[0]
  if (!cmd) return null
  const words: string[] = v.slice(cmd.head.length + 1).match(WORDS) ?? []
  const tail = /\s$/.test(v) ? '' : (words.pop() ?? '')
  const pos = cmd.args.filter((a) => a.positional)
  const out: TypedLine = { cmd, head: v.slice(0, v.length - tail.length), tail, at: pos[0], text: false, given: {}, used: new Set() }
  for (const w of words) {
    const option = /^--([^=]+)(?:=(.*))?$/s.exec(w)
    if (option) {
      const name = option[1]!.replaceAll('-', '_')
      out.used.add(name).add(name.replace(/^no_/, ''))
      if (option[2] !== undefined) out.given[name] = unquoted(option[2])
    } else if (out.at?.long) {
      out.text = true
      break
    } else if (out.at) {
      out.given[out.at.name] = w
      // only the last argument takes a list of words, any other takes a single word
      if (out.at.kind !== 'list' || out.at !== pos.at(-1)) out.at = pos[pos.indexOf(out.at) + 1]
    }
  }
  return out
}

/** What the line `v` completes to: commands, then the values of the argument being typed and the options. `held`: the
 * candidates of the arguments that name things. */
export function suggest(v: string, cmds: PaletteCommand[], held: Record<string, Candidate[]>): Suggestion[] {
  if (!v.startsWith('/')) return []
  const t = typedLine(v, cmds)
  if (!t) {
    // the available commands first, and among them those the text is a prefix of; the label leaves the options out
    const low = v.toLowerCase()
    const q = low.slice(1)
    const rank = (c: PaletteCommand) => (c.head.startsWith(low) ? 0 : q && (c.head.includes(q) || c.hint.toLowerCase().includes(q)) ? 1 : 2)
    return cmds
      .filter((c) => rank(c) < 2)
      .sort((x, y) => Number(x.off) - Number(y.off) || rank(x) - rank(y))
      .map((c) => ({ fill: `${c.head} `, label: c.usage.replace(/\s*\[--[^\]]*\]/g, ''), hint: c.hint, off: c.off }))
  }
  if (t.text) return []
  const want = t.tail.toLowerCase()
  const values = (a: ArgSpec, typed: string, fill: (value: string) => string | null): Suggestion[] =>
    (held[a.name] ?? [...new Set(t.cmd.choices[a.name] ?? a.choices)].map((value) => ({ value, label: value, hint: '', why: '' })))
      .filter((c) => !c.why && (c.value.toLowerCase().startsWith(typed) || (typed && c.label.toLowerCase().includes(typed))))
      .map((c) => {
        const line = fill(c.value)
        return { fill: line, label: c.value, hint: [c.label !== c.value && c.label, c.hint].filter(Boolean).join(' · ') || a.help || t.cmd.usage, off: line === null }
      })
  const options = t.cmd.args.filter((a) => !a.positional).flatMap((a): Suggestion[] => {
    const flag = `--${a.name.replaceAll('_', '-')}`
    if (a.kind === 'bool') {
      const one = a.default ? `--no-${flag.slice(2)}` : flag
      return one.startsWith(want) && !t.used.has(a.name) ? [{ fill: `${t.head}${one} `, label: one, hint: a.help || t.cmd.usage }] : []
    }
    if (want.startsWith(`${flag}=`)) return values(a, want.slice(flag.length + 1).replace(/^"/, ''), (value) => `${t.head}${flag}=${quoted(value)} `)
    return `${flag}=`.startsWith(want) && !t.used.has(a.name) ? [{ fill: `${t.head}${flag}=`, label: `${flag}=`, hint: a.help || t.cmd.usage }] : []
  })
  if (want.startsWith('--')) return options
  return [...(t.at ? values(t.at, want, (value) => (/\s/.test(value) ? null : `${t.head}${value} `)) : []), ...(want ? [] : options)]
}

/** The `@` token under the caret, never on a command line: what follows the `@`, and the span a pick replaces. */
export function mentionAt(v: string, caret: number): { from: number; to: number; q: string } | null {
  if (v.startsWith('/')) return null
  const m = /(^|\s)@([^\s@]*)$/.exec(v.slice(0, caret))
  if (!m) return null
  const q = m[2] ?? ''
  return { from: caret - q.length - 1, to: caret + (/^[^\s@]*/.exec(v.slice(caret))?.[0].length ?? 0), q }
}

/** The mentions `hits` as picks that replace the token `at` of `v`. */
export function mentionPicks(v: string, at: { from: number; to: number }, hits: Mention[]): Suggestion[] {
  return hits.map((h) => {
    const ins = `@${h.value} `
    return {
      fill: v.slice(0, at.from) + ins + v.slice(at.to),
      caret: at.from + ins.length,
      label: h.value,
      hint: [h.kind, h.label].filter(Boolean).join(' · '),
    }
  })
}

// ---------------------------------------------------------------- small helpers

export function recall(key: string): string {
  try {
    return window.sessionStorage.getItem(key) || ''
  } catch {
    return ''
  }
}

/** Keeps `value` across a reload. Never give it a `/` line, which may carry a secret. */
export function remember(key: string, value: string) {
  try {
    if (value) window.sessionStorage.setItem(key, value)
    else window.sessionStorage.removeItem(key)
  } catch {
    /* no storage: it is kept until the page closes */
  }
}

/** A moment in words, such as "5 min ago", '' for one that is no date. */
export function ago(iso: string | null | undefined, now = Date.now()): string {
  const t = iso ? Date.parse(iso) : Number.NaN
  if (Number.isNaN(t)) return ''
  const s = Math.max(0, Math.round((now - t) / 1000))
  if (s < 60) return 'just now'
  const m = Math.round(s / 60)
  if (m < 60) return `${m} min ago`
  const h = Math.round(m / 60)
  return h < 48 ? `${h} h ago` : `${Math.round(h / 24)} days ago`
}

/** The page a command that moved the engagement sends the operator to, as a client route. */
export function routeOf(r: Redirect): string {
  if (r.engagement) {
    const base = `/e/${encodeURIComponent(r.engagement.type)}/${encodeURIComponent(r.engagement.slug)}`
    return r.tab && r.tab !== 'console' ? `${base}/${r.tab}` : base
  }
  return r.page === '/archive' ? '/archive' : '/engagements'
}

// ---------------------------------------------------------------- the pod's terminal and desktop

/** A live run that uses the pod the operator is about to enter. */
export interface LiveRun {
  ref: string
  status: string
  workers: string[]
}

export interface TerminalEntry {
  pod: string
  ws_path: string // the server refuses it while a run is live
  ws_ack_path: string // the same with the operator's word that he takes manual control: for the warning's button alone
  runs: LiveRun[]
}

export interface DesktopEntry {
  type: string
  slug: string
  pod: string
  url: string
  runs: LiveRun[]
  redirect: boolean // no run is live and the endpoint is http(s), so the client goes on at once
}
