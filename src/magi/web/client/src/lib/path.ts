// Path: the steps of a run from left to right and the ends they led to. `web/foothold_map.py` says which and in which order;
// here is where each stands. No access to the page: `measure` gives the width of a text.
import { capital, plural } from './format'
import { gainWords, howWords, proofWords, noteWords, workedOut, wrap, type Gained, type Measure, type StepRow, type Told } from './draw'
import { word } from './words'

export interface Step extends Gained, Told {
  id: string
  accounts: string[]
  more: number // … and accounts left out
  claimed: boolean // a session alone says so
  lost: string // why nothing stands of it
  start: string | null // the step it starts at
  skipped: number // the steps folded before it, which the page does not hold
  proof: string | null
  end: { severity: string; title: string; finding: string } | null // the end reached at it
  others: { total: number; shown: (Told & { start: Gained | null })[] }
}

export interface Goal {
  id: string
  text: string
  note: string
  left: number
  reached: { step: string | null; result: string; worked_out: boolean }[]
}

export interface PathModel {
  steps: Step[]
  goals: Goal[]
  more_ends: number
  folded: number
  others: { accesses: number; hosts: number }
  open_goals: number
  awaiting: number
  undemonstrated: number
}

export const OUT = 'outside'
export const OUT_W = 57
export const R = 13 // half a mark
const PAD = 12
const NARROWEST = 148 // a column

export const fromOutside = (s: { start: unknown; by: string }) => s.start === null && s.by !== ''
export const severalPlaces = (m: PathModel) => new Set(m.steps.map((s) => s.host)).size > 1

/** What ends a way at `s` itself: nothing where a goal was met at it, which is the end then. */
export const ownEnd = (m: PathModel, s: Step) => (m.goals.some((g) => g.reached.some((r) => r.step === s.id)) ? null : s.end)

/** Where a step stands, in the parts that may break apart. */
export function placeOf(g: Gained, full: boolean): string[] {
  const on = g.service || (g.kind === 'access' ? 'machine' : '')
  return [full ? g.host : '', on].filter(Boolean)
}

export interface Node {
  id: string
  kind: string // `step-kind`, or `fold`
  step?: Step
  goal?: Goal
  steps: string[] // the steps it stands for: its own, or those folded into it
  count: number // of a fold: how many
  ends: number // … and how many of these end a way
  kids: Node[]
  from: Node | typeof OUT | null
  col: number
  row: number
  x: number
  y: number
  bottom: number
  card: { texts: { text: string; cls: string; x: number; y: number }[]; ring: { x: number; y: number } | null; h: number }
  unknownAt: number | null // where "start not recorded" stands
}

export interface Arrow {
  id: string
  from: Node | typeof OUT
  to: Node
  dashed: boolean
  title: string
  lines: string[]
  path: string
  x1: number
  mid: { x: number; y: number }
}

/** Whether code worked out that the goal `it` was met at a step that `from` stands for. */
const guessed = (from: Node, it: Node) => !!it.goal && it.goal.reached.filter((r) => r.step !== null && from.steps.includes(r.step)).every((r) => r.worked_out)

const node = (id: string, kind: string, rest: Partial<Node> = {}): Node => ({
  id, kind, steps: [], count: 0, ends: 0, kids: [], from: null, col: 1, row: 0, x: 0, y: 0, bottom: 0, card: { texts: [], ring: null, h: 0 }, unknownAt: null, ...rest,
})

const depthOf = (n: Node): number => 1 + Math.max(0, ...n.kids.map(depthOf))

/** Folds the middle of every way that is longer than `fit` columns. A step where a way ends is folded only where the picture
 * would not fit otherwise, and the fold counts it. */
function shorten(m: PathModel, roots: Node[], fit: number) {
  let ends = false
  const mayFold = (n: Node) => ends || n.kind === 'fold' || !n.step?.end
  for (;;) {
    const deepest = Math.max(0, ...roots.map(depthOf))
    if (deepest <= fit) return
    const way: Node[] = []
    for (let list = roots; list.length; list = way.at(-1)!.kids) way.push(list.reduce((a, b) => (depthOf(b) > depthOf(a) ? b : a)))
    // the run of steps nearest to the middle that may be folded, the first and the last step aside
    const need = deepest - fit + 1
    let best: [number, number] | null = null
    for (let i = 1; i < way.length - 1; i++)
      for (let n = Math.min(need, way.length - 1 - i); n > 1; n--) {
        if (!way.slice(i, i + n).every(mayFold)) continue
        const off = ([at, size]: [number, number]) => Math.abs(at + size / 2 - way.length / 2) - size * way.length
        if (!best || off([i, n]) < off(best)) best = [i, n]
        break
      }
    if (!best) {
      if (ends) return
      ends = true
      continue
    }
    const gone = way.slice(best[0], best[0] + best[1])
    const before = way[best[0] - 1]!
    const fold = node(`fold ${gone[0]!.id}`, 'fold', {
      steps: gone.flatMap((g) => g.steps), count: gone.reduce((sum, g) => sum + (g.kind === 'fold' ? g.count : 1), 0), from: before,
      ends: gone.reduce((sum, g) => sum + (g.step && ownEnd(m, g.step) ? 1 : g.ends), 0),
      kids: gone.flatMap((g) => g.kids.filter((k) => !gone.includes(k))),
    })
    for (const k of fold.kids) k.from = fold
    before.kids.splice(before.kids.indexOf(gone[0]!), 1, fold)
  }
}

interface More { from: Node; to: Node; lane?: Node }

/** What is drawn: the steps, each with the one arrow into it, and the goals, which several steps may have reached. */
function graph(m: PathModel, fit: number) {
  const of = new Map(m.steps.map((s) => [s.id, node(s.id, s.kind, { step: s, steps: [s.id] })]))
  const roots: Node[] = []
  for (const s of m.steps) {
    const it = of.get(s.id)!
    const from = s.start === null ? undefined : of.get(s.start)
    if (s.skipped && from) {
      const gap = node(`skipped ${s.id}`, 'fold', { count: s.skipped, from, kids: [it] })
      from.kids.push(gap)
      it.from = gap
    } else if (from) {
      from.kids.push(it)
      it.from = from
    } else {
      it.from = fromOutside(s) ? OUT : null
      roots.push(it)
    }
  }
  shorten(m, roots, m.goals.length ? fit - 1 : fit)
  const nodes: Node[] = []
  const at = new Map<string, Node>()
  const walk = (it: Node, col: number) => {
    it.col = col
    nodes.push(it)
    for (const id of it.steps) at.set(id, it)
    for (const k of it.kids) walk(k, col + 1)
  }
  for (const it of roots) walk(it, 1)
  const last = Math.max(1, ...nodes.map((it) => it.col)) + (m.goals.length ? 1 : 0)
  const more: More[] = []
  for (const g of m.goals) {
    const goal = node(g.id, 'goal', { goal: g, col: last })
    nodes.push(goal)
    const from = [...new Set(g.reached.flatMap((r) => (r.step === null ? [] : (at.get(r.step) ?? []))))]
    from.forEach((f, i) => {
      if (i) more.push({ from: f, to: goal })
      else {
        goal.from = f
        f.kids.push(goal)
      }
    })
    if (!from.length) roots.push(goal)
  }
  // a step that ends a way and leads on to nothing stands at the right, with the goals
  for (const it of nodes) if (it.step?.end && !it.kids.length) it.col = last
  // a further arrow runs along its step's own line; where the next step stands on that line, along a line of its own
  for (const x of more)
    if (x.from.kids.some((k) => k.kind !== 'goal')) x.from.kids.push((x.lane = node(`${x.from.id}>${x.to.id}`, 'lane', { from: x.from, col: last })))
  return { roots, nodes, more, last }
}
type Graph = ReturnType<typeof graph>

/** The rows of the trees: a first child stands on the line of its parent, each further one below. */
function rows(g: Graph): number {
  let n = -1
  const put = (it: Node, row: number) => {
    it.row = row
    it.kids.forEach((k, i) => put(k, i ? ++n : row))
  }
  for (const it of g.roots) put(it, ++n)
  return n + 1
}

/** The order of the steps that share a start, and of the starts: no crossing that another order avoids, and the goals above
 * the effects. */
function order(g: Graph): number {
  const ends = (it: Node): boolean => !!(it.step?.end || it.goal) || it.kids.some(ends)
  const rank = (it: Node) => (it.kind === 'goal' || it.kind === 'lane' ? 1 : 0)
  const unknown = (it: Node) => (it.step && !it.from ? 1 : 0)
  const sorted = (list: Node[]) => list.sort((a, b) => unknown(a) - unknown(b) || rank(a) - rank(b) || Number(ends(b)) - Number(ends(a)) || depthOf(b) - depthOf(a))
  const lists = [sorted(g.roots), ...g.nodes.map((it) => sorted(it.kids))].filter((l) => l.length > 1)
  const crossed = () => {
    rows(g)
    const taken = g.nodes.filter((it) => it.col === g.last).map((it) => it.row)
    let sum = 0
    for (const m of g.more) {
      const from = (m.lane ?? m.from).row
      const [lo, hi] = from < m.to.row ? [from, m.to.row] : [m.to.row, from]
      sum += 100 * taken.filter((r) => r > lo && r < hi).length + hi - lo
    }
    const effects = g.nodes.filter((it) => it.step?.end && it.col === g.last).map((it) => it.row)
    for (const it of g.nodes) if (it.goal) sum += 30 * effects.filter((r) => r < it.row).length
    return sum
  }
  let best = crossed()
  for (let moved = best > 0; moved; ) {
    moved = false
    for (const l of lists)
      for (let i = 0; i < l.length; i++)
        for (let j = 0; j < l.length; j++) {
          if (i === j || unknown(l[i]!) !== unknown(l[j]!)) continue
          l.splice(j, 0, ...l.splice(i, 1))
          const now = crossed()
          if (now < best) {
            best = now
            moved = true
          } else l.splice(i, 0, ...l.splice(j, 1))
        }
  }
  return rows(g)
}

export const effectWords = (end: NonNullable<Step['end']>) => `${word('severity', end.severity).toLowerCase()} effect`

export const kindWords = (it: Pick<Node, 'kind' | 'step'>) => {
  const grave = it.step?.end ? effectWords(it.step.end) : ''
  if (it.kind === 'effect' && grave) return capital(grave)
  return grave ? `${word('step-kind', it.kind)}, ${grave}` : word('step-kind', it.kind)
}

/** The texts of a step, from the top of its box. */
function card(it: Node, w: number, full: boolean, measure: Measure): Node['card'] {
  const texts: Node['card']['texts'] = []
  const inside = w - 20
  let y = 9
  const say = (text: string, cls: string, px: number, weight: number, line: number, most: number, mono = false, x = 10) => {
    for (const l of wrap(text, inside - (x - 10), most, (t) => measure(t, px, weight, mono))) texts.push({ text: l, cls, x, y: (y += line) })
  }
  const s = it.step
  if (it.kind === 'fold') {
    say(`${plural(it.count, 'step')} folded`, 't words', 12.5, 600, 16, 2)
    if (it.ends) say(`${plural(it.ends, 'end')} among them`, 't place', 11, 400, 14, 1)
    if (it.steps.length) say('show them', 't none', 11, 400, 14, 1)
    return { texts, ring: null, h: y + 9 }
  }
  say(kindWords(it), 't kind', 11, s && !s.end ? 400 : 600, 13, 2)
  y += 2
  const ring = s?.claimed ? { x: 13.5, y: y + 11.5 } : null
  say(s ? gainWords(s) : it.goal!.text, 't words', 12.5, 600, 16, 5, false, ring ? 21 : 10)
  if (s?.accounts.length) {
    const rest = s.accounts.length - 2 + s.more
    say(`as ${s.accounts.slice(0, 2).join(', ')}${rest > 0 ? ` +${rest}` : ''}`, 't who', 12, 400, 16, 2)
  }
  if (s) {
    const at = placeOf(s, full)
    const one = at.join(' ')
    y += 2
    for (const p of measure(one, 11, 400, true) <= inside ? [one] : at) if (p) say(p, 't place mono', 11, 400, 14, 2, true)
    if (s.lost) say(`lost: ${s.lost}`, 't place', 11, 400, 14, 3)
    if (s.others.total) say(`${plural(s.others.total, 'other way', 'other ways')} into it`, 't place', 11, 400, 14, 1)
  }
  if (it.goal?.note) say(it.goal.note, 't place', 11, 400, 14, 3)
  return { texts, ring, h: y + 9 }
}

export function layout(m: PathModel, width: number, whole: boolean, measure: Measure) {
  const fit = Math.max(3, Math.floor((width - 2 * PAD - OUT_W + 7) / NARROWEST - 0.4))
  const g = graph(m, whole ? Infinity : fit)
  const count = order(g)
  const pitch = Math.max(NARROWEST, Math.min(232, (width - 2 * PAD - OUT_W + 7) / (g.last + 0.4)))
  const w = Math.floor(pitch - 14)
  const cx = (c: number) => (c === 0 ? PAD + OUT_W / 2 : PAD + OUT_W + (c - 0.1) * pitch)
  const full = severalPlaces(m)
  for (const it of g.nodes) Object.assign(it, { x: cx(it.col), card: card(it, w, full, measure) })

  // what stands on each arrow, and from where to where it runs
  const firstOut = g.roots.find((it) => it.from === OUT)
  const title = (from: Node | typeof OUT, it: Node, how: string) => {
    const name = (x: Node | typeof OUT) => (x === OUT ? 'From outside' : x.step ? gainWords(x.step) : x.goal ? x.goal.text : plural(x.count, 'step'))
    return `${name(from)} to ${name(it)}${how ? `: ${how}` : ''}`
  }
  type Leg = Arrow & { col: number; row: number; straight: boolean; x2: number }
  const legs: Leg[] = []
  for (const it of g.nodes) {
    if (!it.from) {
      it.unknownAt = (PAD + cx(it.col) - R) / 2
      continue
    }
    const from = it.from
    const [col, row, x] = from === OUT ? [0, firstOut!.row, cx(0)] : [from.col, from.row, from.x]
    const straight = row === it.row
    const x1 = straight ? x + (from === OUT ? OUT_W / 2 + 1 : R + 4) : x
    const x2 = it.x - R - 4
    const how = it.step ? howWords(it.step) : ''
    legs.push({
      id: `${from === OUT ? OUT : from.id}>${it.id}`, from, to: it, col, row, straight, x1, x2, path: '', mid: { x: 0, y: 0 }, title: title(from, it, how),
      dashed: it.step ? workedOut(it.step.by) : from !== OUT && guessed(from, it), lines: how ? wrap(how, x2 - x1 - 8, 5, (t) => measure(t, 11, 400)) : [],
    })
  }

  // heights: a row stands as high as what is above it in its own columns lets it
  const under = Array<number>(g.last + 1).fill(PAD)
  const lanes = g.more.flatMap((x) => x.lane ?? [])
  const byRow = Array.from({ length: count }, (_, row) => [...g.nodes, ...lanes].filter((it) => it.row === row))
  let out = 0
  byRow.forEach((list, row) => {
    const here = legs.filter((a) => a.to.row === row)
    let y = 0
    const need = (from: number, to: number, room: number) => {
      for (let c = from; c <= to; c++) y = Math.max(y, under[c]! + room)
    }
    for (const it of list) {
      if (it.kind === 'lane') need((it.from as Node).col, g.last - 1, 12)
      else need(it.col, it.col, R + 12)
      if (it.unknownAt !== null) need(0, it.col, 18)
    }
    for (const a of here) need(a.col, a.to.col, (a.lines.length ? 13 * a.lines.length + 10 : 0) + 10)
    if (firstOut?.row === row) need(0, 0, 22)
    y = Math.round(y)
    const over = (from: number) => {
      for (let c = from; c < g.last; c++) under[c] = Math.max(under[c]!, y + 8)
    }
    for (const a of here) for (let c = a.col; c < a.to.col; c++) under[c] = Math.max(under[c]!, y + 8)
    for (const x of g.more) if ((x.lane ?? x.from).row === row) over(x.from.col)
    for (const it of list) {
      it.y = y
      if (it.kind !== 'lane') under[it.col] = it.bottom = y + R + 5 + it.card.h
    }
    if (firstOut?.row === row) {
      out = y
      under[0] = y + 22
    }
  })

  const r = (v: number) => Math.round(v * 10) / 10
  const turn = (x: number, from: number, y: number) => `M${r(x)} ${r(from)}V${y - 8}Q${r(x)} ${y} ${r(x + 8)} ${y}`
  for (const a of legs) {
    const y = a.to.y
    a.path = `${a.straight ? `M${r(a.x1)} ${y}` : turn(a.x1, a.from === OUT ? out + 22 : a.from.bottom, y)}H${r(a.x2)}`
    a.mid = { x: r((a.x1 + a.x2) / 2), y }
  }
  const further = g.more.map((x, i): Arrow => {
    const gutter = r(cx(g.last) - w / 2 - 7 + ((i % 3) - 1) * 4)
    const y1 = (x.lane ?? x.from).y
    const y2 = x.to.y
    const s = y1 < y2 ? 6 : -6
    const start = x.lane ? turn(x.from.x, x.from.bottom, y1) : `M${r(x.from.x + R + 4)} ${y1}`
    return {
      id: `${x.from.id}>${x.to.id}`, from: x.from, to: x.to, dashed: guessed(x.from, x.to), lines: [], x1: x.from.x, mid: { x: 0, y: 0 }, title: title(x.from, x.to, ''),
      path: `${start}H${r(gutter - 6)}Q${gutter} ${y1} ${gutter} ${y1 + s}V${y2 - s}Q${gutter} ${y2} ${r(gutter + 6)} ${y2}H${r(x.to.x - R - 4)}`,
    }
  })
  return {
    nodes: g.nodes, arrows: [...legs, ...further] as Arrow[], w, folded: g.nodes.some((it) => it.kind === 'fold' && it.steps.length > 0),
    out: firstOut ? { x: PAD, y: out } : null, width: cx(g.last) + w / 2 + PAD, height: Math.max(...under) + PAD,
  }
}
export type PathLayout = ReturnType<typeof layout>

/** The ways through a step or a goal: what led to it, each from its first step, and where it leads. */
export interface Through {
  ways: Step[][]
  ahead: Step[]
  no: Map<string, number> // the number of each step on them
  goals: Goal[]
}

export function through(m: PathModel, id: string): Through | null {
  const of = new Map(m.steps.map((s) => [s.id, s]))
  const back = (at: string | null): Step[] => {
    const s = at === null ? undefined : of.get(at)
    return s ? [...back(s.start), s] : []
  }
  const goal = m.goals.find((g) => g.id === id)
  if (!goal && !of.has(id)) return null
  const reach = (s: Step): Goal[] => m.goals.filter((g) => g.reached.some((r) => r.step === s.id))
  const leads = (s: Step): boolean => !!s.end || reach(s).length > 0 || m.steps.some((k) => k.start === s.id && leads(k))
  const on = (at: string): Step[] => m.steps.filter((k) => k.start === at && leads(k)).flatMap((k) => [k, ...on(k.id)])
  const ways = goal ? goal.reached.map((r) => back(r.step)).filter((w) => w.length) : [back(id)]
  const ahead = goal ? [] : on(id)
  const no = new Map<string, number>()
  for (const s of [...ways.flat(), ...ahead]) if (!no.has(s.id)) no.set(s.id, no.size + 1)
  return { ways, ahead, no, goals: goal ? [goal] : [...new Set([of.get(id)!, ...ahead].flatMap(reach))] }
}

/** Whether the lit way `t` of the step or goal `id` goes along arrow `a`. */
export function lights(t: Through, id: string, a: Arrow): boolean {
  if (!a.to.goal) return a.to.steps.length ? a.to.steps.some((s) => t.no.has(s)) : a.to.kids.some((k) => k.steps.some((s) => t.no.has(s)))
  const from = a.from === OUT ? [] : a.from.steps
  if (a.to.id === id) return true
  return t.goals.includes(a.to.goal) && from.some((s) => s === id || t.ahead.some((x) => x.id === s))
}

/** The number on arrow `a` of a lit way, of a fold the first and the last it holds. */
export function numberOn(t: Through, a: Arrow): string {
  const all = a.to.steps.flatMap((s) => t.no.get(s) ?? [])
  return all.length > 1 ? `${Math.min(...all)}–${Math.max(...all)}` : all.length ? String(all[0]) : ''
}

const who = (g: { accounts?: string[]; more?: number }) => (g.accounts?.length ? ` as ${g.accounts.join(', ')}${g.more ? ` and ${g.more} more` : ''}` : '')
export const stepSub = (s: Gained & { accounts?: string[]; more?: number }, full: boolean) =>
  [`${word('step-kind', s.kind)}${who(s)}`, placeOf(s, full).join(' ')].filter(Boolean).join(', ')

export function rowOf(m: PathModel, s: Step, no: number): StepRow {
  const full = severalPlaces(m)
  const from = m.steps.find((x) => x.id === s.start)
  return {
    no: String(no),
    from: from
      ? { name: gainWords(from), sub: s.skipped ? `${stepSub(from, full)}; ${plural(s.skipped, 'step')} between are not shown` : stepSub(from, full) }
      : fromOutside(s) ? { name: 'From outside', sub: 'nothing held' } : { name: 'Start not recorded', sub: '' },
    to: { name: gainWords(s), sub: stepSub(s, full) },
    how: howWords(s), proof: proofWords(s.proof), note: noteWords(s.by), finding: s.finding, at: s.at,
  }
}
