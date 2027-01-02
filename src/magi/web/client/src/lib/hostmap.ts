// Hosts: a box a host on which something was ever held, a column a network, an arrow a pair of hosts. `web/foothold_map.py`
// says what is shown and in which order; here is where it stands. No access to the page: `measure` gives the width of a text.
import { clip, gainWords, howWords, noteWords, proofWords, workedOut, type Gained, type Measure, type StepRow, type Told } from './draw'
import { plural } from './format'
import { word } from './words'

export interface Place {
  host: string
  service: string
  level: string
}

export interface Held extends Place {
  accounts: string[]
  more: number
  claimed: boolean
  shown: string | null // of a claimed one: the level a tool showed
  doubt: boolean
  since: string
  lost: string
  known: boolean // somebody says how it began
}

export interface HostBox {
  key: string
  names: string[]
  network: string
  open: number
  footholds: Held[]
  way: number[] // the steps to the strongest foothold, by their place in `steps`
}

export interface HostStep extends Told {
  from: Place | null
  to: Place
  between: Gained[]
  proof: string | null
}

export interface Net {
  name: string
  held: number
  lost: number
  reached: number
  no_way_in: number
}

export interface HostsModel {
  hosts: HostBox[]
  steps: HostStep[]
  networks: Net[]
  bare: Net[]
  rest: Omit<Net, 'name'> & { networks: number }
}

export const OUT = 'outside'
const PAD = 10
const HEAD = 52
const LANE = 10
const START_W = 57
const SEARCHED = 70 // the arrow pieces up to which every order of a column is tried

const isAddress = (n: string) => /^[\d.]+$/.test(n) || n.includes(':')
export const nameOf = (h: HostBox) => h.names.find((n) => !isAddress(n)) ?? h.key
export const placeWords = (p: Place) => `${p.service || 'machine'}, ${word('foothold-level', p.level)}`
export const gone = (h: HostBox) => h.footholds.every((f) => f.lost)

export interface Box {
  kind: 'box' | 'lane'
  key: string
  host: HostBox | null
  w: number
  h: number
  x: number
  y: number
  want: number
  rule: number
  texts: { text: string; cls: string; x: number; y: number }[]
  marks: { x: number; y: number }[]
  chip: { x: number; y: number; w: number; text: string } | null
  bar: { y: number; h: number } | null
}

export interface Pair {
  id: string
  from: string
  to: string
  steps: number[]
  dashed: boolean
  inside: boolean
  back: boolean
  items: Box[]
  path: string
  label: { x: number; y: number }
}

const blank = (kind: Box['kind'], key: string, w: number, h: number): Box => ({ kind, key, host: null, w, h, x: 0, y: 0, want: 0, rule: 0, texts: [], marks: [], chip: null, bar: null })

/** One arrow for each pair of hosts and direction, with its steps. Steps inside a host make none. */
function pairs(m: HostsModel): Pair[] {
  const all = new Map<string, Pair>()
  m.steps.forEach((s, i) => {
    const from = s.from?.host ?? OUT
    if (from === s.to.host) return
    const id = `${from}>${s.to.host}`
    if (!all.has(id)) all.set(id, { id, from, to: s.to.host, steps: [], dashed: true, inside: false, back: false, items: [], path: '', label: { x: 0, y: 0 } })
    const pair = all.get(id)!
    pair.steps.push(i)
    pair.dashed &&= workedOut(s.by)
  })
  return [...all.values()]
}

/** The lines of a box, each text with its place in it. */
function boxOf(h: HostBox, w: number, measure: Measure): Box {
  const box = blank('box', h.key, w, 0)
  box.host = h
  const name = nameOf(h)
  const mono = name === h.key
  const chip = h.open ? `${h.open} open` : ''
  const chipW = chip ? measure(chip, 11, 500) + 12 : 0
  const [left, right] = [17, w - 6]
  const cut = (text: string, room: number, px: number, weight: number, code = false) => clip(text, room, (t) => measure(t, px, weight, code))
  box.texts.push({ x: 10, y: 19, text: cut(name, right - 10 - (mono ? chipW : 0), 13, 600, mono), cls: mono ? 't name mono' : 't name' })
  let y = 19
  if (!mono) box.texts.push({ x: 10, y: (y += 15), text: cut(h.key, right - 10 - chipW, 11, 400, true), cls: 't addr mono' })
  if (chip) box.chip = { x: right - chipW + 2, y: y - 12, w: chipW, text: chip }
  box.rule = y += 9
  y += 1
  h.footholds.forEach((f, i) => {
    const top = i === 0 && !f.lost
    const weight = top ? 600 : 400
    const from = (y += 16)
    if (f.claimed) box.marks.push({ x: 9.5, y: y - 4 })
    const what = word('foothold-level', f.level)
    const place = cut(f.service || 'machine', right - left - measure(` ${what}`, 12, weight), 12, 400)
    const at = left + measure(`${place} `, 12, 400) + 1
    const pale = f.lost ? ' gone' : ''
    box.texts.push({ x: left, y, text: place, cls: `t line${top ? ' strong' : ''}${pale}` }, { x: at, y, text: what, cls: `t line ${top ? 'top' : 'strong'}${pale}` })
    if (f.accounts.length) {
      const rest = f.accounts.length - 2 + f.more
      const who = f.accounts.slice(0, 2).join(', ') + (rest > 0 ? ` +${rest}` : '')
      const next = at + measure(`${what} `, 12, weight) + 1
      const cls = `t line${top ? ' top' : ''}${pale}`
      if (next + measure(who, 12, weight) <= right) box.texts.push({ x: next, y, text: who, cls })
      else box.texts.push({ x: left, y: (y += 14), text: cut(who, right - left, 12, weight), cls })
    }
    if (f.lost) box.texts.push({ x: left, y: (y += 13), text: cut(`lost: ${f.lost}`, right - left, 11, 400), cls: 't addr gone' })
    if (top) box.bar = { y: from - 11, h: y - from + 14 }
  })
  box.h = y + 9
  return box
}

/** Tops nearest to what is wished for, in order, with the room between them and inside the height (least squares). */
function settle(items: Box[], room: (a: Box, b: Box) => number, height: number) {
  const offs: number[] = []
  let o = 0
  items.forEach((it, i) => {
    offs.push(o)
    o += it.h + (i < items.length - 1 ? room(it, items[i + 1]!) : 0)
  })
  const runs: { sum: number; n: number }[] = []
  const mean = (r: { sum: number; n: number }) => r.sum / r.n
  items.forEach((it, i) => {
    runs.push({ sum: it.want - it.h / 2 - offs[i]!, n: 1 })
    while (runs.length > 1 && mean(runs.at(-2)!) > mean(runs.at(-1)!)) {
      const b = runs.pop()!
      runs.at(-1)!.sum += b.sum
      runs.at(-1)!.n += b.n
    }
  })
  let i = 0
  for (const r of runs) for (let k = 0; k < r.n; k++, i++) items[i]!.y = Math.min(Math.max(0, mean(r)), Math.max(0, height - o)) + offs[i]!
}

const mid = (it: Box) => it.y + it.h / 2

export function layout(m: HostsModel, width: number, measure: Measure) {
  const n = m.networks.length
  const free = width - 2 * PAD - START_W
  const gap = Math.max(34, Math.min(64, (free - n * 196) / n, (free / n) * 0.19))
  const w = Math.floor(Math.max(168, Math.min(210, free / n - gap)))
  const colX = (c: number) => (c === 0 ? PAD : PAD + START_W + gap + (c - 1) * (w + gap))

  const colOf = new Map([[OUT, 0]])
  const cols: Box[][] = [[blank('box', OUT, START_W, 44)]]
  m.networks.forEach((net, i) => {
    const boxes = m.hosts.filter((h) => h.network === net.name).map((h) => boxOf(h, w, measure))
    for (const b of boxes) colOf.set(b.key, i + 1)
    cols.push(boxes)
  })
  const arrows = pairs(m).filter((a) => colOf.has(a.from) && colOf.has(a.to))
  const boxAt = (key: string) => cols[colOf.get(key)!]!.find((b) => b.key === key)!
  // an arrow past a network gets a lane between that network's boxes
  for (const a of arrows) {
    a.inside = colOf.get(a.from) === colOf.get(a.to)
    a.back = colOf.get(a.from)! > colOf.get(a.to)!
    const [lo, hi] = a.back ? [a.to, a.from] : [a.from, a.to]
    a.items = [boxAt(lo)]
    for (let c = colOf.get(lo)! + 1; c < colOf.get(hi)!; c++) {
      const lane = blank('lane', a.id, w, LANE)
      cols[c]!.push(lane)
      a.items.push(lane)
    }
    a.items.push(boxAt(hi))
  }

  // the order within each column: what an arrow joins side by side first, then every order tried for fewer crossings
  const segs = arrows.filter((a) => !a.inside).flatMap((a) => a.items.slice(1).map((it, i) => [a.items[i]!, it] as const))
  const near = new Map<Box, Box[]>(cols.flat().map((it) => [it, []]))
  for (const [a, b] of segs) {
    near.get(a)!.push(b)
    near.get(b)!.push(a)
  }
  const colIndex = new Map(cols.flatMap((c, i) => c.map((it) => [it, i] as const)))
  if (segs.length > SEARCHED) {
    for (let pass = 0; pass < 8; pass++)
      for (const c of pass % 2 ? [...cols].reverse() : cols) {
        const rel = new Map(cols.flatMap((x) => x.map((it, i) => [it, (i + 0.5) / x.length] as const)))
        const want = new Map(c.map((it) => [it, near.get(it)!.length ? near.get(it)!.reduce((s, x) => s + rel.get(x)!, 0) / near.get(it)!.length : rel.get(it)!]))
        c.sort((a, b) => want.get(a)! - want.get(b)!)
      }
  } else {
    const cost = () => {
      const pos = new Map(cols.flatMap((c) => c.map((it, i) => [it, i] as const)))
      const rel = (it: Box) => (pos.get(it)! + 0.5) / cols[colIndex.get(it)!]!.length
      let sum = 0
      segs.forEach(([a, b], i) => {
        sum += Math.abs(rel(a) - rel(b))
        for (const [c, d] of segs.slice(i + 1))
          if (colIndex.get(a) === colIndex.get(c) && (pos.get(a)! - pos.get(c)!) * (pos.get(b)! - pos.get(d)!) < 0) sum += 100
      })
      for (const a of arrows)
        if (a.inside) {
          const [x, y] = [pos.get(a.items[0]!)!, pos.get(a.items[1]!)!]
          sum += 30 * (Math.abs(x - y) - 1) + (x > y ? 1 : 0)
        }
      return sum
    }
    let best = cost()
    for (let moved = true; moved; ) {
      moved = false
      for (const c of cols)
        for (let i = 0; i < c.length; i++)
          for (let j = 0; j < c.length; j++) {
            if (i === j) continue
            const was = [...c]
            c.splice(j, 0, ...c.splice(i, 1))
            const now = cost()
            if (now < best - 1e-9) {
              best = now
              moved = true
            } else c.splice(0, c.length, ...was)
          }
    }
  }

  // heights: what an arrow joins stands at one height where there is room
  const tied = new Set(arrows.filter((a) => a.inside).flatMap((a) => [`${a.from} ${a.to}`, `${a.to} ${a.from}`]))
  const room = (a: Box, b: Box) => (a.kind === 'box' && b.kind === 'box' ? (tied.has(`${a.key} ${b.key}`) ? 32 : 18) : a.kind === b.kind ? 6 : 14)
  const height = Math.max(...cols.map((c) => c.reduce((s, it, i) => s + it.h + (i < c.length - 1 ? room(it, c[i + 1]!) : 0), 0)))
  for (const c of cols) {
    for (const it of c) it.want = height / 2
    settle(c, room, height)
  }
  for (let pass = 0; pass < 12; pass++)
    for (const c of pass % 2 ? [...cols].reverse() : cols) {
      for (const it of c) {
        const by = near.get(it)!
        it.want = by.length ? by.reduce((s, x) => s + mid(x), 0) / by.length : mid(it)
      }
      settle(c, room, height)
    }
  cols.forEach((c, i) => c.forEach((it) => Object.assign(it, { x: colX(i), y: Math.round(it.y + PAD + HEAD) })))
  route(arrows, cols, colOf, w, gap, height)
  placeLabels(arrows, cols.flat().filter((it) => it.kind === 'box'))

  const heads = m.networks.map((net, i) => {
    const said = countsOf(net)
    const lines = ['']
    said.forEach((s, k) => {
      const t = s + (k < said.length - 1 ? ',' : '')
      const wide = lines.at(-1) ? `${lines.at(-1)} ${t}` : t
      if (measure(wide, 11, 400) <= w) lines[lines.length - 1] = wide
      else lines.push(t)
    })
    return { x: colX(i + 1), name: clip(net.name, w, (t) => measure(t, 12, 600, true)), lines }
  })
  return { w, heads, arrows, boxes: cols.flat().filter((it) => it.kind === 'box'), width: colX(n) + w + PAD, height: height + 2 * PAD + HEAD }
}
export type HostsLayout = ReturnType<typeof layout>

/** The paths of `arrows`. Where several meet the side of a box they spread along it, in the order of what stands at the other end. */
function route(arrows: Pair[], cols: Box[][], colOf: Map<string, number>, w: number, gap: number, height: number) {
  interface Leg { a: Pair; from: Box; to: Box; y1: number; y2: number }
  const sides = new Map<Box, { l: Leg[]; r: Leg[] }>()
  const legs: Leg[] = arrows.filter((a) => !a.inside).flatMap((a) => a.items.slice(1).map((to, i) => ({ a, from: a.items[i]!, to, y1: mid(a.items[i]!), y2: mid(to) })))
  const side = (it: Box) => sides.get(it) ?? sides.set(it, { l: [], r: [] }).get(it)!
  for (const l of legs) {
    if (l.from.kind === 'box') side(l.from).r.push(l)
    if (l.to.kind === 'box') side(l.to).l.push(l)
  }
  for (const [it, { l, r }] of sides) {
    const spread = (list: Leg[], other: (x: Leg) => Box, put: (x: Leg, y: number) => void) => {
      list.sort((p, q) => mid(other(p)) - mid(other(q)))
      const step = Math.min(20, (it.h - 16) / list.length)
      list.forEach((x, i) => put(x, mid(it) + (i - (list.length - 1) / 2) * step))
    }
    spread(r, (x) => x.to, (x, y) => (x.y1 = y))
    spread(l, (x) => x.from, (x, y) => (x.y2 = y))
  }
  const r = (v: number) => Math.round(v * 10) / 10
  for (const a of arrows) {
    if (a.inside) {
      const [f, t] = [a.items[0]!, a.items[1]!]
      const c = cols[colOf.get(a.from)!]!.filter((x) => x.kind === 'box')
      const down = f.y < t.y
      if (Math.abs(c.indexOf(f) - c.indexOf(t)) === 1) a.path = `M${f.x + w / 2} ${r(down ? f.y + f.h : f.y)}V${r(down ? t.y - 1 : t.y + t.h + 1)}`
      else {
        const x = f.x + w
        const out = r(x + gap * 0.7)
        a.path = `M${x} ${r(mid(f))}C${out} ${r(mid(f))} ${out} ${r(mid(t))} ${x + 1} ${r(mid(t))}`
      }
      continue
    }
    const own = legs.filter((l) => l.a === a)
    // from outside the arrows fan out: the farther one goes, the sooner it turns
    const turn = a.from === OUT ? 0.78 - 0.55 * Math.min(1, Math.abs(own[0]!.y2 - own[0]!.y1) / (height / 2)) : 0.5
    const curve = (x1: number, y1: number, x2: number, y2: number) => `C${r(x1 + (x2 - x1) * turn)} ${r(y1)} ${r(x1 + (x2 - x1) * turn)} ${r(y2)} ${r(x2)} ${r(y2)}`
    const pts = own.map((l) => [l.from.x + l.from.w, l.y1, l.to.x, l.y2] as const)
    const along = a.back ? [...pts].reverse().map(([x1, y1, x2, y2]) => [x2, y2, x1, y1] as const) : pts
    const tip = a.back ? 1 : -1
    a.path = along.map(([x1, y1, x2, y2], i) => (i ? `H${r(x1)}` : `M${r(x1)} ${r(y1)}`) + curve(x1, y1, i === along.length - 1 ? x2 + tip : x2, y2)).join('')
  }
}

type Point = readonly [number, number]

/** The points of a path of `M`, `C`, `H` and `V`, a few pixels apart. */
function pointsOf(path: string): Point[] {
  const out: Point[] = []
  let [x, y] = [0, 0]
  for (const s of path.match(/[MCHV][^MCHV]*/g) ?? []) {
    const v = s.slice(1).trim().split(/ +/).map(Number)
    const [x0, y0] = [x, y]
    if (s[0] === 'H') x = v[0]!
    else if (s[0] === 'V') y = v[0]!
    else [x, y] = [v.at(-2)!, v.at(-1)!]
    if (s[0] === 'M') continue
    const n = Math.ceil(Math.hypot(x - x0, y - y0) / 3) + 1
    for (let i = 0; i <= n; i++) {
      const t = i / n
      const u = 1 - t
      if (s[0] === 'C') out.push([u ** 3 * x0 + 3 * u * u * t * v[0]! + 3 * u * t * t * v[2]! + t ** 3 * x, u ** 3 * y0 + 3 * u * u * t * v[1]! + 3 * u * t * t * v[3]! + t ** 3 * y])
      else out.push([x0 + (x - x0) * t, y0 + (y - y0) * t])
    }
  }
  return out
}

/** A place on each arrow for what is written on it: clear of the boxes, the tips and the other arrows, near the end. */
function placeLabels(arrows: Pair[], boxes: Box[]) {
  const few = arrows.length <= SEARCHED
  const lines = arrows.map((a) => pointsOf(a.path))
  const taken = lines.map((l) => l.at(-1)!)
  const apart = (p: Point, l: Point[]) => l.reduce((m, q) => Math.min(m, Math.hypot(p[0] - q[0], p[1] - q[1])), Infinity)
  arrows.forEach((a, i) => {
    const own = lines[i]!
    const end = own.at(-1)!
    let [most, at] = [-Infinity, own[own.length >> 1]!]
    for (const p of own) {
      if (boxes.some((b) => p[0] > b.x - 9 && p[0] < b.x + b.w + 9 && p[1] > b.y - 9 && p[1] < b.y + b.h + 9)) continue
      const clear = few ? Math.min(16, ...lines.filter((_, k) => k !== i).map((l) => apart(p, l))) : 0
      const score = 3 * clear + 2 * Math.min(22, apart(p, taken)) - 0.02 * Math.hypot(p[0] - end[0], p[1] - end[1])
      if (score > most) [most, at] = [score, p]
    }
    a.label = { x: at[0], y: at[1] }
    taken.push(at)
  })
}

export const countsOf = (net: Omit<Net, 'name'>) =>
  [net.held && `${net.held} held`, net.lost && `${net.lost} lost`, net.reached && `${net.reached} reached`, net.no_way_in && `${net.no_way_in} with no way in`].filter((t) => !!t) as string[]

/** The networks in which nothing is held, as one sentence. */
export function bareWords(m: HostsModel): string {
  const say = (name: string, by: Omit<Net, 'name'>) => `${name} (${countsOf(by).join(', ') || 'no host known'})`
  const named = m.bare.map((n) => say(n.name, n))
  if (m.rest.networks) named.push(say(plural(m.rest.networks, 'more network'), m.rest))
  return named.length ? `Nothing held in ${named.join(', ')}.` : ''
}

export function rowOf(m: HostsModel, s: HostStep, no: string): StepRow {
  const named = (host: string) => {
    const h = m.hosts.find((x) => x.key === host)
    return h ? nameOf(h) : host
  }
  const between = s.between.map((g) => `${word('step-kind', g.kind).toLowerCase()}: ${gainWords(g)}`).join(', then ')
  return {
    no, from: s.from ? { name: named(s.from.host), sub: placeWords(s.from) } : { name: 'From outside', sub: 'nothing held' },
    to: { name: named(s.to.host), sub: placeWords(s.to) }, how: [howWords(s), between && `with ${between}`].filter(Boolean).join(', '),
    proof: proofWords(s.proof), note: noteWords(s.by), finding: s.finding, at: s.at,
  }
}
