// What the two pictures of the Chain page share: text measured and cut for an SVG, and what the server says of a step.
import { onMounted, ref } from 'vue'
import { word } from './words'

export type Measure = (text: string, px: number, weight: number, mono?: boolean) => number

const SANS = "'Inter Variable', ui-sans-serif, system-ui, sans-serif"
const MONO = "'JetBrains Mono Variable', ui-monospace, monospace"

/** The width of a text as the page draws it, null until the fonts are there. */
export function useMeasure() {
  const measure = ref<Measure | null>(null)
  onMounted(async () => {
    await Promise.allSettled(['400 12px', '600 12px'].flatMap((w) => [SANS, MONO].map((f) => document.fonts.load(`${w} ${f}`))))
    const pen = document.createElement('canvas').getContext('2d')
    if (!pen) return
    measure.value = (text, px, weight, mono) => {
      pen.font = `${weight} ${px}px ${mono ? MONO : SANS}`
      return pen.measureText(text).width
    }
  })
  return measure
}

/** What stands for `id` in the picture on the page. */
export const pickAt = (id: string) => document.querySelector<SVGGElement>(`[data-pick="${CSS.escape(id)}"]`)

/** The start of `text` that fits, ending in "…" where that is not all of it. */
export function clip(text: string, width: number, wide: (t: string) => number): string {
  if (wide(text) <= width) return text
  let n = text.length
  while (n > 1 && wide(`${text.slice(0, n)}…`) > width) n--
  return `${text.slice(0, n).trimEnd()}…`
}

/** The words of `text` on lines no wider than `width`. A long word breaks after one of its own separators where it can;
 * what does not fit in `most` lines ends in "…". */
export function wrap(text: string, width: number, most: number, wide: (t: string) => number): string[] {
  const lines = ['']
  for (const part of text.split(/\s+/)) {
    const last = lines.at(-1)!
    const next = last ? `${last} ${part}` : part
    if (wide(next) <= width) {
      lines[lines.length - 1] = next
      continue
    }
    if (lines.length > most) break
    if (last) lines.push('')
    let rest = part
    while (wide(rest) > width && rest.length > 1 && lines.length <= most) {
      let n = rest.length - 1
      while (n > 1 && wide(rest.slice(0, n)) > width) n--
      const at = Math.max(...['/', '.', '-', '_'].map((c) => rest.lastIndexOf(c, n - 1))) + 1
      if (at > n / 2) n = at
      lines[lines.length - 1] = rest.slice(0, n)
      lines.push('')
      rest = rest.slice(n)
    }
    lines[lines.length - 1] = rest
  }
  return lines.length <= most ? lines : [...lines.slice(0, most - 1), clip(`${lines[most - 1]}…`, width, wide)]
}

/** A thing the run gained, as `web/foothold_map.py` names it. */
export interface Gained {
  kind: string
  host: string
  service: string // "" for the machine itself, and for what stands on no service
  level?: string
  type?: string | null
  user?: string | null
  ref?: string
  title?: string
}

/** Who says where a step starts and how it was gained. */
export interface Told {
  by: string // "" where nobody knows the start
  via: string // a session's words
  how: string
  finding: string | null
  used: string | null
  at: string
}

/** What a step is, in words. Titles, accounts and techniques are a session's or a target's own and are drawn as text. */
export function gainWords(g: Gained): string {
  if (g.kind === 'access') return `${word('foothold-on', g.level ?? '')} the ${g.service ? 'service' : 'machine'}`
  if (g.kind === 'secret') return `${g.type ? word('cred-type', g.type) : 'secret'}${g.user ? ` of ${g.user}` : ''}`
  return g.title ?? ''
}

export const howWords = (t: Pick<Told, 'via' | 'how'>) => t.via || (t.how && word('step-how', t.how))

/** Whether code worked out where a step starts: its arrow is dashed. */
export const workedOut = (by: string) => by === 'credential' || by === 'support'

/** A row of the table of steps under a picture. */
export interface StepRow {
  no: string
  from: { name: string; sub: string }
  to: { name: string; sub: string }
  how: string
  proof: string
  note: string
  finding: string | null
  at: string
}

export const proofWords = (proof: string | null) => (proof ? word('step-proof', proof) : '')
export const noteWords = (by: string) => (by && by !== 'link' ? word('step-by', by) : '')
