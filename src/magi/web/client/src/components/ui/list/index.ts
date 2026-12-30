import type { RouteLocationRaw } from 'vue-router'
import type { Sev } from '@/lib/types'

// The patterns a page of lists is made of: lines in groups, the pane of the open one beside them, and what a pane
// holds.
export { default as Chip } from './Chip.vue'
export { default as Command } from './Command.vue'
export { default as Fact } from './Fact.vue'
export { default as Facts } from './Facts.vue'
export { default as Fold } from './Fold.vue'
export { default as Groups } from './Groups.vue'
export { default as Line } from './Line.vue'
export { default as Lines } from './Lines.vue'
export { default as More } from './More.vue'
export { default as Pane } from './Pane.vue'
export { default as Prose } from './Prose.vue'
export { default as SearchBar } from './SearchBar.vue'
export { default as Segments } from './Segments.vue'
export { default as Split } from './Split.vue'

/** The look of an input field. */
export const FIELD =
  'h-10 rounded-md border border-input bg-card px-2 text-base focus:border-ring focus:outline-none sm:h-8 sm:text-sm'

/** `you` marks what the operator has to act on. A severity's colour is used for that severity alone. */
export type ChipTone = 'ok' | 'warn' | 'bad' | 'you' | 'muted' | Sev
export interface ChipText {
  text: string
  tone: ChipTone
}

export interface LineRow {
  id: string
  name: string
  where: string
  dot: string // the class of its colour
  says: string // what the dot's colour means
  chips: ChipText[]
  end?: string // what stands at the line's end in place of the id
  mono?: boolean // the name is a host or a path, and `where` is words
  under?: boolean // it belongs to the line above it
}

export interface LineGroup {
  key: string
  label: string
  total: number // the lines that match the filter
  of: number // the lines the group holds
  left: number // the matching lines that `lines` lacks
  open: boolean
  lines: LineRow[]
  note?: string // shown on the heading, after the count
  rule?: string // a text the list draws as a rule above the group
  hint?: string // what is said once of all its lines
}

/** A view of a page. */
export interface Segment {
  key: string
  label: string
  to?: RouteLocationRaw // its route, when that is not the page's with `?sub=`
}

// the lines a group opens with and those a further page brings, the same as in `web/tabs/findings.py`
export const GROUP = 10
export const MORE = 50
