// A list the server gives in groups: the first lines of each and, once asked for, the further pages of a group. A
// reload reads every page on show again.
import { computed, nextTick, reactive } from 'vue'
import { GROUP, MORE, type LineGroup } from '@/components/ui/list'
import { useResource, type Resource } from './live'

export interface GroupedRow {
  id: string
  name: string
  where: string
}

export interface Grouped<T> {
  total: number // the rows under the filter
  of: number // the rows there are
  tally: Record<string, number> // the rows there are in each group
  groups: { key: string; total: number; left: number; rows: T[] }[]
}

type Asked = { group?: string; page?: number }

export function useGrouped<T extends { id: string } | { hash: string }, M extends Grouped<T>>(
  read: (asked: Asked) => Promise<M>,
): Resource<M> & { more: (key: string) => Promise<void>; restart: () => Promise<void> } {
  const further = reactive<Record<string, number>>({})
  const res = useResource<M>(async () => {
    const asked = Object.entries(further).flatMap(([group, n]) => Array.from({ length: n }, (_, i) => ({ group, page: i + 2 })))
    const [first, ...pages] = await Promise.all([read({}), ...asked.map(read)])
    if (!pages.length) return first!
    const groups = first!.groups.map((g) => {
      const next = pages.flatMap((p) => p.groups).filter((x) => x.key === g.key)
      return next.length ? { ...g, left: next.at(-1)!.left, rows: [...g.rows, ...next.flatMap((x) => x.rows)] } : g
    })
    return { ...first!, groups }
  })

  /** Shows the next page of the group `key` and moves the focus to its first line. */
  async function more(key: string) {
    const rows = () => res.data.value?.groups.find((g) => g.key === key)?.rows ?? []
    const held = rows().length
    further[key] = (further[key] ?? 0) + 1
    await res.reload()
    await nextTick()
    const first = rows()[held]
    if (first) document.getElementById(`line-${'id' in first ? first.id : first.hash}`)?.focus()
  }

  /** Shows the first lines alone again, for another filter. */
  async function restart() {
    for (const key of Object.keys(further)) delete further[key]
    await res.reload()
  }

  return { ...res, more, restart }
}

/** Groups the page holds whole, each cut at its first lines. `more` shows the next lines of a group. */
export function useCut(groups: () => (Omit<LineGroup, 'total' | 'of' | 'left' | 'open'> & { open?: boolean; of?: number })[]) {
  const shown = reactive<Record<string, number>>({})
  const cut = computed<LineGroup[]>(() =>
    groups()
      .filter((g) => g.lines.length)
      .map((g) => {
        const lines = g.lines.slice(0, shown[g.key] ?? GROUP)
        const total = g.lines.length
        return { ...g, open: g.open ?? true, of: g.of ?? total, total, lines, left: total - lines.length }
      }),
  )
  return { groups: cut, more: (key: string) => void (shown[key] = (shown[key] ?? GROUP) + MORE) }
}
