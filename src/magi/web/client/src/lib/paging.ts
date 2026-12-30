// The lists the server pages, one more page at a time. A reload keeps the pages on show.
import { computed } from 'vue'
import { useResource, type Resource } from './live'

/** A page of a list. The server answers a page past the last with the last. */
export interface ServerPage<T> {
  page: number // from 1
  pages: number
  size: number // the rows of a full page
  total: number
  rows: T[]
}

/** A list paged by number, whose pages on show read as one. */
export function usePages<T, M extends ServerPage<T>>(read: (page: number) => Promise<M>) {
  let pages = 1
  const res = useResource<M>(async () => {
    const got = await Promise.all(Array.from({ length: pages }, (_, i) => read(i + 1)))
    return { ...got.at(-1)!, rows: got.filter((p, i) => p.page === i + 1).flatMap((p) => p.rows) }
  })
  const left = computed(() => (res.data.value ? res.data.value.total - res.data.value.rows.length : 0))
  const go = (n: number) => {
    pages = n
    return res.reload()
  }
  return { ...res, left, more: () => go(pages + 1), restart: () => go(1) }
}

/** A history, newest first, that only gains records. `more` reads the page before the last record, or before the
 * position the last page named. A reload starts again at the newest page when more came than a page holds. */
export function useHistory<T extends { seq: number | string }, M extends { rows: T[]; more?: string | boolean }>(read: (before?: T['seq']) => Promise<M>) {
  let anew = false
  const res: Resource<M> = useResource<M>(async () => {
    const start = anew
    const m = await read()
    if (start) anew = false
    const held = start ? null : res.data.value
    const at = held ? held.rows.findLastIndex((r) => r.seq === m.rows.at(-1)?.seq) : -1
    return at < 0 ? m : { ...m, rows: [...m.rows, ...held!.rows.slice(at + 1)], more: held!.more }
  })
  async function more() {
    const was = res.data.value
    const last = was?.rows.at(-1)?.seq
    const before = typeof was?.more === 'string' ? (was.more as T['seq']) : last
    if (before === undefined) return
    try {
      const older = await read(before)
      const now = res.data.value!
      if (now.rows.at(-1)?.seq === last && now.more === was!.more) res.data.value = { ...now, rows: [...now.rows, ...older.rows], more: older.more }
    } catch (e) {
      res.error.value = e instanceof Error ? e.message : String(e)
    }
  }
  /** Reads the newest page alone, for another filter. */
  const restart = () => {
    anew = true
    return res.reload()
  }
  return { ...res, more, restart }
}
