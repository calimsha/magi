// A filter that lives in the URL's query, so that a page can be shared.
import { computed, ref, watch, type Ref } from 'vue'
import { useRoute, useRouter, type LocationQuery, type LocationQueryRaw, type RouteLocationRaw } from 'vue-router'
import { DEBOUNCE_MS, useDebounced } from './utils'

const str = (v: unknown) => (typeof v === 'string' && v ? v : undefined)

export const listOf = (v: unknown): string[] => (str(v) ?? '').split(',').filter(Boolean)

/** The filter over the query keys `keys`. The keys `pages` hold the page numbers of its lists. */
export function useQueryFilter<K extends string>(keys: readonly K[], pages: readonly string[] = ['page']) {
  const route = useRoute()
  const router = useRouter()
  // the query as last written, which the route may not show yet when two fields settle together
  let written: LocationQuery = route.query
  watch(
    () => route.query,
    (q) => (written = q),
  )

  const value = (key: K) => str(route.query[key])

  /** Sets the keys of `patch`, an empty value clearing its key. A patch of anything but page keys changes the filter,
   * so the lists start again at their first page. */
  function set(patch: Record<string, string | undefined>) {
    const query: LocationQueryRaw = { ...written }
    if (Object.keys(patch).some((k) => !pages.includes(k))) for (const k of pages) delete query[k]
    for (const [k, v] of Object.entries(patch)) {
      if (v) query[k] = v
      else delete query[k]
    }
    written = query as LocationQuery
    void router.replace({ path: route.path, query, hash: route.hash })
  }

  const clear = () => set(Object.fromEntries(keys.map((k) => [k, undefined])))

  /** The text of a box for `key`, written to the URL `ms` after the last keystroke and rewritten when the URL changes.
   * The v-model of a number input holds a number, so the value is read as text. */
  function bound(key: K, ms = DEBOUNCE_MS): Ref<string | number> {
    const text = ref<string | number>(value(key) ?? '')
    watch(text, useDebounced((t: string | number) => set({ [key]: String(t).trim() || undefined }), ms))
    watch(
      () => value(key),
      (v) => {
        if ((v ?? '') !== String(text.value).trim()) text.value = v ?? ''
      },
    )
    return text
  }

  return { route, value, set, clear, bound }
}

/** The thing open beside a list, which the query's `id` names, and the routes to one and back. The keys `own` belong to
 * the open thing, so another starts without them. */
export function useOpen(own: string[] = []) {
  const route = useRoute()
  const without = Object.fromEntries(own.map((k) => [k, undefined]))
  const to = (id?: string): RouteLocationRaw => ({ query: { ...route.query, ...without, id } })
  return { open: computed(() => str(route.query.id) ?? null), to, back: computed(() => to()) }
}
