// The state of the harness settings page, which its components share: the section as it was read, and apart from it the
// operator's drafts, so that a reload never loses what was typed.
import { computed, inject, provide, reactive, ref, shallowRef, watch, type InjectionKey } from 'vue'
import { say } from '@/lib/act'
import { ApiError } from '@/lib/api'
import { confirmAction } from '@/lib/confirm'
import {
  addEntry,
  deleteEntry,
  readHarnessSection,
  saveSection,
  edit,
  edits,
  type Drafts,
  type HColl,
  type HNode,
  type HSection,
  type Row,
} from '@/lib/settings'
import type { Json } from '@/lib/types'

/** Every field that a save of `node` may carry: those of its collections' entries too, but not of their new-entry
 * forms. */
export function walkFields(node: HNode): Row[] {
  return [...node.fields, ...node.children.flatMap(walkFields), ...node.colls.flatMap((c) => c.entries.flatMap(walkFields))]
}

export const errorText = (e: unknown) => (e instanceof Error ? e.message : String(e))

// ---- the editor

/** A refused write. */
export interface Refusal {
  what: 'Not saved' | 'Not deleted'
  lines: string[] // each as `key.path: problem`
}

export interface HarnessEditor {
  readonly data: HSection | null // null until the first answer and while another section loads
  // what the frame around a section shows, kept while another section loads
  readonly groups: HSection['groups']
  readonly hpath: string
  readonly cfgError: string | null
  readonly loading: boolean
  readonly error: string | null // a read that failed, while the page keeps showing the last one
  readonly missing: boolean // the server has no such section
  readonly saving: boolean
  readonly refusal: Refusal | null
  /** The file changed since the page read it. The drafts stay, and the next Save writes them over the change. */
  readonly notice: string | null
  readonly count: number // the fields that the next Save writes
  readonly drafts: Drafts
  give(f: Row, v: Json): void
  problems(f: Row): string[] // those that a refused write named for the field
  reload(): Promise<void>
  save(): Promise<void>
  discard(): Promise<void>
  remove(entry: HNode): Promise<void>
  /** Adds an entry to `coll`. Returns the problems of a refusal, none when it was added. */
  add(coll: HColl, name: string, values: Record<string, Json>): Promise<string[]>
}

/** The editor of the section that `section` returns, read again whenever that changes. */
export function createHarnessEditor(section: () => string): HarnessEditor {
  const data = shallowRef<HSection | null>(null)
  const groups = shallowRef<HSection['groups']>([])
  const hpath = ref('')
  const cfgError = ref<string | null>(null)
  const loading = ref(false)
  const error = ref<string | null>(null)
  const missing = ref(false)
  const saving = ref(false)
  const refusal = ref<Refusal | null>(null)
  const notice = ref<string | null>(null)
  const drafts = reactive<Drafts>({})
  let seq = 0

  const fields = computed(() => (data.value?.page ? walkFields(data.value.page) : []))

  const count = computed(() => fields.value.filter((f) => f.key in drafts).length)

  const named = computed(() => {
    const out = new Map<string, string[]>()
    for (const line of refusal.value?.lines ?? []) {
      const key = line.split(': ', 1)[0] // the key path the problem names
      for (const f of fields.value) {
        if (key === f.key || key.startsWith(`${f.key}.`)) out.set(f.key, [...(out.get(f.key) ?? []), line])
      }
    }
    return out
  })
  function problems(f: Row): string[] {
    const lines = named.value.get(f.key) ?? []
    return [...new Set(lines.map((line) => (line.startsWith(`${f.key}: `) ? line.slice(f.key.length + 2) : line)))]
  }

  function clearEdits() {
    for (const k of Object.keys(drafts)) delete drafts[k]
    refusal.value = null
    notice.value = null
  }

  async function reload() {
    const mine = ++seq
    loading.value = true
    try {
      const d = await readHarnessSection(section())
      if (mine !== seq) return
      data.value = d
      groups.value = d.groups
      hpath.value = d.hpath
      cfgError.value = d.cfg_error
      error.value = null
      missing.value = false
    } catch (e) {
      if (mine !== seq) return
      if (e instanceof ApiError && e.status === 404) {
        missing.value = true
        data.value = null
      } else error.value = errorText(e)
    } finally {
      if (mine === seq) loading.value = false
    }
  }

  async function save() {
    const d = data.value
    if (!d || saving.value || !count.value) return
    const at = section()
    saving.value = true
    notice.value = null
    refusal.value = null
    try {
      const o = await saveSection(d.section, Object.fromEntries(edits(fields.value, drafts)), d.version)
      if (at !== section()) return
      if (o.ok) {
        say(o.message)
        await reload()
        clearEdits()
      } else if (o.stale) {
        notice.value = o.message
        say(o.message, true)
        await reload()
      } else {
        refusal.value = { what: 'Not saved', lines: o.problems.length ? o.problems : [o.message] }
        say(o.message, true)
      }
    } catch (e) {
      say(errorText(e), true)
    } finally {
      saving.value = false
    }
  }

  async function discard() {
    clearEdits()
    await reload()
  }

  async function remove(entry: HNode) {
    const d = data.value
    if (!d || saving.value) return
    const ok = await confirmAction(`Delete ${entry.path.join('.')} from harness.yaml?`, 'Unsaved edits on this page are lost.', 'Delete')
    if (!ok) return
    const at = section()
    saving.value = true
    try {
      const o = await deleteEntry(at, entry.path, 'yes', d.version)
      if (at !== section()) return
      if (o.ok) {
        say(o.message)
        await reload()
        clearEdits()
      } else {
        refusal.value = { what: 'Not deleted', lines: o.problems.length ? o.problems : [o.message] }
        say(o.message, true)
        if (o.stale) await reload()
      }
    } catch (e) {
      say(errorText(e), true)
    } finally {
      saving.value = false
    }
  }

  async function add(coll: HColl, name: string, values: Record<string, Json>): Promise<string[]> {
    const d = data.value
    if (!d) return []
    try {
      const o = await addEntry(section(), coll.path, name, values, d.version)
      say(o.message, !o.ok)
      if (o.ok || o.stale) await reload()
      if (o.ok) return []
      return o.problems.length ? o.problems : [o.message]
    } catch (e) {
      say(errorText(e), true)
      return [errorText(e)]
    }
  }

  watch(
    section,
    () => {
      clearEdits()
      data.value = null
      error.value = null
      missing.value = false
      void reload()
    },
    { immediate: true },
  )

  return {
    get data() {
      return data.value
    },
    get groups() {
      return groups.value
    },
    get hpath() {
      return hpath.value
    },
    get cfgError() {
      return cfgError.value
    },
    get loading() {
      return loading.value
    },
    get error() {
      return error.value
    },
    get missing() {
      return missing.value
    },
    get saving() {
      return saving.value
    },
    get refusal() {
      return refusal.value
    },
    get notice() {
      return notice.value
    },
    get count() {
      return count.value
    },
    drafts,
    give: (f, v) => edit(drafts, f, v),
    problems,
    reload,
    save,
    discard,
    remove,
    add,
  }
}

const KEY: InjectionKey<HarnessEditor> = Symbol('harness-editor')

export function provideHarnessEditor(section: () => string): HarnessEditor {
  const editor = createHarnessEditor(section)
  provide(KEY, editor)
  return editor
}

export function useHarnessEditor(): HarnessEditor {
  const editor = inject(KEY)
  if (!editor) throw new Error('useHarnessEditor outside the harness Settings page')
  return editor
}
