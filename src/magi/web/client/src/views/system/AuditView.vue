<script setup lang="ts">
// The audit log, newest first, its filters and page in the URL. An archive's name as the engagement reads that
// archive's own trail, and any other value filters the trail of the engagements root.
import { ChevronLeft, ChevronRight, RefreshCw } from '@lucide/vue'
import { computed, watch } from 'vue'
import HostAction from '@/components/system/HostAction.vue'
import { Button } from '@/components/ui/button'
import { Chip, FIELD } from '@/components/ui/list'
import { get } from '@/lib/api'
import { plural } from '@/lib/format'
import { useResource } from '@/lib/live'
import { useQueryFilter } from '@/lib/queryFilter'
import { auditTime, hostModel, outcomeTone, type AuditModel } from '@/lib/system'

const host = useResource(hostModel)
const filter = useQueryFilter(['engagement', 'action', 'outcome', 'page'])

const log = useResource(() =>
  get<AuditModel>('/api/audit', {
    engagement: filter.value('engagement'),
    action: filter.value('action'),
    outcome: filter.value('outcome'),
    page: filter.value('page'),
  }),
)
const m = computed(() => log.data.value)
watch(() => filter.route.query, () => void log.reload())
const engagement = computed(() => filter.value('engagement') ?? '')
const outcome = computed(() => filter.value('outcome') ?? '')
const action = computed(() => filter.value('action') ?? '')
const names = computed(() => new Map(m.value?.actions.map((a) => [a.id, a.label])))
const actions = computed(() => [...(m.value?.actions ?? [])].sort((a, b) => a.label.localeCompare(b.label)))

function pick(key: 'engagement' | 'action' | 'outcome', e: Event) {
  if (e.target instanceof HTMLSelectElement) filter.set({ [key]: e.target.value || undefined })
}

const from = computed(() => (m.value ? (m.value.page - 1) * m.value.size + 1 : 0))
const to = computed(() => (m.value ? from.value + m.value.rows.length - 1 : 0))
// an engagement that a link names and the lists do not hold stays selectable
const extra = computed(
  () =>
    !!engagement.value &&
    (!m.value ||
      (engagement.value !== m.value.no_engagement &&
        !m.value.engagements.includes(engagement.value) &&
        !m.value.archives.includes(engagement.value))),
)

const go = (page: number) => filter.set({ page: page > 1 ? String(page) : undefined })
</script>

<template>
  <div class="mx-auto max-w-7xl px-6 pt-6 pb-12 lg:px-10">
    <header class="mb-6">
      <h1 class="display text-xl font-semibold">Audit log</h1>
      <p class="mt-1 text-sm text-muted-foreground">
        Every command, every change made through the web and every terminal opened, refused ones included, newest first.
      </p>
    </header>
    <div class="mb-4 flex flex-wrap items-center gap-x-3 gap-y-2 text-xs text-muted-foreground">
      <HostAction :a="host.data.value?.a" slug="audit-sweep" @done="log.reload()" />
      <span class="min-w-0 flex-1"
        >Archive, restore and delete move or remove an engagement's lines themselves; this files what is left, such as the
        lines of an engagement removed by hand.</span
      >
      <Button variant="outline" size="sm" @click="log.reload()">
        <RefreshCw /> Read again
      </Button>
    </div>

    <form class="mb-4 flex flex-wrap items-end gap-3" @submit.prevent>
      <label class="grid gap-1 text-xs text-muted-foreground">
        Engagement
        <select
          :key="m ? 'loaded' : 'loading'"
          :value="engagement"
          :class="[FIELD, 'w-64']"
          @change="pick('engagement', $event)"
        >
          <option value="">any</option>
          <option v-if="m" :value="m.no_engagement">none (login, settings, stack)</option>
          <optgroup v-if="m?.engagements.length" label="Engagements in the trail">
            <option v-for="e in m.engagements" :key="e" :value="e">{{ e }}</option>
          </optgroup>
          <optgroup v-if="m?.archives.length" label="Archived: its own lines">
            <option v-for="e in m.archives" :key="e" :value="e">{{ e }}</option>
          </optgroup>
          <option v-if="extra" :value="engagement">{{ engagement }}</option>
        </select>
      </label>
      <label class="grid gap-1 text-xs text-muted-foreground">
        Action
        <select :key="m ? 'loaded' : 'loading'" :value="action" :class="[FIELD, 'w-72']" @change="pick('action', $event)">
          <option value="">any</option>
          <option v-for="a in actions" :key="a.id" :value="a.id">{{ a.label === a.id ? a.id : `${a.label} (${a.id})` }}</option>
          <option v-if="action && !names.has(action)" :value="action">{{ action }}</option>
        </select>
      </label>
      <label class="grid gap-1 text-xs text-muted-foreground">
        Outcome
        <select
          :key="m ? 'loaded' : 'loading'"
          :value="outcome"
          :class="[FIELD, 'w-32']"
          @change="pick('outcome', $event)"
        >
          <option value="">any</option>
          <option v-for="o in m?.outcomes ?? []" :key="o" :value="o">{{ o }}</option>
        </select>
      </label>
    </form>

    <div v-if="m && m.rows.length">
      <div class="mb-2 flex flex-wrap items-center gap-x-3 gap-y-1 text-xs text-muted-foreground">
        <span>
          {{ from }}–{{ to }} of {{ plural(m.total, 'line') }}{{ m.filtered ? ' matching' : '' }} · engagements/{{ m.file
          }}<template v-if="m.truncated"> · only the newest 32 MiB of the file are read</template>
        </span>
        <nav class="ml-auto flex items-center gap-1.5" aria-label="audit pages">
          <Button v-if="m.page > 1" variant="outline" size="sm" @click="go(m.page - 1)">
            <ChevronLeft /> Newer
          </Button>
          <span>page {{ m.page }} of {{ m.pages }}</span>
          <Button v-if="m.page < m.pages" variant="outline" size="sm" @click="go(m.page + 1)">
            Older <ChevronRight />
          </Button>
        </nav>
      </div>
      <div class="overflow-x-auto rounded-lg border border-border bg-card">
        <table class="w-full text-left text-sm">
          <thead class="border-b border-border text-xs tracking-wider text-faint uppercase">
            <tr>
              <th class="px-3 py-2 font-medium">When (UTC)</th>
              <th class="px-3 py-2 font-medium">Action</th>
              <th class="px-3 py-2 font-medium">Engagement</th>
              <th class="px-3 py-2 font-medium">Detail</th>
              <th class="px-3 py-2 font-medium">Outcome</th>
            </tr>
          </thead>
          <tbody class="divide-y divide-border align-top">
            <tr v-for="(r, i) in m.rows" :key="`${r.ts}-${i}`">
              <td class="px-3 py-2 whitespace-nowrap">
                <div class="font-mono text-xs">
                  <span class="text-faint">{{ auditTime(r.ts)[0] }}</span> {{ auditTime(r.ts)[1] }}
                </div>
                <div class="text-xs text-faint" :title="r.ua">{{ r.client }}</div>
              </td>
              <td class="px-3 py-2">
                <div v-for="(a, n) in (r.action ?? '').split('; ')" :key="n">
                  <template v-if="names.has(a) && names.get(a) !== a">{{ names.get(a) }}<br /></template>
                  <code class="text-xs break-all text-code">{{ a }}</code>
                </div>
              </td>
              <td class="px-3 py-2 text-xs whitespace-nowrap">
                <button
                  v-if="r.engagement"
                  class="text-primary hover:underline"
                  :title="`Only ${r.engagement}`"
                  @click="filter.set({ engagement: r.engagement || undefined })"
                >
                  {{ r.engagement }}
                </button>
                <span v-else class="text-faint">—</span>
              </td>
              <td class="px-3 py-2 text-xs break-words">
                {{ r.detail }}
                <details v-if="Object.keys(r.form ?? {}).length" class="mt-1">
                  <summary class="cursor-pointer text-faint">form</summary>
                  <code v-for="[k, v] in Object.entries(r.form ?? {})" :key="k" class="mr-2 inline-block break-all">
                    {{ k }}={{ v }}
                  </code>
                </details>
              </td>
              <td class="px-3 py-2 whitespace-nowrap">
                <Chip v-if="r.outcome" :tone="outcomeTone(r.outcome)">{{ r.outcome }}</Chip>
                <span v-else class="text-faint" title="Not recorded on lines this old">—</span>
                <span v-if="r.status" class="ml-1.5 text-xs text-faint">{{ r.status }}</span>
              </td>
            </tr>
          </tbody>
        </table>
      </div>
    </div>
    <div v-else-if="m" class="flex items-center gap-3 rounded-lg border border-dashed border-border px-5 py-6 text-sm text-muted-foreground">
      {{ m.filtered ? 'No audit line matches these filters.' : 'Nothing recorded yet.' }}
      <Button v-if="m.filtered" variant="outline" size="sm" @click="filter.clear()">Clear filters</Button>
    </div>
    <p v-else-if="log.error.value" class="text-sm text-bad">{{ log.error.value }}</p>
    <p v-else class="text-sm text-muted-foreground">Reading the log…</p>
  </div>
</template>
