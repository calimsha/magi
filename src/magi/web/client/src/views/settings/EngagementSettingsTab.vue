<script setup lang="ts">
// An engagement's Settings tab, one section at a time (`?sub=`). What the operator typed lives in `drafts`, apart from
// the model, so that a new read never loses an edit. Leaving the tab with unsaved edits asks first.
import { computed, onBeforeUnmount, onMounted, reactive, ref, useTemplateRef, watch } from 'vue'
import { onBeforeRouteLeave, RouterLink, useRoute, useRouter } from 'vue-router'
import Differs from '@/components/settings/Differs.vue'
import BriefSection from '@/components/settings/eng/BriefSection.vue'
import CredsSection from '@/components/settings/eng/CredsSection.vue'
import DangerSection from '@/components/settings/eng/DangerSection.vue'
import FilesSection from '@/components/settings/eng/FilesSection.vue'
import PodSection from '@/components/settings/eng/PodSection.vue'
import ScopeSection from '@/components/settings/eng/ScopeSection.vue'
import SettingsCard from '@/components/settings/eng/SettingsCard.vue'
import { confirmAction } from '@/lib/confirm'
import { useEngagement } from '@/lib/engagement'
import { useResource } from '@/lib/live'
import { edit, readEngSettings, type Drafts } from '@/lib/settings'
import { refreshShell } from '@/lib/shell'
import { cn } from '@/lib/utils'

const route = useRoute()
const router = useRouter()
const { eng, frame, signals } = useEngagement()

const model = useResource(() => readEngSettings(eng))
watch(
  () => signals.write,
  () => void model.reload(),
)
const m = computed(() => model.data.value)

// ---- the section: the one `?sub=` names, else the first
const sub = computed(() => {
  const keys = Object.keys(m.value?.subs ?? {})
  const q = route.query.sub
  const want = Array.isArray(q) ? q[0] : q
  return want && keys.includes(want) ? want : (keys[0] ?? '')
})
const group = computed(() => m.value?.groups.find((g) => g.id === sub.value) ?? null)

// ---- the drafts, by setting key, kept across the sections until they are saved or discarded
const drafts = reactive<Drafts>({})
const dirtyIn = computed(() => {
  const out: Record<string, number> = {}
  for (const g of m.value?.groups ?? []) out[g.id] = g.cards.flatMap((c) => c.rows).filter((r) => r.key in drafts).length
  return out
})

function discard(keys: string[]) {
  for (const key of keys) delete drafts[key]
}
const briefPane = useTemplateRef<InstanceType<typeof BriefSection>>('brief')
/** After a write. The drafts it settled go last, so that no field shows its old value in between. */
async function wrote(keys: string[] = []) {
  await Promise.all([model.reload(), frame.reload(), briefPane.value?.reload()])
  discard(keys)
}

// ---- leaving with unsaved settings, or with text in an editor that is not on disk
const departed = ref(false)
const filesPane = useTemplateRef<InstanceType<typeof FilesSection>>('files')
const unsaved = () => !departed.value && (Object.keys(drafts).length > 0 || !!filesPane.value?.dirty())
onBeforeRouteLeave(() => (unsaved() ? confirmAction('Leave Settings?', 'Edits you have not saved are lost.', 'Leave') : true))
function warn(e: BeforeUnloadEvent) {
  if (unsaved()) e.preventDefault()
}
onMounted(() => window.addEventListener('beforeunload', warn))
onBeforeUnmount(() => window.removeEventListener('beforeunload', warn))

/** The engagement was archived or deleted. */
async function gone() {
  departed.value = true
  await refreshShell()
  await router.push('/')
}
</script>

<template>
  <div v-if="model.error.value && !m" class="mx-auto max-w-7xl px-6 pt-6 pb-12 text-bad lg:px-10">{{ model.error.value }}</div>
  <div v-else-if="!m" class="mx-auto max-w-7xl px-6 pt-6 pb-12 text-sm text-muted-foreground lg:px-10">Reading the settings…</div>
  <div v-else class="mx-auto grid max-w-7xl gap-8 px-6 pt-6 pb-12 lg:grid-cols-[220px_minmax(0,1fr)] lg:px-10">
    <nav aria-label="Settings sections" class="space-y-5">
      <div v-for="g in m.nav" :key="g.title">
        <p class="display mb-1.5 px-3 text-xs font-semibold text-faint">{{ g.title }}</p>
        <ul class="flex flex-wrap gap-1 lg:flex-col lg:gap-0.5">
          <li v-for="it in g.items" :key="it.key">
            <RouterLink
              :to="{ query: { sub: it.key } }"
              :aria-current-value="sub === it.key ? 'page' : 'false'"
              :class="
                cn(
                  'flex items-center gap-2 rounded-md px-3 py-1.5 text-sm text-muted-foreground transition-colors hover:bg-muted hover:text-foreground',
                  sub === it.key && 'bg-muted text-foreground',
                )
              "
            >
              <span class="truncate">{{ it.title }}</span>
              <span v-if="it.count != null" class="ml-auto rounded-full bg-background px-1.5 text-xs text-muted-foreground">{{
                it.count
              }}</span>
              <span v-if="dirtyIn[it.key]" class="size-1.5 shrink-0 rounded-full bg-primary" title="unsaved changes" />
            </RouterLink>
          </li>
        </ul>
      </div>
    </nav>

    <div :id="`set-${sub}`" class="min-w-0 space-y-6">
      <p v-if="model.error.value" role="alert" class="rounded-md border border-bad/45 px-3 py-2 text-sm text-bad">
        {{ model.error.value }}
      </p>
      <p v-if="m.kept" role="alert" class="rounded-md border border-warn/45 px-3 py-2 text-sm break-words text-warn">
        The running run keeps its previous settings and scope: {{ m.kept }}
      </p>
      <div v-if="m.problems.length" role="alert" class="rounded-md border border-warn/45 px-3 py-2 text-sm text-warn">
        <p class="font-medium">Problems that keep this engagement from running</p>
        <ul class="mt-1 list-disc space-y-0.5 pl-5">
          <li v-for="(p, i) in m.problems" :key="`${i}:${p}`" class="break-words">{{ p }}</li>
        </ul>
      </div>

      <Differs :rows="m.differs" :to="(section) => ({ query: { sub: section } })" />
      <FilesSection v-show="sub === 'files'" ref="files" @changed="wrote()" />
      <BriefSection v-if="sub === 'files'" ref="brief" :model="m" />
      <DangerSection v-if="sub === 'danger'" :model="m" @gone="gone" />
      <template v-else-if="group">
        <ScopeSection v-if="sub === 'scope'" :model="m" @changed="wrote()" />
        <PodSection v-else-if="sub === 'pod'" :model="m" @changed="wrote()" />
        <SettingsCard
          v-for="c in group.cards"
          :key="c.title"
          :title="c.title"
          :rows="c.rows"
          :drafts="drafts"
          :a="m.a"
          @edit="(row, v) => edit(drafts, row, v)"
          @discard="discard"
          @wrote="wrote"
        />
        <p v-if="sub === 'budgets'" class="text-xs text-muted-foreground">
          Fresh sessions so far: {{ m.control.spawns_used ?? 0 }} · last checkpoint at session {{ m.control.last_checkpoint_at ?? 0 }}.
        </p>
        <CredsSection v-if="sub === 'roe'" :model="m" @changed="wrote()" />
      </template>
    </div>
  </div>
</template>
