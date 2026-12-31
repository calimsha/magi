<script setup lang="ts">
// The engagement's header: its state in one line that opens onto the whole, the registry's next command as the primary
// action, the pod with what can be done to it, and the tabs.
import { ChevronDown } from '@lucide/vue'
import { computed, ref } from 'vue'
import { RouterLink, useRoute, useRouter } from 'vue-router'
import Action from '@/components/action/Action.vue'
import ActionRow from '@/components/action/ActionRow.vue'
import ArchiveDialog from '@/components/magi/ArchiveDialog.vue'
import NextStep from '@/components/magi/NextStep.vue'
import SpendBreakdown from '@/components/magi/SpendBreakdown.vue'
import { Button, buttonVariants } from '@/components/ui/button'
import { DropdownMenu, DropdownMenuContent, DropdownMenuItem, DropdownMenuTrigger } from '@/components/ui/dropdown-menu'
import { Fact, Facts } from '@/components/ui/list'
import { Popover, PopoverContent, PopoverTrigger } from '@/components/ui/popover'
import { TAB, useEngagement } from '@/lib/engagement'
import { money, plural } from '@/lib/format'
import { refreshShell } from '@/lib/shell'
import { cn } from '@/lib/utils'
import { word } from '@/lib/words'

const route = useRoute()
const router = useRouter()
const { eng, frame } = useEngagement()
const f = computed(() => frame.data.value)
const st = computed(() => f.value?.status ?? null)
const base = computed(() => `/e/${eng.type}/${eng.slug}`)

const tabs = computed(() =>
  (f.value?.tabs ?? [])
    .flatMap((t) => (t === 'intel' && f.value?.archived ? TAB.intel!.slice(0, 1) : (TAB[t] ?? [])))
    .map((t) => {
      const to = base.value + t.path
      return { ...t, to, current: t.path ? [t.path, t.also].some((p) => p && route.path.startsWith(base.value + p)) : route.path === to }
    }),
)

const state = computed(() => {
  const s = st.value
  if (!s) return { text: f.value?.archived ? 'Archived' : '…', tone: '' }
  if (s.co.alive) return { text: 'Running', tone: 'text-ok' }
  return { text: word('run-header', s.co.status ?? '?'), tone: s.yours ? 'text-warn' : '' }
})
const spend = computed(() => (st.value ? money(st.value.cost) + (st.value.ceiling ? ` of ${money(st.value.ceiling)}` : '') : ''))
const primary = computed(() => st.value?.primary ?? null)
/** The primary action where its options are worth a form: a Start or a Stop that is possible now. */
const options = computed(() => (primary.value?.a.available && !primary.value.then ? primary.value.a : null))
/** The next commands that are not possible now, whose reasons the whole state says. */
const refused = computed(() => [primary.value?.a, primary.value?.then].flatMap((a) => (a && !a.available ? [a] : [])))
/** The registry's commands on the pod, by the name they share. */
const pod = computed(() => Object.fromEntries(Object.entries(st.value?.a ?? {}).filter(([, a]) => a.name.startsWith('pod '))))
const doors = computed(() => {
  const down = st.value?.pod.status === 'running' ? '' : 'it opens once the pod runs'
  return [
    { label: 'Terminal', path: '/terminal', off: down },
    { label: 'Desktop', path: '/desktop', off: down || (st.value?.pod.desktop_url ? '' : 'this pod has no link to one, which a pod gets when it is made with pod.desktop set') },
  ]
})
const archiveOpen = ref(false)

async function archived() {
  await refreshShell()
  await router.push('/archive')
}
</script>

<template>
  <header class="sticky top-0 z-20 border-b border-border bg-background/95 backdrop-blur">
    <div class="mx-auto flex h-13 max-w-7xl items-center gap-3 overflow-x-auto px-6 max-sm:px-4 lg:px-10">
      <div class="flex min-w-0 flex-1 items-center gap-4 max-sm:min-w-56">
        <div class="min-w-0 truncate">
          <RouterLink to="/" class="mr-1.5 text-xs text-muted-foreground hover:text-foreground">{{ eng.type }} /</RouterLink>
          <h1 class="display inline text-xl leading-7 font-semibold" :title="eng.slug">{{ eng.slug }}</h1>
        </div>
        <Popover v-if="st">
          <PopoverTrigger
            class="flex h-9 min-w-0 items-center gap-1.5 rounded-md px-2 text-left text-sm text-muted-foreground hover:bg-muted hover:text-foreground focus-visible:outline-2 focus-visible:outline-ring"
          >
            <span v-if="st.co.alive" class="size-1.5 shrink-0 animate-pulse rounded-full bg-ok" />
            <span class="truncate">
              <span :class="state.tone">{{ state.text }}<template v-if="st.yours">, {{ st.yours }} waiting on you</template></span>
               · Phase: {{ word('phase', st.phase) }} · {{ spend }}
              <template v-if="st.unapplied"> · {{ st.unapplied }} not applied yet</template>
            </span>
            <ChevronDown class="size-3.5 shrink-0" />
            <span class="sr-only">Show the whole state</span>
          </PopoverTrigger>
          <PopoverContent tabindex="0" class="max-h-(--reka-popover-content-available-height) space-y-4 overflow-y-auto" aria-label="The engagement's state">
            <Facts>
              <Fact label="Engagement">{{ eng.type }}/{{ eng.slug }}</Fact>
              <Fact v-for="a in refused" :key="a.slug" :label="a.label">Not possible now: {{ a.reason }}</Fact>
              <Fact label="Run">{{ state.text }}<template v-if="st.yours">, {{ st.yours }} waiting on you</template></Fact>
              <Fact label="Phase">
                {{ word('phase', st.phase) }}
                <span class="block text-[13px] text-muted-foreground">{{
                  st.co.alive ? (st.co.phase_why ?? 'The live run\u2019s phase') : 'The phase the ledger reads; no run is live'
                }}</span>
              </Fact>
              <Fact label="Pod">
                {{ st.pod.status ?? '?' }}
                <span v-if="st.pod.way_out" class="block text-[13px] text-muted-foreground">{{ st.pod.way_out }}</span>
                <span v-if="st.pod.error" class="block text-[13px] text-bad">{{ st.pod.error }}</span>
              </Fact>
              <Fact label="Mode">{{ st.mode }}</Fact>
              <Fact label="Settings">
                {{ st.settings_at ? `A run applied the settings and scope recorded up to #${st.settings_at}` : 'No run applied the settings yet' }}
                <span v-if="st.unapplied" class="block">{{ plural(st.unapplied, 'command') }} of yours recorded and not applied yet</span>
              </Fact>
            </Facts>
            <section>
              <h2 class="mb-1 text-sm font-semibold">Spend</h2>
              <SpendBreakdown :status="st" />
            </section>
            <section>
              <h2 class="mb-1 text-sm font-semibold">Scope: {{ plural(st.scope_in.length, 'entry', 'entries') }}</h2>
              <ul class="font-mono text-[13px] wrap-anywhere">
                <li v-for="e in st.scope_in" :key="e">{{ e }}</li>
              </ul>
            </section>
          </PopoverContent>
        </Popover>
        <span v-else class="text-sm text-muted-foreground">{{ state.text }}</span>
      </div>

      <div v-if="st && primary" class="flex shrink-0 items-center gap-2">
        <NextStep :eng="eng" :next="primary" @done="frame.reload()" />
        <Action v-if="options" :key="options.slug" :action="options" :given="{}" size="lg" @done="frame.reload()">{{ primary.label }}…</Action>
        <Popover>
          <PopoverTrigger as-child>
            <Button variant="outline" size="lg">Pod: {{ st.pod.status ?? 'unknown' }} <ChevronDown class="size-3.5" /></Button>
          </PopoverTrigger>
          <PopoverContent
            align="end"
            tabindex="0"
            class="max-h-(--reka-popover-content-available-height) w-[30rem] space-y-3 overflow-y-auto"
            aria-label="The pod"
          >
            <p v-if="st.pod.error" class="text-[13px] wrap-anywhere text-muted-foreground">{{ st.pod.error }}</p>
            <div v-if="doors.some((x) => !x.off)" class="flex gap-1.5">
              <RouterLink v-for="x in doors.filter((x) => !x.off)" :key="x.path" :to="base + x.path" :class="buttonVariants({ variant: 'outline', size: 'sm' })">{{ x.label }}</RouterLink>
            </div>
            <p v-for="x in doors.filter((x) => x.off)" :key="x.path" class="text-[13px] text-muted-foreground">{{ x.label }}: {{ x.off }}</p>
            <ActionRow :a="pod" @done="frame.reload()" />
          </PopoverContent>
        </Popover>
        <DropdownMenu>
          <DropdownMenuTrigger as-child>
            <Button variant="outline" size="lg">More <ChevronDown class="size-3.5" /></Button>
          </DropdownMenuTrigger>
          <DropdownMenuContent align="end" class="w-72">
            <DropdownMenuItem v-if="st.a.archive" :disabled="!st.a.archive.available" @click="archiveOpen = true">
              <span>
                {{ st.a.archive.label }}…
                <span v-if="!st.a.archive.available" class="block text-xs wrap-anywhere">Not possible now: {{ st.a.archive.reason }}</span>
              </span>
            </DropdownMenuItem>
            <DropdownMenuItem as-child><RouterLink :to="`${base}/settings?sub=danger`">Danger zone</RouterLink></DropdownMenuItem>
          </DropdownMenuContent>
        </DropdownMenu>
        <ArchiveDialog v-model:open="archiveOpen" :eng="eng" :a="st.a.archive" @gone="archived" />
      </div>
    </div>

    <nav class="mx-auto flex h-10 max-w-7xl gap-1 overflow-x-auto px-6 lg:px-10" aria-label="Pages of the engagement">
      <RouterLink
        v-for="t in tabs"
        :key="t.to"
        :to="t.to"
        :aria-current="t.current ? 'page' : undefined"
        :class="
          cn(
            'flex shrink-0 items-center border-b-2 border-transparent px-3 text-sm whitespace-nowrap text-muted-foreground transition-colors first:-ml-3 hover:text-foreground focus-visible:outline-2 focus-visible:-outline-offset-2 focus-visible:outline-ring',
            t.current && 'border-primary text-foreground',
          )
        "
      >
        {{ t.label }}
      </RouterLink>
    </nav>
  </header>
</template>
