<script setup lang="ts">
// Needs you, the client's first page: the pending gates of every engagement, answered in place, then the engagements.
// The gates that hold a live run come first. A ledger that does not read is named, since its gates cannot be shown.
import { CheckCircle2, TriangleAlert } from '@lucide/vue'
import { computed, watch } from 'vue'
import { RouterLink } from 'vue-router'
import GateCard from '@/components/magi/GateCard.vue'
import NextStep from '@/components/magi/NextStep.vue'
import { buttonVariants } from '@/components/ui/button'
import { Groups, SearchBar, type ChipText, type LineGroup } from '@/components/ui/list'
import { say } from '@/lib/act'
import { get } from '@/lib/api'
import { sum } from '@/lib/counts'
import { SEV_ORDER } from '@/lib/findings'
import { money, plural } from '@/lib/format'
import { useGrouped } from '@/lib/grouped'
import { useQueryFilter } from '@/lib/queryFilter'
import { refreshShell, shell, type EngagementsList } from '@/lib/shell'
import { pairLabel } from '@/lib/system'
import type { EngagementLine } from '@/lib/types'
import { isYours, word } from '@/lib/words'

const yours = computed(() => shell.inbox.filter(isYours).sort((a, b) => Number(!!b.holds_run) - Number(!!a.holds_run)))
const asks = computed(() =>
  [
    { title: '', gates: yours.value },
    { title: "Answered, waiting for the coordinator's next pass", gates: shell.inbox.filter((g) => g.answered) },
    { title: 'Decided by the gate policy at its next pass', gates: shell.inbox.filter((g) => g.waits === false && !g.answered) },
  ].filter((s) => s.gates.length),
)
const sentence = computed(() => {
  const on = new Set(yours.value.map((g) => `${g.engagement?.type}/${g.engagement?.slug}`)).size
  const holding = yours.value.filter((g) => g.holds_run).length
  const held = holding ? ` ${holding} ${holding === 1 ? 'holds its run' : 'hold their run'} until you answer.` : ''
  return `${plural(yours.value.length, 'question')} on ${plural(on, 'engagement')}.${held}`
})
function decided(message: string) {
  say(message)
  void refreshShell()
}

// ---- the engagements: the shell holds the first lines of all of them, so only a search or further lines ask again
const filter = useQueryFilter(['q'], [])
const text = filter.bound('q')
const q = computed(() => filter.value('q'))
const read = useGrouped<EngagementLine, EngagementsList>(async (page) =>
  q.value || page.group ? get('/api/engagements', { q: q.value, ...page }) : shell.index!,
)
watch(
  () => shell.index,
  () => void read.reload(),
)
watch(q, () => void read.restart())
const m = computed(() => read.data.value)

const state = (e: EngagementLine): ChipText => {
  if (e.error) return { text: 'Its ledger does not read', tone: 'bad' }
  return e.co_alive ? { text: 'Running', tone: 'ok' } : { text: word('run-header', e.co), tone: 'muted' }
}
/** How many findings, and how many of them have the worst severity found. */
const findings = (e: EngagementLine): ChipText[] => {
  const worst = SEV_ORDER.find((s) => e.findings[s])
  if (!worst) return []
  return [{ text: `${plural(sum(e.findings), 'finding')}, ${e.findings[worst]} ${word('severity', worst).toLowerCase()}`, tone: 'muted' }]
}
const spend = (e: EngagementLine) => [money(e.cost) + (e.ceiling ? ` of ${money(e.ceiling)}` : ''), e.last?.rel].filter(Boolean).join(' · ')
const LABEL: Record<string, string> = { active: 'Running, or waiting on you', rest: 'At rest' }
const groups = computed<LineGroup[]>(() =>
  (m.value?.groups ?? []).map((g) => ({
    key: g.key,
    label: LABEL[g.key] ?? g.key,
    total: g.total,
    of: m.value!.tally[g.key] ?? g.total,
    left: g.left,
    open: true,
    lines: g.rows.map((e) => ({
      id: e.id,
      name: e.name,
      where: `${pairLabel(e)} · ${e.mode}`,
      dot: e.co_alive ? 'bg-ok' : e.yours ? 'bg-primary' : 'bg-muted-foreground',
      says: state(e).text,
      chips: [state(e), ...(e.yours ? [{ text: `${e.yours} waiting on you`, tone: 'you' as const }] : []), ...findings(e)],
      end: spend(e),
      mono: true,
    })),
  })),
)
const next = computed(() => new Map((m.value?.groups ?? []).flatMap((g) => g.rows).map((e) => [e.id, e])))
</script>

<template>
  <div class="mx-auto max-w-7xl space-y-5 px-6 pt-6 pb-12 lg:px-10">
    <header>
      <h1 class="display text-xl font-semibold">Needs you</h1>
      <p v-if="yours.length" class="mt-1 text-sm font-semibold">{{ sentence }}</p>
      <p v-else-if="shell.index && !shell.unreadable.length" class="mt-1 flex items-center gap-2 text-sm text-muted-foreground">
        <CheckCircle2 class="size-4 text-ok" /> Nothing is waiting on you.
      </p>
    </header>

    <p
      v-for="u in shell.unreadable"
      :key="`${u.type}/${u.slug}`"
      class="flex flex-wrap items-center gap-2 rounded-md border border-bad/45 px-3 py-2 text-sm text-bad"
    >
      <TriangleAlert class="size-4 shrink-0" />
      <RouterLink :to="`/e/${u.type}/${u.slug}`" class="font-medium hover:underline">{{ u.type }}/{{ u.slug }}</RouterLink>
      <span>: its ledger does not read, so its questions cannot be shown ({{ u.error }})</span>
    </p>

    <section v-for="s in asks" :key="s.title" class="space-y-3">
      <h2 v-if="s.title" class="text-sm font-semibold">{{ s.title }} <span class="font-normal text-muted-foreground tabular-nums">{{ s.gates.length }}</span></h2>
      <GateCard
        v-for="g in s.gates"
        :key="`${g.engagement?.type}/${g.engagement?.slug}/${g.handler}/${g.next_step}/${g.opening}`"
        :gate="g"
        :eng="g.engagement!"
        show-engagement
        @decided="decided"
      />
    </section>

    <section aria-labelledby="engagements">
      <div class="mb-2 flex items-center justify-between gap-3">
        <h2 id="engagements" class="text-sm font-semibold">Engagements</h2>
        <RouterLink to="/engagements/new" :class="buttonVariants({ variant: 'outline' })">New engagement</RouterLink>
      </div>
      <p v-if="read.error.value ?? shell.error" class="mb-2 text-sm text-bad">{{ read.error.value ?? shell.error }}</p>
      <SearchBar
        v-if="m && m.of > 1"
        v-model="text"
        noun="engagement"
        find="Name, kind of work or owner"
        :total="m.total"
        :of="m.of"
        :filtered="!!q"
        @clear="filter.clear()"
      />
      <Groups v-if="groups.length" :groups="groups" :to="(id) => `/e/${id}`" :current="null" @more="read.more">
        <template #beside="{ id }">
          <NextStep v-if="next.has(id)" :eng="next.get(id)!" :next="next.get(id)!.next" compact @done="refreshShell()" />
        </template>
      </Groups>
      <p v-else-if="m" class="text-sm text-muted-foreground" role="status">{{ m.of ? 'No engagement matches.' : 'No engagement yet.' }}</p>
    </section>
  </div>
</template>
