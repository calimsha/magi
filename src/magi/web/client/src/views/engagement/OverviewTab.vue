<script setup lang="ts">
// The Overview tab, `console` to the server: where the run stands, what waits for the operator and what is at work.
import { ChevronRight } from '@lucide/vue'
import { computed } from 'vue'
import { RouterLink } from 'vue-router'
import Action from '@/components/action/Action.vue'
import ActionRow from '@/components/action/ActionRow.vue'
import AskLine from '@/components/magi/AskLine.vue'
import SpendBreakdown from '@/components/magi/SpendBreakdown.vue'
import { Chip, Line, type ChipTone, type LineRow } from '@/components/ui/list'
import { Popover, PopoverContent, PopoverTrigger } from '@/components/ui/popover'
import { say } from '@/lib/act'
import { engPath, get } from '@/lib/api'
import { sum, useCounts } from '@/lib/counts'
import { useEngagement } from '@/lib/engagement'
import { findingChips, findingPath, SEV_BAR, type FindingLine } from '@/lib/findings'
import { clock, money, plural } from '@/lib/format'
import { hostPath } from '@/lib/hosts'
import { useResource } from '@/lib/live'
import { refreshShell } from '@/lib/shell'
import { targetPath } from '@/lib/targets'
import type { EngagementGoal, RunView, WorkerLine } from '@/lib/types'
import { goalWords, isYours, word, type Vocabulary } from '@/lib/words'

const { eng, frame, follow } = useEngagement()
const base = `/e/${eng.type}/${eng.slug}`
const view = useResource(() => get<RunView>(`${engPath(eng)}/tabs/console`))
const found = useResource(() => get<{ rows: FindingLine[] }>(`${engPath(eng)}/frags/findings`))
follow(view)
follow(found)
const v = computed(() => view.data.value)
const { counts } = useCounts()

// the pending gates that wait for the operator, and apart from them those that wait for the run's next pass
const yours = computed(() => (v.value?.pending ?? []).filter(isYours))
const settled = computed(() => {
  const all = v.value?.pending ?? []
  const answered = all.filter((g) => g.answered)
  const policy = all.filter((g) => g.waits === false && !g.answered)
  return [
    { key: 'answered', title: `${plural(answered.length, 'answer')} the run takes at its next pass`, gates: answered },
    { key: 'policy', title: `${plural(policy.length, 'question')} the gate policy decides at the run's next pass`, gates: policy },
  ].filter((l) => l.gates.length)
})
async function decided(message: string) {
  say(message)
  await Promise.all([view.reload(), refreshShell()])
}

// ---- where the run stands
const run = computed(() => {
  const x = v.value
  if (x?.live) return 'Running'
  return x?.ended ? word('run-end', x.ended) : word('run-header', x?.co_status ?? '')
})
const goals = computed(() => {
  const all = (v.value?.goals ?? []).filter((g) => g.standing !== 'withdrawn')
  const n = (standing: string) => all.filter((g) => g.standing === standing).length
  if (!all.length) return 'No goal is set.'
  return `${n('met')} of ${plural(all.length, 'goal')} met${n('proposed') ? `, ${n('proposed')} waiting for your confirmation` : ''}.`
})

// ---- the figures
const words = (vocabulary: Vocabulary, n: Record<string, number>) =>
  Object.entries(n)
    .map(([key, x]) => `${x} ${word(vocabulary, key).toLowerCase()}`)
    .join(', ')
const figures = computed(() => {
  const n = counts.value
  if (!n) return []
  return [
    { n: sum(n.findings), label: 'findings', says: words('severity', n.findings), to: `${base}/findings` },
    { n: sum(n.leads), label: 'leads', says: words('lead-group', n.leads), to: `${base}/findings/leads` },
    { n: sum(n['dead-ends']), label: 'dead ends', says: words('dead-end-group', n['dead-ends']), to: `${base}/findings/dead-ends` },
    { n: n.hosts, label: 'hosts', says: n.targets ? `${plural(n.targets, 'target')} worked` : '', to: hostPath(eng) },
  ]
})
const status = computed(() => frame.data.value?.status ?? null)

const figuresOf = (w: WorkerLine) => `${w.calls} of ${w.budget ?? '∞'} tool calls · turn ${w.turn_no} · idle ${Math.round(w.idle_s)} s`
/** The arguments that a session's actions are given. */
const about = (w: WorkerLine): Record<string, string> => ({ worker: w.key, ...(w.row ? { row: w.row } : {}) })
const GOAL_TONE: Record<EngagementGoal['standing'], ChipTone> = { met: 'ok', unmet: 'muted', proposed: 'you', withdrawn: 'muted' }
const worst = computed<LineRow[]>(() =>
  (found.data.value?.rows ?? []).map((f) => ({
    id: f.id,
    name: f.name,
    where: f.where,
    dot: SEV_BAR[f.severity]!,
    says: word('severity', f.severity),
    chips: findingChips(f),
  })),
)
const lines = computed(() => [...(v.value?.lines ?? [])].reverse())

const H2 = 'mb-2 text-sm font-semibold'
const CARD = 'divide-y divide-border overflow-hidden rounded-lg border border-border bg-card'
const FIGURE =
  'min-w-0 px-4 py-2.5 text-left hover:bg-muted/55 focus-visible:outline-2 focus-visible:-outline-offset-2 focus-visible:outline-ring'
</script>

<template>
  <div class="mx-auto max-w-7xl space-y-5 px-6 pt-4 pb-12 lg:px-10">
    <p v-if="view.error.value" class="text-sm text-bad">{{ view.error.value }}</p>
    <p v-if="!v && !view.error.value" class="text-sm text-muted-foreground">Loading…</p>
    <template v-if="v">
      <p class="max-w-[80ch] text-sm">
        <b class="font-semibold">{{ run }}. Phase: {{ word('phase', v.phase) }}. {{ goals }}</b>
        <span v-if="v.phase_why" class="text-muted-foreground"> {{ v.phase_why }}</span>
      </p>
      <p v-for="n in v.notices" :key="n" class="rounded-md border border-warn/45 px-3 py-2 text-sm text-warn">{{ n }}</p>

      <nav v-if="figures.length" aria-label="What the engagement holds" class="grid grid-cols-5 divide-x divide-border overflow-hidden rounded-lg border border-border bg-card">
        <RouterLink v-for="f in figures" :key="f.label" :to="f.to" :class="FIGURE">
          <span class="text-xl font-semibold tabular-nums">{{ f.n }}</span> <span class="text-sm">{{ f.label }}</span>
          <span class="line-clamp-2 text-xs text-muted-foreground">{{ f.says }}</span>
        </RouterLink>
        <Popover v-if="status">
          <PopoverTrigger :class="FIGURE">
            <span class="text-xl font-semibold tabular-nums">{{ money(status.cost) }}</span> <span class="text-sm">spent</span>
            <span class="block text-xs text-muted-foreground"
              ><template v-if="status.ceiling">of {{ money(status.ceiling) }}, </template>by {{ plural(status.by_model.length, 'model') }}</span
            >
          </PopoverTrigger>
          <PopoverContent align="end" tabindex="0" class="max-h-(--reka-popover-content-available-height) overflow-y-auto" aria-label="Spend by model">
            <SpendBreakdown :status="status" />
          </PopoverContent>
        </Popover>
      </nav>

      <section v-if="yours.length">
        <h2 :class="H2">Needs you <span class="font-normal text-muted-foreground tabular-nums">{{ yours.length }}</span></h2>
        <div :class="CARD">
          <AskLine v-for="g in yours" :key="`${g.handler}/${g.next_step}/${g.opening}`" :gate="g" :eng="eng" @decided="decided" />
        </div>
      </section>
      <details v-for="l in settled" :key="l.key" class="text-sm">
        <summary class="cursor-pointer text-muted-foreground hover:text-foreground">{{ l.title }}</summary>
        <div :class="[CARD, 'mt-2']">
          <AskLine v-for="g in l.gates" :key="`${g.handler}/${g.next_step}/${g.opening}`" :gate="g" :eng="eng" @decided="decided" />
        </div>
      </details>
      <p v-if="v.cleanup" class="text-sm">
        {{ plural(v.cleanup, 'cleanup') }} still owed on the targets.
        <RouterLink :to="`${base}/intel?sub=ops`" class="text-primary hover:underline">What is left to remove</RouterLink>
      </p>

      <div class="grid items-start gap-5 lg:grid-cols-[minmax(0,1fr)_minmax(0,1fr)]">
        <div class="min-w-0 space-y-5">
          <section>
            <div class="mb-2 flex items-center justify-between gap-3">
              <h2 class="text-sm font-semibold">At work now <span class="font-normal text-muted-foreground tabular-nums">{{ v.workers.length }}</span></h2>
              <Action v-if="v.a.steer?.available" :action="v.a.steer" :given="{ target: '*' }" @done="view.reload()">Steer all sessions…</Action>
            </div>
            <ul v-if="v.workers.length" :class="CARD">
              <li v-for="w in v.workers" :key="w.key" class="px-3 py-2.5">
                <div class="flex items-center gap-2.5">
                  <span class="size-2 shrink-0 animate-pulse rounded-full bg-ok" />
                  <div class="min-w-0 flex-1">
                    <RouterLink v-if="w.row" :to="targetPath(eng, w.row)" class="block truncate font-mono text-[13px] font-medium hover:text-primary" :title="w.row">{{ w.row }}</RouterLink>
                    <span v-else class="block truncate font-mono text-[13px] font-medium" :title="w.key">{{ w.key }}</span>
                    <span class="block text-xs text-muted-foreground"
                      >{{ w.key.split(':')[0] }}<template v-if="w.binding && w.key.startsWith('handler:')"> on {{ w.binding }}</template> · {{ figuresOf(w) }}</span
                    >
                  </div>
                </div>
                <div class="space-y-1 pl-[18px]">
                  <p v-if="w.objective" class="mt-1 line-clamp-2 text-sm">{{ w.objective }}</p>
                  <p v-if="w.last_result" class="line-clamp-2 text-[13px] text-muted-foreground">Latest: {{ w.last_result }}</p>
                  <ActionRow :a="v.a" :on="about(w)" :target="w.row ?? ''" bare class="pt-1" @done="view.reload()" />
                </div>
              </li>
            </ul>
            <p v-else class="text-sm text-muted-foreground">No session is at work. What you steer now is read by those that start next.</p>
          </section>

          <section>
            <h2 :class="H2">Goals</h2>
            <ul v-if="v.goals.length" :class="[CARD, 'mb-2']">
              <li v-for="g in v.goals" :key="g.id">
                <details class="group" :open="g.standing === 'proposed'">
                  <summary
                    class="flex min-h-10 cursor-pointer list-none items-center gap-2.5 px-3 py-1.5 text-sm hover:bg-muted/55 focus-visible:outline-2 focus-visible:-outline-offset-2 focus-visible:outline-ring"
                  >
                    <ChevronRight class="size-3.5 shrink-0 text-muted-foreground group-open:rotate-90" />
                    <span class="min-w-0 flex-1 truncate wrap-anywhere group-open:whitespace-normal">{{ g.text }}</span>
                    <Chip :tone="GOAL_TONE[g.standing]">{{ word('goal-standing', g.standing) }}</Chip>
                    <span class="text-xs text-muted-foreground">{{ g.id }}</span>
                  </summary>
                  <div class="space-y-2 px-3 pb-3 pl-[34px]">
                    <p class="text-[13px] wrap-anywhere text-muted-foreground">{{ goalWords(g) }}</p>
                    <ActionRow :a="v.a" :on="{ goal: g.id }" :now="{ text: g.text }" bare @done="view.reload()" />
                  </div>
                </details>
              </li>
            </ul>
            <ActionRow :a="v.a" @done="view.reload()" />
          </section>
        </div>

        <section class="min-w-0">
          <h2 :class="H2">Worst findings</h2>
          <div v-if="worst.length" class="@container overflow-hidden rounded-lg border border-border bg-card *:first:border-t-0">
            <Line v-for="l in worst" :key="l.id" :line="l" :to="findingPath(eng, l.id)" :current="false" />
          </div>
          <p v-else class="text-sm text-muted-foreground">No finding yet.</p>
        </section>
      </div>

      <section v-if="lines.length">
        <h2 :class="H2">Newest in the journal</h2>
        <ol :class="CARD">
          <li v-for="l in lines" :key="l.seq" class="flex gap-3 px-3 py-2 text-sm">
            <span class="shrink-0 text-xs leading-5 text-muted-foreground tabular-nums">{{ clock(l.ts) }}</span>
            <span class="line-clamp-2 min-w-0 wrap-anywhere"
              ><span v-if="l.target && !l.text.includes(l.target)" class="mr-1.5 font-mono text-[13px] text-muted-foreground">{{ l.target }}</span>{{ l.text }}</span
            >
          </li>
        </ol>
        <RouterLink :to="`${base}/activity`" class="mt-2 inline-block text-[13px] text-primary hover:underline">Full activity</RouterLink>
      </section>
    </template>
  </div>
</template>
