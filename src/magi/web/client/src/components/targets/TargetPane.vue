<script setup lang="ts">
// One coverage row whole, in the order the operator asks about it: how it stands, the gates that wait for him, what he
// can do, the work and its facets, and its history in one fold.
import { computed, watch } from 'vue'
import { RouterLink, type RouteLocationRaw } from 'vue-router'
import ActionRow from '@/components/action/ActionRow.vue'
import GateCard from '@/components/magi/GateCard.vue'
import FacetList from '@/components/plan/FacetList.vue'
import { Chip, Fact, Facts, Pane, Prose } from '@/components/ui/list'
import { say } from '@/lib/act'
import { engPath, get } from '@/lib/api'
import { useEngagement } from '@/lib/engagement'
import { findingPath, PICK_TONE, recordPath, sevOf } from '@/lib/findings'
import { clock, plural, stamp } from '@/lib/format'
import { hostPath } from '@/lib/hosts'
import { useResource } from '@/lib/live'
import { countsWords, startWords, type FacetCounts } from '@/lib/plan'
import { encodeSi, statusChip, targetPath, type TargetDetail } from '@/lib/targets'
import type { LiveWorker } from '@/lib/types'
import { gateTitle, isYours, word } from '@/lib/words'

const props = defineProps<{ si: string; back: RouteLocationRaw }>()
const emit = defineEmits<{ changed: [] }>()

const { eng, signals, follow } = useEngagement()
const res = useResource(() => get<TargetDetail>(`${engPath(eng)}/targets/${encodeSi(props.si)}`))
follow(res)
watch(
  () => signals.run,
  () => void res.reload(),
)

const d = computed(() => res.data.value)
const x = computed(() => d.value?.x ?? null)
const title = computed(() => {
  const r = x.value
  return r?.pick ? r.pick.host : r?.parent ? `${r.parent} › ${r.name}` : props.si
})
const status = computed(() => statusChip(d.value?.card.status ?? ''))
// its next stage waits until the planner has read its last hand-back
const awaits = computed(() => !!d.value?.co.awaiting?.includes(props.si))
const counts = computed(() => {
  const n: FacetCounts = {}
  for (const f of d.value?.facets ?? []) n[f.state] = (n[f.state] ?? 0) + 1
  return n
})

// the gates answered here: the one that holds the row first, then the others that wait for the operator
const asks = computed(() => {
  const held = x.value?.hold?.next_step
  const gates = (d.value?.card.gates ?? []).filter((g) => isYours(g) || g.next_step === held)
  return gates.sort((a, b) => Number(b.next_step === held) - Number(a.next_step === held))
})
// the actions on the target and those on its handler's session stand in one row
const session = computed(() => x.value?.workers.find((w) => w.key.startsWith('handler:'))?.key)
const about = computed<Record<string, string>>(() => ({ row: props.si, ...(session.value ? { worker: session.value } : {}) }))
const past = computed(() => {
  const v = d.value
  if (!v) return ''
  const n = [plural(v.x.steers.length, 'steer'), plural(v.starts.length, 'start'), plural(v.decisions.length, 'decision'), plural(v.attempts.length, 'try', 'tries')]
  return n.filter((s) => !s.startsWith('0 ')).join(', ')
})
const lines = computed(() => [...(d.value?.card.history ?? []), ...(d.value?.card.lines ?? [])].sort((a, b) => b.seq - a.seq))

async function moved() {
  await res.reload()
  emit('changed')
}
async function answered(message: string) {
  say(message)
  await moved()
}

const figures = (w: LiveWorker) =>
  [
    `${w.calls} of ${w.budget ?? '∞'} tool calls`,
    w.idle_s === null || w.idle_s === undefined ? '' : `idle ${Math.round(w.idle_s)} s`,
    w.turn_s === null || w.turn_s === undefined ? '' : `turn ${w.turn_no}, ${Math.round(w.turn_s)} s`,
  ]
    .filter(Boolean)
    .join(' · ')

const H3 = 'mb-1.5 text-xs font-semibold text-muted-foreground'
const SUMMARY = 'cursor-pointer py-1 text-xs text-muted-foreground hover:text-foreground'
</script>

<template>
  <Pane :title="title" :back="back" list="Targets">
    <template v-if="d && x" #meta>
      <Chip v-if="x.pick">No target</Chip>
      <template v-else>
        <Chip :tone="status.tone">{{ status.text }}</Chip>
        <Chip v-if="x.prioritised">Prioritised</Chip>
        <span v-if="x.cov.verdict">{{ word('verdict', x.cov.verdict) }}</span>
      </template>
    </template>
    <section v-if="res.error.value && !d" class="text-sm text-bad">{{ res.error.value }}</section>
    <section v-else-if="!d" class="text-sm text-muted-foreground">Loading…</section>
    <template v-if="d && x">
      <section class="space-y-2 text-sm empty:hidden">
        <template v-if="!x.pick">
          <p v-if="!x.hold">{{ d.card.sentence }}</p>
          <p v-if="x.marked" class="wrap-anywhere text-bad">The stuck rule marked it: {{ x.marked }}</p>
          <p v-if="awaits" class="text-primary">Its next stage waits for the planner's reading of its last hand-back.</p>
          <p v-if="x.cov.note" class="text-[13px] wrap-anywhere text-muted-foreground">{{ x.cov.note }}</p>
          <p v-if="x.parent">
            A row under <RouterLink :to="targetPath(eng, x.parent)" class="font-mono text-[13px] text-primary hover:underline">{{ x.parent }}</RouterLink>
          </p>
        </template>
        <p v-else class="text-muted-foreground">
          This host is no target. You picked it for one scout, which settles its leads by looking and ends what it meets there.
        </p>
        <p v-if="d.host"><RouterLink :to="hostPath(eng, d.host)" class="text-primary hover:underline">What is recorded of the host</RouterLink></p>
      </section>

      <section v-if="asks.length" aria-label="What waits for you" class="space-y-3">
        <GateCard v-for="g in asks" :key="`${g.handler}/${g.next_step}/${g.opening}`" :gate="g" :eng="eng" @decided="answered" />
      </section>

      <section aria-label="What you can do">
        <ActionRow :a="d.a" :on="about" :target="x.si" @done="moved" />
      </section>

      <section v-if="x.pick" class="space-y-3">
        <Facts>
          <Fact label="Its scout">
            <template v-if="x.pick.scout"><span class="font-mono text-[13px]">{{ x.pick.scout.binding }}</span> {{ x.pick.scout.said }}</template>
            <template v-else>None sent yet</template>
          </Fact>
        </Facts>
      </section>
      <section v-for="(p, n) in [...(x.pick?.leads ?? []), ...(x.pick?.met ?? [])]" :key="p.id" class="space-y-3">
        <h3 :class="H3">{{ n < x.pick!.leads.length ? 'Lead' : 'Met there, with no lead' }} {{ p.id }}</h3>
        <Prose :by="n < x.pick!.leads.length ? 'The claim' : 'What it says'" :text="p.title || p.id" whole />
        <Prose v-if="p.saw" by="What was seen" :text="p.saw" whole />
        <Facts>
          <Fact v-if="p.site" label="Place"><code class="font-mono text-[13px]">{{ p.site }}</code></Fact>
          <Fact label="Stands">
            <Chip :tone="PICK_TONE[p.state] ?? 'muted'">{{ word('pick', p.state) }}</Chip>
            {{ p.why }}
            <RouterLink v-if="p.record && recordPath(eng, p.record)" :to="recordPath(eng, p.record)!" class="text-primary hover:underline">{{ p.record }}</RouterLink>
          </Fact>
        </Facts>
      </section>

      <section v-if="!x.pick" class="space-y-3">
        <h3 :class="H3">The work</h3>
        <p v-if="!x.handler" class="text-sm text-muted-foreground">No worker has started on it yet.</p>
        <template v-else>
          <Prose v-if="x.handler.objective" by="Objective" :text="x.handler.objective" />
          <Prose v-if="x.handler.stop_condition" by="Stops when" :text="x.handler.stop_condition" />
          <Prose
            v-if="x.handler.last_summary"
            :by="`The worker's last report${x.handler.last_handback_ts ? `, ${stamp(x.handler.last_handback_ts)}` : ''}`"
            :text="x.handler.last_summary"
          />
          <Prose v-if="x.handler.next_objective" by="Next objective" :text="x.handler.next_objective" />
        </template>
        <Facts>
          <Fact v-if="x.handler?.binding || x.session" label="Session">
            <span v-if="x.handler?.binding" class="mr-2 font-mono text-[13px]">{{ x.handler.binding }}</span>
            <span v-if="x.session_label" :class="x.session_stale && 'text-warn'">{{ x.session_label }}</span>
          </Fact>
          <Fact label="Tries">
            {{ x.attempts }} of {{ x.cap }} used
            <span class="text-muted-foreground">· {{ x.spawns }} fresh {{ x.spawns === 1 ? 'session' : 'sessions' }}, {{ x.resumes }} resumed</span>
          </Fact>
          <Fact v-if="!x.workers.length" label="Worker">None at work ({{ d.co.alive ? `the run is ${d.co.status ?? 'running'}` : 'no run is going' }})</Fact>
          <Fact label="Why picked">{{ (x.hold ? null : x.rank_why) ?? 'Not up for work now' }}</Fact>
        </Facts>
      </section>
      <section v-if="x.workers.length" aria-label="At work on it" class="space-y-2">
        <div v-for="w in x.workers" :key="w.key" class="space-y-1.5">
          <p class="flex flex-wrap items-center gap-x-3 gap-y-1 text-[13px] text-muted-foreground">
            <span class="font-mono wrap-anywhere text-foreground">{{ w.key }}</span>
            <template v-if="w.known">
              <span>{{ figures(w) }}</span>
              <span v-if="w.streak" :class="w.streak >= 3 ? 'text-bad' : 'text-warn'">refused ×{{ w.streak }} in a row</span>
            </template>
          </p>
          <ActionRow v-if="w.key !== session" :a="d.a" :on="{ worker: w.key }" :target="x.si" bare @done="moved" />
        </div>
      </section>

      <section v-if="d.facets.length && !x.pick">
        <h3 :class="H3">Facets · {{ countsWords(counts) }}</h3>
        <FacetList :facets="d.facets" :fcap="x.fcap" :rank="d.rank" :a="d.a" :si="x.si" @done="moved" />
      </section>

      <section v-if="d.findings.length">
        <h3 :class="H3">Found here · {{ d.findings.length }}</h3>
        <ul class="space-y-2">
          <li v-for="f in d.findings" :key="f.id">
            <RouterLink :to="findingPath(eng, f.id)" class="flex items-start gap-2 text-sm hover:text-primary">
              <Chip :tone="sevOf(f.severity)" class="mt-0.5">{{ word('severity', sevOf(f.severity)) }}</Chip>
              <span class="min-w-0 leading-snug wrap-anywhere">{{ f.title }}</span>
            </RouterLink>
          </li>
        </ul>
      </section>

      <section v-if="x.tracks.length">
        <h3 :class="H3">Its rows<template v-if="x.rollup"> · {{ x.rollup.closed }} of {{ x.rollup.rows }} closed</template></h3>
        <ul class="divide-y divide-border rounded-md border border-border">
          <li v-for="k in x.tracks" :key="k.si" class="flex items-center gap-3 px-3 py-2">
            <RouterLink :to="targetPath(eng, k.si)" class="min-w-0 flex-1 truncate font-mono text-[13px] hover:text-primary" :title="k.si">{{ k.name }}</RouterLink>
            <span class="text-xs text-muted-foreground">{{ k.attempts }} {{ k.attempts === 1 ? 'try' : 'tries' }}</span>
            <Chip :tone="statusChip(k.status).tone">{{ statusChip(k.status).text }}</Chip>
          </li>
        </ul>
      </section>

      <section v-if="x.vhosts.length" class="space-y-2">
        <h3 :class="H3">Virtual hosts</h3>
        <div v-for="v in x.vhosts" :key="v">
          <p class="font-mono text-[13px] wrap-anywhere">{{ v }}</p>
          <ActionRow :a="d.a" :on="{ vhost: v }" :target="x.si" @done="moved" />
        </div>
      </section>

      <section>
        <details>
          <summary :class="SUMMARY">History<template v-if="past">: {{ past }}</template></summary>
          <div class="mt-2 space-y-4 text-sm wrap-anywhere">
            <div v-if="x.steers.length">
              <h3 :class="H3">Steers</h3>
              <ul class="space-y-1.5">
                <li v-for="(s, i) in x.steers" :key="i">{{ s }}</li>
              </ul>
            </div>
            <div v-if="d.starts.length">
              <h3 :class="H3">Starts</h3>
              <ol class="space-y-1.5">
                <li v-for="st in d.starts" :key="st.seq">
                  <span class="mr-2 text-xs text-muted-foreground">{{ st.ts ? clock(st.ts) : `#${st.seq}` }}</span>{{ startWords(st) }}
                  <span v-if="st.facets.length" class="text-xs text-muted-foreground"> · works {{ st.facets.join(', ') }}</span>
                  <span class="block text-[13px] text-muted-foreground">{{ st.objective }}</span>
                </li>
              </ol>
            </div>
            <div v-if="d.standing.length || d.decisions.length || d.card.last_gate">
              <h3 :class="H3">Gates and decisions</h3>
              <p v-if="!d.card.gates.length && d.card.last_gate" class="mb-1.5 text-[13px] text-muted-foreground">
                Latest gate: {{ gateTitle(d.card.last_gate) }} · {{ d.card.last_gate.status }} — {{ d.card.last_gate.next_step }}
              </p>
              <ul class="space-y-1.5">
                <li v-for="g in d.standing" :key="`open-${g.handler}-${g.step}`">
                  <Chip>{{ g.said }}</Chip> {{ g.step }} <span class="text-xs text-muted-foreground">— waits for {{ g.waits }}</span>
                </li>
                <li v-for="e in d.decisions" :key="`decided-${e.at}`" class="space-y-1 text-muted-foreground">
                  <p>
                    <span class="font-mono text-xs">#{{ e.at }}</span>
                    {{ e.status }}<template v-if="e.choice"> ({{ e.choice }})</template> by {{ e.actor ?? '?' }}: {{ e.step }}
                    <span class="text-xs">— {{ e.delivered ? `reached ${e.delivered}` : 'not delivered yet' }}</span>
                  </p>
                  <ActionRow v-if="e.opening" :a="d.a" :on="{ opening: `${e.opening}` }" :target="x.si" bare @done="moved" />
                </li>
              </ul>
            </div>
            <div v-if="lines.length">
              <h3 :class="H3">What happened, the newest first</h3>
              <ol class="space-y-1.5">
                <li v-for="l in lines" :key="l.seq" :class="l.routine && 'text-muted-foreground'">
                  <span class="mr-2 text-xs text-muted-foreground">{{ clock(l.ts) }}</span>{{ l.text }}
                </li>
              </ol>
            </div>
            <div v-if="d.attempts.length">
              <h3 :class="H3">Every try</h3>
              <ul class="space-y-1.5">
                <li v-for="(a, i) in d.attempts" :key="i">
                  <span class="mr-2 text-xs text-muted-foreground">{{ stamp(a.ts) }}</span>
                  <span class="font-medium">{{ a.facet }}</span>
                  <span class="text-muted-foreground"> — {{ word('outcome', a.outcome) }}<template v-if="a.note">: {{ a.note }}</template></span>
                </li>
              </ul>
            </div>
            <div>
              <h3 :class="H3">Details</h3>
              <Facts>
                <Fact label="Scope item"><span class="font-mono text-[13px]">{{ x.si }}</span></Fact>
                <Fact label="Coverage state"><span class="font-mono text-[13px]">{{ x.cov.state }}</span></Fact>
                <Fact v-if="x.cov.review" label="Review"><span class="font-mono text-[13px]">{{ x.cov.review }}</span></Fact>
                <Fact v-if="x.handler" label="Handler row"><span class="font-mono text-[13px]">{{ x.handler.status }}</span></Fact>
                <Fact v-if="x.handler?.session_id" label="Session id"><span class="font-mono text-[13px]">{{ x.handler.session_id }}</span></Fact>
                <Fact v-if="x.session?.context_used" label="Context used">
                  {{ x.session.context_used.toLocaleString('en-US') }}<template v-if="x.session.context_size"> of {{ x.session.context_size.toLocaleString('en-US') }}</template>
                </Fact>
                <Fact v-if="x.session?.note" label="Session note">{{ x.session.note }}</Fact>
              </Facts>
            </div>
          </div>
        </details>
      </section>
    </template>
  </Pane>
</template>
