<script setup lang="ts">
// A step or a goal of Path, whole: the ways there, where it leads, the ends it reached and its other records.
import { computed } from 'vue'
import { RouterLink } from 'vue-router'
import MapPane from '@/components/intel/MapPane.vue'
import StepTable from '@/components/intel/StepTable.vue'
import { gainWords, howWords } from '@/lib/draw'
import { useEngagement } from '@/lib/engagement'
import { findingPath } from '@/lib/findings'
import { capital, plural, stamp } from '@/lib/format'
import { effectWords, fromOutside, ownEnd, placeOf, rowOf, severalPlaces, stepSub, type PathModel, type Step, type Through } from '@/lib/path'
import { word } from '@/lib/words'

const props = defineProps<{ id: string; model: PathModel; way: Through }>()
defineEmits<{ close: [] }>()
const { eng } = useEngagement()
const step = computed(() => props.model.steps.find((s) => s.id === props.id))
const goal = computed(() => props.model.goals.find((g) => g.id === props.id))
const full = computed(() => severalPlaces(props.model))
const rows = (list: Step[]) => list.map((s) => rowOf(props.model, s, props.way.no.get(s.id)!))
const began = (w: Step[]) => (fromOutside(w[0]!) ? '' : '; how the first one began is not recorded')
const ways = computed(() =>
  props.way.ways.map((w, i) => ({ title: `${props.way.ways.length > 1 ? `Way ${i + 1} of ${props.way.ways.length}` : 'The way there'}, ${plural(w.length, 'step')}${began(w)}`, rows: rows(w) })),
)
const ends = computed(() => {
  const on = step.value ? [step.value, ...props.way.ahead] : []
  return [
    ...props.way.goals.map((g) => ({
      kind: word('step-kind', 'goal'), text: g.text,
      found: on.flatMap((s) => (s.end && g.reached.some((r) => r.step === s.id) ? [{ id: s.end.finding, says: `${effectWords(s.end)}, ${s.end.finding}` }] : [])),
    })),
    ...on.flatMap((s) => {
      const end = ownEnd(props.model, s)
      return end ? [{ kind: capital(effectWords(end)), text: end.title, found: [{ id: end.finding, says: end.finding }] }] : []
    }),
  ]
})
const met = computed(() => (goal.value?.reached ?? []).map((r) => ({ ...r, at: props.model.steps.find((s) => s.id === r.step) })))
</script>

<template>
  <MapPane :id="id" :title="step ? gainWords(step) : (goal?.text ?? '')" back="the path" @close="$emit('close')">
    <template #meta>
      <template v-if="step">
        <span>{{ word('step-kind', step.kind) }}<template v-if="step.accounts.length"> as <span class="font-mono text-[11.5px]">{{ step.accounts.join(', ') }}</span><template v-if="step.more"> and {{ step.more }} more</template></template></span>
        <span class="font-mono text-[11.5px]">{{ placeOf(step, full).join(' ') }}</span>
        <code v-if="step.ref" class="font-mono text-[11.5px] text-code">{{ step.ref }}</code>
        <span v-if="step.at">since <time :datetime="step.at">{{ stamp(step.at) }}</time> UTC</span>
        <span v-if="step.claimed"><span class="mr-1 inline-block size-[7px] rounded-full border border-current" />only a session says so</span>
        <span v-if="step.lost">lost: {{ step.lost }}</span>
      </template>
      <template v-else-if="goal"><span>{{ word('step-kind', 'goal') }}</span><span v-if="goal.note">{{ goal.note }}</span></template>
    </template>
    <section>
      <div v-for="(w, i) in ways" :key="i" :class="i ? 'mt-3' : ''"><h3>{{ w.title }}</h3><StepTable :rows="w.rows" :says="w.title" /></div>
      <h3 v-if="!ways.length">{{ goal?.reached.length ? 'The way there is not recorded' : 'Met by the operator’s word, without a step' }}</h3>
    </section>
    <section v-if="way.ahead.length"><h3>Where it leads, {{ plural(way.ahead.length, 'step') }}</h3><StepTable :rows="rows(way.ahead)" says="Where it leads" /></section>
    <section v-if="step" class="grid grid-cols-2 gap-6 text-[13px]">
      <div>
        <h3>Ends reached through it: {{ ends.length }}</h3>
        <ul class="space-y-2">
          <li v-for="(e, i) in ends" :key="i" class="wrap-anywhere">
            <b class="font-semibold">{{ e.kind }}</b>: {{ e.text }}
            <RouterLink v-for="f in e.found" :key="f.id" :to="findingPath(eng, f.id)" class="block text-xs text-primary hover:underline">{{ f.says }}</RouterLink>
          </li>
        </ul>
        <p v-if="!ends.length" class="text-xs text-muted-foreground">None.</p>
      </div>
      <div>
        <h3>Other ways into it: {{ step.others.total }}</h3>
        <ul class="space-y-2">
          <li v-for="(o, i) in step.others.shown" :key="i" class="wrap-anywhere">
            {{ howWords(o) || 'no technique recorded' }}
            <span class="block text-xs text-muted-foreground">
              {{ o.start ? `${gainWords(o.start)}, ${stepSub(o.start, full)}` : fromOutside(o) ? 'from outside' : 'start not recorded' }}<template v-if="o.at">, {{ stamp(o.at) }} UTC</template>
              <RouterLink v-if="o.finding" :to="findingPath(eng, o.finding)" class="text-primary hover:underline">{{ ` ${o.finding}` }}</RouterLink>
            </span>
          </li>
        </ul>
        <p v-if="!step.others.total" class="text-xs text-muted-foreground">None.</p>
        <p v-else-if="step.others.total > step.others.shown.length" class="mt-2 text-xs text-muted-foreground">and {{ step.others.total - step.others.shown.length }} more</p>
      </div>
    </section>
    <section v-if="met.length" class="text-[13px]">
      <h3>What met it</h3>
      <ul class="space-y-2">
        <li v-for="(r, i) in met" :key="i" class="wrap-anywhere">
          {{ r.result }}<template v-if="r.at">: {{ gainWords(r.at) }}</template>
          <span v-if="r.worked_out" class="block text-xs text-muted-foreground">MAGI worked out the step: the strongest access held there then</span>
          <RouterLink v-if="r.at?.end" :to="findingPath(eng, r.at.end.finding)" class="block text-xs text-primary hover:underline">{{ effectWords(r.at.end) }}, {{ r.at.end.finding }}</RouterLink>
        </li>
      </ul>
      <p v-if="goal?.left" class="mt-2 text-xs text-muted-foreground">{{ plural(goal.left, 'more way', 'more ways') }} had no room in the picture</p>
    </section>
  </MapPane>
</template>
