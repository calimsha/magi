<script setup lang="ts">
// Path: the ways of the run to its ends, the legend of what this picture holds and, under it, the step that is open.
import { useElementSize } from '@vueuse/core'
import { computed, nextTick, ref, useTemplateRef } from 'vue'
import OtherAccesses from '@/components/intel/OtherAccesses.vue'
import PathMap from '@/components/intel/PathMap.vue'
import PathPane from '@/components/intel/PathPane.vue'
import StepMark from '@/components/intel/StepMark.vue'
import { pickAt, useMeasure, workedOut } from '@/lib/draw'
import { plural } from '@/lib/format'
import { layout, through, type PathModel } from '@/lib/path'
import { word } from '@/lib/words'

const props = defineProps<{ model: PathModel; open: string | null }>()
const emit = defineEmits<{ pick: [id: string | null] }>()
const frame = useTemplateRef<HTMLElement>('frame')
const { width } = useElementSize(frame)
const measure = useMeasure()
const whole = ref(false)
const drawn = computed(() => (measure.value && width.value && props.model.steps.length + props.model.goals.length ? layout(props.model, width.value, whole.value, measure.value) : null))
/** Shows the long ways whole, or folds them again. What was pressed is gone then, so the keyboard goes on at `next`. */
async function unfold(on: boolean, next: () => string | undefined) {
  whole.value = on
  await nextTick()
  const id = next()
  if (id) pickAt(id)?.focus()
}
const way = computed(() => (props.open ? through(props.model, props.open) : null))

const kinds = computed(() => ['access', 'secret', 'effect'].filter((k) => props.model.steps.some((s) => s.kind === k)))
const dashed = computed(() => props.model.steps.some((s) => workedOut(s.by)) || props.model.goals.some((g) => g.reached.some((r) => r.step !== null && r.worked_out)))
const grave = computed(() => props.model.steps.find((s) => s.end))
const beside = computed(() => {
  const m = props.model
  const is = (n: number, one: string, many: string) => (n === 1 ? one : many)
  return [
    m.more_ends && `${plural(m.more_ends, 'more end')} ${is(m.more_ends, 'is', 'are')} not shown.`,
    m.open_goals && `${plural(m.open_goals, 'goal')} ${is(m.open_goals, 'is', 'are')} still open.`,
    m.awaiting && `${plural(m.awaiting, 'grave finding')} ${is(m.awaiting, 'waits', 'wait')} for review.`,
    m.undemonstrated && `${plural(m.undemonstrated, 'accepted grave finding')} ${is(m.undemonstrated, 'shows', 'show')} no effect.`,
  ].filter(Boolean).join(' ')
})
</script>

<template>
  <p v-if="!model.steps.length && !model.goals.length" class="text-sm text-muted-foreground">Nothing was gained yet: no access, no secret that was used and no demonstrated effect of high or critical severity. {{ beside }}</p>
  <template v-else>
    <ul class="mb-2.5 flex flex-wrap gap-x-[18px] gap-y-1 text-xs text-muted-foreground [&>li]:flex [&>li]:items-center [&>li]:gap-1.5">
      <li v-for="k in kinds" :key="k"><svg width="18" height="18" viewBox="-15 -15 30 30" aria-hidden="true"><StepMark :kind="k" /></svg>{{ word('step-says', k) }}</li>
      <li v-if="model.goals.length"><svg width="18" height="18" viewBox="-15 -15 30 30" aria-hidden="true"><g class="end"><StepMark kind="goal" /></g></svg>{{ word('step-says', 'goal') }}</li>
      <li v-if="grave"><svg width="18" height="18" viewBox="-15 -15 30 30" aria-hidden="true"><g class="end"><StepMark :kind="grave.kind" /></g></svg>filled: a way ends here, at a high or critical effect</li>
      <li v-if="dashed">
        <svg width="26" height="10" aria-hidden="true"><path d="M1 5H18" stroke="var(--muted-foreground)" stroke-width="1.5" stroke-dasharray="5 3" /><path d="M17 1L25 5L17 9z" fill="var(--muted-foreground)" /></svg>dashed: MAGI worked out what led there
      </li>
      <li v-if="model.steps.some((s) => s.claimed)"><span class="size-[7px] rounded-full border border-current" />only a session says so, nobody has checked it</li>
      <li v-if="model.steps.some((s) => s.lost)">pale: held once and lost</li>
    </ul>
    <div class="rounded-lg border border-border bg-card">
      <div ref="frame" class="overflow-x-auto">
        <PathMap v-if="drawn && measure" :model="model" :drawn="drawn" :width="width" :measure="measure" :picked="way ? open : null" :way="way" @pick="emit('pick', $event)" @unfold="unfold(true, () => $event)" />
      </div>
      <OtherAccesses v-if="model.others.accesses || model.folded" :model="model" />
    </div>
    <div class="mt-2 mb-3 flex flex-wrap justify-between gap-x-5 gap-y-1 text-xs text-muted-foreground">
      <span>
        Select a step to see the way through it. Select it again, or press Escape, to clear.
        <button v-if="whole" type="button" class="text-primary hover:underline focus-visible:outline-2 focus-visible:outline-ring" @click="unfold(false, () => drawn?.nodes.find((it) => it.kind === 'fold' && it.steps.length)?.id)">Fold the long ways again</button>
      </span>
      <span>{{ beside }}</span>
    </div>
    <PathPane v-if="open && way" :id="open" :model="model" :way="way" class="mb-3" @close="emit('pick', null)" />
  </template>
</template>
