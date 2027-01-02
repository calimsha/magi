<script setup lang="ts">
// Hosts: where the run holds or held something, by network, and under the picture the host that is open.
import { useElementSize } from '@vueuse/core'
import { computed, useTemplateRef } from 'vue'
import HostMap from '@/components/intel/HostMap.vue'
import HostMapPane from '@/components/intel/HostMapPane.vue'
import { useMeasure, workedOut } from '@/lib/draw'
import { bareWords, layout, type HostsModel } from '@/lib/hostmap'

const props = defineProps<{ model: HostsModel; open: string | null }>()
const emit = defineEmits<{ pick: [id: string | null] }>()
const frame = useTemplateRef<HTMLElement>('frame')
const { width } = useElementSize(frame)
const measure = useMeasure()
const drawn = computed(() => (measure.value && width.value && props.model.hosts.length ? layout(props.model, width.value, measure.value) : null))
const host = computed(() => props.model.hosts.find((h) => h.key === props.open))
const held = computed(() => props.model.hosts.flatMap((h) => h.footholds))
</script>

<template>
  <p v-if="!model.hosts.length" class="text-sm text-muted-foreground">Nothing is held on any host yet. {{ bareWords(model) }}</p>
  <template v-else>
    <ul class="mb-2.5 flex flex-wrap gap-x-[18px] gap-y-1 text-xs text-muted-foreground [&>li]:flex [&>li]:items-center [&>li]:gap-1.5">
      <li><svg width="26" height="10" aria-hidden="true"><path d="M1 5H18" stroke="var(--muted-foreground)" stroke-width="1.5" /><path d="M17 1L25 5L17 9z" fill="var(--muted-foreground)" /></svg>how one host led to the next</li>
      <li v-if="model.steps.some((s) => workedOut(s.by))">
        <svg width="26" height="10" aria-hidden="true"><path d="M1 5H18" stroke="var(--muted-foreground)" stroke-width="1.5" stroke-dasharray="5 3" /><path d="M17 1L25 5L17 9z" fill="var(--muted-foreground)" /></svg>dashed: MAGI worked out where the step started
      </li>
      <li><svg width="6" height="14" aria-hidden="true"><rect width="3" height="14" rx="1" fill="var(--primary)" /></svg><span><b>bold</b>: the strongest hold on a host</span></li>
      <li v-if="held.some((f) => f.claimed)"><span class="size-[7px] rounded-full border border-current" />only a session says so, nobody has checked it</li>
      <li v-if="held.some((f) => f.lost)">pale: held once and lost</li>
      <li><span><b>×2</b>: two steps in one arrow</span></li>
    </ul>
    <div ref="frame" class="overflow-x-auto rounded-lg border border-border bg-card">
      <HostMap v-if="drawn && measure" :model="model" :drawn="drawn" :width="width" :measure="measure" :picked="host?.key ?? null" :way="host?.way ?? []" @pick="emit('pick', $event)" />
    </div>
    <div class="mt-2 mb-3 flex flex-wrap justify-between gap-x-5 gap-y-1 text-xs text-muted-foreground">
      <span>Select a host to see the way there. Select it again, or press Escape, to clear. “Reached” counts the hosts where a port answers and nothing is held.</span>
      <span>{{ bareWords(model) }}</span>
    </div>
    <HostMapPane v-if="host" :key="host.key" :host="host" :model="model" @close="emit('pick', null)" />
  </template>
</template>
