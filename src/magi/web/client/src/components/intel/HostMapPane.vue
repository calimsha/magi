<script setup lang="ts">
// A host of the picture, whole: the way there, what is held, what is open and what nobody tried.
import { computed } from 'vue'
import { RouterLink } from 'vue-router'
import MapPane from '@/components/intel/MapPane.vue'
import StepTable from '@/components/intel/StepTable.vue'
import { engPath, get } from '@/lib/api'
import { useEngagement } from '@/lib/engagement'
import { plural, stamp } from '@/lib/format'
import { nameOf, rowOf, type HostBox, type HostsModel } from '@/lib/hostmap'
import { hostPath } from '@/lib/hosts'
import { useResource } from '@/lib/live'
import { word } from '@/lib/words'

interface Left {
  open: string[]
  untried: { total: number; shown: { cred: string; user: string | null }[] }
  gaps: { total: number; shown: string[] }
}
const props = defineProps<{ host: HostBox; model: HostsModel }>()
defineEmits<{ close: [] }>()
const { eng, follow } = useEngagement()
const read = useResource(() => get<{ left: Left }>(`${engPath(eng)}/frags/foothold`, { host: props.host.key }))
follow(read)
const { data, error } = read
const way = computed(() => props.host.way.map((s, i) => rowOf(props.model, props.model.steps[s]!, String(i + 1))))
const title = computed(() => (way.value.length ? `The way there, ${plural(way.value.length, 'step')}` : 'The way there: nobody recorded how it began'))
const others = computed(() => props.model.steps.flatMap((s, i) => (s.to.host === props.host.key && !props.host.way.includes(i) ? [rowOf(props.model, s, '')] : [])))
const also = computed(() => props.host.names.filter((n) => n !== nameOf(props.host)))
/** Equal titles once, with how often. */
const open = computed(() => [...(data.value?.left.open ?? []).reduce((m, t) => m.set(t, (m.get(t) ?? 0) + 1), new Map<string, number>())])
</script>

<template>
  <MapPane :id="host.key" :title="nameOf(host)" back="the hosts" @close="$emit('close')">
    <template #meta>
      <RouterLink :to="hostPath(eng, host.key)" class="font-mono text-[11.5px] text-primary hover:underline">{{ host.key }}</RouterLink>
      <span v-if="also.length">also <span class="font-mono text-[11.5px]">{{ also.join(', ') }}</span></span>
    </template>
    <section><h3>{{ title }}</h3><StepTable v-if="way.length" :rows="way" says="The way there" /></section>
    <section class="grid grid-cols-2 gap-6 text-[13px]">
      <div>
        <h3>Held here</h3>
        <ul class="space-y-2">
          <li v-for="(f, i) in host.footholds" :key="i" :class="['wrap-anywhere', f.lost && 'text-faint']">
            <b class="font-semibold">{{ f.service || 'machine' }}</b> {{ word('foothold-level', f.level) }}<template v-if="f.accounts.length"> as <span class="font-mono text-xs">{{ f.accounts.join(', ') }}</span></template><template v-if="f.more"> and {{ f.more }} more</template>
            <span class="block text-xs text-muted-foreground">
              <template v-if="f.lost">lost: {{ f.lost }} · </template><template v-if="f.since">since {{ stamp(f.since) }} UTC</template>
              <template v-if="f.claimed"> · <span class="mr-0.5 inline-block size-[7px] rounded-full border border-current" />only a session says so<template v-if="f.shown">, a tool showed: {{ word('foothold-level', f.shown) }}</template></template>
              <template v-if="f.doubt"> · refused since</template><template v-if="!f.known"> · nobody recorded how it began</template>
            </span>
          </li>
        </ul>
      </div>
      <div>
        <h3>Steps and leads still open here{{ host.open ? `: ${host.open}` : '' }}</h3>
        <p v-if="error" class="text-bad">{{ error }}</p>
        <p v-else-if="!data" class="text-xs text-muted-foreground">Loading…</p>
        <template v-else>
          <ul v-if="open.length" class="space-y-1.5"><li v-for="[t, n] in open" :key="t" class="wrap-anywhere">{{ t }}<span v-if="n > 1" class="text-muted-foreground"> ×{{ n }}</span></li></ul>
          <p v-else class="text-xs text-muted-foreground">Nothing.</p>
          <div v-if="data.left.untried.total || data.left.gaps.total" class="mt-3 border-t border-border pt-2.5">
            <h3>Nobody tried, not counted above</h3>
            <p v-if="data.left.untried.total" class="wrap-anywhere">
              {{ plural(data.left.untried.total, 'credential') }} that got in elsewhere:
              <template v-for="(c, i) in data.left.untried.shown" :key="c.cred">{{ i ? ', ' : ' ' }}<template v-if="c.user">{{ c.user }} </template><code class="font-mono text-xs text-code">{{ c.cred }}</code></template>{{ data.left.untried.total > data.left.untried.shown.length ? ', …' : '' }}
            </p>
            <details v-if="data.left.gaps.total" class="mt-2">
              <summary class="cursor-pointer">{{ plural(data.left.gaps.total, 'gap') }} in what was tested</summary>
              <ul class="mt-1.5 space-y-1.5 text-xs text-muted-foreground"><li v-for="(g, i) in data.left.gaps.shown" :key="i" class="line-clamp-3 wrap-anywhere" :title="g">{{ g }}</li></ul>
              <p v-if="data.left.gaps.total > data.left.gaps.shown.length" class="mt-1.5 text-xs text-muted-foreground">and {{ data.left.gaps.total - data.left.gaps.shown.length }} more, in the debrief</p>
            </details>
          </div>
        </template>
      </div>
    </section>
    <section v-if="others.length"><h3>Other steps that led here</h3><StepTable :rows="others" says="Other steps that led here" /></section>
  </MapPane>
</template>
