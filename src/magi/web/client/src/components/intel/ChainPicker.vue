<script setup lang="ts">
// The bar that picks the node whose neighbourhood a large chain's graph draws. The search is the server's, so it also
// finds nodes that the drawing leaves out.
import { ChevronDown, ChevronUp } from '@lucide/vue'
import { computed, ref, watch } from 'vue'
import { Button } from '@/components/ui/button'
import { FIELD } from '@/components/ui/list'
import type { Chain, ChainMatch } from '@/lib/activity'
import { engPath, get } from '@/lib/api'
import { spelled, useChainUi } from '@/lib/chain'
import { useEngagement } from '@/lib/engagement'
import { useResource } from '@/lib/live'
import { useDebounced } from '@/lib/utils'
import { word } from '@/lib/words'

const props = defineProps<{ chain: Chain; focus: string | null }>()
const ui = useChainUi()
const { eng } = useEngagement()
const HOPS = [1, 2, 3, 4, 5, 6]
const open = ref(false)
const q = ref('')
const needle = ref('')
watch(q, useDebounced((t: string) => (needle.value = t.trim())))

const found = useResource(() =>
  open.value
    ? get<{ nodes: { total: number; matches: ChainMatch[] } }>(`${engPath(eng)}/frags/chain_nodes`, { find: needle.value })
    : Promise.resolve(null),
)
watch([open, needle], () => void found.reload())
const matches = computed(() => found.data.value?.nodes.matches ?? [])
const total = computed(() => found.data.value?.nodes.total ?? 0)

const current = computed(() => props.chain.nodes.find((n) => n.id === props.focus) ?? null)

function pick(id: string) {
  ui.whole = false
  ui.focus = id
  open.value = false
  q.value = ''
  needle.value = ''
}
function everything() {
  ui.focus = null
  ui.whole = true // the graph's cap still applies
}
</script>

<template>
  <div class="mb-3 rounded-lg border border-border bg-card px-3 py-2.5">
    <div class="flex flex-wrap items-center gap-x-3 gap-y-2 text-sm">
      <template v-if="focus && current">
        <span class="text-muted-foreground">Around</span>
        <span class="max-w-full font-semibold break-words" :title="spelled(current)">{{ current.text }}</span>
        <label class="flex items-center gap-1.5 text-muted-foreground">
          · links up to
          <select
            :value="chain.scope.hops"
            aria-label="Links before and after the focus"
            :class="[FIELD, 'w-14']"
            @change="ui.hops = Number(($event.target as HTMLSelectElement).value)"
          >
            <option v-for="n in HOPS" :key="n" :value="n">{{ n }}</option>
          </select>
          steps before and after it
        </label>
      </template>
      <span v-else class="text-muted-foreground">The whole chain, {{ chain.nodes_total }} nodes</span>
      <span class="grow" />
      <Button variant="outline" size="sm" :aria-expanded="open" @click="open = !open">
        {{ focus ? 'Pick another node' : 'Focus on a node' }}
        <component :is="open ? ChevronUp : ChevronDown" class="size-3.5" />
      </Button>
      <Button v-if="focus" variant="outline" size="sm" @click="everything">Show the whole chain</Button>
    </div>
    <div v-if="open" class="mt-2.5 space-y-2 border-t border-border pt-2.5">
      <input v-model="q" type="search" placeholder="Search hosts, findings, credentials and states" aria-label="Find a node" :class="[FIELD, 'w-full max-w-md']" autofocus />
      <ul class="max-h-64 divide-y divide-border/60 overflow-y-auto rounded-md border border-border/70">
        <li v-for="n in matches" :key="n.id">
          <button
            type="button"
            class="flex w-full flex-wrap items-baseline gap-x-3 gap-y-0.5 px-3 py-1.5 text-left text-sm hover:bg-muted"
            :class="n.id === focus && 'bg-muted'"
            @click="pick(n.id)"
          >
            <span class="min-w-0 flex-1 break-words">{{ n.text }}</span>
            <span class="text-xs text-muted-foreground">{{ word('chain-node', n.kind) }}<template v-if="n.sub"> · {{ n.sub }}</template></span>
            <span v-if="n.aliases.length" class="basis-full text-xs text-muted-foreground">also written: {{ n.aliases.join(' · ') }}</span>
          </button>
        </li>
        <li v-if="!matches.length" class="px-3 py-2 text-sm text-muted-foreground">
          {{ found.loading.value ? 'Searching…' : 'No node matches.' }}
        </li>
        <li v-else-if="total > matches.length" class="px-3 py-2 text-xs text-muted-foreground">
          {{ total - matches.length }} more: narrow the search.
        </li>
      </ul>
    </div>
  </div>
</template>
