<script setup lang="ts">
// What the planner last told of the run in one line, the rest of it opened in place. Its texts are the planner's and are
// drawn as text. Nothing is drawn while it told nothing.
import { ChevronDown } from '@lucide/vue'
import { computed, ref } from 'vue'
import { Fact, Facts } from '@/components/ui/list'
import { engPath, get } from '@/lib/api'
import { ago, moment, type PlannerStatus } from '@/lib/assistant'
import { useEngagement } from '@/lib/engagement'
import { useResource } from '@/lib/live'

const { eng, follow } = useEngagement()
const read = useResource(() => get<{ status: PlannerStatus | null; reads: string[] }>(`${engPath(eng)}/frags/planner_status`))
follow(read)
const s = computed(() => read.data.value?.status)
const open = ref(false)
</script>

<template>
  <section v-if="s" class="shrink-0 border-b border-border text-sm" aria-label="Where the run stands">
    <div class="mx-auto max-w-[760px] px-4 sm:px-0">
      <button
        type="button"
        class="flex min-h-10 w-full items-center gap-3 text-left text-muted-foreground hover:text-foreground focus-visible:outline-2 focus-visible:-outline-offset-2 focus-visible:outline-ring"
        :aria-expanded="open"
        @click="open = !open"
      >
        <span :class="['min-w-0 flex-1 sm:flex sm:gap-3', open && 'invisible']">
          <b class="block shrink-0 truncate font-semibold text-foreground sm:max-w-[55%]">{{ s.where }}</b>
          <span class="block min-w-0 truncate">Next: {{ s.next }}</span>
        </span>
        <span class="flex shrink-0 items-center gap-1 text-[13px]">Details <ChevronDown :class="['size-3.5', open && 'rotate-180']" /></span>
      </button>
      <div v-if="open" class="max-h-[40dvh] overflow-y-auto pb-3">
        <Facts>
          <Fact label="Where it is">{{ s.where }}</Fact>
          <Fact label="Next">{{ s.next }}</Fact>
          <Fact v-if="s.why" label="Why">{{ s.why }}</Fact>
          <Fact v-if="s.holds" label="Held up by">{{ s.holds }}</Fact>
          <Fact label="Written"><span :title="s.ts">{{ moment(s.ts) }}, {{ ago(s.ts) }}</span></Fact>
        </Facts>
      </div>
    </div>
  </section>
</template>
