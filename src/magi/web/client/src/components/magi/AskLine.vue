<script setup lang="ts">
// A pending gate as a line that opens in place onto its card. The closed line offers no answer, since a gate is decided
// only on the whole of it.
import { ChevronRight } from '@lucide/vue'
import { ref, useId } from 'vue'
import GateCard from '@/components/magi/GateCard.vue'
import { Chip } from '@/components/ui/list'
import type { EngRef } from '@/lib/api'
import type { Gate } from '@/lib/types'
import { gateTitle, isYours } from '@/lib/words'

defineProps<{ gate: Gate; eng: EngRef }>()
defineEmits<{ decided: [message: string] }>()
const open = ref(false)
const id = useId()
</script>

<template>
  <div>
    <h3>
      <button
        type="button"
        :aria-expanded="open"
        :aria-controls="id"
        class="grid min-h-10 w-full grid-cols-[14px_auto_minmax(0,1fr)_auto] items-center gap-x-2.5 px-3 py-1 text-left text-sm hover:bg-muted/55 focus-visible:outline-2 focus-visible:-outline-offset-2 focus-visible:outline-ring"
        @click="open = !open"
      >
        <ChevronRight :class="['size-3.5 text-muted-foreground', open && 'rotate-90']" />
        <span :class="['font-medium', isYours(gate) && 'text-primary']">{{ gateTitle(gate) }}</span>
        <span class="truncate text-muted-foreground" :title="gate.name">{{ gate.name }}</span>
        <span class="flex max-w-80 items-center gap-1.5">
          <span class="truncate font-mono text-[13px] text-muted-foreground" :title="gate.handler">{{ gate.handler === 'coordinator' ? 'the whole run' : gate.handler }}</span>
          <Chip v-if="gate.holds_run" tone="warn">Holds the run</Chip>
          <Chip v-if="gate.answered" tone="ok">Answered: {{ gate.answered }}</Chip>
        </span>
      </button>
    </h3>
    <div v-if="open" :id="id" class="px-3 pt-1 pb-3"><GateCard :gate="gate" :eng="eng" @decided="$emit('decided', $event)" /></div>
  </div>
</template>
