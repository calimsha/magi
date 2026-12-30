<script setup lang="ts">
// An engagement's next command, which the server picks (`next_command`), as a button that runs it with no option.
import { Play, Power, Square } from '@lucide/vue'
import { computed } from 'vue'
import { Button } from '@/components/ui/button'
import { act } from '@/lib/act'
import type { EngRef } from '@/lib/api'
import type { Next } from '@/lib/types'
import { cn } from '@/lib/utils'

const props = defineProps<{ eng: EngRef; next: Next; compact?: boolean }>()
const emit = defineEmits<{ done: [] }>()

const stops = computed(() => props.next.label === 'Stop')
const icon = computed(() => (stops.value ? Square : props.next.then ? Power : Play))

async function run() {
  await act(props.eng, props.next.a.slug, {}, { a: props.next.a })
  emit('done')
}
</script>

<template>
  <!-- a disabled button takes no pointer, so what is around it says why -->
  <span class="inline-flex" :title="next.a.reason">
    <Button
      :variant="stops ? 'outline' : 'default'"
      :class="cn('gap-2 font-semibold', compact ? 'h-8 text-xs' : 'h-9', stops && 'border-bad/40 text-bad hover:bg-bad/10 hover:text-bad')"
      :disabled="!next.a.available"
      @click="run"
    >
      <component :is="icon" :class="['size-3.5', !next.then && 'fill-current']" /> {{ next.label }}
    </Button>
  </span>
</template>
