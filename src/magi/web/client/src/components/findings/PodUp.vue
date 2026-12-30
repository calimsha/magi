<script setup lang="ts">
// Why a write-up or a report page has no body to read, with the registry's Pod up where the pod would give its draft.
import { Power } from '@lucide/vue'
import { computed } from 'vue'
import { Button } from '@/components/ui/button'
import { act } from '@/lib/act'
import { useEngagement } from '@/lib/engagement'

defineProps<{ why: string; draft: boolean }>()
const emit = defineEmits<{ up: [] }>()
const { eng, frame } = useEngagement()
const a = computed(() => frame.data.value?.status?.a['pod-up'] ?? null)

async function up() {
  await act(eng, 'pod-up', {}, { a: a.value ?? undefined })
  emit('up')
}
</script>

<template>
  <div class="text-sm text-warn">
    {{ why }}
    <div v-if="draft && a" class="mt-2 flex flex-wrap items-center gap-x-3 gap-y-1 text-xs text-muted-foreground">
      <Button size="sm" variant="outline" class="gap-1.5 max-sm:h-9" :disabled="!a.available" @click="up"><Power class="size-3.5" /> {{ a.label }}</Button>
      {{ a.available ? 'to read the draft' : a.reason }}
    </div>
  </div>
</template>
