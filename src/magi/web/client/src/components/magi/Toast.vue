<script setup lang="ts">
// The last outcome the page reported (`say`), shown for some seconds, a failure for longer.
import { X } from '@lucide/vue'
import { ref, watch } from 'vue'
import { toast } from '@/lib/act'
import { cn } from '@/lib/utils'

const shown = ref(false)
let timer: ReturnType<typeof setTimeout> | undefined
watch(
  () => toast.n,
  () => {
    shown.value = true
    clearTimeout(timer)
    timer = setTimeout(() => (shown.value = false), toast.bad ? 12000 : 6000)
  },
)
</script>

<template>
  <div
    v-if="shown && toast.text"
    role="status"
    :class="
      cn(
        'fixed right-6 bottom-6 z-50 flex max-w-md items-start gap-3 rounded-lg border bg-popover px-4 py-3 text-sm shadow-lg',
        toast.bad ? 'border-bad/50 text-bad' : 'border-ok/40 text-foreground',
      )
    "
  >
    <span class="flex-1 break-words whitespace-pre-line">{{ toast.text }}</span>
    <button class="text-muted-foreground hover:text-foreground" title="Dismiss" @click="shown = false"><X class="size-4" /></button>
  </div>
</template>
