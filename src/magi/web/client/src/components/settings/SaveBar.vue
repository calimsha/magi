<script setup lang="ts">
// The bar that ends a card of edits while any of them is not saved. One Save writes them all.
import { Button } from '@/components/ui/button'

defineProps<{ count: number; busy?: boolean }>()
defineEmits<{ save: []; discard: [] }>()
</script>

<template>
  <div
    v-if="count"
    role="status"
    class="sticky bottom-4 z-10 flex items-center gap-3 rounded-lg border border-primary/40 bg-card/95 px-4 py-2.5 shadow-lg backdrop-blur"
  >
    <span class="text-sm text-foreground">{{ count }} unsaved {{ count === 1 ? 'change' : 'changes' }}</span>
    <div class="ml-auto flex items-center gap-2">
      <Button variant="ghost" size="sm" :disabled="busy" @click="$emit('discard')">Discard</Button>
      <Button size="sm" :disabled="busy" @click="$emit('save')">{{ busy ? 'Saving…' : 'Save' }}</Button>
    </div>
  </div>
</template>
