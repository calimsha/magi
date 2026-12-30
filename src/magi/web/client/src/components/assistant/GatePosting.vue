<script setup lang="ts">
// A decided gate as the thread keeps it: what was asked and what the decision covers.
import { Fact, Facts, Prose } from '@/components/ui/list'
import type { Message } from '@/lib/assistant'

defineProps<{ message: Message }>()
</script>

<template>
  <div class="max-w-3xl space-y-3">
    <p class="text-base leading-relaxed wrap-anywhere">{{ message.text }}</p>
    <Facts v-if="message.covers?.length">
      <Fact v-for="(c, i) in message.covers" :key="i" :label="c.label"><Prose :text="c.value" /></Fact>
    </Facts>
    <p v-if="message.note" class="text-sm text-warn">{{ message.note }}</p>
  </div>
</template>
