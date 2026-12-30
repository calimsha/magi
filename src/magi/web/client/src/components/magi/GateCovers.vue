<script setup lang="ts">
// What a gate's decision covers and rests on, whole, in the server's words and order.
import type { Covered } from '@/lib/types'

defineProps<{ covers?: Covered[] }>()
</script>

<template>
  <dl v-if="covers?.length" class="grid gap-x-4 gap-y-2 max-sm:gap-y-1 sm:grid-cols-[minmax(0,11rem)_minmax(0,1fr)]">
    <div v-for="(c, i) in covers" :key="i" class="contents">
      <dt class="text-[13px] leading-5 wrap-anywhere text-muted-foreground">{{ c.label }}</dt>
      <dd class="min-w-0 space-y-1 font-mono text-[13px] leading-5">
        <div v-for="(line, n) in c.value.split('\n')" :key="n" class="min-h-5 pl-4 -indent-4 wrap-anywhere whitespace-pre-wrap">{{ line }}</div>
      </dd>
    </div>
  </dl>
</template>
