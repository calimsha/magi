<script setup lang="ts">
// A list of lines without groups. A line that `to` gives no route for is no link. `more`: the words of the button at
// the foot, which stands only with them.
import type { RouteLocationRaw } from 'vue-router'
import Line from './Line.vue'
import More from './More.vue'
import type { LineRow } from '.'

defineProps<{ lines: LineRow[]; to: (id: string) => RouteLocationRaw | undefined; current: string | null; more?: string }>()
defineEmits<{ more: [] }>()
</script>

<template>
  <div class="@container overflow-clip rounded-lg border border-border bg-card [&>:first-child]:border-t-0">
    <Line v-for="l in lines" :key="`${l.id} ${l.where} ${l.end}`" :line="l" :to="to(l.id)" :current="current === l.id" />
    <More v-if="more" @press="$emit('more')">{{ more }}</More>
  </div>
</template>
