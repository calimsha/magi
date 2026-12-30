<script setup lang="ts">
// The ledger's records that a planner's turn read, a digest line each. Its answer and its directives rest on them.
defineProps<{ lines: string[] }>()
</script>

<template>
  <div class="mb-3 rounded-md border border-border bg-muted/30 px-3 py-2">
    <div class="mb-1 text-xs font-medium text-muted-foreground">Read from the ledger · {{ lines.length }}</div>
    <ul tabindex="0" class="max-h-48 space-y-1 overflow-y-auto">
      <li v-for="(line, i) in lines" :key="i" class="font-mono text-xs break-all text-muted-foreground">{{ line }}</li>
    </ul>
  </div>
</template>
