<script setup lang="ts">
// A label and its value, a row of `Facts`.
defineProps<{ label: string }>()
</script>

<template>
  <div class="contents">
    <dt class="text-[13px] text-muted-foreground">{{ label }}</dt>
    <dd class="min-w-0 wrap-anywhere"><slot /></dd>
  </div>
</template>
