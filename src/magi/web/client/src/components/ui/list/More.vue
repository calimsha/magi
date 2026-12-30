<script setup lang="ts">
// The way to more of a list, at its foot; the slot says how much more.
defineEmits<{ press: [] }>()
</script>

<template>
  <button
    type="button"
    class="block h-9 w-full border-t border-border px-3 text-left text-[13px] text-primary hover:underline focus-visible:outline-2 focus-visible:-outline-offset-2 focus-visible:outline-ring"
    @click="$emit('press')"
  >
    <slot />
  </button>
</template>
