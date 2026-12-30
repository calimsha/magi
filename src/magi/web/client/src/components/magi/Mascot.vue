<script setup lang="ts">
// The colour scheme's mascot, a decoration in the bottom-right corner of a wide screen. It is no wider than the gutter
// beside the widest page (a sidebar of 16rem and 80rem of content), so it never reaches the content.
import { computed, ref, watch } from 'vue'
import { mascot, mascotOf, scheme } from '@/lib/theme'

const src = computed(() => {
  const file = mascotOf(scheme.value)
  return file ? `${import.meta.env.BASE_URL}mascots/${file}.webp` : null
})
const missing = ref(false)
watch(src, () => (missing.value = false))
</script>

<template>
  <img
    v-if="mascot && src && !missing"
    :src="src"
    alt=""
    aria-hidden="true"
    class="pointer-events-none fixed right-2 bottom-0 z-0 hidden h-[min(60vh,560px)] w-auto max-w-[calc(50vw-48rem-0.5rem)] object-contain object-right-bottom opacity-35 select-none min-[1800px]:block"
    @error="missing = true"
  />
</template>
