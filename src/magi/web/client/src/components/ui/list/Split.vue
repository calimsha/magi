<script setup lang="ts">
// A list and the pane of its open line: side by side on a wide window, one in the other's place on a narrow one. A pane
// that closes gives the focus back to its line.
import { nextTick, useTemplateRef, watch } from 'vue'

/** `line`: the id of the open line, where that is not `open`. */
const props = defineProps<{ open: string | null; line?: string | null }>()
const list = useTemplateRef<HTMLElement>('list')

watch(
  () => props.open && (props.line ?? props.open),
  async (now, was) => {
    await nextTick()
    if (now) {
      if (list.value?.offsetParent === null) window.scrollTo(0, 0)
    } else if (was) {
      const line = document.getElementById(`line-${was}`) // in a folded group it takes no focus
      ;(line?.checkVisibility() ? line : list.value)?.focus()
    }
  },
)
</script>

<template>
  <div>
    <div :class="open ? 'max-lg:hidden lg:contents' : 'contents'"><slot name="above" /></div>
    <div :class="open && 'items-start gap-4 lg:grid lg:grid-cols-[minmax(320px,5fr)_minmax(0,7fr)]'">
      <div ref="list" tabindex="-1" :class="['min-w-0 outline-none', open && 'max-lg:hidden']"><slot /></div>
      <slot v-if="open" name="pane" />
    </div>
  </div>
</template>
