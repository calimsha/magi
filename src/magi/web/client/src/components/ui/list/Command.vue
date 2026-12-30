<script setup lang="ts">
// A command as a button with what it does beside it, or why it does not apply now. The slot holds a field it takes.
import { useId } from 'vue'
import { Button } from '@/components/ui/button'

/** `plain`: its label says what it does. `says` is then the button's title, its tooltip and its description to a screen
 * reader, and the button stands in the row of its parent. */
withDefaults(defineProps<{ label: string; says: string; plain?: boolean; disabled?: boolean; variant?: 'default' | 'outline' | 'destructive' | 'ghost' }>(), {
  variant: 'outline',
})
defineEmits<{ press: [] }>()
const id = useId()
</script>

<template>
  <div :class="plain ? 'contents' : 'flex flex-wrap items-center gap-x-3 gap-y-1.5 text-[13px] text-muted-foreground'">
    <Button
      type="button"
      size="sm"
      :variant="variant"
      class="h-auto min-h-7 max-w-full py-0.5 text-left wrap-anywhere whitespace-normal max-sm:min-h-10"
      :disabled="disabled"
      :title="plain ? says : undefined"
      :aria-describedby="plain ? undefined : id"
      @click="$emit('press')"
      >{{ label }}</Button
    >
    <slot />
    <span v-if="!plain" :id="id" class="min-w-0 flex-1 basis-52">{{ says }}</span>
  </div>
</template>
