<script setup lang="ts">
// A command as a button with what it does beside it, or why it does not apply now. The slot holds a field it takes.
import { Button } from '@/components/ui/button'

withDefaults(defineProps<{ label: string; says: string; disabled?: boolean; variant?: 'default' | 'outline' | 'destructive' }>(), { variant: 'outline' })
defineEmits<{ press: [] }>()
</script>

<template>
  <div class="flex flex-wrap items-center gap-x-3 gap-y-1.5 text-[13px] text-muted-foreground">
    <Button type="button" size="sm" :variant="variant" class="max-sm:h-10" :disabled="disabled" @click="$emit('press')">{{ label }}</Button>
    <slot />
    <span class="min-w-0 flex-1 basis-52">{{ says }}</span>
  </div>
</template>
