<script setup lang="ts">
// A whole file as text. The parent saves it and then passes the saved text back as `modelValue`. A refused save keeps
// the draft.
import { computed, ref, watch } from 'vue'
import { Button } from '@/components/ui/button'

const props = defineProps<{ modelValue: string; label: string; busy?: boolean; problems?: string[]; rows?: number }>()
const emit = defineEmits<{ save: [text: string] }>()

const draft = ref(props.modelValue)
watch(
  () => props.modelValue,
  (v) => (draft.value = v),
)
const dirty = computed(() => draft.value !== props.modelValue)
</script>

<template>
  <div class="space-y-3">
    <div v-if="problems?.length" role="alert" class="rounded-md border border-bad/45 px-3 py-2 text-sm text-bad">
      <p class="font-medium">Not saved: {{ problems.length }} {{ problems.length === 1 ? 'problem' : 'problems' }}</p>
      <ul class="mt-1 list-disc space-y-0.5 pl-5">
        <li v-for="p in problems" :key="p" class="font-mono text-xs break-words">{{ p }}</li>
      </ul>
    </div>
    <textarea
      v-model="draft"
      :aria-label="label"
      :rows="rows ?? 26"
      spellcheck="false"
      class="w-full resize-y rounded-md border border-input bg-background/60 p-3 font-mono text-[13px] leading-relaxed focus:border-ring focus:outline-none"
    />
    <div class="flex items-center gap-2">
      <Button :disabled="busy || !dirty" @click="emit('save', draft)">{{ busy ? 'Saving…' : 'Save' }}</Button>
      <Button variant="ghost" :disabled="busy || !dirty" @click="draft = props.modelValue">Discard</Button>
    </div>
  </div>
</template>
