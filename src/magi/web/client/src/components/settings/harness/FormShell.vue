<script setup lang="ts">
// What every form section of the page shares: the refusal of a write, the notice that the file changed on disk, and the
// one Save of the section.
import { computed, nextTick, ref, watch } from 'vue'
import { useHarnessEditor } from './editor'
import SaveBar from '@/components/settings/SaveBar.vue'

const editor = useHarnessEditor()

const banner = ref<HTMLElement | null>(null)
const headline = computed(() => {
  const r = editor.refusal
  if (!r) return ''
  const n = r.lines.length
  return `${r.what}: ${n} ${n === 1 ? 'problem' : 'problems'}${r.what === 'Not saved' ? '; your edits are kept' : ''}`
})

// a refusal can be far above what the operator is looking at: bring its banner into view
watch(
  () => editor.refusal,
  async (r) => {
    if (!r) return
    await nextTick()
    banner.value?.scrollIntoView({ block: 'nearest', behavior: 'smooth' })
  },
)
</script>

<template>
  <div class="space-y-6">
    <div v-if="editor.refusal" ref="banner" role="alert" class="rounded-md border border-bad/45 px-4 py-3 text-sm text-bad">
      <p class="font-medium">{{ headline }}</p>
      <ul class="mt-1 list-disc space-y-0.5 pl-5">
        <li v-for="p in editor.refusal.lines" :key="p" class="font-mono text-xs break-words">{{ p }}</li>
      </ul>
    </div>
    <p v-if="editor.notice" role="status" class="rounded-md border border-warn/45 px-4 py-3 text-sm text-warn">
      {{ editor.notice }}
    </p>

    <slot />

    <p class="text-xs text-muted-foreground">A running coordinator reads the file again at its next pass; a session keeps what it started with.</p>

    <SaveBar :count="editor.count" :busy="editor.saving" @save="editor.save()" @discard="editor.discard()" />
  </div>
</template>
