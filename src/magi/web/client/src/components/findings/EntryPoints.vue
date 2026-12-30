<script setup lang="ts">
// The entry points of a finding or of one of its instances: the pages or routes it was found at.
import { Chip } from '@/components/ui/list'
import { proofWord, sevOf, type EntryPoint } from '@/lib/findings'
import { word } from '@/lib/words'

defineProps<{ entries: EntryPoint[] }>()
</script>

<template>
  <div v-for="e in entries" :key="e.id" class="flex flex-wrap items-center gap-x-3 gap-y-1 px-3 py-2">
    <code class="font-mono text-xs text-muted-foreground">{{ e.id }}</code>
    <Chip :tone="sevOf(e.severity)">{{ word('severity', sevOf(e.severity)) }}</Chip>
    <span class="min-w-0 flex-1 break-all">{{ e.path || e.draft || '-' }}</span>
    <span v-if="e.proof_state === 'checked'" class="text-xs text-ok">{{ proofWord(e.proof_state) }}<template v-if="e.proof_grade">: {{ word('grade', e.proof_grade) }}</template></span>
    <span class="text-xs text-muted-foreground">{{ word('instance', e.status) }}</span>
  </div>
</template>
