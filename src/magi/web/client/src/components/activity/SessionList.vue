<script setup lang="ts">
// The latest worker sessions, the newest first. `rows` holds them oldest first.
import { computed } from 'vue'
import { Chip } from '@/components/ui/list'
import { type SessionRow } from '@/lib/activity'
import { num } from '@/lib/format'

const props = defineProps<{ rows: SessionRow[] }>()
const newest = computed(() => [...props.rows].reverse())

function tone(s: SessionRow) {
  if (s.label[1]) return 'warn'
  if (s.status === 'working') return 'ok'
  if (s.status === 'failed') return 'bad'
  return s.status === 'retired' ? 'warn' : 'muted'
}
const filled = (s: SessionRow) =>
  s.context_used && s.context_size ? Math.min(100, Math.round((100 * s.context_used) / s.context_size)) : 0
const turns = (s: SessionRow) => (s.turns ? `${s.turns} ${s.turns === 1 ? 'turn' : 'turns'}` : 'no turns')
/** Why a harness limit or a refusal ended the session, as one line. */
const why = (s: SessionRow) => [s.limiter ? `limiter: ${s.limiter}` : '', s.note ?? ''].filter(Boolean).join(' · ')
</script>

<template>
  <p v-if="!rows.length" class="text-sm text-muted-foreground">No sessions yet.</p>
  <ul v-else class="divide-y divide-border rounded-lg border border-border bg-card">
    <li v-for="s in newest" :key="s.worker_id" class="space-y-1.5 px-3 py-2.5">
      <div class="flex items-center gap-2">
        <span class="truncate font-mono text-[13px]" :title="s.worker_id">{{ s.worker_id }}</span>
        <Chip class="ml-auto" :tone="tone(s)" :title="s.label[1] ? 'no live coordinator' : ''">{{ s.label[1] ? `${s.status} · stale` : s.label[0] }}</Chip>
      </div>
      <div class="text-xs text-muted-foreground">
        {{ s.role }} · {{ s.binding }}<template v-if="s.scope_item"> · {{ s.scope_item }}</template>
      </div>
      <div class="flex items-center gap-3 text-xs text-muted-foreground">
        <div class="flex-1" :title="s.context_used ? `context ${num(s.context_used)} of ${num(s.context_size)}` : 'no context figure'">
          <div class="mb-1">
            context {{ num(s.context_used) }}<template v-if="s.context_size"> of {{ num(s.context_size) }}</template>
          </div>
          <div class="h-1 overflow-hidden rounded-full bg-muted">
            <div class="h-full bg-primary/70" :style="{ width: `${filled(s)}%` }" />
          </div>
        </div>
        <span class="shrink-0">{{ turns(s) }}</span>
      </div>
      <p v-if="why(s)" class="line-clamp-2 text-xs break-words text-muted-foreground" :title="why(s)">{{ why(s) }}</p>
    </li>
  </ul>
</template>
