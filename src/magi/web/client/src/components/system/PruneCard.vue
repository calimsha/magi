<script setup lang="ts">
// What the runners hold that no live engagement can resume, and the prune that deletes it. A live run refuses the
// prune, which has no forced form.
import { computed } from 'vue'
import HostAction from '@/components/system/HostAction.vue'
import { Chip } from '@/components/ui/list'
import { plural } from '@/lib/format'
import { fmtBytes, statusTone, useSystem } from '@/lib/system'

const sys = useSystem()
const m = computed(() => sys.prune.data.value)
const entries = computed(() => (m.value?.total.count === 1 ? 'entry' : 'entries'))
</script>

<template>
  <section id="prune">
    <h2 class="mb-2 text-sm font-semibold">Session cleanup</h2>
    <div class="space-y-3 rounded-lg border border-border bg-card p-4">
      <p class="text-xs text-faint">Transcripts, session stores and per-worker dirs no live engagement can resume.</p>
      <template v-if="m">
        <p v-if="m.skipped.length" class="text-xs text-muted-foreground">
          Skipped: {{ m.skipped.join(', ') }}. A ledger below this MAGI's floor is not read, so no orphan is deleted while
          it is there: it may be its own. Archive it by hand.
        </p>
        <ul v-if="m.rows.length" class="space-y-2.5">
          <li v-for="r in m.rows" :key="r.runner" class="text-sm">
            <div class="flex items-center gap-2">
              <span class="font-medium">{{ r.runner }}</span>
              <Chip v-if="r.status" :tone="statusTone(r.status)">{{ r.status }}</Chip>
            </div>
            <p v-if="r.error" class="text-xs text-muted-foreground">Unreachable: {{ r.error }}</p>
            <p v-else class="text-xs text-muted-foreground">
              Kept for live engagements: {{ plural(r.kept_sessions ?? 0, 'session') }} and
              {{ plural(r.kept_workers ?? 0, 'worker dir') }}. Prunable: {{ r.archived?.count ?? 0 }} of archived
              engagements ({{ fmtBytes(r.archived?.bytes ?? 0) }}), {{ plural(r.orphan?.count ?? 0, 'orphan') }} ({{
                fmtBytes(r.orphan?.bytes ?? 0)
              }}).
            </p>
          </li>
        </ul>
        <p v-else class="text-sm text-muted-foreground">No runner is configured.</p>
        <div class="flex flex-wrap items-center gap-3">
          <span class="text-sm">
            <b>{{ m.total.count }}</b> prunable {{ entries }} · <b>{{ fmtBytes(m.total.bytes) }}</b> on
            {{ plural(m.total.runners, 'runner') }}
          </span>
          <HostAction v-if="m.total.count" class="ml-auto" :a="sys.a.value" slug="runtime-prune" @done="sys.refresh()" />
        </div>
        <p class="text-xs text-faint">
          This preview is the plan that is applied; an unreachable runner is reported and the rest proceed. An archived
          engagement whose sessions are gone starts fresh ones when it is restored.
        </p>
      </template>
      <p v-else-if="sys.prune.error.value" class="text-sm text-bad">{{ sys.prune.error.value }}</p>
      <p v-else class="text-sm text-muted-foreground">Reading the plan…</p>
    </div>
  </section>
</template>
