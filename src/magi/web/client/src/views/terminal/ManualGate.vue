<script setup lang="ts">
// The warning before a pod's terminal or desktop while a run is live on that pod. The slot holds the button with which
// the operator acknowledges it. The warning neither holds nor stops the run.
import type { LiveRun } from '@/lib/assistant'

defineProps<{ runs: LiveRun[]; entry: 'terminal' | 'desktop' }>()
</script>

<template>
  <section class="relative overflow-hidden rounded-lg border border-warn/40 bg-card glow" aria-labelledby="manual-gate-h">
    <div class="hazard absolute inset-y-0 left-0 w-1" />
    <div class="max-w-3xl space-y-3 py-5 pr-6 pl-7 text-sm leading-relaxed">
      <h2 id="manual-gate-h" class="display text-base font-semibold text-warn">
        A run is live on
        <template v-for="(r, i) in runs" :key="r.ref"
          ><code class="font-mono normal-case">{{ r.ref }}</code
          ><template v-if="i < runs.length - 1">, </template></template
        >
      </h2>
      <p>Its coordinator and all of its workers share this one pod: every target of the engagement, not only the one you were looking at.</p>
      <p>
        What you do by hand here is not checked by MAGI. It bypasses the worker scope check, the operator gates and the rate and
        budget tracking, and it can interfere with what the workers are running. MAGI does not hold or stop the run for you: stop it
        first if you need the pod to yourself.
      </p>
      <p v-for="r in runs" :key="r.ref" class="text-xs text-muted-foreground">
        <code class="font-mono">{{ r.ref }}</code> · coordinator {{ r.status }}
        <template v-if="r.workers.length">
          · workers <code v-for="w in r.workers" :key="w" class="mr-1 font-mono">{{ w }}</code></template
        >
      </p>
      <p v-if="entry === 'desktop'">
        The desktop is served by the pod itself, outside MAGI. This warning guards only the way in from MAGI: MAGI cannot guard a
        bookmark or a typed address of the desktop.
      </p>
      <div class="flex flex-wrap items-center gap-2 pt-1"><slot /></div>
    </div>
  </section>
</template>
