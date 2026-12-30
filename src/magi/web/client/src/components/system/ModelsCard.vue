<script setup lang="ts">
// The models (bindings), each with its last full conform result, the conform job, and what is cooling down. A model
// that failed once is still used as a role's primary, until the failure repeats or is acknowledged.
import { computed } from 'vue'
import { RouterLink } from 'vue-router'
import HostAction from '@/components/system/HostAction.vue'
import { Chip } from '@/components/ui/list'
import { capital } from '@/lib/format'
import { bindingTone, useSystem, type BindingHealth } from '@/lib/system'
import { word } from '@/lib/words'

const sys = useSystem()
const m = computed(() => sys.runners.data.value)
const conform = computed(() => sys.conform.data.value)
const job = computed(() => conform.value?.job ?? null)
const running = computed(() => !!conform.value?.running)
/** Why a model's test did not pass, and what its result means. */
const why = (b: BindingHealth) => [b.why, m.value?.conform_help[b.conform]].filter(Boolean).map((s) => `${capital(s!.replace(/\.$/, ''))}.`).join(' ')
</script>

<template>
  <section id="models">
    <div class="mb-3 flex flex-wrap items-center gap-x-3 gap-y-2">
      <h2 class="text-sm font-semibold">Models</h2>
      <span class="text-xs text-faint">The last full conform run. A model that failed is skipped; a role's first model is only after a second failure in a row, or once the failure is acknowledged.</span>
      <RouterLink to="/settings/bindings" class="text-xs text-primary hover:underline">Edit in Settings</RouterLink>
      <span v-if="running" class="ml-auto text-xs text-muted-foreground">The test is running</span>
      <HostAction v-else class="ml-auto" :a="sys.a.value" slug="conform-start" @done="sys.refresh()" />
    </div>

    <div v-if="m" class="divide-y divide-border rounded-lg border border-border bg-card">
      <div
        v-for="b in m.bindings"
        :id="`b-${b.name}`"
        :key="b.name"
        class="flex flex-wrap items-center gap-x-4 gap-y-1 px-4 py-2.5 text-sm"
      >
        <RouterLink to="/settings/bindings" class="w-40 font-medium hover:text-primary" title="Edit in Settings">{{
          b.name
        }}</RouterLink>
        <span class="w-16 text-xs text-muted-foreground">{{ b.runner }}</span>
        <span class="min-w-0 flex-1 truncate font-mono text-xs text-faint">{{ b.model }}</span>
        <Chip :tone="bindingTone(b.conform)">{{ b.conform }}</Chip>
        <HostAction
          v-if="!running && (b.conform === 'failed once' || b.conform === 'failed')"
          :a="sys.a.value"
          slug="conform-ack"
          :given="{ binding: b.name }"
          :about="b.name"
          @done="sys.refresh()"
        />
        <p v-if="b.conform !== 'ok'" class="w-full text-right text-xs wrap-anywhere text-muted-foreground">{{ why(b) }}</p>
      </div>
      <p v-if="!m.bindings.length" class="px-4 py-3 text-sm text-muted-foreground">No model is configured.</p>
    </div>
    <p v-else-if="sys.runners.error.value" class="text-sm text-bad">{{ sys.runners.error.value }}</p>
    <p v-else class="text-sm text-muted-foreground">Reading the models…</p>

    <div v-if="job" class="mt-4 rounded-lg border border-border bg-card">
      <div class="flex flex-wrap items-center gap-x-3 gap-y-1 px-4 py-2.5 text-sm">
        <Chip v-if="job.running" tone="warn">running</Chip>
        <Chip v-else-if="job.error" tone="bad" :title="job.error">lost</Chip>
        <Chip v-else :tone="job.code === 0 ? 'ok' : 'bad'">exit {{ job.code }}</Chip>
        <code class="font-mono text-xs">{{ job.cmd }}</code>
        <span class="text-xs text-faint">
          in {{ job.where }} · {{ job.elapsed }}<template v-if="job.error"> · {{ job.error }}</template>
        </span>
      </div>
      <pre
        v-if="conform?.tail"
        class="max-h-64 overflow-auto border-t border-border px-4 py-3 font-mono text-xs whitespace-pre-wrap"
        >{{ conform.tail }}</pre
      >
    </div>
    <p v-else class="mt-3 text-xs text-faint">Conform runs every binding, as one full run.</p>

    <div id="provider-cooling" class="mt-8">
      <h3 class="mb-2 text-sm font-semibold">Cooling down</h3>
      <div v-if="m?.cooling.length" class="divide-y divide-border rounded-lg border border-border bg-card">
        <div
          v-for="c in m.cooling"
          :key="c.key"
          class="flex flex-wrap items-center gap-x-4 gap-y-1 px-4 py-2.5 text-sm"
        >
          <span class="min-w-40 font-medium" :title="c.model ? 'one model of the provider' : 'the whole provider'">{{ c.key }}</span>
          <Chip :tone="c.cause === 'billing' ? 'bad' : 'warn'">{{ word('cool-cause', c.cause) }}</Chip>
          <span class="text-xs text-muted-foreground">until {{ c.until }}</span>
          <span class="text-xs text-muted-foreground">{{ c.bindings.join(', ') }}</span>
          <HostAction class="ml-auto" :a="sys.a.value" slug="runtime-end-cooldown" :given="{ what: c.key }" :about="c.key" @done="sys.refresh()"
            >End the pause</HostAction
          >
          <span v-if="c.note" class="w-full text-xs text-faint">{{ c.note }}</span>
        </div>
      </div>
      <p v-else-if="m" class="text-sm text-muted-foreground">Nothing is cooling down.</p>
      <p class="mt-2 text-xs text-faint">
        The models of a cooling provider are skipped; a model that cools alone leaves the provider's others in use.
      </p>
    </div>
  </section>
</template>
