<script setup lang="ts">
// The services of the compose project as the host agent lists them, and the registry's commands on them. A command acts
// on every service when none is picked.
import { computed } from 'vue'
import HostAction from '@/components/system/HostAction.vue'
import { Chip } from '@/components/ui/list'
import { plural } from '@/lib/format'
import { statusTone, useSystem } from '@/lib/system'

const sys = useSystem()
const m = computed(() => sys.compose.data.value)
// a forced form (`<name>!`) stands behind its plain one
const commands = computed(() =>
  Object.values(sys.a.value ?? {})
    .filter((c) => !c.slug.endsWith('!') && c.args.some((x) => x.of.includes('service')))
    .map((c) => c.slug),
)
</script>

<template>
  <section id="stack">
    <div class="mb-3 flex flex-wrap items-center gap-x-3 gap-y-2">
      <h2 class="text-sm font-semibold">Stack</h2>
      <span v-if="m" class="text-xs text-faint">
        {{ plural(m.services.length, 'service') }} in the compose project <code class="text-code">magi</code>
      </span>
      <div class="ml-auto flex flex-wrap items-center gap-2">
        <HostAction v-for="slug in commands" :key="slug" :a="sys.a.value" :slug="slug" @done="sys.refresh()" />
      </div>
    </div>

    <p v-if="m?.error" class="mb-3 rounded-md border border-bad/45 px-3 py-2 text-sm text-bad">
      The services cannot be listed: {{ m.error }}
    </p>

    <div v-if="m" class="divide-y divide-border rounded-lg border border-border bg-card">
      <div
        v-for="s in m.services"
        :key="s.service"
        class="flex flex-wrap items-center gap-x-4 gap-y-1 px-4 py-2.5 text-sm"
      >
        <span class="w-40 font-medium">{{ s.service }}</span>
        <code class="font-mono text-xs text-faint">{{ s.name }}</code>
        <Chip :tone="statusTone(s.status)">{{ s.status }}</Chip>
        <span class="min-w-0 flex-1 truncate text-xs text-faint">{{ s.image }}</span>
      </div>
      <p v-if="!m.services.length" class="px-4 py-3 text-sm text-muted-foreground">No compose service found.</p>
    </div>
    <p v-else-if="sys.compose.error.value" class="text-sm text-bad">{{ sys.compose.error.value }}</p>
    <p v-else class="text-sm text-muted-foreground">Reading the stack…</p>

    <p class="mt-3 text-xs text-faint">
      Building and downloading only touch images: applying the changes puts them to use. harness.yaml, content and
      engagements are bind-mounted, so changing them needs no rebuild.
    </p>
  </section>
</template>
