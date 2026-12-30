<script setup lang="ts">
// The way into the pod's desktop, which the pod serves itself. MAGI does not proxy it, so only this page can warn of a
// live run, and a bookmark of the desktop skips the warning. Without a live run the browser goes on at once, except to
// a `vnc://` address, since browsers refuse a redirect to one.
import { ExternalLink } from '@lucide/vue'
import { computed, onMounted, ref } from 'vue'
import { RouterLink } from 'vue-router'
import { Button } from '@/components/ui/button'
import { engPath, get } from '@/lib/api'
import { reason, type DesktopEntry } from '@/lib/assistant'
import { useEngagement } from '@/lib/engagement'
import ManualGate from './ManualGate.vue'

const { eng } = useEngagement()
const entry = ref<DesktopEntry | null>(null)
const error = ref<string | null>(null)

// an address of any other scheme is never linked
const link = computed(() => (entry.value && /^(https?|vnc):\/\//i.test(entry.value.url) ? entry.value.url : null))

onMounted(async () => {
  try {
    const found = await get<DesktopEntry>(`${engPath(eng)}/desktop`)
    entry.value = found
    if (found.redirect && /^https?:\/\//i.test(found.url)) location.replace(found.url)
  } catch (e) {
    error.value = reason(e)
  }
})
</script>

<template>
  <div class="mx-auto max-w-7xl px-6 py-8 lg:px-10">
    <div class="mb-4 flex flex-wrap items-baseline gap-x-3">
      <h2 class="display text-sm font-semibold text-muted-foreground">Desktop</h2>
      <code v-if="entry" class="font-mono text-sm text-foreground/90">{{ entry.pod }}</code>
    </div>

    <p v-if="error" class="text-sm text-bad">{{ error }}</p>
    <p v-else-if="!entry" class="text-sm text-muted-foreground">Loading…</p>
    <ManualGate v-else-if="entry.runs.length" entry="desktop" :runs="entry.runs">
      <Button v-if="link" as-child
        ><a :href="link" rel="noopener noreferrer">I understand — open the desktop <ExternalLink /></a
      ></Button>
      <Button variant="outline" as-child><RouterLink :to="`/e/${eng.type}/${eng.slug}`">Back to the engagement</RouterLink></Button>
    </ManualGate>
    <section v-else class="max-w-3xl space-y-3 text-sm leading-relaxed">
      <p class="text-muted-foreground">
        <template v-if="entry.redirect">Opening the desktop…</template>
        <template v-else>No run is live on this engagement. The desktop is served by the pod itself, outside MAGI.</template>
      </p>
      <Button v-if="link" as-child
        ><a :href="link" rel="noopener noreferrer">Open the desktop <ExternalLink /></a
      ></Button>
      <p v-else class="text-bad">The pod publishes an address this page will not open: {{ entry.url }}</p>
    </section>
  </div>
</template>
