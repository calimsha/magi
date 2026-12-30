<script setup lang="ts">
// The archived engagements. An archive opens read-only, and it is deleted only once its slug is typed.
import { ArchiveRestore, FolderOpen, ScrollText, Trash2 } from '@lucide/vue'
import { computed } from 'vue'
import { RouterLink, useRouter } from 'vue-router'
import { Button, buttonVariants } from '@/components/ui/button'
import { say } from '@/lib/act'
import { command, get } from '@/lib/api'
import { confirmAction } from '@/lib/confirm'
import { useResource } from '@/lib/live'
import { refreshShell } from '@/lib/shell'
import { plural } from '@/lib/format'
import { pairLabel, type ArchivedRow } from '@/lib/system'

const router = useRouter()
const list = useResource(() => get<{ rows: ArchivedRow[] }>('/api/archive'))
const rows = computed(() => list.data.value?.rows ?? [])

/** The archived engagement as the registry names it: `<directory>/<slug>@<stamp>`. */
const refOf = (r: ArchivedRow) => `${r.type}/${r.name}`

async function restore(r: ArchivedRow) {
  const asked = await confirmAction(
    `Restore ${r.type}/${r.slug}`,
    `It moves back to engagements/${r.type}/${r.slug}; its next run starts fresh sessions.`,
    'Restore',
  )
  if (!asked) return
  const done = await command(null, 'restore', { name: refOf(r) })
  say(done.message, !done.ok)
  if (!done.ok) return
  await refreshShell()
  const back = done.redirect?.engagement
  if (back) await router.push(`/e/${back.type}/${back.slug}`)
  else await list.reload()
}

async function remove(r: ArchivedRow) {
  const asked = await confirmAction(
    `Delete ${r.slug} for good`,
    'This deletes the ledger, findings and deliverables and the pod with its workspace (unless a live engagement shares the pod). It cannot be undone.',
    'Delete it',
    r.slug,
  )
  if (!asked) return
  const done = await command(null, 'delete-archived', { name: refOf(r) }, r.slug)
  say(done.message, !done.ok)
  await Promise.all([list.reload(), refreshShell()])
}
</script>

<template>
  <div class="mx-auto max-w-6xl px-6 pt-6 pb-12 lg:px-10">
    <header class="mb-6">
      <h1 class="display text-xl font-semibold">Archive</h1>
      <p class="mt-1 text-sm text-muted-foreground">
        {{ plural(rows.length, 'archived engagement') }}. Open one to read it; restore it to work on it again.
      </p>
    </header>

    <div v-if="rows.length" class="divide-y divide-border rounded-lg border border-border bg-card">
      <article v-for="r in rows" :key="refOf(r)" class="flex flex-wrap items-center gap-x-4 gap-y-3 px-4 py-3.5">
        <div class="min-w-0 flex-1">
          <RouterLink :to="`/e/${r.type}/${r.name}`" class="block truncate text-base font-semibold hover:text-primary">{{
            r.slug
          }}</RouterLink>
          <div class="mt-0.5 flex flex-wrap items-center gap-x-2 text-xs text-muted-foreground">
            <span>{{ pairLabel(r) }}</span>
            <span class="text-faint">·</span>
            <span :title="r.when?.iso">Archived {{ r.when?.rel ?? 'at a time unknown' }}</span>
          </div>
          <p v-if="r.error" class="mt-1 text-xs wrap-anywhere text-bad">Its ledger does not read ({{ r.error }})</p>
        </div>
        <div class="flex flex-wrap items-center gap-1.5">
          <RouterLink :to="`/e/${r.type}/${r.name}`" :class="buttonVariants({ variant: 'outline', size: 'sm' })">
            <FolderOpen /> Open
          </RouterLink>
          <Button variant="outline" size="sm" @click="restore(r)"><ArchiveRestore /> Restore</Button>
          <RouterLink
            :to="{ path: '/audit', query: { engagement: refOf(r) } }"
            :class="buttonVariants({ variant: 'ghost', size: 'sm' })"
            title="The audit lines this archive holds"
          >
            <ScrollText /> Audit lines
          </RouterLink>
          <Button
            variant="ghost"
            size="sm"
            class="text-bad hover:bg-bad/10 hover:text-bad"
            title="Delete the archive for good"
            @click="remove(r)"
          >
            <Trash2 /> Delete…
          </Button>
        </div>
      </article>
    </div>
    <div
      v-else-if="list.data.value"
      class="flex flex-wrap items-center gap-4 rounded-lg border border-dashed border-border px-5 py-6 text-muted-foreground"
    >
      Nothing is archived.
      <RouterLink to="/" :class="buttonVariants({ variant: 'outline', size: 'sm' })">Engagements</RouterLink>
    </div>
    <p v-else-if="list.error.value" class="text-bad">{{ list.error.value }}</p>
    <p v-else class="text-sm text-muted-foreground">Reading the archive…</p>
  </div>
</template>
