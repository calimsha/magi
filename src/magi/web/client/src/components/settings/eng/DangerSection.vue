<script setup lang="ts">
// Archives or deletes the engagement, which the registry refuses while a run is live. Deleting asks for the slug typed.
import { Archive, Trash2 } from '@lucide/vue'
import { computed, ref } from 'vue'
import ArchiveDialog from '@/components/magi/ArchiveDialog.vue'
import { Button } from '@/components/ui/button'
import { act } from '@/lib/act'
import { useEngagement } from '@/lib/engagement'
import type { EngSettings } from '@/lib/settings'
import { whyNot } from './helpers'

const props = defineProps<{ model: EngSettings }>()
const emit = defineEmits<{ gone: [] }>() // the engagement is archived or deleted
const { eng } = useEngagement()

const name = `${eng.type}/${eng.slug}`
const open = ref(false)
const deleteRefused = ref('')
const removePod = ref(true)

const deleteWord = computed(() => props.model.a.delete?.typed ?? eng.slug)
const whyArchive = computed(() => whyNot(props.model.a, 'archive'))
const whyDelete = computed(() => whyNot(props.model.a, 'delete'))

async function remove() {
  deleteRefused.value = ''
  const r = await act(
    eng,
    'delete',
    { remove_pod: removePod.value },
    {
      a: props.model.a.delete,
      typed: deleteWord.value,
      confirm: `Delete ${name} for good: its ledger, findings and deliverables.`,
    },
  )
  if (!r) return
  if (r.ok) emit('gone')
  else deleteRefused.value = r.message
}
</script>

<template>
  <div class="space-y-6">
    <p class="text-sm leading-relaxed text-muted-foreground">
      Both are refused while a coordinator is live. Archive moves it under
      <code class="font-mono text-code">engagements/_archive</code> (Restore brings it back), optionally purging the pod,
      evidence/, transcripts/ and run logs. Delete removes the engagement directory (ledger, findings, deliverables) and, when
      ticked, the pod and workspace first; a pod that cannot be removed stops the delete.
    </p>

    <section class="rounded-lg border border-border bg-card p-4">
      <h2 class="display mb-2 text-sm font-semibold text-muted-foreground">Archive</h2>
      <p class="text-sm text-muted-foreground">
        Moves {{ name }} under <code class="font-mono text-code">engagements/_archive/</code> and prunes its runner sessions.
      </p>
      <div class="mt-3 flex flex-wrap items-center gap-3">
        <Button variant="outline" :disabled="!!whyArchive" :title="whyArchive || model.a.archive?.summary" @click="open = true">
          <Archive /> Archive…
        </Button>
        <span v-if="whyArchive" class="text-xs text-muted-foreground">{{ whyArchive }}</span>
      </div>
    </section>

    <section class="rounded-lg border border-bad/40 bg-bad/5 p-4">
      <h2 class="display mb-2 text-sm font-semibold text-bad">Delete</h2>
      <p class="text-sm text-muted-foreground">
        Removes the engagement directory: its ledger, findings and deliverables, for good. Asks you to type
        <code class="font-mono text-code">{{ deleteWord }}</code> first.
      </p>
      <label class="mt-3 flex items-center gap-2 text-sm">
        <input v-model="removePod" type="checkbox" class="size-4 accent-primary" />
        also remove the pod and its workspace
      </label>
      <div class="mt-3 flex flex-wrap items-center gap-3">
        <Button variant="destructive" :disabled="!!whyDelete" :title="whyDelete || model.a.delete?.summary" @click="remove">
          <Trash2 /> Delete
        </Button>
        <span v-if="whyDelete" class="text-xs text-muted-foreground">{{ whyDelete }}</span>
      </div>
      <p v-if="deleteRefused" role="alert" class="mt-2 text-sm text-bad">{{ deleteRefused }}</p>
    </section>

    <ArchiveDialog v-model:open="open" :eng="eng" :a="model.a.archive" @gone="emit('gone')" />
  </div>
</template>
