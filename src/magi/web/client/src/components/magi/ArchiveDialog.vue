<script setup lang="ts">
// The dialog that archives an engagement. It is itself the confirmation, so a plain archive sends `yes`. One that
// purges the evidence asks for the slug typed.
import { computed, ref, watch } from 'vue'
import { Button } from '@/components/ui/button'
import { Dialog, DialogContent, DialogDescription, DialogFooter, DialogHeader, DialogTitle } from '@/components/ui/dialog'
import { FIELD } from '@/components/ui/list'
import { say } from '@/lib/act'
import { command, type EngRef } from '@/lib/api'
import type { Availability } from '@/lib/types'

const props = defineProps<{ eng: EngRef; a?: Availability }>()
const open = defineModel<boolean>('open', { required: true })
const emit = defineEmits<{ gone: [] }>() // the engagement has moved

const name = computed(() => `${props.eng.type}/${props.eng.slug}`)
const word = computed(() => props.a?.typed ?? props.eng.slug)
const typed = ref('')
const busy = ref(false)
const refused = ref('')
watch(open, (o) => {
  if (o) {
    typed.value = ''
    refused.value = props.a && !props.a.available ? props.a.reason : ''
  }
})

async function archive(purge: boolean) {
  if (busy.value) return
  busy.value = true
  refused.value = ''
  try {
    const r = purge
      ? await command(props.eng, 'archive', { purge_evidence: true }, word.value)
      : await command(props.eng, 'archive', {}, 'yes')
    say(r.message, !r.ok || !!r.incomplete)
    if (!r.ok) {
      refused.value = r.message
      return
    }
    open.value = false
    emit('gone')
  } finally {
    busy.value = false
  }
}
</script>

<template>
  <Dialog v-model:open="open">
    <DialogContent class="sm:max-w-lg">
      <DialogHeader>
        <DialogTitle class="display">Archive {{ eng.slug }}</DialogTitle>
        <DialogDescription>
          {{ name }} moves under <code class="font-mono text-code">engagements/_archive/</code> and its runner sessions are
          pruned. Restore brings it back; its next run starts fresh sessions.
        </DialogDescription>
      </DialogHeader>

      <details class="rounded-md border border-bad/30 bg-bad/5 px-3 py-2">
        <summary class="cursor-pointer text-sm text-bad">Archive and purge evidence…</summary>
        <div class="mt-3 grid gap-3">
          <p class="text-xs text-muted-foreground">
            Also removes the pod and workspace (through the host agent) and permanently deletes evidence/, attachments/,
            artifacts/ (the bulk tool output kept whole), transcripts/, threads/ and the worker-output logs (coordinator.log,
            coordinator.out, planner.out, chat.jsonl). Ledger, findings and deliverables stay.
          </p>
          <input
            v-model="typed"
            type="text"
            autocomplete="off"
            spellcheck="false"
            :aria-label="`Type the slug ${word} to purge evidence`"
            :placeholder="`type ${word} to purge`"
            :class="[FIELD, 'font-mono']"
          />
          <div>
            <Button variant="destructive" size="sm" :disabled="busy || typed.trim() !== word" @click="archive(true)">
              Archive and purge evidence
            </Button>
          </div>
        </div>
      </details>

      <p v-if="refused" role="alert" class="text-sm text-bad">{{ refused }}</p>
      <DialogFooter>
        <Button variant="outline" :disabled="busy" @click="open = false">Cancel</Button>
        <Button variant="destructive" :disabled="busy" @click="archive(false)">Archive</Button>
      </DialogFooter>
    </DialogContent>
  </Dialog>
</template>
