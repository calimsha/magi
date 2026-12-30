<script setup lang="ts">
// The credentials the operator provided for the run, each with its path in the pod. The secret itself is never sent to
// the page.
import { X } from '@lucide/vue'
import { computed, ref } from 'vue'
import Action from '@/components/action/Action.vue'
import { Button } from '@/components/ui/button'
import { Chip } from '@/components/ui/list'
import { act } from '@/lib/act'
import { useEngagement } from '@/lib/engagement'
import type { EngSettings, ProvidedCred } from '@/lib/settings'
import { word } from '@/lib/words'
import { whyNot } from './helpers'

const props = defineProps<{ model: EngSettings }>()
const emit = defineEmits<{ changed: [] }>()
const { eng } = useEngagement()

const refused = ref('')
const whyAdd = computed(() => whyNot(props.model.a, 'cred-add'))
const whyRemove = computed(() => whyNot(props.model.a, 'cred-remove'))

async function remove(c: ProvidedCred) {
  refused.value = ''
  const r = await act(
    eng,
    'cred-remove',
    { label: c.label, type: c.type },
    {
      a: props.model.a['cred-remove'],
      confirm: `Remove the provided credential ${c.label} (${c.type}) and delete its secret file?`,
    },
  )
  if (!r) return
  if (r.ok) emit('changed')
  else refused.value = r.message
}
</script>

<template>
  <section class="rounded-lg border border-border bg-card p-4">
    <h2 class="mb-2 flex items-center gap-2 text-sm font-semibold">
      Provided credentials
      <span class="rounded-full bg-muted px-1.5 text-xs font-normal text-foreground">{{ model.provided.length }}</span>
    </h2>
    <ul v-if="model.provided.length" class="divide-y divide-border rounded-md border border-border">
      <li v-for="c in model.provided" :key="`${c.type}:${c.label}`" class="flex items-start gap-3 px-3 py-2">
        <div class="min-w-0 flex-1">
          <div class="flex flex-wrap items-center gap-x-2 gap-y-1">
            <span class="text-sm font-medium">{{ c.label }}</span>
            <Chip>{{ c.type }}</Chip>
            <code class="font-mono text-xs break-all text-faint" title="Where the pod holds it">{{ c.ref }}</code>
          </div>
          <p class="mt-0.5 text-xs text-muted-foreground">
            {{ c.role ? `Role: ${c.role} · ` : '' }}{{ c.sharing ? `Shared: ${word('sharing', c.sharing)} · ` : '' }}{{ c.use ? `Use: ${c.use} · ` : '' }}Targets:
            {{ c.targets.length ? c.targets.join(', ') : 'everywhere in scope' }}
          </p>
        </div>
        <Button
          variant="ghost"
          size="icon-xs"
          :disabled="!!whyRemove"
          :title="`Remove ${c.label} (${c.type}) and its secret file`"
          :aria-label="`Remove ${c.label} (${c.type}) and its secret file`"
          @click="remove(c)"
        >
          <X />
        </Button>
      </li>
    </ul>
    <p v-else class="text-sm text-muted-foreground">None.</p>
    <p v-if="whyRemove && model.provided.length" class="mt-2 text-xs text-muted-foreground">Removing is unavailable: {{ whyRemove }}</p>

    <div class="mt-3 flex flex-wrap items-center gap-3">
      <Action v-if="model.a['cred-add']?.available" :action="model.a['cred-add']" :given="{}" @done="emit('changed')" />
      <span v-else class="text-xs text-muted-foreground">Adding is unavailable: {{ whyAdd }}</span>
      <span class="text-xs text-muted-foreground"
        >Its secret is kept in <code class="font-mono text-code">creds/</code> and copied into the pod for the run. A secret of several lines and how one is presented:
        <code class="font-mono text-code">roe.provided_credentials</code> in engagement.yaml.</span
      >
    </div>
    <p v-if="refused" role="alert" class="mt-2 text-sm text-bad">{{ refused }}</p>
  </section>
</template>
