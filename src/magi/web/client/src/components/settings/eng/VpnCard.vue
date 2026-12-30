<script setup lang="ts">
// The pod's VPN config and auth file, which only an upload sets. A change takes effect when the pod is next created.
import { RotateCcw, Upload } from '@lucide/vue'
import { computed, ref, shallowRef } from 'vue'
import { Button } from '@/components/ui/button'
import { act, say } from '@/lib/act'
import { useEngagement } from '@/lib/engagement'
import { uploadVpn, type PodStatus, type Row } from '@/lib/settings'
import type { Availability } from '@/lib/types'
import { word } from '@/lib/words'
import { whyNot } from './helpers'

const props = defineProps<{
  rows: Row[]
  a: Record<string, Availability>
  pod: PodStatus | null
  follows: boolean
  podA: Record<string, Availability> | null
  removing: boolean
}>()
const emit = defineEmits<{ changed: []; remove: [] }>() // `remove`: the parent removes the pod
const { eng } = useEngagement()

const config = shallowRef<File | null>(null)
const auth = shallowRef<File | null>(null)
const fileKey = ref(0)
const uploading = ref(false)
const whyUpload = computed(() => whyNot(props.a, 'pod-vpn'))
const whyRemove = computed(() => whyNot(props.podA ?? props.a, 'pod-remove'))
const first = (e: Event) => (e.target as HTMLInputElement).files?.[0] ?? null

async function upload() {
  if (!config.value && !auth.value) {
    say('Choose a VPN config or an auth file first.', true)
    return
  }
  uploading.value = true
  try {
    const r = await uploadVpn(eng, config.value, auth.value)
    if (!r.ok) return
    config.value = null
    auth.value = null
    fileKey.value++
    emit('changed')
  } finally {
    uploading.value = false
  }
}

async function reset(row: Row) {
  if ((await act(eng, 'reset', { key: row.key }, { a: props.a.reset }))?.ok) emit('changed')
}
</script>

<template>
  <section class="rounded-lg border border-border bg-card p-4">
    <h2 class="mb-2 text-sm font-semibold">VPN</h2>
    <ul class="divide-y divide-border rounded-md border border-border">
      <li v-for="r in rows" :key="r.key" class="flex flex-wrap items-center gap-x-3 gap-y-1 px-3 py-2">
        <span class="w-24 shrink-0 text-sm text-muted-foreground" :title="r.key">{{ r.control.label }}</span>
        <code v-if="r.value" class="min-w-0 flex-1 font-mono text-sm break-all">{{ r.value }}</code>
        <span v-else class="min-w-0 flex-1 text-sm text-faint">none</span>
        <span class="text-xs text-muted-foreground">{{ word('setting-origin', r.origin) }}</span>
        <Button v-if="r.set" variant="ghost" size="xs" @click="reset(r)"><RotateCcw /> Take away</Button>
      </li>
    </ul>

    <form class="mt-4 grid gap-3 md:grid-cols-2" @submit.prevent="upload">
      <label class="grid gap-1.5 text-sm text-muted-foreground">
        Replace config (.ovpn / .conf)
        <input
          :key="`config:${fileKey}`"
          type="file"
          accept=".ovpn,.conf"
          class="text-sm text-foreground file:mr-3 file:rounded-md file:border-0 file:bg-muted file:px-3 file:py-1.5 file:text-sm file:text-foreground hover:file:bg-muted/70"
          @change="config = first($event)"
        />
      </label>
      <label class="grid gap-1.5 text-sm text-muted-foreground">
        Auth file (optional)
        <input
          :key="`auth:${fileKey}`"
          type="file"
          class="text-sm text-foreground file:mr-3 file:rounded-md file:border-0 file:bg-muted file:px-3 file:py-1.5 file:text-sm file:text-foreground hover:file:bg-muted/70"
          @change="auth = first($event)"
        />
      </label>
      <div class="flex flex-wrap items-center gap-3 md:col-span-2">
        <Button type="submit" size="sm" :disabled="!!whyUpload || uploading || (!config && !auth)">
          <Upload /> {{ uploading ? 'Uploading…' : 'Upload' }}
        </Button>
        <span v-if="whyUpload" class="text-xs text-muted-foreground">{{ whyUpload }}</span>
      </div>
    </form>

    <p v-if="pod" class="mt-4 text-sm text-muted-foreground">
      <template v-if="follows">
        The pod's gateway carries the VPN: it changes over to another file within seconds, and to one uploaded under the same name once
        its tunnel ends.
      </template>
      <template v-else-if="pod.status === 'absent'">A VPN change applies at the next Pod up.</template>
      <template v-else>
        A VPN change applies when the pod is created. Remove &amp; recreate it:
        <Button
          variant="outline"
          size="xs"
          class="mx-1 align-middle text-bad"
          :disabled="!!whyRemove || removing"
          :title="whyRemove || undefined"
          @click="emit('remove')"
        >
          Remove pod
        </Button>
        then Pod up in the card above.
        <span v-if="whyRemove" class="text-xs">({{ whyRemove }})</span>
      </template>
    </p>
  </section>
</template>
