<script setup lang="ts">
// Deletes one entry of a collection, once the editor has asked. It is disabled while something names the entry, as a
// role names a binding and a binding a runner.
import { Trash2 } from '@lucide/vue'
import { computed } from 'vue'
import { useHarnessEditor } from './editor'
import { Button } from '@/components/ui/button'
import type { HNode } from '@/lib/settings'

const props = defineProps<{ node: HNode }>()
const editor = useHarnessEditor()

const reason = computed(() => (props.node.users.length ? `used by ${props.node.users.join(', ')}` : ''))
</script>

<template>
  <span class="inline-flex flex-wrap items-center justify-end gap-2">
    <span v-if="reason" class="text-xs text-faint">{{ reason }}</span>
    <Button
      type="button"
      variant="destructive"
      size="sm"
      :disabled="!!reason || editor.saving"
      :title="reason || `remove ${node.path.join('.')} from harness.yaml`"
      @click="editor.remove(node)"
    >
      <Trash2 /> Delete
    </Button>
  </span>
</template>
