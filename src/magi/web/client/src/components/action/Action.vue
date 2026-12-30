<script setup lang="ts">
// An action as a button of a list or the header, whose form opens as a sheet over the page. The slot is its text.
import { ref } from 'vue'
import { Button } from '@/components/ui/button'
import { Dialog, DialogContent, DialogDescription, DialogHeader, DialogTitle } from '@/components/ui/dialog'
import { consequence, type Given } from '@/lib/actions'
import type { CommandResult } from '@/lib/api'
import type { Availability } from '@/lib/types'
import ActionForm from './ActionForm.vue'

defineOptions({ inheritAttrs: false })
/** `about`: the thing it acts on, where a list has several. */
defineProps<{ action: Availability; given: Given; about?: string }>()
const emit = defineEmits<{ done: [r: CommandResult] }>()
const open = ref(false)
function done(r: CommandResult) {
  open.value = false
  emit('done', r)
}
</script>

<template>
  <Button type="button" size="sm" variant="outline" v-bind="$attrs" @click="open = true"
    ><slot>{{ action.label }}</slot></Button
  >
  <Dialog v-model:open="open">
    <DialogContent class="max-h-[90vh] overflow-y-auto sm:max-w-lg">
      <DialogHeader>
        <DialogTitle class="wrap-anywhere"><slot>{{ action.label }}</slot><template v-if="about">: {{ about }}</template></DialogTitle>
        <DialogDescription>{{ action.summary }} {{ consequence(action) }}</DialogDescription>
      </DialogHeader>
      <ActionForm :action="action" :given="given" @done="done" @close="open = false"
        ><slot>{{ action.label }}</slot></ActionForm
      >
    </DialogContent>
  </Dialog>
</template>
