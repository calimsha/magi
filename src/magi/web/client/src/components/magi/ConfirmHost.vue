<script setup lang="ts">
import { computed, ref, watch } from 'vue'
import { Button } from '@/components/ui/button'
import { Dialog, DialogContent, DialogDescription, DialogFooter, DialogHeader, DialogTitle } from '@/components/ui/dialog'
import { FIELD } from '@/components/ui/list'
import { pending, settle } from '@/lib/confirm'

const typed = ref('')
watch(
  () => pending.ask,
  () => (typed.value = ''),
)
const ready = computed(() => !pending.ask?.typed || typed.value.trim() === pending.ask.typed)
</script>

<template>
  <Dialog :open="!!pending.ask" @update:open="(o: boolean) => !o && settle(false)">
    <DialogContent v-if="pending.ask" class="border-primary/40">
      <DialogHeader>
        <DialogTitle class="display text-primary">{{ pending.ask.title }}</DialogTitle>
        <DialogDescription class="text-foreground/80">{{ pending.ask.body }}</DialogDescription>
      </DialogHeader>
      <label v-if="pending.ask.typed" class="grid gap-1.5 text-sm text-muted-foreground">
        Type <code class="font-mono text-code">{{ pending.ask.typed }}</code> to confirm
        <input
          v-model="typed"
          :class="[FIELD, 'font-mono']"
          @keydown.enter="ready && settle(true)"
        />
      </label>
      <DialogFooter>
        <Button variant="outline" @click="settle(false)">Cancel</Button>
        <Button :disabled="!ready" @click="settle(true)">{{ pending.ask.action }}</Button>
      </DialogFooter>
    </DialogContent>
  </Dialog>
</template>
