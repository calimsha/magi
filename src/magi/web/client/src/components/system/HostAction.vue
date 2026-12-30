<script setup lang="ts">
// A host command as a button. What live work refuses is offered under its forced form, which asks for a reason, and the
// words beside the button say so. One with no such form is disabled, with the registry's reason.
import { computed } from 'vue'
import Action from '@/components/action/Action.vue'
import { Button } from '@/components/ui/button'
import type { Given } from '@/lib/actions'
import type { CommandResult } from '@/lib/api'
import { capital } from '@/lib/format'
import type { Availability } from '@/lib/types'

/** `guard`: the live work on the runner it acts on, where a session refuses it as a run does. */
const props = defineProps<{ a: Record<string, Availability> | undefined; slug: string; given?: Given; guard?: string[]; about?: string }>()
const emit = defineEmits<{ done: [r: CommandResult] }>()

const plain = computed(() => props.a?.[props.slug])
const forced = computed(() => (props.guard?.length || !plain.value?.available ? props.a?.[`${props.slug}!`] : undefined))
const action = computed(() => (forced.value?.available ? forced.value : plain.value))
const says = computed(() => {
  if (!action.value?.available) return capital(plain.value?.reason ?? '')
  return action.value === forced.value ? `Needs a reason: ${plain.value?.available ? 'a session is at work in it' : 'a run is live'}` : ''
})
</script>

<template>
  <span v-if="plain && action" class="inline-flex flex-wrap items-center gap-x-2 gap-y-1">
    <span v-if="says" class="text-xs wrap-anywhere text-warn">{{ says }}</span>
    <Action v-if="action.available" :action="action" :given="given ?? {}" :about="about" @done="emit('done', $event)"
      ><slot>{{ plain.label }}</slot></Action
    >
    <Button v-else size="sm" variant="outline" disabled><slot>{{ plain.label }}</slot></Button>
  </span>
</template>
