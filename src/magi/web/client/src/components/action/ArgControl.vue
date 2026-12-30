<script setup lang="ts">
// A field of a form: its label, the control of its type (`TypedControl`), its help and its bounds.
import { computed } from 'vue'
import { boundsOf, type Candidate, type Value } from '@/lib/actions'
import type { Control } from '@/lib/types'
import TypedControl from './TypedControl.vue'

const props = defineProps<{ arg: Control & { default?: unknown }; candidates?: Candidate[] }>()
const value = defineModel<Value>({ required: true })

const single = computed(() => !props.arg.of.length && ['int', 'float', 'str', 'time', 'file'].includes(props.arg.kind))
const help = computed(() => [props.arg.help, props.arg.of.length ? '' : boundsOf(props.arg)].filter(Boolean).join(' · '))
</script>

<template>
  <label v-if="arg.kind === 'bool'" class="flex items-start gap-2 text-sm">
    <TypedControl v-model="value" :arg="arg" />
    <span>{{ arg.label }} <span v-if="help" class="block text-xs text-muted-foreground">{{ help }}</span></span>
  </label>
  <component :is="single ? 'label' : 'fieldset'" v-else class="block min-w-0 text-sm">
    <component :is="single ? 'span' : 'legend'" class="mb-1 block font-medium"
      >{{ arg.label }} <span v-if="!arg.required" class="font-normal text-muted-foreground">(optional)</span></component
    >
    <TypedControl v-model="value" :arg="arg" :candidates="candidates" :optional="!arg.required && !arg.default" />
    <span v-if="help" class="mt-0.5 block text-xs text-muted-foreground">{{ help }}</span>
  </component>
</template>
