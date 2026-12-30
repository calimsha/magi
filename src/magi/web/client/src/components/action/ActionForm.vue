<script setup lang="ts">
// The form of any action, drawn from the registry's record of it. The page says beside it what the action does, so
// that a press on its button is the confirmation. docs/architecture/web.md (Actions) tells which fields are drawn.
import { computed, onMounted, reactive, ref, useTemplateRef, watch } from 'vue'
import { Button } from '@/components/ui/button'
import { act } from '@/lib/act'
import { argsOf, blank, candidatesOf, fieldsOf, wrong, type Candidate, type Given, type Value } from '@/lib/actions'
import type { CommandResult } from '@/lib/api'
import { useEng } from '@/lib/engagement'
import type { ArgSpec, Availability, Json } from '@/lib/types'
import ArgControl from './ArgControl.vue'

/** `now`: what the fields open on. */
const props = defineProps<{ action: Availability; given: Given; now?: Record<string, Value> }>()
const emit = defineEmits<{ done: [r: CommandResult]; close: [] }>()
const eng = useEng()

const fields = computed(() => fieldsOf(props.action, props.given))
/** What the operator gave and what the fields opened on. A field that is not in it shows its blank and is not sent. */
const values = reactive<Record<string, Value>>({ ...props.now })
const held = (x: ArgSpec): Value => (x.name in values ? values[x.name]! : blank(x))
const form = useTemplateRef<HTMLFormElement>('form')
onMounted(() => form.value?.querySelector<HTMLElement>('input, textarea, select')?.focus())

// ---- what the fields may name, and which are drawn
const OPEN = 2
const candidates = ref<Record<string, Candidate[]>>({})
const folded = ref<string[] | null>(null) // set at the first read, so that a field which a later pick brings is not folded
const unread = ref('')
const takes = (x: ArgSpec) => !x.of.length || x.free || (candidates.value[x.name] ?? []).some((c) => !c.why)
const drawn = computed(() => fields.value.filter((x) => x.required || (folded.value && takes(x))))
const shown = computed(() => drawn.value.filter((x) => !folded.value?.includes(x.name)))
const more = computed(() => drawn.value.filter((x) => folded.value?.includes(x.name)))
const names = computed<Given>(() => ({
  ...props.given,
  ...Object.fromEntries(fields.value.filter((x) => x.of.length && !['list', 'bool'].includes(x.kind)).map((x) => [x.name, String(held(x) ?? '')])),
}))
let asked = 0
async function load() {
  const n = ++asked
  try {
    const got = fields.value.some((x) => x.of.length) ? await candidatesOf(eng, props.action, names.value) : {}
    if (n !== asked) return
    candidates.value = got
    unread.value = ''
    // a value that another pick made impossible is dropped
    for (const x of fields.value) {
      if (!x.of.length || x.free || x.kind === 'bool') continue
      const has = (v: Json) => (got[x.name] ?? []).some((c) => c.value === v)
      const v = values[x.name]
      if (Array.isArray(v)) {
        if (!v.every(has)) values[x.name] = v.filter(has)
      } else if (v && !has(String(v))) delete values[x.name]
    }
  } catch (e) {
    if (n === asked) unread.value = e instanceof Error ? e.message : String(e)
  }
  const open = fields.value.some((x) => x.required) ? OPEN : Infinity
  folded.value ??= fields.value.filter((x) => !x.required && takes(x)).slice(open).map((x) => x.name)
}
watch(() => JSON.stringify(names.value), load, { immediate: true })

// ---- sending it
const busy = ref(false)
const refused = ref('')
const ready = computed(() => !busy.value && fields.value.every((x) => !wrong(x, held(x))))
async function send() {
  if (!ready.value) return
  busy.value = true
  refused.value = ''
  try {
    const r = await act(eng, props.action.slug, argsOf(props.action, props.given, values), { a: props.action, told: true })
    if (r?.ok) emit('done', r)
    else refused.value = r?.message ?? ''
  } catch (e) {
    refused.value = e instanceof Error ? e.message : String(e) // the server did not answer, as while the stack restarts
  } finally {
    busy.value = false
  }
}
</script>

<template>
  <form ref="form" class="space-y-3" autocomplete="off" @submit.prevent="send" @keydown.ctrl.enter="send">
    <p v-if="unread" class="text-[13px] text-bad">What can be chosen could not be read: {{ unread }}</p>
    <ArgControl v-for="x in shown" :key="x.name" :model-value="held(x)" :arg="x" :candidates="candidates[x.name]" @update:model-value="values[x.name] = $event" />
    <details v-if="more.length">
      <summary class="cursor-pointer text-[13px] text-muted-foreground hover:text-foreground">More: {{ more.map((x) => x.label.toLowerCase()).join(', ') }}</summary>
      <div class="mt-3 space-y-3">
        <ArgControl v-for="x in more" :key="x.name" :model-value="held(x)" :arg="x" :candidates="candidates[x.name]" @update:model-value="values[x.name] = $event" />
      </div>
    </details>
    <div class="flex items-center gap-2">
      <Button type="submit" size="sm" :disabled="!ready"><slot>{{ action.label }}</slot></Button>
      <Button type="button" variant="outline" size="sm" @click="emit('close')">Close</Button>
    </div>
    <p v-if="refused" role="alert" class="max-h-64 overflow-y-auto text-sm wrap-anywhere whitespace-pre-line text-bad">{{ refused }}</p>
  </form>
</template>
