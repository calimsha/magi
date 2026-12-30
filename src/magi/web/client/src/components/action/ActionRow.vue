<script setup lang="ts">
// The actions possible now on one thing, each a button whose form opens under the row, then one closed line with the
// others and why not. One form is open on the page at a time.
import { computed, onUnmounted } from 'vue'
import { Button } from '@/components/ui/button'
import { consequence, notNow, openForm, type Given, type Value } from '@/lib/actions'
import { capital } from '@/lib/format'
import type { Availability } from '@/lib/types'
import ActionForm from './ActionForm.vue'

/** `on`: each kind of thing with its name, as a target and its session. Without it, the actions are the engagement's.
 * `target`: the row the thing is within. `bare`: only what is possible. `now`: what a field of that name opens on. */
const props = defineProps<{ a: Record<string, Availability>; on?: Record<string, string>; target?: string; bare?: boolean; now?: Record<string, Value> }>()
const emit = defineEmits<{ done: [] }>()

const all = computed(() =>
  Object.values(props.a).flatMap((action) => {
    const { on } = props
    const of = on ? Object.keys(on).find((k) => k in action.on) : ''
    if (of === undefined || (!on && Object.keys(action.on).length)) return []
    const value = on?.[of] ?? ''
    const given: Given = of ? { ...(props.target && { target: props.target }), [action.on[of]!]: value } : {}
    return [{ action, given, key: `${action.slug} ${of} ${value}`, off: notNow(action, of, value) }]
  }),
)
const can = computed(() => all.value.filter((x) => !x.off).sort((x, y) => Number(x.action.confirm !== 'none') - Number(y.action.confirm !== 'none')))
const cannot = computed(() => (props.bare ? [] : all.value.filter((x) => x.off)))
const open = computed(() => can.value.find((x) => x.key === openForm.value))
const close = () => open.value && (openForm.value = '')
onUnmounted(close)
function done() {
  close()
  emit('done')
}
</script>

<template>
  <div v-if="can.length || cannot.length" class="space-y-2">
    <div class="flex flex-wrap items-center gap-1.5">
      <Button v-for="x in can" :key="x.key" type="button" size="sm" variant="outline" :aria-expanded="x === open" @click="openForm = x === open ? '' : x.key">{{
        x.action.label
      }}</Button>
      <details v-if="cannot.length" class="text-[13px] text-muted-foreground open:basis-full">
        <summary class="cursor-pointer px-1 hover:text-foreground">Not possible now: {{ cannot.length }}</summary>
        <dl class="mt-1.5 grid grid-cols-[minmax(0,13rem)_minmax(0,1fr)] gap-x-3 gap-y-1 px-1">
          <template v-for="x in cannot" :key="x.key">
            <dt class="text-foreground">{{ x.action.label }}</dt>
            <dd class="wrap-anywhere">{{ capital(x.off) }}</dd>
          </template>
        </dl>
      </details>
    </div>
    <div v-if="open" class="space-y-3 rounded-md border border-border bg-muted/40 p-3">
      <p class="text-[13px] text-muted-foreground">{{ open.action.summary }} {{ consequence(open.action) }}</p>
      <ActionForm :key="open.key" :action="open.action" :given="open.given" :now="now" @done="done" @close="close" />
    </div>
  </div>
</template>
