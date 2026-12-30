<script setup lang="ts">
// The form that adds an entry to a collection, its optional fields folded. A refused add keeps the form open with what
// was given.
import { Plus } from '@lucide/vue'
import { computed, reactive, ref } from 'vue'
import ArgControl from '@/components/action/ArgControl.vue'
import { Button } from '@/components/ui/button'
import { Collapsible, CollapsibleContent, CollapsibleTrigger } from '@/components/ui/collapsible'
import { clean, wrong, type Value } from '@/lib/actions'
import type { HColl, Row } from '@/lib/settings'
import type { Json } from '@/lib/types'
import { useHarnessEditor, walkFields } from './editor'

const props = defineProps<{ coll: HColl }>()
const editor = useHarnessEditor()

const open = ref(false)
const values = reactive<Record<string, Value>>({})
const problems = ref<string[]>([])
const busy = ref(false)

const fields = computed(() => walkFields(props.coll.new))
const asked = computed(() => [props.coll.name, ...fields.value.filter((f) => f.control.required)])
const more = computed(() => fields.value.filter((f) => !f.control.required))
const held = (f: Row) => clean((values[f.key] ?? null) as Json)
const ready = computed(() => !busy.value && [...asked.value, ...more.value].every((f) => !wrong(f.control, held(f))))

async function add() {
  busy.value = true
  try {
    const given = fields.value.map((f) => [f.key, held(f)] as const).filter(([, v]) => v !== null)
    problems.value = await editor.add(props.coll, String(held(props.coll.name)), Object.fromEntries(given))
    if (problems.value.length) return
    for (const k of Object.keys(values)) delete values[k]
    open.value = false
  } finally {
    busy.value = false
  }
}
</script>

<template>
  <Collapsible v-model:open="open" class="rounded-lg border border-dashed border-border">
    <CollapsibleTrigger class="flex w-full items-center gap-2 px-4 py-2.5 text-sm text-muted-foreground hover:text-foreground">
      <Plus class="size-4" /> Add {{ coll.label }}
    </CollapsibleTrigger>
    <CollapsibleContent>
      <form class="max-w-2xl space-y-3 border-t border-border p-4" autocomplete="off" @submit.prevent="ready && add()">
        <ul v-if="problems.length" role="alert" class="list-disc space-y-0.5 rounded-md border border-bad/45 py-2 pr-3 pl-7 text-xs text-bad">
          <li v-for="p in problems" :key="p" class="wrap-anywhere">{{ p }}</li>
        </ul>
        <ArgControl v-for="f in asked" :key="f.key" :model-value="values[f.key] ?? null" :arg="f.control" :candidates="f.candidates" @update:model-value="values[f.key] = $event" />
        <details v-if="more.length" :open="!asked.some((f) => f !== coll.name)">
          <summary class="cursor-pointer text-[13px] text-muted-foreground hover:text-foreground">More: {{ more.map((f) => f.control.label).join(', ') }}</summary>
          <div class="mt-3 space-y-3">
            <ArgControl v-for="f in more" :key="f.key" :model-value="values[f.key] ?? null" :arg="f.control" :candidates="f.candidates" @update:model-value="values[f.key] = $event" />
          </div>
        </details>
        <Button type="submit" variant="outline" size="sm" :disabled="!ready">{{ busy ? 'Adding…' : `Add ${coll.label}` }}</Button>
      </form>
    </CollapsibleContent>
  </Collapsible>
</template>
