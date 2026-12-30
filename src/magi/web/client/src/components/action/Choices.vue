<script setup lang="ts">
// The values a field may take, as radio buttons or check boxes. A long list folds behind what is picked, with a search.
// A value that cannot be taken stays in the list, disabled, with the reason.
import { ChevronDown } from '@lucide/vue'
import { computed, ref, useId } from 'vue'
import { FIELD } from '@/components/ui/list'
import type { Candidate } from '@/lib/actions'
import type { Json } from '@/lib/types'

/** `free`: what is typed in the search may be taken too. `none`: the text while there is nothing to pick. `worded`:
 * draws a picked value that is not among the items. `standard`: the default, which is marked. */
const props = defineProps<{ items: Candidate[]; many: boolean; free?: boolean; optional?: boolean; label: string; none: string; worded: (v: string) => Candidate; standard?: Json }>()
const picked = defineModel<string | string[]>({ required: true })

const FEW = 5
const MANY = 20 // a longer list of check boxes stays open, since each is a decision of its own
const group = useId()
const open = ref(false)
const find = ref('')
const folds = computed(() => props.free || props.items.length > (props.many ? MANY : FEW))
const plain = (value: string, label = value): Candidate => ({ value, label, hint: '', why: '' })
const held = computed(() => [picked.value].flat().filter(Boolean))
const all = computed(() => [
  ...(props.optional && !props.many ? [plain('', 'Not set')] : []),
  ...props.items,
  ...held.value.filter((v) => !props.items.some((i) => i.value === v)).map(props.worded),
])
const shown = computed(() => {
  const q = find.value.trim()
  const hits = all.value.filter((i) => `${i.value} ${i.label} ${i.hint}`.toLowerCase().includes(q.toLowerCase()))
  return props.free && q && !all.value.some((i) => i.value === q) ? [...hits, plain(q, `Use “${q}”`)] : hits
})
const isStandard = (v: string) => [props.standard ?? []].flat().includes(v)
const says = computed(() => held.value.map((v) => all.value.find((i) => i.value === v)?.label ?? v).join(', '))
</script>

<template>
  <div class="min-w-0">
    <button
      v-if="folds"
      type="button"
      :aria-expanded="open"
      :aria-label="`${label}: ${says || 'choose'}`"
      :class="[FIELD, 'flex w-full items-center gap-2 text-left']"
      @click="open = !open"
    >
      <span :class="['min-w-0 flex-1 truncate', !says && 'text-muted-foreground']">{{ says || 'Choose…' }}</span>
      <ChevronDown :class="['size-3.5 shrink-0 text-muted-foreground', open && 'rotate-180']" />
    </button>
    <div v-if="!folds || open" :class="folds && 'mt-1 rounded-md border border-border p-2'">
      <input
        v-if="folds"
        v-model="find"
        type="search"
        :placeholder="free ? 'Find, or type another' : 'Find'"
        :aria-label="`Find: ${label}`"
        :class="[FIELD, 'mb-1.5 w-full']"
        @keydown.enter.prevent
      />
      <div :class="['space-y-1', folds && 'max-h-60 overflow-y-auto']">
        <label v-for="i in shown" :key="i.value" :class="['flex items-start gap-2 text-sm', i.why && 'text-muted-foreground']">
          <input v-if="many" v-model="picked" type="checkbox" :value="i.value" :disabled="!!i.why" class="mt-1" />
          <input v-else v-model="picked" type="radio" :name="group" :value="i.value" :disabled="!!i.why" class="mt-1" @change="open = false" />
          <span class="min-w-0 wrap-anywhere">
            {{ i.label }} <span v-if="isStandard(i.value)" class="text-xs text-muted-foreground">(default)</span>
            <span v-if="i.hint" class="block text-xs text-muted-foreground">{{ i.hint }}</span>
            <span v-if="i.why" class="block text-xs text-warn">Not now: {{ i.why }}</span>
          </span>
        </label>
        <p v-if="!items.length && !shown.some((i) => i.value)" class="text-[13px] text-muted-foreground">{{ none }}</p>
        <p v-else-if="!shown.length" class="text-[13px] text-muted-foreground">Nothing matches.</p>
      </div>
    </div>
  </div>
</template>
