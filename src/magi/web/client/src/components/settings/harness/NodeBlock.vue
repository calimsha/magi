<script setup lang="ts">
// A mapping of harness.yaml, drawn from the schema alone. One below the top level is a line that says what it sets
// until it is opened, and stays open while a field of it holds an unsaved change or a problem.
import { ChevronRight } from '@lucide/vue'
import { computed, ref } from 'vue'
import { RouterLink } from 'vue-router'
import SettingField from '@/components/settings/SettingField.vue'
import { Chip, type ChipTone } from '@/components/ui/list'
import { said, type HNode, type Row } from '@/lib/settings'
import { cn } from '@/lib/utils'
import AddEntry from './AddEntry.vue'
import DeleteEntry from './DeleteEntry.vue'
import { useHarnessEditor, walkFields } from './editor'

const props = defineProps<{ node: HNode; conformHelp: Record<string, string> }>()
const editor = useHarnessEditor()

const depth = computed(() => props.node.path.length)
const listed = computed(() => props.node.fields.filter((f) => depth.value < 2 || f.set || f.control.required))
const left = computed(() => props.node.fields.filter((f) => !listed.value.includes(f)))
const attention = (fields: Row[]) => fields.some((f) => f.key in editor.drafts || editor.problems(f).length)
const opened = ref(false)
const shown = computed(() => depth.value < 2 || opened.value || attention(walkFields(props.node)))
const line = computed(() => {
  const set = props.node.fields.filter((f) => f.set).map((f) => (f.control.required ? '' : `${f.control.label}: `) + said(f.control, f.value))
  return [set.join(' · ') || 'not set', ...(props.node.users.length ? [`used by ${props.node.users.join(', ')}`] : [])].join(' · ')
})
const TONE: Record<string, ChipTone> = { ok: 'ok', stale: 'warn', 'failed once': 'warn', failed: 'bad' }
</script>

<template>
  <section
    :class="
      cn('flex flex-col gap-3', depth === 1 && 'rounded-lg border border-border bg-card p-4', depth > 1 && (node.entry ? 'rounded-md border border-border bg-background/40 p-3' : 'border-t border-border pt-3'))
    "
  >
    <header v-if="depth" class="space-y-0.5">
      <div class="flex flex-wrap items-center gap-x-3 gap-y-1">
        <h3 v-if="depth === 1" class="display text-sm font-semibold text-muted-foreground">{{ node.title }}</h3>
        <h3 v-else class="min-w-40 flex-1 text-sm">
          <button type="button" :aria-expanded="shown" class="flex w-full items-center gap-2 text-left" @click="opened = !shown">
            <ChevronRight :class="cn('size-3.5 shrink-0 text-muted-foreground', shown && 'rotate-90')" />
            <span :class="cn('shrink-0 font-semibold', node.entry && 'font-mono')">{{ node.title }}</span>
            <span v-if="!shown" class="min-w-0 truncate text-[13px] text-muted-foreground">{{ line }}</span>
          </button>
        </h3>
        <RouterLink v-if="node.conform" to="/system" class="shrink-0" :title="conformHelp[node.conform]"
          ><Chip :tone="TONE[node.conform] ?? 'muted'">model test: {{ node.conform }}</Chip></RouterLink
        >
        <DeleteEntry v-if="node.entry && shown" class="ml-auto" :node="node" />
      </div>
      <p v-if="node.help && shown" class="text-xs text-muted-foreground">{{ node.help }}</p>
    </header>

    <div v-show="shown" class="space-y-3">
      <div v-if="listed.length" class="divide-y divide-border">
        <SettingField v-for="f in listed" :key="f.key" :row="f" :draft="editor.drafts[f.key]" :problems="editor.problems(f)" @edit="editor.give(f, $event)" />
      </div>
      <details v-if="left.length" :open="attention(left)">
        <summary class="cursor-pointer text-[13px] text-muted-foreground hover:text-foreground">{{ left.length }} more, at their default</summary>
        <div class="divide-y divide-border">
          <SettingField v-for="f in left" :key="f.key" :row="f" :draft="editor.drafts[f.key]" :problems="editor.problems(f)" @edit="editor.give(f, $event)" />
        </div>
      </details>

      <NodeBlock v-for="c in node.children" :key="c.path.join('.')" :node="c" :conform-help="conformHelp" />

      <div v-for="coll in node.colls" :key="coll.path.join('.')" class="space-y-3">
        <div v-if="coll.entries.length || depth < 2">
          <h4 class="text-sm font-semibold">{{ coll.title }}: {{ coll.entries.length }}</h4>
          <p v-if="coll.help" class="text-xs text-muted-foreground">{{ coll.help }}</p>
        </div>
        <NodeBlock v-for="e in coll.entries" :key="e.path.join('.')" :node="e" :conform-help="conformHelp" />
        <AddEntry :coll="coll" />
      </div>
    </div>
  </section>
</template>
