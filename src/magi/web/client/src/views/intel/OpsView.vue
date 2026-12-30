<script setup lang="ts">
// Intel › Operations: the recorded cleanup, settled or still owed, the listeners and the guardrail blocks.
import { computed } from 'vue'
import Action from '@/components/action/Action.vue'
import ActionRow from '@/components/action/ActionRow.vue'
import { Chip, Fact, Facts, Groups, Pane, Prose, Split, type ChipTone } from '@/components/ui/list'
import type { IntelCounts, OpsModel } from '@/lib/activity'
import { useEngagement } from '@/lib/engagement'
import { capital, plural, stamp } from '@/lib/format'
import { useCut } from '@/lib/grouped'
import { readIntel, useIntel } from '@/lib/intel'
import { useResource } from '@/lib/live'
import { useOpen } from '@/lib/queryFilter'
import { word } from '@/lib/words'

const emit = defineEmits<{ counts: [counts: IntelCounts] }>()
const { eng } = useEngagement()
const read = useIntel(useResource(() => readIntel<OpsModel>(eng, 'ops')), (n) => emit('counts', n))
const m = computed(() => read.data.value)
const { open, to, back } = useOpen()

const TONE: Record<string, ChipTone> = { open: 'warn', unresolved: 'warn', resolved: 'ok' }
const DOT: Record<string, string> = { open: 'bg-warn', unresolved: 'bg-warn', resolved: 'bg-ok' }
const chips = (...texts: (string | null | undefined)[]) => texts.flatMap((text) => (text ? [{ text, tone: 'muted' as const }] : []))
// a listener and a block have no id of their own, so their line's id is one of these with their place in the ledger
const LISTENER = 'listener '
const BLOCK = 'block '
const { groups, more } = useCut(() => [
  {
    key: 'cleanup',
    label: 'Cleanup',
    lines: (m.value?.cleanup ?? []).map((x) => ({
      id: x.id,
      name: x.what,
      where: x.where ?? '',
      dot: DOT[x.status] ?? 'bg-muted-foreground',
      says: word('cleanup-status', x.status),
      chips: [{ text: word('cleanup-status', x.status), tone: TONE[x.status] ?? 'muted' }, ...chips(capital(word('cleanup-kind', x.kind)), x.owner && capital(word('cleanup-owner', x.owner)))],
    })),
  },
  {
    key: 'listeners',
    label: 'Listeners',
    lines: (m.value?.listeners ?? []).map((l, i) => ({
      id: `${LISTENER}${i + 1}`,
      name: l.purpose || `Port ${l.port}`,
      where: l.handler,
      dot: 'bg-muted-foreground',
      says: 'listener',
      chips: [],
      end: `port ${l.port}`,
    })),
  },
  {
    key: 'guardrails',
    label: 'Guardrail blocks',
    lines: (m.value?.guardrails ?? []).map((g, i) => ({
      id: `${BLOCK}${i + 1}`,
      name: g.task_class,
      where: g.scope_item ?? '',
      dot: 'bg-muted-foreground',
      says: 'guardrail block',
      chips: chips(word('guardrail-verdict', g.operator_verdict), g.model),
      end: g.timestamp ? stamp(g.timestamp).slice(5) : g.agent,
    })),
  },
])
const nth = <T,>(prefix: string, rows: T[] | undefined) => (open.value?.startsWith(prefix) ? rows?.[Number(open.value.slice(prefix.length)) - 1] : undefined)
const listener = computed(() => nth(LISTENER, m.value?.listeners))
const block = computed(() => nth(BLOCK, m.value?.guardrails))
const item = computed(() => m.value?.cleanup.find((x) => x.id === open.value))

const waive = computed(() => m.value?.a['cleanup-waive'])
const owed = computed(() => m.value?.owed ?? [])
</script>

<template>
  <Split :open="open">
    <template #above>
      <slot name="segments" />
      <p v-if="read.error.value" class="mb-3 text-sm text-bad">{{ read.error.value }}</p>
      <div v-if="m" class="mb-3 flex min-h-8 flex-wrap items-center gap-3 text-sm">
        <b class="font-semibold">{{ owed.length ? `${plural(owed.length, 'cleanup')} still owed.` : 'No cleanup is owed.' }}</b>
        <Action v-if="waive?.available && owed.length > 1" :action="waive" :given="{}" @done="read.reload()">Waive several, or all…</Action>
      </div>
      <p v-else-if="!read.error.value" class="text-sm text-muted-foreground">Loading…</p>
    </template>

    <Groups v-if="groups.length" :groups="groups" :to="to" :current="open" @more="more" />
    <p v-else-if="m" class="text-sm text-muted-foreground">No cleanup, listener or guardrail block recorded.</p>

    <template #pane>
      <Pane v-if="item" :key="item.id" :title="item.what" :back="back" list="Operations">
        <template #meta>
          <Chip :tone="TONE[item.status] ?? 'muted'">{{ word('cleanup-status', item.status) }}</Chip>
          <span>{{ item.id }}</span>
        </template>
        <section>
          <Facts>
            <Fact label="Kind">{{ capital(word('cleanup-kind', item.kind)) }}</Fact>
            <Fact label="Removal is">{{ item.owner ? word('cleanup-owner', item.owner) : 'nobody’s' }}</Fact>
            <Fact label="Where"><span class="font-mono text-[13px]">{{ item.where || 'not said' }}</span></Fact>
            <Fact label="How">{{ item.removal || 'not said' }}</Fact>
            <Fact v-if="item.note" label="Note">{{ item.note }}</Fact>
          </Facts>
        </section>
        <section v-if="waive?.available && owed.includes(item.id)" aria-label="What you can do">
          <ActionRow :a="m!.a" :on="{ cleanup: item.id }" bare @done="read.reload()" />
        </section>
      </Pane>
      <Pane v-else-if="listener" :key="open!" :title="`Port ${listener.port}`" :back="back" list="Operations">
        <section>
          <Facts>
            <Fact label="Handler">{{ listener.handler }}</Fact>
            <Fact label="Purpose">{{ listener.purpose || 'not said' }}</Fact>
          </Facts>
        </section>
      </Pane>
      <Pane v-else-if="block" :key="`${open} block`" :title="block.task_class" :back="back" list="Operations">
        <template #meta><Chip>{{ word('guardrail-verdict', block.operator_verdict) }}</Chip></template>
        <section class="space-y-3">
          <Facts>
            <Fact label="Agent">{{ block.agent }}</Fact>
            <Fact label="Model">{{ block.model }}</Fact>
            <Fact label="Target">{{ block.scope_item || 'none' }}</Fact>
            <Fact v-if="block.timestamp" label="When">{{ stamp(block.timestamp) }}</Fact>
          </Facts>
          <Prose v-if="block.note" by="The refusal" :text="block.note" />
        </section>
      </Pane>
      <Pane v-else :key="`${open} gone`" :title="open!" :back="back" list="Operations">
        <section class="text-sm text-muted-foreground">{{ m ? 'The ledger holds no such record.' : 'Loading…' }}</section>
      </Pane>
    </template>
  </Split>
</template>
