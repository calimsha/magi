<script setup lang="ts">
// Intel › Credentials: the credentials the run holds, grouped by whether their use is approved. The page gets their
// references, not the secrets.
import { computed } from 'vue'
import { Chip, Fact, Facts, Groups, Pane, Split, type ChipTone } from '@/components/ui/list'
import { accountWords, rightWords, type CredsModel, type IntelCounts } from '@/lib/activity'
import { useEngagement } from '@/lib/engagement'
import { capital, plural } from '@/lib/format'
import { useCut } from '@/lib/grouped'
import { readIntel, useIntel } from '@/lib/intel'
import { useResource } from '@/lib/live'
import { useOpen } from '@/lib/queryFilter'
import { word } from '@/lib/words'

const emit = defineEmits<{ counts: [counts: IntelCounts] }>()
const { eng } = useEngagement()
const read = useIntel(useResource(() => readIntel<CredsModel>(eng, 'creds')), (n) => emit('counts', n))
const { open, to, back } = useOpen()

const TONE: Record<string, ChipTone> = { approved: 'ok', pending: 'warn', denied: 'bad' }
const DOT: Record<string, string> = { approved: 'bg-ok', pending: 'bg-warn', denied: 'bg-bad' }
const creds = computed(() => read.data.value?.creds ?? [])
const { groups, more } = useCut(() =>
  [...new Set(['pending', 'approved', 'denied', ...creds.value.map((c) => c.status)])].map((status) => ({
    key: status,
    label: word('cred-status', status),
    lines: creds.value
      .filter((c) => c.status === status)
      .map((c) => ({
        id: c.id,
        name: c.cred,
        where: `found on ${c.found_on}`,
        dot: DOT[status] ?? 'bg-muted-foreground',
        says: word('cred-status', status),
        chips: [capital(word('cred-type', c.type)), c.username, c.account && capital(word('sharing', c.account.sharing)), c.retired && 'Retired'].flatMap((text) => (text ? [{ text, tone: 'muted' as const }] : [])),
        end: c.holds.total ? plural(c.holds.total, 'right') : '',
        mono: true,
      })),
  })),
)
const c = computed(() => creds.value.find((x) => x.id === open.value))
const list = (xs: string[] | null | undefined) => xs?.join(', ') || 'none'
</script>

<template>
  <Split :open="open">
    <template #above>
      <slot name="segments" />
      <p v-if="read.error.value" class="mb-3 text-sm text-bad">{{ read.error.value }}</p>
      <p v-if="read.data.value" class="mb-3 text-sm">
        <b class="font-semibold">{{ creds.length ? `${plural(creds.length, 'credential')}, references only.` : 'No credential recorded.' }}</b>
        <span v-if="creds.length" class="text-muted-foreground"> The secret itself is never shown.</span>
      </p>
      <p v-else-if="!read.error.value" class="text-sm text-muted-foreground">Loading…</p>
    </template>
    <Groups v-if="groups.length" :groups="groups" :to="to" :current="open" @more="more" />
    <template #pane>
      <Pane :key="open!" :title="c?.cred ?? open!" :back="back" list="Credentials">
        <template v-if="c" #meta>
          <Chip :tone="TONE[c.status] ?? 'muted'">{{ word('cred-status', c.status) }}</Chip>
          <Chip v-if="c.retired">Retired</Chip>
        </template>
        <section v-if="!c" class="text-sm text-muted-foreground">{{ read.data.value ? 'The ledger holds no such credential.' : 'Loading…' }}</section>
        <section v-else>
          <Facts>
            <Fact label="Kind">{{ capital(word('cred-type', c.type)) }}</Fact>
            <Fact label="Account">{{ c.username || 'none named' }}</Fact>
            <Fact label="Found on">{{ c.found_on }}</Fact>
            <Fact label="Holds"
              >{{ c.holds.rights.map(rightWords).join('; ') || 'none' }}<template v-if="c.holds.total > c.holds.rights.length"> and {{ c.holds.total - c.holds.rights.length }} more</template></Fact
            >
            <Fact label="Suspected on">{{ list(c.suspected_on) }}</Fact>
            <Fact label="Used by">{{ list(c.used_by) }}<template v-if="c.last_used">, last {{ c.last_used }}</template></Fact>
            <Fact v-if="c.account" label="Test account">{{ accountWords(c.account) }}</Fact>
            <Fact v-if="c.retired" label="Retired">A session of an account that changed hands: no target uses it.</Fact>
          </Facts>
        </section>
      </Pane>
    </template>
  </Split>
</template>
