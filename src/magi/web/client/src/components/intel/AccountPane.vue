<script setup lang="ts">
// One account whole: what it holds, what its logins were answered, host by host, and the hosts it was not tried on. Its
// credentials are shown by reference.
import { computed, watch } from 'vue'
import type { RouteLocationRaw } from 'vue-router'
import { Chip, Fact, Facts, Groups, Pane, type LineGroup } from '@/components/ui/list'
import { ANSWER_DOT, ANSWER_TONE, rightMarks, type AccessTry, type AccountRead, type Right } from '@/lib/activity'
import { engPath, get } from '@/lib/api'
import { useEngagement } from '@/lib/engagement'
import { plural, stamp } from '@/lib/format'
import { useGrouped, type Grouped } from '@/lib/grouped'
import { targetPath } from '@/lib/targets'
import { word } from '@/lib/words'

/** `service`: the only service whose logins count, all of them without it. */
const props = defineProps<{ id: string; back: RouteLocationRaw; service?: string }>()
const { eng, frame, follow } = useEngagement()
const NONE: Grouped<AccessTry> = { total: 0, of: 0, tally: {}, groups: [] }
const read = useGrouped<AccessTry, Grouped<AccessTry> & { account: AccountRead | null; reads?: string[] | null }>(async (page) => {
  const m = await get<{ account: AccountRead | null; reads?: string[] | null }>(`${engPath(eng)}/frags/account`, { id: props.id, service: props.service, ...page })
  return { ...(m.account ?? NONE), account: m.account, reads: m.reads }
})
follow(read)
watch(
  () => props.service,
  () => void read.restart(),
)
const a = computed(() => read.data.value?.account)
const over = computed(() => (props.service === '-' ? 'with no service recorded' : `over ${props.service}`))

/** Put before a group's key, since the list beside the pane has groups of the same answers. */
const PANE = 'of-account-'
const label = (key: string) =>
  key === 'held' ? 'Holds' : key === 'untried' ? `Not tried${props.service ? ` ${over.value}` : ''}` : word('login-answer', key)
/** A right of the account, by the place it stands on. */
const held = (t: AccessTry & Right) => ({
  dot: ANSWER_DOT[t.right] ?? 'bg-muted-foreground',
  says: word('login-answer', t.right),
  chips: [
    { text: word('login-answer', t.right), tone: ANSWER_TONE[t.right] ?? ('muted' as const) },
    ...(t.service ? [{ text: `${t.service} alone`, tone: 'muted' as const }] : []),
    ...rightMarks(t).map((text) => ({ text, tone: 'warn' as const })),
  ],
  end: '',
})
const tried = (key: string, t: AccessTry) => ({
  dot: ANSWER_DOT[key] ?? 'bg-muted-foreground',
  says: key === 'untried' ? 'Not tried' : word('login-answer', key),
  chips: [
    ...(key === 'untried' ? [] : [{ text: t.service || 'service not recorded', tone: 'muted' as const }]),
    ...(t.was ? [{ text: word('login-was', t.was), tone: ANSWER_TONE[t.was] ?? 'muted' }] : []),
    ...(t.count === 0 ? [{ text: 'From a tool’s database', tone: 'muted' as const }] : []),
  ],
  end: key === 'untried' ? '' : t.last ? stamp(t.last).slice(5, 16) : 'no time',
})
const groups = computed<LineGroup[]>(() =>
  (read.data.value?.groups ?? []).map((g) => ({
    key: PANE + g.key,
    label: label(g.key),
    total: g.total,
    of: g.total,
    left: g.left,
    open: true,
    lines: g.rows.map((t) => ({
      id: t.id,
      name: t.host || 'Destination not recorded',
      where: [t.names[0], a.value!.creds.length > 1 && t.cred].filter(Boolean).join(' · '),
      mono: true,
      ...(g.key === 'held' ? held(t as AccessTry & Right) : tried(g.key, t)),
    })),
  })),
)
const rows = computed(() => new Map((read.data.value?.groups ?? []).flatMap((g) => g.rows.map((t) => [t.id, t.row]))))
const to = (id: string) => {
  const row = rows.value.get(id)
  return row && !frame.data.value?.archived ? targetPath(eng, row) : undefined
}
</script>

<template>
  <Pane :title="a?.name ?? 'Account'" :back="back" list="Access">
    <template v-if="a" #meta>
      <Chip v-for="(n, k) in a.answers" :key="k" :tone="ANSWER_TONE[k] ?? 'muted'">{{ word('login-answer', k) }} {{ n }}</Chip>
      <span v-if="service">{{ over }} alone, as the list is filtered</span>
    </template>
    <section v-if="read.error.value" class="text-sm text-bad">{{ read.error.value }}</section>
    <section v-else-if="!read.data.value" class="text-sm text-muted-foreground">Loading…</section>
    <section v-else-if="!a" class="text-sm text-muted-foreground">The ledger holds no login of this account.</section>
    <template v-if="a">
      <section>
        <Facts>
          <Fact :label="a.creds.length > 1 ? 'Credentials' : 'Credential'">
            <span v-if="a.creds.length" class="font-mono text-[13px]">{{ a.creds.join(', ') }}</span
            ><template v-else>none recorded: a tool showed the login</template>
          </Fact>
          <Fact v-if="a.untried" label="Not tried on">{{ plural(a.untried, 'host') }}, at the end of the list</Fact>
          <Fact v-if="Object.keys(a.answers).length" label="Newest answer">{{ a.last ? stamp(a.last) : 'no time: found in a tool’s database alone' }}</Fact>
        </Facts>
      </section>
      <section><Groups :groups="groups" :to="to" :current="null" @more="(k) => read.more(k.slice(PANE.length))" /></section>
    </template>
  </Pane>
</template>
