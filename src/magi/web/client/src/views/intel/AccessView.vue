<script setup lang="ts">
// Intel › Access: the accounts whose logins the ledger holds, grouped by the best answer a login of theirs got. A line
// opens the account host by host, over the picked service alone when there is one.
import { computed, watch } from 'vue'
import AccountPane from '@/components/intel/AccountPane.vue'
import { FIELD, Groups, SearchBar, Split, type LineGroup } from '@/components/ui/list'
import { ANSWER_DOT, ANSWER_TONE, type AccessModel, type AccessPage, type AccountLine, type IntelCounts } from '@/lib/activity'
import { useEngagement } from '@/lib/engagement'
import { plural, stamp } from '@/lib/format'
import { useGrouped } from '@/lib/grouped'
import { readIntel, useIntel } from '@/lib/intel'
import { useOpen, useQueryFilter } from '@/lib/queryFilter'
import { word } from '@/lib/words'

const emit = defineEmits<{ counts: [counts: IntelCounts] }>()
const { eng } = useEngagement()
const filter = useQueryFilter(['q', 'realm', 'service', 'answer'], [])
const text = filter.bound('q')
const asked = () => ({ q: filter.value('q'), realm: filter.value('realm'), service: filter.value('service'), answer: filter.value('answer') })
const filtered = computed(() => Object.values(asked()).some(Boolean))
const read = useIntel(
  useGrouped<AccountLine, AccessPage & Pick<AccessModel, 'counts'>>(async (page) => {
    const m = await readIntel<AccessModel>(eng, 'access', { ...asked(), ...page })
    return { ...m, ...m.access }
  }),
  (n) => emit('counts', n),
)
watch(
  () => JSON.stringify(asked()),
  () => void read.restart(),
)
const m = computed(() => read.data.value)
const { open, to, back } = useOpen()

const groups = computed<LineGroup[]>(() =>
  (m.value?.groups ?? []).map((g) => ({
    key: g.key,
    label: word('login-standing', g.key),
    total: g.total,
    of: m.value!.tally[g.key] ?? g.total,
    left: g.left,
    open: true,
    lines: g.rows.map((a) => ({
      id: a.id,
      name: a.name,
      where: [a.services.join(', '), ['admin', 'runs', 'opened'].includes(g.key) && a.untried && `not tried on ${plural(a.untried, 'host')}`].filter(Boolean).join(' · '),
      dot: ANSWER_DOT[g.key] ?? 'bg-muted-foreground',
      says: word('login-standing', g.key),
      chips: [
        ...Object.entries(a.answers).map(([k, n]) => ({ text: `${word('login-answer', k)} ${n}`, tone: ANSWER_TONE[k] ?? 'muted' })),
        ...Object.entries(a.was).map(([k, n]) => ({ text: `${word('login-was', k)} ${n}`, tone: 'muted' as const })),
        ...(['claimed', 'doubt'] as const).filter((k) => a[k]).map((k) => ({ text: `${word('right-mark', k)} ${a[k]}`, tone: 'warn' as const })),
      ],
      end: a.last ? stamp(a.last).slice(5, 16) : 'no time',
      mono: true,
    })),
  })),
)
const sentence = computed(() => {
  const x = m.value
  if (!x) return ''
  if (!x.of) return 'No login is recorded.'
  const admin = x.tally.admin ?? 0
  const got = admin + (x.tally.runs ?? 0) + (x.tally.opened ?? 0)
  return `${plural(x.of, 'account')} tried on ${plural(x.hosts, 'host')}: ${got} got in${admin ? `, ${admin} as administrator` : ''}.`
})
const realmName = (r: string) => (r === '.' ? 'Local accounts' : r)
const realm = computed(() => m.value?.realms.find((r) => r.realm === filter.value('realm')))
const CHOICES = computed(() => [
  { key: 'realm' as const, any: 'Any realm', of: (m.value?.realms ?? []).map((r) => ({ v: r.realm, says: realmName(r.realm) })) },
  { key: 'service' as const, any: 'Any service', of: (m.value?.services ?? []).map((v) => ({ v, says: v === '-' ? 'No service recorded' : v })) },
  { key: 'answer' as const, any: 'Any answer', of: (m.value?.answers ?? []).map((v) => ({ v, says: word('login-answer', v) })) },
])
</script>

<template>
  <Split :open="open">
    <template #above>
      <slot name="segments" />
      <p v-if="read.error.value" class="mb-3 text-sm text-bad">{{ read.error.value }}</p>
      <template v-if="m">
        <p class="text-sm font-semibold">{{ sentence }}</p>
        <p class="mt-1 max-w-[80ch] text-[13px] text-muted-foreground">
          {{
            m.of
              ? 'Counts are hosts, by their newest answer; a time is when the answer was read. A login found in a tool’s database alone worked once, and has no time.'
              : 'An account shows here once a command uses its credential, or a tool prints what its login was answered.'
          }}
        </p>
        <SearchBar v-if="m.of" v-model="text" noun="account" find="Account or host" :total="m.total" :of="m.of" :filtered="filtered" @clear="filter.clear()">
          <select v-for="c in CHOICES" :key="c.key" :aria-label="c.any" :class="[FIELD, 'max-w-56']" @change="filter.set({ [c.key]: ($event.target as HTMLSelectElement).value })">
            <option value="" :selected="!filter.value(c.key)">{{ c.any }}</option>
            <option v-for="o in c.of" :key="o.v" :value="o.v" :selected="o.v === filter.value(c.key)">{{ o.says }}</option>
          </select>
        </SearchBar>
        <p v-if="realm" class="mb-2 text-[13px]">
          <b class="font-semibold">{{ realmName(realm.realm) }}</b
          ><span class="text-muted-foreground">: {{ plural(realm.accounts, 'account') }}, {{ realm.opened }} got in.</span>
        </p>
      </template>
      <p v-else-if="!read.error.value" class="text-sm text-muted-foreground">Loading…</p>
    </template>
    <Groups v-if="groups.length" :groups="groups" :to="to" :current="open" @more="read.more" />
    <p v-else-if="m?.of" class="text-sm text-muted-foreground" role="status">No account matches.</p>
    <template #pane><AccountPane :id="open!" :key="open!" :back="back" :service="filter.value('service')" /></template>
  </Split>
</template>
