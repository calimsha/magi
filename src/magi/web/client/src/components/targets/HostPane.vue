<script setup lang="ts">
// One host whole, with what the map holds under its name and its addresses. Much of its text is a target's or a
// model's, and all of it is drawn as text, never as markup.
import { computed } from 'vue'
import { RouterLink, type RouteLocationRaw } from 'vue-router'
import ActionRow from '@/components/action/ActionRow.vue'
import FactList from '@/components/intel/FactList.vue'
import { Chip, Fact, Facts, Line, Pane, Prose, type LineRow } from '@/components/ui/list'
import { engPath, get } from '@/lib/api'
import { useEngagement } from '@/lib/engagement'
import { deadEndChips, deadEndPath, findingChips, findingPath, GROUP_DOT, leadChips, leadPath, SEV_BAR } from '@/lib/findings'
import { hostPath, type HostRead, type Port } from '@/lib/hosts'
import { useResource } from '@/lib/live'
import { targetPath } from '@/lib/targets'
import { word } from '@/lib/words'

const props = defineProps<{ host: string; back: RouteLocationRaw }>()
const { eng, frame, follow } = useEngagement()
const read = useResource(() => get<HostRead>(`${engPath(eng)}/frags/host`, { host: props.host }))
follow(read)

const h = computed(() => read.data.value?.host)
const listed = computed(() => h.value?.listed)
const maps = computed(() => (h.value?.maps ?? []).filter((m) => m.ports.length || m.facts_n || m.os || m.notes || m.tags?.length || m.hostnames?.length || m.addresses.length))
const alike = computed(() => (listed.value?.cluster && listed.value.cluster.size > 1 ? listed.value.cluster : null))

const portWords = (p: Port) => [p.service, p.product, p.version].filter(Boolean).join(' ')
const recorders = (by: string[]) => by.map((b) => word('recorded-by', b)).join(', ')

/** The records on it, a list each, their place left out: it is this host. */
const records = computed(() => {
  const x = h.value
  if (!x) return []
  const line = (r: { id: string; name: string }, dot: string | undefined, says: string, chips: LineRow['chips'], to: RouteLocationRaw) => ({
    to,
    line: { id: r.id, name: r.name, where: '', dot: dot ?? 'bg-muted-foreground', says, chips },
  })
  return [
    { title: 'Findings', rows: x.findings.map((f) => line(f, SEV_BAR[f.severity], word('severity', f.severity), findingChips(f), findingPath(eng, f.id))) },
    { title: 'Leads', rows: x.leads.map((l) => line(l, GROUP_DOT[l.group], word('lead-group', l.group), leadChips(l), leadPath(eng, l.id))) },
    { title: 'Dead ends', rows: x.dead_ends.map((d) => line(d, GROUP_DOT[d.state], word('dead-end', d.state), deadEndChips(d), deadEndPath(eng, d.id))) },
  ].filter((r) => r.rows.length)
})

const H3 = 'mb-1.5 text-xs font-semibold text-muted-foreground'
</script>

<template>
  <Pane :title="h?.host ?? host" :back="back" list="All hosts">
    <template v-if="h" #meta>
      <Chip v-if="h.row" tone="ok">Target</Chip>
      <Chip v-else>No target</Chip>
      <Chip v-for="says in listed?.labels ?? []" :key="says">{{ says }}</Chip>
      <span v-if="listed">Place {{ listed.place }} of {{ listed.of }}</span>
      <span v-else>Not on the list</span>
    </template>
    <section v-if="read.error.value" class="text-sm text-bad">{{ read.error.value }}</section>
    <section v-else-if="!read.data.value" class="text-sm text-muted-foreground">Loading…</section>
    <section v-else-if="!h" class="text-sm text-muted-foreground">No record names {{ host }}.</section>
    <template v-if="h">
      <section class="space-y-3">
        <Facts>
          <Fact v-if="listed" label="Stands">
            {{ listed.band }}
            <ul v-if="listed.signals.length" class="mt-1 list-disc space-y-0.5 pl-4">
              <li v-for="says in listed.signals" :key="says">{{ says }}</li>
            </ul>
          </Fact>
          <Fact v-if="listed?.asks" label="You can">{{ listed.asks }}</Fact>
          <Fact v-if="listed?.gave" label="Its web gave"><template v-if="listed.gave.says">{{ listed.gave.says }}: </template>{{ listed.gave.by }}</Fact>
          <Fact v-if="listed?.missed.length" label="Not reached by"><span class="text-warn">{{ listed.missed.join(', ') }}</span></Fact>
          <Fact v-if="listed?.found" label="Found">{{ listed.found }}</Fact>
          <Fact v-if="h.addresses.length" label="Addresses"><span class="font-mono text-[13px]">{{ h.addresses.join(', ') }}</span></Fact>
          <Fact v-if="h.row" label="Worked as">
            <RouterLink v-if="!frame.data.value?.archived" :to="targetPath(eng, h.row)" class="font-mono text-[13px] text-primary hover:underline">{{ h.row }}</RouterLink>
            <span v-else class="font-mono text-[13px]">{{ h.row }}</span>
          </Fact>
          <Fact v-if="listed?.record" label="Recorded">
            class {{ listed.record.cls }}<template v-if="listed.record.evidence"> ({{ listed.record.evidence }})</template
            ><template v-if="listed.record.bucket">, in the client’s register: {{ listed.record.bucket }}</template>
          </Fact>
          <Fact v-if="alike" label="Alike">
            <RouterLink :to="{ path: hostPath(eng), query: { cluster: alike.key } }" class="text-primary hover:underline"
              >{{ alike.first === h.host ? 'The first' : 'One' }} of {{ alike.size }} hosts alike</RouterLink
            >: {{ alike.label }}
          </Fact>
        </Facts>
        <Prose v-if="listed?.read" by="What a scout read of it" :text="listed.read" whole />
      </section>
      <section v-if="listed && Object.keys(read.data.value!.a).length" aria-label="What you can do">
        <ActionRow :a="read.data.value!.a" :on="{ asset: listed.key }" @done="read.reload()" />
      </section>
      <section v-for="r in records" :key="r.title">
        <h3 :class="H3">{{ r.title }} · {{ r.rows.length }}</h3>
        <div class="@container overflow-clip rounded-md border border-border [&>a:first-child]:border-t-0">
          <Line v-for="x in r.rows" :key="x.line.id" :line="x.line" :to="x.to" :current="false" />
        </div>
      </section>
      <section v-for="m in maps" :key="m.host" class="space-y-3">
        <h3 :class="H3">On the map<template v-if="m.host !== h.host"> as <span class="font-mono">{{ m.host }}</span></template></h3>
        <Facts v-if="m.os || m.hostnames?.length || m.addresses.length || m.tags?.length">
          <Fact v-if="m.os" label="System">{{ m.os }}</Fact>
          <Fact v-if="m.hostnames?.length" label="Names"><span class="font-mono text-[13px]">{{ m.hostnames.join(', ') }}</span></Fact>
          <Fact v-if="m.addresses.length" label="Addresses"><span class="font-mono text-[13px]">{{ m.addresses.join(', ') }}</span></Fact>
          <Fact v-if="m.tags?.length" label="Tags">{{ m.tags.join(', ') }}</Fact>
        </Facts>
        <div v-if="m.ports.length">
          <h4 class="mb-1 text-xs text-muted-foreground">Ports · {{ m.ports.length }}</h4>
          <ul class="divide-y divide-border rounded-md border border-border text-sm">
            <li v-for="p in m.ports" :key="`${p.port}/${p.proto}`" class="flex flex-wrap items-baseline gap-x-3 gap-y-0.5 px-3 py-1.5">
              <span class="w-20 shrink-0 font-mono text-[13px]">{{ p.port }}/{{ p.proto }}</span>
              <span :class="p.state === 'open' ? 'text-ok' : 'text-muted-foreground'">{{ p.state }}</span>
              <span class="min-w-0 flex-1 wrap-anywhere">{{ portWords(p) }}</span>
              <span class="w-full text-xs wrap-anywhere text-muted-foreground">
                <template v-if="p.source">{{ p.source }} · </template>recorded by {{ recorders(p.by) }}<template v-if="p.notes"> · {{ p.notes }}</template>
              </span>
            </li>
          </ul>
        </div>
        <FactList v-if="m.facts_n" :groups="m.fact_groups" :total="m.facts_n" />
        <Prose v-if="m.notes" by="Notes on the map" :text="m.notes" />
      </section>
    </template>
  </Pane>
</template>
