<script setup lang="ts">
// One finding whole. Its write-up is the promoted file, or the draft in the pod while there is none.
import { Search } from '@lucide/vue'
import { refDebounced } from '@vueuse/core'
import { computed, ref, watch } from 'vue'
import { RouterLink, type RouteLocationRaw } from 'vue-router'
import ExchangeText from '@/components/activity/ExchangeText.vue'
import ActionRow from '@/components/action/ActionRow.vue'
import EntryPoints from '@/components/findings/EntryPoints.vue'
import PodUp from '@/components/findings/PodUp.vue'
import Markdown from '@/components/magi/Markdown.vue'
import { Chip, Fact, Facts, FIELD, More, Pane, Prose } from '@/components/ui/list'
import { engPath, get } from '@/lib/api'
import { useEngagement } from '@/lib/engagement'
import { confirmationWord, entriesOf, gradeBadge, leadPath, proofWord, reviewWord, sevOf, type FindingDetail, type Instance } from '@/lib/findings'
import { usePages, type ServerPage } from '@/lib/paging'
import { DEBOUNCE_MS } from '@/lib/utils'
import { word } from '@/lib/words'

/** `id`: the finding, or an instance or entry point of it, which the actions then act on. */
const props = defineProps<{ id: string; back: RouteLocationRaw }>()
const { eng, signals } = useEngagement()
// the server pages and filters the instances: a finding of an internal network can have hundreds
const instText = ref('')
const instQ = refDebounced(instText, DEBOUNCE_MS)
const detail = usePages<Instance, FindingDetail & ServerPage<Instance>>(async (page) => {
  const d = await get<FindingDetail>(`${engPath(eng)}/findings/${encodeURIComponent(props.id)}`, {
    instances_page: page > 1 ? page : undefined,
    instances_q: instQ.value.trim() || undefined,
  })
  return { ...d, ...d.instances, rows: d.f.instances ?? [] }
})
watch(() => signals.write, () => void detail.reload())
watch(instQ, () => void detail.restart())

const d = computed(() => detail.data.value)
const f = computed(() => d.value?.f)
const verdict = computed(() => reviewWord(f.value?.review))
const said = computed(() => {
  const x = f.value
  if (!x) return ''
  const parts = [`${verdict.value.text}${x.reviewer ? ` by ${x.reviewer}` : ''}`, confirmationWord(x)]
  if (x.revise_rounds) parts.push(`changed after ${x.revise_rounds} review round${x.revise_rounds === 1 ? '' : 's'}`)
  parts.push(x.promoted ? 'promoted to the engagement folder' : 'not promoted yet')
  return parts.filter(Boolean).join(', ')
})
const where = computed(() => {
  const x = f.value
  if (!x) return ''
  return x.affected && x.affected !== x.scope_item ? `${x.scope_item || '-'} · ${x.affected}` : x.scope_item || '-'
})
const evidence = computed(() => {
  const files = [f.value?.container_artifact ?? f.value?.artifact, ...(d.value?.refs ?? [])]
  return [...new Set(files.filter((s): s is string => !!s))]
})
const HEAD = 'mb-1.5 text-xs font-semibold text-muted-foreground'
</script>

<template>
  <Pane :title="f?.title || id" :back="back" list="Findings">
    <template v-if="f" #meta>
      <Chip :tone="sevOf(f.severity)">{{ word('severity', sevOf(f.severity)) }}</Chip>
      <Chip :tone="verdict.tone">{{ verdict.text }}</Chip>
      <Chip :tone="gradeBadge(f).tone">{{ gradeBadge(f).text }}</Chip>
      <Chip v-if="f.status && f.status !== 'open'">{{ word('finding-status', f.status) }}</Chip>
      <span>{{ f.id }}</span>
    </template>
    <section v-if="detail.error.value" class="space-y-1 text-sm">
      <p class="text-bad">{{ detail.error.value }}</p>
      <p v-if="!d" class="text-muted-foreground">
        The ledger may hold {{ id }} as a claim still to prove: <RouterLink :to="leadPath(eng, id)" class="text-primary hover:underline">look among the leads</RouterLink>.
      </p>
    </section>
    <section v-else-if="!f || !d" class="text-sm text-muted-foreground">Loading…</section>
    <template v-if="f && d">
      <section v-if="f.note"><Prose by="The review's last note" :text="f.note" whole /></section>

      <section>
        <Facts>
          <Fact label="Where"><span class="font-mono text-[13px]">{{ where }}</span></Fact>
          <Fact label="Review">{{ said }}</Fact>
          <Fact v-if="f.root_cause" label="Root cause"><code class="font-mono text-[13px] text-code">{{ f.root_cause }}</code></Fact>
          <Fact v-if="f.preconditions?.length" label="Needs first">
            <p v-for="p in f.preconditions" :key="p">{{ p }}</p>
          </Fact>
          <Fact v-if="proofWord(f.proof_state) || f.proof_grade" label="Proof">
            <span :class="f.proof_state === 'checked' ? 'text-ok' : 'text-warn'">{{ proofWord(f.proof_state) }}</span>
            <p v-if="f.observed" class="mt-0.5">{{ f.observed }}</p>
            <details v-if="f.proof" class="mt-0.5 text-[13px] text-muted-foreground">
              <summary class="cursor-pointer hover:text-foreground">What the proof points at</summary>
              <p class="mt-1">
                {{ word('proof-kind', f.proof.kind) }}
                <code class="font-mono text-code">{{ f.proof.ref }}</code> holding the line
                <code class="font-mono text-code">{{ f.proof.marker }}</code>
              </p>
              <p class="mt-1">sha256 <code class="font-mono">{{ f.proof.digest }}</code></p>
            </details>
          </Fact>
          <Fact v-if="d.proves.length" label="Proves">
            <RouterLink v-for="l in d.proves" :key="l" :to="leadPath(eng, l)" class="mr-2 text-primary hover:underline">lead {{ l }}</RouterLink>
          </Fact>
        </Facts>
      </section>

      <template v-if="f.proof?.kind === 'exchange'">
        <section>
          <h3 :class="HEAD">The request and its answer</h3>
          <ExchangeText :id="f.proof.ref" :key="f.proof.ref" :marker="f.proof.marker" />
        </section>
        <section v-if="f.proof.before">
          <h3 :class="HEAD">The control, asked before</h3>
          <ExchangeText :id="f.proof.before" :key="f.proof.before" />
        </section>
      </template>

      <section v-if="Object.keys(d.a).length" aria-label="What you can do">
        <ActionRow :a="d.a" :on="{ finding: id }" @done="detail.reload()" />
      </section>

      <section>
        <h3 :class="HEAD">Write-up<span v-if="d.source" class="font-normal">, {{ d.source }}</span></h3>
        <Markdown v-if="d.html" :html="d.html" compact />
        <PodUp v-else :why="d.missing" :draft="!!d.draft_reason" @up="detail.reload()" />
      </section>

      <section v-if="entriesOf(f).length">
        <h3 :class="HEAD">Entry points</h3>
        <div class="divide-y divide-border rounded-md border border-border text-sm"><EntryPoints :entries="entriesOf(f)" /></div>
      </section>

      <section v-if="d.instances.of">
        <div class="mb-1.5 flex flex-wrap items-center gap-x-3 gap-y-1.5">
          <h3 class="text-xs font-semibold text-muted-foreground">Also on <span class="font-normal tabular-nums">{{ d.instances.of }}</span></h3>
          <label v-if="d.instances.of > d.instances.size || instText" class="relative">
            <Search class="pointer-events-none absolute top-1/2 left-2 size-3.5 -translate-y-1/2 text-muted-foreground" />
            <input
              v-model="instText"
              type="search"
              placeholder="Host or CIDR"
              aria-label="Filter the instances by host or CIDR"
              :class="[FIELD, 'w-44 pl-7']"
            />
          </label>
        </div>
        <div class="divide-y divide-border rounded-md border border-border text-sm">
          <p v-if="!d.instances.total" class="px-3 py-2 text-muted-foreground">No instance matches “{{ d.instances.q }}”.</p>
          <div v-for="i in d.rows" :key="i.id" class="flex flex-wrap items-center gap-x-3 gap-y-1 px-3 py-2">
            <code class="font-mono text-xs text-muted-foreground">{{ i.id }}</code>
            <Chip :tone="sevOf(i.severity)">{{ word('severity', sevOf(i.severity)) }}</Chip>
            <span class="min-w-0 flex-1 wrap-anywhere">{{ i.scope_item || '-' }}<template v-if="i.path"> · {{ i.path }}</template></span>
            <span v-if="i.proof_state === 'checked'" class="text-xs text-ok">{{ proofWord(i.proof_state) }}<template v-if="i.proof_grade">: {{ word('grade', i.proof_grade) }}</template></span>
            <span class="text-xs text-muted-foreground">{{ word('instance', i.status) }}</span>
            <code v-if="i.artifact" class="w-full font-mono text-xs break-all text-muted-foreground">{{ i.artifact }}</code>
            <div v-if="entriesOf(i).length" class="w-full divide-y divide-border border-l border-border"><EntryPoints :entries="entriesOf(i)" /></div>
          </div>
          <More v-if="detail.left.value" @press="detail.more">Show more of the {{ detail.left.value }} left</More>
        </div>
      </section>

      <section>
        <Facts>
          <Fact label="Evidence">
            <code v-for="e in evidence" :key="e" class="block font-mono text-xs text-code">{{ e }}</code>
            <template v-if="!evidence.length">none named</template>
          </Fact>
          <Fact v-if="f.draft" label="Write-up file"><code class="font-mono text-xs">{{ f.draft }}</code></Fact>
        </Facts>
      </section>
    </template>
  </Pane>
</template>
