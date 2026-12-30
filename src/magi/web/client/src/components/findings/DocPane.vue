<script setup lang="ts">
// One report page with its review: the promoted file, or the draft in the pod when there is none or `draft` asks for
// it.
import { computed, watch } from 'vue'
import { RouterLink, type RouteLocationRaw } from 'vue-router'
import PodUp from '@/components/findings/PodUp.vue'
import Markdown from '@/components/magi/Markdown.vue'
import { Button } from '@/components/ui/button'
import { Chip, Fact, Facts, Pane, Prose } from '@/components/ui/list'
import { engPath, get } from '@/lib/api'
import { useEngagement } from '@/lib/engagement'
import { artifactName, docPath, findingPath, reviewWord, sevOf, type DocDetail, type ReportsTab } from '@/lib/findings'
import { useResource } from '@/lib/live'
import { word } from '@/lib/words'

const props = defineProps<{ name: string; draft: boolean; reports: ReportsTab; back: RouteLocationRaw }>()
const { eng, signals } = useEngagement()
const doc = useResource(() =>
  get<DocDetail>(`${engPath(eng)}/docs/${props.name.split('/').map(encodeURIComponent).join('/')}`, { draft: props.draft ? 1 : undefined }),
)
watch([() => props.draft, () => signals.write], () => void doc.reload())

const d = computed(() => doc.data.value)
const entry = computed(() => props.reports.docs.find((x) => x.name === props.name) ?? null)
const rounds = computed(() => props.reports.reviews.filter((r) => artifactName(r.artifact) === props.name))
const verdict = computed(() => reviewWord(d.value?.review?.verdict))
</script>

<template>
  <Pane :title="name" :back="back" list="Report">
    <template v-if="d" #meta>
      <Chip v-if="d.review" :tone="verdict.tone">{{ verdict.text }}, round {{ d.review.round }}</Chip>
      <span>{{ d.source || (d.draft ? 'draft' : 'not promoted') }}</span>
      <template v-if="entry">
        <template v-if="!d.draft && entry.draft">
          <Button v-if="!reports.pod_reason" as-child size="sm" variant="outline"><RouterLink :to="docPath(eng, name, true)">Read the draft</RouterLink></Button>
          <span v-else-if="d.html">Draft not readable: {{ reports.pod_reason }}</span>
        </template>
        <Button v-else-if="d.draft && entry.host" as-child size="sm" variant="outline"><RouterLink :to="docPath(eng, name)">Read the promoted page</RouterLink></Button>
      </template>
    </template>
    <section v-if="doc.error.value" class="text-sm text-bad">{{ doc.error.value }}</section>
    <section v-else-if="!d" class="text-sm text-muted-foreground">Loading…</section>
    <template v-if="d">
      <section v-if="d.finding || d.review" class="space-y-3">
        <Facts>
          <Fact v-if="d.finding" label="Report of">
            <Chip :tone="sevOf(d.finding.severity)" class="mr-1.5">{{ word('severity', sevOf(d.finding.severity)) }}</Chip>
            <RouterLink :to="findingPath(eng, d.finding.id)" class="text-primary hover:underline">{{ d.finding.id }}</RouterLink> {{ d.finding.title }}
          </Fact>
          <Fact v-if="d.review && (d.review.author || d.review.reviewer)" label="Written by">{{ d.review.author || '-' }}, reviewed by {{ d.review.reviewer || '-' }}</Fact>
        </Facts>
        <Prose v-if="d.review?.note" by="The reviewer's note" :text="d.review.note" whole />
      </section>
      <section>
        <Markdown v-if="d.html" :html="d.html" />
        <PodUp v-else :why="d.error" :draft="!!d.draft_reason" @up="doc.reload()" />
      </section>
      <section v-if="rounds.length">
        <h3 class="mb-1.5 text-xs font-semibold text-muted-foreground">Review rounds</h3>
        <Facts>
          <Fact v-for="(r, i) in rounds" :key="i" :label="`Round ${r.round}`">
            {{ reviewWord(r.verdict).text }}<template v-if="r.note">: {{ r.note }}</template>
            <span class="text-xs text-muted-foreground"> {{ r.author || '-' }} · {{ r.reviewer || '-' }}</span>
          </Fact>
        </Facts>
      </section>
    </template>
  </Pane>
</template>
