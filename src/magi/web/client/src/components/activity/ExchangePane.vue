<script setup lang="ts">
// One line of the web history whole, with its request and answer where the gateway kept them.
import { computed, useTemplateRef } from 'vue'
import { RouterLink, type RouteLocationRaw } from 'vue-router'
import ExchangeText from '@/components/activity/ExchangeText.vue'
import { Chip, Fact, Facts, Pane } from '@/components/ui/list'
import { jobFiles } from '@/lib/activity'
import { stamp } from '@/lib/format'
import { fmtBytes } from '@/lib/system'
import { word } from '@/lib/words'

const props = defineProps<{ id: string; back: RouteLocationRaw }>()
const text = useTemplateRef('text')
const line = computed(() => text.value?.data?.line)
const jobTo = (id: string) => ({ query: { sub: 'files', id: jobFiles(id).out } })
</script>

<template>
  <Pane :title="line ? `${line.method} ${line.address}`.trim() : props.id" :back="back" list="Web">
    <template v-if="line" #meta>
      <Chip>{{ word('web-how', line.how) }}</Chip>
      <Chip v-if="line.verdict !== 'open'" tone="warn">{{ word('web-verdict', line.verdict) }}: {{ line.reason }}</Chip>
      <span>{{ stamp(line.at) }}</span>
      <span class="font-mono">{{ id }}</span>
    </template>
    <section v-if="line">
      <Facts>
        <Fact label="Went to"><code class="font-mono text-[13px]">{{ line.to }}</code></Fact>
        <Fact v-if="line.how !== 'splice'" label="Answer">{{ line.status || 'none' }} {{ line.type }}</Fact>
        <Fact label="Size">{{ fmtBytes(line.sent) }} sent, {{ fmtBytes(line.got) }} received, in {{ line.ms }} ms</Fact>
        <Fact :label="line.jobs.length > 1 ? 'One of the jobs' : 'Job'">
          <p v-for="j in line.jobs" :key="j.id" class="wrap-anywhere">
            <RouterLink :to="jobTo(j.id)" class="text-primary hover:underline">{{ j.id }}</RouterLink> <code class="font-mono text-[13px]">{{ j.command }}</code>
          </p>
          <template v-if="!line.jobs.length">none: the harness's own work, or your shell</template>
        </Fact>
      </Facts>
    </section>
    <section><ExchangeText :id="id" ref="text" /></section>
  </Pane>
</template>
