<script setup lang="ts">
// The steps of a way as a table under the picture. The techniques and titles are a session's or a target's and drawn as text.
import { computed } from 'vue'
import { RouterLink } from 'vue-router'
import type { StepRow } from '@/lib/draw'
import { useEngagement } from '@/lib/engagement'
import { findingPath } from '@/lib/findings'
import { stamp } from '@/lib/format'

const props = defineProps<{ rows: StepRow[]; says: string }>()
const { eng } = useEngagement()
const timed = computed(() => props.rows.some((r) => r.at))
</script>

<template>
  <div class="overflow-x-auto">
    <table class="w-full min-w-[780px] border-collapse text-[13px] leading-[18px]" :aria-label="says">
      <thead>
        <tr class="text-left text-xs whitespace-nowrap text-muted-foreground [&>th]:py-0.5 [&>th]:pr-4 [&>th]:font-normal">
          <th class="w-7"><span class="sr-only">Step</span></th>
          <th class="w-[21%]">From</th>
          <th class="w-[21%]">To</th>
          <th>Technique</th>
          <th class="w-[18%]">Proof</th>
          <th>Finding</th>
          <th v-if="timed">Time (UTC)</th>
        </tr>
      </thead>
      <tbody>
        <tr v-for="(r, i) in rows" :key="i" class="align-top [&>td]:border-t [&>td]:border-border [&>td]:py-1.5 [&>td]:pr-4">
          <td>
            <span v-if="r.no" class="grid h-[18px] min-w-[18px] place-items-center rounded-full bg-primary px-1 text-[11px] font-semibold text-primary-foreground">{{ r.no }}</span>
          </td>
          <td v-for="(c, k) in [r.from, r.to]" :key="k" class="wrap-anywhere"><span class="font-semibold">{{ c.name }}</span><span class="block text-xs text-muted-foreground">{{ c.sub }}</span></td>
          <td class="wrap-anywhere">{{ r.how }}</td>
          <td>{{ r.proof }}<span v-if="r.note" class="block text-xs text-muted-foreground">{{ r.note }}</span></td>
          <td class="whitespace-nowrap">
            <RouterLink v-if="r.finding" :to="findingPath(eng, r.finding)" class="text-primary hover:underline">{{ r.finding }}</RouterLink>
            <span v-else class="text-xs text-muted-foreground">none</span>
          </td>
          <td v-if="timed" class="whitespace-nowrap tabular-nums"><time v-if="r.at" :datetime="r.at" :title="`${stamp(r.at)} UTC`">{{ r.at.slice(11, 16) }}</time></td>
        </tr>
      </tbody>
    </table>
  </div>
</template>
