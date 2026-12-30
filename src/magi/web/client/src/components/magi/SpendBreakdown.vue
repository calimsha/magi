<script setup lang="ts">
// An engagement's spend by binding, the dearest first. The mark before a cost says how it was obtained: ≈ is what a
// subscription's calls cost by the API's prices, and ~ is the binding's list price. A cost without a mark is the
// driver's own figure on an API key.
import { computed } from 'vue'
import { money } from '@/lib/format'
import type { Status } from '@/lib/types'
import { cn } from '@/lib/utils'
import { word } from '@/lib/words'

const props = defineProps<{ status: Status }>()

const MARK: Record<string, string> = { equivalent: '≈', list: '~' }
const rows = computed(() => props.status.by_model)
</script>

<template>
  <table class="w-full text-sm">
    <thead>
      <tr class="text-left text-xs font-normal text-faint">
        <th class="pb-1 font-normal">Model</th>
        <th class="pb-1 pl-3 text-right font-normal">Calls</th>
        <th class="pb-1 pl-3 text-right font-normal">Cost</th>
      </tr>
    </thead>
    <tbody>
      <tr v-for="r in rows" :key="r.binding" class="align-top">
        <td class="py-1 pr-2">
          <div class="font-mono text-xs break-all" :title="r.served.length ? `served as ${r.served.join(', ')}` : ''">
            {{ r.model ?? r.binding }}<template v-if="r.served.length"> *</template>
          </div>
          <div class="text-xs text-faint">{{ r.binding }}</div>
        </td>
        <td class="py-1 pl-3 text-right tabular-nums">{{ r.calls }}</td>
        <td class="py-1 pl-3 text-right whitespace-nowrap tabular-nums">
          <template v-if="r.cost === null">
            <span class="text-faint" title="no cost figure for these calls">—</span>
          </template>
          <template v-else>
            <span v-if="r.basis && MARK[r.basis]" class="text-faint" :title="word('cost-basis', r.basis)">{{ MARK[r.basis] }}</span
            >{{ money(r.cost) }}
          </template>
        </td>
      </tr>
      <tr v-if="!rows.length">
        <td colspan="3" class="py-1 text-muted-foreground">No model has been called yet.</td>
      </tr>
    </tbody>
    <tfoot>
      <tr v-if="status.console" class="border-t border-border">
        <td colspan="2" class="pt-1.5">Answers to you, outside the ceiling</td>
        <td class="pt-1.5 text-right whitespace-nowrap tabular-nums">{{ money(status.console) }}</td>
      </tr>
      <tr :class="cn('border-t border-border', rows.length ? '' : 'hidden')">
        <td class="pt-1.5 font-medium">The run</td>
        <td />
        <td class="pt-1.5 text-right whitespace-nowrap tabular-nums">
          {{ money(status.cost) }}<template v-if="status.ceiling"> of {{ money(status.ceiling) }}</template>
        </td>
      </tr>
      <tr v-if="status.no_cost_calls">
        <td colspan="3" class="pt-1 text-xs text-faint">{{ status.no_cost_calls }} call(s) without a cost figure</td>
      </tr>
    </tfoot>
  </table>
</template>
