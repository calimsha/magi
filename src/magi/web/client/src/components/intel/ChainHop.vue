<script setup lang="ts">
// One link of the chain. Its credential is a reference, never a value. Its texts are a worker's and are drawn as text.
import { RouterLink } from 'vue-router'
import { Chip, Fact, Facts } from '@/components/ui/list'
import type { PathHop } from '@/lib/activity'
import { LINK_TONE } from '@/lib/chain'
import { useEngagement } from '@/lib/engagement'
import { findingPath } from '@/lib/findings'
import { word } from '@/lib/words'

defineProps<{ from: string; to: string; hop: PathHop }>()
const { eng } = useEngagement()
</script>

<template>
  <Facts>
    <Fact label="From">{{ from }}</Fact>
    <Fact label="To">{{ to }}</Fact>
    <Fact label="How">{{ hop.via || 'no technique recorded' }}</Fact>
    <Fact label="Stands"><Chip v-if="hop.status" :tone="LINK_TONE[hop.status]">{{ word('link-status', hop.status) }}</Chip><template v-else>no status recorded</template></Fact>
    <Fact v-if="hop.credential" label="Credential"><code class="font-mono text-[13px] text-code">{{ hop.credential }}</code></Fact>
    <Fact v-if="hop.finding" label="Finding"><RouterLink :to="findingPath(eng, hop.finding)" class="text-primary hover:underline">{{ hop.finding }}</RouterLink></Fact>
  </Facts>
</template>
