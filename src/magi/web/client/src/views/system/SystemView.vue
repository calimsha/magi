<script setup lang="ts">
// The System page: whether the stack, the runners and the host agent are well, with the actions on each. They are read
// apart, so a slow Docker or host agent holds back only what is read from it.
import { computed } from 'vue'
import { RouterLink } from 'vue-router'
import AgentCard from '@/components/system/AgentCard.vue'
import HealthSummary from '@/components/system/HealthSummary.vue'
import ModelsCard from '@/components/system/ModelsCard.vue'
import PruneCard from '@/components/system/PruneCard.vue'
import RunnersCard from '@/components/system/RunnersCard.vue'
import StackCard from '@/components/system/StackCard.vue'
import { provideSystem } from '@/lib/system'

const sys = provideSystem()
const live = computed(() => sys.live.data.value?.live ?? [])
</script>

<template>
  <div class="mx-auto max-w-7xl px-6 pt-6 pb-12 lg:px-10">
    <header class="mb-6">
      <h1 class="display text-xl font-semibold">System</h1>
      <p class="mt-1 text-sm text-muted-foreground">
        The stack, the runners and the host agent, with the actions behind them. What you did stands in the
        <RouterLink to="/audit" class="text-primary hover:underline">audit log</RouterLink>.
      </p>
    </header>

    <section v-if="live.length" class="relative mb-6 overflow-hidden rounded-lg border border-warn/40 bg-card">
      <div class="hazard absolute inset-y-0 left-0 w-1" />
      <div class="py-3 pr-5 pl-6 text-sm">
        <p class="font-medium text-warn">Live work: {{ live.join(', ') }}</p>
        <p class="mt-1 text-muted-foreground">
          What would end its sessions, or share the runners with them, asks for your reason meanwhile, which the audit log
          records. Old sessions cannot be deleted until it ends.
        </p>
      </div>
    </section>

    <HealthSummary class="mb-10" />

    <div class="grid gap-10 lg:grid-cols-[minmax(0,1fr)_340px]">
      <div class="min-w-0 space-y-10">
        <RunnersCard />
        <ModelsCard />
        <StackCard />
      </div>
      <aside class="space-y-8">
        <AgentCard />
        <PruneCard />
      </aside>
    </div>

  </div>
</template>
