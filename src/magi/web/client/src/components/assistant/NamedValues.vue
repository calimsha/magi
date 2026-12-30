<script setup lang="ts">
// The arguments of an action, each by its name on the action's form, a directive's by the page's word for it.
import { Fact, Facts } from '@/components/ui/list'
import type { Candidate } from '@/lib/actions'
import type { Named } from '@/lib/assistant'
import { valueWords, word } from '@/lib/words'

/** `names`: what each argument may name, which gives an id its name. */
defineProps<{ values: Named[]; names?: Record<string, Candidate[]> }>()
</script>

<template>
  <Facts v-if="values.length">
    <Fact v-for="x in values" :key="x.name" :label="x.label ?? word('directive-argument', x.name)">
      <p v-for="(v, i) in Array.isArray(x.value) ? x.value : [x.value]" :key="i" class="wrap-anywhere whitespace-pre-wrap">{{ valueWords(x.name, v, names) }}</p>
    </Fact>
  </Facts>
</template>
