<script setup lang="ts">
// What Path counts and does not draw, closed until it is pressed: the accesses on no way shown, host by host, and the steps
// in the folded middle of a way the page does not hold.
import { computed, ref } from 'vue'
import { Button } from '@/components/ui/button'
import { engPath, get } from '@/lib/api'
import { gainWords, type Gained } from '@/lib/draw'
import { useEngagement } from '@/lib/engagement'
import { plural } from '@/lib/format'
import { useGrouped, type Grouped } from '@/lib/grouped'
import type { PathModel } from '@/lib/path'
import { word } from '@/lib/words'

type Line = Gained & { id: string; accounts: string[]; more: number; claimed: boolean; lost: string }
const props = defineProps<{ model: PathModel }>()
const open = ref(false)
const { eng, follow } = useEngagement()
const list = useGrouped<Line, Grouped<Line>>((asked) => get(`${engPath(eng)}/frags/accesses`, asked))
follow(list)
const groups = computed(() =>
  (list.data.value?.groups ?? []).map((g) => {
    const hosts: { host: string; lines: Line[] }[] = []
    for (const x of g.rows) {
      if (hosts.at(-1)?.host !== x.host) hosts.push({ host: x.host, lines: [] })
      hosts.at(-1)!.lines.push(x)
    }
    return { ...g, hosts }
  }),
)
const what = (x: Line) => (x.kind === 'access' ? `${x.service || 'machine'} ${word('foothold-level', x.level ?? '')}` : gainWords(x))
const ends = computed(() => props.model.goals.length + props.model.steps.filter((s) => s.end).length)
</script>

<template>
  <div class="mx-2.5 mb-2.5 rounded-lg border border-dashed border-input text-xs text-muted-foreground">
    <button type="button" :aria-expanded="open" class="w-full rounded-lg px-3 py-[7px] text-left focus-visible:outline-2 focus-visible:outline-ring" @click="open = !open">
      {{ open ? '▾' : '▸' }}
      <template v-if="model.others.accesses">
        <b class="font-semibold text-foreground">{{ plural(model.others.accesses, 'other access', 'other accesses') }}</b> on {{ plural(model.others.hosts, 'host') }}{{ ends ? ', which led to no end shown here' : '' }}
      </template>
      <template v-if="model.folded">{{ model.others.accesses ? ', and ' : '' }}{{ plural(model.folded, 'step') }} folded out of a long way</template>
    </button>
    <div v-if="open" class="px-3 pt-1 pb-2.5">
      <p v-if="list.error.value" class="text-bad">{{ list.error.value }}</p>
      <section v-for="g in groups" :key="g.key" class="mt-1">
        <h3 v-if="g.key === 'folded'" class="font-semibold text-foreground">Folded out of a long way</h3>
        <ul class="columns-[250px] gap-6">
          <li v-for="(h, i) in g.hosts" :key="i" class="break-inside-avoid py-1 wrap-anywhere">
            <b class="block font-semibold text-foreground">{{ h.host }}</b>
            <span v-for="x in h.lines" :id="`line-${x.id}`" :key="x.id" tabindex="-1" class="block outline-none">
              {{ what(x) }}{{ x.accounts.length ? ` as ${x.accounts.join(', ')}` : '' }}{{ x.more ? ` +${x.more}` : '' }}{{ x.claimed ? ', only a session says so' : '' }}{{ x.lost ? `, lost: ${x.lost}` : '' }}
            </span>
          </li>
        </ul>
        <Button v-if="g.left" type="button" variant="outline" size="sm" class="mt-2" @click="list.more(g.key)">{{ g.left }} more</Button>
      </section>
    </div>
  </div>
</template>
