<script setup lang="ts">
// The declared scope (scope.in and scope.out) and the standing rules, which answer destinations outside both.
import { reactive } from 'vue'
import Action from '@/components/action/Action.vue'
import { Button } from '@/components/ui/button'
import { Chip, FIELD } from '@/components/ui/list'
import { act } from '@/lib/act'
import type { Given } from '@/lib/actions'
import { useEngagement } from '@/lib/engagement'
import type { EngSettings, ScopeEntry, ScopeRule } from '@/lib/settings'
import { cn } from '@/lib/utils'
import { whyNot } from './helpers'

const props = defineProps<{ model: EngSettings }>()
const emit = defineEmits<{ changed: [] }>()
const { eng } = useEngagement()

type Section = 'in' | 'out'
// `entry` and `list`: what the forms that add an entry or a list of hosts need not ask
const LISTS: { section: Section; title: string; empty: string; add: string; import: string; entry: Given; list: Given }[] = [
  {
    section: 'in',
    title: 'In scope',
    empty: 'scope.in is empty: nothing may be targeted.',
    add: 'Add to the scope',
    import: 'Import a list of hosts',
    entry: { section: 'in' },
    list: { out: 'no' },
  },
  {
    section: 'out',
    title: 'Out of scope',
    empty: 'Nothing excluded.',
    add: 'Exclude from the scope',
    import: 'Exclude a list of hosts',
    entry: { section: 'out', first: 'no' },
    list: { out: 'yes', first: 'no' },
  },
]
const entries = (s: Section): ScopeEntry[] => (s === 'in' ? props.model.scope_in : props.model.scope_out)
const why = (slug: string) => whyNot(props.model.a, slug)

/** Why the last removal or pin of a list was refused. */
const refused = reactive<Record<Section | 'rule', string>>({ in: '', out: '', rule: '' })
async function run(at: Section | 'rule', slug: string, args: Record<string, string>, confirm?: string) {
  refused[at] = ''
  const r = await act(eng, slug, args, { a: props.model.a[slug], confirm })
  if (r?.ok) emit('changed')
  else refused[at] = r?.message ?? ''
  return r?.ok
}

// `scope-add` of a listed repository with `@<commit>` pins it, and without one it follows its default branch.
const pins = reactive<Record<string, string>>({})
async function pin(e: ScopeEntry, commit = '') {
  if (await run('in', 'scope-add', { section: 'in', kind: 'repo', entry: commit ? `${e.value}@${commit}` : e.value })) pins[e.id] = ''
}

const removeEntry = (section: Section, e: ScopeEntry) =>
  run(
    section,
    'scope-remove',
    { section, entry: e.id },
    section === 'in' ? `Remove ${e.id} from scope.in? Workers may no longer reach it.` : undefined,
  )

/** What removing a rule asks. The engagement.yaml entry that lists its destination stays. */
const ruleAsk = (r: ScopeRule) =>
  r.group.length
    ? `Open ${r.group.length} host(s) again, closed together? ${r.group.join(', ')}`
    : `Remove the ${r.action} rule for ${r.host}?` +
      (r.entry
        ? ` ${r.entry} stays in scope.${r.listed}; remove that entry too to ${r.listed === 'in' ? 'revoke it.' : 'lift the refusal.'}`
        : '')
const removeRule = (r: ScopeRule) => run('rule', 'scope-rule', { action: 'remove', host: r.host }, ruleAsk(r))
</script>

<template>
  <div class="space-y-6">
    <p class="text-sm leading-relaxed text-muted-foreground">
      <code class="font-mono text-code">scope.in</code> entries are targets, but for two kinds: an
      <code class="font-mono text-code">ad_domain</code>, an Active Directory domain, puts the names under it in scope and makes
      none of them a target, and an <code class="font-mono text-code">asn</code> is worked through the prefixes recorded from it.
      <code class="font-mono text-code">scope.out</code> entries are refused even inside a
      <code class="font-mono text-code">scope.in</code> entry; rules answer destinations outside both. A rule from a scope gate
      decision or added here also lists its destination above (allow in <code class="font-mono text-code">scope.in</code>, deny in
      <code class="font-mono text-code">scope.out</code>); a ctf auto-scope rule (lab address on first contact) is a rule only.
      Removing a rule leaves its entry: remove that above. An allow you remove is not added again on contact: allow the host or
      list it above to bring it back.
    </p>

    <section v-for="l in LISTS" :key="l.section" class="rounded-lg border border-border bg-card p-4">
      <h2 class="mb-2 flex items-center gap-2 text-sm font-semibold">
        {{ l.title }}
        <span class="rounded-full bg-muted px-1.5 text-xs font-normal text-foreground">{{ entries(l.section).length }}</span>
      </h2>
      <ul v-if="entries(l.section).length" class="divide-y divide-border rounded-md border border-border">
        <li v-for="e in entries(l.section)" :key="e.id" class="flex items-start gap-3 px-3 py-2">
          <Chip>{{ e.kind }}</Chip>
          <div class="min-w-0 flex-1">
            <code class="font-mono text-sm break-all">{{ e.value }}</code>
            <Chip v-if="e.first" tone="ok" class="ml-2" title="Its hosts stand at the top of the list of hosts">named first</Chip>
            <p v-if="e.note" class="text-xs text-muted-foreground">{{ e.note }}</p>
            <form
              v-if="e.kind === 'repo' && l.section === 'in'"
              class="mt-1.5 flex flex-wrap items-center gap-2"
              @submit.prevent="pin(e, (pins[e.id] ?? '').trim())"
            >
              <span class="text-xs text-muted-foreground">
                audited at
                <code v-if="e.commit" class="font-mono text-code">{{ e.commit }}</code>
                <template v-else>its default branch's head</template>
              </span>
              <input
                v-model="pins[e.id]"
                type="text"
                autocomplete="off"
                spellcheck="false"
                :aria-label="`Commit to audit ${e.value} at`"
                placeholder="sha or tag"
                :class="cn(FIELD, 'h-7 w-44 font-mono text-xs')"
              />
              <Button type="submit" size="xs" variant="outline" :disabled="!!why('scope-add') || !(pins[e.id] ?? '').trim()">Pin</Button>
              <Button v-if="e.commit" type="button" size="xs" variant="ghost" :disabled="!!why('scope-add')" @click="pin(e)">
                Follow default branch
              </Button>
            </form>
          </div>
          <Button
            variant="ghost"
            size="xs"
            :disabled="!!why('scope-remove')"
            :aria-label="`Remove ${e.id} from scope.${l.section}`"
            @click="removeEntry(l.section, e)"
            >Remove</Button
          >
        </li>
      </ul>
      <p v-else class="text-sm text-muted-foreground">{{ l.empty }}</p>
      <p v-if="why('scope-remove') && entries(l.section).length" class="mt-2 text-xs text-muted-foreground">
        Removing is unavailable: {{ why('scope-remove') }}
      </p>

      <div class="mt-3 flex flex-wrap items-center gap-2">
        <template v-if="!why('scope-add')">
          <Action :action="model.a['scope-add']!" :given="l.entry" @done="emit('changed')">{{ l.add }}</Action>
          <Action :action="model.a['scope-import']!" :given="l.list" @done="emit('changed')">{{ l.import }}</Action>
        </template>
        <span v-else class="text-xs text-muted-foreground">Adding is unavailable: {{ why('scope-add') }}</span>
      </div>
      <p v-if="refused[l.section]" role="alert" class="mt-2 text-sm text-bad">{{ refused[l.section] }}</p>
    </section>

    <section class="rounded-lg border border-border bg-card p-4">
      <h2 class="mb-2 flex items-center gap-2 text-sm font-semibold">
        Rules
        <span class="rounded-full bg-muted px-1.5 text-xs font-normal text-foreground">{{ model.scope_rules.length }}</span>
      </h2>
      <ul v-if="model.scope_rules.length" class="divide-y divide-border rounded-md border border-border">
        <li v-for="r in model.scope_rules" :key="r.host" class="flex items-start gap-3 px-3 py-2">
          <Chip :tone="r.action === 'allow' ? 'ok' : 'bad'">{{ r.action }}</Chip>
          <div class="min-w-0 flex-1">
            <code class="font-mono text-sm break-all">{{ r.host }}</code>
            <p v-if="r.note" class="text-xs text-muted-foreground">{{ r.note }}</p>
          </div>
          <Button
            variant="ghost"
            size="xs"
            :disabled="!!why('scope-rule')"
            :aria-label="`Remove the ${r.action} rule for ${r.host}`"
            @click="removeRule(r)"
            >Remove</Button
          >
        </li>
      </ul>
      <p v-else class="text-sm text-muted-foreground">No rules yet.</p>

      <div class="mt-3">
        <Action v-if="!why('scope-rule')" :action="model.a['scope-rule']!" :given="{}" @done="emit('changed')" />
        <span v-else class="text-xs text-muted-foreground">Ruling is unavailable: {{ why('scope-rule') }}</span>
      </div>
      <p v-if="refused.rule" role="alert" class="mt-2 text-sm text-bad">{{ refused.rule }}</p>
    </section>
  </div>
</template>
