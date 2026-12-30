<script setup lang="ts">
// What is live, and whether the runners, the compose services and the host agent are well, each a tile that leads to
// its section.
import { computed } from 'vue'
import { RouterLink } from 'vue-router'
import { plural } from '@/lib/format'
import { useSystem, type Tone } from '@/lib/system'
import { cn } from '@/lib/utils'

interface Tile {
  label: string
  tone: Tone
  head: string
  sub: string
  to: string
}

const DOT: Record<Tone, string> = {
  ok: 'bg-ok shadow-[0_0_6px_var(--ok)]',
  warn: 'bg-warn',
  bad: 'bg-bad',
  muted: 'bg-faint',
}

const sys = useSystem()

/** A tile whose read has not answered: still reading, or why it could not. */
function pending(label: string, to: string, error: string | null): Tile {
  return error
    ? { label, tone: 'bad', head: 'Unavailable', sub: error, to }
    : { label, tone: 'muted', head: 'Reading…', sub: '', to }
}

const tiles = computed<Tile[]>(() => {
  const live = sys.live.data.value?.live
  const runners = sys.runners.data.value
  const stack = sys.compose.data.value
  const agent = sys.agent.data.value

  const work: Tile = !live
    ? pending('Live work', '#runners', sys.live.error.value)
    : live.length
      ? { label: 'Live work', tone: 'warn', head: `${plural(live.length, 'run')} live`, sub: live.join(', '), to: '#runners' }
      : { label: 'Live work', tone: 'ok', head: 'No run is live', sub: 'Updates and restarts are open', to: '#runners' }

  let run = pending('Runners', '#runners', sys.runners.error.value)
  if (runners) {
    const up = runners.runners.filter((r) => r.status === 'running').length
    const failing = runners.bindings.filter((b) => ['failed', 'failed once', 'unreadable'].includes(b.conform)).length
    const notes = [
      runners.error ? 'versions unknown' : '',
      runners.outdated.length ? `${runners.outdated.length} to update` : '',
      failing ? `${plural(failing, 'model')} failing` : '',
    ].filter(Boolean)
    run = {
      label: 'Runners',
      tone: runners.error || up < runners.runners.length ? 'bad' : notes.length ? 'warn' : 'ok',
      head: `${up} of ${runners.runners.length} running`,
      sub: notes.join(' · ') || 'Versions current, models conform',
      to: '#runners',
    }
  }

  let services = pending('Stack', '#stack', sys.compose.error.value)
  if (stack) {
    const up = stack.services.filter((s) => s.status === 'running').length
    services = stack.error
      ? { label: 'Stack', tone: 'warn', head: 'Services unknown', sub: 'The host agent does not answer', to: '#stack' }
      : {
          label: 'Stack',
          tone: up < stack.services.length ? 'bad' : 'ok',
          head: `${up} of ${plural(stack.services.length, 'service')} running`,
          sub: 'The compose project magi',
          to: '#stack',
        }
  }

  let host = pending('Host agent', '#agent', sys.agent.error.value)
  if (agent) {
    host = agent.agent.ok
      ? {
          label: 'Host agent',
          tone: 'ok',
          head: 'Answers',
          sub: `Exegol wrapper ${agent.wrapper.installed ?? '?'}${agent.wrapper.outdated ? ` → ${agent.wrapper.latest}` : ''}`,
          to: '#agent',
        }
      : { label: 'Host agent', tone: 'warn', head: 'Unreachable', sub: agent.agent.error ?? 'Pods cannot be created', to: '#agent' }
  }

  return [work, run, services, host]
})
</script>

<template>
  <div class="grid gap-3 sm:grid-cols-2 xl:grid-cols-4">
    <RouterLink
      v-for="t in tiles"
      :key="t.label"
      :to="{ hash: t.to }"
      class="block rounded-lg border border-border bg-card p-4 transition-colors hover:border-primary/50"
    >
      <div class="text-xs tracking-wider text-faint uppercase">{{ t.label }}</div>
      <div class="mt-1 flex items-center gap-2 text-base font-semibold">
        <span :class="cn('size-2 shrink-0 rounded-full', DOT[t.tone])" />
        {{ t.head }}
      </div>
      <p v-if="t.sub" class="mt-1 text-xs break-words text-muted-foreground">{{ t.sub }}</p>
    </RouterLink>
  </div>
</template>
