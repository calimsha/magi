<script setup lang="ts">
// The Planner tab: the plan, the planner's thread and the input. A `/` line runs at once, even while the planner takes
// no messages. What the planner proposes runs only once the operator approves its card.
import { useResizeObserver } from '@vueuse/core'
import { computed, nextTick, onMounted, ref, useTemplateRef, watch } from 'vue'
import { useRouter } from 'vue-router'
import Composer from '@/components/assistant/Composer.vue'
import ThreadLine from '@/components/assistant/ThreadLine.vue'
import PlanPanel from '@/components/plan/PlanPanel.vue'
import { say } from '@/lib/act'
import { ApiError } from '@/lib/api'
import { answerWaiting, loadThread, reason, recall, remember, routeOf, runTyped, sendMessage, type ThreadLine as Line } from '@/lib/assistant'
import { useEngagement } from '@/lib/engagement'
import { plural } from '@/lib/format'
import { useResource } from '@/lib/live'
import { refreshShell } from '@/lib/shell'

const { eng, frame, signals } = useEngagement()
const router = useRouter()

const MORE = 30 // the lines a press of "Earlier" brings
const refused = ref('') // why no turn can start, though the thread takes messages
const sending = ref(false)
const draft = ref('')
const composer = useTemplateRef<InstanceType<typeof Composer>>('composer')

// a read of the thread starts at the first line on show, `from`, and brings `more` lines before it
let from = ''
let more = 0
const thread = useResource(() => loadThread(eng, from, more))
const t = computed(() => thread.data.value)
const lines = computed(() => t.value?.messages ?? [])

// a half-typed message is kept across a reload, but never a `/` line, which may carry a secret
const draftKey = `magi-draft:${eng.type}/${eng.slug}`
watch(draft, (v) => remember(draftKey, v.startsWith('/') ? '' : v))

// the thread keeps its end in view as it grows, until the operator scrolls up or opens a line
const box = useTemplateRef<HTMLElement>('box')
const list = useTemplateRef<HTMLElement>('list')
let stick = true
let top = 0
function onScroll() {
  const el = box.value
  if (!el) return
  if (el.scrollTop + el.clientHeight >= el.scrollHeight - 40) stick = true
  else if (el.scrollTop < top) stick = false // a scroll down is `follow`, or the operator on the way back to the end
  top = el.scrollTop
}
function toggled(open: boolean) {
  if (open) stick = false
  else void nextTick(onScroll)
}
function follow() {
  if (stick && box.value) box.value.scrollTop = box.value.scrollHeight
}
useResizeObserver(box, follow)
useResizeObserver(list, follow)

// a line that came after the page opened and answers the operator, a turn on his messages or a command, opens by itself
const seen = new Set<string>()
const young = new Set<string>()
const fresh = (l: Line) => young.has(l.id) && (l.cause === 'said' || l.role === 'command')

let gen = 0 // goes up when what made an answer impossible may have changed
let blocked = -1 // the generation whose answer was refused, in which none is asked again
let below = 0 // how far the end of the thread was below the scroll position at the last read
watch(
  thread.data,
  (now, was) => {
    if (!now) return
    below = (box.value?.scrollHeight ?? 0) - (box.value?.scrollTop ?? 0)
    // the lines that "Earlier" brought stand before the first one of the last read, and are not young
    if (was) now.messages.slice(now.messages.findIndex((l) => l.id === from) + 1).forEach((l) => seen.has(l.id) || young.add(l.id))
    now.messages.forEach((l) => seen.add(l.id))
    from = now.messages[0]?.id ?? ''
    if (was && was.takes !== now.takes) gen++
    if (!now.takes || !now.owed) refused.value = '' // the thread's `why` says it, or no message waits for a turn
  },
  { flush: 'sync' },
)

/** Brings earlier lines without moving those on show, and focuses the last one brought. */
async function earlier() {
  const first = from
  stick = false
  more = MORE
  const read = thread.reload()
  more = 0
  await read
  await nextTick()
  if (box.value) box.value.scrollTop = box.value.scrollHeight - below
  const at = lines.value.findIndex((l) => l.id === first)
  if (at > 0) document.getElementById(`line-${lines.value[at - 1]!.id}`)?.focus({ preventScroll: true })
}

// what a command can change besides the thread: the header's state and the Needs-you count
function refreshAround() {
  void frame.reload()
  void refreshShell()
}

/** Runs a `/` line or sends a message. The input keeps its text when the request itself fails, not when a command is
 * refused, since the thread records that. */
async function send(text: string) {
  const typed = text.startsWith('/')
  sending.value = true
  try {
    if (typed) {
      const r = await runTyped(eng, text)
      draft.value = ''
      if (r.redirect) {
        // the command archived or deleted the engagement
        say(r.message, !r.ok)
        void router.push(routeOf(r.redirect))
        return
      }
      refreshAround()
    } else {
      await sendMessage(eng, text)
      draft.value = ''
      gen++
    }
    stick = true
    await thread.reload()
  } catch (e) {
    say(`${typed ? 'Command' : 'Message'} failed: ${reason(e)}`, true)
  } finally {
    sending.value = false
  }
}

// While a message waits and no turn runs, the page asks after every read of the thread to have it answered, so one that
// a stopped or dead run left is answered too. Outside a run the call returns once a turn took it or after a time.
let kicking = false
async function kick() {
  if (kicking || blocked === gen || !t.value?.takes || !t.value.owed) return
  kicking = true
  const g = gen
  let outside = false
  try {
    outside = (await answerWaiting(eng)).by === 'outside'
    if (g === gen) refused.value = ''
  } catch (e) {
    // a 409 says why no turn can start; after any other failure the next read of the thread asks again
    if (g === gen && e instanceof ApiError && e.status === 409) {
      refused.value = reason(e)
      blocked = g
    }
  } finally {
    kicking = false
  }
  if (outside) void thread.reload()
}
watch(thread.loading, (reading) => reading || void kick())

async function decided(claimed: boolean) {
  await thread.reload()
  if (claimed) refreshAround()
}

// a signal that comes while a read is under way starts none, the next `tick` does
watch(
  () => [signals.tick, signals.write] as const,
  ([, write], [, was]) => {
    if (write !== was) gen++
    if (!thread.loading.value) void thread.reload()
  },
)

function edit(line: string) {
  draft.value = line
  composer.value?.focus()
}

onMounted(() => {
  draft.value = recall(draftKey)
  composer.value?.focus()
})
</script>

<template>
  <section class="flex h-[calc(100dvh-var(--frame))] min-h-96 flex-col" aria-label="The planner">
    <div class="mx-auto flex max-h-1/2 w-full max-w-7xl shrink-0 flex-col px-6 pt-4 lg:px-10">
      <PlanPanel class="overflow-y-auto" />
    </div>

    <div ref="box" tabindex="0" class="relative min-h-0 flex-1 overflow-y-auto outline-none focus-visible:outline-2 focus-visible:-outline-offset-2 focus-visible:outline-ring" role="log" aria-label="The planner's thread" @scroll.passive="onScroll">
      <div ref="list" class="mx-auto w-full max-w-7xl px-6 py-3 lg:px-10">
        <p v-if="thread.error.value" class="mb-2 text-sm text-bad">The thread could not be read: {{ thread.error.value }}</p>
        <p v-if="!t" class="text-sm text-muted-foreground"><template v-if="!thread.error.value">Loading…</template></p>
        <p v-else-if="!lines.length" class="text-sm text-muted-foreground">
          {{ t.takes ? 'Nothing yet: ask the planner below, or it writes here as the run wakes it.' : 'Nothing yet: the planner writes here as the run wakes it.' }}
        </p>
        <div v-else class="rounded-lg border border-border bg-card">
          <button
            v-if="t.earlier"
            type="button"
            class="block min-h-9 w-full border-b border-border px-3 text-left text-[13px] text-primary hover:underline focus-visible:outline-2 focus-visible:-outline-offset-2 focus-visible:outline-ring"
            @click="earlier"
          >
            Earlier: {{ plural(t.earlier, 'line') }}<template v-if="t.earlier_open">, {{ t.earlier_open }} of them not settled</template>
          </button>
          <ThreadLine
            v-for="l in lines"
            :key="l.id"
            :eng="eng"
            :line="l"
            :fresh="fresh(l)"
            @toggled="toggled"
            @decided="(r) => decided(r.claimed)"
            @edit="edit"
            @reload="thread.reload"
          />
        </div>
      </div>
    </div>

    <div class="mx-auto w-full max-w-7xl shrink-0 px-6 pt-2 pb-4 lg:px-10">
      <Composer
        ref="composer"
        v-model="draft"
        :eng="eng"
        :busy="sending"
        to="the planner"
        :note="t && !t.takes ? t.why : refused && `No turn can answer your messages: ${refused}`"
        @send="send($event)"
      />
    </div>
  </section>
</template>
