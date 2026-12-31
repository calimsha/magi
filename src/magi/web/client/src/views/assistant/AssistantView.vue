<script setup lang="ts">
// The Planner tab: the conversation with the planner, over it where the run stands, under it the input. A `/` line runs
// at once, even while the planner takes no messages. What the planner proposes runs only once the operator approves its
// card. `#line-<id>` in the address opens the conversation at that record.
import { ArrowDown, ArrowUp } from '@lucide/vue'
import { useResizeObserver } from '@vueuse/core'
import { computed, nextTick, onMounted, ref, useTemplateRef, watch } from 'vue'
import { useRoute, useRouter } from 'vue-router'
import Composer from '@/components/assistant/Composer.vue'
import RunStatus from '@/components/assistant/RunStatus.vue'
import ThreadLine from '@/components/assistant/ThreadLine.vue'
import { Button } from '@/components/ui/button'
import { say } from '@/lib/act'
import { ApiError } from '@/lib/api'
import {
  answerWaiting,
  holds,
  inParts,
  isQuiet,
  loadThread,
  moment,
  reason,
  recall,
  remember,
  routeOf,
  runTyped,
  sendMessage,
  told,
  type ThreadLine as Line,
} from '@/lib/assistant'
import { useEngagement } from '@/lib/engagement'
import { useResource } from '@/lib/live'
import { refreshShell } from '@/lib/shell'

const { eng, frame, signals } = useEngagement()
const router = useRouter()
const route = useRoute()

const MORE = 30 // the lines a press of "Earlier" brings
const refused = ref('') // why no turn can start, though the thread takes messages
const sending = ref(false)
const draft = ref('')
const composer = useTemplateRef<InstanceType<typeof Composer>>('composer')

/** The record the address names. */
const named = () => /^#line-([0-9a-f]+)$/.exec(route.hash)?.[1] ?? ''
const aim = ref(named())

// a read of the thread starts at the first line on show, `from`, and brings `more` lines before it
let from = aim.value
let more = from ? MORE : 0
const thread = useResource(() => loadThread(eng, from, more))
const t = computed(() => thread.data.value)
const lines = computed(() => inParts(t.value?.messages ?? []))
/** A turn is at work, which reads a message that waits at its next step. */
const working = computed(() => !t.value?.owed && lines.value.some((l) => l.state === 'pending'))

// a half-typed message is kept across a reload, but never a `/` line, which may carry a secret
const draftKey = `magi-draft:${eng.type}/${eng.slug}`
watch(draft, (v) => remember(draftKey, v.startsWith('/') ? '' : v))

// the conversation keeps its end in view as it grows, until the operator scrolls up or opens a line
const box = useTemplateRef<HTMLElement>('box')
const list = useTemplateRef<HTMLElement>('list')
let stick = !aim.value
let top = 0
const atEnd = ref(true)
const above = ref(0) // the cards that wait for his decision and stand above the view, and those below it
const below = ref(0)
function cards(el: HTMLElement) {
  const view = el.getBoundingClientRect()
  const all = [...el.querySelectorAll<HTMLElement>('[data-asks]')]
  return {
    up: all.filter((c) => c.getBoundingClientRect().bottom < view.top + 48),
    down: all.filter((c) => c.getBoundingClientRect().top > view.bottom - 48),
  }
}
function look() {
  const el = box.value
  if (!el) return
  atEnd.value = el.scrollTop + el.clientHeight >= el.scrollHeight - 40
  const { up, down } = cards(el)
  above.value = up.length + (t.value?.earlier_asks ?? 0)
  below.value = down.length
}
function onScroll() {
  const el = box.value
  if (!el) return
  look()
  if (atEnd.value) stick = true
  else if (el.scrollTop < top) stick = false // a scroll down is `follow`, or the operator on the way back to the end
  top = el.scrollTop
}
function toggled(open: boolean) {
  if (open) stick = false
  else void nextTick(onScroll)
}
function follow() {
  if (stick && box.value) box.value.scrollTop = box.value.scrollHeight
  look()
}
useResizeObserver(box, follow)
useResizeObserver(list, follow)

watch(lines, () => void nextTick(look))

function toEnd() {
  stick = true
  follow()
  composer.value?.focus()
}

/** Brings record `id` into view and opens it, reading back to it where it stands before the lines on show. */
async function goTo(id: string) {
  aim.value = id
  stick = false
  await nextTick()
  const at = lines.value.find((l) => holds(l, id))
  if (!at) return
  const line = document.getElementById(`line-${id}-turn`) ?? document.getElementById(`line-${id}-in`) ?? document.getElementById(`line-${at.id}`)
  line?.scrollIntoView({ block: 'center' })
  line?.closest('article')?.focus({ preventScroll: true })
}

/** Shows the nearest card that waits for him above the view, earlier lines read until they hold it, else the nearest
 * below. */
async function toCard() {
  const el = box.value!
  stick = false
  for (let n = -1; !cards(el).up.length && t.value?.earlier_asks && n !== t.value.earlier; ) {
    n = t.value.earlier
    await earlier()
  }
  const { up, down } = cards(el)
  const card = up.at(-1) ?? down[0]
  card?.scrollIntoView({ block: 'center' })
  card?.focus({ preventScroll: true })
}

// a line that came after the page opened and answers the operator, a turn on his messages or a command, opens by itself
const seen = new Set<string>()
const young = new Set<string>()
const fresh = (l: Line) => young.has(l.id) && (l.cause === 'said' || l.role === 'command')

let gen = 0 // goes up when what made an answer impossible may have changed
let blocked = -1 // the generation whose answer was refused, in which none is asked again
let under = 0 // how far the end of the conversation was below the scroll position at the last read
watch(
  thread.data,
  (now, was) => {
    if (!now) return
    under = (box.value?.scrollHeight ?? 0) - (box.value?.scrollTop ?? 0)
    // the lines that "Earlier" brought stand before the first one of the last read, and are not young
    if (was) now.messages.slice(now.messages.findIndex((l) => l.id === from) + 1).forEach((l) => seen.has(l.id) || young.add(l.id))
    now.messages.forEach((l) => seen.add(l.id))
    from = now.messages[0]?.id ?? ''
    if (was && was.takes !== now.takes) gen++
    if (!now.takes || !now.owed) refused.value = '' // the thread's `why` says it, or no message waits for a turn
  },
  { flush: 'sync' },
)

/** Brings earlier lines without moving those on show, and focuses the last one brought. What it brings is old, so it is
 * not announced (`quiet`). */
const quiet = ref(false)
async function earlier() {
  const first = from
  stick = false
  quiet.value = true
  more = MORE
  const read = thread.reload()
  more = 0
  await read
  await nextTick()
  if (box.value) box.value.scrollTop = box.value.scrollHeight - under
  quiet.value = false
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
    composer.value?.focus()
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
/** After an answer on a question's card, whose command said `message`. */
function answered(message: string) {
  say(message)
  void decided(true)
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

/** Whether a line opens a new moment: the first one, one of another day, or one an hour after the line before it. */
const opens = (i: number) => {
  const [was, now] = [lines.value[i - 1]?.ts, lines.value[i]?.since ?? lines.value[i]?.ts]
  return !!now && (!was || was.slice(0, 10) < now.slice(0, 10) || Date.parse(now) - Date.parse(was) > 3_600_000)
}
/** Whether the line after one is quiet and follows a quiet one, or the one under an answer, and so stands close. */
const close = (i: number) => {
  const [line, next] = [lines.value[i], lines.value[i + 1]]
  return !!line && !!next && isQuiet(next) && (isQuiet(line) || (line.role === 'planner' && told(line)))
}

// the address names a record: the first read starts there, and one named later is gone to from where he is
watch(
  () => t.value !== null,
  async (read) => {
    more = 0
    if (read && aim.value) await goTo(aim.value)
  },
)
watch(
  () => route.hash,
  async () => {
    const id = named()
    if (!id) return
    from = id
    more = MORE
    await thread.reload()
    more = 0
    await goTo(id)
  },
)

onMounted(() => {
  draft.value = recall(draftKey)
  if (!aim.value) composer.value?.focus()
})
</script>

<template>
  <section class="flex h-[calc(100dvh-var(--frame))] min-h-96 flex-col" aria-label="The conversation with the planner">
    <RunStatus />

    <div
      ref="box"
      tabindex="0"
      class="relative min-h-0 flex-1 overflow-y-auto outline-none focus-visible:outline-2 focus-visible:-outline-offset-2 focus-visible:outline-ring"
      role="log"
      :aria-live="quiet ? 'off' : 'polite'"
      aria-label="The conversation"
      @scroll.passive="onScroll"
    >
      <div ref="list" class="mx-auto flex min-h-full w-full max-w-[760px] flex-col justify-end px-4 pt-4 pb-12 sm:px-0">
        <p v-if="thread.error.value" class="mb-4 text-sm text-bad">The conversation could not be read: {{ thread.error.value }}</p>
        <p v-if="!t" class="text-sm text-muted-foreground"><template v-if="!thread.error.value">Loading…</template></p>
        <div v-else-if="!lines.length" class="my-auto text-center text-sm text-muted-foreground">
          <p class="text-base text-foreground">Nothing said yet</p>
          <p class="mt-1">{{ t.takes ? 'Ask the planner how the run goes, or tell it what you know.' : 'The planner takes no message now.' }}</p>
          <p class="mt-1">A line that starts with / runs a command, and @ names a target or a finding.</p>
        </div>
        <template v-else>
          <button
            v-if="t.earlier"
            type="button"
            class="mx-auto mb-4 min-h-9 rounded-md px-3 text-[13px] text-primary hover:underline focus-visible:outline-2 focus-visible:outline-ring"
            @click="earlier"
          >
            Show what was before
          </button>
          <template v-for="(l, i) in lines" :key="l.id">
            <p v-if="opens(i)" class="mb-4 text-center text-xs text-faint" aria-live="off">{{ moment((l.since ?? l.ts)!) }}</p>
            <ThreadLine
              :eng="eng"
              :line="l"
              :fresh="fresh(l)"
              :working="working"
              :aim="aim"
              :class="close(i) ? 'mb-1.5' : 'mb-5'"
              @toggled="toggled"
              @decided="(r) => decided(r.claimed)"
              @answered="answered"
              @edit="edit"
              @reload="thread.reload"
              @show="goTo"
            />
          </template>
        </template>
      </div>
    </div>

    <div class="relative mx-auto w-full max-w-[760px] shrink-0 px-4 pt-1 pb-4 sm:px-0">
      <div class="absolute inset-x-0 bottom-full z-10 mb-2 flex justify-center gap-2 px-4" aria-live="polite">
        <Button v-if="above || below" size="sm" class="h-9 rounded-full shadow-lg sm:h-8" @click="toCard">
          <component :is="above ? ArrowUp : ArrowDown" /> {{ above + below === 1 ? 'A decision waits for you' : `${above + below} decisions wait for you` }}
        </Button>
        <Button v-if="!atEnd" size="sm" variant="outline" class="h-9 rounded-full shadow-lg sm:h-8" @click="toEnd"><ArrowDown /> Newest</Button>
      </div>
      <Composer
        ref="composer"
        v-model="draft"
        :eng="eng"
        :busy="sending"
        :question="t?.planner_asks === 1"
        :note="t && !t.takes ? t.why : refused && `No turn can answer your messages: ${refused}`"
        @send="send($event)"
      />
    </div>
  </section>
</template>
