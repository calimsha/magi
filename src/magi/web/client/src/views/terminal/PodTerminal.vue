<script setup lang="ts">
// A container's shell in the browser: xterm over the socket that the entry at `source` names. While a run is live on
// the pod no socket is opened until the operator acknowledges the warning, and the server refuses one that does not say
// so. A reconnect reads the entry again, so a run that went live in the meantime brings the warning.
import { FitAddon } from '@xterm/addon-fit'
import { WebglAddon } from '@xterm/addon-webgl'
import { Terminal, type ITheme } from '@xterm/xterm'
import '@xterm/xterm/css/xterm.css'
import { nextTick, onBeforeUnmount, onMounted, ref, watch } from 'vue'
import { Button } from '@/components/ui/button'
import { get } from '@/lib/api'
import { reason, type TerminalEntry } from '@/lib/assistant'
import { scheme } from '@/lib/theme'
import ManualGate from './ManualGate.vue'

const props = defineProps<{ source: string }>()

type Phase = 'idle' | 'connecting' | 'open' | 'closed' | 'refused'
const FONT = '"JetBrains Mono Variable", ui-monospace, monospace'

const entry = ref<TerminalEntry | null>(null)
const error = ref<string | null>(null)
const acked = ref(false)
const live = ref(false) // the terminal is on show, which says nothing of a live run
const phase = ref<Phase>('idle')
const host = ref<HTMLElement | null>(null)

let term: Terminal | null = null
let socket: WebSocket | null = null
let observer: ResizeObserver | null = null
let attempt = 0 // the number of the latest connect, at which an older one stops
let gone = false // the page was left

// The Alt+arrows as xterm sends them. The pod's zsh binds only the Ctrl+arrows, so each is sent as its Ctrl+arrow.
const ALT_ARROWS = [...'ABCD'].map((key) => `\u001b[1;3${key}`)

/** The terminal's colours, since its renderer reads no CSS. Each variable is resolved through an element's `color`, so
 * that a `light-dark()` value gives the colour in force. */
function termTheme(): ITheme {
  const probe = document.body.appendChild(document.createElement('span'))
  const colour = (name: string, fallback: string) => {
    probe.style.color = `var(${name}, ${fallback})`
    return getComputedStyle(probe).color
  }
  const theme = {
    background: colour('--background', '#000000'),
    foreground: colour('--foreground', '#f2e9dc'),
    cursor: colour('--primary', '#ff7a00'),
    selectionBackground: colour('--primary', '#ff7a00').replace(/^rgb\((.*)\)$/, 'rgba($1, 0.4)'),
  }
  probe.remove()
  return theme
}
watch(scheme, () => {
  if (term) term.options.theme = termTheme()
})

function disconnect() {
  observer?.disconnect()
  observer = null
  const s = socket
  socket = null
  if (s) {
    s.onopen = s.onmessage = s.onclose = null // closed on purpose, so its end is not reported
    s.close()
  }
  term?.dispose()
  term = null
}

async function connect(path: string) {
  const mine = ++attempt
  disconnect()
  live.value = true
  phase.value = 'connecting'
  await nextTick()
  await document.fonts.load(`13px ${FONT}`).catch(() => undefined) // the cell size is measured at open()
  const el = host.value
  if (gone || mine !== attempt || !el) return
  const t = new Terminal({ cursorBlink: true, fontSize: 13, fontFamily: FONT, theme: termTheme() })
  const fit = new FitAddon()
  t.loadAddon(fit)
  // Loaded before `open`, or xterm draws with its DOM renderer, whose styles the CSP refuses: no colours, no cursor and
  // no monospace grid. A browser without WebGL2 gets that one.
  t.loadAddon(new WebglAddon())
  t.open(el)
  fit.fit()
  const ws = new WebSocket(`${location.protocol === 'https:' ? 'wss:' : 'ws:'}//${location.host}${path}`)
  ws.binaryType = 'arraybuffer'
  let opened = false
  const resize = () => {
    if (ws.readyState === WebSocket.OPEN) ws.send(`\x01resize:${t.cols}x${t.rows}`)
  }
  ws.onopen = () => {
    opened = true
    phase.value = 'open'
    resize()
    t.focus()
  }
  ws.onmessage = (e) => t.write(typeof e.data === 'string' ? e.data : new Uint8Array(e.data as ArrayBuffer))
  ws.onclose = () => {
    phase.value = opened ? 'closed' : 'refused'
    t.write(opened ? '\r\n[connection closed]\r\n' : '\r\n[connection refused]\r\n')
  }
  t.onData((d) => {
    if (ws.readyState === WebSocket.OPEN) ws.send(ALT_ARROWS.includes(d) ? d.replace(';3', ';5') : d)
  })
  t.onResize(resize)
  observer = new ResizeObserver(() => fit.fit())
  observer.observe(el)
  term = t
  socket = ws
}

async function start() {
  attempt += 1
  disconnect()
  error.value = null
  acked.value = false
  live.value = false
  phase.value = 'idle'
  let found: TerminalEntry
  try {
    found = await get<TerminalEntry>(props.source)
  } catch (e) {
    error.value = reason(e)
    return
  }
  entry.value = found
  if (!found.runs.length) await connect(found.ws_path)
}

async function acknowledge() {
  if (!entry.value) return
  acked.value = true
  await connect(entry.value.ws_ack_path)
}

onMounted(start)
onBeforeUnmount(() => {
  gone = true
  attempt += 1
  disconnect()
})
</script>

<template>
  <div class="mx-auto max-w-7xl px-6 py-8 lg:px-10">
    <div class="mb-4 flex flex-wrap items-baseline gap-x-3">
      <h2 class="display text-sm font-semibold text-muted-foreground">Terminal</h2>
      <code v-if="entry" class="font-mono text-sm text-foreground/90">{{ entry.pod }}</code>
      <span v-if="phase === 'connecting'" class="text-xs text-muted-foreground">connecting…</span>
    </div>

    <p v-if="error" class="text-sm text-bad">{{ error }}</p>
    <ManualGate v-else-if="entry && entry.runs.length && !acked" entry="terminal" :runs="entry.runs">
      <Button @click="acknowledge">I understand — take manual control</Button>
    </ManualGate>

    <!-- the padding is on the frame, since `fit` would count padding on `host` as room for rows -->
    <div v-show="live" class="overflow-hidden rounded-lg border border-border bg-background p-2">
      <div ref="host" class="h-[calc(100dvh_-_14.5rem)] min-h-76" />
    </div>
    <div v-if="phase === 'closed' || phase === 'refused'" class="mt-3 flex flex-wrap items-center gap-3 text-sm text-muted-foreground">
      <span v-if="phase === 'closed'">The connection closed.</span>
      <span v-else>MAGI opened no connection: a run may have gone live since you opened this page.</span>
      <Button size="sm" variant="outline" @click="start">Reconnect</Button>
    </div>
  </div>
</template>

<!-- xterm colours its scrollbar with a <style> element, which the CSP refuses, so the colours are set here -->
<style>
.xterm .xterm-scrollable-element > .scrollbar > .slider {
  background: color-mix(in srgb, var(--foreground) 20%, transparent);
}
.xterm .xterm-scrollable-element > .scrollbar > .slider:hover {
  background: color-mix(in srgb, var(--foreground) 40%, transparent);
}
.xterm .xterm-scrollable-element > .scrollbar > .slider.active {
  background: color-mix(in srgb, var(--foreground) 50%, transparent);
}
</style>
