<script setup lang="ts">
// The form of a new engagement, which runs the registry's `new`. The scope is shown as the server will read it, and a
// line that does not read keeps the form from being sent.
import { ChevronDown, Rocket } from '@lucide/vue'
import { computed, nextTick, ref, watch } from 'vue'
import { RouterLink, useRouter } from 'vue-router'
import { Button, buttonVariants } from '@/components/ui/button'
import { say } from '@/lib/act'
import { command, get } from '@/lib/api'
import { useResource } from '@/lib/live'
import { refreshShell } from '@/lib/shell'
import { plural } from '@/lib/format'
import {
  scopePreview,
  ownerLabel,
  workLabel,
  type AgentModel,
  type CreateModel,
  type ScopeLine,
} from '@/lib/system'
import { cn, useDebounced } from '@/lib/utils'
import { choice, word } from '@/lib/words'
import ScopeReading from '@/views/create/ScopeReading.vue'

const SLUG = /^[a-z0-9][a-z0-9-]*$/
const MAX_UPLOAD = 1_000_000 // bytes: the largest VPN file the registry takes
const SCOPE_EXAMPLE =
  'host 10.0.0.5\ncidr 10.10.0.0/24\ndomain *.example.com\nad_domain corp.example.com\nurl https://app.example.com/\nrepo github.com/org/proj\nlocal_instance http://127.0.0.1:8080'
const CREDS_EXAMPLE = 'jdoe:Winter2026!\ntoken bearer-admin:eyJhbGciOi…\napi-key prod:sk_live_…'
const FIELD =
  'w-full rounded-md border border-input bg-background/60 px-3 text-sm placeholder:text-faint focus:border-ring focus:outline-none'
const NETWORKS = ['docker', 'nat', 'host']

const router = useRouter()
const model = useResource(() => get<CreateModel>('/api/create'))
const agent = useResource(() => get<AgentModel>('/api/system/agent'))
const m = computed(() => model.data.value)

const work = ref('')
const owner = ref('')
const slug = ref('')
const mode = ref('') // '' for the owner's default
const depth = ref('') // '' for the default of the kind of work and the owner
const scope = ref('')
const list = ref<File | null>(null)
const column = ref('')
const listFirst = ref(false)
const platform = ref('')
const ineligible = ref('')
const network = ref('docker')
const desktop = ref(true)
const up = ref(true)
const vpn = ref<File | null>(null)
const vpnAuth = ref<File | null>(null)
const brief = ref('')
const creds = ref('')
const busy = ref(false)
const error = ref<string | null>(null)
const slugEl = ref<HTMLInputElement | null>(null)

const w = computed(() => m.value?.works.find((x) => x.name === work.value) ?? null)
const o = computed(() => m.value?.owners.find((x) => x.name === owner.value) ?? null)
const pairDepth = computed(() => w.value?.depth[owner.value] ?? '')

// the form opens on the kind of work and the owner that the operator last worked on
watch(
  m,
  (v) => {
    if (v && !work.value) {
      work.value = v.default.work
      owner.value = v.default.owner
      void nextTick(() => slugEl.value?.focus())
    }
  },
  { immediate: true },
)
// a choice that the new owner or kind of work does not take is dropped
watch(owner, () => {
  if (!o.value?.modes.includes(mode.value)) mode.value = ''
})
watch(work, () => {
  if (!w.value?.per_finding) {
    platform.value = ''
    ineligible.value = ''
  }
})

const taken = computed(() => !!m.value?.taken.includes(`${o.value?.dir}/${slug.value}`))

// ---- the scope, as the server will read it
const lines = computed(() =>
  scope.value
    .split('\n')
    .map((l) => l.trim())
    .filter(Boolean),
)
const reading = ref<ScopeLine[]>([])
const readingError = ref<string | null>(null)
let seq = 0
const preview = useDebounced(async (mine: number) => {
  try {
    const entries = await scopePreview(work.value, lines.value)
    if (mine !== seq) return
    reading.value = entries
    readingError.value = null
  } catch (e) {
    if (mine === seq) readingError.value = e instanceof Error ? e.message : String(e)
  }
}, 350)
function read() {
  preview.cancel()
  const mine = ++seq
  if (!lines.value.length || !work.value) {
    reading.value = []
    readingError.value = null
    return
  }
  preview(mine)
}
watch([scope, work], read)
const unread = computed(() => reading.value.filter((e) => e.error).length)

// ---- files
function picked(e: Event) {
  return (e.target instanceof HTMLInputElement && e.target.files?.[0]) || null
}
const fileProblem = computed(() => {
  if (vpn.value && !/\.(ovpn|conf)$/i.test(vpn.value.name)) return 'A VPN config is an OpenVPN .ovpn or a WireGuard .conf file.'
  if ((vpn.value?.size ?? 0) > MAX_UPLOAD || (vpnAuth.value?.size ?? 0) > MAX_UPLOAD) return 'A VPN file may be 1 MB at most.'
  if (m.value && (list.value?.size ?? 0) > m.value.list_max) return `A list may be ${m.value.list_max / 1_000_000} MB at most.`
  return ''
})

// ---- what keeps Create from going ahead
const why = computed(() => {
  if (!w.value) return 'Pick a kind of work.'
  if (!o.value) return 'Say whose target it is.'
  if (!slug.value) return 'Name the engagement.'
  if (!SLUG.test(slug.value)) return 'A name is lowercase letters, digits and dashes, starting with a letter or digit.'
  if (taken.value) return `engagements/${o.value.dir}/${slug.value} exists already.`
  if (unread.value) return 'A scope line does not read: fix it or take it out.'
  return fileProblem.value
})

async function create() {
  if (why.value || busy.value) return
  busy.value = true
  error.value = null
  const form = new FormData()
  form.set('work', work.value)
  form.set('owner', owner.value)
  form.set('slug', slug.value)
  if (mode.value) form.set('mode', mode.value)
  if (depth.value) form.set('depth', depth.value)
  if (network.value !== 'docker') form.set('network', network.value)
  if (lines.value.length) form.set('scope', lines.value.join('\n'))
  if (desktop.value) form.set('desktop', '1')
  if (up.value) form.set('up', '1')
  if (w.value?.per_finding) {
    if (platform.value) form.set('platform', platform.value)
    if (ineligible.value.trim()) form.set('ineligible', ineligible.value)
  }
  if (brief.value.trim()) form.set('brief', brief.value)
  if (creds.value.trim()) form.set('creds', creds.value)
  if (vpn.value) form.set('vpn', vpn.value)
  if (vpnAuth.value) form.set('vpn_auth', vpnAuth.value)
  if (list.value) {
    if (column.value.trim()) form.set('column', column.value)
    if (listFirst.value) form.set('list_first', '1')
    form.set('list', list.value) // the last field, since the audit line reads only the start of a long form
  }
  const done = await command(null, 'new', form)
  busy.value = false
  if (!done.ok) {
    error.value = done.message
    return
  }
  say(done.message, !!done.incomplete)
  await refreshShell()
  const made = done.redirect?.engagement
  await router.push(made ? `/e/${made.type}/${made.slug}` : '/')
}
</script>

<template>
  <div class="mx-auto max-w-7xl px-6 pt-6 pb-12 lg:px-10">
    <header class="mb-6">
      <RouterLink to="/" class="text-xs text-muted-foreground hover:text-foreground">Engagements</RouterLink>
      <h1 class="display text-xl font-semibold">New engagement</h1>
    </header>

    <p v-if="model.error.value" class="text-bad">{{ model.error.value }}</p>
    <p v-else-if="!m" class="text-sm text-muted-foreground">Reading what an engagement can be…</p>

    <form v-else class="grid gap-10 lg:grid-cols-[minmax(0,1fr)_320px]" @submit.prevent="create">
      <div class="min-w-0 space-y-10">
        <section>
          <h2 class="mb-2 text-sm font-semibold">Kind of work</h2>
          <div role="radiogroup" aria-label="Kind of work" class="grid gap-3 sm:grid-cols-2 xl:grid-cols-3">
            <button
              v-for="x in m.works"
              :key="x.name"
              type="button"
              role="radio"
              :aria-checked="work === x.name"
              :class="
                cn(
                  'rounded-lg border p-4 text-left transition-colors',
                  work === x.name ? 'glow border-primary bg-primary/10' : 'border-border bg-card hover:border-primary/50',
                )
              "
              @click="work = x.name"
            >
              <span class="display text-sm font-semibold">{{ workLabel(x.name) }}</span>
              <span class="mt-1 block text-xs text-muted-foreground">{{ x.description }}</span>
            </button>
          </div>
        </section>

        <section>
          <h2 class="mb-2 text-sm font-semibold">Whose target</h2>
          <div role="radiogroup" aria-label="Whose target" class="grid gap-3 sm:grid-cols-2">
            <button
              v-for="x in m.owners"
              :key="x.name"
              type="button"
              role="radio"
              :aria-checked="owner === x.name"
              :class="
                cn(
                  'rounded-lg border p-4 text-left transition-colors',
                  owner === x.name ? 'glow border-primary bg-primary/10' : 'border-border bg-card hover:border-primary/50',
                )
              "
              @click="owner = x.name"
            >
              <span class="display text-sm font-semibold">{{ ownerLabel(x.name) }}</span>
              <span class="mt-1 block text-xs text-muted-foreground">{{ x.description }}</span>
            </button>
          </div>
        </section>

        <section>
          <h2 class="mb-2 text-sm font-semibold">Name, mode and depth</h2>
          <div class="grid gap-4 sm:grid-cols-2">
            <label class="grid gap-1.5 text-sm text-muted-foreground">
              Name
              <input
                ref="slugEl"
                v-model="slug"
                placeholder="lowercase-name"
                autocomplete="off"
                spellcheck="false"
                :class="cn(FIELD, 'h-9 font-mono text-foreground')"
              />
              <span class="text-xs text-faint">Lowercase letters, digits and dashes.</span>
            </label>
            <label class="grid gap-1.5 text-sm text-muted-foreground">
              Mode
              <select v-model="mode" :class="cn(FIELD, 'h-9 px-2 text-foreground')">
                <option value="">Owner default{{ o ? ` (${choice('mode', o.default_mode).label})` : '' }}</option>
                <option v-for="x in o?.modes ?? []" :key="x" :value="x">{{ choice('mode', x).label }}</option>
              </select>
              <span v-if="o" class="text-xs text-faint">{{ choice('mode', mode || o.default_mode).line }}</span>
            </label>
            <label class="grid gap-1.5 text-sm text-muted-foreground sm:col-span-2">
              Depth
              <select v-model="depth" :class="cn(FIELD, 'h-9 px-2 text-foreground')">
                <option value="">Default{{ pairDepth ? ` (${choice('depth', pairDepth).label})` : '' }}</option>
                <option v-for="x in m.depth.choices" :key="x" :value="x">{{ choice('depth', x).label }}</option>
              </select>
              <span class="text-xs text-faint">{{ choice('depth', depth || pairDepth).line }}</span>
            </label>
          </div>
          <p v-if="o" class="mt-3 text-xs text-faint">
            It will live in <code class="text-code">engagements/{{ o.dir }}/{{ slug || 'name' }}</code>.
          </p>
        </section>

        <section>
          <h2 class="mb-2 text-sm font-semibold">Scope</h2>
          <textarea
            v-model="scope"
            rows="7"
            :placeholder="SCOPE_EXAMPLE"
            spellcheck="false"
            :class="cn(FIELD, 'py-2 font-mono')"
          />
          <p class="mt-1.5 text-xs text-faint">
            One entry per line: host, cidr, domain, ad_domain, url, repo, local_instance or asn, or just the value. A bare
            dotted name is that host only; <code class="text-code">domain x</code> or
            <code class="text-code">*.x</code> covers subdomains. <code class="text-code">ad_domain x</code> is an Active
            Directory domain: the names under it are in scope and none is a target by it, so list the machines to work too.
            A repo is audited at its default branch's head; <code class="text-code">@&lt;sha&gt;</code> or
            <code class="text-code">@&lt;tag&gt;</code> after it pins that commit.
            <code class="text-code">first</code> before a line, as in <code class="text-code">first host x</code>, marks what the
            client named first: its hosts stand at the top of the list of hosts.
          </p>
          <div class="mt-3">
            <ScopeReading :entries="reading" :work="workLabel(work)" />
            <p v-if="readingError" class="text-xs text-muted-foreground">The lines could not be read now: {{ readingError }}</p>
          </div>
          <div class="mt-4 grid gap-4 sm:grid-cols-2">
            <label class="grid gap-1.5 text-sm text-muted-foreground">
              A list of hosts
              <input type="file" class="text-xs text-foreground" @change="list = picked($event)" />
              <span class="text-xs text-faint">
                One host, address or URL a line, or a CSV whose first line names its columns. Each host is one entry; the
                file is not kept.
              </span>
            </label>
            <label v-if="list" class="grid gap-1.5 text-sm text-muted-foreground">
              Column of the hosts
              <input v-model="column" autocomplete="off" spellcheck="false" :class="cn(FIELD, 'h-9 text-foreground')" />
              <span class="text-xs text-faint">
                For a CSV. Empty: the first of host, hostname, domain, name, url, ip and address whose cells are hosts. No
                other column is read.
              </span>
            </label>
            <label v-if="list" class="flex items-start gap-2.5 text-sm sm:col-span-2">
              <input v-model="listFirst" type="checkbox" class="mt-0.5 size-4 accent-primary" />
              <span>
                The client named these hosts first
                <span class="block text-xs text-muted-foreground">
                  Every host of the file stands at the top of the list of hosts. For a few hosts of a longer list, name them
                  above with <code class="text-code">first</code>.
                </span>
              </span>
            </label>
          </div>
        </section>

        <section v-if="w?.per_finding">
          <h2 class="mb-2 text-sm font-semibold">Report</h2>
          <div class="grid gap-4">
            <label class="grid max-w-xs gap-1.5 text-sm text-muted-foreground">
              Platform
              <select v-model="platform" :class="cn(FIELD, 'h-9 px-2 text-foreground')">
                <option value="">Default ({{ m.platform_default }})</option>
                <option v-for="p in m.platform.choices" :key="p" :value="p">{{ p }}</option>
              </select>
              <span class="text-xs text-faint">{{ m.platform.help }}</span>
            </label>
            <label class="grid gap-1.5 text-sm text-muted-foreground">
              Ineligible classes
              <textarea
                v-model="ineligible"
                rows="3"
                autocomplete="off"
                placeholder="self-XSS&#10;missing security headers&#10;clickjacking on pages with no sensitive action"
                :class="cn(FIELD, 'py-2 text-foreground')"
              />
              <span class="text-xs text-faint">{{ m.ineligible.help }}; one per line.</span>
            </label>
          </div>
        </section>

        <section>
          <h2 class="mb-2 text-sm font-semibold">Pod</h2>
          <div class="grid gap-4">
            <label class="grid max-w-md gap-1.5 text-sm text-muted-foreground">
              Network
              <select v-model="network" :class="cn(FIELD, 'h-9 px-2 text-foreground')">
                <option v-for="n in NETWORKS" :key="n" :value="n">{{ word('network', n) }}</option>
              </select>
            </label>
            <div class="grid gap-4 sm:grid-cols-2">
              <label class="grid gap-1.5 text-sm text-muted-foreground">
                VPN config
                <input type="file" accept=".ovpn,.conf" class="text-xs text-foreground" @change="vpn = picked($event)" />
                <span class="text-xs text-faint">An OpenVPN .ovpn or a WireGuard .conf, started with the pod.</span>
              </label>
              <label class="grid gap-1.5 text-sm text-muted-foreground">
                OpenVPN auth file
                <input type="file" class="text-xs text-foreground" @change="vpnAuth = picked($event)" />
                <span class="text-xs text-faint">Username on line 1, password on line 2.</span>
              </label>
            </div>
            <label class="flex items-start gap-2.5 text-sm">
              <input v-model="desktop" type="checkbox" class="mt-0.5 size-4 accent-primary" />
              <span>
                A desktop in the pod
                <span class="block text-xs text-muted-foreground">
                  noVNC, for RDP, kiosk and thick-client work. Behind a gateway it has no link.
                </span>
              </span>
            </label>
            <label class="flex items-start gap-2.5 text-sm">
              <input v-model="up" type="checkbox" class="mt-0.5 size-4 accent-primary" />
              <span>
                Create the pod right away
                <span class="block text-xs text-muted-foreground">
                  It needs the host agent; without it, run
                  <code class="text-code">magi pod up -d engagements/{{ o?.dir ?? 'owner' }}/{{ slug || 'name' }}</code>.
                </span>
              </span>
            </label>
            <p
              v-if="up && agent.data.value && !agent.data.value.agent.ok"
              class="rounded-md border border-warn/45 px-3 py-2 text-xs text-warn"
            >
              The host agent does not answer, so the engagement will be created without its pod.
            </p>
          </div>
        </section>

        <section>
          <details class="group rounded-lg border border-border bg-card">
            <summary class="flex cursor-pointer items-center gap-2 px-4 py-3 text-sm">
              <ChevronDown class="size-4 -rotate-90 transition-transform group-open:rotate-0" />
              <span class="display font-semibold text-muted-foreground">Brief and provided credentials</span>
              <span class="text-xs text-faint">optional</span>
            </summary>
            <div class="grid gap-5 border-t border-border p-4">
              <label class="grid gap-1.5 text-sm text-muted-foreground">
                Brief
                <textarea
                  v-model="brief"
                  rows="6"
                  placeholder="Markdown; empty is the kind of work's template"
                  :class="cn(FIELD, 'py-2 text-foreground')"
                />
                <span class="text-xs text-faint">
                  At the next run start, the credentials, scope and rules of engagement it states are copied into
                  engagement.yaml; workers get a digest with secrets as references. Your text is kept as written.
                </span>
              </label>
              <label class="grid gap-1.5 text-sm text-muted-foreground">
                Provided credentials
                <textarea
                  v-model="creds"
                  rows="3"
                  autocomplete="off"
                  spellcheck="false"
                  :placeholder="CREDS_EXAMPLE"
                  :class="cn(FIELD, 'py-2 font-mono text-foreground')"
                />
                <span class="text-xs text-faint">
                  One per line: <code class="text-code">user:password</code>, or
                  <code class="text-code">token|api-key|hash|ticket name:secret</code>. Stored 0600; the ledger keeps
                  references.
                </span>
              </label>
            </div>
          </details>
        </section>
      </div>

      <aside class="lg:sticky lg:top-8 lg:self-start">
        <div class="rounded-lg border border-border bg-card p-4">
          <div class="text-xs tracking-wider text-faint uppercase">Creates</div>
          <div class="mt-1 font-mono text-sm break-all">engagements/{{ o?.dir ?? '…' }}/{{ slug || '…' }}</div>
          <ul v-if="w && o" class="mt-3 space-y-1.5 text-sm text-muted-foreground">
            <li>
              {{ workLabel(w.name) }} · {{ ownerLabel(o.name) }} · {{ mode ? choice('mode', mode).label : `${choice('mode', o.default_mode).label} (the owner's default)` }}
            </li>
            <li>Depth: {{ choice('depth', depth || pairDepth).label }}</li>
            <li>{{ plural(lines.length, 'scope entry', 'scope entries') }}<template v-if="list">, and the hosts of {{ list.name }}</template></li>
            <li>
              Pod on the {{ network }} network<template v-if="desktop"> with a desktop</template
              ><template v-if="vpn">, with its VPN</template>: {{ up ? 'created right away' : 'created later' }}
            </li>
          </ul>
          <Button type="submit" class="mt-4 h-10 w-full gap-2 font-semibold" :disabled="!!why || busy">
            <Rocket class="size-4" /> {{ busy ? 'Creating…' : 'Create engagement' }}
          </Button>
          <p v-if="why" class="mt-2 text-xs text-muted-foreground">{{ why }}</p>
          <p v-if="error" class="mt-2 text-sm break-words whitespace-pre-line text-bad">{{ error }}</p>
          <RouterLink to="/" :class="cn(buttonVariants({ variant: 'ghost', size: 'sm' }), 'mt-3 w-full')">
            Cancel
          </RouterLink>
        </div>
      </aside>
    </form>
  </div>
</template>
