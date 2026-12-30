<script setup lang="ts">
// The harness Settings page: harness.yaml section by section as forms drawn from its schema, the raw file and the
// browser's colour scheme. A Save writes all the edits of a section or none. Leaving one with unsaved edits asks first.
import { computed, onBeforeUnmount, onMounted } from 'vue'
import { onBeforeRouteLeave, onBeforeRouteUpdate, RouterLink, useRoute } from 'vue-router'
import Differs from '@/components/settings/Differs.vue'
import AppearanceSection from '@/components/settings/harness/AppearanceSection.vue'
import { provideHarnessEditor } from '@/components/settings/harness/editor'
import FormShell from '@/components/settings/harness/FormShell.vue'
import HarnessNav from '@/components/settings/harness/HarnessNav.vue'
import NodeBlock from '@/components/settings/harness/NodeBlock.vue'
import RawSection from '@/components/settings/harness/RawSection.vue'
import { Button } from '@/components/ui/button'
import { confirmAction } from '@/lib/confirm'

const route = useRoute()
/** The section a route names. `/settings` alone is the roles. */
const named = (p: string | string[] | undefined) => (Array.isArray(p) ? p[0] : p) || 'roles'
const section = computed(() => named(route.params.section))
const editor = provideHarnessEditor(() => section.value)

const d = computed(() => editor.data)
const noSuchSection = computed(
  () => editor.missing || (editor.groups.length > 0 && !editor.groups.some((g) => g.items.some((i) => i.key === section.value))),
)
/** Why the section's form cannot be shown: the file does not parse, or its shape is not that of the schema. */
const unavailable = computed(() => d.value?.unreadable || d.value?.shape || null)

function leave() {
  return !editor.count || confirmAction('Discard unsaved changes?', 'Your edits on this page have not been saved.', 'Discard')
}
onBeforeRouteLeave(leave)
onBeforeRouteUpdate((to) => named(to.params.section) === section.value || leave())

const warn = (e: BeforeUnloadEvent) => {
  if (editor.count) e.preventDefault()
}
onMounted(() => window.addEventListener('beforeunload', warn))
onBeforeUnmount(() => window.removeEventListener('beforeunload', warn))
</script>

<template>
  <div class="mx-auto max-w-7xl px-6 pt-6 pb-12 lg:px-10">
    <header class="mb-6">
      <h1 class="display text-xl font-semibold">Settings</h1>
      <p class="mt-1 text-sm text-muted-foreground">harness.yaml · global defaults; an engagement's Settings tab overrides them</p>
      <p v-if="editor.hpath" class="mt-1 font-mono text-xs break-all text-faint">{{ editor.hpath }}</p>
    </header>

    <div v-if="editor.cfgError" role="alert" class="mb-6 rounded-md border border-bad/45 px-4 py-3 text-sm text-bad">
      <p class="font-medium">harness.yaml on disk is rejected</p>
      <p class="mt-1 font-mono text-xs break-words">{{ editor.cfgError }}</p>
      <p class="mt-1 text-xs text-muted-foreground">
        The UI and new spawns keep the last valid config until it is fixed (Raw YAML shows the file as is).
      </p>
    </div>

    <div class="grid gap-6 lg:grid-cols-[13rem_minmax(0,1fr)] lg:gap-10">
      <HarnessNav :groups="editor.groups" :current="section" />

      <div class="min-w-0 space-y-6" :aria-busy="editor.loading">
        <p v-if="editor.error && d" role="alert" class="rounded-md border border-bad/45 px-4 py-3 text-sm text-bad">
          Could not read harness.yaml again: {{ editor.error }}
        </p>

        <AppearanceSection v-if="section === 'appearance'" />
        <div v-else-if="noSuchSection" class="rounded-lg border border-border bg-card p-8 text-center">
          <p class="text-sm text-muted-foreground">There is no settings section “{{ section }}”.</p>
          <Button as-child variant="outline" class="mt-4"><RouterLink to="/settings/roles">Back to Roles</RouterLink></Button>
        </div>
        <div v-else-if="editor.error && !d" role="alert" class="rounded-md border border-bad/45 px-4 py-3 text-sm text-bad">
          <p>{{ editor.error }}</p>
          <Button type="button" variant="outline" size="sm" class="mt-3" @click="editor.reload()">Retry</Button>
        </div>
        <p v-else-if="!d" role="status" class="text-sm text-muted-foreground">Loading…</p>
        <RawSection v-else-if="section === 'raw'" :text="d.text ?? ''" :version="d.version" />
        <div v-else-if="unavailable || !d.page" class="rounded-lg border border-border bg-card p-8 text-center">
          <p class="text-sm text-muted-foreground">The {{ d.title }} form is unavailable: {{ unavailable ?? 'no form for this section' }}.</p>
          <Button as-child variant="outline" class="mt-4"><RouterLink to="/settings/raw">Open Raw YAML</RouterLink></Button>
        </div>
        <FormShell v-else>
          <p v-if="d.no_binding" role="status" class="rounded-md border border-warn/45 px-4 py-3 text-sm text-warn">
            {{ d.no_binding }}
          </p>
          <Differs :rows="d.differs" :to="(section) => `/settings/${section}`" />
          <p v-if="d.conform_note" class="text-xs text-muted-foreground">{{ d.conform_note }}: model tests are not shown.</p>
          <NodeBlock :node="d.page" :conform-help="d.conform_help" />
        </FormShell>
      </div>
    </div>
  </div>
</template>
