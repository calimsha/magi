<script setup lang="ts">
// The whole harness.yaml as text, comments included. A file that changed since it was read refuses the save once: the
// draft stays, and a second Save writes it over the file.
import { ref, watch } from 'vue'
import { errorText, useHarnessEditor } from './editor'
import RawEditor from '@/components/settings/RawEditor.vue'
import { say } from '@/lib/act'
import { readHarnessSection, saveRawHarness } from '@/lib/settings'

const props = defineProps<{ text: string; version: string }>()
const editor = useHarnessEditor()

/** What the editor holds as saved: the loaded file, then the text the last successful save wrote. */
const saved = ref(props.text)
/** The version the next save names. */
const version = ref(props.version)
const problems = ref<string[]>([])
const busy = ref(false)
watch(
  () => props.text,
  (t) => {
    saved.value = t
  },
)
watch(
  () => props.version,
  (v) => {
    version.value = v
  },
)

async function save(text: string) {
  busy.value = true
  problems.value = []
  try {
    const o = await saveRawHarness(text, version.value)
    say(o.message, !o.ok)
    if (!o.ok) {
      problems.value = o.problems.length ? o.problems : [o.message]
      if (o.stale) version.value = (await readHarnessSection('raw')).version
      return
    }
    saved.value = text
    await editor.reload()
  } catch (e) {
    problems.value = [errorText(e)]
    say(errorText(e), true)
  } finally {
    busy.value = false
  }
}
</script>

<template>
  <section>
    <h2 class="display mb-1 text-sm font-semibold text-muted-foreground">Raw harness.yaml</h2>
    <p class="mb-4 text-sm text-muted-foreground">Whole file, comments included; schema-validated on save.</p>
    <RawEditor :model-value="saved" label="harness.yaml" :busy="busy" :problems="problems" @save="save" />
  </section>
</template>
