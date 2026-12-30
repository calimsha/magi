<script setup lang="ts">
// The browser's colour scheme, which a cookie keeps. A browser that has none is given `web.theme` at its sign-in.
import { Check } from '@lucide/vue'
import { computed } from 'vue'
import { RouterLink } from 'vue-router'
import { mascot, mascotOf, scheme, SCHEMES, setMascot, setScheme } from '@/lib/theme'
import { cn } from '@/lib/utils'

const groups = computed(() => [
  { title: 'Neutral', schemes: SCHEMES.filter((s) => s.family === 'neutral') },
  { title: 'Evangelion style', schemes: SCHEMES.filter((s) => s.family === 'eva') },
])
</script>

<template>
  <section>
    <h2 class="display mb-1 text-sm font-semibold text-muted-foreground">Theme</h2>
    <p class="mb-4 text-sm text-muted-foreground">
      This browser's theme. One that has none yet takes <code class="font-mono text-code">web.theme</code> at its next sign-in (<RouterLink
        to="/settings/exec"
        class="text-primary hover:underline"
        >Exec &amp; Web</RouterLink
      >).
    </p>
    <div role="radiogroup" aria-label="Theme" class="space-y-5">
      <div v-for="g in groups" :key="g.title">
        <h3 class="mb-2 text-xs font-semibold tracking-wide text-faint uppercase">{{ g.title }}</h3>
        <div class="grid gap-3 sm:grid-cols-3">
          <label
            v-for="s in g.schemes"
            :key="s.id"
            :class="
              cn(
                'flex cursor-pointer items-center gap-3 rounded-lg border p-4 transition-colors focus-within:ring-2 focus-within:ring-ring/50',
                scheme === s.id ? 'border-primary/45' : 'border-border bg-card hover:bg-muted',
              )
            "
          >
            <input type="radio" name="theme" class="sr-only" :value="s.id" :checked="scheme === s.id" @change="setScheme(s.id)" />
            <span class="size-5 shrink-0 rounded-full border border-border" :style="{ background: s.swatch }" />
            <span class="text-sm font-medium">{{ s.label }}</span>
            <Check v-if="scheme === s.id" class="ml-auto size-4 text-primary" />
          </label>
        </div>
      </div>
    </div>
    <label v-if="mascotOf(scheme)" class="mt-5 flex w-fit cursor-pointer items-center gap-2 text-sm">
      <input type="checkbox" class="size-4 accent-primary" :checked="mascot" @change="setMascot(($event.target as HTMLInputElement).checked)" />
      Show the pilot behind the page
    </label>
  </section>
</template>
