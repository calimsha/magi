<script setup lang="ts">
import { Archive, Bell, Cpu, ScrollText, Settings, UserRound } from '@lucide/vue'
import { computed, onMounted } from 'vue'
import { RouterLink, RouterView, useRoute } from 'vue-router'
import ConfirmHost from '@/components/magi/ConfirmHost.vue'
import Mascot from '@/components/magi/Mascot.vue'
import Toast from '@/components/magi/Toast.vue'
import { shell, startShell } from '@/lib/shell'
import { mascot, mascotOf, scheme, SCHEMES, setMascot, setScheme } from '@/lib/theme'
import { cn } from '@/lib/utils'
import { isYours } from '@/lib/words'

const route = useRoute()
onMounted(startShell)

const nav = computed(() => [
  { to: '/', label: 'Needs you', icon: Bell, count: shell.inbox.filter(isYours).length + shell.unreadable.length },
  { to: '/archive', label: 'Archive', icon: Archive, count: 0 },
  { to: '/system', label: 'System', icon: Cpu, count: 0 },
  { to: '/audit', label: 'Audit log', icon: ScrollText, count: 0 },
  { to: '/settings', label: 'Settings', icon: Settings, count: 0 },
])
const live = computed(() => shell.index?.groups.find((g) => g.key === 'active'))
const active = (to: string) => (to === '/' ? route.path === '/' : route.path.startsWith(to))
/** The engagement on show, `<type>/<slug>`, '' on a page of no engagement. */
const here = computed(() => (route.params.slug ? `${String(route.params.type)}/${String(route.params.slug)}` : ''))
</script>

<template>
  <div class="flex min-h-screen bg-grid">
    <aside
      class="sticky top-0 flex h-screen w-16 shrink-0 flex-col border-r border-sidebar-border bg-sidebar text-sidebar-foreground xl:w-64"
    >
      <div class="hazard h-1 w-full opacity-80" />
      <RouterLink to="/" class="flex items-center gap-3 px-4 pt-5 pb-6">
        <span class="size-8 shrink-0 bg-brand [clip-path:polygon(50%_0,100%_25%,100%_75%,50%_100%,0_75%,0_25%)] glow" />
        <span class="hidden xl:block">
          <span class="display block text-2xl leading-none font-semibold tracking-[0.18em] text-brand">MAGI</span>
          <span class="mt-1 block text-xs tracking-[0.2em] text-faint uppercase">Harness</span>
        </span>
      </RouterLink>

      <nav class="flex flex-col gap-0.5 px-2">
        <RouterLink
          v-for="item in nav"
          :key="item.to"
          :to="item.to"
          :title="item.label"
          :aria-current="active(item.to) ? 'page' : undefined"
          :class="
            cn(
              'group flex items-center gap-3 rounded-md px-3 py-2 text-sm text-sidebar-foreground/80 transition-colors hover:bg-sidebar-accent hover:text-sidebar-accent-foreground',
              active(item.to) && 'bg-sidebar-accent text-sidebar-accent-foreground',
            )
          "
        >
          <span class="relative">
            <component :is="item.icon" class="size-4" />
            <span
              v-if="item.count"
              class="absolute -top-1.5 -right-1.5 grid h-4 min-w-4 place-items-center rounded-full bg-primary px-1 text-xs leading-none font-bold text-primary-foreground xl:hidden"
              >{{ item.count }}</span
            >
          </span>
          <span class="hidden flex-1 xl:block">{{ item.label }}</span>
          <span
            v-if="item.count"
            class="hidden min-w-5 rounded-full bg-primary px-1.5 text-center text-xs font-semibold text-primary-foreground xl:block"
            >{{ item.count }}</span
          >
        </RouterLink>
      </nav>

      <div v-if="live" class="mt-6 hidden px-5 xl:block">
        <div class="mb-2 text-xs tracking-[0.18em] text-faint uppercase">Active</div>
        <RouterLink
          v-for="e in live.rows"
          :key="e.id"
          :to="`/e/${e.id}`"
          :aria-current="e.id === here ? 'page' : undefined"
          :class="[
            '-mx-2 flex items-center gap-2 rounded-md px-2 py-1 text-sm hover:text-sidebar-accent-foreground',
            e.id === here ? 'bg-sidebar-accent text-sidebar-accent-foreground' : 'text-sidebar-foreground/80',
          ]"
        >
          <span :class="cn('size-1.5 rounded-full', e.co_alive ? 'bg-ok shadow-[0_0_6px_var(--ok)]' : 'bg-faint')" />
          <span class="truncate">{{ e.slug }}</span>
          <span v-if="e.yours" class="ml-auto text-xs text-primary">{{ e.yours }}</span>
        </RouterLink>
        <RouterLink v-if="live.left" to="/" class="block py-1 text-sm text-sidebar-foreground/80 hover:text-sidebar-accent-foreground">{{ live.left }} more</RouterLink>
      </div>

      <div class="mt-auto space-y-3 p-3 xl:p-5">
        <div class="hidden items-center gap-1.5 xl:flex">
          <button
            v-for="s in SCHEMES"
            :key="s.id"
            :title="s.label"
            :class="
              cn(
                'size-4 rounded-sm ring-1 ring-border ring-offset-2 ring-offset-sidebar',
                scheme === s.id && 'ring-foreground/60',
              )
            "
            :style="{ background: s.swatch }"
            @click="setScheme(s.id)"
          />
          <button
            v-if="mascotOf(scheme)"
            :title="mascot ? 'Hide the pilot' : 'Show the pilot'"
            :class="cn('ml-1 text-faint hover:text-foreground', mascot && 'text-sidebar-accent-foreground')"
            @click="setMascot(!mascot)"
          >
            <UserRound class="size-4" />
          </button>
          <form method="post" action="/logout" class="ml-auto">
            <button class="text-xs text-faint hover:text-foreground">Sign out</button>
          </form>
        </div>
        <p v-if="shell.error" class="text-xs text-bad">{{ shell.error }}</p>
      </div>
    </aside>

    <main class="relative z-10 min-w-0 flex-1">
      <RouterView :key="`${route.params.type ?? ''}/${route.params.slug ?? ''}`" />
      <ConfirmHost />
      <Toast />
    </main>
    <Mascot />
  </div>
</template>
