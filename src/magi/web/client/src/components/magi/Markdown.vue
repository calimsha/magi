<script setup lang="ts">
// The one place where the client shows markup. `html` must be what the server rendered and sanitised (`md` of
// `web/render.py`), never anything else. A link to another site opens in a new tab.
import { cn } from '@/lib/utils'

const props = defineProps<{ html: string; compact?: boolean }>()

function follow(e: MouseEvent) {
  const a = (e.target as HTMLElement | null)?.closest('a')
  if (!a?.href) return
  const url = new URL(a.href, location.href)
  if (url.origin === location.origin) return
  e.preventDefault()
  window.open(url.href, '_blank', 'noopener,noreferrer')
}
</script>

<template>
  <div
    :class="
      cn(
        'min-w-0 text-sm leading-relaxed break-words text-foreground/90',
        '[&_h1]:display [&_h1]:mt-6 [&_h1]:mb-2 [&_h1]:text-lg [&_h1]:font-semibold [&_h1]:text-foreground',
        '[&_h2]:display [&_h2]:mt-6 [&_h2]:mb-2 [&_h2]:text-xs [&_h2]:font-semibold [&_h2]:tracking-wider [&_h2]:text-muted-foreground [&_h2]:uppercase',
        '[&_h3]:mt-4 [&_h3]:mb-1.5 [&_h3]:text-sm [&_h3]:font-semibold [&_h3]:text-foreground',
        '[&_h4]:mt-3 [&_h4]:mb-1 [&_h4]:text-sm [&_h4]:font-medium [&_h4]:text-foreground',
        '[&_p]:my-2 [&_ul]:my-2 [&_ul]:list-disc [&_ul]:pl-5 [&_ol]:my-2 [&_ol]:list-decimal [&_ol]:pl-5 [&_li]:my-0.5',
        '[&_a]:text-primary [&_a]:underline-offset-2 [&_a:hover]:underline',
        '[&_code]:rounded-sm [&_code]:bg-muted [&_code]:px-1 [&_code]:py-0.5 [&_code]:font-mono [&_code]:text-[0.85em] [&_code]:text-code',
        '[&_pre]:my-3 [&_pre]:overflow-x-auto [&_pre]:rounded-md [&_pre]:border [&_pre]:border-border [&_pre]:bg-background/60 [&_pre]:p-3',
        '[&_pre_code]:bg-transparent [&_pre_code]:p-0 [&_pre_code]:text-foreground/90',
        '[&_blockquote]:my-3 [&_blockquote]:border-l-2 [&_blockquote]:border-primary/40 [&_blockquote]:pl-3 [&_blockquote]:text-muted-foreground',
        '[&_table]:my-3 [&_table]:block [&_table]:max-w-full [&_table]:overflow-x-auto [&_table]:text-left',
        '[&_th]:border-b [&_th]:border-border [&_th]:px-2 [&_th]:py-1.5 [&_th]:text-xs [&_th]:font-semibold [&_th]:text-muted-foreground',
        '[&_td]:border-b [&_td]:border-border/60 [&_td]:px-2 [&_td]:py-1.5 [&_td]:align-top',
        '[&_hr]:my-4 [&_hr]:border-border [&_img]:max-w-full',
        '[&>:first-child]:mt-0 [&>:last-child]:mb-0',
        props.compact && '[&_h1]:hidden',
      )
    "
    @click="follow"
    v-html="props.html"
  />
</template>
