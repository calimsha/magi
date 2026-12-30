// The page's confirmation dialog, which `ConfirmHost.vue` draws. A new question answers the one still open with no.
import { reactive } from 'vue'

interface Ask {
  title: string
  body: string
  action: string
  typed: string | null
  resolve: (ok: boolean) => void
}

export const pending = reactive<{ ask: Ask | null }>({ ask: null })

export function confirmAction(title: string, body: string, action = 'Confirm', typed: string | null = null): Promise<boolean> {
  pending.ask?.resolve(false)
  const { promise, resolve } = Promise.withResolvers<boolean>()
  pending.ask = { title, body, action, typed, resolve }
  return promise
}

export function settle(ok: boolean) {
  const ask = pending.ask
  pending.ask = null
  ask?.resolve(ok)
}
