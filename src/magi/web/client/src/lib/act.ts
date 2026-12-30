// Running a registry command from a button. The result is shown in the page's toast.
import { reactive } from 'vue'
import { consequence } from './actions'
import { command, type CommandResult, type EngRef } from './api'
import { confirmAction } from './confirm'
import type { Availability } from './types'

export const toast = reactive<{ text: string | null; bad: boolean; n: number }>({ text: null, bad: false, n: 0 })

export function say(text: string, bad = false) {
  toast.text = text
  toast.bad = bad
  toast.n++
}

const YES = 'yes'

/** Runs `slug`, asking first where the command, the caller (`confirm`) or the server's 428 wants a confirmation.
 * `told`: the page said beside the button what the command does, so that pressing it was the confirmation. */
export async function act(
  eng: EngRef | null,
  slug: string,
  args: Record<string, unknown> | FormData = {},
  opts: { a?: Availability; confirm?: string; typed?: string; told?: boolean } = {},
): Promise<CommandResult | null> {
  const a = opts.a
  const label = a?.label ?? slug
  if (a && !a.available) {
    say(a.reason || `${label}: not possible now`, true)
    return null
  }
  const ask = () => confirmAction(label, opts.confirm ?? (a ? `${a.summary} ${consequence(a)}` : ''), label, opts.typed)
  const confirms = a?.confirm === 'confirm'
  const asks = !!(opts.typed || opts.confirm || (confirms && !opts.told))
  if (asks && !(await ask())) return null
  let r = await command(eng, slug, args, asks || confirms ? (opts.typed ?? YES) : undefined)
  if (r.status === 428 && !asks) {
    if (!(await ask())) return null
    r = await command(eng, slug, args, YES)
  }
  say(r.message, !r.ok || !!r.incomplete)
  return r
}
