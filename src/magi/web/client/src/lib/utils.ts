import type { ClassValue } from 'clsx'
import { clsx } from 'clsx'
import { twMerge } from 'tailwind-merge'
import { getCurrentScope, onScopeDispose } from 'vue'

export function cn(...inputs: ClassValue[]) {
  return twMerge(clsx(inputs))
}

export const DEBOUNCE_MS = 300

/** `fn`, run `ms` after the last call. `cancel` drops a call that still waits, and so does the end of the component
 * that made it. */
export function useDebounced<A extends unknown[]>(fn: (...args: A) => void, ms = DEBOUNCE_MS) {
  let timer: ReturnType<typeof setTimeout> | undefined
  const cancel = () => clearTimeout(timer)
  const call = (...args: A) => {
    cancel()
    timer = setTimeout(() => fn(...args), ms)
  }
  if (getCurrentScope()) onScopeDispose(cancel)
  return Object.assign(call, { cancel })
}
