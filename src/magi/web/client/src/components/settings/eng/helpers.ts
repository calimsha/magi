// What the Settings tab's components share.
import type { Availability } from '@/lib/types'

/** Why `slug` cannot run now, in the registry's words. '' when it can, and when `a` does not list it, which leaves the
 * decision to the server. */
export function whyNot(a: Record<string, Availability>, slug: string): string {
  const x: Availability | undefined = a[slug]
  return x && !x.available ? x.reason || `${slug} is not available now` : ''
}
