// What the views of the Intel tab share. Each makes its own read of the tab, which also counts the rows of the others.
import { watch } from 'vue'
import type { IntelBase, IntelCounts } from './activity'
import { engPath, get, type EngRef } from './api'
import { useEngagement } from './engagement'
import type { Resource } from './live'

export const readIntel = <T extends IntelBase>(eng: EngRef, sub: string, asked: Record<string, string | number | undefined> = {}) =>
  get<T>(`${engPath(eng)}/tabs/intel`, { sub, ...asked })

/** Follows `res` on the page's stream and tells `told` the counts it brings. */
export function useIntel<R extends Resource<{ counts: IntelCounts } & object>>(res: R, told: (counts: IntelCounts) => void): R {
  useEngagement().follow(res)
  watch(res.data, (m) => m && told(m.counts))
  return res
}
