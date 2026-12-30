// How much an engagement holds, which no list's filter changes: the figures of the Overview and of the segments'
// badges.
import { computed } from 'vue'
import { engPath, get } from './api'
import { useEngagement } from './engagement'
import { useResource } from './live'

/** The findings, the leads and the dead ends by the groups of their lists. */
export interface Counts {
  findings: Record<string, number>
  leads: Record<string, number>
  'dead-ends': Record<string, number>
  hosts: number
  targets: number
}

export const sum = (n: Record<string, number>) => Object.values(n).reduce((a, b) => a + b, 0)

export function useCounts() {
  const { eng, follow } = useEngagement()
  const read = useResource(() => get<Counts>(`${engPath(eng)}/frags/counts`))
  follow(read)
  const badges = computed(() => {
    const n = read.data.value
    return n ? { findings: sum(n.findings), leads: sum(n.leads), 'dead-ends': sum(n['dead-ends']), hosts: n.hosts, targets: n.targets } : undefined
  })
  return { counts: read.data, badges }
}
