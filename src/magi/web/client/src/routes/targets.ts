// The Targets tab, whose segments are routes that also name what the pane shows: `targets/<scope item>` for a coverage
// row, `hosts/<host>` for the list of hosts.
import type { RouteRecordRaw } from 'vue-router'

export const engagementRoutes: RouteRecordRaw[] = [
  { path: ':part(targets|hosts)/:id(.*)?', component: () => import('../views/targets/TargetsView.vue') },
]
