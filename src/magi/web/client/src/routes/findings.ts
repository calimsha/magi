// The Findings tab, whose segments are routes that also name what the pane holds, such as `findings/F-001`,
// `findings/leads/F-012` and `findings/report/analysis.md`.
import type { RouteRecordRaw } from 'vue-router'

export const engagementRoutes: RouteRecordRaw[] = [
  { path: 'findings/:part(leads|dead-ends|report)?/:id(.*)?', component: () => import('../views/findings/FindingsView.vue') },
]
