// An engagement's Settings tab, whose section is the `?sub=` query, and the harness settings, a route for each section.
import type { RouteRecordRaw } from 'vue-router'

export const engagementRoutes: RouteRecordRaw[] = [
  { path: 'settings', component: () => import('../views/settings/EngagementSettingsTab.vue') },
]
export const topRoutes: RouteRecordRaw[] = [
  { path: '/settings/:section?', component: () => import('../views/settings/HarnessSettingsView.vue') },
]
