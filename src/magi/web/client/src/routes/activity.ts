// The Activity and Intel tabs, whose sub-views are the `?sub=` query of a single route.
import type { RouteRecordRaw } from 'vue-router'

export const engagementRoutes: RouteRecordRaw[] = [
  { path: 'activity', component: () => import('../views/activity/ActivityView.vue') },
  { path: 'intel', component: () => import('../views/intel/IntelView.vue') },
]
