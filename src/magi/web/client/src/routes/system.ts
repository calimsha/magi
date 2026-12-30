// The System page (stack, runners, host agent), the audit log, the Archive and the new-engagement flow.
import type { RouteRecordRaw } from 'vue-router'

export const topRoutes: RouteRecordRaw[] = [
  { path: '/system', component: () => import('../views/system/SystemView.vue') },
  { path: '/audit', component: () => import('../views/system/AuditView.vue') },
  { path: '/archive', component: () => import('../views/archive/ArchiveView.vue') },
  { path: '/engagements/new', component: () => import('../views/create/CreateView.vue') },
]
