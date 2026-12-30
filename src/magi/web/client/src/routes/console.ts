// The planner's thread, its notes, and the pod's terminal and desktop as pages of an engagement, and the shell of a container of
// the stack (`/term/<container>`), which is a runner or an engagement's pod.
import type { RouteRecordRaw } from 'vue-router'

export const engagementRoutes: RouteRecordRaw[] = [
  { path: 'assistant', component: () => import('../views/assistant/AssistantView.vue') },
  { path: 'notes', component: () => import('../views/assistant/NotesView.vue') },
  { path: 'terminal', component: () => import('../views/terminal/TerminalView.vue') },
  { path: 'desktop', component: () => import('../views/terminal/DesktopView.vue') },
]
export const topRoutes: RouteRecordRaw[] = [
  { path: '/term/:container', component: () => import('../views/terminal/StackTerminalView.vue') },
]
