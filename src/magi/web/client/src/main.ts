import { createApp } from 'vue'
import { createRouter, createWebHistory, type RouteLocationNormalized } from 'vue-router'
import App from './App.vue'
import * as activity from './routes/activity'
import * as consoleRoutes from './routes/console'
import * as findings from './routes/findings'
import * as settings from './routes/settings'
import * as system from './routes/system'
import * as targets from './routes/targets'
import { legacyTab } from './lib/engagement'
import './style.css'

/** Whether only a pane, a filter or a line changed, so that the page keeps its scroll position. */
const samePage = (to: RouteLocationNormalized, from: RouteLocationNormalized) =>
  'part' in to.params
    ? to.matched.at(-1) === from.matched.at(-1) && to.params.part === from.params.part
    : to.path === from.path && to.query.sub === from.query.sub

const router = createRouter({
  history: createWebHistory('/app/'),
  routes: [
    { path: '/', component: () => import('./views/InboxView.vue') },
    {
      path: '/e/:type/:slug',
      component: () => import('./views/EngagementView.vue'),
      children: [
        { path: '', component: () => import('./views/engagement/OverviewTab.vue') },
        ...findings.engagementRoutes,
        ...targets.engagementRoutes,
        ...activity.engagementRoutes,
        ...consoleRoutes.engagementRoutes,
        ...settings.engagementRoutes,
      ],
    },
    ...settings.topRoutes,
    ...system.topRoutes,
    ...consoleRoutes.topRoutes,
    { path: '/:rest(.*)*', redirect: '/' },
  ],
  scrollBehavior: (to, from) => (to.hash ? { el: to.hash, top: 120 } : samePage(to, from) ? false : { top: 0 }),
})

router.beforeEach(legacyTab)

createApp(App).use(router).mount('#app')
