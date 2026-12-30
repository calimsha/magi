// The browser's colour scheme and whether its mascot shows, each kept in a cookie. The server reads `magi_theme` for
// the sign-in page. `themes.json` lists the schemes for both.
import { ref } from 'vue'
import spec from '../../../themes.json'

export interface Scheme {
  id: string
  label: string
  family: 'neutral' | 'eva'
  mascot: string | null // a file under `mascots/`
  swatch: string // a CSS background
}

export const SCHEMES = spec.schemes as Scheme[]

const YEAR = 365 * 24 * 3600
const cookie = (name: string) => document.cookie.match(new RegExp(`(?:^|;\\s*)${name}=([^;]+)`))?.[1]
const remember = (name: string, value: string) =>
  (document.cookie = `${name}=${value}; path=/; max-age=${YEAR}; samesite=lax`)
const known = (s: string | undefined) => SCHEMES.some((x) => x.id === s)

const saved = cookie('magi_theme')
export const scheme = ref<string>(known(saved) ? saved! : spec.default)
document.documentElement.dataset.theme = scheme.value

export function setScheme(id: string) {
  if (!known(id)) return
  scheme.value = id
  document.documentElement.dataset.theme = id
  remember('magi_theme', id)
}

export const mascotOf = (id: string) => SCHEMES.find((s) => s.id === id)?.mascot ?? null

export const mascot = ref(cookie('magi_mascot') !== 'off')

export function setMascot(on: boolean) {
  mascot.value = on
  remember('magi_mascot', on ? 'on' : 'off')
}
