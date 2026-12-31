// What the settings pages read and write, of an engagement and of harness.yaml, and the edits a page has not saved.
// An engagement's settings are saved by the registry's `set`. The writes here are those that are no command.
import { ApiError, command, engPath, get, post, type CommandResult, type EngRef } from './api'
import { say } from './act'
import { clean, type Candidate } from './actions'
import type { Availability, Control, Json } from './types'
import { choice } from './words'

// ---- an engagement's settings

/** A value on a settings page, of an engagement or of harness.yaml. */
export interface Row {
  key: string
  control: Control
  candidates: Candidate[]
  value: Json // the value in force
  default: Json
  set: boolean // the file the page edits sets it
  origin: string // where the default comes from
  // of an engagement
  confirm?: boolean // changing it asks for a confirmation
  mark?: SettingMark | null // null while the ledger records no value of it
  // of harness.yaml
  note?: string // the key's own comment in the file
  warn?: string // a problem with the value in force
}

/** A row that differs from its default, with the section that holds it. */
export type Different = Row & { section: string }

/** Who has taken up a setting's last change. Only a setting that running sessions decide by has `read` and `unread`. */
export interface SettingMark {
  at: number // the ledger position of the change
  taken: string // what takes it up, a word of `setting-taken`
  read?: string[] // the live sessions that have read it
  unread?: string[]
}

export interface SettingsGroup {
  id: string
  title: string
  cards: { title: string; rows: Row[] }[]
}

export interface ScopeEntry {
  id: string
  kind: string
  value: string
  note: string
  commit: string | null // the commit or tag of a repository that is audited, null for its default branch's head
  first: boolean // the client asked for it to go first
}

export interface ScopeRule {
  host: string
  action: 'allow' | 'deny'
  note: string
  /** The section of engagement.yaml that lists the rule's destination too: removing the rule leaves that `entry`. */
  listed: 'in' | 'out' | null
  entry: string | null
  group: string[] // the hosts that were closed together with this one, which removing the rule opens
}

export interface ProvidedCred {
  label: string
  name: string | null
  username: string | null
  type: string
  ref: string // where the pod holds it, since the secret itself is never sent to a page
  use: string | null
  role: string | null
  sharing: string | null
  targets: string[]
}

export interface SettingsNav {
  title: string
  items: { key: string; title: string; count?: number | null }[]
}

export interface PodStatus {
  container?: string
  status?: string
  network?: string | null
  exegol_ip?: string | null
  workspace?: string | null
  ports?: string[]
  error?: string
  shell?: string
  desktop_url?: string | null
  way_out?: string // where its traffic leaves, absent while no container answers
  memory?: string | null // the most its processes take together, null without a limit
  memory_due?: string | null // what the next Pod up makes of that
}

export interface PodJob {
  id: string
  running: boolean
  code?: number | null
  output?: string
  action: 'up' | 'remove'
}

/** The pod card's own read. It has no version, so it is read again at every `tick` of the engagement's stream. */
export interface PodFragment {
  job: PodJob | null
  a: Record<string, Availability>
  pod: PodStatus
  /** Its gateway takes a change of the VPN and of its own settings over within seconds. */
  gateway_follows: boolean
  up_cmd: string
}

export interface EngSettings {
  type: string
  slug: string
  groups: SettingsGroup[]
  differs: Different[]
  subs: Record<string, string> // the sections in order, id to title
  nav: SettingsNav[]
  scope_in: ScopeEntry[]
  scope_out: ScopeEntry[]
  scope_rules: ScopeRule[]
  provided: ProvidedCred[]
  problems: string[] // what is wrong with the settings, such as a missing secret file
  control: Record<string, number>
  kept: string | null // why the live run keeps its previous settings and scope, null when it does not
  vpn: Row[] // set by an upload alone
  a: Record<string, Availability>
}

export const readEngSettings = (eng: EngRef) => get<EngSettings>(`${engPath(eng)}/settings`)

/** What a sentence of the brief became. */
export interface BriefMark {
  kind: 'setting' | 'order' | 'scope'
  id: string // the setting's key, the order's id, or the target, account, goal or endpoint it names, '' where it is that or none is left
  value: Json // what it says beside the sentence, null where that is the sentence itself
  readers: string // whom it holds for, a word of `brief-readers`
  held: string | null // what keeps a run to it, a word of `brief-held`, null where it only tells
  rows: string[] // the targets of an order
  lapsed: string | null // what you did to it since, a word of `brief-lapsed`
}

export interface BriefLine {
  level: number // of a heading, 0 for a sentence
  text: string
  marks: BriefMark[]
  alone: boolean // the planner alone reads it
  names: boolean // the reading found it to say nothing beyond what it names
}

export interface BriefRead {
  state: string // whether it was read as it stands, a word of `brief-state`
  due: boolean // the next run start reads it, or its bans
  count: string // how many the planner alone reads and how many only name something, '' while it is not read
  lines: BriefLine[]
}

export const readBrief = (eng: EngRef) => get<BriefRead>(`${engPath(eng)}/settings/brief`)

// ---- the pages of harness.yaml

export interface HNode {
  path: string[]
  title: string // an entry's name, else its key in words
  help: string
  entry: boolean // it is an entry of a collection, which can be deleted
  users: string[] // what names it: the roles of a binding, the bindings of a runner
  conform: string | null // how a binding's last full model test ended
  fields: Row[]
  children: HNode[]
  colls: HColl[]
}

/** A mapping of named entries, such as the bindings, with the form of a new one. */
export interface HColl {
  path: string[]
  title: string
  label: string // what an entry of it is called
  help: string
  name: Row // the new entry's name, a pick where the names are known
  entries: HNode[]
  new: HNode // the form of a new entry, whose fields are named inside the entry
}

export interface HSection {
  section: string
  title: string
  groups: { title: string; items: { key: string; title: string; count?: number | null }[] }[]
  hpath: string
  cfg_error: string | null // why the file on disk is not the config in use, though the pages still edit it
  version: string // a save names it, and is refused when the file has changed since
  unreadable: string | null // why the section has no form and the file is left to the raw editor
  shape: string | null
  conform_note: string | null
  conform_help: Record<string, string>
  no_binding: string | null // why no run can start for want of a binding
  page: HNode | null
  differs: Different[] // of the whole file
  text: string | null // the file as it is, for the raw editor
}

export const readHarnessSection = (section: string) => get<HSection>(`/api/settings/${encodeURIComponent(section)}`)

// ---- the writes that are not registry commands

export interface Outcome {
  ok: boolean
  status: number
  message: string
  problems: string[] // of a refusal, each as `key.path: problem`
  lines: string[]
  /** The file changed since it was read. A save with the version it has by then writes over that change. */
  stale: boolean
  version: string | null
}

interface Written {
  message?: string
  lines?: string[]
  version?: string
}

/** Posts a settings write. A refusal is an `Outcome` and no error, except when the operator's session has ended. */
async function write(path: string, body: unknown): Promise<Outcome> {
  try {
    const done = await post<Written>(path, body)
    return { ok: true, status: 200, message: done.message ?? '', problems: [], lines: done.lines ?? [], stale: false, version: done.version ?? null }
  } catch (e) {
    if (!(e instanceof ApiError) || e.status === 401) throw e
    const [message = '', ...problems] = e.message.split('\n')
    return { ok: false, status: e.status, message, problems, lines: [], stale: e.status === 409, version: null }
  }
}

/** Saves the `fields` of a section, all of them or none. A null removes its key from the file. */
export const saveSection = (section: string, fields: Record<string, Json>, version: string) =>
  write(`/api/settings/${encodeURIComponent(section)}`, { fields, version })

/** Adds the entry `name` to the collection at `path`, such as `['bindings']`. */
export const addEntry = (section: string, path: string[], name: string, fields: Record<string, Json>, version: string) =>
  write(`/api/settings/${encodeURIComponent(section)}/add`, { in: path, name, fields, version })

/** Deletes the entry at `path`, such as `['bindings', 'glm']`. `confirm` is `yes` once the operator confirmed. */
export const deleteEntry = (section: string, path: string[], confirm: string, version: string) =>
  write(`/api/settings/${encodeURIComponent(section)}/delete`, { path, confirm, version })

export const saveRawHarness = (text: string, version: string) => write('/api/settings/raw', { text, version })

export type Editor = 'engagement' | 'brief'

export const readEditor = (eng: EngRef, which: Editor) => get<{ which: Editor; text: string }>(`${engPath(eng)}/edit/${which}`)

/** Replaces the file. `base` is the text the editor read: engagement.yaml is refused when it has changed since, and
 * brief.md is not compared. */
export const saveEditor = (eng: EngRef, which: Editor, text: string, base: string) =>
  write(`${engPath(eng)}/edit/${which}`, which === 'engagement' ? { text, base } : { text })

export async function uploadVpn(eng: EngRef, config: File | null, auth: File | null): Promise<CommandResult> {
  const form = new FormData()
  if (config) form.append('config', config)
  if (auth) form.append('auth', auth)
  const out = await command(eng, 'pod-vpn', form)
  say(out.message, !out.ok)
  return out
}

// ---- edits

/** What the operator gave each row and has not saved. A null returns the row to its default. */
export type Drafts = Record<string, Json>

/** Keeps `v` as the draft of `r`, or drops the draft when the file holds that value. */
export function edit(drafts: Drafts, r: Row, v: Json) {
  if (JSON.stringify(clean(v)) === JSON.stringify(r.set ? r.value : null)) delete drafts[r.key]
  else drafts[r.key] = v
}

export const edits = (rows: Row[], drafts: Drafts): [string, Json][] =>
  rows.flatMap((r) => (r.key in drafts ? [[r.key, clean(drafts[r.key]!)] as [string, Json]] : []))

/** The arguments of the registry's `set`: the first pair goes in `key`, the others in `value`, and the settings that
 * return to their default in `reset`. */
export function setArgs(changes: [string, Json][]): Record<string, string> {
  const pairs = changes.filter(([, v]) => v !== null).map(([k, v]) => `${k}=${typeof v === 'string' ? v : JSON.stringify(v)}`)
  return { key: pairs[0] ?? '', value: pairs.slice(1).join(' '), reset: changes.filter(([, v]) => v === null).map(([k]) => k).join(',') }
}

/** Value `v` of control `c` in words. */
export function said(c: Control, v: Json): string {
  if (v === null || v === '') return 'not set'
  if (typeof v === 'boolean') return v ? 'on' : 'off'
  if (Array.isArray(v)) return v.map((x) => said(c.item?.kind === 'record' ? c.item : { ...c, kind: 'str' }, x)).join(c.ordered ? ', then ' : ', ') || 'none'
  if (typeof v === 'object') {
    const parts = Object.entries(v).map(([k, x]) => {
      const f = c.fields.find((p) => p.name === k)
      return `${f?.label ?? k}: ${said(f ?? c.item ?? c, x)}`
    })
    return parts.join('; ') || 'none'
  }
  if (c.kind === 'time') return `${new Date(String(v)).toISOString().slice(0, 16).replace('T', ' ')} UTC`
  const known = c.choices.length ? choice(c.name, String(v)).label : String(v)
  return c.unit ? `${known} ${c.unit}` : known
}
