// The list of hosts, and a host with what the ledger holds of it.
import type { ChipText } from '@/components/ui/list'
import type { Availability } from './types'
import type { FactGroup } from './activity'
import type { EngRef } from './api'
import type { DeadEndLine, FindingLine, LeadLine } from './findings'
import { plural } from './format'
import type { Grouped, GroupedRow } from './grouped'
import { encodeSi } from './targets'

/** A host of the list. Its `where` says why it stands there. */
export interface HostLine extends GroupedRow {
  place: number // in the whole list
  ports: number // the open ports the map holds
  alike: number // how many hosts look like it, itself counted
  target: boolean // a coverage row goes by it
}

interface Facet {
  id: string
  says: string
  total: number
}

/** The list of hosts by band, in its order. */
export interface HostsList extends Grouped<HostLine> {
  f: { q: string; port: number | null; service: string; signal: string; labels: string[]; cluster: string; firsts: boolean }
  /** `promotes`: the band stands above the floor. `asks`: what the operator can do with its hosts. */
  bands: Record<string, { says: string; promotes: boolean; asks: string }>
  cluster: string // the label of the cluster the filter names
  // each with the number of hosts that picking it would leave
  signals: Facet[]
  labels: (Facet & { group: string })[]
  floor: { says: string; above: number }
  accounts: string[] // what became of the hosts of each list and range, a line each
  left: string[] // what the recon left undone, a line each
}

export interface Port {
  port: number
  proto: string
  state: string
  service?: string | null
  product?: string | null
  version?: string | null
  source?: string | null
  notes?: string | null
  /** The pipelines whose runs recorded it, and `session` for what none of them said. */
  by: string[]
}

/** What the map holds under one name or address. */
export interface MapHost {
  host: string
  hostnames: string[] | null
  /** The addresses recorded for it beside its key. */
  addresses: string[]
  tags: string[] | null
  os: string | null
  notes: string | null
  ports: Port[]
  facts_n: number
  fact_groups: FactGroup[]
}

/** What the list says of a host. */
export interface ListedHost {
  place: number
  of: number
  band: string
  asks: string
  signals: string[]
  labels: string[]
  missed: string[] // the pipelines whose look has not reached it
  gave: { says: string; by: string } | null // the best answer of its web servers
  found: string | null // where a host was found that no entry of the scope holds
  read: string | null // what a scout read of it
  record: { cls: string; evidence?: string | null; bucket?: string | null } | null
  cluster: { key: string; label: string; size: number; first: string } | null
  target: boolean
  key: string // what a promotion names it by
}

export interface HostRead {
  host: {
    host: string
    listed: ListedHost | null // null for a host the list does not hold
    addresses: string[]
    maps: MapHost[]
    row: string | null // the coverage row that works it
    findings: FindingLine[]
    leads: (LeadLine & { group: string })[]
    dead_ends: DeadEndLine[]
  } | null
  a: Record<string, Availability>
}

export const hostPath = (eng: EngRef, host?: string) => `/e/${eng.type}/${eng.slug}/hosts${host ? `/${encodeSi(host)}` : ''}`

export const hostChips = (h: HostLine): ChipText[] => [
  ...(h.target ? [{ text: 'Target', tone: 'ok' as const }] : []),
  ...(h.ports ? [{ text: plural(h.ports, 'open port'), tone: 'muted' as const }] : []),
  ...(h.alike > 1 ? [{ text: `1 of ${h.alike} alike`, tone: 'muted' as const }] : []),
]
