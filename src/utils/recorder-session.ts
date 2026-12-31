import type { ConnectionRecord } from '../types'
import {
  classifyRecordedDomain,
  computeSafeParentDomain,
  normalizeRecordedDomain,
  type RecordedDomainItem,
} from './rule-recorder'

// Finish the entire gateway snapshot before pausing so the final batch stays exportable.
export const RECORDING_GROUP_LIMIT = 4096

interface Bucket {
  lineId: string
  process: string
  total: RecordedDomainItem
  hits: number
  bytes: number
}

interface Cursor {
  bytes: number
  bucket?: Bucket | null
}

const priority = { core: 0, static: 1, thirdParty: 2 }

function addProcess(item: RecordedDomainItem, process: string) {
  if (item.processes.length < 3 && !item.processes.includes(process)) {
    item.processes = [...item.processes, process]
  }
}

export class RecorderSession {
  private cursors = new Map<string, Cursor>()
  private readonly buckets = new Map<string, Bucket>()
  private readonly totals = new Map<string, RecordedDomainItem>()
  readonly processes = new Set<string>()
  private pending?: Promise<ConnectionRecord[]>
  private sinceMs: number

  constructor(readonly startedAtMs: number, graceMs = 1500) {
    this.sinceMs = startedAtMs - graceMs
  }

  get cursorCount() { return this.cursors.size }
  get groupCount() { return this.buckets.size }
  get full() { return this.groupCount >= RECORDING_GROUP_LIMIT }

  async poll(
    fetchSnapshot: (sinceMs: number) => Promise<ConnectionRecord[]>,
    current: () => boolean,
    importRecent = false,
  ) {
    // One ordered stream. Never feed a partial or stale dashboard page into cursor eviction.
    if (this.pending && importRecent) await this.pending.catch(() => {})
    if (this.pending || this.full || !current()) return
    const since = importRecent ? 0 : this.sinceMs
    this.pending = fetchSnapshot(since)
    try {
      const batch = await this.pending
      if (!current()) return
      // Keep the expanded window so imported closed sockets aren't counted on every import.
      this.sinceMs = since
      return this.ingest(batch, importRecent)
    } finally {
      this.pending = undefined
    }
  }

  private ingest(batch: ConnectionRecord[], importRecent: boolean) {
    let changed = false
    const discovered: RecordedDomainItem[] = []
    // The gateway returns its entire matching ring. An evicted ID cannot reappear.
    const next = new Map<string, Cursor>()
    for (const c of batch) {
      if (!c.targetHost || c.inboundProtocol === 'blocked' || c.inboundProtocol === 'guard-blocked') continue
      const bytes = c.bytesDown + c.bytesUp
      const previous = this.cursors.get(c.id)
      const cursor: Cursor = previous ?? { bytes: 0 }
      next.set(c.id, cursor)
      if (cursor.bucket === null) continue
      if (!previous && !importRecent && Date.parse(c.startedAt) < this.sinceMs) {
        cursor.bytes = bytes
        continue
      }
      const includeBaseline = importRecent && !cursor.bucket
      const delta = includeBaseline ? bytes : bytes - cursor.bytes
      if (previous && !includeBaseline && delta <= 0) continue
      if (!cursor.bucket) {
        const domain = normalizeRecordedDomain(c.targetHost)
        if (!domain) {
          cursor.bucket = null
          continue
        }
        const process = c.clientProcess?.trim() || 'local'
        const key = [c.lineId, process.toLowerCase(), domain].join('\0')
        let bucket = this.buckets.get(key)
        if (!bucket) {
          let total = this.totals.get(domain)
          if (!total) {
            const category = classifyRecordedDomain(domain)
            const recommended = category === 'core'
            total = {
              domain, category, recommended, processes: [], hits: 0, bytes: 0,
              safeParent: recommended ? computeSafeParentDomain(domain) : undefined,
            }
            this.totals.set(domain, total)
            discovered.push(total)
          }
          addProcess(total, process)
          this.processes.add(process)
          bucket = { lineId: c.lineId, process, total, hits: 0, bytes: 0 }
          this.buckets.set(key, bucket)
        }
        cursor.bucket = bucket
        bucket.hits++
        bucket.total.hits++
      }
      cursor.bytes = bytes
      cursor.bucket.bytes += delta
      cursor.bucket.total.bytes += delta
      changed = true
    }
    this.cursors = next
    return { changed, discovered }
  }

  summary(lineId: string, process: string) {
    const items: RecordedDomainItem[] = []
    if (lineId === 'all' && process === 'all') {
      for (const item of this.totals.values()) items.push({ ...item })
    } else {
      const scoped = new Map<string, RecordedDomainItem>()
      const wanted = process.toLowerCase()
      for (const bucket of this.buckets.values()) {
        if (lineId !== 'all' && lineId !== bucket.lineId) continue
        if (wanted !== 'all' && wanted !== bucket.process.toLowerCase()) continue
        const { domain } = bucket.total
        let item = scoped.get(domain)
        if (!item) {
          item = { ...bucket.total, bytes: 0, hits: 0, processes: [] }
          scoped.set(domain, item)
          items.push(item)
        }
        item.bytes += bucket.bytes
        item.hits += bucket.hits
        addProcess(item, bucket.process)
      }
    }
    return items.sort((a, b) =>
      priority[a.category] - priority[b.category] || b.hits - a.hits ||
      b.bytes - a.bytes || a.domain.localeCompare(b.domain),
    )
  }
}
