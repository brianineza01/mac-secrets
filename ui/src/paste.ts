export type Decision = 'update' | 'skip' | ''
export type RowStatus = 'new' | 'update' | 'duplicate' | 'error'

export type ImportRow = {
  line: number
  key: string
  written: string
  status: RowStatus
  length: number
  error?: string
  decision: Decision
}

// Decisions are keyed by the name as written, so they survive uppercasing the row.
export type Decisions = Record<string, 'update' | 'skip'>

// A paste counts as env vars when at least one line looks like an assignment in a
// supported style (NAME=value, export/set/$Env:, setx or fish `set -x NAME value`).
const ASSIGNMENT = /^\s*(?:export\s+|set\s+"?|\$env:)?[A-Za-z_.][\w.-]*\s*=/im
const SPACED = /^\s*(?:setx\s+|set\s+(?:-\w+\s+)+)[A-Za-z_.][\w.-]*\s+\S/im
export const looksLikeEnvPaste = (text: string) => ASSIGNMENT.test(text) || SPACED.test(text)

export const hasLowercase = (name: string) => /[a-z]/.test(name)

export const updateRows = (rows: ImportRow[]) => rows.filter((r) => r.status === 'update')

export const errorRows = (rows: ImportRow[]) => rows.filter((r) => r.status === 'error')

// fallback is what an existing key does until the person chooses: 'update' for paste, '' for import.
export function decisionFor(row: ImportRow, decisions: Decisions, fallback: Decision): Decision {
  return decisions[row.written] ?? fallback
}

export function decideAll(rows: ImportRow[], decision: 'update' | 'skip'): Decisions {
  return Object.fromEntries(updateRows(rows).map((r) => [r.written, decision]))
}

export function buildDecisionLists(rows: ImportRow[], decisions: Decisions, fallback: Decision) {
  const update: string[] = []
  const skip: string[] = []
  for (const row of updateRows(rows)) {
    const d = decisionFor(row, decisions, fallback)
    if (d === 'update') update.push(row.key)
    else if (d === 'skip') skip.push(row.key)
  }
  return { update, skip }
}

export const undecidedKeys = (rows: ImportRow[], decisions: Decisions, fallback: Decision) =>
  updateRows(rows).filter((r) => decisionFor(r, decisions, fallback) === '').map((r) => r.key)

// Rows that will actually be written: new keys and existing keys set to update.
export function savableCount(rows: ImportRow[], decisions: Decisions, fallback: Decision) {
  return rows.filter((r) => r.status === 'new' || (r.status === 'update' && decisionFor(r, decisions, fallback) === 'update')).length
}

export const toggleUppercase = (keys: string[], written: string) =>
  keys.includes(written) ? keys.filter((k) => k !== written) : [...keys, written]

export function uppercaseAll(rows: ImportRow[], keys: string[]) {
  const next = new Set(keys)
  for (const row of rows) {
    if (row.status !== 'error' && row.status !== 'duplicate' && hasLowercase(row.written)) next.add(row.written)
  }
  return [...next]
}

export const canUppercaseAny = (rows: ImportRow[], keys: string[]) =>
  rows.some((r) => r.status !== 'error' && r.status !== 'duplicate' && hasLowercase(r.written) && !keys.includes(r.written))

const MAX_NAMES = 5

export function summarize(result: { added: string[]; updated: string[]; skipped: string[] }) {
  const parts = [`Added ${result.added.length}`]
  let updated = `Updated ${result.updated.length}`
  if (result.updated.length > 0) {
    const shown = result.updated.slice(0, MAX_NAMES).join(', ')
    const more = result.updated.length > MAX_NAMES ? `, +${result.updated.length - MAX_NAMES} more` : ''
    updated += ` (${shown}${more})`
  }
  parts.push(updated)
  if (result.skipped.length > 0) parts.push(`Skipped ${result.skipped.length}`)
  return parts.join(' · ')
}

export const errorText = (row: ImportRow) => `Line ${row.line}: ${row.error ?? "can't parse"}`
