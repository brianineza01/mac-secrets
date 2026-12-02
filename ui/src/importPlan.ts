import type { ImportResult } from './api'

export type PlanAction = 'add' | 'update' | 'skip'
export type PlanRow = { name: string; action: PlanAction; existing: boolean }
export type PlanCounts = Record<PlanAction, number>

export type ParseOptions = {
  prefix: string
  strip: string
  expand: boolean
  skipInvalid: boolean
  noHint: boolean
}

export const DEFAULT_PARSE_OPTIONS: ParseOptions = { prefix: '', strip: '', expand: false, skipInvalid: false, noHint: false }

export const IMPORT_FORMATS = [
  { value: 'auto', label: 'Detect automatically' },
  { value: 'dotenv', label: '.env (dotenv)' },
  { value: 'json', label: 'JSON' },
  { value: 'tfvars', label: 'Terraform tfvars' },
  { value: 'tfvars-json', label: 'Terraform tfvars JSON' },
]

export const formatLabel = (format: string | undefined) =>
  IMPORT_FORMATS.find((f) => f.value === format)?.label ?? format ?? ''

export function planRows(result: ImportResult, skip: ReadonlySet<string>): PlanRow[] {
  const existing = (name: string): PlanRow => ({ name, action: skip.has(name) ? 'skip' : 'update', existing: true })
  return [
    ...result.added.map((name): PlanRow => ({ name, action: 'add', existing: false })),
    ...result.updated.map(existing),
    ...result.skipped.map(existing),
  ].sort((a, b) => a.name.localeCompare(b.name))
}

export function countPlan(rows: PlanRow[]): PlanCounts {
  const counts: PlanCounts = { add: 0, update: 0, skip: 0 }
  for (const row of rows) counts[row.action]++
  return counts
}

export function activeOptionCount(options: ParseOptions) {
  return (Object.keys(DEFAULT_PARSE_OPTIONS) as (keyof ParseOptions)[]).filter((key) => options[key] !== DEFAULT_PARSE_OPTIONS[key]).length
}

export function lineCount(text: string) {
  const trimmed = text.replace(/\n+$/, '')
  return trimmed ? trimmed.split('\n').length : 0
}

export const plural = (n: number, word: string) => `${n.toLocaleString()} ${word}${n === 1 ? '' : 's'}`
