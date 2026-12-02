import { Button } from '@ui-sdk/react/button'
import { Collapsible, CollapsiblePanel, CollapsibleTrigger } from '@ui-sdk/react/collapsible'
import { Field, FieldDescription, FieldLabel } from '@ui-sdk/react/field'
import { FileInput, FileInputDropzone, FileInputTrigger, formatFileSize } from '@ui-sdk/react/file-input'
import { Input } from '@ui-sdk/react/input'
import { SegmentedControl, SegmentedControlIndicator, SegmentedControlItem } from '@ui-sdk/react/segmented-control'
import { Select, SelectContent, SelectItem, SelectItemIndicator, SelectTrigger, SelectValue } from '@ui-sdk/react/select'
import { Switch, SwitchThumb } from '@ui-sdk/react/switch'
import { Tabs, TabsList, TabsPanel, TabsTab } from '@ui-sdk/react/tabs'
import { Textarea } from '@ui-sdk/react/textarea'
import { toast } from '@ui-sdk/react/toast'
import { useEffect, useMemo, useRef, useState } from 'react'
import { api, splitList, type ImportResult } from '../api'
import { ChooseContext } from '../components/ChooseContext'
import { FormDialog } from '../components/FormDialog'
import { PageHeader, Panel } from '../components/Page'
import { PromptStatus } from '../components/Prompt'
import { DownloadIcon, FileIcon, UploadIcon, XIcon } from '../icons'
import {
  activeOptionCount, countPlan, formatLabel, IMPORT_FORMATS, lineCount, planRows, plural,
  type PlanAction, type PlanCounts, type PlanRow,
} from '../importPlan'
import { CONFIRM_ON_MAC, usePrompting } from '../prompt'
import { errorMessage, useVault } from '../vault'

const EXPORT_FORMATS = [
  { value: 'dotenv', label: '.env (dotenv)', file: '.env' },
  { value: 'json', label: 'JSON', file: 'secrets.json' },
  { value: 'shell', label: 'Shell exports', file: 'secrets.sh' },
  { value: 'tfvars', label: 'Terraform tfvars', file: 'secrets.auto.tfvars' },
  { value: 'tfvars-json', label: 'Terraform tfvars JSON', file: 'secrets.tfvars.json' },
]
const MAX_IMPORT_BYTES = 5 * 1024 * 1024
const ACTION_LABELS: Record<PlanAction, string> = { add: 'Add', update: 'Update', skip: 'Skip' }
const ACTION_TONES: Record<PlanAction, string> = { add: 'ok', update: 'warn', skip: 'muted' }

type Option = { value: string; label: string }

function Choice({ label, items, value, onValueChange, description }: {
  label: string
  items: Option[]
  value: string
  onValueChange: (value: string) => void
  description?: string
}) {
  return (
    <Field>
      <FieldLabel>{label}</FieldLabel>
      <Select items={items} value={value} onValueChange={(next) => next && onValueChange(String(next))}>
        <SelectTrigger><SelectValue /></SelectTrigger>
        <SelectContent>
          {items.map((item) => (
            <SelectItem key={item.value} value={item.value}>{item.label}<SelectItemIndicator /></SelectItem>
          ))}
        </SelectContent>
      </Select>
      {description && <FieldDescription>{description}</FieldDescription>}
    </Field>
  )
}

function Toggle({ label, help, checked, onCheckedChange }: { label: string; help: string; checked: boolean; onCheckedChange: (value: boolean) => void }) {
  return (
    <label className="switch-row">
      <span><strong>{label}</strong><small>{help}</small></span>
      <Switch checked={checked} onCheckedChange={onCheckedChange}><SwitchThumb /></Switch>
    </label>
  )
}

function ExportPanel() {
  const { selection, reveal, clearAfter } = useVault()
  const [format, setFormat] = useState('dotenv')
  const [prefix, setPrefix] = useState('')
  const [names, setNames] = useState('')
  const [lowercase, setLowercase] = useState(false)
  const [tf, setTf] = useState(false)
  const [pending, setPending] = useState(false)
  const waiting = usePrompting(pending)

  async function run() {
    const req = { ...selection, format, prefix, names: splitList(names), lowercase, tf }
    setPending(true)
    try {
      let warnings: string[] = []
      const shown = await reveal(`Export · ${format}`, async () => {
        const result = await api<{ text: string; warnings: string[] }>('export', 'POST', req)
        warnings = result.warnings
        return result.text
      }, {
        download: EXPORT_FORMATS.find((f) => f.value === format)?.file,
        copy: () => api('export', 'POST', { ...req, clipboard: true, clear_after: clearAfter }),
      })
      if (shown && warnings.length) toast.warning('Export warnings', { description: warnings.join('; ') })
    } catch (error) {
      toast.error(errorMessage(error))
    } finally {
      setPending(false)
    }
  }

  return (
    <div className="split">
      <div className="stack">
        <div className="grid-2">
          <Choice label="Format" items={EXPORT_FORMATS} value={format} onValueChange={setFormat} />
          <Field>
            <FieldLabel>Key prefix</FieldLabel>
            <Input value={prefix} onValueChange={setPrefix} spellCheck={false} className="mono" placeholder="APP_" />
          </Field>
        </div>
        <Field>
          <FieldLabel>Only these keys</FieldLabel>
          <Input value={names} onValueChange={setNames} spellCheck={false} className="mono" placeholder="All keys" />
          <FieldDescription>Comma separated. Leave empty to export everything.</FieldDescription>
        </Field>
        <Toggle label="Lowercase names" help="Useful for Terraform variables." checked={lowercase} onCheckedChange={setLowercase} />
        <Toggle label="Add TF_VAR_ copies" help="Each key also appears as TF_VAR_<name>." checked={tf} onCheckedChange={setTf} />
        <div className="row end">
          <PromptStatus waiting={waiting} />
          <Button data-variant="solid" disabled={pending} onClick={run}><DownloadIcon />{waiting ? CONFIRM_ON_MAC : 'Reveal export'}</Button>
        </div>
      </div>
      <aside className="callout">
        <strong>What happens</strong>
        <ol>
          <li>One Touch ID approval decrypts the selected keys.</li>
          <li>The text appears for 30 seconds in a reveal window.</li>
          <li>Copy it on your Mac (auto-clears) or download a plaintext file.</li>
        </ol>
        <p>Exports quote values so they are safe to <code>source</code> in a shell.</p>
      </aside>
    </div>
  )
}

type ImportRequest = Record<string, unknown> & { text: string }

function useLivePreview(request: ImportRequest | null) {
  const [state, setState] = useState<{ request: ImportRequest | null; result: ImportResult | null; error: string }>({ request: null, result: null, error: '' })
  const lastText = useRef('')

  useEffect(() => {
    if (!request) return
    let live = true
    const delay = lastText.current === request.text ? 0 : 250
    lastText.current = request.text
    const timer = setTimeout(() => {
      api<ImportResult>('import', 'POST', { ...request, dry_run: true })
        .then((result) => live && setState({ request, result, error: '' }))
        .catch((error) => live && setState({ request, result: null, error: errorMessage(error) }))
    }, delay)
    return () => {
      live = false
      clearTimeout(timer)
    }
  }, [request])

  if (!request) return { result: null, error: '', checking: false }
  return { result: state.result, error: state.error, checking: state.request !== request }
}

function SourceEditor({ files, text, onFiles, onText, onClear }: {
  files: File[]
  text: string
  onFiles: (files: File[]) => void
  onText: (text: string) => void
  onClear: () => void
}) {
  const editor = useRef<HTMLTextAreaElement>(null)
  const file = files[0]
  const lines = lineCount(text)

  return (
    <FileInput
      value={files}
      onValueChange={onFiles}
      maxSize={MAX_IMPORT_BYTES}
      onReject={() => toast.error('That file is larger than the 5 MiB import limit.')}
    >
      <FileInputDropzone className="source" pasteTarget={() => editor.current}>
        <div className="source-head">
          {file ? (
            <span className="file-chip">
              <FileIcon />
              <span className="file-chip-name mono">{file.name}</span>
              <span className="muted">{formatFileSize(file.size)}</span>
              <span className="muted">{plural(lines, 'line')}</span>
            </span>
          ) : (
            <span className="source-title">
              <strong>Contents</strong>
              <span className="muted">{text ? plural(lines, 'line') : 'Paste, type or drop a file'}</span>
            </span>
          )}
          <span className="source-actions">
            {text && <Button className="icon-button ghost" aria-label={file ? `Remove ${file.name}` : 'Clear contents'} onClick={onClear}><XIcon /></Button>}
            <FileInputTrigger><UploadIcon />{file ? 'Replace' : 'Choose file'}</FileInputTrigger>
          </span>
        </div>
        <Textarea
          ref={editor}
          aria-label="Contents to import"
          value={text}
          onValueChange={onText}
          rows={12}
          spellCheck={false}
          autoComplete="off"
          className="mono source-editor"
          placeholder={'API_KEY=…\nDATABASE_URL=…\n\nOr drop a .env, .tfvars or .json file here.'}
        />
        <div className="source-drop" aria-hidden="true"><UploadIcon />Drop to load the file</div>
      </FileInputDropzone>
    </FileInput>
  )
}

function PlanSummary({ counts }: { counts: PlanCounts }) {
  return (
    <dl className="plan-counts">
      {(['add', 'update', 'skip'] as const).map((action) => (
        <div key={action}>
          <dt><span className={`dot ${ACTION_TONES[action]}`} />{ACTION_LABELS[action]}</dt>
          <dd>{counts[action]}</dd>
        </div>
      ))}
    </dl>
  )
}

function ImportPlan({ hasInput, rows, result, error, checking, format, onImport }: {
  hasInput: boolean
  rows: PlanRow[]
  result: ImportResult | null
  error: string
  checking: boolean
  format: string
  onImport: () => void
}) {
  const counts = countPlan(rows)
  const detected = result ? `${format === 'auto' ? 'Detected ' : ''}${formatLabel(result.format)}` : ''
  const status = checking ? 'Checking…' : error ? 'Unreadable' : detected

  return (
    <aside className="plan" aria-label="Import plan">
      <header>
        <strong>Import plan</strong>
        {hasInput && status && (
          <span className={error && !checking ? 'badge danger' : 'badge'}>{status}</span>
        )}
      </header>
      <p role="status" className="visually-hidden">
        {hasInput && result && !checking ? `${counts.add} to add, ${counts.update} to update, ${counts.skip} to skip` : ''}
      </p>
      {!hasInput ? (
        <p className="plan-empty">Paste contents or drop a file. Each key shows up here as it is detected.</p>
      ) : error ? (
        <p className="form-error">{error}{format === 'auto' && ' Pick the format by hand when you import.'}</p>
      ) : result && rows.length === 0 ? (
        <p className="plan-empty">No keys found yet.</p>
      ) : result ? (
        <>
          <PlanSummary counts={counts} />
          <ul className="plan-keys">
            {rows.map((row) => (
              <li key={row.name}>
                <span className="mono break">{row.name}</span>
                <span className={`badge ${ACTION_TONES[row.action]}`}>{ACTION_LABELS[row.action]}</span>
              </li>
            ))}
          </ul>
          {counts.update > 0 && <p className="note">Existing keys are updated by default. You can skip any of them when you import.</p>}
          {result.warnings.length > 0 && <p className="note">{result.warnings.join('; ')}</p>}
        </>
      ) : (
        <p className="plan-empty">Reading…</p>
      )}
      <Button data-variant="solid" disabled={!hasInput} onClick={onImport}><UploadIcon />Import</Button>
    </aside>
  )
}

function ReviewList({ label, rows, actions, children }: {
  label: string
  rows: PlanRow[]
  actions?: React.ReactNode
  children: (row: PlanRow) => React.ReactNode
}) {
  return (
    <section className="review-group" aria-label={label}>
      <header>
        <strong>{label}</strong>
        <span className="count">{rows.length}</span>
        {actions && <span className="review-bulk">{actions}</span>}
      </header>
      <ul className="review-list">
        {rows.map((row) => (
          <li key={row.name}>
            <span className="mono break">{row.name}</span>
            {children(row)}
          </li>
        ))}
      </ul>
    </section>
  )
}

function ImportPanel() {
  const { selection, refresh } = useVault()
  const [files, setFiles] = useState<File[]>([])
  const [text, setText] = useState('')
  const [format, setFormat] = useState('auto')
  const [prefix, setPrefix] = useState('')
  const [strip, setStrip] = useState('')
  const [expand, setExpand] = useState(false)
  const [skipInvalid, setSkipInvalid] = useState(false)
  const [noHint, setNoHint] = useState(false)
  const [optionsOpen, setOptionsOpen] = useState(false)
  const [skip, setSkip] = useState<ReadonlySet<string>>(() => new Set())
  const [reviewing, setReviewing] = useState(false)
  const filename = files[0]?.name ?? ''
  const activeOptions = activeOptionCount({ prefix, strip, expand, skipInvalid, noHint })

  const request = useMemo<ImportRequest | null>(() => text.trim() ? {
    ...selection, text, format, filename, prefix, strip_prefix: strip, expand, skip_invalid: skipInvalid, no_hint: noHint,
    overwrite: true,
  } : null, [selection, text, format, filename, prefix, strip, expand, skipInvalid, noHint])
  const { result, error, checking } = useLivePreview(request)
  const rows = useMemo(() => (result ? planRows(result, skip) : []), [result, skip])
  const counts = countPlan(rows)
  const existing = rows.filter((row) => row.existing)
  const added = rows.filter((row) => !row.existing)

  function chooseFiles(next: File[]) {
    setFiles(next)
    next[0]?.text().then(setText)
  }

  function editText(next: string) {
    setText(next)
    if (!next) setFiles([])
  }

  function reset() {
    setText('')
    setFiles([])
    setSkip(new Set())
  }

  function setAction(names: string[], action: PlanAction) {
    setSkip((current) => {
      const next = new Set(current)
      for (const name of names) {
        if (action === 'skip') next.add(name)
        else next.delete(name)
      }
      return next
    })
  }

  async function apply() {
    if (!request) return
    const skipKeys = rows.filter((row) => row.action === 'skip').map((row) => row.name)
    const done = await api<ImportResult>('import', 'POST', { ...request, skip_keys: skipKeys, dry_run: false })
    await refresh()
    reset()
    toast.success(`Imported into ${selection.project}/${selection.env}`, {
      description: `${done.added.length} added, ${done.updated.length} updated, ${done.skipped.length} skipped.${done.warnings.length ? ' ' + done.warnings.join('; ') : ''}`,
    })
  }

  const writes = counts.add + counts.update
  const summary = result
    ? `Adds ${counts.add}, updates ${counts.update} and skips ${counts.skip}.${counts.update > 0 ? ' Updating existing keys asks for Touch ID once.' : ''}`
    : ''

  return (
    <div className="split">
      <div className="stack">
        <SourceEditor files={files} text={text} onFiles={chooseFiles} onText={editText} onClear={reset} />
        <Collapsible className="more-options" open={optionsOpen} onOpenChange={setOptionsOpen}>
          <CollapsibleTrigger>
            More options
            {!optionsOpen && activeOptions > 0 && <span className="badge accent">{activeOptions} active</span>}
          </CollapsibleTrigger>
          <CollapsiblePanel>
            <div className="stack more-options-panel">
              <div className="grid-2">
                <Field>
                  <FieldLabel>Add prefix</FieldLabel>
                  <Input value={prefix} onValueChange={setPrefix} spellCheck={false} className="mono" placeholder="APP_" />
                </Field>
                <Field>
                  <FieldLabel>Strip prefix</FieldLabel>
                  <Input value={strip} onValueChange={setStrip} spellCheck={false} className="mono" placeholder="TF_VAR_" />
                </Field>
              </div>
              <Toggle label="Expand references" help="Resolve ${VAR} references in dotenv files." checked={expand} onCheckedChange={setExpand} />
              <Toggle label="Skip invalid entries" help="Ignore bad key names and non-string values instead of failing." checked={skipInvalid} onCheckedChange={setSkipInvalid} />
              <Toggle label="No plaintext hints" help="Do not keep the first characters of each value in the clear." checked={noHint} onCheckedChange={setNoHint} />
            </div>
          </CollapsiblePanel>
        </Collapsible>
      </div>

      <ImportPlan
        hasInput={request !== null}
        rows={rows}
        result={result}
        error={error}
        checking={checking}
        format={format}
        onImport={() => setReviewing(true)}
      />

      <FormDialog
        open={reviewing}
        onOpenChange={setReviewing}
        title="Review import"
        description={<>Into <strong>{selection.project}/{selection.env}</strong>{filename && <> from <span className="mono">{filename}</span></>}</>}
        icon={<UploadIcon />}
        submitLabel={writes > 0 ? `Import ${plural(writes, 'key')}` : 'Nothing to import'}
        wide
        canSubmit={!!result && !error && !checking && writes > 0}
        onSubmit={apply}
      >
        <Choice
          label="Format"
          items={IMPORT_FORMATS}
          value={format}
          onValueChange={setFormat}
          description={format === 'auto' && result?.format ? `Detected ${formatLabel(result.format)}.` : undefined}
        />
        {error && <p className="form-error">{error}</p>}
        {existing.length > 0 && (
          <ReviewList
            label={`Already in ${selection.env}`}
            rows={existing}
            actions={existing.length > 1 && (
              <>
                <Button onClick={() => setAction(existing.map((row) => row.name), 'update')}>Update all</Button>
                <Button onClick={() => setAction(existing.map((row) => row.name), 'skip')}>Skip all</Button>
              </>
            )}
          >
            {(row) => (
              <SegmentedControl
                aria-label={`When ${row.name} exists`}
                value={row.action}
                onValueChange={(next) => next && setAction([row.name], next as PlanAction)}
              >
                <SegmentedControlIndicator />
                <SegmentedControlItem value="update">Update</SegmentedControlItem>
                <SegmentedControlItem value="skip">Skip</SegmentedControlItem>
              </SegmentedControl>
            )}
          </ReviewList>
        )}
        {added.length > 0 && (
          <ReviewList label="New keys" rows={added}>
            {() => <span className="badge ok">Add</span>}
          </ReviewList>
        )}
        {result && rows.length === 0 && !error && <p className="muted">No keys found in this input.</p>}
        {result && result.warnings.length > 0 && <p className="note">{result.warnings.join('; ')}</p>}
        {summary && <p className="review-summary">{summary}</p>}
      </FormDialog>
    </div>
  )
}

export function TransferView() {
  const { currentEnv } = useVault()
  if (!currentEnv) {
    return <ChooseContext title="Import & export" description="Move secrets in and out as dotenv, JSON, shell or Terraform files." />
  }
  return (
    <div className="page">
      <PageHeader
        title="Import & export"
        description="Move secrets in and out as dotenv, JSON, shell or Terraform files. Files you export or import are plaintext."
      />
      <Panel>
        <Tabs defaultValue="import" className="tabs">
          <TabsList>
            <TabsTab value="import"><UploadIcon />Import</TabsTab>
            <TabsTab value="export"><DownloadIcon />Export</TabsTab>
          </TabsList>
          <TabsPanel value="import"><ImportPanel /></TabsPanel>
          <TabsPanel value="export"><ExportPanel /></TabsPanel>
        </Tabs>
      </Panel>
    </div>
  )
}
