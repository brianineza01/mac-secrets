import { Button } from '@ui-sdk/react/button'
import { Field, FieldDescription, FieldLabel } from '@ui-sdk/react/field'
import { FileInput, FileInputDropzone, FileInputTrigger } from '@ui-sdk/react/file-input'
import { Input } from '@ui-sdk/react/input'
import { Select, SelectContent, SelectItem, SelectItemIndicator, SelectTrigger, SelectValue } from '@ui-sdk/react/select'
import { Switch, SwitchThumb } from '@ui-sdk/react/switch'
import { Tabs, TabsList, TabsPanel, TabsTab } from '@ui-sdk/react/tabs'
import { Textarea } from '@ui-sdk/react/textarea'
import { toast } from '@ui-sdk/react/toast'
import { useMemo, useState } from 'react'
import { api, splitList, type ImportResult } from '../api'
import { LockBadge } from '../components/Access'
import { Empty, PageHeader, Panel } from '../components/Page'
import { PromptStatus } from '../components/Prompt'
import { DownloadIcon, FolderIcon, LayersIcon, UploadIcon } from '../icons'
import { CONFIRM_ON_MAC, usePrompting } from '../prompt'
import { errorMessage, useVault } from '../vault'

const EXPORT_FORMATS = [
  { value: 'dotenv', label: '.env (dotenv)', file: '.env' },
  { value: 'json', label: 'JSON', file: 'secrets.json' },
  { value: 'shell', label: 'Shell exports', file: 'secrets.sh' },
  { value: 'tfvars', label: 'Terraform tfvars', file: 'secrets.auto.tfvars' },
  { value: 'tfvars-json', label: 'Terraform tfvars JSON', file: 'secrets.tfvars.json' },
]
const IMPORT_FORMATS = [{ value: 'auto', label: 'Detect from file' }, ...EXPORT_FORMATS.filter((f) => f.value !== 'shell')]
const EXISTING = [
  { value: 'abort', label: 'Stop if any key exists' },
  { value: 'skip', label: 'Skip existing keys' },
  { value: 'overwrite', label: 'Overwrite existing (Touch ID)' },
]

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

function ImportPanel() {
  const { selection, refresh } = useVault()
  const [files, setFiles] = useState<File[]>([])
  const [text, setText] = useState('')
  const [format, setFormat] = useState('auto')
  const [existing, setExisting] = useState('abort')
  const [prefix, setPrefix] = useState('')
  const [strip, setStrip] = useState('')
  const [expand, setExpand] = useState(false)
  const [skipInvalid, setSkipInvalid] = useState(false)
  const [noHint, setNoHint] = useState(false)
  const [plan, setPlan] = useState<{ key: string; result: ImportResult } | null>(null)
  const [pending, setPending] = useState(false)
  const waiting = usePrompting(pending)
  const filename = files[0]?.name ?? ''

  const request = useMemo(() => ({
    ...selection, text, format, filename, prefix, strip_prefix: strip, expand, skip_invalid: skipInvalid, no_hint: noHint,
    overwrite: existing === 'overwrite', skip_existing: existing === 'skip',
  }), [selection, text, format, filename, prefix, strip, expand, skipInvalid, noHint, existing])
  const key = JSON.stringify(request)
  const reviewed = plan?.key === key

  function chooseFiles(next: File[]) {
    const file = next[0]
    if (file && file.size > 5 * 1024 * 1024) {
      toast.error('That file is larger than the 5 MiB import limit.')
      setFiles([])
      return
    }
    setFiles(next)
    file?.text().then(setText)
  }

  async function preview() {
    setPending(true)
    try {
      const result = await api<ImportResult>('import', 'POST', { ...request, dry_run: true })
      setPlan({ key, result })
    } catch (error) {
      setPlan(null)
      toast.error(errorMessage(error))
    } finally {
      setPending(false)
    }
  }

  async function apply() {
    if (!reviewed) return
    setPending(true)
    try {
      const result = await api<ImportResult>('import', 'POST', { ...request, dry_run: false })
      setPlan(null)
      setText('')
      setFiles([])
      await refresh()
      toast.success(`Imported into ${selection.project}/${selection.env}`, {
        description: `${result.added.length} added, ${result.updated.length} updated, ${result.skipped.length} skipped.${result.warnings.length ? ' ' + result.warnings.join('; ') : ''}`,
      })
    } catch (error) {
      toast.error(errorMessage(error))
    } finally {
      setPending(false)
    }
  }

  return (
    <div className="split">
      <div className="stack">
        <FileInput accept=".env,.tfvars,.json,text/plain,application/json" value={files} onValueChange={chooseFiles}>
          <FileInputDropzone className="dropzone">
            <UploadIcon />
            <p><strong>{filename || 'Drop a .env, .tfvars or .json file'}</strong></p>
            <p className="muted">{filename ? `${text.length.toLocaleString()} characters loaded` : 'Or paste the contents below.'}</p>
            <FileInputTrigger>Choose file</FileInputTrigger>
          </FileInputDropzone>
        </FileInput>
        <Field>
          <FieldLabel>Contents</FieldLabel>
          <Textarea value={text} onValueChange={setText} rows={7} spellCheck={false} autoComplete="off" className="mono" placeholder={'API_KEY=…\nDATABASE_URL=…'} />
        </Field>
        <div className="grid-2">
          <Choice label="Format" items={IMPORT_FORMATS} value={format} onValueChange={setFormat} />
          <Choice label="When a key exists" items={EXISTING} value={existing} onValueChange={setExisting} />
          <Field>
            <FieldLabel>Add prefix</FieldLabel>
            <Input value={prefix} onValueChange={setPrefix} spellCheck={false} className="mono" />
          </Field>
          <Field>
            <FieldLabel>Strip prefix</FieldLabel>
            <Input value={strip} onValueChange={setStrip} spellCheck={false} className="mono" />
          </Field>
        </div>
        <Toggle label="Expand references" help="Resolve ${VAR} references in dotenv files." checked={expand} onCheckedChange={setExpand} />
        <Toggle label="Skip invalid entries" help="Ignore bad key names and non-string values instead of failing." checked={skipInvalid} onCheckedChange={setSkipInvalid} />
        <Toggle label="No plaintext hints" help="Do not keep the first characters of each value in the clear." checked={noHint} onCheckedChange={setNoHint} />
      </div>

      <aside className="plan">
        <header>
          <strong>Import plan</strong>
          <span className={reviewed ? 'badge ok' : 'badge'}>{reviewed ? 'Reviewed' : plan ? 'Out of date' : 'Not previewed'}</span>
        </header>
        {reviewed ? (
          <>
            <PlanGroup label="Add" tone="ok" names={plan.result.added} />
            <PlanGroup label="Update" tone="warn" names={plan.result.updated} />
            <PlanGroup label="Skip" tone="muted" names={plan.result.skipped} />
            {plan.result.warnings.length > 0 && <p className="note">{plan.result.warnings.join('; ')}</p>}
          </>
        ) : (
          <p className="muted">Preview a dry run first. Changing anything on the left requires a fresh preview before you can apply.</p>
        )}
        <div className="stack tight">
          <Button disabled={pending || !text.trim()} onClick={preview}>{pending && !reviewed ? 'Checking…' : 'Preview dry run'}</Button>
          <Button data-variant="solid" disabled={pending || !reviewed} onClick={apply}>
            {waiting && reviewed ? CONFIRM_ON_MAC : `Apply to ${selection.env}`}
          </Button>
        </div>
      </aside>
    </div>
  )
}

function PlanGroup({ label, tone, names }: { label: string; tone: string; names: string[] }) {
  return (
    <div className="plan-group">
      <div className="plan-group-head"><span className={`dot ${tone}`} />{label}<span className="count">{names.length}</span></div>
      {names.length > 0 && <ul>{names.map((n) => <li key={n} className="mono">{n}</li>)}</ul>}
    </div>
  )
}

export function TransferView() {
  const { selection, currentEnv } = useVault()
  if (!selection.project || !selection.env) {
    return (
      <div className="page">
        <PageHeader title="Import & export" />
        <Panel><Empty icon={<FolderIcon />} title="No environment selected"><p>Choose an environment from the sidebar first.</p></Empty></Panel>
      </div>
    )
  }
  return (
    <div className="page">
      <PageHeader
        eyebrow={<><FolderIcon />{selection.project}<span className="sep">/</span><LayersIcon />{selection.env}<LockBadge env={currentEnv} /></>}
        title="Import & export"
        description="Move secrets in and out as dotenv, JSON, shell or Terraform files. Files you export or import are plaintext."
      />
      <Panel>
        <Tabs defaultValue="export" className="tabs">
          <TabsList>
            <TabsTab value="export"><DownloadIcon />Export</TabsTab>
            <TabsTab value="import"><UploadIcon />Import</TabsTab>
          </TabsList>
          <TabsPanel value="export"><ExportPanel /></TabsPanel>
          <TabsPanel value="import"><ImportPanel /></TabsPanel>
        </Tabs>
      </Panel>
    </div>
  )
}
