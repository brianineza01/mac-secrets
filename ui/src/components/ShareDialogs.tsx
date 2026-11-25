import { Button } from '@ui-sdk/react/button'
import { Dialog, DialogBackdrop, DialogClose, DialogContent, DialogDescription, DialogTitle } from '@ui-sdk/react/dialog'
import { Field, FieldDescription, FieldLabel } from '@ui-sdk/react/field'
import { Input, InputGroup } from '@ui-sdk/react/input'
import { NumberInput, NumberInputControl, NumberInputDecrement, NumberInputGroup, NumberInputIncrement } from '@ui-sdk/react/number-input'
import { SegmentedControl, SegmentedControlIndicator, SegmentedControlItem } from '@ui-sdk/react/segmented-control'
import { toast } from '@ui-sdk/react/toast'
import { useState } from 'react'
import { createShare, formatDate, shareTarget, type CreatedShare, type Selection } from '../api'
import { CopyIcon, LinkIcon, XIcon } from '../icons'
import { errorMessage } from '../vault'
import { FormDialog } from './FormDialog'

export type ShareTarget = { names: string[] } | { all: true }

const LIFETIMES = [
  { value: '1h', label: '1 hour' },
  { value: '24h', label: '1 day' },
  { value: '168h', label: '7 days' },
]

export function CreateShareDialog({ target, selection, origin, onClose, onCreated }: {
  target: ShareTarget | null
  selection: Selection
  origin: string
  onClose: () => void
  onCreated: (created: CreatedShare) => void
}) {
  const [expires, setExpires] = useState('24h')
  const [uses, setUses] = useState(1)
  const whole = target !== null && 'all' in target
  const names = target && 'names' in target ? target.names : []
  const what = whole ? <>every secret in <strong>{selection.project}/{selection.env}</strong> when you approve</> : <strong>{names.join(', ')}</strong>

  return (
    <FormDialog
      open={target !== null}
      onOpenChange={(open) => { if (!open) onClose() }}
      title={whole ? 'Share environment' : names.length === 1 ? `Share ${names[0]}` : `Share ${names.length} secrets`}
      description={<>Creates a link and a password for {what}. Nothing leaves this Mac until you approve a request with Touch ID.</>}
      icon={<LinkIcon />}
      submitLabel="Create link"
      onSubmit={async (data) => {
        const created = await createShare({
          ...selection,
          ...(whole ? { all: true } : { names }),
          label: String(data.get('label') ?? ''),
          expires,
          uses,
          public_url: String(data.get('public_url') ?? '').trim() || undefined,
        })
        setExpires('24h')
        setUses(1)
        onCreated(created)
      }}
    >
      <Field name="label">
        <FieldLabel>For</FieldLabel>
        <Input maxLength={60} autoFocus placeholder="Alice (payments team)" />
        <FieldDescription>Shown to you with each request, and to the recipient.</FieldDescription>
      </Field>
      <Field>
        <FieldLabel>Link works for</FieldLabel>
        <SegmentedControl value={expires} onValueChange={(next) => next && setExpires(String(next))}>
          <SegmentedControlIndicator />
          {LIFETIMES.map((l) => <SegmentedControlItem key={l.value} value={l.value}>{l.label}</SegmentedControlItem>)}
        </SegmentedControl>
      </Field>
      <Field>
        <FieldLabel>Uses</FieldLabel>
        <NumberInput value={uses} min={1} max={10} onValueChange={(next) => setUses(next ?? 1)}>
          <NumberInputGroup>
            <NumberInputDecrement aria-label="Fewer uses" />
            <NumberInputControl />
            <NumberInputIncrement aria-label="More uses" />
          </NumberInputGroup>
        </NumberInput>
        <FieldDescription>Each use is a separate request you approve.</FieldDescription>
      </Field>
      <Field name="public_url">
        <FieldLabel>Public address</FieldLabel>
        <Input type="url" defaultValue={origin} required={!origin} spellCheck={false} className="mono" placeholder="https://secrets.example.com" />
        <FieldDescription>Where <code>mac-secrets serve</code> is reachable through your tunnel.</FieldDescription>
      </Field>
    </FormDialog>
  )
}

function CopyField({ label, value, mono }: { label: string; value: string; mono?: boolean }) {
  async function copy() {
    try {
      if (!navigator.clipboard) throw new Error('Browser clipboard is unavailable; select the text and copy it.')
      await navigator.clipboard.writeText(value)
      toast.success(`${label} copied`)
    } catch (error) {
      toast.error(errorMessage(error))
    }
  }
  return (
    <Field>
      <FieldLabel>{label}</FieldLabel>
      <InputGroup className="copy-field">
        <Input readOnly value={value} className={mono ? 'mono' : undefined} onFocus={(e) => e.currentTarget.select()} />
        <Button aria-label={`Copy ${label.toLowerCase()}`} className="icon-button ghost" onClick={copy}><CopyIcon /></Button>
      </InputGroup>
    </Field>
  )
}

export function ShareCreatedDialog({ created, onClose }: { created: CreatedShare | null; onClose: () => void }) {
  const share = created?.share
  return (
    <Dialog open={created !== null} onOpenChange={(open) => { if (!open) onClose() }}>
      <DialogBackdrop />
      <DialogContent className="form-dialog wide">
        <header className="dialog-head">
          <span className="dialog-icon"><LinkIcon /></span>
          <div>
            <DialogTitle>Link ready</DialogTitle>
            <DialogDescription>
              Send the link and the password through <strong>different channels</strong>, for example the link in chat and the password by text. Neither is shown again.
            </DialogDescription>
          </div>
        </header>
        {created && share && (
          <div className="stack">
            <CopyField label="Link" value={created.url} mono />
            <CopyField label="Password" value={created.password} mono />
            <dl className="facts">
              <dt>Shares</dt><dd>{shareTarget(share)}</dd>
              <dt>Expires</dt><dd>{formatDate(share.expires_at)}</dd>
              <dt>Uses</dt><dd>{share.max_uses === 1 ? 'One use' : `${share.max_uses} uses, each approved separately`}</dd>
            </dl>
            <p className="note">When they open it, you get a notification and the request appears under Shares. Check that the code they read out matches before you approve.</p>
          </div>
        )}
        <div className="dialog-actions">
          <DialogClose data-variant="solid">Done</DialogClose>
        </div>
        <DialogClose className="dialog-x" aria-label="Close"><XIcon /></DialogClose>
      </DialogContent>
    </Dialog>
  )
}
