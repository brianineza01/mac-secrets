import { Button } from '@ui-sdk/react/button'
import { Dialog, DialogBackdrop, DialogClose, DialogContent, DialogDescription, DialogTitle } from '@ui-sdk/react/dialog'
import { useState, type FormEvent } from 'react'
import { XIcon } from '../icons'
import { errorMessage } from '../vault'
import { CONFIRM_ON_MAC, usePrompting } from '../prompt'
import { PromptStatus } from './Prompt'

type Props = {
  open: boolean
  onOpenChange: (open: boolean) => void
  title: string
  description?: React.ReactNode
  icon?: React.ReactNode
  submitLabel: string
  wide?: boolean
  canSubmit?: boolean
  finalFocus?: () => HTMLElement | null
  onSubmit: (data: FormData, form: HTMLFormElement) => Promise<void>
  children: React.ReactNode
}

export function FormDialog({ open, onOpenChange, title, description, icon, submitLabel, wide, canSubmit = true, finalFocus, onSubmit, children }: Props) {
  const [error, setError] = useState('')
  const [pending, setPending] = useState(false)
  const waiting = usePrompting(pending)

  async function submit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault()
    const form = event.currentTarget
    setPending(true)
    setError('')
    try {
      await onSubmit(new FormData(form), form)
      onOpenChange(false)
    } catch (err) {
      setError(errorMessage(err))
    } finally {
      setPending(false)
    }
  }

  return (
    <Dialog
      open={open}
      onOpenChange={(next, details) => {
        if (!next && pending) details.cancel()
        else {
          if (!next) setError('')
          onOpenChange(next)
        }
      }}
    >
      <DialogBackdrop />
      <DialogContent className={wide ? 'form-dialog wide' : 'form-dialog'} finalFocus={finalFocus}>
        <header className="dialog-head">
          {icon && <span className="dialog-icon">{icon}</span>}
          <div>
            <DialogTitle>{title}</DialogTitle>
            {description && <DialogDescription>{description}</DialogDescription>}
          </div>
        </header>
        <form className="stack" onSubmit={submit} autoComplete="off">
          {children}
          {error && <p className="form-error" role="alert">{error}</p>}
          <PromptStatus waiting={waiting} />
          <div className="dialog-actions">
            <DialogClose>Cancel</DialogClose>
            <Button type="submit" data-variant="solid" disabled={pending || !canSubmit}>
              {waiting ? CONFIRM_ON_MAC : submitLabel}
            </Button>
          </div>
        </form>
        <DialogClose className="dialog-x" aria-label="Close"><XIcon /></DialogClose>
      </DialogContent>
    </Dialog>
  )
}
