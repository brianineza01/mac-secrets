import { Button } from '@ui-sdk/react/button'
import { Field, FieldDescription, FieldError, FieldLabel } from '@ui-sdk/react/field'
import { Input } from '@ui-sdk/react/input'
import { Radio, RadioGroup, RadioIndicator } from '@ui-sdk/react/radio'
import { toast } from '@ui-sdk/react/toast'
import { Tooltip, TooltipContent, TooltipTrigger } from '@ui-sdk/react/tooltip'
import { useId, useMemo, useState } from 'react'
import { lockAll, lockNow } from '../actions'
import { setUnlockPolicy, unlockEnvironment, type Env } from '../api'
import { LockIcon, PencilIcon, ShieldIcon, UnlockIcon } from '../icons'
import {
  DEFAULT_TIMED_SECONDS, MAX_SECONDS, describeDuration, describePolicy, durationText, formatRemaining, formatUntil, lockState, pathOf, readLength, untilOf,
} from '../locks'
import { useClock } from '../clock'
import { useVault } from '../vault'
import { FormDialog } from './FormDialog'

function useUnlocked() {
  const { projects } = useVault()
  const now = useClock()
  return useMemo(() => projects.flatMap((p) => p.environments).filter((e) => lockState(e, now) === 'unlocked'), [projects, now])
}

export function LockMark({ env }: { env: Env }) {
  const now = useClock()
  const state = lockState(env, now)
  if (state === 'always') return null
  const until = untilOf(env)
  return (
    <span className="lock-mark" data-state={state}>
      {state === 'unlocked' ? <UnlockIcon /> : <LockIcon />}
      {state === 'unlocked' && <span aria-hidden="true">{formatRemaining(until - now)}</span>}
      <span className="visually-hidden">{state === 'unlocked' ? `Unlocked until ${formatUntil(until, now)}` : 'Locked'}</span>
    </span>
  )
}

export function LockBadge({ env }: { env: Env | undefined }) {
  const now = useClock()
  if (!env) return null
  const state = lockState(env, now)
  if (state === 'always') return <span className="badge">{describePolicy(0)}</span>
  const until = untilOf(env)
  return (
    <span className={state === 'unlocked' ? 'badge accent lock-badge' : 'badge lock-badge'}>
      {state === 'unlocked' ? <UnlockIcon /> : <LockIcon />}
      {state === 'unlocked' ? `Unlocked until ${formatUntil(until, now)}, ${formatRemaining(until - now)} left` : 'Locked'}
    </span>
  )
}

export function AccessCell({ env, onChangePolicy, onLock }: { env: Env; onChangePolicy: () => void; onLock: () => Promise<void> }) {
  const now = useClock()
  const state = lockState(env, now)
  const until = untilOf(env)
  const label = `Change policy for ${pathOf(env)}`
  return (
    <div className="access-cell" data-state={state}>
      {state !== 'always' && (
        <div className="access-state">
          {state === 'unlocked' ? <UnlockIcon /> : <LockIcon />}
          <span>{state === 'unlocked' ? `Unlocked until ${formatUntil(until, now)}` : 'Locked'}</span>
        </div>
      )}
      {state === 'unlocked' && (
        <div className="access-policy">
          <span className="countdown">{formatRemaining(until - now)} left</span>
          <Button className="ghost" onClick={onLock}>Lock now<span className="visually-hidden"> for {pathOf(env)}</span></Button>
        </div>
      )}
      <div className="access-policy">
        <span className={state === 'always' ? undefined : 'muted'}>{describePolicy(env.unlock_ttl_seconds)}</span>
        <Tooltip>
          <TooltipTrigger aria-label={label} data-policy-for={pathOf(env)} className="icon-button ghost" onClick={onChangePolicy}><PencilIcon /></TooltipTrigger>
          <TooltipContent>Change policy</TooltipContent>
        </Tooltip>
      </div>
    </div>
  )
}

export function LockAllRow() {
  const { syncLocks } = useVault()
  const unlocked = useUnlocked()
  if (unlocked.length === 0) return null
  return (
    <div className="sidebar-locks">
      <UnlockIcon />
      <span>{unlocked.length} unlocked</span>
      <Button className="ghost" onClick={() => lockAll(() => syncLocks())}>Lock all</Button>
    </div>
  )
}

export function AccessStrip({ env }: { env: Env }) {
  const { syncLocks } = useVault()
  const now = useClock()
  const [dialog, setDialog] = useState<'policy' | 'unlock' | null>(null)
  const detailId = useId()
  const unlockId = useId()
  const policyId = useId()
  const state = lockState(env, now)
  const until = untilOf(env)
  const sel = { project: env.project, env: env.name }

  return (
    <>
      <div className="access" role="group" aria-label={`Access for ${pathOf(env)}`} data-state={state}>
        <span className="access-icon" key={state}>{state === 'unlocked' ? <UnlockIcon /> : <LockIcon />}</span>
        <div className="access-body">
          <div className="access-title">
            <strong>{state === 'always' ? describePolicy(0) : state === 'locked' ? 'Locked' : `Unlocked until ${formatUntil(until, now)}`}</strong>
            {state === 'unlocked' && <span className="countdown">{formatRemaining(until - now)} left</span>}
            {state !== 'always' && <span className="badge">{describePolicy(env.unlock_ttl_seconds)}</span>}
          </div>
          <p id={detailId}>
            {state === 'always' && 'Every reveal, copy and export asks for Touch ID. To unlock for a while after one Touch ID, change the policy.'}
            {state === 'locked' && 'The next reveal, copy or export asks for Touch ID once. After that, reads stay silent until the unlock runs out.'}
            {state === 'unlocked' && 'Reads are silent until then. Writes and policy changes still ask for Touch ID.'}
          </p>
        </div>
        <div className="access-actions">
          {state === 'unlocked' && (
            <Button onClick={() => lockNow(sel, () => syncLocks())}><LockIcon />Lock now</Button>
          )}
          {state === 'always' ? (
            <Button disabled focusableWhenDisabled aria-describedby={detailId}><UnlockIcon />Unlock for…</Button>
          ) : (
            <Button id={unlockId} onClick={() => setDialog('unlock')}><UnlockIcon />Unlock for…</Button>
          )}
          <Button id={policyId} onClick={() => setDialog('policy')}>Change policy</Button>
        </div>
      </div>
      <PolicyDialog env={env} open={dialog === 'policy'} onClose={() => setDialog(null)} returnFocus={() => document.getElementById(policyId)} />
      <UnlockDialog env={env} open={dialog === 'unlock'} onClose={() => setDialog(null)} returnFocus={() => document.getElementById(unlockId)} />
    </>
  )
}

type Choice = 'always' | 'timed' | 'custom'

// Opening the dialog on an "every time" environment starts on 4 hours, the usual reason to open it.
function startingPolicy(env: Env | null): { choice: Choice; length: string } {
  const ttl = env?.unlock_ttl_seconds ?? 0
  if (ttl === 0 || ttl === DEFAULT_TIMED_SECONDS) return { choice: 'timed', length: '' }
  return { choice: 'custom', length: durationText(ttl) }
}

function PolicyChoice({ value, title, help }: { value: Choice; title: string; help: string }) {
  return (
    <Field className="choice">
      <Radio value={value}><RadioIndicator /></Radio>
      <div className="choice-text">
        <FieldLabel>{title}</FieldLabel>
        <FieldDescription>{help}</FieldDescription>
      </div>
    </Field>
  )
}

// A new key per opening resets the form, and keeps it mounted while it closes so focus returns to the trigger.
function useOpening(open: boolean) {
  const [opening, setOpening] = useState(0)
  const [wasOpen, setWasOpen] = useState(open)
  if (open !== wasOpen) {
    setWasOpen(open)
    if (open) setOpening((n) => n + 1)
  }
  return opening
}

type DialogProps = { env: Env | null; open: boolean; onClose: () => void; returnFocus: () => HTMLElement | null }

export function PolicyDialog({ env, open, onClose, returnFocus }: DialogProps) {
  const opening = useOpening(open)
  return <PolicyForm key={opening} env={env} open={open} onClose={onClose} returnFocus={returnFocus} />
}

function PolicyForm({ env, open, onClose, returnFocus }: DialogProps) {
  const { refresh } = useVault()
  const start = startingPolicy(env)
  const [choice, setChoice] = useState<Choice>(start.choice)
  const [length, setLength] = useState(start.length)
  const current = env?.unlock_ttl_seconds ?? 0
  const custom = choice === 'custom' ? readLength(length, MAX_SECONDS, '24 hours') : null
  const customError = custom && 'error' in custom && length.trim() ? custom.error : ''
  const seconds = choice === 'always' ? 0 : choice === 'timed' ? DEFAULT_TIMED_SECONDS : custom && 'seconds' in custom ? custom.seconds : null
  const unchanged = seconds === current

  return (
    <FormDialog
      open={open}
      onOpenChange={(next) => { if (!next) onClose() }}
      title="Change unlock policy"
      description={<>Choose when <strong>{env ? pathOf(env) : ''}</strong> asks for Touch ID. Current policy: {describePolicy(current)}.</>}
      icon={<ShieldIcon />}
      submitLabel="Save policy"
      finalFocus={returnFocus}
      canSubmit={seconds !== null && !unchanged}
      onSubmit={async () => {
        if (!env || seconds === null) return
        const saved = await setUnlockPolicy({ project: env.project, env: env.name }, choice === 'custom' ? durationText(seconds) : choice)
        await refresh()
        toast.success('Unlock policy saved', { description: `${pathOf(env)}: ${describePolicy(saved.unlock_ttl_seconds).toLowerCase()}.` })
      }}
    >
      <Field>
        <FieldLabel>Ask for Touch ID</FieldLabel>
        <RadioGroup className="choices" value={choice} onValueChange={(next) => next && setChoice(next as Choice)}>
          <PolicyChoice value="always" title="Every time" help="Every reveal, copy and export asks for Touch ID. The safest choice." />
          <PolicyChoice value="timed" title="4 hours" help="One Touch ID unlocks reads for 4 hours. Reveal, copy and export stay silent until it runs out." />
          <PolicyChoice value="custom" title="Custom" help="Pick any length from 1 minute to 24 hours." />
        </RadioGroup>
      </Field>
      {choice === 'custom' && (
        <Field invalid={customError ? true : undefined}>
          <FieldLabel>Length</FieldLabel>
          <Input value={length} onValueChange={setLength} spellCheck={false} className="mono" placeholder="1h30m" />
          <FieldDescription>Hours, minutes or seconds, like 30m, 1h or 1h30m. From 1 minute to 24 hours.</FieldDescription>
          {customError && <FieldError match>{customError}</FieldError>}
        </Field>
      )}
      {unchanged && seconds !== null && <p className="note">This is already the current policy. Choose another one to save.</p>}
      <p className="note">Saving asks for Touch ID or your Mac password. If the environment is unlocked, changing its policy locks it again.</p>
    </FormDialog>
  )
}

export function UnlockDialog({ env, open, onClose, returnFocus }: DialogProps) {
  const opening = useOpening(open)
  return <UnlockForm key={opening} env={env} open={open} onClose={onClose} returnFocus={returnFocus} />
}

function UnlockForm({ env, open, onClose, returnFocus }: DialogProps) {
  const { syncLocks } = useVault()
  const policy = env?.unlock_ttl_seconds || DEFAULT_TIMED_SECONDS
  const [length, setLength] = useState(durationText(policy))
  const read = readLength(length, policy, describeDuration(policy))
  const error = 'error' in read ? read.error : ''

  return (
    <FormDialog
      open={open}
      onOpenChange={(next) => { if (!next) onClose() }}
      title={`Unlock ${env ? pathOf(env) : ''}`}
      description="Reads stay silent for the length you choose. Writes and policy changes still ask for Touch ID."
      icon={<UnlockIcon />}
      submitLabel="Unlock"
      finalFocus={returnFocus}
      canSubmit={!error}
      onSubmit={async () => {
        if (!env || 'error' in read) return
        const result = await unlockEnvironment({ project: env.project, env: env.name }, read.seconds === policy ? undefined : durationText(read.seconds))
        await syncLocks()
        toast.success(`Unlocked until ${formatUntil(Date.parse(result.unlocked_until), Date.now())}`, {
          description: `${pathOf(env)}. Reads are silent until then.`,
        })
      }}
    >
      <Field invalid={error ? true : undefined}>
        <FieldLabel>Unlock for</FieldLabel>
        <Input
          value={length}
          onValueChange={setLength}
          onFocus={(event) => event.currentTarget.select()}
          autoFocus
          spellCheck={false}
          className="mono"
          placeholder="1h"
        />
        <FieldDescription>Up to {describeDuration(policy)}, the policy for this environment. Enter a shorter length, like 30m, to unlock for less.</FieldDescription>
        {error && <FieldError match>{error}</FieldError>}
      </Field>
      <p className="note">Unlocking asks for Touch ID or your Mac password.</p>
    </FormDialog>
  )
}
