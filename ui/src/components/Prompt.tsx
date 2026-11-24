import { SpinnerIcon } from '../icons'
import { CONFIRM_DETAIL } from '../prompt'

// The hidden region stays mounted so a screen reader hears the text when it appears.
export function PromptStatus({ waiting, className }: { waiting: boolean; className?: string }) {
  return (
    <>
      <span role="status" className="visually-hidden">{waiting ? CONFIRM_DETAIL : ''}</span>
      {waiting && (
        <span className={className ? `prompt-status ${className}` : 'prompt-status'} aria-hidden="true">
          <SpinnerIcon className="spin" />
          {CONFIRM_DETAIL}
        </span>
      )}
    </>
  )
}
