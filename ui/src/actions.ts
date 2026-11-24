import { confirm } from '@ui-sdk/react/alert-dialog'
import { toast } from '@ui-sdk/react/toast'
import { api, ApiError, lockAllEnvironments, lockEnvironment, type Selection } from './api'
import { errorMessage } from './vault'

async function removeWithForce(
  path: string,
  body: Record<string, unknown>,
  question: { title: string; description: string },
  forceQuestion: { title: string; description: string },
) {
  if (!(await confirm({ ...question, confirmLabel: 'Remove', cancelLabel: 'Keep' }))) return false
  try {
    await api(path, 'DELETE', { ...body, force: false })
  } catch (error) {
    if (!(error instanceof ApiError) || error.status !== 409) throw error
    if (!(await confirm({ ...forceQuestion, confirmLabel: 'Remove everything', cancelLabel: 'Keep' }))) return false
    await api(path, 'DELETE', { ...body, force: true })
  }
  return true
}

export async function removeEnvironment(sel: Selection, refresh: () => Promise<void>) {
  try {
    const removed = await removeWithForce(
      'environments',
      sel,
      { title: `Remove ${sel.project}/${sel.env}?`, description: 'The environment and its history context are removed.' },
      { title: `${sel.env} still holds secrets`, description: 'Removing it also wipes every secret stored in it. This cannot be undone.' },
    )
    if (removed) {
      await refresh()
      toast.success(`Removed environment ${sel.env}`)
    }
  } catch (error) {
    toast.error(errorMessage(error))
  }
}

export async function removeProject(name: string, refresh: () => Promise<void>) {
  try {
    const removed = await removeWithForce(
      'projects',
      { name },
      { title: `Remove project ${name}?`, description: 'All of its environments are removed too.' },
      { title: `${name} still holds secrets`, description: 'Removing it also wipes every secret in every environment of the project. This cannot be undone.' },
    )
    if (removed) {
      await refresh()
      toast.success(`Removed project ${name}`)
    }
  } catch (error) {
    toast.error(errorMessage(error))
  }
}

export async function saveDefault(sel: Selection, refresh: () => Promise<void>) {
  try {
    await api('context', 'POST', sel)
    await refresh()
    toast.success(`${sel.project}/${sel.env} is now the default`, { description: 'The CLI uses it when no project or environment is given.' })
  } catch (error) {
    toast.error(errorMessage(error))
  }
}

export async function copyOnMac(sel: Selection, name: string, clearAfter: string) {
  try {
    await api('copy', 'POST', { ...sel, name, clear_after: clearAfter })
    toast.success(`Copied ${name} on your Mac`, {
      description: /^0+[a-z]*$/.test(clearAfter) ? 'Clipboard clearing is off.' : `Clears in ${clearAfter} if unchanged.`,
    })
  } catch (error) {
    toast.error(errorMessage(error))
  }
}

export async function lockNow(sel: Selection, sync: () => Promise<void>) {
  const path = `${sel.project}/${sel.env}`
  try {
    const { locked } = await lockEnvironment(sel)
    await sync()
    if (locked.length) toast.success(`Locked ${path}`, { description: 'The next reveal, copy or export asks for Touch ID again.' })
    else toast.info(`${path} was already locked`)
  } catch (error) {
    toast.error(errorMessage(error))
  }
}

export async function lockAll(sync: () => Promise<void>) {
  try {
    const { locked } = await lockAllEnvironments()
    await sync()
    if (locked.length) {
      toast.success(`Locked ${locked.length} environment${locked.length === 1 ? '' : 's'}`, { description: locked.join(', ') })
    } else {
      toast.info('Nothing was unlocked')
    }
  } catch (error) {
    toast.error(errorMessage(error))
  }
}
