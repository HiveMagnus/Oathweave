import { AsyncLocalStorage } from 'node:async_hooks'
import type { AuditEventInput, Principal } from '../types/index.js'

export interface ActingParty {
  /** The client the request's token was issued to. */
  readonly clientId: string
  readonly detail: Readonly<Record<string, unknown>>
}

const storage = new AsyncLocalStorage<ActingParty>()

/** The acting party of an authenticated request, or undefined when the caller acts for itself. */
export function actingPartyOf(principal: Principal): ActingParty | undefined {
  if (principal.act !== undefined && principal.clientId) return { clientId: principal.clientId, detail: { act: principal.act } }
  return undefined
}

export function runWithActingParty<T>(party: ActingParty | undefined, run: () => T): T {
  return party ? storage.run(party, run) : run()
}

/** `event` with the acting party added. The party comes from the verified request, so it wins over the event's own detail. */
export function withActingParty(event: AuditEventInput, party: ActingParty | undefined = storage.getStore()): AuditEventInput {
  if (!party) return event
  return { ...event, clientId: event.clientId ?? party.clientId, detail: { ...event.detail, ...party.detail } }
}
