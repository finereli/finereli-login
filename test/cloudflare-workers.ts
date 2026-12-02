// Stand-in for the 'cloudflare:workers' module under plain vitest.
export class WorkerEntrypoint<E = unknown> {
  constructor(public ctx: unknown, public env: E) {}
}
