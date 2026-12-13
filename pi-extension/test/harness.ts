// A fake pi and a fake Sentinel server for driving the extension's handlers.

import type { ExtensionAPI } from "@earendil-works/pi-coding-agent";

export type Call = { method: string; path: string; body: any };
export type Reply = { status?: number; json?: unknown; text?: string } | "refuse" | "hang";
export type Route = (call: Call) => Reply;

type Handler = (event: any, ctx: any) => unknown;

export function fakeSentinel(route: Route) {
  const calls: Call[] = [];
  const original = globalThis.fetch;
  globalThis.fetch = (async (input: string | URL | Request, init?: RequestInit) => {
    const url = new URL(String(input));
    const call: Call = {
      method: init?.method ?? "GET",
      path: url.pathname,
      body: init?.body ? JSON.parse(String(init.body)) : undefined,
    };
    calls.push(call);
    const reply = route(call);
    if (reply === "refuse") throw new TypeError("fetch failed");
    if (reply === "hang") {
      return new Promise<Response>((_resolve, reject) => {
        const signal = init?.signal;
        if (signal?.aborted) return reject(signal.reason);
        // A real hung socket keeps the event loop alive; the extension's
        // AbortSignal.timeout does not (its timer is unref'd). Without this,
        // Node 22's test runner sees an empty loop and cancels the test.
        const open = setInterval(() => {}, 60_000);
        signal?.addEventListener(
          "abort",
          () => {
            clearInterval(open);
            reject(signal.reason);
          },
          { once: true },
        );
      });
    }
    const body = reply.text ?? JSON.stringify(reply.json ?? {});
    return new Response(body, { status: reply.status ?? 200 });
  }) as typeof fetch;
  return {
    calls,
    restore() {
      globalThis.fetch = original;
    },
  };
}

export function fakePi() {
  const handlers = new Map<string, Handler>();
  const commands = new Map<string, { handler: (args: string, ctx: any) => unknown }>();
  const pi = {
    on(event: string, handler: Handler) {
      handlers.set(event, handler);
      return () => handlers.delete(event);
    },
    registerCommand(name: string, options: { handler: (args: string, ctx: any) => unknown }) {
      commands.set(name, options);
    },
  } as unknown as ExtensionAPI;

  const notes: Array<{ message: string; level: string }> = [];
  const status = new Map<string, string | undefined>();
  const ctx = {
    cwd: "/tmp/project",
    signal: undefined,
    sessionManager: { getSessionFile: () => "/tmp/project/session.jsonl" },
    ui: {
      notify: (message: string, level: string) => notes.push({ message, level }),
      setStatus: (key: string, text: string | undefined) => status.set(key, text),
      setWidget: () => {},
    },
  };

  return {
    pi,
    ctx,
    notes,
    status,
    commands,
    emit(event: string, payload: unknown = {}) {
      const handler = handlers.get(event);
      if (!handler) throw new Error(`no handler for ${event}`);
      return handler(payload, ctx);
    },
  };
}

// A server that allows everything and keeps a current state.
export function healthyRoute(state = { current: "idle" }, decision = "allow"): Route {
  return (call) => {
    if (call.path === "/health") return { json: { status: "ok", uptime: 1, chain_length: 3 } };
    if (call.path === "/state") return { json: { current: state.current, allowed_tools: [".*"], available_transitions: [] } };
    if (call.path === "/transition") {
      const previous = state.current;
      state.current = call.body.to_state;
      return { json: { previous, current: state.current, transition_count: 1 } };
    }
    if (call.path === "/gate") return { json: { decision, reason: decision === "deny" ? "nope" : "ok", state: state.current } };
    return { json: {} };
  };
}
