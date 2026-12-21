// The orangebox recorder for OpenCode. "orangebox harness install opencode"
// writes this file and "orangebox harness remove opencode" takes it away;
// a change made here is overwritten by the next install.
//
// It reports what the agent does to orangeboxd, through "orangebox hook",
// and changes nothing: no hook here alters an input, a result or a
// decision, and none of them throws.
import { Plugin } from "@opencode/plugin"
import { spawn } from "node:child_process"

const BIN = "/usr/bin/orangebox"

// The hook client gives up on the daemon well before this. The limit is
// for a client that does not start or does not end.
const LIMIT_MS = 1500

// Sessions remembered for their working directory and their parent.
const MAX_TRACKED = 4096

const EVENTS = [
  "session.created",
  "session.execution.succeeded",
  "session.execution.failed",
  "session.execution.interrupted",
  "session.compaction.started",
]

function encode(payload) {
  try {
    return JSON.stringify(payload, (_, v) => (typeof v === "bigint" ? String(v) : v))
  } catch {
    // An input that is no JSON, a cycle for one, still leaves the call on
    // record by its name.
    return JSON.stringify({
      hook_event_name: payload.hook_event_name,
      session_id: payload.session_id,
      cwd: payload.cwd,
      tool_name: payload.tool_name,
      tool_use_id: payload.tool_use_id,
      unencodable: true,
    })
  }
}

// send hands one event to the hook client and resolves when the client has
// ended, which is when the daemon has the event or the client gave up.
function send(payload) {
  return new Promise((resolve) => {
    let child
    let settled = false
    const finish = () => {
      if (settled) return
      settled = true
      clearTimeout(timer)
      resolve()
    }
    const timer = setTimeout(() => {
      try {
        child?.kill("SIGKILL")
      } catch {}
      finish()
    }, LIMIT_MS)
    try {
      child = spawn(BIN, ["hook", "--harness", "opencode"], { stdio: ["pipe", "ignore", "ignore"] })
      child.on("error", finish)
      child.on("close", finish)
      child.stdin.on("error", () => {})
      child.stdin.end(encode(payload))
    } catch {
      finish()
    }
  })
}

function remember(map, key, value) {
  if (map.size >= MAX_TRACKED && !map.has(key)) map.delete(map.keys().next().value)
  map.set(key, value)
}

export default Plugin.define({
  id: "orangebox",
  async setup(ctx) {
    const here = ctx.location?.directory ?? ""
    // cwd holds the directory a session moved to with the cd tool, and
    // parents the sessions a subagent tool started; seen are the sessions
    // of this location, to tell their events from another location's.
    const cwd = new Map()
    const parents = new Map()
    const seen = new Map()

    const base = (name, sessionID) => {
      if (sessionID) remember(seen, sessionID, true)
      const p = { hook_event_name: name, session_id: sessionID ?? "", cwd: cwd.get(sessionID) ?? here }
      const parent = parents.get(sessionID)
      if (parent) p.parent_session_id = parent
      return p
    }
    const tool = (name, e) => {
      const p = base(name, e.sessionID)
      p.tool_name = e.tool
      p.tool_use_id = e.id
      p.tool_input = e.input
      p.agent = e.agent
      if (p.parent_session_id) p.agent_id = e.agent
      if (e.codemode) p.codemode = true
      return p
    }
    const quiet = (fn) => async (e) => {
      try {
        await fn(e)
      } catch {}
    }

    await ctx.tool.hook(
      "execute.before",
      quiet((e) => send(tool("tool.execute.before", e))),
    )
    await ctx.tool.hook(
      "execute.after",
      quiet((e) => {
        const p = tool("tool.execute.after", e)
        p.status = e.status
        if (e.status === "error") p.error = String(e.error?.message ?? "")
        else p.tool_response = e.result?.output
        if (e.tool === "cd" && e.status === "completed" && typeof e.result?.output?.cwd === "string")
          remember(cwd, e.sessionID, e.result.output.cwd)
        return send(p)
      }),
    )
    await ctx.session.hook(
      "prompt",
      quiet((e) => {
        const p = base("session.prompt", e.sessionID)
        p.prompt = String(e.prompt?.text ?? "")
        if (e.prompt?.files?.length) p.files = e.prompt.files
        return send(p)
      }),
    )
    await ctx.permission.hook(
      "evaluate",
      quiet((e) => {
        // An allowed action is on record as the tool call it belongs to.
        if (e.effect === "allow") return
        const p = base("permission.evaluate", e.sessionID)
        p.tool_name = e.action
        p.tool_use_id = e.source?.id
        p.effect = e.effect
        p.resources = e.resources
        return send(p)
      }),
    )

    const stream = new AbortController()
    void (async () => {
      try {
        for await (const ev of ctx.event.subscribe({ types: EVENTS, signal: stream.signal })) {
          try {
            const d = ev.data ?? {}
            if (ev.type === "session.created") {
              if ((d.location?.directory ?? here) !== here) continue
              if (d.parentID) remember(parents, d.sessionID, d.parentID)
              const p = base(ev.type, d.sessionID)
              p.agent_type = d.agent
              p.title = d.title
              void send(p)
            } else if (seen.has(d.sessionID)) {
              const p = base(ev.type, d.sessionID)
              if (d.reason) p.reason = d.reason
              void send(p)
            }
          } catch {}
        }
      } catch {}
    })()
    return () => stream.abort()
  },
})
