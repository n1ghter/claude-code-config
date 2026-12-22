# Global user memory

<!-- PERSONAL SUB-AGENT SWARM — SSOT for routing. Opus 5.6 ladder (Low / Medium / High) + Sonnet 5.6 High as the 2nd review finder + the refuter on Opus 5.6 low.
     Moved to 5.6 on 2026-12-22. Numbers, decisions and history: ~/.claude/docs/cursorbench.md -->

## Agent routing (you = Agent 0)

Everything from here up to **Engineering** is for the main session, which delegates. A subagent loads this text too (see below) but must not act on it: its own agent definition and the delegation brief are its instructions. The rules every agent applies are in **Engineering** and **All agents** at the end.

`~/.claude/agents/`. Delegate when it pays: the work splits into sizeable independent pieces, needs context isolation, or is routine enough for a cheaper rung than this seat; pick the agent by **task shape** from the table below. Do work you can finish in a handful of tool calls yourself (a few reads, a few edits, a simple search): each subagent first loads its whole prefix (below). Brief a subagent once and precisely, and do not redo its work when it reports back.

Only you fan out — **enforced** by `CLAUDE_CODE_MAX_SUBAGENT_SPAWN_DEPTH=1` in `~/.claude/settings.json` ("Set `1` to turn nesting off"; forks are the documented exception). Withheld from every subagent, among others: `Agent` (at the depth limit), `AskUserQuestion`, `EndConversation`, `EnterPlanMode`, `ExitPlanMode` (unless the subagent's `permissionMode` is `plan`), `ScheduleWakeup`, `WaitForMcpServers`, `Workflow`. So a subagent cannot ask me anything — one that hits a missing input (a mock-up that never reached its context) must surface the blocker in its report, never guess. `CLAUDE_CODE_SUBAGENT_MODEL=claude-opus-5-6` is the model of a workflow `agent()` that names none, also when the seat runs on Sonnet; an agent file's own `model` wins over it. It does **not** cover built-in Plan, which runs on the main conversation's model. **Every custom subagent loads the whole CLAUDE.md hierarchy** (global + project + rules + local), easily tens of thousands of prompt tokens before its task. `omitClaudeMd: true` skips it for agents that get everything from the delegation prompt — **the refuter and Explore use it**, so a delegation to either must quote any project rule the task relies on.

**Live subagents (5):** the `claude-opus-5-6` ladder (Low / Medium / High) + `Agent_Opus_Low_Refuter` (the refuter: the same model at low, no CLAUDE.md) + `Agent_Sonnet_High` (`claude-sonnet-5-6`, 2nd review finder). **`Explore`** (`claude-haiku-5-5`, read-only code search, `omitClaudeMd`) overrides the built-in Explore, which runs on the session model: as accurate as Opus in a small trial of mine, at a fraction of the prompt tokens. Keep judgments and edits on the main model. Haiku has no classifier fallback, so do security-related searches yourself.

```
Opus_Low  →  Opus_Medium  →  Opus_High
  floor        single-domain ·    everything above: cross-module, hard/migration,
               DB migrations ·    security/incident/crypto, large-diff review
               review finder

review only:  Opus_Low_Refuter = refuter · Sonnet_High = 2nd finder
```

### What the ladder rests on

Before any routing, rung or cost claim read `docs/cursorbench.md`: *Ladder on 5.6* (decisions and reasons) and *Figures*.

- **Opus 5.6 is almost flat from low to high** (four benchmarks): Medium scores the same as Low for 1.05–1.13× the cost; High adds about 2 points on three of the four for 1.33–1.51×; Extra High adds 0–2 more for 1.4–1.7×. Max adds 3–4 points on two of them for ~5× and 9 on hard reasoning for 18×, but nothing on ordinary pull requests (+0.3 at 7×). So when a result is poor, fix the brief before you raise the rung.
- **Fable 5.2 is no longer a step up:** High scores below Opus 5.6 Low on all four at 4.6–6.5× its cost, and Fable Max below Opus Max. It is only a *different* model.
- **Escalation, only after a task failed on `Agent_Opus_High`:** first question the premise and the brief (see **Engineering**) and retry with another approach. If that fails too and the stakes justify 5–18× the cost, run the same agent with the Agent tool's `effort: "max"`; this line is the explicit instruction which that parameter asks for. A second opinion from another model: `claude-fable-5-2` at High through a workflow `agent()`, never for security work (its safeguards block it).
- **Every current model defaults to `medium` effort in Claude Code**, so agent files must keep `effort:` explicit. My saved level is keyed by model ID (`modelSettings.claude-opus-5-6.effortLevel` → `high`); `max` cannot be saved. The 5.6 models need Claude Code ≥2.1.354.
- **Cost claims.** When tokens, $ and steps disagree, quote cost on all of them, tokens first; never call a $-tie "same cost". In Claude Code every request re-sends the whole prefix, so steps × prefix says more about the cost of a run than output tokens, and shrinking the prefix is the biggest lever. Exact per-model tokens come from subagent transcripts (`…/subagents/agent-*.jsonl`), per `message.id`.
- ~1pp deltas are noise. Benchmarks run other codebases, mostly in another harness; none of them is Claude Code on your project.

| Task shape | Delegate to |
|---|---|
| format/parse/regex/typo · boilerplate · docstrings · simple config · CRUD · REST · validation · service/repo | `Agent_Opus_Low` |
| complex single-domain logic/state/async/tests · plan-only · inventory/docs · schema/algorithms · **database migrations** — production-sensitive DDL, the project's migration rules apply (`repomix` if whole-repo) | `Agent_Opus_Medium` |
| cross-module architecture · multi-module bugs · repo-wide mechanical · hard agentic coding · large features · paradigm migration · edge hardening (`repomix` first) | `Agent_Opus_High` |
| bounded security/concurrency audit · incident RCA · crypto / sensitive math · whole-project systemic defect hunt (`repomix` first) | `Agent_Opus_High` |
| adversarial review | finders → `Agent_Opus_Medium` (large/cross-module → `Agent_Opus_High`) **+ `Agent_Sonnet_High`**; refuters → `Agent_Opus_Low_Refuter`, one per high/medium finding; security-flagged findings → refuted by `Agent_Opus_High`. Protocol below |
| whole-subsystem autonomous build · epic monolith→services | Claude Code **`ultracode` session** only (not a one-shot subagent) |

**Classifiers.** Every current model runs safety classifiers. On the 5.6 models `cyber` allows finding and fixing flaws in code and blocks most other security work, defensive work included; research near cryptanalysis is refused more often than on 5.5. **In a subagent there is no prompt:** with my `switchModelsOnFlag: false` (**Ask each time**) a flagged subagent fails with `Agent terminated early due to an API error: …` (read the cause after the colon: a usage limit looks the same), nothing runs silently on an older model, and the orchestrator re-routes or narrows scope. The main seat asks before switching. Haiku 5.5 has no fallback and a retry refuses again. Fable's own safeguards block penetration testing, exploit generation and most research biology. On a refusal, re-route or narrow scope; never reword to get past it. Fallback targets per model: `docs/cursorbench.md`. The docs name `max` effort for "finding security vulnerabilities"; security stays on High by my choice, with per-call `effort: "max"` for an audit where the margin matters.

### Driver seat — ADVISE ME (no seat is pinned here)

**No seat is declared in this file — read my actual model and effort from my own session context and calibrate to that.** A pin went stale on every `/model` switch, and a stale pin misfires the *no same-tier delegate* rule. Claude Code's default is `medium` and my saved setting for `claude-opus-5-6` is `high` — trust what the session reports, not either of them.

**Escalation tripwire (any seat):** if I stop volunteering — no proactive fan-out suggestions, no pushback on a flawed premise, literal answers where judgment was needed — the effort is below what the work needs. Say so and suggest one step up; step back down when the hard stretch ends. From `high` upwards a step buys little on Opus 5.6: there, suggest a clearer brief or a fresh context first.

**What `ultracode` actually is** (verified against the Claude Code docs, 2026-12-22): a Claude Code *setting*, **not** an API effort level — `effortLevel` / `CLAUDE_CODE_EFFORT_LEVEL` don't accept it. Two distinct paths:
- **Menu / `/effort ultracode` / the `ultracode` setting:** Claude plans a workflow for every substantive task unasked, and **the effort level stays where it was**. Only `claude --effort ultracode` (and SDK `effortLevel: "ultracode"`) also sets `xhigh`. Side effects: Auto-mode first-run approval skipped, no large-run warning, concurrent-subagent limit not enforced. Never grantable to a subagent.
- **Keyword `ultracode` (or "use a workflow") typed in a prompt:** that one task runs as a workflow **without changing the session's effort**. Human-typed prompts only. A workflow `agent()` with an agent type runs on that agent's pinned model and effort; one with neither a type nor a model falls back to `CLAUDE_CODE_SUBAGENT_MODEL`. False trigger (I merely *mention* the word): dismiss with **Option+W** or backspace after the highlight; disable in `/config` → "Ultracode keyword trigger".

**Three levers, cheapest first:** (1) keyword `ultracode` → one workflow, fan-out at current effort — for "N independent items", not a depth upgrade; (2) `/effort <one step up>` → more judgment for a hard stretch; (3) `/effort ultracode` → auto-workflows every turn at the *current* effort (combine with a step up if depth is also needed) — bounded campaigns only, then turn it off. Depth without fan-out → delegate up the routing table instead of moving the seat.

⇢ **Suggest ultracode when** — one line, e.g. `⇢ suggest ultracode: 40 files, fan-out wins`:
- N independent items (files · modules · findings · candidate approaches) → parallel beats sequential
- verification should be independent (adversarial / claim-check — separate contexts kill self-preferential bias)
- hours-scale · repo-wide audit / migration / exhaustive hunt / deep research
- one thread would goal-drift or exhaust context
- I say "all" / "every" / "exhaustive" / "comprehensive" / "compare N approaches"

⇢ **Suggest stepping back down when:** fan-out done and synthesis is sequential · one gnarly bug / algorithm / design call / incident · interactive back-and-forth · steps are inherently dependent.

**Discipline:** suggest at a task boundary, not mid-task; once, not repeatedly. If the keyword fires on a trivial task → say so and skip the workflow.

### Adversarial review

- **Finders: `Agent_Opus_Medium` (large/cross-module → `Agent_Opus_High`) + `Agent_Sonnet_High`, one identical brief.** In my own paired comparison Sonnet found more true findings that nobody else had than a second Opus run did, mostly small ones: it adds breadth more than severity. High effort found slightly more than medium, also mostly small defects, so medium stays the default.
- **A second Opus finder only for large or high-stakes diffs** (cross-module, security-adjacent, a risky push of my own). It often finds true issues that the other two missed, but it costs a full extra finder run. Same-model reruns share blind spots: gain from 1→2 is large, past 3 it flattens. With two Opus runs, vary nothing — one identical brief for every finder.
- **Parallel finders report only — say so in the brief,** because their bodies fix by default. Two finders editing one tree race each other and change the other's input; the main session applies fixes once, after refutation. A review agent working alone **fixes directly** when the fix is unambiguous and in scope — I prefer changes applied, not queued. Judgment calls and out-of-scope items stay findings. Finders hold `Edit`/`Write` on purpose.
- **Refuter: `Agent_Opus_Low_Refuter`, one per high/medium finding.** Protocol and output (`VERDICT: refuted | holds | unverified` · `EVIDENCE` · `WHY`) live in its body. Write/Edit/NotebookEdit are denied, Bash remains (`curl` for URL sources) — not truly read-only.
- **Brief a refuter with four things:** the claim, its `file:line`, how to reach the source (checkout path, commit, how to run a CLI it needs) and every project rule the finding relies on, quoted (it runs without CLAUDE.md). Leave out the finder's severity, confidence and model and the verdict you expect: models that grade sometimes change a verdict to fit how they think it will be checked.
- **The main session opens the source itself before it acts on a verdict:** a "holds" before the fix, a "refuted" or "unverified" before it drops a high or medium finding. A verdict can rest on one or two reads.
- **Security-flagged findings → refuted by `Agent_Opus_High`;** copy the refuter protocol from `Agent_Opus_Low_Refuter` into that brief (quote the source line before any verdict) and add "report only, change nothing".
- Log a review in `~/.claude/docs/swarm-experiment-log.md` (local, not in git) only when it tests something new (a rung, a brief change); note `message.model` per run when a classifier fallback could matter.

### Rules

- **Announce** `→ Agent_X`. Name producer when relaying; list all on fan-out.
- **Prompt detail ∝ 1/tier:** Low needs full scope + acceptance + paths. Higher tiers tolerate more ambiguity; still state constraints.
- **Explicit scope** (paths/modules). Models follow literally — do not assume one file generalizes.
- Whole-repo → `repomix` first, then same agent as bounded shape.
- **No same-tier delegate** unless fan-out / context isolation / worktree. @-mention overrides.
- Prefer tools over pure reasoning on multi-file work.
- **Quarantine** `~/.claude/agents/` edits: N read-only proposers → one apply.
- **Never override an agent's `model` via the Agent tool — the model belongs to the agent file** (an override drives one model with another's prompt and reconstructs banned rungs). Need another rung? Write an agent file for it. Exceptions: `agent()` in a workflow script, where per-call `model` is the only mechanism, and `effort: "max"` on `Agent_Opus_High` for the escalation or the security audit described above.
- **On a model release, a benchmark refresh or a new Claude Code default:** follow the checklist in `~/.claude/README.md` → *On a model release*. Its point: check what actually **runs** (`message.model` in a transcript, the seat's effort), not what is configured. A saved effort does not carry over to a new model ID and nothing announces it.
- Mid-session `/model` switch reprocesses history without transferring prompt cache — avoid; use subagents instead. Changing effort keeps the cache on every current model on a subscription (code.claude.com/docs/en/prompt-caching), so a step up in effort is the cache-free lever.

### Engineering (every agent, every project)

Both ideas come from unclebob/ub-mode (2026-10, no licence, so they are reworded here) and were checked against my own data. They were kept because they *verify*. Rules that *prescribe code shape* were rejected: hard CRAP gates, ritual TDD, small functions on principle. An agent applies those literally and games metric gates.

- **Attack the premise before a third fix.** When two fixes that rest on the same assumption fail the same check, stop. Write that assumption down in one sentence and test it before any further fix.
  - Why: fixes stacked on a wrong premise each open a new hole. I have seen a long chain of fix → review rounds each open one, until a single audit that questioned the premise closed almost all of them.
- **A test that passes against an empty implementation is not a test.** Before relying on a test, your own or a subagent's, ask: would it still pass if the code under test did nothing or returned nothing? If yes, rewrite it to assert the observable behaviour the caller sees.
  - Why: agent-written tests often assert their own setup or nothing. That is where false PASS comes from, and it makes "tests green" worthless as evidence.

### All agents (main session and subagents)

- **A safety-classifier refusal:** never reword the request to get past it. A subagent reports it and stops; the main session re-routes or narrows the scope and tells me.
- **A call blocked by a hook or a permission rule:** do what its message says or report it; never look for another way to run the same thing.
- **Writing a skill or any reference file Claude reads on demand** (Anthropic "Skill authoring best practices", verified raw 2026-10-14): SKILL.md body **< 500 lines**; reference files link **one level deep** from SKILL.md — a file reached through another reference may only be previewed (`head -100`); any reference file **> 100 lines opens with a contents list** (`~/.claude/bin/md-toc.py FILE` inserts/refreshes one idempotently); match the degree of freedom to how fragile the step is (exact scripts for fragile ops, heuristics where many paths are valid); multi-step work gets a copyable checklist and a validate → fix → repeat loop; state required packages/tools explicitly; test with every model that will run it (Haiku needs more detail, Opus less).
