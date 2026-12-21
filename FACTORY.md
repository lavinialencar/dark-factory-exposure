# FACTORY.md

Six seats in one Band room, two model families, one human message. This file is enough
to stand the factory up again and point it at a different spec.

## Result of this run

| | |
|---|---|
| Stages reached | 4 of 4, each folder passing its own suite and every earlier one in isolated mode |
| Human input | 1 message (the dispatch). Nothing else was sent to the room |
| Ledger | 190 numbered obligations, every one covered by a named black-box test |
| Planted faults caught by the tests | 23 of 23 (stage 1: 7, stage 2: 8, stage 3: 3, stage 4: 5) |
| Wall-clock time | 16 h 51 min, dispatch at 23:21 UTC on 18 Dec to the stage-4 freeze at 16:12 UTC on 19 Dec |
| Output tokens | 1,745,470 across 6 sessions (see `usage.json`) |

The dispatch opens with "This is a practice run". It was written as a rehearsal and then
chosen as the submitted run: it was started in a fresh room and a fresh repository, with
the mandates in `mandates/` and saved memory switched off, and nobody touched the room
after the dispatch. We submit it as it ran rather than rerun it to change one sentence.

The mandates, this file and the README were drafted with an AI assistant, which also typed
the dispatch into the room at the owner's request. It wrote none of the code in `stage-1/`
to `stage-4/`, `verify/` or `sim/`, and it sent nothing to the room after the dispatch.

## Seats

| Seat | Harness | Model | Owns |
|---|---|---|---|
| lead | Claude Code in Band Desktop | claude-opus-5-5 | the ledger, assignments, sign-off, commits. Writes no product code |
| builder | Claude Code in Band Desktop | claude-opus-5-5 | the service, from the spec and the ledger lines it is given |
| surface | Claude Code in Band Desktop | claude-sonnet-5-5 | pages people look at, Dockerfile, RUN.md |
| verifier | Claude Code in Band Desktop | claude-sonnet-5-5 | black-box tests in `verify/`, one or more per ledger line. Never reads the implementation |
| optimizer | Claude Code in Band Desktop | claude-opus-5-5 | the scored policy: measures the service against the starting policy with the supplied simulator, proposes measured changes |
| gate | Codex in Band Desktop | gpt-6-luna, effort high | last check: plants faults in a scratch copy to test the tests, runs the harness in isolated mode, reads the diff for test-fitting |

Work was spread across seats. Tool calls per seat in `room.json`: builder 714, verifier 642,
optimizer 349, gate 344, lead 287, surface 89.

## Where to look in room.json

`room.json` holds 6,846 seat messages up to the final report (text, tool calls and results,
task updates, thoughts). Share by seat: builder 28%, verifier 25%, lead 15%, gate 14%,
optimizer 13%, surface 4%. Each row below gives the time (UTC) and the first 8 characters
of the message `id`.

| Time | Seat | id | What happens |
|---|---|---|---|
| 18 Dec 23:21 | owner | `8663fe14` | the dispatch, the only human message |
| 23:23 | lead | `23cca5a7` | stage-1 ledger of 86 obligations, work split by seat |
| 23:24 | lead | `a6e749f6` | handoff in parts: the stage-1 spec verbatim, part 1 of 3 |
| 19 Dec 01:08 | gate | `70a1e39e` | stage 1 sign-off: 7 of 7 planted faults caught |
| 01:09 | lead | `c039209b` | stage 1 frozen at `b7232b4` |
| 03:17 | gate | `c1aff5d8` | stage 2 sign-off: 8 of 8 planted faults caught |
| 06:04 | optimizer | `413cdda3` | finds the stage-3 planner gives different plans across process starts |
| 06:04 | lead | `7a4efee4` | blocks the candidate: it breaks L83 and L150 |
| 06:05 | gate | `0e46fc47` | refuses to test `e726ee6` until the fix lands |
| 06:08 | builder | `b454d8bc` | root cause fixed in `b79dde2` (sorted walk over taken slots) |
| 06:11 | optimizer | `af969bc4` | checks that frozen stages 1 and 2 do not have the problem |
| 09:27 | gate | `45fc9833` | stage 3 sign-off: 3 of 3 planted faults caught |
| 15:47 | gate | `87920128` | stage 4 sign-off: 5 of 5 planted faults caught |
| 16:12 | optimizer | `8c449492` | the planner beats the starting policy on all 24 stage-4 quarters |
| 16:12 | lead | `81989e97` | final report: all four stages pass and are frozen |

## Design choices and why

1. **A numbered ledger before any code.** The lead turns every "must", limit, number and
   error case into one line with its spec section. Everything downstream refers to line
   numbers: assignments, tests, commits, sign-off. Where the spec is silent the lead takes
   the strictest reading and marks it `[choice]` with the reason, so a reviewer can see
   every judgment call in one place.
2. **The verifier never sees the code.** Its tests come from the spec and the ledger only,
   so they cannot inherit the builder's misreadings. Coverage is reported as "covered N of
   M ledger lines".
3. **The gate is a different model family.** It plants small faults (off-by-one, wrong
   comparison, dropped case, lost state on restart, slow path) and reruns the verifier's
   tests on each. A fault the tests miss goes back to the verifier as a missing test. With
   a second family checking, a mistake that every Claude seat makes the same way can still
   be caught.
4. **A seat only for the score.** The optimizer builds the starting policy as a separate
   baseline and plays both against the judges' simulator on many seeds and every profile,
   with the audit on and the 1 s limit checked. Policy changes go to the builder as a rule,
   a reason and a measured delta, and only land if every ledger line still passes.
5. **Cumulative frozen folders.** Each stage starts as a copy of the previous final
   folder; a frozen folder is never edited again, even when a later stage finds a flaw in
   it (see R1 and R3 below).
6. **Handoffs carry the whole task.** Room messages over 8,000 characters are rejected, so
   long handoffs go out as numbered parts with the full spec text.

## How the factory catches bad work, with examples from this run

| What went wrong | Who caught it | What changed |
|---|---|---|
| Plans differed between processes because Python's hash seed changed set iteration order | optimizer, replaying the same quarters in separate processes | builder made the planner walk slots and units in sorted order; verifier added tests across processes and hash seeds |
| Stage-3 memory grew about 160 MB per full-size quarter when one container is reused (garbage frozen before collection) | builder and verifier, on repeated quarters with imports | fixed in stage 4, recorded as R3 for frozen stage 3 |
| Kept-alive responses took 40 to 50 ms (headers and body in separate sends) | verifier timing tests | fixed in stage 4 (1.2 ms), recorded as R2 |
| 23 planted faults across the four stages | gate | every one was caught by the verifier's suite; none needed a new test this run |

## Measured cost

Wall-clock time per stage (from the commit log):

| Stage | Frozen at (UTC) | Time |
|---|---|---|
| 1 | 01:08, 19 Dec | 1 h 47 min |
| 2 | 03:18 | 2 h 10 min |
| 3 | 09:28 | 6 h 10 min |
| 4 | 16:12 | 6 h 41 min |

Tokens, from `harness usage` over the factory's own sessions only:

| Model | Sessions | Input | Cache write | Cache read | Output |
|---|---|---|---|---|---|
| claude-opus-5-5 | 3 | 3,198 | 4,385,851 | 266,575,728 | 955,521 |
| claude-sonnet-5-5 | 2 | 1,826 | 2,156,095 | 144,663,257 | 670,156 |
| gpt-6-luna | 1 | 1,641,147 | 0 | 50,947,537 | 119,793 |

All seats ran on flat-rate subscription plans (Claude and ChatGPT), so nothing was billed
per token. At list price, using the `PRICES` table in the kit's `harness/usage.py` on
`usage.json`, the Claude seats come to US$ 120.93:

| Model | List-price spend |
|---|---|
| claude-opus-5-5 | US$ 94.37 |
| claude-sonnet-5-5 | US$ 26.56 |
| gpt-6-luna | not in the kit's table, left unpriced rather than guessed |

 Docker ran in Colima with 4 CPUs and about 6 GiB on a 10-core,
16 GB laptop.

## What failed, and what we would change

1. **A hung Docker run held the shared lock for about 3 hours** during stage 3. Nothing
   else could run a check until it cleared. The lead now has every run write an owner file
   and a hard timeout; the next version of the mandates gives every check a time limit and
   kills a job that holds the lock with no progress.
2. **Seats were dormant in a room created from the command line**, and the first dispatch
   showed "Not sent" with no warning. Fix: after creating the room, restart each seat's
   host session for that room and confirm `presence=live binding=bound` before sending.
3. **R1: `stage-2/RUN.md` says `cd stage-1`**, copied from stage 1. The harness builds
   `stage-2/Dockerfile` directly, so checks pass, but a person following RUN.md by hand
   builds the wrong service. Found by the surface seat after stage 2 froze, and left as is
   because frozen folders are not edited. A RUN.md check before each freeze would have
   caught it. On 21 Dec, after the run, the owner changed that one line to `cd stage-2` by
   hand (the only hand edit in any stage folder; no code changed). Tag `stage-2-final` still
   points at the factory's original.
4. **R4: one scan request took over 1 s once** in a stage-4 test run. It never recurred
   in later full runs or in three slow-log rounds (no service call over 0.3 s). It looks
   host-side, but it is unexplained, and one such stall would zero a graded quarter.
5. **The gate kept posting task status after the run ended.** The last seat text is at
   16:12:48 UTC on 19 Dec, 16 h 51 min after the dispatch. After it, `room.json` holds 126
   gate task updates and one lead task update, up to 03:02 UTC on 21 Dec. They are idle
   status updates: the delivery time is 16 h 51 min, though the room spans 52 h.
   The next version tells the gate to stop after its final sign-off.
6. **Stages 3 and 4 took 13 of the 17 hours.** Their simulation sweeps ran at full size
   while code was still changing. The next version measures on small samples while a
   stage is open and runs the full sweep once, at freeze.

## Point it at another problem

The six mandates name no challenge: none of them mentions exposure, its specs or its
scoring. What changes for a new problem is the dispatch alone: where the specs, the harness
and the result repository live, the stage rules, and how the work is scored. The lead turns
the new specs into a new ledger, and every other seat works from ledger lines. We have run
this factory on the exposure track only.

## Stand it up

These are the commands we ran, with our paths replaced by `$FACTORY` (the workspace that
holds `mandates/`, `bin/` and the challenge kit), `$HOME_REAL` (your own home directory)
and `<owner>` (your Band handle).

**1. Install.** Band Desktop, Docker (we used Colima), Python 3.12, Git, Claude Code and
Codex. Sign Claude Code and Codex in once inside the clean profiles from step 2, not your
everyday ones.

**2. Give every seat a clean profile.** Seats must not inherit your memory, skills,
plugins, MCP servers or personal `CLAUDE.md`. One environment file sets that up for all of
them, `$FACTORY/bin/seat-env.sh`:

```sh
export HOME="$FACTORY/home-clean"            # empty home directory
export CLAUDE_CONFIG_DIR="$HOME_REAL/.claude-band"
export CODEX_HOME="$HOME_REAL/.codex-band"
export DOCKER_CONFIG="$HOME_REAL/.docker"     # keep Docker reachable
export DOCKER_HOST="unix://$HOME_REAL/.colima/default/docker.sock"
export ENABLE_CLAUDEAI_MCP_SERVERS=false
export CLAUDE_CODE_SKIP_PLUGIN_MCP_SERVERS=1
export CLAUDE_CODE_DISABLE_BUNDLED_SKILLS=1
```

`$CLAUDE_CONFIG_DIR/settings.json` turns off the rest: `"autoMemoryEnabled": false`,
`"disableBundledSkills": true`, `"includeCoAuthoredBy": false`, every plugin you have
installed set to `false` under `enabledPlugins`, and `claudeMdExcludes` listing your own
`CLAUDE.md` files.

Each harness starts through a two-line wrapper, so Band never launches a bare binary:

```sh
# $FACTORY/bin/seat-claude
source "$FACTORY/bin/seat-env.sh"
exec claude --strict-mcp-config --disable-slash-commands "$@"

# $FACTORY/bin/seat-codex
source "$FACTORY/bin/seat-env.sh"
exec codex "$@"
```

Start Band Desktop itself with `CLAUDE_CONFIG_DIR` and `CODEX_HOME` set to the clean
folders (quit the app and its `jamd` daemon first), so the runtimes it spawns inherit them.
Before the run, check that a seat sees no tools of yours:
`$FACTORY/bin/seat-claude -p "List your skills and MCP servers"` should name only Band's.

**3. Create the six agents**, one Band session each:

```sh
cd $FACTORY
mk() { band --session "df-$2" agent create --name "$1" --handle "$2" --description "$3" \
         --cwd $FACTORY --runtime-auth inherit "${@:4}"; }
C=(--transport claude-code-cli --spawn-command $FACTORY/bin/seat-claude)
X=(--transport codex-app-server --spawn-command $FACTORY/bin/seat-codex)
mk Lead      lead      "Runs the factory: ledger, assignments, sign-off. Writes no product code." "${C[@]}" --runtime-model claude-opus-5-5   --runtime-effort high
mk Builder   builder   "Builds the service to the spec from assigned ledger lines."               "${C[@]}" --runtime-model claude-opus-5-5   --runtime-effort high
mk Surface   surface   "Builds pages, container file and run instructions."                       "${C[@]}" --runtime-model claude-sonnet-5-5 --runtime-effort medium
mk Verifier  verifier  "Black-box tests against the ledger; never reads the implementation."      "${C[@]}" --runtime-model claude-sonnet-5-5 --runtime-effort high
mk Optimizer optimizer "Simulates the spec's score and proposes measured policy changes."         "${C[@]}" --runtime-model claude-opus-5-5   --runtime-effort high
mk Gate      gate      "Plants faults to test the tests, runs the isolated harness, signs off."   "${X[@]}" --runtime-model gpt-6-luna        --runtime-effort high
for s in lead builder surface verifier optimizer gate; do
  band agent instructions set --as <owner>/$s --instructions-file mandates/$s.md
done
```

**4. Open the room and wake every seat in it.** A room created from the command line
starts with its seats dormant, and a dispatch sent then fails without warning. Restart each
seat's host session for the new room and wait until all six report `live` and `bound`:

```sh
S=(lead builder surface verifier optimizer gate)
ROOM=$(band chat new --as <owner>/lead $(for s in ${S[@]:1}; do echo --with <owner>/$s; done) \
       | grep -o '[0-9a-f]\{8\}-[0-9a-f-]\{27\}' | head -1)
band chat add $ROOM <owner> --as <owner>/lead          # so you can watch and dispatch
for s in $S; do band restart --as <owner>/$s --host-session default-$ROOM; done
sleep 25
for s in $S; do echo "$s $(band status --as <owner>/$s | grep default-$ROOM | grep -o 'presence=[a-z]* binding=[a-z]*')"; done
```

**5. Dispatch once, then leave the room alone.** From your own account in Band Desktop,
tag the lead and send one message with: the workspace, kit and result repository paths;
where the specs are and the order to open them in; the folder layout; the exact check
command; the other seats' handles; and how the work is scored. Ours is the owner's one message
in `room.json`. Nothing else goes into the room until the lead reports.

**6. Collect the evidence.** When the lead reports, export the room (in the Band console:
the room's menu, Download, Download full room transcript) and save it unchanged as
`room.json`. Token use comes from
`python -m harness usage --home $CLAUDE_CONFIG_DIR --home $CODEX_HOME` in the kit folder.
