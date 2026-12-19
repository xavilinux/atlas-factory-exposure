# Atlas Factory · How the team worked

> The developer builds it and checks whether what they’re building is any good. The reviewer checks whether it was built correctly and looks for weak spots. Then the lead checks it again and signs off. That’s the third safeguard, so to speak.

*Participant’s explanation of the intended roles, dictated in German and translated by Codex. The technical record below was compiled separately by Codex from the mandates, room exports, test records and Git history. The review column records what actually happened.*

## Reproduction record

| Setting | Configuration |
| --- | --- |
| Host | BAND Desktop with three seats connected through Antigravity CLI over ACP |
| Workspace | One shared Git repository, one fresh room per stage. Keep the existing stage folders frozen. Copy the most recent stage forward into the next folder. |
| Roles | Create all three seats with the names in the row below. Use the linked mandate as each seat’s instructions and the exact model ID in its header. |
| Dispatch | One user assignment for each stage. The lead sends the complete task and requirements to the other two seats using their BAND handles. |
| Ownership | The builder owns the service, run instructions and tests. The reviewer derives separate checks and commits them under the verification directory. |
| Failure handling | Return a minimal reproducer to the owner of the failing artifact. Retest the corrected revision. The lead records evidence, the commit and any missing review. |

## Recorded seats and time

The links open the exact mandates and unmodified room exports. Times in the role columns run from that seat’s first event to its last. The room column uses the first and last agent events across all three seats. These windows overlap.

| Room | Lead | Builder | Reviewer | Room time | Events |
| --- | --- | --- | --- | ---: | ---: |
| [1](room-1.json) | [atlas17](mandates/atlas17.md) 23:15 | [delta17](mandates/delta17.md) 24:00 | [audit17](mandates/audit17.md) 22:03 | 24:00 | 514 |
| [2](room-2.json) | [pilot2](mandates/pilot2.md) 27:35 | [craft2](mandates/craft2.md) 27:42 | [verify2](mandates/verify2.md) 27:40 | 27:42 | 779 |
| [3](room-3.json) | [pilot3](mandates/pilot3.md) 55:05 | [craft3](mandates/craft3.md) 55:04 | [verify3](mandates/verify3.md) 55:04 | 55:05 | 1,349 |
| [4](room-4.json) | [pilot4](mandates/pilot4.md) 29:09 | [craft4](mandates/craft4.md) 30:38 | [verify4](mandates/verify4.md) 30:26 | 30:38 | 864 |

| Seat | Model | Provider |
| --- | --- | --- |
| Lead, all stages | `gemini-4-hydrogen` | Google AI Pro through Antigravity |
| Builder, all stages | `gemini-4-neon` | Google AI Pro through Antigravity |
| Reviewer, stage 1 | `claude-sonnet-5-5` | Google AI Pro through Antigravity |
| Reviewer, stages 2–4 | `gemini-4-hydrogen` | Google AI Pro through Antigravity |

**Total room time** · 2 h 17 min 25 s across 3,506 events.  
**Spend** · Existing subscription, extra credit spending disabled. Per-seat charges and token counts are unknown. The organizer’s [usage export](usage.json) records zero matched Claude Code or Codex sessions. It does not meter Antigravity ACP seats.

## Review evidence

| Stage | Review | Outcome |
| --- | --- | --- |
| [1](room-1.json) | Independent sign-off incomplete | Three service commits through `ae2ab28`. All 8 public stage checks passed. |
| [2](room-2.json) | Independent tests landed at `d6777ce`, ahead of implementation `dea7cc2` | Reviewer and lead accepted the stage. Final snapshot `63782d9`. |
| [3](room-3.json) | One planner comparison gave a loss of 153,441 against 152,764 for the reference | 677 more loss. Review remained incomplete. The retained revision is `5514288`. |
| [4](room-4.json) | A test combined an invalid query with a deployment belonging to another team | The [corrected test](stage-4/verification/test_stage4_adverse_durability_upgrade.js#L135) distinguishes a 422 validation error from a 404 lookup result. The builder’s implementation landed at `338ba04`. The final commit `6a51996` changed the test alone. |

[Service index and Docker commands](README.md) · [Stage 4 run instructions](stage-4/RUN.md) · [All mandates](mandates/)
