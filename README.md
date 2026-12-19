# Atlas Factory · Exposure

**Dark Factory Hackathon**  /  Team Atlas Factory  /  Exposure track

[Run the final service](stage-4/RUN.md) · [How the team worked](FACTORY.md) · [Roles](mandates/)

## My role

> I gave the AI the task. The AI did the programming. We used subagents through Gemini.

*Participant's account, dictated in German and translated into English by Codex. The project index below was compiled by Codex from the repository and the public test results.*

## Project index

| Service | What to inspect | Frozen revision | Public tests passed |
| --- | --- | --- | ---: |
| [Stage 1](stage-1/RUN.md) | Fleet inventory, scans and a daily maintenance plan | `ae2ab28` | 8/8 |
| [Stage 2](stage-2/RUN.md) | Version ordering, shared maintenance slots and the dashboard | `63782d9` | 12/12 |
| [Stage 3](stage-3/RUN.md) | Dependencies, indirect exposure and historical queries | `5514288` | 6/6 |
| [Stage 4](stage-4/RUN.md) | Late reports, amendments, withdrawals and corrections | `6a51996` | 6/6 |

**Demo case** · For day six the team initially sees zero affected cases. A late report reveals four for the same day. The historical view preserves what the team knew at each point.

**Run locally** · From the repository root with Docker running

```sh
docker build -t atlas-exposure ./stage-4
docker run --rm -p 127.0.0.1:8080:8080 -e PORT=8080 atlas-exposure
```

[Health check](http://127.0.0.1:8080/health) · [Operations dashboard](http://127.0.0.1:8080/dashboard) · [Stage 4 test correction](stage-4/verification/test_stage4_adverse_durability_upgrade.js#L135)

**Test scope** · 32 public checks in the isolated local harness. Hidden checks and the competition score remain unknown.
