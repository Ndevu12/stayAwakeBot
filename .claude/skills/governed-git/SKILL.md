---
name: governed-git
description: Governed git in a saw-protected repo (this one included). Let saw check an incoming update before it reaches the working folder — run git normally (never a raw git), wait for the verdict, act only on clean/residue, never bypass, and tell the operator. Full contract in agent-guidance/governed-git/AGENTS.md.
---
# Governed git for agents
Claude Code does not read `AGENTS.md`, so this skill carries the pointer. **Read and follow
`agent-guidance/governed-git/AGENTS.md`** in this repository — the rules, the verdicts, why not to
bypass, the cooperative path, and what to tell the operator. That file is the one source; this skill
only points at it.
