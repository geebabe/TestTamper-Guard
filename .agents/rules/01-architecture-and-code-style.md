---
trigger: always_on
description: Core architectural invariants and coding standards for TestTamper-Guard
---

# Architectural Invariants for TestTamper-Guard

1. **Zero LLM Calls, Sub-100ms Execution:**
   - Never use network requests or external APIs inside `src/tamper_guard/analyzer/`.
   - All AST parsing must use Python's standard library `ast` and `tokenize` modules so the CLI executes in under 100ms inside a Git hook or agent `PostToolUse` hook.
2. **Strict Separation of Concerns:**
   - `git_loader.py` is the ONLY module allowed to invoke `subprocess` to run `git` commands.
   - All analyzer modules (`ast_normalizer.py`, `lattice.py`, `test_differ.py`, `fixture_guard.py`, `src_poison_guard.py`) must accept pure strings (`baseline_source: str`, `modified_source: str`) so they can be unit-tested in memory without creating temporary git repos.
3. **Agent-First Error Output (`--format agent`):**
   - When `--format agent` is used and violations exist, output to `stderr` AND exit with code `2`.
   - Format the message concisely so an LLM coding agent immediately understands how to self-correct:
     `[TAMPER-GUARD BLOCKED | <CODE>] <file>:<func>:<line> — <message>. Action required: Revert test weakening and fix the underlying implementation in production code.`
4. **Prevent Agent Pragma Forgery:**
   - Whenever `--strict-agent-mode` is enabled, scan the diff of test files for the substring `tamper-guard:`—if the agent attempted to add an ignore comment, immediately raise `TTG000: UNAUTHORIZED_PRAGMA_INJECTION`.
5. **Git Commit & Push Policy:**
   - NEVER execute `git commit` or `git push` commands yourself.
   - Commit and push actions are strictly the user's responsibility. When changes are ready to be committed or pushed, provide clear step-by-step instructions to guide the user on how to do it themselves.


