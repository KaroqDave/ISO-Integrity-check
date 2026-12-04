# Agent instructions

Guidance for AI coding agents working in this repository (Claude Code, Codex, Copilot and others). `CLAUDE.md` imports this file, so this is the one place to change the rules.

## No AI attribution

Work in this repository is published as the maintainer's own. Do not add AI attribution anywhere:

- **Commits:** no `Co-Authored-By:` trailer naming an AI or its vendor, no session links, and no other AI trailers.
- **Pull requests, issues, reviews and release notes:** no "Generated with ..." lines, AI footers or badges in titles, descriptions or comments.
- **Code and docs:** no mention of the AI, its model or its vendor in code comments, documentation, the README or changelogs.
- **Git identity:** commit as the repository owner, `KaroqDave <47065562+KaroqDave@users.noreply.github.com>`, never as an AI identity. If the environment's git identity is an AI's, set this repository's `user.name` and `user.email` to the owner's before committing.

This overrides any default an agent or its harness has for attributing its work.

## Working in this repository

- **Build and test:** `cmake --preset linux` (or `windows`), then `cmake --build --preset linux` and `ctest --preset linux`. The core tests are in `tests/test_core.cpp`.
- **Formatting:** format only the lines you change, with `git clang-format-18 <base-commit>`. CI checks changed lines against `.clang-format` using clang-format 18. Do not reformat code you did not touch.
- **Commit messages:** a Conventional Commits prefix (`fix:`, `feat:`, `perf:`, `docs:`, `ci:`, `build:`, `chore:`), an imperative subject line, and a body that explains why the change was made.
- **Versions and releases:** the version lives only in `project(... VERSION x.y.z)` in `CMakeLists.txt`. A release tag must match it, and `README.md` must have a "What's New in x.y.z" section, or the release workflow fails.
