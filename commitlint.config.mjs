// Conventional Commits, declared so the CHANGELOG and the version can be
// derived from history rather than remembered (release.ripple).
//
// The commit subjects in this repository already follow the convention —
// `docs(perf): …`, `fix(release): …`, `feat(assurance): …`, `chore(standard): …`
// — and CONTRIBUTING.md asks for a deliberate, explained change. This file
// states the rule for a commit-msg hook or a local `npx commitlint` run.
//
// The rules are written out rather than inherited from
// `@commitlint/config-conventional` on purpose: the protocol is Rust and this
// repository does not want a second toolchain in the build, so the config
// carries no dependency that a fresh checkout would have to install before the
// rule is meaningful. The type set is the Conventional Commits default.
export default {
  rules: {
    "type-empty": [2, "never"],
    "type-case": [2, "always", "lower-case"],
    "type-enum": [
      2,
      "always",
      [
        "build",
        "chore",
        "ci",
        "docs",
        "feat",
        "fix",
        "perf",
        "refactor",
        "revert",
        "style",
        "test",
      ],
    ],
    "scope-case": [2, "always", "lower-case"],
    "subject-empty": [2, "never"],
    "subject-full-stop": [2, "never", "."],
    "header-max-length": [2, "always", 100],
  },
};
