# Contributing to Genesis

Welcome to the **Genesis** project! Our four-member Scrum team uses the Git and Pull Request conventions below to keep collaboration clear, traceable to Jira (`WIT` issues), and safe across sprints.

For our proposed Definition of Ready (DoR) and Definition of Done (DoD), see [docs/development-conventions.md](docs/development-conventions.md).

---

## 🌿 Branch Conventions

All working branches must be created from `develop` and kept focused on a single Jira task.

| Branch | Purpose |
|---|---|
| `main` | Stable version (production-ready releases only). |
| `develop` | Integration branch where completed tasks are merged. |
| `feature/WIT-42-short-description` | New features or functional enhancements. |
| `fix/WIT-42-short-description` | Bug fixes. |
| `docs/WIT-42-short-description` | Documentation changes. |

### Naming guidelines

- Include the Jira issue key (`WIT-<number>`) immediately after the branch prefix.
- Use lowercase kebab-case for the short description (for example, `feature/WIT-42-pcap-upload-endpoint`).
- Delete remote and local working branches after their Pull Request is merged.

---

## 📝 Commit Conventions

Every commit related to a Jira task **must** include its `WIT` issue key.

### Format

```text
WIT-<number> <prefix>: <short imperative description>
```

### Allowed prefixes

| Prefix | Usage |
|---|---|
| `feat` | New functionality |
| `fix` | Bug fixes |
| `docs` | Documentation |
| `test` | Tests |
| `refactor` | Code restructuring without changing behavior |
| `chore` | Maintenance, configuration, or repository housekeeping |

### Examples

```text
WIT-42 feat: add PCAP upload endpoint
WIT-43 fix: validate uploaded file format
WIT-44 docs: update API documentation
```

### Commit hygiene

- Write concise, descriptive commit messages in the imperative mood.
- Keep commits scoped to logical units of work.
- Never commit `.env` files, credentials, tokens, API keys, or large sample PCAP/dataset artifacts.

---

## 🔀 Pull Request Workflow

> ⚠️ **Important:** Do **not** push directly to `main` or `develop`. All changes must go through a Pull Request and peer code review.

1. **Create a branch from `develop`:**
   ```bash
   git checkout develop
   git pull origin develop
   git checkout -b feature/WIT-42-short-description
   ```
2. **Implement the assigned task** according to the ticket's acceptance criteria.
3. **Run appropriate tests and checks** locally before pushing.
4. **Push the branch** to the remote repository:
   ```bash
   git push -u origin feature/WIT-42-short-description
   ```
5. **Open a Pull Request targeting `develop`.**
6. **Include the `WIT` issue key in the PR title and description** (for example, `WIT-42: Add PCAP upload endpoint`).
7. **Request a review from another developer** on the team.
8. **Address review comments** cleanly and re-run relevant checks.
9. **Merge only after approval and required checks pass.**

---

## 📄 Pull Request Description Template

Copy and fill out this template when opening a Pull Request:

```markdown
## Jira Issue
- Ticket: WIT-XX

## Summary
<!-- Briefly describe what was changed and why. -->

## Type of Change
- [ ] `feat` — New functionality
- [ ] `fix` — Bug fix
- [ ] `docs` — Documentation
- [ ] `test` — Tests
- [ ] `refactor` — Code restructuring
- [ ] `chore` — Maintenance

## Verification & Testing
<!-- Describe the tests, commands, or manual checks run to verify this change. -->
- [ ] Local tests / checks passed

## Checklist
- [ ] Branch created from `develop` and targets `develop`
- [ ] `WIT` issue key included in PR title, description, and commits
- [ ] No secrets, `.env` files, or unwanted artifacts included
- [ ] Relevant documentation updated (if applicable)
```

---

## ✅ Code Review Checklist

Reviewers should verify the following before approving a Pull Request:

- [ ] **Scope & correctness:** Changes match the `WIT` ticket's acceptance criteria without unrelated modifications.
- [ ] **Code quality:** Code is clear, maintainable, and avoids unnecessary duplication or dead code.
- [ ] **Tests & checks:** Appropriate tests exist and pass; CI / local checks pass when applicable.
- [ ] **Security & hygiene:** No `.env` files, credentials, hardcoded secrets, or sensitive data are exposed; permissions and data isolation are respected where relevant.
- [ ] **Git conventions:** Branch name, commit messages, and PR title follow team conventions and reference the `WIT` key.
- [ ] **Documentation:** Useful documentation (including ML/XAI results and limitations when relevant) is updated.
