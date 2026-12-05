# Development Conventions — Definition of Ready & Definition of Done

> **Status: Proposal — Pending Collective Team Approval**
>
> The Definition of Ready (DoR) and Definition of Done (DoD) criteria below are initial proposals prepared for Jira task **T08**. They have **not yet been formally approved** by the team and remain subject to collective discussion, adjustment, and validation by all four members of the Genesis Scrum team.

For Git branching, commit message formatting, and Pull Request workflow rules, see [CONTRIBUTING.md](../CONTRIBUTING.md).

---

## 📋 Definition of Ready (DoR) — *Proposed*

Before a backlog item or task is selected for a sprint, the following criteria are proposed to ensure the work is clear and actionable:

- **Shared understanding:** The need or technical objective is understood by the team.
- **Testable acceptance criteria:** Acceptance criteria are precise and testable.
- **Dependencies and risks:** Dependencies, risks and prerequisites are identified, with a resolution plan for blockers.
- **Right-sized scope:** The scope is small enough to be completed within a sprint.
- **Collective estimation:** Estimation and team capacity are discussed collectively before selecting the task.

---

## ✅ Definition of Done (DoD) — *Proposed*

Before a task or increment is considered complete, the following criteria are proposed:

- **Acceptance verified:** The ticket's acceptance criteria are satisfied and verified.
- **Build and tests:** The code compiles and appropriate tests pass; CI passes when applicable.
- **Peer review:** Another developer has reviewed the work, and necessary corrections have been integrated.
- **Clean integration:** Code is integrated into the shared branch according to Git conventions, and required migrations are reproducible.
- **Security and access control:** `ADMIN` and `USER` permissions, data isolation and secret protection are checked when relevant.
- **Documentation and AI transparency:** Useful documentation is updated; AI results and limitations are clearly documented when relevant.
- **Usable increment:** The increment is usable and no known blocking defect remains.

---

## 🔄 Review and Adoption

During Sprint Planning or Backlog Refinement, the team will review these proposed criteria together, agree on any adjustments, and formally approve them via a follow-up update to this document.
