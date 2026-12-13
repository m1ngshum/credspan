# Credspan agent workflow

For Credspan delivery work, use the locally installed `$credspan-delivery` skill when available and reconcile the private planning issue and Project at handoff. If tracking is unavailable or outside the authorized scope, record the gap privately and continue only authorized independent work. For local-only assignments, keep the handoff local and note any pending tracker or PR updates without posting them.

Keep confidential task details and provider identifiers in private records. Tracking status grants no authority to merge, deploy, release or change visibility.

The builder supplies validation and exact base/head SHAs. A separate reviewer checks the candidate. When roles share a GitHub identity, record the procedural review and its revisions on the PR. Only the coordinator merges after current hosted CI, resolved conversations, exact-revision review and user authorization. After an edit, rebase or retarget, renew review for the final pair. Follow the [sequential roadmap](ROADMAP.md) for dependent changes and [CONTRIBUTING.md](CONTRIBUTING.md) for verification and public-safe evidence.

## Code review focus

- Preserve authentication-before-mutation, maintenance fencing and immutable credential consumption/revocation. Failure must never reactivate a stale cohort or grant access.
- Check subprocess and stream cleanup on success, errors and cancellation; await retirement before releasing ownership or reporting completion.
- Trace credential-bearing requests to their exact configured origins. Reject redirects and keep secrets out of browser assets, logs and public records.

Review all workflow changes for immutable action references, least privilege and absence of pull-request secrets. The foundation check scans tracked workflow text for conventional `uses:` entries. Inspect the staged diff, review text, logs and artifacts for contextual private metadata before publication.
