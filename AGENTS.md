# Diranalyser engineering instructions

Use the reviewed baseline in docs/architecture-and-requirements.md and its public supplement in docs/requirements-supplement.md. See README.md for entry points, docs/architecture.md for implemented boundaries and docs/acceptance.md for tests, evidence and open gates. Keep code, UI, documentation and release notes in English.

Preserve read-only traversal, session-only defaults, bounded state, policy checks at every sink, and create-only output in policy-authorized destinations, including authorized in-tree exports. Use synthetic fixtures exclusively. Keep machine-specific guidance, real listings, active configuration, identities and secrets outside the repository, CI and ZIP. Use the existing Python environment. Run tests with bytecode disabled. Do not add dependencies or publication workflows implicitly.

Keep UTC evidence separate from system-local human presentation. Verify bundles and preserve the selected observation on export failures. Keep one version in diranalyser_core/__init__.py. Update the requirement matrix and evidence when changing behavior. Only ship allowlisted portable files. Release and licensing decisions belong to the maintainer.

Creating a Git tag or a GitHub release, pre-release or draft requires separate, explicit maintainer authorization. Development commits, pushes to main, CI and local portable builds follow the assigned scope. The first planned GitHub release follows practical platform acceptance.

Verify the version on origin/main before choosing a version. Compare major, minor and patch components numerically. A delivered application build always advances the version and no later delivered build may reuse that version. Corrective commits within the same ongoing, undelivered implementation may retain their target version. Use 1.0.1, 1.0.2 and subsequent patch numbers for correction builds and advance the minor number for significant new capabilities. Versioning and official release authorization are independent. The first official GitHub release requires successful physical Linux and Windows acceptance, correction of release-blocking defects and explicit maintainer authorization. Keep Beta status before physical acceptance.

Keep bulk file and permission inspection independently authorized. Preserve a usable selected observation across worker or provider failures. Check combined collection, scope identity, bounded drill-down, raw/native permission semantics and privacy on saved-evidence reload when changing these workflows. Generate public demonstrations only from synthetic fixtures.

Keep OS name resolution conditional on explicitly selected ownership or ACL analysis, the saved preference and effective policy. Use observed native keys for drill-down and grouping. Rendering, filtering and exporting must never call identity providers. Keep AD/LDAP and nested group queries independently disabled by default.
