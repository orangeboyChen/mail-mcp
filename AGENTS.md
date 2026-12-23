# Repository instructions

- Keep documentation, source comments, commit messages, and pull request descriptions in English.
- Use focused branches, Conventional Commits, and pull requests targeting main. Escalate all GitHub CLI calls.
- Keep Go dependencies small. Format with gofmt, run go vet, and run the PostgreSQL-backed race and coverage checks before submitting.
- Use synthetic mail, credentials, and callbacks in tests. Never access a real mailbox or callback from CI.
- Keep secrets and mail contents out of logs and persistent storage. Use PostgreSQL for durable state and maintain the gateway trust boundary.
- Build and smoke-test containers on native Linux AMD64 and ARM64. Release through the manual GitHub workflow.

- Use GORM models, migrations, and typed query clauses for database access, including test fixtures and deployment helpers. Keep hand-written SQL out of the repository.
- Update the root .env.example and configuration reference when adding or changing environment variables.
