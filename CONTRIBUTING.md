# Contributing to pglockvet

Thank you for your interest in improving `pglockvet`! We welcome contributions from the PostgreSQL and Go communities.

## Project Structure

The codebase is organized into several specialized packages to ensure separation of concerns:

- `cmd/pglockvet`: The main CLI entry point and command orchestration.
- `internal/lexer`: PostgreSQL-dialect-aware lexical scanner.
- `internal/catalog`: Logic for parsing and interacting with PostgreSQL catalog snapshots and live databases.
- `internal/analyzer`: The core engine that evaluates DDL statements against rule sets.
- `internal/report`: Formatter for text, JSON, and GitHub SARIF outputs.

## Development Workflow

### 1. Running Tests

We use the standard Go toolchain. To ensure correctness and prevent data races, always run tests with the race detector enabled:

```bash
go test -race -v ./...
```

### 2. Integration Testing

For tests requiring a live PostgreSQL instance (e.g., `audit` command logic), you can provide a connection string via the `PGLOCKVET_TEST_DSN` environment variable. We recommend using `postgres:16-alpine` for local development:

```bash
export PGLOCKVET_TEST_DSN="postgres://user:pass@localhost:5432/testdb?sslmode=disable"
go test -v ./internal/catalog/...
```

## Adding a New Rule

Adding a rule follows a strict 4-step process to ensure it is correctly categorized and reported:

1. **Define the Rule ID & Metadata:** Add the rule constant (e.g., `PG099` or `CAT099`) and its metadata (Severity, Hazard Type, Description) in the appropriate rule definition file within `internal/analyzer` or `internal/catalog`.
2. **Implement the Detection Logic:** 
   - For **Migration Rules (`PGxxx`)**: Update the `analyzer` to detect the specific DDL pattern or missing guard.
   - For **Audit Rules (`CATxxx`)**: Update the `catalog` package to query the specific `pg_catalog` columns.
3. **Add Test Cases:** Create a new test file or update existing ones in `internal/analyzer/rule_test.go` or `internal/catalog/audit_test.go`. You must provide:
   - A "Positive" case (the rule triggers).
   - A "Negative" case (the rule does not trigger on valid SQL).
4. **Update Documentation:** Add the new rule to the Rule Matrix in `README.md`.

## Pull Request Guidelines

- Keep PRs focused on a single feature or fix.
- Ensure all tests pass locally with `-race`.
- Update documentation if your change affects CLI flags or rule behavior.

## Code of Conduct

Please be respectful, constructive, and technical in all reviews and issue discussions.
