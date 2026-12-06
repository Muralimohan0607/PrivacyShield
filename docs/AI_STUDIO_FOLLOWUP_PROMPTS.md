# Follow-up prompts for Google AI Studio

Use one prompt at a time and review the diff after each change.

## 1. Improve persistence
Replace the demo JSON store with PostgreSQL. Add migrations, parameterized queries, per-user ownership checks, indexes and tests. Do not claim production readiness without access-control tests.

## 2. Add authentication safely
Implement a reputable authentication provider or audited authentication library. Add MFA, secure cookies, CSRF protection where applicable, session expiry and rate limiting. Never invent a custom password-storage algorithm.

## 3. Improve assessment explainability
Show the exact input factors, weights, formula and recommendation trigger. Add unit tests for boundary values and make clear the score is not a validated security rating.

## 4. Add privacy policy summarization
Allow users to paste public policy text manually. Summarize only the supplied text, cite the relevant sections by heading or paragraph, identify uncertainty and avoid legal conclusions. Do not crawl sites or access user accounts.

## 5. Add reports
Generate a downloadable PDF containing assessment date, inputs summarized by category, score formula, factor scores, recommendations and limitations. Exclude secrets and raw sensitive values.

## 6. Add accessibility
Check keyboard navigation, focus indicators, contrast, semantic labels, responsive layout and screen-reader announcements.

## 7. Add testing
Create unit and integration tests for API validation, assessment scoring, authorization, deletion, error handling and AI-service failure. Add a concise test report with actual results only.

## 8. Final review
Review the entire project for exposed secrets, sensitive logging, missing authorization, unsafe file handling, dependency risks and misleading security claims. Fix confirmed issues and list anything that remains.
