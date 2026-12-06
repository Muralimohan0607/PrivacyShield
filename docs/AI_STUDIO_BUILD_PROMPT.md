# Google AI Studio Build Prompt – PrivacyShield

Build and refine a full-stack web application named **PrivacyShield – AI-Powered Digital Identity and Privacy Protection Platform**.

## Product goal
Create an accessible, privacy-first dashboard that helps users organize generic personal-data categories, understand privacy settings and receive educational recommendations. This is an academic prototype. It must use synthetic data only and must not request actual passwords, government ID numbers, bank details, private keys or identity documents.

## Preserve the supplied architecture
- React + TypeScript frontend.
- Node.js + Express + TypeScript server.
- Server-side Gemini API integration only.
- Explainable weighted rule-based assessment.
- Synthetic CSV datasets in `data/datasets/`.
- Optional Python scikit-learn experiment in `ml/`.

Inspect the existing files before changing them. Do not replace the project with a static mockup. Keep the current working features and API contracts unless a change is necessary; explain any API changes.

## Required application screens
1. Overview dashboard with privacy score, inventory count, risk level and recommendations.
2. Personal data inventory with add, view and delete actions.
3. Privacy assessment with factor-level explanations and score history.
4. AI privacy education assistant.
5. Reports page with printable summary.
6. Settings and data-control page.

## Functional requirements
- Add, list, update and delete inventory records.
- Run a deterministic assessment using transparent scoring weights.
- Explain each factor contributing to the score.
- Show recommendations linked to the factor that triggered them.
- Use Gemini only from server-side code; read `GEMINI_API_KEY` from server secrets.
- Validate request bodies and enforce reasonable length limits.
- Do not send raw inventory fields or sensitive content to Gemini. Send only aggregated, non-identifying assessment context when needed.
- Add a clear AI disclaimer and a clear statement that scores are educational indicators, not breach predictions or legal advice.
- Provide a visible synthetic-demo-data banner.
- Add tests for input validation, score boundaries and cross-user access once authentication is introduced.

## Security and privacy requirements
- Never expose API keys in browser code.
- Do not store plaintext passwords or authentication secrets.
- Do not claim that the app detects identity theft, data breaches or dark-web exposure.
- Do not scrape accounts, collect data from third-party services or attempt unauthorized access.
- Use generic synthetic records in all seed data.
- Minimize logging and redact personal data.
- If document upload is added, validate type and size, encrypt before storage, isolate keys in a managed KMS and implement access checks. For this academic MVP, prefer not to accept identity documents.
- Clearly label any feature that is only a prototype.

## UI direction
Use a polished dark navy and teal cybersecurity SaaS interface. Keep the interface responsive, accessible, readable and suitable for a final-year project demonstration. Use clear charts, concise cards, good empty states and useful error messages. Do not use fake security alerts or fake breach claims.

## Deliverables
- Working frontend and server.
- Clean, typed code.
- README with setup instructions.
- `.env.example` only; never create a real secret.
- Synthetic dataset documentation.
- Unit tests and a short test report.
- Architecture and ER diagrams in Mermaid.
- Final verification: run type-check/build, fix errors and summarize what was tested and what remains incomplete.

Build the application incrementally. First inspect the repository, then report the implementation plan, then make changes in small verifiable steps.
