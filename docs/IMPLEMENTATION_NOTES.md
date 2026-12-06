# Implementation notes

## Assessment formula
The demo API calculates:
R = 0.30E + 0.25S + 0.25P + 0.20C
where E is sharing exposure, S is protection-control weakness, P is purpose clarity concern,
and C is a combined control-gap indicator. Inputs are normalized to 0–100.

Suggested labels: Low 0–24, Moderate 25–49, High 50–74, Critical 75–100.
These are project-defined thresholds, not an industry standard.

## What is implemented in this starter
- React dashboard and navigation.
- Add inventory record form.
- Express API for inventory, assessment and assistant.
- Deterministic scoring and explanatory factors.
- Optional Gemini assistant endpoint.
- Synthetic CSV dataset and Python ML training baseline.
- JSON persistence for local demonstration only.

## What is not production-ready
- Full user authentication and per-user authorization.
- PostgreSQL runtime integration (schema is supplied as a design starting point).
- Encrypted document upload and managed key lifecycle.
- Full audit retention and deletion workflow.
- Independent security review.
- Real-world validated model and labeled data.

## Evaluation suggestions
For academic evaluation, report dataset generation method, class distribution, train/test split,
random seed, confusion matrix, precision, recall and F1. Since labels are formula-derived,
explain that the ML model is learning the synthetic labeling rule.
