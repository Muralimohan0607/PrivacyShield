# PrivacyShield synthetic datasets

All records in this folder are synthetic and generated for academic experimentation.
They do not represent real people, real accounts, real companies, or verified breaches.

## Files
- `privacy_risk_synthetic.csv`: numeric feature rows and synthetic risk labels for a basic classification exercise.
- `privacy_inventory_synthetic.csv`: generic mock inventory records.
- `recommendation_examples.csv`: example assessment patterns mapped to educational recommendations.

## Important research limitation
The risk labels are generated from a transparent formula and are not ground-truth security incidents.
A model trained on this dataset demonstrates a machine-learning workflow only. It does not prove
real-world detection accuracy. For a research paper, disclose the synthetic-data limitation and
evaluate any future model on a separately collected, consented and appropriately anonymized dataset.
