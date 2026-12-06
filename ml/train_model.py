"""
Optional research baseline for the BE CSE report.
The running web app uses an explainable rule-based score. This script trains
a RandomForest baseline on synthetic rows for experimentation only.
Do not interpret synthetic-data metrics as real-world performance.
"""
from pathlib import Path
import pandas as pd
from sklearn.model_selection import train_test_split
from sklearn.ensemble import RandomForestClassifier
from sklearn.metrics import classification_report, confusion_matrix
import joblib

ROOT = Path(__file__).resolve().parents[1]
csv_path = ROOT / "data" / "datasets" / "privacy_risk_synthetic.csv"
df = pd.read_csv(csv_path)
features = ["exposure", "control_weakness", "purpose_concern", "control_gap"]
X, y = df[features], df["risk_label"]
X_train, X_test, y_train, y_test = train_test_split(
    X, y, test_size=0.25, random_state=42, stratify=y
)
model = RandomForestClassifier(n_estimators=150, max_depth=6, random_state=42, class_weight="balanced")
model.fit(X_train, y_train)
pred = model.predict(X_test)
print(classification_report(y_test, pred))
print("Confusion matrix:\\n", confusion_matrix(y_test, pred))
out = ROOT / "ml" / "privacy_risk_model.joblib"
joblib.dump(model, out)
print(f"Saved model to {out}")
