import json, os, sys
from pathlib import Path
import joblib, pandas as pd, streamlit as st
ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
from phishguard.features import featurize, parse

R = Path(os.environ.get("PHISHGUARD_RESULTS", ROOT / "results"))
st.set_page_config(page_title="PhishGuard AI", layout="wide")
st.title("PhishGuard AI")
st.write("Offline URL analysis. The address you enter is never opened or looked up.")
if not (R / "manifest.json").exists():
    st.info("No results yet. Run the experiment (see README), then reload.")
    st.stop()
manifest = json.loads((R / "manifest.json").read_text())
if not manifest["official_row_count"]:
    st.warning("These outputs were not produced from the full official dataset. Do not report them.")
check, results, external = st.tabs(["Check a URL", "Experiment results", "External validation"])
with check:
    url = st.text_input("URL", max_chars=2000, placeholder="Paste a URL")
    if url:
        if not parse(url)[2]:
            st.error("No hostname found. Check the URL and try again.")
        else:
            bundle = joblib.load(R / "model.joblib")  # load only files you created yourself
            X = featurize([url])
            p = bundle["model"].predict_proba(X[bundle["columns"]])[0, 1]
            st.code(url, language=None)
            st.metric("Model phishing score", f"{p:.2f}")
            (st.error if p >= manifest["threshold"] else st.info)(
                "Flagged as likely phishing." if p >= manifest["threshold"] else
                "Not flagged. This does not mean the URL is safe.")
            st.caption(f"Model: {bundle['name']}. The score is not a calibrated probability.")
            st.dataframe(X.T.rename(columns={0: "value"}))
with results:
    st.dataframe(pd.read_csv(R / "summary.csv"))
    for name, title in [("leakage.csv", "Domain overlap"), ("artifact_audit.csv", "Class artifact audit")]:
        st.subheader(title); st.dataframe(pd.read_csv(R / name))
    for img in sorted(R.glob("*.png")):
        st.image(str(img))
    st.json(manifest)
with external:
    E = Path(os.environ.get("PHISHGUARD_EXTERNAL", ROOT / "results_external"))
    if not (E / "manifest.json").exists():
        st.info("No external results yet. See the README, Phase 2.")
    else:
        st.write("Frozen v1.1 Random Forest on ISCX-URL2016. Threshold unchanged.")
        for name, title in [("metrics.csv", "Metrics and confusion matrix"), ("structure_shares.csv", "URL structure")]:
            st.subheader(title); st.dataframe(pd.read_csv(E / name))
        st.image(str(E / "structure.png"))
        st.json(json.loads((E / "manifest.json").read_text()))
