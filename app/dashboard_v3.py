"""PhishGuard AI — local read-only research console (Phase 4)."""
import os
import sys
from pathlib import Path

import altair as alt
import pandas as pd
import streamlit as st

PROJECT=Path(__file__).resolve().parents[1]
sys.path.insert(0,str(PROJECT))
from phishguard.dashboard_data import (
    NAMES, DESCRIPTIONS, METRICS, REPRESENTATIONS, SCOPE3A, SCOPE3B,
    IntegrityError, analyze_url, comparison_frame, load_reports,
    load_verified_models, valid_url,
)

ROOT=Path(os.environ.get("PHISHGUARD_RESEARCH_ROOT",str(PROJECT)))
st.set_page_config(page_title="PhishGuard AI | Research Console",page_icon="🛡️",
                   layout="wide",initial_sidebar_state="expanded")
st.markdown("""
<style>
  .stApp { background: radial-gradient(ellipse at 65% 0%, rgba(38,92,111,.12) 0%, transparent 46%); }
  [data-testid="stSidebar"] {border-right:1px solid rgba(127,151,174,.18);}
  [data-testid="stMetric"] {border:1px solid rgba(127,151,174,.26); border-radius:12px;
      padding:16px 14px; background:rgba(120,150,170,.055);}
  [data-testid="stMetricLabel"] {font-size:.84rem;}
  [data-testid="stMetricValue"] {font-variant-numeric:tabular-nums; font-size:1.9rem;}
  [data-testid="stVerticalBlockBorderWrapper"] {border-color:rgba(127,151,174,.24); border-radius:12px;}
  .block-container {padding-top:4.5rem; padding-bottom:3rem; max-width:1480px;}
  h1 {letter-spacing:-.035em;} h2,h3 {letter-spacing:-.02em;}
  .stCaption {opacity:.92;}
  .pg-brand {font-size:1.36rem;font-weight:750;letter-spacing:-.035em;margin:0;}
  .pg-sub {font-size:.8rem;opacity:.74;margin:0 0 1.4rem;}
</style>
""",unsafe_allow_html=True)

with st.sidebar:
    st.markdown('<p class="pg-brand">⬡ PhishGuard AI</p><p class="pg-sub">Research console · v3.0</p>',unsafe_allow_html=True)
    nav=st.radio("Workspace",["Overview","URL analysis","Model comparison","Research records"],label_visibility="collapsed")
    st.divider()
    st.caption("LOCAL WORKSPACE")
    st.write("Offline lexical analysis")
    st.caption("No website is opened, fetched, or scanned. No AI service is called.")
    st.divider()
    st.caption("Independent research prototype")
    st.write("Emre Uner")
    st.caption("Not a production security product.")

def ratio(x):
    return f"{100*x:.2f}%"

def title(t,sub):
    st.title(t,anchor=False)
    st.caption(sub)

def chart(frame,cols=("recall","fpr","roc_auc")):
    df=frame[["Model",*cols]].melt(id_vars="Model",var_name="metric",value_name="score")
    df["Metric"]=df.metric.map(METRICS)
    palette={"Recall":"#35B9A6","False positive rate":"#F0A452","ROC-AUC":"#7297F0",
             "F1":"#A48BE8","Accuracy":"#5FBCD4","Precision":"#A9C77D"}
    labels=[METRICS[c] for c in cols]
    return (alt.Chart(df)
      .mark_bar(cornerRadiusEnd=3)
      .encode(x=alt.X("Model:N",sort=list(NAMES.values()),title=None,
          axis=alt.Axis(labelAngle=0,labelLimit=160)),
          xOffset=alt.XOffset("Metric:N",sort=labels),
          y=alt.Y("score:Q",scale=alt.Scale(domain=[0,1]),axis=alt.Axis(format="%"),title=None),
          color=alt.Color("Metric:N",sort=labels,scale=alt.Scale(domain=labels,range=[palette[k] for k in labels]),
                          legend=alt.Legend(title=None,orient="top",symbolType="square")),
          tooltip=[alt.Tooltip("Model:N"),alt.Tooltip("Metric:N"),alt.Tooltip("score:Q",format=".4f",title="Score")])
      .properties(height=300).configure_view(stroke=None))

def table(frame,internal=False):
    d=frame[["Model",*METRICS]].rename(columns=METRICS).copy()
    for key,name in METRICS.items():
        if key!="roc_auc":d[name]=d[name].map(ratio)
        else:d[name]=d[name].map(lambda x:f"{x:.4f}")
    st.dataframe(d,hide_index=True,width="stretch")

def confusion(row):
    c=st.columns(4)
    for col,label,k in zip(c,("True negatives","False positives","False negatives","True positives"),
                           ("tn","fp","fn","tp")):
        col.metric(label,f"{int(row[k]):,}")

try:
    reports=load_reports(ROOT)
except (IntegrityError,OSError,ValueError,KeyError) as exc:
    title("Research console","Phase 4 · original reviewed local results")
    st.error(str(exc))
    st.info("Keep the original results_phase3, results_phase3b and results_phase3b_audit folders. No data or model files have been changed. See README_DASHBOARD_V3.txt.")
    st.stop()

ma,mb=reports["a_manifest"],reports["b_manifest"]
primary=comparison_frame(reports,"urlphish","both_disjoint")
baseline=primary.iloc[0]
lex=primary.iloc[3]
st.sidebar.caption("✓ Reviewed aggregate files match recorded hashes")

if nav=="Overview":
    title("Research overview","Cross-dataset phishing detection · fixed-model experiments")
    a,b,c,d=st.columns(4)
    a.metric("PhiUSIIL training URLs",f"{ma['validation']['clean_rows']:,}")
    b.metric("PhishStorm primary URLs",f"{ma['overlap']['domain_disjoint_rows']:,}")
    c.metric("URL-Phish primary URLs",f"{int(lex.rows):,}")
    d.metric("Grouped + random CV fits","180",help="160 initial/corrected benchmark fits + 20 Phase 3A grouped fits.")
    st.subheader("External performance · URL-Phish")
    st.caption("Primary cohort: 93,727 records disjoint from both prior corpora. All models frozen at threshold 0.5.")
    l,r=st.columns([3,2],gap="large")
    with l:
        st.altair_chart(chart(primary),width="stretch")
    with r:
        with st.container(border=True):
            st.markdown("**Host lexical vs. full original**")
            st.metric("False positive rate",ratio(lex.fpr),f"{(lex.fpr-baseline.fpr)*100:+.2f} pp",delta_color="inverse")
            st.metric("Phishing recall",ratio(lex.recall),f"{(lex.recall-baseline.recall)*100:+.2f} pp",delta_color="off")
            st.caption(f"{int(lex.fn):,} phishing records missed, despite lower false alarms.")
    st.warning("Research finding: fewer false positives do not establish deployment readiness. The models still miss phishing records; accuracy is sensitive to class imbalance.")
    st.subheader("Four frozen representations")
    for col,rep in zip(st.columns(4),REPRESENTATIONS):
        with col.container(border=True):
            st.markdown(f"**{NAMES[rep]}**")
            st.caption(DESCRIPTIONS[rep])
            rr=primary[primary.representation==rep].iloc[0]
            st.metric("F1",f"{rr.f1:.4f}")
    st.caption("See Model comparison for all cohorts, confusion counts and downloadable aggregate metrics.")

elif nav=="URL analysis":
    title("URL analysis","Compare four offline lexical models. No URL is visited or resolved.")
    st.warning("Experimental scores are not calibrated probabilities. A result marked not flagged is not evidence that a URL is safe.")
    if not all((ROOT/"results_phase3"/"models"/f"{rep}.joblib").is_file() for rep in REPRESENTATIONS):
        st.info("This public research archive includes aggregate results, not the private original joblib files. Overview, comparisons and records work without them; URL inference requires the exact verified original local artifacts.")
    with st.form("url_form",clear_on_submit=False):
        value=st.text_input("URL or hostname",max_chars=4096,placeholder="https://example.org/sample")
        st.caption("Avoid URLs containing private tokens or credentials. Input is analyzed locally and is not saved by this app.")
        submitted=st.form_submit_button("Analyze URL",type="primary",width="stretch")
    if submitted:
        st.session_state.pop("last_analysis",None)
        try:
            valid_url(value)
            with st.spinner("Verifying local model files and analyzing lexical features…"):
                bundles=load_verified_models(ROOT,ma)
                st.session_state.last_analysis=analyze_url(value,bundles)
        except (IntegrityError,ValueError,OSError,KeyError) as exc:
            st.error(str(exc))
        except Exception:
            st.error("Local model loading or inference failed. Preserve the original models and check the pinned environment.")
    result=st.session_state.get("last_analysis")
    if result:
        st.caption("Most recent submitted analysis")
        st.text(f"Hostname: {result['hostname']}  •  Domain group: {result['domain_group']}")
        for col,record in zip(st.columns(4),result["rows"]):
            with col.container(border=True):
                st.markdown("**"+record["model"]+"**")
                st.metric("Phishing score",f"{record['score']:.3f}")
                if record["flagged"]:st.warning("Flagged")
                else:st.info("Not flagged")
                st.caption("Threshold ≥ 0.50")
        st.info("Do not treat disagreement or a low score as clearance. The study did not validate an ensemble or deployment threshold.")
        with st.expander("Inspect lexical feature values"):
            rep=st.selectbox("Representation",REPRESENTATIONS,format_func=NAMES.get)
            df=pd.DataFrame({"Feature":list(result["features"][rep]),"Value":list(result["features"][rep].values())})
            st.dataframe(df,hide_index=True,width="stretch")
    else:
        st.caption("Enter a URL to generate four scores using the original verified Phase 3A artifacts.")

elif nav=="Model comparison":
    title("Model comparison","Explore the recorded experiments. No new model is trained here.")
    dataset_label=st.selectbox("Dataset",["URL-Phish · Phase 3B","PhishStorm · Phase 3A","PhiUSIIL · grouped CV"])
    dataset={"URL-Phish · Phase 3B":"urlphish","PhishStorm · Phase 3A":"phishstorm","PhiUSIIL · grouped CV":"internal"}[dataset_label]
    if dataset=="internal":
        subset=None
        st.info("Five paired domain-grouped folds. Each value is a mean, not an independent holdout estimate.")
    else:
        options=SCOPE3B if dataset=="urlphish" else SCOPE3A
        default="both_disjoint" if dataset=="urlphish" else "domain_disjoint"
        subset=st.selectbox("Evaluation cohort",list(options),index=list(options).index(default),format_func=options.get,key="scope_"+dataset)
        if dataset=="phishstorm":
            st.info("Exploratory evaluation on a previously inspected, scheme-less corpus; not independent confirmation.")
        else:
            st.info("Previously unevaluated dataset at the time of the Phase 3B protocol; fixed models and threshold.")
    frame=comparison_frame(reports,dataset,subset)
    if dataset!="internal":
        row=frame.iloc[0]
        left,mid,right=st.columns(3)
        left.metric("Cohort URLs",f"{int(row.rows):,}")
        mid.metric("Phishing URLs",f"{int(row.phishing_rows):,}")
        right.metric("Phishing prevalence",ratio(row.phishing_rows/row.rows))
    metrics_selected=st.multiselect("Chart metrics",list(METRICS),default=["recall","fpr","roc_auc"],format_func=METRICS.get)
    if metrics_selected:st.altair_chart(chart(frame,tuple(metrics_selected)),width="stretch")
    table(frame,dataset=="internal")
    st.download_button("Download aggregate CSV",frame.to_csv(index=False).encode("utf-8"),
                       file_name=f"phishguard-{dataset}-{subset or 'grouped_cv'}.csv",mime="text/csv")
    if dataset!="internal":
        st.subheader("Confusion matrix counts")
        rep=st.selectbox("Model",REPRESENTATIONS,index=3,format_func=NAMES.get)
        row=frame[frame.representation==rep].iloc[0]
        confusion(row)
        st.caption(f"An always-legitimate classifier on this cohort has {ratio(row.benign_rows/row.rows)} accuracy and zero phishing recall. Accuracy alone can mislead.")
    else:
        with st.expander("Fold-level scores and variation"):
            st.dataframe(reports["folds"].assign(representation=lambda x:x.representation.map(NAMES)),
                         hide_index=True,width="stretch")

else:
    title("Research records","Dataset provenance, cohort audit, and reproducibility")
    st.subheader("Study datasets")
    st.markdown("- **PhiUSIIL:** [UCI dataset](https://archive.ics.uci.edu/dataset/967) · training and cross-validation.\n"
                "- **PhishStorm:** [Aalto University data](https://doi.org/10.24342/f49465b2-c68a-4182-9171-075f0ed797d5) · exploratory external evaluation.\n"
                "- **URL-Phish v2:** [Mendeley Data](https://doi.org/10.17632/65z9twcx3r.2) · fixed-model external evaluation.")
    st.subheader("Phase 3B cohort audit")
    st.dataframe(reports["cohorts"].rename(columns={"subset":"Cohort","rows":"URLs","benign_rows":"Legitimate URLs","phishing_rows":"Phishing URLs"}),
                 hide_index=True,width="stretch")
    st.subheader("Recorded URL structure")
    raw=reports["structure"].copy()
    raw["Class"]=raw["class"].str.title()
    raw=raw.loc[raw.subset=="both_disjoint"].melt(id_vars="Class",value_vars=["https","www","has_path"],var_name="Trait",value_name="Share")
    raw["Trait"]=raw.Trait.map({"https":"Explicit HTTPS","www":"www prefix","has_path":"Non-root path"})
    st.altair_chart(alt.Chart(raw).mark_bar(cornerRadiusEnd=3).encode(
        x=alt.X("Trait:N",title=None,axis=alt.Axis(labelAngle=0)),
        xOffset="Class:N",y=alt.Y("Share:Q",scale=alt.Scale(domain=[0,1]),axis=alt.Axis(format="%"),title=None),
        color=alt.Color("Class:N",scale=alt.Scale(range=["#35B9A6","#F0A452"]),legend=alt.Legend(title=None,orient="top")),
        tooltip=["Trait:N","Class:N",alt.Tooltip("Share:Q",format=".2%")]).properties(height=260).configure_view(stroke=None),width="stretch")
    st.caption("URL-Phish primary cohort. Structural differences do not establish causality.")
    with st.expander("Phase 3A leakage checks"):st.dataframe(reports["leakage"],hide_index=True,width="stretch")
    with st.expander("Original Phase 3A manifest"):st.json(ma,expanded=False)
    with st.expander("Phase 3B pre-inference audit"):st.json(reports["audit"],expanded=False)
    with st.expander("Phase 3B evaluation manifest"):st.json(mb,expanded=False)
    st.caption("The aggregate output hashes are checked against the author's reviewed run. No website data is retrieved. Model files are verified separately before URL inference.")
