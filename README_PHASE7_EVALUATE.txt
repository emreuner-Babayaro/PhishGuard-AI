Phase 7: evaluation after reviewing the completed audit.
Requires the Phase 7 preparation and audit patches already installed.
The audit must remain in results_phase7_audit and match its reviewed partitions.
The count-inferred Wangchuk label mapping is an explicit limitation.
No target-dependent fit, feature selection, threshold tuning or model selection.

Windows CMD (one command):
.venv\Scripts\python.exe -m phishguard.phase7 --train data\PhiUSIIL_Phishing_URL_Dataset.csv --phishstorm data\phishstorm\urlset.csv.zip --urlphish data\urlphish\URL-Phish.csv --wangchuk "data\wangchuk\Phishing URL dataset\dataset2.csv" --accept-count-inferred-labels

Output directory: results_phase7.
Both models and thresholds are frozen in private temporary storage before
target feature extraction and inference. Only aggregate outputs are saved;
temporary model binaries are deleted. No network requests to URLs.
Do not overwrite an earlier run. If interrupted, preserve the .partial
directory; investigate before selecting a new --out path.
Review primary_result.json and metrics.csv first, then all other outputs.
Keep the original audit with the final results; do not publish raw datasets.
