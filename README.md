Local build (no prebuilt images):

1) Copy `.env.example` â†’ `.env` and set `GOOGLE_API_KEY=...`.

2) Start Qdrant:

docker compose -f docker-compose.middleware.yaml up -d

3) Start full stack (builds images from this repo):

docker compose -f docker-compose.yaml -f docker-compose.middleware.yaml up -d --build

Notes:
- If Qdrant runs outside Docker, set `QDRANT_URL=http://localhost:6333` in `.env`.
- RAG is used automatically when the Qdrant collection is available (no `ENABLE_RAG` toggle in this snapshot).

Follow Qdrant logs:

docker compose -f docker-compose.middleware.yaml logs -f

NOTE: The benchmark scripts referenced below (`scripts/benchmark_*.py`) are not present in this repo snapshot.
If you need benchmarking, tell me what format you want and I can add them.

API should be reachable on `http://localhost:${APP_PORT:-5000}` (Swagger: `/api/docs`).

Compare two scenario outputs into one report:

python scripts/compare_benchmark_runs.py --inputs benchmark_results/<rag_run>/rag benchmark_results/<no_rag_run>/no_rag

Comparison artifacts are written under `benchmark_results/comparisons/` with:
- `comparison_summary.csv`: one-row-per-scenario comparison table
- `comparison_report.md`: Markdown table for reports
- `review_candidates.jsonl`: prioritized rows for human attack-type review

Generate a full narrative report and charts with matplotlib:

python scripts/generate_benchmark_report.py --comparison-json benchmark_results/comparisons/rag_vs_no_rag/comparison_summary.json

This creates:
- `narrative_report_vi.md`: full written report in Vietnamese
- `charts/metrics_comparison.png`
- `charts/latency_comparison.png`
- `charts/confusion_matrix_rag.png`
- `charts/confusion_matrix_no_rag.png`

Repeat the benchmark on multiple seeds to check metric stability:

python scripts/run_benchmark_seeds.py --api-url http://localhost:5000 --sample-size 500 --scenarios rag,no_rag --seeds 42,43,44,45,46

This creates:
- `aggregate_summary.json`: mean/std/min/max across seeds
- `aggregate_summary.md`: compact Markdown summary
- `seed_<n>/<scenario>/...`: full artifacts for each seed

Artifacts are written under `benchmark_results/<run_id>/` with:
- `manifest.json`: run configuration and sampled request IDs
- `<scenario>/requests.jsonl`: full request + API responses + normalized label
- `<scenario>/metrics.json`: confusion matrix, precision, recall, F1, FPR, PR-AUC
- `<scenario>/human_review_sample.jsonl`: random sample for manual attack-type review
