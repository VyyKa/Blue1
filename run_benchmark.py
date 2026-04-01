#!/usr/bin/env python3
"""Async benchmark runner for BlueAgent using the CSIC2010 HF dataset.

This script benchmarks the real `/api/analyze` + `/api/result/<id>` flow:

- Immediate 200 responses for cache/rule-engine hits
- Queued 202 responses for RAG + batch LLM analysis
- Background polling until the async result is ready

It is intentionally batch-friendly: requests are fired concurrently so the
worker's tumbling batch window can fill quickly instead of forcing every LLM
request to wait for the full batch window.
"""

from __future__ import annotations

import argparse
import asyncio
import csv
import json
import random
import statistics
import sys
import time
from collections import Counter
from dataclasses import asdict, dataclass
from datetime import datetime
from pathlib import Path
from typing import Any

import aiohttp
from datasets import ClassLabel, load_dataset


import urllib3
import os
import warnings
urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)
warnings.filterwarnings("ignore", message="Unverified HTTPS request")
os.environ["CURL_CA_BUNDLE"] = ""
os.environ["REQUESTS_CA_BUNDLE"] = ""

DEFAULT_DATASET = "nquangit/CSIC2010_dataset_classification"
DEFAULT_BASE_URL = "http://localhost:5000"
DEFAULT_OUTPUT_DIR = "benchmark_results"


@dataclass(slots=True)
class PreparedSample:
    dataset_index: int
    true_label: str
    raw_http: str


@dataclass(slots=True)
class BenchmarkRecord:
    dataset_index: int
    true_label: str
    predicted_label: str
    request_route: str
    initial_status: int
    final_status: int
    source: str
    attack_type: str
    request_id: str
    confidence: float | None
    latency_ms: float
    submit_latency_ms: float
    poll_count: int
    completed: bool
    error: str


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description="Benchmark BlueAgent with the CSIC2010 Hugging Face dataset.",
    )
    parser.add_argument("--base-url", default=DEFAULT_BASE_URL)
    parser.add_argument("--dataset", default=DEFAULT_DATASET)
    parser.add_argument("--split", default="train")
    parser.add_argument("--benign-samples", type=int, default=500)
    parser.add_argument("--malicious-samples", type=int, default=500)
    parser.add_argument("--warmup-samples", type=int, default=100)
    parser.add_argument("--concurrency", type=int, default=50)
    parser.add_argument("--poll-interval", type=float, default=1.5)
    parser.add_argument("--poll-timeout", type=float, default=60.0)
    parser.add_argument("--request-timeout", type=float, default=30.0)
    parser.add_argument("--seed", type=int, default=42)
    parser.add_argument("--shuffle", action="store_true")
    parser.add_argument("--output-dir", default=DEFAULT_OUTPUT_DIR)
    return parser.parse_args()


def normalize_api_base(base_url: str) -> str:
    base = base_url.rstrip("/")
    if base.endswith("/api"):
        return base
    return f"{base}/api"


def normalize_label(raw_label: Any, feature: Any = None) -> str:
    decoded = raw_label

    if isinstance(feature, ClassLabel):
        try:
            decoded = feature.int2str(int(raw_label))
        except (ValueError, TypeError):
            decoded = raw_label

    if isinstance(decoded, bool):
        return "malicious" if decoded else "benign"

    if isinstance(decoded, (int, float)):
        numeric = int(decoded)
        if numeric == 0:
            return "benign"
        if numeric == 1:
            return "malicious"

    text = str(decoded).strip().lower()
    if text == "0":
        return "benign"
    if text == "1":
        return "malicious"

    raise ValueError(f"Unsupported label value: {raw_label!r}")


def load_sample_groups(args: argparse.Namespace) -> tuple[list[PreparedSample], list[PreparedSample]]:
    print(
        f"Loading dataset '{args.dataset}' split '{args.split}' from Hugging Face...",
        flush=True,
    )
    dataset = load_dataset(args.dataset, split=args.split)
    rows = list(dataset)

    if args.shuffle:
        random.Random(args.seed).shuffle(rows)

    required_columns = {"requests", "label"}
    actual_columns = set(dataset.column_names)
    missing_columns = required_columns - actual_columns
    if missing_columns:
        raise KeyError(
            "Dataset must include 'requests' and 'label' columns, "
            f"but found {dataset.column_names}"
        )

    label_feature = getattr(dataset, "features", {}).get("label")
    benign_pool: list[PreparedSample] = []
    malicious_pool: list[PreparedSample] = []

    for index, row in enumerate(rows):
        true_label = normalize_label(row["label"], label_feature)
        raw_http = str(row["requests"]).strip()
        if not raw_http:
            continue
        sample = PreparedSample(
            dataset_index=index,
            true_label=true_label,
            raw_http=raw_http.replace("\n", "\r\n") if "\r\n" not in raw_http else raw_http,
        )
        if true_label == "benign":
            benign_pool.append(sample)
        else:
            malicious_pool.append(sample)

    requested_benign = max(args.benign_samples, 0)
    requested_malicious = max(args.malicious_samples, 0)

    if requested_benign > len(benign_pool):
        raise ValueError(
            f"Requested {requested_benign} benign samples, but only {len(benign_pool)} are available."
        )
    if requested_malicious > len(malicious_pool):
        raise ValueError(
            f"Requested {requested_malicious} malicious samples, but only {len(malicious_pool)} are available."
        )

    benchmark_samples = benign_pool[:requested_benign] + malicious_pool[:requested_malicious]

    remaining_samples = benign_pool[requested_benign:] + malicious_pool[requested_malicious:]
    if args.shuffle:
        rng = random.Random(args.seed)
        rng.shuffle(benchmark_samples)
        rng.shuffle(remaining_samples)

    warmup_count = min(max(args.warmup_samples, 0), len(remaining_samples))
    warmup_samples = remaining_samples[:warmup_count]
    return warmup_samples, benchmark_samples


async def safe_json_or_text(response: aiohttp.ClientResponse) -> dict[str, Any]:
    try:
        data = await response.json(content_type=None)
        if isinstance(data, dict):
            return data
        return {"raw": data}
    except (aiohttp.ContentTypeError, json.JSONDecodeError):
        return {"raw_text": await response.text()}


async def poll_result(
    session: aiohttp.ClientSession,
    api_base: str,
    request_id: str,
    poll_interval: float,
    poll_timeout: float,
) -> tuple[dict[str, Any] | None, int, int]:
    deadline = time.perf_counter() + poll_timeout
    poll_count = 0

    while time.perf_counter() < deadline:
        poll_count += 1
        try:
            async with session.get(
                f"{api_base}/result/{request_id}",
                timeout=aiohttp.ClientTimeout(total=max(5.0, poll_interval + 5.0)),
            ) as response:
                status = response.status
                if status == 200:
                    data = await safe_json_or_text(response)
                    if data.get("success"):
                        return data.get("result", {}), poll_count, status
                elif status != 404:
                    text = await response.text()
                    return {"error": f"poll returned {status}: {text[:200]}"}, poll_count, status
        except aiohttp.ClientError as exc:
            if time.perf_counter() >= deadline:
                return {"error": f"poll failed: {exc}"}, poll_count, 0

        await asyncio.sleep(poll_interval)

    return None, poll_count, 0


async def analyze_sample(
    session: aiohttp.ClientSession,
    api_base: str,
    sample: PreparedSample,
    semaphore: asyncio.Semaphore,
    poll_interval: float,
    poll_timeout: float,
) -> BenchmarkRecord:
    started_at = time.perf_counter()

    try:
        async with semaphore:
            async with session.post(
                f"{api_base}/analyze",
                json={"raw_http": sample.raw_http},
            ) as response:
                initial_status = response.status
                payload = await safe_json_or_text(response)
                submit_latency_ms = (time.perf_counter() - started_at) * 1000.0
    except (aiohttp.ClientError, asyncio.TimeoutError) as exc:
        total_latency_ms = (time.perf_counter() - started_at) * 1000.0
        return BenchmarkRecord(
            dataset_index=sample.dataset_index,
            true_label=sample.true_label,
            predicted_label="error",
            request_route="error",
            initial_status=0,
            final_status=0,
            source="",
            attack_type="",
            request_id="",
            confidence=None,
            latency_ms=total_latency_ms,
            submit_latency_ms=total_latency_ms,
            poll_count=0,
            completed=False,
            error=str(exc),
        )

    result = payload.get("result", {}) if isinstance(payload, dict) else {}

    if initial_status == 200:
        total_latency_ms = (time.perf_counter() - started_at) * 1000.0
        return BenchmarkRecord(
            dataset_index=sample.dataset_index,
            true_label=sample.true_label,
            predicted_label=result.get("verdict", "unknown"),
            request_route="immediate",
            initial_status=initial_status,
            final_status=initial_status,
            source=result.get("source", ""),
            attack_type=result.get("attack_type", "") or "",
            request_id=result.get("request_id", "") or "",
            confidence=result.get("confidence"),
            latency_ms=total_latency_ms,
            submit_latency_ms=submit_latency_ms,
            poll_count=0,
            completed=True,
            error="",
        )

    if initial_status == 202:
        request_id = str(result.get("request_id", "") or "")
        if not request_id:
            total_latency_ms = (time.perf_counter() - started_at) * 1000.0
            return BenchmarkRecord(
                dataset_index=sample.dataset_index,
                true_label=sample.true_label,
                predicted_label="error",
                request_route="queued",
                initial_status=initial_status,
                final_status=202,
                source=result.get("source", ""),
                attack_type="",
                request_id="",
                confidence=None,
                latency_ms=total_latency_ms,
                submit_latency_ms=submit_latency_ms,
                poll_count=0,
                completed=False,
                error="202 response missing request_id",
            )

        polled_result, poll_count, final_status = await poll_result(
            session=session,
            api_base=api_base,
            request_id=request_id,
            poll_interval=poll_interval,
            poll_timeout=poll_timeout,
        )
        total_latency_ms = (time.perf_counter() - started_at) * 1000.0

        if polled_result is None:
            return BenchmarkRecord(
                dataset_index=sample.dataset_index,
                true_label=sample.true_label,
                predicted_label="timeout",
                request_route="queued_timeout",
                initial_status=initial_status,
                final_status=final_status,
                source="timeout",
                attack_type="",
                request_id=request_id,
                confidence=None,
                latency_ms=total_latency_ms,
                submit_latency_ms=submit_latency_ms,
                poll_count=poll_count,
                completed=False,
                error=f"timed out after {poll_timeout:.1f}s",
            )

        if "error" in polled_result:
            return BenchmarkRecord(
                dataset_index=sample.dataset_index,
                true_label=sample.true_label,
                predicted_label="error",
                request_route="queued_error",
                initial_status=initial_status,
                final_status=final_status,
                source="poll",
                attack_type="",
                request_id=request_id,
                confidence=None,
                latency_ms=total_latency_ms,
                submit_latency_ms=submit_latency_ms,
                poll_count=poll_count,
                completed=False,
                error=str(polled_result["error"]),
            )

        return BenchmarkRecord(
            dataset_index=sample.dataset_index,
            true_label=sample.true_label,
            predicted_label=polled_result.get("verdict", "unknown"),
            request_route="queued",
            initial_status=initial_status,
            final_status=200,
            source=polled_result.get("source", ""),
            attack_type=polled_result.get("attack_type", "") or "",
            request_id=request_id,
            confidence=polled_result.get("confidence"),
            latency_ms=total_latency_ms,
            submit_latency_ms=submit_latency_ms,
            poll_count=poll_count,
            completed=True,
            error="",
        )

    total_latency_ms = (time.perf_counter() - started_at) * 1000.0
    return BenchmarkRecord(
        dataset_index=sample.dataset_index,
        true_label=sample.true_label,
        predicted_label="error",
        request_route="error",
        initial_status=initial_status,
        final_status=initial_status,
        source=result.get("source", ""),
        attack_type=result.get("attack_type", "") or "",
        request_id=result.get("request_id", "") or "",
        confidence=result.get("confidence"),
        latency_ms=total_latency_ms,
        submit_latency_ms=submit_latency_ms,
        poll_count=0,
        completed=False,
        error=f"unexpected status {initial_status}",
    )


async def run_phase(
    phase_name: str,
    samples: list[PreparedSample],
    api_base: str,
    concurrency: int,
    request_timeout: float,
    poll_interval: float,
    poll_timeout: float,
) -> tuple[list[BenchmarkRecord], float]:
    timeout = aiohttp.ClientTimeout(total=request_timeout)
    connector = aiohttp.TCPConnector(limit=max(concurrency * 2, concurrency))
    semaphore = asyncio.Semaphore(concurrency)

    started_at = time.perf_counter()
    async with aiohttp.ClientSession(timeout=timeout, connector=connector) as session:
        tasks = [
            asyncio.create_task(
                analyze_sample(
                    session=session,
                    api_base=api_base,
                    sample=sample,
                    semaphore=semaphore,
                    poll_interval=poll_interval,
                    poll_timeout=poll_timeout,
                )
            )
            for sample in samples
        ]
        results = await asyncio.gather(*tasks)
    duration_seconds = time.perf_counter() - started_at
    print(
        f"{phase_name}: completed {len(results)} request(s) in {duration_seconds:.2f}s",
        flush=True,
    )
    return results, duration_seconds


def percentile(sorted_values: list[float], pct: float) -> float:
    if not sorted_values:
        return 0.0
    if len(sorted_values) == 1:
        return sorted_values[0]
    idx = (len(sorted_values) - 1) * pct
    lower = int(idx)
    upper = min(lower + 1, len(sorted_values) - 1)
    weight = idx - lower
    return sorted_values[lower] * (1 - weight) + sorted_values[upper] * weight


def build_latency_summary(records: list[BenchmarkRecord]) -> dict[str, float]:
    values = sorted(r.latency_ms for r in records if r.latency_ms >= 0)
    if not values:
        return {}
    return {
        "count": float(len(values)),
        "mean_ms": statistics.fmean(values),
        "median_ms": statistics.median(values),
        "min_ms": values[0],
        "p95_ms": percentile(values, 0.95),
        "p99_ms": percentile(values, 0.99),
        "max_ms": values[-1],
    }


def compute_confusion(records: list[BenchmarkRecord]) -> dict[str, int]:
    tp = tn = fp = fn = 0
    for record in records:
        if record.predicted_label not in {"benign", "malicious"}:
            continue
        if record.true_label == "malicious" and record.predicted_label == "malicious":
            tp += 1
        elif record.true_label == "benign" and record.predicted_label == "benign":
            tn += 1
        elif record.true_label == "benign" and record.predicted_label == "malicious":
            fp += 1
        elif record.true_label == "malicious" and record.predicted_label == "benign":
            fn += 1
    return {"tp": tp, "tn": tn, "fp": fp, "fn": fn}


def compute_metrics(confusion: dict[str, int]) -> dict[str, float]:
    tp = confusion["tp"]
    tn = confusion["tn"]
    fp = confusion["fp"]
    fn = confusion["fn"]
    total = tp + tn + fp + fn

    accuracy = (tp + tn) / total if total else 0.0
    precision = tp / (tp + fp) if (tp + fp) else 0.0
    recall = tp / (tp + fn) if (tp + fn) else 0.0
    f1 = (2 * precision * recall) / (precision + recall) if (precision + recall) else 0.0

    return {
        "accuracy": accuracy,
        "precision": precision,
        "recall": recall,
        "f1_score": f1,
        "resolved_samples": float(total),
    }


def summarize_results(
    args: argparse.Namespace,
    records: list[BenchmarkRecord],
    duration_seconds: float,
    warmup_samples: int,
) -> dict[str, Any]:
    completed = [r for r in records if r.completed]
    immediate = [r for r in records if r.request_route == "immediate"]
    queued = [r for r in records if r.request_route == "queued"]
    unresolved = [r for r in records if not r.completed]

    confusion = compute_confusion(records)
    metrics = compute_metrics(confusion)

    source_counts = Counter(r.source or "unknown" for r in records)
    route_counts = Counter(r.request_route for r in records)
    initial_status_counts = Counter(str(r.initial_status) for r in records)
    prediction_counts = Counter(r.predicted_label for r in records)
    label_counts = Counter(r.true_label for r in records)

    latency_by_source = {
        source: build_latency_summary([r for r in records if r.source == source and r.completed])
        for source in sorted(source_counts)
    }

    summary = {
        "timestamp": datetime.now().astimezone().isoformat(),
        "dataset": args.dataset,
        "split": args.split,
        "base_api_url": normalize_api_base(args.base_url),
        "config": {
            "benign_samples": args.benign_samples,
            "malicious_samples": args.malicious_samples,
            "warmup_samples": warmup_samples,
            "concurrency": args.concurrency,
            "poll_interval_seconds": args.poll_interval,
            "poll_timeout_seconds": args.poll_timeout,
            "request_timeout_seconds": args.request_timeout,
            "shuffle": args.shuffle,
            "seed": args.seed,
        },
        "counts": {
            "total_samples": len(records),
            "completed": len(completed),
            "unresolved": len(unresolved),
            "immediate_path": len(immediate),
            "queued_path": len(queued),
            "warmup_samples": warmup_samples,
            "true_label_distribution": dict(label_counts),
            "prediction_distribution": dict(prediction_counts),
            "initial_status_distribution": dict(initial_status_counts),
            "route_distribution": dict(route_counts),
            "source_distribution": dict(source_counts),
        },
        "effectiveness": {
            "confusion_matrix": confusion,
            **metrics,
        },
        "performance": {
            "wall_clock_seconds": duration_seconds,
            "throughput_rps": (len(records) / duration_seconds) if duration_seconds else 0.0,
            "overall_latency": build_latency_summary(completed),
            "immediate_latency": build_latency_summary(immediate),
            "queued_latency": build_latency_summary(queued),
            "latency_by_source": latency_by_source,
        },
        "failures": {
            "count": len(unresolved),
            "examples": [
                {
                    "dataset_index": r.dataset_index,
                    "request_id": r.request_id,
                    "route": r.request_route,
                    "error": r.error,
                }
                for r in unresolved[:20]
            ],
        },
    }
    return summary


def write_csv(records: list[BenchmarkRecord], output_path: Path) -> None:
    output_path.parent.mkdir(parents=True, exist_ok=True)
    with output_path.open("w", newline="", encoding="utf-8") as fh:
        writer = csv.DictWriter(fh, fieldnames=list(asdict(records[0]).keys()) if records else [])
        if records:
            writer.writeheader()
            for record in records:
                writer.writerow(asdict(record))


def write_json(data: dict[str, Any], output_path: Path) -> None:
    output_path.parent.mkdir(parents=True, exist_ok=True)
    output_path.write_text(json.dumps(data, indent=2), encoding="utf-8")


def print_summary(summary: dict[str, Any]) -> None:
    counts = summary["counts"]
    perf = summary["performance"]
    eff = summary["effectiveness"]

    print("\nBenchmark summary")
    print(f"  Total measured samples : {counts['total_samples']}")
    print(f"  Completed             : {counts['completed']}")
    print(f"  Unresolved            : {counts['unresolved']}")
    print(f"  Immediate path        : {counts['immediate_path']}")
    print(f"  Queued path           : {counts['queued_path']}")
    print(f"  Throughput (RPS)      : {perf['throughput_rps']:.2f}")
    print(f"  Accuracy              : {eff['accuracy']:.4f}")
    print(f"  Precision             : {eff['precision']:.4f}")
    print(f"  Recall                : {eff['recall']:.4f}")
    print(f"  F1-score              : {eff['f1_score']:.4f}")

    overall = perf.get("overall_latency", {})
    if overall:
        print(f"  Avg latency           : {overall['mean_ms']:.2f} ms")
        print(f"  P95 latency           : {overall['p95_ms']:.2f} ms")


async def async_main(args: argparse.Namespace) -> int:
    api_base = normalize_api_base(args.base_url)
    warmup_samples, benchmark_samples = load_sample_groups(args)

    if not benchmark_samples:
        print("No samples loaded.", file=sys.stderr)
        return 1

    if warmup_samples:
        print(f"Running warm-up with {len(warmup_samples)} sample(s)...", flush=True)
        await run_phase(
            phase_name="warmup",
            samples=warmup_samples,
            api_base=api_base,
            concurrency=args.concurrency,
            request_timeout=args.request_timeout,
            poll_interval=args.poll_interval,
            poll_timeout=args.poll_timeout,
        )

    if not benchmark_samples:
        print("No benchmark samples remain after warm-up.", file=sys.stderr)
        return 1

    print(f"Running benchmark with {len(benchmark_samples)} sample(s)...", flush=True)
    records, duration_seconds = await run_phase(
        phase_name="benchmark",
        samples=benchmark_samples,
        api_base=api_base,
        concurrency=args.concurrency,
        request_timeout=args.request_timeout,
        poll_interval=args.poll_interval,
        poll_timeout=args.poll_timeout,
    )

    summary = summarize_results(
        args=args,
        records=records,
        duration_seconds=duration_seconds,
        warmup_samples=len(warmup_samples),
    )

    timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
    output_dir = Path(args.output_dir)
    csv_path = output_dir / f"benchmark_details_{timestamp}.csv"
    json_path = output_dir / f"benchmark_summary_{timestamp}.json"

    write_csv(records, csv_path)
    write_json(summary, json_path)
    print_summary(summary)
    print(f"\nDetailed results: {csv_path}")
    print(f"Summary report  : {json_path}")
    return 0


def main() -> int:
    args = parse_args()
    try:
        return asyncio.run(async_main(args))
    except KeyboardInterrupt:
        print("Interrupted by user.", file=sys.stderr)
        return 130


if __name__ == "__main__":
    raise SystemExit(main())
