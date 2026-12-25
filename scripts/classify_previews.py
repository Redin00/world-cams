#!/usr/bin/env python3
"""
Batch zero-shot visual context classification for camera previews stored in SQLite.

Example usage:
  # Default lightweight model (google/siglip2-base-patch16-224, CPU/GPU friendly):
  ./venv/bin/python scripts/classify_previews.py --db world_cams.db --sync-to world_cams_EX.db

  # High-accuracy GPU option (google/siglip2-so400m-patch14-384, 384px):
  ./venv/bin/python scripts/classify_previews.py --db world_cams.db --sync-to world_cams_EX.db \
    --model google/siglip2-so400m-patch14-384 --force --batch-size 48
"""

import argparse
import sqlite3
import sys
import time
from collections import Counter, defaultdict
from pathlib import Path
from typing import Optional

PROJECT_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(PROJECT_ROOT))

from backend.config import settings
from backend.services.visual_classifier import (
    VisualContextClassifier,
    get_visual_context_label,
)


def ensure_columns(conn: sqlite3.Connection) -> None:
    cols = {row[1] for row in conn.execute("PRAGMA table_info(camera_feeds)").fetchall()}
    changed = False
    if "visual_context" not in cols:
        conn.execute("ALTER TABLE camera_feeds ADD COLUMN visual_context VARCHAR(64)")
        conn.execute(
            "CREATE INDEX IF NOT EXISTS ix_camera_feeds_visual_context ON camera_feeds (visual_context)"
        )
        changed = True
    if "visual_context_score" not in cols:
        conn.execute("ALTER TABLE camera_feeds ADD COLUMN visual_context_score FLOAT")
        changed = True
    if changed:
        conn.commit()


def sync_labels_to_db(src_path: Path, dst_path: Path) -> int:
    """Copy `(visual_context, visual_context_score)` from `src_path` to `dst_path` matched by `(ip, port)`."""
    if not dst_path.exists():
        print(f"[!] Sync target DB not found: {dst_path}")
        return 0

    src_conn = sqlite3.connect(str(src_path))
    dst_conn = sqlite3.connect(str(dst_path))
    try:
        ensure_columns(dst_conn)
        rows = src_conn.execute(
            """
            SELECT visual_context, visual_context_score, ip, port
            FROM camera_feeds
            WHERE visual_context IS NOT NULL
            """
        ).fetchall()
        if not rows:
            print(f"[*] No classified rows to sync from {src_path}.")
            return 0
        dst_conn.executemany(
            """
            UPDATE camera_feeds
            SET visual_context = ?, visual_context_score = ?
            WHERE ip = ? AND port = ?
            """,
            rows,
        )
        dst_conn.commit()
        updated = dst_conn.execute(
            "SELECT COUNT(*) FROM camera_feeds WHERE visual_context IS NOT NULL"
        ).fetchone()[0]
        print(f"[✓] Synced visual context labels to {dst_path} (classified feeds in target: {updated:,}).")
        return updated
    finally:
        src_conn.close()
        dst_conn.close()


def print_summary(counts: Counter, score_sums: dict, min_score: float) -> None:
    total = sum(counts.values())
    if total == 0:
        print("[*] No rows classified.")
        return
    print(f"\n=== Visual Context Summary (total={total:,}, min_score={min_score}) ===")
    print(f"{'Slug':<24} {'Label':<26} {'Count':>7} {'Share':>7} {'AvgScore':>9}")
    print("-" * 77)
    for slug, cnt in counts.most_common():
        avg_s = score_sums[slug] / cnt if cnt else 0.0
        pct = (cnt / total) * 100.0
        print(f"{slug:<24} {get_visual_context_label(slug):<26} {cnt:>7,} {pct:>6.1f}% {avg_s:>9.4f}")


def main() -> int:
    parser = argparse.ArgumentParser(description="Classify camera preview screenshots with SigLIP 2 / CLIP.")
    parser.add_argument("--db", default="world_cams.db", help="Source SQLite DB containing camera_previews")
    parser.add_argument("--sync-to", default=None, help="Optional secondary light DB (e.g. world_cams_EX.db) to sync labels into")
    parser.add_argument(
        "--model",
        default=settings.VISUAL_CLASSIFIER_MODEL,
        help="HuggingFace model ID (default: lightweight siglip2-base-patch16-224; high-accuracy GPU option: google/siglip2-so400m-patch14-384)",
    )
    parser.add_argument("--device", default=settings.VISUAL_CLASSIFIER_DEVICE, help="auto, cuda, or cpu")
    parser.add_argument("--batch-size", type=int, default=128, help="Vision encoder batch size")
    parser.add_argument("--workers", type=int, default=6, help="Parallel image decode worker threads")
    parser.add_argument("--chunk-size", type=int, default=512, help="DB fetch & commit chunk size")
    parser.add_argument("--limit", type=int, default=None, help="Classify at most N feeds")
    parser.add_argument("--force", action="store_true", help="Re-classify feeds that already have visual_context")
    parser.add_argument("--only-context", default=None, help="Comma-separated existing visual_context slugs to refine (e.g. night_ir,other)")
    parser.add_argument("--no-enhance-low-light", action="store_true", help="Disable dual-view uniform luma lifting for dark/IR images")
    parser.add_argument("--min-score", type=float, default=settings.VISUAL_CLASSIFIER_MIN_SCORE, help="Minimum cosine similarity floor before assigning night_ir/other")
    args = parser.parse_args()

    db_path = Path(args.db)
    if not db_path.exists():
        print(f"[!] Database not found: {db_path}", file=sys.stderr)
        return 1

    conn = sqlite3.connect(str(db_path))
    try:
        ensure_columns(conn)
        only_ctxs = [
            c.strip().lower()
            for c in (args.only_context or "").split(",")
            if c.strip()
        ]
        params: list = []
        if only_ctxs:
            if "unclassified" in only_ctxs:
                non_null = [c for c in only_ctxs if c != "unclassified"]
                if non_null:
                    ph = ",".join("?" for _ in non_null)
                    where_clause = f"WHERE (f.visual_context IS NULL OR f.visual_context IN ({ph}))"
                    params.extend(non_null)
                else:
                    where_clause = "WHERE f.visual_context IS NULL"
            else:
                ph = ",".join("?" for _ in only_ctxs)
                where_clause = f"WHERE f.visual_context IN ({ph})"
                params.extend(only_ctxs)
        elif args.force:
            where_clause = ""
        else:
            where_clause = "WHERE f.visual_context IS NULL"

        total_available = conn.execute(
            f"""
            SELECT COUNT(*)
            FROM camera_feeds f
            JOIN camera_previews p ON f.ip = p.ip AND f.port = p.port
            {where_clause}
            """,
            params,
        ).fetchone()[0]

        target_total = (
            min(total_available, max(0, int(args.limit)))
            if args.limit is not None
            else total_available
        )

        print(
            f"[*] DB: {db_path} | Pending matched previews: {total_available:,} | "
            f"Target: {target_total:,} | Model: {args.model} | Device: {args.device} | "
            f"min_score: {args.min_score} | enhance_low_light: {not args.no_enhance_low_light}"
        )

        if target_total == 0:
            print("[*] Nothing to classify.")
            if args.sync_to:
                sync_labels_to_db(db_path, Path(args.sync_to))
            return 0

        classifier = VisualContextClassifier(
            model_name=args.model,
            device=args.device,
            min_score=args.min_score,
            enhance_low_light=not args.no_enhance_low_light,
        )
        # Warm up model before starting throughput timer
        classifier._ensure_loaded()

        counts: Counter = Counter()
        score_sums: dict = defaultdict(float)
        processed = 0
        t0 = time.monotonic()

        # Fetch IDs upfront (tiny memory footprint) so chunked updates never shift OFFSET
        id_sql = f"""
            SELECT f.id, f.ip, f.port
            FROM camera_feeds f
            JOIN camera_previews p ON f.ip = p.ip AND f.port = p.port
            {where_clause}
            ORDER BY f.id
        """
        if args.limit is not None:
            id_sql += f" LIMIT {int(args.limit)}"
        target_rows = conn.execute(id_sql, params).fetchall()

        chunk_size = max(1, int(args.chunk_size))
        for start in range(0, len(target_rows), chunk_size):
            batch_meta = target_rows[start:start + chunk_size]
            ids = [r[0] for r in batch_meta]
            placeholders = ",".join("?" for _ in ids)
            blob_rows = conn.execute(
                f"""
                SELECT f.id, p.image_bytes
                FROM camera_feeds f
                JOIN camera_previews p ON f.ip = p.ip AND f.port = p.port
                WHERE f.id IN ({placeholders})
                """,
                ids,
            ).fetchall()

            feed_ids = [r[0] for r in blob_rows]
            raw_imgs = [r[1] for r in blob_rows]
            preds = classifier.classify_bytes_batch(
                raw_imgs,
                batch_size=args.batch_size,
                num_workers=args.workers,
            )

            updates = []
            for fid, (ctx_slug, score) in zip(feed_ids, preds):
                updates.append((ctx_slug, score, fid))
                counts[ctx_slug] += 1
                score_sums[ctx_slug] += score

            conn.executemany(
                "UPDATE camera_feeds SET visual_context = ?, visual_context_score = ? WHERE id = ?",
                updates,
            )
            conn.commit()

            processed += len(updates)
            elapsed = max(1e-3, time.monotonic() - t0)
            rate = processed / elapsed
            eta_s = (len(target_rows) - processed) / rate if rate > 0 else 0.0
            print(
                f"[*] Progress: {processed:,}/{len(target_rows):,} "
                f"({processed / len(target_rows) * 100:.1f}%) | "
                f"{rate:.1f} img/s | ETA: {eta_s:.0f}s",
                flush=True,
            )

        elapsed_total = time.monotonic() - t0
        print(f"\n[✓] Classified {processed:,} previews in {elapsed_total:.1f}s ({processed / max(elapsed_total, 1e-3):.1f} img/s).")
        print_summary(counts, score_sums, args.min_score)

        if args.sync_to:
            sync_labels_to_db(db_path, Path(args.sync_to))
    finally:
        conn.close()

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
