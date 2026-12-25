"""Thread-safe JSON document store mimicking a NoSQL collection (Lab 12)."""

from __future__ import annotations

import json
import os
import tempfile
import threading
import uuid
from collections import Counter
from datetime import datetime, timezone
from pathlib import Path
from typing import Optional, Sequence

from sentinellog.exceptions import DatabaseConnectionError

DEFAULT_NOSQL_FILE = Path("sentinellog_nosql.json")


class JsonDocumentStore:
    """Atomic, thread-safe document store backed by a JSON file."""

    def __init__(self, filepath: Path | str = DEFAULT_NOSQL_FILE) -> None:
        self.filepath = Path(filepath)
        self._lock = threading.Lock()
        try:
            self.filepath.parent.mkdir(parents=True, exist_ok=True)
            if not self.filepath.exists():
                self._write_locked({"incidents": []})
            else:
                # Validate existing JSON structure up front.
                self._read_locked()
        except (OSError, json.JSONDecodeError, ValueError) as exc:
            raise DatabaseConnectionError(f"Failed to initialize JSON store '{self.filepath}': {exc}") from exc

    def _read_locked(self) -> dict:
        text = self.filepath.read_text(encoding="utf-8")
        data = json.loads(text)
        if not isinstance(data, dict) or not isinstance(data.get("incidents"), list):
            raise ValueError("Expected root object with an 'incidents' list.")
        return data

    def _write_locked(self, payload: dict) -> None:
        fd, tmp_name = tempfile.mkstemp(
            dir=str(self.filepath.parent),
            prefix=f".{self.filepath.name}.",
            suffix=".tmp",
        )
        try:
            with os.fdopen(fd, "w", encoding="utf-8") as fh:
                json.dump(payload, fh, indent=2, default=str)
                fh.flush()
                os.fsync(fh.fileno())
            os.replace(tmp_name, self.filepath)
        except Exception:
            if os.path.exists(tmp_name):
                try:
                    os.unlink(tmp_name)
                except OSError:
                    pass
            raise

    def insert_one(self, document: dict) -> str:
        ids = self.insert_many([document])
        return ids[0]

    def insert_many(self, documents: Sequence[dict]) -> list[str]:
        if not documents:
            return []
        now = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S")
        inserted_ids: list[str] = []
        try:
            with self._lock:
                data = self._read_locked()
                for doc in documents:
                    stored = dict(doc)
                    doc_id = str(stored.get("_id") or uuid.uuid4())
                    stored["_id"] = doc_id
                    stored.setdefault("stored_at", now)
                    data["incidents"].append(stored)
                    inserted_ids.append(doc_id)
                self._write_locked(data)
            return inserted_ids
        except (OSError, json.JSONDecodeError, ValueError) as exc:
            raise DatabaseConnectionError(f"Failed to write to JSON store '{self.filepath}': {exc}") from exc

    def find(
        self,
        filters: Optional[dict] = None,
        sort_by: str = "priority_score",
        descending: bool = True,
        limit: Optional[int] = None,
    ) -> list[dict]:
        criteria = filters or {}
        try:
            with self._lock:
                docs = list(self._read_locked()["incidents"])
        except (OSError, json.JSONDecodeError, ValueError) as exc:
            raise DatabaseConnectionError(f"Failed to read JSON store '{self.filepath}': {exc}") from exc

        matched = [
            doc for doc in docs
            if all(doc.get(key) == val for key, val in criteria.items())
        ]
        if sort_by:
            matched.sort(
                key=lambda d: (d.get(sort_by) is not None, d.get(sort_by, 0)),
                reverse=descending,
            )
        if limit is not None:
            matched = matched[: max(0, int(limit))]
        return matched

    def count_by_field(self, field: str) -> dict[str, int]:
        docs = self.find(sort_by="")
        counts = Counter(str(doc.get(field, "UNKNOWN")) for doc in docs)
        return dict(counts.most_common())
