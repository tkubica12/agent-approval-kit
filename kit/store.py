"""One bounded state document per installation, updated transactionally."""

import json
import os
import random
import re
import sqlite3
import time
from contextlib import closing
from copy import deepcopy
from pathlib import Path

from approval_kit.proof import SlowDown, loads


class SQLiteStore:
    def __init__(self, path):
        if not Path(path).is_absolute():
            raise ValueError("Absolute database path required")
        self.path = path
        with closing(sqlite3.connect(path, timeout=10)) as db, db:
            db.execute("CREATE TABLE IF NOT EXISTS records (key TEXT PRIMARY KEY, value TEXT NOT NULL)")

    def read(self, key):
        with closing(sqlite3.connect(Path(self.path).as_uri() + "?mode=ro", uri=True, timeout=2)) as db:
            row = db.execute("SELECT value FROM records WHERE key=?", (key,)).fetchone()
            return json.loads(row[0]) if row else None

    def update(self, key, change, initial):
        with closing(sqlite3.connect(self.path, timeout=10)) as db, db:
            db.execute("BEGIN IMMEDIATE")
            row = db.execute("SELECT value FROM records WHERE key=?", (key,)).fetchone()
            updated = change(json.loads(row[0]) if row else deepcopy(initial))
            db.execute("INSERT OR REPLACE INTO records VALUES (?, ?)", (key, json.dumps(updated)))
            return updated


class BlobStore:
    def __init__(self, url):
        from azure.identity import ManagedIdentityCredential
        from azure.storage.blob import ContainerClient

        if not re.fullmatch(r"https://[a-z0-9]{3,24}\.blob\.core\.windows\.net/[a-z0-9-]{3,63}", url):
            raise ValueError("Expected a private container URL")
        client_id = (os.getenv("AZURE_CLIENT_ID") or "").strip()
        credential = ManagedIdentityCredential(client_id=client_id) if client_id else ManagedIdentityCredential()
        self.container = ContainerClient.from_container_url(url, credential=credential)

    def read(self, key):
        from azure.core.exceptions import ResourceNotFoundError

        blob = self.container.get_blob_client(key + ".json")
        try:
            # A normal SDK retry delay alone can exceed the caller's 10 s timeout.
            # Never fall back to a stale snapshot.
            stream = blob.download_blob(retry_total=0, connection_timeout=2, read_timeout=3)
            return loads(stream.readall())
        except ResourceNotFoundError as exc:
            if exc.error_code != "BlobNotFound":
                raise
            return None

    def update(self, key, change, initial):
        from azure.core import MatchConditions
        from azure.core.exceptions import ResourceExistsError, ResourceModifiedError, ResourceNotFoundError

        blob = self.container.get_blob_client(key + ".json")
        for attempt in range(10):
            try:
                stream = blob.download_blob()
                current = loads(stream.readall())
                condition = dict(overwrite=True, etag=stream.properties.etag, match_condition=MatchConditions.IfNotModified)
            except ResourceNotFoundError as exc:
                if exc.error_code != "BlobNotFound":
                    raise
                current, condition = deepcopy(initial), dict(overwrite=False)
            updated = change(current)
            try:
                blob.upload_blob(json.dumps(updated).encode(), **condition)
                return updated
            except (ResourceExistsError, ResourceModifiedError):
                time.sleep(random.uniform(0, min(0.4, 0.01 * 2**attempt)))
        raise SlowDown()


def charge(state, key, now, limit, window=60):
    recent = [t for t in state["rates"].get(key, []) if now - t < window]
    if len(recent) >= limit:
        raise SlowDown()
    state["rates"][key] = recent + [now]


class State:
    def __init__(self, store):
        self.store = store

    def request(self, key):
        snapshot = self.store.read("installation")
        item = snapshot["requests"].get(key) if snapshot is not None else None
        # Check after I/O. Physical removal belongs to writers and the cleanup timer.
        if item and item["expires"] > time.time():
            return item
        return None

    @staticmethod
    def _live(data, now):
        data.setdefault("devices", {})
        for bucket in ("sessions", "flows", "requests"):
            data[bucket] = {k: v for k, v in data[bucket].items() if v["expires"] > now}
        data["devices"] = {k: v for k, v in data["devices"].items()
                           if k.startswith("owner:") and isinstance(v, dict)
                           and isinstance(v.get("pin"), str) and v.get("expires", 0) > now}
        for session in data["sessions"].values():
            if "pair" in session and session["pair"]["expires"] <= now:
                del session["pair"]
        data["rates"] = {k: v for k, v in data["rates"].items() if v[-1] > now - 900}
        return data

    def snapshot(self):
        """One committed version, filtered after I/O. Only writers persist cleanup."""
        data = self.store.read("installation")
        if data is None:
            data = self._empty()
        return self._live(data, int(time.time()))

    @staticmethod
    def _empty():
        return {k: {} for k in ("sessions", "flows", "requests", "rates", "pins")}

    def run(self, operation):
        result = None

        def change(data):
            nonlocal result
            now = int(time.time())
            result = operation(self._live(data, now), now)
            return data

        self.store.update("installation", change, self._empty())
        return result

    def cleanup(self):
        self.run(lambda data, now: None)
