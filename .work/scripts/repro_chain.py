"""Reproduce current-library behavior on stitched overflow-chain fixtures."""
import os
import sys
import traceback
import warnings

sys.path.insert(0, "/workspace")
sys.path.insert(0, "/workspace/.work/scripts")
warnings.simplefilter("ignore")

from chain_fixture_builder import build_stitched_fixture

import sqlite_dissect.interface as si
from sqlite_dissect.file.database.database import Database
from sqlite_dissect.file.wal.wal import WriteAheadLog
from sqlite_dissect.version_history import VersionHistory


def load(path, excluded=None):
    database = Database(path)
    wal = WriteAheadLog(path + "-wal")
    return VersionHistory(database, wal, excluded_frames=excluded)


def main(directory, mode):
    path, info = build_stitched_fixture(directory, mode)
    print("FIXTURE", path, info)
    vh = load(path, excluded=frozenset())
    print("versions", list(vh.versions.keys()))
    for vn, v in vh.versions.items():
        print(" v", vn, "committed", getattr(v, "committed", None), "updated", v.updated_page_numbers)

    for vn in sorted(vh.versions):
        try:
            cells = si.select_all_from_table("chain_table", vh.versions[vn])
            for c in cells:
                data = c.payload.record_columns[1].value
                print(f"SELECT v{vn}: rowid={c.row_id} cell_md5={c.md5_hex_digest[:10]} "
                      f"payload_md5={c.payload.md5_hex_digest[:10]} blob_len={len(data)} "
                      f"head={bytes(data[:12]).hex()}")
        except Exception as e:
            print(f"SELECT v{vn} FAILED: {type(e).__name__}: {e}")
            traceback.print_exc(limit=2)

    print("=== iterator (review, no exclusions) ===")
    try:
        for commit in si.get_version_history_iterator("chain_table", vh):
            print("COMMIT", commit.version_number, commit.evidence_status,
                  "added", [k[:10] for k in commit.added_cells],
                  "updated", [k[:10] for k in commit.updated_cells],
                  "deleted", [k[:10] for k in commit.deleted_cells])
            for c in commit.updated_cells.values():
                print("   updated blob head", bytes(c.payload.record_columns[1].value[:12]).hex(),
                      "payload_md5", c.payload.md5_hex_digest[:10])
    except Exception as e:
        print("ITERATOR FAILED:", type(e).__name__, e)
        traceback.print_exc()


if __name__ == "__main__":
    directory = sys.argv[1]
    mode = sys.argv[2] if len(sys.argv) > 2 else "mixed_chain"
    main(directory, mode)
