"""

overflow_review_usage.py

This script demonstrates how to align a row's complete content (including long BLOB/TEXT values stored on
overflow pages) with the version history in review mode.

The repository fixture sqlite_dissect/tests/test_files/version_history_test.sqlite is used directly for the
standard review mode entry point.  Because that fixture has no overflow pages, a second, self-contained fixture is
generated in a temporary directory with sqlite3 and its WAL frames are stitched to reproduce the two cases called
out in the review workflow:

  1. an overflow chain whose pages originate from different commits (each page is read from the content visible
     in the queried version), and
  2. a commit that rewrites only the overflow pages of a long field while the leaf cell stays byte identical
     (the complete record payload changes, so the iterator reports exactly one Updated row for the row id).

The script then shows:

  * create_version_history(db, wal, excluded_frames=[]) entering review mode,
  * select_all_from_table(name, history.versions[n]) restoring the full column values of version n,
  * get_version_history_iterator(name, history) classifying the overflow-only change as a single update,
  * export_table_or_index_version_history_to_csv(prefix, directory, history, name) writing Updated rows that
    match the iterator together with the original version numbers/evidence statuses in the coverage csv,
  * the UnverifiedTableError raised by point queries and the gap commit when a chain uses an excluded frame.

Run with:  python overflow_review_usage.py

"""

import csv
import os
import shutil
import sqlite3
import struct
import tempfile
import warnings

import sqlite_dissect.interface as sqlite_interface
from sqlite_dissect.exception import UnverifiedTableError
from sqlite_dissect.file.database.database import Database
from sqlite_dissect.file.database.utilities import scan_table_leaf_rows
from sqlite_dissect.file.wal.wal import WriteAheadLog
from sqlite_dissect.version_history import VersionHistory

REPOSITORY_FIXTURE = os.path.join(
    os.path.dirname(os.path.abspath(__file__)),
    "sqlite_dissect", "tests", "test_files",
    "version_history_test.sqlite")
REPOSITORY_WAL = REPOSITORY_FIXTURE + "-wal"

WAL_HEADER_LENGTH = 32
WAL_FRAME_HEADER_LENGTH = 24
PAGE_SIZE = 4096
BLOB_LENGTH = 14000  # Three overflow pages for a 4096 byte page size.


def blob(seed, length=BLOB_LENGTH):
    return bytes(((index * seed + seed * 13) & 0xFF) for index in range(length))


def parse_wal(wal_path):
    with open(wal_path, "rb") as wal_file:
        header = wal_file.read(WAL_HEADER_LENGTH)
        page_size = struct.unpack(">I", header[8:12])[0]
        frame_size = WAL_FRAME_HEADER_LENGTH + page_size
        data = wal_file.read()

    frames = []
    for frame_index in range(len(data) // frame_size):
        chunk = data[frame_index * frame_size:(frame_index + 1) * frame_size]
        page_number, commit_size = struct.unpack(">II", chunk[:8])
        salt_1, salt_2 = struct.unpack(">II", chunk[8:16])
        frames.append({"page_number": page_number, "commit_size": commit_size,
                       "salt": (salt_1, salt_2), "page": chunk[WAL_FRAME_HEADER_LENGTH:]})

    commits = []
    current = []
    for frame in frames:
        current.append(frame)
        if frame["commit_size"]:
            commits.append(current)
            current = []
    return header, page_size, commits


def write_wal(wal_path, header, salts, frame_specs):
    salt_1, salt_2 = salts
    with open(wal_path, "wb") as wal_file:
        wal_file.write(header)
        for page_number, commit_size, page_bytes in frame_specs:
            frame_header = struct.pack(">II", page_number, commit_size)
            frame_header += struct.pack(">II", salt_1, salt_2)
            frame_header += b"\x00" * 8  # Checksums are not verified by sqlite_dissect.
            wal_file.write(frame_header)
            wal_file.write(page_bytes)


def read_page(file_name, page_number):
    with open(file_name, "rb") as file_handle:
        file_handle.seek((page_number - 1) * PAGE_SIZE)
        return file_handle.read(PAGE_SIZE)


def discover_chain(database_file_name):
    leaf_page = read_page(database_file_name, 2)
    cell_offset = struct.unpack(">H", leaf_page[8:10])[0]

    def varint(offset):
        value = 0
        for index in range(9):
            byte = leaf_page[offset + index]
            if index == 8:
                return (value << 8) | byte, 9
            value = (value << 7) | (byte & 0x7F)
            if not byte & 0x80:
                return value, index + 1

    payload_size, payload_length = varint(cell_offset)
    _row_id, row_id_length = varint(cell_offset + payload_length)
    payload_offset = cell_offset + payload_length + row_id_length

    m = int((((PAGE_SIZE - 12) * 32) / 255) - 23)
    bytes_on_first_page = m + ((payload_size - m) % (PAGE_SIZE - 4))
    if bytes_on_first_page > PAGE_SIZE - 35:
        bytes_on_first_page = m

    root = struct.unpack(
        ">I", leaf_page[payload_offset + bytes_on_first_page:
                        payload_offset + bytes_on_first_page + 4])[0]
    chain = []
    next_page = root
    while next_page:
        chain.append(next_page)
        next_page = struct.unpack(">I", read_page(database_file_name, next_page)[:4])[0]
    return chain


def build_overflow_only_fixture(directory):
    """Build a fixture where version 2 rewrites only the overflow chain of row 1."""
    source_directory = os.path.join(directory, "source")
    os.makedirs(source_directory, exist_ok=True)
    source_database = os.path.join(source_directory, "chain_source.sqlite")
    for suffix in ("", "-wal", "-shm"):
        path = source_database + suffix
        if os.path.exists(path):
            os.remove(path)

    connection = sqlite3.connect(source_database)
    connection.execute("PRAGMA page_size=%d" % PAGE_SIZE)
    connection.execute("PRAGMA journal_mode=WAL")
    connection.execute("PRAGMA wal_autocheckpoint=0")
    connection.execute("CREATE TABLE chain_table(id INTEGER PRIMARY KEY, data BLOB)")
    connection.execute("INSERT INTO chain_table VALUES (1, ?)", (blob(1),))
    connection.commit()
    connection.execute("PRAGMA wal_checkpoint(TRUNCATE)")
    connection.execute("UPDATE chain_table SET data=? WHERE id=1", (blob(2),))
    connection.commit()
    connection.execute("UPDATE chain_table SET data=? WHERE id=1", (blob(3),))
    connection.commit()
    page_count = connection.execute("PRAGMA page_count").fetchone()[0]

    wal_header, _page_size, commits = parse_wal(source_database + "-wal")
    chain = discover_chain(source_database)
    # Copy the version 0 (checkpointed) main database while the connection is open.
    target_database = os.path.join(directory, "chain_test.sqlite")
    shutil.copy(source_database, target_database)
    connection.close()

    assert len(commits) == 2 and len(chain) == 3
    commit_one = {frame["page_number"]: frame for frame in commits[0]}
    commit_two = {frame["page_number"]: frame for frame in commits[1]}
    salts = struct.unpack(">II", wal_header[16:24])

    frame_specs = []
    for position, page_number in enumerate([2] + chain):
        commit_size = page_count if position == len(chain) else 0
        frame_specs.append((page_number, commit_size, commit_one[page_number]["page"]))
    # Version 2 contains only the rewritten overflow pages; the leaf page is not in this commit.
    commit_two_frame_indexes = []
    for position, page_number in enumerate(chain):
        commit_size = page_count if position == len(chain) - 1 else 0
        commit_two_frame_indexes.append(len(frame_specs))
        frame_specs.append((page_number, commit_size, commit_two[page_number]["page"]))

    write_wal(target_database + "-wal", wal_header, salts, frame_specs)
    return target_database, {"chain": chain, "commit_two_first_frame_index": commit_two_frame_indexes[0]}


def load_history(database_file_name, excluded_frames=None):
    database = Database(database_file_name)
    with warnings.catch_warnings():
        warnings.simplefilter("ignore")
        write_ahead_log = WriteAheadLog(database_file_name + "-wal")
        return VersionHistory(database, write_ahead_log, excluded_frames=excluded_frames)


def read_data_csv_rows(csv_file_name):
    with open(csv_file_name, "r", newline="") as csv_file_handle:
        return list(csv.reader(csv_file_handle))


def demonstrate_repository_fixture():
    print("=" * 78)
    print("1. Repository fixture: %s" % REPOSITORY_FIXTURE)
    print("=" * 78)

    database = sqlite_interface.create_database(REPOSITORY_FIXTURE)
    write_ahead_log = sqlite_interface.create_write_ahead_log(REPOSITORY_WAL)
    # excluded_frames=[] (an empty collection) explicitly enters review mode with no frame excluded.
    history = sqlite_interface.create_version_history(database, write_ahead_log, excluded_frames=[])

    print("In-scope versions: %s" % (history.review_context.in_scope_version_numbers,))
    print("In-scope tables: %s" % sorted(history.review_context.in_scope_tables))

    for version_number in history.review_context.in_scope_version_numbers:
        cells = sqlite_interface.select_all_from_table("testing", history.versions[version_number])
        print("  version %d: testing has %d complete rows" % (version_number, len(cells)))

    commits = list(sqlite_interface.get_version_history_iterator("testing", history))
    for commit in commits:
        print("  commit version %d status %s added=%d updated=%d deleted=%d"
              % (commit.version_number, commit.evidence_status, len(commit.added_cells),
                 len(commit.updated_cells), len(commit.deleted_cells)))


def demonstrate_overflow_alignment(work_directory):
    print()
    print("=" * 78)
    print("2. Cross-commit overflow chain / overflow-only rewrite demo")
    print("   fixture directory: %s" % work_directory)
    print("=" * 78)

    database_file_name, info = build_overflow_only_fixture(work_directory)
    history = load_history(database_file_name, excluded_frames=set())

    # Point queries restore the complete column values of every version, including overflow content.
    for version_number in sorted(history.versions):
        cells = sqlite_interface.select_all_from_table("chain_table", history.versions[version_number])
        cell = cells[0]
        blob_value = cell.payload.record_columns[1].value
        light_rows, _pages = scan_table_leaf_rows(history.versions[version_number], 2)
        light_row = next(row for row in light_rows if row.row_id == 1)
        chain_sources = list(zip(light_row.overflow_chain, light_row.overflow_source_versions))
        print("  version %d: rowid=%d complete BLOB %d bytes payload_md5=%s chain(page->source)=%s"
              % (version_number, cell.row_id, len(blob_value), cell.payload.md5_hex_digest[:12],
                 chain_sources))

    # The iterator compares adjacent usable versions on the complete record payload bytes.
    commits = list(sqlite_interface.get_version_history_iterator("chain_table", history))
    for commit in commits:
        updated = list(commit.updated_cells.values())
        print("  commit version %d status %s added=%d updated=%d deleted=%d"
              % (commit.version_number, commit.evidence_status, len(commit.added_cells),
                 len(commit.updated_cells), len(commit.deleted_cells)))
        for cell in updated:
            print("      Updated rowid=%d new payload_md5=%s BLOB bytes=%d"
                  % (cell.row_id, cell.payload.md5_hex_digest[:12],
                     len(cell.payload.record_columns[1].value)))

    # Export the data csv and the coverage csv using the existing interface function.
    export_directory = os.path.join(work_directory, "export")
    os.makedirs(export_directory, exist_ok=True)
    sqlite_interface.export_table_or_index_version_history_to_csv(
        "overflow-review", export_directory, history, "chain_table")

    data_csv = os.path.join(export_directory, "overflow-review-chain_table.csv")
    coverage_csv = os.path.join(export_directory, "overflow-review-chain_table.coverage.csv")
    data_rows = read_data_csv_rows(data_csv)
    header = data_rows[0]
    operation_column = header.index("Operation")
    version_column = header.index("Version")
    updated_version_two = [row for row in data_rows[1:]
                           if row[operation_column] == "Updated" and row[version_column] == "2"]
    coverage_rows = read_data_csv_rows(coverage_csv)
    print("  data CSV Updated rows for version 2 (overflow-only rewrite): %d" % len(updated_version_two))
    print("  coverage CSV: %s" % coverage_rows[1:])
    print("  wrote %s" % data_csv)
    print("  wrote %s" % coverage_csv)

    # Excluding the frame that carries the rewritten overflow chain makes version 2 a gap.
    excluded_frame_index = info["commit_two_first_frame_index"]
    review_history = load_history(database_file_name, excluded_frames={excluded_frame_index})
    print()
    print("  Excluding stitched frame index %d (a version-2 overflow page):" % excluded_frame_index)
    print("    gap versions for chain_table: %s"
          % sorted(review_history.review_context.table_gaps["chain_table"]))
    try:
        sqlite_interface.select_all_from_table("chain_table", review_history.versions[2])
    except UnverifiedTableError as error:
        print("    select_all_from_table(version 2) raised UnverifiedTableError as expected:")
        print("      %s" % error)
    gap_commits = list(sqlite_interface.get_version_history_iterator("chain_table", review_history))
    print("    iterator statuses: %s"
          % [(commit.version_number, commit.evidence_status) for commit in gap_commits])


def main():
    warnings.simplefilter("ignore")
    work_directory = tempfile.mkdtemp(prefix="sqlite_dissect_overflow_review_")
    demonstrate_repository_fixture()
    demonstrate_overflow_alignment(work_directory)
    print()
    print("Demo artifacts are under: %s" % work_directory)


if __name__ == "__main__":
    main()
