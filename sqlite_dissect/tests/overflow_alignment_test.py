import csv
import os
import shutil
import sqlite3
import struct
import warnings

import pytest

import sqlite_dissect.interface as sqlite_interface
from sqlite_dissect.constants import EVIDENCE_STATUS
from sqlite_dissect.constants import OVERFLOW_HEADER_LENGTH
from sqlite_dissect.exception import UnverifiedTableError
from sqlite_dissect.file.database.page import OverflowPage
from sqlite_dissect.file.database.utilities import scan_table_leaf_rows
from sqlite_dissect.file.wal.wal import WriteAheadLog
from sqlite_dissect.utilities import get_md5_hash
from sqlite_dissect.version_history import VersionHistory
from sqlite_dissect.file.database.database import Database
from sqlite_dissect.tests.constants import DB_FILES

"""

overflow_alignment_test.py

This script holds tests for aligning the complete content of rows whose long fields are stored on overflow
pages in review mode (version history created with excluded write ahead log frames).

The repository fixture version_history_test.sqlite has no overflow pages, so the cross-commit overflow chain
scenarios are derived in temporary directories: a source database with a large BLOB row (or two) is generated with
sqlite3 and the WAL frame images are stitched into a new WAL so that the final version exhibits the cases the
repository fixture does not:

  * mixed_chain:       one overflow chain is assembled from pages originating in different commits;
  * overflow_only:     the leaf page cell is byte identical between adjacent versions while only the overflow
                       pages of the long field are rewritten (the complete record payload changes);
  * identical_rewrite: a new commit rewrites the same chain page bytes (source versions move but payload is equal);
  * two_rows:          two large BLOB rows where only one row's chain is rewritten between adjacent versions,
                       used to verify unchanged overflow payloads are not re-read during comparison.

"""

DB_FIXTURE_FILE_NAME = os.path.join(DB_FILES, "version_history_test.sqlite")
WAL_FIXTURE_FILE_NAME = DB_FIXTURE_FILE_NAME + "-wal"

WAL_HEADER_LENGTH = 32
WAL_FRAME_HEADER_LENGTH = 24
PAGE_SIZE = 4096
BLOB_LENGTH = 14000  # produces a 3 page overflow chain with the 4096 byte page size


def _blob(seed, length=BLOB_LENGTH):
    return bytes(((i * seed + seed * 13) & 0xFF) for i in range(length))


def _varint(buffer, offset):
    value = 0
    for index in range(1, 10):
        byte = buffer[offset + index - 1]
        if index == 9:
            return (value << 8) | byte, 9
        value = (value << 7) | (byte & 0x7F)
        if not byte & 0x80:
            return value, index
    return value, 9


def _parse_wal(wal_path):
    with open(wal_path, "rb") as wal_file:
        wal_header = wal_file.read(WAL_HEADER_LENGTH)
        page_size = struct.unpack(">I", wal_header[8:12])[0]
        frame_size = WAL_FRAME_HEADER_LENGTH + page_size
        wal_data = wal_file.read()

    frames = []
    number_of_frames = len(wal_data) // frame_size
    for frame_index in range(number_of_frames):
        chunk = wal_data[frame_index * frame_size:(frame_index + 1) * frame_size]
        page_number, commit_size = struct.unpack(">II", chunk[:8])
        salt_1, salt_2 = struct.unpack(">II", chunk[8:16])
        frames.append({"index": frame_index, "page_number": page_number, "commit_size": commit_size,
                       "salt_1": salt_1, "salt_2": salt_2, "page": chunk[WAL_FRAME_HEADER_LENGTH:]})

    commits = []
    current_commit = []
    for frame in frames:
        current_commit.append(frame)
        if frame["commit_size"]:
            commits.append(current_commit)
            current_commit = []
    return wal_header, page_size, frames, commits


def _write_wal(wal_path, wal_header, salts, frame_specs):
    salt_1, salt_2 = salts
    with open(wal_path, "wb") as wal_file:
        wal_file.write(wal_header)
        for page_number, commit_size, page_bytes in frame_specs:
            frame_header = struct.pack(">II", page_number, commit_size)
            frame_header += struct.pack(">II", salt_1, salt_2)
            frame_header += b"\x00" * 8  # checksums are not validated by sqlite_dissect
            wal_file.write(frame_header)
            wal_file.write(page_bytes)


def _read_page(file_name, page_number, page_size=PAGE_SIZE):
    with open(file_name, "rb") as file_handle:
        file_handle.seek((page_number - 1) * page_size)
        return file_handle.read(page_size)


def _discover_row_chains(database_file_name, page_size=PAGE_SIZE):
    """Return {row_id: [overflow page numbers in chain order]} for the chain_table leaf root (page 2)."""
    leaf_page = _read_page(database_file_name, 2, page_size)
    number_of_cells = struct.unpack(">H", leaf_page[3:5])[0]
    row_chains = {}
    for cell_index in range(number_of_cells):
        cell_offset = struct.unpack(">H", leaf_page[8 + 2 * cell_index:10 + 2 * cell_index])[0]
        payload_size, payload_varint_length = _varint(leaf_page, cell_offset)
        row_id, row_id_varint_length = _varint(leaf_page, cell_offset + payload_varint_length)
        payload_offset = cell_offset + payload_varint_length + row_id_varint_length

        u = page_size
        p = payload_size
        if p <= u - 35:
            row_chains[row_id] = []
            continue

        m = int((((u - 12) * 32) / 255) - 23)
        bytes_on_first_page = m + ((p - m) % (u - 4))
        if bytes_on_first_page > u - 35:
            bytes_on_first_page = m

        overflow_root = struct.unpack(
            ">I", leaf_page[payload_offset + bytes_on_first_page:
                            payload_offset + bytes_on_first_page + 4])[0]
        chain = []
        next_page = overflow_root
        while next_page:
            chain.append(next_page)
            overflow_page = _read_page(database_file_name, next_page, page_size)
            next_page = struct.unpack(">I", overflow_page[:4])[0]
        row_chains[row_id] = chain
    return row_chains


def build_overflow_chain_fixture(directory, mode="overflow_only", number_of_rows=1):
    """Build chain_test.sqlite(.sqlite-wal) with the stitched scenario and return (db_path, info)."""
    os.makedirs(directory, exist_ok=True)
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
    for row_id in range(1, number_of_rows + 1):
        connection.execute("INSERT INTO chain_table VALUES (?, ?)", (row_id, _blob(row_id)))
    connection.commit()
    connection.execute("PRAGMA wal_checkpoint(TRUNCATE)")

    # Natural commit 1 rewrites row 1 only (same length so chain page numbers stay stable).
    connection.execute("UPDATE chain_table SET data=? WHERE id=1", (_blob(2),))
    connection.commit()
    # Natural commit 2 rewrites row 1 again.
    connection.execute("UPDATE chain_table SET data=? WHERE id=1", (_blob(3),))
    connection.commit()
    page_count = connection.execute("PRAGMA page_count").fetchone()[0]

    # Parse the natural WAL frames and discover the base chains while the connection is still open: closing the
    # last WAL-mode connection can checkpoint and remove the source WAL file.  Copy the checkpointed main database
    # (the version 0 state) now as well since the close-time checkpoint would otherwise fold the later commits into
    # the source main database file.
    wal_header, page_size, _frames, commits = _parse_wal(source_database + "-wal")
    row_chains_base = _discover_row_chains(source_database)

    target_database = os.path.join(directory, "chain_test.sqlite")
    shutil.copy(source_database, target_database)

    connection.close()

    assert page_size == PAGE_SIZE
    assert len(commits) == 2
    commit_one_pages = {frame["page_number"]: frame for frame in commits[0]}
    commit_two_pages = {frame["page_number"]: frame for frame in commits[1]}
    salts = struct.unpack(">II", wal_header[16:24])

    row_one_chain = row_chains_base[1]
    assert len(row_one_chain) == 3, row_chains_base

    target_wal = target_database + "-wal"
    if os.path.exists(target_wal + "-shm"):
        os.remove(target_wal + "-shm")

    leaf_page_number = 2
    frame_specs = []
    stitched_frame_indexes = {}

    if mode in ("mixed_chain", "overflow_only", "identical_rewrite", "two_rows"):

        # Stitched commit record 1: the natural commit-1 leaf and row-1 overflow chain images.
        commit_one_ordered = [leaf_page_number] + row_one_chain
        for position, page_number in enumerate(commit_one_ordered):
            commit_size = page_count if position == len(commit_one_ordered) - 1 else 0
            frame_specs.append((page_number, commit_size, commit_one_pages[page_number]["page"]))
        stitched_frame_indexes["commit_one"] = {
            page_number: index for index, (page_number, _size, _page) in enumerate(frame_specs)}

        if mode == "mixed_chain":
            # Stitched commit 2 rewrites only the middle overflow page of row 1 using the natural commit-2 image.
            middle_page = row_one_chain[1]
            frame_specs.append((middle_page, page_count, commit_two_pages[middle_page]["page"]))
            stitched_frame_indexes["commit_two_middle"] = len(frame_specs) - 1

        elif mode == "overflow_only":
            # Stitched commit 2 rewrites only row-1 overflow pages with natural commit-2 images; the leaf is absent.
            commit_two_ordered = list(row_one_chain)
            for position, page_number in enumerate(commit_two_ordered):
                commit_size = page_count if position == len(commit_two_ordered) - 1 else 0
                frame_specs.append((page_number, commit_size, commit_two_pages[page_number]["page"]))
            stitched_frame_indexes["commit_two_chain_frame_indexes"] = list(
                range(len(frame_specs) - len(row_one_chain), len(frame_specs)))

        elif mode == "identical_rewrite":
            # Stitched commit 2 rewrites the same leaf and chain bytes as commit 1 (identical page images).
            for position, page_number in enumerate(commit_one_ordered):
                commit_size = page_count if position == len(commit_one_ordered) - 1 else 0
                frame_specs.append((page_number, commit_size, commit_one_pages[page_number]["page"]))
            stitched_frame_indexes["commit_two_frame_indexes"] = list(
                range(len(frame_specs) - len(commit_one_ordered), len(frame_specs)))

        elif mode == "two_rows":
            # Stitched commit 2 rewrites only row-1 overflow chain pages with natural commit-2 images.  Row 2's
            # chain is never rewritten and stays sourced from the base database.
            commit_two_ordered = list(row_one_chain)
            for position, page_number in enumerate(commit_two_ordered):
                commit_size = page_count if position == len(commit_two_ordered) - 1 else 0
                frame_specs.append((page_number, commit_size, commit_two_pages[page_number]["page"]))
            stitched_frame_indexes["commit_two_chain_frame_indexes"] = list(
                range(len(frame_specs) - len(row_one_chain), len(frame_specs)))
            stitched_frame_indexes["row_two_chain"] = row_chains_base[2]

    else:
        raise ValueError("Unknown fixture mode: %s" % mode)

    _write_wal(target_wal, wal_header, salts, frame_specs)

    return target_database, {
        "mode": mode,
        "page_count": page_count,
        "row_chains_base": row_chains_base,
        "row_one_chain": row_one_chain,
        "leaf_page_number": leaf_page_number,
        "frame_indexes": stitched_frame_indexes,
        "number_of_frames": len(frame_specs),
    }


def create_history(database_file_name, excluded_frames=None):
    database = Database(database_file_name)
    with warnings.catch_warnings():
        warnings.simplefilter("ignore")
        write_ahead_log = WriteAheadLog(database_file_name + "-wal")
        return VersionHistory(database, write_ahead_log, excluded_frames=excluded_frames)


def read_csv_rows(csv_file_name):
    with open(csv_file_name, "r", newline="") as csv_file_handle:
        return list(csv.reader(csv_file_handle))


def test_entry_with_empty_excluded_frames_enables_review_mode_on_repo_fixture():
    database = sqlite_interface.create_database(DB_FIXTURE_FILE_NAME)
    write_ahead_log = sqlite_interface.create_write_ahead_log(WAL_FIXTURE_FILE_NAME)
    version_history = sqlite_interface.create_version_history(database, write_ahead_log, excluded_frames=[])
    assert version_history.review_context is not None
    assert version_history.excluded_frames == frozenset()

    commits = list(sqlite_interface.get_version_history_iterator("testing", version_history))
    assert [commit.evidence_status for commit in commits] == [EVIDENCE_STATUS.SNAPSHOT, EVIDENCE_STATUS.DELTA]
    cells = sqlite_interface.select_all_from_table("testing", version_history.versions[1])
    assert len(cells) == 7


def test_mixed_commit_overflow_chain_select_uses_each_visible_page(tmp_path):
    database_file_name, info = build_overflow_chain_fixture(str(tmp_path), mode="mixed_chain")
    version_history = create_history(database_file_name, excluded_frames=frozenset())

    # History creation (review gap analysis parses every relied upon page) must not raise on the mixed chain.
    assert version_history.review_context.table_gaps["chain_table"] == frozenset()

    version_two = version_history.versions[2]
    cells = sqlite_interface.select_all_from_table("chain_table", version_two)
    assert len(cells) == 1
    cell = cells[0]

    # The chain at version 2 spans source versions 1 (first chain page), 2 (middle page) and 1 (last page).
    light_rows, _pages = scan_table_leaf_rows(version_two, info["leaf_page_number"])
    light_row = next(row for row in light_rows if row.row_id == 1)
    assert light_row.overflow_chain == tuple(info["row_one_chain"])
    assert light_row.overflow_source_versions == (1, 2, 1)

    # Independently assemble the complete payload from the pages visible at version 2 using the overflow split
    # rules and compare the digest with the fully parsed cell record.
    def assemble_complete_payload():
        leaf_page = version_two.get_page_data(light_row.leaf_page_number)
        payload_size, payload_varint_length = _varint(leaf_page, light_row.cell_offset)
        _row_id, row_id_varint_length = _varint(leaf_page,
                                                light_row.cell_offset + payload_varint_length)
        payload_offset = (light_row.cell_offset + payload_varint_length + row_id_varint_length)
        assembled = bytearray(
            leaf_page[payload_offset:payload_offset + light_row.bytes_on_first_page])

        remaining = light_row.overflow_byte_size
        for chain_page_number in light_row.overflow_chain:
            overflow_page = version_two.get_page_data(chain_page_number)
            content_length = remaining if remaining <= PAGE_SIZE - OVERFLOW_HEADER_LENGTH \
                else PAGE_SIZE - OVERFLOW_HEADER_LENGTH
            content_start = OVERFLOW_HEADER_LENGTH
            assembled.extend(overflow_page[content_start:content_start + content_length])
            remaining -= content_length
        return bytes(assembled[:light_row.payload_byte_size])

    assert cell.payload.md5_hex_digest == get_md5_hash(assemble_complete_payload())
    assert len(cell.payload.record_columns[1].value) == BLOB_LENGTH


def test_mixed_chain_using_excluded_frame_is_a_gap_and_raises(tmp_path):
    database_file_name, info = build_overflow_chain_fixture(str(tmp_path), mode="mixed_chain")
    excluded_frame_index = info["frame_indexes"]["commit_two_middle"]
    assert excluded_frame_index == 4  # stitched frames: 0..3 commit one, frame 4 the middle overflow rewrite

    version_history = create_history(database_file_name, excluded_frames={excluded_frame_index})
    assert version_history.review_context.table_gaps["chain_table"] == frozenset({2})

    with pytest.raises(UnverifiedTableError):
        sqlite_interface.select_all_from_table("chain_table", version_history.versions[2])

    # Versions 0 and 1 do not rely on the excluded frame and remain fully selectable.
    assert len(sqlite_interface.select_all_from_table("chain_table", version_history.versions[0])) == 1
    assert len(sqlite_interface.select_all_from_table("chain_table", version_history.versions[1])) == 1

    commits = list(sqlite_interface.get_version_history_iterator("chain_table", version_history))
    assert [(commit.version_number, commit.evidence_status) for commit in commits] == [
        (0, EVIDENCE_STATUS.SNAPSHOT), (1, EVIDENCE_STATUS.DELTA), (2, EVIDENCE_STATUS.GAP)]
    assert not commits[2].added_cells and not commits[2].updated_cells and not commits[2].deleted_cells


def test_overflow_only_rewrite_is_one_updated_row_without_delete_or_add(tmp_path):
    database_file_name, info = build_overflow_chain_fixture(str(tmp_path), mode="overflow_only")
    version_history = create_history(database_file_name, excluded_frames=set())

    commits = list(sqlite_interface.get_version_history_iterator("chain_table", version_history))
    assert [commit.evidence_status for commit in commits] == [
        EVIDENCE_STATUS.SNAPSHOT, EVIDENCE_STATUS.DELTA, EVIDENCE_STATUS.DELTA]

    version_one_update = commits[1]
    version_two_delta = commits[2]

    # Version 1 is a genuine full-chain rewrite and reports one updated row.
    assert len(version_one_update.updated_cells) == 1
    assert not version_one_update.added_cells and not version_one_update.deleted_cells

    # Version 2 rewrites only overflow pages: the leaf cell md5 is unchanged but the complete payload changed.
    assert len(version_two_delta.updated_cells) == 1
    assert not version_two_delta.added_cells
    assert not version_two_delta.deleted_cells
    updated_cell = next(iter(version_two_delta.updated_cells.values()))
    assert updated_cell.row_id == 1
    assert updated_cell.md5_hex_digest == next(iter(version_one_update.updated_cells.values())).md5_hex_digest
    assert updated_cell.payload.md5_hex_digest != \
        next(iter(version_one_update.updated_cells.values())).payload.md5_hex_digest
    assert len(updated_cell.payload.record_columns[1].value) == BLOB_LENGTH


def test_identical_byte_rewrite_is_not_an_update(tmp_path):
    database_file_name, info = build_overflow_chain_fixture(str(tmp_path), mode="identical_rewrite")
    version_history = create_history(database_file_name, excluded_frames=set())

    commits = list(sqlite_interface.get_version_history_iterator("chain_table", version_history))
    assert [commit.evidence_status for commit in commits] == [
        EVIDENCE_STATUS.SNAPSHOT, EVIDENCE_STATUS.DELTA, EVIDENCE_STATUS.DELTA]

    # Version 1 changed the payload; version 2 rewrote the same bytes so the adjacent comparison is empty.
    assert len(commits[1].updated_cells) == 1
    assert not commits[2].added_cells and not commits[2].updated_cells and not commits[2].deleted_cells


def test_csv_updated_rows_match_iterator_and_coverage_keeps_versions(tmp_path):
    database_file_name, _info = build_overflow_chain_fixture(str(tmp_path), mode="overflow_only")
    version_history = create_history(database_file_name, excluded_frames=[])

    commits = list(sqlite_interface.get_version_history_iterator("chain_table", version_history))
    iterator_updated = {commit.version_number: dict(commit.updated_cells) for commit in commits}

    export_directory = str(tmp_path / "export")
    os.makedirs(export_directory, exist_ok=True)
    sqlite_interface.export_table_or_index_version_history_to_csv(
        "overflow-review", export_directory, version_history, "chain_table")

    data_csv = os.path.join(export_directory, "overflow-review-chain_table.csv")
    rows = read_csv_rows(data_csv)
    header = rows[0]
    operation_column = header.index("Operation")
    version_column = header.index("Version")
    row_id_column = header.index("Row ID")

    updated_rows = [row for row in rows[1:] if row[operation_column] == "Updated"]
    # Two delta versions each update the same single row; version 2 is the overflow-only rewrite.
    version_two_updated_rows = [row for row in updated_rows if row[version_column] == "2"]
    assert len(version_two_updated_rows) == 1
    assert version_two_updated_rows[0][row_id_column] == "1"
    assert not [row for row in rows[1:]
                if row[version_column] == "2" and row[operation_column] in ("Added", "Deleted")]

    # The CSV Updated row carries the new complete row values from the iterator's updated cell.
    updated_cell = next(iter(iterator_updated[2].values()))
    blob_value = updated_cell.payload.record_columns[1].value
    assert str(blob_value) in version_two_updated_rows[0]

    coverage_csv = os.path.join(export_directory, "overflow-review-chain_table.coverage.csv")
    coverage_rows = read_csv_rows(coverage_csv)
    assert coverage_rows[0] == ["version_number", "evidence_status"]
    assert coverage_rows[1:] == [["0", "snapshot"], ["1", "delta"], ["2", "delta"]]
    assert coverage_rows[1:] == [[str(commit.version_number), commit.evidence_status] for commit in commits]


def test_interleaved_histories_and_backward_queries_are_history_deterministic(tmp_path):
    database_file_name, info = build_overflow_chain_fixture(str(tmp_path), mode="mixed_chain")
    excluded_frame_index = info["frame_indexes"]["commit_two_middle"]

    history_verified = create_history(database_file_name, excluded_frames=frozenset())
    history_review = create_history(database_file_name, excluded_frames={excluded_frame_index})

    def payload_digest(history, version_number):
        cells = sqlite_interface.select_all_from_table("chain_table", history.versions[version_number])
        return cells[0].payload.md5_hex_digest

    # Query the verified history backwards and interleaved with the gapped history.
    verified_v2 = payload_digest(history_verified, 2)
    with pytest.raises(UnverifiedTableError):
        payload_digest(history_review, 2)

    verified_v1 = payload_digest(history_verified, 1)
    review_v1 = payload_digest(history_review, 1)
    assert review_v1 == verified_v1  # version 1 does not use the excluded frame

    verified_v0 = payload_digest(history_verified, 0)
    review_v0 = payload_digest(history_review, 0)
    assert review_v0 == verified_v0

    # Re-querying old versions after newer ones and iterating both histories interleaved is stable.
    assert payload_digest(history_verified, 0) == verified_v0
    assert payload_digest(history_verified, 2) == verified_v2
    assert payload_digest(history_verified, 1) == verified_v1

    verified_commits_a = [(c.version_number, c.evidence_status,
                           sorted(c.added_cells), sorted(c.updated_cells), sorted(c.deleted_cells))
                          for c in sqlite_interface.get_version_history_iterator(
                              "chain_table", history_verified)]
    review_commits = list(sqlite_interface.get_version_history_iterator("chain_table", history_review))
    assert [c.evidence_status for c in review_commits] == ["snapshot", "delta", "gap"]
    verified_commits_b = [(c.version_number, c.evidence_status,
                           sorted(c.added_cells), sorted(c.updated_cells), sorted(c.deleted_cells))
                          for c in sqlite_interface.get_version_history_iterator(
                              "chain_table", history_verified)]
    assert verified_commits_a == verified_commits_b


def test_unchanged_other_row_overflow_payloads_not_reread(tmp_path, monkeypatch):
    database_file_name, info = build_overflow_chain_fixture(
        str(tmp_path), mode="two_rows", number_of_rows=2)
    history = create_history(database_file_name, excluded_frames=set())

    row_one_chain = set(info["row_one_chain"])
    row_two_chain = set(info["frame_indexes"]["row_two_chain"])
    assert row_one_chain.isdisjoint(row_two_chain)

    # Count accesses to OverflowPage.content (the overflow payload slice) during iterator comparison.
    original_content_property = OverflowPage.content
    content_read_pages = []

    def counting_content(self):
        content_read_pages.append(self.number)
        return original_content_property.fget(self)

    monkeypatch.setattr(OverflowPage, "content", property(counting_content))

    parser = sqlite_interface.get_version_history_iterator("chain_table", history)
    iterator = iter(parser)

    snapshot_commit = next(iterator)
    assert snapshot_commit.evidence_status == EVIDENCE_STATUS.SNAPSHOT
    assert len(snapshot_commit.added_cells) == 2

    delta_one = next(iterator)
    assert delta_one.evidence_status == EVIDENCE_STATUS.DELTA
    assert len(delta_one.updated_cells) == 1

    # The adjacent comparison between version 1 and version 2 only materializes the changed row 1 chain.
    content_read_pages.clear()
    delta_two = next(iterator)
    assert delta_two.evidence_status == EVIDENCE_STATUS.DELTA
    assert len(delta_two.updated_cells) == 1
    updated_cell = next(iter(delta_two.updated_cells.values()))
    assert updated_cell.row_id == 1

    read_pages = set(content_read_pages)
    assert read_pages.issubset(row_one_chain), content_read_pages
    assert read_pages.isdisjoint(row_two_chain), content_read_pages
    assert sorted(content_read_pages) == sorted(row_one_chain)

    # The iterator's persistent comparison state keeps lightweight manifests only, not full cells.
    review_iterator = iterator
    for light_row in review_iterator._previous_rows_by_row_id.values():
        assert hasattr(light_row, "descriptor")
        assert not hasattr(light_row, "payload")


def test_review_mode_disabled_keeps_standard_behavior(tmp_path):
    # Without excluded frames the standard iterator path is used and is unchanged; it must still parse the
    # cross-commit overflow chain (the page parser no longer rejects mixed-source chains) and report the full
    # chain rewrite at version 1.  The overflow-only leaf-identical case remains the review payload alignment
    # behavior and is intentionally not changed on the standard path.
    database_file_name, _info = build_overflow_chain_fixture(str(tmp_path), mode="mixed_chain")
    database = Database(database_file_name)
    write_ahead_log = WriteAheadLog(database_file_name + "-wal")
    history = VersionHistory(database, write_ahead_log)
    assert history.review_context is None

    commits = list(sqlite_interface.get_version_history_iterator("chain_table", history))
    assert all(commit.evidence_status is None for commit in commits)
    assert len(commits[0].added_cells) == 1
    assert len(commits[1].updated_cells) == 1
    # The standard cell-md5 comparison sees the unchanged leaf cell at version 2 and records no update there.
    assert not commits[2].updated_cells
    assert not commits[2].added_cells
    assert not commits[2].deleted_cells
