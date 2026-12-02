import csv
import hashlib
import os
import shutil
import sqlite3
import struct
import warnings

import pytest

import sqlite_dissect.interface as sqlite_interface
from sqlite_dissect.constants import BASE_VERSION_NUMBER
from sqlite_dissect.constants import EVIDENCE_STATUS
from sqlite_dissect.constants import WAL_FRAME_HEADER_LENGTH
from sqlite_dissect.constants import WAL_HEADER_LENGTH
from sqlite_dissect.exception import UnverifiedTableError
from sqlite_dissect.file.database.database import Database
from sqlite_dissect.file.database.utilities import get_pages_from_b_tree_page
from sqlite_dissect.file.wal.wal import WriteAheadLog
from sqlite_dissect.tests.constants import DB_FILES
from sqlite_dissect.version_history import VersionHistory

"""

review_mode_test.py

This script holds the tests for the review mode of the version history (created with excluded write ahead log
frames) through the sqlite_dissect interface.

The main database and write ahead log fixtures used are the version_history_test.sqlite and
version_history_test.sqlite-wal files held in the test files directory.  The write ahead log holds two frames:
frame index 0 holds page 3 (the root page of the sqlite_sequence table) and frame index 1 holds page 4 (the root
page of the testing table) and is the commit frame of the single commit record.  Therefore the version history
holds version 0 (the main database) and version 1 (the single committed commit record).

Additional fixtures are derived from the repository fixtures (by appending frames to a copy of the write ahead
log) or generated with sqlite3 in temporary directories for the use cases the repository fixtures do not cover
(uncommitted versions and overflow pages).

"""

DB_FIXTURE_FILE_NAME = os.path.join(DB_FILES, "version_history_test.sqlite")
WAL_FIXTURE_FILE_NAME = DB_FIXTURE_FILE_NAME + "-wal"

# Frame index 0 of the fixture write ahead log holds page 3 (sqlite_sequence) and frame index 1 holds page 4
# (testing) and is the commit frame
SQLITE_SEQUENCE_FRAME_INDEX = 0
TESTING_FRAME_INDEX = 1

SQLITE_SEQUENCE_TABLE_NAME = "sqlite_sequence"
TESTING_TABLE_NAME = "testing"


class LenientWriteAheadLog(WriteAheadLog):

    """

    The WriteAheadLog class raises a NotImplementedError as the last statement of its constructor when valid
    frames exist beyond the last commit frame (an uncommitted trailing commit record).  This subclass ignores
    that error so the uncommitted trailing commit record use case can be tested through the version history.

    """

    def __init__(self, *args, **kwargs):
        try:
            super(LenientWriteAheadLog, self).__init__(*args, **kwargs)
        except NotImplementedError:
            pass


def create_fixture_version_history(excluded_frames=None):
    database = sqlite_interface.create_database(DB_FIXTURE_FILE_NAME)
    write_ahead_log = sqlite_interface.create_write_ahead_log(WAL_FIXTURE_FILE_NAME)
    return sqlite_interface.create_version_history(database, write_ahead_log, excluded_frames=excluded_frames)


def create_three_version_fixture(directory):

    """

    Copies the repository fixtures into the given directory and appends a copy of the first frame (page 3 of the
    sqlite_sequence table) marked as a commit frame to the write ahead log copy.  This results in a version
    history with versions 0, 1, and 2 where version 2 is committed and rewrites page 3.

    """

    database_file_name = os.path.join(directory, "three_version_test.sqlite")
    shutil.copy(DB_FIXTURE_FILE_NAME, database_file_name)

    with open(WAL_FIXTURE_FILE_NAME, "rb") as wal_file:
        wal_data = wal_file.read()

    page_size = struct.unpack(">I", wal_data[8:12])[0]
    frame_size = WAL_FRAME_HEADER_LENGTH + page_size

    # Copy the first frame and mark it as a commit frame by setting the page size after commit field
    appended_frame = bytearray(wal_data[WAL_HEADER_LENGTH:WAL_HEADER_LENGTH + frame_size])
    appended_frame[4:8] = struct.pack(">I", 4)

    with open(database_file_name + "-wal", "wb") as wal_file:
        wal_file.write(wal_data + bytes(appended_frame))

    return database_file_name


def create_overflow_fixture(directory):

    """

    Generates a database and write ahead log with sqlite3 where the main database holds a table with one small
    row, the first committed version rewrites the row with a large value requiring overflow pages, and the second
    committed version rewrites the row with a small value again.  The main database file is checkpointed after
    the table creation so the table exists in the main database.

    """

    database_file_name = os.path.join(directory, "overflow_test_source.sqlite")

    connection = sqlite3.connect(database_file_name)
    connection.execute("PRAGMA page_size=512")
    connection.execute("PRAGMA journal_mode=WAL")
    connection.execute("PRAGMA wal_autocheckpoint=0")
    connection.execute("CREATE TABLE overflow_table(id INTEGER PRIMARY KEY, data TEXT)")
    connection.execute("INSERT INTO overflow_table VALUES (1, 'small-one')")
    connection.commit()
    connection.execute("PRAGMA wal_checkpoint(TRUNCATE)")
    connection.execute("UPDATE overflow_table SET data=? WHERE id=1", ("overflow-" * 300,))
    connection.commit()
    connection.execute("UPDATE overflow_table SET data='small-two' WHERE id=1")
    connection.commit()

    # Copy the files while the connection is open so the write ahead log is not checkpointed away on close
    fixture_database_file_name = os.path.join(directory, "overflow_test.sqlite")
    shutil.copy(database_file_name, fixture_database_file_name)
    shutil.copy(database_file_name + "-wal", fixture_database_file_name + "-wal")
    connection.close()

    return fixture_database_file_name


def create_uncommitted_fixture(directory):

    """

    Generates a database and write ahead log with sqlite3 where the last frames of the write ahead log do not
    hold a commit frame resulting in a trailing uncommitted version.  The table exists in the main database and
    no freelist pages are used (the uncommitted commit record parsing does not handle them).

    """

    database_file_name = os.path.join(directory, "uncommitted_test_source.sqlite")

    connection = sqlite3.connect(database_file_name)
    connection.execute("PRAGMA page_size=512")
    connection.execute("PRAGMA journal_mode=WAL")
    connection.execute("PRAGMA wal_autocheckpoint=0")
    connection.execute("CREATE TABLE uncommitted_table(id INTEGER PRIMARY KEY, data TEXT)")
    connection.execute("INSERT INTO uncommitted_table VALUES (1, 'one')")
    connection.commit()
    connection.execute("PRAGMA wal_checkpoint(TRUNCATE)")
    connection.execute("INSERT INTO uncommitted_table VALUES (2, 'two')")
    connection.commit()

    fixture_database_file_name = os.path.join(directory, "uncommitted_test.sqlite")
    shutil.copy(database_file_name, fixture_database_file_name)
    shutil.copy(database_file_name + "-wal", fixture_database_file_name + "-wal")
    connection.close()

    # Append a copy of the last frame without the commit flag (no page size after commit) to the write ahead log
    with open(fixture_database_file_name + "-wal", "rb") as wal_file:
        wal_data = wal_file.read()

    page_size = struct.unpack(">I", wal_data[8:12])[0]
    frame_size = WAL_FRAME_HEADER_LENGTH + page_size
    appended_frame = bytearray(wal_data[len(wal_data) - frame_size:])
    appended_frame[4:8] = b"\x00\x00\x00\x00"

    with open(fixture_database_file_name + "-wal", "wb") as wal_file:
        wal_file.write(wal_data + bytes(appended_frame))

    return fixture_database_file_name


def create_version_history_from_file(database_file_name, excluded_frames=None, lenient=False):
    database = Database(database_file_name)
    write_ahead_log_class = LenientWriteAheadLog if lenient else WriteAheadLog
    with warnings.catch_warnings():
        warnings.simplefilter("ignore")
        write_ahead_log = write_ahead_log_class(database_file_name + "-wal")
        return VersionHistory(database, write_ahead_log, excluded_frames=excluded_frames)


def get_file_md5_hex_digest(file_name):
    with open(file_name, "rb") as file_handle:
        return hashlib.md5(file_handle.read()).hexdigest()


def commit_summary(commit):
    return (commit.version_number, commit.evidence_status, sorted(commit.added_cells.keys()),
            sorted(commit.updated_cells.keys()), sorted(commit.deleted_cells.keys()))


"""

Validation of the excluded frames.

"""


def test_excluded_frames_none_disables_review_mode():
    version_history = create_fixture_version_history()
    assert version_history.excluded_frames is None
    assert version_history.review_context is None
    for version in version_history.versions.values():
        assert getattr(version, "review_context", None) is None


def test_excluded_frames_empty_set_enables_review_mode():
    version_history = create_fixture_version_history(excluded_frames=set())
    assert version_history.excluded_frames == frozenset()
    assert version_history.review_context is not None
    # No frames are excluded so no table has a gap
    assert all(not gap_version_numbers
               for gap_version_numbers in version_history.review_context.table_gaps.values())


def test_excluded_frames_valid_collections():
    for excluded_frames in [{0}, {0, 1}, [0], (0, 1), frozenset([1]), {0, 1, 0, 1}]:
        version_history = create_fixture_version_history(excluded_frames=excluded_frames)
        assert isinstance(version_history.excluded_frames, frozenset)
        assert version_history.excluded_frames == frozenset(excluded_frames)


def test_excluded_frames_boolean_values_raise_value_error():
    for excluded_frames in [True, {True}, {False}, [True, 0]]:
        with pytest.raises(ValueError):
            create_fixture_version_history(excluded_frames=excluded_frames)


def test_excluded_frames_non_integer_values_raise_value_error():
    for excluded_frames in ["0", {"0"}, {1.5}, {None}, ["0", 0]]:
        with pytest.raises(ValueError):
            create_fixture_version_history(excluded_frames=excluded_frames)


def test_excluded_frames_out_of_range_values_raise_value_error():
    # The fixture write ahead log holds two frames (indices 0 and 1)
    for excluded_frames in [{-1}, {2}, {0, 100}]:
        with pytest.raises(ValueError):
            create_fixture_version_history(excluded_frames=excluded_frames)


def test_excluded_frames_without_write_ahead_log():
    database = sqlite_interface.create_database(DB_FIXTURE_FILE_NAME)

    # Any frame index is out of range without a write ahead log
    with pytest.raises(ValueError):
        sqlite_interface.create_version_history(database, None, excluded_frames={0})

    # An empty collection is valid and enables review mode over the base version only
    version_history = sqlite_interface.create_version_history(database, None, excluded_frames=set())
    assert version_history.review_context is not None
    assert version_history.review_context.in_scope_version_numbers == (BASE_VERSION_NUMBER,)


def test_excluded_frames_fixed_at_creation():
    excluded_frames = {SQLITE_SEQUENCE_FRAME_INDEX}
    version_history = create_fixture_version_history(excluded_frames=excluded_frames)

    # Mutating the collection afterwards does not change the review
    excluded_frames.add(TESTING_FRAME_INDEX)
    assert version_history.excluded_frames == frozenset({SQLITE_SEQUENCE_FRAME_INDEX})
    assert version_history.review_context.excluded_frames == frozenset({SQLITE_SEQUENCE_FRAME_INDEX})
    with pytest.raises(AttributeError):
        version_history.excluded_frames.add(TESTING_FRAME_INDEX)


"""

Review mode does not modify the source files or the version numbers.

"""


def test_review_does_not_modify_source_files_or_version_numbers(tmp_path):
    database_file_name = create_three_version_fixture(str(tmp_path))
    wal_file_name = database_file_name + "-wal"

    database_md5 = get_file_md5_hex_digest(database_file_name)
    wal_md5 = get_file_md5_hex_digest(wal_file_name)

    review_version_history = create_version_history_from_file(database_file_name, excluded_frames={0})
    standard_version_history = create_version_history_from_file(database_file_name)

    # The version numbers are the same as the standard version history
    assert sorted(review_version_history.versions.keys()) == sorted(standard_version_history.versions.keys())
    assert review_version_history.number_of_versions == standard_version_history.number_of_versions
    for version_number, version in review_version_history.versions.items():
        assert version.version_number == version_number
        assert getattr(version, "committed", None) == \
               getattr(standard_version_history.versions[version_number], "committed", None)

    # Exercise the review mode interface
    for version in review_version_history.versions.values():
        if version.version_number != 1:
            sqlite_interface.select_all_from_table(TESTING_TABLE_NAME, version)
    for _ in sqlite_interface.get_version_history_iterator(SQLITE_SEQUENCE_TABLE_NAME, review_version_history):
        pass
    sqlite_interface.export_table_or_index_version_history_to_csv("export", str(tmp_path),
                                                                  review_version_history, TESTING_TABLE_NAME)

    assert get_file_md5_hex_digest(database_file_name) == database_md5
    assert get_file_md5_hex_digest(wal_file_name) == wal_md5


"""

Gap detection.  A table has a gap in a version when any of the pages it relies on in that version originated
from an excluded frame.  Gaps are per table and do not affect other tables.

"""


def test_gaps_are_per_table():
    # Frame 0 holds the sqlite_sequence root page and frame 1 holds the testing root page
    version_history = create_fixture_version_history(excluded_frames={SQLITE_SEQUENCE_FRAME_INDEX})
    assert version_history.review_context.table_gaps[SQLITE_SEQUENCE_TABLE_NAME] == frozenset({1})
    assert version_history.review_context.table_gaps[TESTING_TABLE_NAME] == frozenset()

    version_history = create_fixture_version_history(excluded_frames={TESTING_FRAME_INDEX})
    assert version_history.review_context.table_gaps[SQLITE_SEQUENCE_TABLE_NAME] == frozenset()
    assert version_history.review_context.table_gaps[TESTING_TABLE_NAME] == frozenset({1})

    version_history = create_fixture_version_history(
        excluded_frames={SQLITE_SEQUENCE_FRAME_INDEX, TESTING_FRAME_INDEX})
    assert version_history.review_context.table_gaps[SQLITE_SEQUENCE_TABLE_NAME] == frozenset({1})
    assert version_history.review_context.table_gaps[TESTING_TABLE_NAME] == frozenset({1})


def test_gaps_persist_until_pages_are_rewritten(tmp_path):
    database_file_name = create_three_version_fixture(str(tmp_path))

    # Page 3 (sqlite_sequence) is written by frame 0 in version 1 and rewritten by the appended frame in
    # version 2 so the gap only applies to version 1
    version_history = create_version_history_from_file(database_file_name, excluded_frames={0})
    assert version_history.review_context.table_gaps[SQLITE_SEQUENCE_TABLE_NAME] == frozenset({1})
    assert version_history.review_context.table_gaps[TESTING_TABLE_NAME] == frozenset()

    # Page 4 (testing) is written by frame 1 in version 1 and never rewritten so the gap persists
    version_history = create_version_history_from_file(database_file_name, excluded_frames={1})
    assert version_history.review_context.table_gaps[TESTING_TABLE_NAME] == frozenset({1, 2})
    assert version_history.review_context.table_gaps[SQLITE_SEQUENCE_TABLE_NAME] == frozenset()


def test_gaps_from_overflow_pages(tmp_path):
    database_file_name = create_overflow_fixture(str(tmp_path))

    # Find the frame index of one of the overflow pages the table relies on in version 1
    version_history = create_version_history_from_file(database_file_name, excluded_frames=set())
    review_context = version_history.review_context
    root_page_number = review_context.in_scope_tables["overflow_table"]
    version_one = version_history.versions[1]
    pages = get_pages_from_b_tree_page(version_one.get_b_tree_root_page(root_page_number))
    overflow_pages = [page for page in pages if page.page_type == "OVERFLOW"]
    assert overflow_pages
    overflow_frame_index = version_one.frames[overflow_pages[0].number].frame_index

    # Excluding the frame of an overflow page causes a gap for the whole table in that version only
    version_history = create_version_history_from_file(database_file_name,
                                                       excluded_frames={overflow_frame_index})
    review_context = version_history.review_context
    assert review_context.table_gaps["overflow_table"] == frozenset({1})

    with pytest.raises(UnverifiedTableError):
        sqlite_interface.select_all_from_table("overflow_table", version_history.versions[1])

    # The other versions do not rely on the excluded frame and are fully selectable
    assert len(sqlite_interface.select_all_from_table("overflow_table", version_history.versions[0])) == 1
    assert len(sqlite_interface.select_all_from_table("overflow_table", version_history.versions[2])) == 1


"""

select_all_from_table in review mode.

"""


def test_select_all_from_table_with_gap_raises_unverified_table_error():
    version_history = create_fixture_version_history(excluded_frames={SQLITE_SEQUENCE_FRAME_INDEX})

    with pytest.raises(UnverifiedTableError):
        sqlite_interface.select_all_from_table(SQLITE_SEQUENCE_TABLE_NAME, version_history.versions[1])

    # The other table does not rely on the excluded frame and is not affected
    cells = sqlite_interface.select_all_from_table(TESTING_TABLE_NAME, version_history.versions[1])
    assert len(cells) == 7


def test_select_all_from_table_returns_full_table_when_usable():
    review_version_history = create_fixture_version_history(excluded_frames={SQLITE_SEQUENCE_FRAME_INDEX})
    standard_version_history = create_fixture_version_history()

    for version_number in review_version_history.versions:
        review_cells = sqlite_interface.select_all_from_table(TESTING_TABLE_NAME,
                                                              review_version_history.versions[version_number])
        standard_cells = sqlite_interface.select_all_from_table(TESTING_TABLE_NAME,
                                                                standard_version_history.versions[version_number])
        assert [cell.md5_hex_digest for cell in review_cells] == [cell.md5_hex_digest for cell in standard_cells]

    # The base version never relies on frames and is always selectable
    cells = sqlite_interface.select_all_from_table(SQLITE_SEQUENCE_TABLE_NAME,
                                                   review_version_history.versions[BASE_VERSION_NUMBER])
    assert len(cells) == 1


def test_select_all_from_table_out_of_scope_table_raises_value_error():
    version_history = create_fixture_version_history(excluded_frames=set())
    with pytest.raises(ValueError):
        sqlite_interface.select_all_from_table("nonexistent_table", version_history.versions[0])


def test_select_all_from_table_uncommitted_version_raises_value_error(tmp_path):
    database_file_name = create_uncommitted_fixture(str(tmp_path))
    version_history = create_version_history_from_file(database_file_name, excluded_frames=set(), lenient=True)

    # The last version was not committed and is out of the review scope
    last_version_number = max(version_history.versions.keys())
    assert version_history.versions[last_version_number].committed is False
    with pytest.raises(ValueError):
        sqlite_interface.select_all_from_table("uncommitted_table", version_history.versions[last_version_number])

    # The committed versions are selectable
    assert len(sqlite_interface.select_all_from_table("uncommitted_table", version_history.versions[0])) == 1
    assert len(sqlite_interface.select_all_from_table("uncommitted_table", version_history.versions[1])) == 2


"""

get_version_history_iterator in review mode.

"""


def test_iterator_snapshot_delta_and_gap(tmp_path):
    database_file_name = create_three_version_fixture(str(tmp_path))
    version_history = create_version_history_from_file(database_file_name, excluded_frames={0})

    # The sqlite_sequence table relies on the excluded frame in version 1 and is rewritten in version 2
    commits = list(sqlite_interface.get_version_history_iterator(SQLITE_SEQUENCE_TABLE_NAME, version_history))
    assert [commit.evidence_status for commit in commits] == [EVIDENCE_STATUS.SNAPSHOT, EVIDENCE_STATUS.GAP,
                                                              EVIDENCE_STATUS.SNAPSHOT]

    # The first usable version and the first usable version after the gap are snapshots holding the full table
    sqlite_sequence_cells = sqlite_interface.select_all_from_table(SQLITE_SEQUENCE_TABLE_NAME,
                                                                   version_history.versions[0])
    assert sorted(commits[0].added_cells.keys()) == sorted([cell.md5_hex_digest
                                                            for cell in sqlite_sequence_cells])
    assert len(commits[2].added_cells) == len(commits[0].added_cells)

    # The gap commit holds no rows
    assert not commits[1].added_cells
    assert not commits[1].updated_cells
    assert not commits[1].deleted_cells
    assert not commits[1].carved_cells

    # The testing table is not affected by the excluded frame and produces deltas after the snapshot
    commits = list(sqlite_interface.get_version_history_iterator(TESTING_TABLE_NAME, version_history))
    assert [commit.evidence_status for commit in commits] == [EVIDENCE_STATUS.SNAPSHOT, EVIDENCE_STATUS.DELTA,
                                                              EVIDENCE_STATUS.DELTA]
    assert len(commits[0].added_cells) == 6

    # A commit is produced even when no changes were found between the adjacent usable versions
    assert not commits[2].added_cells
    assert not commits[2].updated_cells
    assert not commits[2].deleted_cells


def test_iterator_delta_matches_standard_iterator():
    review_version_history = create_fixture_version_history(excluded_frames={SQLITE_SEQUENCE_FRAME_INDEX})
    standard_version_history = create_fixture_version_history()

    review_commits = list(sqlite_interface.get_version_history_iterator(TESTING_TABLE_NAME,
                                                                        review_version_history))
    standard_commits = list(sqlite_interface.get_version_history_iterator(TESTING_TABLE_NAME,
                                                                          standard_version_history))

    # The standard iterator produces no evidence status
    assert all(commit.evidence_status is None for commit in standard_commits)

    # The review snapshot matches the first standard commit and the review delta the second
    assert sorted(review_commits[0].added_cells.keys()) == sorted(standard_commits[0].added_cells.keys())
    assert sorted(review_commits[1].added_cells.keys()) == sorted(standard_commits[1].added_cells.keys())
    assert sorted(review_commits[1].updated_cells.keys()) == sorted(standard_commits[1].updated_cells.keys())
    assert sorted(review_commits[1].deleted_cells.keys()) == sorted(standard_commits[1].deleted_cells.keys())


def test_iterator_reiteration_and_interleaving(tmp_path):
    database_file_name = create_three_version_fixture(str(tmp_path))
    version_history = create_version_history_from_file(database_file_name, excluded_frames={0})

    parser = sqlite_interface.get_version_history_iterator(SQLITE_SEQUENCE_TABLE_NAME, version_history)
    first_pass = [commit_summary(commit) for commit in parser]
    second_pass = [commit_summary(commit) for commit in parser]
    assert first_pass == second_pass

    # Interleaved iteration over two iterators of the same parser produces the same results
    first_iterator = iter(parser)
    second_iterator = iter(parser)
    interleaved_first = []
    interleaved_second = []
    while True:
        try:
            interleaved_first.append(commit_summary(next(first_iterator)))
            interleaved_second.append(commit_summary(next(second_iterator)))
        except StopIteration:
            break
    assert interleaved_first == first_pass
    assert interleaved_second == first_pass


def test_iterator_signature_and_carve_freelist_pages_raise_value_error():
    version_history = create_fixture_version_history(excluded_frames=set())

    with pytest.raises(ValueError):
        sqlite_interface.get_version_history_iterator(TESTING_TABLE_NAME, version_history,
                                                      signature=object())
    with pytest.raises(ValueError):
        sqlite_interface.get_version_history_iterator(TESTING_TABLE_NAME, version_history,
                                                      carve_freelist_pages=True)

    # Signatures and carving freelist pages are still allowed outside of review mode
    standard_version_history = create_fixture_version_history()
    signature = sqlite_interface.create_table_signature(TESTING_TABLE_NAME,
                                                        standard_version_history.versions[BASE_VERSION_NUMBER],
                                                        standard_version_history)
    parser = sqlite_interface.get_version_history_iterator(TESTING_TABLE_NAME, standard_version_history,
                                                           signature=signature, carve_freelist_pages=True)
    assert parser is not None


def test_iterator_out_of_scope_table_raises_value_error():
    version_history = create_fixture_version_history(excluded_frames=set())
    with pytest.raises(ValueError):
        sqlite_interface.get_version_history_iterator("nonexistent_table", version_history)


def test_iterator_skips_uncommitted_versions(tmp_path):
    database_file_name = create_uncommitted_fixture(str(tmp_path))
    version_history = create_version_history_from_file(database_file_name, excluded_frames=set(), lenient=True)

    commits = list(sqlite_interface.get_version_history_iterator("uncommitted_table", version_history))
    assert [commit.version_number for commit in commits] == [0, 1]
    assert [commit.evidence_status for commit in commits] == [EVIDENCE_STATUS.SNAPSHOT, EVIDENCE_STATUS.DELTA]


"""

export_table_or_index_version_history_to_csv in review mode.

"""


def read_csv_file(csv_file_name):
    with open(csv_file_name, "r", newline="") as csv_file_handle:
        return list(csv.reader(csv_file_handle))


def test_export_writes_snapshot_operation_and_coverage_csv(tmp_path):
    version_history = create_fixture_version_history(excluded_frames={SQLITE_SEQUENCE_FRAME_INDEX})

    sqlite_interface.export_table_or_index_version_history_to_csv("export", str(tmp_path), version_history,
                                                                  SQLITE_SEQUENCE_TABLE_NAME)

    # The data csv file uses the standard file name and holds the snapshot rows with a Snapshot operation
    data_csv_file_name = os.path.join(str(tmp_path), "export-" + SQLITE_SEQUENCE_TABLE_NAME + ".csv")
    data_rows = read_csv_file(data_csv_file_name)
    header = data_rows[0]
    operation_column = header.index("Operation")
    version_column = header.index("Version")
    assert len(data_rows) == 2  # One snapshot row for version 0 and no rows for the gap in version 1
    assert data_rows[1][operation_column] == "Snapshot"
    assert data_rows[1][version_column] == "0"

    # The coverage csv file uses the data csv file name with the extension swapped and matches the iterator
    coverage_csv_file_name = os.path.join(str(tmp_path),
                                          "export-" + SQLITE_SEQUENCE_TABLE_NAME + ".coverage.csv")
    coverage_rows = read_csv_file(coverage_csv_file_name)
    assert coverage_rows[0] == ["version_number", "evidence_status"]
    assert coverage_rows[1:] == [["0", "snapshot"], ["1", "gap"]]

    commits = list(sqlite_interface.get_version_history_iterator(SQLITE_SEQUENCE_TABLE_NAME, version_history))
    assert coverage_rows[1:] == [[str(commit.version_number), commit.evidence_status] for commit in commits]


def test_export_delta_rows_keep_standard_operations(tmp_path):
    version_history = create_fixture_version_history(excluded_frames={SQLITE_SEQUENCE_FRAME_INDEX})

    sqlite_interface.export_table_or_index_version_history_to_csv("export", str(tmp_path), version_history,
                                                                  TESTING_TABLE_NAME)

    data_rows = read_csv_file(os.path.join(str(tmp_path), "export-" + TESTING_TABLE_NAME + ".csv"))
    header = data_rows[0]
    operation_column = header.index("Operation")
    version_column = header.index("Version")

    # Version 0 is a snapshot and version 1 is a delta with standard operations
    version_zero_operations = {row[operation_column] for row in data_rows[1:] if row[version_column] == "0"}
    version_one_operations = {row[operation_column] for row in data_rows[1:] if row[version_column] == "1"}
    assert version_zero_operations == {"Snapshot"}
    assert "Snapshot" not in version_one_operations
    assert version_one_operations == {"Added", "Updated"}

    coverage_rows = read_csv_file(os.path.join(str(tmp_path),
                                               "export-" + TESTING_TABLE_NAME + ".coverage.csv"))
    assert coverage_rows[1:] == [["0", "snapshot"], ["1", "delta"]]


def test_export_coverage_csv_across_a_gap(tmp_path):
    database_file_name = create_three_version_fixture(str(tmp_path))
    version_history = create_version_history_from_file(database_file_name, excluded_frames={0})

    sqlite_interface.export_table_or_index_version_history_to_csv("export", str(tmp_path), version_history,
                                                                  SQLITE_SEQUENCE_TABLE_NAME)

    coverage_rows = read_csv_file(os.path.join(str(tmp_path),
                                               "export-" + SQLITE_SEQUENCE_TABLE_NAME + ".coverage.csv"))
    assert coverage_rows[1:] == [["0", "snapshot"], ["1", "gap"], ["2", "snapshot"]]

    # The gap version holds no rows in the data csv file
    data_rows = read_csv_file(os.path.join(str(tmp_path), "export-" + SQLITE_SEQUENCE_TABLE_NAME + ".csv"))
    version_column = data_rows[0].index("Version")
    assert {row[version_column] for row in data_rows[1:]} == {"0", "2"}


def test_export_without_review_mode_writes_no_coverage_csv(tmp_path):
    version_history = create_fixture_version_history()
    sqlite_interface.export_table_or_index_version_history_to_csv("export", str(tmp_path), version_history,
                                                                  TESTING_TABLE_NAME)
    assert os.path.exists(os.path.join(str(tmp_path), "export-" + TESTING_TABLE_NAME + ".csv"))
    assert not os.path.exists(os.path.join(str(tmp_path), "export-" + TESTING_TABLE_NAME + ".coverage.csv"))


def test_export_signature_and_carve_freelist_pages_raise_value_error(tmp_path):
    version_history = create_fixture_version_history(excluded_frames=set())
    with pytest.raises(ValueError):
        sqlite_interface.export_table_or_index_version_history_to_csv("export", str(tmp_path), version_history,
                                                                      TESTING_TABLE_NAME, signature=object())
    with pytest.raises(ValueError):
        sqlite_interface.export_table_or_index_version_history_to_csv("export", str(tmp_path), version_history,
                                                                      TESTING_TABLE_NAME,
                                                                      carve_freelist_pages=True)


def test_export_out_of_scope_table_raises_value_error(tmp_path):
    version_history = create_fixture_version_history(excluded_frames=set())
    with pytest.raises(ValueError):
        sqlite_interface.export_table_or_index_version_history_to_csv("export", str(tmp_path), version_history,
                                                                      "nonexistent_table")
