import logging
import os
import sqlite_dissect.constants as sqlite_constants
import sqlite_dissect.interface as sqlite_interface
from sqlite_dissect.exception import UnverifiedTableError

"""

review_mode_usage.py

This script shows an example of the review mode api usage for the test file held in the test files directory.

In review mode, frames of the write ahead log that are not to be relied upon are excluded when the version
history is created.  For the base database version and every committed version, a table is considered to have a
gap in a version when any of the b-tree pages or overflow pages it relies on in that version originated from an
excluded frame.  The review does not modify the source files or the version numbers.

"""

# Setup logging
logging_level = logging.ERROR
logging_format = '%(levelname)s %(asctime)s [%(pathname)s] %(funcName)s at line %(lineno)d: %(message)s'
logging_date_format = '%d %b %Y %H:%M:%S'
logging.basicConfig(level=logging_level, format=logging_format, datefmt=logging_date_format)

# Setup console logging
console_logger = logging.StreamHandler()
console_logger.setLevel(logging_level)
console_logger.setFormatter(logging.Formatter(logging_format, logging_date_format))
logging.getLogger(sqlite_constants.LOGGER_NAME).addHandler(console_logger)

"""

Review Mode API Usage

The fields below are currently hardcoded to the test file held in the test files directory:
file_name: The SQLite file to investigate (and associated WAL file if it exists in the same directory).
table_name: The table in the file to review.
excluded_frames: The indices of the WAL frames that are not to be relied upon (the first frame is index 0).
export_directory: The directory to export the csv files to.

"""

# Specify the file details
file_name = os.path.join(os.path.dirname(os.path.abspath(__file__)),
                         "sqlite_dissect", "tests", "test_files", "version_history_test.sqlite")
table_name = "sqlite_sequence"
excluded_frames = {0}
export_directory = os.path.dirname(os.path.abspath(__file__))

# Create the database
database = sqlite_interface.create_database(file_name)

# Create the write ahead log
wal_file_name = file_name + sqlite_constants.WAL_FILE_POSTFIX
write_ahead_log = sqlite_interface.create_write_ahead_log(wal_file_name) if os.path.exists(wal_file_name) else None

# Create the version history in review mode by specifying the excluded frames (fixed at creation time)
version_history = sqlite_interface.create_version_history(database, write_ahead_log,
                                                          excluded_frames=excluded_frames)

# The review context holds the in-scope versions and tables along with the gaps found per table
review_context = version_history.review_context
print("In-scope version numbers: %s" % (review_context.in_scope_version_numbers,))
print("In-scope tables: %s" % (sorted(review_context.in_scope_tables),))
for reviewed_table_name in sorted(review_context.in_scope_tables):
    print("Table: %s has gaps in version numbers: %s"
          % (reviewed_table_name, sorted(review_context.table_gaps[reviewed_table_name])))

# Select the contents of the table for every in-scope version (tables with a gap cannot be verified)
for version_number in review_context.in_scope_version_numbers:
    version = version_history.versions[version_number]
    try:
        cells = sqlite_interface.select_all_from_table(table_name, version)
        print("Version: %s table: %s has %d verified rows." % (version_number, table_name, len(cells)))
    except UnverifiedTableError:
        print("Version: %s table: %s has a gap and cannot be verified." % (version_number, table_name))

# Iterate through the commits in the history for this table (signatures and freelist carving are not
# supported in review mode)
table_history_iterator = sqlite_interface.get_version_history_iterator(table_name, version_history)
for commit in table_history_iterator:
    print("Commit version: %s evidence status: %s added: %d updated: %d deleted: %d."
          % (commit.version_number, commit.evidence_status, len(commit.added_cells),
             len(commit.updated_cells), len(commit.deleted_cells)))

# Export the version history of the table to csv (snapshot rows are written with a Snapshot operation and a
# ".coverage.csv" file listing the evidence status of every version is written alongside the data csv file)
sqlite_interface.export_table_or_index_version_history_to_csv("review", export_directory, version_history,
                                                              table_name)
