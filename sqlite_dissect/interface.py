from csv import QUOTE_ALL
from csv import writer
from os.path import basename
from os.path import join
from os.path import normpath
from os.path import splitext
from sqlite_dissect.carving.carver import SignatureCarver
from sqlite_dissect.carving.signature import Signature
from sqlite_dissect.constants import BASE_VERSION_NUMBER
from sqlite_dissect.constants import CELL_SOURCE
from sqlite_dissect.constants import MASTER_SCHEMA_ROW_TYPE
from sqlite_dissect.exception import UnverifiedTableError
from sqlite_dissect.file.database.database import Database
from sqlite_dissect.file.database.page import BTreePage
from sqlite_dissect.file.database.utilities import aggregate_leaf_cells
from sqlite_dissect.file.database.utilities import get_pages_from_b_tree_page
from sqlite_dissect.file.schema.master import OrdinaryTableRow
from sqlite_dissect.file.schema.master import VirtualTableRow
from sqlite_dissect.export.csv_export import CommitCsvExporter
from sqlite_dissect.export.sqlite_export import CommitSqliteExporter
from sqlite_dissect.file.wal.wal import WriteAheadLog
from sqlite_dissect.version_history import VersionHistory
from sqlite_dissect.version_history import VersionHistoryParser

"""

interface.py

This script acts as a simplified interface for common operations for the sqlite carving library.

This script holds the following function(s):
create_database(file_identifier, store_in_memory=False, strict_format_checking=True)
create_write_ahead_log(file_name, file_object=None)
create_version_history(database, write_ahead_log=None, *, excluded_frames=None)
get_table_names(database)
get_index_names(database)
select_all_from_table(table_name, version)
select_all_from_index(index_name, version)
create_table_signature(table_name, version, version_history=None)
carve_table(table_name, signature, version)
get_version_history_iterator(table_or_index_name, version_history, signature=None)
export_table_or_index_version_history_to_csv(export_directory, version_history,
                                             table_or_index_name, signature=None, carve_freelist_pages=False)
export_version_history_to_csv(export_directory, version_history, signatures=None, carve_freelist_pages=False)
export_table_or_index_version_history_to_sqlite(export_directory, sqlite_file_name, version_history,
                                                table_or_index_name, signature=None, carve_freelist_pages=False):
export_version_history_to_sqlite(export_directory, sqlite_file_name, version_history,
                                 signatures=None, carve_freelist_pages=False):

"""


def create_database(file_identifier, store_in_memory=False, strict_format_checking=True):
    return Database(file_identifier, store_in_memory, strict_format_checking=strict_format_checking)


def create_write_ahead_log(file_identifier):
    return WriteAheadLog(file_identifier)


def create_version_history(database, write_ahead_log=None, *, excluded_frames=None):

    """

    Creates the version history for the database and write ahead log (if specified).

    When the excluded frames field is set with a collection of write ahead log frame indices (the first frame in
    the write ahead log is index 0), the version history is created in review mode.  In review mode the frames
    specified are not relied upon:  for the base database version and every committed version, an ordinary rowid
    table (that exists in the main database with an unchanged structure and root page number across those versions)
    is considered to have a gap in a version when any of the b-tree pages or row overflow pages it relies on in
    that version originated from an excluded frame.  The excluded frames are fixed when the version history is
    created and the review does not modify the source files or the version numbers.  Boolean values, non-integer
    values, and frame indices outside of the frames in the write ahead log result in a ValueError.  When the
    excluded frames are not specified (None), the version history behaves as it always has.

    :param database: The database object created from create_database.
    :param write_ahead_log: The write ahead log object created from create_write_ahead_log (if it exists).
    :param excluded_frames: A collection of write ahead log frame indices to exclude from being relied upon
                            (enables review mode) or None for the standard behavior.

    :return: The version history.

    """

    return VersionHistory(database, write_ahead_log, excluded_frames=excluded_frames)


def get_table_names(database):
    return [master_schema_entry.name
            for master_schema_entry in database.master_schema.master_schema_entries
            if master_schema_entry.row_type == MASTER_SCHEMA_ROW_TYPE.TABLE]


def get_index_names(database):
    return [master_schema_entry.name
            for master_schema_entry in database.master_schema.master_schema_entries
            if master_schema_entry.row_type == MASTER_SCHEMA_ROW_TYPE.INDEX]


def get_master_schema_entry(master_schema_entry_name, version_history):
    master_schema_entries = version_history.versions[BASE_VERSION_NUMBER].master_schema.master_schema_entries
    for master_schema_entry in master_schema_entries:
        if master_schema_entry.name == master_schema_entry_name:
            return master_schema_entry
    raise Exception("Master schema entry not found for master schema entry name: %s." % master_schema_entry_name)


def get_column_index(column_name, master_schema_entry_name, version_history):
    master_schema_entry = get_master_schema_entry(master_schema_entry_name, version_history)
    for column_definition in master_schema_entry.column_definitions:
        if column_definition.column_name == column_name:
            return column_definition.index
    raise Exception("Column definition not found for column name: %s and master schema entry name: %s." %
                    (column_name, master_schema_entry_name))


def select_all_from_table(table_name, version):

    """

    Selects all of the cells (rows) of the table for the specified version.

    When the version belongs to a version history created in review mode (created with excluded frames), the
    version must be in the review scope (the base database version or a committed version) and the table must be in
    the review scope (an ordinary rowid table found in the main database with an unchanged structure and root page
    number across the in-scope versions), otherwise a ValueError is raised.  If the table has a gap in the
    specified version (one or more of the pages it relies on originated from an excluded frame), an
    UnverifiedTableError is raised and no content is returned.  Otherwise the full contents of the table are
    returned as usual.

    :param table_name: The name of the table to select from.
    :param version: The version to select the table contents from.

    :return: The cells (rows) of the table.

    :raise: ValueError  If the version or table is out of the review scope (review mode only).
    :raise: UnverifiedTableError  If the table has a gap in the specified version (review mode only).

    """

    review_context = getattr(version, "review_context", None)

    if review_context is not None:

        if not review_context.is_version_in_scope(version.version_number):
            log_message = "Version number: {} is not in the review scope.  Only the base database version and " \
                          "committed versions can be queried in review mode."
            raise ValueError(log_message.format(version.version_number))

        if not review_context.is_table_in_scope(table_name):
            log_message = "Table name: {} is not in the review scope.  Only ordinary rowid tables found in the " \
                          "main database with an unchanged structure and root page number across the in-scope " \
                          "versions can be queried in review mode."
            raise ValueError(log_message.format(table_name))

        if review_context.table_has_gap(table_name, version.version_number):
            log_message = "Table name: {} has a gap in version number: {} since one or more of the pages it " \
                          "relies on originated from an excluded frame and the table cannot be verified for " \
                          "this version."
            raise UnverifiedTableError(log_message.format(table_name, version.version_number))

    master_schema_entries = {master_schema_entry.name: master_schema_entry
                             for master_schema_entry in version.master_schema.master_schema_entries}
    master_schema_entry = master_schema_entries[table_name]
    number_of_cells, cells = aggregate_leaf_cells(version.get_b_tree_root_page(master_schema_entry.root_page_number))
    if master_schema_entry.without_row_id:
        return cells.values()
    else:
        return sorted(cells.values(), key=lambda cell: cell.row_id)


def select_all_from_index(index_name, version):
    master_schema_entries = {master_schema_entry.name: master_schema_entry
                             for master_schema_entry in version.master_schema.master_schema_entries}
    master_schema_entry = master_schema_entries[index_name]
    number_of_cells, cells = aggregate_leaf_cells(version.get_b_tree_root_page(master_schema_entry.root_page_number))
    return cells.values()


def create_table_signature(table_name, version, version_history=None):
    if not version_history:
        version_history = VersionHistory(version)
    master_schema_entries = {master_schema_entry.name: master_schema_entry
                             for master_schema_entry in version.master_schema.master_schema_entries}
    master_schema_entry = master_schema_entries[table_name]
    # Signatures are not currently generated/supported for "without rowid" tables and virtual tables.
    if isinstance(master_schema_entry, OrdinaryTableRow) and master_schema_entry.without_row_id:
        return None
    elif isinstance(master_schema_entry, VirtualTableRow):
        return None
    else:
        return Signature(version_history, master_schema_entry)


def carve_table(table_name, signature, version):
    master_schema_entries = {master_schema_entry.name: master_schema_entry
                             for master_schema_entry in version.master_schema.master_schema_entries}
    master_schema_entry = master_schema_entries[table_name]
    # Do not carve if the table is a "without rowid" table since they are not currently supported
    if master_schema_entry.without_row_id:
        return []
    b_tree_pages = get_pages_from_b_tree_page(version.get_b_tree_root_page(master_schema_entry.root_page_number))
    b_tree_pages = {b_tree_page.number: b_tree_page for b_tree_page in b_tree_pages}
    carved_cells = []
    for page_number, page in b_tree_pages.items():
        #  For carving freeblocks make sure the page is a b-tree page and not overflow
        if isinstance(page, BTreePage):
            carvings = SignatureCarver.carve_freeblocks(version, CELL_SOURCE.B_TREE, page.freeblocks, signature)
            carved_cells.extend(carvings)
        carvings = SignatureCarver.carve_unallocated_space(version, CELL_SOURCE.B_TREE, page_number,
                                                           page.unallocated_space_start_offset,
                                                           page.unallocated_space, signature)
        carved_cells.extend(carvings)
    return carved_cells


def get_version_history_iterator(table_or_index_name, version_history, signature=None, carve_freelist_pages=False):

    """

    Gets the version history iterator for the table or index.

    When the version history was created in review mode (created with excluded frames), specifying a signature or
    enabling the carving of freelist pages results in a ValueError since they are not supported in review mode.
    Only in-scope tables (ordinary rowid tables found in the main database with an unchanged structure and root
    page number across the in-scope versions) can be iterated;  any other table or index results in a ValueError.
    The iterator produces a Commit for every in-scope version (the base database version and every committed
    version) with an evidence status of snapshot, delta, or gap.

    :param table_or_index_name: The name of the table or index to iterate.
    :param version_history: The version history.
    :param signature: The signature to carve with (not supported in review mode).
    :param carve_freelist_pages: Whether to carve freelist pages (not supported in review mode).

    :return: The version history parser to iterate over.

    """

    review_context = version_history.review_context

    if review_context is not None:

        if signature is not None:
            log_message = "A signature cannot be specified for the version history iterator for table or index " \
                          "name: {} when the version history is in review mode.  Signatures are not supported " \
                          "in review mode."
            raise ValueError(log_message.format(table_or_index_name))

        if carve_freelist_pages:
            log_message = "Carving freelist pages cannot be specified for the version history iterator for " \
                          "table or index name: {} when the version history is in review mode.  Carving " \
                          "freelist pages is not supported in review mode."
            raise ValueError(log_message.format(table_or_index_name))

        if not review_context.is_table_in_scope(table_or_index_name):
            log_message = "Table or index name: {} is not in the review scope.  Only ordinary rowid tables " \
                          "found in the main database with an unchanged structure and root page number across " \
                          "the in-scope versions can be iterated in review mode."
            raise ValueError(log_message.format(table_or_index_name))

    # Currently master schema entries are taken from the base version
    master_schema_entries = {master_schema_entry.name: master_schema_entry
                             for master_schema_entry in
                             version_history.versions[BASE_VERSION_NUMBER].master_schema.master_schema_entries}
    return VersionHistoryParser(version_history, master_schema_entries[table_or_index_name], None, None,
                                signature, carve_freelist_pages)


def export_table_or_index_version_history_to_csv(csv_file_name, export_directory, version_history,
                                                 table_or_index_name, signature=None, carve_freelist_pages=False):

    """

    Exports the version history of the table or index to csv files in the export directory.

    When the version history was created in review mode (created with excluded frames), specifying a signature or
    enabling the carving of freelist pages results in a ValueError since they are not supported in review mode and
    only in-scope tables can be exported.  Rows belonging to a snapshot commit are written with an operation of
    "Snapshot".  In addition to the data csv file, a coverage csv file is written alongside it using the data csv
    file name with the ".csv" extension swapped for ".coverage.csv".  The coverage csv file lists every in-scope
    version with the columns "version_number" and "evidence_status" matching the commits produced by the version
    history iterator.

    :param csv_file_name: The csv file name prefix.
    :param export_directory: The directory to export the csv files to.
    :param version_history: The version history.
    :param table_or_index_name: The name of the table or index to export.
    :param signature: The signature to carve with (not supported in review mode).
    :param carve_freelist_pages: Whether to carve freelist pages (not supported in review mode).

    """

    # Currently the file name prefix is taken from the base version name
    csv_prefix_file_name = basename(normpath(csv_file_name))
    commit_csv_exporter = CommitCsvExporter(export_directory, csv_prefix_file_name)

    review_context = version_history.review_context

    if review_context is not None:

        if signature is not None:
            log_message = "A signature cannot be specified for exporting the version history for table or index " \
                          "name: {} when the version history is in review mode.  Signatures are not supported " \
                          "in review mode."
            raise ValueError(log_message.format(table_or_index_name))

        if carve_freelist_pages:
            log_message = "Carving freelist pages cannot be specified for exporting the version history for " \
                          "table or index name: {} when the version history is in review mode.  Carving " \
                          "freelist pages is not supported in review mode."
            raise ValueError(log_message.format(table_or_index_name))

        if not review_context.is_table_in_scope(table_or_index_name):
            log_message = "Table or index name: {} is not in the review scope.  Only ordinary rowid tables " \
                          "found in the main database with an unchanged structure and root page number across " \
                          "the in-scope versions can be exported in review mode."
            raise ValueError(log_message.format(table_or_index_name))

    # Currently master schema entries are taken from the base version
    master_schema_entries = {master_schema_entry.name: master_schema_entry
                             for master_schema_entry in
                             version_history.versions[BASE_VERSION_NUMBER].master_schema.master_schema_entries}
    master_schema_entry = master_schema_entries[table_or_index_name]
    version_history_parser = VersionHistoryParser(version_history, master_schema_entry, None, None,
                                                  signature, carve_freelist_pages)

    # Write each commit as it is produced and keep only the coverage status rows so exporting a long history does
    # not retain every version's full rows in memory.  The coverage list keeps the original version numbers and
    # evidence statuses produced by the iterator.
    coverage_status_rows = []
    for commit in version_history_parser:
        commit_csv_exporter.write_commit(master_schema_entry, commit)
        if review_context is not None:
            coverage_status_rows.append((commit.version_number, commit.evidence_status))

    # In review mode also write the coverage csv file listing the evidence status of every in-scope version
    if review_context is not None:
        _write_review_coverage_csv(commit_csv_exporter, csv_prefix_file_name, export_directory,
                                   table_or_index_name, coverage_status_rows)


def _write_review_coverage_csv(commit_csv_exporter, csv_prefix_file_name, export_directory, table_or_index_name,
                               coverage_status_rows):

    """

    Writes the review mode coverage csv file for a table.  The coverage csv file uses the data csv file name with
    the ".csv" extension swapped for ".coverage.csv" and holds one row per commit produced by the version history
    iterator with the columns "version_number" and "evidence_status".

    :param commit_csv_exporter: The commit csv exporter the data csv file was written with.
    :param csv_prefix_file_name: The csv file name prefix.
    :param export_directory: The directory the csv files are exported to.
    :param table_or_index_name: The name of the table or index exported.
    :param coverage_status_rows: An iterable of (version_number, evidence_status) tuples matching the commits
                                 produced by the version history iterator.

    """

    # Use the data csv file name if it was written, otherwise derive it the same way the commit csv exporter does
    data_csv_file_name = commit_csv_exporter.csv_file_names.get(table_or_index_name)
    if data_csv_file_name is None:
        commit_name = table_or_index_name.replace(" ", "_")
        commit_name = commit_name.replace("\"", "_")
        data_csv_file_name = join(export_directory, csv_prefix_file_name + "-" + commit_name + ".csv")

    coverage_csv_file_name = splitext(data_csv_file_name)[0] + ".coverage.csv"

    with open(coverage_csv_file_name, "w", newline='') as coverage_csv_file_handle:
        coverage_csv_writer = writer(coverage_csv_file_handle, delimiter=',', quotechar="\"", quoting=QUOTE_ALL)
        coverage_csv_writer.writerow(["version_number", "evidence_status"])
        for version_number, evidence_status in coverage_status_rows:
            coverage_csv_writer.writerow([version_number, evidence_status])


def export_version_history_to_csv(csv_file_name, export_directory, version_history,
                                  signatures=None, carve_freelist_pages=False):
    # Currently the file name prefix is taken from the base version name
    csv_prefix_file_name = basename(normpath(csv_file_name))
    commit_csv_exporter = CommitCsvExporter(export_directory, csv_prefix_file_name)
    signatures = {signature.name: signature for signature in signatures} if signatures else None
    # Currently master schema entries are taken from the base version
    for master_schema_entry in version_history.versions[BASE_VERSION_NUMBER].master_schema.master_schema_entries:
        if master_schema_entry.row_type in [MASTER_SCHEMA_ROW_TYPE.INDEX, MASTER_SCHEMA_ROW_TYPE.TABLE]:
            signature = signatures[master_schema_entry.name] if master_schema_entry.name in signatures else None
            carve_freelist_pages = carve_freelist_pages if signature else False
            version_history_parser = VersionHistoryParser(version_history, master_schema_entry, None, None,
                                                          signature, carve_freelist_pages)
            for commit in version_history_parser:
                commit_csv_exporter.write_commit(master_schema_entry, commit)


def export_table_or_index_version_history_to_sqlite(export_directory, sqlite_file_name, version_history,
                                                    table_or_index_name, signature=None, carve_freelist_pages=False):
    with CommitSqliteExporter(export_directory, sqlite_file_name) as commit_sqlite_exporter:
        # Currently master schema entries are taken from the base version
        master_schema_entries = {master_schema_entry.name: master_schema_entry
                                 for master_schema_entry in
                                 version_history.versions[BASE_VERSION_NUMBER].master_schema.master_schema_entries}
        master_schema_entry = master_schema_entries[table_or_index_name]
        version_history_parser = VersionHistoryParser(version_history, master_schema_entry, None, None,
                                                      signature, carve_freelist_pages)
        for commit in version_history_parser:
            commit_sqlite_exporter.write_commit(master_schema_entry, commit)


def export_version_history_to_sqlite(export_directory, sqlite_file_name, version_history,
                                     signatures=None, carve_freelist_pages=False):
    signatures = {signature.name: signature for signature in signatures} if signatures else None
    with CommitSqliteExporter(export_directory, sqlite_file_name) as commit_sqlite_exporter:
        # Currently master schema entries are taken from the base version
        for master_schema_entry in version_history.versions[BASE_VERSION_NUMBER].master_schema.master_schema_entries:
            if master_schema_entry.row_type in [MASTER_SCHEMA_ROW_TYPE.INDEX, MASTER_SCHEMA_ROW_TYPE.TABLE]:
                signature = signatures[master_schema_entry.name] if master_schema_entry.name in signatures else None
                carve_freelist_pages = carve_freelist_pages if signature else False
                version_history_parser = VersionHistoryParser(version_history, master_schema_entry, None, None,
                                                              signature, carve_freelist_pages)
                for commit in version_history_parser:
                    commit_sqlite_exporter.write_commit(master_schema_entry, commit)
