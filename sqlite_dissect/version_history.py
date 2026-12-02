from logging import getLogger
from warnings import warn
from sqlite_dissect.carving.carver import SignatureCarver
from sqlite_dissect.constants import BASE_VERSION_NUMBER
from sqlite_dissect.constants import CELL_SOURCE
from sqlite_dissect.constants import COMMIT_RECORD_BASE_VERSION_NUMBER
from sqlite_dissect.constants import EVIDENCE_STATUS
from sqlite_dissect.constants import LOGGER_NAME
from sqlite_dissect.constants import MASTER_SCHEMA_ROW_TYPE
from sqlite_dissect.constants import PAGE_TYPE
from sqlite_dissect.exception import VersionParsingError
from sqlite_dissect.exception import WalCommitRecordParsingError
from sqlite_dissect.exception import WalFrameParsingError
from sqlite_dissect.file.database.page import BTreePage
from sqlite_dissect.file.database.page import TableLeafCell
from sqlite_dissect.file.database.utilities import aggregate_leaf_cells
from sqlite_dissect.file.database.utilities import get_pages_from_b_tree_page
from sqlite_dissect.file.database.utilities import scan_table_leaf_rows
from sqlite_dissect.file.schema.master import OrdinaryTableRow
from sqlite_dissect.file.schema.master import VirtualTableRow
from sqlite_dissect.file.wal.commit_record import WriteAheadLogCommitRecord
from sqlite_dissect.file.version_parser import VersionParser

"""

version_history.py

This script holds the superclass objects used for parsing the database and write ahead log in a sequence of versions
throughout all of the commit records in the write ahead log.

This script holds the following object(s):
VersionHistory(object)
VersionHistoryReview(object)
VersionHistoryParser(VersionParser) (with VersionHistoryParserIterator(object) and
ReviewVersionParserIterator(object) as inner classes)
Commit(object)

"""


class VersionHistory(object):

    """



    This class represents the SQL database and WAL commit records as a sequence of versions.  This way the changes
    from commit record to commit record can be viewed and worked with and each version has information in them that
    lends to them being carved easier.  Here version 0 (BASE_VERSION_NUMBER) is used to always represent the main
    database and then 1 to N versions following the base version represent the commit records up to N.  To note,
    the final commit record, N, has the possibility of being half written and not committed depending if the
    committed page size is set in one of the frames in the commit record or not.

    Review Mode:

    When the excluded frames field is set with a collection of write ahead log frame indices (where the first frame
    in the write ahead log is index 0), the version history is created in review mode.  In review mode the versions
    are built exactly as they normally would be (the source files are not modified and the version numbers remain
    the same) and a review context is computed at creation time and fixed for the lifetime of this object.  The
    review context determines, for the base database version and every committed version, which ordinary rowid
    tables (that exist in the main database with an unchanged structure and root page number across those versions)
    rely on pages that originated from the excluded frames.  A table relying on an excluded frame for a version is
    considered to have a gap for that version and its content cannot be verified for that version.

    """

    def __init__(self, database, write_ahead_log=None, excluded_frames=None):

        logger = getLogger(LOGGER_NAME)

        # Set the database and write ahead log
        self._database = database
        self._write_ahead_log = write_ahead_log

        """

        Setup the review mode fields.  The excluded frames are validated and frozen at creation time so the review
        cannot be altered afterwards.  When the excluded frames are not specified, the version history behaves as
        it always has and no review context is set.

        """

        self.excluded_frames = None
        self.review_context = None

        if excluded_frames is not None:

            number_of_frames = self._write_ahead_log.number_of_frames if self._write_ahead_log else 0
            self.excluded_frames = VersionHistory._validate_excluded_frames(excluded_frames, number_of_frames)

            log_message = "Creating version history in review mode with excluded frame indices: {}."
            logger.info(log_message.format(sorted(self.excluded_frames)))

        """

        Initialize the versions in for them of:
        versions[VERSION_NUMBER] = database where VERSION_NUMBER = BASE_VERSION_NUMBER (0)
        versions[VERSION_NUMBER] = commit_record_VERSION_NUMBER where VERSION_NUMBER is 1 to N for N commit records.

        """

        self.versions = {BASE_VERSION_NUMBER: self._database}

        if self._write_ahead_log:

            # Set the database text encoding to the write ahead log file if it was set in the database file
            if self._database.database_text_encoding:
                self._write_ahead_log.file_handle.database_text_encoding = self._database.database_text_encoding

            # Set the last database header and master schema to refer to
            last_database_header = self._database.database_header
            last_master_schema = self._database.master_schema

            # These two dictionaries will be updated and sent into every commit record
            page_version_index = self._database.page_version_index
            page_frame_index = {}

            # Setup variables for frame association with commit records
            frames = []
            commit_record_number = COMMIT_RECORD_BASE_VERSION_NUMBER

            # Iterate through all of the frames in the write ahead log
            for frame_index in range(len(self._write_ahead_log.frames)):

                # Set the frame
                frame = self._write_ahead_log.frames[frame_index]

                # Make sure the frame index matches the frame
                if frame_index != frame.frame_index:
                    log_message = "Current frame index: {} did not match the expected frame index: {} while parsing " \
                                  "frames for commit record version: {}."
                    log_message = log_message.format(frame_index, frame.frame_index, commit_record_number)
                    logger.error(log_message)
                    raise WalFrameParsingError(log_message)

                # Add the frame to the frames array
                frames.append(frame)

                # Make sure the frame belongs to the commit record we are currently working on creating
                if frame.commit_record_number != commit_record_number:
                    log_message = "Current frame commit record number: {} did not match the expected commit record " \
                                  "number : {}."
                    log_message = log_message.format(frame.commit_record_number, commit_record_number)
                    logger.error(log_message)
                    raise WalFrameParsingError(log_message)

                """

                According to SQLite documentation, the frame with the page size after commit field in the header set
                is the commit frame and therefore all frames before this one (up to the previous one) are considered
                the commit record.  No frames will appear beyond this frame with additional information in this commit
                record.

                """

                # Check if this frame is a commit frame
                if frame.commit_frame:

                    # Create the commit record since we now have all the frames for this commit record
                    commit_record = WriteAheadLogCommitRecord(commit_record_number, self._database,
                                                              self._write_ahead_log, frames, page_frame_index,
                                                              page_version_index, last_database_header,
                                                              last_master_schema,
                                                              store_in_memory=write_ahead_log.store_in_memory,
                                                              strict_format_checking=write_ahead_log.
                                                              strict_format_checking)

                    if commit_record.database_header_modified:
                        last_database_header = commit_record.database_header

                        if not last_database_header:
                            log_message = "Database header was detected as modified for commit record version: {} " \
                                          "but no database header was found."
                            log_message = log_message.format(commit_record_number)
                            logger.error(log_message)
                            raise WalCommitRecordParsingError(log_message)

                    if commit_record.master_schema_modified:
                        last_master_schema = commit_record.master_schema

                        if not last_master_schema:
                            log_message = "Master schema was detected as modified for commit record version: {} " \
                                          "but no master schema was found."
                            log_message = log_message.format(commit_record_number)
                            logger.error(log_message)
                            raise WalCommitRecordParsingError(log_message)

                    # Set the page version and page frame dictionaries variables for the next commit record
                    page_frame_index = commit_record.page_frame_index
                    page_version_index = commit_record.page_version_index

                    self.versions[commit_record_number] = commit_record

                    # Increment the commit record number and clear the frames array (reset to an empty array).
                    commit_record_number += 1
                    frames = []

            # Check if there are remaining frames which indicates the last commit record was not committed
            if len(frames) > 0:

                # Create the commit record
                commit_record = WriteAheadLogCommitRecord(commit_record_number, self._database, self._write_ahead_log,
                                                          frames, page_frame_index, page_version_index,
                                                          last_database_header, last_master_schema,
                                                          store_in_memory=write_ahead_log.store_in_memory,
                                                          strict_format_checking=write_ahead_log.strict_format_checking)

                """

                Note:  We do not need to worry about setting the last database header or last master schema here.  We
                       also do not need to worry about setting the page frame index or page version index.

                """

                self.versions[commit_record_number] = commit_record

                """

                Since we have not seen use cases where the write ahead log file has had additional frames beyond the
                last frame that was a commit frame, we throw a warning here since this use case could result in
                adverse logic.

                """

                log_message = "Version (commit record): {} has additional frames beyond the last commit frame found " \
                              "in the write ahead log and erroneous use cases may occur when parsing."
                log_message = log_message.format(commit_record_number)
                logger.warning(log_message)
                warn(log_message, RuntimeWarning)

        # Set the number of versions
        self.number_of_versions = len(self.versions)

        """

        If the excluded frames were specified, the version history is in review mode.  Build the review context now
        that all of the versions have been created and fix it on this version history along with a reference on each
        version so the versions themselves can be checked against the review context when queried directly.  The
        review does not modify the source files or the version numbers in any way.

        """

        if self.excluded_frames is not None:
            self.review_context = VersionHistoryReview(self, self.excluded_frames)
            for version in self.versions.values():
                version.review_context = self.review_context

    @staticmethod
    def _validate_excluded_frames(excluded_frames, number_of_frames):

        """

        Validates the excluded frames specified for review mode.  The excluded frames must be a collection of write
        ahead log frame indices where the first frame in the write ahead log is index 0.  Boolean values, non-integer
        values, and frame indices that are out of the range of frames in the write ahead log result in a ValueError.

        :param excluded_frames: collection  The collection of frame indices to exclude.
        :param number_of_frames: int  The number of frames found in the write ahead log (0 if there is none).

        :return: frozenset  The frozen set of excluded frame indices.

        :raise: ValueError  If the excluded frames are not a collection of valid frame indices.

        """

        logger = getLogger(LOGGER_NAME)

        try:
            excluded_frame_indices = list(excluded_frames)
        except TypeError:
            log_message = "The excluded frames: {} of type: {} are not a collection of frame indices."
            log_message = log_message.format(excluded_frames, type(excluded_frames))
            logger.error(log_message)
            raise ValueError(log_message)

        for frame_index in excluded_frame_indices:

            # Booleans are not valid frame indices even though they are a subclass of integers
            if isinstance(frame_index, bool) or not isinstance(frame_index, int):
                log_message = "The excluded frame index: {} of type: {} is not an integer frame index."
                log_message = log_message.format(frame_index, type(frame_index))
                logger.error(log_message)
                raise ValueError(log_message)

            if frame_index < 0 or frame_index >= number_of_frames:
                log_message = "The excluded frame index: {} is out of the range of the {} frames found in the " \
                              "write ahead log."
                log_message = log_message.format(frame_index, number_of_frames)
                logger.error(log_message)
                raise ValueError(log_message)

        return frozenset(excluded_frame_indices)

    def __repr__(self):
        return self.__str__()

    def __str__(self):
        return self.stringify().replace('\t', '').replace('\n', ' ')

    def stringify(self, padding="", print_versions=True):
        string = "File Type: {}"
        string = string.format(self.number_of_versions)
        if print_versions:
            for version in self.versions:
                string += "\n" + padding + "Page:\n{}".format(version.stringify(padding + "\t"))
        return string


class VersionHistoryReview(object):

    """

    This class holds the review mode context for a version history that was created with excluded write ahead log
    frames.  The context is computed once when the version history is created and is fixed afterwards.

    The scope of the review is the base database version (BASE_VERSION_NUMBER) and every committed version.  A
    trailing version that was not committed is not in scope and cannot be queried in review mode.

    Within those versions, the only tables in scope are ordinary rowid tables that exist in the main database and
    whose structure (the master schema entry) and root page number remain unchanged across all of the in-scope
    versions.  Any other table or master schema entry is out of scope.

    For each in-scope table, the versions in which the table has a gap are recorded.  A table has a gap in a version
    when any of the b-tree pages or row overflow pages the table relies on in that version originated from an
    excluded frame.  Gaps are determined per table so that an excluded frame only affects the tables actually
    relying on it and no other tables.  Pages are never substituted with older content to fill in a gap.

    """

    def __init__(self, version_history, excluded_frames):

        logger = getLogger(LOGGER_NAME)

        self.excluded_frames = excluded_frames

        # The in-scope versions are the base database version and every committed version
        in_scope_version_numbers = [BASE_VERSION_NUMBER]
        for version_number in range(COMMIT_RECORD_BASE_VERSION_NUMBER, version_history.number_of_versions):
            if version_history.versions[version_number].committed:
                in_scope_version_numbers.append(version_number)
        self.in_scope_version_numbers = tuple(in_scope_version_numbers)

        self.in_scope_tables = self._get_in_scope_tables(version_history)

        log_message = "Review mode in-scope version numbers: {} and in-scope tables: {}."
        logger.debug(log_message.format(self.in_scope_version_numbers, self.in_scope_tables))

        self.table_gaps = self._get_table_gaps(version_history)

        for table_name, gap_version_numbers in self.table_gaps.items():
            if gap_version_numbers:
                log_message = "Table: {} has gaps in version numbers: {} due to excluded frame indices: {}."
                logger.info(log_message.format(table_name, sorted(gap_version_numbers),
                                               sorted(self.excluded_frames)))

    def _get_in_scope_tables(self, version_history):

        """

        Determine the in-scope tables.  These are the ordinary rowid tables found in the master schema of the main
        database (the base version) whose master schema entry (identified by the master schema entry md5 hash
        identifier which covers the structure of the entry) and root page number are unchanged across all of the
        in-scope versions.

        """

        in_scope_tables = {}

        base_version = version_history.versions[BASE_VERSION_NUMBER]
        for master_schema_entry in base_version.master_schema.master_schema_entries:

            # Only ordinary rowid tables are in scope
            if master_schema_entry.row_type != MASTER_SCHEMA_ROW_TYPE.TABLE:
                continue
            if not isinstance(master_schema_entry, OrdinaryTableRow) or master_schema_entry.without_row_id:
                continue

            root_page_number = master_schema_entry.root_page_number

            # Make sure the structure and root page number are unchanged across all of the in-scope versions
            in_scope = True
            for version_number in self.in_scope_version_numbers[1:]:

                version = version_history.versions[version_number]
                if version.master_schema_modified:
                    master_schema = version.master_schema
                else:
                    master_schema = version.last_master_schema

                entries = dict(map(lambda entry: [entry.md5_hash_identifier, entry],
                                   master_schema.master_schema_entries))
                matching_entry = entries.get(master_schema_entry.md5_hash_identifier)

                if not matching_entry or matching_entry.root_page_number != root_page_number:
                    in_scope = False
                    break

            if in_scope:
                in_scope_tables[master_schema_entry.name] = root_page_number

        return in_scope_tables

    def _get_table_gaps(self, version_history):

        """

        Determine the gap versions for every in-scope table.  For each in-scope version, the b-tree pages and row
        overflow pages the table relies on are collected and the version (and therefore the frame) each page
        originated from is checked against the excluded frames.  If any page originated from an excluded frame,
        the table has a gap for that version.

        """

        table_gaps = {}

        for table_name, root_page_number in self.in_scope_tables.items():

            gap_version_numbers = set()

            for version_number in self.in_scope_version_numbers:

                version = version_history.versions[version_number]

                # Get the b-tree pages and row overflow pages the table relies on in this version
                root_page = version.get_b_tree_root_page(root_page_number)
                pages = get_pages_from_b_tree_page(root_page)

                for page in pages:

                    page_version_number = version.page_version_index[page.number]

                    # Pages sourced from the base database version do not come from any write ahead log frame
                    if page_version_number == BASE_VERSION_NUMBER:
                        continue

                    frame = version_history.versions[page_version_number].frames[page.number]
                    if frame.frame_index in self.excluded_frames:
                        gap_version_numbers.add(version_number)
                        break

            table_gaps[table_name] = frozenset(gap_version_numbers)

        return table_gaps

    def is_version_in_scope(self, version_number):
        return version_number in self.in_scope_version_numbers

    def is_table_in_scope(self, table_name):
        return table_name in self.in_scope_tables

    def table_has_gap(self, table_name, version_number):
        return version_number in self.table_gaps.get(table_name, ())


class VersionHistoryParser(VersionParser):

    def __init__(self, version_history, master_schema_entry,
                 version_number=None, ending_version_number=None, signature=None, carve_freelist_pages=False):

        """



        Note:  The updated cells currently only apply to table leaf pages (table master schema entries that are not
               "without rowid" tables).  Therefore no index pages will have updated cells.  This is due to the fact
               that updates are determined off of the row id at the moment which is only available in the b-tree table
               pages.  However, it is important to note that even if the row id is the same and that cell is determined
               to have been updated by this process, there is still a chance that it is not an offset and has error
               in this assumption.  Additional checking may need to be done into the file offsets and/or primary keys.
               (Although file offsets can change as well as page numbers on updates or vacuuming.)  Investigation needs
               to be done more into table pages as well as how to determine updates for index pages.

        Note:  If there are duplicate entries found in consecutive versions (ie. entries that did not change), those
               will be left out and only reported in the first version they are found ("added").  The first version
               to be parsed, whether that be the base version or one of the commit records, will have all entries
               considered "added" and no deleted or updated entries.

        :param version_history:
        :param master_schema_entry:
        :param version_number:
        :param ending_version_number:

        :return:

        :raise:

        """

        # Call to the super class
        super(VersionHistoryParser, self).__init__(version_history, master_schema_entry,
                                                   version_number, ending_version_number)

        logger = getLogger(LOGGER_NAME)

        self._versions = version_history.versions

        # Set the review context if the version history was created in review mode
        self._review_context = version_history.review_context

        if self._review_context is not None:

            if signature:
                log_message = "A signature cannot be specified for the version history parser for master schema " \
                              "entry with name: {} when the version history is in review mode.  Signatures are " \
                              "not supported in review mode."
                log_message = log_message.format(self.name)
                logger.error(log_message)
                raise ValueError(log_message)

            if carve_freelist_pages:
                log_message = "Carving freelist pages cannot be specified for the version history parser for " \
                              "master schema entry with name: {} when the version history is in review mode.  " \
                              "Carving freelist pages is not supported in review mode."
                log_message = log_message.format(self.name)
                logger.error(log_message)
                raise ValueError(log_message)

        log_message = "Creating version history parser for master schema entry with name: {} table name: {} " \
                      "row type: {} and sql: {} for version number: {} and ending version number: {}."
        log_message = log_message.format(self.name, self.table_name, self.row_type, self.sql,
                                         self.parser_starting_version_number, self.parser_ending_version_number)
        logger.debug(log_message)

        self._virtual_table = isinstance(master_schema_entry, VirtualTableRow)

        if signature:

            if signature.name != self.name:
                log_message = "Invalid signature name: {} for version history parser on master schema entry name: {}."
                log_message = log_message.format(signature.name, self.name)
                logger.error(log_message)
                raise ValueError(log_message)

            if signature.row_type != self.row_type:
                log_message = "Invalid signature row type: {} for signature name: {} for version history parser on " \
                              "master schema entry name: {} and row type: {}."
                log_message = log_message.format(signature.row_type, signature.name, self.name, self.row_type)
                logger.error(log_message)
                raise ValueError(log_message)

            if signature.row_type != MASTER_SCHEMA_ROW_TYPE.TABLE:
                log_message = "Not carving version history parser for master schema entry with name: {} table " \
                              "name: {} row type: {} and sql: {} for version number: {} and ending version number: " \
                              "{} since the row type is not a {} type but: {}."
                log_message = log_message.format(self.name, self.table_name, self.row_type, self.sql,
                                                 self.parser_starting_version_number, self.parser_ending_version_number,
                                                 MASTER_SCHEMA_ROW_TYPE.TABLE, signature.row_type)
                logger.warning(log_message)
                warn(log_message, RuntimeWarning)

        # Set the signature
        self.signature = signature

        self.carve_freelist_pages = carve_freelist_pages

        if self.carve_freelist_pages and not self.signature:
            log_message = "Carve freelist pages set with no signature defined.  A signatures is needed in order to " \
                          "carve freelist pages for master schema entry with name: {} table name: {} row type: {} " \
                          "and sql: {} for version number: {} and ending version number: {}."
            log_message = log_message.format(self.name, self.table_name, self.row_type, self.sql,
                                             self.parser_starting_version_number, self.parser_ending_version_number)
            logger.error(log_message)
            raise ValueError(log_message)

    def __iter__(self):
        if self._review_context is not None:

            """

            In review mode only the in-scope tables can be iterated.  Any other table or master schema entry is
            out of the review scope and results in a ValueError.

            """

            if not self._review_context.is_table_in_scope(self.name):
                log_message = "The master schema entry with name: {} table name: {} row type: {} and sql: {} is " \
                              "not in the review scope.  Only ordinary rowid tables found in the main database " \
                              "with an unchanged structure and root page number across the base and committed " \
                              "versions can be iterated in review mode."
                log_message = log_message.format(self.name, self.table_name, self.row_type, self.sql)
                getLogger(LOGGER_NAME).error(log_message)
                raise ValueError(log_message)

            return self.ReviewVersionParserIterator(self.name, self._versions, self.page_type,
                                                    self._review_context.in_scope_version_numbers,
                                                    self.root_page_number_version_index,
                                                    self._review_context.table_gaps[self.name])

        if self.row_type not in [MASTER_SCHEMA_ROW_TYPE.TABLE, MASTER_SCHEMA_ROW_TYPE.INDEX]:
            # Return an empty iterator
            return iter([])
        elif self._virtual_table:

            """

            In the case this is a virtual table, we check to see if the root page is 0.  Additional use cases
            handling for virtual tables needs to be investigated.  For now, if a virtual table exists with a 
            root page of 0 we do not iterate through it and return a StopIteration() since we do not have anything
            to iterate.  We do throw a warning here (again) for informative purposes.

            Note:  If all root page numbers in the root page number version index are not 0, an exception is raised.

            """

            # Check to make sure all root page numbers are 0 as should be with virtual tables.
            if not all(root_page_number == 0 for root_page_number in self.root_page_number_version_index.values()):
                log_message = "Virtual table found with root page version index: {} where all root page numbers " \
                              "are not equal to 0 in version history parser for master schema entry with " \
                              "name: {} table name: {} row type: {} and sql: {} for version number: {} " \
                              "and ending version number: {}."
                log_message = log_message.format(self.root_page_number_version_index,
                                                 self.name, self.table_name, self.row_type, self.sql,
                                                 self.parser_starting_version_number,
                                                 self.parser_ending_version_number)
                getLogger(LOGGER_NAME).error(log_message)
                raise ValueError(log_message)

            log_message = "Virtual table found with root page 0 for in version history parser for master schema " \
                          "entry with name: {} table name: {} row type: {} and sql: {} for version number: {} " \
                          "and ending version number: {}.  An iterator will not be returned since there " \
                          "is no content."
            log_message = log_message.format(self.name, self.table_name, self.row_type, self.sql,
                                             self.parser_starting_version_number, self.parser_ending_version_number)
            getLogger(LOGGER_NAME).warn(log_message)
            warn(log_message, RuntimeWarning)

            # Return an empty iterator
            return iter([])

        elif self.parser_starting_version_number is not None and self.parser_ending_version_number is not None:
            return self.VersionParserIterator(self.name, self._versions, self.page_type,
                                              self.parser_starting_version_number, self.parser_ending_version_number,
                                              self.root_page_number_version_index,
                                              self.signature, self.carve_freelist_pages)
        else:
            # Return an empty iterator
            return iter([])

    def stringify(self, padding="", print_cells=True):
        string = ""
        for commit in self:
            string += "\n" + padding + "Commit:\n{}".format(commit.stringify(padding + "\t", print_cells))
        return super(VersionHistoryParser, self).stringify(padding) + string

    class VersionParserIterator(object):

        """



        Note:  See VersionHistoryParser class documentation regarding entries returned from this iterator
               (specifically on updates).

        """

        def __init__(self, name, versions, page_type, parser_starting_version_number, parser_ending_version_number,
                     root_page_number_version_index, signature=None, carve_freelist_pages=False):
            self._name = name
            self._versions = versions
            self._page_type = page_type
            self._parser_starting_version_number = parser_starting_version_number
            self._parser_ending_version_number = parser_ending_version_number
            self._root_page_number_version_index = root_page_number_version_index

            # Set the signature
            self._signature = signature

            self._carve_freelist_pages = carve_freelist_pages

            # Initialize the current cells
            self._current_cells = {}

            # Initialize the carved cell md5 hex digests
            self._carved_cell_md5_hex_digests = []

            # Initialize the current b-tree page numbers
            self._current_b_tree_page_numbers = []

            self._current_version_number = self._parser_starting_version_number

        def __iter__(self):
            return self

        def __repr__(self):
            return self.__str__()

        def __next__(self):
            return self.next()

        def __str__(self):
            return self.stringify().replace('\t', '').replace('\n', ' ')

        def stringify(self, padding="", print_cells=True):
            string = padding + "Page Type: {}\n" \
                     + padding + "Parser Starting Version Number: {}\n" \
                     + padding + "Parser Ending Version Number: {}\n" \
                     + padding + "Root Page Number Version Index: {}\n" \
                     + padding + "Current Version Number: {}\n" \
                     + padding + "Current B-Tree Page Numbers: {}\n" \
                     + padding + "Carve Freelist Pages: {}"
            string = string.format(self._page_type,
                                   self._parser_starting_version_number,
                                   self._parser_ending_version_number,
                                   self._current_version_number,
                                   self._current_b_tree_page_numbers,
                                   self._carve_freelist_pages)
            if print_cells:
                for current_cell in self._current_cells.values():
                    string += "\n" + padding + "Cell:\n{}".format(current_cell.stringify(padding + "\t"))
            return string

        def next(self):

            if self._current_version_number <= self._parser_ending_version_number:

                version = self._versions[self._current_version_number]
                root_page_number = self._root_page_number_version_index[self._current_version_number]

                # Create the commit object
                commit = Commit(self._name, version.file_type, self._current_version_number,
                                version.database_text_encoding, self._page_type, root_page_number,self._current_b_tree_page_numbers)

                b_tree_updated = False

                # Check if this is the first version to be investigated
                if self._current_version_number == self._parser_starting_version_number:
                    b_tree_updated = True

                # Check if the root page number changed
                elif root_page_number != self._root_page_number_version_index[self._current_version_number - 1]:
                    b_tree_updated = True

                # Check if any of the pages changed (other than the root page specifically here)
                elif [page_number for page_number in self._current_b_tree_page_numbers
                      if page_number in version.updated_b_tree_page_numbers]:
                    b_tree_updated = True

                # Parse the b-tree page structure if it was updated
                if b_tree_updated:

                    # Get the root page and root page numbers from the first version
                    root_page = version.get_b_tree_root_page(root_page_number)
                    b_tree_pages = get_pages_from_b_tree_page(root_page)
                    self._current_b_tree_page_numbers = [b_tree_page.number for b_tree_page in b_tree_pages]

                    # Update the b-tree page numbers in the commit record
                    commit.b_tree_page_numbers = self._current_b_tree_page_numbers

                    updated_b_tree_page_numbers = [page_number for page_number in self._current_b_tree_page_numbers
                                                   if page_number in version.updated_b_tree_page_numbers]

                    # Set the updated b-tree page numbers in the commit object
                    commit.updated_b_tree_page_numbers = updated_b_tree_page_numbers

                    """

                    Below we aggregate the cells together.  This function returns the total of cells and then
                    a dictionary of cells indexed by their cell md5 hex digest to record.  Here, we do not
                    want to ignore any entries since we want to be able to obtain those that were added along
                    with cells that were deleted and/or updated.  Therefore, the total should match the length
                    of the cells returned.

                    """

                    total, cells = aggregate_leaf_cells(root_page)

                    if total != len(cells):
                        log_message = "The total aggregated leaf cells: {} does not match the length of the " \
                                      "cells parsed: {} for version: {} of page type: {} iterating between versions " \
                                      "{} and {} over b-tree page numbers: {} with updated b-tree pages: {}."
                        log_message = log_message.format(total, len(cells), self._current_version_number,
                                                         self._page_type, self._parser_starting_version_number,
                                                         self._parser_ending_version_number,
                                                         self._current_b_tree_page_numbers,
                                                         updated_b_tree_page_numbers)
                        getLogger(LOGGER_NAME).error(log_message)
                        raise VersionParsingError(log_message)

                    """

                    Go through the cells and determine which cells have been added, deleted, and/or updated.

                    """

                    # Copy the newly found cells to a new dictionary
                    added_cells = dict.copy(cells)

                    # Initialize the deleted cells
                    deleted_cells = {}

                    # Iterate through the current cells
                    for current_cell_md5, current_cell in self._current_cells.items():

                        # Remove the cell from the added cells if it was already pre-existing
                        if current_cell_md5 in added_cells:
                            del added_cells[current_cell_md5]

                        # The cell was in the previously current cells but now deleted
                        else:
                            deleted_cells[current_cell_md5] = current_cell

                    # Set the current cells to this versions cells
                    self._current_cells = cells

                    """

                    At this point we have the following two dictionaries:
                    added_cells:    All of the cells that were found to be new in this version for this table/index.
                    deleted_cells:  All of the cells that were found to be deleted in this version for this table/index.

                    The current cells are set back to the cells for future version iterations to compare against.  This
                    is set to the whole dictionary of cells and not the added cells since pre-existing cells can carry
                    over into consecutive versions.

                    """

                    if self._page_type == PAGE_TYPE.B_TREE_TABLE_LEAF:

                        # Organize a added cells dictionary keyed off of row id
                        added_cells_by_row_id = {added_cell.row_id: added_cell for added_cell in added_cells.values()}

                        # Get the row ids of the cells that were updated by checking against the deleted cells
                        updated_cell_row_ids = [deleted_cell.row_id for deleted_cell in deleted_cells.values()
                                                if deleted_cell.row_id in added_cells_by_row_id]

                        # Get the cells that might possibly have been updated by comparing the row ids
                        updated_cells = {updated_cell.md5_hex_digest: updated_cell
                                         for updated_cell in added_cells.values()
                                         if updated_cell.row_id in updated_cell_row_ids}

                        # Update the deleted cells to remove any possibly updated cells just determined
                        deleted_cells = {deleted_cell.md5_hex_digest: deleted_cell
                                         for deleted_cell in deleted_cells.values()
                                         if deleted_cell.row_id not in updated_cell_row_ids}

                        # Before we can set the added cells, we need to remove the updated cells detected above
                        added_cells = {added_cell.md5_hex_digest: added_cell
                                       for added_cell in added_cells.values()
                                       if added_cell.md5_hex_digest not in updated_cells}

                        # Set the added, updated, and deleted cells
                        commit.added_cells = added_cells
                        commit.updated_cells = updated_cells
                        commit.deleted_cells = deleted_cells

                        """

                        Right now we only carve if the signature is specified and only from pages that were updated in
                        this particular b-tree in this version.

                        Note:  Once index page carving is implemented this section will need to be updated to correctly
                               address it.

                        """

                        if self._signature:
                            log_message = "Carving table master schema entry name: {} for page type: {} for version: " \
                                          "{} with root page: {} between versions {} and {} over b-tree page " \
                                          "numbers: {} with updated b-tree pages: {}."
                            log_message = log_message.format(self._signature.name, self._page_type,
                                                             self._current_version_number,
                                                             root_page_number, self._parser_starting_version_number,
                                                             self._parser_ending_version_number,
                                                             self._current_b_tree_page_numbers,
                                                             updated_b_tree_page_numbers)
                            getLogger(LOGGER_NAME).debug(log_message)

                            # Initialize the carved cells
                            carved_cells = []

                            b_tree_pages_by_number = {b_tree_page.number: b_tree_page for b_tree_page in b_tree_pages}

                            for updated_b_tree_page_number in updated_b_tree_page_numbers:

                                page = b_tree_pages_by_number[updated_b_tree_page_number]

                                # For carving freeblocks make sure the page is a b-tree page and not overflow
                                if isinstance(page, BTreePage):
                                    carvings = SignatureCarver.carve_freeblocks(version, CELL_SOURCE.B_TREE,
                                                                                page.freeblocks, self._signature)
                                    carved_cells.extend(carvings)

                                # Carve unallocated space
                                carvings = SignatureCarver.carve_unallocated_space(version, CELL_SOURCE.B_TREE,
                                                                                   updated_b_tree_page_number,
                                                                                   page.unallocated_space_start_offset,
                                                                                   page.unallocated_space,
                                                                                   self._signature)
                                carved_cells.extend(carvings)

                            # Remove all carved cells that may be duplicates from previous version carvings
                            carved_cells = {carved_cell.md5_hex_digest: carved_cell for carved_cell in carved_cells
                                            if carved_cell.md5_hex_digest not in self._carved_cell_md5_hex_digests}

                            # Update the carved cells in the commit object
                            commit.carved_cells.update(carved_cells)

                            # Update the carved cell md5 hex digests
                            self._carved_cell_md5_hex_digests.extend([cell_md5_hex_digest
                                                                      for cell_md5_hex_digest in carved_cells.keys()])

                    elif self._page_type == PAGE_TYPE.B_TREE_INDEX_LEAF:

                        # Set the added cells
                        commit.added_cells = added_cells

                        # As noted above, we will not define updates for index cells yet so just set the deleted cells
                        commit.deleted_cells = deleted_cells

                    else:
                        log_message = "Invalid page type: {} found for version: {} iterating between versions {} " \
                                      "and {} over b-tree page numbers: {} with updated b-tree pages: {}."
                        log_message = log_message.format(self._page_type, self._current_version_number,
                                                         self._parser_starting_version_number,
                                                         self._parser_ending_version_number,
                                                         self._current_b_tree_page_numbers,
                                                         updated_b_tree_page_numbers)
                        getLogger(LOGGER_NAME).error(log_message)
                        raise VersionParsingError(log_message)

                """

                Note:  The outer class checks on if the signature is defined in relation to the carving of freelist
                       pages being set and handles it accordingly.  Here we can assume that the signature is defined
                       if we are carving freelist pages.

                """

                # See if we are also
                if self._carve_freelist_pages:

                    freelist_pages_updated = False

                    # Check if this is the first version to be investigated
                    if self._current_version_number == self._parser_starting_version_number:
                        freelist_pages_updated = True

                    # Check if the freelist pages were modified in this version
                    elif version.freelist_pages_modified:
                        freelist_pages_updated = True

                    # Carve the freelist pages if any were updated
                    if freelist_pages_updated:

                        """

                        Note:  We only have to worry about caring the B_TREE_TABLE_LEAF pages right now since this is
                               the only page really supported in carving so far.  The super class already prints the
                               needed warnings that carving will not occur if it is an B_TREE_INDEX_LEAF page.

                        Note:  As also stated above the signature by this point will be set.

                        """

                        if self._page_type == PAGE_TYPE.B_TREE_TABLE_LEAF:

                            # Populate the updated freelist pages into a dictionary keyed by page number
                            updated_freelist_pages = {}
                            freelist_trunk_page = version.first_freelist_trunk_page
                            while freelist_trunk_page:
                                if freelist_trunk_page.number in version.updated_page_numbers:
                                    updated_freelist_pages[freelist_trunk_page.number] = freelist_trunk_page
                                for freelist_leaf_page in freelist_trunk_page.freelist_leaf_pages:
                                    if freelist_leaf_page.number in version.updated_page_numbers:
                                        updated_freelist_pages[freelist_leaf_page.number] = freelist_leaf_page
                                freelist_trunk_page = freelist_trunk_page.next_freelist_trunk_page

                            # Update the commit object
                            commit.freelist_pages_carved = True
                            commit.updated_freelist_page_numbers = updated_freelist_pages.keys()

                            log_message = "Carving freelist pages for table master schema entry name: {} " \
                                          "for page type: {} for version: {} with root page: {} between versions {} " \
                                          "and {} over updated freelist pages: {}."
                            log_message = log_message.format(self._signature.name, self._page_type,
                                                             self._current_version_number,
                                                             root_page_number, self._parser_starting_version_number,
                                                             self._parser_ending_version_number,
                                                             updated_freelist_pages.keys())
                            getLogger(LOGGER_NAME).debug(log_message)

                            # Initialize the carved cells
                            carved_cells = []

                            for freelist_page_number, freelist_page in updated_freelist_pages.items():

                                # Carve unallocated space
                                carvings = SignatureCarver.carve_unallocated_space(version, CELL_SOURCE.FREELIST,
                                                                                   freelist_page_number,
                                                                                   freelist_page.
                                                                                   unallocated_space_start_offset,
                                                                                   freelist_page.unallocated_space,
                                                                                   self._signature)

                                carved_cells.extend(carvings)

                            # Remove all carved cells that may be duplicates from previous version carvings
                            carved_cells = {carved_cell.md5_hex_digest: carved_cell for carved_cell in carved_cells
                                            if carved_cell.md5_hex_digest not in self._carved_cell_md5_hex_digests}

                            # Update the carved cells in the commit object
                            commit.carved_cells.update(carved_cells)

                            # Update the carved cell md5 hex digests
                            self._carved_cell_md5_hex_digests.extend([cell_md5_hex_digest
                                                                     for cell_md5_hex_digest in carved_cells.keys()])

                # Increment the current version number
                self._current_version_number += 1

                # Return the commit object
                return commit

            else:
                raise StopIteration()

    class ReviewVersionParserIterator(object):

        """

        This iterator is used when the version history is in review mode (created with excluded write ahead log
        frames).  It iterates over the in-scope versions (the base database version and every committed version)
        for an in-scope table and produces a Commit for every one of those versions.

        Each commit produced holds an evidence status of one of the following:

        snapshot:  The commit holds the full contents of the table in the added cells.  This is used for the first
                   usable version as well as the first usable version after a gap since there is no adjacent
                   verified version to compare against.

        delta:     The commit holds the differences of the table against the previous adjacent usable version.
                   A commit is produced even when no changes were found between the two versions.

        gap:       The table could not be verified for the version since one or more of the pages it relies on
                   originated from an excluded frame.  The commit holds no rows and no comparison is made across
                   the gap.

        Delta comparison is aligned by row id on the complete record payload bytes (the full record including
        overflow chains, even when a chain spans commits).  A changed payload produces exactly one updated cell
        holding the new row and is never split into a delete plus an add; a page relocation, a rewrite of
        identical bytes, or a change that nets back to the same payload is not an update.  Rows whose overflow
        chain page numbers and page source versions are unchanged reuse their prior payload digest without
        re-reading the overflow payloads.  The iterator retains only the adjacent usable version's lightweight
        row manifests and hashes plus the cells emitted in the current commit.

        A new iterator is created every time the version history parser is iterated so re-iterating the parser or
        iterating multiple iterators of the same parser in an interleaved fashion produces the same results.
        Iterators belonging to different version histories (different excluded frame sets) are independent and
        their results depend only on their own history and version.

        """

        def __init__(self, name, versions, page_type, in_scope_version_numbers,
                     root_page_number_version_index, gap_version_numbers):
            self._name = name
            self._versions = versions
            self._page_type = page_type
            self._in_scope_version_numbers = in_scope_version_numbers
            self._root_page_number_version_index = root_page_number_version_index
            self._gap_version_numbers = gap_version_numbers

            # The manifest and complete record payload digests of the previous adjacent usable version.  These hold
            # only lightweight chain descriptors and hashes; full cells are materialized only for the rows emitted
            # in a commit so the iterator keeps at most the adjacent versions' row content in flight.
            self._previous_version_number = None
            self._previous_rows_by_row_id = {}
            self._previous_payload_md5_by_row_id = {}

            # Initialize the current b-tree page numbers
            self._current_b_tree_page_numbers = []

            # The first usable version is always a snapshot along with the first usable version after a gap
            self._snapshot_required = True

            self._current_position = 0

        def __iter__(self):
            return self

        def __next__(self):
            return self.next()

        @staticmethod
        def _materialize_row(version, light_row, leaf_page_cache=None):

            """

            Materialize the full TableLeafCell (including its complete overflow chain and record columns) for a
            lightweight manifest row in the given version.  The leaf page bytes are cached per scan so multiple
            rows on the same leaf page share one read.

            """

            leaf_page_number = light_row.leaf_page_number

            if leaf_page_cache is not None and leaf_page_number in leaf_page_cache:
                page = leaf_page_cache[leaf_page_number]
            else:
                page = version.get_page_data(leaf_page_number)
                if leaf_page_cache is not None:
                    leaf_page_cache[leaf_page_number] = page

            page_version_number = version.page_version_index[leaf_page_number]
            file_offset = version.get_page_offset(leaf_page_number) + light_row.cell_offset

            return TableLeafCell(version, page_version_number, file_offset, leaf_page_number, page,
                                 light_row.cell_index, light_row.cell_offset)

        def next(self):

            if self._current_position >= len(self._in_scope_version_numbers):
                raise StopIteration()

            version_number = self._in_scope_version_numbers[self._current_position]
            self._current_position += 1

            version = self._versions[version_number]
            root_page_number = self._root_page_number_version_index[version_number]

            # Create the commit object
            commit = Commit(self._name, version.file_type, version_number, version.database_text_encoding,
                            self._page_type, root_page_number, self._current_b_tree_page_numbers)

            """

            A version with a gap produces a commit with no rows and the comparison state is reset since no
            comparison can be made across a gap.  The next usable version will be a snapshot.

            """

            if version_number in self._gap_version_numbers:
                commit.evidence_status = EVIDENCE_STATUS.GAP
                self._previous_version_number = None
                self._previous_rows_by_row_id = {}
                self._previous_payload_md5_by_row_id = {}
                self._current_b_tree_page_numbers = []
                self._snapshot_required = True
                return commit

            if self._page_type != PAGE_TYPE.B_TREE_TABLE_LEAF:
                log_message = "Invalid page type: {} found for version: {} in review mode.  Only ordinary rowid " \
                              "tables with page type: {} are supported in review mode."
                log_message = log_message.format(self._page_type, version_number, PAGE_TYPE.B_TREE_TABLE_LEAF)
                getLogger(LOGGER_NAME).error(log_message)
                raise VersionParsingError(log_message)

            """

            Build the lightweight row manifest for this version.  The manifest records each row id with the leaf
            cell location, the digest of the in-page record prefix, and the ordered overflow chain page numbers
            with the source version each page is visible from.  Overflow payload bytes are not read here.

            """

            light_rows, b_tree_page_numbers = scan_table_leaf_rows(version, root_page_number)
            current_rows_by_row_id = {light_row.row_id: light_row for light_row in light_rows}

            # Update the b-tree page numbers in the commit record
            self._current_b_tree_page_numbers = b_tree_page_numbers
            commit.b_tree_page_numbers = b_tree_page_numbers

            updated_b_tree_page_numbers = [page_number for page_number in b_tree_page_numbers
                                           if page_number in version.updated_b_tree_page_numbers]

            # Set the updated b-tree page numbers in the commit object
            commit.updated_b_tree_page_numbers = updated_b_tree_page_numbers

            # Leaf page bytes are shared by the rows materialized from the same leaf page during this version
            leaf_page_cache = {}

            if self._snapshot_required:

                """

                The first usable version and the first usable version after a gap are snapshots and hold the full
                contents of the table in the added cells.  Every row is materialized with its complete record
                payload (including any overflow chain).

                """

                commit.evidence_status = EVIDENCE_STATUS.SNAPSHOT

                added_cells = {}
                payload_md5_by_row_id = {}

                for row_id in sorted(current_rows_by_row_id):
                    light_row = current_rows_by_row_id[row_id]
                    cell = self._materialize_row(version, light_row, leaf_page_cache)
                    added_cells[cell.md5_hex_digest] = cell
                    payload_md5_by_row_id[row_id] = cell.payload.md5_hex_digest

                commit.added_cells = added_cells

                self._previous_version_number = version_number
                self._previous_rows_by_row_id = current_rows_by_row_id
                self._previous_payload_md5_by_row_id = payload_md5_by_row_id
                self._snapshot_required = False

                return commit

            """

            Adjacent usable versions are compared by row id using the complete record payload bytes (the record
            content including every overflow page) rather than the md5 of the on-page cell bytes.  This keeps an
            overflow-only rewrite (where the leaf cell and its md5 are unchanged but the long field content on
            overflow pages changed) aligned as an update.  A row is reported as updated at most once with the new
            cell and is never also recorded as deleted and added.

            When a row's manifest descriptor is unchanged (the in-page record prefix digest and every overflow
            chain page number with its source version are the same), the complete payload is assembled from the
            same immutable page artifacts and is therefore identical; the previously computed payload digest is
            reused and the overflow page payloads are not re-read for the comparison.  A changed descriptor is
            materialized so the complete payload bytes can be compared directly; a descriptor change that yields
            the same payload (a page rewrite of identical bytes or a relocated chain with the same content) is
            not an update.

            """

            commit.evidence_status = EVIDENCE_STATUS.DELTA

            added_cells = {}
            updated_cells = {}
            deleted_cells = {}
            payload_md5_by_row_id = {}

            for row_id, light_row in current_rows_by_row_id.items():

                previous_light_row = self._previous_rows_by_row_id.get(row_id)

                if previous_light_row is None:

                    # The row id did not exist in the previous usable version: it is added with its full new row.
                    cell = self._materialize_row(version, light_row, leaf_page_cache)
                    added_cells[cell.md5_hex_digest] = cell
                    payload_md5_by_row_id[row_id] = cell.payload.md5_hex_digest
                    continue

                if light_row.descriptor == previous_light_row.descriptor:

                    # Proven identical complete payload from unchanged chain topology and page sources.  Do not
                    # re-read the overflow payloads for this row; carry the prior complete payload digest forward.
                    payload_md5_by_row_id[row_id] = self._previous_payload_md5_by_row_id[row_id]
                    continue

                # The payload sources changed: materialize the new row to reconstruct the complete record payload
                # (including cross-commit overflow chains) and obtain the cell emitted in the commit.
                cell = self._materialize_row(version, light_row, leaf_page_cache)
                current_payload_md5 = cell.payload.md5_hex_digest
                payload_md5_by_row_id[row_id] = current_payload_md5

                if current_payload_md5 != self._previous_payload_md5_by_row_id.get(row_id):

                    # Same row id whose complete record payload bytes changed: place the new row once in updated
                    # cells.  It is excluded from added and deleted below by construction.
                    updated_cells[cell.md5_hex_digest] = cell

            # Row ids present in the previous usable version but absent in this one are deleted.  Materialize the
            # old row through the previous version so the deleted cell carries the previous version metadata and
            # its complete column values.
            previous_version = self._versions[self._previous_version_number]
            previous_leaf_page_cache = {}

            for row_id, previous_light_row in self._previous_rows_by_row_id.items():

                if row_id not in current_rows_by_row_id:
                    cell = self._materialize_row(previous_version, previous_light_row,
                                                 previous_leaf_page_cache)
                    deleted_cells[cell.md5_hex_digest] = cell

            # Set the added, updated, and deleted cells
            commit.added_cells = added_cells
            commit.updated_cells = updated_cells
            commit.deleted_cells = deleted_cells

            # The manifests and payload digests of this version become the adjacent previous state for the next
            # usable version comparison.  The full cells emitted in the commit are not retained by the iterator.
            self._previous_version_number = version_number
            self._previous_rows_by_row_id = current_rows_by_row_id
            self._previous_payload_md5_by_row_id = payload_md5_by_row_id

            # Return the commit object
            return commit


class Commit(object):

    def __init__(self, name, file_type, version_number, database_text_encoding, page_type, root_page_number,
                 b_tree_page_numbers, updated_b_tree_page_numbers=None, freelist_pages_carved=False,
                 updated_freelist_page_numbers=None):

        """



        Note:  This may not be updated in the case where carved cells were found, but found to be duplicates of a
               previous commit and therefore removed.

        :param name:
        :param file_type:
        :param version_number:
        :param database_text_encoding:
        :param page_type:
        :param root_page_number:
        :param b_tree_page_numbers:
        :param updated_b_tree_page_numbers:
        :param freelist_pages_carved:
        :param updated_freelist_page_numbers:

        :return:

        """

        self.name = name
        self.file_type = file_type
        self.version_number = version_number
        self.database_text_encoding = database_text_encoding
        self.page_type = page_type
        self.root_page_number = root_page_number

        self.b_tree_page_numbers = b_tree_page_numbers

        self.updated_b_tree_page_numbers = updated_b_tree_page_numbers
        self.freelist_pages_carved = freelist_pages_carved
        self.updated_freelist_page_numbers = updated_freelist_page_numbers
        self.added_cells = {}
        self.deleted_cells = {}
        self.updated_cells = {}
        self.carved_cells = {}

        """

        The evidence status is only set for commits produced in review mode (where the version history was created
        with excluded write ahead log frames) and holds one of the EVIDENCE_STATUS values.  It remains None for
        commits produced outside of review mode.

        """

        self.evidence_status = None

    def __repr__(self):
        return self.__str__()

    def __str__(self):
        return self.stringify().replace('\t', '').replace('\n', ' ')

    def stringify(self, padding="", print_cells=True):
        string = padding + "Version Number: {}\n" \
                 + padding + "Database Text Encoding: {}\n" \
                 + padding + "Page Type: {}\n" \
                 + padding + "Root Page Number: {}\n" \
                 + padding + "B-Tree Page Numbers: {}\n" \
                 + padding + "Updated: {}\n" \
                 + padding + "Updated B-Tree Page Numbers: {}\n" \
                 + padding + "Freelist Pages Carved: {}\n" \
                 + padding + "Updated Freelist Page Numbers: {}\n"
        string = string.format(self.version_number,
                               self.database_text_encoding,
                               self.page_type,
                               self.root_page_number,
                               self.b_tree_page_numbers,
                               self.updated,
                               self.updated_b_tree_page_numbers,
                               self.freelist_pages_carved,
                               self.updated_freelist_page_numbers)
        if self.evidence_status is not None:
            string += padding + "Evidence Status: {}\n".format(self.evidence_status)
        if print_cells:
            for added_cell in self.added_cells.values():
                string += "\n" + padding + "Added Cell:\n{}".format(added_cell.stringify(padding + "\t"))
            for deleted_cell in self.deleted_cells.values():
                string += "\n" + padding + "Deleted Cell:\n{}".format(deleted_cell.stringify(padding + "\t"))
            for updated_cell in self.updated_cells.values():
                string += "\n" + padding + "Updated Cell:\n{}".format(updated_cell.stringify(padding + "\t"))
            for carved_cell in self.carved_cells.values():
                string += "\n" + padding + "Carved Cell:\n{}".format(carved_cell.stringify(padding + "\t"))
        return string

    @property
    def updated(self):
        return True if (self.added_cells or self.deleted_cells or self.updated_cells or self.carved_cells) else False
