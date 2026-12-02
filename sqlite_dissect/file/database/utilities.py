from binascii import hexlify
from logging import getLogger
from math import floor
from struct import unpack
from sqlite_dissect.constants import CELL_POINTER_BYTE_LENGTH
from sqlite_dissect.constants import INTERIOR_PAGE_HEADER_LENGTH
from sqlite_dissect.constants import LEAF_PAGE_HEADER_LENGTH
from sqlite_dissect.constants import LOGGER_NAME
from sqlite_dissect.constants import MASTER_PAGE_HEX_ID
from sqlite_dissect.constants import OVERFLOW_HEADER_LENGTH
from sqlite_dissect.constants import PAGE_TYPE
from sqlite_dissect.constants import POINTER_MAP_ENTRY_LENGTH
from sqlite_dissect.constants import SQLITE_DATABASE_HEADER_LENGTH
from sqlite_dissect.constants import TABLE_INTERIOR_PAGE_HEX_ID
from sqlite_dissect.constants import TABLE_LEAF_PAGE_HEX_ID
from sqlite_dissect.exception import ParsingError
from sqlite_dissect.file.database.page import IndexInteriorPage
from sqlite_dissect.file.database.page import IndexLeafPage
from sqlite_dissect.file.database.page import PointerMapPage
from sqlite_dissect.file.database.page import TableInteriorPage
from sqlite_dissect.file.database.page import TableLeafPage
from sqlite_dissect.utilities import decode_varint
from sqlite_dissect.utilities import get_md5_hash

"""

utilities.py

This script holds utility functions for dealing with database specific objects such as pages rather than more general
utility methods.

This script holds the following function(s):
aggregate_leaf_cells(b_tree_page, accounted_for_cell_md5s=None, records_only=False)
create_pointer_map_pages(version, database_size_in_pages, page_size)
get_maximum_pointer_map_entries_per_page(page_size)
get_page_numbers_and_types_from_b_tree_page(b_tree_page)
get_pages_from_b_tree_page(b_tree_page)
get_table_leaf_overflow_layout(payload_byte_size, page_size)
scan_table_leaf_rows(version, root_page_number)

This script holds the following object(s):
LightTableRow

"""


def aggregate_leaf_cells(b_tree_page, accounted_for_cell_md5s=None, payloads_only=False):

    """

    This function will parse through all records across all leaf pages in a b-tree recursively and return a total
    number of cells found along with a dictionary of cells where the dictionary is in the form of:
    cells[CELL_MD5_HEX_DIGEST] = cell.  Therefore, without the accounted for cell md5s specified,
    the number of cells will match the length of the records dictionary.

    If the accounted for cell md5s field is set with entries, then those entries will be ignored from the dictionary
    but the number of cells will include the number of accounted for cell md5s in it.  Therefore, with the accounted
    for cell md5s specified, the number of cells will match the length of the records dictionary + the number of
    accounted for cell md5s found.

    If the payloads only flag is specified, the dictionary will only contain payloads (ie. records) and not the cells:
    cells[CELL_MD5_HEX_DIGEST] = cell.payload.

    Note:  As this function name implies, this only parses through the leaf pages of table and index b-tree pages.
           Cells of interior pages will be not be handled by this function.

    :param b_tree_page:
    :param accounted_for_cell_md5s:
    :param payloads_only:

    :return: tuple(number_of_records, records)

    :raise:

    """

    accounted_for_cell_md5s = set() if accounted_for_cell_md5s is None else accounted_for_cell_md5s

    number_of_cells = 0
    cells = {}

    if isinstance(b_tree_page, TableLeafPage) or isinstance(b_tree_page, IndexLeafPage):

        number_of_cells += len(b_tree_page.cells)

        if payloads_only:
            for cell in b_tree_page.cells:
                if cell.md5_hex_digest not in accounted_for_cell_md5s:
                    accounted_for_cell_md5s.add(cell.md5_hex_digest)
                    cells[cell.md5_hex_digest] = cell.payload
        else:
            for cell in b_tree_page.cells:
                if cell.md5_hex_digest not in accounted_for_cell_md5s:
                    accounted_for_cell_md5s.add(cell.md5_hex_digest)
                    cells[cell.md5_hex_digest] = cell

    elif isinstance(b_tree_page, TableInteriorPage) or isinstance(b_tree_page, IndexInteriorPage):

        right_most_page_number_of_records, right_most_page_records = aggregate_leaf_cells(b_tree_page.right_most_page,
                                                                                          accounted_for_cell_md5s,
                                                                                          payloads_only)
        number_of_cells += right_most_page_number_of_records
        cells.update(right_most_page_records)

        for cell in b_tree_page.cells:

            left_child_page_number_of_records, left_child_page_records = aggregate_leaf_cells(cell.left_child_page,
                                                                                              accounted_for_cell_md5s,
                                                                                              payloads_only)
            number_of_cells += left_child_page_number_of_records
            cells.update(left_child_page_records)

    else:

        log_message = "Invalid page type found: {} to aggregate cells on.".format(type(b_tree_page))
        getLogger(LOGGER_NAME).error(log_message)
        raise ValueError(log_message)

    return number_of_cells, cells


def create_pointer_map_pages(version, database_size_in_pages, page_size):

    """



    Note:  When calling this function, the caller should have already determined if pointer map pages exist in the file
           they are parsing or not.  This can be done by checking the largest root b-tree page number exists in the
           database header.  If it does not exist, then pointer map pages are not enabled.  This function does not
           have any way nor need to check that field and solely computes what the pointer map pages would be off of
           the database size in pages and page size.

    :param version:
    :param database_size_in_pages:
    :param page_size:

    :return:

    """

    logger = getLogger(LOGGER_NAME)

    maximum_entries_per_page = get_maximum_pointer_map_entries_per_page(page_size)

    number_of_pointer_map_pages = 1
    if database_size_in_pages - 2 > maximum_entries_per_page:
        database_pages_left = database_size_in_pages - 2 - maximum_entries_per_page
        while database_pages_left > 0:
            database_pages_left -= maximum_entries_per_page - 1
            number_of_pointer_map_pages += 1

    pointer_map_pages = []
    pointer_map_page_number = 2
    number_of_pointer_map_pages = 0
    while pointer_map_page_number < database_size_in_pages:

        number_of_pointer_map_pages += 1
        entries = number_of_pointer_map_pages * maximum_entries_per_page
        next_pointer_map_page_number = entries + 2 + number_of_pointer_map_pages

        number_of_entries = maximum_entries_per_page
        if next_pointer_map_page_number > database_size_in_pages:
            previous_entries = ((number_of_pointer_map_pages - 1) * maximum_entries_per_page)
            number_of_entries = database_size_in_pages - previous_entries - number_of_pointer_map_pages - 1

        pointer_map_pages.append(PointerMapPage(version, pointer_map_page_number, number_of_entries))
        pointer_map_page_number = next_pointer_map_page_number

        if pointer_map_page_number == database_size_in_pages:
            log_message = "The next pointer map page number: {} is equal to the database size in pages: {} " \
                          "for version: {} resulting in erroneous pointer map pages."
            log_message = log_message.format(pointer_map_page_number, database_size_in_pages, version.version_number)
            logger.error(log_message)
            raise ParsingError(log_message)

    """

    Iterate through the pointer map pages that were created and tally up all the pointer map pages along with their
    pointer map entries.  This total should match the total number of pages in the database.

    Note:  The first pointer map page in the database is page 2 and therefore the root page always appears before the
           first pointer map page at page 2.  Below the calculated database pages starts at one to account for the root
           database page.

    """

    calculated_database_pages = 1
    for pointer_map_page in pointer_map_pages:
        calculated_database_pages += 1
        calculated_database_pages += pointer_map_page.number_of_entries

    if calculated_database_pages != database_size_in_pages:
        log_message = "The calculated number of database pages from the pointer map pages: {} does not equal the " \
                      "database size in pages: {} for version: {}."
        log_message = log_message.format(calculated_database_pages, database_size_in_pages, version.version_number)
        logger.error(log_message)
        raise ParsingError(log_message)

    return pointer_map_pages


def get_maximum_pointer_map_entries_per_page(page_size):
    return int(floor(float(page_size)/POINTER_MAP_ENTRY_LENGTH))


def get_page_numbers_and_types_from_b_tree_page(b_tree_page):

    logger = getLogger(LOGGER_NAME)

    b_tree_page_numbers = {}

    if isinstance(b_tree_page, TableLeafPage):
        b_tree_page_numbers[b_tree_page.number] = PAGE_TYPE.B_TREE_TABLE_LEAF
    elif isinstance(b_tree_page, IndexLeafPage):
        b_tree_page_numbers[b_tree_page.number] = PAGE_TYPE.B_TREE_INDEX_LEAF
    elif isinstance(b_tree_page, TableInteriorPage):
        b_tree_page_numbers[b_tree_page.number] = PAGE_TYPE.B_TREE_TABLE_INTERIOR
        b_tree_page_numbers.update(get_page_numbers_and_types_from_b_tree_page(b_tree_page.right_most_page))
        for b_tree_cell in b_tree_page.cells:
            b_tree_page_numbers.update(get_page_numbers_and_types_from_b_tree_page(b_tree_cell.left_child_page))
    elif isinstance(b_tree_page, IndexInteriorPage):
        b_tree_page_numbers[b_tree_page.number] = PAGE_TYPE.B_TREE_INDEX_INTERIOR
        b_tree_page_numbers.update(get_page_numbers_and_types_from_b_tree_page(b_tree_page.right_most_page))
        for b_tree_cell in b_tree_page.cells:
            b_tree_page_numbers.update(get_page_numbers_and_types_from_b_tree_page(b_tree_cell.left_child_page))
    else:
        log_message = "The b-tree page is not a BTreePage object but has a type of: {}."
        log_message = log_message.format(type(b_tree_page))
        logger.error(log_message)
        raise ValueError(log_message)

    if not isinstance(b_tree_page, TableInteriorPage):
        for cell in b_tree_page.cells:
            if cell.has_overflow:
                overflow_page = cell.overflow_pages[cell.overflow_page_number]
                b_tree_page_numbers[overflow_page.number] = PAGE_TYPE.OVERFLOW
                while overflow_page.next_overflow_page_number:
                    overflow_page = cell.overflow_pages[overflow_page.next_overflow_page_number]
                    b_tree_page_numbers[overflow_page.number] = PAGE_TYPE.OVERFLOW

    return b_tree_page_numbers


def get_pages_from_b_tree_page(b_tree_page):

    """



    Note:  The b-tree page sent in is included in the return result.

    :param b_tree_page:

    :return:

    """

    logger = getLogger(LOGGER_NAME)

    b_tree_pages = []

    if isinstance(b_tree_page, TableLeafPage) or isinstance(b_tree_page, IndexLeafPage):
        b_tree_pages.append(b_tree_page)
    elif isinstance(b_tree_page, TableInteriorPage) or isinstance(b_tree_page, IndexInteriorPage):
        b_tree_pages.append(b_tree_page)
        b_tree_pages.extend(get_pages_from_b_tree_page(b_tree_page.right_most_page))
        for b_tree_cell in b_tree_page.cells:
            b_tree_pages.extend(get_pages_from_b_tree_page(b_tree_cell.left_child_page))
    else:
        log_message = "The b-tree page is not a BTreePage object but has a type of: {}."
        log_message = log_message.format(type(b_tree_page))
        logger.error(log_message)
        raise ValueError(log_message)

    if not isinstance(b_tree_page, TableInteriorPage):
        for cell in b_tree_page.cells:
            if cell.has_overflow:
                overflow_page = cell.overflow_pages[cell.overflow_page_number]
                b_tree_pages.append(overflow_page)
                while overflow_page.next_overflow_page_number:
                    overflow_page = cell.overflow_pages[overflow_page.next_overflow_page_number]
                    b_tree_pages.append(overflow_page)

    return b_tree_pages


def get_table_leaf_overflow_layout(payload_byte_size, page_size):

    """

    Calculate how many bytes of a table leaf cell record payload are stored on the leaf page and whether the
    remaining bytes use an overflow chain.  This mirrors the calculation performed by TableLeafCell and is kept
    here so lightweight row manifest scans can use the same layout without constructing full cells.

    :param payload_byte_size: int  The record payload byte size (p) from the leaf cell.
    :param page_size: int  The database page size (u).

    :return: tuple(bytes_on_first_page, has_overflow, overflow_byte_size)

    """

    u = int(page_size)
    p = int(payload_byte_size)

    if p <= u - 35:
        return p, False, 0

    m = int((((u - 12) * 32) / 255) - 23)
    bytes_on_first_page = m + ((p - m) % (u - 4))
    if bytes_on_first_page > u - 35:
        bytes_on_first_page = m

    return bytes_on_first_page, True, p - bytes_on_first_page


class LightTableRow(object):

    """

    A lightweight manifest entry for one row (identified by its row id) of an ordinary rowid table in a specific
    version.  It records only what is needed to locate the row's leaf cell and to prove where the bytes of the
    complete record payload come from:

      * the leaf page number, cell pointer index and in-page offset,
      * the payload size and the number of payload bytes stored on the leaf page,
      * an md5 digest of the in-page payload bytes (the record prefix),
      * the ordered overflow chain page numbers together with the source version each page was read from.

    The payload bytes held on overflow pages are not read while building the manifest; walking the chain only
    reads the four byte next-overflow-page pointer from each overflow page.  Two manifests with equal descriptors
    assemble their complete record payload from the same immutable source artifacts and therefore have identical
    complete payload bytes without re-reading the overflow payloads.

    """

    def __init__(self, row_id, leaf_page_number, cell_index, cell_offset, payload_byte_size,
                 bytes_on_first_page, has_overflow, overflow_byte_size, leaf_payload_md5,
                 overflow_chain, overflow_source_versions):

        self.row_id = row_id
        self.leaf_page_number = leaf_page_number
        self.cell_index = cell_index
        self.cell_offset = cell_offset
        self.payload_byte_size = payload_byte_size
        self.bytes_on_first_page = bytes_on_first_page
        self.has_overflow = has_overflow
        self.overflow_byte_size = overflow_byte_size
        self.leaf_payload_md5 = leaf_payload_md5
        self.overflow_chain = tuple(overflow_chain)
        self.overflow_source_versions = tuple(overflow_source_versions)

    @property
    def descriptor(self):

        """

        The hashable identity of the complete record payload sources for this row.  It covers the record prefix
        stored in the leaf cell and every overflow chain page with the version that page originated from.  It does
        not include the leaf page number or cell offset so a row relocated to another leaf page with the same
        payload still compares equal.

        """

        return (self.payload_byte_size, self.bytes_on_first_page, self.leaf_payload_md5,
                tuple(zip(self.overflow_chain, self.overflow_source_versions)))


def scan_table_leaf_rows(version, root_page_number):

    """

    Scan the table b-tree rooted at root_page_number in the given version and return the lightweight row manifests
    along with the ordered b-tree and overflow page numbers the table relies on in this version.

    Unlike aggregate_leaf_cells this does not construct TableLeafCell/OverflowPage objects and does not read the
    payload regions of overflow pages; only leaf page bytes and the four byte chain link pointers are read.  Each
    page is read through the version interface so pages of a chain spanning commits are resolved to the content
    visible in this version.

    :param version: Version  The version (base database or committed commit record) to scan.
    :param root_page_number: int  The root page number of the ordinary rowid table.

    :return: tuple(light_rows, b_tree_page_numbers)

    """

    logger = getLogger(LOGGER_NAME)

    page_size = version.page_size
    light_rows = []
    b_tree_page_numbers = []
    visited_page_numbers = set()

    def get_page(page_number):
        return version.get_page_data(page_number)

    def get_b_tree_header_base_and_type(page):
        if page[0:1] == MASTER_PAGE_HEX_ID:
            page_type = page[SQLITE_DATABASE_HEADER_LENGTH:SQLITE_DATABASE_HEADER_LENGTH + 1]
            return SQLITE_DATABASE_HEADER_LENGTH, page_type
        return 0, page[0:1]

    def scan_leaf_cell(page, header_base, leaf_page_number, cell_index, cell_offset):

        # Cell pointer values are offsets from the start of the page (they already include the 100 byte database
        # header on the master root page), matching how TableLeafCell addresses the cell.
        cell_start_offset = cell_offset

        payload_byte_size, payload_size_varint_length = decode_varint(page, cell_start_offset)
        row_id, row_id_varint_length = decode_varint(page,
                                                     cell_start_offset + payload_size_varint_length)
        payload_offset = cell_start_offset + payload_size_varint_length + row_id_varint_length

        bytes_on_first_page, has_overflow, overflow_byte_size = get_table_leaf_overflow_layout(
            payload_byte_size, page_size)

        leaf_payload_end_offset = payload_offset + bytes_on_first_page
        leaf_payload_md5 = get_md5_hash(page[payload_offset:leaf_payload_end_offset])

        overflow_chain = []
        overflow_source_versions = []

        if has_overflow:

            overflow_root_page_number = unpack(
                ">I", page[leaf_payload_end_offset:leaf_payload_end_offset + OVERFLOW_HEADER_LENGTH])[0]

            next_overflow_page_number = overflow_root_page_number
            while next_overflow_page_number:

                overflow_chain.append(next_overflow_page_number)
                overflow_source_versions.append(version.get_page_version(next_overflow_page_number))
                b_tree_page_numbers.append(next_overflow_page_number)

                next_pointer_data = version.get_page_data(next_overflow_page_number, 0,
                                                          OVERFLOW_HEADER_LENGTH)
                next_overflow_page_number = unpack(">I", next_pointer_data[:OVERFLOW_HEADER_LENGTH])[0]

        light_rows.append(LightTableRow(row_id, leaf_page_number, cell_index, cell_offset,
                                        payload_byte_size, bytes_on_first_page, has_overflow,
                                        overflow_byte_size, leaf_payload_md5, overflow_chain,
                                        overflow_source_versions))

    def walk_b_tree_page(page_number):

        if page_number in visited_page_numbers:
            return

        visited_page_numbers.add(page_number)
        page = get_page(page_number)
        header_base, page_type = get_b_tree_header_base_and_type(page)

        if page_type == TABLE_INTERIOR_PAGE_HEX_ID:

            b_tree_page_numbers.append(page_number)

            number_of_cells_on_page = unpack(
                ">H", page[header_base + 3:header_base + 5])[0]
            cell_pointer_array_offset = header_base + INTERIOR_PAGE_HEADER_LENGTH

            right_most_pointer = unpack(
                ">I", page[header_base + 8:header_base + 12])[0]
            child_page_numbers = [right_most_pointer]

            for cell_index in range(number_of_cells_on_page):
                cell_pointer_offset = cell_pointer_array_offset + cell_index * CELL_POINTER_BYTE_LENGTH
                cell_offset = unpack(
                    ">H", page[cell_pointer_offset:cell_pointer_offset + CELL_POINTER_BYTE_LENGTH])[0]
                # Cell offsets are page-absolute (see scan_leaf_cell).
                left_child_pointer = unpack(
                    ">I", page[cell_offset:cell_offset + 4])[0]
                child_page_numbers.append(left_child_pointer)

            for child_page_number in child_page_numbers:
                walk_b_tree_page(child_page_number)

        elif page_type == TABLE_LEAF_PAGE_HEX_ID:

            b_tree_page_numbers.append(page_number)

            number_of_cells_on_page = unpack(
                ">H", page[header_base + 3:header_base + 5])[0]
            cell_pointer_array_offset = header_base + LEAF_PAGE_HEADER_LENGTH

            for cell_index in range(number_of_cells_on_page):
                cell_pointer_offset = cell_pointer_array_offset + cell_index * CELL_POINTER_BYTE_LENGTH
                cell_offset = unpack(
                    ">H", page[cell_pointer_offset:cell_pointer_offset + CELL_POINTER_BYTE_LENGTH])[0]
                scan_leaf_cell(page, header_base, page_number, cell_index, cell_offset)

        else:

            log_message = "Invalid table b-tree page type: {} found while scanning light rows for version: {} " \
                          "root page: {} page: {}."
            log_message = log_message.format(hexlify(page_type), version.version_number, root_page_number,
                                             page_number)
            logger.error(log_message)
            raise ValueError(log_message)

    walk_b_tree_page(root_page_number)

    return light_rows, b_tree_page_numbers
