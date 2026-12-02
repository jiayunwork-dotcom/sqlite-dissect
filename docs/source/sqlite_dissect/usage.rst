Usage
===================

.. code-block:: shell

    sqlite_dissect [-h] [-v] [-d OUTPUT_DIRECTORY] [-p FILE_PREFIX]
               [-e EXPORT_TYPE] [-n | -w WAL | -j ROLLBACK_JOURNAL] [-r | EXEMPTED_TABLES]
               [-s | -t] [-g] [-c] [-f] [-k] [-l LOG_LEVEL] [-i LOG_FILE] [--warnings]
               SQLITE_FILE

Basic CLI Usage
+++++++++++++++++++

.. code-block:: shell

    # When installed as a binary or package
    sqlite_dissect /path/to/sqlite.db

    # When running the Python file directly
    python entrypoint.py /path/to/sqlite.db

All Optional CLI Arguments
++++++++++++++++++++++++++

.. list-table::
    :widths: 25 25 50
    :header-rows: 1

    * - Argument
      - Flag
      - Description
    * - --help
      - -h
      - show this help message and exit
    * - --version
      - -v
      - display the version of SQLite Dissect
    * - --directory DIRECTORY
      - -d DIRECTORY
      - directory to write output to (must be specified for outputs other than console text)
    * - --file-prefix PREFIX
      - -p PREFIX
      - the file prefix to use on output files, default is the name of the SQLite file (the directory for output must be specified)
    * - --export FORMATS
      - -e FORMATS
      - the format(s) to export to {text, csv, sqlite, xlsx, case} (text written to console if -d is not specified). Multiple space-delimited formats are permitted eg -e sqlite csv xlsx.
    * - --no-journal
      - -n
      - turn off automatic detection of journal files
    * - --wal WAL
      - -w WAL
      - the WAL file to use instead of searching the SQLite file directory by default
    * - --rollback-journal JOURNAL
      - -j JOURNAL
      - the rollback journal file to use instead of searching the SQLite file directory by default (under development, currently only outputs to csv, output directory needs to be specified)
    * - --exempted-tables TABLES
      - -r TABLES
      - comma-delimited string of tables [table1,table2,table3] to exempt (only implemented and allowed for rollback journal parsing currently) ex.) table1,table2,table3
    * - --schema
      - -s
      - output the schema to console, the initial schema found in the main database file
    * - --schema-history
      - -t
      - output the schema history to console, prints the --schema information and write-head log changes
    * - --signatures
      - -g
      - output the signatures generated to console
    * - --carve
      - -c
      - carves and recovers table data
    * - --carve-freelists
      - -f
      - carves freelist pages (carving must be enabled, under development)
    * - --tables TABLES
      - -b TABLES
      - specified comma-delimited string of tables [table1,table2,table3] to carve ex.) table1,table2,table3
    * - --disable-strict-format-checking
      - -k
      - disable strict format checks for SQLite databases (this may result in improperly parsed SQLite files)
    * - --log-level LEVEL
      - -l LEVEL
      - level to log messages at {critical, error, warning, info, debug, off}
    * - --log-file FILE
      - -i FILE
      - log file to write too, default is to write to console, ignored if log level set to off (appends if file already exists)
    * - --warnings
      -
      - enable runtime warnings

Command Line Configuration
+++++++++++++++++++++++++++
Print the version:

.. code-block:: shell

    sqlite_dissect --version

Parse a SQLite database and print the outputs to the screen:

.. code-block:: shell

    sqlite_dissect [SQLITE_FILE]

Parse a SQLite database and print schema history to a SQLite output file:

.. code-block:: shell

    sqlite_dissect [SQLITE_FILE] \
            --schema-history \
            -d [OUTPUT_DIRECTORY] \
            -e sqlite

Parse a SQLite database and print the output to a SQLite file along with printing signatures and carving entries:

.. code-block:: shell

    sqlite_dissect [SQLITE_FILE] \
            --signatures \
            -d [OUTPUT_DIRECTORY] \
            -e sqlite \
            --carve

Parse a SQLite database and print the output to a SQLite file and carving entries, including freelists, for specific tables:

.. code-block:: shell

    sqlite_dissect [SQLITE_FILE] \
            -d [OUTPUT_DIRECTORY] \
            -e sqlite \
            --carve \
            --carve-freelists \
            -b [TABLES]

Parse a SQLite database file and print the output to a xlsx workbook along with generating signatures and carving entries. The schema history (schema updates throughout the WAL included if a WAL file detected) and signatures will be printed to standard output. The log level will be set to debug and all log messages will be output to the specified log file.

.. code-block:: shell

    sqlite_dissect [SQLITE_FILE] \
            -d [OUTPUT_DIRECTORY] \
            -e xlsx --schema-history \
            --carve \
            --signatures \
            --log-level debug \
            -i [LOG_FILE]

Parse a SQLite database file along with a specified rollback journal file and send the output to CSV files.
(CSV is the only output option currently implemented for rollback journal files.)

.. code-block:: shell

    sqlite_dissect [SQLITE_FILE] \
            -d [OUTPUT_DIRECTORY] \
            -e csv \
            --carve \
            -j [ROLLBACK_JOURNAL]

File-Based Configuration
++++++++++++++++++++++++++
SQLite Dissect can optionally be configured with configuration files that are provided using the CLI argument `--config`

The format for the configuration file is as follows:

.. code-block:: shell

    # this is a comment
    ; this is also a comment (.ini style)
    ---            # lines that start with --- are ignored (yaml style)
    -------------------
    [section]      # .ini-style section names are treated as comments

    # how to specify a key-value pair (all of these are equivalent):
    name value     # key is case sensitive: "Name" isn't "name"
    name = value   # (.ini style)  (white space is ignored, so name = value same as name=value)
    name: value    # (yaml style)
    --name value   # (argparse style)

    # how to set a flag arg (eg. arg which has action="store_true")
    --name
    name
    name = True    # "True" and "true" are the same

    # how to specify a list arg (eg. arg which has action="append")
    fruit = [apple, orange, lemon]
    indexes = [1, 12, 35 , 40]


For example:

.. code-block:: shell

    [export]
    directory=/path/to/output
    export=[text, sqlite, case]

Environment Variable Configuration
++++++++++++++++++++++++++++++++++++
SQLite Dissect can also be configured using environment variables with the prefixed version of the argument flag.

For example:

.. code-block:: shell

    export SQLD_DIRECTORY=/path/to/output
    export SQLD_EXPORT_TYPE="[text, sqlite, case]"

Review Mode and Overflow Chain Alignment
++++++++++++++++++++++++++++++++++++++++

The version history API can be created in review mode by passing a collection of WAL frame indices to exclude
(where the first frame in the WAL is index ``0``).  Passing an empty collection (for example ``excluded_frames=[]``)
enables review mode with no frames excluded; passing ``None`` (the default) keeps the standard behavior unchanged.

.. code-block:: python

    import sqlite_dissect.interface as sqlite_interface

    database = sqlite_interface.create_database("/path/to/version_history_test.sqlite")
    wal = sqlite_interface.create_write_ahead_log("/path/to/version_history_test.sqlite-wal")
    history = sqlite_interface.create_version_history(database, wal, excluded_frames={0})

In review mode only the base database version and the committed versions are in scope, and only ordinary rowid
tables that exist in the main database with an unchanged structure and root page number across the in-scope
versions can be queried or iterated.  A table has a gap in a version when any b-tree page or row overflow page it
relies on in that version originated from an excluded frame.  Point queries for a gapped table raise
``UnverifiedTableError``; the iterator emits a ``gap`` commit with no rows and the next usable version is a
``snapshot``.

``select_all_from_table(name, history.versions[n])`` reconstructs the complete column values of version ``n``.
Every page of an overflow chain is read through the version being queried, so a chain whose pages originate from
different commits is assembled from the content visible at version ``n`` rather than requiring all chain pages to
share one source version.

The review iterator (``get_version_history_iterator(name, history)``) compares adjacent usable versions by row id
on the complete record payload bytes, including all overflow content:

* When the same row id's complete payload bytes change, the new row is placed exactly once in
  ``commit.updated_cells``; it is never reported as both a deletion and an addition.
* Relocating a row to another leaf page, rewriting identical bytes, or a change that nets back to the same payload
  is not an update.
* Rows whose overflow chain page numbers and per-page source versions are unchanged reuse the prior payload
  digest without re-reading the overflow payloads.  The iterator keeps only the adjacent usable version's
  lightweight row manifests and hashes plus the cells emitted in the current commit.

The existing CSV exporter writes the iterator results directly:

.. code-block:: python

    sqlite_interface.export_table_or_index_version_history_to_csv(
        "export-prefix", "/path/to/output", history, "table_name")

The data CSV contains ``Snapshot``/``Added``/``Updated``/``Deleted`` rows consistent with the iterator, and in
review mode a ``<prefix>-<table>.coverage.csv`` file lists every in-scope version with its original version number
and evidence status (``snapshot``, ``delta`` or ``gap``).

Runnable examples with the repository fixture are provided at the repository root as ``review_mode_usage.py``
(review scope, gaps, iteration and coverage export) and ``overflow_review_usage.py`` (a generated cross-commit
overflow chain and overflow-only rewrite demonstrating payload-aligned updates, CSV consistency and gap handling).
The behavior is covered by ``sqlite_dissect/tests/review_mode_test.py`` and
``sqlite_dissect/tests/overflow_alignment_test.py``.
