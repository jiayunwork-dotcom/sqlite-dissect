import json
import logging
import os
import tempfile

import sqlite_dissect.constants as sqlite_constants
from sqlite_dissect.evidence_lock import run_evidence_locked
from sqlite_dissect.utilities import DotDict

"""

evidence_lock_usage.py

This script shows an example of the evidence-lock command line mode using the test files held in the
sqlite_dissect/tests/test_files directory:

    sqlite_dissect sqlite_dissect/tests/test_files/version_history_test.sqlite \
        --wal sqlite_dissect/tests/test_files/version_history_test.sqlite-wal \
        -e csv case \
        -d <OUTPUT_DIRECTORY> \
        --evidence-lock <MANIFEST.json>

The MANIFEST is a UTF-8 JSON object containing exactly database_sha256 and wal_sha256, each a 64 character
lowercase hexadecimal SHA-256 digest of the corresponding original file.  In evidence-lock mode the command
only uses the explicitly named local regular main database and WAL (no companion files are discovered),
verifies both complete digests before parsing, parses private byte-pinned staging copies, records the
original absolute paths and verified metadata in case.json, and publishes the CSV files together with
case.json to a fresh OUT directory.  Any failure exits the CLI with code 2 and leaves no report.

This example builds the manifest from the repository fixture pair, runs the locked delivery through the
programmatic entry point, and prints the resulting report locations.

"""

# Setup console logging so the verification and export progress is visible
logging_level = logging.INFO
logging_format = '%(levelname)s %(asctime)s [%(pathname)s] %(funcName)s at line %(lineno)d: %(message)s'
logging_date_format = '%d %b %Y %H:%M:%S'
logging.basicConfig(level=logging_level, format=logging_format, datefmt=logging_date_format)
console_logger = logging.StreamHandler()
console_logger.setLevel(logging_level)
console_logger.setFormatter(logging.Formatter(logging_format, logging_date_format))
logging.getLogger(sqlite_constants.LOGGER_NAME).addHandler(console_logger)


def sha256_of_file(file_path):
    import hashlib
    digest = hashlib.sha256()
    with open(file_path, 'rb') as file_handle:
        for chunk in iter(lambda: file_handle.read(1024 * 1024), b''):
            digest.update(chunk)
    return digest.hexdigest()


def main():
    repository_root = os.path.dirname(os.path.abspath(__file__))
    database_file = os.path.join(repository_root, "sqlite_dissect", "tests", "test_files",
                                 "version_history_test.sqlite")
    wal_file = database_file + sqlite_constants.WAL_FILE_POSTFIX

    # The report and manifest live in a fresh private working directory so OUT does not pre-exist.
    working_directory = tempfile.mkdtemp(prefix="sqlite_dissect_evidence_lock_usage_")
    manifest_path = os.path.join(working_directory, "evidence-lock-manifest.json")
    output_directory = os.path.join(working_directory, "out")

    manifest = {
        "database_sha256": sha256_of_file(database_file),
        "wal_sha256": sha256_of_file(wal_file)
    }
    with open(manifest_path, "w", encoding="utf-8") as manifest_handle:
        json.dump(manifest, manifest_handle, indent=4)
        manifest_handle.write("\n")

    print("Evidence lock manifest written to: {}".format(manifest_path))
    print(json.dumps(manifest, indent=4))
    print("Equivalent command line:")
    print("  sqlite_dissect {} --wal {} -e csv case -d {} --evidence-lock {}".format(
        database_file, wal_file, output_directory, manifest_path))

    # Build the same arguments the CLI parser would produce and run the locked delivery.
    arguments = DotDict({
        "sqlite_path": database_file,
        "wal": wal_file,
        "directory": output_directory,
        "evidence_lock": manifest_path,
        "export": ["csv", "case"],
        "log_level": "info",
        "log_file": None,
        "disable_strict_format_checking": False,
        "carve": False,
        "carve_freelists": False,
        "tables": None,
        "file_prefix": "",
        "warnings": False,
        "header": False,
        "schema": False,
        "schema_history": False,
        "signatures": False,
        "config": None,
    })

    result = run_evidence_locked(arguments)

    print("\nEvidence-lock delivery succeeded.")
    print("case.json: {}".format(result["case_path"]))
    for csv_path in result["csv_paths"]:
        print("CSV:       {}".format(csv_path))
    print("Recorded database path: {} ({} bytes, sha256 {})".format(
        result["database"].recorded_path, result["database"].size, result["database"].hashes["SHA256"]))
    print("Recorded WAL path:      {} ({} bytes, sha256 {})".format(
        result["wal"].recorded_path, result["wal"].size, result["wal"].hashes["SHA256"]))


if __name__ == "__main__":
    main()
