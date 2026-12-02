"""

evidence_lock.py

This module implements the evidence-lock mode of the SQLite Dissect command line.

When ``--evidence-lock MANIFEST`` is supplied the command operates only on the explicitly named local
regular SQLite main database (the ``SQLITE_PATH`` positional argument) and the explicitly named WAL file
(``--wal``).  No companion files are discovered automatically.

The MANIFEST is a UTF-8 JSON object that contains exactly the two keys ``database_sha256`` and
``wal_sha256``, each appearing once and holding exactly 64 lowercase hexadecimal characters.  Before any
parsing occurs the complete SHA-256 digest of both original files is computed by streaming the files in
fixed-size chunks (the whole files are never read into memory) and compared against the manifest.

To close the time-of-check/time-of-use window in which a path could be swapped or an input could be
overwritten in place, every verified chunk is simultaneously written to a private staging copy.  The
parser (and the CASE metadata) then uses those staged bytes: a successful run therefore always exports
rows and records hashes/sizes for the exact byte pair that matched the manifest.  The CASE report still
records the original absolute paths supplied on the command line.

All report artifacts (the CSV files and ``case.json``) are generated inside a private staging directory
and are only published to ``OUT`` after every artifact has been written.  Publication claims ``OUT`` with
an exclusive ``mkdir`` so that an existing ``OUT`` is never modified and two concurrent invocations
delivering to the same new ``OUT`` can have at most one success.  Any validation, verification, parsing,
export or delivery failure raises :class:`EvidenceLockError` (or another exception) before publication and
leaves no report behind.

"""

import hashlib
import hmac
import json
import os
import re
import shutil
import stat
import sys
import tempfile
import warnings
from contextlib import contextmanager
from dataclasses import dataclass
from datetime import datetime
from logging import CRITICAL, ERROR, WARNING, INFO, DEBUG, basicConfig, getLogger

from sqlite_dissect.carving.signature import Signature
from sqlite_dissect.constants import LOGGER_NAME
from sqlite_dissect.export.case_export import CaseExporter
from sqlite_dissect.exception import SqliteError
from sqlite_dissect.file.database.database import Database
from sqlite_dissect.file.schema.master import OrdinaryTableRow
from sqlite_dissect.file.wal.wal import WriteAheadLog
from sqlite_dissect.version_history import VersionHistory

"""

evidence_lock.py

This script holds the following object(s):
EvidenceLockError(SqliteError)
VerifiedEvidenceFile
This script holds the following function(s):
load_evidence_manifest(manifest_path)
pin_verified_file(path, expected_sha256, staging_directory, label)
run_evidence_locked(arguments, sqlite_file_path=None)

"""


MANIFEST_DATABASE_KEY = "database_sha256"
MANIFEST_WAL_KEY = "wal_sha256"
MANIFEST_KEYS = (MANIFEST_DATABASE_KEY, MANIFEST_WAL_KEY)

# Exactly 64 lowercase hexadecimal characters (uppercase hex is intentionally rejected).
SHA256_HEX_PATTERN = re.compile(r"^[0-9a-f]{64}$")

# Stream in 1 MiB chunks so neither evidence file is ever loaded wholly into memory.
HASH_CHUNK_SIZE = 1024 * 1024

# The digests the CASE export records for each source file, in display order.
CASE_HASH_METHODS = ("MD5", "SHA1", "SHA256", "SHA512")
_HASH_ALGORITHMS = {
    "MD5": hashlib.md5,
    "SHA1": hashlib.sha1,
    "SHA256": hashlib.sha256,
    "SHA512": hashlib.sha512,
}

_LOG_LEVELS = {
    "critical": CRITICAL,
    "error": ERROR,
    "warning": WARNING,
    "info": INFO,
    "debug": DEBUG,
    "off": None,
}


class EvidenceLockError(SqliteError):
    """
    Raised when an evidence-lock run cannot be completed in the locked, verified manner.

    Every condition reported by this exception (invalid manifest, unopenable input, digest mismatch,
    output delivery failure, etc.) maps to process exit code 2 by the command line entry point.
    """


@dataclass(frozen=True)
class VerifiedEvidenceFile:
    """
    The result of streaming and verifying one evidence file.

    :param recorded_path: the original absolute path as supplied by the caller; this is the path recorded
        in ``case.json``.
    :param staged_path: the private staging copy containing the exact verified bytes; this is what parsing
        uses.
    :param size: the number of bytes read, hashed and staged (the verified file size).
    :param hashes: the complete digests of the verified bytes keyed by CASE hash method name.
    :param ctime: the inode change time of the original path at verification (epoch seconds).
    :param mtime: the modification time of the original path at verification (epoch seconds).
    :param atime: the access time of the original path at verification (epoch seconds).
    """

    recorded_path: str
    staged_path: str
    size: int
    hashes: dict
    ctime: float
    mtime: float
    atime: float


def load_evidence_manifest(manifest_path):
    """
    Load and strictly validate the evidence lock manifest.

    The manifest must be a UTF-8 encoded JSON object containing exactly ``database_sha256`` and
    ``wal_sha256``, each appearing once (duplicate JSON keys are rejected) with a value matching
    ``^[0-9a-f]{64}$``.

    :param manifest_path: the path to the manifest file.
    :return: a dict with the two manifest keys mapped to their validated lowercase hex digests.
    :raises EvidenceLockError: if the manifest cannot be read, decoded, parsed or fails validation.
    """
    if not manifest_path:
        raise EvidenceLockError("An evidence lock manifest path must be provided with --evidence-lock.")

    try:
        with open(manifest_path, "rb") as manifest_handle:
            raw_manifest = manifest_handle.read()
    except OSError as error:
        raise EvidenceLockError("Unable to open evidence lock manifest {}: {}.".format(manifest_path, error)) from error

    try:
        manifest_text = raw_manifest.decode("utf-8")
    except UnicodeDecodeError as error:
        raise EvidenceLockError("Evidence lock manifest {} is not valid UTF-8: {}.".format(manifest_path, error)) from error

    def _reject_duplicate_keys(pairs):
        seen_keys = set()
        for key, _ in pairs:
            if key in seen_keys:
                raise EvidenceLockError(
                    "Evidence lock manifest {} contains the key {!r} more than once; each manifest key must "
                    "appear exactly once.".format(manifest_path, key))
            seen_keys.add(key)
        return dict(pairs)

    try:
        manifest = json.loads(manifest_text, object_pairs_hook=_reject_duplicate_keys)
    except EvidenceLockError:
        raise
    except json.JSONDecodeError as error:
        raise EvidenceLockError("Evidence lock manifest {} is not valid JSON: {}.".format(manifest_path, error)) from error

    if not isinstance(manifest, dict):
        raise EvidenceLockError(
            "Evidence lock manifest {} must be a JSON object containing exactly the keys "
            "{!r} and {!r}.".format(manifest_path, MANIFEST_DATABASE_KEY, MANIFEST_WAL_KEY))

    manifest_keys = set(manifest.keys())
    if manifest_keys != set(MANIFEST_KEYS) or len(manifest) != len(MANIFEST_KEYS):
        raise EvidenceLockError(
            "Evidence lock manifest {} must contain exactly the keys {!r} and {!r} (each once); found "
            "keys: {}.".format(manifest_path, MANIFEST_DATABASE_KEY, MANIFEST_WAL_KEY,
                               sorted(manifest_keys)))

    for key in MANIFEST_KEYS:
        value = manifest[key]
        if not isinstance(value, str) or SHA256_HEX_PATTERN.fullmatch(value) is None:
            raise EvidenceLockError(
                "Evidence lock manifest key {!r} must be a string of exactly 64 lowercase hexadecimal "
                "characters.".format(key))

    return {key: manifest[key] for key in MANIFEST_KEYS}


def _write_all(file_object_descriptor, data):
    """Write all of ``data`` to an os-level file descriptor, handling partial writes."""
    view = memoryview(data)
    while view:
        written = os.write(file_object_descriptor, view)
        if written <= 0:
            raise OSError("Short write while staging verified evidence bytes.")
        view = view[written:]


def pin_verified_file(path, expected_sha256, staging_directory, label):
    """
    Verify the complete SHA-256 digest of one explicitly named evidence file and stage its bytes.

    The file is required to be a local regular file.  It is opened once and read in chunks; each chunk is
    fed to every digest recorded in the CASE export (MD5, SHA1, SHA256, SHA512) and written to a private
    staging copy.  No whole file is held in memory and the input file is never opened for writing or
    otherwise modified.

    :param path: the explicitly specified path to the main database or WAL.
    :param expected_sha256: the manifest's expected lowercase SHA-256 hex digest.
    :param staging_directory: an existing private directory in which to create the staging copy.
    :param label: a short label (``database`` or ``wal``) used in messages and the staging file name.
    :return: a :class:`VerifiedEvidenceFile` describing the verified bytes and their staging copy.
    :raises EvidenceLockError: if the path is not a regular file, cannot be read, or the digest does not
        match the manifest.
    """
    recorded_path = os.path.abspath(path)

    try:
        path_stat = os.stat(recorded_path)
    except OSError as error:
        raise EvidenceLockError("Unable to stat the {} file {}: {}.".format(label, recorded_path, error)) from error

    if not stat.S_ISREG(path_stat.st_mode):
        raise EvidenceLockError(
            "The {} path {} is not a local regular file; evidence-lock mode only accepts explicitly "
            "specified regular database and WAL files.".format(label, recorded_path))

    hashers = {method: algorithm() for method, algorithm in _HASH_ALGORITHMS.items()}
    staging_fd, staging_path = tempfile.mkstemp(prefix="sqlite-dissect-{}-".format(label),
                                                suffix=".bin", dir=staging_directory)
    verified_size = 0

    try:
        try:
            source_fd = os.open(recorded_path, os.O_RDONLY)
        except OSError as error:
            raise EvidenceLockError("Unable to open the {} file {} for reading: {}.".format(
                label, recorded_path, error)) from error

        try:
            while True:
                try:
                    chunk = os.read(source_fd, HASH_CHUNK_SIZE)
                except OSError as error:
                    raise EvidenceLockError("Unable to read the complete {} file {}: {}.".format(
                        label, recorded_path, error)) from error
                if not chunk:
                    break
                for hasher in hashers.values():
                    hasher.update(chunk)
                _write_all(staging_fd, chunk)
                verified_size += len(chunk)
        finally:
            os.close(source_fd)
    finally:
        os.close(staging_fd)

    actual_sha256 = hashers["SHA256"].hexdigest()
    if not hmac.compare_digest(actual_sha256, expected_sha256):
        raise EvidenceLockError(
            "SHA-256 verification failed for the {} file {}: the manifest records {} but the complete "
            "file digest is {}.".format(label, recorded_path, expected_sha256, actual_sha256))

    return VerifiedEvidenceFile(
        recorded_path=recorded_path,
        staged_path=staging_path,
        size=verified_size,
        hashes={method: hashers[method].hexdigest() for method in CASE_HASH_METHODS},
        ctime=path_stat.st_ctime,
        mtime=path_stat.st_mtime,
        atime=path_stat.st_atime)


@contextmanager
def _locked_workspace(output_directory):
    """
    Create the private workspace used for pinned input copies and the staged report.

    The workspace is created as a hidden random directory inside the parent of ``OUT`` so that publishing
    the report files into ``OUT`` is a same-filesystem rename.  The workspace (including any pinned copies)
    is always removed when the context exits.
    """
    output_abs = os.path.abspath(output_directory)
    output_parent = os.path.dirname(output_abs) or os.getcwd()

    try:
        os.makedirs(output_parent, exist_ok=True)
    except OSError as error:
        raise EvidenceLockError("Unable to create the output parent directory {}: {}.".format(
            output_parent, error)) from error

    work_prefix = ".{}.evidence-lock-".format(os.path.basename(output_abs))
    work_directory = tempfile.mkdtemp(prefix=work_prefix, dir=output_parent)
    input_directory = os.path.join(work_directory, "inputs")
    staged_output_directory = os.path.join(work_directory, "output")

    try:
        os.mkdir(input_directory)
        os.mkdir(staged_output_directory)
        yield output_abs, work_directory, input_directory, staged_output_directory
    finally:
        shutil.rmtree(work_directory, ignore_errors=True)


def publish_report(staged_output_directory, output_abs):
    """
    Publish the fully generated report directory to ``OUT``.

    ``OUT`` is claimed with an exclusive ``mkdir``: if ``OUT`` already exists (directory, file or symlink)
    this raises :class:`EvidenceLockError` and the existing path is left untouched.  The staged artifacts
    are then renamed into the claimed directory.  If a rename fails the newly created claim is removed so
    that no partial report is left behind.
    """
    try:
        os.mkdir(output_abs)
    except FileExistsError as error:
        raise EvidenceLockError("Output directory already exists: {}. Refusing to overwrite or merge.".format(
            output_abs)) from error
    except OSError as error:
        raise EvidenceLockError("Unable to create the output directory {}: {}.".format(output_abs, error)) from error

    try:
        artifact_names = sorted(os.listdir(staged_output_directory))
        # Publish the CSV artifacts first and case.json last so the complete report set is committed
        # with the CASE manifest as the final artifact.
        artifact_names.sort(key=lambda name: (name == "case.json", name))
        for artifact_name in artifact_names:
            source_path = os.path.join(staged_output_directory, artifact_name)
            destination_path = os.path.join(output_abs, artifact_name)
            os.rename(source_path, destination_path)
    except OSError as error:
        shutil.rmtree(output_abs, ignore_errors=True)
        raise EvidenceLockError("Unable to publish the report into {}: {}.".format(output_abs, error)) from error


def _configure_logging(arguments):
    """Configure logging the same way the legacy entrypoint does for a CLI run."""
    log_level_arg = getattr(arguments, "log_level", "off")
    if not log_level_arg:
        raise EvidenceLockError("Error in setting up logging: no log level determined.")

    logging_level = _LOG_LEVELS.get(log_level_arg)
    if logging_level is None and log_level_arg != "off":
        raise EvidenceLockError("Invalid option for logging: {}.".format(log_level_arg))

    basicConfig(level=logging_level,
                format='%(levelname)s %(asctime)s [%(pathname)s] %(funcName)s at line %(lineno)d: %(message)s',
                datefmt='%d %b %Y %H:%M:%S',
                filename=getattr(arguments, "log_file", None) if getattr(arguments, "log_file", None) else None)


def _evidence_metadata(evidence):
    """Build the precomputed metadata mapping consumed by CaseExporter.add_observable_file."""
    return {
        "size": evidence.size,
        "hashes": dict(evidence.hashes),
        "ctime": evidence.ctime,
        "mtime": evidence.mtime,
        "atime": evidence.atime,
    }


def run_evidence_locked(arguments, sqlite_file_path=None):
    """
    Run the evidence-lock CSV + CASE delivery for the parsed command line arguments.

    This is the programmatic entry point used by the ``sqlite_dissect`` CLI branch and by
    ``sqlite_dissect.entrypoint.main`` when ``--evidence-lock`` is present.  Expected failures raise
    :class:`EvidenceLockError`; parsing/export failures propagate as the underlying library exception.
    On success a dictionary describing the delivered report is returned.

    :param arguments: the argparse Namespace (or dot-accessible mapping) holding the CLI options.
    :param sqlite_file_path: optional explicit database path overriding ``arguments.sqlite_path`` (used by
        the legacy ``main(arguments, sqlite_file_path)`` calling convention).
    :return: a dict with ``output_directory``, ``case_path``, ``csv_paths``, ``database`` and ``wal``.
    """
    # Keep program output UTF-8 when run as a script (mirrors sqlite_dissect.entrypoint.main).
    if "pytest" not in sys.modules:
        try:
            sys.stdout.reconfigure(encoding="utf-8", errors="namereplace")
        except (AttributeError, OSError):
            pass

    _configure_logging(arguments)
    logger = getLogger(LOGGER_NAME)

    # Match the legacy entrypoint's warnings handling (warnings are ignored unless --warnings is set).
    if getattr(arguments, "warnings", False):
        warnings.filterwarnings("always")
    else:
        warnings.filterwarnings("ignore")

    database_argument = sqlite_file_path if sqlite_file_path is not None else getattr(arguments, "sqlite_path", None)
    wal_argument = getattr(arguments, "wal", None)
    output_argument = getattr(arguments, "directory", None)
    manifest_argument = getattr(arguments, "evidence_lock", None)

    if not database_argument:
        raise EvidenceLockError("The SQLite database path (SQLITE_PATH) must be specified.")
    if not wal_argument:
        raise EvidenceLockError(
            "Evidence-lock mode requires the explicit --wal WAL path; companion WAL files are never "
            "auto-discovered in this mode.")
    if not output_argument:
        raise EvidenceLockError("Evidence-lock mode requires --directory OUT for the CSV and case.json report.")
    if not manifest_argument:
        raise EvidenceLockError("Evidence-lock mode requires the --evidence-lock MANIFEST path.")

    export_types = [str(export_type).upper() for export_type in (getattr(arguments, "export", None) or ["TEXT"])]
    if "CSV" not in export_types or "CASE" not in export_types:
        raise EvidenceLockError(
            "Evidence-lock mode delivers the verified CSV export together with case.json; the export "
            "options must include both csv and case, e.g. -e csv case.")

    strict_format_checking = not getattr(arguments, "disable_strict_format_checking", False)
    carve = bool(getattr(arguments, "carve", False))
    carve_freelists = bool(getattr(arguments, "carve_freelists", False))

    tables_argument = getattr(arguments, "tables", None)
    specified_tables = []
    if tables_argument:
        specified_tables = [table_name.strip() for table_name in str(tables_argument).split(",") if table_name.strip()]

    output_abs = os.path.abspath(output_argument)

    # Fast, side-effect-free refusal when OUT already exists.  The exclusive mkdir at publication is the
    # authoritative check and also arbitrates concurrent invocations.
    if os.path.lexists(output_abs):
        raise EvidenceLockError(
            "Output directory already exists: {}. Refusing to deliver into an existing OUT.".format(output_abs))

    manifest = load_evidence_manifest(manifest_argument)

    database_path = os.path.abspath(database_argument)
    wal_path = os.path.abspath(wal_argument)

    with _locked_workspace(output_argument) as (final_output_directory, _work_directory, input_directory,
                                                staged_output_directory):

        logger.info("Evidence-lock mode: verifying manifest digests for the explicitly named source files.")

        # Verify the complete digests of the original bytes BEFORE any parsing and pin the exact verified
        # bytes into private staging copies that the parser and CASE metadata use.
        database_evidence = pin_verified_file(
            database_path, manifest[MANIFEST_DATABASE_KEY], input_directory, "database")
        wal_evidence = pin_verified_file(
            wal_path, manifest[MANIFEST_WAL_KEY], input_directory, "wal")

        logger.info("Evidence-lock verification succeeded for {} ({} bytes) and {} ({} bytes).".format(
            database_evidence.recorded_path, database_evidence.size,
            wal_evidence.recorded_path, wal_evidence.size))

        # Parse only the staged, verified byte pairs.
        database = Database(database_evidence.staged_path,
                            strict_format_checking=strict_format_checking)

        write_ahead_log = None
        if wal_evidence.size > 0:
            write_ahead_log = WriteAheadLog(wal_evidence.staged_path,
                                            strict_format_checking=strict_format_checking)

        version_history = VersionHistory(database, write_ahead_log)

        # Generate table signatures only when carving was requested (same rules as the legacy entrypoint).
        signatures = {}
        if carve:
            for master_schema_entry in database.master_schema.master_schema_entries:
                if specified_tables and master_schema_entry.name not in specified_tables:
                    continue
                if isinstance(master_schema_entry, OrdinaryTableRow) \
                        and not master_schema_entry.without_row_id \
                        and not master_schema_entry.internal_schema_object:
                    signatures[master_schema_entry.name] = Signature(version_history, master_schema_entry)

        # The CSV prefix keeps the original main database file name so output names match a normal run.
        file_prefix = os.path.basename(database_evidence.recorded_path)

        # Imported lazily to avoid an import cycle with sqlite_dissect.entrypoint.
        from sqlite_dissect.entrypoint import print_csv

        csv_paths = print_csv(
            staged_output_directory, file_prefix, carve, carve_freelists,
            specified_tables, version_history, signatures, logger)

        # Build the CASE report, recording the ORIGINAL absolute source paths with metadata taken from the
        # verified staged bytes rather than re-reading the (possibly replaced/overwritten) original paths.
        case = CaseExporter(logger)
        case.start_datetime = datetime.now()

        tool_guid = case.generate_header()
        case.register_options(arguments)

        database_guid = case.add_observable_file(
            database_evidence.staged_path, "sqlite-file",
            recorded_filepath=database_evidence.recorded_path,
            verified_metadata=_evidence_metadata(database_evidence))
        wal_guid = case.add_observable_file(
            wal_evidence.staged_path, "wal-file",
            recorded_filepath=wal_evidence.recorded_path,
            verified_metadata=_evidence_metadata(wal_evidence))
        source_guids = [database_guid, wal_guid]

        # Record the CSV artifacts with their final OUT paths while hashing the stable staged bytes.
        final_csv_paths = []
        for staged_csv_path in csv_paths:
            final_csv_path = os.path.join(final_output_directory, os.path.basename(staged_csv_path))
            export_guid = case.add_observable_file(
                staged_csv_path, "export-file", recorded_filepath=final_csv_path)
            case.result_guids.append(export_guid)
            final_csv_paths.append(final_csv_path)

        case.end_datetime = datetime.now()
        case.generate_investigation_action(source_guids, tool_guid)

        case_path = os.path.join(staged_output_directory, "case.json")
        case.export_case_file(case_path)

        # Confirm the complete report set is present in staging before any part is published.
        if not os.path.isfile(case_path):
            raise EvidenceLockError("The CASE export did not produce case.json.")
        if not csv_paths or any(not os.path.isfile(csv_path) for csv_path in csv_paths):
            raise EvidenceLockError("The CSV export did not produce the expected CSV file(s).")

        # Atomically claim OUT and move the complete report set into it.
        publish_report(staged_output_directory, final_output_directory)

    logger.info("Evidence-lock report delivered to {}.".format(final_output_directory))

    return {
        "output_directory": final_output_directory,
        "case_path": os.path.join(final_output_directory, "case.json"),
        "csv_paths": [os.path.join(final_output_directory, os.path.basename(path)) for path in csv_paths],
        "database": database_evidence,
        "wal": wal_evidence,
    }
