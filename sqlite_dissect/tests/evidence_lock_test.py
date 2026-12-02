import hashlib
import json
import os
import subprocess
import sys

import pytest

from sqlite_dissect.entrypoint import main as entrypoint_main
from sqlite_dissect.evidence_lock import (
    EvidenceLockError,
    load_evidence_manifest,
    pin_verified_file,
)
from sqlite_dissect.tests.constants import DB_FILES
from sqlite_dissect.utilities import DotDict, parse_args

"""

evidence_lock_test.py

Tests for the --evidence-lock mode added to the sqlite_dissect command line.  The repository fixtures
version_history_test.sqlite and version_history_test.sqlite-wal are the verified pair used by the documented
usage.  These tests exercise the strict manifest validation, pre-parse digest verification, the
CSV + case.json atomic delivery contract, exit code 2 on every failure class, preservation of an existing
OUT, concurrent delivery arbitration and unchanged legacy behavior when the option is omitted.

"""

REPO_ROOT = os.path.abspath(os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", ".."))
MAIN_PY = os.path.join(REPO_ROOT, "main.py")

DB_FIXTURE = os.path.join(DB_FILES, "version_history_test.sqlite")
WAL_FIXTURE = DB_FIXTURE + "-wal"
MANIFEST_FIXTURE = os.path.join(DB_FILES, "version_history_test.evidence-lock.json")

DB_SHA256 = "a82aa11d0377e16ee14b7f7dab91c1570c239b5b5b6a6942fbb7e27326ca261a"
WAL_SHA256 = "99b4f1a1e2f6b5c304b7e10c7fd4083b2ddbbcff657c2c5610d7de688f5c1c85"


def sha256_file(path):
    digest = hashlib.sha256()
    with open(path, "rb") as handle:
        for chunk in iter(lambda: handle.read(1 << 20), b""):
            digest.update(chunk)
    return digest.hexdigest()


def write_manifest(path, database_sha256=DB_SHA256, wal_sha256=WAL_SHA256):
    manifest = {"database_sha256": database_sha256, "wal_sha256": wal_sha256}
    with open(path, "w", encoding="utf-8") as handle:
        json.dump(manifest, handle)
    return str(path)


def run_cli(*arguments):
    """Run the repository main.py CLI with the current Python interpreter."""
    command = [sys.executable, MAIN_PY, *arguments]
    return subprocess.run(command, cwd=REPO_ROOT, capture_output=True, text=True, timeout=180)


def load_case_sources(case_path):
    with open(case_path, encoding="utf-8") as handle:
        case = json.load(handle)
    sources = []
    for graph_node in case["@graph"]:
        if graph_node.get("@type") != "uco-observable:File":
            continue
        facets = {facet["@type"]: facet for facet in graph_node["uco-core:hasFacet"]}
        file_facet = facets["uco-observable:FileFacet"]
        content_facet = facets["uco-observable:ContentDataFacet"]
        hashes = {
            hash_entry["uco-types:hashMethod"]["@value"]: hash_entry["uco-types:hashValue"]["@value"]
            for hash_entry in content_facet["uco-observable:hash"]
        }
        sources.append({
            "id": graph_node["@id"],
            "path": file_facet["uco-observable:filePath"],
            "size": file_facet["uco-observable:sizeInBytes"],
            "hashes": hashes,
        })
    return sources


def test_repository_fixture_manifest_matches_files():
    manifest = load_evidence_manifest(MANIFEST_FIXTURE)
    assert manifest == {"database_sha256": DB_SHA256, "wal_sha256": WAL_SHA256}
    assert sha256_file(DB_FIXTURE) == DB_SHA256
    assert sha256_file(WAL_FIXTURE) == WAL_SHA256


@pytest.mark.parametrize("manifest_text", [
    json.dumps({"database_sha256": DB_SHA256}),  # missing wal key
    json.dumps({"database_sha256": DB_SHA256, "wal_sha256": WAL_SHA256, "extra": 1}),  # extra key
    json.dumps({"database_sha256": DB_SHA256.upper(), "wal_sha256": WAL_SHA256}),  # uppercase hex
    json.dumps({"database_sha256": "0" * 63 + "g", "wal_sha256": WAL_SHA256}),  # non-hex char
    json.dumps({"database_sha256": "abc", "wal_sha256": WAL_SHA256}),  # too short
    json.dumps([DB_SHA256, WAL_SHA256]),  # top-level array
    json.dumps(None),  # null
    "{not json",  # malformed JSON
    '{"database_sha256": "%s", "database_sha256": "%s", "wal_sha256": "%s"}'
    % (DB_SHA256, "0" * 64, WAL_SHA256),  # duplicate key
    "",  # empty file
])
def test_load_manifest_rejects_invalid_content(tmp_path, manifest_text):
    manifest_path = tmp_path / "bad-manifest.json"
    manifest_path.write_text(manifest_text, encoding="utf-8")
    with pytest.raises(EvidenceLockError):
        load_evidence_manifest(str(manifest_path))


def test_load_manifest_rejects_non_utf8(tmp_path):
    manifest_path = tmp_path / "non-utf8.json"
    manifest_path.write_bytes(b'{"database_sha256": "\xff", "wal_sha256": "x"}')
    with pytest.raises(EvidenceLockError):
        load_evidence_manifest(str(manifest_path))


def test_load_manifest_missing_file():
    with pytest.raises(EvidenceLockError):
        load_evidence_manifest(os.path.join(DB_FILES, "does-not-exist-manifest.json"))


def test_cli_happy_path_delivers_complete_verified_report(tmp_path):
    output_directory = tmp_path / "out"
    manifest_path = write_manifest(tmp_path / "manifest.json")

    result = run_cli(
        DB_FIXTURE, "--wal", WAL_FIXTURE,
        "-e", "csv", "case",
        "-d", str(output_directory),
        "--evidence-lock", manifest_path,
    )

    assert result.returncode == 0, result.stderr
    assert output_directory.is_dir()
    case_path = output_directory / "case.json"
    csv_paths = sorted(output_directory.glob("*.csv"))
    assert case_path.is_file()
    assert len(csv_paths) == 2
    assert {path.name for path in csv_paths} == {
        "version_history_test.sqlite-testing.csv",
        "version_history_test.sqlite-sqlite_sequence.csv",
    }

    # The CSV rows are the rows recovered from the verified DB + WAL pair.
    testing_csv = (output_directory / "version_history_test.sqlite-testing.csv").read_text(encoding="utf-8")
    assert "qwerrtttttt" in testing_csv
    assert '"WAL","1","1"' in testing_csv
    sequence_csv = (output_directory / "version_history_test.sqlite-sqlite_sequence.csv").read_text(encoding="utf-8")
    assert '"testing","7"' in sequence_csv

    # case.json records the ORIGINAL absolute paths with sizes and every digest of the verified bytes.
    sources = load_case_sources(str(case_path))
    source_by_path = {source["path"]: source for source in sources}
    db_source = source_by_path[os.path.abspath(DB_FIXTURE)]
    wal_source = source_by_path[os.path.abspath(WAL_FIXTURE)]
    assert db_source["size"] == os.path.getsize(DB_FIXTURE) == 16384
    assert wal_source["size"] == os.path.getsize(WAL_FIXTURE) == 8272
    assert db_source["hashes"]["SHA256"] == DB_SHA256
    assert wal_source["hashes"]["SHA256"] == WAL_SHA256
    assert db_source["hashes"]["MD5"] == "67c33214a88fefec1d35e10ad6e86825"
    assert wal_source["hashes"]["MD5"] == "c242bfbcba80a10c4adb44ad4c4d0cf1"
    assert db_source["hashes"]["SHA512"] == (
        "cdb5602376feeab4e3c31497be63882f69167340ea4b2cd58deca1c834d86f1e6b8f86f7e8f38a27d4698e0a314398ca5"
        "ec041687a0fe3438546786ac0c00c1f")

    # Export artifact entries point at the final OUT locations and match the delivered CSV bytes.
    export_paths = {source["path"] for source in sources if "export-file" in source["id"]}
    assert str(csv_paths[0]) in export_paths or str(csv_paths[1]) in export_paths
    for csv_path in csv_paths:
        matching = [source for source in sources if source["path"] == str(csv_path)]
        assert matching and matching[0]["hashes"]["SHA256"] == sha256_file(str(csv_path))

    # No private staging/work directories are left behind in the OUT parent.
    leftover = [name for name in os.listdir(tmp_path) if name.startswith(".out.evidence-lock-")]
    assert leftover == []


@pytest.mark.parametrize("manifest_text", [
    json.dumps({"database_sha256": DB_SHA256, "wal_sha256": "0" * 64}),  # digest mismatch
    json.dumps({"database_sha256": "0" * 64, "wal_sha256": WAL_SHA256}),
    "{broken",
    json.dumps({"only_one": True}),
])
def test_cli_failures_exit_2_and_leave_no_out(tmp_path, manifest_text):
    manifest_path = tmp_path / "manifest.json"
    manifest_path.write_text(manifest_text, encoding="utf-8")
    output_directory = tmp_path / "out"

    result = run_cli(
        DB_FIXTURE, "--wal", WAL_FIXTURE,
        "-e", "csv", "case",
        "-d", str(output_directory),
        "--evidence-lock", str(manifest_path),
    )

    assert result.returncode == 2, result.stdout
    assert not output_directory.exists()
    assert "evidence-lock error" in result.stderr
    leftover = [name for name in os.listdir(tmp_path) if "evidence-lock" in name and name != "manifest.json"]
    assert leftover == []


def test_cli_existing_out_exits_2_and_preserves_contents(tmp_path):
    output_directory = tmp_path / "existing-out"
    output_directory.mkdir()
    sentinel = output_directory / "SENTINEL.txt"
    sentinel.write_text("do not touch me", encoding="utf-8")
    manifest_path = write_manifest(tmp_path / "manifest.json")

    result = run_cli(
        DB_FIXTURE, "--wal", WAL_FIXTURE,
        "-e", "csv", "case",
        "-d", str(output_directory),
        "--evidence-lock", manifest_path,
    )

    assert result.returncode == 2
    assert "already exists" in result.stderr
    assert sorted(os.listdir(output_directory)) == ["SENTINEL.txt"]
    assert sentinel.read_text(encoding="utf-8") == "do not touch me"


def test_cli_requires_explicit_wal_and_directory(tmp_path):
    manifest_path = write_manifest(tmp_path / "manifest.json")

    result = run_cli(
        DB_FIXTURE, "-e", "csv", "case",
        "-d", str(tmp_path / "out-no-wal"),
        "--evidence-lock", manifest_path,
    )
    assert result.returncode == 2
    assert "--wal" in result.stderr
    assert not (tmp_path / "out-no-wal").exists()

    result = run_cli(
        DB_FIXTURE, "--wal", WAL_FIXTURE,
        "-e", "csv", "case",
        "--evidence-lock", manifest_path,
    )
    assert result.returncode == 2
    assert "--directory" in result.stderr


def test_cli_rejects_non_regular_inputs(tmp_path):
    manifest_path = write_manifest(tmp_path / "manifest.json")
    directory_db = tmp_path / "db-dir"
    directory_db.mkdir()
    output_directory = tmp_path / "out-dir-db"

    result = run_cli(
        str(directory_db), "--wal", WAL_FIXTURE,
        "-e", "csv", "case",
        "-d", str(output_directory),
        "--evidence-lock", manifest_path,
    )
    assert result.returncode == 2
    assert "regular file" in result.stderr
    assert not output_directory.exists()


def test_cli_swap_attack_fails_verification(tmp_path):
    # The manifest pins the version_history pair, but the DB path is swapped for a different SQLite file.
    manifest_path = write_manifest(tmp_path / "manifest.json")
    output_directory = tmp_path / "out-swap"
    chinook_db = os.path.join(DB_FILES, "chinook.sqlite")

    result = run_cli(
        chinook_db, "--wal", WAL_FIXTURE,
        "-e", "csv", "case",
        "-d", str(output_directory),
        "--evidence-lock", manifest_path,
    )

    assert result.returncode == 2
    assert "SHA-256 verification failed" in result.stderr
    assert not output_directory.exists()


def test_cli_concurrent_deliveries_to_same_new_out(tmp_path):
    manifest_path = write_manifest(tmp_path / "manifest.json")
    output_directory = tmp_path / "concurrent-out"
    base_command = [
        sys.executable, MAIN_PY,
        DB_FIXTURE, "--wal", WAL_FIXTURE,
        "-e", "csv", "case",
        "-d", str(output_directory),
        "--evidence-lock", manifest_path,
    ]

    processes = [subprocess.Popen(base_command, cwd=REPO_ROOT,
                                  stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
                 for _ in range(2)]
    results = [process.communicate(timeout=180) for process in processes]
    return_codes = [process.returncode for process in processes]

    # At most one invocation can claim the new OUT.
    assert sorted(return_codes) == [0, 2], return_codes
    assert return_codes.count(0) == 1
    loser_stderr = results[return_codes.index(2)][1]
    assert "already exists" in loser_stderr

    # The winner delivered the complete report set.
    assert (output_directory / "case.json").is_file()
    assert len(list(output_directory.glob("*.csv"))) == 2
    sources = load_case_sources(str(output_directory / "case.json"))
    assert any(source["path"] == os.path.abspath(DB_FIXTURE) for source in sources)


def test_legacy_cli_without_evidence_lock_keeps_existing_behavior(tmp_path):
    output_directory = tmp_path / "legacy-out"
    result = run_cli(DB_FIXTURE, "-e", "csv", "case", "-d", str(output_directory), "-l", "error")

    assert result.returncode == 0, result.stderr
    # Legacy mode auto-discovers the version_history_test.sqlite-wal companion next to the DB.
    assert (output_directory / "case.json").is_file()
    assert (output_directory / "version_history_test.sqlite-testing.csv").is_file()
    assert (output_directory / "version_history_test.sqlite-sqlite_sequence.csv").is_file()


def test_help_documents_evidence_lock():
    result = run_cli("--help")
    assert result.returncode == 0
    assert "--evidence-lock" in result.stdout
    assert "database_sha256" in result.stdout


def test_parse_args_accepts_evidence_lock():
    args = parse_args([
        DB_FIXTURE, "--wal", WAL_FIXTURE,
        "-e", "csv", "case", "-d", "/tmp/out",
        "--evidence-lock", "/tmp/manifest.json",
    ])
    assert args.evidence_lock == "/tmp/manifest.json"
    assert args.wal == WAL_FIXTURE
    assert args.export == ["csv", "case"]


def test_programmatic_main_delegates_to_evidence_locked_runner(tmp_path):
    output_directory = tmp_path / "programmatic-out"
    manifest_path = write_manifest(tmp_path / "manifest.json")
    arguments = DotDict({
        "log_level": "off",
        "export": ["csv", "case"],
        "directory": str(output_directory),
        "sqlite_path": DB_FIXTURE,
        "wal": WAL_FIXTURE,
        "evidence_lock": manifest_path,
        "no_journal": False,
        "rollback_journal": None,
        "carve": False,
        "carve_freelists": False,
        "tables": None,
        "disable_strict_format_checking": False,
        "log_file": None,
        "warnings": False,
        "header": False,
        "schema": False,
        "schema_history": False,
        "signatures": False,
        "file_prefix": "",
        "exempted_tables": None,
        "config": None,
    })

    returned = entrypoint_main(arguments, DB_FIXTURE)

    assert returned["case_path"] == str(output_directory / "case.json")
    assert (output_directory / "case.json").is_file()
    assert len(list(output_directory.glob("*.csv"))) == 2
    sources = load_case_sources(returned["case_path"])
    assert any(source["hashes"]["SHA256"] == DB_SHA256 for source in sources)


def test_pin_verified_file_stages_exact_bytes_and_streams(tmp_path):
    content = bytes((index * 7 + 1) % 256 for index in range(2 * 1024 * 1024 + 123))
    source_path = tmp_path / "large-evidence.bin"
    source_path.write_bytes(content)
    expected = hashlib.sha256(content).hexdigest()
    staging_dir = tmp_path / "staging"
    staging_dir.mkdir()

    evidence = pin_verified_file(str(source_path), expected, str(staging_dir), "database")

    assert evidence.size == len(content)
    assert evidence.hashes["SHA256"] == expected
    assert evidence.hashes["MD5"] == hashlib.md5(content).hexdigest()
    with open(evidence.staged_path, "rb") as handle:
        assert handle.read() == content

    with pytest.raises(EvidenceLockError):
        pin_verified_file(str(source_path), "0" * 64, str(staging_dir), "wal")
