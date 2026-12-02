"""Build stitched overflow-chain fixtures derived from a sqlite3-generated base.

The generated source database uses page size 4096 and a single table with one
large BLOB row whose overflow chain spans 3 pages.  Natural commits rewrite
the whole chain at fixed page numbers.  The stitched WAL then rearranges frame
images so that, at the final version, one overflow chain is assembled from
pages originating in different commits (and/or only overflow pages are
rewritten while the leaf page stays at its older source).
"""
import os
import shutil
import sqlite3
import struct
import sys

WAL_HEADER_LENGTH = 32
WAL_FRAME_HEADER_LENGTH = 24


def _blob(pattern_seed, length):
    return bytes(((i * pattern_seed + (pattern_seed * 13)) & 0xFF) for i in range(length))


def _parse_wal_frames(wal_path, page_size):
    frames = []
    with open(wal_path, "rb") as f:
        header = f.read(WAL_HEADER_LENGTH)
        frame_size = WAL_FRAME_HEADER_LENGTH + page_size
        data = f.read()
    n = len(data) // frame_size
    for i in range(n):
        chunk = data[i * frame_size:(i + 1) * frame_size]
        page_number, commit_size = struct.unpack(">II", chunk[:8])
        salt1, salt2 = struct.unpack(">II", chunk[8:16])
        page = chunk[WAL_FRAME_HEADER_LENGTH:]
        frames.append({
            "index": i, "page_number": page_number, "commit_size": commit_size,
            "salt1": salt1, "salt2": salt2, "page": page,
        })
    return header, frames


def _write_wal(path, header, frame_specs, salts):
    """frame_specs: list of (page_number, commit_size, page_bytes)."""
    salt1, salt2 = salts
    with open(path, "wb") as f:
        f.write(header)
        for page_number, commit_size, page in frame_specs:
            frame_header = struct.pack(">II", page_number, commit_size)
            frame_header += struct.pack(">II", salt1, salt2)
            # Checksums are not validated by sqlite_dissect; zero is fine for the parser.
            frame_header += b"\x00\x00\x00\x00\x00\x00\x00\x00"
            assert len(frame_header) == WAL_FRAME_HEADER_LENGTH
            f.write(frame_header)
            f.write(page)


def build_source(directory, blob_length=14000):
    """Create the natural 3-version source (base checkpointed + 2 commits)."""
    os.makedirs(directory, exist_ok=True)
    db_path = os.path.join(directory, "source.sqlite")
    for suffix in ("", "-wal", "-shm"):
        p = db_path + suffix
        if os.path.exists(p):
            os.remove(p)

    con = sqlite3.connect(db_path)
    con.execute("PRAGMA page_size=4096")
    con.execute("PRAGMA journal_mode=WAL")
    con.execute("PRAGMA wal_autocheckpoint=0")
    con.execute("CREATE TABLE chain_table(id INTEGER PRIMARY KEY, data BLOB)")
    con.execute("INSERT INTO chain_table VALUES (1, ?)", (_blob(1, blob_length),))
    con.commit()
    con.execute("PRAGMA wal_checkpoint(TRUNCATE)")
    con.execute("UPDATE chain_table SET data=? WHERE id=1", (_blob(2, blob_length),))
    con.commit()
    con.execute("UPDATE chain_table SET data=? WHERE id=1", (_blob(3, blob_length),))
    con.commit()
    page_count = con.execute("PRAGMA page_count").fetchone()[0]
    return db_path, page_count, con


def build_stitched_fixture(directory, mode="mixed_chain"):
    """Build a fixture named chain_test.sqlite(.sqlite-wal) in directory.

    mode:
      mixed_chain: v1 rewrites leaf+all overflow pages (natural commit 1);
                   v2 contains a single frame rewriting the middle overflow
                   page (natural commit 2 image).  At v2 the chain sources
                   are v1/v2/v1 (spans commits).
      overflow_only: v1 rewrites the full chain (natural commit 1);
                     v2 rewrites only the three overflow pages with the
                     natural commit-2 images (leaf page is not in commit 2,
                     so the leaf cell bytes are identical between v1/v2).
    """
    source_dir = os.path.join(directory, "source")
    db_source, page_count, connection = build_source(source_dir)
    wal_source = db_source + "-wal"

    with open(wal_source, "rb") as f:
        wal_header = f.read(WAL_HEADER_LENGTH)
    page_size = struct.unpack(">I", wal_header[8:12])[0]
    salts = struct.unpack(">II", wal_header[16:24])

    header, frames = _parse_wal_frames(wal_source, page_size)
    connection.close()
    # Group natural frames into commit records by commit marker.
    commits = []
    current = []
    for frame in frames:
        current.append(frame)
        if frame["commit_size"]:
            commits.append(current)
            current = []
    assert len(commits) == 2, [len(c) for c in commits]
    commit1 = {f["page_number"]: f for f in commits[0]}
    commit2 = {f["page_number"]: f for f in commits[1]}
    print("source page_count", page_count)
    print("commit1 pages", sorted(commit1))
    print("commit2 pages", sorted(commit2))

    # The table root is page 2 and the overflow chain is 3,4,5 for the chosen
    # blob length; discover the actual chain from the base db pages instead.
    base_db = os.path.join(source_dir, "source.sqlite")
    target_db = os.path.join(directory, "chain_test.sqlite")
    shutil.copy(base_db, target_db)

    leaf_page_number = 2
    # Determine chain page numbers by reading the leaf cell overflow pointer
    # and following next pointers in the base (v0) images.
    with open(base_db, "rb") as f:
        f.seek((leaf_page_number - 1) * page_size)
        leaf_page = f.read(page_size)
    # Leaf header at offset 0: type 0x0d, ncells at 3:5; pointer array at 8.
    ncells = struct.unpack(">H", leaf_page[3:5])[0]
    cell_offset = struct.unpack(">H", leaf_page[8:10])[0]

    def read_page(page_number):
        with open(base_db, "rb") as f:
            f.seek((page_number - 1) * page_size)
            return f.read(page_size)

    def varint(buf, off):
        value = 0
        for k in range(9):
            b = buf[off + k]
            if k == 8:
                value = (value << 8) | b
                return value, 9
            value = (value << 7) | (b & 0x7F)
            if not b & 0x80:
                return value, k + 1

    payload_size, pl = varint(leaf_page, cell_offset)
    rowid, rl = varint(leaf_page, cell_offset + pl)
    payload_offset = cell_offset + pl + rl
    u = page_size
    p = payload_size
    m = int((((u - 12) * 32) / 255) - 23)
    b = p
    if p > u - 35:
        b = m + ((p - m) % (u - 4))
        if b > u - 35:
            b = m
    overflow_root = struct.unpack(">I", leaf_page[payload_offset + b:
                                                 payload_offset + b + 4])[0]
    print(f"leaf cell off={cell_offset} rowid={rowid} p={p} b={b} overflow_root={overflow_root}")
    chain = []
    pn = overflow_root
    while pn:
        chain.append(pn)
        ov = read_page(pn)
        pn = struct.unpack(">I", ov[:4])[0]
    print("base chain", chain)
    assert len(chain) == 3, chain

    lpn, o1, o2, o3 = leaf_page_number, chain[0], chain[1], chain[2]
    target_wal = target_db + "-wal"

    if mode == "mixed_chain":
        # Commit record 1: natural commit-1 images for leaf + whole chain,
        # with the last frame (o3) carrying the commit marker / db size.
        spec1 = []
        ordered_pages = [lpn, o1, o2, o3]
        for idx, pn in enumerate(ordered_pages):
            commit_size = page_count if idx == len(ordered_pages) - 1 else 0
            spec1.append((pn, commit_size, commit1[pn]["page"]))
        # Commit record 2: a single frame rewriting the middle overflow page
        # using natural commit-2 image, marked as the commit frame.
        spec2 = [(o2, page_count, commit2[o2]["page"])]
        _write_wal(target_wal, wal_header, spec1 + spec2, salts)
    elif mode == "overflow_only":
        spec1 = []
        ordered_pages = [lpn, o1, o2, o3]
        for idx, pn in enumerate(ordered_pages):
            commit_size = page_count if idx == len(ordered_pages) - 1 else 0
            spec1.append((pn, commit_size, commit1[pn]["page"]))
        # Commit 2 rewrites only the overflow chain pages (natural commit-2
        # images); no leaf frame, so version-2 leaf stays at commit-1 source.
        spec2 = []
        for idx, pn in enumerate([o1, o2, o3]):
            commit_size = page_count if idx == 2 else 0
            spec2.append((pn, commit_size, commit2[pn]["page"]))
        _write_wal(target_wal, wal_header, spec1 + spec2, salts)
    else:
        raise ValueError(mode)

    # Remove any shm from the source connection artifacts in target dir
    shm = target_db + "-shm"
    if os.path.exists(shm):
        os.remove(shm)
    return target_db, {"leaf": lpn, "chain": chain, "page_count": page_count,
                       "split_b": b, "payload_size": p}


if __name__ == "__main__":
    out = sys.argv[1] if len(sys.argv) > 1 else "/workspace/.work/chain"
    mode = sys.argv[2] if len(sys.argv) > 2 else "mixed_chain"
    path, info = build_stitched_fixture(out, mode)
    print("built", path, info["chain"])
