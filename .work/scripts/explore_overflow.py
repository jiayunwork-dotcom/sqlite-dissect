"""Experiment: observe SQLite WAL frame layout for large BLOB updates."""
import os
import shutil
import sqlite3
import struct
import sys

OUT = sys.argv[1] if len(sys.argv) > 1 else "/workspace/.work/exp1"
os.makedirs(OUT, exist_ok=True)
db = os.path.join(OUT, "blob_test.sqlite")
if os.path.exists(db):
    os.remove(db)
for ext in ("-wal", "-shm"):
    p = db + ext
    if os.path.exists(p):
        os.remove(p)

con = sqlite3.connect(db)
con.execute("PRAGMA page_size=4096")
con.execute("PRAGMA journal_mode=WAL")
con.execute("PRAGMA wal_autocheckpoint=0")
con.execute("CREATE TABLE blob_table(id INTEGER PRIMARY KEY, name TEXT, blob BLOB)")
big1 = bytes((i * 7 + 1) & 0xFF for i in range(20000))
con.execute("INSERT INTO blob_table VALUES (1, 'row-one', ?)", (big1,))
con.commit()
con.execute("PRAGMA wal_checkpoint(TRUNCATE)")
print("after create+checkpoint, db pages:", con.execute("PRAGMA page_count").fetchone())

big2 = bytes((i * 3 + 5) & 0xFF for i in range(20000))
con.execute("UPDATE blob_table SET blob=? WHERE id=1", (big2,))
con.commit()
print("after update1 wal frames")

big3 = bytes((i * 11 + 2) & 0xFF for i in range(20000))
con.execute("UPDATE blob_table SET blob=? WHERE id=1", (big3,))
con.commit()
print("after update2")

# leave connection open while copying
snap = os.path.join(OUT, "blob_snap.sqlite")
shutil.copy(db, snap)
shutil.copy(db + "-wal", snap + "-wal")
con.close()

# Parse the WAL frames
wal = snap + "-wal"
with open(wal, "rb") as f:
    wh = f.read(32)
ps = struct.unpack(">I", wh[8:12])[0]
flen = 24 + ps
size = os.path.getsize(wal)
n = (size - 32) // flen
print("page_size", ps, "frames", n)
with open(wal, "rb") as f:
    f.seek(32)
    frames = []
    for i in range(n):
        fh = f.read(24)
        pageno, dbsize = struct.unpack(">II", fh[:8])
        page = f.read(ps)
        frames.append((i, pageno, dbsize, page[0]))
        print(f"frame {i}: page {pageno} commit_dbsize {dbsize} type 0x{page[0]:02x}")

# Dump with the library
sys.path.insert(0, "/workspace")
import warnings
warnings.simplefilter("ignore")
from sqlite_dissect.file.database.database import Database
from sqlite_dissect.file.wal.wal import WriteAheadLog
from sqlite_dissect.version_history import VersionHistory
from sqlite_dissect.file.database.utilities import get_pages_from_b_tree_page

database = Database(snap)
walobj = WriteAheadLog(snap + "-wal")
vh = VersionHistory(database, walobj)
for vn, v in vh.versions.items():
    print(f"--- version {vn} committed={getattr(v,'committed',None)} updated={v.updated_page_numbers}")
    root = v.get_b_tree_root_page(4 if False else None) if False else None
# find root page of blob_table from base schema
entries = {e.name: e for e in vh.versions[0].master_schema.master_schema_entries}
print("schema:", [(e.name, e.root_page_number) for e in vh.versions[0].master_schema.master_schema_entries])
rp = entries["blob_table"].root_page_number
for vn, v in vh.versions.items():
    root_page = v.get_b_tree_root_page(rp)
    pages = get_pages_from_b_tree_page(root_page)
    print(f"v{vn} table pages:")
    for p in pages:
        src = v.page_version_index[p.number]
        extra = ""
        if p.page_type == "OVERFLOW":
            extra = f"next={p.next_overflow_page_number} content_len={p.content_length} src_ver={p.page_version_number}"
        else:
            extra = f"cells={len(p.cells)}"
            for c in p.cells:
                if c.row_id == 1:
                    chain = [(op.number, op.page_version_number, op.next_overflow_page_number)
                             for op in c.overflow_pages.values()] if c.has_overflow else []
                    extra += f" | row1 cell_md5={c.md5_hex_digest[:10]} payload_md5={c.payload.md5_hex_digest[:10]} chain={chain}"
        print(f"   page {p.number} type={p.page_type} source_ver={src} {extra}")
