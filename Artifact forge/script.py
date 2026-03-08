import hashlib
import json
import logging
import os
import random
import sqlite3
import sys
import threading
import time
import traceback
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any, Callable, Dict, List, Optional, Tuple

try:
    from cryptography.fernet import Fernet, InvalidToken
    from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC
    from cryptography.hazmat.primitives import hashes
    from cryptography.hazmat.backends import default_backend
    import base64
    CRYPTO_AVAILABLE = True
except ImportError:
    CRYPTO_AVAILABLE = False

# ── Optional ML ───────────────────────────────────────────────────────────────
try:
    import numpy as np
    from sklearn.ensemble import IsolationForest
    SK_AVAILABLE = True
except ImportError:
    SK_AVAILABLE = False

# ── PyQt6 ─────────────────────────────────────────────────────────────────────
from PyQt6.QtCore import (
    Qt, QThread, pyqtSignal, QTimer, QSize, QPropertyAnimation,
    QEasingCurve, QAbstractTableModel, QModelIndex, QVariant,
)
from PyQt6.QtGui import (
    QColor, QFont, QPalette, QIcon, QPixmap, QPainter, QBrush,
    QLinearGradient, QPen, QFontDatabase,
)
from PyQt6.QtWidgets import (
    QApplication, QMainWindow, QWidget, QVBoxLayout, QHBoxLayout,
    QGridLayout, QLabel, QPushButton, QLineEdit, QTextEdit,
    QTableView, QHeaderView, QTabWidget, QProgressBar, QSpinBox,
    QCheckBox, QComboBox, QFileDialog, QFrame, QScrollArea,
    QSplitter, QGroupBox, QStatusBar, QSizePolicy, QAbstractItemView,
    QMessageBox, QSlider, QSpacerItem,
)

# ═══════════════════════════════════════════════════════════════════════════════
# CONSTANTS
# ═══════════════════════════════════════════════════════════════════════════════

LOG_FILE              = "error_log.txt"
DB_FILE               = "artifact_forge.db"
OUTPUT_DIR            = "recovered_artifacts"
BACKUP_FILE           = "data/backup.enc.json"
KEY_FILE              = "data/master.key"
REPLAY_WINDOW_SECONDS = 30
NONCE_HISTORY_LIMIT   = 2048

FILE_SIGNATURES: Dict[str, Tuple[bytes, bytes, str]] = {
    "JPEG": (b'\xff\xd8\xff',          b'\xff\xd9',           ".jpg"),
    "PNG":  (b'\x89PNG\r\n\x1a\n',     b'IEND\xaeB`\x82',     ".png"),
    "PDF":  (b'%PDF-',                 b'%%EOF',              ".pdf"),
    "GIF":  (b'GIF87a',                b'\x00;',              ".gif"),
    "ZIP":  (b'PK\x03\x04',            b'PK\x05\x06',         ".zip"),
    "EXE":  (b'MZ',                    b'\x00\x00',           ".exe"),
    "MP4":  (b'\x00\x00\x00\x18ftyp',  b'mdat',              ".mp4"),
    "DOCX": (b'PK\x03\x04',            b'PK\x05\x06',         ".docx"),
}

PRIORITY_WEIGHTS: Dict[str, int] = {
    "EXE": 95, "PDF": 88, "DOCX": 85, "JPEG": 78,
    "PNG": 74, "ZIP": 70, "MP4": 65,  "GIF": 58,
}

logging.basicConfig(
    filename=LOG_FILE, level=logging.ERROR,
    format="%(asctime)s | %(levelname)s | %(message)s",
)

# ═══════════════════════════════════════════════════════════════════════════════
# DESIGN TOKENS  (dark forensic / cybersecurity palette)
# ═══════════════════════════════════════════════════════════════════════════════

C_BG          = "#0D0F14"   # near-black background
C_SURFACE     = "#141820"   # card / panel surface
C_SURFACE2    = "#1C2230"   # elevated surface
C_BORDER      = "#252D3D"   # subtle border
C_ACCENT      = "#00C8FF"   # cyan primary accent
C_ACCENT2     = "#0084AA"   # darker cyan for hover
C_GREEN       = "#00E676"   # success / accepted
C_RED         = "#FF3D6B"   # danger / blocked
C_YELLOW      = "#FFD740"   # warning / pending
C_TEXT        = "#E8EAF0"   # primary text
C_TEXT_DIM    = "#6B7A99"   # secondary text
C_TEXT_BRIGHT = "#FFFFFF"   # pure white emphasis

GLOBAL_STYLESHEET = f"""
/* ── Global ────────────────────────────────────────────────── */
QWidget {{
    background-color: {C_BG};
    color: {C_TEXT};
    font-family: 'JetBrains Mono', 'Fira Code', 'Consolas', monospace;
    font-size: 13px;
}}
QMainWindow {{
    background-color: {C_BG};
}}

/* ── Scrollbars ─────────────────────────────────────────────── */
QScrollBar:vertical {{
    background: {C_SURFACE};
    width: 8px;
    border-radius: 4px;
}}
QScrollBar::handle:vertical {{
    background: {C_BORDER};
    border-radius: 4px;
    min-height: 20px;
}}
QScrollBar::handle:vertical:hover {{
    background: {C_ACCENT2};
}}
QScrollBar::add-line:vertical, QScrollBar::sub-line:vertical {{
    height: 0px;
}}
QScrollBar:horizontal {{
    background: {C_SURFACE};
    height: 8px;
    border-radius: 4px;
}}
QScrollBar::handle:horizontal {{
    background: {C_BORDER};
    border-radius: 4px;
}}

/* ── Tabs ───────────────────────────────────────────────────── */
QTabWidget::pane {{
    border: 1px solid {C_BORDER};
    border-radius: 8px;
    background: {C_SURFACE};
    top: -1px;
}}
QTabBar::tab {{
    background: {C_SURFACE};
    color: {C_TEXT_DIM};
    padding: 10px 22px;
    border: 1px solid {C_BORDER};
    border-bottom: none;
    border-top-left-radius: 6px;
    border-top-right-radius: 6px;
    margin-right: 2px;
    font-weight: 600;
    font-size: 12px;
    letter-spacing: 0.5px;
}}
QTabBar::tab:selected {{
    background: {C_SURFACE2};
    color: {C_ACCENT};
    border-bottom: 2px solid {C_ACCENT};
}}
QTabBar::tab:hover:!selected {{
    color: {C_TEXT};
    background: {C_SURFACE2};
}}

/* ── Buttons ────────────────────────────────────────────────── */
QPushButton {{
    background: {C_SURFACE2};
    color: {C_TEXT};
    border: 1px solid {C_BORDER};
    border-radius: 6px;
    padding: 8px 18px;
    font-weight: 600;
    font-size: 12px;
    letter-spacing: 0.3px;
}}
QPushButton:hover {{
    background: {C_BORDER};
    border-color: {C_ACCENT2};
    color: {C_TEXT_BRIGHT};
}}
QPushButton:pressed {{
    background: {C_ACCENT2};
    color: {C_BG};
}}
QPushButton#primary {{
    background: qlineargradient(x1:0,y1:0,x2:1,y2:0,
        stop:0 #0090C0, stop:1 {C_ACCENT});
    color: {C_BG};
    border: none;
    font-weight: 700;
    font-size: 13px;
    padding: 10px 24px;
}}
QPushButton#primary:hover {{
    background: qlineargradient(x1:0,y1:0,x2:1,y2:0,
        stop:0 {C_ACCENT}, stop:1 #40D8FF);
}}
QPushButton#primary:disabled {{
    background: {C_BORDER};
    color: {C_TEXT_DIM};
}}
QPushButton#danger {{
    background: transparent;
    color: {C_RED};
    border: 1px solid {C_RED};
}}
QPushButton#danger:hover {{
    background: {C_RED};
    color: {C_BG};
}}

/* ── Inputs ─────────────────────────────────────────────────── */
QLineEdit, QSpinBox, QComboBox {{
    background: {C_SURFACE2};
    color: {C_TEXT};
    border: 1px solid {C_BORDER};
    border-radius: 6px;
    padding: 8px 12px;
    font-size: 13px;
}}
QLineEdit:focus, QSpinBox:focus, QComboBox:focus {{
    border-color: {C_ACCENT};
    outline: none;
}}
QComboBox::drop-down {{
    border: none;
    width: 24px;
}}
QComboBox::down-arrow {{
    image: none;
    border-left: 5px solid transparent;
    border-right: 5px solid transparent;
    border-top: 6px solid {C_TEXT_DIM};
    margin-right: 6px;
}}
QComboBox QAbstractItemView {{
    background: {C_SURFACE2};
    border: 1px solid {C_BORDER};
    selection-background-color: {C_ACCENT2};
    color: {C_TEXT};
}}
QSpinBox::up-button, QSpinBox::down-button {{
    background: {C_BORDER};
    border: none;
    width: 18px;
}}

/* ── Tables ─────────────────────────────────────────────────── */
QTableView {{
    background: {C_SURFACE};
    gridline-color: {C_BORDER};
    border: 1px solid {C_BORDER};
    border-radius: 6px;
    selection-background-color: {C_SURFACE2};
    selection-color: {C_ACCENT};
    alternate-background-color: {C_SURFACE2};
    show-decoration-selected: 1;
}}
QTableView::item {{
    padding: 6px 10px;
    border-bottom: 1px solid {C_BORDER};
}}
QTableView::item:selected {{
    background: rgba(0, 200, 255, 0.12);
    color: {C_TEXT_BRIGHT};
}}
QHeaderView::section {{
    background: {C_SURFACE2};
    color: {C_ACCENT};
    padding: 8px 10px;
    border: none;
    border-bottom: 2px solid {C_ACCENT};
    font-weight: 700;
    font-size: 11px;
    letter-spacing: 1px;
    text-transform: uppercase;
}}
QHeaderView::section:hover {{
    background: {C_BORDER};
}}

/* ── Progress ───────────────────────────────────────────────── */
QProgressBar {{
    background: {C_SURFACE2};
    border: 1px solid {C_BORDER};
    border-radius: 6px;
    height: 8px;
    text-align: center;
    font-size: 10px;
    color: transparent;
}}
QProgressBar::chunk {{
    background: qlineargradient(x1:0,y1:0,x2:1,y2:0,
        stop:0 {C_ACCENT2}, stop:1 {C_ACCENT});
    border-radius: 5px;
}}

/* ── Group boxes ────────────────────────────────────────────── */
QGroupBox {{
    border: 1px solid {C_BORDER};
    border-radius: 8px;
    margin-top: 16px;
    padding-top: 12px;
    font-weight: 700;
    font-size: 11px;
    color: {C_TEXT_DIM};
    letter-spacing: 1px;
}}
QGroupBox::title {{
    subcontrol-origin: margin;
    subcontrol-position: top left;
    left: 12px;
    padding: 0 6px;
    color: {C_ACCENT};
    background: {C_BG};
}}

/* ── Log / text output ──────────────────────────────────────── */
QTextEdit {{
    background: {C_SURFACE};
    color: #A8B8D0;
    border: 1px solid {C_BORDER};
    border-radius: 6px;
    font-family: 'JetBrains Mono', 'Fira Code', 'Consolas', monospace;
    font-size: 12px;
    padding: 8px;
    selection-background-color: {C_ACCENT2};
}}

/* ── Frame / separator ──────────────────────────────────────── */
QFrame[frameShape="4"],
QFrame[frameShape="5"] {{
    color: {C_BORDER};
}}

/* ── Status bar ─────────────────────────────────────────────── */
QStatusBar {{
    background: {C_SURFACE};
    color: {C_TEXT_DIM};
    border-top: 1px solid {C_BORDER};
    font-size: 11px;
    padding: 4px 12px;
}}

/* ── Checkbox ───────────────────────────────────────────────── */
QCheckBox {{
    spacing: 8px;
    color: {C_TEXT};
    font-size: 12px;
}}
QCheckBox::indicator {{
    width: 16px;
    height: 16px;
    border-radius: 3px;
    border: 1px solid {C_BORDER};
    background: {C_SURFACE2};
}}
QCheckBox::indicator:checked {{
    background: {C_ACCENT};
    border-color: {C_ACCENT};
}}

/* ── Splitter ───────────────────────────────────────────────── */
QSplitter::handle {{
    background: {C_BORDER};
    width: 1px;
    height: 1px;
}}
"""

# ═══════════════════════════════════════════════════════════════════════════════
# BACKEND — all original classes preserved exactly
# ═══════════════════════════════════════════════════════════════════════════════

def log_error(ctx: str, exc: Exception) -> None:
    logging.error("[%s] %s: %s\n%s", ctx, type(exc).__name__, exc,
                  traceback.format_exc())

def _ts_now() -> str:
    return datetime.now(timezone.utc).isoformat()

def _ts() -> str:
    return datetime.now().strftime("%H:%M:%S")


# ── Encryption ────────────────────────────────────────────────────────────────

class EncryptionManager:
    def __init__(self, key_path: str = KEY_FILE,
                 passphrase: str = "artifact_forge_secret") -> None:
        self._fernet: Optional[Any] = None
        if not CRYPTO_AVAILABLE:
            return
        os.makedirs(os.path.dirname(key_path) if os.path.dirname(key_path) else ".", exist_ok=True)
        if os.path.exists(key_path):
            with open(key_path, "rb") as fh:
                bundle = json.loads(fh.read())
            salt = base64.urlsafe_b64decode(bundle["salt"])
        else:
            salt   = os.urandom(16)
            bundle = {"salt": base64.urlsafe_b64encode(salt).decode()}
            with open(key_path, "wb") as fh:
                fh.write(json.dumps(bundle).encode())
        kdf = PBKDF2HMAC(algorithm=hashes.SHA256(), length=32,
                         salt=salt, iterations=390_000, backend=default_backend())
        key = base64.urlsafe_b64encode(kdf.derive(passphrase.encode()))
        self._fernet = Fernet(key)

    def encrypt(self, plaintext: str) -> str:
        if self._fernet is None:
            return plaintext
        return self._fernet.encrypt(plaintext.encode()).decode()

    def decrypt(self, token: str) -> str:
        if self._fernet is None:
            return token
        return self._fernet.decrypt(token.encode()).decode()

    @property
    def available(self) -> bool:
        return self._fernet is not None


# ── Replay Guard ──────────────────────────────────────────────────────────────

class ReplayGuard:
    def __init__(self) -> None:
        self._seen_nonces: set = set()
        self._lock = threading.Lock()

    def generate_header(self) -> Dict[str, Any]:
        return {"ts": time.time(), "nonce": os.urandom(16).hex()}

    def validate(self, header: Dict[str, Any]) -> Tuple[bool, str]:
        ts    = header.get("ts", 0.0)
        nonce = header.get("nonce", "")
        age   = time.time() - ts
        if age < 0 or age > REPLAY_WINDOW_SECONDS:
            return False, f"Packet age {age:.1f}s outside replay window"
        with self._lock:
            if nonce in self._seen_nonces:
                return False, f"Replay blocked — nonce '{nonce[:8]}…' reused"
            self._seen_nonces.add(nonce)
            if len(self._seen_nonces) > NONCE_HISTORY_LIMIT:
                keep = list(self._seen_nonces)[NONCE_HISTORY_LIMIT // 2:]
                self._seen_nonces = set(keep)
        return True, "OK"


# ── Data Structures ───────────────────────────────────────────────────────────

class _DLLNode:
    __slots__ = ("data", "prev", "next")
    def __init__(self, data: Any) -> None:
        self.data = data
        self.prev: Optional["_DLLNode"] = None
        self.next: Optional["_DLLNode"] = None


class DoublyLinkedList:
    def __init__(self) -> None:
        self._head: Optional[_DLLNode] = None
        self._tail: Optional[_DLLNode] = None
        self._size = 0
        self._lock = threading.RLock()

    def insert_sorted(self, artifact: Any) -> None:
        with self._lock:
            new_node = _DLLNode(artifact)
            if self._head is None:
                self._head = self._tail = new_node
                self._size += 1
                return
            cur = self._head
            while cur is not None:
                if artifact.priority > cur.data.priority:
                    new_node.next = cur
                    new_node.prev = cur.prev
                    if cur.prev:
                        cur.prev.next = new_node
                    else:
                        self._head = new_node
                    cur.prev = new_node
                    self._size += 1
                    return
                cur = cur.next
            new_node.prev = self._tail
            if self._tail:
                self._tail.next = new_node
            self._tail = new_node
            self._size += 1

    def pop_head(self) -> Optional[Any]:
        with self._lock:
            if self._head is None:
                return None
            data = self._head.data
            self._head = self._head.next
            if self._head:
                self._head.prev = None
            else:
                self._tail = None
            self._size -= 1
            return data

    def is_empty(self) -> bool:
        with self._lock:
            return self._size == 0

    def all_sorted(self) -> List[Any]:
        with self._lock:
            result, cur = [], self._head
            while cur:
                result.append(cur.data)
                cur = cur.next
            return result

    def __len__(self) -> int:
        return self._size


class _BSTNode:
    __slots__ = ("key", "value", "left", "right")
    def __init__(self, key: str, value: Any) -> None:
        self.key   = key
        self.value = value
        self.left:  Optional["_BSTNode"] = None
        self.right: Optional["_BSTNode"] = None


class FragmentBST:
    def __init__(self) -> None:
        self._root: Optional[_BSTNode] = None
        self._size = 0
        self._lock = threading.Lock()

    def add(self, fid: str) -> None:
        with self._lock:
            self._root = self._insert(self._root, fid)

    def _insert(self, node: Optional[_BSTNode], key: str) -> _BSTNode:
        if node is None:
            self._size += 1
            return _BSTNode(key, [])
        if key < node.key:
            node.left = self._insert(node.left, key)
        elif key > node.key:
            node.right = self._insert(node.right, key)
        return node

    def link(self, a: str, b: str) -> None:
        with self._lock:
            na = self._search(self._root, a)
            nb = self._search(self._root, b)
            if na and b not in na.value:
                na.value.append(b)
            if nb and a not in nb.value:
                nb.value.append(a)

    def _search(self, node: Optional[_BSTNode], key: str) -> Optional[_BSTNode]:
        if node is None or node.key == key:
            return node
        return self._search(node.left if key < node.key else node.right, key)

    def connected(self, fid: str) -> List[str]:
        with self._lock:
            visited, queue = set(), [fid]
            while queue:
                cur = queue.pop(0)
                if cur in visited:
                    continue
                visited.add(cur)
                n = self._search(self._root, cur)
                if n:
                    queue.extend(n.value)
            return list(visited)


# ── ArtifactNode ─────────────────────────────────────────────────────────────

@dataclass
class ArtifactNode:
    name:      str
    atype:     str
    offset:    int
    size:      int
    checksum:  str
    data:      bytes = field(repr=False)
    priority:  int   = 50
    anomaly:   float = 0.5
    source:    str   = ""
    timestamp: str   = field(default_factory=_ts_now)

    def to_dict(self) -> Dict:
        return {k: v for k, v in self.__dict__.items() if k != "data"}


# ── DBManager ────────────────────────────────────────────────────────────────

class DBManager:
    def __init__(self, path: str = DB_FILE) -> None:
        self.path  = path
        self._lock = threading.Lock()
        self._init_schema()

    def _conn(self) -> sqlite3.Connection:
        conn = sqlite3.connect(self.path, timeout=10)
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA foreign_keys = ON")
        return conn

    def _init_schema(self) -> None:
        try:
            with self._lock:
                conn = self._conn()
                conn.executescript("""
                    CREATE TABLE IF NOT EXISTS sessions (
                        id INTEGER PRIMARY KEY AUTOINCREMENT,
                        name TEXT NOT NULL, source TEXT,
                        created TEXT NOT NULL,
                        status TEXT NOT NULL DEFAULT 'active'
                    );
                    CREATE TABLE IF NOT EXISTS artifacts (
                        id INTEGER PRIMARY KEY AUTOINCREMENT,
                        session_id INTEGER NOT NULL,
                        name TEXT NOT NULL, atype TEXT,
                        offset INTEGER, size INTEGER, checksum TEXT,
                        filepath TEXT, source TEXT,
                        priority INTEGER, anomaly REAL, timestamp TEXT,
                        FOREIGN KEY (session_id) REFERENCES sessions(id)
                    );
                    CREATE TABLE IF NOT EXISTS events (
                        id INTEGER PRIMARY KEY AUTOINCREMENT,
                        session_id INTEGER, node TEXT, etype TEXT,
                        msg TEXT, ts TEXT
                    );
                    CREATE TABLE IF NOT EXISTS auth_log (
                        id INTEGER PRIMARY KEY AUTOINCREMENT,
                        ts TEXT NOT NULL, event_type TEXT NOT NULL,
                        node TEXT, detail TEXT, outcome TEXT NOT NULL
                    );
                """)
                conn.commit(); conn.close()
        except Exception as exc:
            log_error("DBManager._init_schema", exc)

    def new_session(self, name: str, source: str) -> int:
        try:
            with self._lock:
                conn = self._conn()
                cur  = conn.execute(
                    "INSERT INTO sessions(name,source,created) VALUES(?,?,?)",
                    (name, source, _ts_now()))
                sid = cur.lastrowid; conn.commit(); conn.close(); return sid
        except Exception as exc:
            log_error("DBManager.new_session", exc); return -1

    def update_status(self, sid: int, status: str) -> None:
        try:
            with self._lock:
                conn = self._conn()
                conn.execute("UPDATE sessions SET status=? WHERE id=?", (status, sid))
                conn.commit(); conn.close()
        except Exception as exc:
            log_error("DBManager.update_status", exc)

    def sessions(self) -> List[Dict]:
        try:
            with self._lock:
                conn = self._conn()
                rows = [dict(r) for r in
                        conn.execute("SELECT * FROM sessions ORDER BY id DESC").fetchall()]
                conn.close(); return rows
        except Exception as exc:
            log_error("DBManager.sessions", exc); return []

    def save_artifact(self, sid: int, art: ArtifactNode, filepath: str) -> int:
        try:
            with self._lock:
                conn = self._conn()
                cur  = conn.execute(
                    "INSERT INTO artifacts(session_id,name,atype,offset,size,"
                    "checksum,filepath,source,priority,anomaly,timestamp) "
                    "VALUES(?,?,?,?,?,?,?,?,?,?,?)",
                    (sid, art.name, art.atype, art.offset, art.size,
                     art.checksum, filepath, art.source,
                     art.priority, art.anomaly, art.timestamp))
                aid = cur.lastrowid; conn.commit(); conn.close(); return aid
        except Exception as exc:
            log_error("DBManager.save_artifact", exc); return -1

    def artifacts(self, sid: int) -> List[Dict]:
        try:
            with self._lock:
                conn = self._conn()
                rows = [dict(r) for r in conn.execute(
                    "SELECT * FROM artifacts WHERE session_id=? ORDER BY priority DESC",
                    (sid,)).fetchall()]
                conn.close(); return rows
        except Exception as exc:
            log_error("DBManager.artifacts", exc); return []

    def log_event(self, sid: int, node: str, etype: str, msg: str) -> None:
        try:
            with self._lock:
                conn = self._conn()
                conn.execute(
                    "INSERT INTO events(session_id,node,etype,msg,ts) VALUES(?,?,?,?,?)",
                    (sid, node, etype, msg, _ts_now()))
                conn.commit(); conn.close()
        except Exception as exc:
            log_error("DBManager.log_event", exc)

    def log_auth(self, event_type: str, node: str, detail: str, outcome: str) -> None:
        try:
            with self._lock:
                conn = self._conn()
                conn.execute(
                    "INSERT INTO auth_log(ts,event_type,node,detail,outcome) VALUES(?,?,?,?,?)",
                    (_ts_now(), event_type, node, detail, outcome))
                conn.commit(); conn.close()
        except Exception as exc:
            log_error("DBManager.log_auth", exc)

    def auth_log(self, limit: int = 50) -> List[Dict]:
        try:
            with self._lock:
                conn = self._conn()
                rows = [dict(r) for r in conn.execute(
                    "SELECT * FROM auth_log ORDER BY ts DESC LIMIT ?",
                    (limit,)).fetchall()]
                conn.close(); return rows
        except Exception as exc:
            log_error("DBManager.auth_log", exc); return []

    def events(self, sid: int, limit: int = 300) -> List[Dict]:
        try:
            with self._lock:
                conn = self._conn()
                rows = [dict(r) for r in conn.execute(
                    "SELECT * FROM events WHERE session_id=? ORDER BY id DESC LIMIT ?",
                    (sid, limit)).fetchall()]
                conn.close(); return rows
        except Exception as exc:
            log_error("DBManager.events", exc); return []


# ── EncryptedBackup ───────────────────────────────────────────────────────────

class EncryptedBackup:
    def __init__(self, backup_path: str = BACKUP_FILE,
                 key_path: str = KEY_FILE) -> None:
        self.path = backup_path
        self._enc = EncryptionManager(key_path)
        os.makedirs(os.path.dirname(backup_path) if os.path.dirname(backup_path) else ".", exist_ok=True)

    def write(self, payload: Any) -> bool:
        try:
            plaintext = json.dumps(payload, indent=2, default=str)
            token = self._enc.encrypt(plaintext)
            with open(self.path, "w", encoding="utf-8") as fh:
                fh.write(token)
            return True
        except Exception as exc:
            log_error("EncryptedBackup.write", exc); return False

    def read(self) -> Optional[Any]:
        try:
            if not os.path.exists(self.path):
                return None
            with open(self.path, "r", encoding="utf-8") as fh:
                token = fh.read()
            return json.loads(self._enc.decrypt(token))
        except Exception as exc:
            log_error("EncryptedBackup.read", exc); return None

    @property
    def encryption_active(self) -> bool:
        return self._enc.available


# ── Carver ────────────────────────────────────────────────────────────────────

class Carver:
    def __init__(self) -> None:
        self.graph = FragmentBST()

    def carve(self, data: bytes, types: List[str],
              progress_cb: Optional[Callable[[int], None]] = None) -> List[ArtifactNode]:
        results, dlen = [], len(data)
        for ti, atype in enumerate(types):
            if atype not in FILE_SIGNATURES:
                continue
            hdr, ftr, ext = FILE_SIGNATURES[atype]
            pos = 0
            while pos < dlen:
                try:
                    hp = data.find(hdr, pos)
                    if hp == -1:
                        break
                    fp = data.find(ftr, hp + len(hdr))
                    if fp == -1:
                        pos = hp + 1; continue
                    ep    = fp + len(ftr)
                    chunk = data[hp:ep]
                    cs    = hashlib.sha256(chunk).hexdigest()
                    pri   = min(100, PRIORITY_WEIGHTS.get(atype, 50) + min(15, len(chunk) // 8192))
                    name  = f"{atype}_{hp:08X}{ext}"
                    node  = ArtifactNode(name, atype, hp, len(chunk), cs, chunk, pri)
                    fid   = f"{atype}_{hp}"
                    self.graph.add(fid)
                    if results and results[-1].atype == atype:
                        self.graph.link(f"{results[-1].atype}_{results[-1].offset}", fid)
                    results.append(node); pos = ep
                except Exception as exc:
                    log_error("Carver.carve:inner", exc); pos += 1
            if progress_cb:
                progress_cb(int((ti + 1) / len(types) * 100))
        return results


# ── AIScorer ──────────────────────────────────────────────────────────────────

class AIScorer:
    def train_and_score(self, nodes: List[ArtifactNode]) -> None:
        if not SK_AVAILABLE or len(nodes) < 4:
            for n in nodes: n.anomaly = 0.5
            return
        try:
            X = np.array([[n.size, n.priority, n.offset] for n in nodes], dtype=float)
            model = IsolationForest(contamination=0.1, random_state=42)
            model.fit(X)
            scores = model.decision_function(X)
            lo, hi = scores.min(), scores.max()
            rng = hi - lo or 1.0
            for i, n in enumerate(nodes):
                n.anomaly = float((scores[i] - lo) / rng)
        except Exception as exc:
            log_error("AIScorer", exc)
            for n in nodes: n.anomaly = 0.5


# ── MockDataGen ───────────────────────────────────────────────────────────────

class MockDataGen:
    @staticmethod
    def generate(size_kb: int = 512) -> bytes:
        buf = bytearray(size_kb * 1024)
        embeds = [
            b'\xff\xd8\xff\xe0' + b'\x00' * 60  + b'\xff\xd9',
            b'%PDF-1.6\n'       + b'\x00' * 100 + b'\n%%EOF\n',
            b'\x89PNG\r\n\x1a\n'+ b'\x00' * 40  + b'IEND\xaeB`\x82',
            b'MZ\x90\x00'       + b'\x00' * 80  + b'\x00\x00',
            b'%PDF-1.4\n'       + b'obj\n' * 10 + b'%%EOF\n',
            b'\xff\xd8\xff\xe1' + b'\x00' * 100 + b'\xff\xd9',
        ]
        random.seed(99)
        positions = sorted(random.sample(range(0, len(buf) - 500), len(embeds)))
        for p, embed in zip(positions, embeds):
            buf[p: p + len(embed)] = embed[: len(buf) - p]
        noise = bytearray(random.getrandbits(8) for _ in range(len(buf) // 3))
        sp = random.randint(0, len(buf) - len(noise) - 1)
        buf[sp: sp + len(noise)] = noise
        return bytes(buf)


# ── CollectorAgent ────────────────────────────────────────────────────────────

class CollectorAgent(threading.Thread):
    def __init__(self, nid: str, data: bytes, chunk_sz: int = 65536,
                 on_pkt=None, on_log=None, on_done=None, replay_guard=None) -> None:
        super().__init__(daemon=True)
        self.nid       = nid
        self.data      = data
        self.chunk_sz  = chunk_sz
        self.on_pkt    = on_pkt  or (lambda *a: None)
        self.on_log    = on_log  or (lambda *a: None)
        self.on_done   = on_done or (lambda *a: None)
        self._guard    = replay_guard or ReplayGuard()
        self._stop_evt = threading.Event()

    def stop(self) -> None:
        self._stop_evt.set()

    def run(self) -> None:
        try:
            total = len(self.data)
            off = pkt_num = 0
            self.on_log(self.nid, f"Agent {self.nid} online — {total:,} bytes")
            while off < total and not self._stop_evt.is_set():
                end    = min(off + self.chunk_sz, total)
                chunk  = self.data[off:end]
                header = self._guard.generate_header()
                meta   = {"header": header, "pkt": pkt_num,
                          "off": off, "sz": len(chunk),
                          "total": total, "nid": self.nid}
                self.on_pkt(self.nid, chunk, meta)
                self.on_log(self.nid,
                            f"{self.nid} pkt#{pkt_num} off=0x{off:08X} sz={len(chunk):,}")
                off     += len(chunk)
                pkt_num += 1
                time.sleep(0.005)
            self.on_done(self.nid)
        except Exception as exc:
            log_error(f"CollectorAgent[{self.nid}]", exc)
            self.on_done(self.nid)


# ── CarvePipeline ─────────────────────────────────────────────────────────────

class CarvePipeline:
    def __init__(self, db: DBManager, backup: EncryptedBackup) -> None:
        self.db     = db
        self.backup = backup
        self.ai     = AIScorer()
        self._guard = ReplayGuard()
        self._buf: bytearray = bytearray()
        self._lock         = threading.Lock()
        self._done_agents  = 0
        self._total_agents = 0
        self._all_done_evt = threading.Event()

    def run(self, raw: bytes, session_name: str, source: str,
            file_types: List[str], num_nodes: int,
            log_cb: Optional[Callable[[str], None]] = None) -> List[ArtifactNode]:
        emit = log_cb or print
        sid  = self.db.new_session(session_name, source)
        self.db.log_event(sid, "system", "start", f"Session '{session_name}' started")
        emit(f"[{_ts()}] Session {sid} started — {len(raw):,} bytes")

        self._buf          = bytearray()
        self._done_agents  = 0
        self._total_agents = num_nodes
        self._all_done_evt = threading.Event()

        chunk_sz = max(4096, len(raw) // num_nodes)
        agents   = []
        for i in range(num_nodes):
            start = i * chunk_sz
            end   = (i + 1) * chunk_sz if i < num_nodes - 1 else len(raw)
            nid   = f"NODE-{i + 1:02d}"
            agent = CollectorAgent(
                nid, raw[start:end], min(32768, end - start),
                on_pkt       = self._on_packet,
                on_log       = lambda n, m, cb=emit: cb(f"  {m}"),
                on_done      = self._on_agent_done,
                replay_guard = self._guard,
            )
            agents.append(agent)

        emit(f"[{_ts()}] Launching {num_nodes} collector agents")
        for agent in agents:
            agent.start()
        self._all_done_evt.wait(timeout=60)
        emit(f"[{_ts()}] All nodes done — {len(self._buf):,} bytes collected")

        emit(f"[{_ts()}] Carving for: {', '.join(file_types)}")
        carver = Carver()
        nodes  = carver.carve(bytes(self._buf), file_types)
        emit(f"[{_ts()}] Raw finds: {len(nodes)}")

        emit(f"[{_ts()}] Running anomaly scoring...")
        self.ai.train_and_score(nodes)

        pq = DoublyLinkedList()
        for node in nodes:
            pq.insert_sorted(node)

        outdir = os.path.join(OUTPUT_DIR, f"session_{sid}")
        os.makedirs(outdir, exist_ok=True)
        saved: List[ArtifactNode] = []
        rank = 1
        while not pq.is_empty():
            art = pq.pop_head()
            if art is None:
                break
            try:
                fp = os.path.join(outdir, art.name)
                with open(fp, "wb") as fh:
                    fh.write(art.data)
                art.source = art.source or "carver"
                self.db.save_artifact(sid, art, fp)
                self.db.log_event(sid, art.source, "saved",
                                  f"#{rank} {art.name} {art.size:,}B pri={art.priority}")
                emit(f"  #{rank:>3}  {art.name:<30}  {art.size:>8,}B  "
                     f"pri={art.priority:>3}  anom={art.anomaly:.3f}")
                saved.append(art); rank += 1
            except Exception as exc:
                log_error("CarvePipeline.save", exc)

        self.db.update_status(sid, "completed")
        self.db.log_event(sid, "system", "done", f"{len(saved)} artifacts recovered")
        ok = self.backup.write({
            "session_id": sid, "session_name": session_name,
            "artifact_count": len(saved),
            "artifacts": [a.to_dict() for a in saved],
        })
        enc_label = "encrypted" if self.backup.encryption_active else "plaintext"
        emit(f"[{_ts()}] Backup ({enc_label}): {self.backup.path} — {'OK' if ok else 'FAILED'}")
        emit(f"[{_ts()}] Session {sid} complete — {len(saved)} artifacts saved")
        return saved

    def _on_packet(self, nid: str, chunk: bytes, meta: Dict) -> None:
        header = meta.get("header", {})
        valid, reason = self._guard.validate(header)
        if valid:
            with self._lock:
                self._buf.extend(chunk)
            self.db.log_auth("PACKET_ACCEPTED", nid,
                             f"pkt#{meta.get('pkt','?')} off={meta.get('off','?')}",
                             "SUCCESS")
        else:
            self.db.log_auth("REPLAY_BLOCKED", nid, reason, "BLOCKED")

    def _on_agent_done(self, nid: str) -> None:
        with self._lock:
            self._done_agents += 1
            all_done = self._done_agents >= self._total_agents
        if all_done:
            self._all_done_evt.set()


# ═══════════════════════════════════════════════════════════════════════════════
# QThread WORKER  (runs pipeline off the UI thread)
# ═══════════════════════════════════════════════════════════════════════════════

class CarveWorker(QThread):
    log_line  = pyqtSignal(str)
    progress  = pyqtSignal(int)
    finished  = pyqtSignal(list)   # List[ArtifactNode]
    error_sig = pyqtSignal(str)

    def __init__(self, pipeline: CarvePipeline, raw: bytes,
                 session_name: str, source: str,
                 file_types: List[str], num_nodes: int) -> None:
        super().__init__()
        self.pipeline     = pipeline
        self.raw          = raw
        self.session_name = session_name
        self.source       = source
        self.file_types   = file_types
        self.num_nodes    = num_nodes

    def run(self) -> None:
        try:
            results = self.pipeline.run(
                self.raw, self.session_name, self.source,
                self.file_types, self.num_nodes,
                log_cb=lambda m: self.log_line.emit(m),
            )
            self.finished.emit(results)
        except Exception as exc:
            log_error("CarveWorker", exc)
            self.error_sig.emit(str(exc))


# ═══════════════════════════════════════════════════════════════════════════════
# TABLE MODEL HELPERS
# ═══════════════════════════════════════════════════════════════════════════════

class DictTableModel(QAbstractTableModel):
    """Generic read-only model that displays a list of dicts in a QTableView."""

    def __init__(self, rows: List[Dict], columns: List[str],
                 headers: Optional[List[str]] = None) -> None:
        super().__init__()
        self._rows    = rows
        self._cols    = columns
        self._headers = headers or columns

    def rowCount(self, parent=QModelIndex()) -> int:
        return len(self._rows)

    def columnCount(self, parent=QModelIndex()) -> int:
        return len(self._cols)

    def data(self, index: QModelIndex, role=Qt.ItemDataRole.DisplayRole):
        if not index.isValid():
            return None
        row = self._rows[index.row()]
        col = self._cols[index.column()]
        val = row.get(col, "")

        if role == Qt.ItemDataRole.DisplayRole:
            if isinstance(val, float):
                return f"{val:.3f}"
            return str(val)

        if role == Qt.ItemDataRole.ForegroundRole:
            # Colour-code outcome / status columns
            if col == "outcome":
                if str(val) == "SUCCESS":
                    return QColor(C_GREEN)
                if str(val) == "BLOCKED":
                    return QColor(C_RED)
            if col == "status":
                if str(val) == "completed":
                    return QColor(C_GREEN)
                if str(val) == "active":
                    return QColor(C_YELLOW)
            if col == "event_type":
                if "BLOCKED" in str(val):
                    return QColor(C_RED)
                if "ACCEPTED" in str(val):
                    return QColor(C_GREEN)
            if col == "priority":
                v = int(val) if str(val).isdigit() else 0
                if v >= 85:
                    return QColor(C_RED)
                if v >= 70:
                    return QColor(C_YELLOW)
                return QColor(C_GREEN)
        return None

    def headerData(self, section: int, orientation,
                   role=Qt.ItemDataRole.DisplayRole):
        if (orientation == Qt.Orientation.Horizontal
                and role == Qt.ItemDataRole.DisplayRole):
            return self._headers[section]
        return None

    def refresh(self, rows: List[Dict]) -> None:
        self.beginResetModel()
        self._rows = rows
        self.endResetModel()


# ═══════════════════════════════════════════════════════════════════════════════
# REUSABLE UI WIDGETS
# ═══════════════════════════════════════════════════════════════════════════════

class StatCard(QWidget):
    """A glowing stat tile showing a label and a large numeric value."""

    def __init__(self, label: str, value: str = "0",
                 color: str = C_ACCENT) -> None:
        super().__init__()
        self._color = color
        self.setFixedHeight(90)

        root = QVBoxLayout(self)
        root.setContentsMargins(16, 12, 16, 12)
        root.setSpacing(4)

        self.val_lbl = QLabel(value)
        self.val_lbl.setFont(QFont("JetBrains Mono", 28, QFont.Weight.Bold))
        self.val_lbl.setStyleSheet(f"color: {color}; background: transparent;")

        cap_lbl = QLabel(label.upper())
        cap_lbl.setStyleSheet(
            f"color: {C_TEXT_DIM}; font-size: 10px; letter-spacing: 1.5px; background: transparent;")

        root.addWidget(self.val_lbl)
        root.addWidget(cap_lbl)

    def set_value(self, v: str) -> None:
        self.val_lbl.setText(v)

    def paintEvent(self, event) -> None:
        painter = QPainter(self)
        painter.setRenderHint(QPainter.RenderHint.Antialiasing)
        rect = self.rect().adjusted(0, 0, -1, -1)

        # Background
        painter.setBrush(QBrush(QColor(C_SURFACE)))
        painter.setPen(QPen(QColor(C_BORDER), 1))
        painter.drawRoundedRect(rect, 8, 8)

        # Accent top border
        painter.setPen(QPen(QColor(self._color), 2))
        painter.drawLine(rect.left() + 8, rect.top() + 1,
                         rect.right() - 8, rect.top() + 1)
        super().paintEvent(event)


class SectionHeader(QLabel):
    """Styled section title with an accent left bar."""

    def __init__(self, text: str) -> None:
        super().__init__(text.upper())
        self.setStyleSheet(
            f"color: {C_ACCENT}; font-size: 11px; font-weight: 700; "
            f"letter-spacing: 2px; padding: 0; background: transparent;")
        self.setContentsMargins(10, 0, 0, 0)

    def paintEvent(self, event) -> None:
        painter = QPainter(self)
        painter.setRenderHint(QPainter.RenderHint.Antialiasing)
        painter.setPen(QPen(QColor(C_ACCENT), 3))
        painter.drawLine(0, 4, 0, self.height() - 4)
        super().paintEvent(event)


def make_table(columns: List[str], headers: Optional[List[str]] = None) -> QTableView:
    """Create a styled QTableView with an empty DictTableModel."""
    model = DictTableModel([], columns, headers)
    view  = QTableView()
    view.setModel(model)
    view.setAlternatingRowColors(True)
    view.setSelectionBehavior(QAbstractItemView.SelectionBehavior.SelectRows)
    view.setEditTriggers(QAbstractItemView.EditTrigger.NoEditTriggers)
    view.horizontalHeader().setStretchLastSection(True)
    view.verticalHeader().setVisible(False)
    view.verticalHeader().setDefaultSectionSize(36)
    view.setShowGrid(False)
    return view


def h_sep() -> QFrame:
    f = QFrame()
    f.setFrameShape(QFrame.Shape.HLine)
    f.setStyleSheet(f"color: {C_BORDER};")
    return f


def label(text: str, dim: bool = False, bold: bool = False,
          size: int = 13) -> QLabel:
    lbl = QLabel(text)
    color = C_TEXT_DIM if dim else C_TEXT
    weight = "700" if bold else "400"
    lbl.setStyleSheet(
        f"color: {color}; font-size: {size}px; font-weight: {weight}; background: transparent;")
    return lbl


# ═══════════════════════════════════════════════════════════════════════════════
# TABS
# ═══════════════════════════════════════════════════════════════════════════════

# ── Dashboard ────────────────────────────────────────────────────────────────

class DashboardTab(QWidget):
    def __init__(self, db: DBManager, backup: EncryptedBackup) -> None:
        super().__init__()
        self.db     = db
        self.backup = backup
        self._build()

        self._timer = QTimer(self)
        self._timer.timeout.connect(self.refresh)
        self._timer.start(3000)

    def _build(self) -> None:
        root = QVBoxLayout(self)
        root.setContentsMargins(24, 20, 24, 20)
        root.setSpacing(16)

        # Header row
        hdr = QHBoxLayout()
        hdr.setSpacing(8)
        title = QLabel("ARTIFACT FORGE")
        title.setFont(QFont("JetBrains Mono", 20, QFont.Weight.Bold))
        title.setStyleSheet(f"color: {C_ACCENT}; background: transparent; letter-spacing: 2px;")
        sub = label("  Distributed Forensic Extractor", dim=True, size=12)
        hdr.addWidget(title)
        hdr.addWidget(sub)
        hdr.addStretch()

        # Encryption badge
        self.enc_badge = QLabel()
        self.enc_badge.setFixedHeight(28)
        self.enc_badge.setStyleSheet(
            f"border-radius: 5px; padding: 4px 12px; font-size: 11px; font-weight: 700;")
        hdr.addWidget(self.enc_badge)
        root.addLayout(hdr)
        root.addWidget(h_sep())

        # Stat cards
        cards_row = QHBoxLayout()
        cards_row.setSpacing(12)
        self.card_sessions  = StatCard("Sessions",  "0", C_ACCENT)
        self.card_artifacts = StatCard("Artifacts", "0", C_GREEN)
        self.card_blocked   = StatCard("Replays Blocked", "0", C_RED)
        self.card_db        = StatCard("Database", "—", C_YELLOW)
        for c in (self.card_sessions, self.card_artifacts,
                  self.card_blocked, self.card_db):
            cards_row.addWidget(c)
        root.addLayout(cards_row)

        # Recent sessions
        root.addWidget(SectionHeader("Recent Sessions"))
        self.sessions_table = make_table(
            ["id", "name", "source", "status", "created"],
            ["ID", "Name", "Source", "Status", "Created"],
        )
        self.sessions_table.setMaximumHeight(220)
        root.addWidget(self.sessions_table)

        # Recent auth log
        root.addWidget(SectionHeader("Security Audit  —  Latest 20 Events"))
        self.auth_table = make_table(
            ["ts", "event_type", "node", "outcome", "detail"],
            ["Timestamp", "Event", "Node", "Outcome", "Detail"],
        )
        self.auth_table.setMaximumHeight(200)
        root.addWidget(self.auth_table)
        root.addStretch()
        self.refresh()

    def refresh(self) -> None:
        sessions  = self.db.sessions()
        auth_rows = self.db.auth_log(limit=20)

        total_arts = sum(
            len(self.db.artifacts(s["id"])) for s in sessions
        )
        blocked = sum(1 for r in auth_rows if r.get("outcome") == "BLOCKED")

        self.card_sessions.set_value(str(len(sessions)))
        self.card_artifacts.set_value(str(total_arts))
        self.card_blocked.set_value(str(blocked))
        self.card_db.set_value(os.path.basename(self.db.path))

        enc = self.backup.encryption_active
        self.enc_badge.setText("  AES-256 ACTIVE  " if enc else "  ENCRYPTION OFF  ")
        self.enc_badge.setStyleSheet(
            f"border-radius: 5px; padding: 4px 12px; font-size: 11px; font-weight: 700;"
            f"background: {'rgba(0,230,118,0.15)' if enc else 'rgba(255,61,107,0.15)'};"
            f"color: {C_GREEN if enc else C_RED};"
            f"border: 1px solid {C_GREEN if enc else C_RED};")

        self.sessions_table.model().refresh(sessions)
        self.auth_table.model().refresh(auth_rows)

        for i, w in enumerate([160, 200, 200, 100, 260]):
            self.sessions_table.setColumnWidth(i, w)
        for i, w in enumerate([220, 160, 80, 90, 300]):
            self.auth_table.setColumnWidth(i, w)


# ── Carve Session ─────────────────────────────────────────────────────────────

class CarveTab(QWidget):
    session_completed = pyqtSignal()

    def __init__(self, db: DBManager, backup: EncryptedBackup) -> None:
        super().__init__()
        self.db       = db
        self.backup   = backup
        self.pipeline = CarvePipeline(db, backup)
        self.worker: Optional[CarveWorker] = None
        self._build()

    def _build(self) -> None:
        root = QVBoxLayout(self)
        root.setContentsMargins(24, 20, 24, 20)
        root.setSpacing(14)

        root.addWidget(SectionHeader("New Carve Session"))

        # ── Config grid ───────────────────────────────────────────────────────
        cfg = QGroupBox("SESSION CONFIGURATION")
        cfg_layout = QGridLayout(cfg)
        cfg_layout.setSpacing(10)
        cfg_layout.setContentsMargins(16, 20, 16, 16)

        # Row 0: session name + investigator
        cfg_layout.addWidget(label("Session Name", dim=True), 0, 0)
        self.inp_name = QLineEdit()
        self.inp_name.setPlaceholderText("e.g. Investigation_2024_01")
        cfg_layout.addWidget(self.inp_name, 0, 1)

        cfg_layout.addWidget(label("Investigator", dim=True), 0, 2)
        self.inp_inv = QLineEdit()
        self.inp_inv.setPlaceholderText("Your name")
        cfg_layout.addWidget(self.inp_inv, 0, 3)

        # Row 1: source
        cfg_layout.addWidget(label("Data Source", dim=True), 1, 0)
        self.src_combo = QComboBox()
        self.src_combo.addItems(["Generate Mock Disk Image", "Load File from Disk"])
        self.src_combo.currentIndexChanged.connect(self._on_source_changed)
        cfg_layout.addWidget(self.src_combo, 1, 1)

        self.mock_size = QSpinBox()
        self.mock_size.setRange(64, 4096)
        self.mock_size.setValue(512)
        self.mock_size.setSuffix("  KB")
        cfg_layout.addWidget(label("Image Size", dim=True), 1, 2)
        cfg_layout.addWidget(self.mock_size, 1, 3)

        # Row 2: file path (hidden by default)
        self.file_label = label("File Path", dim=True)
        self.file_label.hide()
        self.inp_path = QLineEdit()
        self.inp_path.setPlaceholderText("Select a binary file…")
        self.inp_path.hide()
        self.btn_browse = QPushButton("Browse…")
        self.btn_browse.hide()
        self.btn_browse.clicked.connect(self._browse)
        cfg_layout.addWidget(self.file_label, 2, 0)
        cfg_layout.addWidget(self.inp_path,   2, 1, 1, 2)
        cfg_layout.addWidget(self.btn_browse, 2, 3)

        # Row 3: nodes + file types
        cfg_layout.addWidget(label("Collector Nodes", dim=True), 3, 0)
        self.spin_nodes = QSpinBox()
        self.spin_nodes.setRange(1, 8)
        self.spin_nodes.setValue(3)
        cfg_layout.addWidget(self.spin_nodes, 3, 1)

        cfg_layout.addWidget(label("File Types", dim=True), 3, 2)
        types_widget = QWidget()
        types_layout = QHBoxLayout(types_widget)
        types_layout.setContentsMargins(0, 0, 0, 0)
        types_layout.setSpacing(6)
        self.type_checks: Dict[str, QCheckBox] = {}
        for ft in FILE_SIGNATURES:
            cb = QCheckBox(ft)
            cb.setChecked(True)
            self.type_checks[ft] = cb
            types_layout.addWidget(cb)
        types_layout.addStretch()
        cfg_layout.addWidget(types_widget, 3, 3)

        root.addWidget(cfg)

        # ── Action row ────────────────────────────────────────────────────────
        action_row = QHBoxLayout()
        action_row.setSpacing(10)
        self.btn_start = QPushButton("▶  START CARVE SESSION")
        self.btn_start.setObjectName("primary")
        self.btn_start.setMinimumHeight(44)
        self.btn_start.clicked.connect(self._start)

        self.btn_stop = QPushButton("■  Stop")
        self.btn_stop.setObjectName("danger")
        self.btn_stop.setEnabled(False)
        self.btn_stop.clicked.connect(self._stop)

        action_row.addWidget(self.btn_start)
        action_row.addWidget(self.btn_stop)
        action_row.addStretch()
        root.addLayout(action_row)

        # ── Progress ──────────────────────────────────────────────────────────
        self.progress = QProgressBar()
        self.progress.setRange(0, 0)
        self.progress.setValue(0)
        self.progress.hide()
        root.addWidget(self.progress)

        # ── Splitter: log  |  results ─────────────────────────────────────────
        split = QSplitter(Qt.Orientation.Horizontal)
        split.setChildrenCollapsible(False)

        # Log panel
        log_panel = QWidget()
        lp = QVBoxLayout(log_panel)
        lp.setContentsMargins(0, 0, 0, 0)
        lp.setSpacing(6)
        lp.addWidget(SectionHeader("Live Log"))
        self.log_box = QTextEdit()
        self.log_box.setReadOnly(True)
        self.log_box.setMinimumHeight(200)
        lp.addWidget(self.log_box)
        split.addWidget(log_panel)

        # Results panel
        res_panel = QWidget()
        rp = QVBoxLayout(res_panel)
        rp.setContentsMargins(0, 0, 0, 0)
        rp.setSpacing(6)
        rp.addWidget(SectionHeader("Recovered Artifacts"))
        self.result_table = make_table(
            ["name", "atype", "size", "priority", "anomaly", "checksum"],
            ["Name", "Type", "Size (B)", "Priority", "Anomaly", "SHA-256"],
        )
        rp.addWidget(self.result_table)
        split.addWidget(res_panel)

        split.setSizes([500, 500])
        root.addWidget(split)

    def _on_source_changed(self, idx: int) -> None:
        is_file = idx == 1
        self.mock_size.setVisible(not is_file)
        self.file_label.setVisible(is_file)
        self.inp_path.setVisible(is_file)
        self.btn_browse.setVisible(is_file)

    def _browse(self) -> None:
        path, _ = QFileDialog.getOpenFileName(self, "Select Binary File", "", "All Files (*)")
        if path:
            self.inp_path.setText(path)

    def _start(self) -> None:
        name = self.inp_name.text().strip()
        inv  = self.inp_inv.text().strip()
        if not name:
            self._log("[!] Session name is required.")
            return
        if not inv:
            self._log("[!] Investigator name is required.")
            return

        file_types = [ft for ft, cb in self.type_checks.items() if cb.isChecked()]
        if not file_types:
            self._log("[!] Select at least one file type.")
            return

        if self.src_combo.currentIndex() == 0:
            size_kb = self.mock_size.value()
            self._log(f"[*] Generating {size_kb} KB mock disk image…")
            raw    = MockDataGen.generate(size_kb)
            source = "__MOCK__"
        else:
            path = self.inp_path.text().strip()
            if not os.path.isfile(path):
                self._log("[!] File not found.")
                return
            with open(path, "rb") as fh:
                raw = fh.read()
            source = path
            self._log(f"[*] Loaded {len(raw):,} bytes from {path}")

        self.log_box.clear()
        self.result_table.model().refresh([])
        self.progress.show()
        self.btn_start.setEnabled(False)
        self.btn_stop.setEnabled(True)

        self.worker = CarveWorker(
            self.pipeline, raw, name, source,
            file_types, self.spin_nodes.value())
        self.worker.log_line.connect(self._log)
        self.worker.finished.connect(self._on_done)
        self.worker.error_sig.connect(self._on_error)
        self.worker.start()

    def _stop(self) -> None:
        if self.worker:
            self.worker.terminate()
        self._reset_ui()
        self._log("[!] Session stopped by user.")

    def _on_done(self, artifacts: List[ArtifactNode]) -> None:
        self._reset_ui()
        rows = [a.to_dict() for a in artifacts]
        self.result_table.model().refresh(rows)
        for i, w in enumerate([240, 55, 90, 75, 75, 200]):
            self.result_table.setColumnWidth(i, w)
        self._log(f"\n[✓] Done — {len(artifacts)} artifact(s) recovered.")
        self.session_completed.emit()

    def _on_error(self, msg: str) -> None:
        self._reset_ui()
        self._log(f"[✗] Error: {msg}")

    def _reset_ui(self) -> None:
        self.progress.hide()
        self.btn_start.setEnabled(True)
        self.btn_stop.setEnabled(False)

    def _log(self, msg: str) -> None:
        ts   = datetime.now().strftime("%H:%M:%S")
        line = msg if msg.startswith("[") else msg

        # Colour tags
        if "[✓]" in msg or "complete" in msg.lower():
            color = C_GREEN
        elif "[✗]" in msg or "error" in msg.lower() or "blocked" in msg.lower():
            color = C_RED
        elif "[*]" in msg or "launching" in msg.lower():
            color = C_ACCENT
        elif "pkt#" in msg or "NODE" in msg:
            color = "#6B8CB0"
        else:
            color = C_TEXT

        self.log_box.append(
            f'<span style="color:{C_TEXT_DIM}">{ts}</span> '
            f'<span style="color:{color}">{msg}</span>')
        sb = self.log_box.verticalScrollBar()
        sb.setValue(sb.maximum())


# ── Sessions Browser ──────────────────────────────────────────────────────────

class SessionsTab(QWidget):
    def __init__(self, db: DBManager) -> None:
        super().__init__()
        self.db = db
        self._build()

    def _build(self) -> None:
        root = QVBoxLayout(self)
        root.setContentsMargins(24, 20, 24, 20)
        root.setSpacing(14)

        hdr = QHBoxLayout()
        hdr.addWidget(SectionHeader("All Sessions"))
        hdr.addStretch()
        btn_refresh = QPushButton("↺  Refresh")
        btn_refresh.clicked.connect(self.refresh)
        hdr.addWidget(btn_refresh)
        root.addLayout(hdr)

        self.session_table = make_table(
            ["id", "name", "source", "status", "created"],
            ["ID", "Session Name", "Source", "Status", "Created"],
        )
        self.session_table.setMaximumHeight(220)
        self.session_table.selectionModel().currentRowChanged.connect(
            self._on_session_selected)
        root.addWidget(self.session_table)

        root.addWidget(h_sep())
        root.addWidget(SectionHeader("Artifacts in Selected Session"))

        self.artifact_table = make_table(
            ["id", "name", "atype", "size", "priority", "anomaly", "checksum", "timestamp"],
            ["ID", "Name", "Type", "Size", "Pri", "Anomaly", "SHA-256", "Timestamp"],
        )
        root.addWidget(self.artifact_table)
        self.refresh()

    def refresh(self) -> None:
        rows = self.db.sessions()
        self.session_table.model().refresh(rows)
        for i, w in enumerate([50, 200, 200, 100, 260]):
            self.session_table.setColumnWidth(i, w)

    def _on_session_selected(self, current, _) -> None:
        if not current.isValid():
            return
        rows = self.session_table.model()._rows
        if not rows:
            return
        sid = rows[current.row()].get("id")
        if sid is None:
            return
        arts = self.db.artifacts(sid)
        self.artifact_table.model().refresh(arts)
        for i, w in enumerate([50, 220, 55, 90, 55, 70, 200, 200]):
            self.artifact_table.setColumnWidth(i, w)


# ── Security / Auth Log ────────────────────────────────────────────────────────

class SecurityTab(QWidget):
    def __init__(self, db: DBManager, pipeline_ref) -> None:
        super().__init__()
        self.db            = db
        self.pipeline_ref  = pipeline_ref
        self._build()

    def _build(self) -> None:
        root = QVBoxLayout(self)
        root.setContentsMargins(24, 20, 24, 20)
        root.setSpacing(14)

        # Auth log section
        hdr = QHBoxLayout()
        hdr.addWidget(SectionHeader("Packet Authentication Log"))
        hdr.addStretch()
        btn_r = QPushButton("↺  Refresh")
        btn_r.clicked.connect(self.refresh)
        hdr.addWidget(btn_r)
        root.addLayout(hdr)

        self.auth_table = make_table(
            ["ts", "event_type", "node", "outcome", "detail"],
            ["Timestamp", "Event Type", "Node", "Outcome", "Detail"],
        )
        self.auth_table.setMaximumHeight(260)
        root.addWidget(self.auth_table)

        root.addWidget(h_sep())

        # Replay demo section
        root.addWidget(SectionHeader("Live Replay-Attack Demonstration"))

        demo_row = QHBoxLayout()
        demo_row.setSpacing(12)
        self.btn_demo = QPushButton("⚡  Run Replay Attack Demo")
        self.btn_demo.setObjectName("primary")
        self.btn_demo.clicked.connect(self._run_demo)
        demo_row.addWidget(self.btn_demo)
        demo_row.addStretch()
        root.addLayout(demo_row)

        self.demo_box = QTextEdit()
        self.demo_box.setReadOnly(True)
        self.demo_box.setMaximumHeight(180)
        self.demo_box.setPlaceholderText(
            "Click 'Run Replay Attack Demo' to demonstrate nonce-based rejection…")
        root.addWidget(self.demo_box)

        root.addWidget(h_sep())

        # Stats row
        stats_row = QHBoxLayout()
        stats_row.setSpacing(12)
        self.card_accepted = StatCard("Packets Accepted", "0", C_GREEN)
        self.card_blocked  = StatCard("Replays Blocked",  "0", C_RED)
        stats_row.addWidget(self.card_accepted)
        stats_row.addWidget(self.card_blocked)
        stats_row.addStretch()
        root.addLayout(stats_row)
        root.addStretch()
        self.refresh()

    def refresh(self) -> None:
        rows = self.db.auth_log(limit=200)
        accepted = sum(1 for r in rows if r.get("outcome") == "SUCCESS")
        blocked  = sum(1 for r in rows if r.get("outcome") == "BLOCKED")
        self.card_accepted.set_value(str(accepted))
        self.card_blocked.set_value(str(blocked))
        display = rows[:50]
        self.auth_table.model().refresh(display)
        for i, w in enumerate([220, 160, 80, 90, 350]):
            self.auth_table.setColumnWidth(i, w)

    def _run_demo(self) -> None:
        guard  = self.pipeline_ref._guard
        header = guard.generate_header()

        self.demo_box.clear()
        self.demo_box.append(
            f'<span style="color:{C_TEXT_DIM}">Generated header:</span> '
            f'<span style="color:{C_ACCENT}">ts={header["ts"]:.3f}  '
            f'nonce={header["nonce"][:24]}…</span><br>')

        v1, r1 = guard.validate(header)
        color1 = C_GREEN if v1 else C_RED
        self.demo_box.append(
            f'<span style="color:{C_TEXT_DIM}">First  submission → </span>'
            f'<span style="color:{color1}; font-weight:700">'
            f'valid={v1}  reason={r1}</span>')

        v2, r2 = guard.validate(header)
        color2 = C_GREEN if v2 else C_RED
        self.demo_box.append(
            f'<span style="color:{C_TEXT_DIM}">Second submission → </span>'
            f'<span style="color:{color2}; font-weight:700">'
            f'valid={v2}  reason={r2}</span><br>')

        self.demo_box.append(
            f'<span style="color:{C_YELLOW}">▶ The second packet was rejected '
            f'because its nonce was already consumed. An attacker cannot '
            f'replay this packet even if they captured it on the wire.</span>')

        # Log to DB
        self.db.log_auth("DEMO_REPLAY_BLOCKED", "DEMO",
                         f"nonce={header['nonce'][:16]}", "BLOCKED")
        self.refresh()


# ── Backup / Restore ──────────────────────────────────────────────────────────

class BackupTab(QWidget):
    def __init__(self, backup: EncryptedBackup) -> None:
        super().__init__()
        self.backup = backup
        self._build()

    def _build(self) -> None:
        root = QVBoxLayout(self)
        root.setContentsMargins(24, 20, 24, 20)
        root.setSpacing(14)

        root.addWidget(SectionHeader("Encrypted Backup — Data at Rest"))

        # Status card
        status_row = QHBoxLayout()
        self.enc_card = StatCard(
            "Encryption",
            "AES-FERNET" if self.backup.encryption_active else "DISABLED",
            C_GREEN if self.backup.encryption_active else C_RED,
        )
        self.path_card = StatCard("Backup Path", self.backup.path, C_YELLOW)
        status_row.addWidget(self.enc_card)
        status_row.addWidget(self.path_card)
        status_row.addStretch()
        root.addLayout(status_row)

        root.addWidget(h_sep())
        root.addWidget(SectionHeader("Restore Backup"))

        btn_row = QHBoxLayout()
        btn_restore = QPushButton("🔓  Decrypt & View Backup")
        btn_restore.setObjectName("primary")
        btn_restore.clicked.connect(self._restore)
        btn_row.addWidget(btn_restore)
        btn_row.addStretch()
        root.addLayout(btn_row)

        self.restore_box = QTextEdit()
        self.restore_box.setReadOnly(True)
        self.restore_box.setMinimumHeight(280)
        self.restore_box.setPlaceholderText(
            "Click 'Decrypt & View Backup' to inspect the last backup…\n\n"
            "The file is stored AES-256 encrypted on disk using Fernet + "
            "PBKDF2-HMAC-SHA256 (390,000 iterations).")
        root.addWidget(self.restore_box)
        root.addStretch()

    def _restore(self) -> None:
        self.restore_box.clear()
        data = self.backup.read()
        if data is None:
            self.restore_box.append(
                f'<span style="color:{C_RED}">[!] No backup found at '
                f'{self.backup.path}</span>')
            return

        enc_label = "AES-Fernet (PBKDF2-SHA256)" if self.backup.encryption_active \
                    else "plaintext (no crypto lib)"

        def row(k: str, v: str, vc: str = C_TEXT) -> str:
            return (f'<span style="color:{C_TEXT_DIM}">{k:20s}</span>'
                    f'<span style="color:{vc}">{v}</span>')

        self.restore_box.append(
            f'<span style="color:{C_GREEN}; font-weight:700">'
            f'Backup decrypted successfully ({enc_label})</span><br>')
        self.restore_box.append(row("Session ID",    str(data.get("session_id"))))
        self.restore_box.append(row("Session Name",  str(data.get("session_name"))))
        self.restore_box.append(
            row("Artifact Count", str(data.get("artifact_count")), C_ACCENT))
        self.restore_box.append("")

        arts = data.get("artifacts", [])
        if arts:
            self.restore_box.append(
                f'<span style="color:{C_ACCENT}; font-weight:700">Artifacts:</span>')
            for i, art in enumerate(arts[:30], start=1):
                self.restore_box.append(
                    f'<span style="color:{C_TEXT_DIM}">'
                    f'  [{i:>3}]</span> '
                    f'<span style="color:{C_TEXT}">{art.get("name",""):<34}</span>'
                    f'<span style="color:{C_TEXT_DIM}">type=</span>'
                    f'<span style="color:{C_YELLOW}">{art.get("atype",""):<5}</span>  '
                    f'<span style="color:{C_TEXT_DIM}">pri=</span>'
                    f'<span style="color:{C_ACCENT}">{art.get("priority","")}</span>')
            if len(arts) > 30:
                self.restore_box.append(
                    f'<span style="color:{C_TEXT_DIM}">  … and '
                    f'{len(arts)-30} more</span>')


# ═══════════════════════════════════════════════════════════════════════════════
# MAIN WINDOW
# ═══════════════════════════════════════════════════════════════════════════════

class MainWindow(QMainWindow):
    def __init__(self) -> None:
        super().__init__()
        self.setWindowTitle("Artifact Forge — Distributed Forensic Extractor")
        self.setMinimumSize(1280, 820)
        self.resize(1400, 900)

        # Backend singletons
        self.db     = DBManager()
        self.backup = EncryptedBackup()

        self._build_ui()
        self._apply_window_icon()

    def _apply_window_icon(self) -> None:
        pix = QPixmap(32, 32)
        pix.fill(Qt.GlobalColor.transparent)
        p = QPainter(pix)
        p.setRenderHint(QPainter.RenderHint.Antialiasing)
        p.setBrush(QBrush(QColor(C_ACCENT)))
        p.setPen(Qt.PenStyle.NoPen)
        p.drawEllipse(4, 4, 24, 24)
        p.setBrush(QBrush(QColor(C_BG)))
        p.drawEllipse(10, 10, 12, 12)
        p.end()
        self.setWindowIcon(QIcon(pix))

    def _build_ui(self) -> None:
        central = QWidget()
        self.setCentralWidget(central)

        main_layout = QVBoxLayout(central)
        main_layout.setContentsMargins(0, 0, 0, 0)
        main_layout.setSpacing(0)

        # ── Top bar ──────────────────────────────────────────────────────────
        topbar = QWidget()
        topbar.setFixedHeight(56)
        topbar.setStyleSheet(
            f"background: {C_SURFACE}; border-bottom: 1px solid {C_BORDER};")
        tb_layout = QHBoxLayout(topbar)
        tb_layout.setContentsMargins(20, 0, 20, 0)

        logo = QLabel("⬡ ARTIFACT FORGE")
        logo.setFont(QFont("JetBrains Mono", 14, QFont.Weight.Bold))
        logo.setStyleSheet(f"color: {C_ACCENT}; background: transparent; letter-spacing: 2px;")

        self.clock_lbl = QLabel()
        self.clock_lbl.setStyleSheet(
            f"color: {C_TEXT_DIM}; font-size: 12px; background: transparent;")

        clock_timer = QTimer(self)
        clock_timer.timeout.connect(self._tick)
        clock_timer.start(1000)
        self._tick()

        tb_layout.addWidget(logo)
        tb_layout.addStretch()
        tb_layout.addWidget(self.clock_lbl)
        main_layout.addWidget(topbar)

        # ── Tabs ─────────────────────────────────────────────────────────────
        self.tabs = QTabWidget()
        self.tabs.setDocumentMode(True)

        # Build tabs
        self.tab_dash    = DashboardTab(self.db, self.backup)
        self.tab_carve   = CarveTab(self.db, self.backup)
        self.tab_sessions = SessionsTab(self.db)
        self.tab_security = SecurityTab(self.db, self.tab_carve.pipeline)
        self.tab_backup  = BackupTab(self.backup)

        self.tabs.addTab(self.tab_dash,     "  Dashboard  ")
        self.tabs.addTab(self.tab_carve,    "  Carve Session  ")
        self.tabs.addTab(self.tab_sessions, "  Sessions  ")
        self.tabs.addTab(self.tab_security, "  Security  ")
        self.tabs.addTab(self.tab_backup,   "  Backup  ")

        # Refresh dashboard when a session completes
        self.tab_carve.session_completed.connect(self.tab_dash.refresh)
        self.tab_carve.session_completed.connect(self.tab_sessions.refresh)
        self.tab_carve.session_completed.connect(self.tab_security.refresh)

        main_layout.addWidget(self.tabs)

        # ── Status bar ───────────────────────────────────────────────────────
        sb = self.statusBar()
        enc = "AES-Fernet ACTIVE" if self.backup.encryption_active else "Encryption DISABLED"
        enc_color = C_GREEN if self.backup.encryption_active else C_RED
        sb.showMessage(
            f"  DB: {self.db.path}   |   {enc}   |   "
            f"Replay window: {REPLAY_WINDOW_SECONDS}s   |   "
            f"Nonce limit: {NONCE_HISTORY_LIMIT:,}")

    def _tick(self) -> None:
        self.clock_lbl.setText(
            datetime.now().strftime("%Y-%m-%d  %H:%M:%S  UTC+0"))


# ═══════════════════════════════════════════════════════════════════════════════
# ENTRY POINT
# ═══════════════════════════════════════════════════════════════════════════════

def main() -> None:
    app = QApplication(sys.argv)
    app.setApplicationName("Artifact Forge")
    app.setOrganizationName("EH&CS Module")
    app.setStyleSheet(GLOBAL_STYLESHEET)

    # High-DPI

    window = MainWindow()
    window.show()
    sys.exit(app.exec())


if __name__ == "__main__":
    main()