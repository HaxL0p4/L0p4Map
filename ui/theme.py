"""shadcn/ui-inspired theming (zinc palette) with dark and light modes.

Usage
-----
* Inline stylesheets use ``@token`` placeholders (e.g. ``color: @muted_foreground``).
  ``QWidget.setStyleSheet`` is patched so every stylesheet is resolved against the
  active palette and remembered as a template, which lets ``set_theme()`` re-skin
  the whole app instantly.
* In Python code use ``tc("token")`` to read a colour for the active theme.
* Add or tweak colours only in ``PALETTES`` below.
"""
import re

from PyQt6.QtCore import QSettings
from PyQt6.QtWidgets import QApplication, QWidget

SANS = "'Geist', 'Inter', 'Segoe UI', 'SF Pro Text', 'Helvetica Neue', sans-serif"
MONO = "'Geist Mono', 'JetBrains Mono', 'Fira Code', 'SF Mono', monospace"

PALETTES = {
    "dark": {
        # surfaces
        "background": "#09090b", "card": "#18181b", "popover": "#18181b",
        "secondary": "#27272a", "accent": "#27272a", "border": "#27272a",
        "selection": "#3f3f46", "ring": "#52525b",
        # text
        "foreground": "#fafafa", "soft": "#d4d4d8", "muted_foreground": "#a1a1aa",
        "subtle": "#71717a", "faint": "#52525b", "disabled": "#3f3f46",
        # primary button
        "primary": "#fafafa", "primary_foreground": "#18181b",
        "primary_hover": "#e4e4e7", "primary_active": "#d4d4d8",
        # status
        "destructive": "#ef4444", "danger_bg": "#450a0a", "critical": "#ff0000",
        "warning": "#f59e0b", "orange": "#fb923c", "success": "#22c55e",
        "info": "#38bdf8", "info_bg": "#082f49", "link": "#60a5fa",
        "udp_bg": "#112a1a", "icmp_bg": "#2a1414",
    },
    "light": {
        "background": "#ffffff", "card": "#fafafa", "popover": "#ffffff",
        "secondary": "#f4f4f5", "accent": "#f4f4f5", "border": "#e4e4e7",
        "selection": "#e4e4e7", "ring": "#a1a1aa",
        "foreground": "#09090b", "soft": "#3f3f46", "muted_foreground": "#52525b",
        "subtle": "#71717a", "faint": "#a1a1aa", "disabled": "#d4d4d8",
        "primary": "#18181b", "primary_foreground": "#fafafa",
        "primary_hover": "#3f3f46", "primary_active": "#52525b",
        "destructive": "#dc2626", "danger_bg": "#fee2e2", "critical": "#b91c1c",
        "warning": "#d97706", "orange": "#ea580c", "success": "#16a34a",
        "info": "#0284c7", "info_bg": "#e0f2fe", "link": "#2563eb",
        "udp_bg": "#dcfce7", "icmp_bg": "#fee2e2",
    },
}

_settings = QSettings("L0p4Map", "L0p4Map")
_current = str(_settings.value("theme", "dark"))
if _current not in PALETTES:
    _current = "dark"

_TOKEN_RE = re.compile(r"@([a-z_0-9]+)")


def current_theme():
    return _current


def tc(name):
    """Colour of ``name`` in the active theme."""
    return PALETTES[_current][name]


def resolve(qss):
    pal = PALETTES[_current]
    return _TOKEN_RE.sub(lambda m: pal.get(m.group(1), m.group(0)), qss)


# --- make every setStyleSheet() theme-aware -------------------------------
_orig_set_stylesheet = QWidget.setStyleSheet


def _themed_set_stylesheet(self, qss):
    self._qss_tpl = qss
    _orig_set_stylesheet(self, resolve(qss))


QWidget.setStyleSheet = _themed_set_stylesheet


def set_theme(name, persist=True):
    """Switch palette and re-skin every live widget."""
    global _current
    if name not in PALETTES:
        return
    _current = name
    if persist:
        _settings.setValue("theme", name)
    app = QApplication.instance()
    if app is None:
        return
    for w in app.allWidgets():
        tpl = getattr(w, "_qss_tpl", None)
        if tpl is not None:
            _orig_set_stylesheet(w, resolve(tpl))


def toggle_theme():
    new = "light" if _current == "dark" else "dark"
    set_theme(new)
    return new


# --- global stylesheet (shadcn components) ---------------------------------
QSS = """
QMainWindow, QWidget {
    background-color: @background;
    color: @foreground;
    font-family: %(sans)s;
    font-size: 13px;
}
QToolTip {
    background-color: @popover; color: @foreground;
    border: 1px solid @border; border-radius: 6px; padding: 4px 8px;
}

/* Button (primary) */
QPushButton {
    background-color: @primary; color: @primary_foreground;
    border: 1px solid @primary; border-radius: 6px;
    padding: 7px 16px; font-weight: 500;
}
QPushButton:hover { background-color: @primary_hover; border-color: @primary_hover; }
QPushButton:pressed { background-color: @primary_active; }
QPushButton:disabled { background-color: @secondary; color: @disabled; border-color: @secondary; }

/* Input */
QLineEdit, QTextEdit, QPlainTextEdit {
    background-color: transparent; color: @foreground;
    border: 1px solid @border; border-radius: 6px;
    padding: 6px 10px; selection-background-color: @selection;
}
QLineEdit:focus, QTextEdit:focus { border-color: @ring; }

/* Select */
QComboBox {
    background-color: transparent; color: @foreground;
    border: 1px solid @border; border-radius: 6px; padding: 6px 10px;
}
QComboBox:hover { background-color: @accent; }
QComboBox::drop-down { border: none; width: 22px; }
QComboBox QAbstractItemView {
    background-color: @popover; color: @foreground;
    border: 1px solid @border; border-radius: 6px;
    selection-background-color: @accent; selection-color: @foreground;
    outline: none; padding: 4px;
}

/* Checkbox */
QCheckBox { spacing: 8px; background: transparent; }
QCheckBox::indicator {
    width: 16px; height: 16px; border: 1px solid @ring; border-radius: 4px; background: transparent;
}
QCheckBox::indicator:checked { background-color: @primary; border-color: @primary; }

/* Table */
QTableWidget {
    background-color: @background; alternate-background-color: @background;
    gridline-color: transparent; border: 1px solid @border; border-radius: 8px; outline: none;
}
QTableWidget::item { padding: 6px 8px; border-bottom: 1px solid @border; }
QTableWidget::item:hover { background-color: @card; }
QTableWidget::item:selected { background-color: @accent; color: @foreground; }
QHeaderView::section {
    background-color: @background; color: @muted_foreground; border: none;
    border-bottom: 1px solid @border; padding: 8px; font-weight: 500;
}

/* Scrollbars */
QScrollBar:vertical { background: transparent; width: 10px; margin: 0; }
QScrollBar::handle:vertical { background: @selection; border-radius: 5px; min-height: 24px; }
QScrollBar::handle:vertical:hover { background: @ring; }
QScrollBar:horizontal { background: transparent; height: 10px; margin: 0; }
QScrollBar::handle:horizontal { background: @selection; border-radius: 5px; min-width: 24px; }
QScrollBar::handle:horizontal:hover { background: @ring; }
QScrollBar::add-line, QScrollBar::sub-line { width: 0; height: 0; }
QScrollBar::add-page, QScrollBar::sub-page { background: transparent; }

/* Progress */
QProgressBar { background-color: @secondary; border: none; border-radius: 4px; height: 8px; color: transparent; }
QProgressBar::chunk { background-color: @primary; border-radius: 4px; }

/* Menu */
QMenu { background-color: @popover; color: @foreground; border: 1px solid @border; border-radius: 6px; padding: 4px; }
QMenu::item { padding: 6px 12px; border-radius: 4px; }
QMenu::item:selected { background-color: @accent; }
QMenu::separator { height: 1px; background: @border; margin: 4px 0; }

QSplitter::handle { background-color: @border; }
QStatusBar { color: @subtle; font-size: 11px; }
QLabel#title_label { color: @foreground; font-size: 20px; font-weight: 600; }
""" % {"sans": SANS}


def build_qss():
    return QSS


def apply_theme(widget):
    widget.setStyleSheet(build_qss())


# --- tiny inline icons (lucide) -----------------------------------------------
_SUN = ('<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24" fill="none" stroke="#000" '
        'stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><circle cx="12" cy="12" r="4"/>'
        '<path d="M12 2v2M12 20v2M4.93 4.93l1.41 1.41M17.66 17.66l1.41 1.41M2 12h2M20 12h2'
        'M6.34 17.66l-1.41 1.41M19.07 4.93l-1.41 1.41"/></svg>')
_MOON = ('<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24" fill="none" stroke="#000" '
         'stroke-width="2" stroke-linecap="round" stroke-linejoin="round">'
         '<path d="M12 3a6 6 0 0 0 9 9 9 9 0 1 1-9-9Z"/></svg>')


def theme_icon(name, color, size=18):
    """Sun (shown in dark mode, click -> light) or moon (shown in light mode)."""
    from PyQt6.QtCore import QByteArray, Qt
    from PyQt6.QtGui import QColor, QIcon, QPainter, QPixmap
    from PyQt6.QtSvg import QSvgRenderer

    svg = _SUN if name == "sun" else _MOON
    renderer = QSvgRenderer(QByteArray(svg.encode()))
    pm = QPixmap(size * 2, size * 2)
    pm.fill(Qt.GlobalColor.transparent)
    p = QPainter(pm)
    renderer.render(p)
    p.setCompositionMode(QPainter.CompositionMode.CompositionMode_SourceIn)
    p.fillRect(pm.rect(), QColor(color))
    p.end()
    return QIcon(pm)
