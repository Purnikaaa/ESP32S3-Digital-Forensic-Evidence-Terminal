import csv
import hashlib
import json
import queue
import uuid
import threading
import time
import tkinter as tk
from collections import Counter
from datetime import datetime, timezone
from pathlib import Path
from tkinter import filedialog, messagebox, ttk

import serial
import serial.tools.list_ports


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(8192), b""):
            h.update(chunk)
    return h.hexdigest()


class ForensicTerminalApp(tk.Tk):
    def __init__(self):
        super().__init__()
        self.title("Digital Forensic Evidence Export & Reporting Terminal")
        self.geometry("1480x1020")
        self.minsize(1180, 820)

        self.bg_dark = "#09060b"
        self.bg_panel = "#19101a"
        self.bg_card = "#120b14"
        self.fg_text = "#fff1f7"
        self.fg_muted = "#ad91a2"
        self.accent = "#ed4f9b"
        self.success = "#55d68b"
        self.danger = "#ff647c"

        self.configure(bg=self.bg_dark)

        self.msg_queue = queue.Queue()
        self.stop_event = threading.Event()
        self.capture_thread = None
        self.records = []
        self.last_csv_path = None
        self.last_json_path = None
        self.last_hash_path = None
        self.capture_session_id = None
        self.capture_started_utc = None
        self.capture_channel = 6
        self.capture_sessions = {}
        self.flow_animation_active = False
        self.flow_phase = 0
        self.mac_tree_items = {}

        self.export_dir = Path(__file__).resolve().parent / "exports"
        self.export_dir.mkdir(parents=True, exist_ok=True)

        self._setup_styles()
        self._build_ui()
        self._refresh_ports()
        self.after(100, self._poll_queue)

    def _setup_styles(self):
        style = ttk.Style(self)
        style.theme_use("clam")

        style.configure("TFrame", background=self.bg_dark)
        style.configure("Panel.TFrame", background=self.bg_panel)
        style.configure("Card.TFrame", background=self.bg_card)

        style.configure(
            "Title.TLabel",
            background=self.bg_dark,
            foreground=self.fg_text,
            font=("Segoe UI", 16, "bold"),
        )
        style.configure(
            "Subtitle.TLabel",
            background=self.bg_dark,
            foreground=self.fg_muted,
            font=("Segoe UI", 9),
        )
        style.configure(
            "Panel.TLabel",
            background=self.bg_panel,
            foreground=self.fg_text,
            font=("Segoe UI", 10),
        )
        style.configure(
            "CardTitle.TLabel",
            background=self.bg_card,
            foreground=self.fg_muted,
            font=("Segoe UI", 9, "bold"),
        )
        style.configure(
            "CardVal.TLabel",
            background=self.bg_card,
            foreground=self.accent,
            font=("Segoe UI", 15, "bold"),
        )

        style.configure(
            "TButton",
            background="#482238",
            foreground=self.fg_text,
            font=("Segoe UI", 9, "bold"),
            padding=(10, 6),
            borderwidth=0,
        )
        style.map("TButton", background=[("active", "#475569")])

        style.configure(
            "Accent.TButton",
            background="#a92363",
            foreground="#ffffff",
            font=("Segoe UI", 9, "bold"),
            padding=(12, 6),
            borderwidth=0,
        )
        style.map("Accent.TButton", background=[("active", "#0369a1")])

        style.configure(
            "Treeview",
            background=self.bg_panel,
            foreground=self.fg_text,
            fieldbackground=self.bg_panel,
            rowheight=24,
            font=("Consolas", 9),
        )
        style.configure(
            "Treeview.Heading",
            background="#10070d",
            foreground=self.fg_text,
            font=("Segoe UI", 9, "bold"),
        )
        style.map("Treeview", background=[("selected", "#a92363")])

    def _build_ui(self):
        header = ttk.Frame(self, padding=(16, 12, 16, 8))
        header.pack(fill="x")

        ttk.Label(
            header,
            text="ESP32-S3 Digital Forensic Evidence Terminal",
            style="Title.TLabel",
        ).pack(anchor="w")
        ttk.Label(
            header,
            text="ESP32-S3 | 2.4 GHz Channel 6 | Live Metadata Capture | CSV / JSON | SHA-256",
            style="Subtitle.TLabel",
        ).pack(anchor="w")

        controls = ttk.Frame(self, style="Panel.TFrame", padding=12)
        controls.pack(fill="x", padx=16, pady=(4, 10))

        ttk.Label(controls, text="Port:", style="Panel.TLabel").grid(row=0, column=0, padx=(0, 4))
        self.port_var = tk.StringVar()
        self.port_combo = ttk.Combobox(controls, textvariable=self.port_var, width=16, state="readonly")
        self.port_combo.grid(row=0, column=1, padx=(0, 6))

        ttk.Button(controls, text="Refresh", command=self._refresh_ports).grid(row=0, column=2, padx=(0, 14))

        ttk.Label(controls, text="Baud:", style="Panel.TLabel").grid(row=0, column=3, padx=(0, 4))
        self.baud_var = tk.StringVar(value="115200")
        ttk.Entry(controls, textvariable=self.baud_var, width=10).grid(row=0, column=4, padx=(0, 14))

        ttk.Label(controls, text="Duration (s):", style="Panel.TLabel").grid(row=0, column=5, padx=(0, 4))
        self.dur_var = tk.StringVar(value="20")
        ttk.Entry(controls, textvariable=self.dur_var, width=7).grid(row=0, column=6, padx=(0, 14))

        self.start_btn = ttk.Button(controls, text="Start Capture", style="Accent.TButton", command=self._start_capture)
        self.start_btn.grid(row=0, column=7, padx=(0, 6))

        self.stop_btn = ttk.Button(controls, text="Stop", command=self._stop_capture, state="disabled")
        self.stop_btn.grid(row=0, column=8, padx=(0, 6))

        self.export_btn = ttk.Button(controls, text="Export & Hash", command=self._export_evidence)
        self.export_btn.grid(row=0, column=9, padx=(0, 6))

        self.verify_btn = ttk.Button(controls, text="Verify SHA-256", command=self._verify_hash_dialog)
        self.verify_btn.grid(row=0, column=10, padx=(0, 6))

        self.clear_btn = ttk.Button(controls, text="Clear", command=self._clear_records)
        self.clear_btn.grid(row=0, column=11)

        # Animated system-flow panel: a visual explanation of the live capture path.
        flow_panel = ttk.Frame(self, style="Panel.TFrame", padding=(14, 11))
        flow_panel.pack(fill="x", padx=16, pady=(0, 10))
        flow_header = ttk.Frame(flow_panel, style="Panel.TFrame")
        flow_header.pack(fill="x")
        ttk.Label(flow_header, text="LIVE SYSTEM FLOW", style="Panel.TLabel").pack(side="left")
        self.flow_status_var = tk.StringVar(value="IDLE  |  Press Start Capture to animate the evidence path")
        ttk.Label(flow_header, textvariable=self.flow_status_var, style="Panel.TLabel").pack(side="right")
        self.flow_canvas = tk.Canvas(
            flow_panel, height=285, bg="#0d0910", highlightthickness=1,
            highlightbackground="#593049", bd=0
        )
        self.flow_canvas.pack(fill="x", pady=(9, 0))
        self.flow_canvas.bind("<Configure>", lambda _event: self._draw_flow_scene())
        self._draw_flow_scene()

        cards = ttk.Frame(self, padding=(16, 0, 16, 10))
        cards.pack(fill="x")
        for idx in range(4):
            cards.columnconfigure(idx, weight=1)

        self.lbl_total = self._make_stat_card(cards, 0, "TOTAL FRAMES", "0")
        self.lbl_macs = self._make_stat_card(cards, 1, "UNIQUE MACS", "0")
        self.lbl_rssi = self._make_stat_card(cards, 2, "RSSI RANGE (dBm)", "N/A")
        self.lbl_hash = self._make_stat_card(cards, 3, "SHA-256 STATUS", "PENDING")

        notebook = ttk.Notebook(self)
        notebook.pack(fill="both", expand=True, padx=16, pady=(0, 10))

        tab_stream = ttk.Frame(notebook, padding=8)
        tab_macs = ttk.Frame(notebook, padding=8)
        tab_summary = ttk.Frame(notebook, padding=8)
        notebook.add(tab_stream, text="Live Packet Stream")
        notebook.add(tab_macs, text="Unique Transmitters")
        notebook.add(tab_summary, text="Investigation Summary & Hashes")

        cols = ("seq", "captured_utc", "ch", "type", "subtype", "rssi", "len", "transmitter_mac")
        self.tree = ttk.Treeview(tab_stream, columns=cols, show="headings")
        headings = {
            "seq": ("Seq", 65),
            "captured_utc": ("UTC Timestamp", 210),
            "ch": ("Ch", 50),
            "type": ("Type", 75),
            "subtype": ("Sub", 60),
            "rssi": ("RSSI", 75),
            "len": ("Len", 65),
            "transmitter_mac": ("Transmitter MAC", 180),
        }
        for col, (text, width) in headings.items():
            self.tree.heading(col, text=text)
            self.tree.column(col, width=width, anchor="center")

        scroll_y = ttk.Scrollbar(tab_stream, orient="vertical", command=self.tree.yview)
        self.tree.configure(yscrollcommand=scroll_y.set)
        self.tree.pack(side="left", fill="both", expand=True)
        scroll_y.pack(side="right", fill="y")

        mac_cols = ("mac", "frames", "latest_rssi", "channel", "last_seen")
        self.mac_tree = ttk.Treeview(tab_macs, columns=mac_cols, show="headings")
        mac_headings = {
            "mac": ("Transmitter MAC Address", 250),
            "frames": ("Frames Observed", 140),
            "latest_rssi": ("Latest RSSI (dBm)", 150),
            "channel": ("Channel", 90),
            "last_seen": ("Last Observed (UTC)", 280),
        }
        for col, (heading, width) in mac_headings.items():
            self.mac_tree.heading(col, text=heading)
            self.mac_tree.column(col, width=width, anchor="center")
        mac_scroll = ttk.Scrollbar(tab_macs, orient="vertical", command=self.mac_tree.yview)
        self.mac_tree.configure(yscrollcommand=mac_scroll.set)
        self.mac_tree.pack(side="left", fill="both", expand=True)
        mac_scroll.pack(side="right", fill="y")

        self.summary_text = tk.Text(
            tab_summary,
            bg=self.bg_panel,
            fg=self.fg_text,
            insertbackground=self.fg_text,
            font=("Consolas", 10),
            relief="flat",
            padx=12,
            pady=12,
            wrap="word",
        )
        self.summary_text.pack(fill="both", expand=True)

        status_bar = ttk.Frame(self, style="Panel.TFrame", padding=(14, 6))
        status_bar.pack(fill="x", side="bottom")
        self.status_var = tk.StringVar(value=f"Ready | Export folder: {self.export_dir}")
        ttk.Label(status_bar, textvariable=self.status_var, style="Panel.TLabel").pack(anchor="w")

    def _make_stat_card(self, parent, col, title, initial_val):
        card = ttk.Frame(parent, style="Card.TFrame", padding=10)
        card.grid(row=0, column=col, padx=(0 if col == 0 else 8, 0), sticky="nsew")
        ttk.Label(card, text=title, style="CardTitle.TLabel").pack(anchor="w")
        val_lbl = ttk.Label(card, text=initial_val, style="CardVal.TLabel")
        val_lbl.pack(anchor="w", pady=(2, 0))
        return val_lbl

    def _refresh_ports(self):
        ports = [p.device for p in serial.tools.list_ports.comports()]
        self.port_combo["values"] = ports
        if ports:
            if self.port_var.get() not in ports:
                self.port_var.set(ports[0])
        else:
            self.port_var.set("")

    def _start_capture(self):
        port = self.port_var.get().strip()
        if not port:
            messagebox.showwarning("No Port", "Select a serial port first.")
            return

        try:
            baud = int(self.baud_var.get().strip())
            duration = float(self.dur_var.get().strip())
            if baud <= 0 or duration <= 0:
                raise ValueError
        except ValueError:
            messagebox.showerror("Invalid Input", "Baud and duration must be positive numbers.")
            return

        self.stop_event.clear()
        self.capture_session_id = str(uuid.uuid4())
        self.capture_started_utc = datetime.now(timezone.utc).isoformat()
        self.capture_sessions[self.capture_session_id] = {
            "session_id": self.capture_session_id,
            "started_utc": self.capture_started_utc,
            "port": port,
            "baud": baud,
            "channel": self.capture_channel,
        }
        self.start_btn.configure(state="disabled")
        self.stop_btn.configure(state="normal")
        self.status_var.set(f"Capturing from {port} at {baud} baud for {duration}s...")

        self.capture_thread = threading.Thread(
            target=self._serial_worker,
            args=(port, baud, duration),
            daemon=True,
        )
        self.capture_thread.start()
        self.flow_animation_active = True
        self.flow_status_var.set("CAPTURING  |  Router → ESP32-S3 → USB Serial → Evidence Dashboard")
        self._animate_flow()

    def _stop_capture(self):
        self.stop_event.set()

    def _serial_worker(self, port, baud, duration):
        start_ts = time.time()
        try:
            with serial.Serial(port, baud, timeout=0.5) as ser:
                while not self.stop_event.is_set() and (time.time() - start_ts) < duration:
                    raw = ser.readline().decode("utf-8", errors="ignore").strip()
                    if not raw.startswith("{"):
                        continue
                    try:
                        data = json.loads(raw)
                        if "seq" in data:
                            data["captured_utc"] = datetime.now(timezone.utc).isoformat()
                            data["session_id"] = self.capture_session_id
                            self.msg_queue.put(("record", data))
                    except json.JSONDecodeError:
                        continue
        except Exception as exc:
            self.msg_queue.put(("error", str(exc)))
        finally:
            self.msg_queue.put(("done", None))

    def _poll_queue(self):
        updated = False
        while not self.msg_queue.empty():
            kind, payload = self.msg_queue.get_nowait()
            if kind == "record":
                self.records.append(payload)
                self.tree.insert(
                    "",
                    "end",
                    values=(
                        payload.get("seq", ""),
                        payload.get("captured_utc", ""),
                        payload.get("ch", ""),
                        payload.get("type", ""),
                        payload.get("subtype", ""),
                        payload.get("rssi", ""),
                        payload.get("len", ""),
                        payload.get("transmitter_mac", ""),
                    ),
                )
                updated = True
            elif kind == "error":
                messagebox.showerror("Serial Error", payload)
                self.status_var.set(f"Error: {payload}")
            elif kind == "done":
                self.start_btn.configure(state="normal")
                self.stop_btn.configure(state="disabled")
                self.flow_animation_active = False
                self.flow_status_var.set("CAPTURE PAUSED  |  Last received records remain available below")
                self.status_var.set(f"Capture complete | {len(self.records)} records in buffer")
                updated = True

        if updated:
            self.tree.yview_moveto(1.0)
            self._refresh_mac_table()
            self._update_stats_and_summary()

        self.after(100, self._poll_queue)

    def _refresh_mac_table(self):
        """Show every observed transmitter MAC with frame count and latest signal data."""
        stats = {}
        for record in self.records:
            mac = record.get("transmitter_mac")
            if not mac or mac == "UNKNOWN":
                continue
            item = stats.setdefault(mac, {"frames": 0, "rssi": "N/A", "channel": "", "last_seen": ""})
            item["frames"] += 1
            item["rssi"] = record.get("rssi", "N/A")
            item["channel"] = record.get("ch", "")
            item["last_seen"] = record.get("captured_utc", "")

        for row in self.mac_tree.get_children():
            self.mac_tree.delete(row)
        self.mac_tree_items.clear()
        for mac, item in sorted(stats.items(), key=lambda pair: (-pair[1]["frames"], pair[0])):
            last_seen = item["last_seen"].replace("T", " ").replace("+00:00", "Z")
            row_id = self.mac_tree.insert("", "end", values=(
                mac, item["frames"], item["rssi"], item["channel"], last_seen
            ))
            self.mac_tree_items[mac] = row_id

    def _draw_flow_scene(self):
        """Draw a detailed isometric-style evidence collection system scene."""
        c = self.flow_canvas
        c.delete("all")
        w = max(c.winfo_width(), 980)
        h = max(c.winfo_height(), 285)

        # Subtle technical grid and ambient floor lines.
        for gx in range(0, w, 34):
            c.create_line(gx, 0, gx, h, fill="#17101b", width=1)
        for gy in range(0, h, 28):
            c.create_line(0, gy, w, gy, fill="#17101b", width=1)
        c.create_text(20, 17, anchor="nw", text="LIVE EVIDENCE PIPELINE  /  SYSTEM ARCHITECTURE",
                      fill="#c7a6b8", font=("Segoe UI", 9, "bold"))
        c.create_text(w - 20, 17, anchor="ne", text="2.4 GHz  •  CHANNEL 6  •  SERIAL 115200",
                      fill="#8e7182", font=("Segoe UI", 8))

        # Stage positions scale with the available window width.
        left = int(w * 0.105)
        mid = int(w * 0.405)
        right = int(w * 0.735)
        base_y = int(h * 0.47)

        def glow_line(x1, y1, x2, y2, color="#9d3d70"):
            c.create_line(x1, y1, x2, y2, fill="#422036", width=9, capstyle="round")
            c.create_line(x1, y1, x2, y2, fill=color, width=2, arrow="last", capstyle="round")

        def iso_block(x, y, bw, bh, depth, top, front, side, outline):
            # Shadow, top, right and front faces make each device read as a 3D object.
            c.create_oval(x - 8, y + bh + 10, x + bw + depth + 18, y + bh + 28,
                          fill="#050407", outline="")
            c.create_polygon(x, y, x + depth, y - depth, x + bw + depth, y - depth,
                             x + bw, y, fill=top, outline=outline, width=1.5)
            c.create_polygon(x + bw, y, x + bw + depth, y - depth,
                             x + bw + depth, y + bh - depth,
                             x + bw, y + bh, fill=side, outline=outline, width=1.2)
            c.create_polygon(x, y, x + bw, y, x + bw, y + bh,
                             x, y + bh, fill=front, outline=outline, width=1.5)
            # Fine edge highlight adds a machined hardware finish.
            c.create_line(x + 4, y + 4, x + bw - 4, y + 4, fill="#ffffff", width=1, stipple="gray75")

        # ROUTER: antennae, venting, status LEDs and wireless arcs.
        rx, ry, rw, rh = left, base_y, 170, 82
        c.create_arc(rx + 35, ry - 73, rx + 145, ry + 28, start=42, extent=96,
                     style="arc", outline="#8d3c70", width=2)
        c.create_arc(rx + 52, ry - 55, rx + 128, ry + 18, start=42, extent=96,
                     style="arc", outline="#d94c91", width=2)
        iso_block(rx, ry, rw, rh, 20, "#5c2947", "#26121f", "#170c16", "#dc6aa4")
        for ax in (rx + 31, rx + 65, rx + 132):
            c.create_line(ax, ry + 5, ax - 7, ry - 54, fill="#b9a4ae", width=4)
            c.create_line(ax + 1, ry + 5, ax - 6, ry - 54, fill="#f0d9e5", width=1)
        for i in range(8):
            c.create_line(rx + 25 + i * 13, ry + 49, rx + 30 + i * 13, ry + 49,
                          fill="#80506b", width=3)
        for i, col in enumerate(("#62e6a2", "#62e6a2", "#ed4f9b", "#d8b66d")):
            c.create_oval(rx + 112 + i * 12, ry + 17, rx + 119 + i * 12, ry + 24,
                          fill=col, outline="")
        c.create_text(rx + 85, ry + 69, text="WIRELESS ROUTER", fill="#f8dce9",
                      font=("Segoe UI", 8, "bold"))
        c.create_text(rx + 88, ry + 111, text="2.4 GHz  /  CH 06", fill="#b894a8",
                      font=("Segoe UI", 8))

        # ESP32-S3: green PCB, edge pins, USB socket, module shield and chip.
        ex, ey, ew, eh = mid, base_y - 5, 188, 95
        iso_block(ex, ey, ew, eh, 22, "#2c7664", "#123d35", "#0c2927", "#6bd5ac")
        for i in range(10):
            px = ex + 18 + i * 16
            c.create_rectangle(px, ey - 2, px + 6, ey + 7, fill="#d6b66d", outline="#f3d99b")
            c.create_rectangle(px, ey + eh - 7, px + 6, ey + eh + 2, fill="#d6b66d", outline="#f3d99b")
        # RF shield / module.
        c.create_rectangle(ex + 37, ey + 16, ex + 145, ey + 76,
                           fill="#26313a", outline="#b7c7c7", width=1.5)
        c.create_rectangle(ex + 45, ey + 23, ex + 137, ey + 69,
                           fill="#35444d", outline="#738b8c")
        c.create_text(ex + 91, ey + 44, text="ESP32-S3", fill="#f1f8f5",
                      font=("Segoe UI", 12, "bold"))
        c.create_text(ex + 91, ey + 59, text="WIFI  •  MCU", fill="#a9d5c5",
                      font=("Segoe UI", 7, "bold"))
        # USB-C connector and tiny board components.
        c.create_rectangle(ex + 159, ey + 31, ex + 183, ey + 56,
                           fill="#b7bec5", outline="#edf2f4", width=1)
        c.create_rectangle(ex + 164, ey + 36, ex + 181, ey + 51,
                           fill="#26313a", outline="#6c7b83")
        for i in range(3):
            c.create_rectangle(ex + 13 + i * 12, ey + 28, ex + 20 + i * 12, ey + 39,
                               fill="#d8c17e", outline="")
        c.create_text(ex + 94, ey + 116, text="ESP32-S3 CAPTURE BOARD", fill="#d6f5e9",
                      font=("Segoe UI", 8, "bold"))

        # Host workstation: monitor with UI panels and a dimensional stand/base.
        hx, hy, hw, hh = right, base_y - 26, 178, 118
        c.create_oval(hx + 18, hy + hh + 27, hx + hw + 40, hy + hh + 43,
                      fill="#050407", outline="")
        c.create_polygon(hx + 70, hy + hh - 3, hx + 112, hy + hh - 3,
                         hx + 121, hy + hh + 19, hx + 62, hy + hh + 19,
                         fill="#45505c", outline="#9aa5b0")
        c.create_polygon(hx + 43, hy + hh + 18, hx + 139, hy + hh + 18,
                         hx + 154, hy + hh + 28, hx + 27, hy + hh + 28,
                         fill="#68717d", outline="#b4bdc7")
        iso_block(hx, hy, hw, hh, 18, "#59616e", "#18202b", "#101722", "#9ca9b8")
        c.create_rectangle(hx + 12, hy + 12, hx + hw - 12, hy + hh - 15,
                           fill="#07121c", outline="#d18aac", width=1.2)
        c.create_rectangle(hx + 19, hy + 20, hx + 66, hy + 28, fill="#e34b91", outline="")
        c.create_rectangle(hx + 19, hy + 36, hx + 75, hy + 40, fill="#4b758a", outline="")
        c.create_rectangle(hx + 19, hy + 46, hx + 99, hy + 50, fill="#4b758a", outline="")
        c.create_rectangle(hx + 19, hy + 56, hx + 58, hy + 60, fill="#4b758a", outline="")
        # Evidence file tiles.
        for i, (label, color) in enumerate((("CSV", "#d5b36c"), ("JSON", "#7bc7a6"), ("HASH", "#e34b91"))):
            xx = hx + 105 + (i % 2) * 29
            yy = hy + 35 + (i // 2) * 28
            c.create_rectangle(xx, yy, xx + 23, yy + 20, fill="#24313b", outline=color)
            c.create_text(xx + 11, yy + 10, text=label, fill=color, font=("Segoe UI", 5, "bold"))
        c.create_text(hx + hw / 2, hy + hh + 42, text="FORENSIC WORKSTATION", fill="#f4dce8",
                      font=("Segoe UI", 8, "bold"))

        # Connection lines and labels sit behind moving data packets.
        a1, b1 = rx + rw + 28, ex - 20
        a2, b2 = ex + ew + 28, hx - 22
        line_y = base_y + 35
        glow_line(a1, line_y, b1, line_y, "#d95b9c")
        glow_line(a2, line_y, b2, line_y, "#6bbfa4")
        c.create_text((a1 + b1) / 2, line_y - 29, text="802.11  /  WI-FI FRAMES",
                      fill="#ed9bc4", font=("Segoe UI", 8, "bold"))
        c.create_text((a2 + b2) / 2, line_y - 29, text="USB SERIAL  /  JSON",
                      fill="#9bd8c1", font=("Segoe UI", 8, "bold"))

        # Stage labels and compact explanatory captions.
        c.create_text(w - 18, h - 7, anchor="se",
                      text="Conceptual system visualization • packet metadata only • no payload decryption",
                      fill="#715a69", font=("Segoe UI", 7))

    def _animate_flow(self):
        if not self.flow_animation_active:
            return
        self._draw_flow_scene()
        c = self.flow_canvas
        w = max(c.winfo_width(), 980)
        h = max(c.winfo_height(), 285)
        left = int(w * 0.105)
        mid = int(w * 0.405)
        right = int(w * 0.735)
        base_y = int(h * 0.47)
        phase = self.flow_phase % 100
        # Two independently moving packets: radio metadata, then serial JSON.
        for start, end, color, offset in (
            (left + 198, mid - 20, "#ffb6d8", 0),
            (mid + 210, right - 22, "#a6f0d0", 37),
        ):
            p = ((phase + offset) % 100) / 100.0
            x = start + (end - start) * p
            y = base_y + 35
            c.create_oval(x - 15, y - 15, x + 15, y + 15,
                          outline=color, width=1, tags="packet_glow")
            c.create_oval(x - 6, y - 6, x + 6, y + 6,
                          fill=color, outline="#ffffff", width=1, tags="packet")
        self.flow_phase = (self.flow_phase + 3) % 100
        self.after(55, self._animate_flow)

    def _update_stats_and_summary(self, csv_hash=None, json_hash=None):
        total = len(self.records)
        macs = Counter(r.get("transmitter_mac", "UNKNOWN") for r in self.records if r.get("transmitter_mac") not in (None, "", "UNKNOWN"))
        types = Counter(r.get("type", "UNKNOWN") for r in self.records)
        rssis = [r["rssi"] for r in self.records if isinstance(r.get("rssi"), int)]

        self.lbl_total.configure(text=str(total))
        self.lbl_macs.configure(text=str(len(macs)))
        if rssis:
            self.lbl_rssi.configure(text=f"{min(rssis)} to {max(rssis)}")
        else:
            self.lbl_rssi.configure(text="N/A")

        if csv_hash and json_hash:
            self.lbl_hash.configure(text="HASHED")
            self.lbl_hash.configure(foreground=self.success)

        lines = [
            "FORENSIC INVESTIGATION SUMMARY",
            "=" * 56,
            f"Generated (UTC)   : {datetime.now(timezone.utc).isoformat()}",
            f"Total Frames      : {total}",
            f"Capture Sessions  : {len({r.get('session_id') for r in self.records if r.get('session_id')})}",
            f"Monitored Channel : {self.capture_channel} (2.4 GHz)",
            f"Frame Types       : {dict(types)}",
            f"Unique Transmitter MACs: {len(macs)}",
            f"RSSI Range (dBm)  : {f'{min(rssis)} to {max(rssis)}' if rssis else 'N/A'}",
            "",
            "TOP TRANSMITTER MAC ADDRESSES",
            "-" * 56,
        ]
        for mac, count in macs.most_common(10):
            lines.append(f"  {mac}  ->  {count} frames")

        lines.extend(["", "INTEGRITY & EXPORT ARTIFACTS", "-" * 56])
        if self.last_csv_path:
            lines.append(f"CSV File          : {self.last_csv_path}")
        if self.last_json_path:
            lines.append(f"JSON File         : {self.last_json_path}")
        if csv_hash:
            lines.append(f"CSV SHA-256       : {csv_hash}")
        if json_hash:
            lines.append(f"JSON SHA-256      : {json_hash}")

        self.summary_text.delete("1.0", "end")
        self.summary_text.insert("1.0", "\n".join(lines))

    def _export_evidence(self):
        if not self.records:
            messagebox.showwarning("No Data", "No evidence records captured to export.")
            return

        stamp = datetime.now(timezone.utc).strftime("%Y%m%d_%H%M%S")
        csv_path = self.export_dir / f"evidence_{stamp}.csv"
        json_path = self.export_dir / f"evidence_{stamp}.json"
        hash_path = self.export_dir / f"evidence_{stamp}.sha256"
        report_path = self.export_dir / f"investigation_summary_{stamp}.txt"

        fieldnames = ["seq", "captured_utc", "session_id", "uptime_ms", "ch", "type", "subtype", "rssi", "len", "transmitter_mac"]
        with csv_path.open("w", newline="", encoding="utf-8") as cf:
            writer = csv.DictWriter(cf, fieldnames=fieldnames)
            writer.writeheader()
            for r in self.records:
                writer.writerow({k: r.get(k, "") for k in fieldnames})

        with json_path.open("w", encoding="utf-8") as jf:
            json.dump(
                {
                    "exported_utc": datetime.now(timezone.utc).isoformat(),
                    "session_ids": sorted({r.get("session_id") for r in self.records if r.get("session_id")}),
                    "capture_sessions": [self.capture_sessions[sid] for sid in sorted(self.capture_sessions) if any(r.get("session_id") == sid for r in self.records)],
                    "capture_channel_default": self.capture_channel,
                    "record_count": len(self.records),
                    "records": self.records,
                },
                jf,
                indent=2,
            )

        csv_hash = sha256_file(csv_path)
        json_hash = sha256_file(json_path)

        with hash_path.open("w", encoding="utf-8") as hf:
            hf.write(f"SHA256 ({csv_path.name}) = {csv_hash}\n")
            hf.write(f"SHA256 ({json_path.name}) = {json_hash}\n")
            hf.write("NOTE: Hashes validate file integrity after export; they do not prove the authenticity of the original radio transmission.\n")

        self.last_csv_path = csv_path
        self.last_json_path = json_path
        self.last_hash_path = hash_path
        self._update_stats_and_summary(csv_hash=csv_hash, json_hash=json_hash)

        with report_path.open("w", encoding="utf-8") as rf:
            rf.write(self.summary_text.get("1.0", "end"))

        self.status_var.set(f"Exported & hashed to {self.export_dir}")
        messagebox.showinfo(
            "Export Complete",
            f"Saved files in:\n{self.export_dir}\n\nCSV SHA-256:\n{csv_hash}",
        )

    def _verify_hash_dialog(self):
        target = filedialog.askopenfilename(
            title="Select Evidence File to Verify SHA-256",
            initialdir=str(self.export_dir),
            filetypes=[("Evidence files", "*.csv *.json"), ("All files", "*.*")],
        )
        if not target:
            return
        file_path = Path(target)
        computed = sha256_file(file_path)

        # Search all saved manifests so evidence from earlier sessions can be verified.
        expected = None
        matched_manifest = None
        for manifest in sorted(self.export_dir.glob("*.sha256"), key=lambda x: x.stat().st_mtime, reverse=True):
            for line in manifest.read_text(encoding="utf-8", errors="replace").splitlines():
                if line.startswith(f"SHA256 ({file_path.name}) ="):
                    expected = line.split("=", 1)[1].strip()
                    matched_manifest = manifest
                    break
            if expected:
                break

        if expected is None:
            self.lbl_hash.configure(text="NO BASELINE", foreground=self.accent)
            messagebox.showwarning(
                "No Reference Hash",
                f"No saved SHA-256 manifest was found for {file_path.name}.\n\n"
                f"Computed SHA-256:\n{computed}\n\n"
                "A computed hash alone cannot confirm integrity; compare it with a trusted earlier hash."
            )
            return

        if computed.lower() == expected.lower():
            self.lbl_hash.configure(text="INTACT", foreground=self.success)
            messagebox.showinfo(
                "Integrity Verified",
                f"Hash matches for {file_path.name}.\n\nManifest: {matched_manifest.name}\nSHA-256:\n{computed}"
            )
        else:
            self.lbl_hash.configure(text="MISMATCH", foreground=self.danger)
            messagebox.showerror(
                "Integrity Mismatch",
                f"Hash mismatch for {file_path.name}!\n\nExpected:\n{expected}\n\nComputed:\n{computed}\n\n"
                "The file differs from the version represented by the saved manifest."
            )

    def _clear_records(self):
        self.records.clear()
        for item in self.tree.get_children():
            self.tree.delete(item)
        for item in self.mac_tree.get_children():
            self.mac_tree.delete(item)
        self.mac_tree_items.clear()
        self.lbl_hash.configure(text="PENDING", foreground=self.accent)
        self._update_stats_and_summary()
        self.status_var.set("Cleared active record buffer")


if __name__ == "__main__":
    app = ForensicTerminalApp()
    app.mainloop()