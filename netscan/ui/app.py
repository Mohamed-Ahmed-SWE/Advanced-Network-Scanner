"""The main window. It owns the data, and pages read from it."""
import json
import platform
import queue
import re
import threading
from datetime import datetime
from pathlib import Path
from tkinter import filedialog, messagebox

import customtkinter as ctk

from ..geo import Countries
from ..history import History
from ..identify import display_name
from ..report import write_report
from ..risks import SEVERITIES
from ..scanner import NetworkScanner
from ..traffic import ProgramMeter, TotalMeter
from . import drawing
from .alert import NewDeviceAlert
from .devices_page import REPEAT, DevicesPage
from .history_page import HistoryPage
from .other_pages import AssistantPage, LogsPage, MapPage, SecurityPage
from .settings_page import SettingsPage
from .theme import PALETTES, Theme
from .traffic_page import TrafficPage

PAGES = {"Traffic": TrafficPage, "Devices": DevicesPage, "Security": SecurityPage, "Map": MapPage,
         "History": HistoryPage, "Assistant": AssistantPage, "Logs": LogsPage, "Settings": SettingsPage}
SETTINGS = Path.home() / ".network-scanner" / "settings.json"
DEFAULTS = {"theme": "Indigo", "accent": "", "alerts": True}


class NetworkScannerApp(ctk.CTk):
    def __init__(self, settings_path=SETTINGS):
        super().__init__()
        self.title("AI Network Scanner Pro")
        self.settings_path = settings_path
        self.settings = self.load_settings()
        self.history = History(settings_path.parent / "history")
        self.history.load()
        self.countries = Countries(settings_path.parent / "countries.dat")
        self.countries.load()
        self.devices, self.ports, self.findings = [], [], []
        self.logs, self.chat = [], []
        self.events = queue.Queue()  # Other threads put results here; only this window draws
        self.scanner = NetworkScanner(self.send, settings_path.parent / "devices.json")
        self.scan_thread, self.scan_settings, self.alert = None, None, None
        self.next_scan = None
        self.meter, self.programs = TotalMeter(), ProgramMeter()
        self.meter.sample()
        self.programs.start()

        width, height = self.get_screen_size()
        wide, tall = min(1380, width - 20), min(900, height - 90)
        scale = ctk.ScalingTracker.get_window_scaling(self)
        self.geometry(f"{wide}x{tall}+{int((width - wide) / 2 * scale)}+{int((height - tall - 80) / 2 * scale)}")
        self.minsize(min(1180, width - 20), 620)
        self.build()
        self.protocol("WM_DELETE_WINDOW", self.close)
        self.read_events()
        self.tick()

    def get_screen_size(self):
        """Get the screen size in the same units CustomTkinter uses for windows"""
        if platform.system() == "Windows":
            # Tkinter can report the size before or after display scaling, Windows is exact
            from ctypes import windll
            scale = ctk.ScalingTracker.get_window_scaling(self)
            return (int(windll.user32.GetSystemMetrics(0) / scale),
                    int(windll.user32.GetSystemMetrics(1) / scale))
        return self.winfo_screenwidth(), self.winfo_screenheight()

    # ---------- Window ----------

    def build(self):
        """Draw the whole window in the chosen colours"""
        page = getattr(self, "current", "Traffic")
        for child in self.winfo_children():
            child.destroy()
        self.theme = t = Theme(self, self.settings["theme"], self.settings["accent"])
        self.configure(fg_color=t["back"])
        self.grid_columnconfigure(0, weight=1)
        self.grid_rowconfigure(1, weight=1)

        bar = ctk.CTkFrame(self, fg_color=t["bar"], corner_radius=0)
        bar.grid(row=0, column=0, sticky="ew")
        bar.grid_columnconfigure(1, weight=1)
        t.label(bar, "Network Scanner", 20, "bold").grid(row=0, column=0, padx=(22, 10), pady=16)
        tabs = ctk.CTkFrame(bar, fg_color="transparent")
        tabs.grid(row=0, column=1, padx=(0, 14))
        self.tabs = {}
        for name in PAGES:
            images = [ctk.CTkImage(drawing.icon(name, 96, t[color]), size=(24, 24)) for color in ("muted", "accent")]
            button = ctk.CTkButton(tabs, text=name, image=images[0], command=lambda n=name: self.show_page(n),
                                   fg_color="transparent", hover_color=t["card2"], text_color=t["muted"], height=44,
                                   width=60, corner_radius=12, font=t.font(15, "bold"))
            button.pack(side="left", padx=3)
            self.tabs[name] = (button, images)

        body = ctk.CTkFrame(self, fg_color="transparent")
        body.grid(row=1, column=0, sticky="nsew", padx=18, pady=(16, 10))
        body.grid_rowconfigure(0, weight=1)
        body.grid_columnconfigure(0, weight=1)
        self.pages = {name: page_class(body, self) for name, page_class in PAGES.items()}

        footer = ctk.CTkFrame(self, fg_color=t["bar"], corner_radius=0)
        footer.grid(row=2, column=0, sticky="ew")
        footer.grid_columnconfigure(0, weight=1)
        self.status = t.label(footer, "Ready", 14, color="muted", anchor="w")
        self.status.grid(row=0, column=0, sticky="w", padx=22, pady=7)
        self.progress = ctk.CTkProgressBar(footer, width=260, height=7, fg_color=t["card2"], progress_color=t["accent"])
        self.progress.set(0)
        self.progress.grid(row=0, column=1, padx=22)
        self.show_page(page)

    def show_page(self, name):
        t = self.theme
        self.current = name
        for page_name, (button, images) in self.tabs.items():
            chosen = page_name == name
            button.configure(image=images[chosen], text_color=t["accent" if chosen else "muted"],
                             fg_color=t["card2"] if chosen else "transparent")
            if not chosen:
                self.pages[page_name].grid_forget()
        self.pages[name].grid(row=0, column=0, sticky="nsew")
        if hasattr(self.pages[name], "refresh"):
            self.pages[name].refresh()

    def change_look(self, **choices):
        """Draw the window again with another theme or accent colour"""
        if self.is_scanning():
            messagebox.showinfo("Scan running", "Change the colours after the scan ends.")
            return
        self.settings.update(choices)
        scan_choices = self.pages["Devices"].get_choices()
        self.build()
        self.pages["Devices"].set_choices(scan_choices)
        self.save_settings()

    def save_setting(self, name, value):
        self.settings[name] = value
        self.save_settings()

    def save_settings(self):
        try:
            self.settings_path.parent.mkdir(parents=True, exist_ok=True)
            self.settings_path.write_text(json.dumps(self.settings), encoding="utf-8")
        except OSError as error:
            self.log("Error", f"The settings were not saved: {error}")

    def load_settings(self):
        try:
            saved = json.loads(self.settings_path.read_text(encoding="utf-8"))
        except (OSError, ValueError):
            saved = {}
        settings = {**DEFAULTS, **(saved if isinstance(saved, dict) else {})}
        if settings["theme"] not in PALETTES:
            settings["theme"] = DEFAULTS["theme"]
        if not re.fullmatch("#[0-9A-Fa-f]{6}", str(settings["accent"])):
            settings["accent"] = ""
        return settings

    def close(self):
        self.scanner.stop()
        self.programs.stop()
        self.destroy()

    # ---------- Every second ----------

    def tick(self):
        self.meter.sample()
        if self.current == "Traffic":
            self.pages["Traffic"].refresh()
        if self.next_scan and datetime.now().timestamp() >= self.next_scan and not self.is_scanning():
            self.toggle_scan()
        self.after(1000, self.tick)

    # ---------- Scanning ----------

    def is_scanning(self):
        return self.scan_thread is not None

    def toggle_scan(self):
        if self.is_scanning():
            self.next_scan = None
            self.scanner.stop()
            self.status.configure(text="Stopping...")
            return
        page = self.pages["Devices"]
        try:
            settings = page.get_settings()
        except ValueError as error:
            self.next_scan = None
            messagebox.showerror("Check the settings", str(error))
            return
        self.clear_results()
        self.scan_settings = settings
        page.show_running(True)
        self.scan_thread = threading.Thread(target=self.scanner.run, args=(settings,), daemon=True)
        self.scan_thread.start()

    def clear_results(self):
        if self.is_scanning():
            return
        self.devices, self.ports, self.findings = [], [], []
        self.pages["Devices"].clear()
        self.pages["Security"].refresh()
        self.pages["Map"].refresh()
        self.on_status(("Ready", 0))

    def plan_next_scan(self):
        """Used by the Repeat menu, and after each scan"""
        minutes = REPEAT[self.pages["Devices"].repeat.get()]
        self.next_scan = datetime.now().timestamp() + minutes * 60 if minutes else None

    def send(self, event, data):
        self.events.put((event, data))

    def read_events(self):
        while True:
            try:
                event, data = self.events.get_nowait()
            except queue.Empty:
                break
            getattr(self, "on_" + event)(data)
        self.after(80, self.read_events)

    def on_status(self, data):
        text, progress = data
        self.status.configure(text=text)
        self.progress.set(progress)

    def on_device(self, device):
        if device not in self.devices:
            self.devices.append(device)
        self.pages["Devices"].show_device(device)

    def on_port(self, port):
        self.ports.append(port)

    def on_finding(self, finding):
        if finding["severity"] in SEVERITIES:
            self.findings.append(finding)
            device = next(device for device in self.devices if device["ip"] == finding["ip"])
            self.pages["Devices"].show_device(device)

    def on_log(self, data):
        self.log(*data)

    def on_error(self, message):
        self.next_scan = None
        messagebox.showerror("Scan failed", message)

    def on_done(self, _):
        self.scan_thread = None
        self.pages["Devices"].show_running(False)
        self.pages["Security"].refresh()
        self.pages["Map"].refresh()
        self.save_scan()
        new = [device for device in self.devices if device["is_new"]]
        if new:
            names = [display_name(device) for device in new]
            self.log("New device", ", ".join(names))
            if self.settings["alerts"]:
                if self.alert:
                    self.alert.destroy()
                self.alert = NewDeviceAlert(self, new, names)
        if self.next_scan:
            self.plan_next_scan()

    def save_scan(self):
        """Keep a finished scan, so the next one can be compared with it"""
        settings, scanner = self.scan_settings, self.scanner
        if scanner.stopped or not self.devices:
            return
        details = {"network": settings.network, "network_id": scanner.network_id, "scan_type": settings.scan_type,
                   "port_range": settings.ports, "lookup_cves": settings.lookup_cves, "errors": scanner.errors}
        try:
            self.history.add(details, self.devices, self.ports, self.findings)
        except OSError as error:
            self.log("Error", f"The scan was not saved: {error}")
        self.pages["History"].refresh()

    def on_countries(self, problem):
        self.pages["Settings"].show_countries(problem)

    def on_provider(self, data):
        self.pages["Assistant"].show_provider(*data)

    def on_answer(self, data):
        question, answer, worked = data
        if worked:
            self.chat.append((question, answer))
        self.pages["Assistant"].show_answer(answer, worked)

    # ---------- Shared by the pages ----------

    def log(self, category, message):
        self.logs.append((datetime.now(), category, message))
        self.pages["Logs"].add(*self.logs[-1])

    def name_of(self, ip):
        device = next((device for device in self.devices if device["ip"] == ip), None)
        return display_name(device) if device else ""

    def worst_severity(self, ip):
        found = {finding["severity"] for finding in self.findings if finding["ip"] == ip}
        return next((severity for severity in SEVERITIES if severity in found), None)

    def export_results(self):
        if not self.devices:
            messagebox.showwarning("No data", "Run a scan first.")
            return
        path = filedialog.asksaveasfilename(defaultextension=".json",
                                            filetypes=[("JSON files", "*.json"), ("Text files", "*.txt")])
        if not path:
            return
        try:
            write_report(path, self.devices, self.ports, self.findings)
        except OSError as error:
            messagebox.showerror("Export failed", str(error))
            return
        messagebox.showinfo("Export complete", f"Saved to {path}")
