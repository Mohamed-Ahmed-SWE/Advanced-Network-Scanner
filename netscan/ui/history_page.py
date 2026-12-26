"""History page: every finished scan, and what changed since the one before it."""
from datetime import datetime
from tkinter import messagebox

import customtkinter as ctk

from ..history import compare

GOOD, BAD = ("Port closed", "Finding gone"), ("New device", "New finding", "Port opened")


class HistoryPage(ctk.CTkFrame):
    def __init__(self, parent, app):
        super().__init__(parent, fg_color="transparent")
        self.app, self.theme = app, app.theme
        t = self.theme
        self.grid_columnconfigure(1, weight=1)
        self.grid_rowconfigure(0, weight=1)

        left = t.card(self)
        left.grid(row=0, column=0, sticky="ns", padx=(0, 12))
        left.grid_rowconfigure(0, weight=1)
        frame, self.scans_table = t.table(left, {"Scan": 165, "Devices": 75}, first=("Time", 165))
        frame.grid(row=0, column=0, sticky="ns", padx=8, pady=8)
        t.button(left, "Delete history", self.delete).grid(row=1, column=0, sticky="ew", padx=14, pady=(0, 14))
        self.scans_table.bind("<<TreeviewSelect>>", lambda *_: self.show_changes())

        right = t.card(self)
        right.grid(row=0, column=1, sticky="nsew")
        right.grid_columnconfigure(0, weight=1)
        right.grid_rowconfigure(2, weight=1)
        self.title = t.label(right, "", 17, "bold")
        self.title.grid(row=0, column=0, sticky="w", padx=18, pady=(14, 0))
        self.note = t.label(right, "", 14, color="muted", justify="left")
        self.note.grid(row=1, column=0, sticky="w", padx=18)
        frame, self.changes_table = t.table(right, {"Device": 210, "Details": 480}, first=("Change", 160))
        frame.grid(row=2, column=0, sticky="nsew", padx=8, pady=8)
        self.changes_table.tag_configure("good", foreground=t["good"])
        self.changes_table.tag_configure("bad", foreground=t["High"])
        self.refresh()

    def refresh(self):
        self.scans_table.delete(*self.scans_table.get_children())
        for index, scan in enumerate(self.app.history.scans):
            moment = datetime.fromisoformat(scan["time"])
            self.scans_table.insert("", "end", iid=index, text=f"  {moment:%d %b %Y, %H:%M}",
                                    values=(scan["scan_type"], len(scan["devices"])))
        if self.app.history.scans:
            self.scans_table.selection_set("0")
        else:
            self.show_changes()

    def show_changes(self):
        self.changes_table.delete(*self.changes_table.get_children())
        selected = self.scans_table.selection()
        if not selected:
            self.write("No scans yet", "Finished scans are kept here, on this computer only.")
            return
        scan = self.app.history.scans[int(selected[0])]
        older = self.app.history.before(scan)
        if not older:
            self.write("First scan of this network", "Scan it again, and the changes will show here.")
            return
        changes, note = compare(older, scan)
        moment = datetime.fromisoformat(older["time"])
        self.write(f"{len(changes)} change{'' if len(changes) == 1 else 's'} since {moment:%d %b, %H:%M}"
                   if changes else f"Nothing changed since {moment:%d %b, %H:%M}", note)
        for kind, device, details in changes:
            self.changes_table.insert("", "end", text="  " + kind, values=(device, details),
                                      tags="good" if kind in GOOD else "bad" if kind in BAD else ())

    def write(self, title, note):
        self.title.configure(text=title)
        self.note.configure(text=note)

    def delete(self):
        if self.app.history.scans and messagebox.askyesno("Delete history", "Delete every saved scan?"):
            self.app.history.delete_all()
            self.refresh()
