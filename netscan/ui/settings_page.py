"""Settings page: colours, alerts and the country list."""
import threading
from tkinter import colorchooser

import customtkinter as ctk

from ..geo import CREDIT, CountryError
from .theme import ACCENTS, PALETTES


class SettingsPage(ctk.CTkFrame):
    def __init__(self, parent, app):
        super().__init__(parent, fg_color="transparent")
        self.app, self.theme = app, app.theme
        self.grid_columnconfigure(0, weight=1)
        self.build_colors()
        self.build_alerts()
        self.build_countries()

    def section(self, row, title, text):
        t = self.theme
        card = t.card(self)
        card.grid(row=row, column=0, sticky="ew", pady=(0, 12))
        card.grid_columnconfigure(0, weight=1)
        t.label(card, title, 18, "bold").grid(row=0, column=0, sticky="w", padx=20, pady=(14, 0))
        label = t.label(card, text, 14, color="muted", justify="left")
        label.grid(row=1, column=0, sticky="w", padx=20, pady=(0, 14))
        return card, label

    def build_colors(self):
        t = self.theme
        card, _ = self.section(0, "Colours", "Choose a style, then a main colour if you want your own.")
        styles = ctk.CTkFrame(card, fg_color="transparent")
        styles.grid(row=2, column=0, sticky="w", padx=14)
        for column, (name, colors) in enumerate(PALETTES.items()):
            chosen = name == t.name
            box = ctk.CTkFrame(styles, fg_color=colors["back"], corner_radius=12, border_width=3,
                               border_color=t["accent"] if chosen else t["line"])
            box.grid(row=0, column=column, padx=6)
            bars = ctk.CTkFrame(box, fg_color=colors["card"], corner_radius=8)
            bars.pack(padx=14, pady=(14, 6))
            for index, (key, height) in enumerate((("down", 34), ("up", 20), ("Medium", 28), ("High", 14))):
                ctk.CTkFrame(bars, width=22, height=height, fg_color=colors[key], corner_radius=4).grid(
                    row=0, column=index, padx=8, pady=8, sticky="s")
            ctk.CTkButton(box, text=f"{name}  (in use)" if chosen else name, width=150, height=34, corner_radius=8,
                          fg_color=colors["card2"], hover_color=colors["line"], text_color=colors["text"],
                          font=t.font(15, "bold"), command=lambda n=name: self.app.change_look(theme=n)
                          ).pack(padx=14, pady=(0, 14))
        colors = ctk.CTkFrame(card, fg_color="transparent")
        colors.grid(row=3, column=0, sticky="w", padx=20, pady=16)
        t.label(colors, "Main colour", 15, "bold").pack(side="left", padx=(0, 12))
        accent = self.app.settings["accent"]
        t.button(colors, "Style colour", lambda: self.app.change_look(accent=""), "normal" if accent else "main",
                 width=120).pack(side="left", padx=4)
        for color in ACCENTS:
            ctk.CTkButton(colors, text="", width=38, height=38, corner_radius=19, fg_color=color, hover_color=color,
                          border_width=3 if color == accent else 0, border_color=t["text"],
                          command=lambda c=color: self.app.change_look(accent=c)).pack(side="left", padx=4)
        t.button(colors, "Choose any colour...", self.pick_color,
                 "main" if accent and accent not in ACCENTS else "normal", width=180).pack(side="left", padx=4)

    def pick_color(self):
        color = colorchooser.askcolor(self.theme["accent"], parent=self, title="Main colour")[1]
        if color:
            self.app.change_look(accent=color)

    def build_alerts(self):
        t = self.theme
        card, _ = self.section(1, "New device alert", "A small window appears when a scan finds a device that was "
                               "never seen on this network.\nUse it with Repeat on the Devices page.")
        self.alerts = ctk.CTkSwitch(card, text="", width=60, progress_color=t["accent"], fg_color=t["line"],
                                    command=lambda: self.app.save_setting("alerts", bool(self.alerts.get())))
        if self.app.settings["alerts"]:
            self.alerts.select()
        self.alerts.grid(row=0, column=1, rowspan=2, padx=20)

    def build_countries(self):
        card, self.country_text = self.section(2, "Countries", "")
        self.country_button = self.theme.button(card, "Download", self.download, width=150)
        self.country_button.grid(row=0, column=1, rowspan=2, padx=20)
        self.show_countries()

    def show_countries(self, problem=""):
        countries = self.app.countries
        state = f"The list of {countries.month} is ready." if countries.ready else "Not downloaded yet (about 5 MB)."
        self.country_text.configure(text="Shows the country of each server on the Usage page. The list stays on this "
                                    f"computer, so no address is sent.\n{problem or state}  {CREDIT}")
        self.country_button.configure(state="normal", text="Update" if countries.ready else "Download")

    def download(self):
        self.country_button.configure(state="disabled", text="Downloading...")

        def work():
            try:
                self.app.countries.download()
                self.app.send("countries", "")
            except CountryError as error:
                self.app.send("countries", str(error))
        threading.Thread(target=work, daemon=True).start()
