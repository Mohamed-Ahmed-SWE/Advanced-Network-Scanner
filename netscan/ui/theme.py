"""Colours, fonts and table styles."""
from tkinter import ttk

import customtkinter as ctk

PALETTES = {
    "Indigo": {
        "dark": True, "back": "#302C66", "bar": "#3B3680", "card": "#3A3577", "card2": "#474190", "line": "#544DA3",
        "text": "#FFFFFF", "muted": "#B9B4E6", "accent": "#5E97FF", "on_accent": "#0F1230",
        "down": "#5AA2FF", "up": "#F07DB4", "good": "#5BE3A7",
        "Critical": "#FF5C7A", "High": "#FF9A5A", "Medium": "#FFD25E", "Low": "#7FD8E8",
    },
    "Midnight": {
        "dark": True, "back": "#0A101D", "bar": "#0F1829", "card": "#121D31", "card2": "#1B2942", "line": "#263752",
        "text": "#F1F6FF", "muted": "#8FA3C2", "accent": "#22D3EE", "on_accent": "#04161B",
        "down": "#22D3EE", "up": "#A78BFA", "good": "#34D399",
        "Critical": "#FB5B70", "High": "#FB923C", "Medium": "#FACC15", "Low": "#60A5FA",
    },
    "Light": {
        "dark": False, "back": "#F2F5FA", "bar": "#FFFFFF", "card": "#FFFFFF", "card2": "#E8EEF8", "line": "#D5DEEC",
        "text": "#17223B", "muted": "#5B6B88", "accent": "#2563EB", "on_accent": "#FFFFFF",
        "down": "#2F7BFF", "up": "#E0559A", "good": "#0E9F6E",
        "Critical": "#D92D45", "High": "#D9600F", "Medium": "#A97400", "Low": "#1B7FA6",
    },
}

ACCENTS = ["#5E97FF", "#22D3EE", "#34D399", "#FACC15", "#FB923C", "#FB5B70", "#F472B6", "#A78BFA"]


def contrast(first, second):
    """How easy it is to read one colour on another, from 1 to 21"""
    values = []
    for color in (first, second):
        parts = [int(color[i:i + 2], 16) / 255 for i in (1, 3, 5)]
        red, green, blue = [p / 12.92 if p <= 0.03928 else ((p + 0.055) / 1.055) ** 2.4 for p in parts]
        values.append(0.2126 * red + 0.7152 * green + 0.0722 * blue)
    return (max(values) + 0.05) / (min(values) + 0.05)


def make_readable(color, colors):
    """Move a colour toward the text colour until it can be read on every background of the style"""
    for step in range(21):
        share = step / 20
        mixed = "#"
        for i in (1, 3, 5):
            own, text = int(color[i:i + 2], 16), int(colors["text"][i:i + 2], 16)
            mixed += f"{round(own * (1 - share) + text * share):02X}"
        if min(contrast(mixed, colors[back]) for back in ("back", "card", "card2")) >= 3:
            break
    return mixed


class Theme:
    """The chosen colours, plus helpers that respect the display scaling"""

    def __init__(self, window, name, accent=""):
        self.name = name
        self.colors = dict(PALETTES[name])
        if accent:
            self.colors["accent"] = self.colors["down"] = accent = make_readable(accent, self.colors)
            self.colors["on_accent"] = max("#FFFFFF", "#0B1020", key=lambda color: contrast(color, accent))
        self.scale = ctk.ScalingTracker.get_widget_scaling(window)
        self.family = ctk.ThemeManager.theme["CTkFont"]["family"]
        ctk.set_appearance_mode("Dark" if self.colors["dark"] else "Light")
        self.style_tables(window)

    def __getitem__(self, key):
        return self.colors[key]

    def px(self, size):
        """Change a design size to real pixels on this screen"""
        return round(size * self.scale)

    def canvas_font(self, size, weight="normal"):
        return self.family, -self.px(size), weight

    def font(self, size=15, weight="normal"):
        return ctk.CTkFont(size=size, weight=weight)

    def style_tables(self, window):
        style = ttk.Style(window)
        style.theme_use("clam")
        style.layout("Treeview", [("Treeview.treearea", {"sticky": "nswe"})])
        style.layout("Treeview.Item", [("Treeitem.padding", {"sticky": "nswe", "children": [
            ("Treeitem.image", {"side": "left", "sticky": ""}), ("Treeitem.text", {"side": "left", "sticky": ""})]})])
        style.configure("Treeview", background=self["card"], fieldbackground=self["card"], borderwidth=0,
                        foreground=self["text"], font=self.canvas_font(15), rowheight=self.px(42),
                        padding=0)
        style.configure("Treeview.Item", padding=(self.px(10), 0))
        style.configure("Treeview.Heading", background=self["card"], foreground=self["muted"], relief="flat",
                        borderwidth=0, padding=(self.px(6), self.px(9)), font=self.canvas_font(13, "bold"))
        style.map("Treeview.Heading", background=[("active", self["card2"])])
        style.map("Treeview", background=[("selected", self["card2"])], foreground=[("selected", self["text"])])

    # ---------- Ready-made parts ----------

    def card(self, parent, **options):
        return ctk.CTkFrame(parent, **{"fg_color": self["card"], "corner_radius": 14, **options})

    def label(self, parent, text="", size=15, weight="normal", color="text", **options):
        return ctk.CTkLabel(parent, text=text, font=self.font(size, weight), text_color=self[color], **options)

    def button(self, parent, text, command, kind="normal", **options):
        colors = {
            "main": (self["accent"], self["on_accent"]),
            "danger": (self["Critical"], "#FFFFFF" if self.name == "Light" else "#1A0508"),
            "normal": (self["card2"], self["text"]),
        }[kind]
        return ctk.CTkButton(parent, text=text, command=command, fg_color=colors[0], text_color=colors[1],
                             hover_color=self["line"] if kind == "normal" else colors[0], height=38, corner_radius=10,
                             text_color_disabled=self["muted"], font=self.font(15, "bold"), **options)

    def menu(self, parent, values, command=None, **options):
        return ctk.CTkOptionMenu(
            parent, values=values, command=command, fg_color=self["card2"], button_color=self["card2"],
            button_hover_color=self["line"], text_color=self["text"], dropdown_fg_color=self["card2"],
            dropdown_text_color=self["text"], dropdown_hover_color=self["line"], height=38, corner_radius=10,
            font=self.font(15), dropdown_font=self.font(15), **options)

    def entry(self, parent, hint, **options):
        return ctk.CTkEntry(parent, placeholder_text=hint, fg_color=self["card2"], border_color=self["line"],
                            text_color=self["text"], placeholder_text_color=self["muted"], height=38,
                            corner_radius=10, font=self.font(15), **options)

    def table(self, parent, columns, first=None):
        """A table with a scrollbar. columns is {title: width}; first is (title, width) of the icon column"""
        frame = ctk.CTkFrame(parent, fg_color="transparent")
        frame.grid_rowconfigure(0, weight=1)
        frame.grid_columnconfigure(0, weight=1)
        tree = ttk.Treeview(frame, columns=tuple(columns), show="tree headings" if first else "headings",
                            selectmode="browse")
        if first:
            tree.heading("#0", text=first[0], anchor="w")
            tree.column("#0", width=self.px(first[1]), minwidth=self.px(80))
        for title, width in columns.items():
            tree.heading(title, text=title, anchor="w")
            tree.column(title, width=self.px(width), minwidth=self.px(40))
        bar = ctk.CTkScrollbar(frame, command=tree.yview, button_color=self["line"], fg_color="transparent")
        tree.configure(yscrollcommand=bar.set)
        tree.grid(row=0, column=0, sticky="nsew")
        bar.grid(row=0, column=1, sticky="ns")
        return frame, tree
