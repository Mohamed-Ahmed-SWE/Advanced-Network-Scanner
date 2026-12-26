"""Traffic page: live graph, totals, and use per program."""
import time
import tkinter as tk
from collections import Counter

import customtkinter as ctk
from PIL import ImageTk

from ..geo import CREDIT
from ..traffic import format_bytes, list_connections
from . import drawing

RANGES = {"1 minute": 60, "5 minutes": 300, "15 minutes": 900, "1 hour": 3600}


class TrafficPage(ctk.CTkFrame):
    def __init__(self, parent, app):
        super().__init__(parent, fg_color="transparent")
        self.app, self.theme = app, app.theme
        self.images = {}
        self.grid_columnconfigure(0, weight=1)
        self.grid_rowconfigure(1, weight=1)
        self.build_top()
        self.build_views()
        self.build_totals()
        self.show_view("Graph")

    def build_top(self):
        t = self.theme
        top = ctk.CTkFrame(self, fg_color="transparent")
        top.grid(row=0, column=0, sticky="ew", pady=(0, 12))
        top.grid_columnconfigure(1, weight=1)
        self.view = ctk.CTkSegmentedButton(
            top, values=["Graph", "Usage"], command=self.show_view, height=38, corner_radius=10,
            font=t.font(15, "bold"), fg_color=t["card2"], unselected_color=t["card2"], unselected_hover_color=t["line"],
            selected_color=t["accent"], selected_hover_color=t["accent"], text_color=t["text"])
        self.view.grid(row=0, column=0)
        self.card_label = t.label(top, size=14, color="muted")
        self.card_label.grid(row=0, column=1, sticky="w", padx=16)
        self.range = t.menu(top, list(RANGES), lambda _: self.refresh(), width=140)
        self.range.set("5 minutes")
        self.range.grid(row=0, column=2)

    def build_views(self):
        t = self.theme
        self.graph = tk.Canvas(self, bg=t["back"], highlightthickness=0)
        self.graph.bind("<Configure>", lambda *_: self.draw_graph())

        self.usage = ctk.CTkFrame(self, fg_color="transparent")
        self.usage.grid_rowconfigure(0, weight=1)
        self.usage.grid_columnconfigure((0, 1, 2, 3), weight=1, uniform="usage")
        self.lists = {}
        for column, (table, title) in enumerate((("programs", "Programs"), ("sites", "Sites"),
                                                 ("protocols", "Traffic type"), ("countries", "Countries"))):
            card = t.card(self.usage)
            card.grid(row=0, column=column, sticky="nsew", padx=(0 if column == 0 else 6, 0 if column == 3 else 6))
            t.label(card, title, 15, "bold").pack(anchor="w", padx=16, pady=(12, 4))
            canvas = tk.Canvas(card, bg=t["card"], highlightthickness=0)
            canvas.pack(fill="both", expand=True, padx=16, pady=(0, 12))
            canvas.bind("<Configure>", lambda *_: self.draw_usage())
            self.lists[table] = canvas

    def build_totals(self):
        t = self.theme
        card = t.card(self)
        card.grid(row=2, column=0, sticky="ew", pady=(12, 0))
        card.grid_columnconfigure(3, weight=1)
        self.down_total, self.down_speed = self.build_total(card, 0, "Download", "down")
        self.gauge = tk.Canvas(card, width=t.px(180), height=t.px(104), bg=t["card"], highlightthickness=0)
        self.gauge.grid(row=0, column=1, padx=10, pady=12)
        self.up_total, self.up_speed = self.build_total(card, 2, "Upload", "up")
        self.areas = tk.Canvas(card, height=t.px(104), bg=t["card"], highlightthickness=0)
        self.areas.grid(row=0, column=3, sticky="ew", padx=(30, 24))

    def build_total(self, card, column, title, color):
        t = self.theme
        box = ctk.CTkFrame(card, fg_color="transparent")
        box.grid(row=0, column=column, padx=26)
        t.label(box, title, 14, "bold", color).pack()
        total = t.label(box, "0 B", 24, "bold")
        total.pack()
        speed = t.label(box, "0 B/s", 14, color="muted")
        speed.pack()
        return total, speed

    def show_view(self, name):
        self.view.set(name)
        shown, hidden = (self.graph, self.usage) if name == "Graph" else (self.usage, self.graph)
        hidden.grid_forget()
        shown.grid(row=1, column=0, sticky="nsew")
        self.refresh()

    # ---------- Live update, once a second ----------

    def refresh(self):
        meter = self.app.meter
        down, up = meter.history[-1][1:] if meter.history else (0, 0)
        text = f"{meter.card or 'No network'}  -  this computer, since the program opened"
        if self.view.get() == "Usage" and not self.app.programs.problem and meter.down + meter.up:
            share = min(100, round(100 * self.app.programs.total() / (meter.down + meter.up)))
            text += f"  -  {share}% of the traffic identified"
        self.card_label.configure(text=text)
        self.down_total.configure(text=format_bytes(meter.down))
        self.up_total.configure(text=format_bytes(meter.up))
        self.down_speed.configure(text=f"{format_bytes(down)}/s")
        self.up_speed.configure(text=f"{format_bytes(up)}/s")
        self.draw_gauge()
        self.draw_areas()
        if self.view.get() == "Graph":
            self.draw_graph()
        else:
            self.draw_usage()

    def draw_graph(self):
        t, canvas = self.theme, self.graph
        width, height = canvas.winfo_width(), canvas.winfo_height() - t.px(28)
        if width < 50 or height < 50:
            return
        seconds = RANGES[self.range.get()]
        now = time.time()
        history = [sample for sample in self.app.meter.history if sample[0] > now - seconds - 1]
        group = max(1, seconds // 300)  # On long ranges each point is the average of a few seconds
        down, up = ([0.0] * (seconds // group + 1) for _ in range(2))
        counts = [0] * len(down)
        for moment, received, sent in history:
            place = len(down) - 1 - int((now - moment) / group)
            if 0 <= place < len(down):
                down[place] += received
                up[place] += sent
                counts[place] += 1
        down = [value / max(1, count) for value, count in zip(down, counts)]
        up = [value / max(1, count) for value, count in zip(up, counts)]
        top = self.round_up(max(max(down), max(up), 1024))
        chart = drawing.area_chart((width, height), [(down, t["down"]), (up, t["up"])], top * 1.08, t["back"])
        self.images["graph"] = ImageTk.PhotoImage(chart, master=canvas)
        canvas.delete("all")
        canvas.create_image(0, 0, image=self.images["graph"], anchor="nw")
        for share in (0.25, 0.5, 0.75, 1):
            y = height - height * share / 1.08
            canvas.create_line(0, y, width, y, fill=t["line"], dash=(2, 6))
            canvas.create_text(t.px(4), y - t.px(3), text=f"{format_bytes(top * share)}/s", anchor="sw",
                               fill=t["muted"], font=t.canvas_font(13))
        for part in range(6):
            moment = time.strftime("%H:%M:%S", time.localtime(now - seconds * (1 - part / 5)))
            anchor = "nw" if part == 0 else "ne" if part == 5 else "n"
            canvas.create_text(width * part / 5, height + t.px(8), text=moment, anchor=anchor,
                               fill=t["muted"], font=t.canvas_font(13))

    @staticmethod
    def round_up(value):
        """Pick a clean top for the graph, such as 20 KB or 100 MB"""
        base = 1024
        while True:
            for step in (4, 8, 20, 40, 100, 200, 400, 800):
                if value <= base * step:
                    return base * step
            base *= 1024

    def draw_gauge(self):
        t, meter = self.theme, self.app.meter
        total = meter.down + meter.up
        image = drawing.gauge(t.px(180), meter.down / total if total else None, t["down"], t["up"], t["line"])
        self.images["gauge"] = ImageTk.PhotoImage(image, master=self.gauge)
        self.gauge.delete("all")
        self.gauge.create_image(0, 0, image=self.images["gauge"], anchor="nw")
        self.gauge.create_text(t.px(90), t.px(62), text=format_bytes(total), fill=t["text"],
                               font=t.canvas_font(21, "bold"))
        self.gauge.create_text(t.px(90), t.px(86), text="Total", fill=t["muted"], font=t.canvas_font(13))

    def draw_areas(self):
        t, canvas = self.theme, self.areas
        canvas.delete("all")
        if self.app.programs.problem:
            canvas.create_text(0, t.px(52), text=self.app.programs.problem, anchor="w", fill=t["muted"],
                               font=t.canvas_font(14), width=canvas.winfo_width())
            return
        rows = [(name, *amounts) for name, amounts in self.app.programs.areas.items()]
        self.draw_bars(canvas, rows, t.px(12))

    def draw_usage(self):
        t, programs = self.theme, self.app.programs
        for table, canvas in self.lists.items():
            canvas.delete("all")
            if canvas.winfo_width() < 50:
                continue  # Not on the screen yet
            if table == "countries":
                self.draw_countries(canvas)
                continue
            rows = programs.top(table, max(1, canvas.winfo_height() // t.px(46)))
            if table == "sites":  # Show device names instead of local addresses
                rows = [(self.app.name_of(name) or name, down, up) for name, down, up in rows]
            if rows:
                self.draw_bars(canvas, rows, 0)
            elif programs.problem and table == "programs":
                self.draw_connections(canvas)
            else:
                canvas.create_text(0, t.px(8), text=programs.problem or "Waiting for traffic...", anchor="nw",
                                   fill=t["muted"], font=t.canvas_font(14), width=canvas.winfo_width())

    def draw_connections(self, canvas):
        """Without Npcap we still know which programs are connected, but not how much they use"""
        self.draw_counts(canvas, list_connections()[0])

    def draw_countries(self, canvas):
        t, programs, countries = self.theme, self.app.programs, self.app.countries
        text = "" if countries.ready else "Download the country list in Settings to see this."
        if countries.ready and programs.problem:
            counts = Counter(countries.name(address) for address in list_connections()[1])
            self.draw_counts(canvas, counts.most_common())
        elif countries.ready:
            totals = {}
            for address, down, up in programs.top("addresses", None):
                row = totals.setdefault(countries.name(address), [0, 0])
                row[0] += down
                row[1] += up
            rows = sorted(((name, *amounts) for name, amounts in totals.items()), key=lambda row: -row[1] - row[2])
            if rows:
                self.draw_bars(canvas, rows[:max(1, (canvas.winfo_height() - t.px(24)) // t.px(46))], 0)
            else:
                text = "Waiting for internet traffic..."
        canvas.create_text(0, t.px(8), text=text, anchor="nw", fill=t["muted"], font=t.canvas_font(14),
                           width=canvas.winfo_width())
        if countries.ready:
            canvas.create_text(0, canvas.winfo_height(), text=CREDIT, anchor="sw", fill=t["muted"],
                               font=t.canvas_font(12))

    def draw_counts(self, canvas, rows):
        t = self.theme
        for index, (name, count) in enumerate(rows[:canvas.winfo_height() // t.px(34) - 1]):
            y = index * t.px(34) + t.px(16)
            canvas.create_text(0, y, text=name, anchor="w", fill=t["text"], font=t.canvas_font(15))
            canvas.create_text(canvas.winfo_width(), y, text=f"{count} connection{'s' if count > 1 else ''}",
                               anchor="e", fill=t["muted"], font=t.canvas_font(14))

    def draw_bars(self, canvas, rows, y):
        t, width = self.theme, canvas.winfo_width()
        biggest = max(max(down + up for _, down, up in rows), 1)
        for name, down, up in rows:
            amount = canvas.create_text(width, y, text=format_bytes(down + up), anchor="ne", fill=t["text"],
                                        font=t.canvas_font(15, "bold"))
            title = canvas.create_text(0, y, text=name, anchor="nw", fill=t["text"], font=t.canvas_font(15))
            room = canvas.bbox(amount)[0] - t.px(10)
            while canvas.bbox(title)[2] > room and len(name) > 4:
                name = name[:-2]
                canvas.itemconfigure(title, text=name + "...")
            line = y + t.px(27)
            full = width * (down + up) / biggest
            middle = full * down / max(1, down + up)
            canvas.create_line(0, line, width, line, fill=t["card2"], width=t.px(4))
            canvas.create_line(0, line, middle, line, fill=t["down"], width=t.px(4))
            canvas.create_line(middle, line, full, line, fill=t["up"], width=t.px(4))
            y += t.px(46)
