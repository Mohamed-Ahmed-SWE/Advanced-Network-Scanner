"""Security, Map, Assistant and Logs pages."""
import math
import threading
import tkinter as tk
from collections import Counter

import customtkinter as ctk
from PIL import ImageTk

from .. import assistant
from ..risks import SEVERITIES
from . import drawing


class SecurityPage(ctk.CTkFrame):
    """Findings, the worst first, and every open port"""

    def __init__(self, parent, app):
        super().__init__(parent, fg_color="transparent")
        self.app, self.theme = app, app.theme
        t = self.theme
        self.grid_columnconfigure((0, 1, 2, 3), weight=1, uniform="tiles")
        self.grid_rowconfigure(1, weight=1)
        self.counts = {}
        for column, severity in enumerate(SEVERITIES):
            card = t.card(self)
            card.grid(row=0, column=column, sticky="ew", padx=(0 if column == 0 else 6, 0 if column == 3 else 6),
                      pady=(0, 12))
            self.counts[severity] = t.label(card, "0", 32, "bold", severity)
            self.counts[severity].pack(side="left", padx=(18, 10), pady=12)
            t.label(card, severity, 16, "bold").pack(side="left")

        card = t.card(self)
        card.grid(row=1, column=0, columnspan=4, sticky="nsew")
        card.grid_columnconfigure(0, weight=1)
        card.grid_rowconfigure(1, weight=1)
        top = ctk.CTkFrame(card, fg_color="transparent")
        top.grid(row=0, column=0, sticky="ew", padx=14, pady=(12, 0))
        self.view = ctk.CTkSegmentedButton(
            top, values=["Findings", "Open ports"], command=lambda _: self.refresh(), height=36, corner_radius=10,
            font=t.font(15, "bold"), fg_color=t["card2"], unselected_color=t["card2"], text_color=t["text"],
            unselected_hover_color=t["line"], selected_color=t["accent"], selected_hover_color=t["accent"])
        self.view.set("Findings")
        self.view.pack(side="left")
        t.button(top, "Export results", app.export_results, width=140).pack(side="right")

        self.findings_frame, self.findings_table = t.table(
            card, {"Device": 180, "Port": 65, "Finding": 210, "Details": 560}, first=("Severity", 125))
        self.ports_frame, self.ports_table = t.table(
            card, {"Device": 230, "Port": 90, "Service": 170, "Version": 330, "Security": 170})
        self.text = ctk.CTkTextbox(card, height=108, fg_color=t["card2"], text_color=t["text"], font=t.font(15),
                                   wrap="word", corner_radius=10, state="disabled")
        self.text.grid(row=2, column=0, sticky="ew", padx=14, pady=(8, 14))
        self.findings_table.bind("<<TreeviewSelect>>", lambda *_: self.show_finding())
        self.dots = {s: ImageTk.PhotoImage(drawing.dot(t.px(12), t[s]), master=card) for s in SEVERITIES}
        self.refresh()

    def refresh(self):
        findings = sorted(self.app.findings, key=lambda f: SEVERITIES.index(f["severity"]))
        for severity in SEVERITIES:
            self.counts[severity].configure(text=sum(f["severity"] == severity for f in findings))
        self.sorted_findings = findings
        self.findings_table.delete(*self.findings_table.get_children())
        for index, finding in enumerate(findings):
            self.findings_table.insert("", "end", iid=index, text="  " + finding["severity"],
                                       image=self.dots[finding["severity"]],
                                       values=(self.app.name_of(finding["ip"]), finding["port"],
                                               finding["vulnerability"], finding["description"]))
        self.ports_table.delete(*self.ports_table.get_children())
        for port in self.app.ports:
            number = f"{port['port']}/{port['protocol']}"
            self.ports_table.insert("", "end", values=(self.app.name_of(port["ip"]), number, port["service"],
                                                       port["version"] or "-", port["security"]))
        shown, hidden = self.findings_frame, self.ports_frame
        if self.view.get() == "Open ports":
            shown, hidden = hidden, shown
        hidden.grid_forget()
        shown.grid(row=1, column=0, sticky="nsew", padx=8, pady=8)
        self.write("Choose a finding to read what it means and how to fix it." if findings else
                   "No findings. Run a Vulnerability Scan or a Full Scan from the Devices page.")

    def show_finding(self):
        selected = self.findings_table.selection()
        if selected:
            finding = self.sorted_findings[int(selected[0])]
            self.write(f"{finding['vulnerability']}  -  {finding['ip']}:{finding['port']}\n"
                       f"{finding['description']}\nFix: {finding['recommendation']}")

    def write(self, text):
        self.text.configure(state="normal")
        self.text.delete("1.0", "end")
        self.text.insert("1.0", text)
        self.text.configure(state="disabled")


class MapPage(ctk.CTkFrame):
    """The router in the middle and every device around it. The line colour is the worst finding"""

    def __init__(self, parent, app):
        super().__init__(parent, fg_color="transparent")
        self.app, self.theme = app, app.theme
        self.images = []
        self.grid_columnconfigure(0, weight=1)
        self.grid_rowconfigure(0, weight=1)
        card = self.theme.card(self)
        card.grid(row=0, column=0, sticky="nsew")
        t = self.theme
        self.summary = ctk.CTkTextbox(self, width=270, fg_color=t["card"], corner_radius=14, text_color=t["text"],
                                      font=t.font(15), wrap="word", scrollbar_button_color=t["line"], state="disabled")
        self.summary.grid(row=0, column=1, sticky="ns", padx=(12, 0))
        self.summary.tag_config("title", foreground=t["accent"])
        self.canvas = tk.Canvas(card, bg=self.theme["card"], highlightthickness=0)
        self.canvas.pack(fill="both", expand=True, padx=14, pady=14)
        self.canvas.bind("<Configure>", lambda *_: self.refresh())

    def refresh(self):
        t, canvas = self.theme, self.canvas
        canvas.delete("all")
        self.images.clear()
        width, height = canvas.winfo_width(), canvas.winfo_height()
        devices = self.app.devices
        self.write_summary()
        if not devices:
            canvas.create_text(width / 2, height / 2, text="Scan a network to draw its map.", fill=t["muted"],
                               font=t.canvas_font(16))
            return
        router = next((device for device in devices if device.get("is_gateway")), None)
        others = [device for device in devices if device is not router]
        middle = (width / 2, height / 2 - t.px(20))
        rings = [others] if len(others) <= 12 else [others[::2], others[1::2]]
        spots = []
        for number, ring in enumerate(rings):
            size = 1 if number == len(rings) - 1 else 0.58
            for index, device in enumerate(ring):
                angle = 2 * math.pi * (index + number / 2) / len(ring) - math.pi / 2
                spots.append((device, middle[0] + math.cos(angle) * (width / 2 - t.px(110)) * size,
                              middle[1] + math.sin(angle) * (height / 2 - t.px(80)) * size))
        for device, x, y in spots:
            severity = self.app.worst_severity(device["ip"])
            canvas.create_line(*middle, x, y, fill=t[severity] if severity else t["line"],
                               width=t.px(2.5 if severity else 1.5))
        self.draw_device(router or {"type": "Router", "ip": "Router not found"}, *middle, 76)
        for device, x, y in spots:
            self.draw_device(device, x, y, 54 if len(spots) < 25 else 38)
        for index, severity in enumerate(SEVERITIES):
            y = height - t.px(14 + 22 * (len(SEVERITIES) - 1 - index))
            canvas.create_line(0, y, t.px(22), y, fill=t[severity], width=t.px(3))
            canvas.create_text(t.px(30), y, text=severity, anchor="w", fill=t["muted"], font=t.canvas_font(13))

    def write_summary(self):
        app = self.app
        groups = [("Network summary", [("Devices", len(app.devices)), ("Open ports", len(app.ports)),
                                       ("Findings", len(app.findings))])]
        for title, table, key in (("Device types", app.devices, "type"), ("Systems", app.devices, "os"),
                                  ("Makers", app.devices, "vendor"), ("Services", app.ports, "service")):
            groups.append((title, Counter(item[key] for item in table).most_common(10)))
        self.summary.configure(state="normal")
        self.summary.delete("1.0", "end")
        for title, rows in groups:
            if rows:
                self.summary.insert("end", title + "\n", "title")
                self.summary.insert("end", "\n".join(f"{count}  {name}" if title != "Network summary" else
                                                     f"{name}: {count}" for name, count in rows) + "\n\n")
        self.summary.configure(state="disabled")

    def draw_device(self, device, x, y, size):
        t = self.theme
        color = t[self.app.worst_severity(device["ip"]) or "accent"]
        image = ImageTk.PhotoImage(drawing.badge(device["type"], t.px(size), color, t["card2"]), master=self.canvas)
        self.images.append(image)
        self.canvas.create_image(x, y, image=image)
        self.canvas.create_text(x, y + t.px(size / 2 + 13), text=self.app.name_of(device["ip"]), fill=t["text"],
                                font=t.canvas_font(14, "bold"))
        self.canvas.create_text(x, y + t.px(size / 2 + 31), text=device["ip"], fill=t["muted"], font=t.canvas_font(13))


class AssistantPage(ctk.CTkFrame):
    QUESTIONS = ["What should I fix first?", "Which device is the riskiest?", "Explain the findings simply",
                 "How can I make my network safer?"]

    def __init__(self, parent, app):
        super().__init__(parent, fg_color="transparent")
        self.app, self.theme = app, app.theme
        t = self.theme
        self.grid_columnconfigure(0, weight=1)
        self.grid_rowconfigure(1, weight=1)
        self.status = t.label(self, "Looking for an AI model...", 14, color="muted")
        self.status.grid(row=0, column=0, sticky="w", pady=(0, 8))
        self.chat = ctk.CTkTextbox(self, fg_color=t["card"], text_color=t["text"], font=t.font(16), wrap="word",
                                   corner_radius=14, state="disabled")
        self.chat.grid(row=1, column=0, sticky="nsew")
        self.chat.tag_config("You", foreground=t["up"])
        self.chat.tag_config("Assistant", foreground=t["accent"])
        self.chat.tag_config("Note", foreground=t["muted"])
        questions = ctk.CTkFrame(self, fg_color="transparent")
        questions.grid(row=2, column=0, sticky="ew", pady=10)
        for column, question in enumerate(self.QUESTIONS):
            questions.grid_columnconfigure(column, weight=1)
            t.button(questions, question, lambda q=question: self.ask(q)).grid(
                row=0, column=column, sticky="ew", padx=(0 if column == 0 else 4, 0 if column == 3 else 4))
        bottom = ctk.CTkFrame(self, fg_color="transparent")
        bottom.grid(row=3, column=0, sticky="ew")
        bottom.grid_columnconfigure(0, weight=1)
        self.entry = t.entry(bottom, "Ask about your network...")
        self.entry.grid(row=0, column=0, sticky="ew", padx=(0, 8))
        self.entry.bind("<Return>", lambda *_: self.ask(self.entry.get()))
        self.send = t.button(bottom, "Send", lambda: self.ask(self.entry.get()), "main", width=100)
        self.send.grid(row=0, column=1)
        for question, answer in app.chat:
            self.write("You", question)
            self.write("Assistant", answer)

    def refresh(self):
        threading.Thread(target=lambda: self.app.send("provider", assistant.get_provider()), daemon=True).start()

    def show_provider(self, provider, model):
        texts = {
            "Ollama": f"Local model: {model}. Nothing leaves this computer.",
            "Gemini": f"Google Gemini: {model}. Your question and the scan results are sent to Google.",
        }
        self.status.configure(text=texts.get(provider, "No AI is connected yet. Install Ollama, or add a Gemini key."))

    def ask(self, question):
        question = question.strip()
        if not question or self.send.cget("state") == "disabled":
            return
        self.entry.delete(0, "end")
        self.write("You", question)
        self.send.configure(state="disabled", text="Thinking...")
        scan = assistant.describe_scan(self.app.devices, self.app.ports, self.app.findings)
        history = list(self.app.chat)

        def work():
            try:
                self.app.send("answer", (question, assistant.ask(question, scan, history), True))
            except assistant.AssistantError as error:
                self.app.send("answer", (question, str(error), False))
        threading.Thread(target=work, daemon=True).start()

    def show_answer(self, answer, worked):
        self.write("Assistant" if worked else "Note", answer)
        self.send.configure(state="normal", text="Send")

    def write(self, who, text):
        self.chat.configure(state="normal")
        self.chat.insert("end", who + "\n", who)
        self.chat.insert("end", text + "\n\n")
        self.chat.configure(state="disabled")
        self.chat.see("end")


class LogsPage(ctk.CTkFrame):
    def __init__(self, parent, app):
        super().__init__(parent, fg_color="transparent")
        t = app.theme
        self.box = ctk.CTkTextbox(self, fg_color=t["card"], text_color=t["text"], font=t.font(15), wrap="word",
                                  corner_radius=14)
        self.box.pack(fill="both", expand=True)
        self.box.tag_config("Error", foreground=t["Critical"])
        for line in app.logs:
            self.add(*line)

    def add(self, moment, category, message):
        self.box.insert("end", f"{moment:%Y-%m-%d %H:%M:%S}  {category}: {message}\n",
                        "Error" if category == "Error" else ())
        self.box.see("end")
