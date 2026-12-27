"""Devices page: scan settings, the device list and the details of one device."""
import ipaddress

import customtkinter as ctk
from PIL import ImageTk

from ..identify import display_name
from ..network import list_networks, validate_ports
from ..risks import COMMON_PORTS, SEVERITIES
from ..scanner import SCAN_TYPES, SPEEDS, ScanSettings
from . import drawing

PORT_CHOICES = {"Common ports": COMMON_PORTS, "1-1024": "1-1024", "All ports": "1-65535", "Custom": None}
REPEAT = {"Once": 0, "Every 5 min": 5, "Every 15 min": 15, "Every 30 min": 30}
OTHER_NETWORK = "Type a network..."


class DevicesPage(ctk.CTkFrame):
    def __init__(self, parent, app):
        super().__init__(parent, fg_color="transparent")
        self.app, self.theme = app, app.theme
        self.images = {}
        self.grid_columnconfigure(0, weight=1)
        self.grid_rowconfigure(1, weight=1)
        self.build_controls()
        self.build_list()
        self.build_details()
        for device in app.devices:
            self.show_device(device)
        self.show_help()

    def build_controls(self):
        t = self.theme
        card = t.card(self)
        card.grid(row=0, column=0, columnspan=2, sticky="ew", pady=(0, 12))
        card.grid_columnconfigure(5, weight=1)

        self.networks = {f"{n['name'][:22]}  {n['network']}": n["network"] for n in list_networks()}
        self.network = t.menu(card, [*self.networks, OTHER_NETWORK], self.change_network, width=250)
        self.scan_type = t.menu(card, list(SCAN_TYPES), lambda _: self.show_help(), width=185)
        self.port_choice = t.menu(card, list(PORT_CHOICES), self.change_ports, width=150)
        self.speed = t.menu(card, [name for name, _ in SPEEDS.values()], lambda _: self.show_help(), width=125)
        self.speed.set("Medium")
        self.repeat = t.menu(card, list(REPEAT), lambda _: self.app.plan_next_scan(), width=145)
        fields = (("Network", self.network), ("Scan type", self.scan_type), ("Ports", self.port_choice),
                  ("Speed", self.speed), ("Repeat", self.repeat))
        for column, (title, menu) in enumerate(fields):
            t.label(card, title, 13, "bold", "muted").grid(row=0, column=column, sticky="w", padx=(16, 0), pady=(10, 0))
            menu.grid(row=1, column=column, sticky="w", padx=(12, 0), pady=(2, 6))
        self.start = t.button(card, "Start scan", self.app.toggle_scan, "main", width=130)
        self.start.grid(row=1, column=6, padx=14, pady=(2, 6))

        self.custom_network = t.entry(card, "192.168.1.0/24", width=250)
        self.custom_ports = t.entry(card, "80,443,1-1024", width=150)
        if not self.networks:
            self.change_network(OTHER_NETWORK)

        self.help = t.label(card, size=14, color="muted", anchor="w", justify="left")
        self.help.grid(row=3, column=0, columnspan=5, sticky="w", padx=16, pady=(0, 10))
        self.clear_button = t.button(card, "Clear results", self.app.clear_results, width=130)
        self.clear_button.grid(row=1, column=5, sticky="e", pady=(2, 6))
        self.cves = ctk.CTkCheckBox(card, text="CVE lookup", font=t.font(14), text_color=t["text"],
                                    fg_color=t["accent"], hover_color=t["accent"], checkmark_color=t["on_accent"],
                                    border_color=t["muted"], checkbox_width=20, checkbox_height=20)
        self.cves.select()
        self.cves.grid(row=3, column=6, padx=14, pady=(0, 10))

    def build_list(self):
        t = self.theme
        card = t.card(self)
        card.grid(row=1, column=0, sticky="nsew")
        frame, self.table = t.table(card, {"Type": 150, "IP": 130, "MAC": 160, "Maker": 190, "Answer": 85},
                                    first=("Device", 250))
        frame.pack(fill="both", expand=True, padx=10, pady=10)
        self.table.bind("<<TreeviewSelect>>", lambda *_: self.show_details())
        self.empty = t.label(card, "No devices yet. Press Start scan.", 16, color="muted", bg_color=t["card"])
        self.empty.place(relx=0.5, rely=0.5, anchor="center")

    def build_details(self):
        t = self.theme
        self.details = ctk.CTkTextbox(self, width=330, fg_color=t["card"], corner_radius=14, text_color=t["text"],
                                      font=t.font(15), wrap="word", scrollbar_button_color=t["line"])
        self.details.grid(row=1, column=1, sticky="ns", padx=(12, 0))
        self.details.tag_config("title", foreground=t["accent"])
        self.details.tag_config("muted", foreground=t["muted"])
        for severity in SEVERITIES:
            self.details.tag_config(severity, foreground=t[severity])
        self.write_details([("Choose a device to see its details.", "muted")])

    # ---------- Settings ----------

    def change_network(self, choice):
        if choice == OTHER_NETWORK:
            self.network.set(OTHER_NETWORK)
            self.custom_network.grid(row=2, column=0, padx=(12, 0), pady=(0, 8))
        else:
            self.custom_network.grid_forget()

    def change_ports(self, choice):
        if choice == "Custom":
            self.custom_ports.grid(row=2, column=2, padx=(12, 0), pady=(0, 8))
        else:
            self.custom_ports.grid_forget()

    def get_choices(self):
        """The chosen settings, so they stay when the colours change"""
        return ([menu.get() for menu in (self.network, self.scan_type, self.port_choice, self.speed, self.repeat)],
                self.custom_network.get(), self.custom_ports.get(), self.cves.get())

    def set_choices(self, choices):
        menus, network, ports, cves = choices
        for menu, value in zip((self.network, self.scan_type, self.port_choice, self.speed, self.repeat), menus):
            menu.set(value)
        self.change_network(menus[0])
        self.change_ports(menus[2])
        if network:
            self.custom_network.insert(0, network)
        if ports:
            self.custom_ports.insert(0, ports)
        if not cves:
            self.cves.deselect()
        self.show_help()

    def get_speed(self):
        return next(number for number, (name, _) in SPEEDS.items() if name == self.speed.get())

    def show_help(self):
        self.help.configure(text=f"{self.scan_type.get()}: {SCAN_TYPES[self.scan_type.get()]}\n"
                                 f"{self.speed.get()}: {SPEEDS[self.get_speed()][1]}")

    def get_settings(self):
        """Read the settings, or raise ValueError with a message for the user"""
        network = self.networks.get(self.network.get()) or self.custom_network.get().strip()
        try:
            network = str(ipaddress.IPv4Network(network, strict=False))
        except ValueError:
            raise ValueError("Write a network such as 192.168.1.0/24")
        try:
            ports = PORT_CHOICES[self.port_choice.get()] or validate_ports(self.custom_ports.get())
        except ValueError as error:
            raise ValueError(f"{error}. Use ports from 1 to 65535, such as 80,443 or 1-1024")
        return ScanSettings(network, self.scan_type.get(), ports, self.get_speed(), bool(self.cves.get()))

    def show_running(self, running):
        t = self.theme
        self.start.configure(text="Stop scan" if running else "Start scan",
                             fg_color=t["Critical" if running else "accent"],
                             hover_color=t["Critical" if running else "accent"])

    # ---------- Results ----------

    def clear(self):
        self.table.delete(*self.table.get_children())
        self.empty.place(relx=0.5, rely=0.5, anchor="center")
        self.write_details([("Choose a device to see its details.", "muted")])

    def get_icon(self, device):
        color = self.theme[self.app.worst_severity(device["ip"]) or "accent"]
        key = (device["type"], color)
        if key not in self.images:
            image = drawing.badge(device["type"], self.theme.px(30), color, self.theme["card2"])
            self.images[key] = ImageTk.PhotoImage(image, master=self.table)
        return self.images[key]

    def show_device(self, device):
        name = display_name(device)
        if device["is_new"]:
            name = f"NEW  {name}"
        sure = " ?" if device["confidence"] == "Guess" else ""
        values = (device["type"] + sure, device["ip"], device["mac"], device["vendor"], device["response_time"])
        options = {"text": "  " + name, "image": self.get_icon(device), "values": values}
        if self.table.exists(device["ip"]):
            self.table.item(device["ip"], **options)
        else:
            place = [int(ipaddress.ip_address(row)) for row in self.table.get_children()]
            index = sum(address < int(ipaddress.ip_address(device["ip"])) for address in place)
            self.table.insert("", index, iid=device["ip"], **options)
        self.empty.place_forget()
        if self.table.selection() == (device["ip"],):
            self.show_details()

    def show_details(self):
        selected = self.table.selection()
        device = next((d for d in self.app.devices if selected and d["ip"] == selected[0]), None)
        if not device:
            return
        lines = [(display_name(device), "title"),
                 (f"{device['type']}  ({device['confidence'].lower()})", None), (device["reason"], "muted"), ("", None)]
        for title, key in (("Name it announces", "announced"), ("Network name", "hostname"), ("IP", "ip"),
                           ("MAC", "mac"), ("Maker", "vendor"), ("System", "os"), ("Answer time", "response_time")):
            if device.get(key):
                lines += [(title, "muted"), (str(device[key]), None)]
        ports = [port for port in self.app.ports if port["ip"] == device["ip"]]
        lines += [("", None), (f"Open ports: {len(ports)}", "title")]
        lines += [(f"{port['port']}  {port['service']}  {port['version']}", None) for port in ports]
        findings = [finding for finding in self.app.findings if finding["ip"] == device["ip"]]
        if findings:
            lines += [("", None), (f"Findings: {len(findings)}", "title")]
        lines += [(f"{finding['severity']}  {finding['vulnerability']}", finding["severity"]) for finding in findings]
        self.write_details(lines)

    def write_details(self, lines):
        self.details.configure(state="normal")
        self.details.delete("1.0", "end")
        for text, tag in lines:
            self.details.insert("end", text + "\n", tag or ())
        self.details.configure(state="disabled")
