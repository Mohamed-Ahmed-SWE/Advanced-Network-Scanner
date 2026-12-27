"""The small window that appears when an unknown device joins the network."""
import customtkinter as ctk

SECONDS_SHOWN = 15
WIDTH, HEIGHT = 420, 172


class NewDeviceAlert(ctk.CTkToplevel):
    def __init__(self, app, devices, names):
        super().__init__(app)
        t = app.theme
        self.withdraw()
        self.overrideredirect(True)
        self.attributes("-topmost", True)
        self.configure(fg_color=t["High"])
        box = ctk.CTkFrame(self, fg_color=t["card"], corner_radius=0)
        box.pack(fill="both", expand=True, padx=2, pady=2)  # The rest shows as a coloured border
        box.grid_columnconfigure((0, 1), weight=1)
        box.grid_rowconfigure(1, weight=1)
        width, height = app.get_screen_size()
        scale = ctk.ScalingTracker.get_window_scaling(app)
        self.geometry(f"{WIDTH}x{HEIGHT}+{int((width - WIDTH - 16) * scale)}+{int((height - HEIGHT - 64) * scale)}")

        title = "New device on your network" if len(devices) == 1 else f"{len(devices)} new devices on your network"
        t.label(box, title, 17, "bold", "High").grid(row=0, column=0, columnspan=2, sticky="w", padx=16, pady=(12, 2))
        text = ", ".join(names[:3]) + (f" and {len(names) - 3} more" if len(names) > 3 else "")
        if all(device["vendor"].startswith("Hidden") for device in devices):
            text += "\nIt may be a phone you know: phones can change their address."
        t.label(box, text, 14, wraplength=WIDTH - 32, justify="left").grid(
            row=1, column=0, columnspan=2, sticky="nw", padx=16)

        def show():
            self.destroy()
            app.deiconify()
            app.lift()
            app.show_page("Devices")
        t.button(box, "Show", show, "main").grid(row=2, column=0, sticky="ew", padx=(16, 4), pady=12)
        t.button(box, "Close", self.destroy).grid(row=2, column=1, sticky="ew", padx=(4, 16), pady=12)
        self.after(SECONDS_SHOWN * 1000, self.destroy)
        self.deiconify()
