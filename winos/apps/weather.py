"""Météo : prévisions sur 5 jours via l'API gratuite Open-Meteo (nécessite Internet ; sans réseau, un message clair s'affiche)."""

from __future__ import annotations

import json
import threading
import tkinter as tk
import urllib.error
import urllib.parse
import urllib.request

from ..style import CONFIG_DIR, init_app, load_config, save_config

CODES = {0: "Ciel dégagé", 1: "Plutôt dégagé", 2: "Partiellement nuageux", 3: "Couvert", 45: "Brouillard", 48: "Brouillard givrant",
         51: "Bruine légère", 53: "Bruine", 55: "Bruine forte", 61: "Pluie légère", 63: "Pluie", 65: "Pluie forte", 71: "Neige légère",
         73: "Neige", 75: "Forte neige", 80: "Averses", 81: "Averses fortes", 82: "Averses violentes", 95: "Orage", 96: "Orage et grêle", 99: "Orage violent"}


def describe(code: int) -> str:
    return CODES.get(int(code), "Conditions variables")


def fetch_json(url: str, timeout: float = 10) -> dict:
    request = urllib.request.Request(url, headers={"User-Agent": "sentinelle-os-weather"})
    try:
        with urllib.request.urlopen(request, timeout=timeout) as response:
            data = json.loads(response.read(500_000).decode("utf-8"))
    except (urllib.error.URLError, ValueError, TimeoutError) as exc:
        raise OSError(f"Pas de connexion Internet ({exc})") from exc
    if not isinstance(data, dict):
        raise OSError("Réponse inattendue.")
    return data


def geocode(city: str) -> tuple[str, float, float]:
    data = fetch_json("https://geocoding-api.open-meteo.com/v1/search?count=1&language=fr&name=" + urllib.parse.quote(city))
    results = data.get("results") or []
    if not results:
        raise OSError("Ville introuvable.")
    r = results[0]
    return f"{r.get('name')}, {r.get('country', '')}", float(r["latitude"]), float(r["longitude"])


def forecast(lat: float, lon: float) -> dict:
    return fetch_json("https://api.open-meteo.com/v1/forecast?latitude=%.4f&longitude=%.4f&current=temperature_2m,weather_code,wind_speed_10m,relative_humidity_2m"
                      "&daily=weather_code,temperature_2m_max,temperature_2m_min&timezone=auto&forecast_days=5" % (lat, lon))


class Weather:
    def __init__(self) -> None:
        self.root = tk.Tk()
        self.theme = init_app(self.root, "Météo")
        self.c = self.theme.colors
        self.config = load_config()
        self.root.geometry("640x520")
        bar = tk.Frame(self.root, bg=self.c["bg"])
        bar.pack(fill="x", padx=18, pady=14)
        self.city = tk.Entry(bar, bg=self.c["input"], fg=self.c["text"], insertbackground=self.c["text"], relief="flat", font=self.theme.fonts["body"])
        self.city.insert(0, self.config.get("weather_city", "Paris"))
        self.city.pack(side="left", fill="x", expand=True, ipady=7)
        self.city.bind("<Return>", lambda _e: self.search())
        tk.Button(bar, text="Rechercher", command=self.search, relief="flat", bg=self.theme.accent, fg="#ffffff", padx=14, pady=6).pack(side="left", padx=8)
        self.now = tk.Label(self.root, text="", bg=self.c["bg"], fg=self.c["text"], font=(self.theme.family, 44), justify="left")
        self.now.pack(anchor="w", padx=24)
        self.detail = tk.Label(self.root, text="", bg=self.c["bg"], fg=self.c["sub"], font=self.theme.fonts["body"], justify="left")
        self.detail.pack(anchor="w", padx=26, pady=(0, 14))
        self.days = tk.Frame(self.root, bg=self.c["bg"])
        self.days.pack(fill="x", padx=18)
        self.search()

    def search(self) -> None:
        self.detail.configure(text="Chargement…")
        threading.Thread(target=self._work, args=(self.city.get().strip(),), daemon=True).start()

    def _work(self, city: str) -> None:
        try:
            name, lat, lon = geocode(city)
            data = forecast(lat, lon)
        except (OSError, KeyError, ValueError) as exc:
            self.root.after(0, lambda: self.detail.configure(text=str(exc)))
            return
        self.root.after(0, lambda: self._show(name, data, city))

    def _show(self, name: str, data: dict, city: str) -> None:
        self.config["weather_city"] = city
        try:
            save_config({**self.config})
        except OSError:
            pass
        cur = data.get("current", {})
        self.now.configure(text=f"{round(cur.get('temperature_2m', 0))}°C")
        self.detail.configure(text=f"{name}\n{describe(cur.get('weather_code', 0))} · vent {cur.get('wind_speed_10m', 0)} km/h · humidité {cur.get('relative_humidity_2m', 0)} %")
        for child in self.days.winfo_children():
            child.destroy()
        daily = data.get("daily", {})
        for i, day in enumerate(daily.get("time", [])[:5]):
            card = tk.Frame(self.days, bg=self.c["surface2"], width=110, height=130)
            card.grid(row=0, column=i, padx=4)
            card.grid_propagate(False)
            tk.Label(card, text=day[8:] + "/" + day[5:7], bg=self.c["surface2"], fg=self.c["sub"]).pack(pady=(10, 2))
            tk.Label(card, text=describe(daily["weather_code"][i]), bg=self.c["surface2"], fg=self.c["text"], wraplength=96, font=self.theme.fonts["small"]).pack()
            tk.Label(card, text=f"{round(daily['temperature_2m_max'][i])}° / {round(daily['temperature_2m_min'][i])}°", bg=self.c["surface2"], fg=self.c["text"],
                     font=self.theme.fonts["bold"]).pack(pady=8)


def run(arg: str = "") -> None:
    Weather().root.mainloop()
