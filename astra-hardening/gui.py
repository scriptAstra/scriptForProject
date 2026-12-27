#!/usr/bin/env python3
"""Tkinter frontend for Astra Hardening; all system changes are delegated to main.sh."""
import os
import queue
import subprocess
import threading
import tkinter as tk
from tkinter import ttk, messagebox
from pathlib import Path

BASE = Path(__file__).resolve().parent
VERSION = "2026.12.27-rc5"
MODULES = {
    "network": "Сеть",
    "time": "Время",
    "ssh": "SSH",
    "password": "Парольная политика",
    "audit": "Аудит",
    "users": "Учётные записи",
    "access": "Разграничение доступа",
    "kernel": "Параметры ядра",
    "integrity": "Целостность",
}


def build_command(modules, apply=False):
    """Build the exact CLI invocation used by the GUI; kept pure for tests."""
    selected = list(modules)
    if not selected or any(module not in MODULES for module in selected):
        raise ValueError("Выберите хотя бы один доступный модуль")
    args = ["bash", str(BASE / "main.sh"), "-e", "-m", ",".join(selected)]
    if apply:
        args.extend(["-a", "-C"])
    return args


class Window:
    def __init__(self, root):
        self.root = root
        root.title(f"Astra Hardening {VERSION} — настройка ВС ОС")
        root.geometry("900x720")
        root.minsize(760, 640)
        root.resizable(True, True)

        self.events = queue.Queue()
        self.busy = False
        self.selected = {module: tk.BooleanVar(value=True) for module in MODULES}

        panel = ttk.Frame(root, padding=14)
        panel.pack(fill="both", expand=True)

        header = ttk.Frame(panel)
        header.pack(fill="x")
        ttk.Label(
            header,
            text="Выберите модули для проверки или настройки",
            font=("TkDefaultFont", 11, "bold"),
        ).pack(side="left", anchor="w")

        selection_actions = ttk.Frame(header)
        selection_actions.pack(side="right")
        ttk.Button(
            selection_actions, text="Выбрать все", command=self.select_all
        ).pack(side="left", padx=(4, 0))
        ttk.Button(
            selection_actions, text="Снять все", command=self.clear_all
        ).pack(side="left", padx=(4, 0))

        modules = ttk.LabelFrame(panel, text="Модули безопасности", padding=8)
        modules.pack(fill="x", pady=(10, 8))
        for index, (module, label) in enumerate(MODULES.items()):
            ttk.Checkbutton(
                modules,
                text=label,
                variable=self.selected[module],
            ).grid(
                row=index // 3,
                column=index % 3,
                sticky="w",
                padx=10,
                pady=5,
            )
        for column in range(3):
            modules.columnconfigure(column, weight=1)

        buttons = ttk.Frame(panel)
        buttons.pack(fill="x", pady=6)
        self.check = ttk.Button(
            buttons, text="Проверить", command=lambda: self.start(False)
        )
        self.check.pack(side="left", padx=(0, 6))
        self.apply = ttk.Button(
            buttons, text="Применить настройки", command=lambda: self.start(True)
        )
        self.apply.pack(side="left")

        self.status = tk.StringVar(value="Готово. CSV и PDF формируются автоматически.")
        ttk.Label(
            panel, textvariable=self.status, wraplength=860
        ).pack(anchor="w", pady=(6, 8))

        frame = ttk.Frame(panel)
        frame.pack(fill="both", expand=True)
        self.log = tk.Text(
            frame, wrap="word", state="disabled", height=18, undo=False
        )
        self.log.pack(side="left", fill="both", expand=True)
        scroll = ttk.Scrollbar(frame, command=self.log.yview)
        scroll.pack(side="right", fill="y")
        self.log.configure(yscrollcommand=scroll.set)

        ttk.Label(
            panel,
            text="Отчёты и журналы: /var/log/astra-hardening (каталог по умолчанию)",
        ).pack(anchor="w", pady=(8, 2))
        ttk.Label(
            panel,
            text="Проверка не изменяет настройки ОС. Применение выполняйте только после согласования и создания снимка ВМ.",
            wraplength=860,
        ).pack(anchor="w")

        root.protocol("WM_DELETE_WINDOW", self.close)
        root.after(100, self.poll)

    def select_all(self):
        for variable in self.selected.values():
            variable.set(True)

    def clear_all(self):
        for variable in self.selected.values():
            variable.set(False)

    def start(self, apply):
        if self.busy:
            return

        modules = [module for module, variable in self.selected.items() if variable.get()]
        if not modules:
            messagebox.showwarning("Выбор модулей", "Выберите хотя бы один модуль.")
            return

        if os.geteuid() != 0:
            messagebox.showerror(
                "Права доступа",
                "Для запуска программы требуются права администратора. Обратитесь к администратору.",
            )
            return

        if apply and not messagebox.askyesno(
            "Подтверждение применения",
            "Программа может изменить параметры операционной системы. Перед продолжением "
            "убедитесь, что создан снимок виртуальной машины, проверен доступ к локальной "
            "консоли и согласованы изменения выбранных модулей. Дополнительные разрешения "
            "задаются в config/reference.conf. Продолжить?",
        ):
            return

        self.busy = True
        self.check.configure(state="disabled")
        self.apply.configure(state="disabled")
        self.log.configure(state="normal")
        self.log.delete("1.0", "end")
        self.log.configure(state="disabled")
        self.status.set("Выполняется проверка…" if not apply else "Выполняется применение настроек…")

        args = build_command(modules, apply=apply)
        threading.Thread(target=self.worker, args=(args,), daemon=True).start()

    def worker(self, args):
        try:
            with subprocess.Popen(
                args,
                cwd=BASE,
                stdout=subprocess.PIPE,
                stderr=subprocess.STDOUT,
                text=True,
                encoding="utf-8",
                errors="replace",
                close_fds=True,
            ) as process:
                for line in process.stdout:
                    self.events.put(("line", line))
                self.events.put(("done", process.wait()))
        except Exception as error:
            self.events.put(("line", f"{error}\n"))
            self.events.put(("done", 2))

    def poll(self):
        while True:
            try:
                kind, value = self.events.get_nowait()
            except queue.Empty:
                break

            if kind == "line":
                self.log.configure(state="normal")
                self.log.insert("end", value)
                self.log.see("end")
                self.log.configure(state="disabled")
            else:
                self.busy = False
                self.check.configure(state="normal")
                self.apply.configure(state="normal")
                message = {
                    0: "Завершено без итоговых FAIL, REVIEW, ERROR и SKIP.",
                    1: "Завершено: есть несоответствия, пункты на согласование, пропуски или ошибки применения.",
                    2: "Ошибка запуска или формирования отчёта.",
                }.get(value, f"Код завершения: {value}.")
                self.status.set(message + " Пути сформированных файлов указаны в журнале.")
        self.root.after(100, self.poll)

    def close(self):
        if self.busy:
            messagebox.showwarning(
                "Выполнение", "Дождитесь окончания операции перед закрытием программы."
            )
            return
        self.root.destroy()


if __name__ == "__main__":
    root = tk.Tk()
    Window(root)
    root.mainloop()
