#!/usr/bin/env python3
"""Minimal graphical frontend for the existing Bash product."""
import os
import queue
import subprocess
import threading
import tkinter as tk
from tkinter import ttk, messagebox
from pathlib import Path

BASE = Path(__file__).resolve().parent
MODULES = {'network':'Сеть','time':'Время','ssh':'SSH','password':'Парольная политика','audit':'Аудит','users':'Учётные записи','access':'Разграничение доступа','integrity':'Целостность','kernel':'Параметры ядра'}

class Window:
    def __init__(self, root):
        self.root = root
        root.title('Astra Hardening 2026.12.19-rc2 — настройка ВС ОС')
        root.geometry('840x600')
        self.events = queue.Queue()
        self.busy = False
        self.selected = {m: tk.BooleanVar(value=True) for m in MODULES}
        panel = ttk.Frame(root, padding=12); panel.pack(fill='both', expand=True)
        ttk.Label(panel, text='Выберите модули для проверки или настройки').pack(anchor='w')
        modules = ttk.Frame(panel); modules.pack(fill='x', pady=8)
        for i, (m, label) in enumerate(MODULES.items()):
            ttk.Checkbutton(modules, text=label, variable=self.selected[m]).grid(row=i//3, column=i%3, sticky='w', padx=8, pady=3)
        buttons = ttk.Frame(panel); buttons.pack(fill='x', pady=6)
        self.check = ttk.Button(buttons, text='Проверить', command=lambda: self.start(False)); self.check.pack(side='left', padx=4)
        self.apply = ttk.Button(buttons, text='Применить настройки', command=lambda: self.start(True)); self.apply.pack(side='left', padx=4)
        self.status = tk.StringVar(value='Готово. CSV и PDF формируются автоматически.')
        ttk.Label(panel, textvariable=self.status, wraplength=800).pack(anchor='w', pady=4)
        frame = ttk.Frame(panel); frame.pack(fill='both', expand=True)
        self.log = tk.Text(frame, wrap='word', state='disabled'); self.log.pack(side='left', fill='both', expand=True)
        scroll = ttk.Scrollbar(frame, command=self.log.yview); scroll.pack(side='right', fill='y'); self.log.configure(yscrollcommand=scroll.set)
        ttk.Label(panel, text='Файлы отчётов: /var/log/astra-hardening (по умолчанию)').pack(anchor='w', pady=6)
        root.protocol('WM_DELETE_WINDOW', self.close)
        root.after(100, self.poll)

    def start(self, apply):
        if self.busy: return
        modules = [m for m, v in self.selected.items() if v.get()]
        if not modules:
            messagebox.showwarning('Выбор модулей', 'Выберите хотя бы один модуль.'); return
        if os.geteuid() != 0:
            messagebox.showerror('Права доступа', 'Для запуска ядра требуются права администратора. См. README.'); return
        if apply and not messagebox.askyesno('Подтверждение', 'Применяются настройки рабочего профиля. Подтвердите проверенный консольный доступ и возможность восстановления (снимок ВМ). Рискованные операции требуют отдельных разрешений в reference.conf. Продолжить?'):
            return
        self.busy = True
        self.check.configure(state='disabled'); self.apply.configure(state='disabled')
        self.log.configure(state='normal'); self.log.delete('1.0','end'); self.log.configure(state='disabled')
        self.status.set('Выполняется…')
        args = ['bash', str(BASE/'main.sh'), '-e', '-m', ','.join(modules)] + (['-a', '-C'] if apply else [])
        threading.Thread(target=self.worker, args=(args,), daemon=True).start()

    def worker(self, args):
        try:
            with subprocess.Popen(args, cwd=BASE, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True, encoding='utf-8', errors='replace') as p:
                for line in p.stdout: self.events.put(('line', line))
                self.events.put(('done', p.wait()))
        except Exception as e:
            self.events.put(('line', str(e)+'\n')); self.events.put(('done', 2))

    def poll(self):
        while True:
            try: kind, value = self.events.get_nowait()
            except queue.Empty: break
            if kind == 'line':
                self.log.configure(state='normal'); self.log.insert('end', value); self.log.see('end'); self.log.configure(state='disabled')
            else:
                self.busy = False
                self.check.configure(state='normal'); self.apply.configure(state='normal')
                self.status.set({0:'Завершено без FAIL/ERROR/SKIP.', 1:'Завершено: есть несоответствия, пропуски или ошибки применения.', 2:'Ошибка запуска или формирования отчёта.'}.get(value, f'Код завершения: {value}') + ' Пути файлов указаны в журнале.')
        self.root.after(100, self.poll)

    def close(self):
        if self.busy: messagebox.showwarning('Выполнение', 'Дождитесь окончания операции.'); return
        self.root.destroy()

if __name__ == '__main__':
    root = tk.Tk(); Window(root); root.mainloop()
