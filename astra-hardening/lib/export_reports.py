#!/usr/bin/env python3
"""Export existing TSV audit data; does not change OS settings."""
import argparse
import csv
import os
from pathlib import Path
from xml.sax.saxutils import escape

RESULT_HEADER = ['Модуль', 'ID', 'Статус', 'Описание', 'Объект', 'Эталон', 'Факт', 'Рекомендация']
COMPARISON_HEADER = ['Модуль', 'ID', 'Объект', 'Эталон', 'До', 'После', 'Статус до', 'Статус после']

def read_tsv(path, header, has_header=False):
    with path.open(encoding='utf-8', newline='') as f:
        rows = [line.rstrip('\r\n').split('\t') for line in f]
    if has_header:
        if not rows or rows.pop(0) != header:
            raise ValueError(f'Некорректный заголовок: {path}')
    if any(len(row) != len(header) for row in rows):
        raise ValueError(f'Некорректное количество полей: {path}')
    return rows

def spreadsheet_safe(value):
    # Prevent interpreting untrusted system data as spreadsheet formulas.
    return "'" + value if value.lstrip().startswith(('=', '+', '-', '@')) else value

def write_csv(path, header, rows):
    with path.open('w', encoding='utf-8-sig', newline='') as f:
        writer = csv.writer(f, delimiter=';')
        writer.writerow(header)
        writer.writerows([spreadsheet_safe(v) for v in row] for row in rows)

def write_pdf(path, title, header, rows, run_id):
    from reportlab.lib import colors
    from reportlab.lib.pagesizes import A4
    from reportlab.lib.styles import ParagraphStyle
    from reportlab.pdfbase import pdfmetrics
    from reportlab.pdfbase.ttfonts import TTFont
    from reportlab.platypus import SimpleDocTemplate, Paragraph, Spacer
    font = '/usr/share/fonts/truetype/dejavu/DejaVuSans.ttf'
    pdfmetrics.registerFont(TTFont('AuditFont', font))
    heading = ParagraphStyle('heading', fontName='AuditFont', fontSize=15, leading=20, spaceAfter=12, textColor=colors.HexColor('#16324f'))
    normal = ParagraphStyle('normal', fontName='AuditFont', fontSize=9, leading=13, spaceAfter=3, splitLongWords=True)
    sub = ParagraphStyle('sub', parent=normal, fontSize=11, leading=15, spaceBefore=9, textColor=colors.HexColor('#16324f'))
    doc = SimpleDocTemplate(str(path), pagesize=A4, rightMargin=42, leftMargin=42, topMargin=42, bottomMargin=42, title=title)
    story = [Paragraph(escape(title), heading), Paragraph(escape(f'Запуск: {run_id} | Записей: {len(rows)}'), normal)]
    if not rows:
        story.append(Paragraph('Записей в данном отчёте нет.', normal))
    for i, row in enumerate(rows, 1):
        story.append(Paragraph(escape(f'{i}. {row[0]} / {row[1]}'), sub))
        for name, value in zip(header[2:], row[2:]):
            story.append(Paragraph(escape(f'{name}: {value}'), normal))
        story.append(Spacer(1, 5))
    def footer(canvas, doc):
        canvas.setFont('AuditFont', 8)
        canvas.drawRightString(A4[0]-42, 24, f'Страница {doc.page}')
    doc.build(story, onFirstPage=footer, onLaterPages=footer)

def export(directory, run_id, mode):
    reports = [('compliance', 'Несоответствия и рекомендации', RESULT_HEADER,
                [r for r in read_tsv(directory / f'results_{run_id}.tsv', RESULT_HEADER) if r[2] in ('FAIL', 'REVIEW', 'ERROR', 'SKIP')])]
    if mode == 'apply':
        phase = directory / f'apply_{run_id}.tsv'
        if phase.is_file():
            reports.append(('application', 'Результаты фазы применения', RESULT_HEADER, read_tsv(phase, RESULT_HEADER)))
        reports.append(('comparison', 'Сравнение параметров до и после настройки', COMPARISON_HEADER,
                        read_tsv(directory / f'comparison_{run_id}.tsv', COMPARISON_HEADER, True)))
    for name, title, header, rows in reports:
        for ext, writer in [('csv', lambda p: write_csv(p, header, rows)), ('pdf', lambda p: write_pdf(p, title, header, rows, run_id))]:
            path = directory / f'{name}_{run_id}.{ext}'
            temp = path.with_suffix(path.suffix + '.tmp')
            try:
                writer(temp)
                temp.replace(path)
            finally:
                temp.unlink(missing_ok=True)
            print(f'экспорт: {path}', flush=True)

if __name__ == '__main__':
    os.umask(0o077)
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument('directory', type=Path)
    p.add_argument('run_id')
    p.add_argument('mode', choices=('check', 'apply'))
    a = p.parse_args()
    import re
    if not re.fullmatch(r'[0-9]{8}_[0-9]{6}_[0-9]+', a.run_id):
        p.error('Некорректный ID запуска')
    export(a.directory, a.run_id, a.mode)
