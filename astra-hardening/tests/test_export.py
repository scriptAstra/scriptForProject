import csv
import importlib.util
import tempfile
from pathlib import Path
spec = importlib.util.spec_from_file_location('export_reports', Path(__file__).resolve().parents[1]/'lib/export_reports.py')
m = importlib.util.module_from_spec(spec); spec.loader.exec_module(m)
with tempfile.TemporaryDirectory() as d:
    p=Path(d); run='20261130_120000_1'
    (p/f'results_{run}.tsv').write_text('password\t1\tFAIL\tОписание\tОбъект\t90\t365\tИсправить; проверить\npassword\t2\tPASS\tОписание\tОбъект\t1\t1\tНет\nssh\tSSH-07b\tREVIEW\tТребует согласования\tClientAliveCountMax\t0\t3\tУточнить стандарт\n', encoding='utf-8')
    (p/f'comparison_{run}.tsv').write_text('\t'.join(m.COMPARISON_HEADER)+'\npassword\t1\tОбъект\t90\t365\t90\tFAIL\tPASS\n', encoding='utf-8')
    m.export(p,run,'check'); assert not (p/f'comparison_{run}.csv').exists()
    (p/f'apply_{run}.tsv').write_text('password\t1\tERROR\tОшибка применения\tОбъект\t90\t365\tИсправить\n',encoding='utf-8')
    m.export(p,run,'apply')
    with (p/f'compliance_{run}.csv').open(encoding='utf-8-sig',newline='') as f:
        rows=list(csv.reader(f,delimiter=';')); assert len(rows)==3 and rows[1][-1]=='Исправить; проверить' and rows[2][2]=='REVIEW'
    for name in ('comparison','compliance','application'):
        assert (p/f'{name}_{run}.pdf').read_bytes().startswith(b'%PDF')
    assert m.spreadsheet_safe('=1+1') == "'=1+1"
print('OK: CSV/PDF export fixture tests')
