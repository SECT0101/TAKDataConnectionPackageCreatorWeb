# SPDX-License-Identifier: AGPL-3.0-or-later
"""Excel templates for the batch list, the device list and the roster, and reading them back.

A template has a Data sheet (header row, every column stored as text so Excel never turns a
callsign like MAR-21 into a date or drops a leading zero, drop-downs where the value comes from
a fixed list) and a Help sheet that explains each column. Uploads may be the filled-in .xlsx or a
.csv; both come back as plain rows of strings for model.read_*.
"""
import datetime
import io
import zipfile

from openpyxl import Workbook, load_workbook
from openpyxl.styles import Alignment, Border, Font, PatternFill, Side
from openpyxl.utils import get_column_letter
from openpyxl.worksheet.datavalidation import DataValidation

from . import certmaker, model

ROWS = 500                      # rows set up for typing (the batch and device lists take up to 500)
MAX_BYTES = 4 * 1024 * 1024     # upload size read
MAX_UNPACKED = 40 * 1024 * 1024 # an .xlsx is a zip: refuse one that unpacks to more than this
MAX_READ_ROWS = 2000

OD, INK, TAN, LIGHT = '4B5320', '1B1D10', 'C2B280', 'E6DCB4'

# column: (header, width, list name or None, required, what to put, example)
KINDS = {
    'batch': {
        'title': 'TDCPC Web - batch list',
        'file': 'tdcpc-batch.xlsx',
        'intro': ['One package per row, built with the servers and settings on the other tabs.',
                  'Fill in the Data sheet, save it, then use "Import list..." on the Batch tab.'],
        'cols': [
            ('cert_file', 26, None, False, 'The certificate file for this person, as uploaded or as it is named on the '
             'TAK Server. Leave it empty for an enrollment package (user name and password).', 'user1.p12'),
            ('callsign', 18, None, False, 'The callsign in the package (also names the package).', 'ALPHA-1'),
            ('team', 14, 'teams', False, 'Team color. Pick from the list.', 'Cyan'),
            ('role', 18, 'roles', False, 'Role. Pick from the list.', 'Team Lead'),
            ('cert_password', 18, None, False, 'The certificate file\'s password. Empty = the one on the Servers tab.', ''),
        ],
        'examples': [['user1.p12', 'ALPHA-1', 'Cyan', 'Team Lead', ''],
                     ['user2.p12', 'ALPHA-2', 'Cyan', 'Team Member', ''],
                     ['', 'BRAVO-1', 'Green', 'RTO', '']],
    },
    'devices': {
        'title': 'TDCPC Web - device certificates',
        'file': 'tdcpc-device-certificates.xlsx',
        'intro': ['One certificate file and one package per row, signed by this TAK Server\'s CA (like makeCert.sh client).',
                  'Fill in the Data sheet, save it, then use "Device certificates from a list..." on the Batch tab.'],
        'cols': [
            ('user', 20, None, True, 'The TAK user name (an Authentik or TAK Portal user, or a certificate user). '
             'The certificate says this name, so TAK Server gives it that user\'s groups.', 'jdoe'),
            ('device', 16, None, False, 'A short device name; the file is user-device.p12. Leave it empty only for the '
             'user\'s first file (user.p12). A file that is already there is used as it is.', 'firestick'),
            ('callsign', 18, None, False, 'The callsign in the package (also names it).', 'JDOE-TV'),
            ('team', 14, 'teams', False, 'Team color. Pick from the list.', 'Cyan'),
            ('role', 18, 'roles', False, 'Role. Pick from the list.', 'Team Member'),
            ('days', 8, 'days', False, 'How long the certificate lasts. Empty = the choice on the page.', '30'),
            ('incident', 22, None, False, 'Optional tag, to find, revoke or clean up everything issued for one incident later.',
             'Flood Dec 2026'),
        ],
        'examples': [['jdoe', 'firestick', 'JDOE-TV', 'Cyan', 'Team Member', '730', ''],
                     ['jdoe', 'drone1', 'JDOE-UAS1', 'Cyan', 'Team Member', '30', 'Flood Dec 2026'],
                     ['ops-uas', '', 'UAS-OPS', 'Green', 'HQ', '', '']],
    },
    'roster': {
        'title': 'TDCPC Web - roster',
        'file': 'tdcpc-roster.xlsx',
        'intro': ['One certificate, one package and one download link per row; print the cards afterwards.',
                  'Fill in the Data sheet, save it, then use "Roster from a list..." on the Onboard tab.'],
        'cols': [
            ('name', 22, None, True, 'The person. The TAK user name is made from it (jane.doe), with a number added if '
             'it is taken.', 'Jane Doe'),
            ('callsign', 16, None, True, 'The callsign in the package.', 'MEDIC-21'),
            ('team', 14, 'teams', False, 'Team color; overrides the preset. Pick from the list.', 'Red'),
            ('role', 18, 'roles', False, 'Role; overrides the preset. Pick from the list.', 'Medic'),
            ('preset', 22, 'presets', False, 'An onboarding preset (groups, team, role, lifetime, incident, link). '
             'Empty = the one picked on the page.', 'Mutual Aid EMS'),
            ('device', 14, None, False, 'Optional device name, for a second certificate file of the same user.', 'drone1'),
            ('user', 16, None, False, 'Optional: an existing TAK user name instead of one made from the name '
             '(the person keeps their groups).', 'spoe'),
            ('days', 8, 'days', False, 'How long the certificate lasts; overrides the preset.', '30'),
            ('incident', 22, None, False, 'Optional incident tag; overrides the preset.', 'Flood Dec 2026'),
        ],
        'examples': [['Jane Doe', 'MEDIC-21', 'Red', 'Medic', 'Mutual Aid EMS', '', '', '', ''],
                     ['John Roe', 'ENG-7', 'Green', 'Team Member', '', '', '', '30', 'Flood Dec 2026'],
                     ['Sam Poe', 'UAS-3', 'Cyan', 'RTO', '', 'drone1', 'spoe', '', '']],
    },
}


def template(kind, presets=()):
    """The .xlsx template as bytes."""
    spec = KINDS[kind]
    lists = {'teams': list(model.TEAMS), 'roles': list(model.ROLES),
             'days': [str(d) for d in certmaker.LIFETIMES], 'presets': [str(p) for p in presets if str(p).strip()]}
    wb = Workbook()
    head_fill, head_font = PatternFill('solid', fgColor=OD), Font(bold=True, color='FFFFFF')
    thin = Side(style='thin', color=TAN)

    # ---- Data
    ws = wb.active
    ws.title = 'Data'
    ws.sheet_properties.tabColor = OD
    for i, (h, width, _, req, _, _) in enumerate(spec['cols'], 1):
        c = ws.cell(row=1, column=i, value=h)
        c.fill, c.font = head_fill, head_font
        c.alignment = Alignment(horizontal='left', vertical='center')
        ws.column_dimensions[get_column_letter(i)].width = width
        for r in range(2, ROWS + 2):
            ws.cell(row=r, column=i).number_format = '@'   # text: no dates, no lost zeros
    ws.freeze_panes = 'A2'
    ws.row_dimensions[1].height = 20

    # ---- Lists (hidden): the values behind the drop-downs
    wl = wb.create_sheet('Lists')
    col_of = {}
    for j, (name, vals) in enumerate(lists.items(), 1):
        wl.cell(row=1, column=j, value=name).font = Font(bold=True)
        for k, v in enumerate(vals, 2):
            c = wl.cell(row=k, column=j, value=v)
            c.number_format = '@'
        col_of[name] = (get_column_letter(j), len(vals))
    wl.sheet_state = 'hidden'
    for i, (h, _, lst, _, _, _) in enumerate(spec['cols'], 1):
        if not lst or not col_of[lst][1]:
            continue
        letter, n = col_of[lst]
        strict = lst != 'presets'   # a preset made after the template was saved still works
        dv = DataValidation(type='list', formula1='=Lists!$%s$2:$%s$%d' % (letter, letter, n + 1), allow_blank=True,
                            showErrorMessage=True, errorStyle='stop' if strict else 'warning',
                            errorTitle=h, error='Pick a value from the list.' if strict else 'Not a preset on the server now.')
        col = get_column_letter(i)
        dv.add('%s2:%s%d' % (col, col, ROWS + 1))
        ws.add_data_validation(dv)

    # ---- Help
    wh = wb.create_sheet('Help', 1)
    wh.sheet_properties.tabColor = TAN
    wh.column_dimensions['A'].width = 16
    wh.column_dimensions['B'].width = 11
    wh.column_dimensions['C'].width = 70
    wh.column_dimensions['D'].width = 20
    wh['A1'] = spec['title']
    wh['A1'].font = Font(bold=True, size=14, color=OD)
    r = 2
    for line in spec['intro'] + ['The Data sheet stores every column as text; leave the header row as it is. '
                                 'Empty rows are skipped.']:
        wh.cell(row=r, column=1, value=line)
        r += 1
    r += 1
    for j, h in enumerate(('Column', 'Required', 'What to put', 'Example'), 1):
        c = wh.cell(row=r, column=j, value=h)
        c.fill, c.font = head_fill, head_font
    r += 1
    for h, _, _, req, what, ex in spec['cols']:
        cells = [wh.cell(row=r, column=1, value=h), wh.cell(row=r, column=2, value='Yes' if req else 'No'),
                 wh.cell(row=r, column=3, value=what), wh.cell(row=r, column=4, value=ex)]
        cells[0].font = Font(bold=True)
        for c in cells:
            c.alignment = Alignment(wrap_text=True, vertical='top')
            c.border = Border(bottom=thin)
            c.number_format = '@'
        r += 1
    r += 1
    wh.cell(row=r, column=1, value='Examples: see the Examples sheet (copy rows to the Data sheet if useful).').font = \
        Font(italic=True, color='808080')
    r += 2
    for label, key in (('Teams', 'teams'), ('Roles', 'roles'), ('Days', 'days')):
        if any(c[2] == key for c in spec['cols']):
            c = wh.cell(row=r, column=1, value=label)
            c.font, c.alignment = Font(bold=True), Alignment(vertical='top')
            wh.cell(row=r, column=3, value=' / '.join(lists[key])).alignment = Alignment(wrap_text=True, vertical='top')
            r += 1
    if any(c[2] == 'presets' for c in spec['cols']):
        wh.cell(row=r, column=1, value='Presets').font = Font(bold=True)
        wh.cell(row=r, column=3, value=' / '.join(lists['presets']) or '(none saved yet)').alignment = Alignment(wrap_text=True)
    wh.sheet_properties.pageSetUpPr.fitToPage = True
    wh.page_setup.fitToHeight = 0
    wh.page_setup.orientation = 'landscape'

    # ---- Examples: laid out like the Data sheet; never read on import
    we = wb.create_sheet('Examples', 2)
    for i, (h, width, *_r) in enumerate(spec['cols'], 1):
        c = we.cell(row=1, column=i, value=h)
        c.fill, c.font = PatternFill('solid', fgColor=LIGHT), Font(bold=True, color=INK)
        we.column_dimensions[get_column_letter(i)].width = width
    for r, ex in enumerate(spec['examples'], 2):
        for i, v in enumerate(ex, 1):
            c = we.cell(row=r, column=i, value=v)
            c.number_format = '@'
    we.freeze_panes = 'A2'

    wb.active = 0
    buf = io.BytesIO()
    wb.save(buf)
    return buf.getvalue()


class SheetError(Exception):
    pass


def _cell(v):
    if v is None:
        return ''
    if isinstance(v, bool):
        return 'TRUE' if v else 'FALSE'
    if isinstance(v, float) and v.is_integer():
        return str(int(v))
    if isinstance(v, (datetime.datetime, datetime.date)):
        return v.date().isoformat() if isinstance(v, datetime.datetime) else v.isoformat()
    return str(v)


def read_rows(fileobj):
    """Rows (lists of strings) of an uploaded .xlsx (its Data sheet, else the first) or .csv."""
    data = fileobj.read(MAX_BYTES + 1)
    if len(data) > MAX_BYTES:
        raise SheetError('The file is larger than 4 MB.')
    if data[:4] == b'PK\x03\x04':
        try:
            z = zipfile.ZipFile(io.BytesIO(data))
            infos = z.infolist()
        except zipfile.BadZipFile:
            raise SheetError('This is not an Excel (.xlsx) or CSV file.')
        if len(infos) > 500 or sum(i.file_size for i in infos) > MAX_UNPACKED:
            raise SheetError('The Excel file is too large.')
        try:
            wb = load_workbook(io.BytesIO(data), read_only=True, data_only=True)
        except Exception:
            raise SheetError('The Excel file could not be read (save it as .xlsx and try again).')
        try:
            ws = wb['Data'] if 'Data' in wb.sheetnames else wb.worksheets[0]
            rows = []
            for vals in ws.iter_rows(values_only=True):
                row = [_cell(v).strip() if not isinstance(v, str) else v for v in vals]
                while row and not str(row[-1]).strip():
                    row.pop()
                if not row or not any(str(x).strip() for x in row) or str(row[0]).lstrip().startswith('#'):
                    continue
                rows.append(row)
                if len(rows) > MAX_READ_ROWS:
                    raise SheetError('The list has more than %d rows.' % MAX_READ_ROWS)
            return rows
        finally:
            wb.close()
    if data[:2] in (b'\xd0\xcf',):
        raise SheetError('This is an old Excel (.xls) file: save it as .xlsx or .csv.')
    text = data.decode('utf-8-sig', 'replace')
    rows = []
    for line in text.splitlines():
        if not line.strip():
            continue
        f = model.split_csv(line)
        if f and any(x.strip() for x in f):
            rows.append(f)
        if len(rows) > MAX_READ_ROWS:
            raise SheetError('The list has more than %d rows.' % MAX_READ_ROWS)
    return rows
